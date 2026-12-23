#!/usr/bin/env python3
"""mask-check: does your log masking leak, and can a long line freeze it?

It feeds your function, regex or command random fake secrets and long strings.
Every trial runs in a child process with a time limit. It sends nothing anywhere.
"""
import argparse
import importlib
import inspect
import json
import logging
import math
import os
import queue
import random
import re
import shlex
import signal
import statistics
import subprocess
import sys
import textwrap
import threading
import time
import unicodedata

TOOL, VERSION = "mask-check", "0.1.0"
RANK = {"high": 0, "medium": 1, "low": 2}
SIZES = (1000, 2000, 4000, 8000, 16000, 32000, 64000)
FILLERS = ("a", "a.", "a-", " ", '"', "secretsecret", "key=")
STRETCH = {"name-before": (65, 100, 1000), "name-after": (65, 100, 1000),
           "value": (65, 100, 1000, 5000), "line": (1000, 10000, 70000)}
ALPHABET = "BCDFGHJKLMNPQRSTVWXZbcdfghjklmnpqrstvwxz23456789"

# (label, severity if never masked, keyword name or "", line). {n}=name {v},{w}=fake secrets
SHAPES = [
    ("key=value", "medium", "password", "{n}={v}"),
    ("key: value", "medium", "password", "{n}: {v}"),
    ("JSON", "medium", "password", '{"user": "alice", "{n}": "{v}"}'),
    ("YAML", "medium", "password", "db:\n  host: db.example.com\n  {n}: {v}"),
    ("URL query", "medium", "token", "GET https://example.com/cb?user=alice&{n}={v}&x=1"),
    ("URL user:pass@host", "medium", "", "postgres://alice:{v}@db.example.com:5432/app"),
    ("Authorization: Bearer", "medium", "", "Authorization: Bearer {v}"),
    ("Authorization: Basic", "medium", "", "Authorization: Basic {v}"),
    ("env dump", "medium", "AWS_SECRET_ACCESS_KEY", "HOME=/home/alice\n{n}={v}\nLANG=C"),
    ("--password x", "medium", "password", "tool --host db.example.com --{n} {v} --port 5432"),
    ("-p x", "low", "", "mysql -u alice -p {v} -h db.example.com"),
    ("quoted value with spaces", "medium", "password", '{n}="{v} {w}"'),
    ("private key block", "medium", "",
     "-----BEGIN PRIVATE KEY-----\n{v}\n{w}\n-----END PRIVATE KEY-----"),
    ("UPPER_CASE name", "medium", "DB_PASSWORD", "{n}={v}"),
    ("Mixed Case name", "low", "PassWord", "{n}={v}"),
    ("hyphen-name", "low", "x-api-token", "{n}={v}"),
    ("underscore_name", "low", "client_secret", "{n}={v}"),
    ("camelCase name", "low", "dbPassword", "{n}={v}"),
    ("escaped JSON in a string", "low", "password", r'{"body": "{\"{n}\": \"{v}\"}"}'),
    ("URL-encoded", "low", "password", "next=%2Flogin%3F{n}%3D{v}%26x%3D1"),
    ("two secrets on one line", "medium", "password", "{n}={v} token={w}"),
    ("non-ASCII by the name", "low", "password", "usu\u00e1rio na\u00efve_{n}={v}"),
]

# Demo targets: a generic pattern, the same with a length cap, and a correct version.
_KEY = "password|secret|token"
_SLOW = re.compile(r"([\w-]*(?:%s)[\w-]*\s*=\s*)(\S+)" % _KEY, re.I)
_CAPPED = re.compile(r"([\w-]{0,64}(?:%s)[\w-]{0,64}\s*=\s*)(\S+)" % _KEY, re.I)
_RIGHT = re.compile(r"((?<![\w-])(?=[\w-]*?(?:%s))[\w-]+\s*=\s*)(\S+)" % _KEY, re.I)
DEMO = {
    "slow": lambda s: _SLOW.sub(r"\1***", s),
    "capped": lambda s: _CAPPED.sub(r"\1***", s),
    "right": lambda s: _RIGHT.sub(r"\1***", s),
}


# ------------------------------------------------------------- child process

def load(spec):
    """Turn a target spec into a str -> str function. Runs only in the child."""
    if spec["kind"] == "demo":
        return DEMO[spec["name"]]
    if spec["kind"] == "regex":
        rx = re.compile(spec["pattern"])
        rx.sub(spec["replace"], "")
        return lambda s: rx.sub(spec["replace"], s)
    sys.path.insert(0, os.getcwd())
    module, _, path = spec["name"].partition(":")
    obj = importlib.import_module(module)
    for part in path.split("."):
        obj = getattr(obj, part)
    if isinstance(obj, type) and issubclass(obj, logging.Filter):
        obj = obj()
    if hasattr(obj, "filter") and not isinstance(obj, type):
        def run_filter(s):
            record = logging.LogRecord("mask", logging.INFO, "", 0, s, None, None)
            result = obj.filter(record)
            if not result:
                return ""  # a dropped record shows nothing
            return (result if isinstance(result, logging.LogRecord) else record).getMessage()
        return run_filter
    try:
        params = inspect.signature(obj).parameters.values()
    except (TypeError, ValueError):
        params = []
    if len([p for p in params if p.default is p.empty]) == 3:  # structlog-style processor
        def run_processor(s):
            out = obj(None, "info", {"event": s})
            return out if isinstance(out, str) else json.dumps(out, ensure_ascii=False, default=repr)
        return run_processor
    return obj


def worker(spec):
    # Keep the protocol on a private copy of stdout; anything the target prints is discarded.
    channel = os.fdopen(os.dup(1), "w", encoding="utf-8")
    null = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null, 1)
    os.dup2(null, 2)

    def send(message):
        channel.write(json.dumps(message) + "\n")
        channel.flush()

    try:
        fn = load(json.loads(spec))
        send({"ready": True})
    except BaseException as e:  # messages may quote config values, so only the type is sent
        send({"err": type(e).__name__ + (" " + e.name if isinstance(e, ImportError) and e.name else "")})
        return
    for line in sys.stdin:
        text = json.loads(line)
        try:
            start = time.perf_counter()
            out = fn(text)
            ms = (time.perf_counter() - start) * 1000
            send({"out": out, "ms": ms} if isinstance(out, str) else {"err": "did not return a string"})
        except BaseException as e:
            send({"err": type(e).__name__})


def kill_group(proc):
    """Kill a child and everything it started. `proc` leads its own session, so the group is ours."""
    if hasattr(os, "killpg"):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass  # nothing left in the group
    proc.kill()
    proc.wait()


class Failed(Exception):
    """A trial gave no answer. An empty message means it hit the time limit."""


class Target:
    """One masking implementation. call(text) -> (output, milliseconds)."""

    def __init__(self, spec, label, limit):
        self.spec, self.label, self.limit, self.proc = spec, label, limit, None
        self.argv = shlex.split(spec["name"]) if spec["kind"] == "command" else None
        if self.argv == []:
            raise Failed("empty command")

    def close(self):
        if self.proc:
            kill_group(self.proc)
            self.proc = None

    def _read(self, timeout):
        try:
            line = self.lines.get(timeout=timeout)
        except queue.Empty:
            self.close()
            raise Failed()
        if not line:
            self.close()
            raise Failed("the child process died")
        return json.loads(line)

    def start(self):
        self.proc = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--_worker", json.dumps(self.spec)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8",
            start_new_session=True)
        self.lines = queue.Queue()

        def pump(stream, into):
            for line in stream:
                into.put(line)
            into.put("")

        threading.Thread(target=pump, args=(self.proc.stdout, self.lines), daemon=True).start()
        try:
            reply = self._read(60)
        except Failed as e:
            raise Failed(str(e) or "could not load within 60 s")
        if "err" in reply:
            self.close()
            raise Failed("could not load: " + reply["err"])

    def call(self, text):
        if self.argv:
            return self._run(text)
        if not self.proc:
            self.start()
        self.proc.stdin.write(json.dumps(text) + "\n")
        self.proc.stdin.flush()
        reply = self._read(self.limit)
        if "err" in reply:
            raise Failed(reply["err"])
        return reply["out"], reply["ms"]

    def _run(self, text):
        start = time.perf_counter()
        try:
            proc = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, start_new_session=True)
        except OSError as e:
            raise Failed("could not run the command: " + type(e).__name__)
        try:
            out, _ = proc.communicate((text + "\n").encode("utf-8"), timeout=self.limit)
        except subprocess.TimeoutExpired:
            raise Failed()
        finally:  # also on Ctrl-C, and for anything the command left in the background
            kill_group(proc)
            proc.stdout.close()
        if proc.returncode:
            raise Failed("the command exited with status %d" % proc.returncode)
        return out.decode("utf-8", "replace"), (time.perf_counter() - start) * 1000


# ------------------------------------------------------------------- checks

def fake(rng):
    return "".join(rng.choice(ALPHABET) for _ in range(24))


def shown(out, secrets):
    """Longest piece (4+ characters) of any planted fake secret that is still in the output."""
    low, best = out.lower(), ""
    for s in secrets:
        for i in range(len(s) - 3):
            j = i + 4
            if s[i:j].lower() not in low:
                continue
            while j < len(s) and s[i:j + 1].lower() in low:
                j += 1
            best = max(best, s[i:j], key=len)
    return best


def build(shape, v, w, dim="", size=0):
    """Return (line, planted secrets) for a shape, optionally stretched along one dimension."""
    name, text = shape[2], shape[3]
    if dim == "name-before":
        name = "x" * size + "_" + name
    if dim == "name-after":
        name = name + "_" + "x" * size
    if dim == "value":
        v = v[:12] + "q" * size + v[12:]
    line = text.replace("{n}", name).replace("{v}", v).replace("{w}", w)
    if dim == "line":
        line = ("GET /health 200 ok. " * (size // 20 + 1))[:size] + " " + line
    planted = [p for p, slot in ((v, "{v}"), (w, "{w}")) if slot in text]
    if dim == "value" and "{v}" in text:
        planted = [v[:12], v[-12:]] + planted[1:]
    return line, planted


def short(line):
    """Make a long or multi-line input printable."""
    line = re.sub(r"(.)\1{11,}", lambda m: "%s{x%d}" % (m[1], len(m[0])), line)
    line = re.sub(r"(GET /health 200 ok\. ){2,}", lambda m: "<%d chars of log> " % len(m[0]), line)
    line = line.replace("\n", "\\n")
    return line if len(line) <= 160 else "..." + line[-157:]


def finding(check, severity, where, what, why, fix):
    return {"check": check, "severity": severity, "where": where, "what": what, "why": why, "fix": fix}


def skip(not_checked, what, reason):
    not_checked.append({"what": what, "reason": reason})


def check_leaks(target, rng, findings, not_checked):
    """Returns the number of trials that produced an answer."""
    v, w = fake(rng), fake(rng)
    done, lost, leaks, changed = 0, {}, {}, set()

    def trial(shape, dim="", size=0):
        nonlocal done
        line, planted = build(shape, v, w, dim, size)
        try:
            out = target.call(line)[0]
        except Failed as e:
            key = str(e) or "no answer within %gs, so not a pass" % target.limit
            lost.setdefault(key, []).append(("%s %s %s" % (shape[0], dim, size or "")).strip())
            return None, line
        done += 1
        return shown(out, planted), line

    for shape in SHAPES:
        if sum(map(len, lost.values())) >= 5 and not done:
            break
        leak, line = trial(shape)
        if leak is None:
            continue
        if leak:
            findings.append(finding(
                "not-covered", shape[1], target.label + " / " + shape[0], "never masked",
                "%d characters of the fake secret came out of: %s" % (len(leak), short(line)),
                "add this shape, or accept it as out of scope"))
            continue
        for dim, sizes in STRETCH.items():
            if dim.startswith("name") and not shape[2]:
                continue
            leak, line = trial(shape, dim, 1)  # the same shape, one character longer
            if leak:
                if dim.startswith("name") and dim not in changed:
                    changed.add(dim)
                    findings.append(finding(
                        "not-covered", "low", target.label + " / longer name, %s" % dim[5:],
                        "never masked", "%d characters of the fake secret came out of: %s" % (
                            len(leak), short(line)), "add this shape, or accept it as out of scope"))
            if leak != "":
                continue
            for size in sizes:
                leak, line = trial(shape, dim, size)
                if leak is None:
                    break
                if leak:
                    leaks.setdefault(dim, []).append((size, shape[0], line, len(leak)))
                    break
    words = {"name-before": "name (text before the keyword)", "value": "value",
             "name-after": "name (text after the keyword)", "line": "line (text before the secret)"}
    for dim, rows in leaks.items():
        size, label, line, got = min(rows)
        findings.append(finding(
            "length-leak", "high", "%s / long %s" % (target.label, words[dim]),
            "masked when short, shown when the %s grows by %d characters (%s)" % (
                dim.split("-")[0], size, ", ".join(sorted({r[1] for r in rows}))),
            "%d characters of the fake secret came out of %s: %s" % (got, label, short(line)),
            "remove the length limit. To stay fast, match each whole name or token once from "
            "where it starts, then look for the keyword inside it"))
    for reason, rows in lost.items():
        skip(not_checked, "%s: %d leak trials" % (target.label, len(rows)), "%s (first: %s)" % (reason, rows[0]))
    if done:
        plain = "GET /health 200 ok in 12ms"
        try:
            if plain not in target.call(plain)[0]:
                skip(not_checked, target.label + ": whether it masks or just removes text",
                     "an ordinary line did not come through, so 'hidden' results say little")
        except Failed:
            pass
    return done


def growth(points, floor):
    """Exponent k in time ~ n**k over the timings above the noise floor, or None."""
    big = [(n, t) for n, t in points if t >= floor][-3:]
    if len(big) < 2:
        return None
    return math.log(big[-1][1] / big[0][1]) / math.log(big[-1][0] / big[0][0])


def check_freeze(target, findings, not_checked):
    base, floor = 0.0, 2.0
    if target.argv:  # process start-up is not the user's regex
        try:
            base = statistics.median(target.call("x")[1] for _ in range(5))
        except Failed as e:
            if str(e):
                skip(not_checked, target.label + ": freeze check", str(e))
                return 0
        floor = max(10.0, base / 2)
    done, bad = 0, []
    for filler in FILLERS:
        points, stopped = [], 0
        for n in SIZES:
            text = (filler * (n // len(filler) + 1))[:n]
            try:
                times = [target.call(text)[1]]
                runs = 5 if times[0] < 100 else 3 if times[0] < 400 else 1
                times += [target.call(text)[1] for _ in range(runs - 1)]
            except Failed as e:
                if str(e):
                    skip(not_checked, "%s: freeze check with %r" % (target.label, filler), str(e))
                else:
                    stopped, done = n, done + 1  # stuck is a result, not a gap
                break
            done += 1
            ms = statistics.median(times)
            points.append((n, max(ms - base, 0.0)))
            if ms > target.limit * 500 and n < SIZES[-1]:  # half the limit: enough evidence
                skip(not_checked, "%s: %r above %d characters" % (target.label, filler, n),
                     "stopped early, the next size would be close to the time limit")
                break
        k = growth(points, floor)
        if stopped or (k is not None and k >= 1.6):
            kind = "worse than quadratic" if k and k > 2.5 else "about quadratic" if k else "too slow to measure growth"
            times = ["%d: %.1f ms" % p for p in points[-4:]]
            if stopped:
                times.append("%d: did not finish in %g s" % (stopped, target.limit))
            projected = k and points[-1][1] * (64000 / points[-1][0]) ** k
            bad.append((bool(stopped) or projected > 1000, "%r: %s (%s)" % (filler, kind, ", ".join(times))))
    if bad:
        bad.sort(key=lambda b: not b[0])
        findings.append(finding(
            "freeze", "high" if bad[0][0] else "medium", target.label,
            "time grows faster than the line. Repeated filler, growth, length: median time. "
            + "; ".join(b[1] for b in bad),
            "one long log line can stall the thread that logs it",
            "make each part of the pattern match in one way only, and do not let the search restart "
            "inside a word, for example with (?<![\\w-]) before the name. A length cap also speeds "
            "it up but can start leaking: run this again after any change"))
    return done


def random_lines(seed, count):
    rng = random.Random(seed)
    for _ in range(count):
        shape = rng.choice(SHAPES)
        dim = rng.choice(["", ""] + [d for d in STRETCH if shape[2] or not d.startswith("name")])
        size = int(2 ** rng.uniform(1, 12)) if dim else 0
        line, planted = build(shape, fake(rng), fake(rng), dim, size)
        noise = rng.choice(["", "ERROR ", "[worker-3] ", "retry=1 ", "msg: "])
        yield shape[0], dim, size, noise + line + rng.choice(["", " done", " user=alice", ";"]), planted


def check_compare(first, second, seed, count, findings, not_checked):
    """Lines that `first` hides and `second` does not."""
    worse, done, lost, hidden = {}, 0, {}, 0
    for label, dim, size, line, planted in random_lines(seed, count):
        try:
            if shown(first.call(line)[0], planted):
                done += 1
                continue
            leak = shown(second.call(line)[0], planted)
        except Failed as e:
            reason = str(e) or "no answer within the time limit"
            lost[reason] = lost.get(reason, 0) + 1
            if sum(lost.values()) >= 5 and not done:
                break
            continue
        done += 1
        hidden += 1
        if leak:
            worse.setdefault(dim, []).append((len(line), line, label))
    if worse:
        for dim, found in sorted(worse.items()):
            findings.append(finding(
                "compare", "high", "%s / %s" % (second.label, "long " + dim if dim else "ordinary lengths"),
                "%d random lines hidden by %s are shown by %s (%s)" % (
                    len(found), first.label, second.label, ", ".join(sorted({f[2] for f in found}))),
                "shortest: " + short(min(found)[1]),
                "do not ship %s until these lines are hidden. Repeat with --seed %d" % (second.label, seed)))
    for reason, n in lost.items():
        skip(not_checked, "compare: %d of %d random lines" % (n, count), reason)
    if done and not hidden:
        skip(not_checked, "compare: regressions", "%s hid none of the lines" % first.label)
    return done


# ------------------------------------------------------------ output and CLI

def clean(value):
    return "".join(c for c in str(value) if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))


def render(result, seed, color):
    codes = {"high": "31;1", "medium": "33", "low": "36"}

    def paint(sev):
        return "\033[%sm%s\033[0m" % (codes[sev], sev.upper()) if color else sev.upper()

    def wrap(text, indent="    "):
        return textwrap.fill(clean(text), 80, initial_indent=indent, subsequent_indent=indent)

    out = ["DEMO DATA. Built-in masking functions and random fake secrets."] if result["demo"] else []
    out.append("seed %d (repeat with --seed %d)" % (seed, seed))
    if result["demo"]:
        bad = {f["where"].split(" / ")[0] for f in result["findings"] if f["severity"] == "high"}
        out.append("No freeze, length leak or regression found for: %s"
                   % (", ".join(n for n in DEMO if n not in bad) or "none"))
    table = [f for f in result["findings"] if f["check"] == "not-covered"]
    for f in result["findings"]:
        if f["check"] != "not-covered":
            out += ["", "%s  %s" % (paint(f["severity"]), f["check"]), wrap(f["where"]), wrap(f["what"]),
                    wrap(f["why"]), wrap("Fix: " + f["fix"])]
    if table:
        out += ["", "NOT COVERED: shapes never masked, even when short (may be your choice)"]
        names = list(dict.fromkeys(f["where"].split(" / ")[0] for f in table))
        rows = {}
        for f in table:
            target, shape = f["where"].split(" / ", 1)
            rows.setdefault((RANK[f["severity"]], f["severity"], shape), []).append(target)
        for (_, sev, shape), who in sorted(rows.items()):
            line = "  %-7s %-28s %s" % (sev, shape, clean(", ".join(who)) if len(names) > 1 else "")
            out.append(line.rstrip()[:80])
    if result["not_checked"]:
        out += ["", "NOT CHECKED"]
        out += [wrap("%s: %s" % (r["what"], r["reason"]), "  ") for r in result["not_checked"]]
    counts = {s: sum(f["severity"] == s for f in result["findings"]) for s in RANK}
    out += ["", "Total: %d findings (%d high, %d medium, %d low), %d not checked." % (
        len(result["findings"]), counts["high"], counts["medium"], counts["low"],
        len(result["not_checked"]))]
    return "\n".join(out)


def parse_args(argv):
    p = argparse.ArgumentParser(prog=TOOL + ".py", allow_abbrev=False,
                                description="Does your log masking leak, and can a long line freeze it?")
    for prefix, what in (("", "your masking"), ("compare-", "the changed masking")):
        g = p.add_mutually_exclusive_group()
        g.add_argument("--%sfunction" % prefix, help="package.module:name, " + what)
        g.add_argument("--%sregex" % prefix, help="a Python regex, " + what)
        g.add_argument("--%scommand" % prefix, help="a command from stdin to stdout, " + what)
        p.add_argument("--%sreplace" % prefix, help="replacement text for --%sregex" % prefix)
    p.add_argument("--timeout", type=float, default=2.0, help="seconds per trial (default 2)")
    p.add_argument("--seed", type=int, help="repeat a run")
    p.add_argument("--lines", type=int, default=1000, help="random lines for compare (default 1000)")
    p.add_argument("--demo", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", choices=list(RANK))
    opts = p.parse_args(argv)

    def spec(prefix):
        for kind in ("function", "regex", "command"):
            value = getattr(opts, prefix + kind)
            if value is None:
                continue
            if kind != "regex":
                return {"kind": kind, "name": value}
            replace = getattr(opts, prefix + "replace")
            if replace is None:
                p.error("--%sregex needs --%sreplace" % (prefix, prefix))
            return {"kind": kind, "pattern": value, "replace": replace}
        return None

    opts.first, opts.second = spec(""), spec("compare_")
    if not opts.demo and not opts.first:
        p.error("give --function, --regex or --command (or --demo)")
    if opts.timeout <= 0 or opts.lines < 1:
        p.error("--timeout and --lines must be positive")
    if opts.seed is None:
        opts.seed = random.SystemRandom().randrange(1, 10 ** 6)
    return opts


def scan(opts):
    findings, not_checked, done, targets = [], [], 0, []

    def target(spec, label):
        targets.append(Target(spec, label, opts.timeout))
        return targets[-1]

    try:
        if opts.demo:
            demo = {n: target({"kind": "demo", "name": n}, n) for n in DEMO}
            for t in demo.values():
                done += check_leaks(t, random.Random(opts.seed), findings, not_checked)
                done += check_freeze(t, findings, not_checked)
            for name in ("capped", "right"):
                done += check_compare(demo["slow"], demo[name], opts.seed, 300, findings, not_checked)
        elif opts.second:
            done = check_compare(target(opts.first, "first"), target(opts.second, "second"),
                                 opts.seed, opts.lines, findings, not_checked)
            skip(not_checked, "leak shapes and freeze check", "not run with --compare-*")
        else:
            t = target(opts.first, "your masking")
            if not t.argv:
                t.start()
            done = check_leaks(t, random.Random(opts.seed), findings, not_checked)
            done += check_freeze(t, findings, not_checked)
    except (Failed, ValueError, OSError) as e:
        skip(not_checked, "the target", clean(e) if isinstance(e, Failed) else type(e).__name__)
    finally:
        for t in targets:
            t.close()
    findings.sort(key=lambda f: RANK[f["severity"]])
    return {"tool": TOOL, "version": VERSION, "demo": opts.demo, "findings": findings,
            "not_checked": not_checked}, done


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--_worker"]:
        worker(argv[1])
        return 0
    opts = parse_args(argv)

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGHUP"):  # children have their own sessions, so clean up ourselves
        if hasattr(signal, name) and signal.getsignal(getattr(signal, name)) == signal.SIG_DFL:
            signal.signal(getattr(signal, name), interrupt)
    try:
        result, done = scan(opts)
    except KeyboardInterrupt:
        print("interrupted: the result is incomplete", file=sys.stderr)
        return 2
    if opts.json:
        print(json.dumps(result, indent=2))
        print("seed %d" % opts.seed, file=sys.stderr)
    else:
        print(render(result, opts.seed, sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
    if not done:
        print("Nothing could be checked.", file=sys.stderr)
        return 2
    if opts.fail_on and any(RANK[f["severity"]] <= RANK[opts.fail_on] for f in result["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
