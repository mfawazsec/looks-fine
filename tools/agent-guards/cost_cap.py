#!/usr/bin/env python3
"""Claude Code PreToolUse hook: some commands must carry their own spending limit.

Default rule: "bq query" needs --maximum_bytes_billed. A dry run is allowed without it.
Add rules in cost_cap.json beside this file (or LOOKS_FINE_COST_CONFIG):

  {"rules": [{"command": ["bq", "query"], "require": "--maximum_bytes_billed",
              "exempt": ["--dry_run"], "value_flags": ["--project_id"]}]}

A limit set in .bigqueryrc is not seen. It fails closed: a crash or a bad config blocks (exit 2).
"""
import json
import os
import re
import shlex
import sys

# --- shared shell parser (identical in go_ahead.py, read_only_cloud.py, cost_cap.py) ---
KEYWORDS = {"if", "then", "elif", "else", "do", "while", "until", "!", "{", "}", "time", "coproc"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash"}
# wrapper name: its flags that take the next word as a value
WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-r", "-t", "-D", "-R", "-T", "--user", "--group"},
    "doas": {"-u", "-C"}, "nice": {"-n", "--adjustment"}, "nohup": set(), "setsid": set(),
    "stdbuf": {"-i", "-o", "-e"}, "ionice": {"-c", "-n", "-p"}, "command": set(),
    "exec": {"-a"}, "builtin": set(), "noglob": set(), "nocorrect": set(), "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-I", "-n", "-P", "-a", "-d", "-E", "-L", "-s", "--max-args", "--max-procs",
              "--arg-file", "--delimiter", "--replace"},
    "flock": {"-w", "--timeout", "-E"}, "watch": {"-n", "--interval"},
}
SSH_VALUE_FLAGS = set("-i -p -l -o -F -J -L -R -D -b -c -e -m -O -Q -S -W -w -B -E -I".split())


def closing_paren(text, i):
    """Index of the ")" that closes a "(" just before position i, respecting quotes."""
    depth, heredocs = 1, []
    while i < len(text):
        c = text[i]
        # a heredoc body or a comment may hold a lone apostrophe or bracket: step over both
        if text.startswith("<<", i) and not text.startswith("<<<", i) and text[i - 1] != "<":
            found = re.match(r"<<-?[ \t]*\\?(['\"]?)([\w-]+)\1", text[i:])
            if found:
                heredocs.append(found.group(2))
                i += found.end()
                continue
        if c == "\n" and heredocs:
            for word in heredocs:
                found = re.compile(r"^\t*%s$" % re.escape(word), re.M).search(text, i + 1)
                if not found:
                    raise ValueError("unterminated heredoc")
                i = found.end()
            heredocs = []
            continue
        if c == "#" and text[i - 1] in " \t\n":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if c in "'\"`":
            end = i + 1
            while end < len(text) and text[end] != c:
                end += 2 if text[end] == "\\" and c != "'" else 1
            i = end + 1
            continue
        depth += (c == "(") - (c == ")")
        if depth == 0:
            return i
        i += 1
    raise ValueError("unbalanced parenthesis")


def substitution(text, i, subs):
    """If a command substitution starts at i, store its body and return the next index."""
    if text.startswith(("$(", "<(", ">("), i):
        end = closing_paren(text, i + 2)
        # "$((...))" is arithmetic: keep both brackets so split_script sees "((" and knows
        arithmetic = text.startswith("$((", i) and text[end - 1] == ")"
        subs.append(text[i + 1:end + 1] if arithmetic else text[i + 2:end])
        return end + 1
    if text[i] == "`":
        end = i + 1
        while end < len(text) and text[end] != "`":
            end += 2 if text[end] == "\\" else 1
        if end >= len(text):
            raise ValueError("unbalanced backtick")
        subs.append(text[i + 1:end].replace("\\`", "`"))
        return end + 1
    return None


def quoted(text, i, subs):
    """Consume a quoted string starting at i. Return (text to keep, next index)."""
    if text[i] == "'":
        end = text.index("'", i + 1)
        return text[i:end + 1], end + 1
    if text.startswith("$'", i):
        end = i + 2
        while end < len(text) and text[end] != "'":
            end += 2 if text[end] == "\\" else 1
        if end >= len(text):
            raise ValueError("unbalanced quote")
        body = text[i + 2:end].encode("latin-1", "backslashreplace").decode("unicode_escape", "replace")
        return shlex.quote(body), end + 1
    out, i = ['"'], i + 1
    while i < len(text):
        if text[i] == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        if text[i] == '"':
            return "".join(out) + '"', i + 1
        end = substitution(text, i, subs) if text[i] == "`" or text.startswith("$(", i) else None
        if end is None:
            out.append(text[i])
            i += 1
        else:
            out.append("$SUB")
            i = end
    raise ValueError("unbalanced quote")


def read_word(text, i, subs):
    """Read one redirect or heredoc word starting at i."""
    while i < len(text) and text[i] in " \t":
        i += 1
    out = []
    while i < len(text) and text[i] not in " \t\n;&|<>()":
        if text[i] in "'\"" or text.startswith("$'", i):
            part, i = quoted(text, i, subs)
        elif text[i] == "`" or text.startswith("$(", i):
            part, i = "$SUB", substitution(text, i, subs)
        elif text[i] == "\\":
            part, i = text[i:i + 2], i + 2
        else:
            part, i = text[i], i + 1
        out.append(part)
    words = shlex.split("".join(out))
    return (words[0] if words else ""), i


def split_script(text):
    """Split shell text into simple commands plus the bodies of command substitutions."""
    segments, subs, buf, pending = [], [], [], []
    seg = {"redirects": [], "stdin": [], "piped": False}
    i = 0
    # "data": words inside (( )), name=( ) or [[ ]] are values, so a variable there runs nothing
    data_end, in_test = -1, False

    def flush(piped):
        nonlocal in_test
        words = shlex.split("".join(buf))
        buf.clear()
        in_test = in_test or [w for w in words if w not in KEYWORDS][:1] == ["[["]
        if words or seg["redirects"]:
            segments.append(dict(seg, argv=words, data=in_test or i <= data_end))
        in_test = in_test and "]]" not in words
        seg.update(redirects=[], stdin=[], piped=piped)

    while i < len(text):
        c = text[i]
        if c == "\\":
            if text[i + 1:i + 2] != "\n":
                buf.append(text[i:i + 2])
            i += 2
        elif c in "'\"" or text.startswith("$'", i):
            part, i = quoted(text, i, subs)
            buf.append(part)
        elif c == "`" or text.startswith(("$(", "<(", ">("), i):
            i = substitution(text, i, subs)
            buf.append("$SUB")
        elif c == "#" and (not buf or buf[-1][-1:] in " \t"):
            while i < len(text) and text[i] != "\n":
                i += 1
        elif text.startswith("<<<", i):
            word, i = read_word(text, i + 3, subs)
            seg["stdin"].append(word)
        elif text.startswith("<<", i):
            strip = text[i + 2:i + 3] == "-"
            raw_start = i + 2 + strip
            word, i = read_word(text, raw_start, subs)
            literal = any(q in text[raw_start:i] for q in "'\"\\")
            pending.append((word, literal, strip, seg["stdin"]))
        elif c in "<>" or text.startswith("&>", i):
            op = re.match(r"&>>?|>>|>&|>\||<&|<>|>|<", text[i:]).group()
            if buf and re.search(r"(^|\s)\d+$", "".join(buf)):
                joined = re.sub(r"\d+$", "", "".join(buf))
                buf[:] = [joined]
            word, i = read_word(text, i + len(op), subs)
            seg["redirects"].append((op, word))
        elif c == "\n":
            i += 1
            for word, literal, strip, target in pending:
                body = []
                while i < len(text):
                    end = text.find("\n", i)
                    end = len(text) if end < 0 else end
                    line, i = text[i:end], end + 1
                    if (line.lstrip("\t") if strip else line) == word:
                        break
                    body.append(line)
                body = "\n".join(body)
                target.append(body)
                if not literal:
                    j = 0
                    while j < len(body):
                        end = substitution(body, j, subs) if body[j] == "`" or body.startswith("$(", j) else None
                        j = end if end is not None else j + 1
            pending.clear()
            flush(False)
        elif c in ";&|()":
            if c == "(" and (text.startswith("((", i) or re.search(r"(^|\s)[A-Za-z_]\w*\+?=$", "".join(buf))):
                end = closing_paren(text, i + 1)
                if text[end - 1] == ")" or not text.startswith("((", i):
                    data_end = max(data_end, end)
            op = re.match(r"&&|\|\||\|&|;;|[;&|()]", text[i:]).group()
            # "x | (bash)": the shell inside the brackets still reads the pipe
            flush(op in ("|", "|&") or op == "(" and seg["piped"] and not "".join(buf).strip())
            i += len(op)
        else:
            buf.append(c)
            i += 1
    flush(False)
    return segments, subs


def skip_flags(args, value_flags):
    """Return args with leading flags (and their values) removed."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        if args[i] == "--":
            return args[i + 1:]
        i += 2 if args[i] in value_flags else 1
    return args[i:]


def commands(text, depth=0, pod=False):
    """Yield every command that running this shell text would start, as far as text shows."""
    if depth > 8:
        raise ValueError("too deeply nested")
    segments, subs = split_script(text)
    for sub in subs:
        yield from commands(sub, depth + 1, pod)
    for seg in segments:
        yield from unwrap(seg["argv"], seg, depth, pod)


# a whole script that is one substitution, or only variables: nobody can read it
BLIND = re.compile(r"\s*(\$\(.*\)|`.*`|(\$(\w+|\{[^{}]*\}|[@*])\s*)+)\s*", re.S)


def script_commands(script, seg, depth, pod):
    """The commands of a script handed to eval, "sh -c" or a shell's stdin."""
    if BLIND.fullmatch(script):
        yield dict(seg, argv=[], pod=pod, blind=True)
    yield from commands(script, depth + 1, pod)


def unwrap(argv, seg, depth, pod):
    if depth > 8:
        raise ValueError("too deeply nested")
    while argv and (argv[0] in KEYWORDS or re.match(r"[A-Za-z_]\w*\+?=", argv[0])):
        argv = argv[1:]
    if argv[:1] == ["function"]:
        argv = argv[2:]
        while argv[:1] == ["{"]:
            argv = argv[1:]
    if not argv:
        if seg["redirects"]:
            yield dict(seg, argv=[], pod=pod)
        return
    name = argv[0].rsplit("/", 1)[-1]
    rest = argv[1:]
    if name == "env":
        while rest:
            if rest[0] in ("-S", "--split-string") and len(rest) > 1:
                rest = shlex.split(rest[1]) + rest[2:]
            elif rest[0] in ("-u", "--unset", "-C", "--chdir"):
                rest = rest[2:]
            elif rest[0].startswith("-") or "=" in rest[0]:
                rest = rest[1:]
            else:
                break
        yield from unwrap(rest, seg, depth + 1, pod) if rest else [dict(seg, argv=["env"], pod=pod)]
        return
    if name in WRAPPERS and not (name == "command" and rest[:1] in (["-v"], ["-V"])):
        rest = skip_flags(rest, WRAPPERS[name])
        if name in ("timeout", "flock"):
            rest = rest[1:]  # the duration or the lock file
        if rest[:1] == ["-c"] and name == "flock" or name == "watch":
            yield from commands(" ".join(rest[1:] if rest[:1] == ["-c"] else rest), depth + 1, pod)
        else:
            yield from unwrap(rest, seg, depth + 1, pod)
        return
    if name == "eval":
        yield from script_commands(" ".join(rest), seg, depth, pod)
        return
    if name in SHELLS:
        for i, arg in enumerate(rest):
            if re.match(r"-[a-zA-Z]*c[a-zA-Z]*$", arg):
                script = skip_flags(rest[i + 1:], set())
                if script:
                    yield from script_commands(script[0], seg, depth, pod)
                return
        operands = skip_flags(rest, {"-o", "-O"})
        if operands[:1] == ["$SUB"]:  # the script is what another command prints: bash <(curl ...)
            yield dict(seg, argv=operands[:1], pod=pod, blind=True)
        flags = rest[:len(rest) - len(operands)]
        # no script file, "-" or "-s": the script is stdin
        if operands[:1] in ([], ["-"]) or any(re.match(r"-[a-zA-Z]*s[a-zA-Z]*$", f) for f in flags):
            if seg["stdin"]:
                for body in seg["stdin"]:
                    yield from script_commands(body, seg, depth, pod)
                return
            yield dict(seg, argv=argv, pod=pod, opaque_shell=True)
            return
    if name in ("source", ".") and rest[:1] == ["$SUB"]:
        yield dict(seg, argv=rest[:1], pod=pod, blind=True)
    if name == "ssh":
        remote = skip_flags(rest, SSH_VALUE_FLAGS)[1:]
        remote = skip_flags(remote, set())
        if remote:
            yield from commands(" ".join(remote), depth + 1, pod)
        else:
            for body in seg["stdin"]:
                yield from commands(body, depth + 1, pod)
    if name == "find":
        for i, arg in enumerate(rest):
            if arg in ("-exec", "-execdir", "-ok", "-okdir"):
                inner = []
                for word in rest[i + 1:]:
                    if word in (";", "+"):
                        break
                    inner.append(word)
                yield from unwrap(inner, seg, depth + 1, pod)
    yield dict(seg, argv=argv, pod=pod)
    if name in ("kubectl", "oc") and "exec" in rest and "--" in rest:
        yield from unwrap(rest[rest.index("--") + 1:], seg, depth + 1, True)
# --- end shared shell parser ---

DEFAULT_RULES = [{
    "command": ["bq", "query"],
    "require": "--maximum_bytes_billed",
    "exempt": ["--dry_run"],
    "value_flags": ["--project_id", "--location", "--format", "--dataset_id", "--job_id", "--api",
                    "--bigqueryrc", "--quota_project_id"],
}]


def load_rules():
    path = os.environ.get("LOOKS_FINE_COST_CONFIG") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "cost_cap.json")
    if not os.path.exists(path):
        return DEFAULT_RULES
    with open(path, encoding="utf-8") as handle:
        rules = json.load(handle)["rules"]
    for rule in rules:
        words = rule["command"]
        if not (isinstance(words, list) and words and all(isinstance(w, str) for w in words)):
            raise ValueError("command")
        if not str(rule["require"]).startswith("-"):
            raise ValueError("require")
        for key in ("exempt", "value_flags"):
            if not isinstance(rule.get(key, []), list):
                raise ValueError(key)
    return rules


def missing_flag(argv, rule):
    """Return the flag this command should carry and does not."""
    words = rule["command"]
    if not argv or argv[0].rsplit("/", 1)[-1] != words[0]:
        return None
    rest = argv[1:]
    for word in words[1:]:
        rest = skip_flags(rest, set(rule.get("value_flags", [])))
        if rest[:1] != [word]:
            return None
        rest = rest[1:]
    args = argv[1:]
    if any(a in (flag, flag + "=true") for flag in rule.get("exempt", []) for a in args) or "--help" in args:
        return None
    flag = rule["require"]
    for i, arg in enumerate(args):
        if arg.startswith(flag + "=") and arg[len(flag) + 1:] not in ("", "0"):
            return None
        if arg == flag and i + 1 < len(args) and not args[i + 1].startswith("-") and args[i + 1] != "0":
            return None
    return flag


def judge(command, rules):
    try:
        found = list(commands(command))
    except ValueError:
        if any(re.search(r"\b%s\b" % re.escape(r["command"][0]), command) for r in rules):
            return "could not parse a command that may need a limit"
        return None
    for seg in found:
        if seg.get("blind") or seg.get("opaque_shell") and seg["piped"]:
            # only when the text names the program, so other scripts are left alone
            for rule in rules:
                if re.search(r"\b%s\b" % re.escape(rule["command"][0]), command):
                    return "a script that cannot be read may run '%s'" % " ".join(rule["command"])
        for rule in rules:
            flag = missing_flag(seg["argv"], rule)
            if flag:
                return "'%s' needs %s" % (" ".join(rule["command"]), flag)
    return None


def main():
    data = json.load(sys.stdin)
    command = (data.get("tool_input") or {}).get("command")
    if not isinstance(command, str):
        return
    why = judge(command, load_rules())
    if why:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": "cost cap guard: %s. Size it first with a dry run if unsure." % why}}))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # fail closed
        sys.stderr.write("cost cap guard failed (%s), so the call is blocked\n" % type(error).__name__)
        sys.exit(2)
