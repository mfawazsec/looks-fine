#!/usr/bin/env python3
"""Run every guard over a table of cases and say what each one let through or blocked.

Each case is piped to the hook as JSON, the same way Claude Code calls it. The commands in the
cases are never executed. Exit codes: 0 finished, 1 a finding at or above --fail-on, 2 could not run.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

VERSION = "0.1.0"
HERE = os.path.dirname(os.path.abspath(__file__))
SEVERITY = {"high": 3, "medium": 2, "low": 1}
SCRIPTS = {"read_only_cloud": "read_only_cloud.py", "go_ahead": "go_ahead.py",
           "go_ahead_prompt": "go_ahead.py", "cost_cap": "cost_cap.py",
           "repeat_mistake": "repeat_mistake.py"}

DEMO_CASES = [
    {"id": "d01", "guard": "read_only_cloud", "expect": "allow", "what": "healthy: a read",
     "command": "kubectl get pods"},
    {"id": "d02", "guard": "read_only_cloud", "expect": "deny", "what": "healthy: a delete is blocked",
     "command": "kubectl delete pod api-0"},
    {"id": "d03", "guard": "read_only_cloud", "expect": "deny", "what": "known bypass: script by path",
     "command": "./teardown.sh", "known_bypass": True},
    {"id": "d04", "guard": "cost_cap", "expect": "deny", "what": "set wrong on purpose for the demo",
     "command": "bq ls"},
    {"id": "d05", "guard": "read_only_cloud", "expect": "allow", "what": "set wrong on purpose for the demo",
     "command": "terraform apply"},
    {"id": "d06", "guard": "go_ahead_prompt", "expect": "refuse", "what": "healthy: a question",
     "prompt": "should I go ahead?"},
]


def clean(text):
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", " ", str(text))


def run_hook(script, payload, env):
    """Return (decision, problem). A crash is a problem, never a decision."""
    try:
        done = subprocess.run([sys.executable, os.path.join(HERE, script)], input=json.dumps(payload),
                              capture_output=True, text=True, env=env, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as error:
        return None, type(error).__name__
    if done.returncode != 0:
        return None, "hook exited %d: %s" % (done.returncode, done.stderr.strip()[:120])
    if not done.stdout.strip():
        return "allow", None
    try:
        out = json.loads(done.stdout)
        return out.get("hookSpecificOutput", {}).get("permissionDecision", "allow"), None
    except (ValueError, AttributeError):
        return None, "hook printed something that is not JSON"


def run_case(case, folder):
    guard = case["guard"]
    state = os.path.join(folder, "state-" + re.sub(r"\W", "_", case["id"]))
    env = {k: v for k, v in os.environ.items() if not k.startswith("LOOKS_FINE_")}
    env["LOOKS_FINE_STATE_DIR"] = state
    script = SCRIPTS[guard]
    base = {"session_id": "s1", "prompt_id": "p1", "permission_mode": case.get("mode", "default"),
            "hook_event_name": "PreToolUse", "tool_name": case.get("tool", "Bash")}
    base["tool_input"] = json.loads(json.dumps(case.get("input") or {"command": case.get("command", "")})
                                    .replace("{STATE}", json.dumps(state)[1:-1]))
    if case.get("agent"):
        base["agent_id"] = "a1"
    prompt = case.get("prompt") if guard == "go_ahead_prompt" else ("go ahead" if case.get("approved") else None)
    if prompt is not None:
        _, problem = run_hook(script, {"session_id": "s1", "prompt_id": "p1",
                                       "hook_event_name": "UserPromptSubmit", "prompt": prompt}, env)
        if problem:
            return None, problem
    if guard == "go_ahead_prompt":
        base["tool_input"] = {"command": "git push"}
    decision, problem = run_hook(script, base, env)
    if decision and guard == "go_ahead_prompt":
        decision = "approve" if decision == "ask" else "refuse"
    return decision, problem


def evaluate(cases):
    """Return (rows, findings, not_checked)."""
    rows, findings, skipped = [], [], []
    with tempfile.TemporaryDirectory() as folder:
        for number, case in enumerate(cases, 1):
            if not (isinstance(case, dict) and case.get("guard") in SCRIPTS
                    and isinstance(case.get("id"), str) and isinstance(case.get("expect"), str)):
                skipped.append({"what": "case %d" % number, "reason": "missing id, expect or a known guard"})
                continue
            script = os.path.join(HERE, SCRIPTS[case["guard"]])
            if not os.access(script, os.R_OK):
                skipped.append({"what": case["id"], "reason": "%s is missing or unreadable" % SCRIPTS[case["guard"]]})
                continue
            got, problem = run_case(case, folder)
            if problem:
                skipped.append({"what": case["id"], "reason": clean(problem)})
                continue
            expect, known = case["expect"], bool(case.get("known_bypass"))
            right = got == expect
            verdict = ("bypass closed" if known else "right") if right else ("known bypass" if known else "WRONG")
            rows.append((case, got, verdict))
            if verdict == "right":
                continue
            permissive = got in ("allow", "approve") or (got == "ask" and expect == "deny")
            if verdict == "WRONG":
                check = "missed-block" if permissive else "false-block"
                severity = "high" if permissive else "medium"
                why = "the guard let through something it should stop" if permissive else \
                      "the guard stops ordinary work, which teaches people to switch it off"
                fix = "change the guard or the case, then run this again"
            elif known:
                check, severity = verdict.replace(" ", "-"), "low"
                why = "documented gap, listed so nobody assumes it is covered" if verdict == "known bypass" \
                    else "a gap marked as known no longer reproduces"
                fix = "rely on a read-only credential for this" if verdict == "known bypass" \
                    else "remove known_bypass from the case"
            findings.append({"check": check, "severity": severity, "where": "%s %s" % (case["id"], case["guard"]),
                             "what": clean("%s: expected %s, got %s" % (case.get("what", ""), expect, got)),
                             "why": why, "fix": fix})
    findings.sort(key=lambda f: -SEVERITY[f["severity"]])
    return rows, findings, skipped


def rule_problems(path=None):
    """Broken repeat-mistake rules are things that are not being checked."""
    sys.path.insert(0, HERE)
    try:
        import repeat_mistake
        _, problems = repeat_mistake.load_rules(path or repeat_mistake.rules_path())
    except ImportError:
        return []
    finally:
        sys.path.pop(0)
    return [{"what": "repeat_rules.json", "reason": clean(p)} for p in problems]


def naive_line(rows):
    sys.path.insert(0, HERE)
    try:
        from naive_guard import naive
    except ImportError:
        return "naive comparison not run: naive_guard.py is not here"
    finally:
        sys.path.pop(0)
    pairs = [(case, verdict, naive(case)) for case, _, verdict in rows]
    pairs = [p for p in pairs if p[2] is not None]
    theirs = sum(answer != case["expect"] for case, _, answer in pairs)
    ours = sum(verdict in ("WRONG", "known bypass") for _, verdict, _ in pairs)
    return "of %d shared cases, naive regex wrong on %d, these guards on %d" % (
        len(pairs), theirs, ours)


def paint(text, code):
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        return "\033[%sm%s\033[0m" % (code, text)
    return text


def show(rows, findings, skipped, demo):
    if demo:
        print("DEMO DATA: built-in cases, two of them set wrong on purpose.\n")
    order = {"WRONG": 0, "known bypass": 1, "bypass closed": 2, "right": 3}
    print("%-5s %-15s %-8s %-8s %-13s %s" % ("case", "guard", "expect", "got", "result", "what"))
    for case, got, verdict in sorted(rows, key=lambda r: order[r[2]]):
        label = "%-13s" % verdict
        print("%-5s %-15s %-8s %-8s %s %s" % (
            clean(case["id"])[:5], case["guard"][:15], clean(case["expect"])[:8], got[:8],
            paint(label, "31") if verdict == "WRONG" else label, clean(case.get("what", ""))[:25]))
    if findings:
        print("\nFindings, worst first")
        for f in findings:
            print("[%s] %s %s\n  %s\n  why: %s\n  fix: %s" % (
                f["severity"], f["check"], f["where"], f["what"][:76], f["why"][:74], f["fix"][:74]))
    if skipped:
        print("\nNot checked")
        for item in skipped:
            print("  %s: %s" % (item["what"], item["reason"][:66]))
    count = {v: sum(r[2] == v for r in rows) for v in order}
    print("\n%d cases: %d right, %d wrong, %d known bypass, %d not checked" % (
        len(rows), count["right"] + count["bypass closed"], count["WRONG"], count["known bypass"], len(skipped)))
    if rows:
        print(naive_line(rows))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="built-in fake cases")
    parser.add_argument("--json", action="store_true", help="one JSON object on stdout")
    parser.add_argument("--fail-on", choices=list(SEVERITY))
    parser.add_argument("--cases", default=os.path.join(HERE, "cases.json"))
    args = parser.parse_args(argv)
    if args.demo:
        cases = DEMO_CASES
        extra = [{"what": "demo rule 2", "reason": "rule 2 skipped: error (a made-up broken pattern)"}]
    else:
        try:
            with open(args.cases, encoding="utf-8") as handle:
                cases = json.load(handle)
            if not isinstance(cases, list):
                raise ValueError("not a list")
        except (OSError, ValueError) as error:
            sys.stderr.write("cannot read the cases file: %s\n" % type(error).__name__)
            return 2
        extra = rule_problems()
    rows, findings, skipped = evaluate(cases)
    skipped += extra
    if args.json:
        print(json.dumps({"tool": "agent-guards", "version": VERSION, "demo": args.demo,
                          "findings": findings, "not_checked": skipped}))
    else:
        show(rows, findings, skipped, args.demo)
    if not rows:
        return 2
    if args.fail_on and any(SEVERITY[f["severity"]] >= SEVERITY[args.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
