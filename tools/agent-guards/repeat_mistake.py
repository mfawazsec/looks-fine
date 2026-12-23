#!/usr/bin/env python3
"""Claude Code PreToolUse hook: stop a mistake that is written down and still keeps happening.

Rules live in repeat_rules.json beside this file (or LOOKS_FINE_REPEAT_RULES). Each rule is
{"id", "tool", "pattern", "message"}: "tool" and "pattern" are Python regexes. "tool" must match
the whole tool name. "pattern" is searched in the Bash command, or in the tool input as JSON.

It matches text, so a pattern inside a quoted string or a commit message also matches.
It fails open on purpose: this is a reminder, and a broken reminder must not stop all work.
A broken rule is reported to you and skipped. The other rules keep working.
"""
import json
import os
import re
import sys

DEFAULT_RULES = [
    {"id": "zsh-unsplit-list", "tool": "Bash|Monitor",
     "pattern": r"\bfor\s+\w+\s+in\s+\$\{?[A-Za-z_]\w*\}?\s*(;|\n|$)",
     "message": "zsh does not split an unquoted $VAR, so this loop may run once over the whole string. "
                "Use ${=VAR} or an array."},
    {"id": "stage-everything", "tool": "Bash",
     "pattern": r"\bgit\s+add\s+(-A\b|--all\b|\.(\s|$))",
     "message": "Stage files by name. Staging everything has picked up secrets and scratch files before."},
    {"id": "global-pip", "tool": "Bash",
     "pattern": r"(^|[;&|]\s*)(sudo\s+)?pip3?\s+install\b",
     "message": "No global installs. Use a virtual environment or 'uv run --with'."},
]


def rules_path():
    return os.environ.get("LOOKS_FINE_REPEAT_RULES") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "repeat_rules.json")


def load_rules(path):
    """Return (usable rules, problems)."""
    try:
        with open(path, encoding="utf-8") as handle:
            raw = json.load(handle)
    except FileNotFoundError:
        raw = DEFAULT_RULES
    except (OSError, ValueError) as error:
        return [], ["rules file not readable: %s" % type(error).__name__]
    if not isinstance(raw, list):
        return [], ["rules file must hold a JSON list"]
    rules, problems = [], []
    for number, rule in enumerate(raw, 1):
        try:
            fields = [rule[k] for k in ("tool", "pattern", "message")]
            if not all(isinstance(v, str) and v for v in fields):
                raise ValueError("empty field")
            rules.append((re.compile(fields[0]), re.compile(fields[1]), fields[2]))
        except (KeyError, TypeError, ValueError, re.error) as error:
            problems.append("rule %d skipped: %s" % (number, type(error).__name__))
    return rules, problems


def match(rules, tool, tool_input):
    command = tool_input.get("command")
    text = command if isinstance(command, str) else json.dumps(tool_input)
    return [message for tools, pattern, message in rules if tools.fullmatch(tool) and pattern.search(text)]


def main():
    data = json.load(sys.stdin)
    rules, problems = load_rules(rules_path())
    hits = match(rules, str(data.get("tool_name", "")), data.get("tool_input") or {})
    out = {}
    if hits:
        out["hookSpecificOutput"] = {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                     "permissionDecisionReason": "repeat-mistake rule: " + " ".join(hits)}
    if problems:
        out["systemMessage"] = "repeat_mistake.py: " + "; ".join(problems)
    if out:
        print(json.dumps(out))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # fail open: exit 1 is shown to you and does not block
        sys.stderr.write("repeat_mistake.py failed (%s); the call was not checked\n" % type(error).__name__)
        sys.exit(1)
