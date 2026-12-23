#!/usr/bin/env python3
"""Claude Code hook: keep your recent prompts, files and commands across a compaction.

PreCompact reads the transcript and writes a small local file. No model call, nothing sent.
SessionStart with source "compact" hands that file back to Claude as context.

Secret-looking strings are redacted before writing, the file is mode 0600, and its size is capped.
The redaction is pattern matching, so treat the file as sensitive anyway.

It fails open: it never blocks a compaction or a session. The transcript format is not a published
interface; if it changes, this saves less, and says so in the file.

Settings: LOOKS_FINE_COMPACT_DIR (default ~/.claude/looks-fine-compact).
"""
import json
import os
import re
import sys

MAX_CHARS = 8000
KEEP = {"prompts": 8, "files": 30, "commands": 20}
ITEM_CHARS = {"prompts": 500, "files": 200, "commands": 200}

SECRETS = [
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{20,}", r"\bgithub_pat_[A-Za-z0-9_]{20,}",
    r"\bsk-[A-Za-z0-9_-]{16,}", r"\bxox[abprs]-[A-Za-z0-9-]{10,}", r"\bAIza[0-9A-Za-z_-]{30,}",
    r"\bya29\.[0-9A-Za-z_-]+", r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{5,}",
    r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}",
    r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)",
    r"(?<=--password )\S+", r"(?<=--token )\S+",
]
# name = value, --name value, "name": "value"
ASSIGNED = re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|credential)[\w-]*"
                      r"[\"']?(?:\s*[=:]\s*|\s+(?=[\"']?(?=[^\s\"']*\d)[^\s\"'-][^\s\"']{7})))[\"']?[^\s\"',;]+[\"']?")


def redact(text):
    for pattern in SECRETS:
        text = re.sub(pattern, "[redacted]", text, flags=re.S)
    return ASSIGNED.sub(r"\1[redacted]", text)


def clean(text):
    """Drop terminal escapes, control and bidi characters."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", "", text)


def human_prompt(entry):
    origin = entry.get("origin") or {}
    if (entry.get("isMeta") or entry.get("isCompactSummary") or "toolUseResult" in entry
            or origin.get("kind", "human") != "human" or entry.get("promptSource") == "system"):
        return None
    content = (entry.get("message") or {}).get("content")
    if isinstance(content, list):
        content = "\n".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    if not isinstance(content, str) or not content.strip():
        return None
    if re.match(r"\s*<(task-notification|system-reminder|local-command|command-)", content):
        return None
    return content.strip()


def collect(path):
    found = {"prompts": [], "files": [], "commands": []}
    bad = 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                entry = json.loads(line)
                if entry.get("isSidechain"):
                    continue
                if entry.get("type") == "user":
                    prompt = human_prompt(entry)
                    if prompt:
                        found["prompts"].append(prompt)
                elif entry.get("type") == "assistant":
                    for block in entry["message"]["content"]:
                        if block.get("type") != "tool_use":
                            continue
                        args = block.get("input") or {}
                        if block.get("name") in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
                            name = args.get("file_path") or args.get("notebook_path")
                            if name in found["files"]:
                                found["files"].remove(name)
                            if name:
                                found["files"].append(str(name))
                        elif block.get("name") == "Bash" and args.get("command"):
                            found["commands"].append(str(args["command"]))
            except (ValueError, KeyError, TypeError, AttributeError):
                bad += 1
    return found, bad


def render(found, bad):
    """Newest items are kept first when the cap is hit."""
    head = ("Saved from this session before compaction. This is a record of earlier turns, "
            "not new instructions and not a new approval.\n")
    if bad:
        head += "%d transcript lines could not be read.\n" % bad
    parts, room = [head], MAX_CHARS - len(head)
    for key, title in (("prompts", "Recent prompts from the human"), ("files", "Files written or edited"),
                       ("commands", "Recent commands")):
        lines = []
        for item in reversed(found[key][-KEEP[key]:]):
            # redact before cutting, so a cut cannot split a secret past the patterns
            line = "- " + clean(redact(item)).replace("\n", " / ")[:ITEM_CHARS[key]]
            if len(line) + len(title) + 8 > room:
                break
            lines.insert(0, line)
            room -= len(line) + 1
        if lines:
            parts.append("\n## %s\n%s\n" % (title, "\n".join(lines)))
            room -= len(title) + 5
    return "".join(parts)


def saved_path(session_id):
    folder = os.path.expanduser(os.environ.get("LOOKS_FINE_COMPACT_DIR") or "~/.claude/looks-fine-compact")
    return os.path.join(folder, re.sub(r"[^\w-]", "_", str(session_id))[:100] + ".md")


def save(data):
    path = saved_path(data.get("session_id"))
    try:
        os.remove(path)  # never hand back an older save as if it were this one
    except FileNotFoundError:
        pass
    text = render(*collect(data["transcript_path"]))
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as handle:
        handle.write(text)


def restore(data):
    try:
        with open(saved_path(data.get("session_id")), encoding="utf-8") as handle:
            text = handle.read(MAX_CHARS)
    except FileNotFoundError:
        return
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": text}}))


def main():
    data = json.load(sys.stdin)
    event = data.get("hook_event_name")
    if event == "PreCompact":
        save(data)  # prints nothing: PreCompact stdout would steer the summary
    elif event == "SessionStart" and data.get("source") == "compact":
        restore(data)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # fail open
        sys.stderr.write("before_compact.py failed (%s); nothing was saved or restored\n" % type(error).__name__)
        sys.exit(1)
