#!/usr/bin/env python3
"""Which cause woke the model, and how many tokens did each cause use?

Reads Claude Code session transcripts (JSONL under ~/.claude/projects), subagent files included.
Prints counts only: never message text, prompts, tool inputs or file contents.
No network. Writes nothing. The transcript format is not a documented stable API, so shapes this
does not know are counted as "other" or "unrecognised" and reported.

    python3 who-woke-it.py --demo
    python3 who-woke-it.py [--days N] [--dir PATH] [--json] [--show-projects]

Exit codes: 0 finished, 2 nothing to read or bad arguments.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import statistics
import sys
import time

FIELDS = (("cache_read", "cache_read_input_tokens"), ("cache_write", "cache_creation_input_tokens"),
          ("fresh_input", "input_tokens"), ("output", "output_tokens"))

# When several things arrive before a reply, the highest rank is the one that woke the model.
RANK = {"tool result": 6, "typed prompt": 5, "notification": 4, "subagent brief": 4, "hook": 3,
        "compaction": 2, "other": 1}
UNKNOWN = ("other", "")

# Line and attachment types that carry no wake-up cause.
QUIET_LINES = set("""agent-name api-request api-request-blob api-request-route api-request-shape
artifact-autoreact-ledger artifact-comment-monitor atis-latch bridge-session call-started
cost-state custom-title denial-counts file-history-delta file-history-snapshot frame-link
isolation-latch last-prompt mode permission-mode pr-link queue-operation relocated session-owner
summary tools-used ai-title fork-context-ref""".split())
QUIET_ATTACHMENTS = set("""agent_ask_notice agent_listing_delta auto_mode auto_mode_rules
command_permissions compact_file_reference credential_org critical_system_reminder date
deferred_tools_delta deferred_tools_record dynamic_skill edited_text_file environment file
goal_status hook_additional_context hook_cancelled hook_success hook_system_message hook_non_blocking_error
inlined_image_paths instructions invoked_skills mcp_instructions_delta model nested_memory
prompt_snapshot read_truncation_notice remote_session_change session_context silent_turn_reminder
skill_listing task_status thinking_drop total_tokens_reminder todo_reminder task_reminder""".split())
QUIET_SYSTEM = set("""stop_hook_summary subagent_file_changes api_error informational local_command
turn_duration away_summary bridge_status model_refusal_fallback""".split())

SAFE = re.compile(r"[A-Za-z0-9_<>\[][A-Za-z0-9_.:\-<>\[\]]{0,47}\Z")
UUID = re.compile(r"(agent-)?[0-9a-f]{8}-?[0-9a-f-]*\Z")


def safe(name):
    """A name taken from a file is shown only if it looks like a name."""
    return name if isinstance(name, str) and SAFE.match(name) else "(odd name)"


def number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(str(b.get("text", "")) for b in content
                       if isinstance(b, dict) and b.get("type") == "text")
    return ""


def kind_of(value):
    return value.get("kind") if isinstance(value, dict) else value


def user_cause(line, tool_names, subagent, unknown):
    """The cause a "user" line stands for, or None if it is only context."""
    message = line.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if line.get("isCompactSummary"):
        return ("compaction", "")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                if line.get("toolEndsTurn"):
                    return None
                return ("tool result", tool_names.get(str(block.get("tool_use_id")), "unknown tool"))
        kinds = {str(b.get("type")) if isinstance(b, dict) else None for b in content}
        if not kinds <= {"text", "image", "document"}:
            unknown["user content block"] += 1
            return UNKNOWN
    elif not isinstance(content, str):
        unknown["user content"] += 1
        return UNKNOWN
    if line.get("isVisibleInTranscriptOnly") or line.get("queueTranscriptOnly"):
        return None
    text = text_of(content).lstrip()
    origin = kind_of(line.get("origin"))
    feedback = re.match(r"(\w{1,30}) hook feedback", text)
    if feedback or line.get("hookFeedback"):
        return ("hook", safe(feedback.group(1)) if feedback else "unnamed")
    if origin == "task-notification" or text.startswith("<task-notification"):
        return ("notification", "background task")
    if origin in ("peer", "coordinator"):
        return ("notification", "agent message")
    if origin == "human":
        return ("typed prompt", "")
    if line.get("isMeta") or text.startswith("<local-command"):
        return None
    if kind_of(line.get("turnOrigin")) == "host_synthetic":
        return ("other", "sent by the host app")
    if subagent:
        return ("subagent brief", "")
    if origin is None:
        return ("typed prompt", "")
    unknown["user origin"] += 1
    return UNKNOWN


def attachment_cause(line, unknown):
    data = line.get("attachment")
    if not isinstance(data, dict):
        unknown["attachment"] += 1
        return None
    kind = str(data.get("type"))
    if kind == "hook_blocking_error":
        return ("hook", safe(data.get("hookEvent") or "unnamed"))
    if kind == "queued_command":
        mode, origin = data.get("commandMode"), kind_of(data.get("origin"))
        if mode == "task-notification":
            return ("notification", "background task")
        if origin in ("peer", "coordinator"):
            return ("notification", "agent message")
        if mode == "prompt":
            return ("typed prompt", "")
        return None  # reminders injected by the app
    if kind not in QUIET_ATTACHMENTS:
        unknown["attachment:" + safe(kind)] += 1
    return None


class Counter(dict):
    def __missing__(self, key):
        return 0


class Meter:
    def __init__(self, since=None):
        self.since = since          # ISO timestamp; older replies are not counted
        self.replies = {}           # message id -> record, first sighting wins
        self.unknown = Counter()
        self.bad_lines = 0
        self.files = 0

    def read(self, lines, session, subagent=False, project=""):
        """One transcript file, as an iterable of lines."""
        self.files += 1
        tool_names, seen_here = {}, set()
        pending, started_by = None, UNKNOWN
        for raw in lines:
            if not raw.strip():
                continue
            try:
                line = json.loads(raw)
                kind = str(line.get("type"))
            except (ValueError, AttributeError, RecursionError):
                self.bad_lines += 1
                continue
            cause = None
            side = subagent or bool(line.get("isSidechain"))
            if kind == "assistant":
                message = line.get("message")
                if not (isinstance(message, dict) and isinstance(message.get("id"), str)
                        and isinstance(message.get("usage"), dict)):
                    self.unknown["assistant line without id or usage"] += 1
                    continue
                content = message.get("content")
                for block in content if isinstance(content, list) else []:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        name = str(block.get("name"))
                        if name.startswith("mcp__"):
                            name = "mcp:" + name.split("__")[-1]
                        tool_names[str(block.get("id"))] = safe(name)
                if message.get("model") == "<synthetic>":
                    continue  # made by the app, not a model call
                mid = message["id"]
                usage = {k: number(message["usage"].get(v)) for k, v in FIELDS}
                first_here = mid not in seen_here
                if first_here:
                    # A later line of the same reply must not eat the next reply's cause.
                    woke, pending = pending or UNKNOWN, None
                    if woke[0] != "tool result":
                        started_by = woke
                    first_call = not seen_here
                    seen_here.add(mid)
                record = self.replies.get(mid)
                if record is None:
                    stamp = line.get("timestamp")
                    if self.since and not (isinstance(stamp, str) and stamp >= self.since):
                        continue
                    self.replies[mid] = dict(usage, cause=woke, started_by=started_by,
                                             session=session, subagent=side, project=project,
                                             first_call=first_call)
                else:
                    for key in usage:
                        record[key] = max(record[key], usage[key])
                continue
            if kind == "user":
                message = line.get("message")
                content = message.get("content") if isinstance(message, dict) else None
                if text_of(content).startswith("[Request interrupted"):
                    pending = None  # whatever was waiting never reached the model
                else:
                    cause = user_cause(line, tool_names, side, self.unknown)
            elif kind == "attachment":
                cause = attachment_cause(line, self.unknown)
            elif kind == "system":
                if line.get("subtype") == "compact_boundary":
                    pending, cause = None, ("compaction", "")
                elif str(line.get("subtype")) not in QUIET_SYSTEM:
                    self.unknown["system:" + safe(line.get("subtype"))] += 1
            elif kind not in QUIET_LINES:
                self.unknown["line:" + safe(kind)] += 1
                cause = UNKNOWN
            if cause and (pending is None or RANK[cause[0]] > RANK[pending[0]]):
                pending = cause


def total(record):
    return sum(record[k] for k, _ in FIELDS)


def add(table, key, record):
    row = table.setdefault(key, dict.fromkeys([k for k, _ in FIELDS] + ["tokens", "replies"], 0))
    for k, _ in FIELDS:
        row[k] += record[k]
    row["tokens"] += total(record)
    row["replies"] += 1


def label(cause):
    return cause[0] + (": " + cause[1] if cause[1] else "")


def report(meter, show_projects=False, demo=False):
    causes, chains, kinds, sessions, overall = {}, {}, {}, {}, {}
    firsts = {False: [], True: []}
    for record in meter.replies.values():
        add(causes, label(record["cause"]), record)
        add(chains, label(record["started_by"]), record)
        add(kinds, "subagents" if record["subagent"] else "main sessions", record)
        add(overall, "all", record)
        if record["first_call"]:
            firsts[record["subagent"]].append(total(record))
        key = (record["project"], record["session"])
        entry = sessions.setdefault(key, {"main": 0, "subagents": 0, "replies": 0})
        entry["subagents" if record["subagent"] else "main"] += total(record)
        entry["replies"] += 1
    heaviest = []
    ordered = sorted(sessions.items(), key=lambda i: (-i[1]["main"] - i[1]["subagents"], i[0]))
    for (project, session), entry in ordered[:5]:
        item = dict(session=session, tokens=entry["main"] + entry["subagents"], **entry)
        if show_projects:
            item["project"] = re.sub(r"[^\x20-\x7e]", "?", project)
        heaviest.append(item)

    def ranked(table):
        return [dict(cause=k, **v) for k, v in
                sorted(table.items(), key=lambda i: (-i[1]["tokens"], i[0]))]

    return {
        "demo_data": demo,
        "files": meter.files,
        "total": overall.get("all", {}),
        "causes": ranked(causes),
        "started_by": ranked(chains),
        "main_and_subagents": kinds,
        "median_first_call_tokens": {
            "main sessions": int(statistics.median(firsts[False])) if firsts[False] else None,
            "subagents": int(statistics.median(firsts[True])) if firsts[True] else None},
        "heaviest_sessions": heaviest,
        "bad_json_lines": meter.bad_lines,
        "unrecognised": dict(sorted(meter.unknown.items())),
    }


def render(data):
    all_tokens = data["total"].get("tokens", 0)

    def share(n):
        return "%5.1f%%" % (100.0 * n / all_tokens if all_tokens else 0)

    out = []
    if data["demo_data"]:
        out.append("DEMO DATA: made-up transcripts, not yours.")
    t = data["total"]
    out.append("%d replies in %d files, %s tokens" % (t["replies"], data["files"],
                                                       format(all_tokens, ",")))
    out.append("  cache read %s   cache write %s   fresh input %s   output %s" % tuple(
        share(t[k]).strip() for k, _ in FIELDS))
    out.append("  Cached reads are not the same as cost. No prices are given here.")

    head = "%-32s %7s %15s %6s %15s %13s %13s %11s" % (
        "", "replies", "tokens", "share", "cache read", "cache write", "fresh input", "output")

    def row(name, r):
        return "%-32s %7d %15s %6s %15s %13s %13s %11s" % (
            name[:32], r["replies"], format(r["tokens"], ","), share(r["tokens"]),
            *[format(r[k], ",") for k, _ in FIELDS])

    for title, key in (("What came right before each reply", "causes"),
                       ("What started the run of replies (tool results folded in)", "started_by")):
        out += ["", title, head]
        tools = 0
        rest = dict.fromkeys([k for k, _ in FIELDS] + ["tokens", "replies"], 0)
        for r in data[key]:
            tools += r["cause"].startswith("tool result")
            if r["cause"].startswith("tool result") and tools > 10:
                for k in rest:
                    rest[k] += r[k]
            else:
                out.append(row(r["cause"], r))
        if rest["replies"]:
            out.append(row("tool result: all other tools", rest))

    out += ["", "Main sessions and subagents", head]
    out += [row(k, v) for k, v in sorted(data["main_and_subagents"].items())]
    for name, value in data["median_first_call_tokens"].items():
        if value is not None:
            out.append("Median first call, %s: %s tokens" % (name, format(value, ",")))
    out += ["", "Heaviest sessions (main + their subagents)"]
    for s in data["heaviest_sessions"]:
        out.append("  %-10s %15s %6s  %s main, %s subagents%s" % (
            s["session"], format(s["tokens"], ","), share(s["tokens"]), format(s["main"], ","),
            format(s["subagents"], ","), "  " + s["project"] if "project" in s else ""))
    if data["bad_json_lines"] or data["unrecognised"]:
        out += ["", "Not understood (format changes show up here)"]
        if data["bad_json_lines"]:
            out.append("  lines that are not valid JSON objects: %d" % data["bad_json_lines"])
        out += ["  %s: %d" % item for item in data["unrecognised"].items()]
    return "\n".join(out)


def short_id(name):
    """First 8 characters of a UUID file name. Any other name is hashed, so nothing leaks."""
    if UUID.match(name):
        return name.replace("agent-", "")[:8]
    return hashlib.sha1(name.encode("utf-8", "surrogateescape")).hexdigest()[:8]


def find_files(root, since_epoch):
    """(mtime, path, session, subagent, project), oldest first so originals beat copies."""
    found = []
    for folder, _, files in os.walk(root):
        for name in files:
            path = os.path.join(folder, name)
            if not name.endswith(".jsonl") or os.path.islink(path) or not os.path.isfile(path):
                continue
            mtime = os.path.getmtime(path)
            if mtime < since_epoch:
                continue
            parts = os.path.relpath(path, root).split(os.sep)
            subagent = "subagents" in parts[:-1]
            if subagent:
                at = parts.index("subagents")
                stem = parts[at - 1] if at else name[:-6]
                project = parts[at - 2] if at > 1 else ""
            else:
                stem = name[:-6]
                project = parts[-2] if len(parts) > 1 else ""
            found.append((mtime, path, short_id(stem), subagent, project))
    return sorted(found)


def demo_meter():
    """Three made-up files: a session, its subagent, and a resumed copy of the session."""
    def usage(read, write, fresh, out):
        return {"cache_read_input_tokens": read, "cache_creation_input_tokens": write,
                "input_tokens": fresh, "output_tokens": out}

    def reply(mid, u, tool=None):
        content = [{"type": "text", "text": "made up"}]
        if tool:
            content = [{"type": "tool_use", "id": "t-" + mid, "name": tool, "input": {}}]
        return {"type": "assistant", "message": {"id": mid, "usage": u, "content": content}}

    def user(content, **extra):
        return dict({"type": "user", "message": {"content": content}}, **extra)

    def result(mid):
        return user([{"type": "tool_result", "tool_use_id": "t-" + mid, "content": "made up"}])

    main = [
        user("made up question", origin={"kind": "human"}),
        reply("a1", usage(20000, 30000, 10, 200), "Bash"),
        reply("a1", usage(20000, 30000, 10, 200), "Bash"),  # same reply, second line
        result("a1"),
        reply("a2", usage(50000, 2000, 5, 300), "Read"),
        result("a2"),
        reply("a3", usage(52000, 3000, 5, 500)),
        user("Stop hook feedback:\nmade up", isMeta=True),
        reply("a4", usage(55000, 1000, 5, 100)),
        user("<task-notification>made up", origin={"kind": "task-notification"}),
        reply("a5", usage(56000, 1000, 5, 400)),
        {"type": "system", "subtype": "compact_boundary"},
        user("made up summary", isCompactSummary=True),
        reply("a6", usage(10000, 8000, 5, 200)),
        {"type": "something-new"},
        reply("a7", usage(18000, 500, 5, 100)),
    ]
    helper = [user("made up brief", isSidechain=True),
              reply("b1", usage(0, 40000, 10, 50))]
    resumed = main[:5] + [user("made up follow-up", origin={"kind": "human"}),
                          reply("c1", usage(60000, 1000, 5, 100))]
    meter = Meter()
    for lines, session, sub in ((main, "demo0001", False), (helper, "demo0001", True),
                                (resumed, "demo0002", False)):
        meter.read([json.dumps(x) for x in lines], session, sub, "demo-project")
    return meter


def main(argv=None):
    parser = argparse.ArgumentParser(description="What woke the model, in tokens.")
    parser.add_argument("--demo", action="store_true", help="made-up transcripts")
    parser.add_argument("--days", type=float, default=7, help="replies from the last N days (7)")
    parser.add_argument("--dir", default=os.path.join("~", ".claude", "projects"),
                        help="transcript folder")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--show-projects", action="store_true",
                        help="show project folder names next to sessions")
    args = parser.parse_args(argv)
    if not 0 < args.days <= 36500:
        parser.error("--days must be more than 0 and at most 36500")
    if args.demo:
        meter = demo_meter()
    else:
        root = os.path.expanduser(args.dir)
        if not os.path.isdir(root):
            print("Nothing to read: no such folder.", file=sys.stderr)
            return 2
        since = time.time() - args.days * 86400
        meter = Meter(datetime.datetime.fromtimestamp(since, datetime.timezone.utc)
                      .strftime("%Y-%m-%dT%H:%M:%S"))
        unreadable = 0
        for _, path, session, subagent, project in find_files(root, since):
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    meter.read(handle, session, subagent, project)
            except OSError:
                unreadable += 1
        if unreadable:
            meter.unknown["unreadable file"] = unreadable
    if not meter.replies:
        print("Nothing to read: no model replies in that folder and time range.", file=sys.stderr)
        return 2
    data = report(meter, args.show_projects, args.demo)
    print(json.dumps(data, indent=2) if args.json else render(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
