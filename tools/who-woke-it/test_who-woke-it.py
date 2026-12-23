#!/usr/bin/env python3
"""Tests for who-woke-it.py. All transcripts here are made up."""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "who-woke-it.py")
spec = importlib.util.spec_from_file_location("whowokeit", SCRIPT)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

MARK = "PLANTEDSECRET"
NOW = "2999-01-01T00:00:00.000Z"


def reply(mid, tokens=10, tool=None, **extra):
    content = [{"type": "text", "text": MARK}]
    if tool:
        content.append({"type": "tool_use", "id": "t-" + mid, "name": tool,
                        "input": {"command": MARK, "file_path": "/" + MARK}})
    usage = {"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": tokens,
             "cache_creation_input_tokens": 3}
    return dict({"type": "assistant", "timestamp": NOW,
                 "message": {"id": mid, "usage": usage, "content": content}}, **extra)


def user(content=MARK, **extra):
    return dict({"type": "user", "message": {"content": content}}, **extra)


def result(mid, **extra):
    return user([{"type": "tool_result", "tool_use_id": "t-" + mid, "content": MARK}], **extra)


def attachment(**data):
    return {"type": "attachment", "attachment": data}


def meter(*lines, **kw):
    m = w.Meter(kw.pop("since", None))
    m.read([x if isinstance(x, str) else json.dumps(x) for x in lines], "s1", **kw)
    return m


def causes(m):
    return [w.label(r["cause"]) for r in m.replies.values()]


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = w.main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def write(root, name, lines):
    path = os.path.join(root, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write("".join(x if isinstance(x, str) else json.dumps(x) + "\n" for x in lines))


class Dedupe(unittest.TestCase):
    def test_reply_on_several_lines_counts_once(self):
        m = meter(user(), reply("a", tool="Bash"), result("a"), reply("a"), reply("b"))
        self.assertEqual(len(m.replies), 2)
        self.assertEqual(sum(w.total(r) for r in m.replies.values()), 32)
        # the second line of "a" must not take the tool result that woke "b"
        self.assertEqual(causes(m), ["typed prompt", "tool result: Bash"])

    def test_largest_usage_of_the_lines_wins(self):
        m = meter(reply("a", 10), reply("a", 500), reply("a", 20))
        self.assertEqual(m.replies["a"]["cache_read"], 500)

    def test_same_id_in_two_files(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "p/one.jsonl", [user(), reply("a")])
            write(root, "p/two.jsonl", [user(), reply("a"), user(), reply("b")])
            os.utime(os.path.join(root, "p/one.jsonl"), (2e9, 2e9))
            os.utime(os.path.join(root, "p/two.jsonl"), (2.1e9, 2.1e9))
            data = json.loads(run("--dir", root, "--json")[1])
        self.assertEqual(data["total"]["replies"], 2)
        self.assertEqual(data["total"]["tokens"], 32)
        # the copy adds no second "first call"
        self.assertEqual(data["median_first_call_tokens"]["main sessions"], 16)


class Causes(unittest.TestCase):
    def check(self, expected, *between, **kw):
        m = meter(reply("a", tool="Read"), *between, reply("b"), **kw)
        self.assertEqual(causes(m)[1], expected)

    def test_typed_prompt(self):
        self.check("typed prompt", user(origin={"kind": "human"}))
        self.check("typed prompt", user([{"type": "text", "text": MARK}]))
        self.check("typed prompt", attachment(type="queued_command", commandMode="prompt",
                                              origin={"kind": "human"}, prompt=MARK))

    def test_tool_result_beats_what_rides_along(self):
        self.check("tool result: Read", result("a"),
                   attachment(type="hook_success", hookEvent="PostToolUse", content=MARK),
                   attachment(type="queued_command", commandMode="prompt", prompt=MARK))
        self.check("tool result: unknown tool", result("zz"))

    def test_mcp_tool_name_drops_server(self):
        m = meter(reply("a", tool="mcp__server__find"), result("a"), reply("b"))
        self.assertEqual(causes(m)[1], "tool result: mcp:find")

    def test_hook(self):
        self.check("hook: Stop", user("Stop hook feedback:\n" + MARK, isMeta=True))
        self.check("hook: Stop", attachment(type="hook_blocking_error", hookEvent="Stop",
                                            blockingError={"blockingError": MARK}))

    def test_context_only_hook_output_does_not_wake(self):
        self.check("typed prompt", user(),
                   attachment(type="hook_additional_context", hookEvent="UserPromptSubmit"))

    def test_notifications(self):
        self.check("notification: background task",
                   user("<task-notification>" + MARK, origin={"kind": "task-notification"}))
        self.check("notification: background task",
                   attachment(type="queued_command", commandMode="task-notification"))
        self.check("notification: agent message",
                   user(isMeta=True, origin={"kind": "peer"}))
        self.check("notification: agent message",
                   user(isMeta=True, origin={"kind": "coordinator"}))

    def test_compaction(self):
        self.check("compaction", result("a"), {"type": "system", "subtype": "compact_boundary"},
                   user(isCompactSummary=True))
        self.check("typed prompt", user(isCompactSummary=True), user())

    def test_subagent_brief(self):
        m = meter(user(), reply("a"), subagent=True)
        self.assertEqual(causes(m), ["subagent brief"])

    def test_other_and_interrupt(self):
        self.check("other")
        self.check("typed prompt", result("a"),
                   user([{"type": "text", "text": "[Request interrupted by user]"}]), user())
        self.check("other: sent by the host app",
                   user(promptSource="sdk", turnOrigin="host_synthetic"))

    def test_chain_is_credited_to_what_started_it(self):
        m = meter(user("Stop hook feedback: x", isMeta=True), reply("a", tool="Bash"),
                  result("a"), reply("b"))
        self.assertEqual([w.label(r["started_by"]) for r in m.replies.values()],
                         ["hook: Stop", "hook: Stop"])


class Unknown(unittest.TestCase):
    def test_unknown_shapes_are_counted_not_crashed_on(self):
        m = meter({"type": "brand-new"}, {"type": ["x"]}, {"type": "system", "subtype": {}},
                  attachment(type="shiny"), attachment(type=[1]), {"type": "attachment"},
                  user(42), user([{"type": "hologram"}]), user([{"type": {}}]),
                  user(origin={"kind": "martian"}), {"type": "assistant", "message": "x"},
                  reply("a"))
        self.assertEqual(causes(m), ["other"])
        self.assertEqual(m.unknown["line:brand-new"], 1)
        self.assertEqual(m.unknown["attachment:shiny"], 1)
        self.assertEqual(m.unknown["user content"], 1)
        self.assertEqual(m.unknown["user origin"], 1)

    def test_bad_json_lines(self):
        m = meter("{not json", "[1,2]", "7", '{"type":', reply("a"))
        self.assertEqual((m.bad_lines, len(m.replies)), (4, 1))

    def test_odd_numbers_count_as_zero(self):
        line = reply("a")
        line["message"]["usage"] = {"input_tokens": "9", "output_tokens": -4}
        self.assertEqual(w.total(meter(line).replies["a"]), 0)


class CommandLine(unittest.TestCase):
    def test_empty_or_missing_folder_and_bad_arguments(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(run("--dir", root)[0], 2)
            self.assertEqual(run("--dir", os.path.join(root, "no"))[0], 2)
        self.assertEqual(run("--days", "0")[0], 2)
        self.assertEqual(run("--days", "x")[0], 2)
        self.assertEqual(run("--nope")[0], 2)

    def test_days_filters_old_replies(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "p/a.jsonl", [reply("a", timestamp="2000-01-01T00:00:00Z"), reply("b")])
            self.assertEqual(json.loads(run("--dir", root, "--json")[1])["total"]["replies"], 1)

    def test_no_text_or_names_leak(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, MARK + "/" + MARK + ".jsonl", [
                user(), reply("a", tool="Bash"), result("a", toolUseResult=MARK), reply(MARK),
                user("Stop hook feedback:\n" + MARK, isMeta=True),
                reply("c", tool=MARK + " with spaces"), result("c"), reply("d"),
                attachment(type="hook_blocking_error", hookEvent=MARK + " x y",
                           hookName=MARK, blockingError=MARK),
                reply("e"), {"type": MARK + " odd", "content": MARK}, "bad " + MARK + "\n"])
            write(root, MARK + "/" + MARK + "/subagents/agent-" + MARK + ".jsonl",
                  [user(), reply("s")])
            text = run("--dir", root)[1] + run("--dir", root, "--json")[1]
            shown = run("--dir", root, "--show-projects")[1]
        self.assertIn("replies in 2 files", text)
        self.assertNotIn(MARK, text)
        self.assertIn(MARK, shown)  # the folder name, only because it was asked for

    def test_demo_totals(self):
        code, out, _ = run("--demo", "--json")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(data["demo_data"])
        self.assertEqual(data["total"], {"cache_read": 321000, "cache_write": 86500,
                                         "fresh_input": 55, "output": 1950,
                                         "tokens": 409505, "replies": 9})
        self.assertEqual({r["cause"]: r["tokens"] for r in data["causes"]}, {
            "typed prompt": 111315, "notification: background task": 57405,
            "hook: Stop": 56105, "tool result: Read": 55505, "tool result: Bash": 52305,
            "subagent brief": 40060, "other": 18605, "compaction": 18205})
        self.assertEqual(data["median_first_call_tokens"],
                         {"main sessions": 50210, "subagents": 40060})
        self.assertIn("DEMO DATA", run("--demo")[1])

    def test_runs_as_a_script(self):
        done = subprocess.run([sys.executable, "-B", SCRIPT, "--demo"], capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
