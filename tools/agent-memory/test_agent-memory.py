import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "agent-memory.py")
spec = importlib.util.spec_from_file_location("agent_memory", SOURCE)
am = importlib.util.module_from_spec(spec)
spec.loader.exec_module(am)


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = os.path.realpath(temp.name)
        self.project = os.path.join(self.root, "project")
        self.notes = os.path.join(self.project, "notes")
        self.settings = os.path.join(self.project, ".claude", "settings.json")
        self.script = os.path.join(self.project, ".claude", "hooks", "agent-memory.py")
        os.makedirs(self.notes)

    def write(self, path, text, age=0):
        path = os.path.join(self.notes, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        if age:
            os.utime(path, (time.time() - age, time.time() - age))
        return path

    def read(self, path):
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def install(self, **kw):
        out = []
        code = am.install(self.project, kw.pop("notes", "notes"), say=out.append, **kw)
        return code, "\n".join(out)

    def commands(self):
        data = json.loads(self.read(self.settings))
        return [h["command"] for groups in data.get("hooks", {}).values() for g in groups for h in g["hooks"]]

    def prompt(self, text):
        out = am.prompt_hook({"prompt": text}, self.project, self.notes)
        return out["hookSpecificOutput"]["additionalContext"] if out else ""

    def start(self):
        out = am.session_start({}, self.project, self.notes)
        return out["hookSpecificOutput"]["additionalContext"] if out else ""


class Install(Base):
    def seed_settings(self):
        os.makedirs(os.path.dirname(self.settings))
        original = json.dumps({"permissions": {"allow": ["Read"]}, "hooks": {
            "Stop": [{"hooks": [{"type": "command", "command": "mine.sh"}]}],
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "guard.sh"}]}]}})
        with open(self.settings, "w") as handle:
            handle.write(original)
        return original

    def test_merge_keeps_existing_and_backs_up(self):
        original = self.seed_settings()
        self.assertEqual(self.install()[0], 0)
        data = json.loads(self.read(self.settings))
        self.assertEqual(data["permissions"], {"allow": ["Read"]})
        self.assertIn("mine.sh", self.commands())
        self.assertIn("guard.sh", self.commands())
        self.assertEqual(len(self.commands()), 5)
        self.assertEqual(self.read(self.settings + ".bak"), original)
        self.assertEqual(self.read(self.script), self.read(SOURCE))

    def test_twice_changes_nothing(self):
        self.seed_settings()
        self.install()
        def snapshot():
            return {os.path.join(f, n): (self.read(os.path.join(f, n)), os.stat(os.path.join(f, n)).st_mtime_ns)
                    for f, _, names in os.walk(self.project) for n in names}
        before = snapshot()
        self.assertEqual(self.install(), (0, "Nothing to change."))
        self.assertEqual(snapshot(), before)

    def test_hook_added_after_ours_is_not_reordered(self):
        self.install()
        data = json.loads(self.read(self.settings))
        data["hooks"]["Stop"].append({"hooks": [{"type": "command", "command": "later.sh"}]})
        with open(self.settings, "w") as handle:
            json.dump(data, handle)
        self.assertEqual(self.install(), (0, "Nothing to change."))

    def test_invalid_json_and_wrong_shape_are_refused(self):
        os.makedirs(os.path.dirname(self.settings))
        for bad in ("{ nope", "[]", '{"hooks": []}', '{"hooks": {"Stop": {}}}',
                    '{"hooks": {"Stop": ["x"]}}', '{"hooks": {"Stop": [{"matcher": "x"}]}}'):
            with open(self.settings, "w") as handle:
                handle.write(bad)
            code, out = self.install()
            self.assertEqual(code, 2, bad)
            self.assertIn("Nothing changed", out)
            self.assertEqual(self.read(self.settings), bad)
            self.assertEqual(os.listdir(os.path.dirname(self.settings)), ["settings.json"])

    def test_dry_run_writes_nothing(self):
        self.seed_settings()
        code, out = self.install(dry_run=True)
        self.assertEqual(code, 0)
        self.assertIn("+", out)
        self.assertIn("UserPromptSubmit", out)
        self.assertFalse(os.path.exists(self.script))
        self.assertEqual(os.listdir(self.notes), [])

    def test_uninstall_removes_only_ours_and_keeps_notes(self):
        original = self.seed_settings()
        self.install()
        self.write("real.md", "# real\n")
        self.assertEqual(self.install(remove=True)[0], 0)
        self.assertEqual(json.loads(self.read(self.settings)), json.loads(original))
        self.assertFalse(os.path.exists(self.script))
        for name in ("real.md", "example-note.md", "_template.md", "memory.json"):
            self.assertTrue(os.path.exists(os.path.join(self.notes, name)), name)

    def test_symlinked_settings_refused(self):
        outside = os.path.join(self.root, "outside.json")
        with open(outside, "w") as handle:
            handle.write("{}")
        os.makedirs(os.path.dirname(self.settings))
        os.symlink(outside, self.settings)
        self.assertEqual(self.install()[0], 2)
        self.assertEqual(self.read(outside), "{}")

    def test_backup_keeps_the_mode_of_the_source(self):
        self.seed_settings()
        os.chmod(self.settings, 0o600)
        self.install()
        self.assertEqual(os.stat(self.settings + ".bak").st_mode & 0o777, 0o600)

    def test_linked_notes_root_is_refused(self):
        outside = os.path.join(self.root, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "p.md"), "w") as handle:
            handle.write("# PRIVATE TICKET-1\n- [ ] secret\n")
        os.rmdir(self.notes)
        os.symlink(outside, self.notes)
        self.assertEqual(self.install()[0], 2)
        self.assertEqual(os.listdir(outside), ["p.md"])
        self.assertEqual(self.start(), "")
        self.assertEqual(self.prompt("TICKET-1"), "")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(am.check(self.notes + "/"), 2)
        os.symlink(self.root, os.path.join(self.project, "up"))
        self.assertTrue(am.linked(self.project, "up/outside"))
        done = subprocess.run([sys.executable, SOURCE, "session-start"], input="{}", capture_output=True, text=True,
                              env=dict(os.environ, CLAUDE_PROJECT_DIR=self.project), timeout=30)
        self.assertEqual((done.returncode, done.stdout), (0, ""))

    def test_no_example_note_in_an_existing_vault(self):
        self.write("mine.md", "# mine\n")
        self.install()
        self.assertNotIn("example-note.md", os.listdir(self.notes))

    def test_installed_commands_run_in_a_shell(self):
        vault = os.path.join(self.root, "my vault $(touch pwned)")
        os.makedirs(vault)
        with open(os.path.join(vault, "a.md"), "w") as handle:
            handle.write("# TICKET-7 in the vault\n")
        self.install(notes=vault)
        command = [c for c in self.commands() if " prompt " in c][0]
        env = dict(os.environ, CLAUDE_PROJECT_DIR=self.project)
        def run():
            return subprocess.run(command, shell=True, cwd=self.root, env=env, capture_output=True, text=True,
                                  input=json.dumps({"prompt": "TICKET-7"}), timeout=30)
        done = run()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("TICKET-7 in the vault", done.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.root, "pwned")))
        os.unlink(self.script)
        self.assertEqual(run().returncode, 0, "a missing script must not block the prompt")


class Prompt(Base):
    def test_id_matches_whole_only(self):
        self.write("a.md", "# other\nTICKET-123 and XTICKET-12 and TICKET-12a\n")
        self.assertEqual(self.prompt("see TICKET-12"), "")
        self.write("ticket-12_notes.md", "# x\n")
        self.assertIn("ticket-12_notes.md", self.prompt("see TICKET-12"))

    def test_head_matches_first_top_five_no_note_text(self):
        self.write("title.md", "# about TICKET-9\nSECRET-BODY\n", age=9000)
        self.write("TICKET-9.md", "# named\n", age=8000)
        for i in range(8):
            self.write("body%d.md" % i, "# b%d\nSECRET-BODY TICKET-9\n" % i)
        out = self.prompt("TICKET-9?")
        paths = [l for l in out.splitlines() if l.startswith("- ")]
        self.assertEqual(len(paths), 5)
        self.assertIn("TICKET-9.md", paths[0])
        self.assertIn("title.md", paths[1])
        self.assertNotIn("SECRET-BODY", out)
        self.assertIn("5 more", out)

    def test_silent_without_id_or_hit(self):
        self.write("a.md", "# a\n")
        self.assertEqual(self.prompt("hello"), "")
        self.assertEqual(self.prompt("TICKET-5"), "")
        self.assertIsNone(am.prompt_hook({"prompt": 5}, self.project, self.notes))

    def test_custom_and_broken_pattern(self):
        self.write("a.md", "# bug #42 and TICKET-1\n")
        self.write("memory.json", '{"id_pattern": "#\\\\d+"}')
        self.assertIn("a.md", self.prompt("look at #42"))
        self.assertEqual(self.prompt("TICKET-1"), "")
        self.write("memory.json", '{"id_pattern": "("}')
        self.assertIn("a.md", self.prompt("TICKET-1"))

    def test_symlinks_not_followed(self):
        outside = os.path.join(self.root, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "s.md"), "w") as handle:
            handle.write("# TICKET-3 outside\n- [ ] outside\n")
        os.symlink(os.path.join(outside, "s.md"), os.path.join(self.notes, "link.md"))
        os.symlink(outside, os.path.join(self.notes, "dir"))
        self.assertEqual(self.prompt("TICKET-3"), "")
        self.assertEqual(self.start(), "")

    def test_control_characters_stripped(self):
        self.write("a\x1b[31m.md", "# TICKET-4 \x1b]0;x\x07 \u202eevil \U000e0041\n- [ ] \x1b[2J go\n")
        for out in (self.prompt("TICKET-4"), self.start()):
            self.assertTrue(out)
            self.assertIsNone(am.UNSAFE.search(out.replace("\n", "")), repr(out))

    def test_large_note_is_capped(self):
        self.write("big.md", "# big\n" + "x" * am.MAX_BYTES + " TICKET-8\n")
        self.assertEqual(self.prompt("TICKET-8"), "")

    def test_time_budget_stops_and_says_so(self):
        for i in range(5):
            self.write("n%d.md" % i, "# TICKET-6\n", age=i + 1)
        real = am.time.monotonic
        calls = []
        def fake():
            calls.append(1)
            return 0.0 if len(calls) <= 3 else 100.0
        am.time.monotonic = fake
        try:
            out = self.prompt("TICKET-6")
        finally:
            am.time.monotonic = real
        self.assertIn("Search stopped early: 1 of 5", out)


class SessionStart(Base):
    def test_count_newest_five_and_loose_ends(self):
        for i in range(8):
            self.write("n%d.md" % i, "---\ntags: x\n---\n# title %d\n- [ ] todo %d\n- [x] done\n" % (i, i),
                       age=i * 100 + 1)
        self.write("_template.md", "# t\n- [ ] TEMPLATE\n")
        out = self.start()
        self.assertIn("8 notes", out)
        self.assertEqual(out.count(" : title "), 5)
        self.assertIn("title 0", out)
        self.assertNotIn("title 5", out)
        self.assertEqual(out.count("todo "), 5)
        self.assertNotIn("TEMPLATE", out)
        self.assertNotIn("done", out)

    def test_silent_with_no_notes(self):
        self.assertEqual(self.start(), "")


class Stop(Base):
    def setUp(self):
        super().setUp()
        self.transcript = os.path.join(self.root, "t.jsonl")
        open(self.transcript, "w").close()
        self.used = 0

    def work(self, n, kind="assistant", sidechain=False):
        with open(self.transcript, "a") as handle:
            for _ in range(n):
                self.used += 1
                handle.write(json.dumps({"type": kind, "isSidechain": sidechain, "message": {
                    "content": [{"type": "tool_use", "id": "t%d" % self.used}]}}) + "\n")

    def stop(self, **extra):
        payload = dict({"session_id": "s", "transcript_path": self.transcript}, **extra)
        return am.stop_hook(payload, self.project, self.notes)

    def test_asks_only_after_enough_new_work(self):
        self.work(14)
        self.assertIsNone(self.stop())
        self.work(1)
        out = self.stop()
        self.assertEqual(out["decision"], "block")
        for words in ("usual answer is no", "same subject", "update it"):
            self.assertIn(words, out["reason"])
        self.assertIsNone(self.stop())
        self.work(14)
        self.assertIsNone(self.stop())
        self.work(1)
        self.assertIsNotNone(self.stop())

    def test_stop_hook_active_is_silent(self):
        self.work(50)
        self.assertIsNone(self.stop(stop_hook_active=True))

    def test_threshold_is_configurable(self):
        self.write("memory.json", '{"stop_after_tool_calls": 2}')
        self.work(2)
        self.assertIsNotNone(self.stop())

    def test_only_main_assistant_calls_count(self):
        self.work(20, kind="api-request-blob")
        self.work(20, sidechain=True)
        self.assertIsNone(self.stop())

    def test_half_written_line_is_counted_later(self):
        self.work(14)
        with open(self.transcript, "a") as handle:
            line = json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "z"}]}})
            handle.write(line[:30])
            handle.flush()
            self.assertIsNone(self.stop())
            handle.write(line[30:] + "\n")
        self.assertIsNotNone(self.stop())

    def test_no_ask_when_state_cannot_be_saved(self):
        self.work(30)
        os.makedirs(os.path.join(self.project, ".claude", "agent-memory-state.json"))
        with self.assertRaises(OSError):
            self.stop()


class FailOpen(Base):
    def test_every_hook_is_silent_and_exits_0(self):
        for mode in am.HOOKS:
            for stdin, argv in (("not json", []), ("[1]", []), ("{}", ["--notes"]), ("{}", ["--bogus"]),
                                ('{"session_id": "s", "transcript_path": "/nonexistent"}', [])):
                done = subprocess.run([sys.executable, SOURCE, mode] + argv, input=stdin, cwd=self.project,
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "", ""), (mode, stdin, argv))


class CheckAndDemo(Base):
    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = am.main(list(argv))
        return code, out.getvalue()

    def test_check_flags_bad_and_not_healthy(self):
        self.write("a.md", "# a\n## Facts\n- bare claim\n- proven Evidence: log\n## Loose ends\n- [ ] open\n"
                           "- [x] guess\n- [x] sure (closed: seen)\n[[nowhere]] [[a]]\n")
        os.symlink(os.path.join(self.notes, "a.md"), os.path.join(self.notes, "l.md"))
        code, out = self.run_main("check", "--dir", self.project)
        self.assertEqual(code, 0)
        for kind in ("fact-without-evidence", "open-loose-end", "closed-without-evidence", "broken-link"):
            self.assertEqual(out.count(kind), 1, kind)
        self.assertIn("symlink, not followed", out)

    def test_check_with_nothing_to_read_is_not_a_pass(self):
        self.assertEqual(self.run_main("check", "--dir", self.project)[0], 2)

    def test_demo_runs_and_leaves_nothing(self):
        own = os.path.join(self.root, "tmp")  # private, so a second test run cannot show up here
        os.makedirs(own)
        done = subprocess.run([sys.executable, SOURCE, "--demo"], capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, TMPDIR=own))
        self.assertEqual(done.returncode, 0, done.stderr)
        for text in ("DEMO DATA", "Newest first", "Notes that mention TICKET-1234", "(silent)",
                     "anything worth keeping", "broken-link"):
            self.assertIn(text, done.stdout)
        self.assertEqual(os.listdir(own), [])


if __name__ == "__main__":
    unittest.main()
