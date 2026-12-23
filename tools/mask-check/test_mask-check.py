"""Tests for mask-check. No network and no account: every target is written here into a temp folder."""
import importlib.util
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "mask-check.py")
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("mask_check", SCRIPT)
mc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mc)

TARGETS = r'''
import logging, re
print("NOISE at import")

SLOW = re.compile(r"([\w-]*(?:password|secret|token)[\w-]*\s*=\s*)(\S+)", re.I)
CAPPED = re.compile(r"([\w-]{0,64}(?:password|secret|token)[\w-]{0,64}\s*=\s*)(\S+)", re.I)
RIGHT = re.compile(r"((?<![\w-])(?=[\w-]*?(?:password|secret|token))[\w-]+\s*=\s*)(\S+)", re.I)

def slow(s): return SLOW.sub(r"\1***", s)
def capped(s): return CAPPED.sub(r"\1***", s)
def right(s):
    print("NOISE with input", s, flush=True)
    return RIGHT.sub(r"\1***", s)
def literal(s): return re.sub(r"(password=)\S+", r"\1***", s)
def denied(s): raise PermissionError("cannot read the key file")
def blank(s): return ""

class Filter(logging.Filter):
    def filter(self, record):
        record.msg, record.args = RIGHT.sub(r"\1***", record.getMessage()), ()
        return True

def processor(logger, method, event_dict):
    event_dict["event"] = RIGHT.sub(r"\1***", event_dict["event"])
    return event_dict
'''


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        with open(os.path.join(cls.dir, "targets.py"), "w", encoding="utf-8") as f:
            f.write(TARGETS)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def run_tool(self, *args):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
        return subprocess.run([sys.executable, SCRIPT, "--seed", "7"] + list(args), cwd=self.dir, env=env,
                              capture_output=True, encoding="utf-8", timeout=200)

    def report(self, *args):
        proc = self.run_tool("--json", *args)
        return json.loads(proc.stdout), proc

    def of(self, result, check):
        return [f for f in result["findings"] if f["check"] == check]


class Leaks(Base):
    def test_length_leak_flagged_for_cap(self):
        result, _ = self.report("--function", "targets:capped")
        found = self.of(result, "length-leak")
        self.assertEqual([f["severity"] for f in found], ["high"])
        self.assertIn("by 65 characters", found[0]["what"])
        self.assertEqual(self.of(result, "freeze"), [])

    def test_no_length_leak_without_cap(self):
        result, proc = self.report("--function", "targets:right")
        self.assertEqual(self.of(result, "length-leak") + self.of(result, "freeze"), [])
        self.assertEqual((proc.returncode, result["not_checked"]), (0, []))
        self.assertNotIn("NOISE", proc.stdout + proc.stderr)

    def test_longer_name_never_masked_is_not_a_length_leak(self):
        result, _ = self.report("--function", "targets:literal")
        self.assertEqual(self.of(result, "length-leak"), [])
        self.assertIn("your masking / longer name, after", [f["where"] for f in result["findings"]])

    def test_not_covered(self):
        result, _ = self.report("--function", "targets:right")
        shapes = [f["where"].split(" / ")[1] for f in self.of(result, "not-covered")]
        self.assertIn("JSON", shapes)
        self.assertNotIn("key=value", shapes)

    def test_partial_leak_counts(self):
        self.assertEqual(mc.shown("password=***Zq9Kx", ["bbbbbbbbbbZq9Kx"]), "Zq9Kx")
        self.assertEqual(mc.shown("password=***", ["bbbbbbbbbbZq9Kx"]), "")

    def test_filter_and_processor(self):
        for name in ("targets:Filter", "targets:processor"):
            result, _ = self.report("--function", name)
            self.assertNotIn("your masking / key=value", [f["where"] for f in result["findings"]], name)
            self.assertEqual(result["not_checked"], [], name)

    def test_regex_input(self):
        result, _ = self.report("--regex", r"(password[\w-]{0,8}=)\S+", "--replace", r"\1***")
        self.assertEqual(len(self.of(result, "length-leak")), 1)

    def test_command_input(self):
        code = ("import sys,re;s=sys.stdin.read();"
                "sys.stdout.write(re.sub(r'(password=)\\S+', r'\\1***', s[:500])+s[500:])")
        result, _ = self.report("--command", "%s -c %s" % (shlex.quote(sys.executable), shlex.quote(code)))
        self.assertTrue(any("long line" in f["where"] for f in self.of(result, "length-leak")))

    def test_command_is_not_run_through_a_shell(self):
        marker = os.path.join(self.dir, "shell-ran")
        self.run_tool("--command", "cat ; touch " + shlex.quote(marker))
        self.assertFalse(os.path.exists(marker))


class Freeze(Base):
    def test_quadratic_flagged(self):
        result, _ = self.report("--function", "targets:slow", "--timeout", "0.5")
        found = self.of(result, "freeze")
        self.assertEqual([f["severity"] for f in found], ["high"])
        self.assertIn("'a': about quadratic", found[0]["what"])

    def test_linear_not_flagged(self):
        result, _ = self.report("--function", "targets:capped")
        self.assertEqual(self.of(result, "freeze"), [])

    def test_growth_ignores_noise_under_the_floor(self):
        self.assertIsNone(mc.growth([(1000, 0.01), (2000, 0.09), (4000, 1.9)], 2.0))
        self.assertAlmostEqual(mc.growth([(1000, 5.0), (2000, 10.0), (4000, 20.0)], 2.0), 1.0)
        self.assertAlmostEqual(mc.growth([(1000, 5.0), (2000, 20.0), (4000, 80.0)], 2.0), 2.0)

    def test_hang_is_a_finding_not_a_pass(self):
        code = "%s -c 'import time; time.sleep(30)'" % shlex.quote(sys.executable)
        result, proc = self.report("--command", code, "--timeout", "0.3", "--fail-on", "high")
        self.assertEqual(len(self.of(result, "freeze")), 1)
        self.assertIn("not a pass", result["not_checked"][0]["reason"])
        self.assertEqual(proc.returncode, 1)


class Compare(Base):
    def test_regression_flagged(self):
        result, _ = self.report("--function", "targets:slow", "--compare-function", "targets:capped",
                                "--lines", "300")
        found = self.of(result, "compare")
        self.assertTrue(found)
        self.assertIn("name-after", found[0]["where"])

    def test_no_regression_and_seed_repeats(self):
        result, _ = self.report("--function", "targets:slow", "--compare-function", "targets:right",
                                "--lines", "300")
        self.assertEqual(result["findings"], [])
        lines = lambda seed: [row[3] for row in mc.random_lines(seed, 20)]
        self.assertEqual(lines(3), lines(3))
        self.assertNotEqual(lines(3), lines(4))


@unittest.skipUnless(hasattr(os, "killpg"), "process groups need macOS or Linux")
class Children(Base):
    """Whatever the masking code starts must be gone when the run ends."""

    def started(self, pidfile):
        with open(pidfile) as f:
            return [int(p) for p in f.read().split()]

    def assert_gone(self, pidfile):
        pids = self.started(pidfile)
        self.assertTrue(pids)
        deadline = time.time() + 5
        for pid in pids:
            while time.time() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            else:
                os.kill(pid, 9)
                self.fail("process %d was left running" % pid)

    def command(self, pidfile, then):
        return "sh -c %s" % shlex.quote("sleep 30 >/dev/null 2>&1 & echo $! >> %s; %s" % (shlex.quote(pidfile), then))

    def test_command_timeout_and_normal_close(self):
        for name, then in (("timeout", "sleep 30"), ("normal", "cat")):
            pidfile = os.path.join(self.dir, name)
            target = mc.Target({"kind": "command", "name": self.command(pidfile, then)}, "t", 0.5)
            try:
                target.call("x")
            except mc.Failed:
                pass
            self.assert_gone(pidfile)

    def test_function_worker_timeout_and_close(self):
        for name, after in (("fhang", "time.sleep(30)"), ("fok", "pass")):
            pidfile = os.path.join(self.dir, name + ".pid")
            with open(os.path.join(self.dir, name + ".py"), "w", encoding="utf-8") as f:
                f.write("import subprocess, time\ndef f(s):\n    p = subprocess.Popen(['sleep', '30'])\n"
                        "    open(%r, 'a').write('%%d ' %% p.pid)\n    %s\n    return s\n" % (pidfile, after))
            cwd = os.getcwd()
            os.chdir(self.dir)
            try:
                target = mc.Target({"kind": "function", "name": name + ":f"}, "t", 0.5)
                try:
                    target.call("x")
                except mc.Failed:
                    pass
                target.close()
            finally:
                os.chdir(cwd)
            self.assert_gone(pidfile)

    def test_interrupt_and_terminate(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            pidfile = os.path.join(self.dir, "sig%d" % sig)
            proc = subprocess.Popen(
                [sys.executable, "-B", SCRIPT, "--timeout", "30", "--command", self.command(pidfile, "sleep 30")],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.default_int_handler))
            try:
                deadline = time.time() + 10
                while not (os.path.exists(pidfile) and self.started(pidfile)) and time.time() < deadline:
                    time.sleep(0.05)
                proc.send_signal(sig)
                self.assertEqual(proc.wait(10), 2)
            finally:
                proc.kill()
                proc.wait()
            self.assert_gone(pidfile)


class Contract(Base):
    def test_demo(self):
        result, proc = self.report("--demo")
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(result["demo"])
        self.assertEqual({f["check"] for f in result["findings"]},
                         {"freeze", "length-leak", "not-covered", "compare"})
        high = {f["where"].split(" / ")[0] for f in result["findings"] if f["severity"] == "high"}
        self.assertEqual(high, {"slow", "capped"})

    def test_json_is_alone_on_stdout(self):
        result, _ = self.report("--function", "targets:right")
        self.assertEqual(sorted(result), ["demo", "findings", "not_checked", "tool", "version"])

    def test_exit_codes(self):
        self.assertEqual(self.run_tool("--function", "targets:capped").returncode, 0)
        self.assertEqual(self.run_tool("--function", "targets:capped", "--fail-on", "high").returncode, 1)
        self.assertEqual(self.run_tool("--function", "targets:missing").returncode, 2)
        self.assertEqual(self.run_tool("--regex", "(", "--replace", "x").returncode, 2)
        self.assertEqual(self.run_tool().returncode, 2)

    def test_permission_error_is_not_checked(self):
        result, proc = self.report("--function", "targets:denied")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("PermissionError", result["not_checked"][0]["reason"])
        self.assertNotIn("key file", proc.stdout + proc.stderr)

    def test_removing_everything_is_not_a_clean_pass(self):
        result, _ = self.report("--function", "targets:blank")
        self.assertIn("removes text", result["not_checked"][0]["what"])

    def test_control_characters_stripped(self):
        proc = self.run_tool("--function", "no\x1b[31m\u202esuch:fn")
        self.assertIn("could not load", proc.stdout)
        self.assertNotIn("\x1b", proc.stdout)
        self.assertNotIn("\u202e", proc.stdout)


if __name__ == "__main__":
    unittest.main()
