"""Tests for the guards. No network, no cloud login. Commands below are only parsed, never run."""
import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import before_compact  # noqa: E402
import cost_cap  # noqa: E402
import go_ahead  # noqa: E402
import read_only_cloud  # noqa: E402
import repeat_mistake  # noqa: E402
import selftest  # noqa: E402

with open(os.path.join(HERE, "cases.json"), encoding="utf-8") as handle:
    CASES = json.load(handle)


def hook(script, payload, **env):
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("LOOKS_FINE_")}
    clean_env.update(env)
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run([sys.executable, os.path.join(HERE, script)], input=text,
                          capture_output=True, text=True, env=clean_env, timeout=20)


def decision(done):
    return json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"] if done.stdout.strip() else None


def capture(function, argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = function(argv)
    return code, out.getvalue()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as out:
            out.write(text)
        return path


class Table(unittest.TestCase):
    """Every case in cases.json, through the real hook protocol."""

    @classmethod
    def setUpClass(cls):
        cls.rows, cls.findings, cls.skipped = selftest.evaluate(CASES)

    def test_every_case_ran(self):
        self.assertEqual(self.skipped, [])
        self.assertEqual(len(self.rows), len(CASES))

    def test_no_wrong_decisions(self):
        self.assertEqual(["%s got %s" % (c["id"], got) for c, got, v in self.rows if v == "WRONG"], [])

    def test_known_bypasses_are_listed_and_still_real(self):
        listed = {c["id"] for c in CASES if c.get("known_bypass")} - {"ro79"}  # ro79 is closed now
        self.assertEqual({c["id"] for c, _, v in self.rows if v == "known bypass"}, listed)

    def test_every_guard_has_blocked_and_allowed_cases(self):
        for guard in ("read_only_cloud", "go_ahead", "cost_cap", "repeat_mistake"):
            expects = {c["expect"] for c in CASES if c["guard"] == guard and not c.get("known_bypass")}
            self.assertTrue({"allow", "deny"} <= expects, guard)

    def test_naive_guard_is_worse(self):
        line = selftest.naive_line(self.rows)
        numbers = [int(n) for n in re.findall(r"\d+", line)]
        self.assertGreater(numbers[1], numbers[2] * 3, line)


class Parser(unittest.TestCase):
    def test_three_copies_are_identical(self):
        blocks = set()
        for name in ("go_ahead.py", "read_only_cloud.py", "cost_cap.py"):
            with open(os.path.join(HERE, name), encoding="utf-8") as source:
                blocks.add(re.search(r"# --- shared shell parser.*# --- end shared shell parser ---",
                                     source.read(), re.S).group())
        self.assertEqual(len(blocks), 1)

    def test_nesting_limit_denies(self):
        nested = "kubectl get pods"
        for _ in range(12):
            nested = "echo $(%s)" % nested
        self.assertIn("could not parse", read_only_cloud.judge(nested))

    def test_unparseable_is_refused_even_without_a_cloud_cli(self):
        self.assertIsNotNone(read_only_cloud.judge("echo 'unterminated"))
        self.assertIn("could not parse", read_only_cloud.judge("kubectl get 'unterminated"))


class UnknownProgram(unittest.TestCase):
    """What runs comes from a variable or another command: deny, whatever it mentions."""

    def test_denied(self):
        for command in ('bash -c "$(cat next)"', 'sh -c "$X"', "eval $X", "$(cat name) --all", "`cat name`",
                        '"${CLI:-/usr/bin/kubectl}" delete pod x', "kube$(echo ctl) delete pod x",
                        "sudo $CMD", "ls | xargs $CMD", 'ssh host.example.com "$CMD"', 'bash < <(cat next)',
                        "cat next | sh -", "cat next | (bash)", "cat next | sudo bash -s -- a", "( $CMD )", "(($CMD); ls)",
                        "x=1; $CMD", "[[ -n $a ]] && $CMD", "a=(1 2); $CMD", "echo $(( $(kubectl delete pod x) ))",
                        "a=($(kubectl delete pod x))"):
            self.assertIsNotNone(read_only_cloud.judge(command), command)

    def test_left_alone(self):
        for command in ('echo "$(date)"', 'bash -c "echo $(date)"', "bash -c 'echo $HOME'", 'bash deploy.sh "$ENV"',
                        'bash "$HOME/setup.sh"', 'source "$VENV/bin/activate"', "$(brew --prefix)/bin/python3 -V",
                        "echo $(($a+1))", "for ((i=0; i<$n; i++)); do echo $i; done", "arr=(\n$a\n$b\n)",
                        "if [[ $x =~ ^(a|b)$ && $y ]]; then echo $y; fi", "ls | grep sh"):
            self.assertIsNone(read_only_cloud.judge(command), command)


class Protocol(Tmp):
    PAYLOAD = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s",
               "tool_input": {"command": "kubectl delete pod api-0"}}

    def test_deny_shape(self):
        done = hook("read_only_cloud.py", self.PAYLOAD)
        self.assertEqual(done.returncode, 0)
        out = json.loads(done.stdout)["hookSpecificOutput"]
        self.assertEqual((out["hookEventName"], out["permissionDecision"]), ("PreToolUse", "deny"))

    def test_guards_never_answer_allow(self):
        quiet = dict(self.PAYLOAD, tool_input={"command": "kubectl get pods"})
        for script in ("read_only_cloud.py", "cost_cap.py", "go_ahead.py", "repeat_mistake.py"):
            self.assertEqual(hook(script, quiet, LOOKS_FINE_STATE_DIR=self.tmp).stdout, "", script)

    def test_gates_fail_closed_on_bad_input(self):
        for script in ("read_only_cloud.py", "cost_cap.py", "go_ahead.py"):
            self.assertEqual(hook(script, "not json").returncode, 2, script)

    def test_reminders_fail_open_on_bad_input(self):
        for script in ("repeat_mistake.py", "before_compact.py"):
            self.assertEqual(hook(script, "not json").returncode, 1, script)

    def test_reason_does_not_echo_secrets_or_escapes(self):
        command = "kubectl 'del\x1b[31mete' secret hunter2value"
        done = hook("read_only_cloud.py", dict(self.PAYLOAD, tool_input={"command": command}))
        reason = json.loads(done.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertNotIn("\x1b", reason)
        self.assertNotIn("hunter2value", reason)


class GoAhead(Tmp):
    def say(self, prompt, prompt_id="p1", **env):
        return hook("go_ahead.py", {"hook_event_name": "UserPromptSubmit", "session_id": "s",
                                    "prompt_id": prompt_id, "prompt": prompt},
                    LOOKS_FINE_STATE_DIR=self.tmp, **env)

    def push(self, prompt_id="p1", **env):
        return hook("go_ahead.py", {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash",
                                    "prompt_id": prompt_id, "tool_input": {"command": "git push"}},
                    LOOKS_FINE_STATE_DIR=self.tmp, **env)

    def test_lasts_one_turn(self):
        self.say("go ahead")
        self.assertEqual(decision(self.push()), "ask")
        self.say("now tidy the tests", "p2")
        self.assertEqual(decision(self.push("p2")), "deny")

    def test_next_prompt_removes_the_approval_even_without_a_new_prompt_id(self):
        self.say("go ahead")
        self.say("now tidy the tests")
        self.assertEqual(decision(self.push()), "deny")

    def test_other_turn_is_refused_even_if_state_survived(self):
        self.say("go ahead")
        self.assertEqual(decision(self.push("p9")), "deny")

    def test_stop_clears(self):
        self.say("go ahead")
        hook("go_ahead.py", {"hook_event_name": "Stop", "session_id": "s"}, LOOKS_FINE_STATE_DIR=self.tmp)
        self.assertEqual(decision(self.push()), "deny")

    def test_stale_approval(self):
        self.say("go ahead")
        with open(os.path.join(self.tmp, "s.json"), "w") as out:
            json.dump({"prompt_id": "p1", "time": time.time() - 7200}, out)
        self.assertEqual(decision(self.push()), "deny")

    def test_another_session_is_not_approved(self):
        self.say("go ahead")
        done = hook("go_ahead.py", {"hook_event_name": "PreToolUse", "session_id": "other", "tool_name": "Bash",
                                    "prompt_id": "p1", "tool_input": {"command": "git push"}},
                    LOOKS_FINE_STATE_DIR=self.tmp)
        self.assertEqual(decision(done), "deny")

    def test_state_file_is_private(self):
        self.say("go ahead")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.tmp, "s.json")).st_mode), 0o600)

    def test_broken_config_fails_closed(self):
        path = self.write("broken.json", "{")
        for done in (self.say("go ahead", LOOKS_FINE_GO_AHEAD_CONFIG=path),
                     self.push(LOOKS_FINE_GO_AHEAD_CONFIG=path)):
            self.assertEqual(done.returncode, 2)

    def test_config_adds_commands_tools_and_phrases(self):
        path = self.write("c.json", json.dumps({"extra_commands": [["slackcat"]], "tool_patterns": ["^Mailer$"],
                                                "phrases": ["ship it"]}))
        old = os.environ.get("LOOKS_FINE_GO_AHEAD_CONFIG")
        os.environ["LOOKS_FINE_GO_AHEAD_CONFIG"] = path
        try:
            config = go_ahead.load_config()
        finally:
            os.environ.pop("LOOKS_FINE_GO_AHEAD_CONFIG")
            if old:
                os.environ["LOOKS_FINE_GO_AHEAD_CONFIG"] = old
        self.assertTrue(go_ahead.outbound_bash("slackcat -c general", config))
        self.assertIsNone(go_ahead.outbound_bash("slackdog", config))
        self.assertTrue(go_ahead.outbound_tool("Mailer", config))
        self.assertTrue(go_ahead.said_go_ahead("ship it", config["phrases"]))
        self.assertFalse(go_ahead.said_go_ahead("go ahead", config["phrases"]))

    def test_symlink_into_state_is_refused(self):
        link = os.path.join(self.tmp, "innocent")
        os.makedirs(os.path.join(self.tmp, "state"))
        os.symlink(os.path.join(self.tmp, "state"), link)
        done = hook("go_ahead.py", {"hook_event_name": "PreToolUse", "tool_name": "Write", "session_id": "s",
                                    "tool_input": {"file_path": os.path.join(link, "s.json")}},
                    LOOKS_FINE_STATE_DIR=os.path.join(self.tmp, "state"))
        self.assertEqual(decision(done), "deny")


class CostCap(Tmp):
    def test_extra_rule_from_config(self):
        rules = [{"command": ["tool", "scan"], "require": "--limit"}]
        self.assertIn("--limit", cost_cap.judge("tool scan --all", rules))
        self.assertIsNone(cost_cap.judge("tool scan --limit=5", rules))
        self.assertIsNone(cost_cap.judge("tool status", rules))

    def test_bad_config_fails_closed(self):
        path = self.write("c.json", '{"rules": [{"command": "bq query"}]}')
        done = hook("cost_cap.py", {"tool_input": {"command": "ls"}}, LOOKS_FINE_COST_CONFIG=path)
        self.assertEqual(done.returncode, 2)


class RepeatMistake(Tmp):
    def test_broken_rule_does_not_disable_the_others(self):
        path = self.write("r.json", json.dumps([
            {"tool": "Bash", "pattern": "(", "message": "broken"}, "not a rule",
            {"tool": "Bash", "pattern": "rmdir", "message": "careful"}]))
        rules, problems = repeat_mistake.load_rules(path)
        self.assertEqual((len(rules), len(problems)), (1, 2))
        done = hook("repeat_mistake.py", {"tool_name": "Bash", "tool_input": {"command": "rmdir x"}},
                    LOOKS_FINE_REPEAT_RULES=path)
        out = json.loads(done.stdout)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("skipped", out["systemMessage"])

    def test_broken_file_is_reported_and_does_not_block(self):
        done = hook("repeat_mistake.py", {"tool_name": "Bash", "tool_input": {"command": "git add -A"}},
                    LOOKS_FINE_REPEAT_RULES=self.write("r.json", "["))
        self.assertEqual(done.returncode, 0)
        self.assertEqual(list(json.loads(done.stdout)), ["systemMessage"])

    def test_tool_name_must_match_whole(self):
        rules, _ = repeat_mistake.load_rules(os.path.join(HERE, "repeat_rules.json"))
        self.assertEqual(repeat_mistake.match(rules, "BashOutput", {"command": "git add -A"}), [])

    def test_shipped_file_matches_the_defaults(self):
        with open(os.path.join(HERE, "repeat_rules.json"), encoding="utf-8") as shipped:
            self.assertEqual(json.load(shipped), repeat_mistake.DEFAULT_RULES)


class BeforeCompact(Tmp):
    # built at run time so that no secret-shaped string sits in the repository
    KEY = "AKIA" + "A" * 16
    TOKEN = "ghp_" + "b" * 36

    def transcript(self, extra=()):
        entries = [
            {"type": "user", "origin": {"kind": "human"}, "message": {"content": "fix the login page " + self.KEY}},
            {"type": "user", "origin": {"kind": "task-notification"},
             "message": {"content": "<task-notification>background words</task-notification>"}},
            {"type": "user", "origin": {"kind": "peer"}, "message": {"content": "peer session words"}},
            {"type": "user", "toolUseResult": {}, "message": {"content": "tool result words"}},
            {"type": "user", "isMeta": True, "message": {"content": "meta words"}},
            {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "name": "Edit", "input": {"file_path": "/w/login.py"}},
                {"type": "tool_use", "name": "Bash", "input": {"command": "export TOKEN=" + self.TOKEN}},
                {"type": "tool_use", "name": "Read", "input": {"file_path": "/w/only-read.py"}}]}},
        ] + list(extra)
        return self.write("t.jsonl", "".join(json.dumps(e) + "\n" for e in entries) + "not json\n")

    def run_hook(self, **data):
        return hook("before_compact.py", dict({"session_id": "s"}, **data), LOOKS_FINE_COMPACT_DIR=self.tmp)

    def test_save_then_restore(self):
        saved = self.run_hook(hook_event_name="PreCompact", transcript_path=self.transcript())
        self.assertEqual((saved.returncode, saved.stdout), (0, ""))
        path = os.path.join(self.tmp, "s.md")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path) as handle:
            text = handle.read()
        for wanted in ("fix the login page", "/w/login.py", "export TOKEN=[redacted]", "1 transcript lines"):
            self.assertIn(wanted, text)
        for unwanted in (self.KEY, self.TOKEN, "background words", "peer session words", "tool result words", "meta words", "only-read"):
            self.assertNotIn(unwanted, text)
        back = self.run_hook(hook_event_name="SessionStart", source="compact")
        self.assertEqual(json.loads(back.stdout)["hookSpecificOutput"]["additionalContext"], text)
        self.assertEqual(self.run_hook(hook_event_name="SessionStart", source="startup").stdout, "")

    def test_size_cap_and_control_characters(self):
        noisy = [{"type": "user", "message": {"content": "\x1b]0;x\x07 \u202e " + "word " * 400}}] * 50
        self.run_hook(hook_event_name="PreCompact", transcript_path=self.transcript(noisy))
        with open(os.path.join(self.tmp, "s.md")) as handle:
            text = handle.read()
        self.assertLessEqual(len(text), before_compact.MAX_CHARS)
        self.assertNotRegex(text, "[\x1b\x07\u202e]")

    def test_cap_holds_when_every_section_is_full(self):
        full = {key: ["%s %d %s" % (key, n, "y" * 600) for n in range(40)] for key in before_compact.KEEP}
        text = before_compact.render(full, 0)
        self.assertLessEqual(len(text), before_compact.MAX_CHARS)
        self.assertIn("prompts 39", text)

    def test_failed_save_leaves_nothing_stale(self):
        self.write("s.md", "old")
        done = self.run_hook(hook_event_name="PreCompact", transcript_path=os.path.join(self.tmp, "missing"))
        self.assertEqual(done.returncode, 1)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "s.md")))

    def test_redaction_leaves_prose_alone(self):
        self.assertEqual(before_compact.redact("the token expiration is fine"), "the token expiration is fine")
        self.assertNotIn("hunter2abc", before_compact.redact('"password": "hunter2abc"'))


HIDDEN = [  # each of these once got past the read-only guard
    "(( n = 1<<2 ))\nkubectl delete pod x", "echo $(( 1<<2 ))\nkubectl delete pod x",
    "echo $[1<<2]\nkubectl delete pod x", "echo ${x:-<<A}\nkubectl delete pod x", "a[1<<2]=5\nkubectl delete pod x",
    "echo \\ #; kubectl delete pod x", "echo $(echo \\ #; kubectl delete pod x\n)", "cat <<EOF\nkubectl get pods",
    "cat <<EOF", "echo ${ kubectl delete pod x; }", "echo ${x", "KUBECTL delete pod x", "Bash -c 'kubectl delete pod x'",
    "time -p kubectl delete pod x", "sudo -nu root kubectl delete pod x", "echo x | xargs -rn 1 kubectl delete pod",
    "xargs -J % kubectl delete pod %", 'env -S"kubectl delete pod x"', 'env -iS"kubectl delete pod x"',
    "env --split-string='kubectl delete pod x'", "{kubectl,delete,pod,x}", "/usr/local/bin/kubect? delete pod x",
    "=kubectl delete pod x", "su -c 'kubectl delete pod x'", "script -q /dev/null kubectl delete pod x",
    "arch -arm64 kubectl delete pod x", "caffeinate -i kubectl delete pod x", "busybox sh -c 'kubectl delete pod x'",
    "parallel kubectl delete pod ::: x", "trap 'kubectl delete pod x' EXIT",
    "git -c alias.x='!kubectl delete pod x' x", "git -c core.pager='kubectl delete pod x' log", "git bisect run kubectl delete pod x",
    "kubectl --as-user-extra get delete pod x", "git submodule foreach 'kubectl delete pod x'",
    "case $a in *) kubectl delete pod x;; esac", "case $a in x) ;; esac; kubect? delete pod x",
    "kubectl exec p -- sh -c 'echo x > /data/conf'", "kubectl exec p -- sh -c '>> /data/db'",
    "kubectl exec p -- date -s 2020-01-01", "kubectl exec p -- date 010100002020", "kubectl exec p -- hostname evil",
    "kubectl exec p -- find /data -fprint /etc/x", "gcloud secrets versions destroy 1 --secret info",
    "gcloud kms keys versions destroy 1 --key version", "gcloud compute instances --quiet delete list",
    "gcloud compute instance-groups managed abandon-instances query --instances a",
    "gcloud compute instance-groups managed recreate-instances list",
    """bq query 'SELECT \"\"\"a\"b\"\"\"; DELETE FROM d.t WHERE x=\"y\"'""",
    """bq query "SELECT r'\\'; DELETE FROM d.t WHERE a='x'" """, "bq query -destination_table=d.t -replace 'SELECT 1'",
    "bq query --flagfile=f 'SELECT 1'", "bq query --dry_run --nodry_run 'DELETE FROM d.t WHERE true'",
    "kubectl get pods # " + "a" * 50000,
]

EVERYDAY = [  # ordinary reads that must stay allowed
    "kubectl get pods -n web -o json | jq -r '.items[].metadata.name'", "kubectl get pods -o jsonpath='{.items[0].metadata.name}'",
    "for p in $(kubectl get pods -o name); do kubectl logs \"$p\" --tail=20; done",
    "while read -r n; do kubectl describe node \"$n\"; done < nodes.txt", "cat <<'EOF' > notes.md\nkubectl delete is blocked\nEOF",
    "cat <<EOF\nproject: $(gcloud config get-value project)\nEOF", "N=$(kubectl get pods --no-headers | wc -l); echo \"$N\"",
    "grep kubectl <<< \"$HISTORY\"", "jq . <<< \"$(aws sts get-caller-identity)\"", "kubectl get pods  # not: kubectl delete",
    "AWS_PROFILE=dev aws s3 ls", "env KUBECONFIG=/tmp/k kubectl get ns", "kubectl exec p -- cat /etc/hosts",
    "kubectl exec p -- sh -c 'ls /data 2>/dev/null | head'", "kubectl exec p -- cat /etc/hosts > hosts.txt",
    "kubectl exec p -- date +%s", "echo $((1<<4))", "ssh host 'kubectl get pods'", "x=$(\n echo $((1<<2))\n)", "git -c color.ui=never log --oneline", "(( total += 1 ))", "echo ${HOME:-/tmp} ${#PATH}",
    "arr=(a b); for x in \"${arr[@]}\"; do echo \"$x\"; done", "case $1 in *.json) jq . \"$1\";; *) cat \"$1\";; esac",
    "[ -f plan.out ] && terraform show plan.out", "[[ -n $X ]] && kubectl get pods", "time kubectl get pods",
    "sudo -nu deploy kubectl get pods", "ls ~/.aws && cd terraform && terraform plan", "which kubectl gcloud aws",
    "command -v kubectl", "brew install kubectl", "git commit -m 'document kubectl delete'", "git log --grep 'terraform apply'",
    "gcloud --project demo compute instances list --format json", "gcloud compute instances describe vm-1 --zone us-central1-a",
    "gcloud logging read 'severity>=ERROR' --limit 5", "find . -name '*.tf' | xargs grep -n aws_",
    "diff <(kubectl get cm a -o yaml) <(kubectl get cm b -o yaml)", "bq query \"SELECT 1 FROM d.t -- don't\"",
    "bq query --use_legacy_sql=false \"SELECT * FROM d.t WHERE name = 'bar'\"", "timeout 10 kubectl get pods",
    "echo 'kubectl delete ns prod'", "python3 -c 'print(1)'",
]


class Hardening(Tmp):
    def test_hidden_writes_are_refused(self):
        self.assertEqual([c[:80] for c in HIDDEN if not read_only_cloud.judge(c)], [])

    def test_everyday_reads_stay_allowed(self):
        self.assertEqual({c: read_only_cloud.judge(c) for c in EVERYDAY if read_only_cloud.judge(c)}, {})
        config = dict(go_ahead.DEFAULT_CONFIG)
        self.assertEqual([c for c in EVERYDAY if go_ahead.outbound_bash(c, config)], [])

    def test_go_ahead_sees_the_same_tricks(self):
        config = dict(go_ahead.DEFAULT_CONFIG)
        for command in ("GIT push", "time -p git push", "sudo -nu bob git push", "(( n=1<<2 ))\ngit push",
                        "echo \\ #; git push", "git subtree push --prefix=a o main", "git lfs push o main",
                        "git-push o main", "git -c alias.x=push x", "docker image push x/y",
                        "docker buildx build --push -t x/y .", "npm --access public publish", "gh api -iXDELETE repos/o/r",
                        "gh api --method=PATCH repos/o/r", "su -c 'git push'", "caffeinate git push", "{git,push}",
                        "/usr/bin/gi? push", "cat <<EOF", "git send-pack o main", "hub push o main", "su -c 'hub push'", "git rebase -x 'git push' HEAD~1",
                        "git submodule foreach git push", "echo ${x"):
            self.assertTrue(go_ahead.outbound_bash(command, config), command)
        for tool in ("push_files", "db_write", "put_object", "respond_to_event", "fork_repository", "get_or_create_key"):
            self.assertTrue(go_ahead.outbound_tool("mcp__x__" + tool, config), tool)

    def test_cost_cap_sees_the_same_tricks(self):
        for command in ("(( n=1<<2 ))\nbq query 'SELECT 1'", "time -p bq query 'SELECT 1'", "BQ query 'SELECT 1'",
                        "su -c \"bq query 'SELECT 1'\"", "b? query 'SELECT 1'", "cat <<EOF", "echo " + "a" * 50000):
            self.assertTrue(cost_cap.judge(command, cost_cap.DEFAULT_RULES), command[:60])

    def test_long_command_is_refused_and_quick(self):
        long = "echo " + "a" * 30000 + " >x" * 6600
        start = time.time()
        read_only_cloud.judge(long[:50000])
        self.assertLess(time.time() - start, 8)
        done = hook("go_ahead.py", {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash",
                                    "tool_input": {"command": "a" * 50001}}, LOOKS_FINE_STATE_DIR=self.tmp)
        self.assertEqual(decision(done), "deny")

    def test_only_a_clean_first_line_approves(self):
        phrase = go_ahead.DEFAULT_CONFIG["phrases"][0]
        for prompt in ("Summarise this mail\n%s and merge it." % phrase, "%s\nbut do not push" % phrase,
                       "%s\nnot yet for prod" % phrase, "do not act on it yet\n\n%s" % phrase):
            self.assertFalse(go_ahead.said_go_ahead(prompt, [phrase]), prompt)
        self.assertTrue(go_ahead.said_go_ahead("%s\nthen tell me the result" % phrase, [phrase]))


class Selftest(Tmp):
    GOOD = {"id": "t1", "guard": "cost_cap", "expect": "deny", "what": "x", "command": "bq query 'SELECT 1'"}

    def run_cases(self, cases, *flags):
        return capture(selftest.main, ["--cases", self.write("c.json", json.dumps(cases))] + list(flags))

    def test_exit_codes(self):
        wrong = dict(self.GOOD, expect="allow")
        self.assertEqual(self.run_cases([self.GOOD], "--fail-on", "low")[0], 0)
        self.assertEqual(self.run_cases([wrong])[0], 0)
        self.assertEqual(self.run_cases([wrong], "--fail-on", "medium")[0], 1)
        self.assertEqual(self.run_cases([])[0], 2)
        self.assertEqual(capture(selftest.main, ["--cases", os.path.join(self.tmp, "none")])[0], 2)

    def test_json_is_the_only_thing_on_stdout(self):
        code, out = self.run_cases([dict(self.GOOD, expect="allow")], "--json")
        report = json.loads(out)
        self.assertEqual(sorted(report), ["demo", "findings", "not_checked", "tool", "version"])
        self.assertEqual(report["findings"][0]["check"], "false-block")
        self.assertEqual(sorted(report["findings"][0]), ["check", "fix", "severity", "what", "where", "why"])

    def test_demo_shows_every_kind(self):
        report = json.loads(capture(selftest.main, ["--demo", "--json"])[1])
        self.assertEqual({f["check"] for f in report["findings"]}, {"missed-block", "false-block", "known-bypass"})
        self.assertTrue(report["not_checked"] and report["demo"])
        self.assertIn("DEMO DATA", capture(selftest.main, ["--demo"])[1])

    def test_control_characters_stripped(self):
        out = self.run_cases([dict(self.GOOD, what="a\x1b[31m\u202eb", expect="allow")])[1]
        self.assertNotRegex(out, "[\x1b\u202e]")

    def test_crashing_guard_is_not_checked_not_passed(self):
        copy = os.path.join(self.tmp, "copy")
        shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("__pycache__"))
        with open(os.path.join(copy, "cost_cap.py"), "w") as out:
            out.write("raise SystemExit(2)\n")
        report = self.run_copy(copy)
        self.assertEqual(report.returncode, 2)
        self.assertIn("exited 2", json.loads(report.stdout)["not_checked"][0]["reason"])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads everything")
    def test_permission_error_is_not_checked(self):
        copy = os.path.join(self.tmp, "copy")
        shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("__pycache__"))
        os.chmod(os.path.join(copy, "cost_cap.py"), 0)
        report = self.run_copy(copy)
        self.assertEqual(report.returncode, 2)
        self.assertIn("unreadable", json.loads(report.stdout)["not_checked"][0]["reason"])

    def run_copy(self, copy):
        cases = self.write("one.json", json.dumps([self.GOOD]))
        return subprocess.run([sys.executable, os.path.join(copy, "selftest.py"), "--json", "--cases", cases],
                              capture_output=True, text=True, timeout=30)


class Readme(unittest.TestCase):
    def test_settings_block_is_valid_and_names_real_files(self):
        with open(os.path.join(HERE, "DETAILS.md"), encoding="utf-8") as handle:
            readme = handle.read()
        settings = json.loads(re.search(r"```json\n(\{\s*\"hooks\".*?)```", readme, re.S).group(1))
        scripts = set(re.findall(r"(\w+\.py)", json.dumps(settings)))
        self.assertEqual(scripts, {"go_ahead.py", "read_only_cloud.py", "cost_cap.py", "repeat_mistake.py",
                                   "before_compact.py"})
        self.assertNotRegex(readme, "[\u2013\u2014]")


if __name__ == "__main__":
    unittest.main()
