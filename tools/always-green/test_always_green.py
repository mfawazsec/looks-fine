# /// script
# requires-python = ">=3.9"
# dependencies = ["pyyaml>=6.0.3,<7"]
# ///
"""Tests for always-green. No network and no gh login: GitHub responses are fakes."""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("always_green", os.path.join(HERE, "always-green.py"))
ag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ag)


def workflow(jobs, on="[push, pull_request]"):
    return "name: w\non: %s\njobs:\n%s" % (on, jobs)


def job(run="pytest", name="t", extra="", step=""):
    return "  %s:\n%s    runs-on: ubuntu-latest\n    steps:\n      - run: %s\n%s" % (name, extra, run, step)


def scan(files, gh=None, api=None):
    if isinstance(files, str):
        files = {".github/workflows/ci.yml": files}
    repo = ag.Repo("", files, "main")

    def runner(args, **_):
        answer = api.get(args[4], (404, "gh: Not Found (HTTP 404)"))
        if isinstance(answer, tuple):
            return subprocess.CompletedProcess(args, 1, "", answer[1])
        return subprocess.CompletedProcess(args, 0, json.dumps(answer), "")

    ag.scan(repo, gh, runner)
    return repo


def checks(files, **kw):
    return sorted(f["check"] for f in scan(files, **kw).findings)


def run_main(args, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ag.main(args, **kw)
    return code, out.getvalue()


@contextlib.contextmanager
def checkout(files):
    with tempfile.TemporaryDirectory() as root:
        for rel, text in files.items():
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
        yield root


class OffOnDefaultBranch(unittest.TestCase):
    def test_if_excludes_default(self):
        bad = workflow(job(extra="    if: github.ref != 'refs/heads/main'\n"), on="[push]")
        found = scan(bad).findings
        self.assertEqual(["off-on-default-branch"], [f["check"] for f in found])
        self.assertEqual("high", found[0]["severity"])
        good = workflow(job(extra="    if: github.ref == 'refs/heads/main'\n"), on="[push]")
        self.assertEqual([], checks(good))

    def test_if_false(self):
        found = scan(workflow(job(extra="    if: false\n"), on="[pull_request]")).findings
        self.assertEqual([("off-on-default-branch", "high")], [(f["check"], f["severity"]) for f in found])
        self.assertEqual([], checks(workflow(job(extra="    if: true\n"))))

    def test_pull_request_only(self):
        self.assertEqual(["off-on-default-branch"], checks(workflow(job(), on="[pull_request]")))
        for on in ("{pull_request: {}, push: {branches: [main]}}", "[pull_request, merge_group]",
                   "{pull_request: {}, schedule: [{cron: '0 0 * * *'}]}"):
            self.assertEqual([], checks(workflow(job(), on=on)), on)

    def test_push_branch_filters(self):
        other = "{pull_request: {}, push: {branches: ['release/**']}}"
        self.assertEqual(["off-on-default-branch"], checks(workflow(job(), on=other)))
        tags = "{pull_request: {}, push: {tags: ['v*']}}"
        self.assertEqual(["off-on-default-branch"], checks(workflow(job(), on=tags)))
        self.assertEqual([], checks(workflow(job(), on="{push: {branches-ignore: [gh-pages]}}")))

    def test_event_name_condition_is_pull_request_only_not_high(self):
        text = workflow(job(extra="    if: github.event_name == 'pull_request' && needs.x.outputs.y\n"))
        self.assertEqual(["low"], [f["severity"] for f in scan(text).findings])

    def test_same_check_runs_on_main_elsewhere(self):
        files = {".github/workflows/pr.yml": workflow(job(), on="[pull_request]"),
                 ".github/workflows/main.yml": workflow(job(), on="[push]")}
        self.assertEqual([], checks(files))

    def test_reusable_workflow_follows_its_caller(self):
        called = workflow(job(), on="{workflow_call: {}}")
        caller = workflow("  c:\n    uses: ./.github/workflows/called.yml\n", on="[pull_request]")
        files = {".github/workflows/called.yml": called, ".github/workflows/caller.yml": caller}
        self.assertIn("off-on-default-branch", checks(files))
        files[".github/workflows/caller.yml"] = caller.replace("[pull_request]", "[push]")
        self.assertEqual([], checks(files))

    def test_unknown_condition_is_not_checked(self):
        repo = scan(workflow(job(extra="    if: vars.X == '1'\n"), on="[push]"))
        self.assertEqual([], repo.findings)
        self.assertIn("vars.X == '1'", repo.not_checked[0]["reason"])


class SkippedPasses(unittest.TestCase):
    def test_label_gated_test(self):
        bad = workflow(job(extra="    if: contains(github.event.pull_request.labels.*.name, 'e2e')\n"),
                       on="{pull_request: {}, schedule: [{cron: '0 0 * * *'}]}")
        self.assertIn("skipped-passes", checks(bad))
        good = workflow(job(extra="    if: github.event_name == 'pull_request' || github.event_name == 'push'\n"))
        self.assertEqual([], checks(good))


class Draft(unittest.TestCase):
    bad = workflow(job(extra="    if: github.event.pull_request.draft == false\n"), on="[pull_request, merge_group]")

    def test_missing_ready_for_review(self):
        self.assertEqual(["draft-never-checked"], checks(self.bad))

    def test_type_listed(self):
        good = self.bad.replace("[pull_request, merge_group]",
                                "{pull_request: {types: [opened, synchronize, ready_for_review]}, merge_group: {}}")
        self.assertEqual([], checks(good))

    def test_unfiltered_push_covers_the_commit(self):
        self.assertEqual([], checks(self.bad.replace("[pull_request, merge_group]", "[pull_request, push]")))


class Swallowed(unittest.TestCase):
    def bad(self, run, extra="", step=""):
        text = workflow(job("|\n          " + run.replace("\n", "\n          "), extra=extra, step=step))
        return "swallowed-failure" in checks(text)

    def test_or_true(self):
        for run in ("pytest || true", "pytest || :", "pytest || echo failed", "pytest || exit 0",
                    "npm test ||\n  true", "pytest -q \\\n  || true", "pytest || { echo no; }"):
            self.assertTrue(self.bad(run), run)
        for run in ("pytest || exit 1", "pytest || { echo no; exit 1; }", "pytest || rc=$?\nexit $rc",
                    "docker rm x || true\npytest", "# pytest || true\npytest", "echo 'pytest || true'",
                    "pip install pytest || true", "pytest --version || true",
                    "cat <<EOF\npytest || true\nEOF\npytest", "if pytest || true; then echo; fi",
                    "cargo insta test --accept || true"):
            self.assertFalse(self.bad(run), run)

    def test_pipe_and_shell(self):
        self.assertTrue(self.bad("pytest | tee log"))
        self.assertTrue(self.bad("go test ./... 2>&1 | tee log", step="        shell: sh\n"))
        self.assertFalse(self.bad("pytest | tee log", step="        shell: bash\n"))
        self.assertFalse(self.bad("set -o pipefail\npytest | tee log"))
        self.assertFalse(self.bad("set -euo pipefail\npytest | tee log"))
        self.assertFalse(self.bad("pytest | tee log", extra="    defaults: {run: {shell: bash}}\n"))
        self.assertFalse(self.bad("pytest | grep -q passed"))

    def test_errexit_off(self):
        self.assertTrue(self.bad("set +e\npytest\necho done"))
        self.assertTrue(self.bad("set +e\npytest; exit 0"))
        self.assertTrue(self.bad("pytest\necho done", step="        shell: bash {0}\n"))
        self.assertFalse(self.bad("set +e\npytest"))
        self.assertFalse(self.bad("set +e\npytest\nrc=$?\nset -e\necho $rc\nexit $rc"))
        # under `bash -e` a failing pytest stops the script before `exit 0`
        self.assertFalse(self.bad("pytest; exit 0"))

    def test_and_list(self):
        self.assertTrue(self.bad("pytest && echo ok\necho done"))
        self.assertFalse(self.bad("echo go\npytest && echo ok"))

    @unittest.skipUnless(os.path.exists("/bin/bash"), "no bash")
    def test_shell_claims_against_real_bash(self):
        def code(script, *flags):
            return subprocess.run(["/bin/bash", "--noprofile", "--norc", *flags, "-c", script],
                                  capture_output=True, timeout=10).returncode
        self.assertEqual(1, code("false; exit 0", "-e"))
        self.assertEqual(0, code("set +e; false; exit 0", "-e"))
        self.assertEqual(0, code("false | cat", "-e"))
        self.assertEqual(1, code("false | cat", "-eo", "pipefail"))
        self.assertEqual(0, code("false && true; echo done", "-e"))
        self.assertEqual(1, code("set +e; false", "-e"))

    def test_windows_default_shell_is_not_judged(self):
        text = workflow(job("pytest | tee log")).replace("ubuntu-latest", "windows-latest")
        self.assertEqual([], checks(text))

    def test_continue_on_error(self):
        step = "        id: s\n        continue-on-error: true\n"
        self.assertTrue(self.bad("pytest", step=step))
        self.assertFalse(self.bad("pytest", step=step + "      - run: test ${{ steps.s.outcome }} = success\n"))
        self.assertFalse(self.bad("echo hi", step=step))
        self.assertTrue(self.bad("pytest", extra="    continue-on-error: true\n"))
        self.assertFalse(self.bad("pytest", extra="    continue-on-error: ${{ matrix.experimental }}\n"))

    def test_experimental_leg_is_low(self):
        found = scan(workflow(job(name="test-tip", extra="    continue-on-error: true\n"))).findings
        self.assertEqual(["low"], [f["severity"] for f in found])

    def test_wrappers_need_a_word_boundary(self):
        self.assertEqual("docker scout cves x", ag.command_text(["docker", "scout", "cves", "x"]))
        self.assertTrue(self.bad("sudo env CI=1 uv run --locked pytest || true"))

    def test_scanner_commands(self):
        for run in ("trivy image x", "trivy fs --exit-code 0 .", "semgrep scan --config auto", "grype alpine",
                    "ruff check --exit-zero .", "checkov -d . --soft-fail", "docker scout cves x",
                    "zizmor --format sarif ."):
            self.assertTrue(self.bad(run), run)
        for run in ("trivy image --exit-code 1 x", "trivy image --exit-code=1 x", "semgrep ci",
                    "semgrep scan --error", "grype alpine --fail-on high", "ruff check .", "checkov -d .",
                    "docker scout cves --exit-code x", "trivy image --format cyclonedx x",
                    "trivy image x\ntrivy image --exit-code 1 x"):
            self.assertFalse(self.bad(run), run)

    def test_scanner_env_and_actions(self):
        self.assertFalse(self.bad("trivy image x", extra="    env: {TRIVY_EXIT_CODE: '1'}\n"))
        def action(uses, inputs):
            return "swallowed-failure" in checks(workflow(
                "  s:\n    runs-on: x\n    steps:\n      - uses: %s\n        with: %s\n" % (uses, inputs)))
        self.assertTrue(action("aquasecurity/trivy-action@v0", "{scan-type: fs}"))
        self.assertFalse(action("aquasecurity/trivy-action@v0", "{exit-code: 1}"))
        self.assertTrue(action("anchore/scan-action@v3", "{fail-build: false}"))
        self.assertFalse(action("anchore/scan-action@v3", "{image: x}"))
        self.assertTrue(action("bridgecrewio/checkov-action@v12", "{soft_fail: true}"))
        self.assertFalse(action("bridgecrewio/checkov-action@v12", "{directory: .}"))

    def test_sarif_upload_lowers_severity(self):
        text = workflow(job("trivy fs .", step="      - uses: github/codeql-action/upload-sarif@v3\n"))
        self.assertEqual(["low"], [f["severity"] for f in scan(text).findings])

    def test_composite_action(self):
        composite = "runs:\n  using: composite\n  steps:\n    - shell: sh\n      run: pytest || true\n"
        text = workflow("  t:\n    runs-on: x\n    steps:\n      - uses: ./.github/actions/t\n")
        found = scan({".github/workflows/ci.yml": text, ".github/actions/t/action.yml": composite}).findings
        self.assertEqual(".github/actions/t/action.yml:5", found[0]["where"])
        with checkout({".github/workflows/ci.yml": text, ".github/actions/t/action.yml": composite}) as root:
            self.assertIn("swallowed-failure", run_main([root, "--json"])[1])


GATE = workflow(job(name="a") + job(name="b") + "  all-green:\n    needs: [a, b]\n%s    runs-on: x\n    steps:\n      - run: %s\n")


class Gate(unittest.TestCase):
    def test_no_always(self):
        # reading the results is not enough: without a status function the gate is skipped on failure
        found = scan(GATE % ("", "test ${{ needs.a.result }} = success")).findings
        self.assertEqual(["gate-passes-on-failure"], [f["check"] for f in found])
        self.assertIn("no `if: always()`", found[0]["what"])

    def test_always_without_reading_results(self):
        self.assertEqual(["gate-passes-on-failure"], checks(GATE % ("    if: always()\n", "echo ok")))

    def test_good_gates(self):
        for extra, run in (
                ("    if: always()\n", "test '${{ contains(needs.*.result, 'failure') }}' = false"),
                ("    if: ${{ !cancelled() }}\n", "test ${{ needs.a.result }} = success"),
                ("    if: always()\n", "echo '${{ toJSON(needs) }}' | check"),
                ("    if: failure() || cancelled()\n", "exit 1"),
                ("    if: contains(needs.*.result, 'failure') && always()\n", "exit 1")):
            self.assertEqual([], checks(GATE % (extra, run)), extra + run)

    def test_ordinary_fan_in_job_is_not_a_gate(self):
        self.assertEqual([], checks((GATE % ("", "make bundle")).replace("all-green", "bundle")))


class Deploy(unittest.TestCase):
    def files(self, needs, extra="", run="kubectl apply -f k8s"):
        return workflow(job(name="unit") + job(run, name="ship", extra="    needs: %s\n%s" % (needs, extra))
                        + job("echo", name="build"))

    def test_missing_need(self):
        self.assertEqual(["deploy-without-test"], checks(self.files("[build]")))

    def test_direct_and_transitive_need(self):
        self.assertEqual([], checks(self.files("[unit]")))
        chain = self.files("[build]").replace("  build:\n", "  build:\n    needs: unit\n")
        self.assertEqual([], checks(chain))

    def test_always_ignores_the_result(self):
        self.assertEqual(["deploy-without-test"], checks(self.files("[unit]", "    if: always()\n")))
        good = "    if: always() && needs.unit.result == 'success'\n"
        self.assertEqual([], checks(self.files("[unit]", good)))

    def test_report_publisher_is_not_a_deploy(self):
        self.assertEqual([], checks(self.files("[build]", run="echo x").replace("ship:", "publish-report:")))

    def test_not_a_deploy(self):
        self.assertEqual([], checks(self.files("[build]", run="kubectl apply --dry-run=client -f k8s")))


# Shapes follow the REST docs for "Get a repository", "Get a branch" and "Get rules for a branch", and
# were compared with live responses for public repositories.
def api(required, rules=None, branch=None):
    return {"repos/o/r": {"default_branch": "main"},
            "repos/o/r/branches/main": branch or {"protected": True, "protection": {"required_status_checks": {
                "contexts": [c for c, _ in required],
                "checks": [{"context": c, "app_id": a} for c, a in required]}}},
            "repos/o/r/rules/branches/main?per_page=100&page=1": rules or []}


class Github(unittest.TestCase):
    text = workflow(job(name="unit"))

    def gh(self, data, text=None):
        return scan(text or self.text, gh="o/r", api=data)

    def test_required_and_present(self):
        self.assertEqual([], self.gh(api([("unit", 15368)])).findings)

    def test_required_but_missing(self):
        found = self.gh(api([("unit", 15368), ("gone", 15368)])).findings
        self.assertEqual(["required-check-missing"], [f["check"] for f in found])

    def test_other_app_is_not_judged(self):
        repo = self.gh(api([("unit", 15368), ("codecov/patch", 254)]))
        self.assertEqual([], repo.findings)
        self.assertIn("254", repo.not_checked[0]["reason"])

    def test_test_job_not_required(self):
        text = workflow(job(name="unit") + job("go test ./...", name="slow"))
        self.assertEqual(["check-not-required"], [f["check"] for f in self.gh(api([("unit", 15368)]), text).findings])

    def test_required_through_a_gate_and_matrix_and_reusable(self):
        gate = workflow(job(name="unit", extra="    strategy: {matrix: {v: [1, 2]}}\n") + job(name="slow")
                        + "  ok:\n    needs: [slow]\n    if: always()\n    runs-on: x\n    steps:\n"
                          "      - run: test ${{ needs.slow.result }} = success\n")
        self.assertEqual([], self.gh(api([("unit (1)", 15368), ("ok", 15368)]), gate).findings)
        files = {".github/workflows/called.yml": workflow(job(name="inner"), on="{workflow_call: {}}"),
                 ".github/workflows/ci.yml": workflow("  outer:\n    uses: ./.github/workflows/called.yml\n")}
        self.assertEqual([], self.gh(api([("outer / inner", 15368)]), files).findings)

    def test_ruleset_required_check(self):
        rules = [{"type": "required_status_checks", "parameters": {"required_status_checks": [
            {"context": "gone", "integration_id": 15368}]}}]
        self.assertIn("required-check-missing", [f["check"] for f in self.gh(api([("unit", 15368)], rules)).findings])

    def test_nothing_required(self):
        self.assertEqual(["check-not-required"], [f["check"] for f in self.gh(api([])).findings])

    def test_required_job_with_if_and_path_filter(self):
        skipped = workflow(job(name="unit", extra="    if: github.actor != 'x'\n"))
        self.assertIn("required-check-skippable", [f["check"] for f in self.gh(api([("unit", 15368)]), skipped).findings])
        filtered = workflow(job(name="unit"), on="{push: {}, pull_request: {paths: ['src/**']}}")
        found = self.gh(api([("unit", 15368)]), filtered).findings
        self.assertIn("Pending", found[0]["why"])

    def test_permission_error_is_not_checked_not_a_pass(self):
        data = {"repos/o/r": {"default_branch": "main"}}
        data["repos/o/r/branches/main"] = (403, "gh: Resource not accessible (HTTP 403)")
        data["repos/o/r/rules/branches/main?per_page=100&page=1"] = (403, "gh: Resource not accessible (HTTP 403)")
        repo = self.gh(data)
        self.assertEqual([], repo.findings)
        reasons = " ".join(n["reason"] + n["what"] for n in repo.not_checked)
        self.assertIn("403", reasons)
        self.assertIn("incomplete", reasons)

    def test_one_forbidden_call_alone_is_still_reported(self):
        data = api([("unit", 15368)])
        data["repos/o/r/branches/main"] = (403, "gh: Forbidden (HTTP 403)")
        repo = self.gh(data)
        self.assertIn("branch protection of main", [n["what"] for n in repo.not_checked])

    def test_paged_rules(self):
        data = api([("unit", 15368)])
        data["repos/o/r/rules/branches/main?per_page=100&page=1"] = [{"type": "deletion"}] * 100
        data["repos/o/r/rules/branches/main?per_page=100&page=2"] = [{"type": "required_status_checks", "parameters": {
            "required_status_checks": [{"context": "gone", "integration_id": 15368}]}}]
        self.assertEqual(["required-check-missing"], [f["check"] for f in self.gh(data).findings])

    def test_write_commands_are_refused(self):
        def runner(*a, **k):
            raise AssertionError("a command was started")
        ok = ["gh", "api", "--method", "GET", "repos/o/r"]
        for args in (ok + ["-f", "a=b"], ok + ["-F", "a=b"], ok + ["--input", "x"],
                     ["gh", "api", "--method", "POST", "repos/o/r"], ["gh", "api", "--method", "DELETE", "repos/o/r"],
                     ["gh", "pr", "create"], ok[:4] + ["graphql"], ok[:4] + ["repos/o/r/issues"],
                     ok[:4] + ["repos/o/r/branches/../../../x"], ok[:4] + ["repos/o/r -f a=b"]):
            with self.assertRaises(ag.Refused, msg=args):
                ag.run_gh(args, runner)


class Hostile(unittest.TestCase):
    """Crafted workflow files must neither hang nor crash the scan."""

    def timed(self, text):
        start = time.perf_counter()
        with checkout({".github/workflows/ci.yml": text}) as root:
            code, out = run_main([root, "--json"])
        self.assertLess(time.perf_counter() - start, 5)
        return code, json.loads(out)

    def test_patterns_are_linear(self):
        flags, words = " --a" * 40, "_a" * 40
        start = time.perf_counter()
        for command in ("npm" + flags + " x", "coverage run" + flags + " x", "make test" + words + ".",
                        "tests" + words + ".", "npx" + flags + " x", "uv run" + flags + " x"):
            ag.classify(ag.command_text(command.split()))
        self.assertLess(time.perf_counter() - start, 2)
        for command in ("npm run --silent test", "make test_unit", "bash run_tests_all.sh", "coverage run --branch -m pytest"):
            self.assertIsNotNone(ag.classify(ag.command_text(command.split())), command)

    def test_alias_bomb_and_self_reference_are_not_checked(self):
        levels = ['x0: &a0 ["x","x","x","x","x","x","x","x","x"]']
        levels += ["x%d: &a%d [%s]" % (i, i, ",".join(["*a%d" % (i - 1)] * 9)) for i in range(1, 12)]
        merge = ["m0: &m0 {k: v}"] + ["m%d: &m%d {<<: [%s]}" % (i, i, ",".join(["*m%d" % (i - 1)] * 9))
                                      for i in range(1, 12)]
        for text in ("\n".join(levels) + "\n" + workflow(job()), "\n".join(merge) + "\n" + workflow(job()),
                     workflow(job(extra="    env: &e {A: *e}\n"))):
            code, data = self.timed(text)
            self.assertEqual(2, code)
            self.assertIn("alias", data["not_checked"][0]["reason"])

    def test_small_aliases_still_work(self):
        code, data = self.timed("x: &e {A: b}\n" + workflow(job("pytest || true", extra="    env: *e\n")))
        self.assertEqual((0, 1), (code, len(data["findings"])))

    def test_long_run_script_is_cut_and_reported(self):
        text = workflow(job("pytest || true")).replace("pytest || true", "|\n          pytest || true\n"
                                                       + "          pytest\n" * 20000)
        code, data = self.timed(text)
        self.assertEqual(0, code)
        self.assertIn("longer than", data["not_checked"][0]["reason"])
        self.assertTrue(data["findings"])


class Program(unittest.TestCase):
    def test_demo_has_every_kind_and_leaves_the_healthy_job_alone(self):
        code, out = run_main(["--demo", "--json"])
        data = json.loads(out)
        self.assertEqual(0, code)
        self.assertTrue(data["demo"])
        self.assertEqual({"off-on-default-branch", "skipped-passes", "draft-never-checked", "swallowed-failure",
                          "gate-passes-on-failure", "deploy-without-test", "required-check-missing",
                          "required-check-skippable", "check-not-required"}, {f["check"] for f in data["findings"]})
        self.assertNotIn("healthy", out)
        self.assertTrue(data["not_checked"])
        self.assertEqual({"tool", "version", "demo", "findings", "not_checked"}, set(data))
        self.assertIn("DEMO DATA", run_main(["--demo"])[1])

    def test_exit_codes(self):
        with checkout({".github/workflows/ci.yml": workflow(job("pytest || true"))}) as root:
            self.assertEqual(0, run_main([root])[0])
            self.assertEqual(1, run_main([root, "--fail-on", "high"])[0])
        with checkout({".github/workflows/ci.yml": workflow(job())}) as root:
            self.assertEqual(0, run_main([root, "--fail-on", "low"])[0])
        with checkout({"README.md": "x"}) as root:
            self.assertEqual(2, run_main([root])[0])
        self.assertEqual(2, run_main(["/no/such/folder"])[0])

    def test_folder_of_repositories_and_line_numbers(self):
        files = {"one/.github/workflows/ci.yml": workflow(job("pytest || true")),
                 "two/.github/workflows/ci.yml": workflow(job())}
        with checkout(files) as root:
            data = json.loads(run_main([root, "--json"])[1])
        self.assertEqual(["one/.github/workflows/ci.yml:7"], [f["where"] for f in data["findings"]])

    def test_default_branch_read_from_git(self):
        files = {".github/workflows/ci.yml": workflow(job(), on="{push: {branches: [trunk]}, pull_request: {}}"),
                 ".git/refs/remotes/origin/HEAD": "ref: refs/remotes/origin/trunk\n"}
        with checkout(files) as root:
            self.assertEqual([], json.loads(run_main([root, "--json"])[1])["findings"])

    def test_unparseable_and_unreadable_files_are_not_checked(self):
        with checkout({".github/workflows/bad.yml": "a: [", ".github/workflows/ci.yml": workflow(job())}) as root:
            code, out = run_main([root, "--json"])
            self.assertIn("could not parse", json.loads(out)["not_checked"][0]["reason"])
            real_open = open

            def denied(path, *a, **k):
                if str(path).endswith("ci.yml"):
                    raise PermissionError(13, "denied")
                return real_open(path, *a, **k)

            with mock.patch("builtins.open", denied):
                code, out = run_main([root, "--json"])
            self.assertEqual(2, code)
            self.assertIn("PermissionError", out)

    def test_symlink_out_of_the_repository_is_not_read(self):
        with checkout({"secret.yml": "x", "repo/.github/workflows/ci.yml": workflow(job())}) as root:
            os.symlink(os.path.join(root, "secret.yml"), os.path.join(root, "repo/.github/workflows/s.yml"))
            out = run_main([os.path.join(root, "repo"), "--json"])[1]
            self.assertIn("symlink", out)

    def test_control_characters_are_stripped(self):
        text = workflow(job("pytest || true", extra='    name: "a\\e[31mred\\u202Eb"\n'))
        with checkout({".github/workflows/ci.yml": text}) as root:
            for args in ([root], [root, "--json"]):
                out = run_main(args)[1]
                self.assertNotIn("\x1b", out)
                self.assertNotIn("\u202e", out)
                self.assertNotIn("\\u001b", out)
                self.assertNotIn("\\u202e", out)
                self.assertIn("red", out)

    def test_literal_credentials_are_not_printed(self):
        fake = "ghp_" + "a" * 36
        text = workflow(job("snyk test --token=abcdef123456 %s || true" % fake))
        with checkout({".github/workflows/ci.yml": text, ".github/workflows/bad.yml": "password: [hunter2222"}) as root:
            out = run_main([root, "--json"])[1]
        for secret in ("abcdef123456", fake, "hunter2222"):
            self.assertNotIn(secret, out)
        self.assertIn("[hidden]", out)

    def test_text_fits_80_columns_and_has_no_color_off_a_terminal(self):
        out = run_main(["--demo"])[1]
        self.assertNotIn("\x1b", out)
        self.assertLessEqual(max(len(line) for line in out.splitlines()), 80)


if __name__ == "__main__":
    unittest.main()
