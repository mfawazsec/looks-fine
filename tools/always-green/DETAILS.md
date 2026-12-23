# always-green

Finds GitHub Actions pipelines that are green because the check never really ran.

## What it finds

- `off-on-default-branch`: a test, lint or security job that its `if:` or triggers switch off on the default branch.
- `skipped-passes`: a check job skipped on an ordinary pull request, which GitHub reports as Success.
- `draft-never-checked`: a job that skips drafts in a workflow without `ready_for_review`.
- `swallowed-failure`: `continue-on-error`, `|| true`, `set +e`, a pipe without pipefail, or a scanner that exits 0.
- `gate-passes-on-failure`: an "all checks passed" job without `if: always()`, or one that never reads `needs.*.result`.
- `deploy-without-test`: a deploy job that does not need any test job in its workflow.
- With `--gh`: `required-check-missing`, `required-check-skippable`, `check-not-required`.

A job counts as a check because of a command (`pytest`, `go test`, `semgrep`) or a known action. Only if there is neither is the job name used. Each finding says which.

## Quick start

Needs Python 3.9 or newer and PyYAML. `uv` installs PyYAML for you; otherwise `python3 -m pip install pyyaml`.

    uv run always-green.py --demo
    uv run always-green.py path/to/repo          # or a folder of repositories
    uv run always-green.py . --gh OWNER/REPO     # also reads required checks
    uv run always-green.py . --fail-on high      # for CI

`--json` prints one JSON object. Exit codes: 0 finished, 1 finding at or above `--fail-on`, 2 could not run.

## Sample output (from `--demo`)

    HIGH  gate-passes-on-failure
      .github/workflows/ci.yml:29
      Gate job `all-green` needs 3 jobs but has no `if: always()`.
      Why: When a needed job fails the gate is skipped, and a skipped job reports
           Success to a required check.
      Fix: Add `if: always()` and fail unless every `needs.*.result` is success (or
           skipped on purpose).

## Permissions

Without `--gh`, only read access to the files. It runs nothing from the repository.
With `--gh`, a signed-in `gh` that can read the repository. It only sends `gh api --method GET` to the repository, branch and branch rules endpoints. Settings it cannot read are listed as not checked.

## Blind spots and known false positives

- Step-level `if:` is not evaluated, only job-level.
- Only simple `if:` forms are decided. Where the answer matters and cannot be decided, the job is listed as not checked.
- Shell is read with a small splitter, not a shell parser. Checks hidden inside scripts, Makefiles, `docker run` or third-party reusable workflows are not seen.
- Only the common test, lint and security tools are recognised. A job recognised by name alone can be something else.
- Pull-request-only testing is reported as `low` even when branch rules make it safe.
- A job that is meant to be allowed to fail (an upcoming compiler, a snapshot updater) is still reported.
- With SARIF upload, a scanner that exits 0 is reported as `low`: the gate may be code scanning merge protection, which this tool does not read.
- A required status reported by an outside service without an app id looks like a missing job.
- Organization rulesets can require workflows. GitHub documents that there "Any filters you specify for the supported events are ignored", including `types`. This cannot be seen in the workflow file. That sentence is on the Enterprise Cloud and Server versions of the page, not the Free, Pro and Team one.
- Not confirmed: the default shell inside `container:` jobs (treated as having no pipefail), and the draft case was not reproduced on a live repository. It follows from the documented default activity types.

## Measured on public repositories

The workflow folders of fastapi/fastapi, vitejs/vite, prometheus/prometheus, astral-sh/ruff, grafana/k6 and psf/requests, without `--gh`, December 2026.

- First run: 7 findings, 2 false (jobs that publish a report comment were taken for deploys).
- After recognising more commands, 2 more false findings appeared (a snapshot updater).
- After tuning: 6 findings, all `low`, 6 accurate, 0 false. At least 4 of them look deliberate.

The tool was tuned on these repositories, so this is not an estimate for yours. Missed problems were not measured.

## How it compares

- [actionlint](https://rhysd.github.io/actionlint/) checks syntax, types, `needs` wiring and constant `if:` such as `if: false`. It does that better; run it.
- [zizmor](https://docs.zizmor.sh/audits/), [octoscan](https://github.com/synacktiv/octoscan) and [poutine](https://github.com/boostsecurityio/poutine) look for injection, permissions, pinning and `if:` that is always true. Not repeated here.
- [OpenSSF Scorecard](https://github.com/ossf/scorecard/blob/main/docs/checks.md) checks that tests ran on recent pull requests, that SAST is present, and that the branch requires status checks.

This adds: whether a check can actually turn red, and whether a red one blocks anything.

## Sources

- Skipped job reports Success: [control jobs with conditions](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-jobs-with-conditions): "A job that is skipped will report its status as \"Success\"."
- Filtered workflow stays pending, and dependent jobs: [troubleshooting required status checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)
- `needs`, shells and pipefail: [workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax). Unspecified shell is `bash -e {0}`; `shell: bash` is `bash --noprofile --norc -eo pipefail {0}`.
- Draft pull requests: [events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request)
- Rulesets ignoring filters: [troubleshooting rules](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/troubleshooting-rules)
- `null == false` on push events: [expressions](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions)
- Required checks: [branches API](https://docs.github.com/en/rest/branches/branches), [rules API](https://docs.github.com/en/rest/repos/rules)
- Exit codes: [Trivy](https://trivy.dev/docs/latest/configuration/others/), [trivy-action](https://github.com/aquasecurity/trivy-action), [Semgrep](https://docs.semgrep.dev/cli-reference), [Grype](https://oss.anchore.com/docs/reference/grype/cli/), [scan-action](https://github.com/anchore/scan-action/blob/main/action.yml), [zizmor](https://docs.zizmor.sh/usage/), [checkov](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html), [checkov-action](https://github.com/bridgecrewio/checkov-action/blob/master/action.yml), [Docker Scout](https://docs.docker.com/reference/cli/docker/scout/cves/), [Ruff](https://docs.astral.sh/ruff/linter/), [Flake8](https://flake8.pycqa.org/en/latest/user/options.html), [Bandit](https://bandit.readthedocs.io/en/latest/man/bandit.html), [golangci-lint](https://golangci-lint.run/docs/configuration/cli/)
- `pylint --exit-zero` and `tfsec --soft-fail` were not checked against vendor pages.
- `; exit 0` does not hide a failure under `bash -e`; it does after `set +e`. Measured in the tests.

## Tests

    uv run --python 3.9 --with pyyaml python -m unittest test_always_green
