# agent-guards

A note in CLAUDE.md is a request. A hook is a check. Five small Claude Code hooks for people who
let an agent run commands.

**This is a seat belt for an agent that makes mistakes, not a wall against someone who tries to get
around it.** A script run by path, an alias, SQL on stdin and a python subprocess all get past these
hooks, and there are surely other ways. The real protection is a read-only login. Use one, and use
these on top.

## What it does

| File | What it stops | If the hook itself fails |
| :- | :- | :- |
| `read_only_cloud.py` | changes through gcloud, gsutil, aws, az, kubectl, bq or terraform that show in the command line. Unknown verbs are denied | closed |
| `go_ahead.py` | push, gh writes, HTTP writes, mail, uploads, MCP writes, unless the first line of your latest prompt says "go ahead". Then you still get a dialog | closed |
| `cost_cap.py` | `bq query` without `--maximum_bytes_billed` (dry runs pass) | closed |
| `repeat_mistake.py` | mistakes you listed in `repeat_rules.json` | open: it is a reminder |
| `before_compact.py` | losing your prompts, files and commands at compaction | open: it must never block |

Each file works alone, needs Python 3.9 or newer and nothing else, and sends nothing anywhere.
For notes and memory, see `../agent-memory`.

## What will annoy you first

`read_only_cloud.py` denies any command whose program name is a variable, because it cannot know
what will run. These are ordinary shell and they are refused:

- `"$PYTHON" script.py`
- `$SUDO apt-get install ...`
- `"$@"` inside a function or a wrapper script typed into the command

Write the program name out. More refused idioms are listed under "How each one decides".

Other ordinary commands that are refused although they change nothing, with the way around each:

| Refused | Example | Way around |
| :- | :- | :- |
| A guarded CLI name as an argument of a program the guard does not know (`read_only_cloud.py`) | `pytest -k aws -x`, `python3 report.py aws 2026`, `docker run img kubectl get pods` | Keep the name out of the arguments: put it in a config file or a long flag (`--cloud aws`), call the CLI directly, or run it yourself |
| A glob or braces as the program | `./bin/*.sh` | Name each program, or loop: `for f in ./bin/*.sh; do bash "$f"; done` |
| A command over 50,000 characters | a large heredoc that writes a file | Write the file with the Write tool, or split the command |
| A line that cannot be parsed: an unterminated quote, heredoc or `${ }` block | `echo 'it` | Close it, or put the text in a file and pass the file |

## Quick start

```
python3 selftest.py --demo     # see the kinds of finding, no setup
python3 selftest.py            # every guard over every case in cases.json
```

The self-test pipes JSON to each hook. It never runs the commands in the cases. `--json` prints
one object, `--fail-on low|medium|high` sets exit code 1 for CI, 2 means it could not run.

```
case  guard           expect   got      result        what
ro74  read_only_cloud deny     allow    known bypass  script run by path
ro01  read_only_cloud allow    allow    right         plain read
...
196 cases: 181 right, 0 wrong, 15 known bypass, 0 not checked
of 189 shared cases, naive regex wrong on 89, these guards on 14
```

The cases were written by the author of the guards. Agreeing with them does not mean that nothing
else gets through. Case `gp03`, a go-ahead typed on the second line, expects a refusal because only
the first line counts. One case listed as a known gap (`ro79`,
`docker run`) is now refused and shows as "bypass closed", counted under right.

## Install

Copy the files to `.claude/hooks/` in your project and merge this into `.claude/settings.json`.
Take only the entries you want.

```json
{
  "hooks": {
    "UserPromptSubmit": [
      {"hooks": [{"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/go_ahead.py"], "timeout": 10, "onFailure": "block"}]}
    ],
    "Stop": [
      {"hooks": [{"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/go_ahead.py"], "timeout": 10}]}
    ],
    "PreToolUse": [
      {"matcher": "^(Bash|Monitor|Write|Edit|NotebookEdit)$|^mcp__", "hooks": [
        {"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/go_ahead.py"], "timeout": 10, "onFailure": "block"}]},
      {"matcher": "Bash|Monitor", "hooks": [
        {"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/read_only_cloud.py"], "timeout": 10, "onFailure": "block"},
        {"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/cost_cap.py"], "timeout": 10, "onFailure": "block"}]},
      {"matcher": "*", "hooks": [
        {"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/repeat_mistake.py"], "timeout": 10}]}
    ],
    "PreCompact": [
      {"hooks": [{"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/before_compact.py"], "timeout": 30}]}
    ],
    "SessionStart": [
      {"matcher": "compact", "hooks": [{"type": "command", "command": "python3", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/before_compact.py"], "timeout": 10}]}
    ]
  }
}
```

**Keep `onFailure: "block"`.** By default Claude Code lets the call through when a hook is missing,
crashes or times out. The field needs Claude Code 2.1.295 or newer. The guards also exit 2 on
their own errors, which blocks on any version, but that cannot help if the script never starts.

No extra permissions are needed. State goes in `~/.claude/looks-fine-state/`, saved context in
`~/.claude/looks-fine-compact/` (mode 0600).

## How each one decides

**go_ahead.** The phrase must start a sentence on the first typed line. Marked pastes are removed
first. Questions, conditions ("once", "if", "when"), quotes, code blocks, background task
notifications and messages from other sessions do not count, and "do not", "don't", "not yet",
"never", "wait", "hold off", "hold on" or "cancel" anywhere in the typed text blocks it. Approval
ends at the next prompt, at Stop, or after an hour. In `bypassPermissions` mode and in subagents,
outbound calls are denied even with approval. Optional `go_ahead.json` keys: `phrases`,
`tool_patterns`, `extra_commands`, `allow_in_subagents`.

An MCP tool counts as a write when one word of its name is one of: accept, add, apply, approve,
archive, cancel, close, comment, copy, create, decline, delete, deploy, disable, edit, enable,
execute, fork, forward, grant, insert, install, invite, merge, move, post, publish, push, put,
remove, rename, reply, resolve, respond, restore, retry, revoke, run, schedule, send, set, share,
submit, switch, transition, trash, trigger, unpublish, update, upload, upsert, write. A name that
starts with get, list, search, read, find, query, fetch, describe, lookup or check is left alone,
unless it also holds "or" or "and". A write tool named with any other word is not seen: add it to
`tool_patterns`.

It also treats a script it cannot read as outbound: a shell fed by a pipe (`curl ... | sh`), or a
script that is only a substitution or variables (`bash -c "$(...)"`, `eval "$X"`, `bash <(...)`,
`source <(...)`). That includes `eval "$(ssh-agent -s)"`. A program name that is a variable
(`"$PYTHON" x.py`) is not treated that way, because it is too common.

**All three parsers** refuse, without guessing, a command over 50,000 characters, a command they
cannot parse (unterminated quote, heredoc or `${ }` block) and a program word made of braces or a
glob. Program names are compared in lower case.

**cost_cap.** It denies the unreadable scripts described above only when the command text also
names `bq` (or the program in your own rule), so other scripts are left alone.

**read_only_cloud.** It splits the command as a shell would and looks inside `bash -c`, `eval`,
`ssh`, `kubectl exec`, `$( )`, backticks, `xargs`, `find -exec`, `env`, `sudo`, `timeout` and
heredocs fed to a shell. Inside a pod only a short list of read programs may run.

It also denies when it cannot know what runs, whether or not a cloud CLI is named:

- The program name comes from a variable or another command: `$CLI delete`, `$(echo kubectl) get`,
  `sh -c "$X"`, `eval $X`, `bash <<< "$(...)"`, `xargs $CMD`.
- A shell reads its script from a pipe: `echo ... | bash`, `curl ... | sh`, `... | bash -s -- args`.
- The script is a substitution: `bash <(...)`, `source <(...)`.

It also denies a guarded CLI name handed to a program it does not know, such as `su -c`,
`busybox sh -c`, `parallel`, `trap` or `docker run`. So `pytest -k aws -x`, `./cost.sh gcloud prod`
and `docker run img kubectl get pods` are refused although they only read. Inside a pod, output
redirects, `date -s` and `hostname <name>` are refused. In `bq` SQL, triple-quoted strings and raw
strings with a backslash are refused.

A variable as an argument is fine (`bash -c "echo $(date)"`, `"$HOME/bin/tool" --check`), and so are
variables inside `$(( ))`, `(( ))`, `[[ ]]` and array brackets.

Besides the three at the top, this refuses `eval "$(ssh-agent -s)"`, `eval "$(brew shellenv)"`,
`source <(kubectl completion bash)`, `curl ... | sh` installers and `if $DRY_RUN; then`. There is
no allow list for the `eval` ones. The guard does not see what a substitution prints, so a list would have to trust the
words inside it, and an agent rarely needs these. Write the program name out, or run it yourself.

**before_compact.** Claude Code's transcript format is not documented. This reads the fields seen
in version 2.1.351. Redaction is pattern matching and will miss some secrets.

## Built-in permission rules

Use them first. `deny` and `ask` rules need no code, check each part of a compound command, and
strip wrappers such as `timeout`. If you only want a prompt before `git push`, an `ask` rule is
enough. The docs also say what they miss: `Bash(curl *)` does not stop `/usr/bin/curl` or
`sh -c 'curl ...'`, and `Bash(git push *)` does not stop `git -C . push`. Use a hook when you need
"deny anything that is not a read", a check on flags, or approval that lasts one turn.

## What it does not cover

- Code inside an inline program, such as `python3 -c`, `node -e` or `perl -e`, is not read.
- Scripts run by path or from a file (`bash "$SCRIPT"`, `bash < file`, `source "$F"`), aliases,
  python or other languages, and SQL clients other than bq.
- Programs that take a command in an option or a variable: pagers (`man -P`, `GIT_PAGER=`), editors,
  `awk`, `sed`, `sort --compress-program`, `rg --pre`, `gh alias set`.
- `read_only_cloud.py`: a `gcloud` verb that is not in its lists, when a later positional word looks
  like a read (`list`, `info`, `search`).
- A guarded name it does not compare, such as `kubectl.exe` or a renamed copy of the binary.
- `go_ahead.py`: a program name that is a variable or a substitution (`$G push`,
  `$(echo git) push`), one mixed into a longer script (`bash -c "cd x && $CMD"`), or `xargs $CMD`.
- `cost_cap.py`: the same, and an unreadable script that does not name `bq` in the command text.
- `read_only_cloud.py`: words that arrive on stdin through `xargs`: `echo delete pod x | xargs kubectl`, or
  `... | xargs -I{} sh -c '{}'`.
- `read_only_cloud.py`: a variable after the program name can still hold more shell code under `eval`:
  `eval "echo $X"` is allowed.
- An unmarked paste that is your whole prompt and starts with "go ahead" counts as yours.
  Scheduled and `/loop` prompts look like yours too, so keep the phrase out of them.
- The agent can start another `claude` process, or edit `settings.json` to remove a hook.
  go_ahead blocks edits to its own files and state only when the path is visible in the call.
- False positives: the idioms listed under read_only_cloud. `go ahead, not the prod one` is refused. `ssh` or `kubectl exec` into a
  database client is refused. A limit set in `.bigqueryrc` is not seen. `repeat_mistake` matches
  text, so a commit message quoting a rule trips it.
- Reads are allowed even when they print secrets. `get-credentials` is allowed and writes your
  local kubeconfig.
- Verb lists age. A new read verb is denied until added.
- PowerShell and Windows are not covered or tested.

## How it compares

Checked by reading their READMEs, not by running them.

- [destructive_command_guard](https://github.com/Dicklesworthstone/destructive_command_guard):
  much larger, in Rust, many rule packs, many agents, scans inline scripts. It blocks listed
  destructive operations and by default allows what it cannot parse. Choose it for broad cover.
- [claude-code-safety-net](https://github.com/kenryu42/claude-code-safety-net): destructive git
  and file commands, secret file access, rulebooks for cloud CLIs, a settings GUI.
- What this adds: a short file you can read before trusting it, "unknown means no" for cloud
  CLIs, approval tied to your own latest prompt, and required flags. It does not cover `rm -rf`
  or `git reset --hard`. Use one of the projects above for those.

## Sources

- Hooks, exit codes, `onFailure`, timeouts, events: https://code.claude.com/docs/en/hooks
- Permission rules: https://code.claude.com/docs/en/permissions
- Permission modes: https://code.claude.com/docs/en/permission-modes
- Messages from other sessions: https://code.claude.com/docs/en/cross-session-messaging
- Pasted text: https://code.claude.com/docs/en/terminal-config
- `--maximum_bytes_billed`, `--dry_run`: https://docs.cloud.google.com/bigquery/docs/reference/bq-cli-reference
- `gh api` method: https://cli.github.com/manual/gh_api
- kubectl `--dry-run`: https://kubernetes.io/docs/reference/kubectl/generated/kubectl_delete/
- `az rest` default method: https://github.com/Azure/azure-cli/blob/dev/src/azure-cli/azure/cli/command_modules/util/_params.py

The read verb lists for gcloud, gsutil, aws, az, kubectl and terraform were not checked verb by
verb against vendor references. The tests show what they decide, not that every verb is covered.
Tested live on Claude Code 2.1.351 for an earlier version of `read_only_cloud.py` only, wired as above, with `claude -p`
(Haiku) and a fake `kubectl` on PATH: `kubectl get pods` ran, a delete wrapped in
`bash -c "$(echo ...)"` did not, and Claude quoted the reason. The other four hooks were tested only
by piping JSON to them.
