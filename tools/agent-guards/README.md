# agent-guards

Five hooks for Claude Code that I run so an AI agent can look around my cloud accounts without changing anything.

The main one is `read_only_cloud.py`. It splits a command the way a shell would, looks at the word that actually runs, and opens up `bash -c`, `xargs`, `find -exec` and `kubectl exec` to check what's inside. If it doesn't recognise the verb, or can't tell what will run, the answer is no.

| | |
|---|---|
| `read_only_cloud.py` | lets gcloud, aws, az, kubectl, bq and terraform read, and nothing else |
| `go_ahead.py` | no push, mail or upload unless your last message says "go ahead", and no script it can't read |
| `cost_cap.py` | no BigQuery query without a byte limit |
| `repeat_mistake.py` | stops the mistakes you list in a small JSON file |
| `before_compact.py` | saves your prompts and commands before the context is squeezed |

See them work first:

    python3 selftest.py

That's 196 cases, and it prints what each guard decides. 180 come out right and 16 are gaps I know about, mostly things like a script run by path. So give the agent a read-only login as well. This is a seat belt.

To install, copy the ones you want into `.claude/hooks/` and take the matching block from [DETAILS.md](DETAILS.md).
