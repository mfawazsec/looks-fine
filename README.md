# looks-fine

Small Python scripts for security, cloud and AI agent work. Mostly they look at something that seems fine and tell you if it really is.

Each folder stands on its own, so take the one you need and ignore the rest. Nearly all of them have a `--demo` with fake data. Try that first, it needs no login.

**For AI agents**

- [agent-memory](tools/agent-memory) gives Claude Code a memory made of markdown files
- [agent-guards](tools/agent-guards) lets it look around your cloud without changing anything
- [one-time-login](tools/one-time-login) lets it start a login that only you can finish
- [who-woke-it](tools/who-woke-it) counts what keeps waking Claude Code up, and the tokens each cause uses

**For your cloud**

- [still-here](tools/still-here) lists what someone who left can still open
- [log-to-nowhere](tools/log-to-nowhere) checks if you'd still have the logs from 60 days ago
- [k8s-weak-spots](tools/k8s-weak-spots) finds pods that won't survive the next node upgrade

**For your code**

- [frozen-loop](tools/frozen-loop) finds the call that freezes your async service
- [mask-check](tools/mask-check) tries to get a password past your log masking
- [pool-leak](tools/pool-leak) finds settings that leak between services through PgBouncer
- [always-green](tools/always-green) finds CI checks that can't fail

**For fun**

- [motion-kit](tools/motion-kit) makes looping videos out of Python

## Getting one

    git clone https://github.com/mfawazsec/looks-fine
    cd looks-fine/tools/still-here
    python3 still-here.py --demo

You need Python 3.9 or newer. Only `always-green` and `motion-kit` need a package, and `uv run` fetches it.

The scripts only read from your cloud accounts. When something should be removed they print the command and leave the rest to you. I wrote them with a lot of help from Claude and tested them on macOS, so if one gets something wrong on your setup, open an issue.

MIT licensed.
