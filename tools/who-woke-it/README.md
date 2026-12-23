# who-woke-it

Every time the model wakes up, it reads the whole conversation again. This shows what woke it, and how many tokens each cause used.

It reads the session files Claude Code already keeps on your disk. For each reply it looks at what came right before it. That could be you, a tool result, a hook or a background agent. A reply written over several lines is counted once.

    python3 who-woke-it.py --demo
    python3 who-woke-it.py              # last 7 days
    python3 who-woke-it.py --days 30

One file, Python 3.9 or newer, nothing to install. It prints counts, never what you typed. It sends nothing and writes nothing.

Most of those tokens are cached reads. A cached read is not priced like a fresh one, so these counts are not your bill. No prices are given.

ccusage, cc-token-usage and others already report usage by day, session or subagent. Use them for that. This one asks what woke the model.

Causes, sample output and limits are in [DETAILS.md](DETAILS.md).
