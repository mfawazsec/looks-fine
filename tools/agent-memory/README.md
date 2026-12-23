# agent-memory

A memory for Claude Code, made of plain markdown files and three hooks. There's no database, and the hooks never touch the network.

- When a session opens, Claude gets a short map with your newest notes and what's still unfinished.
- When your message has an ID in it, like `TICKET-1234`, Claude gets the paths of the notes that mention it. It opens the ones it wants.
- When Claude has done a fair bit of work, it gets asked if anything is worth keeping, and is told that the usual answer is no.

Try it on made-up notes, then put it in a project:

    python3 agent-memory.py --demo
    python3 agent-memory.py install --dir ~/my-project

That adds the hooks to `.claude/settings.json` and keeps what's already there. `uninstall` takes them out again and never touches your notes.

My own notes are in an Obsidian vault. For that, add `--notes ~/Vault/agent`.

It finds notes by exact ID and nothing smarter, so put the ID in the note. Changing what an ID looks like, and the other settings, are in [DETAILS.md](DETAILS.md).
