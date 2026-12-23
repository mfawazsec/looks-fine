# still-here

Someone left. Give it their work email and it lists what they can still open in Google Cloud, AWS, Azure and GitHub, with the command to remove each one.

    python3 still-here.py --demo
    python3 still-here.py alex@example.com --github-user alex-gh

The demo is a made-up leaver with 29 doors still open, and needs no login. For the real thing it uses whichever of `gcloud`, `aws`, `az` and `gh` you're signed in to.

It never runs the removal commands, that part is yours. And read the "not checked" list at the end, because it can't see keys someone downloaded or passwords they remember.

The permissions it needs are in [DETAILS.md](DETAILS.md).
