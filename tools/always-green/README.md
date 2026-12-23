# always-green

Finds GitHub Actions checks that are green because they never really ran.

A skipped job counts as a pass. So does a test with `|| true` after it, or a scanner that always exits 0. This reads your workflow files and tells you which jobs can't fail.

    uv run always-green.py --demo
    uv run always-green.py path/to/repo

It needs PyYAML, which `uv` gets for you. It only reads the files. Add `--gh owner/repo` to compare with the checks your branch rules require.

The list of checks and the cases it misses are in [DETAILS.md](DETAILS.md).
