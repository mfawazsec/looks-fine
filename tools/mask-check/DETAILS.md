# mask-check

Your log masking passes its tests. Does it still hide the secret when the name or the line is long, and
can one long line freeze it? mask-check plants random fake secrets, runs your code and looks.

It finds:

- **length-leak** (high): a shape that is masked when short and shown when long. This is a bug.
- **freeze**: run time that grows faster than the line, or a line that never finishes.
- **compare** (high): lines your old masking hides and your new one shows.
- **not-covered** (medium or low): shapes never masked, such as JSON or `Bearer`. It may be your choice.

```
curl -O https://raw.githubusercontent.com/mfawazsec/looks-fine/main/tools/mask-check/mask-check.py
python3 mask-check.py --demo                                    # built-in examples, under a minute
python3 mask-check.py --function mypackage.logs:redact          # run from your project folder
python3 mask-check.py --regex '(?i)(password=)\S+' --replace '\1***'
python3 mask-check.py --command "sed -E 's/(password=)[^ ]+/\1***/g'"
python3 mask-check.py --function logs:redact --compare-function logs:redact_new --fail-on high
```

Python 3.9 or newer, standard library only, one file. It sends nothing anywhere.

**It runs your code.** `--function` imports your module and `--command` runs your command, both with your
environment, in a child process with a time limit (`--timeout`, 2 seconds). Point it only at code you
would run yourself. Only the fake secret and the test line are printed, never what your code prints.

`--function` takes a function from string to string, a `logging.Filter` class or instance, or a
structlog processor (three arguments, the line is passed as `event`). `--command` is split like a shell
line but never run by a shell, and reads one input on stdin and writes the result to stdout.

## Sample output

From `--demo`, which compares a generic pattern (`slow`), the same pattern with `{0,64}` length caps
(`capped`) and a version that reads each name once (`right`):

```
DEMO DATA. Built-in masking functions and random fake secrets.
No freeze, length leak or regression found for: right

HIGH  length-leak
    capped / long name (text after the keyword)
    masked when short, shown when the name grows by 65 characters (...)

HIGH  compare
    capped / long name-after
    11 random lines hidden by slow are shown by capped (...)
```

`right` still misses JSON, headers and other shapes. The demo says so. It is a fix for one bug, not a
complete masker.

`example/results.json` holds measured times for the three demo functions, made by
`python3 example/measure.py`. On an Apple M4 Pro, `slow` took 2.2 seconds on 16,000 characters,
`capped` 18 ms and `right` under 1 ms, and only `capped` showed the value behind a long name.

## Exit codes and options

0 finished, 1 a finding at or above `--fail-on`, 2 nothing could be checked or bad arguments.
`--fail-on medium` also fails on shapes you chose not to cover, so CI usually wants `high`.
`--json` prints one object. `--seed` repeats a run. `--lines` sets the number of random lines for
compare (1000). With `--compare-function`, `--compare-regex` or `--compare-command`, only the comparison
runs.

Permissions needed: none beyond running your own code. No cloud, no account.

## What it does not cover

- Only the returned string or stdout is read. A secret your code writes to stderr, a file or another
  logger is not seen.
- A leak means 4 or more characters in a row of the fake secret, ignoring case. Hashed, Base64 encoded,
  reversed or split secrets are not recognised.
- Only the shapes in the `SHAPES` table. Real tokens with fixed prefixes, such as cloud access keys, are
  not generated, so masking that looks for a prefix shows as not covered.
- Names grow to 1,000 characters, values to 5,000, the text before a secret to 70,000. A limit above
  these is not found. Names grow only by repeating `x`.
- Processors that mask by dictionary key are not tested. Only the `event` text is.
- A line that your code cuts off counts as hidden.
- The freeze check tries seven repeated fillers. It can miss a pattern that is slow only on a specific
  input, which a regex analyzer may find. Times under 2 ms (10 ms for commands) are not judged.
- Compare draws random lines from the same shapes. No difference is not proof of equal behaviour.

False positives: keeping the last four characters on purpose is reported as a leak. A busy machine can
make timings jump. Not tested on Windows, where a command's child processes may outlive the time limit.

## How it compares

Use these as well. They do things this does not.

- [recheck](https://makenowjust-labs.github.io/recheck/docs/intro),
  [regexploit](https://pypi.org/project/regexploit/) and
  [redos-detector](https://github.com/tjenkinson/redos-detector) analyse the regex itself. They can find
  a slow input that seven fillers miss. redos-detector targets JavaScript regexes.
- [CodeQL](https://codeql.github.com/codeql-query-help/python/py-polynomial-redos/) finds slow regexes
  that receive user input, across a codebase. It suggests a length limit as one mitigation, which is
  the change to run through `--compare`. [Dlint through Semgrep](https://semgrep.dev/blog/2020/improving-redos-detection-with-dlint-and-r2c)
  flags catastrophic patterns.
- [Presidio](https://presidio.dataprivacystack.org/), [scrubadub](https://scrubadub.readthedocs.io/en/stable/)
  and [Sentry's scrubber](https://docs.sentry.io/platforms/python/data-management/sensitive-data/) do the
  masking, and cover personal data this tool never generates.
  [detect-secrets](https://github.com/Yelp/detect-secrets) finds secrets in files.
- [traceleakcheck](https://github.com/preetsaini2004/traceleakcheck),
  [leak-rehearsal](https://github.com/walker512/leak-rehearsal) and
  [logleak-test](https://github.com/NTL0210/LogLeakJS) also plant fake secrets. They check what an
  application or capture finally contains, including encoded forms, which is wider than this.

I found none that grows the same secret line until the masking stops working, or times your whole
masking function. That is based on searches and project pages, not on reading all of their source.

## Sources per check

- length-leak and compare: measured, see the tests and `example/results.json`.
- freeze: measured. Why repetition that can match one text in several ways is slow:
  [CodeQL help](https://codeql.github.com/codeql-query-help/python/py-polynomial-redos/).
- logging filters: [Python logging](https://docs.python.org/3/library/logging.html#filter-objects).
- structlog processors: [structlog](https://www.structlog.org/en/stable/processors.html).

## Tests

```
uv run --python 3.9 test_mask-check.py
```
