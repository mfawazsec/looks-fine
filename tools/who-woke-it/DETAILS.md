# who-woke-it

Which cause woke the model for each reply in your Claude Code sessions, and how many tokens each
cause used. One file, Python 3.9 or newer, standard library only.

```sh
curl -O https://raw.githubusercontent.com/mfawazsec/looks-fine/main/tools/who-woke-it/who-woke-it.py
python3 who-woke-it.py --demo           # made-up transcripts, labelled DEMO DATA
python3 who-woke-it.py                  # replies from the last 7 days
python3 who-woke-it.py --days 30 --json
python3 who-woke-it.py --dir PATH       # default: ~/.claude/projects
python3 who-woke-it.py --show-projects  # add project folder names to sessions
```

Exit code 0: finished. 2: nothing to read, or bad arguments.

## Causes, and how each is recognised

A reply is one assistant message id. The cause is what arrived between the previous reply and this
one. If several things arrived, the first in this table wins.

| Cause | Recognised by |
| --- | --- |
| `tool result: <tool>` | a `tool_result` block, matched to the `tool_use` that named the tool. `mcp:` tools show the tool name without the server name |
| `typed prompt` | a user line or queued command from a person |
| `notification: background task` | origin or command mode `task-notification` |
| `notification: agent message` | origin `peer` or `coordinator` |
| `subagent brief` | the task text that opens a subagent file |
| `hook: <event>` | `<event> hook feedback` text, or a `hook_blocking_error` attachment |
| `compaction` | a `compact_boundary` line or a compaction summary |
| `other` | none of the above, a prompt made by the host app, or a shape this does not know |

Hook output that only adds context, for example at prompt submit, rides along with something else
and is not counted as a cause.

The second table folds tool results into whatever started the run. If a hook woke the model and it
then ran five tools, all six replies are under the hook there. In the first table only one is.

## The numbers

Each reply is counted once by message id, across all files, so resumed and forked sessions do not
add copies. If two lines of one reply disagree, the larger value of each field is used.

Tokens are split into cache read, cache write, fresh input and output. The total adds all four.
Cached reads are not the same as cost, and no prices are given.

"Median first call" is the size of the first reply in each file that starts inside the time range,
main sessions and subagents apart.

## Sample output (from `--demo`)

```
DEMO DATA: made-up transcripts, not yours.
9 replies in 3 files, 409,505 tokens
  cache read 78.4%   cache write 21.1%   fresh input 0.0%   output 0.5%
  Cached reads are not the same as cost. No prices are given here.

What came right before each reply
                                 replies          tokens  share      cache read   cache write   fresh input      output
typed prompt                           2         111,315  27.2%          80,000        31,000            15         300
notification: background task          1          57,405  14.0%          56,000         1,000             5         400
hook: Stop                             1          56,105  13.7%          55,000         1,000             5         100
tool result: Read                      1          55,505  13.6%          52,000         3,000             5         500
tool result: Bash                      1          52,305  12.8%          50,000         2,000             5         300
subagent brief                         1          40,060   9.8%               0        40,000            10          50
other                                  1          18,605   4.5%          18,000           500             5         100
compaction                             1          18,205   4.4%          10,000         8,000             5         200

What started the run of replies (tool results folded in)
                                 replies          tokens  share      cache read   cache write   fresh input      output
typed prompt                           4         219,125  53.5%         182,000        36,000            25       1,100
notification: background task          1          57,405  14.0%          56,000         1,000             5         400
hook: Stop                             1          56,105  13.7%          55,000         1,000             5         100
subagent brief                         1          40,060   9.8%               0        40,000            10          50
other                                  1          18,605   4.5%          18,000           500             5         100
compaction                             1          18,205   4.4%          10,000         8,000             5         200

Main sessions and subagents
                                 replies          tokens  share      cache read   cache write   fresh input      output
main sessions                          8         369,445  90.2%         321,000        46,500            45       1,900
subagents                              1          40,060   9.8%               0        40,000            10          50
Median first call, main sessions: 50,210 tokens
Median first call, subagents: 40,060 tokens

Heaviest sessions (main + their subagents)
  demo0001           348,400  85.1%  308,340 main, 40,060 subagents
  demo0002            61,105  14.9%  61,105 main, 0 subagents

Not understood (format changes show up here)
  line:something-new: 1
```

## Limits

- The transcript format is not a documented, stable API. A new version of Claude Code can change it.
  Unknown line types and shapes are listed under "Not understood". Check that list first.
- The cause is inferred from the order of lines in the file. When two things arrive together, the
  table above decides.
- A prompt you queue while tools are running is counted under the tool result it arrived with.
- Only replies saved in the transcripts are counted. Calls the app makes on the side may be missing.
- Deleted transcripts cannot be read.
- Hooks are named by event (`Stop`), not by script.
- A session is shown as the first 8 characters of its id. Tool and hook names from your files are
  printed. Read the output before you share it, above all with `--show-projects`.
- Tested on macOS only.

## Similar tools

ccusage, cc-token-usage and others report usage by day, session or subagent. This is a different
cut of the same files.

Test: `python3 test_who-woke-it.py`
