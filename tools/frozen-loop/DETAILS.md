# frozen-loop

Finds blocking calls that freeze a whole async Python service (FastAPI, Starlette, aiohttp,
Quart, async Django, plain asyncio). While one `async def` handler runs blocking code, every
other request in that process waits, health checks included, and Kubernetes can then restart a
healthy pod.

## What it finds

- `blocking-call`: a blocking call directly in `async def` (sleep, requests, sync httpx, urllib,
  subprocess, boto3, sync database and redis clients, locks, `Future.result()`, file reads).
- `blocking-via-helper`: an `async def` calls a plain `def` in your project that blocks, up to
  5 hops, across modules. The path is shown: `get_report -> load_rows -> requests.get`.
- `sync-wrapper`: a decorator, router factory or dispatcher that is `async def` and calls the
  handler it was given inline. FastAPI runs a plain `def` endpoint in a threadpool
  ([its docs explain this](https://fastapi.tiangolo.com/async/)). The wrapper takes that away.

## Quick start

Download `frozen-loop.py`. It needs Python 3.9 or newer and nothing else.

    python3 frozen-loop.py --demo
    python3 frozen-loop.py path/to/project
    python3 frozen-loop.py src --fail-on high     # for CI, exit 1 on a finding
    python3 frozen-loop.py src --json
    python3 frozen-loop.py src --include-tests    # test files are skipped by default

Silence a line you have checked with `# frozen-loop: ignore`. Scan with a Python at least as
new as your code, or newer syntax is reported as not checked.

The only permission needed is read access to the source. It parses files and never imports or
runs them, and sends nothing anywhere. `--demo` also writes fake files to a temporary folder and
serves on `127.0.0.1` for a few seconds.

## Sample output (demo data)

    HIGH  app/reports.py:15  [blocking-via-helper]
      what: get_report -> load_rows -> requests.get, the call is at app/db.py:5
      why:  one slow server holds every request on this process
      fix:  `await asyncio.to_thread(load_rows, ...)`, or make the call async. In
            a thread, calls that could never overlap now can: if the work is not
            thread safe, allow one at a time (async with asyncio.Lock()).

      time.sleep on the loop  6 of 8 probes failed
      asyncio.to_thread       0 of 8 probes failed

## Moving work to a thread is not the whole fix

A blocked loop also means only one call runs at a time. After `asyncio.to_thread(...)` two
requests can run the same code at once. Measured with FastAPI and uvicorn in
[`example/`](example/): a 50 s call, 10 probes every 5 s with a 5 s timeout, 3 runs each; and
2 requests sent together to a handler that keeps state in a module global, 5 rounds.

| Version | Probes failed, each run | Overlap rounds wrong | Time for the 2 calls of 1 s |
|---|---|---|---|
| called in `async def` | 9, 9, 9 of 10 | 0 of 5 | 2.01 to 2.02 s |
| `asyncio.to_thread` | 0, 0, 0 of 10 | 5 of 5 | 1.00 to 1.01 s |
| `to_thread` with a limit of one | 0, 0, 0 of 10 | 0 of 5 | 2.01 to 2.02 s |

Python 3.13.15, FastAPI 0.168.4, uvicorn 0.58.0, Apple M4 Pro. Raw data with every probe is in
`example/results.json`. Run it again with `cd example && uv run measure.py`.

The limit of one (`asyncio.Lock()`) holds inside one process only. Several workers or replicas
need a shared lock. A cancelled request releases the lock while its thread is still running.

**When would the pod restart?** This is worked out from the probe settings, not run on a cluster.
A restart needs `failureThreshold` (default 3) failures in a row. In the blocked runs the third
failure was known 16.0 s after the slow request (probe sent at 11.0 s plus the 5 s timeout).
In general it is 15 to 20 s with period 5 and timeout 5, and 21 to 31 s with the
[defaults](https://github.com/kubernetes/api/blob/master/core/v1/types.go) (period 10, timeout 1).

## What it does not cover

- Python only, and only code it can resolve by reading. Calls through dependency injection,
  `Depends`, class factories, dynamic imports or third-party libraries of your own are missed.
- Libraries not in the table are not flagged. CPU-heavy work is not flagged.
- It does not follow conditions. A branch that can never run is still reported.
- A file read behind a helper is not reported, to cut noise. Only direct reads are (low).
- The wrapper check goes by names (`func`, `handler`, `callback`). Other names are missed.
- `client.x` on a client passed in without a type annotation is unknown and not flagged.

## False positives, measured

Each finding was judged by reading the code. "True" means the blocking call can run on the
event loop, not that it matters much: some are startup code or example scripts.

| Project (commit in `evidence/false-positives.json`) | Findings | Read | True | False | Unclear |
|---|---|---|---|---|---|
| open-webui/open-webui | 15 | 15 | 13 | 2 | 0 |
| aio-libs/aiohttp | 2 | 2 | 2 | 0 | 0 |
| Netflix/dispatch | 0 | 0 | 0 | 0 | 0 |
| encode/starlette | 0 | 0 | 0 | 0 | 0 |
| BerriAI/litellm (random sample) | 128 | 37 | 21 | 14 | 2 |

The tool was tuned on these five projects, so expect worse on yours. The largest false group
(8 of the 14 in litellm) is one helper that only blocks for `s3://` values. No count was made of
what the tool misses.

## How it compares

- **[Ruff ASYNC rules](https://docs.astral.sh/ruff/rules/#flake8-async-async). Use them.** They
  run in your editor and CI. On the fixtures in this folder, Ruff 0.17.8 caught 14 of 31 direct
  cases, 0 of 6 helper chains and 0 of 12 wrapper cases (`evidence/ruff.txt`).
  - Caught: `time.sleep`, `requests.get`, `urlopen`, sync `httpx` calls and clients,
    `subprocess.run`, `check_output`, `Popen`, `os.system`, `os.waitpid`, `input`, `open`,
    `pathlib` reads.
  - Missed: `requests.Session`, psycopg2, psycopg, pymysql, sqlite3, redis, boto3, pymongo,
    thread locks, `Future.result()`, `queue.Queue`, `socket.getaddrinfo`.
- **Pylint** 4.2.1 reported nothing about blocking on the same fixtures (`evidence/pylint.txt`).
  The [pylint-blocking-calls](https://pypi.org/project/pylint-blocking-calls) plugin follows
  helpers if you list the blocking function names.
- **SonarQube** has
  [rules](https://community.sonarsource.com/t/write-quality-comprehensions-coroutines-with-sonarqube/143035)
  for sync HTTP, subprocess, file, OS and sleep calls in `async def`. Not run here, and whether
  it follows helpers is not confirmed.
- **Helper chains are not new.** [Strato](https://github.com/bureauofmissingtools/strato),
  [asyncvet](https://pypi.org/project/asyncvet/) and
  [async-doctor](https://pypi.org/project/async-doctor/) say they follow them. They were not
  run here. This tool differs by being one standard library file with the wrapper check.
- **At run time**, [asyncio debug mode](https://docs.python.org/3/library/asyncio-dev.html)
  logs callbacks over 100 ms, [aiodebug](https://pypi.org/project/aiodebug/) logs slow
  callbacks in production, and [blockbuster](https://github.com/cbornet/blockbuster) raises in
  tests. They see what actually runs, including what reading the code cannot. They only see
  code you exercise.

## Sources

| Check | Basis |
|---|---|
| blocking-call | [asyncio: running blocking code](https://docs.python.org/3/library/asyncio-dev.html), the demo, `example/` |
| blocking-via-helper | [FastAPI: utility functions are called directly](https://fastapi.tiangolo.com/async/) |
| sync-wrapper | [FastAPI: plain `def` runs in a threadpool](https://fastapi.tiangolo.com/async/), measured in `evidence/wrapper-check.txt`: `/health` took 1.4 ms without the wrapper and 1508.7 ms with it |

That each listed library call is synchronous comes from its normal documented use and was not
tested per library.
