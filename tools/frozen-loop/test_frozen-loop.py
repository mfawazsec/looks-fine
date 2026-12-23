"""Tests for frozen-loop.py. Run from this folder:

    python3 -m unittest -v "test_frozen-loop.py"
"""
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "frozen-loop.py")
spec = importlib.util.spec_from_file_location("frozen_loop", TOOL)
frozen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frozen)

# name: (imports and setup, bad body, near-miss good body, severity)
# Each body goes inside `async def handler(request, pool):`.
DIRECT = {
    "sleep": ("import time, asyncio", "time.sleep(5)", "await asyncio.sleep(5)", "high"),
    "sleep_from": ("from time import sleep\nimport asyncio", "sleep(5)",
                   "await asyncio.to_thread(sleep, 5)", "high"),
    "requests_alias": ("import requests as r, asyncio", "r.get('https://example.com')",
                       "await asyncio.to_thread(r.get, 'https://example.com')", "high"),
    "requests_session": ("import requests\ns = requests.Session()",
                         "s.post('https://example.com')", "s.mount('https://', None)", "high"),
    "urlopen": ("import urllib.request", "urllib.request.urlopen('https://example.com')",
                "urllib.request.Request('https://example.com')", "high"),
    "httpx_sync": ("import httpx", "httpx.get('https://example.com')",
                   "async with httpx.AsyncClient() as c:\n    await c.get('https://example.com')",
                   "high"),
    "httpx_client": ("import httpx", "with httpx.Client() as c:\n    c.get('https://example.com')",
                     "c = httpx.AsyncClient()\nawait c.get('https://example.com')", "high"),
    "psycopg2": ("import psycopg2",
                 "conn = psycopg2.connect('')\ncur = conn.cursor()\ncur.execute('select 1')",
                 "cur = pool.cursor()\nawait cur.execute('select 1')", "high"),
    "psycopg2_cursor": ("import psycopg2\nconn = psycopg2.connect('')",
                        "conn.cursor().execute('select 1')", "conn.cursor()", "high"),
    "psycopg_sync": ("import psycopg", "psycopg.connect('')",
                     "await psycopg.AsyncConnection.connect('')", "high"),
    "pymysql": ("import pymysql", "pymysql.connect(host='example.com')",
                "pymysql.escape_string('a')", "high"),
    "sqlite": ("import sqlite3\ndb = sqlite3.connect(':memory:')",
               "db.execute('select 1')", "db.row_factory", "medium"),
    "redis": ("import redis\nr = redis.Redis()", "r.get('k')", "p = r.pipeline()", "medium"),
    "redis_asyncio": ("import redis\nimport redis.asyncio as aioredis\n",
                      "redis.from_url('redis://example.com').ping()",
                      "c = aioredis.Redis()\nawait c.ping()", "medium"),
    "boto3": ("import boto3\nclient = boto3.client('s3')",
              "client.put_object(Bucket='demo', Key='k')",
              "client.generate_presigned_url('get_object')", "high"),
    "boto3_table": ("import boto3\ntable = boto3.resource('dynamodb').Table('demo')",
                    "table.get_item(Key={})", "other = boto3.resource('s3').Bucket('demo')",
                    "high"),
    "boto3_session": ("import boto3", "s = boto3.session.Session()\nc = s.client('sts')\n"
                      "c.get_caller_identity()", "s = boto3.session.Session()\nc = s.client('sts')",
                      "high"),
    "pymongo": ("import pymongo\ndb = pymongo.MongoClient().app", "db.users.find_one({})",
                "col = db.users", "high"),
    "subprocess": ("import subprocess, asyncio", "subprocess.run(['true'])",
                   "await asyncio.create_subprocess_exec('true')", "high"),
    "check_output": ("from subprocess import check_output", "check_output(['true'])",
                     "x = check_output", "high"),
    "popen_wait": ("import subprocess", "p = subprocess.Popen(['true'])\np.wait()",
                   "p = subprocess.Popen(['true'])\np.poll()", "high"),
    "waitpid": ("import os", "os.waitpid(1, 0)", "os.waitpid(1, os.WNOHANG)", "high"),
    "os_system": ("import os", "os.system('true')", "os.getpid()", "high"),
    "input": ("", "input('?')", "request.input('?')", "high"),
    "lock": ("import threading\nlock = threading.Lock()", "lock.acquire()",
             "lock.acquire(blocking=False)", "medium"),
    "asyncio_lock": ("import asyncio, threading\nlock = asyncio.Lock()\nt = threading.Lock()",
                     "t.acquire()", "await lock.acquire()", "medium"),
    "future_result": ("import asyncio\nfrom concurrent.futures import ThreadPoolExecutor\n"
                      "ex = ThreadPoolExecutor()", "ex.submit(print).result()",
                      "task = asyncio.create_task(pool.job())\nawait task\ntask.result()",
                      "medium"),
    "queue": ("import queue\nq = queue.Queue()", "q.get()", "q.get(block=False)", "medium"),
    "dns": ("import socket, asyncio", "socket.getaddrinfo('example.com', 80)",
            "await asyncio.get_running_loop().getaddrinfo('example.com', 80)", "medium"),
    "file_read": ("", "with open('f') as f:\n    f.read()", "with open('f') as f:\n    f.read(100)",
                  "low"),
    "path_read": ("from pathlib import Path", "Path('f').read_text()", "Path('f').name", "low"),
}


def body(text):
    return "".join("    " + line + "\n" for line in text.split("\n"))


def handler(setup, inner):
    return "%s\n\nasync def handler(request, pool):\n%s" % (setup, body(inner))


HELPER_DB = "import requests\n\ndef load_rows():\n    return requests.get('https://example.com')\n"

# name: (files with a bad case, files with the near miss, path expected in `what`)
HELPERS = {
    "same_module": (
        {"a.py": HELPER_DB + "\nasync def get_report():\n    return load_rows()\n"},
        {"a.py": HELPER_DB + "\nimport asyncio\nasync def get_report():\n"
                             "    return await asyncio.to_thread(load_rows)\n"},
        "get_report -> load_rows -> requests.get"),
    "imported": (
        {"app/__init__.py": "", "app/db.py": HELPER_DB,
         "app/api.py": "from app.db import load_rows\n\nasync def get_report():\n"
                       "    return load_rows()\n"},
        {"app/__init__.py": "", "app/db.py": HELPER_DB,
         "app/api.py": "from other_package.db import load_rows\n\nasync def get_report():\n"
                       "    return load_rows()\n"},
        "get_report -> load_rows -> requests.get"),
    "relative_and_two_hops": (
        {"app/__init__.py": "", "app/db.py": HELPER_DB,
         "app/svc.py": "from . import db\n\ndef build():\n    return db.load_rows()\n",
         "app/api.py": "from .svc import build\n\nasync def get_report():\n    build()\n"},
        {"app/__init__.py": "", "app/db.py": HELPER_DB,
         "app/svc.py": "from . import db\n\ndef build():\n    return db.load_rows\n",
         "app/api.py": "from .svc import build\n\nasync def get_report():\n    build()\n"},
        "get_report -> build -> load_rows -> requests.get"),
    "method_and_self": (
        {"a.py": "import boto3\n\nclass Store:\n    def __init__(self):\n"
                 "        self.s3 = boto3.client('s3')\n    def save(self):\n"
                 "        self.s3.put_object()\n\nstore = Store()\n\n"
                 "async def upload():\n    store.save()\n"},
        {"a.py": "import boto3\n\nclass Store:\n    def __init__(self):\n"
                 "        self.s3 = boto3.client('s3')\n    async def save(self):\n"
                 "        pass\n\nstore = Store()\n\n"
                 "async def upload():\n    await store.save()\n"},
        "upload -> save -> boto3 put_object"),
    "constructor": (
        {"a.py": "import time\n\nclass Client:\n    def __init__(self):\n"
                 "        time.sleep(1)\n\nasync def make():\n    Client()\n"},
        {"a.py": "import time\n\nclass Client:\n    def go(self):\n"
                 "        time.sleep(1)\n\nasync def make():\n    Client()\n"},
        "make -> __init__ -> time.sleep"),
    "generator": (
        {"a.py": "import time\n\ndef rows():\n    time.sleep(1)\n    yield 1\n\n"
                 "async def stream():\n    for row in rows():\n        pass\n"},
        {"a.py": "import time\n\ndef rows():\n    time.sleep(1)\n    yield 1\n\n"
                 "async def stream(respond):\n    respond(rows())\n"},
        "stream -> rows -> time.sleep"),
}

WRAPPERS = {
    "decorator": (
        "def log(func):\n    async def wrapper(*args, **kwargs):\n"
        "        return func(*args, **kwargs)\n    return wrapper\n",
        "def log(func):\n    async def wrapper(*args, **kwargs):\n"
        "        return await func(*args, **kwargs)\n    return wrapper\n", "high"),
    "call_then_await": (
        "import inspect\ndef log(func):\n    async def wrapper(*args):\n"
        "        result = func(*args)\n        if inspect.isawaitable(result):\n"
        "            result = await result\n        return result\n    return wrapper\n",
        "def log(func):\n    async def wrapper(*args):\n"
        "        coro = func(*args)\n        return await coro\n    return wrapper\n", "high"),
    "checked_branch": (
        "import asyncio\ndef log(func):\n    async def wrapper(*args):\n"
        "        if asyncio.iscoroutinefunction(func):\n            return await func(*args)\n"
        "        return func(*args)\n    return wrapper\n",
        "import asyncio\ndef log(func):\n    async def wrapper(*args):\n"
        "        if asyncio.iscoroutinefunction(func):\n            return await func(*args)\n"
        "        return await asyncio.to_thread(func, *args)\n    return wrapper\n", "high"),
    "router_factory": (
        "def make_route(handler):\n    async def route(request):\n"
        "        return handler(request)\n    return route\n",
        "from starlette.concurrency import run_in_threadpool\n"
        "def make_route(handler):\n    async def route(request):\n"
        "        return await run_in_threadpool(handler, request)\n    return route\n", "medium"),
    "dispatcher_parameter": (
        "async def dispatch(handler, request):\n    return handler(request)\n",
        "async def dispatch(key, request):\n    return key(request)\n", "medium"),
    "looked_up_item": (
        "HANDLERS = {}\nasync def dispatch(name, msg):\n    return HANDLERS[name](msg)\n",
        "HANDLERS = {}\nasync def dispatch(name, msg):\n    return await HANDLERS[name](msg)\n",
        "medium"),
    "looked_up_attribute": (
        "async def dispatch(route, request):\n    return route.endpoint(request)\n",
        "async def dispatch(route, request):\n    return route.matches(request)\n", "medium"),
    "getattr": (
        "async def dispatch(obj, name):\n    return getattr(obj, name)()\n",
        "async def dispatch(obj, name):\n    return getattr(obj, name)\n", "medium"),
    "looked_up_local": (
        "async def dispatch(routes, path):\n    handler = routes.get(path)\n"
        "    return handler(path)\n",
        "async def dispatch(routes, path):\n    handler = routes.get(path)\n"
        "    return await handler(path)\n", "medium"),
}


for name, call in (("registration", "task.add_done_callback(print)"),
                   ("signal", "loop.add_signal_handler(2, print)"),
                   ("key_builder", "key_builder(*args)")):
    WRAPPERS[name] = (
        "def log(func):\n    async def wrapper(*args):\n        return func(*args)\n"
        "    return wrapper\n",
        "def log(key_builder, task, loop):\n    async def wrapper(*args):\n"
        "        %s\n    return wrapper\n" % call, "high")
WRAPPERS["plural_getter"] = (
    "async def run(holder):\n    holder.failure_handler(1)\n",
    "async def run(holder):\n    holder.routing_callbacks()\n", "medium")
WRAPPERS["exit_stack"] = (
    "async def run(holder):\n    holder.callback(1)\n",
    "from contextlib import AsyncExitStack\nasync def run(x):\n"
    "    async with AsyncExitStack() as resources:\n        resources.callback(x)\n", "medium")


def write(folder, files):
    for name, text in files.items():
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)


def scan(files):
    with tempfile.TemporaryDirectory() as folder:
        write(folder, files)
        findings, not_checked, _ = frozen.scan([folder])
    return findings, not_checked


def cli(*args, **env):
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True,
                          env=dict(os.environ, **env), timeout=60)


class DirectCalls(unittest.TestCase):
    def test_bad_is_flagged_and_near_miss_is_not(self):
        for name, (setup, bad, good, severity) in DIRECT.items():
            with self.subTest(name, case="bad"):
                findings, skipped = scan({"a.py": handler(setup, bad)})
                self.assertEqual(skipped, [])
                self.assertEqual({(f["check"], f["severity"]) for f in findings},
                                 {("blocking-call", severity)})
            with self.subTest(name, case="good"):
                findings, skipped = scan({"a.py": handler(setup, good)})
                self.assertEqual(skipped, [])
                self.assertEqual(findings, [])

    def test_plain_def_and_offloaded_and_nested_are_not_flagged(self):
        source = """
import asyncio, time
from anyio import to_thread
from starlette.concurrency import run_in_threadpool

def endpoint():
    time.sleep(1)

async def handler(loop):
    def later():
        time.sleep(1)
    await loop.run_in_executor(None, later)
    await loop.run_in_executor(None, lambda: time.sleep(1))
    await run_in_threadpool(time.sleep, 1)
    await to_thread.run_sync(time.sleep, 1)
    await asyncio.to_thread(endpoint)
"""
        self.assertEqual(scan({"a.py": source})[0], [])

    def test_ignore_comment(self):
        for source in ("import time\nasync def a():\n    time.sleep(1)  # frozen-loop: ignore\n",
                       "import time\nasync def a():  # frozen-loop: ignore\n    time.sleep(1)\n",
                       "import time\ndef f():\n    time.sleep(1)  # frozen-loop: ignore\n"
                       "async def a():\n    f()\n"):
            with self.subTest(source):
                self.assertEqual(scan({"a.py": source})[0], [])

    def test_test_code_and_startup_are_low(self):
        source = "import time\nasync def lifespan(app):\n    time.sleep(1)\n    yield\n"
        self.assertEqual(scan({"main.py": source})[0][0]["severity"], "low")
        source = "import time\nasync def test_x():\n    time.sleep(1)\n"
        files = {"tests/test_a.py": source, "a.py": ""}
        findings, skipped = scan(files)
        self.assertEqual(findings, [])
        self.assertIn("--include-tests", skipped[0]["reason"])
        with tempfile.TemporaryDirectory() as folder:
            write(folder, files)
            self.assertEqual(frozen.scan([folder], True)[0][0]["severity"], "low")


class Helpers(unittest.TestCase):
    def test_chain_is_followed_and_near_miss_is_not(self):
        for name, (bad, good, path) in HELPERS.items():
            with self.subTest(name, case="bad"):
                findings, _ = scan(bad)
                self.assertEqual([f["check"] for f in findings], ["blocking-via-helper"])
                self.assertIn(path, findings[0]["what"])
            with self.subTest(name, case="good"):
                self.assertEqual(scan(good)[0], [])

    def test_same_package_name_twice_picks_the_neighbour(self):
        files = {"one/app/db.py": HELPER_DB, "two/app/db.py": "def load_rows():\n    pass\n",
                 "one/app/api.py": "from app.db import load_rows\nasync def h():\n    load_rows()\n",
                 "two/app/api.py": "from app.db import load_rows\nasync def h():\n    load_rows()\n"}
        self.assertEqual([f["where"] for f in scan(files)[0]], ["one/app/api.py:3"])

    def test_file_read_behind_a_helper_is_not_reported(self):
        source = "def cfg():\n    return open('f').read()\nasync def h():\n    cfg()\n"
        self.assertEqual(scan({"a.py": source})[0], [])

    def test_thread_advice_warns_about_overlap(self):
        bad = HELPERS["same_module"][0]
        self.assertIn("not thread safe", scan(bad)[0][0]["fix"])
        sleeping = scan({"a.py": "import time\nasync def h():\n    time.sleep(1)\n"})[0]
        self.assertNotIn("thread", sleeping[0]["fix"])

    def test_recursion_and_depth_end(self):
        source = "def a():\n    b()\ndef b():\n    a()\nasync def h():\n    a()\n"
        self.assertEqual(scan({"a.py": source})[0], [])
        chain = "import time\n" + "".join(
            "def f%d():\n    f%d()\n" % (i, i + 1) for i in range(4))
        chain += "def f4():\n    time.sleep(1)\nasync def h():\n    f0()\n"
        self.assertIn("f4 -> time.sleep", scan({"a.py": chain})[0][0]["what"])


class Wrappers(unittest.TestCase):
    def test_trap_is_flagged_and_near_miss_is_not(self):
        for name, (bad, good, severity) in WRAPPERS.items():
            with self.subTest(name, case="bad"):
                findings, _ = scan({"a.py": bad})
                self.assertEqual([(f["check"], f["severity"]) for f in findings],
                                 [("sync-wrapper", severity)])
            with self.subTest(name, case="good"):
                self.assertEqual(scan({"a.py": good})[0], [])


class CommandLine(unittest.TestCase):
    bad = "import time\nasync def a():\n    time.sleep(1)\n"

    def folder(self, files):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        write(temp.name, files)
        return temp.name

    def test_exit_codes(self):
        bad = self.folder({"a.py": self.bad})
        low = self.folder({"a.py": "async def a():\n    open('f').read()\n"})
        self.assertEqual(cli(bad).returncode, 0)
        self.assertEqual(cli(bad, "--fail-on", "high").returncode, 1)
        self.assertEqual(cli(low, "--fail-on", "medium").returncode, 0)
        self.assertEqual(cli(low, "--fail-on", "low").returncode, 1)
        self.assertEqual(cli(self.folder({})).returncode, 2)
        self.assertEqual(cli("/nonexistent/path").returncode, 2)
        self.assertEqual(cli(self.folder({"a.py": "def ("})).returncode, 2)
        self.assertEqual(cli().returncode, 2)

    def test_json_is_alone_on_stdout(self):
        done = cli(self.folder({"a.py": self.bad}), "--json")
        data = json.loads(done.stdout)
        self.assertEqual(set(data), {"tool", "version", "demo", "findings", "not_checked"})
        self.assertEqual(set(data["findings"][0]),
                         {"check", "severity", "where", "what", "why", "fix"})
        self.assertEqual(data["findings"][0]["where"], "a.py:3")
        self.assertIs(data["demo"], False)

    def test_demo_shows_every_check_and_says_it_is_demo_data(self):
        data = json.loads(cli("--demo", "--json").stdout)
        self.assertIs(data["demo"], True)
        self.assertEqual({f["check"] for f in data["findings"]},
                         {"blocking-call", "blocking-via-helper", "sync-wrapper"})
        self.assertEqual(len(data["findings"]), 3)

    def test_demo_text_names_what_is_healthy(self):
        out = cli("--demo").stdout
        self.assertIn("DEMO DATA", out)
        self.assertIn("so not flagged", out)

    def test_parse_error_is_not_checked_and_shown(self):
        folder = self.folder({"a.py": self.bad, "b.py": "def ("})
        out = cli(folder).stdout
        self.assertIn("NOT CHECKED", out)
        self.assertIn("b.py", out)

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "needs a non-root POSIX user")
    def test_permission_error_is_not_checked(self):
        folder = self.folder({"a.py": self.bad, "secret.py": self.bad, "locked/c.py": self.bad})
        os.chmod(os.path.join(folder, "secret.py"), 0)
        os.chmod(os.path.join(folder, "locked"), 0)
        self.addCleanup(os.chmod, os.path.join(folder, "locked"), 0o700)
        data = json.loads(cli(folder, "--json").stdout)
        self.assertEqual({n["what"] for n in data["not_checked"]}, {"secret.py", "locked"})

    def test_skipped_and_symlinked_are_reported(self):
        folder = self.folder({"a.py": self.bad, ".venv/x.py": self.bad})
        os.symlink(os.path.join(folder, "a.py"), os.path.join(folder, "link.py"))
        what = " ".join(n["what"] for n in json.loads(cli(folder, "--json").stdout)["not_checked"])
        self.assertIn(".venv", what)
        self.assertIn("link.py", what)

    def test_control_characters_are_stripped(self):
        name = "a\x1b[2J\u202e.py"
        folder = self.folder({name: self.bad})
        for args in ((), ("--json",)):
            out = cli(folder, *args, PYTHONIOENCODING="utf-8").stdout
            if args:
                out = json.loads(out)["findings"][0]["where"]
            self.assertNotIn("\x1b", out)
            self.assertNotIn("\u202e", out)
            self.assertIn("a?[2J?.py:3", out)

    def test_scanned_code_is_never_run(self):
        folder = self.folder({"a.py": "open(__file__ + '.ran', 'w')\n" + self.bad})
        cli(folder)
        self.assertEqual(os.listdir(folder), ["a.py"])

    def test_no_colour_when_not_a_terminal(self):
        self.assertNotIn("\x1b[", cli(self.folder({"a.py": self.bad})).stdout)

    def test_colour_and_no_color(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        folder = self.folder({"a.py": self.bad})
        saved = os.environ.pop("NO_COLOR", None)
        try:
            for value, expected in ((None, True), ("1", False)):
                if value:
                    os.environ["NO_COLOR"] = value
                out = Terminal()
                with contextlib.redirect_stdout(out):
                    frozen.main([folder])
                self.assertEqual("\x1b[" in out.getvalue(), expected)
        finally:
            os.environ.pop("NO_COLOR", None)
            if saved is not None:
                os.environ["NO_COLOR"] = saved


class Measurement(unittest.TestCase):
    def test_probes_fail_only_when_the_loop_is_blocked(self):
        blocked = frozen.measure(True, slow=1.0, period=0.25, timeout=0.2, probes=4)
        threaded = frozen.measure(False, slow=1.0, period=0.25, timeout=0.2, probes=4)
        self.assertGreaterEqual(sum(not ok for ok, _ in blocked), 2)
        self.assertEqual(sum(not ok for ok, _ in threaded), 0)


class Examples(unittest.TestCase):
    def test_recorded_time_is_utc(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "example", "results.json"), encoding="utf-8") as handle:
            self.assertIn('+00:00"', next(line for line in handle if '"measured_at"' in line))


if __name__ == "__main__":
    unittest.main()
