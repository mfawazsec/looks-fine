#!/usr/bin/env python3
"""frozen-loop: find blocking calls that freeze a whole asyncio service.

It reads Python source with `ast`. It never imports or runs the code it scans.

    python3 frozen-loop.py path/to/project
    python3 frozen-loop.py --demo
"""
import argparse
import ast
import asyncio
import json
import os
import re
import socket
import sys
import tempfile
import textwrap
import threading
import time
import warnings

VERSION = "0.1.0"
MAX_HOPS = 5
MAX_BYTES = 2_000_000
SKIP_DIRS = {".git", ".hg", ".venv", "venv", "env", "node_modules", "__pycache__",
             "site-packages", ".tox", ".nox", "build", "dist", ".mypy_cache"}
RANK = {"high": 0, "medium": 1, "low": 2}
FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)

# ---------------------------------------------------------------- what blocks

HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "send"}

# kind: (severity, why it matters, how to fix)
KINDS = {
    "sleep": ("high", "nothing else runs until the sleep ends",
              "use `await asyncio.sleep(...)`"),
    "http": ("high", "one slow server holds every request on this process",
             "use httpx.AsyncClient or aiohttp, or `await asyncio.to_thread(...)`"),
    "process": ("high", "the loop waits for the child process to finish",
                "use asyncio.create_subprocess_exec, or `await asyncio.to_thread(...)`"),
    "db": ("high", "a slow query or a dead database holds the loop",
           "use an async driver, or `await asyncio.to_thread(...)`"),
    "cloud": ("high", "a network call with retries runs on the loop",
              "`await asyncio.to_thread(...)`, or an async client"),
    "input": ("high", "the loop waits for someone to type",
              "read input in a thread with `await asyncio.to_thread(input)`"),
    "cache": ("medium", "usually fast, but a slow or dead server holds the loop",
              "use the asyncio client (redis.asyncio), or a thread"),
    "localdb": ("medium", "disk and lock waits happen on the loop",
                "use aiosqlite, or `await asyncio.to_thread(...)`"),
    "wait": ("medium", "waits on a thread or lock while the loop is stopped",
             "await it (asyncio.wrap_future), or wait in a thread"),
    "net": ("medium", "name lookup or connect runs on the loop",
            "use loop.getaddrinfo / asyncio.open_connection"),
    "file": ("low", "a large or network-mounted file is read on the loop",
             "`await asyncio.to_thread(...)` if the file can be large"),
}

EXTERNAL = {
    "time.sleep": "sleep", "input": "input",
    "urllib.request.urlopen": "http", "urllib.request.urlretrieve": "http",
    "subprocess.run": "process", "subprocess.call": "process",
    "subprocess.check_call": "process", "subprocess.check_output": "process",
    "subprocess.getoutput": "process", "subprocess.getstatusoutput": "process",
    "os.system": "process", "os.waitpid": "process", "os.wait": "process",
    "concurrent.futures.wait": "wait",
    "socket.create_connection": "net", "socket.getaddrinfo": "net",
    "socket.gethostbyname": "net", "socket.gethostbyaddr": "net",
    "psycopg2.connect": "db", "psycopg.connect": "db", "psycopg.Connection.connect": "db",
    "pymysql.connect": "db", "MySQLdb.connect": "db", "mysql.connector.connect": "db",
    "sqlite3.connect": "localdb",
    "smtplib.SMTP": "http", "smtplib.SMTP_SSL": "http", "ftplib.FTP": "http",
}
EXTERNAL.update({"requests." + v: "http" for v in HTTP_VERBS})
EXTERNAL.update({"httpx." + v: "http" for v in HTTP_VERBS | {"stream"}})

# Calling these gives an object whose methods block.
CONSTRUCTORS = {
    "requests.Session": "http-client", "requests.session": "http-client",
    "httpx.Client": "http-client", "smtplib.SMTP": "smtp", "smtplib.SMTP_SSL": "smtp",
    "boto3.client": "boto", "boto3.resource": "boto", "boto3.Session": "boto-session",
    "boto3.session.Session": "boto-session",
    "psycopg2.connect": "conn", "psycopg.connect": "conn",
    "psycopg.Connection.connect": "conn", "pymysql.connect": "conn",
    "MySQLdb.connect": "conn", "mysql.connector.connect": "conn",
    "sqlite3.connect": "sqlite",
    "redis.Redis": "redis", "redis.StrictRedis": "redis", "redis.from_url": "redis",
    "redis.Redis.from_url": "redis", "redis.client.Redis": "redis",
    "pymongo.MongoClient": "mongo",
    "subprocess.Popen": "popen",
    "threading.Lock": "lock", "threading.RLock": "lock", "threading.Semaphore": "lock",
    "threading.Condition": "lock", "threading.Event": "event", "threading.Thread": "thread",
    "queue.Queue": "queue", "queue.LifoQueue": "queue", "queue.PriorityQueue": "queue",
    "concurrent.futures.ThreadPoolExecutor": "executor",
    "concurrent.futures.ProcessPoolExecutor": "executor",
}
# Type annotations that name the same objects.
ANNOTATIONS = {
    "requests.Session": "http-client", "httpx.Client": "http-client",
    "psycopg2.extensions.connection": "conn", "psycopg.Connection": "conn",
    "sqlite3.Connection": "sqlite", "redis.Redis": "redis",
    "threading.Lock": "lock", "concurrent.futures.Future": "future",
}

# type: {method: kind}
METHODS = {
    "http-client": dict.fromkeys(HTTP_VERBS | {"stream"}, "http"),
    "smtp": dict.fromkeys(["send_message", "sendmail", "login", "starttls", "connect"], "http"),
    "conn": dict.fromkeys(["execute", "executemany", "fetchone", "fetchall",
                           "fetchmany", "commit", "rollback"], "db"),
    "sqlite": dict.fromkeys(["execute", "executemany", "executescript", "fetchone",
                             "fetchall", "fetchmany", "commit"], "localdb"),
    "mongo": dict.fromkeys(["find_one", "insert_one", "insert_many", "update_one",
                            "update_many", "delete_one", "delete_many", "aggregate",
                            "count_documents", "command", "find_one_and_update"], "db"),
    "popen": dict.fromkeys(["wait", "communicate"], "process"),
    "lock": {"acquire": "wait", "wait": "wait"},
    "event": {"wait": "wait"},
    "thread": {"join": "wait"},
    "queue": {"get": "wait", "put": "wait", "join": "wait"},
    "executor": {"map": "wait", "shutdown": "wait"},
    "future": {"result": "wait", "exception": "wait"},
}
# boto3 and redis: every method is a request, except these.
BOTO_LOCAL = {"get_paginator", "get_waiter", "can_paginate", "generate_presigned_url",
              "generate_presigned_post", "close", "client", "resource"}
REDIS_LOCAL = {"pipeline", "pubsub", "lock", "register_script", "close", "from_url"}

OVERLAP = ("In a thread, calls that could never overlap now can: if the work is not "
           "thread safe, allow one at a time (async with asyncio.Lock()).")

HANDLER_NAME = re.compile(
    r"^_*(func|fn|f|handler|callback|endpoint|view|view_func|route|wrapped|target|"
    r"method|action|job|callable|\w+_(func|fn|handler|callback))$")
# add_done_callback(x), set_exception_handler(x) register a function, they do not run it
REGISTERS = re.compile(r"^_*(add|remove|set|get|push|register|unregister|has|is|should)_")
TEST_PATH = re.compile(r"(^|/)(tests?|testing)/|(^|/)(test_[^/]*|[^/]*_test|conftest)\.py$")
AWAITERS = {"asyncio.gather", "asyncio.wait_for", "asyncio.wait", "asyncio.create_task",
            "asyncio.ensure_future", "asyncio.shield", "asyncio.run",
            "asyncio.run_coroutine_threadsafe", "asyncio.as_completed"}

# ---------------------------------------------------------------- project model


class Func:
    def __init__(self, node, module, parent=None, cls=None):
        self.node, self.module, self.parent, self.cls = node, module, parent, cls
        self.name = node.name
        self.is_async = isinstance(node, ast.AsyncFunctionDef)
        a = node.args
        self.params = {p.arg: p.annotation for p in
                       a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg] if p}
        self.locals, self.nested, self.imports = {}, {}, {}
        self.body = list(own_nodes(node))
        self.is_generator = any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in self.body)


class Cls:
    def __init__(self, node, module):
        self.node, self.module = node, module
        self.methods, self.attrs = {}, {}


class Module:
    def __init__(self, rel, name, is_pkg, tree, lines):
        self.rel, self.name, self.is_pkg = rel, name, is_pkg
        self.tree, self.lines = tree, lines
        self.imports, self.functions, self.classes, self.globals = {}, {}, {}, {}
        self.all_funcs = []

    def ignored(self, line):
        return 0 < line <= len(self.lines) and "# frozen-loop: ignore" in self.lines[line - 1]


def own_nodes(node):
    """Nodes that run when `node` is called: not nested defs, lambdas or classes."""
    stack = list(reversed(node.body))
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, FUNCS + (ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(n))))


def add_imports(node, module, table):
    if isinstance(node, ast.Import):
        for a in node.names:
            if a.asname:
                table[a.asname] = a.name
            else:
                head = a.name.split(".")[0]
                table[head] = head
    elif isinstance(node, ast.ImportFrom):
        base = node.module or ""
        if node.level:
            parts = module.name.split(".") if module.name else []
            drop = node.level - 1 if module.is_pkg else node.level
            parts = parts[:len(parts) - drop] if drop else parts
            base = ".".join(parts + ([base] if base else []))
        for a in node.names:
            if a.name != "*":
                table[a.asname or a.name] = (base + "." + a.name) if base else a.name


def add_assignment(node, table):
    """Remember `name = value` and `with value as name`."""
    pairs = []
    if isinstance(node, ast.Assign):
        pairs = [(t, node.value) for t in node.targets]
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        pairs = [(node.target, node.value)]
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        pairs = [(i.optional_vars, i.context_expr) for i in node.items if i.optional_vars]
    for target, value in pairs:
        if isinstance(target, ast.Name):
            table.setdefault(target.id, []).append(value)


def build_module(module):
    def visit(nodes, parent, cls):
        for node in nodes:
            if isinstance(node, FUNCS):
                f = Func(node, module, parent, cls)
                module.all_funcs.append(f)
                if parent:
                    parent.nested[node.name] = f
                elif cls:
                    cls.methods[node.name] = f
                else:
                    module.functions[node.name] = f
                for n in f.body:
                    add_imports(n, module, f.imports)
                    add_assignment(n, f.locals)
                    if cls and isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value:
                        for t in getattr(n, "targets", None) or [n.target]:
                            if (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name)
                                    and t.value.id == "self"):
                                cls.attrs.setdefault(t.attr, []).append((n.value, f))
                visit(f.body, f, None)
            elif isinstance(node, ast.ClassDef):
                c = Cls(node, module)
                if not parent and not cls:
                    module.classes[node.name] = c
                for n in node.body:
                    if isinstance(n, ast.Assign):
                        for t in n.targets:
                            if isinstance(t, ast.Name):
                                c.attrs.setdefault(t.id, []).append((n.value, None))
                visit(node.body, None, c)
            elif parent is None and cls is None:
                add_imports(node, module, module.imports)
                add_assignment(node, module.globals)
                visit(ast.iter_child_nodes(node), None, None)

    # `own_nodes` stops at defs, so visit() sees each nested def exactly once.
    visit(module.tree.body, None, None)


# ---------------------------------------------------------------- name resolution
# A ref is a tuple: ("ext", dotted) | ("inst", type) | ("method", type, name)
# | ("func", Func) | ("class", Cls) | ("obj", Cls) | ("param", name, Func) | None


class Project:
    def __init__(self, modules):
        self.modules = modules
        self.by_name = {}
        for m in modules:
            parts = m.name.split(".")
            for i in range(len(parts)):
                self.by_name.setdefault(".".join(parts[i:]), []).append(m)
        self.memo, self.call_cache = {}, {}

    def find_module(self, dotted, importer):
        matches = self.by_name.get(dotted, [])
        exact = [m for m in matches if m.name == dotted]
        if exact:
            return exact[0]
        if "." not in dotted:  # a bare name only matches a sibling file
            prefix = importer.name.rsplit(".", 1)[0] if "." in importer.name else ""
            matches = [m for m in matches if m.name == (prefix + "." + dotted).lstrip(".")]
        if len(matches) < 2:
            return matches[0] if matches else None

        def shared(m):  # in a monorepo, the package next to the importer wins
            count = 0
            for mine, theirs in zip(m.name.split("."), importer.name.split(".")):
                if mine != theirs:
                    break
                count += 1
            return count

        best = sorted(matches, key=shared, reverse=True)
        return best[0] if shared(best[0]) > shared(best[1]) else None

    def external(self, dotted, importer, depth):
        """A dotted import path: a project object if we have it, else external."""
        parts = dotted.split(".")
        for cut in range(len(parts), 0, -1):
            module = self.find_module(".".join(parts[:cut]), importer)
            if not module:
                continue
            ref = ("module", module)
            for attr in parts[cut:]:
                ref = self.member(ref, attr, depth)
            return ref
        return ("ext", dotted)

    def lookup(self, name, func, module, depth=0):
        if depth > 8:
            return None
        scope = func
        while scope:
            if name in scope.nested:
                return ("func", scope.nested[name])
            if name in scope.imports:
                return self.external(scope.imports[name], module, depth + 1)
            if name in scope.params:
                if name == "self" and scope.cls:
                    return ("obj", scope.cls)
                note = scope.params[name]
                if note is not None:
                    ref = self.resolve(note, scope.parent, module, depth + 1)
                    if ref and ref[0] == "ext" and ref[1] in ANNOTATIONS:
                        return ("inst", ANNOTATIONS[ref[1]])
                    if ref and ref[0] == "class":
                        return ("obj", ref[1])
                return ("param", name, scope)
            if name in scope.locals:
                for value in scope.locals[name]:
                    ref = self.resolve(value, scope, module, depth + 1)
                    if ref:
                        return ref
                return ("local", name, scope)
            scope = scope.parent
        if name in module.functions:
            return ("func", module.functions[name])
        if name in module.classes:
            return ("class", module.classes[name])
        if name in module.imports:
            return self.external(module.imports[name], module, depth + 1)
        for value in module.globals.get(name, []):
            ref = self.resolve(value, None, module, depth + 1)
            if ref:
                return ref
        if name in module.globals:
            return None
        return ("ext", name)  # a builtin such as input or open

    def member(self, base, attr, depth):
        if base is None or depth > 8:
            return None
        kind = base[0]
        if kind == "module":
            m = base[1]
            return self.lookup(attr, None, m, depth + 1)
        if kind == "ext":
            return ("ext", base[1] + "." + attr)
        if kind == "inst":
            if base[1] == "mongo" and attr not in METHODS["mongo"]:
                return base  # client.db.collection
            return ("method", base[1], attr)
        if kind in ("obj", "class"):
            cls = base[1]
            for c in self.mro(cls, depth):
                if attr in c.methods:
                    return ("func", c.methods[attr])
                for value, func in c.attrs.get(attr, []):
                    ref = self.resolve(value, func, c.module, depth + 1)
                    if ref:
                        return ref
        return None

    def mro(self, cls, depth):
        yield cls
        if depth < 4:
            for b in cls.node.bases:
                ref = self.resolve(b, None, cls.module, depth + 1)
                if ref and ref[0] == "class" and ref[1] is not cls:
                    yield from self.mro(ref[1], depth + 2)

    def resolve(self, expr, func, module, depth=0):
        if depth > 8:
            return None
        if isinstance(expr, ast.Name):
            return self.lookup(expr.id, func, module, depth)
        if isinstance(expr, ast.Attribute):
            return self.member(self.resolve(expr.value, func, module, depth + 1),
                               expr.attr, depth)
        if isinstance(expr, ast.Subscript):
            base = self.resolve(expr.value, func, module, depth + 1)
            return base if base == ("inst", "mongo") else None
        if isinstance(expr, ast.BoolOp):  # client = client or boto3.client("s3")
            for value in expr.values:
                ref = self.resolve(value, func, module, depth + 1)
                if ref and ref[0] in ("inst", "obj"):
                    return ref
            return None
        if not isinstance(expr, ast.Call):
            return None
        ref = self.resolve(expr.func, func, module, depth + 1)
        if not ref:
            return None
        if ref[0] == "ext":
            if ref[1] in CONSTRUCTORS:
                return ("inst", CONSTRUCTORS[ref[1]])
            if ref[1] == "asyncio.run_coroutine_threadsafe":
                return ("inst", "future")
        if ref[0] == "class":
            return ("obj", ref[1])
        if ref[0] == "method":
            _, typ, name = ref
            if typ in ("conn", "sqlite") and name == "cursor":
                return ("inst", typ)
            if typ in ("boto", "boto-session") and (name in ("client", "resource")
                                                     or name[:1].isupper()):
                return ("inst", "boto")
            if typ == "boto" and name in ("get_paginator", "get_waiter"):
                return ("inst", "boto")
            if typ == "redis" and name == "pipeline":
                return ("inst", "redis")
            if typ == "executor" and name == "submit":
                return ("inst", "future")
        return None

    # ------------------------------------------------------------ blocking calls

    def blocking(self, call, func):
        """(label, kind) when this one call blocks by itself, else None."""
        module = func.module
        f = call.func
        if isinstance(f, ast.Attribute) and f.attr in ("read", "readlines", "read_text",
                                                        "read_bytes"):
            if self.is_file_read(f, func) and not call.args:
                return ("open()." + f.attr, "file")
        ref = self.resolve(f, func, module)
        if not ref:
            return None
        if ref[0] == "ext":
            name = ref[1]
            if name not in EXTERNAL or (
                    name == "os.waitpid" and "WNOHANG" in "".join(map(ast.dump, call.args))):
                return None
            kind = EXTERNAL[name]
            if name == "time.sleep" and call.args:
                value = getattr(call.args[0], "value", None)
                if value == 0:
                    return None
                if isinstance(value, (int, float)) and value < 0.05:
                    kind = "file"  # tiny fixed pause: report as low
            return (name, kind)
        if ref[0] != "method":
            return None
        _, typ, name = ref
        label = "%s.%s" % (typ, name)
        if typ == "boto":
            if name in BOTO_LOCAL or name[:1].isupper():
                return None
            return ("boto3 " + name, "cloud")
        if typ == "redis":
            return None if name in REDIS_LOCAL else ("redis " + name, "cache")
        if name not in METHODS.get(typ, {}):
            return None
        if typ in ("lock", "queue") and name in ("acquire", "get", "put") and any(
                getattr(a, "value", None) is False
                for a in list(call.args[:1 if name == "acquire" else 0])
                + [k.value for k in call.keywords if k.arg in ("blocking", "block")]):
            return None
        return (label, METHODS[typ][name])

    def is_file_read(self, attribute, func):
        base = attribute.value
        if attribute.attr in ("read_text", "read_bytes"):
            ref = self.resolve(base.func, func, func.module) if isinstance(base, ast.Call) else None
            return ref == ("ext", "pathlib.Path")
        values = [base]
        if isinstance(base, ast.Name):
            values = func.locals.get(base.id, [])
        return any(isinstance(v, ast.Call) and self.resolve(v.func, func, func.module)
                   in (("ext", "open"), ("ext", "io.open")) for v in values)

    def calls(self, func):
        """Calls in `func` that run inline: not awaited and not handed to asyncio."""
        if func not in self.call_cache:
            self.call_cache[func] = list(self.inline_calls(func))
        return self.call_cache[func]

    def inline_calls(self, func):
        deferred, iterated = set(), set()
        for n in func.body:
            if isinstance(n, ast.Await):
                deferred.add(id(n.value))
            elif isinstance(n, ast.AsyncWith):
                deferred.update(id(i.context_expr) for i in n.items)
            elif isinstance(n, ast.AsyncFor):
                deferred.add(id(n.iter))
            elif isinstance(n, (ast.For, ast.comprehension)):
                iterated.add(id(n.iter))
            elif isinstance(n, ast.With):
                iterated.update(id(i.context_expr) for i in n.items)
            elif isinstance(n, ast.YieldFrom):
                iterated.add(id(n.value))
            if isinstance(n, ast.Call):
                ref = self.resolve(n.func, func, func.module)
                if ref and ref[0] == "ext":
                    name = ref[1]
                    if name in AWAITERS:
                        deferred.update(id(a.value if isinstance(a, ast.Starred) else a)
                                        for a in n.args)
                    if name in ("list", "tuple", "set", "sorted", "sum", "dict", "next"):
                        iterated.update(id(a) for a in n.args)
        for n in func.body:
            if isinstance(n, ast.Call) and id(n) not in deferred:
                yield n, id(n) in iterated

    def callee(self, call, func, iterated):
        """The project `def` that this call runs on the spot, if any."""
        ref = self.resolve(call.func, func, func.module)
        if not ref:
            return None
        target = None
        if ref[0] == "func":
            target = ref[1]
        elif ref[0] == "class":
            for c in self.mro(ref[1], 0):
                if "__init__" in c.methods:
                    target = c.methods["__init__"]
                    break
        if not target or target.is_async or (target.is_generator and not iterated):
            return None
        return target

    def reach(self, func, seen=()):
        """Blocking calls a plain `def` runs: (chain, label, kind, where)."""
        key = (func, len(seen))
        if key in self.memo:
            return self.memo[key]
        if func in seen or len(seen) >= MAX_HOPS:
            return []
        found = []
        for call, iterated in self.calls(func):
            if func.module.ignored(call.lineno):
                continue
            hit = self.blocking(call, func)
            if hit and hit[1] == "file":
                continue  # a small config read behind a helper is normal: noise
            if hit:
                found.append(((func.name,), hit[0], hit[1],
                              "%s:%d" % (func.module.rel, call.lineno)))
                continue
            target = self.callee(call, func, iterated)
            if target:
                for chain, label, kind, where in self.reach(target, seen + (func,)):
                    found.append(((func.name,) + chain, label, kind, where))
        # keep the worst sink first, then the shortest path
        found.sort(key=lambda h: (RANK[KINDS[h[2]][0]], len(h[0])))
        self.memo[key] = found[:20]
        return self.memo[key]


# ---------------------------------------------------------------- the checks


def context_severity(func, severity):
    if TEST_PATH.search(func.module.rel.replace(os.sep, "/")):
        return "low", " (in test code)"
    decorators = " ".join(ast.dump(d) for d in func.node.decorator_list)
    if func.name in ("lifespan", "startup", "shutdown") or (
            "on_event" in decorators):
        return "low", " (runs at startup or shutdown, not per request)"
    return severity, ""


def check_direct_and_helpers(project, func, add):
    for call, iterated in project.calls(func):
        hit = project.blocking(call, func)
        if hit:
            label, kind = hit
            severity, why, fix = KINDS[kind]
            add("blocking-call", severity, func, call,
                "%s blocks inside async def %s" % (label, func.name), why, fix)
            continue
        target = project.callee(call, func, iterated)
        if not target:
            continue
        hits = project.reach(target)
        if not hits:
            continue
        chain, label, kind, where = hits[0]
        severity, why, fix = KINDS[kind]
        path = " -> ".join((func.name,) + chain + (label,))
        more = " (and %d more blocking call(s) below)" % (len(hits) - 1) if len(hits) > 1 else ""
        add("blocking-via-helper", severity, func, call,
            "%s, the call is at %s%s" % (path, where, more), why,
            "`await asyncio.to_thread(%s, ...)`, or make the call async" % chain[0])


def is_exit_stack(expr, func):
    """contextlib's stack.callback(x) only registers x."""
    values = func.locals.get(expr.id, []) if isinstance(expr, ast.Name) else []
    return any("ExitStack" in ast.dump(v) for v in values)


def check_wrapper(project, func, add):
    """An async def that runs a handler it was given without await or a thread."""
    module = func.module
    parents = {}
    for n in func.body:
        for child in ast.iter_child_nodes(n):
            parents[child] = n
    handled_later = set()  # names that are only ever awaited
    probes_awaitable = False
    for n in func.body:
        if isinstance(n, ast.Await) and isinstance(n.value, ast.Name):
            handled_later.add(n.value.id)
        if isinstance(n, ast.Call):
            name = getattr(n.func, "attr", getattr(n.func, "id", ""))
            if name in ("isawaitable", "iscoroutine", "isfuture"):
                probes_awaitable = True
            if name in ("create_task", "ensure_future", "gather", "wait_for"):
                handled_later.update(a.id for a in n.args if isinstance(a, ast.Name))

    for call, _ in project.calls(func):
        node = call.func
        ref = project.resolve(node, func, module)
        shape = None
        if isinstance(node, ast.Name) and ref and ref[0] == "param":
            owner = ref[2]
            forwards = any(isinstance(a, ast.Starred) for a in call.args) or any(
                k.arg is None for k in call.keywords)
            named = bool(HANDLER_NAME.match(node.id)) and not REGISTERS.match(node.id)
            if owner is not func:  # decorator or factory: the outer function's argument
                if named:
                    shape = "high" if forwards else "medium"
            elif named:
                shape = "medium"
        elif (isinstance(node, ast.Attribute) and HANDLER_NAME.match(node.attr)
              and not REGISTERS.match(node.attr) and not is_exit_stack(node.value, func)):
            base = project.resolve(node.value, func, module)
            # a looked-up attribute such as route.endpoint(request), not a module function
            if (ref is None or ref[0] == "param") and base and base[0] in (
                    "param", "local", "obj") and node.attr not in ("f", "method", "route"):
                shape = "medium"
        elif isinstance(node, (ast.Subscript, ast.Call)):
            inner = node.value if isinstance(node, ast.Subscript) else node
            text = getattr(inner, "attr", getattr(inner, "id", ""))
            if (isinstance(node, ast.Subscript) and re.search(
                    r"handler|callback|route|endpoint|command|action|dispatch", text, re.I)):
                shape = "medium"
            elif (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "getattr"):
                shape = "medium"
        elif (isinstance(node, ast.Name) and ref and ref[0] == "local"
              and HANDLER_NAME.match(node.id)):
            shape = "medium"  # handler = self.routes[path]; handler(request)
        if not shape:
            continue
        parent = parents.get(call)
        if isinstance(parent, (ast.Assign, ast.AnnAssign)) and not probes_awaitable:
            targets = getattr(parent, "targets", None) or [parent.target]
            if any(isinstance(t, ast.Name) and t.id in handled_later for t in targets):
                continue
        label = ast.unparse(node) if hasattr(ast, "unparse") else "handler"
        add("sync-wrapper", shape, func, call,
            "async def %s calls %s(...) inline, so a plain def passed in runs on the loop"
            % (func.name, label),
            "frameworks run a plain def in a thread; this wrapper takes that away",
            "await it if it is a coroutine function, else "
            "`await asyncio.to_thread(%s, ...)`" % label)


def analyse(modules):
    project = Project(modules)
    findings, seen = [], set()

    def add(check, severity, func, call, what, why, fix):
        module = func.module
        lines = (call.lineno, func.node.lineno, getattr(call, "end_lineno", call.lineno))
        key = (module.rel, call.lineno, call.col_offset)
        if key in seen or any(module.ignored(n) for n in lines):
            return
        seen.add(key)
        severity, note = context_severity(func, severity)
        if "to_thread" in fix:
            fix += ". " + OVERLAP
        findings.append({"check": check, "severity": severity,
                         "where": "%s:%d" % (module.rel, call.lineno),
                         "what": what + note, "why": why, "fix": fix})

    failed = []
    for module in modules:
        for func in module.all_funcs:
            if not func.is_async:
                continue
            try:
                check_direct_and_helpers(project, func, add)
                check_wrapper(project, func, add)
            except RecursionError:
                failed.append({"what": "%s:%d %s" % (module.rel, func.node.lineno, func.name),
                               "reason": "code is nested too deeply to analyse"})

    def order(f):
        path, line = f["where"].rsplit(":", 1)
        return RANK[f["severity"]], path, int(line)

    return sorted(findings, key=order), failed


# ---------------------------------------------------------------- reading files


def load(paths, include_tests=False):
    modules, not_checked, skipped, tests = [], [], [], []

    def cannot(what, reason):
        not_checked.append({"what": what, "reason": reason})

    def read(path, root):
        rel = os.path.relpath(path, root)
        try:
            if not os.path.isfile(path):
                return cannot(rel, "not a regular file")
            if os.path.getsize(path) > MAX_BYTES:
                return cannot(rel, "larger than %d bytes" % MAX_BYTES)
            with open(path, "rb") as handle:
                source = handle.read()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(source)
            parts = rel[:-3].split(os.sep) if rel.endswith(".py") else rel.split(os.sep)
            is_pkg = parts[-1] == "__init__"
            if is_pkg:
                parts = parts[:-1]
            text = source.decode("utf-8", "replace")
            module = Module(rel, ".".join(parts), is_pkg, tree,
                            re.split(r"\r\n|\r|\n", text))
            build_module(module)
            modules.append(module)
        except OSError as error:
            cannot(rel, "cannot read: %s" % (error.strerror or error))
        except SyntaxError as error:
            cannot(rel, "does not parse with Python %d.%d: line %s: %s"
                   % (sys.version_info[0], sys.version_info[1], error.lineno, error.msg))
        except (ValueError, RecursionError, MemoryError) as error:
            cannot(rel, "does not parse: %s" % type(error).__name__)

    for path in paths:
        path = os.path.abspath(path)
        if os.path.isfile(path):
            read(path, os.path.dirname(path))
            continue
        if not os.path.isdir(path):
            cannot(path, "no such file or directory")
            continue

        def walk_error(error, root=path):
            cannot(os.path.relpath(error.filename, root),
                   "cannot list: %s" % (error.strerror or error))

        for folder, dirs, files in os.walk(path, onerror=walk_error):
            for d in sorted(dirs):
                full = os.path.join(folder, d)
                if d in SKIP_DIRS:
                    skipped.append(os.path.relpath(full, path))
                elif os.path.islink(full):
                    cannot(os.path.relpath(full, path), "symlinked directory, not followed")
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS
                             and not os.path.islink(os.path.join(folder, d)))
            for name in sorted(files):
                if name.endswith(".py"):
                    full = os.path.join(folder, name)
                    if not include_tests and TEST_PATH.search(
                            os.path.relpath(full, path).replace(os.sep, "/")):
                        tests.append(full)
                    elif os.path.islink(full):
                        cannot(os.path.relpath(full, path), "symlinked file, not followed")
                    else:
                        read(full, path)
    if skipped:
        cannot("%d folder(s): %s" % (len(skipped), ", ".join(skipped[:4])
                                     + (", ..." if len(skipped) > 4 else "")),
               "dependency, build or VCS folders are skipped")
    if tests:
        cannot("%d test file(s)" % len(tests), "skipped by default, use --include-tests")
    return modules, not_checked


def scan(paths, include_tests=False):
    modules, not_checked = load(paths, include_tests)
    findings, failed = analyse(modules)
    return findings, not_checked + failed, len(modules)


# ---------------------------------------------------------------- output

# C0, C1, DEL, and the bidi and zero-width characters that can disguise text
UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff"
                    "\ud800-\udfff]")


def clean(value):
    return UNSAFE.sub("?", value)


def cleaned(items):
    return [{k: clean(v) for k, v in item.items()} for item in items]


def render(findings, not_checked, files, colour):
    codes = {"high": "31;1", "medium": "33;1", "low": "36"}

    def wrap(label, text):
        return textwrap.fill(text, 79, initial_indent="  " + label,
                             subsequent_indent=" " * (2 + len(label)),
                             break_long_words=True, break_on_hyphens=False)

    out = []
    for f in findings:
        tag = f["severity"].upper()
        if colour:
            tag = "\033[%sm%s\033[0m" % (codes[f["severity"]], tag)
        out += ["%s  %s  [%s]" % (tag, f["where"], f["check"]), wrap("what: ", f["what"]),
                wrap("why:  ", f["why"]), wrap("fix:  ", f["fix"]), ""]
    if not_checked:
        out.append("NOT CHECKED (no result for these, they are not a pass):")
        out += [wrap("- ", "%s: %s" % (n["what"], n["reason"])) for n in not_checked]
        out.append("")
    counts = ", ".join("%d %s" % (sum(f["severity"] == s for f in findings), s) for s in RANK)
    out.append("%d finding(s) (%s) in %d file(s) parsed, %d item(s) not checked."
               % (len(findings), counts, files, len(not_checked)))
    return "\n".join(out)


# ---------------------------------------------------------------- demo

DEMO_FILES = {
    "app/reports.py": '''\
import asyncio
import time

import requests

from app.db import load_rows
from app.util import with_logging


async def export():
    time.sleep(30)                                  # flagged: blocking-call


async def get_report(report_id):
    return load_rows(report_id)                     # flagged: blocking-via-helper


@with_logging
def nightly(report_id):
    return requests.get("https://example.com/n", timeout=60)


async def healthy(report_id):                       # not flagged
    await asyncio.sleep(1)
    return await asyncio.to_thread(load_rows, report_id)


def plain_endpoint():                               # not flagged: runs in a thread
    time.sleep(30)
''',
    "app/db.py": '''\
import requests


def load_rows(report_id):
    return requests.get("https://example.com/rows/%s" % report_id).json()
''',
    "app/util.py": '''\
def with_logging(func):
    async def wrapper(*args, **kwargs):
        return func(*args, **kwargs)                # flagged: sync-wrapper
    return wrapper
''',
    "app/broken.py": "def unfinished(:\n",
}


def demo_project(folder):
    for name, text in DEMO_FILES.items():
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)


# ---------------------------------------------------------------- live measurement


def measure(blocking, slow=3.1, period=0.5, timeout=0.25, probes=8):
    """Serve /health and /slow on 127.0.0.1, then probe /health while /slow runs."""
    loop = asyncio.new_event_loop()
    ready, port = threading.Event(), []

    async def handle(reader, writer):
        try:
            line = await reader.readline()
            await reader.readuntil(b"\r\n\r\n")
            if b" /slow " in line:
                if blocking:
                    time.sleep(slow)  # frozen-loop: ignore
                else:
                    await asyncio.to_thread(time.sleep, slow)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                         b"Connection: close\r\n\r\nok")
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    def serve():
        asyncio.set_event_loop(loop)
        server = loop.run_until_complete(asyncio.start_server(handle, "127.0.0.1", 0))
        port.append(server.sockets[0].getsockname()[1])
        ready.set()
        loop.run_forever()
        server.close()
        loop.run_until_complete(server.wait_closed())
        loop.run_until_complete(loop.shutdown_default_executor())
        loop.close()

    def get(path, limit):
        started = time.monotonic()
        try:
            with socket.create_connection(("127.0.0.1", port[0]), limit) as s:
                s.settimeout(limit)
                s.sendall(b"GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" % path)
                ok = s.recv(100).startswith(b"HTTP/1.1 200")
        except OSError:
            ok = False
        return ok, (time.monotonic() - started) * 1000

    server_thread = threading.Thread(target=serve, daemon=True)
    server_thread.start()
    if not ready.wait(5):
        raise OSError("demo server did not start")
    results = [None] * probes

    def probe(i):
        results[i] = get(b"/health", timeout)

    slow_thread = threading.Thread(target=get, args=(b"/slow", slow + 5))
    start = time.monotonic()
    slow_thread.start()
    threads = []
    for i in range(probes):
        time.sleep(max(0, start + 0.2 + i * period - time.monotonic()))
        threads.append(threading.Thread(target=probe, args=(i,)))
        threads[-1].start()
    for t in threads + [slow_thread]:
        t.join()
    loop.call_soon_threadsafe(loop.stop)
    server_thread.join()
    return results


def show_measurement():
    print("LIVE MEASUREMENT on 127.0.0.1: a 3.1 s call is running, /health is probed")
    print("8 times, every 0.5 s, with a 0.25 s timeout.\n")
    for name, blocking in (("time.sleep on the loop", True),
                           ("asyncio.to_thread", False)):
        try:
            results = measure(blocking)
        except OSError as error:
            print("  not measured: %s" % error)
            return
        good = sorted(ms for ok, ms in results if ok)
        timing = ("ok latency median %.1f ms, max %.1f ms"
                  % (good[len(good) // 2], good[-1])) if good else "no successful probe"
        print("  %-23s %d of %d probes failed; %s"
              % (name, len(results) - len(good), len(results), timing))
    print()


# ---------------------------------------------------------------- command line


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="frozen-loop.py",
        description="Find blocking calls that freeze a whole async Python service.")
    parser.add_argument("paths", nargs="*", help="files or folders to scan")
    parser.add_argument("--demo", action="store_true",
                        help="scan built-in demo data and measure a real stall")
    parser.add_argument("--include-tests", action="store_true",
                        help="also scan test files (their findings are low)")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    parser.add_argument("--fail-on", choices=list(RANK),
                        help="exit 1 if a finding is at or above this severity")
    args = parser.parse_args(argv)
    if args.demo == bool(args.paths):
        parser.error("give either paths to scan or --demo")

    if args.demo:
        with tempfile.TemporaryDirectory() as folder:
            demo_project(folder)
            findings, not_checked, files = scan([folder])
        if args.json:
            not_checked.append({"what": "live stall measurement",
                                "reason": "runs only without --json"})
    else:
        findings, not_checked, files = scan(args.paths, args.include_tests)
    findings, not_checked = cleaned(findings), cleaned(not_checked)

    if args.json:
        print(json.dumps({"tool": "frozen-loop", "version": VERSION, "demo": args.demo,
                          "findings": findings, "not_checked": not_checked}, indent=2))
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        if args.demo:
            print("DEMO DATA: a made-up project written to a temporary folder.\n")
        colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(render(findings, not_checked, files, colour))
        if args.demo:
            print("\nHealthy, so not flagged: healthy() in app/reports.py (awaits and uses a\n"
                  "thread) and plain_endpoint() (a plain def, which runs in a thread).\n")
            show_measurement()

    if not files:
        print("frozen-loop: no Python file could be checked", file=sys.stderr)
        return 2
    if args.fail_on and any(RANK[f["severity"]] <= RANK[args.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
