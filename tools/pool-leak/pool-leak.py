#!/usr/bin/env python3
"""pool-leak: find session state that leaks through a transaction-mode pooler.

  pool-leak.py scan PATH            static check of .py and .sql files
  pool-leak.py config INI           static check of pgbouncer.ini
  pool-leak.py lab                  show the leaks on a throwaway local server
  pool-leak.py --demo               scan and config on built-in fake data

Standard library only. scan and config only read files. lab starts its own
PostgreSQL and PgBouncer on unix sockets in a temp folder and removes them.
"""
import argparse
import ast
import glob
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unicodedata
import warnings

TOOL = "pool-leak"
VERSION = "0.1.0"
RANK = {"high": 0, "medium": 1, "low": 2}
MAX_BYTES = 2_000_000

# check id: (severity, why, fix)
CHECKS = {
    "session-read-only": (
        "high",
        "The next client of this server connection can get a read-only session: its writes fail "
        "with 'cannot execute INSERT in a read-only transaction'. PgBouncer 1.26+ with "
        "PostgreSQL 14+ restores default_transaction_read_only; older versions do not.",
        "BEGIN READ ONLY; ...; COMMIT  (or SET LOCAL transaction_read_only = on inside BEGIN)"),
    "session-characteristics": (
        "high",
        "Session defaults for isolation, read-only or deferrable stay on the server connection. "
        "default_transaction_isolation and default_transaction_deferrable are not restored by "
        "any PgBouncer version.",
        "BEGIN ISOLATION LEVEL ... [READ ONLY] [DEFERRABLE]; ...; COMMIT"),
    "session-search-path": (
        "high",
        "Another client's unqualified table names resolve in your schema. PgBouncer 1.26+ "
        "restores search_path only when PostgreSQL is 18 or newer.",
        "BEGIN; SET LOCAL search_path = ...; ...; COMMIT  (or schema-qualify names)"),
    "session-role": (
        "high",
        "The next client runs with your role: more or fewer permissions, and row level security "
        "sees the wrong user. PgBouncer does not restore SET ROLE.",
        "BEGIN; SET LOCAL ROLE ...; ...; COMMIT"),
    "session-set": (
        "medium",
        "SET without LOCAL stays on the server connection and applies to whichever client gets "
        "it next, while your own next transaction may land on a connection without it.",
        "BEGIN; SET LOCAL name = value; ...; COMMIT  (or ALTER ROLE ... SET name = value)"),
    "set-config-session": (
        "medium",
        "set_config(..., false) is a session-level SET.",
        "set_config(name, value, true) inside a transaction"),
    "session-advisory-lock": (
        "high",
        "The lock stays on the server connection after your transaction ends. Your unlock may run "
        "on a different connection, so other workers wait forever, and the client that inherits "
        "the connection can take the same lock again.",
        "pg_advisory_xact_lock(...) or pg_try_advisory_xact_lock(...) inside a transaction"),
    "listen": (
        "medium",
        "LISTEN registers on a server connection you give back at the end of the transaction: "
        "notifications are lost or delivered to another client.",
        "Use a direct connection, or a session-mode pool, for the listener. NOTIFY is fine."),
    "sql-prepare": (
        "medium",
        "SQL PREPARE, EXECUTE and DEALLOCATE are passed straight to PostgreSQL. The statement "
        "exists on one server connection only; PgBouncer's prepared statement support does not "
        "cover them.",
        "Use protocol-level prepared statements (PgBouncer 1.21+, max_prepared_statements > 0), "
        "or PREPARE, EXECUTE and DEALLOCATE inside one transaction"),
    "temp-table": (
        "medium",
        "The temporary object outlives your transaction: the next client sees its rows or gets "
        "'relation already exists', and your next transaction may not find it.",
        "CREATE TEMP TABLE ... ON COMMIT DROP, inside an explicit transaction"),
    "hold-cursor": (
        "medium",
        "A WITH HOLD cursor lives on the server connection after COMMIT. FETCH may run on a "
        "different connection, and the cursor's result stays allocated for others.",
        "Use a cursor without HOLD and read it in the same transaction"),
    "load-library": (
        "low",
        "LOAD changes one server session, not your client.",
        "Configure session_preload_libraries for the role or database"),
    "psycopg2-autocommit-session": (
        "high",
        "With autocommit on, psycopg2 sends set_session/readonly/isolation_level/deferrable as a "
        "session-level SET default_transaction_*. (If autocommit is switched on afterwards, the "
        "mode is silently not applied at all.) With autocommit off it is added to BEGIN and does "
        "not leak.",
        "Keep autocommit off for this, or write BEGIN READ ONLY ... COMMIT yourself"),
    "sqlalchemy-autocommit-readonly": (
        "high",
        "With AUTOCOMMIT, postgresql_readonly/deferrable never becomes BEGIN READ ONLY. On "
        "psycopg2 it is either a session-level SET, which leaks, or silently not applied. With "
        "both set as execution options, which of the two happens can differ between process runs.",
        "Use postgresql_readonly without AUTOCOMMIT: the driver then sends BEGIN READ ONLY"),
    "connect-event-state": (
        "high",
        "A connect event runs once per client connection. Behind a transaction pooler the state "
        "lands on one arbitrary server connection: your later transactions may miss it and other "
        "clients get it.",
        "SET LOCAL in a 'begin' event, ALTER ROLE ... SET, or the pooler's connect_query"),
    "prepared-statements": (
        "low",
        "Server-side prepared statements are turned on explicitly. Behind PgBouncer they need "
        "1.21+ with max_prepared_statements > 0; otherwise they fail with 'prepared statement "
        "does not exist' or 'already exists'.",
        "Set max_prepared_statements on PgBouncer, or prepare_threshold=None on psycopg 3"),
    "startup-options": (
        "low",
        "options=-c ... is a startup parameter. PgBouncer rejects parameters it does not track, "
        "and silently drops them if ignore_startup_parameters lists them or 'options'.",
        "SET LOCAL per transaction, or ALTER ROLE ... SET"),
    # config checks
    "reset-query-incomplete": (
        "high",
        "The reset query is what cleans a server connection before the next client gets it. "
        "Without DISCARD ALL, state from the last client remains.",
        "server_reset_query = DISCARD ALL"),
    "reset-query-never-runs": (
        "medium",
        "server_reset_query is set, but PgBouncer does not run it in transaction or statement "
        "pooling unless server_reset_query_always = 1. It looks like cleanup and does nothing.",
        "Fix the application to use SET LOCAL and xact locks. server_reset_query_always = 1 is "
        "a stopgap: every client then loses its state after each transaction."),
    "read-only-not-restored": (
        "high",
        "A client that sets its session read-only leaves it on the server connection, and other "
        "clients' writes fail.",
        "Upgrade to PgBouncer 1.26+, or on PostgreSQL 14+ add default_transaction_read_only to "
        "track_extra_parameters (keep IntervalStyle in the list)"),
    "search-path-not-restored": (
        "high",
        "A client's SET search_path stays on the server connection, so other clients read and "
        "write tables in the wrong schema.",
        "PostgreSQL 18+ with PgBouncer 1.26+ restores it. Before that use SET LOCAL or "
        "schema-qualified names."),
    "tracked-but-not-reported": (
        "medium",
        "PgBouncer only learns of a SET for parameters PostgreSQL reports to the client. For "
        "others, track_extra_parameters covers startup values only and SET still leaks.",
        "Use SET LOCAL or ALTER ROLE ... SET for this parameter"),
    "startup-parameter-ignored": (
        "medium",
        "Clients that ask for this setting at connect time are accepted and the setting is "
        "silently dropped.",
        "Remove it from ignore_startup_parameters and set it with ALTER ROLE ... SET"),
    "ignore-has-no-effect": (
        "low",
        "In PgBouncer 1.26.0 a tracked parameter listed in ignore_startup_parameters was still "
        "tracked.",
        "Upgrade to 1.26.1 or newer"),
    "prepared-statements-off": (
        "medium",
        "Protocol-level prepared statements break in transaction pooling when PgBouncer does not "
        "track them.",
        "max_prepared_statements = 200 (PgBouncer 1.21+), or turn them off in the driver"),
}


def clean(text, limit=300):
    """Drop control, format and bidi characters from anything we did not write."""
    out = "".join(c for c in str(text) if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))
    return out if len(out) <= limit else out[:limit] + "..."


def finding(check, where, what, severity=None):
    sev, why, fix = CHECKS[check]
    return {"check": check, "severity": severity or sev, "where": clean(where),
            "what": clean(what), "why": why, "fix": fix}


def skipped(what, reason):
    return {"what": clean(what), "reason": clean(reason)}


# ---------------------------------------------------------------- SQL matching

TOKEN = re.compile(
    r"""--[^\n]*|/\*.*?\*/|'(?:[^']|'')*'?|"(?:[^"]|"")*"?|(\$[A-Za-z_0-9]*\$).*?(?:\1|\Z)|;""",
    re.S)


def statements(sql):
    """Split on ; outside quotes and comments. Yields (line_offset, statement)."""
    buf, start, last = [], 0, 0
    for m in TOKEN.finditer(sql):
        buf.append(sql[last:m.start()])
        last = m.end()
        tok = m.group(0)
        if tok == ";":
            yield _stmt(sql, start, "".join(buf))
            buf, start = [], m.end()
        elif tok.startswith(("--", "/*")):
            buf.append(" ")
        else:
            buf.append(tok)
    buf.append(sql[last:])
    yield _stmt(sql, start, "".join(buf))


def _stmt(sql, start, text):
    # line of the first real character, skipping leading blanks and comments
    lead = re.compile(r"(?:\s|--[^\n]*|/\*.*?\*/)*", re.S).match(sql, start).end()
    return sql.count("\n", 0, lead), " ".join(text.split())


GUCS = set("""search_path statement_timeout lock_timeout idle_in_transaction_session_timeout
idle_session_timeout transaction_timeout work_mem maintenance_work_mem temp_buffers timezone
datestyle intervalstyle application_name client_encoding client_min_messages
extra_float_digits standard_conforming_strings synchronous_commit session_replication_role
row_security jit random_page_cost seq_page_cost effective_cache_size effective_io_concurrency
max_parallel_workers_per_gather max_parallel_workers default_transaction_read_only
default_transaction_isolation default_transaction_deferrable default_tablespace
temp_tablespaces default_table_access_method check_function_bodies xmloption bytea_output
cursor_tuple_fraction from_collapse_limit join_collapse_limit geqo log_statement
log_min_duration_statement vacuum_cost_delay plan_cache_mode lc_messages lc_monetary
lc_numeric lc_time""".split())
GUC_PREFIXES = ("log_", "enable_", "default_", "jit_", "geqo_", "parallel_", "autovacuum_")

VAL = r"""(?:'[^']*'|"[^"]*"|[\w.$?-]+|%s|%\(\w+\)s|\{\w*\}|:\w+)"""
# keyword-only statements that also read as English: need SQL-looking context
PROSEY = [
    ("session-role", re.compile(r"^SET (?:SESSION )?ROLE(?: (?!NONE$)" + VAL + r")?$", re.I)),
    ("session-role", re.compile(r"^SET (?:SESSION )?SESSION AUTHORIZATION(?: (?!DEFAULT$)" + VAL + r")?$", re.I)),
    ("session-search-path", re.compile(r"^SET (?:SESSION )?SCHEMA(?: " + VAL + r")?$", re.I)),
    ("session-set", re.compile(r"^SET (?:SESSION )?(?:NAMES|TIME ZONE)(?: " + VAL + r")?$", re.I)),
    ("listen", re.compile(r'^LISTEN(?: (?:"[^"]+"|[\w?]+|%s|\{\w*\}))?$', re.I)),
    ("sql-prepare", re.compile(r"^PREPARE (?!TRANSACTION\b)[\w?{}]+ ?(?:\([^)]*\) ?)?AS\b", re.I)),
    ("sql-prepare", re.compile(r"^DEALLOCATE (?:PREPARE )?(?!ALL$)[\w?{}%]+$", re.I)),
    ("load-library", re.compile(r"^LOAD '[^']+'$", re.I)),
]
SQL_HEAD = re.compile(r"^\(?(SELECT|WITH|INSERT|UPDATE|DELETE|PERFORM|DO|CALL)\b", re.I)


def match_statement(stmt, sqlish, partial):
    """Return the check ids for one SQL statement.

    sqlish: known to be SQL. partial: the string is concatenated, so a value may follow.
    """
    hits = []
    m = re.match(r"(?i)SET (SESSION )?CHARACTERISTICS AS TRANSACTION (.+)", stmt)
    if m:
        ro = re.search(r"(?i)\bREAD ONLY\b", m.group(2))
        return ["session-read-only" if ro else "session-characteristics"]
    m = re.match(r"(?i)SET (?!LOCAL )(?:SESSION )?([A-Za-z_][\w.]*) ?(?:=| TO\b) ?(.*)", stmt)
    if m:
        name, value = m.group(1).lower(), m.group(2).strip().lower()
        if (value or partial) and (name in GUCS or "." in name or name.startswith(GUC_PREFIXES)):
            if name == "default_transaction_read_only":
                return [] if value in ("off", "false", "'off'", "default", "0") else ["session-read-only"]
            if name == "search_path":
                return ["session-search-path"]
            if name.startswith("default_transaction_"):
                return ["session-characteristics"]
            return [] if value == "default" else ["session-set"]
    for check, rx in PROSEY:
        if rx.match(stmt) and (sqlish or stmt.split(" ")[0].isupper()):
            # "SET SCHEMA" or "LISTEN" alone is a fragment, not a statement
            if partial or not re.match(r"(?i)(LISTEN|SET (SESSION )?(SCHEMA|ROLE|NAMES|TIME ZONE|SESSION AUTHORIZATION))$", stmt):
                return [check]
    if re.match(r"(?i)CREATE (?:OR REPLACE )?(?:GLOBAL |LOCAL )?TEMP(?:ORARY)? (TABLE|SEQUENCE|VIEW) "
                r"(?:IF NOT EXISTS )?\S", stmt) and not re.search(r"(?i)\bON COMMIT DROP\b", stmt):
        hits.append("temp-table")
    if re.match(r"(?i)DECLARE \S+ .*?\bCURSOR WITH HOLD\b", stmt):
        hits.append("hold-cursor")
    if SQL_HEAD.match(stmt):
        if re.search(r"(?i)\bpg_(?:try_)?advisory_lock(?:_shared)?\s*\(", stmt):
            hits.append("session-advisory-lock")
        if re.search(r"(?i)\bset_config\s*\(\s*(?:[^()]|\([^()]*\))*?,\s*(?:false|'f(?:alse)?')\s*\)", stmt):
            hits.append("set-config-session")
    return hits


LITERAL = re.compile(r"""(?<![\w$])[Ee]'(?:\\.|''|[^'\\])*'?|'(?:[^']|'')*'?|"(?:[^"]|"")*"?"""
                     r"""|(\$(?:[A-Za-z_]\w*)?\$).*?(?:\1|\Z)""", re.S)
PASSWORD = re.compile(r"""(?i)(password\s*=\s*)[^\s'";,&)]+""")


def mask(stmt):
    """SQL as it may be shown: no quoted literal and no password= value. Mask before cutting."""
    return PASSWORD.sub(r"\1***", LITERAL.sub(lambda m: "'***'", stmt))


def scan_sql(sql, sqlish=True, partial=False):
    for line, stmt in statements(sql):
        for check in match_statement(stmt, sqlish, partial):
            yield line, check, stmt


# ---------------------------------------------------------------- Python files

QUIET_CALLS = {"print", "debug", "info", "warning", "warn", "error", "exception", "critical",
               "log", "add_argument", "echo", "secho", "deprecated"}
SQL_CALLS = {"execute", "executemany", "executescript", "exec_driver_sql", "text", "SQL", "sql",
             "mogrify", "fetch", "fetchrow", "fetchval"}


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else "?")
    return ".".join(reversed(parts))


def call_name(node):
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")


def const(node):
    return node.value if isinstance(node, ast.Constant) else None


def scan_python(source, path):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    nodes = list(ast.walk(tree))
    parent = {child: n for n in nodes for child in ast.iter_child_nodes(n)}
    imports = set()
    for n in nodes:
        if isinstance(n, ast.Import):
            imports.update(a.name.split(".")[0] for a in n.names)
        elif isinstance(n, ast.ImportFrom) and n.module:
            imports.add(n.module.split(".")[0])

    listeners = set()  # functions registered for the SQLAlchemy "connect" event
    autocommit = set()  # receivers with autocommit switched on somewhere in the file
    sa_autocommit = False
    for n in nodes:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in n.decorator_list:
                if isinstance(d, ast.Call) and call_name(d) in ("listens_for", "listen") \
                        and len(d.args) > 1 and const(d.args[1]) == "connect":
                    listeners.add(n.name)
        elif isinstance(n, ast.Assign) and const(n.value) is True:
            autocommit.update(dotted(t.value) for t in n.targets
                              if isinstance(t, ast.Attribute) and t.attr == "autocommit")
        elif isinstance(n, ast.Call):
            name = call_name(n)
            if name == "listen" and len(n.args) > 2 and const(n.args[1]) == "connect":
                listeners.add(dotted(n.args[2]).split(".")[-1])
            if isinstance(n.func, ast.Attribute):
                recv = dotted(n.func.value)
                if name == "set_session" and any(
                        k.arg == "autocommit" and const(k.value) is True for k in n.keywords):
                    autocommit.add(recv)
                if name == "set_isolation_level" and n.args and (
                        dotted(n.args[0]).endswith("ISOLATION_LEVEL_AUTOCOMMIT") or const(n.args[0]) == 0):
                    autocommit.add(recv)
            if any(k.arg == "isolation_level" and const(k.value) == "AUTOCOMMIT" for k in n.keywords):
                sa_autocommit = True
        if isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if k is not None and const(k) == "isolation_level" and const(v) == "AUTOCOMMIT":
                    sa_autocommit = True

    def in_listener(node):
        while node in parent:
            node = parent[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in listeners:
                return True
        return False

    out = []

    def add(node, check, what, line=None):
        out.append(finding(check, "%s:%d" % (path, line or node.lineno), what))

    for n in nodes:
        text = None
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            if not isinstance(parent.get(n), ast.JoinedStr):
                text = n.value
        elif isinstance(n, ast.JoinedStr):
            text = "".join(v.value if isinstance(v, ast.Constant) else "?" for v in n.values)
        if text is not None:
            up = parent.get(n)
            if isinstance(up, ast.Expr):
                continue  # docstring or bare string
            sqlish, quiet, hop = False, False, n
            while hop in parent and not isinstance(hop, ast.stmt):
                hop = parent[hop]
                if isinstance(hop, ast.Call):
                    nm = call_name(hop)
                    sqlish = sqlish or nm in SQL_CALLS
                    quiet = quiet or nm in QUIET_CALLS or nm.endswith(("Error", "Exception", "Warning"))
            if quiet or isinstance(hop, (ast.Raise, ast.Assert)):
                continue
            event = in_listener(n)
            for off, check, stmt in scan_sql(text, sqlish, isinstance(up, ast.BinOp)):
                if event and check.startswith(("session-", "set-config")):
                    check = "connect-event-state"
                add(n, check, mask(stmt)[:100], n.lineno + off)
            if re.search(r"(?:^|[?&\s])options=(?:-c|%2D)", text):
                add(n, "startup-options", "connection string sets options=-c")
        elif isinstance(n, ast.Assign) and "psycopg2" in imports:
            for t in n.targets:
                if isinstance(t, ast.Attribute) and t.attr in ("readonly", "isolation_level", "deferrable") \
                        and dotted(t.value) in autocommit and const(n.value) is not None:
                    add(n, "psycopg2-autocommit-session", "%s set with autocommit on" % dotted(t))
        elif isinstance(n, ast.Call):
            name = call_name(n)
            kw = {k.arg: k.value for k in n.keywords if k.arg}
            recv = dotted(n.func.value) if isinstance(n.func, ast.Attribute) else ""
            if name == "set_session" and "psycopg2" in imports and recv in autocommit and (
                    n.args or set(kw) & {"readonly", "isolation_level", "deferrable"}):
                add(n, "psycopg2-autocommit-session", "%s.set_session() with autocommit on" % recv)
            if sa_autocommit and (name in ("execution_options", "create_engine")) and any(
                    const(kw.get(k)) is True for k in ("postgresql_readonly", "postgresql_deferrable")):
                add(n, "sqlalchemy-autocommit-readonly", "postgresql_readonly/deferrable with AUTOCOMMIT")
            if "prepare_threshold" in kw and const(kw["prepare_threshold"]) is not None:
                add(n, "prepared-statements", "prepare_threshold=%r" % const(kw["prepare_threshold"]))
            elif name == "execute" and const(kw.get("prepare")) is True:
                add(n, "prepared-statements", "execute(..., prepare=True)")
            if const(kw.get("withhold")) is True:
                add(n, "hold-cursor", "cursor(withhold=True)")
            if "options" in kw and name in ("connect", "create_engine") \
                    and str(const(kw["options"])).lstrip().startswith("-c"):
                add(n, "startup-options", "connect(options=-c ...)")
            if name == "add_listener" and "asyncpg" in imports:
                add(n, "listen", "%s.add_listener()" % recv)
            if name in ("pg_advisory_lock", "pg_try_advisory_lock",
                        "pg_advisory_lock_shared", "pg_try_advisory_lock_shared") and recv.endswith("func"):
                add(n, "session-advisory-lock", "func.%s()" % name)
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values):
                if k is not None and const(k) == "options" and str(const(v)).lstrip().startswith("-c"):
                    add(n, "startup-options", "options=-c in connect arguments")
    return out


SKIP_DIRS = {".git", ".hg", "node_modules", "venv", ".venv", "__pycache__", "site-packages",
             ".tox", ".mypy_cache"}
OTHER_CODE = {".js", ".mjs", ".ts", ".tsx", ".go", ".rb", ".java", ".kt", ".rs", ".php", ".cs",
              ".scala", ".ex", ".exs", ".yml", ".yaml", ".ipynb"}


def scan_path(root):
    """Returns (findings, not_checked, files_checked)."""
    findings, not_checked, checked, other = [], [], 0, {}

    def walk_error(e):
        not_checked.append(skipped(e.filename, e.strerror or "cannot list"))

    if os.path.isfile(root):
        files = [root]
    elif os.path.isdir(root):
        files = []
        for base, dirs, names in os.walk(root, onerror=walk_error):
            for d in sorted(dirs):
                full = os.path.join(base, d)
                if d in SKIP_DIRS and d not in (".git", ".hg", "__pycache__"):
                    not_checked.append(skipped(os.path.relpath(full, root), "dependency or tool folder"))
                elif os.path.islink(full):
                    not_checked.append(skipped(os.path.relpath(full, root), "symlink, not followed"))
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            files.extend(os.path.join(base, n) for n in sorted(names))
    else:
        return [], [skipped(root, "no such file or directory")], 0

    for path in files:
        ext = os.path.splitext(path)[1].lower()
        if ext not in (".py", ".sql"):
            if ext in OTHER_CODE:
                other[ext] = other.get(ext, 0) + 1
            continue
        rel = os.path.relpath(path, root) if os.path.isdir(root) else path
        try:
            if os.path.islink(path) and path != root:
                not_checked.append(skipped(rel, "symlink, not followed"))
                continue
            if not os.path.isfile(path):
                not_checked.append(skipped(rel, "not a regular file"))
                continue
            if os.path.getsize(path) > MAX_BYTES:
                not_checked.append(skipped(rel, "larger than %d bytes" % MAX_BYTES))
                continue
            with open(path, "rb") as fh:
                source = fh.read().decode("utf-8-sig")
            if ext == ".py":
                found = scan_python(source, rel)
            else:
                # psql meta-commands and COPY data are not SQL
                source = re.sub(r"(?ms)^(COPY [^\n]*FROM stdin;)\n.*?^\\\.$",
                                lambda m: m.group(1) + "\n" * m.group(0).count("\n"), source)
                source = re.sub(r"(?m)^\\.*$", "", source)
                found = [finding(c, "%s:%d" % (rel, line + 1), mask(s)[:100]) for line, c, s in scan_sql(source)]
        except OSError as e:
            not_checked.append(skipped(rel, e.strerror or "cannot read"))
        except UnicodeDecodeError:
            not_checked.append(skipped(rel, "not UTF-8"))
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
            not_checked.append(skipped(rel, "Python %d.%d cannot parse it (%s)" % (
                sys.version_info[0], sys.version_info[1], type(e).__name__)))
        else:
            checked += 1
            findings.extend(found)
    if other:
        not_checked.append(skipped(
            ", ".join("%d %s" % (n, e) for e, n in sorted(other.items())) + " files",
            "only .py and .sql are scanned"))
    unique = {(f["check"], f["where"]): f for f in findings}
    return list(unique.values()), not_checked, checked


# ---------------------------------------------------------------- pgbouncer.ini

def parse_ini(path, not_checked, sections=None, depth=0):
    """Parse pgbouncer.ini. Never puts file content into an error message."""
    sections = sections if sections is not None else {}
    try:
        if not os.path.isfile(path):
            raise OSError(2, "no such file")
        with open(path, "rb") as fh:
            lines = fh.read(MAX_BYTES).decode("utf-8", "replace").splitlines()
    except OSError as e:
        not_checked.append(skipped(path, e.strerror or "cannot read"))
        return sections
    section = sections.get(None)
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line[0] in ";#":
            continue
        if line.startswith("%include"):
            target = line[len("%include"):].strip()
            target = os.path.join(os.path.dirname(os.path.abspath(path)), target)
            if depth < 5:
                parse_ini(target, not_checked, sections, depth + 1)
            else:
                not_checked.append(skipped(path, "%include nested too deeply"))
        elif line.startswith("[") and line.endswith("]"):
            section = sections.setdefault(line[1:-1].strip().lower(), {})
            sections[None] = section
        elif "=" in line and section is not None:
            key, value = line.split("=", 1)
            section[key.strip().strip('"')] = value.strip()
        else:
            not_checked.append(skipped("%s:%d" % (path, number), "line could not be parsed"))
    return sections


def options_of(value):
    return {k: v.strip("'") for k, v in re.findall(r"(\w+)\s*=\s*('(?:[^']|'')*'|[^\s']*)", value)}


def words(value):
    return [w.strip() for w in value.split(",") if w.strip()]


def version_tuple(text):
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?$", text or "")
    return tuple(int(g or 0) for g in m.groups()) if m else None


def reported_params(pg):
    """Settable parameters PostgreSQL sends as ParameterStatus, lower-cased."""
    names = {"application_name", "client_encoding", "datestyle", "intervalstyle",
             "standard_conforming_strings", "timezone", "session_authorization"}
    if pg >= 14:
        names.add("default_transaction_read_only")
    if pg >= 16:
        names.add("scram_iterations")
    if pg >= 18:
        names.add("search_path")
    return names


def check_config(path, pgbouncer=None, pg=None):
    """Returns (findings, not_checked, checked)."""
    not_checked, findings = [], []
    sections = parse_ini(path, not_checked)
    sections.pop(None, None)
    if "pgbouncer" not in sections and "databases" not in sections:
        not_checked.append(skipped(path, "no [pgbouncer] or [databases] section: not a pgbouncer.ini"))
        return [], not_checked, 0
    conf = sections.get("pgbouncer", {})
    name = os.path.basename(path)

    def add(check, where, what, severity=None):
        findings.append(finding(check, "%s %s" % (name, where), what, severity))

    mode_default = conf.get("pool_mode", "session").strip().lower()
    databases = sections.get("databases", {})
    users = sections.get("users", {})
    scopes = []  # (label, mode), precedence is user, then database, then global
    for db, value in databases.items():
        scopes.append(("database %s" % db,
                       options_of(value).get("pool_mode", mode_default).lower()))
    if not databases:
        scopes.append(("global pool_mode", mode_default))
        not_checked.append(skipped("[databases]", "none listed; only the global pool_mode was checked"))
    for user, value in users.items():
        mode = options_of(value).get("pool_mode")
        if mode:
            scopes.append(("user %s" % user, mode.lower()))
    for label, mode in scopes:
        if mode not in ("session", "transaction", "statement"):
            not_checked.append(skipped(label, "unknown pool_mode value"))
    pooled = [label for label, mode in scopes if mode in ("transaction", "statement")]
    session = [label for label, mode in scopes if mode == "session"]

    always = conf.get("server_reset_query_always", "0").strip() not in ("0", "")
    reset = conf.get("server_reset_query")
    reset_cleans = reset is None or "discard all" in " ".join(reset.lower().split())
    cleaned = session + (pooled if always else [])
    if cleaned and not reset_cleans:
        add("reset-query-incomplete", ", ".join(cleaned),
            "server_reset_query is %s" % ("empty" if not reset.strip() else "not DISCARD ALL"),
            "high" if not reset.strip() else "medium")
    if pooled and not always and reset is not None and reset.strip():
        add("reset-query-never-runs", ", ".join(pooled),
            "server_reset_query is set but server_reset_query_always is 0")

    extra = [w.lower() for w in words(conf.get("track_extra_parameters", ""))]
    ignored = [w.lower() for w in words(conf.get("ignore_startup_parameters", ""))]
    bouncer = version_tuple(pgbouncer)
    if pgbouncer and not bouncer:
        not_checked.append(skipped("--version", "not a version number such as 1.25.2"))

    if pooled and not always:
        where = ", ".join(pooled)
        for param, since, check in (("default_transaction_read_only", 14, "read-only-not-restored"),
                                    ("search_path", 18, "search-path-not-restored")):
            listed = param in extra
            if pg is not None and pg < since:
                # search_path can still be tracked for Citus, which reports it
                add(check, where, "PostgreSQL %d does not report %s, so SET leaks" % (pg, param))
            elif bouncer is not None and bouncer < (1, 26) and not listed:
                if pg is None:
                    add(check, where, "PgBouncer %s does not track %s by default" % (pgbouncer, param))
                    not_checked.append(skipped(param, "pass --pg-version: tracking it needs "
                                                      "PostgreSQL %d or newer" % since))
                else:
                    add(check, where, "PgBouncer %s does not track %s by default" % (pgbouncer, param))
            elif pg is None:
                not_checked.append(skipped(param, "pass --pg-version: restored only with "
                                                  "PostgreSQL %d or newer" % since))
            elif bouncer is None and not listed:
                not_checked.append(skipped(param, "pass --version: restored by default only from "
                                                  "PgBouncer 1.26"))
        for param in extra:
            if param in ("default_transaction_read_only", "search_path"):
                continue
            if pg is None:
                not_checked.append(skipped("track_extra_parameters", "pass --pg-version to see "
                                           "which listed parameters PostgreSQL reports"))
                break
            if "." in param:
                not_checked.append(skipped(param, "extension parameter: whether it is reported "
                                                  "depends on the extension"))
            elif param not in reported_params(pg):
                add("tracked-but-not-reported", where,
                    "track_extra_parameters lists %s, which PostgreSQL %d does not report" % (
                        re.sub(r"\W", "?", param), pg))

    harmless = {"extra_float_digits"}
    for param in ignored:
        shown = re.sub(r"[^\w.]", "?", param)
        tracked = param in {"datestyle", "client_encoding", "timezone", "standard_conforming_strings",
                            "application_name"} or param in extra or (
            bouncer is not None and bouncer >= (1, 26) and param in reported_params(pg or 13))
        if bouncer == (1, 26, 0) and tracked:
            add("ignore-has-no-effect", "[pgbouncer]", "ignore_startup_parameters lists %s" % shown)
        elif param not in harmless:
            add("startup-parameter-ignored", "[pgbouncer]", "ignore_startup_parameters lists %s" % shown)

    if pooled:
        raw = conf.get("max_prepared_statements")
        where = ", ".join(pooled)
        if bouncer is not None and bouncer < (1, 21):
            add("prepared-statements-off", where, "PgBouncer %s has no prepared statement support" % pgbouncer)
        elif raw is not None and raw.strip() == "0":
            add("prepared-statements-off", where, "max_prepared_statements = 0")
        elif raw is None and bouncer is not None and bouncer < (1, 24):
            add("prepared-statements-off", where, "max_prepared_statements defaults to 0 before 1.24")
        elif raw is None and bouncer is None:
            not_checked.append(skipped("max_prepared_statements", "not set: pass --version "
                                       "(the default was 0 before PgBouncer 1.24)"))
        not_checked.append(skipped("session state used by applications (SET ROLE, statement_timeout, "
                                   "advisory locks, temp tables, LISTEN)",
                                   "no PgBouncer setting tracks it in %s pooling; run scan on the code"
                                   % ("transaction/statement")))
    not_checked.append(skipped("settings changed at runtime, auth_query users, other ini files",
                               "only this file was read"))
    return findings, not_checked, 1


# ---------------------------------------------------------------- lab

class Refused(Exception):
    pass


class LabError(Exception):
    pass


def lab_command(argv, root):
    """The only gate to subprocess. Allows our four binaries, aimed only at the lab folder."""
    binary, args = os.path.basename(argv[0]), list(argv[1:])

    def inside(p):
        return os.path.realpath(p).startswith(os.path.realpath(root) + os.sep)

    ok = False
    if args == ["--version"]:
        ok = binary in ("postgres", "pgbouncer")
    elif root and binary in ("initdb", "postgres"):
        ok = args[:1] == ["-D"] and len(args) > 1 and inside(args[1])
    elif root and binary == "pgbouncer":
        ok = len(args) == 1 and inside(args[0])
    elif root and binary == "psql":
        # fixed shape: psql -X -q -At -h SOCKETDIR -p PORT -U lab -d lab -v ... -f -
        ok = (len(args) == 17 and args[3] == "-h" and os.path.realpath(args[4]) == os.path.realpath(root) and args[5] == "-p"
              and args[7:11] == ["-U", "lab", "-d", args[10]] and args[10] in ("lab", "postgres")
              and args[11:] == ["-v", "VERBOSITY=terse", "-v", "ON_ERROR_STOP=0", "-f", "-"])
    if not ok:
        raise Refused("refused to run: %s" % binary)
    return list(argv)


def clean_env():
    # drop PGHOST, PGSERVICE, PGOPTIONS and friends so nothing redirects psql
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env["LC_ALL"] = "C"
    return env


def run(argv, root, stdin=None, timeout=30):
    return subprocess.run(lab_command(argv, root), input=stdin, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, universal_newlines=True, timeout=timeout,
                          env=clean_env())


def find_binary(name, bin_dir):
    if bin_dir:
        found = shutil.which(name, path=bin_dir)
        if found:
            return found
    found = shutil.which(name)
    if found:
        return found
    for pattern in ("/usr/lib/postgresql/*/bin", "/usr/pgsql-*/bin", "/opt/homebrew/opt/postgresql*/bin",
                    "/usr/local/opt/postgresql*/bin", "/usr/sbin"):
        for folder in sorted(glob.glob(pattern), reverse=True):
            found = shutil.which(name, path=folder)
            if found:
                return found
    return None


class Lab:
    PG_PORT, BOUNCER_PORT = "5432", "6432"  # unix sockets in a private folder: no TCP, no clashes

    def __init__(self, bins):
        self.bins, self.procs, self.root = bins, [], None

    def __enter__(self):
        self.root = tempfile.mkdtemp(prefix="pool-leak-", dir="/tmp")
        try:
            self.start()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        # a second Ctrl-C must not leave servers behind
        previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            self.stop()
        finally:
            signal.signal(signal.SIGINT, previous)

    def stop(self):
        # pgbouncer first, then postgres with SIGINT (fast shutdown)
        for proc in reversed(self.procs):
            for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGKILL):
                if proc.poll() is not None:
                    break
                proc.send_signal(sig)
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    pass
        self.procs = []
        if self.root:
            shutil.rmtree(self.root, ignore_errors=True)
            self.root = None

    def spawn(self, argv, log):
        with open(os.path.join(self.root, log), "w") as fh:
            # own session, so Ctrl-C reaches only us and close() stops them in order
            self.procs.append(subprocess.Popen(
                lab_command(argv, self.root), stdout=fh, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, start_new_session=True, env=clean_env()))

    def wait_for(self, direct, log):
        for _ in range(150):
            if self.procs[-1].poll() is not None:
                break
            db = "postgres" if direct else "lab"
            if self.sql("SELECT 'up';", direct, db) == "up":
                return
            time.sleep(0.1)
        with open(os.path.join(self.root, log), errors="replace") as fh:
            raise LabError("%s did not start:\n%s" % (log[:-4], clean_lines(fh.read()[-1500:])))

    def start(self):
        data = os.path.join(self.root, "data")
        done = run([self.bins["initdb"], "-D", data, "-U", "lab", "--auth=trust", "-E", "UTF8",
                    "--no-sync"], self.root, timeout=120)
        if done.returncode:
            raise LabError("initdb failed:\n" + clean_lines(done.stdout[-1500:]))
        self.spawn([self.bins["postgres"], "-D", data, "-k", self.root, "-p", self.PG_PORT,
                    "-c", "listen_addresses=", "-c", "fsync=off"], "postgres.log")
        self.wait_for(True, "postgres.log")
        self.sql("CREATE DATABASE lab;", True, "postgres")
        self.sql("CREATE TABLE orders (id int); CREATE SCHEMA tenant_a; CREATE ROLE reporting;", True)
        users = os.path.join(self.root, "users.txt")
        with open(users, "w") as fh:
            fh.write('"lab" ""\n')
        ini = os.path.join(self.root, "pgbouncer.ini")
        with open(ini, "w") as fh:
            fh.write("[databases]\nlab = host=%s port=%s dbname=lab\n[pgbouncer]\nlisten_addr =\n"
                     "listen_port = %s\nunix_socket_dir = %s\nauth_type = trust\nauth_file = %s\n"
                     "pool_mode = transaction\ndefault_pool_size = 1\nmax_client_conn = 20\n"
                     % (self.root, self.PG_PORT, self.BOUNCER_PORT, self.root, users))
        self.spawn([self.bins["pgbouncer"], ini], "pgbouncer.log")
        self.wait_for(False, "pgbouncer.log")

    def sql(self, script, direct=False, db="lab"):
        """One psql run is one client. Each statement outside BEGIN is its own transaction."""
        done = run([self.bins["psql"], "-X", "-q", "-At", "-h", self.root, "-p",
                    self.PG_PORT if direct else self.BOUNCER_PORT, "-U", "lab", "-d", db,
                    "-v", "VERBOSITY=terse", "-v", "ON_ERROR_STOP=0", "-f", "-"],
                   self.root, stdin=script)
        return done.stdout.strip()


def clean_lines(text):
    return "\n".join(clean(line) for line in text.splitlines())


# state, severity, check id, client A leaky, client A safe, client B probe, leaked(output)
CASES = [
    ("read-only default", "high", "session-read-only",
     "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY;",
     "BEGIN READ ONLY; SELECT 1; COMMIT;",
     "INSERT INTO orders VALUES (1);", lambda out: "read-only transaction" in out),
    ("isolation default", "high", "session-characteristics",
     "SET default_transaction_isolation = 'serializable';",
     "BEGIN ISOLATION LEVEL SERIALIZABLE; SELECT 1; COMMIT;",
     "SHOW default_transaction_isolation;", lambda out: out == "serializable"),
    ("search_path", "high", "session-search-path",
     "SET search_path = tenant_a;",
     "BEGIN; SET LOCAL search_path = tenant_a; COMMIT;",
     "SHOW search_path;", lambda out: out == "tenant_a"),
    ("role", "high", "session-role",
     "SET ROLE reporting;",
     "BEGIN; SET LOCAL ROLE reporting; COMMIT;",
     "SELECT current_user;", lambda out: out == "reporting"),
    ("advisory lock", "high", "session-advisory-lock",
     "SELECT pg_advisory_lock(42);",
     "BEGIN; SELECT pg_advisory_xact_lock(42); COMMIT;",
     "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid();",
     lambda out: out == "1"),
    ("statement_timeout", "medium", "session-set",
     "SET statement_timeout = '50ms';",
     "BEGIN; SET LOCAL statement_timeout = '50ms'; COMMIT;",
     "SELECT pg_sleep(0.3);", lambda out: "statement timeout" in out),
    ("temp table", "medium", "temp-table",
     "CREATE TEMP TABLE scratch (x int);",
     "BEGIN; CREATE TEMP TABLE scratch (x int) ON COMMIT DROP; COMMIT;",
     "SELECT coalesce(to_regclass('pg_temp.scratch')::text, 'none');", lambda out: out != "none"),
    ("LISTEN", "medium", "listen",
     "LISTEN jobs;", None,
     "SELECT * FROM pg_listening_channels();", lambda out: out == "jobs"),
    ("WITH HOLD cursor", "medium", "hold-cursor",
     "DECLARE c CURSOR WITH HOLD FOR SELECT 1;",
     "BEGIN; DECLARE c CURSOR FOR SELECT 1; FETCH 1 FROM c; COMMIT;",
     "SELECT count(*) FROM pg_cursors WHERE name = 'c';", lambda out: out == "1"),
    ("SQL PREPARE", "medium", "sql-prepare",
     "PREPARE q AS SELECT 1;",
     "BEGIN; PREPARE q AS SELECT 1; EXECUTE q; DEALLOCATE q; COMMIT;",
     "SELECT count(*) FROM pg_prepared_statements WHERE name = 'q';", lambda out: out == "1"),
]


def run_lab(bin_dir=None, pgbouncer=None):
    """Returns (rows, versions, not_checked). rows: (case, leaked, safe_leaked, detail)."""
    if os.name != "posix":
        raise LabError("lab needs unix sockets: run it on Linux, macOS or WSL")
    if os.geteuid() == 0:
        raise LabError("PostgreSQL and PgBouncer refuse to run as root: run lab as a normal user")
    bins = {n: find_binary(n, bin_dir) for n in ("initdb", "postgres", "psql", "pgbouncer")}
    if pgbouncer:
        bins["pgbouncer"] = shutil.which(pgbouncer)
    missing = [n for n, p in bins.items() if not p]
    if missing:
        raise LabError("missing: %s. Install with 'brew install postgresql@16 pgbouncer' (macOS) or "
                       "'apt install postgresql pgbouncer' (Debian/Ubuntu), or pass --bin-dir."
                       % ", ".join(missing))
    bins = {n: os.path.abspath(p) for n, p in bins.items()}
    versions = []
    for name in ("pgbouncer", "postgres"):
        first = (run([bins[name], "--version"], None).stdout.splitlines() or ["unknown"])[0]
        versions.append(clean(first))
    rows, not_checked = [], []
    previous = {}

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    for sig in (signal.SIGTERM, signal.SIGHUP):
        previous[sig] = signal.signal(sig, interrupt)
    try:
        with Lab(bins) as lab:
            for case in CASES:
                label, _, _, leaky, safe, probe, is_leak = case
                results = []
                for script in (leaky, safe):
                    if script is None:
                        results.append(None)
                        continue
                    lab.sql("DISCARD ALL;")
                    pid_a = lab.sql("SELECT pg_backend_pid();\n" + script).splitlines()[:1]
                    out = lab.sql(probe)
                    pid_b = lab.sql("SELECT pg_backend_pid();").splitlines()[:1]
                    if pid_a != pid_b:
                        not_checked.append(skipped(label, "the two clients did not share a server "
                                                          "connection"))
                        break
                    shown = re.sub(r"(?m)^psql:<stdin>:\d+: ", "", out)
                    results.append((is_leak(out), shown.splitlines()[0] if shown else "ok"))
                else:
                    safe_leaked = results[1][0] if results[1] else None
                    rows.append((case, results[0][0], safe_leaked, clean(results[0][1], 90)))
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return rows, versions, not_checked


def lab_findings(rows, versions):
    out = []
    for case, leaked, safe_leaked, detail in rows:
        label, severity, check = case[:3]
        for bad, script in ((leaked, case[3]), (safe_leaked, case[4])):
            if bad:
                item = finding(check, " / ".join(versions), "%s leaked to a second client: %s"
                               % (label, script), severity)
                out.append(item)
    return out


def lab_table(rows, versions):
    lines = [" / ".join(versions), "pool_mode=transaction, one server connection, two clients", "",
             "%-20s %-12s %-12s %s" % ("state", "leaked?", "safe way", "second client saw")]
    for case, leaked, safe_leaked, detail in rows:
        safe = "n/a" if safe_leaked is None else ("LEAKED" if safe_leaked else "not leaked")
        lines.append("%-20s %-12s %-12s %s" % (case[0], "LEAKED" if leaked else "not leaked", safe,
                                               detail[:34]))
    lines.append("")
    lines.append("LISTEN has no transaction-safe form: use a direct or session-mode connection.")
    return "\n".join(lines)


# ---------------------------------------------------------------- demo

DEMO_CODE = {
    "app.py": '''\
import psycopg2
from sqlalchemy import create_engine, event, text

conn = psycopg2.connect("dbname=app host=pooler.example.com")
conn.autocommit = True
conn.set_session(readonly=True)
cur = conn.cursor()
cur.execute("SET statement_timeout = '5s'")
cur.execute("SET search_path TO tenant_a")
cur.execute("SET ROLE reporting")
cur.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
cur.execute("SET default_transaction_isolation = 'serializable'")
cur.execute("SELECT set_config('app.tenant', %s, false)", ["a"])
cur.execute("SELECT pg_advisory_lock(%s)", [42])
cur.execute("LISTEN jobs")
cur.execute("PREPARE q AS SELECT 1")
cur.execute("CREATE TEMP TABLE scratch (x int)")
cur.execute("DECLARE c CURSOR WITH HOLD FOR SELECT 1")
cur.execute("LOAD 'auto_explain'")

engine = create_engine("postgresql://pooler.example.com/app", isolation_level="AUTOCOMMIT")
reader = engine.connect().execution_options(postgresql_readonly=True)
tuned = create_engine("postgresql+psycopg://pooler.example.com/app",
                      connect_args={"options": "-c search_path=tenant_a"},
                      )
fast = psycopg2.connect("dbname=app", prepare_threshold=1)


@event.listens_for(engine, "connect")
def on_connect(dbapi_connection, record):
    dbapi_connection.cursor().execute("SET work_mem = '64MB'")
''',
    "healthy.py": '''\
import psycopg2

conn = psycopg2.connect("dbname=app")
conn.set_session(readonly=True)  # autocommit off: sent as BEGIN READ ONLY
with conn, conn.cursor() as cur:
    cur.execute("SET LOCAL statement_timeout = '5s'")
    cur.execute("SELECT pg_advisory_xact_lock(%s)", [42])
    cur.execute("SELECT set_config('app.tenant', %s, true)", ["a"])
    cur.execute("CREATE TEMP TABLE scratch (x int) ON COMMIT DROP")
    cur.execute("UPDATE jobs SET role = 'x' WHERE id = 1")
    cur.execute("NOTIFY jobs")
''',
}

# ignored by: config demo
DEMO_INI = '''\
[databases]
app = host=db.example.com port=5432 dbname=app password=not-a-real-secret
admin = host=db.example.com dbname=app pool_mode=session

[users]
batch = pool_mode=session

[pgbouncer]
pool_mode = transaction
server_reset_query = DISCARD ALL
track_extra_parameters = IntervalStyle, statement_timeout
ignore_startup_parameters = extra_float_digits, options
max_prepared_statements = 0
'''

DEMO_INI_SESSION = '''\
[databases]
legacy = host=db.example.com dbname=app
[pgbouncer]
pool_mode = session
server_reset_query =
'''

DEMO_INI_126 = '''\
[databases]
app = host=db.example.com dbname=app
[pgbouncer]
pool_mode = transaction
ignore_startup_parameters = search_path
'''

DEMO_HEALTHY = [
    "healthy.py: SET LOCAL, xact advisory lock, set_config(..., true), ON COMMIT DROP",
    "healthy.py: set_session(readonly=True) with autocommit off (BEGIN READ ONLY)",
    "pgbouncer.ini: session-mode database admin and ignore_startup_parameters=extra_float_digits",
]


def run_demo():
    with tempfile.TemporaryDirectory(prefix="pool-leak-demo-") as tmp:
        code = os.path.join(tmp, "code")
        os.mkdir(code)
        for name, body in DEMO_CODE.items():
            with open(os.path.join(code, name), "w") as fh:
                fh.write(body)
        findings, not_checked, _ = scan_path(code)
        for name, body, bouncer, pg in (("pgbouncer.ini", DEMO_INI, "1.25.2", 16),
                                        ("session.ini", DEMO_INI_SESSION, "1.25.2", 16),
                                        ("v1260.ini", DEMO_INI_126, "1.26.0", 18)):
            path = os.path.join(tmp, name)
            with open(path, "w") as fh:
                fh.write(body)
            found, skip, _ = check_config(path, bouncer, pg)
            findings += found
            not_checked += [s for s in skip if s not in not_checked]
    not_checked.append(skipped("lab (real leaks on a throwaway server)",
                               "demo does not start servers: run 'pool-leak.py lab'"))
    return findings, not_checked


# ---------------------------------------------------------------- output

def wrap(label, text):
    return textwrap.fill(text, 78, initial_indent="  %-5s" % label, subsequent_indent=" " * 7,
                         break_on_hyphens=False)


def render(findings, not_checked, color, demo=False):
    paint = {"high": "31;1", "medium": "33", "low": "36"}
    lines = ["DEMO DATA: built-in fake files, not yours.", ""] if demo else []
    grouped = {}
    for f in findings:
        grouped.setdefault((RANK[f["severity"]], f["check"], f["severity"]), []).append(f)
    for (_, check, sev), items in sorted(grouped.items()):
        tag = sev.upper()
        if color:
            tag = "\033[%sm%s\033[0m" % (paint[sev], tag)
        lines.append("%s  %s" % (tag, check))
        for f in items:
            lines.append(textwrap.fill("%s  %s" % (f["where"], f["what"]), 78, initial_indent="  ",
                                       subsequent_indent="    ", break_on_hyphens=False))
        lines.append(wrap("why", items[0]["why"]))
        lines.append(wrap("fix", items[0]["fix"]))
        lines.append("")
    if demo:
        lines.append("Healthy and not flagged:")
        lines += [wrap("-", h) for h in DEMO_HEALTHY] + [""]
    if not_checked:
        lines.append("Not checked:")
        for s in not_checked[:30]:
            lines.append(wrap("-", "%s: %s" % (s["what"], s["reason"])))
        if len(not_checked) > 30:
            lines.append("  ... and %d more (--json lists all)" % (len(not_checked) - 30))
        lines.append("")
    counts = [sum(f["severity"] == s for f in findings) for s in ("high", "medium", "low")]
    lines.append("%d findings: %d high, %d medium, %d low. %d not checked." % (
        len(findings), counts[0], counts[1], counts[2], len(not_checked)))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="pool-leak.py", allow_abbrev=False,
        description="Find session state that leaks through a transaction-mode connection pooler.")
    parser.add_argument("mode", nargs="?", choices=["scan", "config", "lab"])
    parser.add_argument("path", nargs="?", help="scan: file or folder; config: pgbouncer.ini")
    parser.add_argument("--demo", action="store_true", help="run on built-in fake data")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on", choices=list(RANK))
    parser.add_argument("--version", metavar="X.Y.Z", help="config: your PgBouncer version")
    parser.add_argument("--pg-version", type=int, metavar="N", help="config: PostgreSQL major version")
    parser.add_argument("--bin-dir", help="lab: folder holding the server binaries")
    parser.add_argument("--pgbouncer", metavar="BINARY", help="lab: test this PgBouncer binary")
    args = parser.parse_args(argv)
    if not args.demo:
        if not args.mode:
            parser.error("choose scan, config or lab, or use --demo")
        if args.mode != "lab" and not args.path:
            parser.error("%s needs a path" % args.mode)
        if args.mode == "lab" and args.path:
            parser.error("lab takes no host, path or connection string: it starts its own servers")

    findings, not_checked, checked, table, code = [], [], 1, None, 0
    try:
        if args.demo:
            findings, not_checked = run_demo()
        elif args.mode == "scan":
            findings, not_checked, checked = scan_path(args.path)
            if not checked and not not_checked:
                not_checked.append(skipped(args.path, "no .py or .sql files"))
        elif args.mode == "config":
            findings, not_checked, checked = check_config(args.path, args.version, args.pg_version)
        else:
            rows, versions, not_checked = run_lab(args.bin_dir, args.pgbouncer)
            findings, checked = lab_findings(rows, versions), len(rows)
            table = lab_table(rows, versions)
    except KeyboardInterrupt:
        not_checked, checked = [skipped("lab", "interrupted; servers stopped and temp folder removed")], 0
        code = 2
    except (LabError, Refused, subprocess.TimeoutExpired, OSError) as e:
        reason = str(e) if isinstance(e, (LabError, Refused)) else type(e).__name__
        not_checked, checked = [], 0
        not_checked.append({"what": args.mode or "demo", "reason": clean_lines(reason)})

    findings.sort(key=lambda f: (RANK[f["severity"]], f["check"], f["where"]))
    if args.json:
        print(json.dumps({"tool": TOOL, "version": VERSION, "demo": args.demo,
                          "findings": findings, "not_checked": not_checked}, indent=2))
    else:
        if table:
            print(table + "\n")
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(render(findings, not_checked, color, args.demo))
    if code == 2 or not checked:
        return 2
    if args.fail_on and any(RANK[f["severity"]] <= RANK[args.fail_on] for f in findings):
        return 1
    return code


if __name__ == "__main__":
    sys.exit(main())
