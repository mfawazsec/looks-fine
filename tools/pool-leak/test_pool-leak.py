"""Run: python3 test_pool-leak.py

Lab and driver tests start throwaway servers and skip themselves when the binaries or
drivers are missing. POOL_LEAK_PGBOUNCER=/path/to/pgbouncer tests another PgBouncer.
"""
import contextlib
import glob
import importlib.util
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "pool-leak.py")
spec = importlib.util.spec_from_file_location("pool_leak", TOOL)
pl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pl)

PGBOUNCER = os.environ.get("POOL_LEAK_PGBOUNCER")
BINARIES = {n: pl.find_binary(n, None) for n in ("initdb", "postgres", "psql", "pgbouncer")}
if PGBOUNCER:
    BINARIES["pgbouncer"] = PGBOUNCER
HAVE_SERVERS = all(BINARIES.values()) and os.geteuid() != 0


def q(sql):
    return "cur.execute(%r)\n" % sql


P2 = "import psycopg2\nconn = psycopg2.connect('dbname=app')\n"
SA = "from sqlalchemy import create_engine, event, func, select\n"
EVENT = SA + "engine = create_engine(u)\n@event.listens_for(engine, 'connect')\ndef f(c, r):\n"

# check: [(flagged, near miss that is not), ...]
SCAN_CASES = {
    "session-read-only": [
        (q("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"), q("SET TRANSACTION READ ONLY")),
        (q("SET default_transaction_read_only = on"), q("SET default_transaction_read_only = off")),
        (q("BEGIN; SET SESSION default_transaction_read_only TO 'on'; COMMIT"),
         q("BEGIN READ ONLY; SELECT 1; COMMIT")),
    ],
    "session-characteristics": [
        (q("SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE"),
         q("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")),
        (q("SET default_transaction_isolation = 'serializable'"),
         q("SET LOCAL default_transaction_isolation = 'serializable'")),
    ],
    "session-search-path": [
        (q("SET search_path TO tenant_a, public"), q("SET LOCAL search_path TO tenant_a")),
        ("cur.execute('SET search_path TO ' + schema)\n", "text = 'SET search_path TO '\n"),
        ("cur.execute(f'SET search_path = {s}')\n", q("ALTER ROLE r SET search_path = a")),
        (q("SET SCHEMA 'tenant_a'"), "text = 'SET SCHEMA '\n"),
    ],
    "session-role": [
        (q("SET ROLE reporting"), q("SET LOCAL ROLE reporting")),
        (q("SET SESSION AUTHORIZATION 'bob'"), q("SET SESSION AUTHORIZATION DEFAULT")),
        (q("set role reporting"), "help = 'Set role permissions for a user'\n"),
    ],
    "session-set": [
        (q("SET statement_timeout = 0"), q("UPDATE jobs SET statement_timeout = 0")),
        (q("SET app.tenant = '1'"), q("SET LOCAL app.tenant = '1'")),
        (q("SET log_min_error_statement TO 'log'"), "log.info('SET work_mem = 1')\n"),
        (q("SET TIME ZONE 'UTC'"), q("RESET TIME ZONE")),
    ],
    "set-config-session": [
        (q("SELECT set_config('app.t', %s, false)"), q("SELECT set_config('app.t', %s, true)")),
        (q("SELECT pg_catalog.set_config('search_path', '', false)"),
         q("SELECT set_config('a.b', 'false', true)")),
    ],
    "session-advisory-lock": [
        (q("SELECT pg_advisory_lock(%s)"), q("SELECT pg_advisory_xact_lock(%s)")),
        (q("SELECT pg_try_advisory_lock_shared(1)"), q("SELECT pg_advisory_unlock(1)")),
        (SA + "select(func.pg_try_advisory_lock(1))\n", SA + "select(func.pg_try_advisory_xact_lock(1))\n"),
    ],
    "listen": [
        (q("LISTEN jobs"), q("NOTIFY jobs")),
        (q('LISTEN "jobs"'), "msg = 'Listen on port 5432'\n"),
        ("import asyncpg\nawait_ = conn.add_listener('jobs', f)\n", "conn.add_listener('jobs', f)\n"),
    ],
    "sql-prepare": [
        (q("PREPARE p AS SELECT 1"), q("PREPARE TRANSACTION 'x'")),
        (q("DEALLOCATE p"), q("DEALLOCATE ALL")),
    ],
    "temp-table": [
        (q("CREATE TEMP TABLE t (i int)"), q("CREATE TEMP TABLE t (i int) ON COMMIT DROP")),
        (q("create temporary table t (i int) on commit delete rows"), q("CREATE TABLE temp (i int)")),
    ],
    "hold-cursor": [
        (q("DECLARE c CURSOR WITH HOLD FOR SELECT 1"), q("DECLARE c CURSOR FOR SELECT 1")),
        ("conn.cursor('n', withhold=True)\n", "conn.cursor('n', withhold=False)\n"),
    ],
    "load-library": [(q("LOAD 'auto_explain'"), q("LOAD DATA INFILE 'x' INTO TABLE t"))],
    "psycopg2-autocommit-session": [
        (P2 + "conn.autocommit = True\nconn.set_session(readonly=True)\n", P2 + "conn.set_session(readonly=True)\n"),
        (P2 + "conn.set_session(isolation_level='SERIALIZABLE', autocommit=True)\n",
         P2 + "conn.set_session(autocommit=True)\n"),
        (P2 + "conn.autocommit = True\nconn.readonly = True\n", P2 + "conn.readonly = True\n"),
        (P2 + "conn.set_isolation_level(0)\nconn.isolation_level = 'SERIALIZABLE'\n",
         "import psycopg\nconn.autocommit = True\nconn.read_only = True\nconn.isolation_level = 1\n"),
    ],
    "sqlalchemy-autocommit-readonly": [
        (SA + "e = create_engine(u, isolation_level='AUTOCOMMIT')\ne.execution_options(postgresql_readonly=True)\n",
         SA + "e = create_engine(u)\ne.execution_options(postgresql_readonly=True)\n"),
        (SA + "e.execution_options(isolation_level='AUTOCOMMIT', postgresql_deferrable=True)\n",
         SA + "e.execution_options(isolation_level='AUTOCOMMIT')\n"),
    ],
    "connect-event-state": [
        (EVENT + "    c.cursor().execute('SET search_path TO a')\n",
         EVENT.replace("'connect'", "'begin'") + "    c.exec_driver_sql('SET LOCAL search_path TO a')\n"),
        (SA + "def f(c, r):\n    c.cursor().execute('SET work_mem = 1')\nevent.listen(engine, 'connect', f)\n",
         SA + "def f(c, r):\n    c.cursor().execute('SELECT 1')\nevent.listen(engine, 'connect', f)\n"),
    ],
    "prepared-statements": [
        ("psycopg.connect(d, prepare_threshold=0)\n", "psycopg.connect(d, prepare_threshold=None)\n"),
        ("cur.execute(sql, prepare=True)\n", "cur.execute(sql, prepare=False)\n"),
    ],
    "startup-options": [
        ("psycopg2.connect(d, options='-c search_path=a')\n", "p.connect(d, options='--verbose')\n"),
        ("url = 'postgresql://h/db?options=-csearch_path%3Da'\n", "url = 'postgresql://h/db?sslmode=require'\n"),
        ("create_engine(u, connect_args={'options': '-c work_mem=1'})\n", "f({'options': ['-c']})\n"),
    ],
}

HEAD = "[databases]\napp = host=db.example.com dbname=app\n[pgbouncer]\n"
TX = HEAD + "pool_mode = transaction\n"
# check: (bad ini, near miss, pgbouncer version, postgres major)
CONFIG_CASES = {
    "reset-query-incomplete": (HEAD + "server_reset_query =\n", HEAD + "server_reset_query = DISCARD ALL\n",
                               "1.26.1", 16),
    "reset-query-never-runs": (TX + "server_reset_query = DISCARD ALL\n",
                               TX + "server_reset_query = DISCARD ALL\nserver_reset_query_always = 1\n",
                               "1.26.1", 16),
    "read-only-not-restored": (TX, TX + "track_extra_parameters = IntervalStyle, default_transaction_read_only\n",
                               "1.25.2", 16),
    "search-path-not-restored": (TX, TX + "track_extra_parameters = IntervalStyle, search_path\n",
                                 "1.25.2", 18),
    "tracked-but-not-reported": (TX + "track_extra_parameters = statement_timeout\n",
                                 TX + "track_extra_parameters = default_transaction_read_only\n",
                                 "1.26.1", 16),
    "startup-parameter-ignored": (TX + "ignore_startup_parameters = options\n",
                                  TX + "ignore_startup_parameters = extra_float_digits\n", "1.26.1", 16),
    "ignore-has-no-effect": (TX + "ignore_startup_parameters = search_path\n",
                             TX + "ignore_startup_parameters = extra_float_digits\n", "1.26.0", 18),
    "prepared-statements-off": (TX + "max_prepared_statements = 0\n", TX + "max_prepared_statements = 200\n",
                                "1.26.1", 16),
}


def write(folder, name, body):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    return path


def checks(findings):
    return {f["check"] for f in findings}


def cli(*args, **env):
    full = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **env)
    return subprocess.run([sys.executable, TOOL] + list(args), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True, env=full, timeout=300)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name

    def config(self, body, bouncer=None, pg=None):
        return pl.check_config(write(self.dir, "p.ini", body), bouncer, pg)


class Checks(Base):
    def test_every_check_has_a_case(self):
        self.assertEqual(set(pl.CHECKS), set(SCAN_CASES) | set(CONFIG_CASES))

    def test_scan_bad_and_near_miss(self):
        for check, pairs in SCAN_CASES.items():
            for i, (bad, good) in enumerate(pairs):
                with self.subTest(check=check, case=i, side="bad"):
                    self.assertIn(check, checks(pl.scan_python(bad, "a.py")))
                with self.subTest(check=check, case=i, side="good"):
                    self.assertNotIn(check, checks(pl.scan_python(good, "a.py")))

    def test_config_bad_and_near_miss(self):
        for check, (bad, good, bouncer, pg) in CONFIG_CASES.items():
            with self.subTest(check=check, side="bad"):
                self.assertIn(check, checks(self.config(bad, bouncer, pg)[0]))
            with self.subTest(check=check, side="good"):
                self.assertNotIn(check, checks(self.config(good, bouncer, pg)[0]))

    def test_docstrings_comments_and_quoted_sql_are_ignored(self):
        code = '"""SET search_path TO a"""\n# SET ROLE x\ncur.execute("SELECT \';SET ROLE x\'")\n'
        self.assertEqual(pl.scan_python(code, "a.py"), [])

    def test_sql_file_lines_comments_and_copy_data(self):
        write(self.dir, "a.sql", "-- SET ROLE x;\n/* LISTEN a; */\n\\set ON_ERROR_STOP on\n"
              "COPY t (a) FROM stdin;\nSET ROLE data\n\\.\n\nSET ROLE real;\n"
              "CREATE FUNCTION f() RETURNS int SET search_path = a LANGUAGE sql AS $$ SELECT 1; $$;\n")
        findings, _, checked = pl.scan_path(self.dir)
        self.assertEqual([(f["check"], f["where"]) for f in findings], [("session-role", "a.sql:8")])
        self.assertEqual(checked, 1)

    def test_pool_mode_precedence_user_then_database_then_global(self):
        body = ("[databases]\na = pool_mode=session\nb = host=x\n[users]\nu = pool_mode=transaction\n"
                "v = pool_mode=session\n[pgbouncer]\npool_mode = session\n")
        found, _, _ = self.config(body, "1.25.2", 16)
        where = [f["where"] for f in found if f["check"] == "read-only-not-restored"]
        self.assertEqual(where, ["p.ini user u"])

    def test_session_mode_is_healthy(self):
        found, _, _ = self.config(HEAD + "pool_mode = session\n", "1.25.2", 16)
        self.assertEqual(found, [])

    def test_read_only_restored_only_from_126_and_pg14(self):
        for bouncer, pg, leaks in (("1.25.2", 16, True), ("1.26.0", 16, False), ("1.26.1", 13, True),
                                   ("1.26.1", 14, False)):
            with self.subTest(bouncer=bouncer, pg=pg):
                self.assertEqual("read-only-not-restored" in checks(self.config(TX, bouncer, pg)[0]), leaks)

    def test_search_path_restored_only_from_126_and_pg18(self):
        for bouncer, pg, leaks in (("1.25.2", 18, True), ("1.26.0", 17, True), ("1.26.0", 18, False)):
            with self.subTest(bouncer=bouncer, pg=pg):
                self.assertEqual("search-path-not-restored" in checks(self.config(TX, bouncer, pg)[0]), leaks)

    def test_old_prepared_statement_defaults(self):
        for bouncer, off in (("1.20.1", True), ("1.23.1", True), ("1.24.0", False)):
            with self.subTest(bouncer=bouncer):
                self.assertEqual("prepared-statements-off" in checks(self.config(TX, bouncer, 16)[0]), off)


class NotChecked(Base):
    def test_unknown_versions_are_not_a_pass(self):
        found, skipped, _ = self.config(TX)
        self.assertEqual(found, [])
        whats = " ".join(s["what"] for s in skipped)
        for name in ("default_transaction_read_only", "search_path", "max_prepared_statements"):
            self.assertIn(name, whats)

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_permission_error(self):
        path = write(self.dir, "a.py", "x = 1\n")
        os.mkdir(os.path.join(self.dir, "locked"))
        os.chmod(path, 0)
        os.chmod(os.path.join(self.dir, "locked"), 0)
        self.addCleanup(os.chmod, os.path.join(self.dir, "locked"), 0o700)
        _, skipped, checked = pl.scan_path(self.dir)
        self.assertEqual(checked, 0)
        self.assertEqual(sorted(s["reason"] for s in skipped), ["Permission denied"] * 2)
        result = cli("scan", self.dir)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Permission denied", result.stdout)
        ini = write(self.dir, "p.ini", TX)
        os.chmod(ini, 0)
        self.assertEqual(cli("config", ini).returncode, 2)

    def test_unparseable_binary_large_symlink_and_other_languages(self):
        write(self.dir, "bad.py", "def (:\n")
        write(self.dir, "big.sql", "x" * (pl.MAX_BYTES + 1))
        with open(os.path.join(self.dir, "bin.sql"), "wb") as fh:
            fh.write(b"\xff\xfe\x00")
        write(self.dir, "a.go", "package a\n")
        os.symlink("/etc/hosts", os.path.join(self.dir, "link.sql"))
        _, skipped, checked = pl.scan_path(self.dir)
        self.assertEqual((checked, len(skipped)), (0, 5))

    def test_skipped_and_linked_folders_are_reported(self):
        os.mkdir(os.path.join(self.dir, "venv"))
        os.symlink("/etc", os.path.join(self.dir, "linked"))
        _, skipped, _ = pl.scan_path(self.dir)
        self.assertEqual(sorted(s["what"] for s in skipped), ["linked", "venv"])

    def test_missing_include(self):
        _, skipped, _ = self.config(TX + "%include nope.ini\n", "1.26.1", 16)
        self.assertIn("nope.ini", " ".join(s["what"] for s in skipped))


class Output(Base):
    def test_json_is_alone_on_stdout(self):
        write(self.dir, "a.py", q("SET ROLE x"))
        write(self.dir, "b.py", "x = '\\d'\n")  # would emit a SyntaxWarning
        result = cli("scan", self.dir, "--json")
        data = json.loads(result.stdout)
        self.assertEqual(result.stderr, "")
        self.assertEqual(sorted(data), ["demo", "findings", "not_checked", "tool", "version"])
        self.assertEqual(sorted(data["findings"][0]),
                         ["check", "fix", "severity", "what", "where", "why"])

    def test_exit_codes(self):
        bad = write(self.dir, "bad.py", q("SET statement_timeout = 1"))  # medium
        good = write(self.dir, "good.py", "x = 1\n")
        self.assertEqual(cli("scan", bad).returncode, 0)
        self.assertEqual(cli("scan", bad, "--fail-on", "high").returncode, 0)
        self.assertEqual(cli("scan", bad, "--fail-on", "medium").returncode, 1)
        self.assertEqual(cli("scan", bad, "--fail-on", "low").returncode, 1)
        self.assertEqual(cli("scan", good, "--fail-on", "low").returncode, 0)
        self.assertEqual(cli("scan", os.path.join(self.dir, "nope")).returncode, 2)
        self.assertEqual(cli("config", good).returncode, 2)
        os.remove(bad)
        os.remove(good)
        self.assertEqual(cli("scan", self.dir).returncode, 2)

    def test_control_characters_stripped(self):
        evil = "a\x1b\x07\u202e\u200b\x9b.sql"
        write(self.dir, evil, "SET ROLE \"x\x1b]0;\u2066y\";\n")
        ini = write(self.dir, "p.ini", "[databases]\nd\x1b[31m\u202e = pool_mode=transaction\n"
                    "[pgbouncer]\nignore_startup_parameters = o\x1bp\n")
        for args in (["scan", self.dir], ["config", ini, "--version", "1.25.2", "--pg-version", "16"]):
            for extra in ([], ["--json"]):
                out = cli(*args, *extra).stdout
                text = json.dumps(json.loads(out), ensure_ascii=False) if extra else out
                if extra:
                    text = " ".join(f["where"] + f["what"] for f in json.loads(out)["findings"])
                self.assertTrue(text)
                for char in "\x1b\x07\u202e\u2066\u200b\x9b":
                    self.assertNotIn(char, text)

    def test_secrets_never_printed(self):
        body = ("[databases]\napp = host=h password=S3CRET1 auth_user=S3CRET2\n"
                "  S3CRET3 garbage line\n[pgbouncer]\npool_mode=transaction\n"
                "auth_file = /S3CRET4\nauth_query = SELECT 'S3CRET5'\n"
                "server_reset_query = SELECT 'S3CRET6'\nserver_reset_query_always=1\n"
                "[users]\nbob = password=S3CRET7 pool_mode=S3CRET8\n")
        ini = write(self.dir, "p.ini", body)
        for extra in ([], ["--json"]):
            result = cli("config", ini, *extra)
            self.assertNotIn("S3CRET", result.stdout + result.stderr)
            self.assertIn("app", result.stdout)

    def test_color_only_on_tty_and_no_color(self):
        self.assertNotIn("\x1b", cli("--demo").stdout)

    def test_demo_shows_every_check_and_healthy_things_without_binaries(self):
        result = cli("--demo", "--json", PATH="")
        data = json.loads(result.stdout)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(data["demo"])
        self.assertEqual(checks(data["findings"]), set(pl.CHECKS))
        self.assertFalse([f for f in data["findings"] if f["where"].startswith("healthy.py")])
        text = cli("--demo", PATH="").stdout
        self.assertIn("DEMO DATA", text)
        self.assertIn("pool-leak.py lab", text)

    def test_text_fits_80_columns(self):
        self.assertFalse([l for l in cli("--demo").stdout.splitlines() if len(l) > 80])


class Masking(Base):
    def test_literals_and_passwords_are_masked_in_sql_text(self):
        write(self.dir, "a.sql", "SET app.api_key = 'CANARY1';\nSET app.k = E'a\\'CANARY2';\n"
              "SET app.t = \"CANARY3\";\nSET app.d = $$CANARY4$$;\n")
        write(self.dir, "b.py", "cur.execute(\"SELECT dblink('password=CANARY5'), pg_advisory_lock(1)\")\n"
              "cur.execute('SET app.dsn = password=CANARY6')\n"
              "cur.execute(\"SET app.long = '%s'\" % 1)\ncur.execute(\"SET app.x = '" + "C" * 200 + "'\")\n")
        for args in (("scan", self.dir), ("scan", self.dir, "--json")):
            out = cli(*args).stdout
            self.assertNotIn("CANARY", out)
            self.assertNotIn("CCCC", out)
            self.assertIn("***", out)


class Safety(Base):
    def test_gate_refuses_anything_but_the_lab(self):
        root = os.path.realpath(self.dir)

        def psql(host, db="lab"):
            return ["psql", "-X", "-q", "-At", "-h", host, "-p", "5432", "-U", "lab", "-d", db,
                    "-v", "VERBOSITY=terse", "-v", "ON_ERROR_STOP=0", "-f", "-"]

        self.assertTrue(pl.lab_command(psql(root), root))
        for argv in (psql("db.example.com"), psql("127.0.0.1"), psql(root, "host=db.example.com"),
                     psql(root) + ["-c", "DROP TABLE t"], ["psql", "-c", "DELETE FROM t"],
                     ["initdb", "-D", "/var/lib/postgresql"], ["initdb", "-D", root + "/../x"],
                     ["postgres", "-D", "/opt/homebrew/var/postgres"], ["pgbouncer", "/etc/pgbouncer.ini"],
                     ["dropdb", "app"], ["sh", "-c", "true"]):
            with self.subTest(argv=argv), self.assertRaises(pl.Refused):
                pl.lab_command(argv, root)

    def test_lab_takes_no_target(self):
        for args in (["lab", "db.example.com"], ["lab", "--host", "db.example.com"],
                     ["lab", "-h", "x"], ["lab", "--port", "5432"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                pl.main(args)
        self.assertEqual(cli("lab", "db.example.com").returncode, 2)

    def test_pg_environment_is_dropped(self):
        os.environ["PGHOST"] = "db.example.com"
        self.addCleanup(os.environ.pop, "PGHOST")
        self.assertNotIn("PGHOST", pl.clean_env())

    def test_missing_binaries_exit_2(self):
        original = pl.find_binary
        pl.find_binary = lambda name, bin_dir: None
        self.addCleanup(setattr, pl, "find_binary", original)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(pl.main(["lab"]), 2)
        self.assertIn("brew", out.getvalue())
        self.assertIn("missing: initdb, postgres, psql, pgbouncer", out.getvalue())


def lab_dirs():
    return set(glob.glob("/tmp/pool-leak-*"))


def lab_processes():
    out = subprocess.run(["ps", "-axo", "pid=,command="], stdout=subprocess.PIPE, universal_newlines=True).stdout
    rows = [l.split(None, 2) for l in out.splitlines() if "/tmp/pool-leak-" in l]
    return [" ".join(r) for r in rows
            if os.path.basename(r[1]) in ("initdb", "postgres", "pgbouncer", "psql")]


def run_lab():
    return pl.run_lab(pgbouncer=PGBOUNCER)


@unittest.skipUnless(HAVE_SERVERS, "needs initdb, postgres, psql, pgbouncer and a non-root user")
class RealServers(Base):
    def test_lab_table_and_cleanup(self):
        before = lab_dirs()
        rows, versions, not_checked = run_lab()
        self.assertEqual(not_checked, [])
        bouncer = pl.version_tuple(versions[0].split()[1])
        for case, leaked, safe_leaked, detail in rows:
            label = case[0]
            expected = bouncer < (1, 26) if label == "read-only default" else True
            if label == "search_path" and bouncer >= (1, 26) and int(versions[1].split()[2].split(".")[0]) >= 18:
                expected = False
            with self.subTest(label, versions=versions):
                self.assertEqual(leaked, expected, detail)
                self.assertFalse(safe_leaked)
        self.assertEqual(len(rows), len(pl.CASES))
        self.assertEqual(lab_dirs() - before, set())
        self.assertEqual(lab_processes(), [])

    def test_cleanup_on_failure(self):
        before = lab_dirs()
        with self.assertRaises(RuntimeError):
            with pl.Lab(BINARIES):
                raise RuntimeError("boom")
        broken = write(self.dir, "pgbouncer", "#!/bin/sh\nexit 1\n")
        os.chmod(broken, 0o700)
        with self.assertRaises(pl.LabError):
            with pl.Lab(dict(BINARIES, pgbouncer=broken)):
                pass
        self.assertEqual(lab_dirs() - before, set())
        self.assertEqual(lab_processes(), [])

    def test_cleanup_on_ctrl_c_and_sigterm(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(sig=sig):
                before = lab_dirs()
                args = [sys.executable, TOOL, "lab"] + (["--pgbouncer", PGBOUNCER] if PGBOUNCER else [])
                proc = subprocess.Popen(args, stdout=subprocess.PIPE, universal_newlines=True,
                                        start_new_session=True)
                # wait until both servers are up: initdb also starts short-lived processes
                up = False
                for _ in range(300):
                    up = any("pgbouncer.ini" in line for line in lab_processes())
                    if up or proc.poll() is not None:
                        break
                    time.sleep(0.05)
                self.assertTrue(up)
                time.sleep(0.5)
                os.killpg(proc.pid, sig)
                out = proc.communicate(timeout=60)[0]
                self.assertEqual(proc.returncode, 2, out)
                self.assertIn("interrupted", out)
                self.assertEqual(lab_dirs() - before, set())
                self.assertEqual(lab_processes(), [])

    def pooled(self, lab, setup):
        """Run driver code as client A, then read a setting as client B."""
        lab.sql("DISCARD ALL;")
        setup("host=%s port=%s user=lab dbname=lab" % (lab.root, lab.BOUNCER_PORT))
        return lab.sql("SHOW default_transaction_isolation;")

    def test_psycopg2_leaks_only_with_autocommit_on(self):
        try:
            import psycopg2
        except ImportError:
            self.skipTest("psycopg2 not installed (uv run --with psycopg2-binary)")

        def client(autocommit):
            def setup(dsn):
                conn = psycopg2.connect(dsn)
                conn.autocommit = autocommit
                conn.set_session(isolation_level="SERIALIZABLE")
                conn.cursor().execute("SELECT 1")
                conn.commit()
                conn.close()
            return setup

        with pl.Lab(BINARIES) as lab:
            self.assertEqual(self.pooled(lab, client(True)), "serializable")
            self.assertEqual(self.pooled(lab, client(False)), "read committed")

            # switching autocommit on afterwards silently drops read-only
            conn = psycopg2.connect("host=%s port=%s user=lab dbname=postgres" % (lab.root, lab.PG_PORT))
            conn.set_session(readonly=True)
            conn.autocommit = True
            cur = conn.cursor()
            cur.execute("SHOW transaction_read_only")
            self.assertEqual((cur.fetchone()[0], conn.readonly), ("off", True))
            conn.close()

    def test_psycopg3_read_only_does_not_leak(self):
        try:
            import psycopg
        except ImportError:
            self.skipTest("psycopg not installed (uv run --with 'psycopg[binary]')")
        with pl.Lab(BINARIES) as lab:
            dsn = "host=%s port=%s user=lab dbname=postgres" % (lab.root, lab.PG_PORT)
            for autocommit in (True, False):
                with psycopg.connect(dsn, autocommit=autocommit) as conn:
                    conn.read_only = True
                    conn.execute("SELECT 1")
                    row = conn.execute("SHOW default_transaction_read_only").fetchone()
                    self.assertEqual(row[0], "off")

    def test_sqlalchemy_autocommit_readonly(self):
        try:
            import psycopg2  # noqa: F401
            import sqlalchemy as sa
        except ImportError:
            self.skipTest("sqlalchemy not installed (uv run --with sqlalchemy)")
        child = (
            "import sys, json, sqlalchemy as sa\n"
            "e = sa.create_engine(sys.argv[1], **json.loads(sys.argv[2]))\n"
            "with e.connect().execution_options(**json.loads(sys.argv[3])) as c:\n"
            "    print(*c.execute(sa.text(\"SELECT current_setting('transaction_read_only'), \"\n"
            "                             \"current_setting('default_transaction_read_only')\")).fetchone())\n")
        with pl.Lab(BINARIES) as lab:
            url = "postgresql+psycopg2://lab@/postgres?host=%s&port=%s" % (lab.root, lab.PG_PORT)

            def ask(seed, engine_args, options):
                return subprocess.run(
                    [sys.executable, "-c", child, url, json.dumps(engine_args), json.dumps(options)],
                    env=dict(os.environ, PYTHONHASHSEED=str(seed)), stdout=subprocess.PIPE,
                    universal_newlines=True, check=True).stdout.strip()

            self.assertEqual(ask(0, {}, {"postgresql_readonly": True}), "on off")
            self.assertEqual(ask(0, {"isolation_level": "AUTOCOMMIT"}, {"postgresql_readonly": True}), "on on")
            both = {"postgresql_readonly": True, "isolation_level": "AUTOCOMMIT"}
            # silently ignored in some processes, a session-level SET in others
            self.assertEqual({ask(seed, {}, both) for seed in range(8)}, {"off off", "on on"})

    def test_config_advice_matches_the_server(self):
        """statement_timeout in track_extra_parameters does not stop SET leaking."""
        with pl.Lab(BINARIES) as lab:
            lab.procs[-1].send_signal(signal.SIGINT)
            lab.procs.pop().wait(10)
            ini = os.path.join(lab.root, "pgbouncer.ini")
            with open(ini, "a") as fh:
                fh.write("track_extra_parameters = statement_timeout\n")
            lab.spawn([BINARIES["pgbouncer"], ini], "pgbouncer.log")
            lab.wait_for(False, "pgbouncer.log")
            lab.sql("SET statement_timeout = '5s';")
            self.assertEqual(lab.sql("SHOW statement_timeout;"), "5s")


if __name__ == "__main__":
    unittest.main()
