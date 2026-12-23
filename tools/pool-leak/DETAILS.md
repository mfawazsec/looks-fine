# pool-leak

One service sets its database session read-only "to be safe". A transaction pooler hands that server
connection to another service, and its writes start failing with `cannot execute INSERT in a
read-only transaction`. pool-leak finds that whole category.

- `scan`: session state in `.py` and `.sql` files: `SET` without `LOCAL`, session read-only,
  search_path, role, session advisory locks, `LISTEN`, SQL `PREPARE`, temp tables without
  `ON COMMIT DROP`, `WITH HOLD` cursors, `LOAD`, psycopg2 and SQLAlchemy autocommit traps.
- `config`: `pgbouncer.ini` settings that look protective and are not.
- `lab`: shows the leaks for real on a throwaway PostgreSQL and PgBouncer.

## Quick start

```
curl -O https://raw.githubusercontent.com/mfawazsec/looks-fine/main/tools/pool-leak/pool-leak.py
python3 pool-leak.py --demo
python3 pool-leak.py scan path/to/code
python3 pool-leak.py config pgbouncer.ini --version 1.25.2 --pg-version 16
python3 pool-leak.py lab
```

One file, Python 3.9+, standard library only. `--json` prints one JSON object. `--fail-on high`
(or `medium`, `low`) exits 1 for CI. Exit 2 means it could not run.

`scan` and `config` only need read access to the files. `lab` needs `initdb`, `postgres`, `psql` and
`pgbouncer` installed, a normal (not root) user on Linux, macOS or WSL, and takes no host or
connection string. Its servers listen on unix sockets in a new folder under `/tmp`, and it stops them
and removes the folder on exit, failure, Ctrl-C, SIGTERM and SIGHUP. `kill -9` leaves them behind.

## Measured with `lab`

PostgreSQL 16.15, `pool_mode=transaction`, one server connection, two clients. "Safe way" is the
transaction-scoped version of the same thing, and none of them leaked on either PgBouncer version.

| state | PgBouncer 1.25.2 | PgBouncer 1.26.1 |
|---|---|---|
| read-only default | leaked | not leaked |
| isolation default | leaked | leaked |
| search_path | leaked | leaked |
| role | leaked | leaked |
| advisory lock | leaked | leaked |
| statement_timeout | leaked | leaked |
| temp table | leaked | leaked |
| LISTEN | leaked | leaked |
| WITH HOLD cursor | leaked | leaked |
| SQL PREPARE | leaked | leaked |

The PgBouncer 1.26.0 changelog says "Track all parameters that PostgreSQL reports by default."
That covers `default_transaction_read_only` on PostgreSQL 14+ and `search_path` on PostgreSQL 18+.
1.26.1 made `ignore_startup_parameters` take precedence over tracked parameters. PostgreSQL 18
search_path restoring was not tested here.

## Drivers, measured with `log_statement=all`

| code | what reaches the server |
|---|---|
| psycopg2, autocommit off, `set_session`, `readonly`, `isolation_level` | `BEGIN READ ONLY` and so on: no leak |
| psycopg2, autocommit on, same calls | session-level `SET default_transaction_*`: leaks |
| psycopg2, `set_session(readonly=True)` then `autocommit = True` | nothing: silently not read-only |
| psycopg 3, `read_only`, autocommit off | `BEGIN READ ONLY`: no leak |
| psycopg 3, `read_only`, autocommit on | nothing outside `transaction()`: no leak, no protection |
| SQLAlchemy 2.1.10, `postgresql_readonly` | `BEGIN READ ONLY`: no leak |
| SQLAlchemy 2.1.10 with psycopg2, engine `AUTOCOMMIT` plus that option | session-level `SET`: leaks |
| SQLAlchemy 2.1.10 with psycopg2, both as execution options | varies by process: session `SET`, or nothing |

The last row depends on Python's string hash seed. With seeds 0 to 7 both results appeared.

## Sample output

```
HIGH  session-advisory-lock
  app.py:14  SELECT pg_advisory_lock(%s)
  why  The lock stays on the server connection after your transaction ends.
       Your unlock may run on a different connection, so other workers wait
       forever, and the client that inherits the connection can take the same
       lock again.
  fix  pg_advisory_xact_lock(...) or pg_try_advisory_xact_lock(...) inside a
       transaction
```

## What it does not cover

- Only `.py` and `.sql`. Other languages, YAML and notebooks are listed as not checked.
- `scan` does not know whether your code connects through a pooler. A direct connection, a migration
  or a dedicated listener is flagged too.
- It reads one file at a time. Autocommit switched on in another module, SQL built from several
  pieces, ORM options set in settings files and `SET` inside `DO` or function bodies are missed.
- `SET` of an unfamiliar parameter without a dot in its name is not flagged.
- asyncpg's automatic prepared statements and Django settings are not analysed.
- `config` reads one ini file and its includes. It cannot see `auth_query` users or runtime `SET` on
  the admin console. It never prints values of `password`, `auth_*` or query settings.
- `lab` tests transaction mode only.

## False positives measured

`scan` on shallow clones, 2026-12-23. "False" means the flagged line does not set session state.

| project | commit | findings | false |
|---|---|---|---|
| procrastinate | de0a2c0 | 2 | 0 |
| pgcli | 9df5212 | 5 before tuning, 2 after | 3 before, 0 after |
| healthchecks | 54c16e9 | 0 | 0 |
| patroni | 39186ea | 11 | 1 (expected value in a test assert) |

These counts are the author's own reading of each flagged line. No evidence file is published for
them.

A true finding is not always a bug: patroni connects directly to PostgreSQL. None of these projects
exercised the psycopg2 `set_session` or SQLAlchemy checks.

## How it compares

- [PgBouncer's feature table](https://www.pgbouncer.org/features.html) is the authority on what
  breaks in transaction mode. This applies it to your code and ini file, and adds what varies by
  PgBouncer and PostgreSQL version.
- [squawk](https://squawkhq.com/docs/rules) checks migrations for locking and downtime, far better
  than anything here. Its rule list has no session state or pooler rule.
- [sqlfluff](https://docs.sqlfluff.com/en/stable/reference/rules.html) lints SQL style. Its two
  PostgreSQL rules (4.6.1) are about DDL locks.
- [PoolLint](https://github.com/ydah/poollint) watches Ruby Active Record pools at runtime. Use it
  for Rails.
- One web search found no other static linter for this in Python. That is not proof there is none.

## Other poolers (from their docs, not tested)

- [Supavisor](https://supabase.com/docs/guides/database/connecting-to-postgres) transaction mode
  does not support `SET`, session advisory locks, `LISTEN`/`NOTIFY`, temp tables or prepared
  statements.
- [PgCat](https://github.com/postgresml/pgcat) transaction mode does not support `SET`, advisory
  locks or prepared statements.
- [RDS Proxy](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-proxy-pinning.html) pins the
  client to one connection on `SET`, prepared statement commands, temp objects, cursors, `LISTEN` and
  session advisory locks. No leak, but no reuse. `SET LOCAL` in a transaction does not pin;
  `set_config(..., true)` does.
- [Odyssey](https://github.com/yandex/odyssey/blob/master/docs/configuration/rules.md) has
  `pool_discard` on by default (`DISCARD ALL`) and `maintain_params` to restore client parameters.

## Sources per check

| check | source |
|---|---|
| session-read-only, session-characteristics | [SET TRANSACTION](https://www.postgresql.org/docs/current/sql-set-transaction.html), lab |
| session-search-path, session-role, session-set | [SET](https://www.postgresql.org/docs/current/sql-set.html), [reported parameters](https://www.postgresql.org/docs/current/protocol-flow.html), lab |
| set-config-session | [set_config](https://www.postgresql.org/docs/current/functions-admin.html) |
| session-advisory-lock | [advisory locks](https://www.postgresql.org/docs/current/explicit-locking.html#ADVISORY-LOCKS), lab |
| listen, temp-table, hold-cursor, sql-prepare | [features table](https://www.pgbouncer.org/features.html), lab |
| load-library | [features table](https://www.pgbouncer.org/features.html) |
| psycopg2-autocommit-session | [psycopg2](https://www.psycopg.org/docs/connection.html), tests |
| sqlalchemy-autocommit-readonly, connect-event-state | [SQLAlchemy](https://docs.sqlalchemy.org/en/20/dialects/postgresql.html), tests |
| prepared-statements, prepared-statements-off | [max_prepared_statements](https://www.pgbouncer.org/config.html), [psycopg 3](https://www.psycopg.org/psycopg3/docs/advanced/prepare.html) |
| startup-options, startup-parameter-ignored | [ignore_startup_parameters](https://www.pgbouncer.org/config.html) |
| reset-query-incomplete, reset-query-never-runs | [server_reset_query](https://www.pgbouncer.org/config.html) |
| read-only-not-restored, search-path-not-restored, tracked-but-not-reported | [track_extra_parameters](https://www.pgbouncer.org/config.html), [changelog](https://www.pgbouncer.org/changelog.html) |
| ignore-has-no-effect | [changelog 1.26.1](https://www.pgbouncer.org/changelog.html), not reproduced |
