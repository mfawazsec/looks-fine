# pool-leak

With PgBouncer in transaction mode, a setting from one service can end up on another service's connection. If that setting is "read-only", the other service's writes start failing and nothing in its own code explains why.

`scan` finds the code that can do this, `config` checks your `pgbouncer.ini`, and `lab` starts a throwaway PostgreSQL and PgBouncer and shows you the leak for real.

    python3 pool-leak.py --demo
    python3 pool-leak.py scan path/to/code
    python3 pool-leak.py lab

In the lab, a read-only default leaked on PgBouncer 1.25.2 and didn't on 1.26.1. The full table is in [DETAILS.md](DETAILS.md).
