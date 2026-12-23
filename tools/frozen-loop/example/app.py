# /// script
# requires-python = ">=3.10"
# dependencies = ["fastapi>=0.168.4,<0.169", "uvicorn>=0.58.0,<0.59"]
# ///
"""One slow, not thread safe job behind an `async def` endpoint, called three ways.

MODE=blocked               called directly on the event loop
MODE=thread                await asyncio.to_thread(...)
MODE=thread_one_at_a_time  the same, with a limit of one
"""
import asyncio
import os
import time

from fastapi import FastAPI

MODE = os.environ.get("MODE", "blocked")
app = FastAPI()
# A limit of one inside one process. Several workers or replicas need a shared lock,
# and a cancelled request releases this one while its thread is still running.
ONE_AT_A_TIME = asyncio.Lock()

_current_tenant = None  # module-level state, the way some migration tools keep a context


def run_migration(tenant, seconds):
    global _current_tenant
    _current_tenant = tenant
    time.sleep(seconds)  # stands in for the slow schema change
    return {"asked_for": tenant, "wrote_to": _current_tenant}


@app.get("/health")
async def health():
    return {"ok": True}


@app.get("/items")
async def items():
    return {"items": [1, 2, 3]}


@app.get("/migrate/{tenant}")
async def migrate(tenant: str, seconds: float = 1.0):
    if MODE == "blocked":
        return run_migration(tenant, seconds)
    if MODE == "thread":
        return await asyncio.to_thread(run_migration, tenant, seconds)
    async with ONE_AT_A_TIME:
        return await asyncio.to_thread(run_migration, tenant, seconds)
