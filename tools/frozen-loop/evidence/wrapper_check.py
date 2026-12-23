# /// script
# requires-python = ">=3.10"
# dependencies = ["fastapi>=0.168.4,<0.169", "uvicorn>=0.58.0,<0.59"]
# ///
"""Does an `async def` wrapper take away FastAPI's thread for a plain `def` endpoint?

    uv run wrapper_check.py
"""
import asyncio
import functools
import importlib.metadata
import socket
import threading
import time
import urllib.request

import uvicorn
from fastapi import FastAPI

app = FastAPI()


def logged(func):
    @functools.wraps(func)
    async def wrapper():
        return func()  # the trap this check is about

    return wrapper


def slow():
    time.sleep(2)
    return {}


app.get("/plain")(slow)
app.get("/wrapped")(logged(slow))


@app.get("/health")
async def health():
    return {}


with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
thread = threading.Thread(target=server.run)
thread.start()
while not server.started:
    time.sleep(0.05)
url = "http://127.0.0.1:%d" % port
print("fastapi", importlib.metadata.version("fastapi"))
for path in ("/plain", "/wrapped"):
    call = threading.Thread(target=lambda: urllib.request.urlopen(url + path, timeout=10).read())
    call.start()
    time.sleep(0.5)
    started = time.monotonic()
    urllib.request.urlopen(url + "/health", timeout=10).read()
    print("%-8s endpoint running: /health answered in %.1f ms"
          % (path, (time.monotonic() - started) * 1000))
    call.join()
server.should_exit = True
thread.join()
