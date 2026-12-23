# frozen-loop

One blocking call inside an `async def` stops every other request in that process, including the health check. Then Kubernetes restarts a pod that was fine.

This finds those calls in FastAPI, aiohttp, async Django and plain asyncio code, also when the blocking part is five functions away in another file.

    python3 frozen-loop.py --demo
    python3 frozen-loop.py path/to/project

The demo starts a tiny server on your machine and freezes it, so you can watch the health check fail. In my run 6 of 8 checks timed out with `time.sleep`, and none did with `asyncio.to_thread`.

It reads your code and never runs it. More in [DETAILS.md](DETAILS.md).
