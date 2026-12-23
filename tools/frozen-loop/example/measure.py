# /// script
# requires-python = ">=3.10"
# dependencies = ["fastapi>=0.168.4,<0.169", "uvicorn>=0.58.0,<0.59"]
# ///
"""Measure app.py three ways: liveness-style probes during one slow request, and
whether two requests sent at the same moment corrupt each other.

    uv run measure.py            # 3 runs per version, about 8 minutes
    uv run measure.py --runs 1
"""
import argparse
import contextlib
import datetime
import http.client
import importlib.metadata
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SLOW_SECONDS = 50
PERIOD = 5.0
TIMEOUT = 5.0
PROBES = 10
FIRST_PROBE_AT = 1.0  # seconds after the slow request is sent
MODES = ("blocked", "thread", "thread_one_at_a_time")
ROUNDS = 5
OVERLAP_SECONDS = 1.0  # length of each of the two calls in the overlap test


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get(port, path, timeout):
    """One request on a new connection. Returns (result, latency_ms)."""
    started = time.monotonic()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        response.read()
        result = "ok" if response.status == 200 else "http %d" % response.status
    except socket.timeout:
        result = "timeout"
    except OSError as error:
        result = "error: %s" % type(error).__name__
    finally:
        connection.close()
    return result, round((time.monotonic() - started) * 1000, 1)


@contextlib.contextmanager
def serve(mode):
    """Run app.py under uvicorn on a free port of 127.0.0.1."""
    port = free_port()
    env = dict(os.environ, MODE=mode)
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1",
         "--port", str(port), "--log-level", "warning"], cwd=HERE, env=env)
    try:
        deadline = time.monotonic() + 30
        while get(port, "/health", 1)[0] != "ok":
            if server.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("uvicorn did not start")
            time.sleep(0.1)

        yield port
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


def probe_run(port, mode):
    probes, others, threads = [], [], []
    start = time.monotonic()

    def request(path, timeout, sink, number):
        sent = round(time.monotonic() - start, 3)
        result, latency = get(port, path, timeout)
        sink.append({"n": number, "sent_s": sent, "result": result,
                     "latency_ms": latency})

    def send(at, *args):
        time.sleep(max(0, start + at - time.monotonic()))
        thread = threading.Thread(target=request, args=args)
        thread.start()
        threads.append(thread)

    slow = []
    send(0, "/migrate/tenant-a?seconds=%d" % SLOW_SECONDS, SLOW_SECONDS + 30, slow, 1)
    for i in range(PROBES):
        at = FIRST_PROBE_AT + i * PERIOD
        send(at, "/health", TIMEOUT, probes, i + 1)
        # an ordinary request from a client that is willing to wait
        send(at + 0.1, "/items", SLOW_SECONDS + 30, others, i + 1)
    for thread in threads:
        thread.join()
    return {"mode": mode, "slow_request": slow[0],
            "probes": sorted(probes, key=lambda p: p["n"]),
            "other_requests": sorted(others, key=lambda p: p["n"])}


def migrate(port, tenant):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("GET", "/migrate/%s?seconds=%s" % (tenant, OVERLAP_SECONDS))
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError("migrate returned %d" % response.status)
        return json.loads(response.read())
    finally:
        connection.close()


def overlap(port):
    """ROUNDS times, send two requests at the same moment and read both answers."""
    rounds = []
    for number in range(1, ROUNDS + 1):
        barrier = threading.Barrier(3)
        answers = {}

        def send(tenant):
            barrier.wait()
            answers[tenant] = migrate(port, tenant)

        tenants = ["tenant-a-%d" % number, "tenant-b-%d" % number]
        threads = [threading.Thread(target=send, args=(t,)) for t in tenants]
        for thread in threads:
            thread.start()
        barrier.wait()
        started = time.monotonic()
        for thread in threads:
            thread.join()
        total = round(time.monotonic() - started, 3)
        replies = [answers[t] for t in tenants]
        rounds.append({"round": number, "replies": replies, "total_s": total,
                       "wrong": any(r["asked_for"] != r["wrote_to"] for r in replies)})
    return rounds


def machine():
    """Hardware type only: no host name, no user name."""
    info = {"system": platform.system(), "release": platform.release(),
            "arch": platform.machine(), "cpu_count": os.cpu_count()}
    if platform.system() == "Darwin":
        for key, name in (("model", "hw.model"), ("cpu", "machdep.cpu.brand_string")):
            info[key] = subprocess.run(["sysctl", "-n", name], capture_output=True,
                                       text=True, timeout=10).stdout.strip()
    return info


def restart_second(probes, timeout, threshold=3):
    """When the threshold-th consecutive failure is known, or None."""
    streak = 0
    for p in probes:
        streak = 0 if p["result"] == "ok" else streak + 1
        if streak == threshold:
            waited = timeout if p["result"] == "timeout" else p["latency_ms"] / 1000
            return {"probe_numbers": [p["n"] - i for i in range(threshold - 1, -1, -1)],
                    "second": round(p["sent_s"] + waited, 2),
                    "working": "probe %d sent at %.2f s + %.0f s timeout"
                               % (p["n"], p["sent_s"], waited)}
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()
    runs, overlaps = [], {}
    for mode in MODES:
        for number in range(1, args.runs + 1):
            with serve(mode) as port:
                result = dict(probe_run(port, mode), run=number)
            failed = sum(p["result"] != "ok" for p in result["probes"])
            worst = max(p["latency_ms"] for p in result["other_requests"])
            result["probes_failed"] = failed
            result["restart"] = restart_second(result["probes"], TIMEOUT)
            runs.append(result)
            print("%s run %d" % (mode, number))
            for p in result["probes"]:
                print("  probe %2d sent %6.2f s  %-8s %9.1f ms"
                      % (p["n"], p["sent_s"], p["result"], p["latency_ms"]))
            print("  %d of %d probes failed; slowest /items %.1f ms; restart: %s\n"
                  % (failed, PROBES, worst,
                     "at %.2f s" % result["restart"]["second"] if result["restart"]
                     else "never"), flush=True)
        with serve(mode) as port:
            rounds = overlap(port)
        overlaps[mode] = {"rounds": rounds, "rounds_wrong": sum(r["wrong"] for r in rounds)}
        print("%s overlap test, 2 calls of %.0f s sent together" % (mode, OVERLAP_SECONDS))
        for r in rounds:
            print("  round %d  %-5s total %.3f s  %s"
                  % (r["round"], "WRONG" if r["wrong"] else "right", r["total_s"],
                     ", ".join("%s wrote to %s" % (a["asked_for"], a["wrote_to"])
                               for a in r["replies"])))
        print("  %d of %d rounds wrong\n" % (overlaps[mode]["rounds_wrong"], ROUNDS),
              flush=True)
    summary = {mode: {
        "probes_failed_per_run": [r["probes_failed"] for r in runs if r["mode"] == mode],
        "probes_per_run": PROBES,
        "overlap_rounds_wrong": overlaps[mode]["rounds_wrong"],
        "overlap_rounds": ROUNDS,
        "overlap_total_s": [r["total_s"] for r in overlaps[mode]["rounds"]],
    } for mode in MODES}
    document = {
        "demo_data": True,
        "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "environment": {
            "machine": machine(),
            "python": platform.python_version(),
            "fastapi": importlib.metadata.version("fastapi"),
            "uvicorn": importlib.metadata.version("uvicorn")},
        "scenario": {"slow_call_s": SLOW_SECONDS, "period_s": PERIOD,
                     "timeout_s": TIMEOUT, "probes": PROBES,
                     "first_probe_at_s": FIRST_PROBE_AT, "failure_threshold": 3,
                     "overlap_call_s": OVERLAP_SECONDS, "overlap_rounds": ROUNDS},
        "summary": summary,
        "overlap": overlaps,
        # worked out from the Kubernetes probe fields, not measured on a cluster
        "kubernetes_restart_derived": {
            name: {"periodSeconds": period, "timeoutSeconds": timeout,
                   "failureThreshold": 3,
                   "earliest_s": 2 * period + timeout, "latest_s": 3 * period + timeout,
                   "working": "first failing probe starts 0 to %d s after the block, "
                              "two more periods of %d s, then a %d s timeout"
                              % (period, period, timeout)}
            for name, period, timeout in (("this_scenario", 5, 5),
                                          ("kubernetes_defaults", 10, 1))},
        "runs": runs,
    }
    with open(os.path.join(HERE, "results.json"), "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
