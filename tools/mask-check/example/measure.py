"""Re-measure the three demo masking functions and write results.json next to this file."""
import importlib.util
import json
import os
import platform
import statistics
import subprocess
import sys
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("mask_check", os.path.join(HERE, "..", "mask-check.py"))
mc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mc)

RUNS = 7
LENGTHS = (1000, 2000, 4000, 8000, 16000)
LINES = {"short_name": "db_password=hunter2", "long_name": "secret" + "x" * 70 + "=hunter2"}


def chip():
    if sys.platform == "darwin":
        return subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True,
                              text=True, timeout=10).stdout.strip()
    return platform.machine()


def median_ms(fn, text):
    times = []
    for _ in range(RUNS):
        start = time.perf_counter()
        fn(text)
        times.append((time.perf_counter() - start) * 1000)
    return round(statistics.median(times), 3)


result = {
    "python": platform.python_version(),
    "chip": chip(),
    "runs_per_median": RUNS,
    "input": '"a" * n',
    "milliseconds": {str(n): {name: median_ms(fn, "a" * n) for name, fn in mc.DEMO.items()} for n in LENGTHS},
    "hides_value": {key: {name: "hunter2" not in fn(line) for name, fn in mc.DEMO.items()}
                    for key, line in LINES.items()},
}
with open(os.path.join(HERE, "results.json"), "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2)
    f.write("\n")
print(json.dumps(result, indent=2))
