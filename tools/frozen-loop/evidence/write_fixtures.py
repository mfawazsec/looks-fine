"""Write the bad fixtures from the tests to a folder, to run other linters on them.

    python3 write_fixtures.py OUTPUT_FOLDER
"""
import importlib.util
import os
import sys

TESTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "test_frozen-loop.py")
spec = importlib.util.spec_from_file_location("tests", TESTS)
tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tests)

out = sys.argv[1]
for name, (setup, bad, _, _) in tests.DIRECT.items():
    tests.write(out, {"direct_%s.py" % name: tests.handler(setup, bad)})
for name, (bad, _, _) in tests.HELPERS.items():
    tests.write(os.path.join(out, "helper_" + name), bad)
seen = set()
for name, (bad, _, _) in tests.WRAPPERS.items():
    if bad not in seen:  # some near-miss cases reuse one bad fixture
        seen.add(bad)
        tests.write(out, {"wrapper_%s.py" % name: bad})
