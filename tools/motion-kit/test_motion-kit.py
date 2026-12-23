# /// script
# requires-python = ">=3.9"
# dependencies = ["skia-python>=144.1,<145; python_version >= '3.10'", "skia-python<145; python_version < '3.10'"]
# ///
"""Run: uv run test_motion-kit.py (needs ffmpeg and ffprobe)."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import skia

HERE = Path(__file__).resolve().parent


def python(*args):
    return subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True)


def probe(video):
    out = subprocess.run(["ffprobe", "-v", "error", "-count_frames", "-select_streams", "v:0", "-show_entries",
                          "stream=width,height,nb_read_frames", "-of", "json", str(video)],
                         capture_output=True, text=True, check=True).stdout
    stream = json.loads(out)["streams"][0]
    return stream["width"], stream["height"], int(stream["nb_read_frames"])


class MotionKit(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        for name in ("kit.py", "template.py", "data.json"):
            shutil.copy(HERE / name, self.dir)

    def run_ok(self, *args):
        result = python(*args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def still(self, name):
        self.run_ok(self.dir / "template.py", "--still", "1", self.dir / name)
        return skia.Image.open(str(self.dir / name))

    def test_still_has_the_right_size(self):
        image = self.still("one.png")
        self.assertEqual((image.width(), image.height()), (int(1080 * 0.42), int(1350 * 0.42)))

    def test_short_render_has_the_right_frames_and_size(self):
        film = self.dir / "short.py"
        film.write_text("from kit import *\nrun(lambda c, t: c.clear(SUN), 0.5)\n")
        self.run_ok(film, self.dir / "short.mp4")
        self.assertEqual(probe(self.dir / "short.mp4"), (1080, 1350, 30))

    def test_loop_checker_passes_the_template_and_fails_a_broken_loop(self):
        good, bad = self.dir / "good.mp4", self.dir / "bad.mp4"
        self.run_ok(self.dir / "template.py", good)
        self.assertIn("PASS", self.run_ok(HERE / "loop-check.py", good))
        template = (self.dir / "template.py").read_text()
        broken = template.replace("run(draw, seconds=N)", "run(draw, seconds=N - 0.5)")
        self.assertNotEqual(broken, template)
        (self.dir / "broken.py").write_text(broken)
        self.run_ok(self.dir / "broken.py", bad)
        result = python(HERE / "loop-check.py", bad)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL", result.stdout)

    def test_data_file_changes_the_picture(self):
        before = self.still("before.png").tobytes()
        self.assertEqual(before, self.still("again.png").tobytes(), "same data, same picture")
        data = json.loads((self.dir / "data.json").read_text())
        data["bars"][1]["value"] *= 2
        (self.dir / "data.json").write_text(json.dumps(data))
        self.assertNotEqual(before, self.still("after.png").tobytes())


if __name__ == "__main__":
    unittest.main()
