# /// script
# requires-python = ">=3.9"
# dependencies = ["skia-python>=144.1,<145; python_version >= '3.10'", "skia-python<145; python_version < '3.10'"]
# ///
"""A ball hops along a bar chart. One hop per bar, one second per hop, so it loops.
Numbers come from data.json. Run: uv run template.py out.mp4"""
import json, math
from pathlib import Path
from kit import *

DATA = json.loads((Path(__file__).parent / "data.json").read_text())
BARS = DATA["bars"]
N, TOP = len(BARS), max(b["value"] for b in BARS) or 1
LEFT, BASE, STEP, REST = 72, 1150, 936 / len(BARS), 0.35  # REST: share of each second spent landed

def draw(c, t):
    beat = (t + REST - 0.01) % N                          # start just after a landing
    i, p = int(beat), beat % 1                            # bar we are on, progress within its second
    q = smooth((p - REST) / (1 - REST))                   # 0..1 while in the air
    dip = math.sin(math.pi * clamp(p / REST))             # the bar gives way on landing
    heights = [380 * b["value"] / TOP for b in BARS]

    c.clear(SUN)
    for k in range(12):                                   # sun rays: turn by one ray per loop
        c.drawArc(skia.Rect.MakeXYWH(-560, -660, 2200, 2200), 30 * (k + t / N), 15, True, paint(WHITE, 0.16))
    for line, words in enumerate(DATA["title"]):
        text(c, words, LEFT, 150 + 98 * line, 92, fit=936)

    before, now = BARS[i - 1]["value"], BARS[i]["value"]
    count = round(before + (now - before) * ease(p / 0.25))
    w = text(c, f"{count:,}", LEFT - 6, 560, 250, fit=620)
    text(c, DATA["unit"], LEFT + w + 24, 498, 52, face=DEMI, fit=900 - w)
    chip(c, BARS[i]["label"], LEFT + w + 24, 514, HOT, size=44)

    for k, bar in enumerate(BARS):
        squash = 26 * dip if k == i else 0
        x, h = LEFT + k * STEP, max(8, heights[k] - squash)
        lit = ease(p / 0.1) if k == i else 1 - ease(p / 0.3) if k == (i - 1) % N else 0
        rect(c, x + 8, BASE - h, STEP - 16, h, mix(INK, HOT, lit), radius=18)
        text(c, bar["label"], x + STEP / 2, BASE + 52, 36, face=DEMI, align="c", fit=STEP - 8)

    j = (i + 1) % N                                       # next bar; after the last comes the first
    air = math.sin(math.pi * q)
    x = LEFT + STEP * (i + (j - i) * q + 0.5)
    y = BASE - heights[i] - (heights[j] - heights[i]) * q - 180 * air + 26 * dip * (1 - q)
    rx, ry = 52 + 15 * dip - 8 * air, 52 - 15 * dip + 10 * air   # squash and stretch
    c.drawOval(skia.Rect.MakeXYWH(x - rx, y - 2 * ry, 2 * rx, 2 * ry), paint(WHITE))
    c.drawOval(skia.Rect.MakeXYWH(x - rx, y - 2 * ry, 2 * rx, 2 * ry), paint(INK, stroke=9))
    for side in (-1, 1):
        c.drawCircle(x + side * 17 + 10 * air * (1 if j > i else -1), y - ry - 7, 8, paint(INK))
    text(c, DATA["note"], LEFT, 1282, 36, face=DEMI, fit=936)

if __name__ == "__main__":
    run(draw, seconds=N)
