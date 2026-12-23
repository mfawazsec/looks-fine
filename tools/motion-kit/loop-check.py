#!/usr/bin/env python3
"""Does this video loop cleanly? Usage: python3 loop-check.py video.mp4

A player that loops shows the first frame straight after the last one. In a good loop
that jump is no bigger than an ordinary step between two neighbouring frames.

The picture is compared in small patches (an 8 by 10 grid), so a small object that
teleports is not averaged away by everything that stayed put. In each patch:

    jump    mean pixel difference, last frame to first frame (0 to 255)
    step    the largest difference among the 3 steps before and the 3 steps after the jump
    excess  jump - 2 * step

It passes if no patch has an excess above 3. Needs Python 3.8 or later, ffmpeg and nothing else.

Where 3 and 2 come from, measured on the kit's author's own videos: five finished loops
had a worst excess of 0.17 to 1.09 (that much is video compression noise), and so did the
template at 0.44. Loops broken on purpose (cut short, or with a cycle that does not fit)
scored 4 to 84. The step is taken next to the jump, not over the whole video, because a
mostly still video has a typical step near zero, and every loop of it would fail.
"""
import collections
import operator
import shutil
import subprocess
import sys

SIDE, COLUMNS, ROWS = 27, 8, 10           # patches of 27 x 27 pixels
W, H = SIDE * COLUMNS, SIDE * ROWS        # every video is scaled to 216 x 270 first
NEAR = 3                                  # how many steps to look at on each side of the jump
ALLOWED, LIMIT = 2.0, 3.0


def ends(path):
    """(first NEAR+1 frames, last NEAR+1 frames, frame count), greyscale and scaled down."""
    command = ["ffmpeg", "-v", "error", "-i", path, "-map", "0:v:0", "-vf", f"scale={W}:{H},format=gray",
               "-fps_mode", "passthrough", "-f", "rawvideo", "-"]
    ffmpeg = subprocess.Popen(command, stdout=subprocess.PIPE)
    head, tail, count = [], collections.deque(maxlen=NEAR + 1), 0
    while len(frame := ffmpeg.stdout.read(W * H)) == W * H:
        count += 1
        if len(head) <= NEAR:
            head.append(frame)
        tail.append(frame)
    if ffmpeg.wait() != 0:
        sys.exit(f"ffmpeg could not read {path}")
    if count < 2 * (NEAR + 1):
        sys.exit(f"{path} has {count} frames, too few to judge a loop")
    return head, list(tail), count


def patches(a, b):
    """Mean absolute difference between two frames, one number per patch."""
    difference = bytes(map(abs, map(operator.sub, a, b)))
    return [sum(sum(difference[y * W + x:y * W + x + SIDE]) for y in range(top, top + SIDE)) / SIDE ** 2
            for top in range(0, H, SIDE) for x in range(0, W, SIDE)]


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: loop-check.py video.mp4")
    if not shutil.which("ffmpeg"):
        sys.exit("ffmpeg is not on your PATH. macOS: brew install ffmpeg. Debian or Ubuntu: apt install ffmpeg")
    head, tail, count = ends(sys.argv[1])
    jump = patches(tail[-1], head[0])
    steps = [patches(a, b) for frames in (head, tail) for a, b in zip(frames, frames[1:])]
    step = [max(values) for values in zip(*steps)]
    excess = [j - ALLOWED * s for j, s in zip(jump, step)]
    worst = max(range(len(excess)), key=excess.__getitem__)
    passed = excess[worst] <= LIMIT

    print(f"{'PASS' if passed else 'FAIL'}  {sys.argv[1]}  ({count} frames)")
    print(f"  whole picture: jump {sum(jump) / len(jump):.2f}, normal step "
          f"{sum(map(sum, steps)) / len(steps) / len(jump):.2f}")
    print(f"  worst patch:   jump {jump[worst]:.2f}, step {step[worst]:.2f}, excess "
          f"{excess[worst]:.2f} (limit {LIMIT:g}), column {worst % COLUMNS + 1} of {COLUMNS}, "
          f"row {worst // COLUMNS + 1} of {ROWS}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
