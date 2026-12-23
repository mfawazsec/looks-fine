# motion-kit

Looping motion-design videos in Python: a few drawing helpers, a template and a loop checker.

**The idea.** Nothing in the video "moves". One function, `draw(canvas, t)`, paints the picture as it
looks at second `t`. It is called 60 times a second and the raw frames are piped into ffmpeg, so no
image is saved to disk. It loops when everything that repeats fits a whole number of times into the
length: then `draw(T)` is the same picture as `draw(0)`, and the last frame is one step before it.

## Quick start

You need ffmpeg and [uv](https://docs.astral.sh/uv/), which fetches skia-python on first run.

```sh
brew install ffmpeg uv                                   # macOS
sudo apt install ffmpeg libgl1 libegl1 fontconfig fonts-dejavu-core   # Debian, Ubuntu (then install uv)

uv run template.py --still 0,1,2,3 sheet.png             # look at a few moments
uv run template.py out.mp4                               # render the video
python3 loop-check.py out.mp4                            # PASS or FAIL, with numbers
```

Without uv: `pip install skia-python`, then `python3 template.py out.mp4`.

Edit `data.json` (the numbers in it are made up) and render again. The chart follows the file.

| File | What it is |
|---|---|
| `kit.py` | colours, fonts, easing, shapes, text, and `run(draw, seconds)` |
| `template.py` | the example: a ball hopping along a bar chart, one second per bar |
| `this-video.py` | the 58 lines behind the video in the post about this kit |
| `loop-check.py` | compares the last-to-first jump with the normal step next to it |
| `test_motion-kit.py` | `uv run test_motion-kit.py` |

## Getting Claude to make one

Paste this into Claude Code, inside this folder, and fill in the first line:

```text
Make a looping video about: <your idea, and the data file if there is one>.

1. Read kit.py and template.py. Write a new scene file that uses them, with draw(canvas, t)
   keeping no state between frames. Read every number from a data file, never type it in.
2. Make it loop: every repeating motion fits a whole number of times into the length.
3. Render stills at the important moments, including t=0, mid-transitions and just before the end:
   uv run scene.py --still 0,1,2,3 sheet.png
4. Open sheet.png and look at it. List what is wrong: text clipped or off the edge, things
   overlapping, too small to read on a phone, nothing to look at first.
5. Fix, render the stills again, and repeat until you find nothing.
6. Render: uv run scene.py out.mp4
7. Run python3 loop-check.py out.mp4. If it fails, fix the cycle it points at and render again.
```

## Limits

- 1080 x 1350 at 60 fps. Change `W`, `H`, `FPS` in `kit.py`; the template's layout assumes this size.
- No sound, no editor, no timeline. It is code.
- Avenir Next and Menlo exist only on macOS. Elsewhere another font is used, the render says which,
  and text widths change, so look at the stills again (`text(..., fit=)` shrinks what is too wide).
- The loop check judges only the seam, by pixels. A very small or very faint jump, or a skip hidden
  inside fast motion, can pass. It cannot tell you the video is any good, so watch it.
- The template suits about 2 to 12 bars with values of zero or more.
