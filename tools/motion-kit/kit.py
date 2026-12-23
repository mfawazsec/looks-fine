"""Small drawing helpers for looping motion-design videos, on top of skia-python.

The whole idea: write one function, draw(canvas, t), that paints the picture as it
looks at second t. It keeps no memory between frames. run(draw, seconds) then either
renders the video or a contact sheet of chosen moments:

    python film.py out.mp4                  # video, through ffmpeg
    python film.py --still 1,2,3 out.png    # those seconds side by side, in one image

To make it loop, everything that repeats must fit a whole number of times into
`seconds`. Then draw(c, seconds) is the same picture as draw(c, 0).
"""
import math
import shutil
import subprocess
import sys

try:
    import skia
except ImportError as error:  # also raised when a system library such as libGL is missing
    sys.exit(f"skia-python did not import ({error}).\n"
             "Run the script with `uv run`, or `pip install skia-python`. See README.md.")

W, H, FPS = 1080, 1350, 60  # 4:5 portrait, the size that fills a phone feed

# Colours are 0xAARRGGBB.
INK, WHITE, HOT, OK, SUN, LILAC = 0xFF14161A, 0xFFFFFFFF, 0xFFFF4B22, 0xFF35D08A, 0xFFFFD43B, 0xFFB7C4FF
SKY, PINK, GREY = 0xFF8FD3FF, 0xFFFFB3D1, 0xFF8E939B

# ---- fonts -----------------------------------------------------------------

# Avenir Next and Menlo ship with macOS only, so each list continues with common Linux fonts.
SANS = ("Avenir Next", "Inter", "Helvetica Neue", "DejaVu Sans", "Liberation Sans", "Noto Sans", "Arial")
MONOSPACE = ("Menlo", "DejaVu Sans Mono", "Liberation Mono", "Noto Sans Mono", "Courier New")


def _face(families, weight):
    """The first installed family from the list, at this weight."""
    style = skia.FontStyle(weight, skia.FontStyle.kNormal_Width, skia.FontStyle.kUpright_Slant)
    for name in families:
        face = skia.Typeface(name, style)
        # Skia silently substitutes another font for a missing one, so compare the names.
        if face is not None and face.getFamilyName() == name:
            return face
    face = skia.Typeface("", style)  # whatever the system calls its default
    if face is None or face.unicharToGlyph(ord("A")) == 0:
        sys.exit("No usable font found. On Debian or Ubuntu: apt install fonts-dejavu-core")
    return face


BOLD, DEMI, MONO = _face(SANS, 700), _face(SANS, 600), _face(MONOSPACE, 700)

# ---- timing: all take any number and clamp it to 0..1 ------------------------


def clamp(x):
    return max(0.0, min(1.0, x))


def ease(x):
    """Fast start, soft stop. For things arriving."""
    return 1 - (1 - clamp(x)) ** 3


def smooth(x):
    """Soft start and soft stop. For things travelling."""
    x = clamp(x)
    return x * x * (3 - 2 * x)


def back(x):
    """Like ease, but overshoots a little and settles. For things popping in."""
    x = clamp(x) - 1
    return 1 + 2.4 * x ** 3 + 1.4 * x ** 2


# A ramp starting at second 2 and lasting 0.3 s is written ease((t - 2) / 0.3).

# ---- drawing -----------------------------------------------------------------


def paint(colour, alpha=1.0, stroke=0):
    """A filled paint, or an outline of width `stroke` with round ends."""
    p = skia.Paint(AntiAlias=True, Color=colour)
    p.setAlphaf(clamp(alpha))
    if stroke:
        p.setStyle(skia.Paint.kStroke_Style)
        p.setStrokeWidth(stroke)
        p.setStrokeCap(skia.Paint.kRound_Cap)
        p.setStrokeJoin(skia.Paint.kRound_Join)
    return p


def mix(a, b, t):
    """The colour a fraction t of the way from a to b."""
    t = clamp(t)
    return 0xFF000000 | sum(int(((a >> s) & 255) * (1 - t) + ((b >> s) & 255) * t) << s for s in (0, 8, 16))


def rect(c, x, y, w, h, colour, alpha=1.0, radius=0):
    """A rectangle from its top left corner, with optionally rounded corners."""
    c.drawRoundRect(skia.Rect.MakeXYWH(x, y, w, h), radius, radius, paint(colour, alpha))


def font(size, face=None):
    f = skia.Font(face or BOLD, size)
    f.setSubpixel(True)  # without this, slowly moving text jitters
    f.setEdging(skia.Font.Edging.kAntiAlias)
    return f


def width(s, size, face=None):
    return font(size, face).measureText(s)


def text(c, s, x, y, size, colour=INK, face=None, alpha=1.0, align="l", fit=None):
    """Draws s with its baseline at y. align: l, c or r. fit: shrink to at most this
    many pixels wide, because fonts differ between machines. Returns the width."""
    if fit:
        size *= min(1.0, fit / max(1.0, width(s, size, face)))
    f = font(size, face)
    w = f.measureText(s)
    if alpha > 0:
        c.drawString(s, x - {"l": 0, "c": w / 2, "r": w}[align], y, f, paint(colour, alpha))
    return w


def chip(c, s, x, y, bg=INK, fg=WHITE, alpha=1.0, size=34, align="l"):
    """A pill shaped label with its top at y. Returns its width."""
    w = width(s, size, DEMI) + 44
    x -= {"l": 0, "c": w / 2, "r": w}[align]
    if alpha > 0:
        rect(c, x, y, w, size + 22, bg, alpha, (size + 22) / 2)
        text(c, s, x + 22, y + size + 2, size, fg, DEMI, alpha)
    return w


def ground(c, t, base, x, y, changes):
    """Background that changes colour as a circle growing from (x, y).
    changes: [(second, colour), ...]. To loop, make the last colour equal `base`
    and have it finish (0.5 s later) before the video ends."""
    c.clear(base)
    for start, colour in changes:
        if t >= start:
            c.drawCircle(x, y, 1800 * smooth((t - start) / 0.5), paint(colour))


def heads(c, t, seconds, beats, size=84):
    """Two-line headlines that take turns. Used by this-video.py.
    beats: [(second, line 1, line 2, colour 1, colour 2), ...]. The first one fades
    back in over the last 0.4 s, so the video loops."""
    end = seconds - 0.45
    for i, (start, one, two, first, second) in enumerate(beats):
        stop = beats[i + 1][0] if i + 1 < len(beats) else seconds
        if not start <= t < stop:
            continue
        a, b = (1, 1) if i == 0 else (ease((t - start) / 0.2), ease((t - start - 0.05) / 0.2))
        out = 1 - smooth((t - end) / 0.18) if i + 1 == len(beats) else 1
        text(c, one, 72, 140 + 24 * (1 - a), size, first, alpha=a * out)
        text(c, two, 72, 238 + 24 * (1 - b), size, second, alpha=b * out)
    if t > end:
        _, one, two, first, second = beats[0]
        a = smooth((t - end - 0.2) / 0.2)
        text(c, one, 72, 140, size, first, alpha=a)
        text(c, two, 72, 238, size, second, alpha=a)


# ---- rendering ---------------------------------------------------------------

USAGE = "usage: film.py out.mp4\n       film.py --still 1,2,3 out.png"


def run(draw, seconds):
    """Renders draw(canvas, t) according to the command line."""
    args = sys.argv[1:]
    still = len(args) == 3 and args[0] == "--still"
    if not still and (len(args) != 1 or args[0].startswith("-")):
        sys.exit(USAGE)
    if not still and not shutil.which("ffmpeg"):
        sys.exit("ffmpeg is not on your PATH. macOS: brew install ffmpeg. Debian or Ubuntu: apt install ffmpeg")
    print(f"font: {BOLD.getFamilyName()} (mono: {MONO.getFamilyName()})")
    # Name the channel order: it differs between platforms, and ffmpeg is told "rgba" below.
    surface = skia.Surface.MakeRaster(skia.ImageInfo.Make(W, H, skia.kRGBA_8888_ColorType, skia.kPremul_AlphaType))
    canvas = surface.getCanvas()

    def frame(t):
        canvas.save()  # so a transform left behind by draw() cannot leak into the next frame
        draw(canvas, t)
        canvas.restore()
        return surface.makeImageSnapshot()

    if still:
        _sheet(frame, [float(x) for x in args[1].split(",")], args[2])
        return
    count = round(seconds * FPS)
    command = [
        "ffmpeg", "-y", "-loglevel", "error",
        # input: raw pixels arriving on stdin
        "-f", "rawvideo", "-pix_fmt", "rgba", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-",
        # output: H.264 that plays everywhere, with the colour space written down
        "-vf", "scale=out_color_matrix=bt709:out_range=tv", "-c:v", "libx264", "-preset", "medium",
        "-crf", "18", "-pix_fmt", "yuv420p", "-colorspace", "bt709", "-color_primaries", "bt709",
        "-color_trc", "bt709", "-movflags", "+faststart", args[0],
    ]
    ffmpeg = subprocess.Popen(command, stdin=subprocess.PIPE)
    try:
        for i in range(count):
            ffmpeg.stdin.write(frame(i / FPS).tobytes())
        ffmpeg.stdin.close()
    except BrokenPipeError:
        pass  # ffmpeg has already printed why it stopped
    if ffmpeg.wait() != 0:
        sys.exit("ffmpeg failed, see the message above")
    print(f"{args[0]}: {count} frames, {count / FPS:g} s")


def _sheet(frame, times, path, scale=0.42, columns=4):
    """The frames at `times` on one image, left to right, top to bottom."""
    cell_w, cell_h = int(W * scale), int(H * scale)
    columns = min(columns, len(times))
    rows = math.ceil(len(times) / columns)
    sheet = skia.Surface(cell_w * columns + 6 * (columns - 1), cell_h * rows + 6 * (rows - 1))
    for i, t in enumerate(times):
        where = skia.Rect.MakeXYWH(i % columns * (cell_w + 6), i // columns * (cell_h + 6), cell_w, cell_h)
        sheet.getCanvas().drawImageRect(frame(t), where, skia.SamplingOptions(skia.CubicResampler.Mitchell()))
    sheet.makeImageSnapshot().save(path, skia.kPNG)
    print(f"{path}: {len(times)} stills")
