# /// script
# dependencies = ["skia-python>=144.1,<145; python_version >= '3.10'", "skia-python<145; python_version < '3.10'"]
# ///
import math, re; from kit import *
T, B, C, D, E, F, HUES = 17.0, 2.6, 6.2, 9.2, 13.8, 16.35, (HOT, SUN, PINK, LILAC, SKY, OK)
def turn(n, t): return math.tau*n*t/T
def at(t, keys): return keys[0][1] + sum((b - a) * smooth((t - k) / .55) for (_, a), (k, b) in zip(keys, keys[1:]))   # glide between (time, value) keys
def ring(c, t, cx, cy, s, a=1.0):                    # 40 slabs on a ring, each one rolling over
    for i in sorted(range(40), key=lambda i: math.sin(math.tau * i / 40 + turn(1, t))):     # far slabs first
        m = math.tau * i / 40; co, si = math.cos(m + turn(1, t)), math.sin(m + turn(1, t))
        cp, sp, size = math.cos(1.5 * m + turn(5, t)), math.sin(1.5 * m + turn(5, t)), (.38 + .13 * math.sin(3 * m - turn(8, t)), .11, .06)
        def world(r, y, g): x, z = r * co - g * si, r * si + g * co; return x, .55 * y - .835 * z, .835 * y + .55 * z    # tipped towards the camera
        axes, mid = (world(cp, sp, 0), world(-sp, cp, 0), world(0, 0, 1)), world(1, 0, 0)
        hue = (i / 40 + 2 * t / T) % 1 * 6; col = mix(HUES[int(hue)], HUES[(int(hue) + 1) % 6], hue % 1)
        for k, side in [(k, side) for k in range(3) for side in (1, -1)]:
            j, l, n = (k + 1) % 3, (k + 2) % 3, [side * v for v in axes[k]]; centre = [mid[q] + n[q] * size[k] for q in range(3)]
            if n[2] * (4 - centre[2]) - n[0] * centre[0] - n[1] * centre[1] <= 0: continue      # facing away
            pts = [[centre[q] + axes[j][q] * size[j] * u + axes[l][q] * size[l] * v for q in range(3)] for u, v in ((1, 1), (-1, 1), (-1, -1), (1, -1))]
            lit = max(0, -.4 * n[0] + .55 * n[1] + .73 * n[2]); shade = mix(mix(INK, col, .3 + .8 * lit), WHITE, lit ** 6 * .6)
            p = skia.Path(); p.addPoly([skia.Point(cx + s * x * 4 / (4 - z), cy - s * y * 4 / (4 - z)) for x, y, z in pts], True)
            c.drawPath(p, paint(shade, a)); c.drawPath(p, paint(INK, a, max(1, s / 110)))
def draw(c, t):
    ground(c, t, INK, 540, 700, ((B, 0xFFF6F0E4), (C, HOT), (D, LILAC), (E, SUN), (F, INK)))
    heads(c, t, T, ((0, "This video is", "58 lines of Python.", WHITE, SUN), (B, "Every frame is", "draw(t).", INK, HOT), (C, "60 pictures a second,",
                    "straight into ffmpeg.", INK, WHITE), (D, "The loop is just", "whole numbers.", INK, INK), (E, "Claude checks", "its own frames.", INK, INK)))
    scrub = 3.2 + 1.5 * math.sin(math.tau * clamp((t - 3.1) / 2.8))        # drag forward, back, home again
    tau, shown = t + .6 if t < B else scrub + (t + .6 - scrub) * smooth((t - C) / .5), 1 - smooth((t - C) / .2) + smooth((t - D) / .3)
    check = smooth((t - E) / .3) * (1 - smooth((t - F) / .3)); rect(c, 110, 300, 860, 812, INK, check, 34)    # the still Claude checks
    y, s = at(t, ((0, 690), (B, 620), (D, 690), (E, 770), (F, 690))), at(t, ((0, 275), (B, 220), (D, 74), (E, 190), (F, 275)))
    ring(c, tau, 540, y, s, shown)
    a, x = smooth((t - B - .2) / .25) * (1 - smooth((t - C) / .2)), 150 + 780 * (scrub - 1) / 4.4      # the scrubber
    rect(c, 150, 1046, 780, 14, INK, a * .2, 7); rect(c, 150, 1046, x - 150, 14, HOT, a, 7)
    c.drawCircle(x, 1053, 34, paint(INK, a)); c.drawCircle(x, 1053, 13, paint(WHITE, a)); chip(c, f"t = {scrub:.2f}", x, 938, INK, WHITE, a, 46, "c")
    if C <= t < D + .3:                                                    # frames ride in a row, then drop into the player
        out, fade = ease((t - C) / .5), 1 - smooth((t - D) / .3); text(c, "no image files", 72, 976, 72, INK, BOLD, out * fade)
        for k in range(int((t - C) * 2.5) - 1, int((t - C) * 2.5) + 6):
            u = (k - (t - C) * 2.5) / 5; q = clamp((.24 - u) / .24); size = 330 * (1 - q * q) * out; px, py = 790 - 1800 * max(0, u - .24) * out, 540 + 410 * q
            if 0 < u < 1.1: rect(c, px - size / 2, py - size / 2, size, size, INK, fade, size * .09); ring(c, k / 7, px, py, size * .27, fade)
        c.drawCircle(790, 950, 140 + 10 * max(0, math.sin(math.tau * 2.5 * t)), paint(INK, out * fade)); text(c, "\u25b6", 803, 992, 120, WHITE, MONO, out * fade, "c")
    if D <= t < E + .2:                                                    # whole turns all get home together, 2.5 does not
        a, u = (1 - smooth((t - E) / .2)) * smooth((t - D - .15) / .3), 0 if t > 13 else clamp((t - 11.8) / 1.05) if t >= 11.75 else clamp((t - 9.4) / 1.2)
        home = smooth((t - 10.55) / .15) * (1 - smooth((t - 11.7) / .1)) + smooth((t - 12.85) / .1); rect(c, 535, 270, 10, 300, INK, a)
        for r, n in ((170, 1), (248, 2), (326, 3), (404, 2.5))[:4 if t >= 11.6 else 3]:
            ang = turn(n, u * T) - math.pi / 2; col = HOT if n == 2.5 else INK
            c.drawCircle(540, 690, r, paint(col, a * .35, 8)); chip(c, f"{n}x", 540 - r, 664, col, WHITE, a, 34, "c")
            c.drawCircle(540 + r * math.cos(ang), 690 + r * math.sin(ang), 34 + 8 * home * (n != 2.5), paint(col, a))
        if t > 13: c.drawArc(skia.Rect(136, 286, 944, 1094), 90, -180 * ease((t - 13) / .2), False, paint(HOT, a, 16)); c.drawLine(82, 724, 190, 652, paint(INK, a, 14))
        chip(c, "jumps!" if t > 13 else "2.5 is not home" if t > 12 else "all home at t = T", 1008, 1072, HOT if t > 12 else INK, WHITE, a * clamp(home), 38, "r")
    hx = 590 - 420 * back((t-15.05) / .3); col, mark = OK if t > 15.2 else HOT, check * smooth((t - 14.35) / .2)    # fix the still
    c.save(); c.clipRect(skia.Rect.MakeXYWH(110, 300, 860, 812)); text(c, "Big finish.", hx, 450, 128, WHITE, BOLD, check); c.restore()
    right = min(970, hx + width("Big finish.", 128) + 24); c.drawRect(skia.Rect.MakeLTRB(hx - 24, 330, right, 490), paint(col, mark, 10))
    chip(c, "fixed" if t > 15.2 else "off the edge", right, 510, col, INK, mark, 40, "r")
    keys = ("run(draw",) if C <= t < D else ("def turn", "ang = turn") if D <= t < E else ("hx =",) if E <= t < F else ("def draw", "ring(c, tau")
    rect(c, 72, 1236 - len(keys) * 58 + 26, 936, len(keys) * 58 + 32, 0xFF23262D, 1, 24)     # real lines of this file, with their real numbers
    for row, key in enumerate(keys, 1 - len(keys)):               # the last line sits lowest, in yellow
        n, line = next((n, line.strip()) for n, line in enumerate(open(__file__), 1) if line.strip().startswith(key))
        text(c, f"{n:2}", 100, 1262 + row * 58, 34, GREY, MONO); text(c, re.split(";|  #", line)[0], 166, 1262 + row * 58, 34, WHITE if row else SUN, MONO)
run(draw, T)                                         # 60 frames a second, into ffmpeg
