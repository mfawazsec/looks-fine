# motion-kit

I make looping videos with Python because I can't use After Effects.

You write one function that draws the picture for any second `t`. The kit calls it 60 times a second and pipes the frames into ffmpeg. If everything that repeats fits a whole number of times into the video, it loops with no visible cut.

    brew install ffmpeg uv
    uv run template.py out.mp4
    python3 loop-check.py out.mp4

`template.py` is the one to copy, and `this-video.py` is the 58 lines behind the video in my post. The template draws a chart from `data.json`, so change the numbers and render it again. `loop-check.py` compares the jump from the last frame to the first with a normal step.

To see single moments without rendering everything:

    uv run template.py --still 1,2,3 out.png

That's also how I get Claude to do it. It draws, looks at its own stills, and fixes what looks wrong. The prompt is in [DETAILS.md](DETAILS.md).
