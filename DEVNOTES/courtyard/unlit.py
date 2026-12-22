# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The table with the mask before its candle is lit.

blender -b --factory-startup --python DEVNOTES/courtyard/unlit.py -- MASQUE-TALL.png OUT.png

A pixel of the photograph is the sum of two lights: the moon in the window
and the flame. Each has its own ratio of red to blue, so the two can be told
apart. This keeps the moon, leaves a trace of what the flame showed, and
takes the flame itself off the wick. airfield.js lays the result over the
photograph and opens it from the wick outward. Then:

cwebp -q 80 -alpha_q 80 -m 6 -sharp_yuv OUT.png -o site/cathedral/masque-unlit.webp
"""
import sys

import bpy
import numpy as np

SOURCE, OUT = sys.argv[sys.argv.index("--") + 1:]
# Left, top, right and bottom on the photograph, as airfield.js draws it. The
# upright print starts 731 rows higher.
LEFT, TOP, RIGHT, BOTTOM, RISE = 654, -106, 1672, 1094, 731


def smooth(x):
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


image = bpy.data.images.load(SOURCE)
w, h = image.size
a = np.array(image.pixels[:], dtype=np.float64).reshape(h, w, 4)[::-1, :, :3]
a = a[TOP + RISE:BOTTOM + RISE, LEFT:RIGHT]
a = np.where(a <= .04045, a / 12.92, ((a + .055) / 1.055) ** 2.4)
y, x = np.mgrid[TOP:BOTTOM, LEFT:RIGHT].astype(np.float64)

red, blue = a[..., 0], a[..., 2]
moon = np.clip((blue - .1 * red) / .975, 0, None)
fire = np.clip(red - .25 * moon, 0, None)
# The wax is a little clear and holds what light there is.
trace = moon[..., None] * (.25, .5, 1.) * 1.1 + fire[..., None] * (.27, .52, .9) * .062
pure = smooth(moon / (moon + 1.6 * fire + 1e-4) * 2 - .75)[..., None]
night = a * pure + trace * (1 - pure)

# The air where the flame stood, from the dark on both sides of it.
near = smooth((74 - np.abs(x - 1567)) / 22) * smooth((142 - y) / 5) * smooth((y + 70) / 40)
air = np.median(night[:, 1480 - LEFT:1494 - LEFT], axis=1)[:, None]
night = night * (1 - near[..., None]) + air * near[..., None]

# The far candles burn on, and the light ends where the flame's own did.
cover = smooth((x - 800) / 130) * smooth((BOTTOM - y) / 150) * smooth((y - TOP) / 40)
night = np.where(night <= .0031308, night * 12.92, 1.055 * np.clip(night, 0, 1) ** (1 / 2.4) - .055)
night = np.clip(night + np.random.default_rng(16).normal(0, .5 / 255, night.shape), 0, 1)

high, wide = night.shape[:2]
sheet = bpy.data.images.new("unlit", wide, high, alpha=True)
sheet.alpha_mode = "STRAIGHT"
sheet.pixels = np.dstack([night, cover])[::-1].astype(np.float32).ravel()
sheet.filepath_raw = OUT
sheet.file_format = "PNG"
sheet.save()
