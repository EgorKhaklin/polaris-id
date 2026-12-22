# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The stone wall the dial is fixed to, with the shadow the dial throws on it.

blender -b --factory-startup --python DEVNOTES/courtyard/wall.py -- LIMESTONE.webp OUT.png

One lamp hangs to the left of the picture, above the dial and in front of it,
where the light on the brass comes from. The dial is a drum that stands out
from the wall, and the shadow is the part of the lamp that the drum hides.
Lengths are in radii of the dial's rim. Then the picture is encoded as
site/cathedral/wall.webp and wall.avif.
"""
import os
import sys

import bpy
import numpy as np

STONE, OUT = map(os.path.abspath, sys.argv[sys.argv.index("--") + 1:])
SIZE = 1200
# The page lays the picture out 1.8 times as wide as the dial's canvas, and
# the rim fills .885 of that canvas.
HALF = 1.8 / .885
LAMP = np.array([-2.3, 1.9, 2.1])
WICK = .2
DRUM = .24
JOIN = np.array([7, 8, 11]) / 255


def linear(a):
    return np.where(a <= .04045, a / 12.92, ((a + .055) / 1.055) ** 2.4)


def display(a):
    a = np.clip(a, 0, 1)
    return np.where(a <= .0031308, a * 12.92, 1.055 * a ** (1 / 2.4) - .055)


def soft(a, radius):
    """Three box passes, near enough to a Gaussian. The stone repeats."""
    for axis in (0, 1):
        for _ in range(3):
            pad = [(0, 0)] * a.ndim
            pad[axis] = (radius + 1, radius)
            s = np.cumsum(np.pad(a, pad, mode="wrap"), axis=axis)
            n = a.shape[axis]
            hi = np.take(s, np.arange(2 * radius + 1, 2 * radius + 1 + n), axis=axis)
            lo = np.take(s, np.arange(0, n), axis=axis)
            a = (hi - lo) / (2 * radius + 1)
    return a


image = bpy.data.images.load(STONE)
w, h = image.size
stone = linear(np.array(image.pixels[:], dtype=np.float64).reshape(h, w, 4)[::-1, :, :3])
pick = np.linspace(0, h - 1, SIZE)
low = np.floor(pick).astype(int)
high, part = np.minimum(low + 1, h - 1), pick - low
stone = stone[low] * (1 - part)[:, None, None] + stone[high] * part[:, None, None]
stone = stone[:, low] * (1 - part)[None, :, None] + stone[:, high] * part[None, :, None]

# Weather stains are evened out. The joints and the tooling stay.
tone = stone.mean(axis=2)
tone = tone / soft(tone, 70) ** .86
tone = tone / tone.mean()
fine = soft(tone, 1)
down, across = np.gradient(fine)

x = (np.arange(SIZE) + .5) / SIZE * 2 * HALF - HALF
X, Y = np.meshgrid(x, -x)
R = np.hypot(X, Y)

ray = np.stack([LAMP[0] - X, LAMP[1] - Y, np.full_like(X, LAMP[2])])
far = np.sqrt((ray ** 2).sum(axis=0))
fall = LAMP[2] / far ** 3
relief = 1 - 2.6 * (across * ray[0] - down * ray[1]) / far

rng = np.random.default_rng(18)
seen = np.zeros_like(X)
points = 160
for _ in range(points):
    v = rng.normal(size=3)
    lx, ly, lz = LAMP + WICK * v / np.linalg.norm(v)
    # The ray leaves the wall at P and has cleared the drum at height DRUM.
    dx, dy = (lx - X) * DRUM / lz, (ly - Y) * DRUM / lz
    t = np.clip(-(X * dx + Y * dy) / (dx * dx + dy * dy), 0, 1)
    seen += np.hypot(X + t * dx, Y + t * dy) > 1
seen /= points
# What reaches the wall from the room is held back close to the drum.
room = 1 - .82 * np.exp(-np.maximum(R - 1, 0) / .17)

flame, night = np.array([1., .67, .38]), np.array([.55, .72, 1.])
light = 2.9 * (fall * seen * np.clip(relief, .2, 1.9))[..., None] * flame + .02 * room[..., None] * night
wall = np.array([.31, .285, .25]) * tone[..., None] ** 1.15 * light

# The pool of light ends inside the picture, so no edge shows.
edge = np.clip((HALF * .985 - R) / (HALF * .62), 0, 1)
edge = (edge * edge * (3 - 2 * edge))[..., None]
base = linear(JOIN)
out = display(base + (wall * edge))
out += (rng.random(out.shape) - .5) / 255

result = bpy.data.images.new("wall", SIZE, SIZE)
result.colorspace_settings.name = "sRGB"
pixels = np.ones((SIZE, SIZE, 4), dtype=np.float32)
pixels[..., :3] = np.clip(out, 0, 1)[::-1]
result.pixels.foreach_set(pixels.ravel())
result.filepath_raw = OUT
result.file_format = "PNG"
result.save()
