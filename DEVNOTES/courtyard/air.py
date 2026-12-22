# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Throw the rooms of the cathedral out of focus.

blender -b --factory-startup --python DEVNOTES/courtyard/air.py -- PHOTOGRAPHS OUT-DIR

PHOTOGRAPHS is the folder that holds the rooms as .webp.

Each copy keeps the framing of its photograph. The sphere stands in front of
one, and a scene shows its own until the photograph has loaded.

The blur is a round aperture in linear light: a flame opens into a disc and
keeps its brightness. Then, for each picture in OUT-DIR:

cwebp -q 72 -m 6 -sharp_yuv OUT-DIR/NAME-air.png -o site/cathedral/NAME-air.webp
"""
import os
import sys

import bpy
import numpy as np

ROOMS, OUT = map(os.path.abspath, sys.argv[sys.argv.index("--") + 1:])
WIDE = 640


def load(name):
    image = bpy.data.images.load(os.path.join(ROOMS, name + ".webp"))
    w, h = image.size
    a = np.array(image.pixels[:], dtype=np.float64).reshape(h, w, 4)[::-1, :, :3]
    return np.where(a <= .04045, a / 12.92, ((a + .055) / 1.055) ** 2.4)


def shrink(a):
    """Area average down to the working size."""
    h, w = a.shape[:2]
    rows, cols = np.linspace(0, h, round(h * WIDE / w) + 1).astype(int), np.linspace(0, w, WIDE + 1).astype(int)
    a = np.add.reduceat(a, rows[:-1], axis=0) / np.diff(rows)[:, None, None]
    return np.add.reduceat(a, cols[:-1], axis=1) / np.diff(cols)[None, :, None]


def aperture(a, radius, lift):
    """A round, slightly soft disc. Highlights are lifted before the blur."""
    peak = a.max(axis=2, keepdims=True)
    a = a * (1 + lift * peak ** 2)
    pad = int(radius) + 3
    a = np.pad(a, ((pad, pad), (pad, pad), (0, 0)), mode="edge")
    h, w = a.shape[:2]
    y, x = np.ogrid[:h, :w]
    d = np.hypot(np.minimum(y, h - y), np.minimum(x, w - x))
    disc = np.clip(radius + 1.5 - d, 0, 3) / 3 * (.86 + .14 * np.clip(d / radius, 0, 1))
    f = np.fft.rfft2(disc / disc.sum())
    b = np.stack([np.fft.irfft2(np.fft.rfft2(a[..., i]) * f, s=(h, w)) for i in range(3)], axis=2)
    return np.clip(b[pad:-pad, pad:-pad], 0, None)


def save(a, name):
    a = np.clip(a, 0, 1)
    a = np.where(a <= .0031308, a * 12.92, 1.055 * a ** (1 / 2.4) - .055)
    # Half a level of noise keeps the long gradients from banding.
    a = np.clip(a + np.random.default_rng(16).normal(0, .5 / 255, a.shape), 0, 1)
    high = len(a)
    image = bpy.data.images.new(name, WIDE, high)
    image.pixels = np.dstack([a[::-1], np.ones((high, WIDE))]).astype(np.float32).ravel()
    image.filepath_raw = os.path.join(OUT, name + ".png")
    image.file_format = "PNG"
    image.save()


for name, radius, lift, light in (("athena-dusk", 13, 3, .95), ("masque-tall", 14, 5, .9),
                                  ("cloister", 17, 5, .95)):
    save(aperture(shrink(load(name)), radius, lift) * light, name.removesuffix("-tall").removesuffix("-dusk") + "-air")
