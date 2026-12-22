# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Let the light of the candle gallery fall off towards its floor.

blender -b --factory-startup --python DEVNOTES/courtyard/embers.py -- IN-DIR OUT-DIR

The gallery goes out under the ceiling of the walk. A picture that only turns
transparent leaves its white flames as gray spots on the stone. Here they lose
light as a fire does, blue first and red last, and are out before the picture
ends. The room is printed dark and only its flames stay bright: a dark cloth
over a bright picture would turn the white of a flame into gray as well. The
picture stands out of focus behind the reader, so it is printed that way and at
half the size. IN-DIR holds gallery-west.png and gallery-east.png as they were
rendered. Then, for each picture in OUT-DIR:

cwebp -q 88 -m 6 -sharp_yuv OUT-DIR/NAME.png -o site/cathedral/NAME.webp
"""
import os
import sys

import bpy
import numpy as np

SOURCE, OUT = sys.argv[sys.argv.index("--") + 1:]
# The share of the height where the light starts to go and where it is out.
START, END = .36, .70
# Out of focus by so many pixels, for a picture 2560 pixels wide.
SOFT = 4.2


def blur(light, sigma):
    reach = int(np.ceil(3 * sigma))
    lens = np.exp(-.5 * (np.arange(-reach, reach + 1) / sigma) ** 2)
    lens /= lens.sum()
    for axis in (0, 1):
        pad = [(reach, reach) if i == axis else (0, 0) for i in range(3)]
        light = np.apply_along_axis(np.convolve, axis, np.pad(light, pad, "edge"), lens, "valid")
    return light


for name in ("gallery-west", "gallery-east"):
    image = bpy.data.images.load(os.path.join(SOURCE, name + ".png"))
    w, h = image.size
    a = np.array(image.pixels[:], dtype=np.float64).reshape(h, w, 4)
    rgb = a[::-1, :, :3]
    light = np.where(rgb <= .04045, rgb / 12.92, ((rgb + .055) / 1.055) ** 2.4)
    t = np.clip((np.arange(h) / h - START) / (END - START), 0, 1)
    left = (1 - t * t * (3 - 2 * t))[:, None]
    light *= left[:, None, :] ** np.array([1.15, 1.75, 2.7])
    light = blur(light, SOFT * w / 2560)
    light = light.reshape(h // 2, 2, w // 2, 2, 3).mean((1, 3))
    flame = np.clip((light @ np.array([.2126, .7152, .0722]) - .07) / .6, 0, 1)
    flame = (flame * flame * (3 - 2 * flame))[..., None]
    light *= .27 + flame * (np.array([.80, .37, .10]) - .27)
    rgb = np.where(light <= .0031308, light * 12.92, 1.055 * np.maximum(light, 1e-9) ** (1 / 2.4) - .055)
    # Half a level of noise keeps the long gradient from banding.
    rgb = np.clip(rgb + np.random.default_rng(16).normal(0, .5 / 255, rgb.shape), 0, 1)
    image.scale(w // 2, h // 2)
    out = np.ones((h // 2, w // 2, 4))
    out[::-1, :, :3] = rgb
    image.pixels = out.ravel()
    image.filepath_raw = os.path.join(OUT, name + ".png")
    image.file_format = "PNG"
    image.save()
