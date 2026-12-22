# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Put the lamps of the cloister out, so that only the star gives a warm light.

python lampout.py IN.png OUT.png WIDTH HEIGHT TOP

The pillars at the right and the walk at the left stand in the light of lanterns.
Where a pixel is warmer than the stone, its color is laid to the night's blue and
its light is taken down, the more the brighter it was. No pixel moves. TOP is the
height added above the picture of 941 lines (0, or 731 for the upright one).
"""
import subprocess
import sys

import numpy as np

source, target, w, h, top = sys.argv[1], sys.argv[2], *map(int, sys.argv[3:6])
raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', source, '-f', 'rawvideo', '-pix_fmt', 'rgb48le', '-'],
                     capture_output=True, check=True).stdout
a = np.frombuffer(raw, '<u2').reshape(h, w, 3).astype(np.float64) / 65535
light = np.where(a <= .04045, a / 12.92, ((a + .055) / 1.055) ** 2.4)
r, g, b = light[..., 0], light[..., 1], light[..., 2]
y = .2126 * r + .7152 * g + .0722 * b


def ease(v):
    v = np.clip(v, 0, 1)
    return v * v * (3 - 2 * v)


x = np.arange(w)[None, :] * 1672 / w
line = np.arange(h)[:, None] * 1672 / w - top
# The walk at the left and the pillars at the right. The arch in the middle keeps its stone.
place = np.maximum(ease((420 - x) / 200) * np.ones_like(line), ease((x - 1235) / 95) * np.ones_like(line))
warm = ease((r / np.maximum(b, 1e-5) - 1.08) / 1.5) * place
# The lantern itself is white at its heart.
warm = np.maximum(warm, ease(1.6 - np.hypot(x - 93, line - 616) / 26))
# A soft border, so that the lit side of a shaft runs into its dark side.
k = np.exp(-.5 * (np.arange(-14, 15) / 5) ** 2)
k /= k.sum()
soft = lambda v: np.apply_along_axis(np.convolve, 1, np.apply_along_axis(np.convolve, 0, v, k, 'same'), k, 'same')
warm = np.maximum(soft(warm), .95 * warm)
# Under this light the stone is as bright as its unlit neighbor, with its grain.
dim = .0052 * (np.maximum(y, 1e-6) / .0052) ** np.where(y > .0052, .47, 1)
night = np.stack([dim * .86, dim * .99, dim * 1.34], -1)
out = light * (1 - warm[..., None]) + night * warm[..., None]
out = np.where(out <= .0031308, out * 12.92, 1.055 * np.maximum(out, 0) ** (1 / 2.4) - .055)
data = (np.clip(out, 0, 1) * 65535 + .5).astype('<u2').tobytes()
subprocess.run(['ffmpeg', '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'rgb48le', '-s', f'{w}x{h}', '-i', '-',
                '-pix_fmt', 'rgb24', target], input=data, check=True)
print(target, 'changed', round(float((warm > .05).mean()) * 100, 1), '% of the picture')
