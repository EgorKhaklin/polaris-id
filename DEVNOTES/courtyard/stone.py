# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""One wall for the phone: the window's prints and the bare stone under them.

python stone.py WALL.png OUT-DIR PRINT.png ...

WALL.png is the wall without its window. Each PRINT is the wall with the window
(1024 by 1536): dark, lit, and the two of candle.py. At its edges every print is
turned into the bare wall, so that it meets the next window's mirror image and
the stone below without a seam. `lancet-wall` is that stone as a tile of two
windows' width and twice the height, each half the mirror image of the other.
The page shows .82 of a print's width for each window.
"""
import pathlib
import subprocess
import sys

import numpy as np

W, H = 1024, 1536
CUT = 92            # what the page leaves away at each side


def read(path):
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', path, '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-'],
                         capture_output=True, check=True).stdout
    a = np.frombuffer(raw, np.uint8).reshape(H, W, 3) / 255
    return np.where(a <= .04045, a / 12.92, ((a + .055) / 1.055) ** 2.4)


def write(path, light):
    light = np.clip(light, 0, 1)
    a = np.where(light <= .0031308, light * 12.92, 1.055 * light ** (1 / 2.4) - .055)
    noise = np.random.default_rng(5).random(a.shape) - .5
    raw = np.clip(a * 255 + .5 + noise * .7, 0, 255).astype(np.uint8).tobytes()
    subprocess.run(['ffmpeg', '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{a.shape[1]}x{a.shape[0]}', '-i', '-',
                    '-frames:v', '1', str(path)], input=raw, check=True)
    print(path, a.shape)


def ease(x):
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


out = pathlib.Path(sys.argv[2])
wall = read(sys.argv[1])
# The last lines of the picture are its frame.
wall[-10:] = wall[-20:-10][::-1]
wall[:6] = wall[6:12][::-1]
x, y = np.arange(W)[None, :, None], np.arange(H)[:, None, None]
# It is as light at the bottom as it is at the top.
level = wall.mean((1, 2))
k = np.exp(-.5 * (np.arange(-240, 241) / 80) ** 2)
level = np.convolve(np.pad(level, 240, mode='symmetric'), k / k.sum(), 'valid')
wall = wall * np.clip(np.median(level) / level, .6, 2)[:, None, None]
window = ease((x - CUT) / 46) * ease((W - CUT - x) / 46) * ease((H - 30 - y) / 230)
# At the top the wall comes out of the page's own dark (#07080b).
page = ((np.array([7, 8, 11]) / 255 + .055) / 1.055) ** 2.4
melt = ease(y / 120)
for name in sys.argv[3:]:
    print_ = read(name)
    write(out / (pathlib.Path(name).stem + '-set.png'), page + (wall + (print_ - wall) * window - page) * melt)
half = wall[:, CUT:W - CUT]
row = np.concatenate([half, half[:, ::-1]], 1)
write(out / 'tile.png', np.concatenate([row, row[::-1]], 0))
