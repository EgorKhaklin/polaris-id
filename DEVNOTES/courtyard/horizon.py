# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Cut the near sill of the cloister and the open sky behind its arch.

python horizon.py CLOISTER-TALL.png FLOOR.png OUTDIR

CLOISTER-TALL is the upright photograph of 1672 lines, whose line 731 is the first
line of the wide one. FLOOR goes on below it from line 681 of the wide one. Writes
sill.png (the wide lines 770 to 1672), sill-mask.png (where it stands in front of the
picture) and sky-mask.png (x 780 to 1200, lines 0 to 300: where a star can be seen).
Numbers in this file are pixels of the wide photograph.
"""
import subprocess
import sys

import numpy as np

tall, floor, out = sys.argv[1:4]
W = 1672


def read(path, h):
    raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', path, '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-'],
                         capture_output=True, check=True).stdout
    return np.frombuffer(raw, np.uint8).reshape(h, W, 3).astype(np.float64)


def write(path, a):
    a = (np.clip(a, 0, 255) + .5).astype(np.uint8)
    kind = 'rgb24' if a.ndim == 3 else 'gray'
    subprocess.run(['ffmpeg', '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', kind, '-s',
                    f'{a.shape[1]}x{a.shape[0]}', '-i', '-', path], input=a.tobytes(), check=True)


def ease(v):
    v = np.clip(v, 0, 1)
    return v * v * (3 - 2 * v)


def soften(v, r):
    k = np.exp(-.5 * (np.arange(-3 * r, 3 * r + 1) / r) ** 2)
    k /= k.sum()
    v = np.pad(v, 3 * r, mode='edge')
    v = np.apply_along_axis(np.convolve, 0, v, k, 'valid')
    return np.apply_along_axis(np.convolve, 1, v, k, 'valid')


def inside(points, x, y):
    """Even-odd test of a polygon."""
    hit = np.zeros(np.broadcast(x, y).shape, bool)
    for (a, b), (c, d) in zip(points, points[1:] + points[:1]):
        if b != d:
            hit ^= ((b > y) != (d > y)) & (x < (c - a) * (y - b) / (d - b) + a)
    return hit


cloister, ground = read(tall, 1672)[731:], read(floor, 991)

# The sill and the floor. The two photographs share 260 lines and change over in the wall.
FIRST = 770
rows = np.arange(FIRST, 1672)
part = ease((rows - 800) / 100)[:, None, None]
above = np.concatenate([cloister[FIRST:], np.zeros((1672 - 941, W, 3))])
write(f'{out}/sill.png', above * (1 - part) + ground[rows - 681] * part)

# Its upper edge is the snow on the wall. The piers at its ends and the walk come up out of the dark.
x = np.arange(W)
snow = np.interp(x, [672, 683, 710, 733, 800, 850, 900, 967, 1033, 1100, 1147, 1205],
                 [805, 800, 788, 791, 796, 800, 800, 803, 807, 810, 811, 812])
wall = ease((x - 670) / 10) * ease((1212 - x) / 10)
line = rows[:, None]
near = ease((line - snow[None, :]) / 3)
dark = ease((line - 806) / 58)
write(f'{out}/sill-mask.png', 255 * (near * wall + dark * (1 - wall)))

# The sky: clear of the stone, of the great fir and of the far ones in the mist.
X, Y = np.meshgrid(np.arange(780, 1200) + .5, np.arange(0, 300) + .5)
arch = [(959, 158), (969, 148), (977, 134), (992, 134), (991, 122), (997, 112), (1017, 101), (1037, 105), (1060, 117),
        (1069, 134), (1073, 147), (1083, 134), (1098, 134), (1130, 157), (1158, 187), (1174, 216), (1161, 220),
        (1160, 231), (1168, 243), (1144, 252), (1162, 268), (1158, 291), (1138, 299), (960, 299), (972, 290),
        (960, 256), (964, 243), (955, 235), (965, 221), (957, 215), (960, 203), (947, 200), (952, 186), (941, 168),
        (943, 154)]
sky = inside(arch, X, Y).astype(np.float64)
for tip, foot, half in [((997, 190), 262, 24), ((1050, 200), 262, 20), ((1088.5, 232), 266, 8), ((1112, 221), 268, 13)]:
    down = Y - tip[1]
    sky *= 1 - .92 * ((down > 0) & (np.abs(X - tip[0]) < half * np.clip(down / (foot - tip[1]), 0, 1.5) + .6))
# Low over the trees the mist takes the stars.
sky *= 1 - ease((Y - 214) / 62)
# The openings of the tracery: blue, and darker than the snow on the stone.
picture = cloister[0:300, 780:1200]
red, green, blue = (soften(picture[..., i], 1) for i in range(3))
tracery = (Y < 100) & (Y > 1) & (blue > 1.75 * red + 5) & (red + green + blue < 150)
tracery &= ~inside([(780, 100), (1200, 100), (1200, 158), (780, 158)], X, Y)
bays = np.zeros_like(tracery)
for u, v, r in [(959, 42, 55), (848, 71, 33), (1068, 57, 35)]:
    bays |= np.hypot(X - u, Y - v) < r
sky = np.maximum(soften(sky, 1), ease(soften((tracery & bays).astype(np.float64), 1) * 1.6 - .5))
write(f'{out}/sky-mask.png', 255 * sky)

# How much of the Little Dipper is in the open sky at the start of its turn about the pole star.
pole = np.array([1014.6, 141.4])
bear = np.array([[1028.1, 162.7], [1049.1, 183.6], [1080.1, 190.7], [1081.4, 208.5], [1116.6, 204.4], [1110.4, 185]])
for turn in (0, 35, 40, 60):
    a = np.radians(turn)
    p = pole + (bear - pole) @ np.array([[np.cos(a), np.sin(a)], [-np.sin(a), np.cos(a)]])
    print(turn, 'degrees:', ' '.join(f'{sky[int(v), int(u) - 780]:.2f}' for u, v in p))
