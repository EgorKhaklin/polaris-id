# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Carry a lamp past the statue in the snow.

blender -b --factory-startup --python DEVNOTES/courtyard/lamp.py -- PHOTOGRAPH.png OUT-DIR

PHOTOGRAPH.png is site/cathedral/athena.webp, decoded with dwebp. The script
gives the stone a rough shape, takes the warm light off it, and lights it again
from every place on one way: from the brow past the shoulder and the arm to the
owl, and on to the hand. The print keeps for each spot the light it has when the
lamp is nearest. The page shows a soft round part of it, and that part goes down
the same way as the visitor scrolls. For each picture in OUT-DIR:

cwebp -q 82 -m 6 -sharp_yuv OUT-DIR/NAME.png -o site/cathedral/NAME.webp

and prints.sh makes the AVIF copies.
"""
import os
import sys

import bpy
import numpy as np

SOURCE, OUT = sys.argv[sys.argv.index("--") + 1:]

# Outlines on the photograph, 1672 by 2403, and the part the lamp reaches:
# left, top, right, bottom. concert.css repeats that frame.
FRAME = (590, 716, 1672, 1960)
HEAD = [(1170, 798), (1212, 796), (1228, 784), (1252, 765), (1284, 748), (1312, 738), (1347, 731), (1382, 733), (1417, 741),
        (1452, 759), (1477, 777), (1497, 799), (1510, 807), (1532, 803), (1557, 811), (1575, 830), (1586, 860), (1585, 885),
        (1577, 897), (1580, 925), (1573, 965), (1557, 988), (1532, 998), (1512, 1002), (1524, 1025), (1536, 1055), (1547, 1085),
        (1560, 1105), (1570, 1130), (1592, 1152), (1500, 1175), (1400, 1200), (1355, 1172), (1360, 1145), (1354, 1125), (1348, 1102),
        (1332, 1110), (1307, 1114), (1284, 1112), (1270, 1100), (1264, 1085), (1252, 1075), (1250, 1068), (1240, 1060), (1240, 1054),
        (1227, 1056), (1212, 1052), (1204, 1042), (1206, 1025), (1200, 990), (1187, 960), (1177, 935), (1162, 915), (1155, 895),
        (1155, 875), (1168, 858), (1170, 830)]
ROBE = [(1359, 1164), (1420, 1190), (1500, 1165), (1592, 1152), (1617, 1165), (1642, 1185), (1664, 1210), (1690, 1240), (1690, 2420),
        (890, 2420), (900, 2290), (904, 2150), (912, 2000), (922, 1900), (917, 1845), (892, 1805), (884, 1730), (877, 1670),
        (857, 1655), (837, 1640), (834, 1560), (822, 1492), (1000, 1500), (1046, 1480), (1002, 1366), (1012, 1356), (1042, 1342),
        (1062, 1325), (1092, 1312), (1122, 1295), (1147, 1272), (1177, 1245), (1202, 1225), (1237, 1205), (1272, 1192), (1292, 1180),
        (1322, 1170)]
ARM = [(700, 1412), (730, 1402), (800, 1390), (870, 1372), (912, 1372), (972, 1366), (1004, 1366), (1048, 1484), (1010, 1502),
       (960, 1504), (900, 1499), (824, 1492), (772, 1480), (747, 1475), (737, 1486), (722, 1492), (712, 1516), (697, 1540), (677, 1575),
       (662, 1583), (655, 1580), (666, 1590), (670, 1602), (667, 1620), (652, 1631), (632, 1622), (620, 1600), (610, 1565), (610, 1535),
       (620, 1500), (642, 1465), (672, 1432)]
BIRD = [(687, 1408), (694, 1370), (702, 1330), (722, 1275), (737, 1240), (777, 1202), (787, 1170), (807, 1142), (834, 1132),
        (862, 1136), (887, 1148), (902, 1170), (898, 1205), (884, 1223), (890, 1250), (888, 1290), (872, 1320), (847, 1348),
        (842, 1360), (862, 1362), (872, 1372), (870, 1380), (800, 1392), (740, 1400), (700, 1410)]

# The way of the lamp: across, down, towards the visitor, its reach, its power,
# and how much of it the arm and the bird leave for the robe and the owl.
WAY = np.array([(1080, 985, 200, 225, 1.75, 1, .4), (1078, 1120, 205, 220, 1.7, 1, .6), (1040, 1235, 220, 210, 1.7, .85, 1),
                (985, 1310, 240, 200, 1.9, .62, 1), (925, 1300, 250, 192, 2.1, .62, 1), (800, 1450, 270, 200, 2.4, .5, 1),
                (680, 1590, 260, 205, 3.6, .3, .8)])
FLAME = np.array([1, .59, .22])


def linear(a):
    return np.where(a <= .04045, a / 12.92, ((a + .055) / 1.055) ** 2.4)


def screen(a):
    a = np.clip(a, 0, None)
    return np.where(a <= .0031308, a * 12.92, 1.055 * a ** (1 / 2.4) - .055)


def soft(a, s):
    """A Gaussian of s pixels, with the edges carried outward."""
    pad = int(3 * s) + 2
    b = np.pad(a, pad, mode="edge")
    f = np.exp(-2 * (np.pi * s) ** 2 * (np.fft.fftfreq(b.shape[0])[:, None] ** 2 + np.fft.rfftfreq(b.shape[1])[None] ** 2))
    return np.fft.irfft2(np.fft.rfft2(b) * f, s=b.shape)[pad:-pad, pad:-pad]


def filled(points, shape):
    """The inside of an outline, four samples to a row and exact along it."""
    cover = np.zeros(shape)
    x = np.array(points, float)
    y1, x1, y2, x2 = x[:, 1], x[:, 0], np.roll(x[:, 1], -1), np.roll(x[:, 0], -1)
    across = np.arange(shape[1])
    for row in range(max(0, int(y1.min())), min(shape[0], int(y1.max()) + 1)):
        for part in (.125, .375, .625, .875):
            y = row + part
            hit = (y1 <= y) != (y2 <= y)
            ends = np.sort(x1[hit] + (y - y1[hit]) * (x2 - x1)[hit] / (y2 - y1)[hit])
            for a, b in zip(ends[::2], ends[1::2]):
                cover[row] += np.clip(across + 1 - a, 0, 1) * np.clip(b - across, 0, 1) / 4
    return cover


def fitted(mask, guide, s=5, e=2e-4):
    """Pull a drawn outline onto the edge in the photograph."""
    a, b = soft(guide, s), soft(mask, s)
    k = (soft(guide * mask, s) - a * b) / (soft(guide * guide, s) - a * a + e)
    return np.clip((soft(k, s) * guide + soft(b - k * a, s) - .12) / .76, 0, 1)


def swollen(mask, full):
    """The height of a cushion with this outline, in pixels."""
    m = mask[::4, ::4] > .5
    h = np.zeros(m.shape)
    for _ in range(5200):
        p = np.pad(h, 1, mode="edge")
        h = np.where(m, (p[:-2, 1:-1] + p[2:, 1:-1] + p[1:-1, :-2] + p[1:-1, 2:]) / 4 + 1, 0)
    h = np.sqrt(h * 2) * 4 * full
    ys, xs = np.arange(mask.shape[0]) / 4, np.arange(mask.shape[1]) / 4
    y0, x0 = np.minimum(ys.astype(int), m.shape[0] - 2), np.minimum(xs.astype(int), m.shape[1] - 2)
    fy, fx = np.clip(ys - y0, 0, 1)[:, None], np.clip(xs - x0, 0, 1)[None]
    top = h[y0][:, x0] * (1 - fx) + h[y0][:, x0 + 1] * fx
    low = h[y0 + 1][:, x0] * (1 - fx) + h[y0 + 1][:, x0 + 1] * fx
    return soft(top * (1 - fy) + low * fy, 3)


def save(a, name):
    high, wide = a.shape[:2]
    image = bpy.data.images.new(name, wide, high)
    image.pixels = np.dstack([np.clip(a, 0, 1), np.ones((high, wide))])[::-1].astype(np.float32).ravel()
    image.filepath_raw = os.path.join(OUT, name + ".png")
    image.file_format = "PNG"
    image.save()


source = bpy.data.images.load(SOURCE)
W, H = source.size
photo = np.array(source.pixels[:], dtype=np.float64).reshape(H, W, 4)[::-1, :, :3]
Y, X = np.mgrid[:H, :W].astype(float)

lum = photo @ (.2126, .7152, .0722)
guide = lum ** .6 + .9 * (photo[..., 0] - photo[..., 2])
parts = {}
for name, points in (("head", HEAD), ("robe", ROBE), ("arm", ARM), ("bird", BIRD)):
    parts[name] = filled(points, (H, W))
stone = fitted(np.clip(sum(parts.values()), 0, 1), guide)

# Rough shape: four cushions, and the light and dark of the surface as relief.
fine = np.log(lum + .02)
relief = 3.8 * (soft(fine, 1.1) - soft(fine, 9)) + 9 * (soft(fine, 4) - soft(fine, 26))
depth, nx, ny = np.zeros((H, W)), np.zeros((H, W)), np.zeros((H, W))
for name, full, ahead in (("robe", .55, -130), ("head", .8, 10), ("arm", 1, 190), ("bird", 1, 190)):
    lift = swollen(parts[name], full) + ahead
    gy, gx = np.gradient(lift)
    inside = parts[name] > .5
    depth[inside], ny[inside], nx[inside] = lift[inside], gy[inside], gx[inside]
steep = 1 / np.maximum(1, np.hypot(nx, ny) / 2.4)
gy, gx = np.gradient(relief)
nx, ny = nx * steep + gx, ny * steep + gy
size = np.sqrt(1 + nx * nx + ny * ny)
nx, ny, nz = -nx / size, -ny / size, 1 / size

# The stone without its light: the photograph's own shading, with the glow
# that already came from below brought down to the level of the rest.
light = linear(photo)
gray = light @ (.2126, .7152, .0722)
warmth = np.clip((light[..., 0] - light[..., 2]) / (light[..., 0] + light[..., 2] + .004), 0, 1)
excess = np.clip((soft(warmth, 5) - .5) / .4, 0, 1) * stone
stain = np.clip(light / np.maximum(gray, 1e-4)[..., None], .3, 1.9) ** .35
gray = gray * (1 - .72 * excess)
snow = np.clip((light[..., 2] - light[..., 0] * .92) / (light[..., 2] + .01) * 4, 0, 1) * stone

# Night: the court's light from above and behind, and little else.
above = np.clip(-.86 * ny + .22 * nx + .22 * nz, 0, 1)
cold = gray[..., None] * np.array([.60, .80, 1.12]) * (.16 + .58 * above + .5 * snow)[..., None]
night = light * (1 - stone[..., None]) + cold * stone[..., None]

glow = np.zeros((H, W))
robe, bird = soft(parts["robe"], 1.5), soft(parts["bird"], 1.5)
for step in np.linspace(0, len(WAY) - 1, 31):
    a = min(int(step), len(WAY) - 2)
    lx, ly, lz, reach, power, on_robe, on_bird = WAY[a] + (step - a) * (WAY[a + 1] - WAY[a])
    dx, dy, dz = lx - X, ly - Y, lz + 190 - depth
    far = np.sqrt(dx * dx + dy * dy + dz * dz)
    facing = (nx * dx + ny * dy + nz * dz) / far
    wrapped = np.clip((facing + .16) / 1.16, 0, 1) ** 1.25
    here = 9.5 * power * wrapped / (1 + (far / reach) ** 2) ** 1.6 * stone
    glow = np.maximum(glow, here * (1 - (1 - on_robe) * robe) * (1 - (1 - on_bird) * bird))

whole = night + glow[..., None] * FLAME * gray[..., None] * stain
whole = np.where(whole > .5, 1 - .5 * np.exp(-(whole - .5) / .5), whole)
# Towards the lower edge of the frame the print is the night's.
ends = np.clip((FRAME[3] - Y) / 230, 0, 1)
ends = (ends * ends * (3 - 2 * ends))[..., None]
whole = screen(night) * (1 - ends) + screen(whole) * ends
save(whole[FRAME[1]:FRAME[3], FRAME[0]:FRAME[2]], "lamp")
save(screen(night), "athena-dusk")
