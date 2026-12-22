# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Mend the nave: the candles that melted into each other, and the altar.

blender -b --factory-startup --python DEVNOTES/courtyard/mend.py -- \\
    NAVE.webp ALTAR.png NAVE-OUT.png DETAIL-OUT.png

NAVE is the photograph before the repair (site/cathedral/basilica.webp at
commit 70cbbdfb), ALTAR the render from altar.py.
NAVE-OUT is the whole photograph again. DETAIL-OUT is the altar alone, at six
times the photograph's scale, for site/nave.js to lay over it. Then:

cwebp -q 92 -m 6 -sharp_yuv NAVE-OUT.png -o site/cathedral/basilica.webp
cwebp -q 84 -m 6 -sharp_yuv -resize 1024 512 DETAIL-OUT.png -o site/cathedral/altar.webp
sh DEVNOTES/courtyard/prints.sh
"""
import sys

import bpy
import numpy as np

NAVE, ALTAR, NAVE_OUT, DETAIL_OUT = sys.argv[sys.argv.index("--") + 1:]
LEFT, UPPER, WIDE, HIGH, SCALE = 770, 548, 140, 96, 6
AXIS = 839 - LEFT
FLAMES = [(AXIS + s * x, 610 - UPPER - 15.2 - 2 - tall - 2) for x, tall in
          [(13.6, 12.4), (20.4, 11.0), (27.2, 9.6), (34.0, 8.2), (45.6, 12.4)] for s in (-1, 1)]
noise = np.random.default_rng(1610)


def load(path):
    image = bpy.data.images.load(path)
    image.colorspace_settings.name = "Non-Color"
    w, h = image.size
    return np.array(image.pixels[:], np.float64).reshape(h, w, 4)[::-1]


def save(path, a):
    h, w = a.shape[:2]
    image = bpy.data.images.new("out", w, h, alpha=False)
    image.colorspace_settings.name = "Non-Color"
    out = np.ones((h, w, 4))
    out[..., :3] = np.clip(a, 0, 1)
    image.pixels = out[::-1].ravel()
    image.filepath_raw, image.file_format = path, "PNG"
    image.save()


def smooth(x):
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


def mix(a, b, m):
    return a + (b - a) * (m[..., None] if m.ndim == a.ndim - 1 else m)


def lanczos(count, scale):
    """Rows of weights that enlarge COUNT samples SCALE times."""
    x = (np.arange(count * scale) + .5) / scale - .5
    d = x[:, None] - np.arange(count)[None]
    w = np.where(np.abs(d) < 3, np.sinc(d) * np.sinc(d / 3), 0)
    return w / w.sum(1, keepdims=True)


def blur(a, sigma):
    r = int(sigma * 3 + 1)
    k = np.exp(-.5 * (np.arange(-r, r + 1) / sigma) ** 2)
    k /= k.sum()
    for axis in (0, 1):
        a = np.apply_along_axis(lambda line: np.convolve(np.pad(line, r, "edge"), k, "valid"), axis, a)
    return a


nave = load(NAVE)[..., :3]

# The left bench carries the same candle in the mirrored light. Its lower
# half replaces the ghost of a second candle inside the one on the right.
v, u = np.mgrid[650:697, 1458:1490]
twin = 233.7 - (u - 1463.2) * (21.6 / 21.3)
lo = np.floor(twin).astype(int)
part = (twin - lo)[..., None]
clean = nave[v, lo] * (1 - part) + nave[v, lo + 1] * part
sound = slice(4, 14), slice(8, 26)
clean *= nave[v, u][sound].mean((0, 1)) / clean[sound].mean((0, 1))
seam = smooth((v - 654) / 9.) * smooth((695.5 - v) / 2.) * smooth((u - 1462.2) / 1.) * smooth((1485.6 - u) / 1.6)
nave[650:697, 1458:1490] = mix(nave[v, u], clean, seam)

# Behind the altar: take the old candles and the spire off the wall.
wall = nave[UPPER:UPPER + HIGH, LEFT:LEFT + WIDE].copy()
y, x = np.mgrid[0:HIGH, 0:WIDE].astype(float)
over = nave[UPPER - 14:UPPER, LEFT:LEFT + WIDE]
mullion = over[:, 68:71].mean((0, 1))
for a, b, shift in ((64, 68, -5), (71, 75, 5)):
    wall[2:23, a:b] = wall[2:23, a + shift:b + shift]
wall[2:23, 68:71] = mullion * noise.normal(1, .05, (21, 3, 1))
shafts = wall[12:22].mean(0, keepdims=True) * (1.02 - .22 * smooth((y - 22) / 30))[..., None]
sill = wall[24:29, 8:18].mean((0, 1)) * (1.06 - .2 * smooth((y - 22) / 30))[..., None]
under = smooth((x - 54) / 2) * smooth((84.5 - x) / 2)
ground = mix(shafts, sill, under) * noise.normal(1, .028, (HIGH, WIDE, 1))
between = smooth((x - 24) / 1.5) * smooth((114 - x) / 1.5)
wall = mix(wall, ground, between * smooth((y - 21) / 2.5) * smooth((56 - y) / 3))
for a, b in ((18, 26), (111, 120)):
    t = ((x[:, a:b] - a + 1) / (b - a + 1))[..., None]
    bridge = wall[:, a - 1:a] * (1 - t) + wall[:, b:b + 1] * t
    wall[24:48, a:b] = bridge[24:48]

fine = np.tensordot(lanczos(HIGH, SCALE), wall, (1, 0))
fine = np.tensordot(fine, lanczos(WIDE, SCALE), (1, 1)).transpose(0, 2, 1)
Y, X = (np.mgrid[0:HIGH * SCALE, 0:WIDE * SCALE] + .5) / SCALE
glow = np.zeros(X.shape)
for fx, fy in FLAMES:
    d = (X - fx) ** 2 + ((Y - fy) * .86) ** 2
    glow += .25 * np.exp(-d / (2 * 2.6 ** 2)) + .1 * np.exp(-d / (2 * 8.5 ** 2))
ember = np.array([1, .53, .21])
fine = 1 - (1 - fine) * (1 - glow[..., None] * ember * .62)

altar = load(ALTAR)
altar[..., :3] *= altar[..., 3:] * [1.24, 1.17, 1.08]
altar = altar.reshape(HIGH * SCALE, 2, WIDE * SCALE, 2, 4).mean((1, 3))
# The photograph resolves about a third of what the render does.
for c in range(4):
    altar[..., c] = blur(altar[..., c], 1.15)
front = slice(int(8 * SCALE), int(82 * SCALE)), slice(int(32 * SCALE), int(107 * SCALE))
print("altar", altar[56 * SCALE:80 * SCALE, 32 * SCALE:107 * SCALE, :3].mean((0, 1)).round(3),
      "photograph", nave[UPPER + 56:UPPER + 80, LEFT + 32:LEFT + 107].mean((0, 1)).round(3))
fine = fine * (1 - altar[..., 3:]) + altar[..., :3]
fine = 1 - (1 - fine) * (1 - (glow * .22)[..., None] * ember)
save(DETAIL_OUT, fine)

small = fine.reshape(HIGH, SCALE, WIDE, SCALE, 3).mean((1, 3))
edge = smooth(np.minimum.reduce([x, WIDE - 1 - x, y, HIGH - 1 - y]) / 5)
place = nave[UPPER:UPPER + HIGH, LEFT:LEFT + WIDE]
nave[UPPER:UPPER + HIGH, LEFT:LEFT + WIDE] = mix(place, small, edge)


# The brass stands and the small banks: (u, wick, foot, half width). The
# cups, arms and shelves stay as they are in the photograph.
STANDS = [
    (487.6, 453.6, 475.4, 2.0), (499.6, 459.3, 475.6, 1.55), (522.8, 460.2, 476.4, 1.55),
    (535.4, 461.2, 477, 1.55), (542.7, 456.4, 476.7, 2.0), (515.6, 447.4, 466.8, 2.35),
    (1131.6, 456.4, 477.4, 2.0), (1139.7, 461.2, 476.8, 1.55), (1152.2, 460.2, 475.6, 1.55),
    (1175.7, 458.4, 476, 1.6), (1187.1, 454.2, 475.4, 2.0), (1160.2, 447.4, 467.2, 2.35)]
FAR = [(u, wick, foot, wide) for center, offsets in ((694.1, (-13.1, -8, -3.9, 3.8, 8.1, 13.3, 0)), (981.2, (-14.4, -9.6, -4.9, 4.5, 8.5, 13.4, 0)))
       for u, (wick, foot, wide) in zip([center + o for o in offsets], [(540, 550.6, 1.05), (542, 552, .95), (543.8, 551.4, .8), (543.8, 551.4, .8), (542, 552, .95), (540, 550.6, 1.05), (535.4, 549, 1.25)])]
STEPS = [(716.2, 620.4, 635.2, 1.), (712.9, 623.6, 635.2, .9), (719.8, 627.4, 635.2, 1.),
         (959.2, 620.4, 635.2, 1.), (962.6, 623.6, 635.2, .9), (955.5, 627.4, 635.2, 1.)]
SHELVES = [(617.2, 629, 639.2, 2.25), (624.8, 627.4, 639.2, 1.7), (621, 621.6, 639.2, 2.6), (629.1, 633.4, 639.2, 2.3),
           (1057.7, 629, 639.2, 2.3), (1049.8, 627.4, 639.2, 1.7), (1054.1, 621.6, 639.2, 2.6), (1045.8, 632.8, 639.2, 2.25)]


def flame(wide):
    return min(9.4, 1.9 + 3.05 * wide)


def bare(a, b, top, foot, depth=.2, rise=3):
    """Carry the wall from A to B across the place where candles stood."""
    rows = slice(top, foot)
    left, right = nave[rows, a - 2:a].mean(1), nave[rows, b:b + 2].mean(1)
    t = smooth((np.arange(a, b) + .5 - a) / (b - a))[None, :, None]
    # The shafts run straight down, so their relief comes from above.
    relief = nave[top - 9:top - 1, a:b].mean(0)
    relief = relief / np.maximum(.03, blur(relief[None], 3)[0])
    fill = (left[:, None] * (1 - t) + right[:, None] * t) * np.clip(relief, 1 - depth, 1 + depth)[None]
    fill = fill * noise.normal(1, .03, (fill.shape[0], b - a, 1))
    v, x = np.mgrid[rows, a:b]
    inside = smooth((x + .5 - a) / 1.4) * smooth((b - x - .5) / 1.4) * smooth((v - top + 1) / rise) * smooth((foot - v) / 1.5)
    nave[rows, a:b] = mix(nave[rows, a:b], fill, inside)


def light(u, wick, foot, wide, fold=8):
    """One straight candle with one flame, drawn eight times finer."""
    tall = flame(wide)
    fat = .35 + .47 * wide
    u0, u1, v0, v1 = int(u - 16), int(u + 17), int(wick - tall - 14), int(foot + 14)
    y, x = (np.mgrid[0:(v1 - v0) * fold, 0:(u1 - u0) * fold] + .5) / fold
    x, y = x + u0 - u, y + v0
    place = nave[v0:v1, u0:u1]
    down = np.clip((y - wick) / 21, 0, 1)
    rim = wick + .16 * wide * (np.sqrt(np.clip(1 - (x / wide) ** 2, 0, 1)) - 1)
    body = smooth((wide - np.abs(x)) * 2.4 + .5) * smooth((y - rim) * 2 + .5) * smooth((foot - y) * 2 + .5)
    keys = np.array([[1, .9, .66], [.97, .74, .4], [.78, .5, .22], [.52, .32, .15]])
    at = np.array([0, .2, .62, 1])
    wax = np.stack([np.interp(down, at, keys[:, c]) for c in range(3)], -1)
    wax *= (1 - .3 * np.clip(np.abs(x) / wide, 0, 1) ** 2.6)[..., None]
    t = (wick - .35 - y) / tall
    profile = np.where((t > 0) & (t < 1), np.sqrt(np.clip(t, 0, 1)) * np.clip(1 - t, 0, 1) ** 1.25 / .351, 0) * fat
    fire = np.where(profile > 0, smooth((profile - np.abs(x)) * 2.6 + .35), 0)
    core = np.clip(1 - np.abs(x) / np.maximum(profile, .05), 0, 1)[..., None]
    tint = np.array([1, .68, .27]) * (1 - core) + np.array([1, .97, .83]) * core
    layer = wax * body[..., None]
    layer = layer * (1 - fire[..., None]) + tint * fire[..., None]
    cover = 1 - (1 - body) * (1 - fire)
    shape = (v1 - v0, fold, u1 - u0, fold)
    layer = layer.reshape(*shape, 3).mean((1, 3))
    cover = cover.reshape(shape).mean((1, 3))[..., None]
    y, x = np.mgrid[v0:v1, u0:u1] + .5
    d = (x - u) ** 2 + ((y - wick + .45 * tall) * .85) ** 2
    halo = .34 * np.exp(-d / (2 * (.42 * tall) ** 2)) + .1 * np.exp(-d / (2 * (tall * 1.05) ** 2))
    lit = 1 - (1 - place) * (1 - halo[..., None] * np.array([1, .56, .22]))
    nave[v0:v1, u0:u1] = lit * (1 - cover) + layer


for u, wick, foot, wide in STANDS:
    if wide < 2.3:
        bare(int(u - wide - 2), int(u + wide + 3), int(wick - flame(wide) - 2.5), int(foot + 1))
for a, b, top, foot, depth, rise in (
        (503, 528, 402, 466, .42, 3), (1147, 1173, 402, 467, .42, 3), (677, 712, 505, 549, .42, 11), (963, 999, 505, 549, .42, 11),
        (612, 634, 610, 639, .3, 4), (1041, 1065, 610, 639, .12, 4), (708, 725, 611, 635, .3, 4), (950, 968, 611, 635, .3, 4)):
    bare(a, b, top, foot, depth, rise)
for candle in STANDS + FAR + STEPS + SHELVES:
    light(*candle)

# At night only the candles behind the eye show the rose window: dark tracery
# with a few embers in it, so that it does not outshine the answer beside it.
v, u = np.mgrid[0:nave.shape[0], 0:nave.shape[1]]
rose = 1 - smooth((np.hypot(u - 837, (v - 316) * .93) - 96) / 32)
nave *= 1 - rose[..., None] * [.62, .58, .42]
save(NAVE_OUT, nave)
