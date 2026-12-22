# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""A lit window with the flame behind it leaning left, and leaning right.

python candle.py LIT.png LEFT.png RIGHT.png [near]

LIT is `lancets-lit` decoded (2170 by 724, a window every 434 lines across), or,
with `near`, the single window a phone shows (1024 by 1536), which stone.py then
sets into its wall. The page fades between LIT and the two prints made here, so the light of a candle
moves over the panes without a script drawing anything. No line of the picture
moves: a pixel only takes the light its place gets from the flame. The flame is a
point behind the glass, its light falls with the square of the distance, and the
flame itself shows, soft, through the panes and not through the lead.
"""
import subprocess
import sys

import numpy as np

NEAR = 'near' in sys.argv[4:]
W, H, PITCH = (1024, 1536, 1024) if NEAR else (2170, 724, 434)
S = 2.0 if NEAR else 1.0            # how much larger everything stands
BASE = 1174 if NEAR else 497        # the line the wick stands on, just over the sill
HALF, TOP = (190, 214) if NEAR else (66, 96)    # half the glass's width, and where it begins
DEEP = 58.0 * S     # how far behind the glass the flame burns, in lines
LEAN = 17.0 * S     # how far its light moves to a side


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
    subprocess.run(['ffmpeg', '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-s', f'{W}x{H}', '-i', '-',
                    '-frames:v', '1', path], input=raw, check=True)


def soft(m, s):
    n = int(3 * s)
    k = np.exp(-.5 * (np.arange(-n, n + 1) / s) ** 2)
    k /= k.sum()
    for axis in (0, 1):
        m = np.apply_along_axis(lambda v: np.convolve(np.pad(v, n, mode='edge'), k, 'valid'), axis, m)
    return m


def ease(v):
    v = np.clip(v, 0, 1)
    return v * v * (3 - 2 * v)


def settle(light):
    """Light over the brightest the screen has turns to cream, not to lemon."""
    top = light.max(axis=2, keepdims=True)
    over = np.clip(top - .82, 0, None)
    light = light / np.maximum(1, top / (.82 + over / (1 + over / .18)))
    glare = over / (over + (1.5 if NEAR else .62))
    return light * (1 - glare) + glare * np.array([1.0, .80, .36]) * light.max(axis=2, keepdims=True)


lit = read(sys.argv[1])
y = lit @ np.array([.2126, .7152, .0722])
warm = ease((lit[..., 0] - 1.5 * lit[..., 2]) / (y + .012) - .35)     # where the lamp's light falls at all
near = soft(y, 9 * S)
pane = ease((y / (near + 1e-4) - .42) / .5)                           # glass, not lead
yy, xx = np.mgrid[0:H, 0:W].astype(np.float64)
x = (xx % PITCH) - PITCH / 2
glass = ease((HALF - np.abs(x)) / 8) * ease((yy - TOP) / (60 * S)) * ease((BASE + (12 if NEAR else 29) - yy) / 6)

for side, path in ((-1, sys.argv[2]), (1, sys.argv[3])):
    # Its light: near the flame half as much again, far above it hardly any.
    fx, fy = side * LEAN, BASE - 34 * S
    near_flame = DEEP ** 2 / ((x - fx) ** 2 + ((yy - fy) * .82) ** 2 + DEEP ** 2)
    far_flame = DEEP ** 2 / (x ** 2 + ((yy - fy) * .82) ** 2 + DEEP ** 2)
    gain = 1 + warm * (.16 + 1.12 * near_flame ** 1.15 + 1.5 * (near_flame - far_flame)) * (.42 if NEAR else 1)
    out = lit * gain[..., None] * (1 + (warm * near_flame * .1)[..., None] * np.array([0, .62, .3]))
    # The flame: a drop that bends with the draft, softened by the old glass.
    up = np.clip((BASE - yy) / (84 * S), 0, 1.25)
    body = np.sin(np.pi * np.clip(up, 0, 1) ** .62) * 9.4 * S + .01
    axis = side * (1.5 + 17 * up ** 1.7) * S
    drop = np.exp(-.5 * ((x - axis) / body) ** 2) * ease(up * 9) * ease((1.02 - up) * 3.2)
    drop = soft(drop, 3.4 * S) + (.12 if NEAR else .42) * soft(drop, 15 * S)
    out += (drop * glass * (.1 + .9 * pane))[..., None] * np.array([1.0, .57, .17]) * (1.15 if NEAR else .6)
    write(path, settle(out))
    print(path, 'mean light', round(float((out @ np.array([.2126, .7152, .0722])).mean() / y.mean()), 3))
