# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Strike the Khaklin owl into the seal of the charter on the rights page.

python3 DEVNOTES/courtyard/charter.py PHOTOGRAPH OUT.png   (NumPy and ffmpeg)

The die is the one `seal.py` cuts from the original drawing. It lies in the
plane of the wax, which hangs a little turned from the camera, and takes the
lamp on the left and the window on the right that light the rim around it.
The print is half as large again as the photograph, for the detail of the owl.
"""
import subprocess
import sys

import numpy as np

from seal import WIDTH, RADIUS, blur, cast, ease

PHOTO, OUT = sys.argv[1:]
W, H, FINE = 2508, 1412, 4
SCALE = W / 1672
# The flat of the wax: its center, half its width and height, and its lean.
CENTER = np.array([1254., 795.2])
SPREAD = np.array([[2256., -437.], [-437., 2621.]])
TURN = np.radians(4)

raw = subprocess.run(['ffmpeg', '-v', 'error', '-i', PHOTO, '-vf', f'scale={W}:{H}:flags=lanczos',
                      '-f', 'rawvideo', '-pix_fmt', 'rgb48le', '-'], capture_output=True, check=True).stdout
photo = (np.frombuffer(raw, '<u2').reshape(H, W, 3) / 65535).astype(np.float64)

die = cast()
relief = 2.1 * blur(die, 7) + 1.5 * blur(die, 26) + .5 * blur(die, 2)
slope_y, slope_x = np.gradient(relief)
hollow = np.clip(blur(die, 70) - blur(die, 4), 0, 1)

value, axes = np.linalg.eigh(SPREAD)
turn = np.array([[np.cos(TURN), -np.sin(TURN)], [np.sin(TURN), np.cos(TURN)]])
plane = np.linalg.inv(axes @ np.diag(np.sqrt(value)) @ axes.T @ turn)

x0, y0 = ((CENTER - 60) * SCALE).astype(int)
side = int(120 * SCALE)
step = (np.arange(side * FINE) + .5) / FINE
px = (step + x0) / SCALE - CENTER[0]
py = (step + y0) / SCALE - CENTER[1]
X, Y = np.meshgrid(px, py)
u = plane[0, 0] * X + plane[0, 1] * Y
v = plane[1, 0] * X + plane[1, 1] * Y
reach = np.hypot(u, v)
# The die leaves a narrow band of plain wax inside the rim.
col = np.clip((u / .915 * RADIUS + WIDTH / 2).astype(int), 0, WIDTH - 1)
row = np.clip((v / .915 * RADIUS + WIDTH / 2).astype(int), 0, WIDTH - 1)

n = np.stack([-8.5 * slope_x[row, col], -8.5 * slope_y[row, col], np.ones_like(u)], axis=-1)
n /= np.linalg.norm(n, axis=-1, keepdims=True)


def lit(direction, sharpness):
    d = np.array(direction) / np.linalg.norm(direction)
    half = d + np.array([0, 0, 1.])
    half /= np.linalg.norm(half)
    return n @ d - d[2], np.clip(n @ half, 0, 1) ** sharpness - half[2] ** sharpness


lamp, lamp_glint = lit((-.62, -.58, .62), 26)
window, window_glint = lit((.66, -.5, .66), 34)
shade = 1 + 1.5 * lamp + .6 * window - .62 * hollow[row, col] + .3 * die[row, col]
glint = np.clip(lamp_glint, 0, 1)[..., None] * np.array([.62, .37, .27]) \
    + np.clip(window_glint, 0, 1)[..., None] * np.array([.18, .195, .25])
inside = 1 - ease((reach - .9) / .07)


def settle(a):
    return a.reshape(side, FINE, side, FINE, -1).mean((1, 3))


patch = photo[y0:y0 + side, x0:x0 + side]
struck = np.clip(patch * settle(np.clip(shade, .16, 2.6)) + settle(glint), 0, 1)
keep = settle(inside)
photo[y0:y0 + side, x0:x0 + side] = patch * (1 - keep) + struck * keep
subprocess.run(['ffmpeg', '-v', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'rgb48le', '-s', f'{W}x{H}',
                '-i', '-', '-pix_fmt', 'rgb24', '-frames:v', '1', OUT],
               input=(photo * 65535 + .5).astype('<u2').tobytes(), check=True)
