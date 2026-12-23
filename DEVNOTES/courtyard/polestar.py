# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""A bright star as a camera takes it: the light of one point through a round lens with four thin vanes,
worked out for fifteen colors, a little air over it, and thin cloud that catches some of it.
polestar.py OUT.png SIZE"""
import sys
import numpy as np
from PIL import Image
out, size = sys.argv[1], int(sys.argv[2])
N = 2048
y, x = np.mgrid[-N // 2:N // 2, -N // 2:N // 2].astype(np.float64)
R = 205.
r = np.hypot(x, y)
soft = lambda d, w=1.2: 1 / (1 + np.exp(np.clip(-d / w, -60, 60)))
pupil = soft(R - r) * soft(r - R * .26)
a = np.deg2rad(0)
u, v = x * np.cos(a) + y * np.sin(a), -x * np.sin(a) + y * np.cos(a)
vane = 2.6
pupil *= 1 - soft(vane - np.abs(u)) * 1.0
pupil *= 1 - soft(vane - np.abs(v)) * 1.0
far = np.abs(np.fft.fftshift(np.fft.fft2(np.fft.ifftshift(pupil)))) ** 2
far /= far.max()
# color of the light: a warm white star, about 6000 K, a little warmer for the page
def cie(w):
    g = lambda m, s1, s2: np.exp(-.5 * ((w - m) / np.where(w < m, s1, s2)) ** 2)
    X = 1.056 * g(599.8, 37.9, 31.0) + .362 * g(442., 16., 26.7) - .065 * g(501.1, 20.4, 26.2)
    Y = .821 * g(568.8, 46.9, 40.5) + .286 * g(530.9, 16.3, 31.1)
    Z = 1.217 * g(437., 11.8, 36.) + .681 * g(459., 26., 13.8)
    return np.array([X, Y, Z])
M = np.array([[3.2406, -1.5372, -.4986], [-.9689, 1.8758, .0415], [.0557, -.2040, 1.0570]])
half = size / 2
py, px = np.mgrid[0:size, 0:size] + .5
dx, dy = (px - half) / half, (py - half) / half
light, total = np.zeros((size, size, 3)), np.zeros(3)
SPAN = 640.  # how many steps of the pattern fit from the middle to the edge
def sample(img, fx, fy):
    i, j = np.floor(fx).astype(int), np.floor(fy).astype(int)
    p, q = fx - i, fy - j
    return (img[j, i] * (1 - p) * (1 - q) + img[j, i + 1] * p * (1 - q) + img[j + 1, i] * (1 - p) * q + img[j + 1, i + 1] * p * q)
T = 5200.
for w in np.linspace(430, 670, 25):
    planck = (560 / w) ** 5 * (np.exp(14388000 / (560 * T)) - 1) / (np.exp(14388000 / (w * T)) - 1)
    k = M @ cie(np.float64(w)) * planck
    s = SPAN * 550 / w
    light += sample(far, N / 2 + dx * s, N / 2 + dy * s)[..., None] * k * (550 / w) ** 2
    total += k
light = np.maximum(light / total.max(), 0)
# the air: a small blur, so no rings are left
def blur(img, sd):
    f = np.fft.fftfreq(size)
    fx, fy = np.meshgrid(f, f)
    h = np.exp(-2 * (np.pi * sd) ** 2 * (fx ** 2 + fy ** 2))
    return np.maximum(np.stack([np.fft.ifft2(np.fft.fft2(img[..., c]) * h).real for c in range(3)], -1), 0)
light = .3 * blur(light, size * .0016) + .7 * blur(light, size * .0032)
light /= light.max()
rho = np.hypot(dx, dy)
warm, gold, night = np.array([1., .90, .74]), np.array([1., .74, .42]), np.array([.55, .66, .95])
air = (1 / (1 + (rho / .016) ** 2) ** 1.5)[..., None] * warm * .012 + (1 / (1 + (rho / .055) ** 2) ** 1.6)[..., None] * gold * .00075 + (1 / (1 + (rho / .22) ** 2) ** 2)[..., None] * gold * .00007
exposure = float(sys.argv[3]) if len(sys.argv) > 3 else 900.
lit = light * np.array([1., .93, .80]) * exposure * 1.5 + air * exposure
edge = np.clip((1 - rho) / .45, 0, 1); edge = edge * edge * (3 - 2 * edge)
lit *= edge[..., None]
# film: bright light runs to white, faint light stays
mapped = 1 - np.exp(-lit)
over = np.maximum(lit.max(-1, keepdims=True) - 1.4, 0)
mapped += (1 - mapped) * (1 - np.exp(-over * .35))
srgb = np.where(mapped <= .0031308, mapped * 12.92, 1.055 * np.maximum(mapped, 1e-9) ** (1 / 2.4) - .055)
alpha = srgb.max(-1, keepdims=True)
rng = np.random.default_rng(7)
color = np.where(alpha > 1e-4, srgb / np.maximum(alpha, 1e-4), 1)
q = np.clip(np.concatenate([color, alpha], -1), 0, 1) * 255
q[..., 3] = np.clip(q[..., 3] + (rng.random((size, size)) - .5) * (q[..., 3] > .4), 0, 255)
Image.fromarray(np.round(q).astype(np.uint8), 'RGBA').save(out)
print(out, 'edge', q[0, :, 3].max())
