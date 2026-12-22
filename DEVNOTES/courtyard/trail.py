# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Lay the line of footprints over the snow of the cloister.

python trail.py

Prints the path of #trail in site/index.html. Numbers are pixels of the wide
photograph. The way itself is the line of the mask beside it. Every print is laid
flat on the ground in the perspective of the court and points along the way, left
and right of it. The near ones have a sole and a heel.
"""
from math import atan2, cos, degrees, hypot, sin, sqrt

WAY = [(1022.0, 806.0), (1034.6, 796.3), (1042.3, 787.7), (1043.4, 779.9), (1037.7, 772.8),
       (1026.4, 766.5), (1011.3, 760.6), (994.8, 755.3), (979.3, 750.4), (966.3, 745.9),
       (956.8, 741.7), (950.6, 737.8), (946.7, 734.2), (943.5, 730.8), (939.5, 727.7),
       (933.1, 724.7), (923.7, 722.0), (911.2, 719.4), (896.2, 716.9), (880.1, 714.6), (868.5, 712.8)]
HORIZON, NEAR = 633, 806
# How flat the ground lies at the sill, where one unit of it is one pixel.
FLAT = .27
STEP, APART = 25, 7.5
WHOLE = 12


def scale(y):
    return (y - HORIZON) / (NEAR - HORIZON)


def ground(a, b):
    """The way from a to b as a walker would measure it: across, and away."""
    s = scale((a[1] + b[1]) / 2)
    return (b[0] - a[0]) / s, (a[1] - b[1]) / (s * s * FLAT)


def oval(x, y, along, wide, deep, forward=0):
    """An ellipse on the ground, its long axis along the way, as it is seen from the sill."""
    s = scale(y)
    u, v = along
    x += forward * u * s
    y -= forward * v * s * s * FLAT
    # Two half axes on the ground, seen in the window. Their ellipse has these axes.
    p = (u * deep * s, -v * deep * s * s * FLAT)
    q = (v * wide * s, u * wide * s * s * FLAT)
    a, b, c = p[0] ** 2 + q[0] ** 2, p[0] * p[1] + q[0] * q[1], p[1] ** 2 + q[1] ** 2
    mean, off = (a + c) / 2, sqrt(((a - c) / 2) ** 2 + b * b)
    turn = atan2(b, mean + off - c) if off else 0
    rx, ry = sqrt(mean + off), sqrt(max(mean - off, .01))
    dx, dy = rx * cos(turn), rx * sin(turn)
    arc = f'a{rx:.1f} {ry:.2f} {degrees(turn):.0f} 1 0 '
    return f'M{x - dx:.1f} {y - dy:.1f}{arc}{2 * dx:.1f} {2 * dy:.1f}{arc}{-2 * dx:.1f} {-2 * dy:.1f}'


def main():
    path, left, foot, laid = [], STEP * .5, 1, 0
    for a, b in zip(WAY, WAY[1:]):
        across, away = ground(a, b)
        long = hypot(across, away)
        u, v = across / long, away / long
        at = left
        while at < long:
            x, y = a[0] + (b[0] - a[0]) * at / long, a[1] + (b[1] - a[1]) * at / long
            s = scale(y)
            # Left and right of the way, not up and down the window.
            x += foot * APART * v * s
            y += foot * APART * u * s * s * FLAT
            if laid < WHOLE:
                path.append(oval(x, y, (u, v), 4.6, 8.4, 5.4))
                path.append(oval(x, y, (u, v), 3.6, 4.4, -9.6))
            else:
                path.append(oval(x, y, (u, v), 4.7, 12))
            foot, laid, at = -foot, laid + 1, at + STEP
        left = at - long
    print(''.join(path))


main()
