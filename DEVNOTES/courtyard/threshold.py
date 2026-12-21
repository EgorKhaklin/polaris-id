# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Cast a brass escutcheon from the original owl die in docs/assets/seal.svg.

The short entrance and the long walk share this height map. One disc
spans the seam, so its face and shadow can fade before either hinge moves.
"""

import math
import os
from pathlib import Path
import subprocess
import tempfile

import numpy as np

import seal


def ramp(u):
    x = np.clip(u, 0., 1.)
    return x * x * (3 - 2*x)


def roll(x, radius):
    return np.sqrt(np.maximum(0, 1-(x/radius)**2))


def fillet(x, r, lip):
    return ramp((r + lip - np.abs(x))/lip)


def casting():
    seal.WIDTH = 1024
    seal.RADIUS = 402
    die = seal.cast()
    y, x = (np.indices(die.shape, dtype='f') + .5) / 512 - 1
    a, r = np.arctan2(y, x), np.hypot(x, y)
    # Hammered field, a rolled border and two fine chased rings. The
    # meander inside these rings belongs to the original vector artwork.
    field = .247 + .045*(1-r*r) + .007*seal.noise(22)
    h = field + .295*seal.blur(die, 8) + .176*seal.blur(die, 39) + .062*die
    h += .192*roll(r-.812, .011) + .072*roll(r-.837, .006)
    h -= .072*roll(r-.855, .007) + .036*roll(r-.924, .008)
    h += .302*fillet(r-.955, .012, .021) + .08*roll(r-.955, .015)
    h += .074*roll(r-.982, .006)
    # Dished washers and individually slotted fasteners on each half.
    for i in range(8):
        angle = (2*i+1)*math.pi/8
        u = x-.889*math.cos(angle)
        v = y-.889*math.sin(angle)
        s = np.hypot(u, v)
        h -= .135*fillet(s, .027, .016)
        h += .573*roll(s, .031)
        h -= .164*fillet(u*math.cos(3*i)+v*math.sin(3*i), .002, .003)*fillet(s, .018, .006)
    # Shallow radial file marks between the rivets.
    h += .057*np.cos(196*a+5*r)*fillet(r-.895, .014, .009)
    h *= ramp((1-r)/.013)
    return h.reshape(512,2,512,2).mean(axis=(1,3))


def write(directory, name, height):
    # Monochrome storage keeps chroma subsampling out of the height data.
    pixels = np.round(height.clip(0,1)*255).astype('uint8')
    rgb = np.repeat(pixels[:,:,None],3,axis=2)
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)/'relief.png'
        seal.WIDTH = pixels.shape[0]
        seal.png(src,rgb)
        subprocess.run(['cwebp','-quiet','-q','96','-m','6',str(src),
                        '-o',str(directory/(name+'.webp'))],check=True)


if __name__ == '__main__':
    out = Path(os.getenv('POLARIS_ART_OUT',seal.OUT))
    out.mkdir(parents=True, exist_ok=True)
    write(out,'escutcheon',casting())
