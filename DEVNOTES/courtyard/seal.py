# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Strike the Khaklin owl in sealing wax. Run with Blender's Python and NumPy.

The RGB data map stores the height of the casting, the fraction of sky
visible from each point, and the pattern of gold rubbed onto the high spots.
It is a material for the live mesh, independent of camera and lighting.
"""
import math
import os
from pathlib import Path
import re
import struct
import zlib

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(os.getenv('POLARIS_ART_OUT', Path(os.getenv('POLARIS_SITE', '.')) / 'cathedral'))
WIDTH = 1024
RADIUS = 317
rng = np.random.default_rng(32691)


def contours(code):
    """Subdivide the cubic curves of the project's original die."""
    tokens = re.findall(r'[MLCZ]|-?[0-9.]+', code)
    points = []
    pos = 0
    while pos < len(tokens):
        op = tokens[pos]
        pos += 1
        if op in ('M', 'L'):
            points.append(complex(*map(float, tokens[pos:pos+2])))
            pos += 2
        elif op == 'C':
            a = points[-1]
            b, c, d = [complex(*map(float, tokens[k:k+2])) for k in range(pos, pos+6, 2)]
            pos += 6
            for t in np.linspace(0, 1, 10)[1:]:
                u = 1-t
                points.append(a*u**3+3*b*u*u*t+3*c*u*t*t+d*t**3)
        elif op == 'Z':
            yield points+[points[0]]
            points = []
        else:
            raise ValueError(op)


def cast():
    # Even-odd fill, 4x4 samples per texel at the edge of each cut.
    n = WIDTH*4
    owl = np.zeros((n, n), bool)
    for path in re.findall(r'd="(M[^"]+)"', (ROOT / 'docs' / 'assets' / 'seal.svg').read_text()):
        hits = [[] for _ in range(n)]
        for contour in contours(path):
            mapped = [(p-(500+500j))*(RADIUS*8/1000)+(n/2-.5)*(1+1j) for p in contour]
            for a, b in zip(mapped, mapped[1:]):
                if b.imag < a.imag:
                    a, b = b, a
                for k in range(math.ceil(a.imag), math.ceil(b.imag)):
                    hits[k].append(round(a.real+(b.real-a.real)*(k-a.imag)/(b.imag-a.imag)))
        for row, crossings in zip(owl, hits):
            crossings.sort()
            for start,end in zip(crossings[::2], crossings[1::2]):
                row[start:end] = True
    return owl.reshape(WIDTH,4,WIDTH,4).mean((1,3),dtype=np.float32)


def ease(value):
    v = np.clip(value,0,1)
    return v*v*(3-2*v)


def blur(values,passes):
    for _ in range(passes):
        for d in (0,1):
            values = .25*(np.roll(values,1,d)+np.roll(values,-1,d)+2*values)
    return values


def noise(n):
    v = rng.normal(size=(n+1,n+1)).astype('f')
    c = np.arange(WIDTH,dtype='f')*n/WIDTH
    slot = c.astype(int)
    mix = ease(c-slot)
    lines = v[slot]*(1-mix[:,None])+v[slot+1]*mix[:,None]
    return (lines[:,slot]*(1-mix)+lines[:,slot+1]*mix).astype('f')


def visibility(height):
    sky = np.zeros_like(height)
    for step in range(16):
        theta = 2*math.pi*step/16
        horizon = np.zeros_like(height)
        for r in (2,4,7,11,17,26,41,65,91):
            v = (round(r*math.cos(theta)), round(r*math.sin(theta)))
            slope = (np.roll(height,v,(1,0))-height-.32)/r
            np.maximum(horizon,slope,out=horizon)
        sky += 1/(1+horizon*horizon)
    return blur(sky/16,2)


def material():
    y,x = np.indices((WIDTH,WIDTH),dtype='f')+.5-WIDTH/2
    r = np.hypot(x,y)
    a = np.arctan2(y,x)
    # A warm pool poured by hand, squeezed out around a circular die.
    outer = 416+18*np.cos(3*a-.1)+12*np.cos(4*a+.38)+9*np.cos(8*a+1.52)
    for k in range(6,46):
        outer += (34/k**1.24)*np.cos(k*a+rng.random()*6.28)
    outer += 2.6*noise(8)+1.6*noise(27)+.32*noise(112)
    rim = outer-r
    spread = 49.+9.4*noise(5)+4*noise(14)+1.1*noise(41)
    collar = (r-341)/np.maximum(23,outer-341)
    rolled = 1-np.power(np.clip(2*collar-1,-1,1),2)
    meniscus = np.sqrt(np.maximum(0,rolled))
    lip = 34+spread*meniscus**.84
    lip += 4*ease((r-337)/4)-3*np.exp(-((r-338)/3.2)**2)
    lip += 3.3*np.sin(3.5*a-1.35*collar)*meniscus
    face = 35+1.35*noise(6)+4*x/WIDTH-2.5*y/WIDTH
    h = lip*ease((r-337)/11)+face*(1-ease((r-337)/11))
    h += 5.3*np.exp(-((r-330)/3.1)**2)-2.5*np.exp(-((r-322)/2.4)**2)
    h += 1.7*np.exp(-((r-317.4)/2.1)**2)
    # The raised owl is hand burnished. A rounded shoulder catches the
    # fire before the flat of the gilding does.
    die = cast()
    shoulder = blur(die,6)
    h += 5.3*shoulder + 4.45*blur(die,21)+1.52*blur(die,1)
    h *= np.sqrt(ease(rim/9))
    grain = noise(460)
    rub = .5*noise(32)+.51*noise(95)+.52*noise(291)+.41*grain
    h += (.08*grain+.15*noise(172)+.18*noise(67)) * ease(rim/6)
    gold = (ease((shoulder-.49)*3.4)+.66*np.exp(-((r-330)/1.6)**2))*ease(.87+.59*rub)
    # Entrained air and fine breaks along the cooling outside edge.
    for _ in range(235):
        cx,cy = rng.uniform(-427,427,2)
        px,py = int(cx+WIDTH/2),int(cy+WIDTH/2)
        if h[py,px]<10: continue
        window = np.s_[py-12:py+13,px-12:px+13]
        radius = .53+3.61*rng.random()**4
        u = np.hypot(x[window]-cx,y[window]-cy)/radius
        h[window] += radius*(.19*np.exp(-((u-1.25)*3)**2)-1.09*np.exp(-u*u))
    for theta in (1.13,1.22,2.9,3.74,5.3):
        w = (y*np.cos(theta)-x*np.sin(theta)+3.64*noise(34)+1.26*noise(98))
        h -= 4*np.exp(-w*w/1.41)*ease((20-rim)/19)*ease(rim/7)*ease((r-366)/14)
    return np.stack([np.maximum(0,h)*2.36, visibility(h)*255, gold*255],axis=2).clip(0,255).round().astype('uint8')


def png(dst, rgb):
    def chunk(kind, body):
        return struct.pack('>I',len(body))+kind+body+struct.pack('>I',zlib.crc32(kind+body))
    # Sub filter preserves the channels exactly and compresses shallow gradients.
    delta = rgb.copy()
    delta[:,1:] -= rgb[:,:-1]
    stream = b''.join(b'\x01'+row.tobytes() for row in delta)
    data = struct.pack('>IIBBBBB',WIDTH,WIDTH,8,2,0,0,0)
    dst.write_bytes(b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',data)+chunk(b'IDAT',zlib.compress(stream,9))+chunk(b'IEND',b''))


if __name__ == '__main__':
    OUT.mkdir(parents=True,exist_ok=True)
    png(OUT/'seal.png',material())
