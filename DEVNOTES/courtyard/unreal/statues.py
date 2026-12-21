# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Place the watershed carvings, including snow deposits on the upper surfaces."""
from array import array
from functools import lru_cache
from math import sin,cos,sqrt
import os
from pathlib import Path
import struct
import sys


@lru_cache(maxsize=6)
def stone(animal,version):
    base=Path(os.environ["POLARIS_SET"])/'carvings'
    with (base/(animal+'-'+version+'.dat')).open('rb') as f:
        n,m=struct.unpack('<II',f.read(8))
        points=array('f')
        faces=array('H')
        points.fromfile(f,n*3)
        faces.fromfile(f,m*3)
        if sys.byteorder!='little':
            points.byteswap()
            faces.byteswap()
    return list(zip(*[iter(points)]*3)),list(zip(*[iter(faces)]*3))


def gutter(x,y,z,angle,scale):
    cs,sn=cos(angle),sin(angle)
    def local(u,v,w):
        # The bed falls about seven cm per metre to the drip edge.
        a=u*scale
        b=(v+.072*w)*scale
        return x-a*cs+b*sn,y-a*sn-b*cs,z+(w-.072*v)*scale
    return local


def outlet(figure,animal,at,version):
    mesh,faces=stone(animal,version)
    points=[at(*p) for p in mesh]
    k=figure.add(points)
    # The master is smoothed in Blender. Give recesses and exposed edges
    # separate stone grades, determined in the sculpt's own coordinates.
    for (i,j,h) in faces:
        x,y,z=mesh[i]
        mouth=(y>113. and abs(x)<15. and 19.<z<40.) or (y>119. and abs(x)<8. and z<32.)
        roof=z>69.+.7*sin(x*.7+y)+2.1*sin(.187*x+.137*y)
        if roof:
            a,b,c=points[i],points[j],points[h]
            u,v,w=(p-q for p,q in zip(b,a))
            U,V,W=(p-q for p,q in zip(c,a))
            normal=u*V-v*U
            rise=-normal/max(1.e-5,sqrt(normal**2+(v*W-w*V)**2+(w*U-u*W)**2))
            roof=rise>.674+.092*sin(x*.2+y*.61)
        key='Patina' if mouth else ('Hoarfrost' if roof else 'Chisel')
        figure.face(key,(i+k,h+k,j+k))
