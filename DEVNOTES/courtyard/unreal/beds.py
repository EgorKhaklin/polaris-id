# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Pick a bedding plane within a scanned rock for each dressed ashlar.

Coordinates below survey only the centre of individual stones in Poly
Haven's CC0 Medieval Blocks 05. No photographed joints cross mesh joints.
Depth, base colour, tangent normals and roughness share a registration.
"""
from functools import lru_cache
from math import cos,sin
import os
from pathlib import Path

BEDS=(
    (9,9,52,23),(69,14,103,23),(205,12,243,23),(274,20,299,43),
    (333,16,365,45),(417,28,448,79),(49,39,119,83),
    (65,58,124,93),(178,46,217,90),(244,61,281,95),(294,65,326,94),
    (353,66,384,97),(10,112,32,153),(69,118,108,158),
    (146,116,201,156),(242,135,297,160),(332,113,368,126),
    (414,116,457,147),(413,131,455,156),(52,188,93,223),
    (156,190,188,213),(269,182,304,212),(277,217,312,237),
    (384,192,421,214),(34,258,111,302),(42,268,126,297),
    (144,277,194,302),(221,262,302,303),(222,286,302,309),
    (365,263,410,297),(434,270,488,291),(64,340,97,375),
    (138,343,190,408),(256,356,289,383),(324,366,379,395),
    (325,341,366,373),(57,391,98,413),(50,469,78,493),
    (151,438,194,480),(233,444,293,483),(333,436,395,481),
    (321,456,370,486),(424,458,449,484),(460,419,489,459),
)

@lru_cache(None)
def surface():
    scan=Path(os.environ['POLARIS_SET'])/'texture'/'depth.raw'
    data=scan.read_bytes()
    if len(data)!=8192**2:
        raise ValueError('Rebuild the 8K displacement with surfaces.py.')
    return data

def survey(rng):
    x,y,b,c=rng.choice(BEDS)
    u,v=((x+b)*.5+rng.uniform(-.074,.074)*(b-x))/500.,((y+c)*.5+rng.uniform(-.069,.069)*(c-y))/500.
    f,g=rng.uniform(.62,.99)*(b-x)/1000.,rng.uniform(.622,.97)*(c-y)/1000.
    turn=rng.uniform(-.106,.106)
    sign=-1. if rng.random()<.5 else 1.
    a,b=sign*cos(turn),sign*sin(turn)
    # Include the measured width and the angle to distinguish two cuts
    # from the same freestone, including on the return of the buttress.
    def project(i,j):
        return u+f*(i*a-j*b),1.-v+g*(i*b+j*a)
    def read(i,j):
        U,V=project(i,j)
        return surface()[int((1.-V)*8192.)*8192+int(U*8192.)]/255.
    return project,read
