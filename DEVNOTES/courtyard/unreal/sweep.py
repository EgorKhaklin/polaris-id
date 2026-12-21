# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Check the camera and body samples against the Blender construction mesh."""
import json
import os
from pathlib import Path
import bpy
from mathutils.bvhtree import BVHTree
import numpy as np

root=Path(os.environ['POLARIS_SET'])
parts=json.loads((root/'geo'/'set.json').read_text())['parts']
samples=np.fromfile(root/'camera'/'sweep.bin','<f8').reshape(-1,6)
pts=samples[:,1:4]
depsgraph=bpy.context.evaluated_depsgraph_get()
minimum={}
narrow=0
labels=['','camera','portrait','torso','knee','ankle']
for part in parts:
    name=part['name']
    if name in ('Snowfield','LeftDoor','RightDoor','Wicks'):
        continue
    lo,hi=np.asarray(part['bounds'])
    d=np.maximum(0.,np.maximum(lo-pts,pts-hi))
    close=np.flatnonzero(np.einsum('ij,ij->i',d,d)<(samples[:,4]+140.)**2)
    if not len(close):
        continue
    obstacle=BVHTree.FromObject(bpy.data.objects[name],depsgraph)
    for k in close:
        t,x,y,z,r,probe=samples[k]
        narrow+=1
        near=obstacle.find_nearest((x,y,z),r+140.)
        if near[-1] is None:
            continue
        dist=near[-1]-r
        key=labels[int(probe)]
        if dist<minimum.get(key,[1.e6])[0]:
            minimum[key]=[round(float(dist),5),name,round(float(t),4)]
out=dict(hz=240,poses=len(pts),narrow=narrow,free=minimum)
print('Clearance',out,flush=True)
(root/'camera'/'clearance.json').write_text(json.dumps(out,indent=2)+'\n')
if min(v[0] for v in minimum.values())<0:
    raise ValueError('Camera or body struck the static mesh.')
