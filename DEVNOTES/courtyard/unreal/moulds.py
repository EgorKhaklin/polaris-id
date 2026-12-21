# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Export the base topology for the streaming, displaced cathedral master.

Object order is the one used by the light-transport solve. Keep a stable
mapping back to every Blender triangle, including the excluded snowfield
and degenerate source faces. All lengths are centimetres.
"""
from pathlib import Path
import json
import os
import sys
import bpy
import numpy as np

sys.path.insert(0, str(Path(__file__).parent))
from materials import SKINS

root=Path(os.environ['POLARIS_SET'])
dest=root/'master'
dest.mkdir(exist_ok=True)
parts=json.loads((root/'geo'/'set.json').read_text())['parts']


def data(items,attr,width,kind):
    d=np.empty((len(items),width),kind)
    items.foreach_get(attr,d.ravel())
    return d


def category(label):
    if label in ('Iron','Bronze','Lantern','Copper','Gold'):
        return 2
    if label in ('Snow','Hoarfrost'):
        return 3
    if label=='Oak':
        return 4
    if label in ('Stephens','Keystone'):
        return 5
    if label in ('Wax','Wick') or SKINS[label][4]>0.:
        return 6
    if label in ('Mortar','Ground','Shingle'):
        return 7
    return 1


materials=list(SKINS)
voffset=foffset=kept=0
with (dest/'control.bin').open('wb') as out:
    for entry in parts:
        name=entry['name']
        ob=bpy.data.objects[name]
        assert ob.matrix_world.is_identity
        mesh=ob.data
        mesh.calc_loop_triangles()
        points=data(mesh.vertices,'co',3,'<f4')
        normals=data(mesh.vertices,'normal',3,'<f4')
        triangles=data(mesh.loop_triangles,'vertices',3,'<u4')
        slots=data(mesh.loop_triangles,'material_index',1,'<i4').ravel()
        names=[t.name.split('.')[0] for t in mesh.materials]
        fs=np.asarray([category(t) for t in names],'<u4')[slots]
        ids=np.asarray([materials.index(t) for t in names],'<u4')[slots]
        i,j,k=points[triangles].transpose(1,0,2)
        area=np.linalg.norm(np.cross(j-i,k-i),axis=1)
        good=(area>.000056)
        if name in ('Snowfield','Wicks'):
            good[:]=False
        # The scale of erosion is determined at the vertices. Adjacent
        # materials can meet at one edge without leaving an open crack.
        response=np.full(len(points),.51,dtype='<f4')
        amplitude=np.asarray([0.,.408,.035,.484,.089,.153,.014,.18],'<f4')[fs]
        for c in triangles.T:
            np.minimum.at(response,c,amplitude)
        count=int(good.sum())
        np.asarray([len(points),count],'<u4').tofile(out)
        np.column_stack((points,normals,response)).astype('<f4').tofile(out)
        np.column_stack((triangles[good]+voffset,ids[good]+(fs[good]<<16),
                         np.flatnonzero(good)+foffset)).astype('<u4').tofile(out)
        entry.update(firstPoint=voffset,points=len(points),firstFace=foffset,
                     faces=len(triangles),firstPatch=kept,patches=count)
        voffset+=len(points)
        foffset+=len(triangles)
        kept+=count
assert np.little_endian
manifest=dict(points=voffset,faces=foffset,patches=kept,materials=materials,parts=parts)
(dest/'control.json').write_text(json.dumps(manifest,indent=2)+'\n')
print('Moulds',voffset,'vertices',foffset,'input triangles',kept,'eligible',flush=True)
