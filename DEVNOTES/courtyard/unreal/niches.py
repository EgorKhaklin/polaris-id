# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Look for masonry inside the two attendants and in their sightlines."""
import json
import os
from pathlib import Path
import bpy
from mathutils import Vector
from mathutils.bvhtree import BVHTree
import numpy as np

root=Path(os.environ['POLARIS_SET'])
parts=json.loads((root/'geo'/'set.json').read_text())['parts']
samples=np.fromfile(root/'camera'/'sweep.bin','<f8').reshape(-1,6)
eyes=samples[(samples[:,5]==1)&(samples[:,0]>=19)&(samples[:,0]<=26.4)][::96,1:4]
depsgraph=bpy.context.evaluated_depsgraph_get()
mesh=bpy.data.objects['Figures'].data
report={}
for side in (-1,1):
    faces=[tuple(f.vertices) for f in mesh.polygons
           if mesh.materials[f.material_index].name=='Stephens' and side*f.center.x>0]
    pts=[v.co.copy() for v in mesh.vertices]
    hits=BVHTree.FromPolygons(pts,faces)
    verts=sorted({i for f in faces for i in f})
    surface=[pts[i] for i in verts if pts[i].z>60]
    print(side,len(verts),np.min([pts[k] for k in verts],axis=0),np.max([pts[k] for k in verts],axis=0),flush=True)
    report[side]={}
    for part in parts:
        name=part['name']
        lo,hi=np.asarray(part['bounds'])
        if (name=='Figures' or lo[0]>side*262+62 or hi[0]<side*262-62 or lo[2]>215 or hi[2]<38 or lo[1]>850 or hi[1]<690):
            continue
        wall=BVHTree.FromObject(bpy.data.objects[name],depsgraph)
        cross=hits.overlap(wall)
        points=set(i for f,_ in cross for i in faces[f])
        high=[pts[i] for i in points if pts[i].z>60]
        bad=0
        for eye in eyes:
            frame=Vector(eye)
            lost=0
            for p in surface[::41]:
                ray=frame-p
                if wall.ray_cast(p,ray,ray.length)[0] is not None:
                    lost+=1
            bad=max(bad,lost)
        dist=min((wall.find_nearest(p,32.)[3] or 32.) for p in surface[::3])
        if cross or bad or dist<23:
            detail=dict(vertices=len(points),upper=len(high),gap=round(dist,3),peak_mask=round(bad/len(surface[::41]),4))
            print(name,detail,flush=True)
            if points:
                print('range',np.min([pts[k] for k in points],axis=0),np.max([pts[k] for k in points],axis=0),flush=True)
            report[side][name]=detail
(root/'camera'/'niches.json').write_text(json.dumps(report,indent=2)+'\n')
if any(entry['upper'] or entry['peak_mask']>.02 for side in report.values() for entry in side.values()):
    raise ValueError('Masonry obscures an attendant')
