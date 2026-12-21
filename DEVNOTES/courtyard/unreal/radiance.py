# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Extract the assembled stone and return the complete light transfer to FBX."""
import json
import os
import struct
import subprocess
from pathlib import Path

import bpy
import numpy as np

ROOT=Path(os.environ['POLARIS_SET'])
SITE=Path(os.environ['POLARIS_SITE']).resolve()
DIR=ROOT/'rays'
DIR.mkdir(exist_ok=True)
SET=json.loads((ROOT/'geo'/'set.json').read_text())
OBJECTS=[bpy.data.objects[m['name']] for m in SET['parts']]
WARM={'GreyLight':.057,'NorthLight':.317,'HighLamp':.429,'Wheel':.874,'Lancet':.647,'HighGlass':.414,'Fireglass':.83,'Flame':1.2,
      'Star':.745,'Garnet':.628,'Lapis':.361,'Historiated':.411}
assert all(o.matrix_world.is_identity for o in OBJECTS)
assert all(o.type=='MESH' for o in OBJECTS)


def data(items,attr,shape,kind):
    out=np.empty((len(items),shape),kind)
    items.foreach_get(attr,out.ravel())
    return out


def send():
    points=[]
    triangles=[]
    offset=0
    for ob in OBJECTS:
        mesh=ob.data
        positions=data(mesh.vertices,'co',3,'<f4')
        normals=data(mesh.vertices,'normal',3,'<f4')
        v=np.hstack((positions,normals))
        points.append(v)
        mesh.calc_loop_triangles()
        ix=data(mesh.loop_triangles,'vertices',3,'<i4')+offset
        labels=data(mesh.loop_triangles,'material_index',1,'<i4').ravel()
        strength=np.array([WARM.get(mat.name.split('.')[0],0.) for mat in mesh.materials],'<f4')
        faces=np.empty((len(ix),4),'<i4')
        faces[:,:3]=ix
        faces[:,3]=strength[labels].view('<i4')
        triangles.append(faces)
        offset+=len(v)
    # The nearer porch uses one mirrored draw. Its normal is stored as
    # three signed bytes, down is positive, and the camera faces north.
    arcade=(SITE/'cathedral'/'arcade.bin').read_bytes()
    size=struct.unpack_from('<I',arcade)[0]
    frame=np.frombuffer(arcade,'u1',size*14,8).reshape((-1,14))
    xyz=frame[:,:6].copy().view('<i2').astype('<f4')/16.
    n=frame[:,6:9].copy().view('i1').astype('<f4')/127.
    xyz[:,1]*=-1
    n[:,1]*=-1
    portal=np.hstack((xyz[:,[0,2,1]],n[:,[0,2,1]]))
    with (DIR/'world.bin').open('wb') as f:
        for block in [points,triangles,[portal]]:
            f.write(struct.pack('<I',sum(len(chunk) for chunk in block)))
            for chunk in block:
                chunk.tofile(f)
    return size


def microfacets():
    """Reduce the two measured scales to shader coefficients.

    The geometric normal and the captured normal map retain the lower
    spatial frequencies. Variance here belongs to the unresolved lobe,
    so it can be added in quadrature without sharpening a distant edge.
    """
    directory=ROOT/'master'
    spec=json.loads((directory/'control.json').read_text())
    table={}
    dtype=[('index','<u4'),('response','<f4',(4,))]
    first=np.memmap(directory/'transfer.bin',dtype=dtype,mode='r')
    second=np.memmap(directory/'West.bin',dtype=dtype,mode='r')
    if len(first)!=spec['patches'] or len(second)!=len(first):
        raise ValueError("Incomplete displaced geometry")
    if [o.name for o in OBJECTS]!=[q['name'] for q in spec['parts']]:
        raise ValueError("Cathedral geometry changed. Rebuild the displacement master.")
    for ob,p in zip(OBJECTS,spec['parts']):
        if len(ob.data.vertices)!=p['points'] or len(ob.data.loop_triangles)!=p['faces']:
            raise ValueError('Stale master for '+ob.name)
        table[ob.name]=p
    print('Full geometry transfer',len(first),'measurements at each scale',flush=True)

    def finish(ob,corners):
        spec=table[ob.name]
        mesh=ob.data
        idx=slice(spec['firstPatch'],spec['firstPatch']+spec['patches'])
        a,b=first[idx],second[idx]
        if not np.array_equal(a['index'],b['index']):
            raise ValueError('Changed face order '+ob.name)
        local=a['index']-spec['firstFace']
        tri=data(mesh.loop_triangles,'polygon_index',1,'<i4').ravel()[local]
        area=b['response'][:,3].astype(np.float64)
        size=len(mesh.polygons)
        sum_area=np.bincount(tri,area,minlength=size)
        counts=data(mesh.polygons,'loop_total',1,'<i4').ravel()
        def reduce(values):
            z=np.bincount(tri,area*values,minlength=size)
            return np.repeat(z/np.maximum(1.e-12,sum_area),counts).astype('<f4')
        loss=reduce(a['response'][:,1]+(b['response'][:,0]-1.)*.55)
        width=reduce(a['response'][:,2]+b['response'][:,1])
        gloss=1.-reduce(1.-b['response'][:,2])
        incidence=reduce(a['response'][:,3])
        # Joint micro-occlusion and the first bounce off the colder
        # north sky. Preserve the glazier's radiometric calibration.
        micro=np.clip(1.-2.32*loss-.058*(1.-gloss),.79,1.)
        corners[:,0]*=micro
        corners[:,1]*=np.sqrt(micro*(.956+.071*incidence))
        corners[:,2]*=np.sqrt(micro)
        np.clip(corners,0.,1.,out=corners)
        # FBX flips the texture V axis. Store lost specular energy in
        # U and the variance, scaled for half precision, in V.
        u=np.clip(1.-gloss,0.,1.)
        v=1.-np.clip(12.*width,0.,1.)
        layer=mesh.uv_layers.new(name='Surface',do_init=False)
        layer.data.foreach_set('uv',np.column_stack((u,v)).astype('<f4').ravel())
        mesh.uv_layers.active_index=0
        mesh.uv_layers[0].active_render=True
    return finish


def transfer():
    finish=microfacets() if os.environ.get('POLARIS_FINISH')=='1' else None
    columns=np.fromfile(DIR/'light.bin',dtype='<f4').reshape((-1,4))
    if not np.isfinite(columns).all():
        raise ArithmeticError('Invalid indirect lighting')
    print('Transfer min / mean / max',columns.min(0),columns.mean(0),columns.max(0),flush=True)
    wetness=np.fromfile(DIR/'light.bin.water',dtype='<f4')
    if len(wetness)!=len(columns) or not np.isfinite(wetness).all():
        raise ArithmeticError("Invalid weather pass")
    print('Rain min / mean / max',wetness.min(),wetness.mean(),wetness.max())
    colours=np.column_stack((columns[:,0]*.75+columns[:,3]*.25,
                             np.sqrt(columns[:,1]),np.sqrt(columns[:,2]),wetness))
    np.clip(colours,0,1,out=colours)
    cursor=0
    for ob in OBJECTS:
        count=len(ob.data.vertices)
        values=colours[cursor:cursor+count]
        cursor+=count
        ids=data(ob.data.loops,'vertex_index',1,'<i4').ravel()
        layer=ob.data.color_attributes.new(name='Occlusion',type='BYTE_COLOR',domain='CORNER')
        # FBX is exported as raw bytes. They carry transfer coefficients,
        # so neither Blender nor Unreal should apply an extra gamma curve.
        corners=np.asarray(values[ids],'<f4')
        if finish:
            finish(ob,corners)
        layer.data.foreach_set('color_srgb',corners.ravel())
        ob.data.color_attributes.active_color=layer
        ob.select_set(True)
        bpy.context.view_layer.objects.active=ob
        bpy.ops.export_scene.fbx(filepath=str(ROOT/'geo'/(ob.name+'.fbx')),
            use_selection=True,object_types={'MESH'},apply_unit_scale=True,
            global_scale=1.,axis_forward='-Z',axis_up='Y',use_mesh_modifiers=False,
            colors_type='SRGB',prioritize_active_color=True,
            bake_anim=False,embed_textures=False,path_mode='STRIP',
            mesh_smooth_type='FACE',use_tspace=False,add_leaf_bones=False)
        ob.select_set(False)
    assert cursor==len(columns)


def arcade(size):
    transfer=np.fromfile(DIR/'arcade.bin',dtype='u1').reshape((2,size,4))
    raw=bytearray((SITE/'cathedral'/'arcade.bin').read_bytes())
    v=np.frombuffer(raw,'u1',size*14,8).reshape((-1,14))
    valid=abs(v[:,:2].copy().view('<i2').ravel().astype('i4'))<=310*16
    # Preserve all indices and the original packed layout. Sky visibility
    # is different on opposite sides. The lamps have paired positions.
    v[valid,10:13]=np.rint(np.mean(transfer[:,valid,:3],axis=0)).astype('u1')
    skies=np.rint(transfer[:,:,3].astype(float)/17.).astype('u1')
    v[valid,13]=skies[0,valid]+16*skies[1,valid]
    (DIR/'porch.bin').write_bytes(raw)


bpy.ops.object.select_all(action='DESELECT')
size=send()
if os.environ.get('POLARIS_REUSE_RAYS')!='1':
    print('Tracing all occluders',flush=True)
    subprocess.run([str(ROOT/'radiance'),str(DIR/'world.bin'),str(DIR/'light.bin'),
                    str(DIR/'arcade.bin'),os.environ.get('RAYS','128')],check=True)
transfer()
arcade(size)
(ROOT/'geo'/'finish.json').write_text(json.dumps({'microfacets':os.environ.get('POLARIS_FINISH')=='1'}))
print('Transfer complete',flush=True)
