# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""In Blender, build the high west front over the measured porch and export to Unreal."""
import bpy
import bmesh
import json
import os
import struct
import sys
import numpy as np
from math import sin,cos,tau,sqrt
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from masonry import Part,compose
from minster import MODULE,PAVING
from materials import MAPS,SKINS

SITE=Path(os.environ["POLARIS_SITE"]).resolve()
OUT=Path(os.environ["POLARIS_SET"]).resolve()
GEO=OUT/"geo"
GEO.mkdir(parents=True,exist_ok=True)
scene=bpy.context.scene
scene.unit_settings.system="METRIC"
scene.unit_settings.scale_length=.01
bpy.context.preferences.filepaths.save_version=0
sections=compose("master")
MAPPING={'Portal | archivolt':'Lime','Portal | flecked limestone':'Rib','Candle | beeswax':'Wax',
         'West wall | dressed blocks':'Stone','Lantern | burnished bronze':'Bronze',
         'Lantern | patinated bronze':'Lantern','West wall | tracery':'Lime','Forged iron':'Iron',
         'Peened heads':'Iron','West wall | carved bosses':'Rib','Aged bronze':'Bronze',
         'Exterior | new snow':'Snow','Left ashlar steps':'Stone','Iron | blackened':'Iron',
         'Candle | charred cotton':'Wick','Weathered oak':'Oak','Knocker':'Gold',
         'Lantern | settled powder':'Snow','Bead':'Oak','Portal | carved keystone':'Keystone',
         'Portal | attendant':'Stephens','Portal | attendant.001':'Stephens'}


def read_portal():
    # The camera manifest and the animated surface use one survey. A
    # small rebate keeps the swinging leaves clear of the central seam.
    leaf=json.loads((OUT/'camera'/'lens.json').read_text())['door']
    def closed(v):
        x,y,z=v
        s=-1. if x<0 else 1.
        pin=leaf['pin']
        d=y-leaf['face']-leaf['back']
        limit=sqrt(max(0.,(pin-leaf['clear'])**2-d*d))
        reach=min(pin-max(.018,abs(x))*leaf['width'],limit)
        return (s*(pin-reach),y,max(-leaf['sill'],z))
    for ob in list(scene.objects):
        if ob.type!='MESH':
            continue
        if ob.name.startswith(('Window |','Transept |')):
            # These bays have a new full-depth opening in each bell tower.
            continue
        label=ob.data.materials[0].name
        if label not in MAPPING:
            continue
        kind=MAPPING[label]
        door=ob.name.startswith('North door')
        key=('RightDoor' if ob.scale.x>0 else 'LeftDoor') if door else (
            'Votives' if ob.name.startswith(('Beeswax','Lantern')) else
            'Figures' if kind in ('Stephens','Keystone') else
            'Porch' if ob.name.startswith(('Niche','Sculpture','Order','Archivolt','Casing','Portal','Canopy'))
            else 'Footing')
        part=sections[key]
        src=ob.data
        back=ob.matrix_world.to_3x3().determinant()<0.
        coords=[tuple(ob.matrix_world@v.co) for v in src.vertices]
        if door:
            coords=[closed(p) for p in coords]
        offset=part.add(coords)
        for f in src.polygons:
            face=tuple(offset+i for i in f.vertices)
            uv=None
            if kind in ('Stephens','Keystone'):
                uv=[tuple(src.uv_layers.active.data[i].uv) for i in f.loop_indices]
            if door and kind=='Oak':
                k=-.143 if back else .143
                uv=[(-part.verts[i][2]/213.+k,1.-abs(part.verts[i][0])*.667/
                     (126.53*leaf['width'])-.058) for i in face]
            if back:
                face=face[::-1]
                if uv:uv=uv[::-1]
            part.face(kind,face,uv)


read_portal()
for ob in list(scene.objects):
    bpy.data.objects.remove(ob,do_unlink=True)
for material in list(bpy.data.materials):
    bpy.data.materials.remove(material)

with (SITE/'cathedral/threshold.bin').open('rb') as source:
    _,_,number=struct.unpack('<III',source.read(12))
    flames=[struct.unpack('<4f',source.read(16)) for _ in range(number)]

def light_points():
    lamps=Part()
    centres=[]
    for i,(x,level,y,radius) in enumerate(flames):
        z=-level
        r=.76+min(.86,radius*.09)
        rings=[]
        for t,w in [(0,.19),(.21,.76),(.39,.82),(.62,.51),(.83,.24),(1.,.022)]:
            row=[(x+r*w*cos(tau*i/9)+.37*t*t,y+r*w*sin(tau*i/9),z+4.9*r*t) for i in range(9)]
            rings.append(row)
        lamps.strip(rings,"Flame")
        centres.append((x,y,z+2.6*r))
    sections["Wicks"]=lamps
    return centres


def snow():
    bed=Part()
    # Keep a thin skin under the steps. Long, broad waves dominate the
    # windward bank, short ripples hold the broken reflected light.
    n,m=394,242
    for j in range(m+1):
        y=-1217.+j*2413./m
        for i in range(n+1):
            u=2*i/n-1.
            x=843.*u+2396.*u**5
            roll=.61*sin(.013*x+.016*y)+.36*sin(.0147*y-.017*x)+.23*cos(.033*y+.047*x)
            flank=min(1.,max(0.,(abs(x)-231.)/309.))
            wind=flank*flank*(3.-2.*flank)
            flat=1.-min(1.,max(0.,(y-724.)/47.))*(1.-wind)
            p=-165.2+flat*(1.84*roll+wind*(23.+13.*roll+2.*cos(.42*y-.14*x)))
            k=len(bed.verts)
            bed.verts.append((x,y,p))
            if i and j:
                bed.face("Ground",(k-n-2,k-n-1,k,k-1))
    sections["Snowfield"]=bed


snow()
lamps=light_points()
images={}
mats={}
for name,(tint,rough,metallic,texture,glow,scale) in SKINS.items():
    mat=bpy.data.materials.new(name)
    mat.use_nodes=True
    mat.diffuse_color=(*tint,1)
    tree=mat.node_tree
    bs=tree.nodes.get('Principled BSDF')
    bs.inputs['Base Color'].default_value=(*tint,1.)
    bs.inputs['Roughness'].default_value=rough
    bs.inputs['Metallic'].default_value=metallic
    bs.inputs['Emission Color'].default_value=(*tint,1.)
    bs.inputs['Emission Strength'].default_value=glow*.41
    if texture:
        tex=tree.nodes.new('ShaderNodeTexImage')
        path=OUT/'texture'/('T_'+texture+'.png') if MAPS[texture][0].startswith(('@','$','#')) else SITE/(MAPS[texture][0]+'.webp')
        if path not in images:
            images[path]=bpy.data.images.load(str(path))
        tex.image=images[path]
        node=tree.nodes.new('ShaderNodeMixRGB')
        node.blend_type='MULTIPLY'
        node.inputs[0].default_value=1.
        node.inputs[1].default_value=(*tint,1.)
        tree.links.new(tex.outputs[0],node.inputs[2])
        tree.links.new(node.outputs[0],bs.inputs['Base Color'])
        if glow:
            power=tree.nodes.new('ShaderNodeMath')
            power.operation='SUBTRACT'
            power.inputs[1].default_value=.092
            tree.links.new(tex.outputs[0],power.inputs[0])
            power.use_clamp=True
            gain=tree.nodes.new('ShaderNodeMath')
            gain.operation='MULTIPLY'
            gain.inputs[1].default_value=glow*.61
            tree.links.new(power.outputs[0],gain.inputs[0])
            tree.links.new(gain.outputs[0],bs.inputs['Emission Strength'])
            tree.links.new(node.outputs[0],bs.inputs['Emission Color'])
    mats[name]=mat

def as_mesh(name,raw):
    mesh=bpy.data.meshes.new(name)
    mesh.from_pydata(raw.verts,[],raw.faces)
    mesh.update()
    ob=bpy.data.objects.new(name,mesh)
    scene.collection.objects.link(ob)
    slots=sorted(set(raw.mat))
    for skin in slots:
        mesh.materials.append(mats[skin])
    labels={m:i for i,m in enumerate(slots)}
    indices=np.fromiter((labels[m] for m in raw.mat),np.int32,len(raw.faces))
    mesh.polygons.foreach_set('material_index',indices)
    coords=np.asarray(raw.verts,dtype=np.float32)
    loops=np.empty(len(mesh.loops),np.int32)
    mesh.loops.foreach_get('vertex_index',loops)
    normals=np.empty(len(raw.faces)*3,np.float32)
    mesh.polygons.foreach_get('normal',normals)
    counts=np.fromiter(map(len,raw.faces),np.int32,len(raw.faces))
    axis=np.abs(normals.reshape((-1,3))).argmax(axis=1).repeat(counts)
    scale=np.asarray([SKINS[m][-1] or 150 for m in slots],np.float32)
    x,y,z=coords[loops].T
    uv=np.stack((np.where(axis==0,y,x),np.where(axis==2,y,z)),axis=1)
    uv/=scale[indices].repeat(counts)[:,None]
    uv+=np.array([.321,.293])
    # An individual block has a continuous patch. Offsets are decoupled
    # from the world grid, including the sides of the tower returns.
    ids=np.arange(len(slots))[indices].repeat(counts)
    for i,mat in enumerate(slots):
        if mat not in ('Stone','StoneWarm','StoneCold','Rib','Lime','Distressed'):
            continue
        use=ids==i
        uv[use,0]+=i*.736
        uv[use,1]-=i*.311
    if raw.cuts:
        # Keep the bedding nearly horizontal on every return. Random
        # translations, scales and slight changes in the angle of cut
        # give every ashlar its own part of the high-resolution scan.
        matrix=np.empty((len(raw.verts),4),dtype=np.float32)
        planes=np.zeros((len(raw.verts),14),dtype=np.float32)
        for lo,hi,(a,b),(du,dv),grain,bed in raw.cuts:
            matrix[lo:hi]=(a*grain,b*grain,du,dv)
            if bed:
                planes[lo:hi]=bed
        a,b,du,dv=matrix[loops].T
        u,v=uv.T
        uv=np.stack((a*u-b*v+du,b*u+a*v+dv),axis=1)
        keep=planes[loops,3]>0
        if keep.any():
            px,py,pz,w,d,h,cs,sn,u0,v0,u1,v1,u2,v2=planes[loops[keep]].T
            cx,cy,cz=x[keep],y[keep],z[keep]
            if name.startswith('Ashlar'):
                cx=cx/MODULE
                cy=(cy-943.)/MODULE+943.
                cz=(cz-PAVING)/MODULE+PAVING
            lift=(cz-pz)/h
            side=(cs*(cx-px)+sn*(cy-py))/w
            back=(cs*(cy-py)-sn*(cx-px))/d
            # A return shares the same piece of rock. Rotate its plane
            # about the arris instead of projecting the courses through it.
            along=axis[keep]
            u=np.clip(np.where(np.where(abs(sn)>.5,along==1,along==0),back,side),-1.,1.)
            v=np.clip(np.where(along==2,back,lift),-1.,1.)
            uv[keep,0]=u0+(u1-u0)*u+(u2-u0)*v
            uv[keep,1]=v0+(v1-v0)*u+(v2-v0)*v
    for i,points in raw.uv.items():
        k=mesh.polygons[i].loop_start
        uv[k:k+len(points)]=points
    mesh.uv_layers.new(name='UVMap').data.foreach_set('uv',uv.reshape(-1))
    if name.startswith('Chimera') or name in ('Snowfield','Figures','Wicks','Votives','Porch'):
        mesh.polygons.foreach_set('use_smooth',np.ones(len(raw.faces),np.bool_))
    if mesh.validate(verbose=False):
        print('POLARIS',name,'corrected coincident vertices')
    if name not in ('Snowfield','Figures'):
        bm=bmesh.new()
        bm.from_mesh(mesh)
        bmesh.ops.recalc_face_normals(bm,faces=bm.faces[:])
        bm.to_mesh(mesh)
        bm.free()
    mesh.update()
    bpy.context.view_layer.objects.active=ob
    ob.select_set(True)
    bpy.ops.export_scene.fbx(filepath=str(GEO/(name+'.fbx')),
        use_selection=True,object_types={'MESH'},apply_unit_scale=True,
        global_scale=1.,axis_forward='-Z',axis_up='Y',use_mesh_modifiers=False,
        bake_anim=False,embed_textures=False,path_mode='STRIP',
        mesh_smooth_type='FACE',use_tspace=False,add_leaf_bones=False)
    ob.select_set(False)
    item=dict(name=name,slots=slots,bounds=[coords.min(axis=0).tolist(),coords.max(axis=0).tolist()],
              triangles=len(mesh.loop_triangles))
    print('POLARIS',name,slots,item['triangles'],flush=True)
    return item


bpy.ops.object.select_all(action='DESELECT')
assets=[as_mesh(name,part) for name,part in sections.items()]
(GEO/'set.json').write_text(json.dumps(dict(parts=assets,lamps=lamps),indent=2))
sections.clear()

# A small work light rig for checking the stonework before lighting in Unreal.
from mathutils import Vector
def aim(ob,pt):
    ob.rotation_euler=(Vector(pt)-ob.location).to_track_quat('-Z','Y').to_euler()


for j,(location,power,color,size) in enumerate([
    ((-1002.,-13.,1760.),2.6,(.32,.56,1.),.076),
    ((762.,1422.,986.),1.42,(.63,.755,1.),.23),
    ((168.,-1200.,191.),.18,(.406,.513,.767),.35)]):
    bpy.ops.object.light_add(type='SUN',location=location)
    ob=bpy.context.object
    ob.data.energy=power
    ob.data.color=color
    ob.data.angle=size
    aim(ob,(0.,952.,210.))

for x,y,z in lamps[::3]:
    bpy.ops.object.light_add(type='POINT',location=(x,y-2.,z+3.))
    lamp=bpy.context.object.data
    lamp.energy=2250.
    lamp.color=(1.,.362,.061)
    lamp.shadow_soft_size=6.8
scene.world=bpy.data.worlds.new('Midnight')
scene.world.color=(.082,.124,.213)
bpy.ops.object.camera_add(location=(70.,-1480.,443.))
scene.camera=camera=bpy.context.object
camera.data.lens=23.3
camera.data.clip_end=9000.
camera.data.sensor_width=36
aim(camera,(0.,1003.,736.))
scene.render.engine='CYCLES'
scene.cycles.samples=5
scene.cycles.use_denoising=True
scene.cycles.max_bounces=4
scene.render.resolution_x=1250
scene.render.resolution_y=928
scene.render.resolution_percentage=100
scene.view_settings.view_transform='AgX'
scene.render.filepath=str(OUT/'stills'/'vista.png')
scene.render.image_settings.file_format='PNG'
bpy.ops.wm.save_as_mainfile(filepath=str(OUT/'West.blend'),compress=True)
if os.environ.get('POLARIS_DAILIES','1')=='1':
    bpy.ops.render.render(write_still=True)
    camera.location=(-35.,-111.,42.)
    camera.data.lens=29.
    aim(camera,(8.,930.,213.))
    scene.render.filepath=str(OUT/'stills'/'porch.png')
    bpy.ops.render.render(write_still=True)
