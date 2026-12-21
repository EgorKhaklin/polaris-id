# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Trace the same set and cameras as Unreal, including off-screen reflectors.

Run on West.blend. The optional camera/glass.json controls indices, output,
samples, scale and GPU. There are no dependencies beyond Blender and the
geometry, surface and lens passes used by the Unreal shoot.
"""
import json
from math import sin, cos, tan, radians
from pathlib import Path
import sys
import bpy
import numpy as np
from mathutils import Vector

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from materials import SKINS, MAPS

root=Path(bpy.data.filepath).resolve().parent
spec=root/'camera'/'glass.json'
settings=json.loads(spec.read_text()) if spec.exists() else {}
lens=json.loads((root/'camera'/'lens.json').read_text())
manifest=json.loads((root/'geo'/'set.json').read_text())
base=root/'stills'/settings.get('output','optical')/'Plate'
base.mkdir(parents=True,exist_ok=True)
scene=bpy.context.scene
scene.render.engine='CYCLES'
render=scene.render
trace=scene.cycles
render.film_transparent=True
render.resolution_x,render.resolution_y=[int(round(i*settings.get('scale',.5))) for i in lens['size']]
render.resolution_percentage=100
render.image_settings.file_format='PNG'
render.image_settings.color_depth='8'
render.image_settings.color_mode='RGBA'
render.image_settings.compression=18
render.use_persistent_data=True
trace.samples=settings.get('samples',12)
trace.use_adaptive_sampling=trace.samples>18
trace.adaptive_threshold=.022
trace.max_bounces=6
trace.diffuse_bounces=3
trace.glossy_bounces=3
trace.transmission_bounces=4
trace.sample_clamp_indirect=3.5
trace.blur_glossy=.56
trace.use_denoising=True
trace.denoiser='OPENIMAGEDENOISE'
trace.denoising_input_passes='RGB_ALBEDO_NORMAL'
trace.pixel_filter_type='BLACKMAN_HARRIS'
trace.filter_width=1.38
if settings.get('gpu',True):
    prefs=bpy.context.preferences.addons['cycles'].preferences
    prefs.compute_device_type='METAL'
    prefs.refresh_devices()
    for device in prefs.devices:
        device.use=device.type=='METAL'
        print('Device',device.name,device.type,device.use,flush=True)
    if any(d.use for d in prefs.devices):
        trace.device='GPU'
    else:
        raise RuntimeError('No Metal device. Set gpu to false for CPU rendering.')
view=scene.view_settings
view.view_transform=settings.get('transform','AgX')
view.look=settings.get('look','AgX - Medium High Contrast')
view.exposure=settings.get('exposure',-.42)
if not scene.world:
    scene.world=bpy.data.worlds.new('Winter')
scene.world.use_nodes=True
sky=scene.world.node_tree.nodes.get('Background')
sky.inputs[0].default_value=(.226,.365,.703,1)
sky.inputs[1].default_value=settings.get('sky',.129)
for ob in list(scene.objects):
    if ob.type in ('LIGHT','CAMERA'):
        bpy.data.objects.remove(ob,do_unlink=True)
    elif ob.name in lens['hide'] and not settings.get('full',False):
        ob.visible_camera=False
        # Door and practicals still bounce light through the porch.

rain=root/'rays'/'light.bin.water'
if rain.exists():
    wet=np.fromfile(rain,'<f4')
    start=0
    for part in manifest['parts']:
        mesh=bpy.data.objects[part['name']].data
        end=start+len(mesh.vertices)
        channel=mesh.attributes.new(name='Rainfall',type='FLOAT',domain='POINT')
        channel.data.foreach_set('value',wet[start:end])
        start=end

def image(key,normal=False,raw=False):
    name='T_'+key+('_N' if normal else '')+'.png'
    photo=bpy.data.images.load(str(root/'texture'/name),check_existing=True)
    if normal or raw:
        photo.colorspace_settings.name='Non-Color'
    return photo

def coat(key,skin):
    tint,rough,metal,texture,glow,_=skin
    mat=bpy.data.materials[key]
    tree=mat.node_tree
    nodes=tree.nodes
    nodes.clear()
    def node(name,x,y):
        n=nodes.new('ShaderNode'+name)
        n.location=(x,y)
        return n
    def wire(socket,a):
        if isinstance(a,bpy.types.NodeSocket):
            tree.links.new(a,socket)
        else:
            socket.default_value=a
    def arithmetic(op,a,b,x,y):
        n=node('Math',x,y)
        n.operation=op
        wire(n.inputs[0],a)
        wire(n.inputs[1],b)
        return n.outputs[0]
    def mix(op,f,a,b,x,y):
        n=node('MixRGB',x,y)
        n.blend_type=op
        for i,v in enumerate((f,a,b)):
            wire(n.inputs[i],v)
        return n.outputs[0]
    def sample(name,x,y,uv=None,normal=False,raw=False):
        n=node('TexImage',x,y)
        n.image=image(name,normal,raw)
        if uv:
            wire(n.inputs[0],uv)
        return n.outputs[0]
    def scale(uv,f,x,y):
        n=node('VectorMath',x,y)
        n.operation='SCALE'
        wire(n.inputs[0],uv)
        n.inputs['Scale'].default_value=f
        return n.outputs[0]
    out=node('OutputMaterial',1260,380)
    bs=node('BsdfPrincipled',915,380)
    wire(out.inputs['Surface'],bs.outputs[0])
    inputs=bs.inputs
    rgb=(*tint,1.)
    inputs['Metallic'].default_value=metal
    inputs['IOR'].default_value=1.509
    if texture:
        tex=sample(texture,-1480,380)
        rgb=mix('MULTIPLY',1.,rgb,tex,-966,625)
        if MAPS[texture][1]:
            n=node('NormalMap',-515,-640)
            wire(n.inputs['Color'],sample(texture,-1015,-620,normal=True))
            n.inputs[0].default_value=.824
            wire(inputs['Normal'],n.outputs[0])
    if texture in ('Corpus','Ashlar','Bedrock'):
        wet=node('Attribute',-1450,1006)
        wet.attribute_name='Rainfall'
        damp=wet.outputs['Fac']
        uv=node('TexCoord',-2222,-243)
        stone=sample('Chalk',-1400,-182,scale(uv.outputs['UV'],8.277 if texture=='Bedrock' else 1.887,-1700,-184))
        boost=mix('MULTIPLY',1.,stone,(1.31,1.33,1.47,1),-1021,-88)
        patch=mix('ADD',1.,boost,(.593,.536,.517,1.),-750,-85)
        rgb=mix('MULTIPLY',1.,rgb,patch,-474,495)
        shade=mix('MULTIPLY',damp,rgb,(.505,.482,.472,1.),-221,510)
        rgb=shade
        if texture in ('Corpus','Bedrock'):
            features=sample('Mineral' if texture=='Corpus' else 'Cavity',-1584,1583,raw=True)
            arm=node('SeparateColor',-1178,1542)
            wire(arm.inputs[0],features)
            rough=arithmetic('ADD',rough-.238,arithmetic('MULTIPLY',arm.outputs[1],.302,-786,1312),-421,1193)
            rgb=mix('MULTIPLY',.397,rgb,arm.outputs[0],49,727)
        rough=arithmetic('SUBTRACT',rough,arithmetic('MULTIPLY',damp,.426,-357,941),-102,1270)
        # Fine grain is offset in height, separate from the scanned normal.
        # A wet sheen follows direct and wind-driven rain exposure.
        bump=node('Bump',236,-515)
        bump.inputs['Strength'].default_value=.481
        bump.inputs['Distance'].default_value=.258
        wire(bump.inputs['Height'],stone)
        wire(bump.inputs['Normal'],n.outputs[0])
        wire(inputs['Normal'],bump.outputs[0])
        wire(inputs['Coat Weight'],arithmetic('MULTIPLY',damp,.297,274,1269))
        inputs['Coat Roughness'].default_value=.247
        inputs['Coat IOR'].default_value=1.334
    if glow:
        if texture=='Rose':
            split=node('SeparateColor',-643,22)
            wire(split.inputs[0],tex)
            gate=arithmetic('SUBTRACT',split.outputs[0],split.outputs[2],-376,19)
            glow=arithmetic('MULTIPLY',glow,arithmetic('MAXIMUM',gate,0.,-148,12),255,28)
        if texture:
            wire(inputs['Emission Strength'],arithmetic('MULTIPLY',glow,settings.get('glass',1.6),573,47))
        else:
            inputs['Emission Strength'].default_value=glow
        wire(inputs['Emission Color'],rgb)
    wire(inputs['Roughness'],rough)
    wire(inputs['Base Color'],rgb)

for key,skin in SKINS.items():
    if key in bpy.data.materials:
        coat(key,skin)


def point_at(ob,target):
    ob.rotation_euler=(Vector(target)-ob.location).to_track_quat('-Z','Y').to_euler()

def lamp(name,kind,position,towards,power,colour,size):
    bulb=bpy.data.lights.new(name,kind)
    bulb.color=colour
    if kind=='SUN':
        bulb.angle=radians(size)
        bulb.energy=power
    else:
        # Set coordinates in centimetres, intensity specified in metres.
        bulb.energy=power*1.e4
        if kind=='AREA':
            bulb.shape='DISK'
            bulb.size=size
        else:
            bulb.shadow_soft_size=size
    ob=bpy.data.objects.new(name,bulb)
    scene.collection.objects.link(ob)
    ob.location=position
    if towards:
        point_at(ob,towards)

az,alt=lens['moon']
lamp('Moon','SUN',(-sin(az)/tan(alt),cos(az)/tan(alt),1),(0,0,0),
     settings.get('moon',2.71),(.482,.685,1.),1.15)
lamp('Sky break','SUN',(-2.51,-.698,1.23),(0,0,0),
     settings.get('rake',1.33),(.457,.618,1.),5.69)
lamp('Snow','SUN',(.56,-.91,-.84),(0,0,0),
     .107,(.391,.487,.847),31.)
lamp('Opening between clouds','AREA',(-882.,115.,1410.),(157.,797.,491.),
    211.,(.381,.587,1.),568.)
lamp('Glow over forecourt','AREA',(951.,340.,385.),(51.,886.,266.),
    67.,(.427,.612,1.),377.)
lamp('Wheel reflection','AREA',(-134.,718.,431.),(12.,922.,621.),
    27.,(1.,.492,.177),273.)
for side in (-1,1):
    c=(1.,.331,.072)
    lamp('Footlights','POINT',(side*151.,764.,-66.),None,7.3,c,18.)
    lamp('Pediment','POINT',(side*329.,783.,-11.),None,2.71,c,7.)
    lamp('Gargoyle','POINT',(side*565.,775.,-19.),None,2.04,c,6.6)
    lamp('Spire return','AREA',(side*719.,741.,751.),(side*377.,873.,429.),29.,
         (.487,.697,1.),105.)
    lamp('Flank','AREA',(side*953.,1160.,353.),(side*837.,1388.,491.),31.,
         (.814,.528,.318) if side<0 else (.278,.447,.817),237.)
    lamp('Lancet','POINT',(side*457.,835.,170.),None,5.6,
         (1.,.387,.109) if side<0 else (.614,.702,1.),44.)
for i,(x,y,z) in enumerate(manifest['lamps']):
    lamp('Taper %02d'%i,'POINT',(x,y-2.,z+2.),None,.695 if y>758 else 1.12,
         (1.,.291,.051),3.21)
cam=bpy.data.cameras.new('Survey')
cam.sensor_fit='HORIZONTAL'
cam.clip_start=1.
cam.clip_end=54000.
eye=bpy.data.objects.new('Negative',cam)
scene.collection.objects.link(eye)
scene.camera=eye
for i in settings.get('frames',range(len(lens['frames']))):
    exposure=lens['frames'][i]
    eye.location=exposure['eye']
    point_at(eye,exposure['look'])
    cam.angle=radians(exposure['fov'])
    scene.render.filepath=str(base/('%04d.png'%i))
    print('Exposure',i,scene.render.filepath,flush=True)
    bpy.ops.render.render(write_still=True)
