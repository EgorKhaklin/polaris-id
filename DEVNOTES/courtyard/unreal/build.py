# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Run inside Unreal Editor. Build the digital set from the Blender negative."""
import json
from pathlib import Path
import sys
import traceback

import unreal as u

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from materials import SKINS, MAPS

ROOT=Path(u.Paths.convert_relative_path_to_full(u.Paths.project_dir())).resolve().parent
FOLDER='/Game/West'
lib=u.EditorAssetLibrary
tools=u.AssetToolsHelpers.get_asset_tools()
editing=u.MaterialEditingLibrary
manifest=json.loads((ROOT/'geo'/'set.json').read_text())
finish=ROOT/'geo'/'finish.json'
measured=finish.exists() and json.loads(finish.read_text())['microfacets']
flags=set(u.SystemLibrary.get_command_line().lower().split())


def tell(*args):
    u.log('POLARIS '+' '.join(map(str,args)))


def attrs(ob,**kwargs):
    for k,value in kwargs.items():
        ob.set_editor_property(k,value)
    return ob


def import_one(path,folder,options=None):
    task=attrs(u.AssetImportTask(),filename=str(path),destination_path=FOLDER+'/'+folder,
               destination_name=path.stem,automated=True,save=False,replace_existing=True,
               replace_existing_settings=True)
    if options:
        task.set_editor_property('options',options)
    tools.import_asset_tasks([task])
    found=task.get_objects()
    if not found:
        raise RuntimeError('No assets imported for '+str(path))
    return found[0]


def build_texture(key,is_normal):
    name='T_'+key+('_N' if is_normal else '')
    asset=FOLDER+'/Maps/'+name
    if lib.does_asset_exist(asset) and '-refreshmaps' not in flags:
        return lib.load_asset(asset)
    tex=import_one(ROOT/'texture'/(name+'.png'),'Maps')
    if is_normal:
        attrs(tex,compression_settings=u.TextureCompressionSettings.TC_NORMALMAP,
              flip_green_channel=True,srgb=False)
    else:
        attrs(tex,compression_settings=u.TextureCompressionSettings.TC_DEFAULT,srgb=True)
    if key=='Cavity':
        attrs(tex,srgb=False,compression_settings=u.TextureCompressionSettings.TC_MASKS)
    if key in ('Bedrock','Cavity'):
        attrs(tex,max_texture_size=8192)
    attrs(tex,never_stream=True)
    lib.save_loaded_asset(tex,only_if_is_dirty=False)
    tell('Map',name,tex.get_name())
    return tex


def build_material(key,maps):
    name='M_'+key
    dest=FOLDER+'/Materials'
    path=dest+'/'+name
    if lib.does_asset_exist(path):
        mat=lib.load_asset(path)
        if '-refreshmats' not in flags and not changed_mats:
            return mat
        editing.delete_all_material_expressions(mat)
    else:
        mat=tools.create_asset(name,dest,u.Material,u.MaterialFactoryNew())
    attrs(mat,two_sided=True)
    tint,rough,metallic,texture,glow,_=SKINS[key]
    def node(cls,x,y,**kwargs):
        kind=getattr(u,'MaterialExpression'+cls)
        return attrs(editing.create_material_expression(mat,kind,x,y),**kwargs)
    def value(val,x,y):
        if type(val) is tuple:
            return node('Constant3Vector',x,y,constant=u.LinearColor(*val,1.))
        return node('Constant',x,y,r=float(val))
    def link(a,b,slot,output=''):
        if not editing.connect_material_expressions(a,output,b,slot):
            raise RuntimeError('Connection to '+slot+' failed on '+str(b))
    def output(a,channel):
        if not editing.connect_material_property(a,'',getattr(u.MaterialProperty,'MP_'+channel)):
            raise RuntimeError('Material socket '+channel+' failed')
    def op(fn,a,b,x,y,channel=''):
        n=node(fn,x,y)
        link(a,n,'A',channel)
        link(b,n,'B')
        return n
    def mul(a,b,x,y):
        return op('Multiply',a,b,x,y)
    def sample(tex,n,y,masks=False):
        t=u.MaterialSamplerType
        return node('TextureSample',-1590,y,texture=tex,
                    sampler_type=t.SAMPLERTYPE_NORMAL if n else (t.SAMPLERTYPE_MASKS if masks else t.SAMPLERTYPE_COLOR))
    colour=value(tint,-1020,-610)
    if texture:
        diffuse=sample(maps[texture][0],False,-420)
        colour=mul(colour,diffuse,-735,-355)
        if len(maps[texture])>1:
            normal=sample(maps[texture][1],True,723)
            output(normal,'NORMAL')
    relief=value(rough,-370,-16)
    if texture=='Corpus':
        # The roughness and occlusion channels were acquired with the
        # normal map. Use the same coordinates all the way to the gargoyle.
        # Fold a much finer limestone bed into the quarry surface.
        # Each block already has its own bedding angle and cut. The
        # second scan has a different extent so motifs cannot align.
        chalk=sample(maps['Chalk'][0],False,-1117)
        link(node('TextureCoordinate',-1911,-1369,u_tiling=1.887,v_tiling=1.887),chalk,'UVs')
        depth=op('Add',value((.593,.536,.517),-1350,-1043),
                 mul(chalk,value((1.31,1.33,1.47),-1512,-1181),-1271,-1286),
                 -932,-1109)
        colour=mul(colour,depth,-657,-1012)
        features=sample(maps['Mineral'][0],False,-814)
        pits=op('Multiply',features,value(.52,-1193,-737),-965,-802,'R')
        amount=op('Add',pits,value(.48,-951,-611),-706,-715)
        colour=mul(colour,amount,-425,-574)
        pores=op('Multiply',features,value(.34,-1172,-196),-897,-103,'G')
        relief=op('Add',pores,value(rough-.194,-736,-51),-385,-63)
    if texture=='Bedrock':
        # The three channels of the capture share a single tangent basis.
        # Preserve the wet return in occluded corners instead of painting
        # it on the face. A shallow wash cools exposed limestone below snow.
        mineral=sample(maps['Cavity'][0],False,112,True)
        occlusion=op('Multiply',mineral,value(.362,-1493,-756),-1163,-708,'R')
        colour=mul(colour,op('Add',occlusion,value(.638,-1235,-557),-970,-485),-404,-701)
        pores=op('Multiply',mineral,value(.429,-1110,226),-843,189,'G')
        relief=op('Add',pores,value(rough-.328,-695,-194),-541,-165)
        chalk=sample(maps['Chalk'][0],False,-1386)
        link(node('TextureCoordinate',-1810,-1374,u_tiling=8.277,v_tiling=8.277),chalk,'UVs')
        grain=op('Add',value((.718,.746,.73),-1180,-984),
                 mul(chalk,value((.984,.988,1.08),-1380,-1132),-1091,-1285),-906,-994)
        # Aged lime dust beds the replacements into the parent rock.
        # A shared, unbroken layer of fines compresses the range of
        # individual scan albedos, preserving grain and dark joints.
        coarse=mul(mul(colour,grain,-695,-827),value(.573,-655,-1265),-513,-975)
        fines=op('Add',value((.091,.088,.086),-1242,-1684),
                 mul(chalk,value((.207,.238,.277),-1364,-1517),-1147,-1447),-925,-1446)
        colour=op('Add',coarse,mul(fines,value(tint,-904,-1685),-717,-1561),-414,-1145)
    if texture=='Bedrock' or key in ('Stone','StoneWarm','StoneCold','Chisel','Patina','Lime','Rib',
               'Distressed','Mortar','Copper','Shingle','Bronze','Gold','Iron','Hoarfrost','Snow',
               'Stephens','Keystone','Ground','Oak','Lantern'):
        # Red is cosine-weighted contact visibility. Green and blue store
        # square roots of diffuse sky and glass irradiance. Decode before
        # summing the indirect term with the direct shadowed lights.
        transfer=node('VertexColor',-1930,903)
        def linear(channel,y):
            fn=node('Multiply',-1701,y)
            for slot in ('A','B'):
                link(transfer,fn,slot,channel)
            return fn
        access=op('Multiply',transfer,value(.68,-1674,520),-1487,476,'R')
        scale=op('Add',access,value(.32,-1123,317),-908,352)
        cool=mul(linear('G',794),value((.064,.106,.179),-1538,1047),-1345,796)
        warm=mul(linear('B',1091),value((.64,.265,.091),-1553,1219),-1339,1056)
        incoming=op('Add',cool,warm,-988,885)
        output(mul(colour,incoming,-646,986),'EMISSIVE_COLOR')
        colour=mul(colour,scale,-362,-509)
        if texture in ('Corpus','Ashlar','Bedrock'):
            # Capillary water changes the diffuse reflectance, darkens
            # the pores and gives wet edges a tighter specular peak.
            wet=op('Multiply',transfer,value(.341,-1842,-832),-1704,-1064,'A')
            absorption=op('Subtract',value(1.,-1416,-1276),wet,-1228,-1112)
            colour=mul(colour,absorption,-219,-627)
            wet=op('Multiply',transfer,value(.267,-1052,-1296),-928,-1138,'A')
            relief=op('Max',op('Subtract',relief,wet,-239,-93),value(.247,-211,-157),-124,-85)
        if measured:
            # The second UV set holds the integrated specular response
            # and normal variance of the displaced mineral facets.
            uv=node('TextureCoordinate',-1826,1596,coordinate_index=1)
            def channel(r,g,y):
                m=node('ComponentMask',-1599,y,r=r,g=g,b=False,a=False)
                link(uv,m,'')
                return m
            lost=channel(True,False,1517)
            spread=channel(False,True,1712)
            slope=mul(spread,value(1./12.,-1549,1903),-1250,1780)
            square=mul(relief,relief,-960,1662)
            width=node('SquareRoot',-692,1621)
            link(op('Add',square,slope,-872,1755),width,'')
            relief=op('Min',width,value(.984,-528,1796),-421,1609)
            peak=op('Subtract',value(.534,-1190,1449),
                    mul(lost,value(.314,-1568,1315),-1312,1396),-857,1388)
            output(peak,'SPECULAR')
    output(colour,'BASE_COLOR')
    output(value(metallic,-370,-131),'METALLIC')
    output(relief,'ROUGHNESS')
    if glow:
        emission=value(glow,-730,594)
        if texture in ('Vigil','Cycle','Clerestory','NorthLights'):
            # Transmission is encoded in the leaded glass. Keep cobalt
            # and silver, including the blue pieces in the eastern aisle.
            emission=mul(emission,value((1.,.953,.89),-915,722),-613,608)
        elif texture:
            # Clear, cold lead and mortar stay unlit. Only the amber panes
            # transmit warm light. The exposed edge remains legible at night.
            transmission=node('Subtract',-1260,300)
            link(diffuse,transmission,'A','R')
            link(diffuse,transmission,'B','B')
            gate=op('Max',transmission,value(0,-1240,465),-1002,364)
            emission=mul(gate,emission,-706,368)
        output(mul(colour,emission,-389,256),'EMISSIVE_COLOR')
    # A batch import can run without an RHI. Metal compiles the saved graph
    # on the first full editor load.
    if '-nullrhi' not in flags:
        editing.recompile_material(mat)
    lib.save_loaded_asset(mat,only_if_is_dirty=False)
    tell('Surface',name)
    return mat


def build_mesh(part,materials):
    key=part['name']
    # Reimport retains stale material slots on an existing FBX. Only
    # reuse a package while the set of imported bindings is unchanged.
    folder='Vaults/'+sha256('/'.join(part['slots']).encode()).hexdigest()[:12]
    path=FOLDER+'/'+folder+'/'+key
    fabric[key]=path
    if (lib.does_asset_exist(path) and '-refreshmesh' not in flags
            and last.get(key)==fingerprint[key]):
        mesh=lib.load_asset(path)
    else:
        options=attrs(u.FbxImportUI(),automated_import_should_detect_type=False,
                      import_as_skeletal=False,import_mesh=True,import_animations=False,
                      import_materials=False,import_textures=False,
                      mesh_type_to_import=u.FBXImportType.FBXIT_STATIC_MESH)
        attrs(options.get_editor_property('static_mesh_import_data'),
              auto_generate_collision=False,combine_meshes=True,generate_lightmap_u_vs=False,
              vertex_color_import_option=u.VertexColorImportOption.REPLACE,
              transform_vertex_to_absolute=True,convert_scene=True,convert_scene_unit=True,
              normal_import_method=u.FBXNormalImportMethod.FBXNIM_IMPORT_NORMALS)
        mesh=import_one(ROOT/'geo'/(key+'.fbx'),folder,options)
    inspector=u.get_editor_subsystem(u.StaticMeshEditorSubsystem) or u.get_default_object(u.StaticMeshEditorSubsystem)
    has_light=inspector.has_vertex_colors(mesh)
    tell('Transfer',key,has_light)
    if not has_light and b'LayerElementColor' in (ROOT/'geo'/(key+'.fbx')).read_bytes():
        raise RuntimeError('Missing diffuse transfer on '+key)
    materials_used=[]
    for i,m in enumerate(mesh.get_editor_property('static_materials')):
        n=str(m.get_editor_property('imported_material_slot_name')).split('.')[0]
        if n not in materials:
            n=str(m.get_editor_property('material_slot_name')).split('.')[0]
        if n not in materials:
            if len(part['slots'])!=1:
                raise RuntimeError('Unknown material on '+key+' '+str(m))
            n=part['slots'][0]
        mesh.set_material(i,materials[n])
        materials_used.append(n)
    box=mesh.get_bounding_box()
    tell('Mesh',key,box.min,box.max,','.join(materials_used))
    lib.save_loaded_asset(mesh,only_if_is_dirty=False)
    return mesh


def run():
    tell('Build on',u.SystemLibrary.get_engine_version(),ROOT)
    materials={}
    textures={}
    for key,pair in MAPS.items():
        textures[key]=[build_texture(key,bool(i)) for i,name in enumerate(pair) if name]
    for key in SKINS:
        materials[key]=build_material(key,textures)
    for part in manifest['parts']:
        build_mesh(part,materials)
    changes.write_text(json.dumps(fingerprint,indent=2))
    (ROOT/'geo'/'assets.json').write_text(json.dumps(fabric,indent=2))
    tell('West set ready',len(manifest['parts']),'sections')


try:
    from hashlib import sha256
    fabric={}
    changes=ROOT/'geo'/'import.json'
    last=json.loads(changes.read_text()) if changes.exists() else {}
    fingerprint={p['name']:sha256((ROOT/'geo'/(p['name']+'.fbx')).read_bytes()).hexdigest()
                 for p in manifest['parts']}
    fingerprint['palette']=sha256((HERE/'materials.py').read_bytes()+Path(__file__).read_bytes()+bytes([measured])).hexdigest()
    changed_mats=last.get('palette')!=fingerprint['palette']
    run()
except Exception:
    u.log_error(traceback.format_exc())
    raise
