# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Assemble the Unreal Engine level, light it and author the Sequencer tracks."""
import json
from math import atan2, degrees, hypot, sin, cos, tan, radians
from pathlib import Path
import traceback

import unreal as u

ROOT=Path(u.Paths.convert_relative_path_to_full(u.Paths.project_dir())).resolve().parent
manifest=json.loads((ROOT/'geo'/'set.json').read_text())
LIB=u.EditorAssetLibrary
TOOLS=u.AssetToolsHelpers.get_asset_tools()
FOLDER='/Game/West'
CFG=ROOT/'camera'/'lens.json'
actors=u.get_editor_subsystem(u.EditorActorSubsystem)
scenes=u.EditorLoadingAndSavingUtils
settings=json.loads(CFG.read_text()) if CFG.exists() else {}
spec=settings.get('scene','Courtyard')
negative=settings.get('take','Plate')
width,height=settings.get('size',[1424,1104])
frames=settings.get('frames',[dict(eye=[0,-1150,334],look=[0,1000,686],fov=74.)])
n=len(frames)


def tell(*args):
    u.log('POLARIS '+' '.join(map(str,args)))


def attrs(ob,**kwargs):
    for k,v in kwargs.items():
        ob.set_editor_property(k,v)
    return ob


def at(x,y,z):
    return u.Vector(x,-y,z)


def turn(x,y,z):
    return u.Rotator(roll=0.,pitch=degrees(atan2(z,hypot(x,y))),yaw=degrees(atan2(-y,x)))


def sight(origin,target):
    return turn(*(q-p for p,q in zip(origin,target)))


def spawn(kind,label,pt,rot=None):
    actor=actors.spawn_actor_from_class(kind,at(*pt),rot or u.Rotator())
    actor.set_actor_label(label)
    return actor


def mobile(component):
    component.set_mobility(u.ComponentMobility.MOVABLE)
    return component


leaves={}

def set_up():
    assets=json.loads((ROOT/'geo'/'assets.json').read_text())
    for entry in manifest['parts']:
        label=entry['name']
        masked=label in settings.get('hide',[])
        mesh=LIB.load_asset(assets[label])
        if not mesh:
            raise RuntimeError('No mesh for '+label)
        ob=spawn(u.StaticMeshActor,label,(0.,0.,0.))
        c=mobile(ob.get_component_by_class(u.StaticMeshComponent))
        c.set_static_mesh(mesh)
        if label in ('LeftDoor','RightDoor'):
            leaves[-1 if label=='LeftDoor' else 1]=ob
        # Keep the moving foreground present for light transport, even
        # where the closer camera re-exposes it in a separate pass.
        c.set_cast_shadow(label!='Wicks')
        if masked:
            attrs(c,cast_hidden_shadow=label!='Wicks')
            c.set_hidden_in_game(True)
            ob.set_actor_hidden_in_game(True)
        tell(label,ob.get_actor_bounds(False))


def light_values(comp,power,colour,cast):
    mobile(comp)
    comp.set_light_color(u.LinearColor(*colour,1.))
    comp.set_intensity(power)
    comp.set_cast_shadows(cast)
    return comp


def sun(name,direction,colour,power,size,cast=True):
    lamp=spawn(u.DirectionalLight,name,(0.,0.,2000.),turn(*direction))
    c=light_values(lamp.get_component_by_class(u.DirectionalLightComponent),power,colour,cast)
    attrs(c,light_source_angle=size,dynamic_shadow_distance_movable_light=18540.,
          dynamic_shadow_cascades=5,cascade_distribution_exponent=2.72,
          shadow_bias=.232,shadow_slope_bias=.36,shadow_sharpen=.137,
          contact_shadow_length_in_ws=True,contact_shadow_length=10.7)
    return lamp


def architectural(v):
    x,y,z=v
    return (x*3.2,943.+(y-943.)*3.2,(z+166.)*3.2-166.)

def practical(name,xyz,power,colour,radius,source=4.,cast=True):
    if name.startswith(('Rose spill','Gallery ','Belfry ','Lower spout','Mullion','Chapter house','Cornice')):
        xyz=architectural(xyz)
        power*=10.24
        radius*=3.2
        source*=3.2
    actor=spawn(u.PointLight,name,xyz)
    light=actor.get_component_by_class(u.PointLightComponent)
    mobile(light)
    light.set_intensity_units(u.LightUnits.CANDELAS)
    light_values(light,power,colour,cast)
    attrs(light,attenuation_radius=radius,source_radius=source,
          soft_source_radius=source*.73,shadow_bias=.286,shadow_slope_bias=.49,
          shadow_resolution_scale=1.18 if radius>147. else .49)
    return actor


def graze(name,foot,target,power,tint,angle,radius,aperture):
    # Shielded uplights hidden below a stringcourse. Use a finite
    # source so the shadow opens up as it falls away from the carving.
    if not name.startswith('Close '):
        foot=architectural(foot)
        target=architectural(target)
        power*=10.24
        radius*=3.2
        aperture*=3.2
    actor=spawn(u.SpotLight,name,foot,sight(foot,target))
    c=mobile(actor.get_component_by_class(u.SpotLightComponent))
    c.set_intensity_units(u.LightUnits.CANDELAS)
    light_values(c,power,tint,True)
    attrs(c,inner_cone_angle=angle*.271,outer_cone_angle=angle,
          attenuation_radius=radius,source_radius=aperture,
          soft_source_radius=aperture*.91,shadow_bias=.231,
          shadow_slope_bias=.48,shadow_resolution_scale=1.33,
          contact_shadow_length_in_ws=True,contact_shadow_length=6.4)


def light():
    # The photographed moon sits west of north and 1.053 radians
    # above the horizon. Trace its rim light over the crest towards
    # the camera. The western sky supplies the cool return on the face.
    azimuth,altitude=settings.get('moon',[.273,1.053])
    sun('Moon',(sin(azimuth)/tan(altitude),-cos(azimuth)/tan(altitude),-1.),
        (.463,.654,1.),5.78,.82)
    sun('Western sky',(1.831,.481,-.671),(.637,.774,1.),2.57,3.34)
    sun('Off the snow',(-.56,.91,.84),(.423,.522,.702),.314,19.)
    sun('Haze',(-.36,.93,-.69),(.534,.657,.853),.181,23.)
    # Each source has its own shadow volume, all the way down to
    # the twenty-four warm pools from the votives and lanterns.
    for i,(x,y,z) in enumerate(manifest['lamps']):
        practical('Taper %02d'%i,(x,y-4.,z+2.4),.685 if y<758 else .324,
                  (1.,.308,.062),136.,3.6)
    practical('Rose spill',(0.,873.,627.),8.62,(1.,.408,.142),343.,68.)
    practical('Cornice',(-122.,550.,512.),31.,(.326,.505,.945),879.,162.,True)
    for side in [-1,1]:
        practical('Porch '+str(side),(side*135.,763.,-74.),3.67+side*.24,
                  (1.,.431,.155),364.,20.7,True)
        practical('Reredos '+str(side),(side*237.,701.,51.),1.01,
                  (1.,.467,.217),270.,18.2)
        practical('Gallery '+str(side),(side*450.,876.,179.),1.84,
                  (1.,.286,.078) if side<0 else (.467,.623,1.),287.,30.)
        practical('Belfry '+str(side),(side*458.,891.,551.),1.19,
                  (1.,.372,.111),248.,32.)
        for i,(x,y,z) in enumerate([(347.,756.,-17.),(570.,756.,-17.),(712.,1027.,144.)]):
            practical('Vesper %d %d'%(side,i),(side*x,y,z),1.12+side*.102,
                      (1.,.293,.061),224.,6.45)
        # Grazing light catches the wet edge of the gargoyles. There
        # is an amber return from each lancet below the moonlit upper lip.
        practical('Lower spout '+str(side),(side*365.,765.,135.),.518,
                  (1.,.452,.198),231.,13.7,True)
        practical('Mullion '+str(side),(side*489.,831.,341.),2.1,
                  (1.,.477,.216),312.,32.)
        practical('Porch crest '+str(side),(side*183.,703.,291.),1.72,
                  (.447,.627,1.),224.,33.)
        practical('Belfry rim '+str(side),(side*631.,802.,886.),4.2,
                  (.367,.534,1.),416.,38.)
        practical('Chapter house '+str(side),(side*902.,1041.,214.),16.51,
                  (.541,.676,1.),612.,66.)

    # The bell gallery, tympanum and chapel were built in different
    # centuries. Light only their reveals. Leave the upper louvres
    # almost black and stagger the levels on opposite sides.
    ochre=(1.,.547,.273)
    alabaster=(1.,.772,.538)
    for s in (-1.,1.):
        left=s<0
        def rake(key,xyz,focus,strength,colour,cone,distance,soft):
            graze(key+(' west' if left else ' east'),(s*xyz[0],*xyz[1:]),
                  (s*focus[0],*focus[1:]),strength,colour,cone,distance,soft)
        rake('Watch',(397,747,38),(387,919,402),18 if left else 13,ochre,34,694,15)
        rake('Outer drip',(633,818,114),(538,918,531),49 if left else 15,alabaster,32,651,24)
        rake('Inner arcade',(227,758,279),(261,941,659),19 if left else 7,
             (1.,.675,.419) if left else (.529,.732,1.),21,587,16)
        rake('Belfry reveal',(459,788,653),(400,939,996),38 if left else 12,
             alabaster,24,373,7)
        rake('Dormer',(524,759,992),(475,963,1261),51 if left else 28,ochre,29,418,11)
        rake('Leading edge',(557,718,-119),(538,941,306),29 if left else 13,ochre,39,652,31)
    graze('Gallery',(-151.,780.,799.),(61.,956.,942.),11.,(1.,.626,.379),51.,468.,23.)
    graze('Rose light',(-211.,593.,518.),(14.,913.,649.),25.,(1.,.719,.488),54.,635.,64.)
    graze('Spire frost',(-452.,546.,1352.),(15.,1396.,1756.),147.,(.46,.748,1.),19.,1713.,65.)
    graze('Apse frost',(1013.,434.,512.),(485.,948.,977.),186.,(.547,.71,1.),23.,1087.,31.)


    # Each side of the older western vestibule has its own practicals.
    # A low amber graze picks out the relief against the colder transept.
    for s in (-1.,1.):
        west=s<0
        graze('Close quoin '+str(s),(s*426.,565.,-75.),(s*397.,815.,365.),
              26. if west else 11.,(1.,.386,.123),32.,738.,14.)
        graze('Close gallery '+str(s),(s*584.,506.,689.),(s*134.,835.,1324.),
              82. if west else 43.,(1.,.638,.312) if west else (.365,.592,1.),36.,1256.,41.)
        practical('Close low light '+str(s),(s*519.,762.,108.),3.48,
                  (1.,.371,.129) if west else (.468,.744,1.),353.,32.)
        # Each pool belongs to a particular recess. Bounce from the
        # gallery reads gently across its vault, never across the aisle.
        graze('Close portico '+str(s),(s*208.,677.,112.),(s*85.,764.,726.),
              17. if west else 10.,(1.,.602,.322),25.,896.,28.)
        graze('Close sentinel '+str(s),(s*629.,417.,66.),(s*983.,515.,783.),
              62. if west else 38.,(.444,.671,1.),24.,1196.,37.)
        graze('Close shutter '+str(s),(s*857.,344.,665.),(s*1172.,1031.,2037.),
              172. if west else 76.,(1.,.563,.29),23.,2024.,67.)
        # A warm return off the sills and cool grazing light from the
        # oculus describe the same arch, capitals, niches and lintel.
        graze('Close corbel '+str(s),(s*219.,695.,-83.),(s*258.,779.,109.),
              3.82 if west else 2.7,(1.,.451,.201),33.,329.,22.)
        graze('Close archivolt '+str(s),(s*291.,693.,502.),(s*107.,862.,244.),
              10.8 if west else 13.2,(.514,.702,1.),39.,522.,34.)
        north=1976.6 if west else 2555.8
        for j in (-1,1):
            practical('Arcade '+str(s)+' '+str(j),
                      (s*3084.8+j*268.,north-143.,342. if j==1 else 219.),
                      (39. if west else 18.)*(1. if j==1 else .52),
                      (1.,.386,.133),788.,58.)
        graze('Close ambulatory '+str(s),(s*3724.,north-664.,61.),
              (s*3100.,north-147.,1811.),527. if west else 229.,
              (.546,.72,1.),21.,2359.,96.)
        graze('Close wing '+str(s),(s*3683.,2746.,913.),(s*1936.,4312.,2494.),
              1336. if west else 476.,(.33,.589,1.),38.,3817.,154.)
    # Cold fill from the open approach grazes the windward pier.
    # Deliberately keep its lit area off the timber and the votives.
    graze('Snow return',(-483.,418.,-31.),(-358.,761.,124.),7.92,
          (.467,.631,.914),26.,598.,41.)
    graze('Crown rake',(-271.,578.,186.),(23.,851.,359.),9.12,
          (.803,.731,.581),34.,568.,29.)
    practical('Upper rebate',(17.,784.,222.),1.64,(.526,.635,.793),248.,47.)
    graze('Close silver edge',(-1014.,101.,438.),(0.,833.,736.),76.,
          (.628,.774,1.),31.,1989.,92.)
    graze('Close deep light',(-325.,444.,311.),(48.,833.,553.),8.31,
          (1.,.703,.395),36.,891.,21.)


def post_process(c):
    pp=c.get_editor_property('post_process_settings')
    values={
        'auto_exposure_method':u.AutoExposureMethod.AEM_MANUAL,
        'auto_exposure_bias':settings.get('exposure',0.),
        'auto_exposure_apply_physical_camera_exposure':False,
        'bloom_intensity':settings.get('bloom',.22),
        'bloom_threshold':.78,
        'lens_flare_intensity':0.,
        'vignette_intensity':0.,
        'motion_blur_amount':settings.get('shutter',0.),
        'ambient_occlusion_intensity':1.08,
        'ambient_occlusion_radius':68.,
        'ambient_occlusion_power':1.91,
        'ambient_occlusion_quality':100.,
        'color_saturation':u.Vector4(1.,1.,1.,.9849),
        'color_contrast':u.Vector4(1.,1.,1.,.984),
        'film_slope':.887,
        'film_toe':.489
    }
    for name,value in values.items():
        try:
            pp.set_editor_property('override_'+name,True)
            pp.set_editor_property(name,value)
        except Exception as e:
            tell('Unsupported',name,str(e))
    attrs(c,post_process_settings=pp,post_process_blend_weight=1.)


def prepare_asset(key,kind,factory):
    path=FOLDER+'/'+key
    if LIB.does_asset_exist(path):
        return LIB.load_asset(path)
    return TOOLS.create_asset(key,FOLDER,kind,factory())


def key_transform(binding,keys):
    track=binding.add_track(u.MovieScene3DTransformTrack)
    section=track.add_section()
    section.set_range(-2,n+2)
    channels=section.get_all_channels()
    for i,pt in enumerate(keys):
        loc=at(*pt['eye'])
        rot=sight(pt['eye'],pt['look'])
        values=(loc.x,loc.y,loc.z,rot.roll,rot.pitch,rot.yaw,1.,1.,1.)
        for ch,v in zip(channels,values):
            ch.add_key(u.FrameNumber(i),v,interpolation=u.MovieSceneKeyInterpolation.LINEAR)


def door_tracks(seq):
    # Rotate the original FBX about its physical rear arris. UE takes
    # Y towards the viewer, hence opposite signed yaw for the two pins.
    door=settings.get('door')
    if not door:
        return
    for s,ob in leaves.items():
        binding=seq.add_possessable(ob)
        track=binding.add_track(u.MovieScene3DTransformTrack)
        section=track.add_section()
        section.set_range(-2,n+2)
        channels=section.get_all_channels()
        x,y=door['pin']*s,-door['face']-door['back']
        for i,frame in enumerate(frames):
            yaw=frame.get('leaves',[0.,0.])[int(s>0)]*s
            c,b=cos(yaw),sin(yaw)
            values=(x*(1.-c)+y*b,y*(1.-c)-x*b,0.,0.,0.,degrees(yaw),1.,1.,1.)
            for channel,value in zip(channels,values):
                channel.add_key(u.FrameNumber(i),value,interpolation=u.MovieSceneKeyInterpolation.LINEAR)
        tell('Door track',s,x,y,len(frames))


def lens():
    start=frames[0]
    camera=spawn(u.CineCameraActor,'Winter',start['eye'],sight(start['eye'],start['look']))
    lens=camera.get_cine_camera_component()
    filmback=u.CameraFilmbackSettings()
    attrs(filmback,sensor_width=36.,sensor_height=36.*height/width)
    focus=u.CameraFocusSettings()
    attrs(focus,focus_method=u.CameraFocusMethod.DISABLE)
    attrs(lens,filmback=filmback,focus_settings=focus,constrain_aspect_ratio=False)
    lens.set_editor_property('current_focal_length',18./tan(.5*radians(start['fov'])))
    post_process(lens)
    return camera


def sequence(camera):
    seq=prepare_asset(negative,u.LevelSequence,u.LevelSequenceFactoryNew)
    for track in seq.get_tracks():
        seq.remove_track(track)
    # Removing a parent can also unbind its child components.
    while seq.get_bindings():
        seq.get_bindings()[-1].remove()
    seq.set_display_rate(u.FrameRate(60,1))
    seq.set_playback_start(0)
    seq.set_playback_end(n)
    binding=seq.add_possessable(camera)
    key_transform(binding,frames)
    door_tracks(seq)
    if any(pt['fov']!=frames[0]['fov'] for pt in frames):
        component=seq.add_possessable(camera.get_cine_camera_component())
        component.set_parent(binding)
        track=component.add_track(u.MovieSceneFloatTrack)
        track.set_property_name_and_path('CurrentFocalLength','CurrentFocalLength')
        sec=track.add_section()
        sec.set_range(-2,n+2)
        ch=sec.get_all_channels()[0]
        for i,pt in enumerate(frames):
            ch.add_key(u.FrameNumber(i),18./tan(.5*radians(pt['fov'])),
                       interpolation=u.MovieSceneKeyInterpolation.LINEAR)
    cut=seq.add_track(u.MovieSceneCameraCutTrack).add_section()
    cut.set_camera_binding_id(seq.get_binding_id(binding))
    cut.set_range(0,n)
    LIB.save_loaded_asset(seq,only_if_is_dirty=False)
    tell('Sequence saved',negative,n)


def movie():
    config=prepare_asset(negative+'Config',u.MoviePipelinePrimaryConfig,u.MoviePipelinePrimaryConfigFactory)
    find=config.find_or_add_setting_by_class
    target=ROOT/'prints'/negative
    target.mkdir(parents=True,exist_ok=True)
    out=find(u.MoviePipelineOutputSetting)
    attrs(out,output_directory=u.DirectoryPath(str(target)),file_name_format='{frame_number}',
          output_resolution=u.IntPoint(width,height),zero_pad_frame_numbers=4,
          use_custom_frame_rate=True,output_frame_rate=u.FrameRate(60,1),
          override_existing_output=True,flush_disk_writes_per_shot=True)
    find(u.MoviePipelineDeferredPassBase)
    find(u.MoviePipelineImageSequenceOutput_PNG)
    attrs(find(u.MoviePipelineAntiAliasingSetting),override_anti_aliasing=True,
          anti_aliasing_method=u.AntiAliasingMethod.AAM_NONE,
          spatial_sample_count=settings.get('samples',4),temporal_sample_count=1,
          render_warm_up_count=2,engine_warm_up_count=8)
    LIB.save_loaded_asset(config,only_if_is_dirty=False)
    tell('MRQ',width,height,'settings saved')


def run():
    world=scenes.new_blank_map(False)
    set_up()
    light()
    camera=lens()
    if not scenes.save_map(world,FOLDER+'/'+spec):
        raise RuntimeError('Could not save level')
    tell('Level saved',spec)
    sequence(camera)
    movie()
    tell('Ready for photography')


try:
    run()
except Exception:
    u.log_error(traceback.format_exc())
    raise
