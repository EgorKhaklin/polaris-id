# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The stone the reader stands on, modeled under the reader's own camera.

blender -b --factory-startup --python DEVNOTES/courtyard/ledge.py -- OUT.png [samples] [percent] [low]

One unit is one millimeter. The reader is the casework of site/reader.js,
turned nine degrees on the stone. It throws its shadow and shows in the
polish, but it is left out of the picture: the live one is drawn there.
The frame is the drawing of the reader, 1360 x 1000, with 30 percent more
at each side, 13 above and 22 below, as .ledge in reader.css. The stone runs
on past the frame, so that it ends in the dark and not at an edge.
With "low" the same flames burn low, for a card that is refused. Their
outlines stay, so that one picture can fade into the other.
"""
import math
import sys

import bpy
from mathutils import Matrix, Vector

OUT, *rest = sys.argv[sys.argv.index("--") + 1:]
SAMPLES = int(rest[0]) if rest else 220
PERCENT = int(rest[1]) if len(rest) > 1 else 100
LOW = 'low' in rest
PITCH, TURN = .9, math.radians(-9)
WIDTH, HEIGHT = 1360, 1000
LEFT, ABOVE, BELOW = .3, .13, .22
SCALE = .658 * HEIGHT / 85.6
FRONT = -190.

bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene


def material(name, color, rough, metal=0.):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = (*color, 1)
    b.inputs["Roughness"].default_value = rough
    b.inputs["Metallic"].default_value = metal
    return m


def stone():
    m = material("stone", (.05, .046, .042), .34)
    nodes, links = m.node_tree.nodes, m.node_tree.links
    b = nodes["Principled BSDF"]
    place = nodes.new("ShaderNodeTexCoord")

    def noise(scale, detail, distort=0.):
        n = nodes.new("ShaderNodeTexNoise")
        n.inputs["Scale"].default_value = scale
        n.inputs["Detail"].default_value = detail
        n.inputs["Roughness"].default_value = .62
        n.inputs["Distortion"].default_value = distort
        links.new(place.outputs["Object"], n.inputs["Vector"])
        return n.outputs["Fac"]

    def ramp(source, stops):
        r = nodes.new("ShaderNodeValToRGB")
        for i, (at, value) in enumerate(stops):
            e = r.color_ramp.elements[i] if i < 2 else r.color_ramp.elements.new(at)
            e.position = at
            e.color = (*value, 1)
        links.new(source, r.inputs["Fac"])
        return r.outputs["Color"]

    cloud = noise(.021, 9, .7)
    links.new(ramp(cloud, [(.36, (.026, .024, .023)), (.66, (.075, .067, .058))]), b.inputs["Base Color"])
    worn = noise(.055, 11)
    links.new(ramp(worn, [(.34, (.2, .2, .2)), (.7, (.47, .47, .47))]), b.inputs["Roughness"])
    grit = noise(1.3, 6)
    bump = nodes.new("ShaderNodeBump")
    bump.inputs["Strength"].default_value = .16
    bump.inputs["Distance"].default_value = .22
    links.new(grit, bump.inputs["Height"])
    links.new(bump.outputs["Normal"], b.inputs["Normal"])
    return m


def solid(name, w, h, r, z, d, look, steps=12):
    """A rounded sheet about z, as part() in reader.js."""
    ring = []
    for k in range(4):
        cx, cy = (w - r) * (1 if k in (0, 3) else -1), (h - r) * (1 if k < 2 else -1)
        for j in range(steps + 1):
            a = (k + j / steps) * math.pi / 2
            ring.append((cx + r * math.cos(a), cy + r * math.sin(a)))
    n = len(ring)
    verts = [(x, y, z + s * d / 2) for s in (-1, 1) for x, y in ring]
    faces = [tuple(reversed(range(n))), tuple(range(n, 2 * n))]
    faces += [(i, (i + 1) % n, n + (i + 1) % n, n + i) for i in range(n)]
    mesh = bpy.data.meshes.new(name)
    mesh.from_pydata(verts, [], faces)
    mesh.materials.append(look)
    thing = bpy.data.objects.new(name, mesh)
    scene.collection.objects.link(thing)
    thing.visible_camera = False
    return thing


brass = material("brass", (.72, .44, .19), .3, 1.)
dark = material("case", (.05, .05, .056), .4, .6)
glass = material("glass", (.02, .021, .026), .12)
for part in [(54, 40, 9, -15, 4, dark), (57, 43, 11, -10.8, 6.2, dark), (56.82, 42.82, 10.82, -7.52, 1.26, brass),
             (56.89, 42.89, 10.89, -4.25, 4.57, dark), (55.86, 41.86, 9.86, -1.92, .77, brass),
             (55.37, 41.37, 9.37, -1.26, 1.075, dark), (53.27, 39.27, 7.27, -.44, .88, glass)]:
    w, h, r, z, d, look = part
    solid("reader", w, h, r, z + 17, d, look).rotation_euler.z = TURN

bpy.ops.mesh.primitive_cube_add(size=1, location=(0, FRONT + 195, -30))
slab = bpy.context.object
slab.scale = (1400, 390, 60)
bpy.ops.object.transform_apply(scale=True)
slab.data.materials.append(stone())
for f in slab.data.polygons:
    f.use_smooth = False

# Candles on the same stone, to the right and behind: the light of the scene.
def burning(name, strength):
    """What a flame lights, and what the lens sees of it: cream at the heart,
    amber at the skin, and nothing at the rim. White would turn gray under the
    header."""
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    nodes, links = m.node_tree.nodes, m.node_tree.links
    nodes.clear()
    path, out = nodes.new("ShaderNodeLightPath"), nodes.new("ShaderNodeOutputMaterial")
    cast = nodes.new("ShaderNodeEmission")
    cast.inputs["Color"].default_value = (1, .3, .06, 1) if LOW else (1, .5, .17, 1)
    cast.inputs["Strength"].default_value = strength
    face = nodes.new("ShaderNodeLayerWeight")
    face.inputs["Blend"].default_value = .5
    tint = nodes.new("ShaderNodeValToRGB")
    heart, skin = tint.color_ramp.elements
    heart.position, skin.position = .18, .8
    heart.color = (1.1, .46, .1, 1) if LOW else (1.9, 1.32, .58, 1)
    skin.color = (.5, .11, .01, 1) if LOW else (1.35, .56, .1, 1)
    seen = nodes.new("ShaderNodeEmission")
    clear = nodes.new("ShaderNodeBsdfTransparent")
    rim = nodes.new("ShaderNodeValToRGB")
    rim.color_ramp.elements[0].position, rim.color_ramp.elements[1].position = .55, .97
    soft, either = nodes.new("ShaderNodeMixShader"), nodes.new("ShaderNodeMixShader")
    links.new(face.outputs["Facing"], tint.inputs["Fac"])
    links.new(face.outputs["Facing"], rim.inputs["Fac"])
    links.new(tint.outputs["Color"], seen.inputs["Color"])
    links.new(rim.outputs["Color"], soft.inputs["Fac"])
    links.new(seen.outputs["Emission"], soft.inputs[1])
    links.new(clear.outputs["BSDF"], soft.inputs[2])
    links.new(path.outputs["Is Camera Ray"], either.inputs["Fac"])
    links.new(cast.outputs["Emission"], either.inputs[1])
    links.new(soft.outputs["Shader"], either.inputs[2])
    links.new(either.outputs["Shader"], out.inputs["Surface"])
    return m


def glowing():
    """The air about a flame."""
    m = bpy.data.materials.new("glow")
    m.use_nodes = True
    nodes, links = m.node_tree.nodes, m.node_tree.links
    nodes.clear()
    face = nodes.new("ShaderNodeLayerWeight")
    face.inputs["Blend"].default_value = .5
    fall = nodes.new("ShaderNodeMath")
    fall.operation = "SUBTRACT"
    fall.inputs[0].default_value = 1
    power = nodes.new("ShaderNodeMath")
    power.operation = "POWER"
    power.inputs[1].default_value = 9
    scale = nodes.new("ShaderNodeMath")
    scale.operation = "MULTIPLY"
    scale.inputs[1].default_value = .022 if LOW else .1
    light = nodes.new("ShaderNodeEmission")
    light.inputs["Color"].default_value = (1, .4, .09, 1)
    clear, both = nodes.new("ShaderNodeBsdfTransparent"), nodes.new("ShaderNodeAddShader")
    out = nodes.new("ShaderNodeOutputMaterial")
    links.new(face.outputs["Facing"], fall.inputs[1])
    links.new(fall.outputs["Value"], power.inputs[0])
    links.new(power.outputs["Value"], scale.inputs[0])
    links.new(scale.outputs["Value"], light.inputs["Strength"])
    links.new(light.outputs["Emission"], both.inputs[0])
    links.new(clear.outputs["BSDF"], both.inputs[1])
    links.new(both.outputs["Shader"], out.inputs["Surface"])
    return m


flame, glow = burning("flame", 18 if LOW else 78), glowing()
wick = material("wick", (.012, .008, .006), .9)
wax = material("wax", (.55, .36, .19), .5)
nodes, links = wax.node_tree.nodes, wax.node_tree.links
# Wax carries the flame's light down from the rim.
place = nodes.new("ShaderNodeTexCoord")
split = nodes.new("ShaderNodeSeparateXYZ")
fall = nodes.new("ShaderNodeValToRGB")
fall.color_ramp.elements[0].color = (.012, .003, .0006, 1)
fall.color_ramp.elements[1].color = (1, .4, .1, 1)
fall.color_ramp.elements.new(.62).color = (.2, .058, .012, 1)
links.new(place.outputs["Generated"], split.inputs["Vector"])
links.new(split.outputs["Z"], fall.inputs["Fac"])
links.new(fall.outputs["Color"], nodes["Principled BSDF"].inputs["Emission Color"])
nodes["Principled BSDF"].inputs["Emission Strength"].default_value = .1 if LOW else .85


def fire(x, y, z, tall=11., lean=(0., 0.)):
    """A drop of light on z, widest below its middle, bent as it rises."""
    rings, sides, points = 22, 28, []
    for i in range(rings + 1):
        u = i / rings
        wide = 2.9 * (u + .03) ** .46 * (1 - u) ** .82 * 1.62
        for k in range(sides):
            a = math.tau * k / sides
            points.append((x + wide * math.cos(a) + lean[0] * u * u, y + wide * math.sin(a) + lean[1] * u * u, z + tall * u))
    faces = [(i * sides + k, i * sides + (k + 1) % sides, (i + 1) * sides + (k + 1) % sides, (i + 1) * sides + k)
             for i in range(rings) for k in range(sides)]
    mesh = bpy.data.meshes.new("flame")
    mesh.from_pydata(points, [], faces)
    mesh.materials.append(flame)
    mesh.polygons.foreach_set("use_smooth", [True] * len(faces))
    thing = bpy.data.objects.new("flame", mesh)
    scene.collection.objects.link(thing)
    return thing


# Few enough that each stands whole in the window, and no two alike.
for x, y, tall, r, high, lean in [(79, 86, 13, 6.8, 10.5, (-.9, .3)), (96, 95, 20, 7.6, 12.5, (.7, .5)),
                                  (99, 69, 6, 8.2, 9., (1.6, -.4)), (117, 82, 12.5, 7.8, 11.4, (-.3, .9))]:
    bpy.ops.mesh.primitive_cylinder_add(radius=r, depth=tall, location=(x, y, tall / 2), vertices=64)
    bpy.context.object.data.materials.append(wax)
    rim = bpy.context.object.modifiers.new("rim", "BEVEL")
    rim.width, rim.segments = 1., 4
    bpy.ops.mesh.primitive_cylinder_add(radius=.42, depth=4, location=(x, y, tall + 1.4), vertices=12)
    bpy.context.object.data.materials.append(wick)
    fire(x, y, tall + 1.7, high, lean)
    bpy.ops.mesh.primitive_uv_sphere_add(radius=30, location=(x + .3 * lean[0], y, tall + 6.5), segments=48, ring_count=24)
    halo = bpy.context.object
    bpy.ops.object.shade_smooth()
    halo.data.materials.append(glow)
    for ray in ("diffuse", "glossy", "transmission", "volume_scatter", "shadow"):
        setattr(halo, "visible_" + ray, False)
# One more stands out of the picture and lights the front of the stone.
fire(176, -128, 30).visible_camera = False
# And one stands beyond the last and warms the stone at the right.
far = fire(168, 92, 26, 16.)
far.visible_camera = far.visible_glossy = False

# A little of the night, from the windows at the left.
bpy.ops.object.light_add(type="AREA", location=(-260, 190, 330))
night = bpy.context.object
night.data.energy = 52000
night.data.size = 170
night.data.color = (.5, .66, 1.)
night.rotation_euler = (Vector((0, 0, 0)) - night.location).to_track_quat("-Z", "Y").to_euler()

# The same pinhole as the shader: 246 mm away, tilted back by PITCH.
bpy.ops.object.camera_add()
eye = bpy.context.object
scene.camera = eye
eye.matrix_world = Matrix.Translation((0, 0, 17)) @ Matrix.Rotation(PITCH, 4, "X") @ Matrix.Translation((0, 0, 246))
wide, high = WIDTH * (1 + 2 * LEFT), HEIGHT * (1 + ABOVE + BELOW)
eye.data.sensor_fit = "HORIZONTAL"
eye.data.sensor_width = 36
eye.data.lens = 36 * 246 * SCALE / wide
eye.data.shift_x = .5 - (LEFT + .489) / (1 + 2 * LEFT)
eye.data.shift_y = ((ABOVE + .505) * HEIGHT - high / 2) / wide
eye.data.clip_end = 5000
# In focus where the reader touches the stone. The candles are soft.
eye.data.dof.use_dof = True
eye.data.dof.focus_distance = 218
eye.data.dof.aperture_fstop = eye.data.lens * .001 / 9

scene.world = bpy.data.worlds.new("dark")
scene.world.use_nodes = True
scene.world.node_tree.nodes["Background"].inputs["Color"].default_value = (.0006, .0008, .0012, 1)
scene.render.engine = "CYCLES"
scene.cycles.samples = SAMPLES
scene.cycles.use_denoising = True
scene.cycles.sample_clamp_indirect = 6
scene.render.resolution_x, scene.render.resolution_y = round(wide), round(high)
scene.render.resolution_percentage = PERCENT
scene.view_settings.view_transform = "Standard"
scene.view_settings.gamma = 1.14
scene.render.image_settings.file_format = "PNG"
scene.render.filepath = OUT
bpy.ops.render.render(write_still=True)
