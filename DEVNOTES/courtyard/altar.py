# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The altar at the end of the nave, modeled in the photograph's own camera.

blender -b --factory-startup --python DEVNOTES/courtyard/altar.py -- OUT.png [samples]

One unit is one pixel of basilica.webp at the altar. The lens is 1,060
pixels long and sits at (836, 610), as in site/nave.js, so the render drops
into the photograph without a warp. The frame is 140 x 96 pixels from
(770, 548), exposed at twelve times that size on a transparent ground.
"""
import math
import sys

import bpy

OUT, *rest = sys.argv[sys.argv.index("--") + 1:]
SAMPLES = int(rest[0]) if rest else 160
AXIS = 839.0
FLOOR, TOP = -20.9, 15.2
CANDLES = [(13.6, 12.4), (20.4, 11.0), (27.2, 9.6), (34.0, 8.2), (45.6, 12.4)]

bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene


def material(name, color, rough=.8, metal=0., grain=0., glow=None):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    nodes, links = m.node_tree.nodes, m.node_tree.links
    b = nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = (*color, 1)
    b.inputs["Roughness"].default_value = rough
    b.inputs["Metallic"].default_value = metal
    if grain:
        place = nodes.new("ShaderNodeTexCoord")
        wear = nodes.new("ShaderNodeTexNoise")
        wear.inputs["Scale"].default_value = .34
        wear.inputs["Detail"].default_value = 9
        wear.inputs["Roughness"].default_value = .68
        ramp = nodes.new("ShaderNodeValToRGB")
        ramp.color_ramp.elements[0].position = .33
        ramp.color_ramp.elements[1].position = .72
        ramp.color_ramp.elements[0].color = (*[c * .52 for c in color], 1)
        ramp.color_ramp.elements[1].color = (*[min(1, c * 1.22) for c in color], 1)
        bump = nodes.new("ShaderNodeBump")
        bump.inputs["Strength"].default_value = grain
        bump.inputs["Distance"].default_value = .5
        links.new(place.outputs["Object"], wear.inputs["Vector"])
        links.new(wear.outputs["Fac"], ramp.inputs["Fac"])
        links.new(ramp.outputs["Color"], b.inputs["Base Color"])
        links.new(wear.outputs["Fac"], bump.inputs["Height"])
        links.new(bump.outputs["Normal"], b.inputs["Normal"])
    if glow:
        # Wax carries the flame's light down from the rim.
        place = nodes.new("ShaderNodeTexCoord")
        split = nodes.new("ShaderNodeSeparateXYZ")
        ramp = nodes.new("ShaderNodeValToRGB")
        ramp.color_ramp.elements[0].color = (*glow[0], 1)
        ramp.color_ramp.elements[1].color = (*glow[1], 1)
        ramp.color_ramp.interpolation = "EASE"
        links.new(place.outputs["Generated"], split.inputs["Vector"])
        links.new(split.outputs["Z"], ramp.inputs["Fac"])
        links.new(ramp.outputs["Color"], b.inputs["Emission Color"])
        b.inputs["Emission Strength"].default_value = 1
    return m


stone = material("stone", (.40, .355, .32), .86, 0, .6)
recess = material("recess", (.17, .145, .13), .9, 0, .5)
brass = material("brass", (.72, .43, .16), .34, 1)
wax = material("wax", (.78, .67, .5), .5, 0, 0, ((.085, .045, .018), (.72, .42, .17)))
fire = bpy.data.materials.new("fire")
fire.use_nodes = True
tree = fire.node_tree
tree.nodes.clear()
facing = tree.nodes.new("ShaderNodeLayerWeight")
facing.inputs["Blend"].default_value = .42
shade = tree.nodes.new("ShaderNodeValToRGB")
shade.color_ramp.elements[0].color = (1, .87, .56, 1)
shade.color_ramp.elements[1].color = (1, .34, .055, 1)
shade.color_ramp.elements[1].position = .93
emit = tree.nodes.new("ShaderNodeEmission")
emit.inputs["Strength"].default_value = 1.35
tree.links.new(facing.outputs["Facing"], shade.inputs["Fac"])
tree.links.new(shade.outputs["Color"], emit.inputs["Color"])
tree.links.new(emit.outputs["Emission"], tree.nodes.new("ShaderNodeOutputMaterial").inputs["Surface"])


def finish(o, m, bevel=0., smooth=False):
    o.data.materials.append(m)
    if bevel:
        edge = o.modifiers.new("edge", "BEVEL")
        edge.width, edge.segments, edge.limit_method = bevel, 3, "ANGLE"
    if smooth:
        for p in o.data.polygons:
            p.use_smooth = True
    return o


def solid(name, verts, faces, m, bevel=0., smooth=False):
    data = bpy.data.meshes.new(name)
    data.from_pydata(verts, [], faces)
    data.validate()
    o = bpy.data.objects.new(name, data)
    scene.collection.objects.link(o)
    return finish(o, m, bevel, smooth)


def block(x, z0, z1, wide, front, back, m=stone, bevel=.22, top=None):
    """An upright block. A second width makes a splayed molding."""
    a, b = wide / 2, (wide if top is None else top) / 2
    f = front + ((wide - (top or wide)) / 2 if top is not None else 0)
    v = [(x - a, front, z0), (x + a, front, z0), (x + a, back, z0), (x - a, back, z0),
         (x - b, f, z1), (x + b, f, z1), (x + b, back, z1), (x - b, back, z1)]
    return solid("block", v, [(3, 2, 1, 0), (4, 5, 6, 7), (0, 1, 5, 4), (1, 2, 6, 5), (2, 3, 7, 6), (3, 0, 4, 7)], m, bevel)


def lathe(x, y, z, profile, m, sides=48):
    verts, faces = [], []
    for r, h in profile:
        verts += [(x + r * math.cos(2 * math.pi * i / sides), y + r * math.sin(2 * math.pi * i / sides), z + h) for i in range(sides)]
    for j in range(len(profile) - 1):
        for i in range(sides):
            a, b = j * sides + i, j * sides + (i + 1) % sides
            faces.append((a, b, b + sides, a + sides))
    faces += [tuple(range(sides))[::-1], tuple(range(len(verts) - sides, len(verts)))]
    return solid("turned", verts, faces, m, 0, True)


def molding(points, y, r, m=stone, closed=False):
    curve = bpy.data.curves.new("molding", "CURVE")
    curve.dimensions = "3D"
    curve.bevel_depth, curve.bevel_resolution = r, 4
    line = curve.splines.new("POLY")
    line.points.add(len(points) - 1)
    line.use_cyclic_u = closed
    for p, (x, z) in zip(line.points, points):
        p.co = (x, y, z, 1)
    o = bpy.data.objects.new("molding", curve)
    curve.materials.append(m)
    scene.collection.objects.link(o)


def arch(x, wide, foot, spring, steps=20):
    """An equilateral pointed arch, from foot to foot."""
    left = [(x - wide / 2, foot)]
    left += [(x + wide / 2 - wide * math.cos(a), spring + wide * math.sin(a)) for a in (i * math.pi / 3 / steps for i in range(steps + 1))]
    return left + [(2 * x - px, pz) for px, pz in reversed(left[:-1])]


def hollow(points, y):
    """The shadowed ground behind an arch."""
    solid("hollow", [(x, y, z) for x, z in points], [tuple(range(len(points)))], recess)


def ring(x, z, r, n=32):
    return [(x + r * math.cos(2 * math.pi * i / n), z + r * math.sin(2 * math.pi * i / n)) for i in range(n)]


# The table: a molded slab, three traceried panels between two piers.
block(0, 12.6, TOP, 106.4, -4.2, 30, bevel=.5)
block(0, 10.6, 12.6, 99, -1.4, 28, top=105, bevel=.2)
block(0, FLOOR + 3, 10.8, 96, 2.6, 26, recess, 0)
block(0, FLOOR, FLOOR + 2.1, 107.4, -5.4, 28, bevel=.3)
block(0, FLOOR + 2.1, FLOOR + 3.8, 102, -2.4, 28, top=98, bevel=.2)
block(0, 8.7, 10.8, 92, .1, 4)
block(0, FLOOR + 3.4, FLOOR + 5.6, 92, .1, 4)
for x in (-37.9, -12.5, 12.5, 37.9):
    block(x, FLOOR + 3.4, 10.7, 2.1, -.3, 4)
for x in (-25.2, 0, 25.2):
    foot, spring = FLOOR + 5.6, -4.9
    molding(arch(x, 21.6, foot, spring - 5.4), 1.1, .62)
    molding(arch(x, 19.2, foot, spring - 4.6), 1.6, .3)
    for side in (-1, 1):
        molding(arch(x + side * 4.8, 8.7, foot, spring - 5.1), 1.7, .42)
        molding(ring(x + side * 4.8, spring - 3.2, 1.5), 2.1, .2, closed=True)
    eye = spring + 5.1
    molding(ring(x, eye, 3.9), 1.6, .46, closed=True)
    for k in range(4):
        a = math.pi / 4 + k * math.pi / 2
        molding(ring(x + 1.75 * math.cos(a), eye + 1.75 * math.sin(a), 1.55), 1.9, .22, closed=True)
for side in (-1, 1):
    x = side * 44.2
    block(x, FLOOR + 3.4, 10.8, 9.4, -2.1, 26)
    block(x, FLOOR + 2, FLOOR + 5, 13.6, -4.8, 28, top=9.8, bevel=.2)
    block(x, 8.3, 10.8, 9.6, -2.3, 26, top=11.8, bevel=.2)
    hollow(arch(x, 5.8, FLOOR + 6.2, 1.2), -2.13)
    molding(arch(x, 5.8, FLOOR + 6.2, 1.2), -2.2, .46)
    molding(arch(x, 3.6, FLOOR + 6.2, .2), -2.3, .24)

# The tabernacle: a gabled niche between two pinnacles.
Y = 8.
block(0, TOP - .1, TOP + 1.5, 19.6, Y - 4.4, Y + 5, bevel=.3)
block(0, TOP + 1.5, TOP + 9.2, 12.6, Y - 2.2, Y + 4)
hollow(arch(0, 7.2, TOP + 1.5, TOP + 4.4), Y - 2.23)
molding(arch(0, 7.2, TOP + 1.5, TOP + 4.4), Y - 2.4, .5)
molding(arch(0, 5.2, TOP + 1.5, TOP + 4.1), Y - 2.4, .24)
gable = TOP + 8.8
solid("gable", [(-7.3, Y - 2.9, gable), (7.3, Y - 2.9, gable), (0, Y - 2.9, gable + 11.6),
                (-7.3, Y + 2.5, gable), (7.3, Y + 2.5, gable), (0, Y + 2.5, gable + 11.6)],
      [(0, 1, 2), (5, 4, 3), (0, 3, 4, 1), (1, 4, 5, 2), (2, 5, 3, 0)], stone, .2)
molding([(-7.3, gable + .2), (0, gable + 11.7), (7.3, gable + .2)], Y - 3., .52)
molding(ring(0, gable + 3.6, 2.1), Y - 3., .36, closed=True)
for k in range(3):
    a = math.pi / 2 + k * 2 * math.pi / 3
    molding(ring(.95 * math.cos(a), gable + 3.6 + .95 * math.sin(a), .8), Y - 3., .17, closed=True)
bud = [(.05, -.7), (.5, -.45), (.74, 0), (.5, .5), (.05, .8)]
for side in (-1, 1):
    for t in (.14, .34, .54, .74):
        lathe(side * (7.3 * (1 - t) + .6), Y - 2.4, gable + 11.6 * t + .45, bud, stone, 20)
    x = side * 8.4
    block(x, TOP + 1.5, TOP + 11, 2.3, Y - 2.8, Y + .2)
    block(x, TOP + 10.6, TOP + 11.6, 3, Y - 3.2, Y + .6)
    lathe(x, Y - 1.3, TOP + 11.6, [(1.35, 0), (.9, 2.2), (.42, 4.7), (.14, 6.6)], stone, 8)
    lathe(x, Y - 1.3, TOP + 18.6, [(r * .74, h * .74) for r, h in bud], stone, 20)
lathe(0, Y - .2, gable + 11.2, [(.42, 0), (.36, 1.4), (1., 2.), (.9, 2.6), (.34, 3.1), (.62, 3.9), (.05, 5.1)], stone, 24)

# Ten straight candles, each with one flame on its own wick.
for x, tall in ((side * x, tall) for x, tall in CANDLES for side in (-1, 1)):
    y = 5.6
    lathe(x, y, TOP, [(1.95, 0), (1.95, .3), (.95, .6), (.62, 1.15), (1.5, 1.7), (1.62, 2.1)], brass)
    base = TOP + 2
    lathe(x, y, base, [(1.02, 0), (1.02, tall - .18), (.93, tall), (.72, tall - .1), (.1, tall - .24)], wax)
    lathe(x, y, base + tall - .3, [(.09, 0), (.07, 1.15)], recess, 10)
    lathe(x, y, base + tall + .42, [(.05, 0), (.42, .4), (.66, 1.05), (.68, 1.55), (.54, 2.4), (.3, 3.3), (.12, 4.05), (.02, 4.6)], fire)
    lamp = bpy.data.lights.new("flame", "POINT")
    lamp.color, lamp.energy, lamp.shadow_soft_size = (1, .5, .17), 2100, .9
    o = bpy.data.objects.new("flame", lamp)
    o.location = (x, y - .1, base + tall + 2)
    scene.collection.objects.link(o)


def panel(at, look, size, energy, color):
    light = bpy.data.lights.new("room", "AREA")
    light.energy, light.size, light.color = energy, size, color
    o = bpy.data.objects.new("room", light)
    o.location = at
    d = [b - a for a, b in zip(at, look)]
    from mathutils import Vector
    o.rotation_euler = Vector(d).to_track_quat("-Z", "Y").to_euler()
    scene.collection.objects.link(o)


# The two standing candelabra light it from the sides, the night from above.
panel((-190, -170, 70), (0, 0, 0), 60, 230000, (1, .62, .35))
panel((190, -170, 70), (0, 0, 0), 60, 170000, (1, .62, .35))
panel((-60, -330, 300), (0, 0, 0), 160, 330000, (.5, .67, 1))
panel((0, -240, -60), (0, 0, -4), 120, 60000, (1, .55, .26))

lens = bpy.data.cameras.new("lens")
lens.sensor_width, lens.lens = 36, 36 * 1060 / 140
lens.shift_x, lens.shift_y = (840 - 836) / 140, (610 - 596) / 140
lens.clip_end = 3000
eye = bpy.data.objects.new("eye", lens)
eye.location, eye.rotation_euler = (836 - AXIS, -1060, 0), (math.pi / 2, 0, 0)
scene.collection.objects.link(eye)
scene.camera = eye
scene.render.resolution_x, scene.render.resolution_y = 1680, 1152
scene.render.film_transparent = True
scene.render.engine = "CYCLES"
scene.cycles.samples = SAMPLES
scene.cycles.use_denoising = True
scene.view_settings.view_transform = "Standard"
scene.render.image_settings.file_format = "PNG"
scene.render.image_settings.color_mode = "RGBA"
prefs = bpy.context.preferences.addons["cycles"].preferences
prefs.compute_device_type = "METAL"
prefs.get_devices()
for d in prefs.devices:
    d.use = d.type == "METAL"
scene.cycles.device = "GPU"
scene.render.filepath = OUT
bpy.ops.render.render(write_still=True)
