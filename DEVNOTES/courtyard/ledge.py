# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The table the reader stands on, modeled under the reader's own camera.

OAK=MAPS blender -b --factory-startup --python DEVNOTES/courtyard/ledge.py -- OUT.png [samples] [percent] [low]

It is the table of the mask in the scene before: old oak, which runs on past
the candles until the two pictures meet. MAPS is a directory with the three maps
of Dark Wooden Planks (see credits.md): color.webp, normal.webp and arm.webp.

One unit is one millimeter. The reader is the casework of site/reader.js,
turned nine degrees on the wood. It throws its shadow and shows in the
polish, but it is left out of the picture: the live one is drawn there.
The frame is the drawing of the reader, 1360 x 1000, with 30 percent more
at each side, 62 above and 22 below, as .ledge in reader.css. The wood runs
on past the frame, so that it ends in the dark and not at an edge. The far
end is transparent: there the table of the scene before shows through.
With "low" the same flames burn low, for a card that is refused.

The flames light the wood and the wax but are left out of the picture too:
site/airfield.js draws them, and tapers.webp is a still of its drawing. The
places of the wicks are printed at the end; keep `wicks` there on them.
"""
import math
import os
import sys

import bpy
import numpy as np
from bpy_extras.object_utils import world_to_camera_view
from mathutils import Matrix, Vector

OUT, *rest = sys.argv[sys.argv.index("--") + 1:]
SAMPLES = int(rest[0]) if rest else 220
PERCENT = int(rest[1]) if len(rest) > 1 else 100
LOW = 'low' in rest
PITCH, TURN = .9, math.radians(-9)
WIDTH, HEIGHT = 1360, 1000
LEFT, ABOVE, BELOW = .3, .62, .22
SCALE = .658 * HEIGHT / 85.6
FRONT = -190.
TILE, GRAIN, SHIFT = 560., 5., (.31, .12, 0)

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


def oak():
    """Planks along the table. One tile of the maps is TILE millimeters."""
    m = material("oak", (.05, .04, .03), .4)
    nodes, links = m.node_tree.nodes, m.node_tree.links
    b = nodes["Principled BSDF"]
    place, turn = nodes.new("ShaderNodeTexCoord"), nodes.new("ShaderNodeMapping")
    turn.inputs["Scale"].default_value = (1 / TILE, 1 / TILE, 1)
    turn.inputs["Rotation"].default_value = (0, 0, math.radians(GRAIN))
    turn.inputs["Location"].default_value = SHIFT
    links.new(place.outputs["Object"], turn.inputs["Vector"])

    def picture(name, data):
        n = nodes.new("ShaderNodeTexImage")
        n.image = bpy.data.images.load(os.path.join(os.environ["OAK"], name + ".webp"))
        if data:
            n.image.colorspace_settings.name = "Non-Color"
        n.interpolation = "Cubic"
        links.new(turn.outputs["Vector"], n.inputs["Vector"])
        return n.outputs["Color"]

    # The wood is as dark as the table in the photograph, and as brown.
    tone = nodes.new("ShaderNodeMix")
    tone.data_type, tone.blend_type = "RGBA", "MULTIPLY"
    tone.inputs["Factor"].default_value = 1
    deep = nodes.new("ShaderNodeGamma")
    deep.inputs["Gamma"].default_value = 1.32
    links.new(picture("color", False), deep.inputs["Color"])
    links.new(deep.outputs["Color"], tone.inputs["A"])
    tone.inputs["B"].default_value = (1., .58, .35, 1)
    links.new(tone.outputs["Result"], b.inputs["Base Color"])
    parts = nodes.new("ShaderNodeSeparateColor")
    links.new(picture("arm", True), parts.inputs["Color"])
    worn = nodes.new("ShaderNodeMapRange")
    worn.inputs["To Min"].default_value, worn.inputs["To Max"].default_value = .2, .62
    links.new(parts.outputs["Green"], worn.inputs["Value"])
    links.new(worn.outputs["Result"], b.inputs["Roughness"])
    carved = nodes.new("ShaderNodeNormalMap")
    carved.inputs["Strength"].default_value = 1.1
    links.new(picture("normal", True), carved.inputs["Color"])
    links.new(carved.outputs["Normal"], b.inputs["Normal"])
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

bpy.ops.mesh.primitive_cube_add(size=1, location=(0, FRONT + 1200, -30))
slab = bpy.context.object
slab.scale = (5200, 2400, 60)
bpy.ops.object.transform_apply(scale=True)
slab.data.materials.append(oak())
for f in slab.data.polygons:
    f.use_smooth = False

# Candles on the same wood, to the right and behind: the light of the scene.
def burning(name, strength):
    """What a flame lights. The flames themselves are drawn by site/airfield.js."""
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    nodes, links = m.node_tree.nodes, m.node_tree.links
    nodes.clear()
    cast, out = nodes.new("ShaderNodeEmission"), nodes.new("ShaderNodeOutputMaterial")
    cast.inputs["Color"].default_value = (1, .3, .06, 1) if LOW else (1, .5, .17, 1)
    cast.inputs["Strength"].default_value = strength
    links.new(cast.outputs["Emission"], out.inputs["Surface"])
    return m


flame = burning("flame", 20 if LOW else 112)
wick = material("wick", (.012, .008, .006), .9)
# The light of the flame sinks into the wax and comes out amber further down.
wax = material("wax", (.2, .118, .056), .36)
nodes, links = wax.node_tree.nodes, wax.node_tree.links
soft = nodes["Principled BSDF"]
soft.inputs["Subsurface Weight"].default_value = 1
soft.inputs["Subsurface Radius"].default_value = (1, .42, .16)
soft.inputs["Subsurface Scale"].default_value = 5.
place, split = nodes.new("ShaderNodeTexCoord"), nodes.new("ShaderNodeSeparateXYZ")
fall = nodes.new("ShaderNodeValToRGB")
fall.color_ramp.elements[0].color = (.01, .0025, .0005, 1)
fall.color_ramp.elements[1].color = (1, .36, .085, 1)
fall.color_ramp.elements.new(.6).color = (.16, .042, .008, 1)
links.new(place.outputs["Generated"], split.inputs["Vector"])
links.new(split.outputs["Z"], fall.inputs["Fac"])
links.new(fall.outputs["Color"], soft.inputs["Emission Color"])
soft.inputs["Emission Strength"].default_value = .04 if LOW else .3


def candle(x, y, tall, r, seed, runs):
    """Wax turned about (x, y): an uneven lip, a melted pool inside it, and the
    places where it ran over, each (angle, length)."""
    sides, profile = 200, []
    for k in range(29):
        profile.append((1., k / 28, 0.))
    for k in range(1, 9):
        a = k / 8 * math.pi
        profile.append((1 - .062 * (1 - math.cos(a)), 1., .55 * math.sin(a) - .16 * k / 8))
    for k in range(1, 15):
        profile.append((.876 * (1 - k / 14), 1., -.16 - .95 * (1 - (1 - k / 14) ** 4)))
    points = []
    for wide, up, over in profile:
        for i in range(sides):
            a = math.tau * i / sides
            lip = .24 * math.sin(2 * a + seed) + .15 * math.sin(3 * a + 2.3 * seed) + .08 * math.sin(7 * a + seed)
            rim = r * wide
            if up < 1 or over > 0:
                rim += .1 * math.sin(3 * a + seed + 4 * up) + .07 * math.sin(6 * a + 5 * up)
                for where, long in runs:
                    turn = (a - where + math.pi) % math.tau - math.pi
                    down = (1 - up) * tall
                    if down < long:
                        full = 1 + .7 * math.exp(-((down - long + 1.1) / 1.2) ** 2)
                        end = min(1, (long - down) / .8) ** .5
                        rim += .62 * full * end * math.exp(-(turn * r / 1.25) ** 2)
            points.append((x + rim * math.cos(a), y + rim * math.sin(a), up * (tall + lip * max(0, wide) * min(1, 3 * up)) + over))
    n = len(profile)
    faces = [(k * sides + i, k * sides + (i + 1) % sides, (k + 1) * sides + (i + 1) % sides, (k + 1) * sides + i)
             for k in range(n - 1) for i in range(sides)]
    mesh = bpy.data.meshes.new("candle")
    mesh.from_pydata(points, [], faces)
    mesh.materials.append(wax)
    mesh.polygons.foreach_set("use_smooth", [True] * len(faces))
    thing = bpy.data.objects.new("candle", mesh)
    scene.collection.objects.link(thing)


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
WICKS = []
for k, (x, y, tall, r, high, lean, runs) in enumerate([
        (79, 86, 13, 6.8, 10.5, (-.9, .3), [(4.1, 5.5)]), (96, 95, 20, 7.6, 12.5, (.7, .5), [(4.5, 9.), (5.5, 5.)]),
        (99, 69, 6, 8.2, 9., (1.6, -.4), []), (117, 82, 12.5, 7.8, 11.4, (-.3, .9), [(3.9, 7.), (4.75, 3.6)])]):
    candle(x, y, tall, r, 1.7 * k + .4, runs)
    bpy.ops.mesh.primitive_cylinder_add(radius=.42, depth=3.4, location=(x, y, tall + .5), vertices=12)
    bpy.context.object.data.materials.append(wick)
    fire(x, y, tall + 1.7, high, lean).visible_camera = False
    WICKS.append((x, y, tall + 1.7, high))
# One more stands out of the picture and lights the front of the table.
fire(176, -128, 30).visible_camera = False
# And one stands beyond the last and warms the wood at the right.
far = fire(168, 92, 26, 16.)
far.visible_camera = far.visible_glossy = False

# The candle beside the mask, further back: its light runs along the grain
# towards the camera, as it does on the table in the photograph.
bpy.ops.object.light_add(type="POINT", location=(430, 520, 190))
back = bpy.context.object
back.data.energy = 24000 if LOW else 130000
back.data.shadow_soft_size = 14
back.data.color = (1, .47, .17)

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
# In focus where the reader touches the wood. The candles are barely softer.
eye.data.dof.use_dof = True
eye.data.dof.focus_distance = 218
eye.data.dof.aperture_fstop = eye.data.lens * .001 / 1.1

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
if "candles" in rest:
    # A look at the candles alone.
    scene.render.use_border = scene.render.use_crop_to_border = True
    scene.render.border_min_x, scene.render.border_max_x = .64, .88
    scene.render.border_min_y, scene.render.border_max_y = .42, .7

# Where the page draws the flames: parts of the picture's width and height, and
# the height of the flame in parts of the picture's height.
bpy.context.view_layer.update()
for x, y, z, high in WICKS:
    foot, tip = (world_to_camera_view(scene, eye, Vector((x, y, z + up))) for up in (0, high))
    print("wick %.4f %.4f %.4f" % (foot.x, 1 - foot.y, tip.y - foot.y))
bpy.ops.render.render(write_still=True)


def fade(path):
    """Lets the picture out at its ends. The stops are parts of its width and height."""
    image = bpy.data.images.load(path)
    w, h = image.size
    dots = np.empty(w * h * 4, dtype=np.float32)
    image.pixels.foreach_get(dots)
    dots = dots.reshape(h, w, 4)
    across = np.interp((np.arange(w) + .5) / w, (.06, .14, .28, .38, .86, 1), (0, .2, .8, 1, 1, 0))
    # The first row of an image in Blender is the lowest.
    down = np.interp(1 - (np.arange(h) + .5) / h, (.23, .28, .34, .41, .77, .85, .93, 1), (0, .16, .64, 1, 1, .69, .25, 0))
    dots[..., 3] = down[:, None] * across[None, :]
    image.alpha_mode = "STRAIGHT"
    image.pixels.foreach_set(dots.ravel())
    image.file_format = "PNG"
    image.filepath_raw = path
    image.save()


if "candles" not in rest:
    fade(OUT)
