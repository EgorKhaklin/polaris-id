# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Sixteen old keys on nails, each photographed by itself with the shadow it throws on the wall.
blender -b --factory-startup --python DEVNOTES/courtyard/keys.py -- OUT_DIR HEIGHT SAMPLES [FIRST LAST]"""
import bpy, bmesh, math, sys
from mathutils import Vector

out, tall, samples, *some = sys.argv[sys.argv.index('--') + 1:]
tall, samples = int(tall), int(samples)
first, last = (int(some[0]), int(some[1])) if some else (0, 15)
bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene
TAU = math.tau


def metal(name, bright, dark, rough, seed):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    n, l = m.node_tree.nodes, m.node_tree.links
    b = n['Principled BSDF']
    b.inputs['Metallic'].default_value = 1
    where = n.new('ShaderNodeTexCoord')
    move = n.new('ShaderNodeMapping')
    move.inputs['Location'].default_value = (seed * 3.1, seed * 1.7, seed)
    l.new(where.outputs['Object'], move.inputs['Vector'])

    def cloud(scale, detail):
        c = n.new('ShaderNodeTexNoise')
        c.inputs['Scale'].default_value = scale
        c.inputs['Detail'].default_value = detail
        l.new(move.outputs['Vector'], c.inputs['Vector'])
        return c.outputs['Fac']

    wear = n.new('ShaderNodeValToRGB')
    wear.color_ramp.elements[0].position, wear.color_ramp.elements[1].position = .36, .62
    wear.color_ramp.elements[0].color, wear.color_ramp.elements[1].color = (*dark, 1), (*bright, 1)
    l.new(cloud(11, 7), wear.inputs['Fac'])
    # Dirt stays in the corners, and the edges are rubbed bright by hands.
    nook = n.new('ShaderNodeAmbientOcclusion')
    nook.inputs['Distance'].default_value = .035
    soil = n.new('ShaderNodeMix')
    soil.data_type = 'RGBA'
    soil.inputs['A'].default_value = (*[v * .3 for v in dark], 1)
    l.new(nook.outputs['AO'], soil.inputs['Factor'])
    l.new(wear.outputs['Color'], soil.inputs['B'])
    l.new(soil.outputs['Result'], b.inputs['Base Color'])
    span = n.new('ShaderNodeMapRange')
    span.inputs['To Min'].default_value, span.inputs['To Max'].default_value = rough + .2, rough
    l.new(cloud(24, 5), span.inputs['Value'])
    l.new(span.outputs['Result'], b.inputs['Roughness'])
    bump = n.new('ShaderNodeBump')
    bump.inputs['Strength'].default_value, bump.inputs['Distance'].default_value = .32, .004
    l.new(cloud(70, 6), bump.inputs['Height'])
    l.new(bump.outputs['Normal'], b.inputs['Normal'])
    return m


def done(o, mat, smooth=True):
    o.data.materials.append(mat)
    if o.type == 'MESH' and smooth:
        for f in o.data.polygons:
            f.use_smooth = True
    return o


def wire(points, thick, mat, closed=True, flat=.8):
    c = bpy.data.curves.new('wire', 'CURVE')
    c.dimensions, c.bevel_depth, c.bevel_resolution, c.use_fill_caps = '3D', thick, 6, True
    s = c.splines.new('POLY')
    s.points.add(len(points) - 1)
    for p, (x, z) in zip(s.points, points):
        p.co = (x, 0, z, 1)
    s.use_cyclic_u = closed
    s.use_smooth = True
    o = bpy.data.objects.new('wire', c)
    scene.collection.objects.link(o)
    o.scale.y = flat
    return done(o, mat)


def ring(x, z, r, thick, mat, squash=1, n=72):
    return wire([(x + r * math.cos(TAU * i / n), z + r * squash * math.sin(TAU * i / n)) for i in range(n)], thick, mat)


def ball(x, z, r, mat, flat=1):
    bpy.ops.mesh.primitive_uv_sphere_add(segments=32, ring_count=20, radius=r, location=(x, 0, z))
    o = bpy.context.object
    o.scale = (1, .85, flat)
    return done(o, mat)


def turned(profile, mat):
    """A piece made on a lathe: (height, radius) from the top to the foot."""
    bm = bmesh.new()
    n = 40
    rows = [[bm.verts.new((r * math.cos(TAU * i / n), r * math.sin(TAU * i / n), z)) for i in range(n)] for z, r in profile]
    for a, b in zip(rows, rows[1:]):
        for i in range(n):
            bm.faces.new((a[i], a[(i + 1) % n], b[(i + 1) % n], b[i]))
    bm.faces.new(rows[0])
    bm.faces.new(rows[-1][::-1])
    bmesh.ops.recalc_face_normals(bm, faces=bm.faces)
    mesh = bpy.data.meshes.new('turned')
    bm.to_mesh(mesh)
    o = bpy.data.objects.new('turned', mesh)
    scene.collection.objects.link(o)
    done(o, mat)
    m = o.modifiers.new('edge', 'BEVEL')
    m.width, m.segments, m.limit_method, m.angle_limit = .0035, 3, 'ANGLE', math.radians(35)
    return o


def bit(rows, x, z, w, h, thick, mat):
    """The part that turns the lock: a plate with its wards cut out. # is iron, . is air."""
    bm = bmesh.new()
    nx, nz = len(rows[0]), len(rows)
    at = {}

    def corner(i, k):
        if (i, k) not in at:
            at[i, k] = bm.verts.new((x + w * i / nx, 0, z - h * k / nz))
        return at[i, k]
    for k, row in enumerate(rows):
        for i, cell in enumerate(row):
            if cell == '#':
                bm.faces.new((corner(i, k), corner(i + 1, k), corner(i + 1, k + 1), corner(i, k + 1)))
    mesh = bpy.data.meshes.new('bit')
    bm.to_mesh(mesh)
    o = bpy.data.objects.new('bit', mesh)
    scene.collection.objects.link(o)
    done(o, mat, False)
    s = o.modifiers.new('body', 'SOLIDIFY')
    s.thickness, s.offset = thick, 0
    e = o.modifiers.new('edge', 'BEVEL')
    e.width, e.segments, e.limit_method = .005, 3, 'ANGLE'
    return o


# The bows. Each is drawn round (0, 0) with its foot at about z = -R and returns the height of its
# top opening, where the nail holds it.
def bow_ring(m, r, t):
    ring(0, 0, r, t, m)
    return r - t


def bow_oval(m, r, t):
    ring(0, 0, r * 1.12, t, m, .8)
    ring(0, -.8 * r + .036, .03, t * .62, m)
    return .8 * r - t


def bow_trefoil(m, r, t):
    k = r * .56
    for a in (90, 214, 326):
        a = math.radians(a)
        ring(r * .62 * math.cos(a), r * .56 * math.sin(a) + r * .1, k, t * .86, m)
    ball(0, r * .06, t * 1.35, m)
    return r * .66 + k - t


def bow_quatre(m, r, t):
    k = r * .5
    for a in (0, 90, 180, 270):
        a = math.radians(a)
        ring(r * .58 * math.cos(a), r * .58 * math.sin(a), k, t * .8, m)
    ring(0, 0, r * .2, t * .7, m)
    return r * .58 + k - t


def bow_gothic(m, r, t):
    # Two arcs that meet in a point, and a smaller pair within.
    def arch(s, dz):
        pts = []
        for i in range(25):
            a = math.radians(-28 + 88 * i / 24)
            pts.append((s * (-.62 + 1.42 * math.cos(a)), s * (1.42 * math.sin(a) - .3) + dz))
        return pts + [(-x, z) for x, z in pts[::-1]]
    wire(arch(r, 0), t, m)
    ring(0, r * -.28, r * .27, t * .62, m)
    ball(0, r * -.28, t * .8, m)
    wire([(0, r * -.5), (0, r * -1.02)], t * .55, m, False)
    for q in (-1, 1):
        wire([(q * r * .24, r * -.16), (q * r * .66, r * .22)], t * .5, m, False)
    return r * .93 - t


def bow_heart(m, r, t):
    pts = []
    for i in range(90):
        a = TAU * i / 90
        pts.append((r * .069 * 16 * math.sin(a) ** 3, -r * .069 * (13 * math.cos(a) - 5 * math.cos(2 * a) - 2 * math.cos(3 * a) - math.cos(4 * a)) - r * .1))
    # Upside down: the point is at the top, on the nail.
    wire(pts, t, m)
    ring(0, -r * .32, r * .2, t * .62, m)
    return r * 1.02 - t


def bow_diamond(m, r, t):
    pts = []
    for i in range(96):
        a = TAU * i / 96
        c, s = math.cos(a), math.sin(a)
        k = r * 1.12 / (abs(c) ** 1.35 + abs(s) ** 1.35) ** (1 / 1.35)
        pts.append((k * c * .92, k * s))
    wire(pts, t, m)
    ring(0, 0, r * .34, t * .64, m)
    for a in (180, 0, 270):
        a = math.radians(a)
        wire([(r * .34 * math.cos(a), r * .34 * math.sin(a)), (r * 1.0 * math.cos(a), r * 1.06 * math.sin(a))], t * .5, m, False)
    return r * 1.12 - t


def bow_scroll(m, r, t):
    for side in (-1, 1):
        pts = []
        for i in range(70):
            u = i / 69
            a = math.radians(-92 + 392 * u)
            k = r * (.74 - .5 * u)
            pts.append((side * (r * .5 + k * math.cos(a) * .82 - r * .12 * u), k * math.sin(a) + r * .02))
        wire(pts, t * .82, m, False)
        ball(*[side * pts[-1][0] * side, pts[-1][1]], t * 1.15, m)
    ring(0, r * .78, r * .3, t * .74, m)
    wire([(0, r * .5), (0, -r * 1.06)], t * .8, m, False)
    ball(0, -r * .72, t * 1.35, m)
    return r * 1.08 - t


def nail(z, mat):
    bpy.ops.mesh.primitive_cone_add(vertices=4, radius1=.027, radius2=.015, depth=.018, location=(0, -.062, z), rotation=(math.radians(90), math.radians(38), 0))
    done(bpy.context.object, mat, False)
    e = bpy.context.object.modifiers.new('edge', 'BEVEL')
    e.width, e.segments = .003, 2
    bpy.ops.mesh.primitive_cylinder_add(vertices=20, radius=.0085, depth=.14, location=(0, .005, z), rotation=(math.radians(90), 0, 0))
    done(bpy.context.object, mat)


BITS = [
    ['########', '#######.', '####....', '########', '######..', '########', '####....', '########'],
    ['######', '######', '###...', '######', '#####.', '######', '###...', '######', '######'],
    ['########', '########', '#####.##', '#####.##', '########', '...#####', '########', '########'],
    ['#######', '####...', '#######', '#######', '####...', '#######'],
    ['######.', '#######', '#######', '###.###', '###.###', '#######', '#######', '######.'],
    ['#######', '#######', '####...', '#######', '######.', '#######', '#######', '####...', '#######', '#######'],
    ['########', '########', '###..###', '########', '########', '#####...', '########', '########'],
    ['######', '###...', '######', '######', '####..', '######', '###...', '######', '######'],
]
BOWS = [bow_ring, bow_trefoil, bow_gothic, bow_oval, bow_quatre, bow_heart, bow_scroll, bow_diamond]
# bow, its size, thickness, length of the key, bit, its width and height, side, metal
KEYS = [
    (2, .118, .0150, .98, 0, .120, .150, 1, 'brass'), (0, .098, .0170, .86, 1, .092, .135, -1, 'iron'),
    (1, .128, .0165, 1.04, 2, .140, .165, 1, 'gold'), (3, .104, .0150, .80, 3, .104, .120, 1, 'bronze'),
    (4, .124, .0160, .94, 4, .128, .128, -1, 'brass'), (6, .120, .0165, 1.02, 5, .110, .160, 1, 'bronze'),
    (7, .104, .0150, .88, 6, .108, .150, 1, 'iron'), (5, .116, .0155, .96, 7, .090, .170, -1, 'gold'),
    (0, .110, .0190, .92, 6, .118, .140, 1, 'bronze'), (7, .112, .0155, 1.0, 2, .134, .150, -1, 'brass'),
    (6, .110, .0155, .84, 0, .104, .128, 1, 'gold'), (2, .124, .0160, 1.05, 5, .116, .170, 1, 'iron'),
    (3, .112, .0170, .90, 7, .092, .160, -1, 'brass'), (5, .108, .0150, .82, 4, .112, .112, 1, 'bronze'),
    (4, .118, .0155, 1.0, 1, .100, .150, 1, 'gold'), (1, .120, .0155, .90, 3, .116, .130, -1, 'brass'),
]
TONES = {
    'gold': ((.86, .62, .31), (.38, .23, .10), .24), 'brass': ((.74, .54, .29), (.22, .14, .07), .29),
    'bronze': ((.56, .36, .20), (.15, .09, .05), .32), 'iron': ((.36, .33, .30), (.075, .062, .055), .36),
}


def key(number):
    bow, r, t, length, wards, bw, bh, side, tone = KEYS[number]
    m = metal('key', *TONES[tone], number + 1)
    hold = BOWS[bow](m, r, t)
    top = -r + t * .4
    foot = hold - length
    shaft = .0165 + .002 * (number % 3)
    neck = [(top + .012, shaft * 1.05), (top, shaft * 1.5), (top - .012, shaft * 1.95), (top - .022, shaft * 1.5), (top - .03, shaft * 1.15),
            (top - .044, shaft * 1.12), (top - .052, shaft * 1.7), (top - .066, shaft * 1.7), (top - .074, shaft * 1.1)]
    if number % 2:
        neck += [(top - .09, shaft), (top - .1, shaft * 1.42), (top - .108, shaft * 1.42), (top - .118, shaft)]
    else:
        neck += [(top - .12, shaft)]
    low = foot + bh + .055
    end = [(low + .03, shaft * .97), (low + .022, shaft * 1.32), (low + .008, shaft * 1.32), (low, shaft * .97),
           (foot + .03, shaft * .95), (foot + .012, shaft * .9), (foot, shaft * .55)]
    turned(neck + end, m)
    x = side * shaft * .5
    bit(BITS[wards] if side > 0 else BITS[wards], x, foot + .03 + bh, side * (bw + shaft * .5), bh, .026, m)
    nail(hold, IRON)
    return hold


IRON = metal('nail', (.2, .185, .17), (.03, .027, .025), .42, 77)

# The stone behind, seen only by the shadow it takes.
bpy.ops.mesh.primitive_plane_add(size=6, location=(0, .052, -.4), rotation=(math.radians(90), 0, 0))
stone = bpy.context.object
stone.is_shadow_catcher = True


def lamp(at, to, size, power, color, name):
    d = bpy.data.lights.new(name, 'AREA')
    d.energy, d.size, d.color = power, size, color
    o = bpy.data.objects.new(name, d)
    o.location = at
    o.rotation_euler = (Vector(to) - Vector(at)).to_track_quat('-Z', 'Y').to_euler()
    scene.collection.objects.link(o)


lamp((-1.5, -1.25, .75), (0, 0, -.4), .32, 40, (1, .70, .40), 'candles')
lamp((1.9, -1.1, 1.3), (0, 0, -.3), 1.1, 9, (.52, .68, 1), 'night')
lamp((-.3, -2.6, -1.2), (0, 0, -.45), 1.6, 7, (1, .76, .5), 'floor')
world = bpy.data.worlds.new('room')
world.use_nodes = True
world.node_tree.nodes['Background'].inputs['Color'].default_value = (.03, .026, .024, 1)
scene.world = world

cam = bpy.data.objects.new('eye', bpy.data.cameras.new('eye'))
cam.data.type = 'ORTHO'
WIDE, TALL = .56, 1.24
cam.data.ortho_scale = TALL
scene.collection.objects.link(cam)
cam.rotation_euler = (math.radians(90), 0, 0)
scene.camera = cam

scene.render.engine = 'CYCLES'
prefs = bpy.context.preferences.addons['cycles'].preferences
try:
    prefs.compute_device_type = 'METAL'
    prefs.get_devices()
    for d in prefs.devices:
        d.use = d.type == 'METAL'
    scene.cycles.device = 'GPU'
except Exception as e:
    print('on the processor:', e)
scene.cycles.samples, scene.cycles.use_denoising = samples, True
scene.cycles.max_bounces = 6
scene.render.film_transparent = True
scene.render.resolution_x, scene.render.resolution_y = round(tall * WIDE / TALL), tall
scene.render.image_settings.file_format, scene.render.image_settings.color_mode = 'PNG', 'RGBA'
scene.view_settings.view_transform = 'AgX'
scene.view_settings.look = 'AgX - Medium High Contrast'
scene.view_settings.exposure = .25

keep = set(bpy.data.objects)
for number in range(first, last + 1):
    for o in [o for o in bpy.data.objects if o not in keep]:
        bpy.data.objects.remove(o)
    hold = key(number)
    # The nail stands at the same place in every picture: 12 % from the top, in the middle.
    cam.location = (.03, -4, hold + .12 * TALL - TALL / 2)
    scene.render.filepath = '%s/key-%02d.png' % (out, number)
    bpy.ops.render.render(write_still=True)
print('KEYS DONE')
