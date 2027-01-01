# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Turn the site's own outlined POLARIS into seven solid, rolled brass letters.

Run in Blender. The two pages keep their inline, accessible fallback. The mesh
uses the very same coordinates, including the lambda and the serifs touching
its neighbours. Dimensions below are in units of the original SVG viewBox.
"""
import math
import os
import re
import struct
from pathlib import Path

from mathutils import Vector
from mathutils.geometry import delaunay_2d_cdt

SITE = Path(os.getenv('POLARIS_SITE', '.')).resolve()
DEST = Path(os.environ.get('POLARIS_ART_OUT', SITE / 'cathedral'))
DEST.mkdir(exist_ok=True, parents=True)


def source(name):
    html = (SITE / name).read_text()
    svg = html.split('id="foot-word"')[1].split('</svg>')[0]
    return re.search(r'<path fill="(?:currentColor|url\(#foot-metal\))" d="([^"]+)', svg)[1]


def contour(code):
    """Absolute quadratic contours of the master drawing."""
    tokens = re.findall(r'[A-Z]|-?(?:\d+\.?\d*|\.\d+)', code)
    points = []
    op = None
    while tokens:
        if tokens[0].isalpha():
            op = tokens.pop(0)
        if op == 'Z':
            break
        if op not in ('M', 'L', 'H', 'V', 'Q'):
            raise ValueError(op)
        x = points[-1].x if op == 'V' else float(tokens.pop(0))
        y = points[-1].y if op == 'H' else float(tokens.pop(0))
        p = Vector((x, y))
        if op == 'Q':
            start = points[-1]
            end = Vector((float(tokens.pop(0)), float(tokens.pop(0))))
            # Less than .025 units between a chord and the curve, even
            # when the footer spans a 5K display.
            count = max(1, math.ceil(math.sqrt((start + end - 2*p).length / .1)))
            for i in range(1, count+1):
                t = i / count
                points.append((1-t)**2 * start + (2*t*(1-t)) * p + t*t * end)
        else:
            points.append(p)
    if (points[0] - points[-1]).length < .001:
        points.pop()
    return points


def winding(sample, lines):
    x, y = sample
    count = 0
    for a, b in lines:
        if (a.y <= y) == (b.y <= y):
            continue
        if a.x + (b.x-a.x) * (y-a.y)/(b.y-a.y) > x:
            count += 1 if a.y < b.y else -1
    return count


def union(paths):
    # The strokes overlap at each terminal. Remove internal edges before
    # rolling the brass. This also preserves the counter of the O.
    verts, edges = [], []
    for path in paths:
        k = len(verts)
        edges.extend((k+i, k+(i+1) % len(path)) for i in range(len(path)))
        verts.extend(path)
    segments = [(verts[a], verts[b]) for a, b in edges]
    points, _, faces, *_ = delaunay_2d_cdt(verts, edges, [], 0, .00002)
    triangles, boundary = [], set()
    for a, b, c in faces:
        if not winding((points[a]+points[b]+points[c])/3., segments):
            continue
        if (points[b]-points[a]).cross(points[c]-points[a]) < 0:
            b, c = c, b
        triangles.append((a, b, c))
        for edge in [(a, b), (b, c), (c, a)]:
            if edge[::-1] in boundary:
                boundary.remove(edge[::-1])
            else:
                boundary.add(edge)
    assert triangles and boundary
    return points, triangles, sorted(boundary)


packed = []
indices = []
centres = []


def vertex(p, z, n, letter):
    # Fractional positions and unit normals, 10 bytes per vertex.
    packed.append(struct.pack('<hhhbbbB', round(p.x*48), round(p.y*48),
                              round(z*48), *(round(v*127) for v in n), letter))
    return len(packed)-1


def cast(letter, paths):
    points, triangles, border = union(paths)
    xs = [p.x for p in points]
    centres.append((min(xs)+max(xs))/2)
    surface = [vertex(p, 0., (0, 0, 1), letter) for p in points]
    for tri in triangles:
        indices.extend(surface[i] for i in tri)
    tangent = {}
    normals = {}
    for a, b in border:
        v = (points[b]-points[a]).normalized()
        normal = Vector((v.y, -v.x))
        normals[(a, b)] = normal
        for i in (a, b):
            tangent[i] = tangent.get(i, Vector((0, 0))) + normal
    # The width is capped on mitres at the pointed ends of the lambda.
    profile = [(0., 0., 0.), (.308, -.063, .38), (.536, -.224, .85),
               (.65, -.39, 1.241), (.677, -.648, math.pi/2),
               (.677, -3.14, math.pi/2), (.0, -3.47, 2.274)]
    rings = {}
    for a, b in border:
        strips = []
        for i in (a, b):
            face = normals[(a, b)]
            normal = tangent[i].normalized()
            cosine = normal.dot(face)
            k = i if cosine > .916 else (a, b, i)
            if k not in rings:
                ring = []
                shift = normal / max(.64, tangent[i].length*.5)
                if cosine <= .916:
                    normal = face
                for radius, z, slope in profile:
                    n = (normal.x*math.sin(slope), normal.y*math.sin(slope), math.cos(slope))
                    ring.append(vertex(points[i]+shift*radius, z, n, letter))
                rings[k] = ring
            strips.append(rings[k])
        first, last = strips
        for j in range(len(profile)-1):
            indices.extend((first[j], first[j+1], last[j], last[j], first[j+1], last[j+1]))
    back = [vertex(p, -3.47, (0, 0, -1), letter) for p in points]
    for tri in triangles:
        indices.extend(back[i] for i in reversed(tri))
    print('POLARIS'[letter], len(triangles), 'face triangles,', len(border), 'rolled edges')


master = source('index.html')
assert master == source('contact.html')
curves = [contour('M'+code) for code in master.split('M')[1:]]
groups = [0, 5, 7, 13, 17, 22, 27, 29]
assert len(curves) == groups[-1]
for letter, (a, b) in enumerate(zip(groups, groups[1:])):
    cast(letter, curves[a:b])
assert len(packed) < 65536
with (DEST / 'letters.bin').open('wb') as f:
    f.write(struct.pack('<II7f', len(packed), len(indices), *centres))
    f.write(b''.join(packed))
    f.write(struct.pack('<'+'H'*len(indices), *indices))
print(len(packed), 'vertices', len(indices)//3, 'triangles')
