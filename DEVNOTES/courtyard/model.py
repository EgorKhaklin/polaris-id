# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Polaris ID. The abbey at night, Blender 5.3. Centimetres, eye on the snow at (0,0,0),
forward Z, Y down. Convert to Blender's Z up at the boundaries of the exporter.
Run blender --background --factory-startup --python model.py
"""
import bpy
import os
import random
import struct
import sys
import math
from math import pi, tau, sin, cos, exp, atan2, hypot
from pathlib import Path
from mathutils import Vector
dest = Path(os.environ.get('POLARIS_ART_OUT', Path.cwd()))
dest.mkdir(parents=True,exist_ok=True)
bpy.ops.wm.read_factory_settings(use_empty=True)
bpy.context.preferences.filepaths.save_version=0
scene = bpy.context.scene
scene.unit_settings.system='METRIC'
scene.unit_settings.scale_length=.01
random.seed(957)
D=929
vertices=[]
# Draw boundaries coincide with complete stones, never a cut triangle.
portions=None
trimming=None
indices=[]
lights=[]
mats={}
def mat(i,name,col,rough=.6,metal=0):
    m=bpy.data.materials.new(name)
    m.diffuse_color=(*col,1)
    m.roughness=rough
    m.metallic=metal
    mats[i]=m
mat(0,'Portal | flecked limestone',(.31,.265,.236))
mat(1,'Portal | archivolt',(.28,.235,.217))
mat(2,'Lantern | burnished bronze',(.35,.191,.08),.24,.8)
mat(3,'Exterior | new snow',(.65,.71,.82))
mat(4,'Candle | beeswax',(.77,.49,.24),.31)
mat(5,'Iron | blackened',(.032,.039,.046),.31,.84)
mat(6,'Traveller | wool',(.011,.014,.02),.89)
mat(7,'Traveller | hood',(.013,.017,.023),.89)
mat(8,'Traveller | hand embroidery',(.206,.115,.036),.37,.7)
mat(9,'Traveller | left shoe',(.017,.013,.014),.26)
mat(10,'Traveller | right shoe',(.017,.013,.014),.26)
mat(11,'Traveller | left leg',(.022,.021,.023))
mat(12,'Traveller | right leg',(.022,.021,.023))
mat(13,'Candle | charred cotton',(.026,.014,.009))
mat(14,'Right leaf | brass',(.33,.174,.066),.22,.86)
mat(15,'Left leaf | brass',(.33,.174,.066),.22,.86)
mat(16,'Left ashlar steps',(.35,.32,.29))
mat(17,'Snow field',(.62,.67,.77))
mat(18,'Recessed panel',(.013,.009,.006))
mat(19,'Lantern | patinated bronze',(.074,.047,.026),.27,.8)
mat(20,'Lantern | settled powder',(.66,.72,.85),.92)
mat(21,'West wall | dressed blocks',(.276,.235,.20))
mat(22,'West wall | tracery',(.35,.30,.27))
mat(23,'West wall | carved bosses',(.334,.292,.245))
def mesh(name,v,f,m,flat=False,export=True):
    if trimming is not None:
        v=[trimming(p) for p in v]
    b=bpy.data.meshes.new(name)
    b.from_pydata([(x,z,-y) for x,y,z in v],[],f)
    b.update()
    ob=bpy.data.objects.new(name,b)
    scene.collection.objects.link(ob)
    b.materials.append(mats[m])
    if not flat:
        for p in b.polygons: p.use_smooth=True
    if not export: return ob
    if portions is not None:
        base=portions[-1][0]+arcade_start
        if len(vertices)-base+len(v)>65535:
            portions.append((len(vertices)-arcade_start,len(indices)-fstart))
    start=len(vertices)
    b.calc_loop_triangles()
    for p in b.vertices:
        u=p.co
        n=p.normal
        vertices.append(struct.pack('<hhhbbbB',round(u.x*16),round(-u.z*16),round(u.y*16),
                        round(n.x*127),round(-n.z*127),round(n.y*127),m))
    for f in b.loop_triangles: indices.extend(start+i for i in f.vertices)
    return ob
def shell(name,mat,rows,n=24):
    v=[row(i*tau/n) for row in rows for i in range(n)]
    faces=[(j*n+i,(j+1)*n+i,(j+1)*n+(i+1)%n,j*n+(i+1)%n) for j in range(len(rows)-1) for i in range(n)]
    return mesh(name,v,faces,mat)
def lathe(name,mat,x,z,profile,n=24,grooves=0):
    def row(y,r):
        def p(a):
            bump=1+grooves*sin(a*12)
            return x+r*bump*sin(a),y,z-r*bump*cos(a)
        return p
    return shell(name,mat,[row(*v) for v in profile],n)
def panel(name,mat,corners,export=True):
    return mesh(name,corners,[(0,1,2),(0,2,3)],mat,True,export)
def plane(y,z1,z2,size=905):
    panel('Cloister | powder snow' if y==165 else 'Flight | tread',17 if y==165 else 16,
          [(-size,y,z1),(size,y,z1),(size,y,z2),(-size,y,z2)])
def block(name,x,y,z,m,w,h,d):
    v=[(x+i*w/2,y+j*h/2,z+k*d/2) for k in [-1,1] for j in [-1,1] for i in [-1,1]]
    return mesh(name,v,[(0,2,3,1),(4,5,7,6),(0,1,5,4),(2,6,7,3),(0,4,6,2),(1,3,7,5)],m)
# The three rounded nosings have a snow line on their upper edge.
plane(165,-65,D+32,1440)
# Return the sides of the stair against the two octagonal bases.
# Each riser has its own bed, chamfer, slightly rounded lip and drip.
# The front of a tread projects 1.5 cm past the joint below it.
tread_rng=random.Random(28037)
for row,(z,y,end,w) in enumerate([(780.,150.,814.,224.4),(814.,135.,848.,224.4),
                                  (848.,120.,D+4.,219.)]):
    rail=[-w]
    for j in range(1,8):
        rail.append((j-4)*54.3+(-1 if row%2 else 1)*9.3+tread_rng.uniform(-5.,5.))
    rail.append(w)
    for slab,(a,b) in enumerate(zip(rail,rail[1:])):
        v=[]; f=[]
        lip=tread_rng.uniform(1.04,1.69)
        profile=[(0.,end-z),(.0,6.),(-.037,.09),(.18,-lip*.68),(.72,-lip),
                 (1.94,-lip),(2.82,-lip*.89),(3.39,-.31),(3.63,.35),
                 (4.34,.74),(4.68,.19),(5.2,.01),(14.23,.13),(14.94,.57),
                 (15.,1.4),(15.,end-z)]
        for u,bevel in ((0.,.43),(.004,.14),(.013,0.),(.19,0.),(.41,0.),(.67,0.),
                        (.84,0.),(.989,0.),(.997,.22),(1.,.45)):
            x=a+.041+(b-a-.082)*u
            wear=(.071+.047*sin(5.*u+slab))*(1+math.exp(-(x/69.)**2))
            for k,(dy,dz) in enumerate(profile):
                m=len(profile)
                n=len(v)
                edge=0<k<14
                # Follow the twelve faces of the plinth in plan. Keep
                # a narrow bed joint, widening beyond the return to
                # support the last colonnette on the second step.
                at=z+dz+(bevel+tread_rng.uniform(-.047,.047) if edge else 0.)
                side=abs(at-805.3)
                left=265.15-min((40.63*cos(pi/12)-side*sin(t))/cos(t)
                                for t in (pi/12,pi/4,pi*5/12))
                limit=min(left-.26,239.6)
                share=(1-u if not slab else u if slab==7 else 0.)
                xx=x+math.copysign((limit-w)*share,x)
                v.append((xx,y+dy+(bevel+wear if k<5 else 0.),at))
                if n>=m:
                    j=n+1 if k+1<m else n-m+1
                    f.append((n-m,n,j,j-m))
        f.extend((tuple(range(m-1,-1,-1)),tuple(range(len(v)-m,len(v)))))
        mesh('Flight | dressed step',v,f,16)
    # The splayed nosing returns against a solid, recessed fill.
    block('Flight | bedding',0.,y+8.2,z+(end-z)*.5,16,w*2-.4,13.31,end-z-3.)
# Repeated column order at the west front. Bake irradiance visibility from
# the carved geometry, once, for sky and candle positions at the steps.
from mathutils.bvhtree import BVHTree
before=set(scene.objects)
start=arcade_start=len(vertices)
fstart=len(indices)
portions=[(0,0)]
def edge_blocks(label,x,z,radius,y1,y2,levels,n=16,mat=0):
    for j in range(levels):
        step=(y2-y1)/levels
        y=y1+j*step
        rr=radius+random.uniform(-.095,.09)
        lathe(label,mat,x,z,[(y,.91*rr),(y+.43,rr-.07),(y+.91,rr),
             (y+step-1,rr+.033),(y+step-.52,rr-.031),(y+step-.043,.94*rr)],n)
def ledge(x,z,h,r):
    def drift(y,radius,a):
        def v(t):
            noise=sin(t*5+x)+.61*sin(11*t+h)+.43*sin(19*t+z)
            d=radius*r+.24*noise
            return (x+d*sin(t),h+y+noise*a,z-d*cos(t))
        return v
    shell('Hoarfrost | rounded drift',3,[drift(*d) for d in
        [(-2.83,.64,.37),(-2.67,.89,.54),(-2.32,.96,.94),(-1.28,.985,1.04),(.34,.983,.41),(.66,.95,.18)]],42)
def pier(x,z,r,h,order):
    global trimming
    # Form the joint between two mouldings on the plane that divides
    # their axes in the ratio of the two shaft radii. Keep a thin bed
    # for mortar at the head, collars and bases of each paired shaft.
    neighbours=[]
    for k,(u,depth,radius) in enumerate(orders):
        if abs(k-order)!=1:continue
        dx=u/.925*(D-depth)/D-x
        dz=D-depth-z
        d=hypot(dx,dz)
        neighbours.append((dx/d,dz/d,d*r/(r+radius)-.061))
    if order==len(orders)-1:
        dx,dz=265.15-x,805.3-z
        d=hypot(dx,dz)
        neighbours.append((dx/d,dz/d,d-40.64))
    def trim(p):
        u,v,w=p
        a,b=u-x,w-z
        for nx,nz,limit in neighbours:
            # The front buttress broadens only below its weathering.
            if v<70 and order==len(orders)-1 and nx>0:continue
            overlap=nx*a+nz*b-limit
            if overlap>0:
                a-=nx*overlap
                b-=nz*overlap
        return (x+a,v,z+b)
    trimming=trim
    # Inverted bell capital. Two ranks of tightly folded stone leaves.
    lathe('Order | capital',0,x,z,[(h+y,r*rr) for y,rr in
        [(-16,1.47),(-14,1.66),(-11.7,1.74),(-10.9,1.68),(-9.4,1.28),
         (-8.9,1.54),(-7.6,1.49),(1.9,1.09),(3.4,1.13),(4.2,1.25),
         (5.38,1.22),(6.1,1.1),(7.3,1.057),(8.41,1.13),(9.7,1.14),(10.4,1)]],18)
    def lobe(a):
        def shape(y,dr,w,bend):
            def pp(t):
                dx=sin(t)*w
                outward=dr-bend*cos(t)
                return x+outward*sin(a)+dx*cos(a),h+y,z-outward*cos(a)+dx*sin(a)
            return pp
        shell('Order | acanthus',1,[shape(*d) for d in [
            (-9.76,r*1.64,.03,.1),(-8.2,r*1.72,1.92,1.16),(-6.3,r*1.64,2.09,1.49),
            (-5.1,r*1.41,1.22,.94),(-1.3,r*1.34,2.29,1.11),(3.4,r*1.08,.5,.42)]],7)
    for j in range(-3,4):lobe(j*pi/6)
    edge_blocks('Order | shaft',x,z,r,h+10,78,6,20)
    lathe('Order | annulets, torus and scotia',0,x,z,[(y,r*rr) for y,rr in
        [(76.82,1.),(77.7,1.08),(78.19,1.21),(78.9,1.21),(79.45,1.16),
        (80.15,1.08),(80.64,1.13),(81.25,1.16),(81.93,1.11),(82.7,1.12),
        (84.3,1.29),(85.44,1.39),(87.24,1.4),(88.27,1.32),(89.,1.23),
        (90.7,1.43),(91.6,1.46),(92.,1.55),(93.36,1.57),(94.21,1.49),
        (95.,1.62)]],22)
    # The back order stands on the upper flag. The forward rolls
    # land on the next course, with no stone suspended over a tread.
    bed=120.08 if z>854. else 135.08
    edge_blocks('Order | octagonal footing',x,z,1.72*r,95.,bed,2,8)
    trimming=None
    # A pointed, two-centred arch. Cut the profiles at the spring and
    # sweep along each stone, keeping the joint off the adjacent course.
    # A fillet, a deeply undercut roll and a pair of beads cast distinct
    # shadows at dusk. Coordinates are given in multiples of the shaft
    # radius, walking along the profile from the inside of the arch out.
    section=[
        [(-1.,.12),(-.92,.48),(-.74,.75),(-.48,.95),(-.22,1.01),
         (-.17,1.22),(-.115,1.28),(0.,1.29),(.115,1.28),(.17,1.22),
         (.22,1.01),(.48,.95),(.74,.75),(.92,.48),(1.,.12)],
        [(-1.,.16),(-.86,.41),(-.69,.53),(-.41,.59),(-.36,.73),
         (-.57,.85),(-.55,1.),(-.38,1.165),(-.18,1.25),(0.,1.28),
         (.21,1.265),(.48,1.08),(.54,.91),(.43,.84),(.5,.62),
         (.69,.55),(.9,.46),(1.,.21)],
        [(-1.,.09),(-.91,.55),(-.68,.76),(-.72,1.),(-.59,1.13),
         (-.37,1.14),(-.25,1.03),(-.24,.87),(0.,.69),(.18,.75),
         (.27,.98),(.38,1.13),(.58,1.19),(.77,1.08),(.78,.88),
         (.66,.76),(.87,.56),(1.,.11)]
    ][order%3]+[(.93,-.38),(.6,-.83),(0.,-1.),(-.6,-.83),(-.93,-.38)]
    length=1.12*x
    a0=(length*length-x*x)/(2*x)
    stones=9+order
    for k in range(stones):
        v=[]; faces=[]; width=len(section)
        for step,(along,edge) in enumerate([(.002,.85),(.018,.976),(.061,1.),
                (.51,1.),(.943,1.),(.979,.977),(.998,.87)]):
            for i,(radial,depth) in enumerate(section):
                pit=(.173*sin(3.22*i+15.81*k+order)+.134*cos(4.21*step+2.17*i+3.8*k))
                thickness=r*edge+pit*(1.-.58*edge)+.18*sin(k*7.21+order*4.)
                d=x+a0+thickness*radial
                # Cut both stones against the same vertical bed. Offsetting
                # a whole profile by a fixed angle left a sawtooth joint.
                sweep=math.acos((a0+.039)/d)
                angle=(k+along)*sweep/stones
                v.append((-a0+d*cos(angle),h-14-d*sin(angle),z-thickness*depth))
                if step:
                    a=step*width+i
                    b=step*width+(i+1)%width
                    faces.append((a-width,a,b,b-width))
        # Cap the ends of a course. These returning faces are visible
        # at the keystone and from the oblique view through the firs.
        faces.extend([tuple(range(width-1,-1,-1)),tuple(range(len(v)-width,len(v)))])
        mesh('Archivolt | carved voussoir',v,faces,1)
    if r>7:
        trimming=trim
        ledge(x,z,h-15.6,1.64*r)
        trimming=None

orders=[(126,23,5.7),(143,37,6.31),(164,51,7.6),(181.7,65,8.26),
        (201,79,8.7),(219.25,96,8.33),(234,105,5.26)]
for order,(u,depth,r) in enumerate(orders):
    z=D-depth
    x=u/.925*z/D
    pier(x,z,r,-144*z/D,order)
# Carved stone between the orders. The roll on either edge of a bay is
# carried by a recessed course of voussoirs. The blocks have a raked joint,
# a deep shadow line and a weathered bead running around both edges.
def arch_point(order,t):
    u,d,r=order
    z=D-d
    x=u/.925*z/D
    h=-144*z/D
    a=x*(1.12**2-1)/2
    angle=t*atan2(1.12*x,a)
    return Vector(((x+a)*cos(angle)-a,h-14.-(x+a)*sin(angle),z))
for j,(inner,outer) in enumerate(zip(orders,orders[1:])):
    for k in range(14):
        v=[]; f=[]
        for a,inset in [(0.,3.),(.021,.5),(.057,0.),(.48,-.07),(.949,0.),(.978,.63),(1.,3.)]:
            u=(k+a)/14
            p=arch_point(inner,u)
            q=arch_point(outer,u)
            for i,(b,g) in enumerate([(0.,2.1),(.18,1.4),(.23,-.64),(.28,-1.2),
                    (.35,-.5),(.38,1.8),(.45,2.45),(.59,2.17),(.69,-.94),
                    (.74,-1.7),(.82,-1.14),(.85,2.3),(1.,3.2)]):
                r=p.lerp(q,b)
                z=r.z+g+inset+.23*sin(j+k*46.)
                n=len(v)
                v.append((r.x,r.y,z))
                if n>=13 and i: f.append((n-14,n-13,n,n-1))
        mesh('Archivolt | moulded joint',v,f,1)
# Lintel, weathering course and dark underside, outside the swing arc.
profile=[(-167.,918.),(-165.,907.),(-164.3,901.),(-163.1,900.),
         (-162.5,900.),(-162.,904.),(-161.,906.),(-159.9,904.),
         (-159.,903.),(-157.,903.),(-156.3,904.),(-156.,907.),
         (-154.,910.),(-153.6,920.),(-153.5,927.)]
for j in range(4):
    v=[];f=[]
    for a,offset in [(0.,0.2 if j==0 else 1.07),(.015,.04),(.42,-.04),(.987,.01),(1.,1.07)]:
        for k,(y,z) in enumerate(profile):
            n=len(v)
            v.append(((j+a)*33,y,z+offset))
            m=len(profile)
            if n>=m and k:f.append((n-m-1,n-m,n,n-1))
    mesh('Portal | drip moulding',v,f,0)
# Tie the columns together with recessed wall segments, following the
# setback to the inside of the door. Avoid any flat image in the reveals.
for k in range(11):
    t=k/11; t1=(k+1)/11
    panel('Casing | recessed stone',1,[(127+130*u,y,921-u*91.4)
        for u,y in [(t,-152),(t,123),(t1,123),(t1,-152)]])
# Statue dais and heavily weathered buttress under the gable.
x=265.15
z=805.3
edge_blocks('Buttress | courses',x,z,32.5,-30.,82.,5,8)
edge_blocks('Buttress | foundation',x,z,39.7,85.,176.,4,12)
for h,r in [(83.3,40.34),(141.,40.41),(154.8,40.36)]:
    lathe('Buttress | weathering',0,x,z,[(h+dy,r*s) for dy,s in
        [(-2.9,.93),(-1.21,.983),(-.9,.997),(.19,1.),(.68,.993),
         (1.19,.971),(1.62,.98),(2.91,.978),(3.2,.937)]],12)
for h,r in [(76,40.5),(-33.9,39.87),(-47.9,27.6)]:
    lathe('Buttress | moulding',0,x,z,[(h+y,r*v) for y,v in [
        (-6.,.73),(-5.4,.97),(-4.7,1.),(-2.33,1.),(-1.7,.96),(-1.2,.91),(1.,.93),
        (2.,.95),(3.5,.89),(6.,.843),(9.,.84)]],16)
    ledge(x,z,h-5.,r)
# Corbel supporting the carving in front of its niche.
lathe('Sculpture | bracket',0,263.,772.,[(-54.01,.03),(-54.,19.4),(-53.26,21.1),
     (-52.41,21.7),(-50.7,21.55),(-48.92,19.9),(-47.,19.13),(-46.8,19.5),
     (-45.7,18.39),(-41.68,14.85),(-39.,14.34),(-38.,14.13)],16)
for col in (-1,1):
    cx=263.+col*22.67
    edge_blocks('Niche | pilaster',cx,779.,4.36,-188.,-48.5,4,12)
    lathe('Niche | foot',0,cx,779.,[(-49.31,4.36),(-48.47,4.94),(-47.91,5.08),
        (-47.1,4.53),(-46.49,4.42),(-45.13,5.23),(-44.,6.36),(-42.57,6.38),
        (-42.,6.12),(-41.06,6.91),(-39.7,7.12),(-37.32,6.27)],12)
    lathe('Niche | colonnette',0,cx,779.,[(-200,6.31),(-196.,7.67),(-191.,5.7),
        (-190.,5.63),(-189.,6.46),(-187.,6.32),(-186.,4.38)],12)
# Small attached rolls weather at different rates on the buttress.
for col in [-1,1]:
    dx=x+col*23.1
    edge_blocks('Buttress | edge roll',dx,z-23.1,4.41,-29,72.,4,9)
    lathe('Buttress | edge roll foot',0,dx,z-23.1,[(67.,4.33),(67.75,5.28),(68.29,5.37),(69.7,4.66),(71.,6.21),(75.,6.3)],10)
# A three-sided niche encloses each statue. Its deep side walls come into
# view before the lens passes the edge of the buttress.
for j in range(8):
    a=-230.+j*23.42; b=a+23.43
    for i in range(10):
        def hollow(t,y):
            r=23.8-.28*sin(j*14.26)
            return (263.+r*cos(t),y,781.+r*sin(t))
        panel('Niche | concave ashlar',0,[hollow(t,y) for t,y in
             [(i*pi/10,a),(i*pi/10,b),((i+1)*pi/10,b),((i+1)*pi/10,a)]])
# Make the narrow pointed hood follow the same curve as the opening.
def niche_arc(label,order,x,y,z,r,h,thick):
    shift=(h*h-r*r)/(2*r)
    end=atan2(h,shift)
    for s in [-1,1]:
        def segment(t,w):
            def v(u):
                rad=r+shift+w*sin(u)
                return (x+s*(-shift+rad*cos(t)),y-rad*sin(t),z-w*cos(u))
            return v
        shell(label,order,[segment(end*i/16,thick*(.98+.035*cos(i*3.22))) for i in range(17)],10)
cx=263.
for z,r,h,a in [(785.,20.,27.,3.1),(779.,23.,31.,3.85),(774.,24.7,33.,1.93),
                (777.,28.3,38.,2.),(781.,31.8,43.,3.37)]:
    niche_arc('Canopy | hood mould',1,cx,-194.,z,r,h,a)
for s in [-1,1]:
    u=cx+s*27.6
    lathe('Canopy | finial',1,u,781.,[(-251.,.03),(-250.,.84),(-248.,1.68),(-246.,.82),(-236.,2.25),
         (-233.,3.61),(-226.,4.62),(-225.,5.63),(-224.,5.11),(-221.,3.68),(-198.,4.33),(-195.,6.8)],8)
    ledge(u,781.,-225.,5.18)
    # A ridge with a swept cornice and a small cap of snow.
    for m,z,d in [(1,780.,0.),(1,776.,3.5),(3,777.,6.)]:
        def hood_row(v):
            def vertex(a):
                return (cx+s*(v*34.+2.*sin(a)),-278.+72.*v-d-sin(a)+(.19*sin(v*35.) if m==3 else 0.),z-3.*cos(a))
            return vertex
        shell('Canopy | gable',m,[hood_row(i/15) for i in range(16)],9)
    for k in range(7):
        x=cx+s*(5.+4.2*k)
        y=-279.+8.91*k
        lathe('Canopy | crocket',0,x,774.,[(y-4.9,.14),(y-3.8,1.44),(y-2.5,2.24),
             (y-.6,1.9),(y+2.,.89),(y+4.7,1.72)],7)
    panel('Canopy | gable field',1,[(cx,-280,789),(cx+s*35,-207,789),
          (cx+s*29,-196,789),(cx,-222,789)])
    panel('Canopy | parapet',1,[(cx+s*23,-194,791),(cx+s*34,-236,804),
          (cx+s*31,-53,812),(cx+s*22,-53,790)])
# The back of the hood is a blind arch. It meets the curved
# wall behind the statue and the ledge at its feet.
for s in [-1,1]:
    panel('Canopy | return',0,[(cx+s*25,-212,785),(cx+s*34,-230,809),
          (cx+s*37,-39,827),(cx+s*23,-39,784)])
    panel('Niche | pedestal',0,[(cx,-53,777),(cx+s*30,-53,778),
          (cx+s*32,-33,790),(cx,-33,791)])
    for j in range(9):
        y=-235.+j*23.
        panel('Canopy | buttress',0,[(cx+s*20.,y,807),(cx+s*42.,y,841),
               (cx+s*42.,y+23.,841),(cx+s*20.,y+23.,807)])
for s in [-1,1]:
    for k in range(4):
        x=cx+s*(30.+k*1.25)
        y=-290.+k*37.
        lathe('Canopy | rib',1,x,814.,[(y,3.7),(y+.5,5.1),(y+36.5,5.03),(y+37.,3.8)],9)
lathe('Canopy | crown',0,cx,774.,[(-307.,.01),(-305.,1.4),(-304.,2.26),
      (-302.,1.2),(-297.,1.35),(-294.,2.44),(-293.,2.67),(-292.,1.6),
      (-287.,3.48),(-283.,4.6),(-280.,4.68),(-278.,7.43),(-276.,4.34),(-273.,6.4)],10)
ledge(cx,774.,-279.7,6.5)
# Pierced trefoil below the finial and cusps inside the canopy.
for dx,dy,r in [(0,-251.,6.2),(-6.1,-241.,5.2),(6.1,-241.,5.2),(0,-245.,12.2)]:
    def quadrant(t):
        return lambda a: (cx+dx+(r+.97*sin(a))*cos(t),dy+(r+.97*sin(a))*sin(t),776.-1.2*cos(a))
    shell('Canopy | foil',1,[quadrant(i*tau/24) for i in range(25)],7)
# Carve quatrefoils into alternate archivolts. Each is laid out in the
# tangent plane of its own curved block, including the reveal depth.
for j in [1,3,5]:
    for k in range(14):
        u=(k+.5)/14
        p=arch_point(orders[j],u)
        q=arch_point(orders[j+1],u)
        center=p.lerp(q,.5)+Vector((0.,0.,-1.87))
        along=(arch_point(orders[j],u+.005)-p).normalized()
        across=(q-p).normalized()
        front=along.cross(across).normalized()
        if front.z>0:front=-front
        def leaf_curve(r,d):
            def pt(a):
                width=r*(1.+.276*cos(4*a)+.084*cos(8*a))
                return tuple(center+width*(across*sin(a)+along*cos(a))+front*(d-.46*cos(4*a)))
            return pt
        shell('Archivolt | quatrefoil',23,[leaf_curve(*q) for q in
             [(5.44,-1.),(5.08,1.21),(4.1,2.41),(2.9,1.),(1.74,.31),(1.36,2.46),(.06,2.95)]],16)
# Snow lodges on the exposed upward faces of the archivolts. Vary the
# depth and the point at which the slope is too steep to keep a drift.
for k in (1,3,5,6):
    order=orders[k]
    radius=order[2]
    def cap(t):
        p=arch_point(order,t)
        a=t*atan2(1.12,(1.12**2-1)/2)
        normal=Vector((cos(a),-sin(a),0.))
        def point(v):
            tuft=.8*sin(41*t+k)+.6*sin(113*t+4*k)+.42*cos(86*t+v)
            size=(.64+.4*t+.21*tuft)*min(1.,(t-.31)*3.2)
            along=.26+.51*cos(v)
            h=radius*(.94-.23*along*along)+size*(.48+1.32*sin(v))-.72
            return p+normal*h-Vector((0.,0.,along*radius))
        return point
    shell('Archivolt | windward frost',3,[cap(.33+.67*i/67) for i in range(68)],9)

sys.path.insert(0,str(Path(__file__).resolve().parent))
from portal import carving, hardware
carving(mesh,orders,arch_point)

# Bake the visible fraction of the sky and two groups of candle flames.
# These vertex attributes travel with the geometry all the way to the door.
view_points=[Vector(tuple(x/16 for x in struct.unpack('<hhhbbbB',p)[:3])) for p in vertices[start:]]
fi=[i-start for i in indices[fstart:]]
portions.append((len(view_points),len(fi)))
tree=BVHTree.FromPolygons(view_points,[tuple(fi[i:i+3]) for i in range(0,len(fi),3)],all_triangles=True)
axes=[Vector((sin(i*2.39996)*math.sqrt(1-(2*i/32-1)**2),2*i/32-1,cos(i*2.39996)*math.sqrt(1-(2*i/32-1)**2))) for i in range(33)]
def sky_lobe(side):
    return [Vector((side*(-.41+.247*sin(i*2.4)),-.77+.116*sin(i*1.9),
                    -.54+.255*cos(i*2.4))).normalized() for i in range(9)]
sky_east,sky_west=sky_lobe(1),sky_lobe(-1)
def exposure(k,vertex):
    n=Vector(tuple(q/127 for q in struct.unpack('<hhhbbbB',vertex)[3:6])).normalized()
    if n.dot(view_points[k])>0: n=-n
    origin=view_points[k]+n*.26
    free,total=.13,.23
    for axis in axes:
        weight=axis.dot(n)
        if weight<.04:continue
        hit=tree.ray_cast(origin,axis,56.)[3]
        free+=weight*(1 if hit is None else min(1.,hit/39.))
        total+=weight
    def to(key):
        hits=0
        for d in [(-10,3,3),(8,-4,-1),(3,11,-7)]:
            delta=Vector(key)+Vector(d)-origin
            if tree.ray_cast(origin,delta.normalized(),delta.length)[3] is None:hits+=1
        return 32+74*hits
    # Mirrored geometry faces two different parts of the luminous sky.
    # Pack their unobstructed fractions into one otherwise unused byte.
    def lobe(directions):
        return round(15*sum(tree.ray_cast(origin,d,233.)[3] is None for d in directions)/len(directions))
    sky=lobe(sky_east)+16*lobe(sky_west)
    return struct.pack('<BBBB',int(255*free/total),to((158,88,861)),to((196,105,831)),sky)
with (dest/'arcade.bin').open('wb') as f:
    print('Masonry',len(view_points),'vertices',len(fi)//3,'triangles')
    f.write(struct.pack('<II',len(view_points),len(fi)))
    for k,vertex in enumerate(vertices[start:]):f.write(vertex+exposure(k,vertex))
    for (base,a),(end,b) in zip(portions,portions[1:]):
        assert 0<end-base<=65535 and (b-a)%3==0
        f.write(struct.pack('<'+'H'*(b-a),*(q-base for q in fi[a:b])))
    if len(portions)>2:
        for offset in portions:
            f.write(struct.pack('<II',*offset))
portions=None
del vertices[start:]
del indices[fstart:]
for ob in set(scene.objects)-before:
    mirror=ob.copy()
    mirror.scale.x=-1
    scene.collection.objects.link(mirror)
# The carved lintel. Sculpt the large volumes of the five figures, then
# chase folds and masonry into that surface using the finer relief plate.
# Store depth, ambient visibility and a normal per sample. The same
# surveyed coordinates reconstruct the relief and its UVs in the browser.
import numpy as np
def west_carving():
    source=Path(os.environ.get('POLARIS_PLATES',Path(os.getenv('POLARIS_SITE','.'))/'cathedral'))
    image=bpy.data.images.load(str(source/'tympanum.webp'))
    image.colorspace_settings.name='Non-Color'
    w,h=image.size
    pixels=np.empty(w*h*4,dtype=np.float32)
    image.pixels.foreach_get(pixels)
    lum=pixels.reshape(h,w,4)[::-1,:,1]
    rows,cols=145,257
    y,x=np.mgrid[:rows,:cols]
    u=x/(cols-1); v=y/(rows-1)
    def roll(x,y,rw,rh,p=.64):
        return np.maximum(0.,1.-((u-x)/rw)**2-((v-y)/rh)**2)**p
    def smooth(a,b,f):
        q=np.clip((f-a)/(b-a),0.,1.)
        return q*q*(3.-2.*q)
    def blur(field,extent):
        out=field
        for axis in [0,1]:
            pad=[(0,0),(0,0)]
            pad[axis]=(extent+1,extent)
            s=np.pad(out,pad,mode='edge').cumsum(axis=axis,dtype=np.float64)
            n=2*extent+1
            out=((s[n:]-s[:-n]) if axis==0 else (s[:,n:]-s[:,:-n]))/n
        return out
    def sample(a):
        return a[np.rint((h-1)*v).astype(int),np.rint((w-1)*u).astype(int)]
    b=sample(blur(lum,8))
    c=sample(blur(lum,24))
    d=sample(blur(lum,3))
    form=roll(.5,.624,.117,.35)*.42+roll(.50,.278,.055,.126)*.58
    form+=roll(.50,.469,.136,.129)*.11
    for s in [-1,1]:
        form+=roll(.5+.187*s,.64,.071,.358)*.33
        form+=roll(.5+.176*s,.335,.044,.093)*.4
        form+=roll(.5+.316*s,.72,.067,.25)*.33
        form+=roll(.5+.308*s,.48,.041,.072)*.38
        form+=roll(.5+.407*s,.68,.06,.289)*.167
        form+=roll(.5+.045*s,.624,.039,.076)*.273
        form+=roll(.5+.068*s,.78,.035,.19)*.12
    depth=form*(.42+.58*smooth(.1,.52,c))+.235*smooth(.12,.69,b)+.216*smooth(.19,.52,c)
    depth+=.053*(d-b)+.049*(b-c)+.149*smooth(.882,.91,v)
    depth=blur(depth,1)*.58+depth*.42
    depth=np.clip(depth,0.,1.)
    def chisel(field,width,height,scale):
        # Integrate the open sky over twelve azimuths. Use physical
        # distances so a crease in a face can cast onto the next fold.
        ny,nx=field.shape
        dy,dx=height/(ny-1),width/(nx-1)
        iy,ix=np.mgrid[:ny,:nx]
        sky=0.
        for i in range(12):
            a=i*tau/12
            slope=np.zeros_like(field)
            for r in (1,2,4,7,12,20,33):
                xx=np.clip(ix+round(cos(a)*r),0,nx-1)
                yy=np.clip(iy+round(sin(a)*r),0,ny-1)
                distance=np.maximum(.01,np.hypot((xx-ix)*dx,(yy-iy)*dy))
                slope=np.maximum(slope,(field[yy,xx]-field)*scale/distance)
            sky+=1./(1.+slope*slope)
        sy,sx=np.gradient(-field*scale,dy,dx)
        length=np.sqrt(1.+sx*sx+sy*sy)
        payload=np.stack((field,sky/12,.5+.5*sx/length,.5+.5*sy/length),axis=-1)
        return np.rint(255*payload).astype('uint8').tobytes()
    # The photographed block is rebated behind the innermost roll.
    # The easing into the perimeter lets the carving stand clear of
    # the reveals without a rectangular edge in the side lights.
    lip=152.-np.hypot(np.abs(u-.5)*257.+17.,139.*(1.-v)+8.)
    depth*=smooth(1.18,11.,lip)*(.3+.7*smooth(.0,6.,139.*(1.-v)))
    panel=chisel(depth,257,139,19)
    z=920.-np.rint(depth*255)*19./255.
    points=np.stack(((u-.5)*257,-302.+v*139.,z),axis=-1)
    faces=[(n,n+1,n+cols+1,n+cols) for n in range((rows-1)*cols)
           if n%cols<cols-1 and lip.flat[n]>-1.05]
    ob=mesh('Tympanum | the keeper of the keys',points.reshape((-1,3)).tolist(),faces,1,export=False)
    tex=ob.data.uv_layers.new(name='Bas relief')
    for loop in ob.data.loops:
        k=loop.vertex_index
        tex.data[loop.index].uv=(u.flat[k],1.-v.flat[k])
    carving=mats[1].copy()
    carving.name='Portal | carved keystone'
    carving.use_nodes=True
    tree=carving.node_tree
    node=tree.nodes.new('ShaderNodeTexImage')
    image.pack()
    node.image=image
    tree.links.new(node.outputs['Color'],tree.nodes.get('Principled BSDF').inputs['Base Color'])
    ob.data.materials[0]=carving

    # Give each figure its own shoulders, head, elbows, hands and base.
    # The colour plate supplies fine tool marks. It is never used as the
    # silhouette of a flat billboard.
    guards=bpy.data.images.load(str(source/'guardians.webp'))
    guards.colorspace_settings.name='Non-Color'
    w,h=guards.size
    pixels=np.empty(w*h*4,dtype=np.float32)
    guards.pixels.foreach_get(pixels)
    stone=pixels.reshape(h,w,4)[::-1]
    lum=stone[:,:,1]
    alpha=stone[:,:,3]
    nc,nr=64,217
    assert cols*rows+nc*nr*2<=65536
    y,x=np.mgrid[:nr,:nc]
    slabs=[]
    for j,side in enumerate((-1,1)):
        u=(x/(nc-1)+j)*.5
        v=y/(nr-1)
        pigment=sample(blur(lum,4))
        base=sample(blur(lum,18))
        visible=sample(blur(alpha,3))
        u=u*2-j
        axis=.486 if side<0 else .505
        head=.54 if side<0 else .443
        centre=axis+(head-axis)*np.exp(-86.*(v-.106)**2)
        radius=.263+.062*np.exp(-38.*(v-.34)**2)-.058*np.exp(-160.*(v-.076)**2)
        waist=np.clip(1.-((u-centre)/radius)**2,0,1)**.52
        torso=waist*(.42+.04*np.cos((v-.34)*8.))
        form=.073+.51*torso+.176*waist
        form+=.242*roll(head,.103,.153,.082)+.14*roll(head-.055*side,.114,.064,.023)
        form+=.134*roll(axis,.23,.263,.082)
        if side<0:
            form+=.242*roll(.576,.311,.136,.071)+.177*roll(.452,.334,.214,.073)
            form+=.064*roll(.567,.046,.18,.061)
        else:
            form+=.341*roll(.507,.245,.084,.09)+.193*roll(.503,.327,.16,.067)
            form+=.149*roll(.433,.075,.226,.078)
        for s in (-1,1):
            form+=.18*roll(axis+s*.179,.34,.101,.099)
            form+=.096*roll(axis+s*.131,.687,.079,.26)
            form+=.142*roll(axis+s*.119,.927,.116,.052)
        form+=.116*(base-.36)+.146*(pigment-base)
        form*=.74+.26*smooth(.35,.89,visible)
        form=form*(1.-smooth(.937,.955,v))+.48*smooth(.937,.955,v)
        form=blur(form,1)*.29+form*.71
        form=np.clip(form,0.,1.)
        # Use the axis of each niche. Projecting the depth along the
        # original survey ray sheared the head, hem and plinth sideways.
        # The lower face beds on the bracket at +54 cm.
        # Close the silhouette in section. The front follows the carved
        # folds. A splayed shoulder rolls into an elliptical back with
        # a narrow return to the supporting stone behind the carving.
        span=np.empty((nr,2))
        for iy in range(nr):
            good=np.flatnonzero(visible[iy]>.69)
            span[iy]=(good[0],good[-1]) if len(good)>2 else (np.nan,np.nan)
        for col in (0,1):
            valid=np.where(np.isfinite(span[:,col]))[0]
            a=np.interp(np.arange(nr),valid,span[valid,col])
            span[:,col]=np.convolve(np.pad(a,(2,2),mode='edge'),[.064,.23,.412,.23,.064],mode='valid')
        middle=span.mean(axis=1)[:,None]
        breadth=((span[:,1]-span[:,0])*.5)[:,None]
        # Put more samples across the front of the face and hands.
        split=44
        angle=pi*np.where(x<=split,x/split,1.+(x-split)/(nc-1-split))
        w0=middle-breadth*np.cos(angle)
        w1=np.rint(w0).astype(int)
        wx=np.clip(w0/(nc-1),0.,1.)
        edge=visible[y,w1]
        front=angle<=pi
        sidewall=np.sin(angle)
        crown=.117+.883*smooth(.0,.018,v)
        form0=form[y,w1]
        shape=3.2+.49*np.minimum(breadth,21.)+.68*np.cos(angle*6.+v*17.)
        skin=sidewall*np.where(front,shape+.79*(form0*22.-10.),.76*shape)
        # A continuous plinth, ranging from 11 to 14 cm in radius,
        # makes full contact with the bracket beneath the figure.
        plinth=smooth(.936,.961,v)
        profile=12.3+1.49*np.cos((v-.962)*104.)
        ox=(1.-plinth)*(wx-.5)*35.-plinth*profile*np.cos(angle)
        oz=(1.-plinth)*(777.3-skin)+plinth*(772.-profile*np.sin(angle))
        ox=ox*crown+(middle/(nc-1)-.5)*35.*(1.-crown)
        oz=oz*crown+777.3*(1.-crown)
        p=np.stack((side*263.+ox,-188.+v*134.,oz),axis=-1)
        p=np.rint(p*16.)/16.
        # UVs for the narrow turned edge remain inside the measured
        # outline. The sides and rear have the same mineral finish.
        wx=np.where(front,wx,(middle-.67*breadth*np.cos(angle))/(nc-1))
        wx=np.where(edge>.7,wx,.77*wx+.23*middle/(nc-1))
        dx=np.gradient(p,axis=1)
        dy=np.gradient(p,axis=0)
        normal=np.cross(dy,dx)
        normal[:,0]=normal[:,-1]=(normal[:,0]+normal[:,-1])*.5
        normal/=np.maximum(.000001,np.linalg.norm(normal,axis=-1,keepdims=True))
        ao=np.frombuffer(chisel(form,35.,134.,22.),'u1').reshape(nr,nc,4)
        packed=np.zeros((nr,nc,16),dtype='u1')
        packed[:,:,:4]=np.rint(np.stack((wx,v),axis=-1)*65535).astype('<u2').view('u1')
        packed[:,:,4:10]=(p*16.).astype('<i2').view('u1')
        packed[:,:,10:13]=np.rint(127.*normal).astype('i1').view('u1')
        packed[:,:,13]=ao[y,w1,1]
        packed[:,:,14]=np.rint(255.*smooth(-.24,.12,sidewall)).astype('u1')
        slabs.append(packed.tobytes())
        faces=[(n,n+1,n+nc+1,n+nc) for n in range((nr-1)*nc) if n%nc<nc-1]
        faces.append(tuple(range(nc-2,-1,-1)))
        faces.append(tuple(range((nr-1)*nc,nr*nc-1)))
        ob=mesh('West front | attendant',p.reshape((-1,3)).tolist(),faces,1,export=False)
        uv=ob.data.uv_layers.new(name='Stone')
        for loop in ob.data.loops:
            k=loop.vertex_index
            uv.data[loop.index].uv=((wx.flat[k]+j)*.5,1.-v.flat[k])
        m=carving.copy()
        m.name='Portal | attendant'
        m.node_tree.nodes[node.name].image=guards
        ob.data.materials[0]=m
    guards.pack()
    with (dest/'relief.bin').open('wb') as out:
        out.write(struct.pack('<HHHH',cols,rows,nc,nr))
        out.write(panel)
        out.writelines(slabs)
west_carving()
# One hanging leaf. The second uses its reflected ironwork on a different
# part of the timber scan. All measurements are cm from the meeting stile.
gateway=[]
def fitting(name,points,faces,material):
    ob=mesh('North door | '+name,points,faces,material)
    gateway.append(ob)
    return ob
def tube(name,mat,points,section,closed=False):
    v=[]; f=[]
    for i,point in enumerate(points):
        x,y,z,w=point
        a,b=points[(i-1)%len(points) if closed else max(i-1,0)],points[(i+1)%len(points) if closed else min(len(points)-1,i+1)]
        dx=b[0]-a[0]; dy=b[1]-a[1]
        h=max(.001,hypot(dx,dy))
        n=len(section)
        for j,(r,d) in enumerate(section):
            v.append((x-w*r*dy/h,y+w*r*dx/h,z-d))
            q=len(v)-1
            if closed or i<len(points)-1:
                u=i*n+(j+1)%n
                f.append((q,u,(u+n)%(n*len(points)),(q+n)%(n*len(points))))
    return fitting(name,v,f,mat)
def boss(x,y,z,r,m=16,n=16):
    def p(b):
        return lambda a:(x+r*sin(b)*cos(a),y+r*sin(b)*sin(a),z-r*.67*cos(b)+.05*sin(a*4))
    ob=shell('North door | rivet',m,[p(j*pi/10) for j in range(7)],n)
    gateway.append(ob)
def peened(x,y,j):
    # The strikes at the meeting rail pass within a hand's breadth of
    # the camera. Compress a turned washer into the iron and hammer the
    # crown slightly off-centre. Keep a dark rebate around the shank.
    def bead(d,r):
        def point(a):
            b=r+.013*cos(3*a+j)+.009*sin(7*a)
            return (x+b*cos(a),y+b*sin(a),d)
        return point
    gateway.append(shell('North door | washer',2,[bead(z,r) for z,r in
            [(-.714,1.511),(-.84,1.432),(-.911,1.388),(-.948,1.25),
             (-.893,1.21),(-.848,1.083),(-.811,.939)]],24))
    def round_head(r,z):
        def sample(a):
            off=.021*sin(4*a+j)+.014*cos(9*a+3*j)
            return (x+(1.+off)*r*cos(a)+.021*sin(j),y+(1.+off)*r*sin(a),z+.63*off*r)
        return sample
    gateway.append(shell('North door | peened head',5,[round_head(r,z) for r,z in
             [(1.017,-.757),(1.061,-.873),(1.024,-.984),(.94,-1.127),
              (.802,-1.29),(.521,-1.414),(.354,-1.449),(.06,-1.456),(.002,-1.45)]],25))
def hoop(name,mat,x,y,z,r,w,rx=1,sz=40):
    path=[(x+rx*r*cos(a*tau/sz),y+r*sin(a*tau/sz),z,w) for a in range(sz)]
    return tube(name,mat,path,[(cos(i*tau/10),w*sin(i*tau/10)) for i in range(10)],True)
def leafwood():
    # Individual staves follow the actual joints in the 2 m timber scan.
    seams=[0.,.160-.058,.269-.058,.380-.058,.5-.058,.613-.058,.725-.058]
    scale=126.53/seams[-1]
    for j in range(6):
        x0=seams[j]*scale
        x1=seams[j+1]*scale
        z0=[-.11,.13,-.04,.08,.015,.03][j]
        grooves=[(x0+.023,10.61),(x0+.023,1.5),(x0+.068,.71),(x0+.19,.233),(x0+.426,.035)]
        grooves+=[(x0+.89+(x1-x0-1.78)*k/13,.046*sin(k*.65+j)) for k in range(14)]
        grooves+=[(x1-.48,.049),(x1-.24,.17),(x1-.09,.42),(x1-.026,1.34),(x1-.026,10.4)]
        v=[];f=[]
        for q in range(39):
            y=-169.+290*q/38
            for k,(x,z) in enumerate(grooves):
                wobble=sin(.138*y+.053*x)*.031+sin(.023*y+j*.31)*.067+random.uniform(-.047,.047)
                n=len(v)
                v.append((x,y,z+z0+wobble))
                if q<38 and k<len(grooves)-1:
                    f.append((n,n+len(grooves),n+len(grooves)+1,n+1))
        fitting('hand-planed oak',v,f,0)
    # Quarter round bead along each side of the recessed field.
    for x in (6.61,119.28):
        tube('stile',1,[(x,-168.7,-.12,2.1),(x,120.,-.12,2.1)],
             [(-1,-.5),(-1,.28),(-.87,.46),(-.62,.27),(-.44,.73),(-.16,1.01),(.22,1.02),
              (.48,.61),(.55,.25),(.88,.24),(1,.44),(1,-.45)])
    strap=[(-1.,-.48),(-1,.51),(-.9,.74),(-.82,.76),(-.75,.62),(-.65,.79),
           (.65,.79),(.85,.61),(.93,.72),(1,.51),(1,-.48)]
    tube('strike plate',2,[(3.3,-168.9,0.,2.88),(3.3,120.,0.,2.88)],strap)
    tube('hanging stile',2,[(123.65,-168.9,0.,2.68),(123.65,120.,0.,2.68)],strap)
    for j in range(16):
        peened(3.38,-159.6+j*18.,j)
        boss(123.47,-159.6+j*18.,-.78,1.13,5,14)
    def ribbon(points,w):
        path=[(x,y,-.16,w*r) for x,y,r in points]
        return tube('forged strap',2,path,strap)
    def cubic(points):
        out=[]
        for p in range(0,len(points)-3,3):
            for i in range(8):
                t=i/8; s=1-t
                out.append(tuple(sum(points[p+j][k]*b for j,b in enumerate((s*s*s,3*t*s*s,3*t*t*s,t*t*t))) for k in range(3)))
        return out+[points[-1]]
    for cy in [-104,67]:
        # Two scrolled straps, split leaves and tapered diamond terminals.
        ribbon([(126,cy,1.57),(118,cy,1.47),(107,cy,1.),(79,cy,.96),(55,cy,.91),
                (39,cy,.84),(33,cy,.62),(29,cy,1.35),(21,cy,.036)],2.29)
        for dx in [122,107,88,70,51,36,29]:
            boss(dx,cy,-.93,1.22 if dx!=29 else .68,5,12)
        for sy in [-1,1]:
            def scroll(points,r):
                ribbon(cubic([(x,cy+y*sy,u) for x,y,u in points]),r)
            scroll([(116,1,1.27),(100,4,.84),(98,19,.74),(78,19,.71),
                 (58,19,.63),(59,6,.56),(69,7,.48),(74,7.4,.5),(75,13,.85),(70,12,.067)],1.64)
            scroll([(103,9,.82),(94,15,.8),(103,20,.65),(113,16,.68),
                 (118,14,.72),(112,11,.48),(109,14,.02)],1.21)
            scroll([(93,16,.94),(87,22,.93),(92,29,.92),(99,25,.065)],1.28)
            scroll([(81,18,.93),(78,20,1.45),(82,25,1.12),(73,27,.05)],1.34)
            scroll([(85,17,.79),(78,13,.84),(84,10,.87),(80,8,.04)],1.08)
            scroll([(48,1,1.35),(39,2,1.),(32,10,.87),(34,14,.78),
                    (38,19,1.),(45,13,.86),(40,11,.04)],1.23)
            scroll([(54,.9,1.),(51,2,1.28),(49,10,1.12),(44,8,.05)],1.18)
            scroll([(46,3,.72),(42,5,.87),(34,3,.94),(33,9,.017)],.96)
            for x,y in ((93,16),(67,17),(36,15),(110,16)):
                boss(x,cy+y*sy,-.815,.73,3,10)
    # A hammered quatrefoil boss. The loose hoop is a separate body.
    x=35.61; y=-2.43
    def rosette(r,z):
        def point(t):
            rad=r*(1+.197*cos(4*t)+.034*cos(16*t))
            return x+rad*sin(t),y+rad*cos(t),z
        return point
    gateway.append(shell('North door | escutcheon',2,[rosette(r,z) for r,z in [
        (.1,-1.37),(7.,-1.43),(9.15,-1.05),(10.,-.96),(10.3,-1.32),(10.81,-1.36),
        (11.32,-1.06),(11.45,.18)]],80))
    for j in range(4):
        t=j*pi/2
        boss(x+11.6*cos(t),y+11.6*sin(t),-1.33,.78,5,12)
    for j in range(16):
        a=(j+.5)*tau/16
        boss(x+6.72*cos(a),y+6.72*sin(a),-1.37,.56,3,8)
    hoop('chased rim',3,x,y,-1.41,7.82,.47)
    hoop('beaded rim',3,x,y,-1.6,4.97,.52)
    boss(x,y,-1.62,4.43,3,24)
    # Two hinge ears at the barrel.
    for u in [-3.03,3.03]:
        boss(x+u,y+3.38,-3.6,1.81,2,12)
    tube('barrel',3,[(x-5.21,y+3.19,-3.95,1.65),(x+5.22,y+3.19,-3.95,1.65)],
            [(cos(i*tau/18),1.63*sin(i*tau/18)) for i in range(18)])
    hoop('pendant ring',4,x,y+13.,-4.1,9.86,1.34,.944,64)
    hoop('grip moulding',4,x,y+13.,-5.296,9.84,.245,.944,64)
    for sign in (-1,1):
        for i in range(2):
            a=pi/2+sign*(.49+.08*i)
            boss(x+9.31*cos(a),y+13.+9.86*sin(a),-4.12,1.67,4,12)
    boss(x,y+23.3,-.94,2.47,3,18)
door_vertex_start=len(vertices)
door_index_start=len(indices)
materials_portico=mats
mats={}
for i,(name,col,rough,metal) in enumerate([
        ('Weathered oak',(.126,.068,.041),.58,0),('Bead',(.092,.044,.021),.38,0),
        ('Forged iron',(.039,.03,.024),.51,.78),('Aged bronze',(.34,.15,.047),.25,.85),
        ('Knocker',(.42,.228,.094),.23,.82),('Peened heads',(.13,.087,.049),.384,.72)]):
    mat(i,name,col,rough,metal)
leafwood()
hardware(tube,fitting,boss)
mats=materials_portico
with (dest/'gate.bin').open('wb') as f:
    count=len(vertices)-door_vertex_start
    total=len(indices)-door_index_start
    assert count<65536
    print('Door leaf',count,'vertices,',total//3,'triangles')
    f.write(struct.pack('<III',count,total,0))
    f.write(b''.join(vertices[door_vertex_start:]))
    f.write(struct.pack('<'+'H'*total,*(i-door_vertex_start for i in indices[door_index_start:])))
del vertices[door_vertex_start:]
del indices[door_index_start:]
for ob in gateway:
    ob.location=(0,D,0)
    mirror=ob.copy()
    mirror.scale.x=-1
    scene.collection.objects.link(mirror)
# Turned bronze bases with flared lips. A hollow pool, soft drips cast down
# the body of the wax and a slightly crooked wick give each candle its own edge.
def candle(x,z,y,r,h,covered=False):
    base=y-h
    lathe('Beeswax | brass saucer',2,x,z,[(y-1.4,.06),(y-1.4,r*1.07),(y-2.2,r*1.24),
           (y-2.1,r*1.39),(y-1.37,r*1.4),(y-.85,r*1.21),(y-.7,r*1.1),(y+.04,r*1.16)],20)
    q=random.uniform(0,tau)
    def wax(level,w,weight):
        def p(a):
            ripple=sin(3*a+q)+.47*sin(6*a+q)+.21*sin(10*a)
            k=r*w+.065*sin(11*a+q)+.036*sin(16*a)
            return x+k*sin(a),base+level+weight*ripple,z-k*cos(a)
        return p
    shell('Beeswax | cup and melt pool',4,[wax(.8,.01,0),wax(.73,.44,.065),wax(.49,.77,.19),
            wax(-.12,.92,.62),wax(.02,.99,.64),wax(.68,1,.44),wax(2.45,1,.23),
            wax(h*.6,.99,.09),wax(h-1.22,1.,0)],24)
    for n in range(6):
        a=q+n*1.051
        run=min(h*.76,random.uniform(2.,h*.62))
        scale=random.uniform(.285,.68)
        lathe('Beeswax | cooled drips',4,x+r*.98*sin(a),z-r*.98*cos(a),[(base+.74,scale),
             (base+run*.69,scale*.59),(base+run*.91,scale*.78),(base+run,scale*.62),
             (base+run+.3,.056)],7)
    lathe('Beeswax | smoked wick',13,x,z,[(base-.87,.094),(base-.51,.143),(base+.88,.135)],7)
    lights.append((x,base-.36,z,random.uniform(3.2,4.75) if not covered else 4.58))

# Three distinct elevations. Check the lip of every saucer against the
# rounded nosing, neighbouring cups and the octagonal pier footings.
wax_rows=[(135.,874.,120,3.6,26),(150.5,869.,120,4.,18),(131.,857.,120,2.76,13),
          (160.,855.8,120,4.3,34),(167.3,835.4,135,4.72,38),(188.,822.7,135,3.9,21),
          (154.,826.4,135,4.46,15),(213.,790.4,150,3.8,16),(197.,800.5,150,4.35,21)]
for i,(x,z,y,r,h) in enumerate(wax_rows):
    assert z-1.4*r>848-34*((y-120)/15)
    assert z+1.4*r<({120:929,135:848,150:814}[y])
    assert all(hypot(x-px,z-pz)>1.4*(r+pr) for px,pz,py,pr,_ in wax_rows[:i] if y==py)
    assert tree.find_nearest(Vector((x,y,z)))[3]>1.4*r
for side in [-1,1]:
    for x,z,y,r,h in wax_rows:
        candle(side*x,z,y,r,h+random.uniform(-3,4))

# The lanterns sit a few cm below the powder. They share one physical lamp
# assembly, but the lengths of the candles and the setting angles differ.
def lantern(x,z,h,turn):
    post=19
    snow=20
    s=h/76
    def point(a,r,d):
        return (x+r*s*sin(a+turn),165-d*s,z-r*s*cos(a+turn))
    def mould(label,mat,rows,n=8):
        def ring(d,r):
            return lambda a:point(a,r,d)
        return shell('Lantern | '+label,mat,[ring(*p) for p in rows],n)
    mould('cast plinth',post,[(9.1,.01),(9.1,12.11),(9.58,13.7),(9.39,14.04),
            (8.52,14.14),(8.31,13.46),(7.28,12.97),(6.87,13.81),(6.18,13.75),(4.72,12.63),
            (2.53,12.63),(1.88,14.57),(1.48,14.76),(-1.72,14.8),(-2.85,13.22)])
    mould('canopy',post,[(58.97,.14),(58.8,3.41),(57.76,4.25),(57.02,4.43),
            (56.49,5.12),(55.76,4.76),(55.31,5.16),(54.4,5.24),(48.02,14.07),
            (47.68,14.71),(46.96,14.59),(46.64,13.82),(45.63,13.55),(45.08,13.88),
            (44.62,13.74),(43.85,13.13),(41.61,13.28),(41.84,11.76),(42.4,1.1)])
    mould('crown',2,[(63.05,.15),(62.73,1.48),(61.96,2.36),(60.52,2.27),(59.83,1.87),
            (59.52,3.57),(58.16,3.61),(57.93,3.03)],20)
    for i in range(8):
        a=i*tau/8
        px,_,pz=point(a,12.48,0)
        lathe('Lantern | rib',post,px,pz,[(165-d*s,r*s) for d,r in [(44.,1.21),(43.,1.42),(41.,1.32),
           (40.,.76),(11.9,.65),(11.3,1.1),(10.6,1.23),(7.2,1.18)]],8)
        lathe('Lantern | crockets',2,px,pz,[(165-d*s,r*s) for d,r in [(53.,.07),(51.,.67),(50.6,.95),
            (49.81,.63),(48.4,1.24),(46.83,1.27)]],8)
        # An ogive in the head of each clear pane.
        def arch(q):
            b=a+q*pi/4
            d=34.+7.7*(1-abs(q*2-1)**.66)
            return lambda u:point(b,11.78+.46*sin(u),d+.72*cos(u))
        shell('Lantern | tracery',post,[arch(j/10) for j in range(11)],5)
        # Raised ridges running down the eight sides of the roof.
        def rib(k):
            return lambda u:point(a,4.91+9.64*k+.54*sin(u),55.29-7.49*k+.57*cos(u))
        shell('Lantern | ridge',2,[rib(k) for k in (0,.5,1.)],6)
    def bail(theta):
        def v(a):
            k=6.42+.83*cos(a)
            b=turn+sin(x)*.433
            return x+(k*sin(theta)*cos(b)+.82*sin(a)*sin(b))*s,165-(68.7-k*cos(theta))*s,z+(k*sin(theta)*sin(b)-.82*sin(a)*cos(b))*s
        return v
    shell('Lantern | hinged bail',post,[bail(j*tau/26) for j in range(27)],8)
    def powdered(d,r,w):
        def p(a):
            k=.7+.42*sin(a*5+turn)+.22*sin(a*11.84+turn)
            ca=abs((a+pi/8)%(pi/4)-pi/8)
            return point(a,r*cos(pi/8)/cos(ca),d+w*k)
        return p
    shell('Lantern | settled snow',snow,[powdered(*row) for row in [
         (56.58,4.85,.56),(55.5,7.12,1.45),(51.9,11.91,1.32),(48.92,14.28,1.17),
         (47.26,14.75,1.17),(47.2,13.85,.7)]],40)
    candle(x,z,165-s*9,4.8*s,random.uniform(15.3,19.6)*s,True)

for side in [-1,1]:
    lantern(181*side,542,72+side*2,.31*side+.01)
    lantern(372*side,364,81,.41*side)
    lantern(176*side,738,60-side*2,-.13*side)
def shoe(s):
    # Goodyear welt, stacked heel and a long, subtly asymmetric almond toe.
    # The origin is the centre of rotation of the ankle.
    x=9*s
    m=9 if s<0 else 10
    def row(y,w,back,toe,power=1,crease=0):
        def p(a):
            u=.5-.5*cos(a)
            arc=sin(a)
            t=math.copysign(abs(arc)**power,arc)
            ball=1+.115*exp(-((u-.685)*6.4)**2)-.12*exp(-((u-.36)*7.2)**2)
            toe_in=-s*max(0,u-.63)*2.23
            bend=.28*sin(a*4+y*.89)*crease
            return (x+toe_in+(w*ball+bend)*t,
                y-1.12*max(0,(u-.8)*5)**2+.21*crease*sin(a*6),
                back+(toe-back)*u-bend*cos(a))
        return p
    upper=[(-21.4,5.2,-5,6.8),(-21.1,5.78,-5.56,7.45),
        (-20.63,5.87,-5.62,7.45),(-20.5,5.65,-5.43,7.1),
        (-18.4,5.46,-5.32,7.32,1,.7),(-16.4,5.18,-5.49,7.44,1,1),
        (-14.6,5.11,-5.76,7.6,1,.65),(-13.1,4.94,-6.,7.69,1,.26),
        (-11.2,4.91,-6.31,8.95,.88,.95),(-10.2,4.97,-6.56,10.41,.85,1),
        (-9.4,5.13,-6.66,12.2,.81,.73),(-8.42,5.24,-6.74,14.8,.79,.32),
        (-7.86,5.29,-6.8,16.74,.73,.09),(-6.94,5.3,-6.74,19.15,.74),
        (-5.86,5.36,-6.63,20.57,.75),(-4.6,5.33,-6.65,21.19,.75),
        (-3.91,5.22,-6.5,21.28,.73),(-3.54,5.05,-6.34,21.13,.73)]
    shell('Oxford | burnished calfskin',m,[row(*p) for p in upper],48)
    def welt(y,w,back,toe,bottom=False):
        def v(a):
            px,py,pz=row(y,w,back,toe,.69)(a)
            fore=min(1,max(0,(pz-1.5)*.146))
            py+=fore*fore*(3-2*fore)*1.49
            if bottom: py+=.96*fore
            return px,py,pz
        return v
    shell('Oxford | stitched welt and forepart',m,[welt(*d) for d in [
        (-3.58,5.02,-6.42,21.07),(-3.51,5.65,-7.01,21.57),
        (-3.44,5.82,-7.27,21.86),(-3.18,5.87,-7.31,21.89),
        (-3.0,5.82,-7.26,21.81),(-2.95,5.67,-7.13,21.58),
        (-2.88,5.73,-7.12,21.66),(-2.50,5.69,-7.09,21.63,True),
        (-2.45,5.51,-6.93,21.36,True),(-2.47,.08,6.90,7.09,True)]],48)
    # Stacked block heel, rounded on the back, straight on the breast.
    def heel(y,w,d):
        def v(a):
            def f(t): return math.copysign(abs(t)**.68,t)
            return (x+w*f(sin(a)),y,-1.28-d*f(cos(a)))
        return v
    shell('Oxford | stacked heel',m,[heel(*p) for p in [
        (-2.78,4.91,5.73),(-2.51,4.95,5.84),(-1.18,4.92,5.78),(-.82,4.96,5.83),
        (-.24,4.85,5.79),(-.07,4.65,5.59),(0,.08,.11)]],36)
    # The cap edge, quarters, back seam and the lacing stand proud of the upper.
    def piping(name,points,r):
        def circle(j):
            p=Vector(points[j])
            t=(Vector(points[min(len(points)-1,j+1)])-Vector(points[max(0,j-1)])).normalized()
            normal=t.cross(Vector((0,1,0)) if abs(t.y)<.89 else Vector((1,0,0))).normalized()
            b=t.cross(normal)
            return lambda a:tuple(p+r*(normal*cos(a)+b*sin(a)))
        shell(name,m,[circle(i) for i in range(len(points))],6)
    piping('Oxford | backstay',[(x,p[0],p[2]-.05) for p in upper],.166)
    for handed in [-1,1]:
        piping('Oxford | quarter',[row(*p)(handed*(1.49+.107*sin(i*.43))) for i,p in enumerate(upper)],.138)
        for j in range(5):
            h=-17.5+1.71*j
            depth=7.12+1.94*(j/4)**2
            piping('Oxford | waxed lace',[(x+handed*2.08,h,depth-.5),(x,h+.61,depth+.15),
                    (x-handed*2.08,h+1.22,depth+.1)],.176)
    ankle=11 if s<0 else 12
    lathe('Traveller | trouser',ankle,x,0,[(-94,10.),(-74,8.93),(-62,8.4),(-52,7.4),
          (-49,7.71),(-47,6.73),(-44.63,7.49),(-42,7.63),(-40,7.22),(-36,7.54),(-31,7.11),
          (-27,6.76),(-24,6.08),(-21,6.42),(-20.24,5.59),(-18,6.54),(-17.42,4.46),(-9,4.3)],24,.047)
for side in (-1,1):
    shoe(side)
# At rest the pilgrim is at the first set of lamps.
for ob in scene.objects:
    name=ob.data.materials[0].name
    if name.startswith('Traveller'): ob.location=(-104,385,-165)
    if name.startswith(('Left leaf','Right leaf')): ob.location=(0,D,0)
for j,(x,y,z,r) in enumerate(lights):
    if j%3==0:
        bpy.ops.object.light_add(type='POINT',location=(x,z,-y))
        l=bpy.context.object
        l.name='Warm votive %02d'%j
        l.data.color=(1,.49,.11)
        l.data.energy=410
        l.data.shadow_soft_size=7
bpy.ops.object.camera_add(location=(0,0,0),rotation=(pi/2,0,0))
scene.camera=bpy.context.object
scene.camera.data.lens=29.25
scene.camera.data.clip_end=3000
bpy.ops.object.light_add(type='SUN',location=(-350,260,700),rotation=(.7,-.61,-.55))
bpy.context.object.data.color=(.48,.66,1.)
bpy.context.object.data.energy=.68
bpy.data.texts.load(str(Path(__file__).resolve()))
bpy.ops.wm.save_as_mainfile(filepath=str(dest/'Polaris-Courtyard.blend'),compress=True)
assert len(vertices)<65536
with (dest/'threshold.bin').open('wb') as f:
    f.write(struct.pack('<III',len(vertices),len(indices),len(lights)))
    for p in lights:f.write(struct.pack('<4f',*p))
    f.write(b''.join(vertices))
    f.write(struct.pack('<'+'H'*len(indices),*indices))
print(len(vertices),'vertices,',len(indices)//3,'triangles,',len(lights),'candles')
