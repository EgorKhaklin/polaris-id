# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Carving and chased ironwork, in the porch's local centimetres.

The outlines are struck from the same compass centres as the voussoirs.
Each stem is seated against a roll, and the foliage curls out from it.
"""
from math import atan2, cos, pi, sin, tau
from random import Random

from mathutils import Vector


def carving(mesh, orders, arch_point):
    rng = Random(1438)
    forward = Vector((0., 0., -1.))

    def sweep(label, rows, kind=23, complete=True, flat=False):
        n = len(rows[0])
        spans = n if complete else n-1
        v = [tuple(q) for row in rows for q in row]
        f = []
        for i in range(1,len(rows)):
            for j in range(spans):
                a, b = i*n+j, i*n+(j+1)%n
                f.append((a-n,b-n,b,a))
        if complete:
            f.extend((tuple(reversed(range(n))),tuple(range(len(v)-n,len(v)))))
        return mesh(label,v,f,kind,flat=flat)

    def rib(label, path, r, kind=23, n=7):
        rings = []
        for i,p in enumerate(path):
            u = (path[min(len(path)-1,i+1)]-path[max(0,i-1)]).normalized()
            across = u.cross(forward).normalized()
            up = across.cross(u)
            size = r if isinstance(r,float) else r[i]
            rings.append([p+size*(across*cos(t*tau/n)+up*sin(t*tau/n)) for t in range(n)])
        sweep(label,rings,kind)

    def frond(base, along, radial, side, length, width, curl, label):
        # A projecting underside, sprung edges and a distinct midrib.
        rows=[]
        for t, breadth, bend in [(0.,.16,-.37),(.18,.43,.04),(.51,.99,.18),
                                 (.62,.71,.26),(.76,1.,.52),(.91,.72,.91),(1.,.076,1.05)]:
            centre=base+along*(t*length)+radial*(side*width*(1.07*t+.29*sin(pi*t)))
            centre+=forward*(bend*curl)
            row=[]
            for a,h in ((-1.,0.),(-.42,-.19),(0.,.51),(.37,-.16),(1.,.1),(.69,-.51),(-.69,-.54)):
                row.append(centre+radial*(a*breadth*width*.73)
                           +forward*(breadth*width*(.28+h)*.67))
            rows.append(row)
        sweep(label,rows)

    for j in (0,3,5):
        order=orders[j]
        radius=order[2]
        total=atan2(1.12,(1.12**2-1.)*.5)
        count=9+j
        # Locate the vine on the ridge of the relevant chisel profile.
        proud=(1.29,1.28,.69)[j%3]*radius
        for k in range(count):
            phase=rng.uniform(-.24,.24)
            def seat(t):
                a=(k+t)/count
                point=arch_point(order,a)
                normal=Vector((cos(a*total),-sin(a*total),0.))
                tangent=Vector((-sin(a*total),-cos(a*total),0.))
                turn=sin(t*tau+phase)
                return point+normal*(radius*.163*turn)+forward*(proud+.29),tangent,normal
            path=[seat(.022+.95*t/12)[0] for t in range(13)]
            rib('Archivolt | vine',path,.83 if j==0 else 1.07,1,8)
            for t,s in ((.09,1),(.25,-1),(.53,1),(.64,-1)):
                if k==count-1 and t>.51: continue
                origin,u,v=seat(t)
                frond(origin,u,v,s,rng.uniform(.68,.92)*radius,
                      radius*rng.uniform(.276,.375),rng.uniform(1.67,2.67),'Archivolt | foliate carving')

    # A compass rose at the crown. The second half is carved from
    # the opposite block, with both cut faces on the vertical joint.
    p=arch_point(orders[-1],1.)
    def point(a,r,d):
        return Vector((max(.0,r*cos(a)),p.y+r*sin(a),p.z-d))
    rows=[]
    for r,d in ((16.,-6.),(17.24,2.),(17.72,4.8),(17.4,6.9),(16.5,7.6),
                (15.7,7.26),(15.47,6.83),(14.84,7.41),(14.17,7.37),
                (13.8,6.4),(13.6,6.14),(8.1,6.89),(3.7,7.17),(3.4,9.86),(.04,10.74)):
        rows.append([point((i/64.-.5)*pi,r,d) for i in range(65)])
    sweep('Archivolt | Polaris boss',rows,1,False)
    for j in range(-2,3):
        t=j*pi/4
        reach=13.51 if not j%2 else 10.54
        rows=[]
        for at,wide,h in ((3.06,.11,9.3),(5.36,.35,10.85),(reach-.14,.021,7.61)):
            rows.append([point(t+min(pi/2-t,max(-pi/2-t,a*wide)),at,d)
                         for a,d in ((-1.,6.66),(0.,h),(1.,6.66),(0.,5.67))
                         if not (abs(j)==2 and a*j>0)])
        sweep('Archivolt | star rays',rows,flat=True)

    # The octagonal pedestal has two visible facets. Map the relief
    # to each face locally, so the blind arcade never bridges the arris.
    for side in (-1,1):
        def stone(u,y,d=0.):
            a=pi/8
            r=32.5*cos(a)+d
            return Vector((265.15+side*(r*sin(a)+u*cos(a)),y,805.3-r*cos(a)+u*sin(a)))
        for u in (-9.,9.):
            rib('Buttress | panel arris',[stone(u,y,.21) for y in (-4.,18.,43.,62.)],1.24,1,8)
        for direction in (-1,1):
            curve=[stone(direction*9.*(1.-t*t),-4.-16.*t,.27) for t in [i/11 for i in range(12)]]
            rib('Buttress | cusp',curve,1.27,1)
            rib('Buttress | mitre',[stone(direction*9.,62.,.21),stone(0.,62.,.21)],1.28,1)
        for y0 in (6.,42.):
            path=[]
            for k in range(41):
                theta=k*tau/40
                r=5.86+1.63*cos(4*theta+.13*side)
                path.append(stone(r*cos(theta),y0+r*sin(theta),.48))
            rib('Buttress | quatrefoil enclosure',path,.824)
        for a in (-1,1):
            for y in (14.,22.,30.):
                frond(stone(.0,y,.49),Vector((0.,1.,0.)),Vector((.924*side,0.,.383)),a,
                      6.8,2.51,1.73,'Buttress | oak sprig')
        rib('Buttress | tendril',[stone(.41*sin(i*1.34),12.+i*1.5,.41) for i in range(16)],.87,0)

    # Undercut stops support the two sides of the carved dais.
    for direction in (-1,1):
        base=Vector((263.+direction*8.,-34.2,766.6))
        for j in range(3):
            frond(base+Vector((direction*3.84*j,-j*1.67,j*1.37)),
                  Vector((0.,-1.,0.)),Vector((1.,0.,0.)),direction,
                  9.3+j*.54,3.1,3.58,'Sculpture | leaf bracket')


    # A second, smaller row of crochets curls beneath the capital lip.
    for j,(u,depth,radius) in enumerate(orders):
        z=929.-depth
        x=u/.925*z/929.
        h=-144*z/929.
        for j0 in (-1.5,-.5,.5,1.5):
            a=j0*pi/6.
            axis=Vector((sin(a),0.,-cos(a)))
            across=Vector((cos(a),0.,sin(a)))
            base=Vector((x,h+1.74,z))+axis*(radius*1.15)
            for s in (-1,1):
                frond(base,Vector((0.,-1.,0.))+axis*.134,across,s,7.76,1.37,2.4,'Order | curled leaf')

        if j not in (1,4):
            continue
        # Slender fillets on two shafts rise in opposite directions.
        # The stops sit entirely on the shaft between capital and base.
        step=(78.-h-10.)/6.
        for span in range(6):
            y=h+10.+span*step
            for m in range(3):
                def scroll(t):
                    a=t*.431*(1. if j==1 else -1.)+m*.77-.992
                    return Vector((x+radius*sin(a),y+t*step,z-radius*cos(a)))
                path=[scroll(.041+.918*k/14.) for k in range(15)]
                radii=[.614-.42*(abs(i/7-1.)**8) for i in range(15)]
                rib('Order | twisted fillet',path,radii,0,8)


def hardware(tube, fitting, boss):
    """The forged leaves and branching hinge straps, in door space."""
    rng=Random(197)
    shape=[(-1.,-.57),(-1.,.21),(-.76,.39),(-.23,.45),(.0,.66),(.23,.47),(.76,.39),(1.,.21),(1.,-.57)]

    def leaf(x,y,theta,size,breadth,z=-.62,bronze=False):
        u,v=cos(theta),sin(theta)
        points=[]
        faces=[]
        turns=[(0.,.18,.08),(.21,.51,.38),(.36,.94,.44),(.47,.72,.53),
               (.59,.82,.58),(.71,.56,.46),(.88,.39,.71),(1.,.036,.57)]
        section=((-1.,.0),(-.43,-.11),(0.,.36),(.41,-.13),(1.,0.),(.56,-.49),(-.56,-.46))
        n=len(section)
        curve=rng.uniform(-.33,.33)
        for i,(f,r,d) in enumerate(turns):
            for k,(w,depth) in enumerate(section):
                b=breadth*(r*w+curve*sin(pi*f))
                points.append((x+f*size*u-b*v,y+f*size*v+b*u,z-d-depth*r))
                a=i*n+k
                c=i*n+(k+1)%n
                if i:faces.append((a-n,c-n,c,a))
        faces.extend((tuple(reversed(range(n))),tuple(range(len(points)-n,len(points)))))
        fitting('chased acanthus',points,faces,3 if bronze else 2)

    def curl(origin,control,elbow,tip,w):
        path=[]
        for j in range(19):
            u=j/18.
            a=1.-u
            b=[a*a*a,3.*u*a*a,3.*u*u*a,u*u*u]
            q=[sum(scale*x for scale,x in zip(b,coord))
               for coord in zip(origin,control,elbow,tip)]
            path.append((*q,-.243-.122*sin(pi*u),w*(1.-.63*u)))
        tube('arched stay',2,path,shape)

    for y in (-104.,67.):
        for s in (-1,1):
            leaf(75.,y+26.*s,s*2.48,7.27,2.34)
            leaf(96.,y+26.*s,s*.43,6.69,2.11)
            leaf(110.,y+15.*s,s*-2.47,4.28,1.53)
            leaf(36.,y+11.*s,2.98*s,8.26,2.01)
            leaf(46.,y+3.*s,1.14*s,7.27,1.71)
            leaf(83.,y+13.*s,-1.836*s,6.35,1.66)
            curl((118.,y+.7*s),(104.,y+14.*s),(112.,y+26.*s),(90.,y+35.*s),1.87)
            curl((105.,y+26.*s),(111.,y+25.*s),(115.,y+30.*s),(110.,y+32.*s),.964)
            leaf(91.4,y+34.57*s,s*2.82,9.55,2.49)
            leaf(96.6,y+32.24*s,s*1.62,6.73,1.75)
            leaf(112.,y+31.4*s,s*2.21,4.76,1.44)
            # Each small pin anchors the root of the terminal leaf.
            for a,d in ((74.5,26.),(96.,26.),(111.,31.),(92.,34.11),(104.41,26.1)):
                boss(a,y+d*s,-.923,.557,5,9)
            for x in (51.,70.,88.,107.):
                leaf(x,y+.11*s,1.58*s,3.48,.96,-.96,True)
        # Arrowhead finial points towards the meeting stile.
        for a in (-.54,0.,.54):
            leaf(28.,y,pi+a,10.28 if not a else 7.,1.94,-.884,a==0.)

    # A narrower strap holds the centre of the door against warping.
    # Stop its tip beyond the hand, the ring and its swept arc.
    for s in (-1,1):
        curl((124.,-12.+s),(112.,-14.+24.*s),(85.,-10.+26.*s),(81.,-12.+12.*s),1.73)
        curl((80.,-12.+12.*s),(79.,-12.+4.*s),(94.,-12.+6.*s),(89.,-12.+14.*s),1.14)
        curl((104.,-12.+17.8*s),(92.,-12.+22.*s),(109.,-12.+32.*s),(108.,-12.+24.*s),.83)
        leaf(90.,-12.+12.8*s,2.78*s,4.6,1.37)
        leaf(96.,-12.+18.*s,2.25*s,7.8,2.21)
        leaf(85.,-12.+16.*s,2.89*s,7.9,1.95)
        leaf(77.,-12.+.51*s,2.29*s,8.1,1.9)
    tube('middle strap',2,[(q,-12.,-.27,w) for q,w in ((125.,3.42),(113.,2.16),(89.,1.6),
         (79.,1.66),(75.,2.41),(66.,1.01),(58.,.09))],shape)
    for x in (123.,114.,104.,89.,77.):
        boss(x,-12.,-1.,1.08,5,13)
    leaf(70.,-12.,pi,13.84,2.11,-.92,True)
    # Radial stops around the lock, clear of the loose hoop.
    for j in range(12):
        a=tau*(j+.5)/12.
        x,y=35.61+8.42*cos(a),-2.43+8.42*sin(a)
        if y>1.7:continue
        leaf(x,y,a,3.48+1.15*cos(4*a),1.14,-1.32,True)
