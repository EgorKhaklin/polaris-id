# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""West front, dimensions in cm. X east, Y into the abbey, Z up.

The ground is -165, the sill -120. The oak doors meet at (0,929,0).
Each order has an independent mesh, bed depth, weathering and snow line.
The same surfaces feed the Unreal set and the depth of the dissolves.
"""
from collections import defaultdict
import math
import random

from statues import gutter,outlet
import compass
from quarry import Yard
from minster import GreatChurch,monument
from math import sin, cos, pi, tau, sqrt, atan2, hypot

STONE, RIB, CAP, MORTAR, ROOF, GILT = "Stone", "Rib", "Snow", "Mortar", "Copper", "Bronze"
SLATE, IRON, GLASS, WEST = "Shingle", "Iron", "Lancet", "Wheel"


class Part:
    def __init__(self):
        self.verts = []
        self.faces = []
        self.mat = []
        self.uv = {}
        self.cuts = []

    def add(self, points):
        k = len(self.verts)
        self.verts.extend(points)
        return k

    def face(self, mat, f, uv=None):
        if uv is not None:
            self.uv[len(self.faces)] = uv
        self.faces.append(f)
        self.mat.append(mat)

    def strip(self, rings, mat, ends=True, close=True):
        n = len(rings[0])
        k = self.add(v for ring in rings for v in ring)
        for j in range(len(rings)-1):
            p = k+j*n
            for i in range(n if close else n-1):
                b = (i+1) % n
                self.face(mat, (p+i,p+b,p+b+n,p+i+n))
        if ends and close:
            self.face(mat,tuple(k+j for j in reversed(range(n))))
            self.face(mat,tuple(k+n*(len(rings)-1)+j for j in range(n)))


def compose(detail="depth"):
    pieces = defaultdict(Part)
    yard=Yard(pieces,detail)
    weather = random.Random(1590)
    uniform = weather.uniform
    batch = "West"
    tones=random.Random(7139)

    def box(x,y,z,w,d,h,mat=STONE,bevel=0,angle=0):
        # Flat beds on top and bottom. Ease the front and side arrises.
        w,d,h = w*.5,d*.5,h*.5
        b=min(bevel,w*.5,d*.5,h*.5)
        cs=cos(angle)
        sn=sin(angle)
        def ring(level,a):
            pts=[(-w+a,-d+a),(w-a,-d+a),(w-a,d-a),(-w+a,d-a)]
            return [(x+cs*i-sn*j,y+sn*i+cs*j,z+level) for i,j in pts]
        layers=[ring(-h,b),ring(h,b)]
        if b>.02:
            layers[1:1]=[ring(-h+b,0),ring(h-b,0)]
        pieces[batch].strip(layers,mat)

    def roundel(x,y,z,profile,mat=RIB,n=12,rotation=0):
        rings=[[(x+r*cos(i*tau/n+rotation),y+r*sin(i*tau/n+rotation),z+dz) for i in range(n)]
               for dz,r in profile]
        pieces[batch].strip(rings,mat)

    def upright(x,y,z,r,h,mat=RIB,n=12):
        roundel(x,y,z,[(0,r),(h,r)],mat,n)

    def cross(x,y,z,r):
        roundel(x,y,z,[(-1.,.73*r),(r,.8*r),(2*r,.29*r),(8*r,.171*r)],GILT,8)
        box(x,y,z+5.81*r,4.66*r,.48*r,.34*r,GILT,.04*r)
        roundel(x,y,z+7.93*r,[(0,.18*r),(.37*r,.47*r),(.82*r,.19*r)],GILT,8)
        for i in (-1,1):
            box(x+i*2.31*r,y,z+5.81*r,.49*r,.55*r,.9*r,GILT,.11*r)

    def rod(a,b,r,mat=RIB,n=7,factor=1.):
        dx,dy,dz=(q-p for p,q in zip(a,b))
        length=max(.001,math.sqrt(dx*dx+dy*dy+dz*dz))
        ratio=hypot(dx,dy)
        cx,cy=(dy/ratio,-dx/ratio) if ratio>.001 else (1,0)
        u=(cx,cy,0)
        v=(-cy*dz/length,cx*dz/length,(dx*cy-dy*cx)/length)
        rings=[]
        for point,radius in [(a,r),(b,r*factor)]:
            rings.append([tuple(point[i]+radius*(cos(j*tau/n)*u[i]+sin(j*tau/n)*v[i])
                                  for i in range(3)) for j in range(n)])
        pieces[batch].strip(rings,mat)

    def band(x,y,z,r,t,mat=RIB,n=48,width=8):
        path=[]
        for j in range(n+1):
            a=tau*j/n
            ring=[]
            for k in range(width):
                q=tau*k/width
                u=r+t*cos(q)
                ring.append((x+u*cos(a),y-t*sin(q),z+u*sin(a)))
            path.append(ring)
        pieces[batch].strip(path,mat,False)

    # One independent light per panel. The six tall windows form a
    # single cycle, with a different subject in each opening.
    panels=set()
    large=True

    def light_uv(material):
        if material in ('Garnet','Star','Lapis'):
            idx=('Garnet','Star','Lapis').index(material)
            c=(idx+.5)/3.
            du=.324
            v=.001
            dv=.998
            key=material
        elif material.startswith('Cycle'):
            idx=int(material[5:])
            key=material
            material='Historiated'
            c=(.0872,.2526,.4159,.5783,.7446,.9073)[idx]
            du=.153
            v=.009
            dv=.982
        else:
            idx=sum(isinstance(value,int) for value in panels)
            if idx>=384:
                raise ValueError('Both glazier sheets are full')
            key=idx
            if idx>=192:
                material={'Belfry':'GreyLight','HighGlass':'NorthLight','Lancet':'HighLamp'}[material]
                idx-=192
            c=(idx%24+.5)/24
            du=.978/24.
            v=1.-(idx//24+1.)/8.+.0011
            dv=.1228
        if key in panels:
            raise ValueError('Repeated light '+str(key))
        panels.add(key)
        return material,c,du,v,dv

    def disk(x,y,z,r,mat,n=128):
        part=pieces[batch]
        mat,c,du,v,dv=light_uv(mat)
        a=part.add([(x+r*cos(tau*j/n),y,z+r*sin(tau*j/n)) for j in range(n)])
        part.face(mat,tuple(a+j for j in range(n)),
                  [(c+.46*du*cos(tau*j/n),v+dv*(.5+.156*sin(tau*j/n))) for j in range(n)])

    def drift(x,y,z,w,d,sz=2.9,angle=0):
        # Wind polishes the southern edge and piles the powder up
        # on the leeward return. Ends stop short of the drip course.
        rings=[]
        n=max(3,min(36,int(w/6.2)))
        side=uniform(.7,1.23)
        for j in range(n+1):
            t=j/n
            thick=(.3+.7*min(1.,5.8*min(t,1-t)))*uniform(.61,1.25)*sz
            span=uniform(.77,1.039)*d*.5
            pos=(t-.5)*w
            v=[]
            for vy,h in [(-1.,-.47),(-.88,.39),(-.43,.84),(.21,1.),(1.,.37),(.9,-.5)]:
                u=span*vy
                v.append((x+pos*cos(angle)-u*sin(angle),y+u*cos(angle)+pos*sin(angle),z+h*thick*side))
            rings.append(v)
        pieces[batch].strip(rings,CAP)

    def face(x,y,z,w,h,mat):
        # Make both struck arcs meet the springing of the actual
        # window. Only the leaded area casts a shadow at its shoulder.
        b=pieces[batch]
        mat,c,du,v,dv=light_uv(mat)
        rise=.264 if mat=='Historiated' else .329 if mat in ('Garnet','Lapis','Star') else .258
        r=.484*w
        shift=((rise*h)**2-r*r)/(2.*r)
        theta=atan2(rise*h,shift)
        rows=[]
        for i in range(-1,14):
            a=theta*max(0,i)/13.
            f=(1.-rise)+(shift+r)*sin(a)/h if i>=0 else 0.
            u=((shift+r)*cos(a)-shift)/w if i<13 else 0.
            rows.append([(x+s*w*u,y,z+h*f,c+s*u*du,v+f*dv) for s in (-1,1)])
        # Share the vertices across courses. All of this pane travels
        # as one unit during the reveal.
        k=b.add(p[:3] for row in rows for p in row)
        for j,(a,q) in enumerate(zip(rows,rows[1:])):
            start=k+2*j
            ids=(start,start+1,start+3,start+2)
            data=(a[0],a[1],q[1],q[0])
            if j==len(rows)-2:
                ids=(start,start+1,start+3)
                data=data[:3]
            b.face(mat,ids,[p[3:] for p in data])

    def course(x,y,base,width,height,depth=27,step=24,mat=STONE):
        # The backing remains recessed on both returns. The individual
        # blocks are cut to the same bed lines as the neighbouring bays.
        box(x,y+depth*.5+.76,base+height*.5,width-3.58,depth-3.11,height-.33,MORTAR)
        yard.course(batch,x,y,base,width,height,depth,step*(.71 if large and y<1330. and base<425. else .824 if large else 1.),mat)

    def cap(x,y,z,w,depth=48,r=1.,snow=True):
        for dz,h,overhang in [(0,5,1.7),(4.6,2.9,4.7),(7.6,1.2,3.8),(9.0,4.8,6.7)]:
            box(x,y,z+r*(dz+.5*h),w+2.*r*overhang,depth+2.*r*overhang,h*r,RIB,.68*r)
        if snow:
            drift(x,y-depth*.5-1.73*r,z+13.59*r,w+11*r,10.4*r,3.27*r)

    def cusp(x,y,base,r,rise,t,mat=RIB,pads=10):
        # A pointed rather than circular intrados. Each arch comprises
        # two struck arcs, meeting at the same keystone.
        off=(rise*rise-r*r)/(2*r)
        theta=atan2(rise,off)
        steps=4 if r>29 else 2
        for sign in (1,-1):
            for k in range(pads):
                rings=[]
                for f in range(steps+1):
                    q=(k+f/steps)/pads
                    a=q*theta
                    com=cos(a)
                    sn=sin(a)
                    broad=t*(.86 if f==0 or f==steps else 1.)
                    smile=1.-.64*q**9
                    ring=[]
                    for i in range(8):
                        d=cos(tau*i/8)*broad*smile
                        ring.append((x+sign*((off+r+d)*com-off),y+sin(tau*i/8)*broad,
                                     base+(off+r+d)*sn))
                    rings.append(ring)
                pieces[batch].strip(rings,mat)

    def pointed(x,y,z,w,h,light=GLASS,extra=True):
        spring=z+h*(.671 if light in ('Garnet','Star','Lapis') else
                     .736 if light.startswith('Cycle') else .742)
        rise=z+h-spring
        face(x,y,z,w,h,light)
        for pos in (-1,1):
            upright(x+pos*w*.482,y-4,z,.046*w,spring-z+h*.014)
            upright(x+pos*w*.543,y-2,z,.025*w,spring-z+h*.025)
        cusp(x,y-4,spring,.482*w,rise,w*.046)
        cusp(x,y-1,spring,.545*w,rise+.053*w,w*.023)
        if extra:
            for pos in (-1,1):
                upright(x+pos*.158*w,y-3,z,w*.019,h*.714)
            for i in range(1,6):
                box(x,y-4,z+i*h*.122,w,.01*w,w*.01,IRON)
            band(x,y-4,z+h*.827,w*.088,w*.014,RIB,24,6)
            for pos in (-1,0,1):
                cusp(x+pos*w*.31,y-3,z+h*.692,w*.152,h*.091,w*.016,pads=5)
        cap(x,y+5,z-8,w*1.046,21,.56,True)

    def tooth(x,y,z,r=1.,mat=RIB):
        roundel(x,y,z,[(0,4.7*r),(5*r,5.1*r),(8*r,2.4*r),(15*r,2.1*r),
                       (18*r,4.1*r),(20*r,3.2*r),(28*r,1.3*r),(34*r,.31*r)],mat,7)

    def spire(x,y,base,r,h,n=8,mat=ROOF,ribs=True):
        nonlocal batch
        shift=pi/n
        profile=[(0,r*1.04),(.021*h,1.03*r),(.123*h,.857*r),(.624*h,.282*r),(.991*h,.026*r)]
        roundel(x,y,base,profile,mat,n,shift)
        if ribs:
            # Narrow overlapping courses catch the back light. The lead
            # steps all the way up to the weather vane, following the hips.
            for (lo,u),(hi,v) in zip(profile[2:],profile[3:]):
                steps=max(1,round((hi-lo)/22.))
                for j in range(steps):
                    t=j/steps
                    radius=u+(v-u)*t
                    w=min(1.44,radius*.103)
                    roundel(x,y,base+lo+t*(hi-lo),
                            [(-w,radius+.5*w),(.167*w,radius+w),
                             (1.52*w,radius-.07*w)],IRON,n,shift)
        for i in range(n):
            a=shift+i*tau/n
            c=cos(a)
            s=sin(a)
            for (level,u),(next_level,v) in zip(profile,profile[1:]):
                rod((x+c*u,y+s*u,base+level),(x+c*v,y+s*v,base+next_level),
                    .019*r+.39,IRON,6,.8)
            if ribs and s<.061:
                for j in range(1,9):
                    t=j*.102
                    width=r*(.978-t)
                    cx=x+c*(width+.6)
                    cy=y+s*(width+.6)
                    cz=base+h*t
                    q=(1.-t*.689)*(.0044*h+.86)
                    rod((cx,cy,cz),(cx+c*6*q,cy+s*6*q,cz+5*q),q*1.44,RIB,6,.39)
                    tooth(cx+c*4*q,cy+s*4*q,cz+2*q,q*.24)
            if s<-.13 and i%2==0:
                rod((x+c*.994*r,y+s*.994*r,base+.052*h),(x+c*.245*r,y+s*.245*r,base+.714*h),
                    .021*r+.36,CAP,6,.25)
        # Profiled stone hooks along the arrises of the smaller spires.
        # Follow the measured batter through all four segments of the
        # cone. Each foot is let into the hip below, even near the tip.
        if not ribs and r>10. and y<(1792. if large else 3000.):
            parent=batch
            family='Crowns' if large else 'Finials'
            atlas=0
            while len(pieces[family+str(atlas)].verts)>53200:atlas+=1
            batch=family+str(atlas)
            def radius(t):
                for (a,u),(b,v) in zip(profile,profile[1:]):
                    if a<=t*h<=b:
                        return u+(t*h-a)*(v-u)/(b-a)
                return .03*r
            count=6 if r>20 else 5
            for j in range(1,count+1):
                t=.043+j*.749/(count+1.)
                width=radius(t)
                size=radius(t)*.086+.018*r
                if j%2==1:
                    roundel(x,y,base+t*h,[(0.,width),(size*.62,width+size),
                        (size*1.07,width+size*.89),(size*1.76,radius(t+size*1.76/h)*.99)],
                        'Chisel',n,shift)
                for k in range(n):
                    a=shift+k*tau/n
                    if sin(a)>.81 or (n==8 and j%2 and k%2):continue
                    def offset(u,v):
                        return (x+(width+size*u)*cos(a),y+(width+size*u)*sin(a),base+t*h+v*size)
                    # Slender stem, rolled edge, and pointed down-turn.
                    rod(offset(-.41,0.),offset(2.35,2.53),size*.83,'Chisel',6,.61)
                    rod(offset(2.35,2.49),offset(2.31,3.94),size*.68,'Lime',6,1.4)
                    rod(offset(2.31,3.91),offset(1.29,4.94),size*.94,'Lime',6,.17)
                    if k%3==0 and j%2:
                        rod(offset(2.25,4.5),offset(1.63,4.94),size*.64,CAP,6,.67)
            batch=parent
        tooth(x,y,base+.956*h,h/571.+.54,GILT)
        cross(x,y,base+h+6.,max(.71,r*.061))

    def pinnacled(x,y,z,r,h,foot=1.):
        upright(x,y,z,.852*r,h,RIB,8)
        for sx in (-1,1):
            for sy in (-1,1):
                upright(x+sx*.67*r,y+sy*.67*r,z,r*.135,h)
                tooth(x+sx*.67*r,y+sy*.67*r,z+h*.97,.11*r)
        for f in (0,.76,1.):
            roundel(x,y,z+h*f,[(-1,.85*r),(1,1.04*r),(r*.26,1.04*r),(r*.42,.85*r)],RIB,8)
        spire(x,y,z+h,r*.978,r*4.9,4,RIB,False)

    def turret(x,y,z,r,h):
        for q in (0,.389,.78):
            roundel(x,y,z+q*h,[(0.,r),(4.,r*1.071),(7.,r*1.034),(12.,r),
                                (.222*h,r)],STONE,8,pi/8)
        upright(x,y,z,.89*r,h,STONE,8)
        for i in range(8):
            a=i*pi/4+pi/8
            cx=x+r*cos(a)
            cy=y+r*sin(a)
            upright(cx,cy,z,.092*r,h)
            tooth(cx,cy,z+h-.09*r,.097*r)
        for j in range(3):
            b=z+h*(.12+j*.263)
            box(x,y-r*.949,b,r*.37,1.,h*.101,MORTAR)
            box(x,y-r*.961,b,r*.129,1.,h*.096,"Fireglass")
        spire(x,y,z+h,.97*r,h*.471,8,ROOF,False)

    def parapet(x,y,z,w,h,count):
        box(x,y,z+3.,w,12.,6.,RIB,.51)
        cs=w/count
        for i in range(count):
            b=x+(i-(count-1)/2)*cs
            band(b,y,z+h*.48,cs*.42,1.41,RIB,18,6)
            for j in range(4):
                a=j*pi*.5+.785
                band(b+cs*.174*cos(a),y,z+h*.48+cs*.174*sin(a),cs*.143,1.19,RIB,10,5)
            box(b-cs*.5,y,z+h*.5,3.43,13.,h,RIB,.41)
        box(x,y,z+h,w+4,17.,5.,RIB,.36)
        drift(x,y,z+h+2.4,w,16.,2.8)

    def leaf(x,y,z,r,phase):
        # Curled foliage in the spandrels and on the stops.
        for j in range(3):
            a=phase+j*tau/3
            b=(x+r*.7*cos(a),y-.24*r,z+r*.7*sin(a))
            rod((x,y,z),b,.24*r,RIB,7,.78)
            rod(b,(b[0]+r*.32*cos(a+.68),b[1]-.14*r,b[2]+r*.32*sin(a+.68)),
                .192*r,RIB,6,.31)

    def turret_pair(sign):
        x=sign*459.
        d=974.
        # A stone plinth broad enough to carry the returning side walls.
        box(x,d+152,438.,240.,274.,1189.,STONE)
        course(x,d-6.,436.,211.,215.,38.,23.)
        course(x,d+3.,672.,208.,292.,36.,21.)
        course(x,d-39.,-166.,221.,201.,67.,22.)
        cap(x,d-24.,26.,213.,65.,1.36)
        # Outer arris buttresses between the nave and the belfry.
        for edge in (-1,1):
            xx=x+edge*111.
            for base,h,w,depth in [(-161.,346.,68.,182.),(188.,287.,57.,143.),
                                   (477.,232.,49.,117.),(710.,284.,39.,87.)]:
                bottom=d-depth+24
                course(xx,bottom,base,w,h,depth,29.)
                cap(xx,bottom+.5*depth,base+h-10.,w,depth,1.37)
                for direction in (-1,1):
                    upright(xx+direction*w*.406,bottom-2.64,base+4.1,3.74,h-12.)
                    # Roll the mouldings around the visible corners. The
                    # outer face is close to edge-on in the tracking shot.
                    for j in range(1,4):
                        upright(xx+direction*(w*.5+1.),bottom+j*depth*.19,
                                base,3.81 if j==1 else 2.31,h-7.2)
                    for j in range(1,round(h/26.)):
                        box(xx+direction*w*.5,bottom+depth*.487,base+j*26.,
                            2.33,.982*depth,1.51,RIB,.243)
                if base<200.:
                    pointed(xx,bottom-1.26,base+37.,w*.473,h*.717,"Belfry",False)
            pinnacled(xx,d-53.,997.,22.,54.)
        # Glass sits in front of a dark cut reveal, surrounded by three
        # deeply set rolls. The glass on each side uses its own axis.
        course(x,d,39.,201.,361.,53.,21.)
        pointed(x,953.,51.,140.,318.,'Garnet' if sign<0 else 'Lapis',False)
        # Forged saddle bars hold the sections of painted glass without
        # covering the emblems in the two lower medallions.
        for fraction in (.187,.334,.553,.728):
            box(x,945.,51.+318.*fraction,132.,2.13,1.41,IRON,.21)
        cusp(x,929.,263.,71.,114.,5.9)
        cusp(x,938.,263.,74.,116.4,3.1)
        cusp(x,947.,263.,67.,109.,2.64)
        for other in (-1,1):
            course(x+other*88.,932.,-148.,23.,553.,66.,19.)
            upright(x+other*72.,931.,47.,6.4,240.)
            roundel(x+other*72.,931.,271.,[(0.,7.4),(3.,8.2),(5.,7.5),(12.,8.7),
                                          (14.,10.3),(15.,9.34),(17.,9.3)])
            for k in range(7):
                t=k/6.
                leaf(x+other*(78.-76.*t*t),923.,266.+112.*t,5.8,other*t)
        cap(x,d-12,37.,174.,66.,1.17)
        band(x,d-24.,303.,12.8,1.27,GILT,24)
        tooth(x,929.,381.,.64)
        cap(x,d+9.,406.,210.,67.,1.67)
        parapet(x,d-43.,429.,196.,26.,8)
        for k in (-1,0,1):
            xx=x+k*59.
            panel='Cycle'+str((1 if sign<0 else 4)+k)
            pointed(xx,d-21.,460.,53.8,192.,panel,False)
            for s in (-1,1):
                upright(xx+s*28.6,d-23.,451.,4.1,205.)
        course(x,d,638.,201.,42.,52.)
        cap(x,d-3.,661.,224.,68.,1.88)
        band(x,d-6.,707.,18.,3.28)
        for i in range(8):
            a=tau*i/8
            rod((x,d-6.,707.),(x+19*cos(a),d-6.,707.+19*sin(a)),1.32)
        for s in (-1,1):
            box(x+s*48.,d-1.,831.,88.,18.,226.,MORTAR)
            pointed(x+s*47.,d-32.,724.,78.,215.,"Belfry",False)
            count=14+sign+2*s
            for j in range(count):
                h=730.+140.*j/count
                box(x+s*47.,d-38.,h,68.,11.,3.84,SLATE,.71)
                box(x+s*47.,d-34.,h+2.36,68.,8.,2.33,ROOF,.49)
            for t in (-1,1):
                upright(x+s*47.+t*42.6,d-37.,702.,5.9,242.)
        course(x,d-3.,951.,218.,51.,74.,21.)
        cap(x,d+13.,984.,218.,151.,2.06)
        parapet(x,d-67.,1015.,224.,37.,8)
        # A deep hipped slate roof and lead hips. Four satellite turrets
        # cut through the skyline in front of the old central fleche.
        box(x,d+61.,1020.,188.,177.,62.,STONE,2.1)
        spire(x,d+53.,1043.,127.,415.,8)
        for sign2 in (-1,1):
            turret(x+sign2*88.,d+105.,846.,21.,238.)
            turret(x+sign2*84.,d-29.,923.,18.,216.)
            tooth(x+sign2*49.,d-69.,1050.,1.54)
        # Shallow copper dormer set into the lower part of the roof.
        for k in (-1,0,1):
            b=x+k*43.
            h=49. if k else 78.
            box(b,d-22.,1071.,37.,49.,70.,SLATE)
            pointed(b,d-51.,1051.,32.,h,GLASS,False)
            spire(b,d-22.,1051.+h,23.,67.,4,ROOF,False)

    def rose():
        # Recessed glass behind an outer ring of carved stone. Angular
        # sectors match the lead divisions of the stained drawing.
        x=0.
        y=946.
        z=626.
        radius=153.
        compass.rose(pieces,x,y,z)
        band(x,y-3,z,radius,4.3)
        for j,(d,r,w) in enumerate([(5,156,6.8),(13,160,4.2),(24,166,5.1),
                                      (27,173,2.6),(39,180,5.9),(41,185,2.4)]):
            band(x,y-d,z,r,w,RIB,128)
            if j not in (0,2,4):
                continue
            for k in range(60):
                a=(k+.13)*tau/60
                vx=x+r*cos(a)
                vz=z+r*sin(a)
                rod((vx,y-d,vz),(vx,y-d-4.56,vz),2.19,RIB,7,.47)
        for i in range(18):
            angle=i*pi/9
            leaf(174.*cos(angle),y-39.,z+174.*sin(angle),4.65,angle)
        for i in range(42):
            a,b=(i+.04)*pi/42,(i+.98)*pi/42
            r=185.
            rod((r*cos(a),y-41,z+r*sin(a)),(r*cos(b),y-41,z+r*sin(b)),
                uniform(1.68,4.02)*(.18+.82*sin(a)),CAP,7)

    def gable(x,y,z,width,h):
        # Screen gable with a succession of little trefoiled lights.
        a=pieces[batch]
        w=width*.5
        k=a.add([(x-w,y,z),(x+w,y,z),(x,y,z+h),(x-w,y+67,z),(x+w,y+67,z),(x,y+67,z+h)])
        for f in [(0,1,2),(3,5,4),(0,3,4,1),(0,2,5,3),(1,4,5,2)]:
            a.face(STONE,tuple(k+i for i in f))
        for side in (-1,1):
            for depth,offset,r,mat in [(-3.,-6.,8.42,RIB),(-9.,1.,4.04,RIB),(-7.,9.,3.9,CAP)]:
                rod((x+side*(w+14.),y+depth,z-11.+offset),(x,y+depth,z+h+offset),r,mat)
            for k in range(1,12):
                t=k/12.
                u=x+(1.-t)*w*side
                v=z+t*h
                tooth(u,y-3,v,1.12)
                leaf(u,y-8,v+9,7.1,t*4.)
        for i in range(-5,6):
            u=x+w*.151*i
            peak=h*(.754-.127*abs(i))
            if i:
                pointed(u,y-5,z+17.,w*.114,peak,
                        'Lancet' if abs(i) in (1,4) else 'HighGlass' if abs(i)!=3 else 'Belfry',False)
            else:
                wheel=compass.Compass(pieces[batch],x,y-4.,z+103.)
                wheel.seed(0.,0.,1.,14.5,1.84)
                band(x,y-2,z+103.,32.4,2.9)
                box(x,y-3,z+47.,6.,11.4,55.)
        pinnacled(x,y+5,z+h-24.,13.,39.)

    def pendant(x,y,z):
        # Hinged lantern bracket, chains, bezel, crown, pane and finial.
        # A little wall wash remains behind the lamp in the Unreal pass.
        # Forge a narrow backstrap around two pinned rosettes. Its
        # studs run into the buttress, clear of the stone window rolls.
        rod((x,y-3.,z+6.),(x,y-3.,z+47.),1.43,IRON,10)
        for level in (8.,42.):
            p=z+level
            for i in range(6):
                a=pi*i/3.
                rod((x,y-3.,p),(x+5.24*cos(a),y-3.4,p+6.58*sin(a)),1.98,IRON,8,.136)
            band(x,y-4.4,p,3.46,.783,GILT,18,6)
            rod((x,y+9.,p),(x,y-5.4,p),2.22,IRON,8,1.37)
            rod((x,y-5.4,p),(x,y-6.2,p),2.46,GILT,8,.66)
        rod((x,y,z+42.),(x,y-44.,z+42.),1.46,IRON,9,.79)
        rod((x,y-2.,z+8.),(x,y-33.,z+42.),1.27,GILT)
        for k in (0.,1.):
            q=y-7.4-10.*k
            p=z+33.6+5.6*k
            r=5.83-3.46*k
            a=(x,q+r,p)
            for i in range(1,19):
                u=i/18
                b=(x,q+r*cos(7.9*u)*(1.-.56*u),p+r*sin(7.9*u)*(1.-.56*u))
                rod(a,b,.88-.48*u,IRON,6)
                a=b
        rod((x,y-41.,z+33.),(x,y-41.,z+43.),1.07,GILT)
        for j in range(3):
            band(x,y-41.,z+34.+3.31*j,2.62,.47,GILT,12,4)
        roundel(x,y-41.,z,[(-3.,1.),(2.,6.),(5.,9.),(8.,8.7),
                            (11.,7.43)],GILT,8)
        roundel(x,y-41.,z,[(8.,5.1),(22.,6.3),(24.,5.4)],"Fireglass",8)
        roundel(x,y-41.,z,[(22.,10.),(24.,10.),(26.,7.43),(31.,3.),
                            (35.,1.8)],GILT,8)
        roundel(x,y-41.,z,[(24.2,9.73),(25.9,9.83),(29.,5.6),(33.,2.1)],CAP,8)
        for j in range(6):
            a=j*pi/3.
            rod((x+7.*cos(a),y-41.+7.*sin(a),z+7.),
                (x+8.6*cos(a),y-41.+8.6*sin(a),z+24.),.785,IRON,6)

    def gargoyle(label,animal,x,y,z,face_angle,size,high=False):
        nonlocal batch
        batch='Chimera'+label
        local=gutter(x,y,z,face_angle,size)
        version=detail
        if high and detail=='master':
            version='film'
        if not high and detail=='film':
            version='film'
        outlet(pieces[batch],animal,local,version)
        batch='Corbel'+label
        # Wedge return, drip groove and a curved stone console underneath.
        # Keep the rear of the corbel keyed well inside the masonry.
        rings=[]
        for v,w,d in [(-31.,32.,56.),(2.,34.,53.),(37.,32.,33.),
                      (76.,32.,17.),(94.,31.,10.),(96.,28.,6.)]:
            rings.append([local(u,v,h) for u,h in
                [(-w,7.),(-w+1.,-3.),(-w+5.,-6.),(-w+8.,-d),
                 (w-8.,-d),(w-5.,-6.),(w-1.,-3.),(w,7.)]])
        pieces[batch].strip(rings,'Lime')
        for sign in (-1,1):
            for v,h,r in [(0.,2.2,2.14),(12.,-8.,1.7)]:
                rod(local(31.*sign,-12.,h),local((31.-v*.44)*sign,94.-v,h),r*size,RIB,7)
            pts=[local(sign*21.,v,-7.-42.*(1.-v/84.)**2) for v in range(0,92,7)]
            for a,b in zip(pts,pts[1:]):
                rod(a,b,2.22*size,RIB)
        # Frost clings to the rim of the console and tapers to a drip
        # at the lower lip. The throat remains dark, even in warm light.
        for j in range(11):
            x0=(j-5)*5.11
            w=tones.uniform(.41,1.43)*size
            rod(local(x0,94.,5.),local(x0+.14,94.5,3.-tones.uniform(1.8,9.1)),w,'Hoarfrost',6,.061)
        rod(local(-29.,96.,5.),local(29.,96.,5.),2.21*size,'Hoarfrost',9)
        for s in (-1,1):
            a=local(16*s,15,56)
            b=local(26*s,47,64)
            rod(a,b,1.81*size,'Hoarfrost',7,.341)

    def crockets(a,b,r,count,flip=1.):
        # Foliated hooks on the pitched edges. The curved tip breaks the
        # otherwise straight silhouette of the gable against the sky.
        ax,ay,az=a
        dx,dy,dz=(q-p for p,q in zip(a,b))
        inv=1./max(.1,hypot(dx,dz))
        X,Z=flip*dz*inv,-flip*dx*inv
        for i in range(count):
            t=(i+.51)/count
            x=ax+dx*t
            y=ay+dy*t
            z=az+dz*t
            h=r*(1.17-.37*t)
            p=(x,y,z)
            a0=(x+h*X*.76,y-.47*h,z+h*Z*.76+.04*h)
            a1=(x+h*X*1.33,y-.29*h,z+h*Z*1.33+.56*h)
            a2=(x+h*X*.94,y-.36*h,z+h*Z*.94+1.14*h)
            rod(p,a0,h*.274,RIB,6,1.31)
            rod(a0,a1,h*.439,'Chisel',7,.73)
            rod(a1,a2,h*.375,'Chisel',7,.43)
            if i%3!=0:
                rod(a1,(a2[0],a2[1],a2[2]+1.41),h*.146,CAP,6,1.34)

    def openwork(x,y,z,w,h,face='HighGlass'):
        # An independent tracery screen with a trefoil at the springing,
        # twin pointed arches and a cusped wheel. A second plane of glass
        # is recessed behind the mullions, not painted onto the wall.
        spring=z+.653*h
        for direction in (-1,1):
            u=x+direction*.253*w
            pointed(u,y,z,w*.409,h*.712,face,False)
            upright(x+direction*w*.5,y-14.,z,3.86,h*.66)
            upright(x+direction*w*.545,y-11.,z,1.74,h*.69)
        upright(x,y-17.,z,w*.026,h*.641)
        cusp(x,y-14.,spring,.5*w,.347*h,.039*w,RIB,9)
        cusp(x,y-11.,spring,.549*w,.372*h,.018*w,'Lime',10)
        radius=min(w*.237,h*.124)
        centre=spring+.141*h
        disk(x,y-4.,centre,radius,face)
        band(x,y-16.,centre,radius,.029*w,'Lime',42,7)
        for i in range(5):
            a=pi*.5+i*tau/5.
            band(x+radius*.556*cos(a),y-16.,centre+radius*.556*sin(a),
                 radius*.375,w*.012,RIB,14,5)
        for k in range(1,6):
            box(x,y-9.,z+.102*h*k,w,.82,1.24,IRON,.136)

    def archivolts(s,side):
        nonlocal batch
        # Gabled canopy in front of the earlier Romanesque portal. Thin,
        # projecting staves read in profile against the illuminated rose.
        batch=side+'Canopy'
        a=(s*248.,799.,265.)
        b=(0.,810.,461.)
        for offset,tone,rad in [(0,'Lime',6.11),(8.2,'Stone',4.8),(14.6,RIB,3.36),
                                (18.5,CAP,2.44)]:
            a0=(a[0],a[1],a[2]+offset)
            b0=(b[0],b[1],b[2]+offset)
            rod(a0,b0,rad,tone,10)
        crockets((a[0],a[1],a[2]+14.),(b[0],b[1],b[2]+14.),13.4,14,s)
        # The moulding below is a two-centred arch with 1.12 rise to
        # run. Spring each mullion from that curve. The profile belongs
        # to the outer order of the measured portal in model.py.
        rx=234.*824./(.925*929.)
        offset=rx*(1.12**2-1.)*.5
        def bed(u):
            return 14.+144.*824./929.+sqrt(max(0.,(rx+offset)**2-(u+offset)**2))
        for j in range(1,10):
            u=j*23.
            left=u-23.
            x=s*u
            y=810.-11.*u/248.
            h=461.-196.*u/248.
            bottom=bed(u)
            # Keys tie the rake back to the stone. Finish each foot
            # with an abacus seated directly on its curved bed.
            rod((x,y+1.,bottom+2.),(x,824.,bottom+1.),3.12,'Chisel',9)
            leaf(x,y-2.1,bottom+2.,4.37,s*.38)
            upright(x,y,bottom,2.1,h-bottom+1.)
            roundel(x,y,bottom,[(0.,3.),(2.,4.),(4.,3.5),(5.,2.)],RIB,8)
            if j in (3,6,9):
                upright(x,y+3.,bottom,3.,h-bottom+2.)
                tooth(x,y,h+16.,.72)
            centre=x-11.5*s
            # Each pointed light has a shoulder on the higher bed.
            spring=bed(left)+2.
            if h>spring+14.:
                upright(x-s*23.,y+1.,bed(left),2.16,4.)
                cusp(centre,y,spring,11.5,14.2,1.6,RIB,5)
                if h>spring+24.:
                    band(centre,y-.5,spring+21.5,5.69,1.38,'Lime',16,6)
                    for i in range(3):
                        t=pi*.5+i*tau/3
                        band(centre+2.94*cos(t),y-.9,spring+21.5+2.94*sin(t),
                             2.21,.79,'Chisel',10,5)
                    upright(centre,y,spring+28.,1.52,max(.7,h-spring-21.))
            if j==9:
                # Terminate the last order on the shoulder. The bundle
                # at x=219 takes its load down to the adjacent pier.
                rod((x,y,bottom+3.),(219.*s,819.,bottom-8.),4.8,RIB,10)
                roundel(x,y,bottom-3.,[(0,2.),(3,5.),(7.,3.6)],'Lime',10)
        # Downstand belongs to the cusp. Set it in the foremost order.
        rod((0.,808.,bed(0.)),(0.,826.,bed(0.)-1.),7.61,'Lime',11)
        # A narrow bundle of colonnettes ends in a carved finial.
        for j in range(3):
            x=s*(219.+j*21.)
            y=819.-j*11.
            height=[192.,265.,157.][j]
            upright(x,y,196.,5.,height)
            upright(x+s*5.,y-4.1,196.,1.83,height*.96)
            upright(x-s*5.,y-4.7,196.,1.79,height*.94)
            for offset in [0.,.47,.89]:
                roundel(x,y,196.+offset*height,[(0,7.17),(3,8.16),(5,7.31),(8.,6.44)],'Chisel')
            pinnacled(x,y,196.+height,9.43,27.4)

        # Perforated stone corner pieces around the rose. A cool recess
        # between the two planes darkens toward the centre of each lobe.
        batch=side+'Spandrels'
        for sign in (-1,1):
            x=s*151.
            z=626.+sign*154.
            band(x,911.,z,28.2,3.27,RIB,34,7)
            compass.Compass(pieces[batch],x,907.,z).seed(0.,0.,2.11,12.63,1.47)
        for j in range(5):
            x=(223.2+6.13*j)*s
            y=911.-4.21*j
            upright(x,y,377.,3.16,436.)
            for lift in [381.,466.,598.,736.,787.]:
                roundel(x,y,lift,[(0.,3.55),(4.,5.),(8.,4.2),(12.,3.46)],'Chisel',8)
        for i in range(16):
            z=385.+i*26.3
            leaf(201.*s,906.,z,8.,sin(i*1.69))
            upright(201*s,912.,z,2.66,28.1)

    def pier(x,y,z,h,r,s,order):
        # A compact compound pier. As in alternating Chartres supports,
        # octagonal shafts cluster at round cores and vice versa.
        core=8 if order%2 else 14
        roll=12 if order%2 else 8
        upright(x,y,z,.74*r,h,RIB,core)
        for j in range(5):
            a=tau*j/5+.069*order
            u=x+.697*r*cos(a)
            v=y+.697*r*sin(a)
            roundel(u,v,z,[(0.,r*.313),(.206*h,.272*r),
                            (.723*h,.256*r),(h,r*.293)],'Chisel' if j==order%5 else RIB,roll)
        for f in (.0,.48,.93):
            base=z+f*h
            roundel(x,y,base,[(-.12*r,r*.96),(.04*r,r*1.071),
                                (.24*r,r*1.17),(.33*r,r*1.04),(.42*r,r*1.12)],
                    'Lime' if f else 'StoneCold',core)
        roundel(x,y,z+h-r*.88,[(0.,.93*r),(.26*r,.935*r),(.43*r,r*1.174),
                                (.73*r,r*1.45),(.889*r,r*1.52)],'Chisel',core)
        for j in range(3):
            leaf(x+r*(j-1)*.88,y-r*.95,z+h-.55*r,.783*r,.35*s+j*.417)

    def side_aisle(s,side):
        nonlocal batch
        # A blind arcade under the large lights ties the foot of each
        # tower to the western stair. Drip ledges slope out over the dado.
        batch=side+'Crypt'
        axis=s*459.
        y=912.
        cap(axis,y+16.,-137.,192.,61.,1.34)
        cap(axis,y+24.,7.,191.,68.,1.18)
        for j in (-1,0,1):
            x=axis+53.*j
            depth=y+2.91*sin(j*1.26+s)
            pointed(x,depth,-113.,42.,109.,'Belfry',False)
            cusp(x,y-13.,-39.,24.,42.,2.48,'Lime')
            cusp(x,y-8.,-39.,23.,40.,1.51,'Chisel')
            for k in (-1,1):
                upright(x+k*22.7,y-11.,-114.,2.61,76.,'Rib',8)
            q=compass.Compass(pieces[batch],x,y-8.,-31.)
            if j==s:
                q.seed(0.,0.,4.,6.21,.77)
            elif j==0:
                q.polaris(11.17,4.8)
            else:
                for a in range(3):
                    q.circle(6.31*cos(a*tau/3),6.31*sin(a*tau/3),4.21,5.19,1.39)
                q.circle(0.,0.,4.,13.2,1.57)
            for k in range(4):
                u=x-14.4+9.6*k
                offset=2.14*sin(x*.08+k*.79)
                rod((u,depth-6.,-114.),(u,depth-6.,-49.+offset),.792,IRON,6,.81)
                roundel(u,depth-6.,-55.+offset,[(0.,1.),(5.,1.94),(11.,.093)],GILT,6)
        for j in (-1,1):
            u=axis+j*82.
            pier(u,y,-138.,167.,8.27,s,j+s+2)
            pier(u,y+7.,12.,258.,6.46,s,j-s+1)
            upright(u+j*6.,y+11.,-131.,2.87,403.)
        # Individual voussoirs in the outer label above the lancet.
        # Cut their joints normal to the two circular arcs.
        batch=side+'Ogee'
        cusp(axis,y+11.,263.,82.,126.,6.83,'Chisel',19)
        cusp(axis,y+5.,263.,84.,132.,3.54,'Lime',22)
        for i in (-1,1):
            a=(axis+i*94.,y+4.,294.)
            b=(axis,y+5.,417.)
            rod(a,b,4.72,'Lime',9)
            rod((a[0],y+3.,302.),(axis,y+4.,425.),3.63,'Rib',8)
            rod((a[0],y+2.,306.),(axis,y+4.,429.),1.84,CAP,7)
            crockets(a,b,6.57,10,i)
            x=axis+i*93.6
            upright(x,y+4.,219.,4.1,88.)
            pinnacled(x,y+4.,307.,7.,37.)
            for j in range(7):
                p=(j+.27)/7.
                cx=axis+i*(83.7-73.*p*p)
                cz=264.+p*119.
                leaf(cx,y-2.6,cz,5.32+.76*sin(j*.34+s),j*.7)
        tooth(axis,y+4.,422.,1.063,'Lime')
        for i in (-1,1):
            u=axis+i*88.
            pier(u,925.,444.,194.,6.34,s,i+s+2)
            pinnacled(u,926.,641.,8.21,48.)

    def bell_gallery(s,side):
        nonlocal batch
        axis=s*459.
        # Pair of grand lancets close as one rib at the level of the bell
        # cage. Stone has to return onto the outer angle piers on both sides.
        batch=side+'BellGallery'
        y=900.
        cap(axis,y+34.,675.,201.,93.,1.38)
        for i in range(5):
            cx=axis+45.*(i-2)
            box(cx,y+32.,702.,43.87,57.,24.,'Chisel',1.067)
            compass.Compass(pieces[batch],cx,y,703.).circle(0.,0.,1.,8.,1.743,'Lime',19)
        for e in (-1,1):
            u=axis+e*47.
            pier(axis+e*92.,y+12.,688.,217.,7.89,s,2+e+s)
            for r,v,h,t in [(39.,18.,64.,3.41),(43.,11.,69.,2.16)]:
                cusp(u,y+v,878.,r,h,t,'Chisel',9)
            for k in (-1.,1.):
                upright(u+k*38.,y+14.,715.,3.56,164.)
            compass.Compass(pieces[batch],u,y+14.,891.).seed(0.,0.,4.,9.41,.961)
            # Dark shutters are set back from vertical stone foils. Each
            # opening has its own number and pitch of angled wooden louvres.
            for k in (-1,0,1):
                upright(u+k*18.,y+21.,718.,1.36,159.,'Patina',7)
                cusp(u+k*18.,y+21.,859.,8.38,17.,1.39,'Patina',6)
            c=compass.Compass(pieces[batch],u,y+26.,826.)
            c.lens(0.,0.,1.,32.,9.237,1.38,'Patina')
        pier(axis,y+9.,690.,233.,7.26,s,1)
        cusp(axis,y+1.,813.,98.,173.,6.24,'Rib',16)
        cusp(axis,y-6.,813.,101.,178.,3.31,'Lime',17)
        compass.Compass(pieces[batch],axis,y+2.,944.).seed(0.,0.,2.,13.7,1.46)
        for e in (-1,1):
            x=axis+e*103.
            a=(x,y-9.,863.)
            b=(axis,y-9.,1003.)
            rod(a,b,4.89,'Lime',8)
            rod((a[0],y-9.,870.),(axis,y-9.,1010.),2.66,CAP,8)
            crockets(a,b,7.83,10,e)
            up=(axis+e*110.,y+4.)
            upright(*up,836.,5.3,122.,RIB,8)
            pinnacled(*up,953.,15.7,105.)
            for i in range(8):
                a=i*.113
                leaf(axis+e*(103.-82.*a*a),y-11.,816.+174.*a,7.1,s+a)
        # Lacy windbreak with a small canopy at the outer edge.
        batch=side+'SpireFinials'
        for e in (-1,1):
            u=axis+e*77.
            pier(u,903.,1008.,113.,9.77,s,2+e)
            pinnacled(u,903.,1116.,13.71,52.)
            for dx in (-1,1):
                a=(u+dx*16.,901.,1107.)
                b=(u,901.,1194.)
                rod(a,b,3.81,'Chisel',8)
                crockets(a,b,4.93,5,dx)

    def flyer(s,side):
        nonlocal batch
        # Link the successive arcs with colonnettes. Cap the upper
        # compression strut with a pitched gutter and a high outfall.
        batch=side+'ArcBoutant'
        for j,y in enumerate((1084.,1454.,1761.)):
            for k in range(1,7):
                t=k/7.
                x=s*(688.-168.*t)
                a=412.+208.*sin(.5*pi*t)
                b=584.+163.*t
                upright(x,y-18.,a,4.11,b-a,'Rib',9)
                upright(x,y-24.,a,1.743,b-a,'Lime',7)
                for i in (a+5.,b-16.):
                    roundel(x,y-18.,i,[(0.,4.),(6.,6.27),(9.,4.44)],'Lime',8)
            z=599.+33.*j
            a=(s*688.,y+9.,z+5.)
            b=(s*542.,y+9.,808.+41.*j)
            for off in (-7.,8.):
                rod((a[0],a[1]+off,a[2]),(b[0],b[1]+off,b[2]),6.52,'Chisel',9)
            rod(a,b,4.86,ROOF,7)
            rod((a[0],y+2.,z+12.),(b[0],y+2.,b[2]+8.),2.81,CAP,6)
            # A second, lighter arch carries a walk along the high slope.
            c=(s*687.,y+38.,z+26.)
            for k in range(1,16):
                t=k/15.
                q=(s*(687.-159.*t),y+38.,z+26.+288.*sin(pi*t*.5))
                rod(c,q,7.79,'StoneWarm',8)
                c=q
            if j>0:
                pinnacled(s*683.,y+53.,z+82.,28.,118.+27.*j)
                continue
            pier(s*688.,y+12.,557.,234.,34.43,s,1)
            pinnacled(s*688.,y+12.,782.,34.,112.)
            for n in (-1,1):
                u=688.*s+23.*n
                upright(u,y-18.,630.,4.33,173.)
                pinnacled(u,y-18.,793.,11.23,35.)
                crockets((u,y-11.,890.),(s*688.,y+11.,1061.),5.13,9,n)
        # Counterweight above each flying rib. Diagonal leaves and
        # crockets suppress a rigid rectangular skyline at a distance.
        for n in (-1,1):
            x=459.*s+110.*n
            pier(x,877.,418.,281.,11.01,s,3+n)
            pinnacled(x,877.,698.,19.87,86.)
            for sign in (-1,1):
                a=(x+sign*14.,876.,781.)
                b=(x,876.,863.)
                crockets(a,b,5.,6,sign)
                rod(a,b,2.92,'Rib',6)

    def cloister(s):
        nonlocal batch
        # Two additions flank the original west front. A deeper winter
        # chapel on the north side and a low, partly unlit ambulatory
        # opposite it. Their ridges are deliberately below the rose.
        north=s<0
        height=428. if north else 362.
        front=1266. if north else 1447.
        x=964.*s
        span=366.
        course(x,front,-182.,span,height+177.,87.,26.)
        box(x,front+229.,(height-183.)/2,span,454.,height+183.,STONE)
        cap(x,front+12.,height-4.,span,67.,1.54)
        # A snow lip broken by the vertical rolls under each blind arch.
        for i in range(5):
            b=x+s*(i-2)*69.
            light="Lancet" if i==2 else "HighGlass" if i!=4 else "Belfry"
            pointed(b,front-9.,height-183.,53.,151.,light,False)
            for edge in (-1.,1.):
                upright(b+edge*31.6,front-12.,height-203.,3.54,177.)
                tooth(b+edge*31.6,front-12.,height-26.,.72)
            if north:
                pointed(b,front-8.,-73.,52.,155.,"Belfry",False)
        cap(x,front+7.,height-208.,span,62.,1.21)
        def ridge(l,r,mid,depth,z,top):
            for a in (l,r):
                u=pieces[batch]
                k=u.add([(a,depth,z),(mid,depth,z+top),
                         (mid,depth+462.,z+top),(a,depth+462.,z)])
                u.face(SLATE,(k,k+1,k+2,k+3))
                for j in range(10):
                    y=depth+j*49.
                    rod((a,y,z),(mid,y,z+top),2.76,IRON)
                    rod((a,y,z+3.2),(mid,y,z+top+3.2),1.8,CAP)
            rod((mid,depth,z+top),(mid,depth+462.,z+top),3.81,CAP)
        ridge(x-215.,x+215.,x,front+28.,height+9.,224.)
        gable(x,front+19.,height+16.,371.,191.)
        for i in (-1.,1.):
            xx=x+164.*i
            course(xx,front-37.,-179.,54.,height+229.,109.,22.)
            for z in (height-205.,height+5.,height+51.):
                cap(xx,front+13.,z,61.,104.,.942)
            pinnacled(xx,front+15.,height+55.,27.,61.)
        turret(x+82.*s,front+169.,height+12.,42.,316. if north else 208.)
        batch="PineGallery" if north else "EastGallery"
        # A narrow covered passage between the old church and the chapel.
        for i in range(5):
            xx=(645.+49.*i)*s
            course(xx,front+57.,-181.,55.,506.,74.,23.)
            pointed(xx,front+38.,-53.,38.,167.,"HighGlass",False)
            pointed(xx,front+38.,162.,38.,136.,"Belfry",False)
        for z in (136.,321.):
            cap(742.*s,front+78.,z,252.,105.,1.2)
        # A second roof drops behind the pines. Dim glass breaks the snow
        # line without creating a row of equally bright spots.
        base=1094.*s
        length=766.
        a=base+s*length*.5
        y=front+287.
        course(a,y,-202.,length,298.,41.,29.)
        cap(a,y,87.,length,83.,1.44)
        box(a,y+188.,-43.,length,312.,292.,STONE)
        box(a,y+176.,98.,length+12.,361.,14.,CAP)
        for i in range(8):
            b=base+s*(63.+91.*i)
            pointed(b,y-12.,-94.,49.,151.,"HighGlass" if i in (2,6) else "Belfry",False)
            course(b-43.*s,y-37.,-190.,25.,287.,49.,26.)
            tooth(b-43.*s,y-19.,104.,.878)
        for i in (2,5,8):
            turret(base+s*i*92.,y+7.,-182.,34.1,399.-23.*i)

    for s,side in [(-1,"Pine"),(1,"East")]:
        batch=side+"Tower"
        turret_pair(s)
        bell_gallery(s,side)
        side_aisle(s,side)
        flyer(s,side)
        batch=side+"Lights"
        pendant(s*347.,816.,-32.)
        pendant(s*570.,816.,-32.)
        pendant(s*712.,1084.,129.)
        batch=side+"Buttress"
        # Staggered depth from the crown of the portal to the belfry.
        for base,h,w,d in [(-159.,322.,93.,216.), (164.,234.,89.,185.),
                           (399.,188.,82.,142.),(589.,195.,78.,116.),(784.,144.,62.,73.)]:
            y=1036.-d
            course(286.*s,y,base,w,h,d,24.)
            cap(286.*s,y+d*.5,base+h-8.,w,d,1.4)
            if base<0:
                continue
            for sign in (-1,1):
                x=s*286.+sign*.375*w
                upright(x,y-4.,base,6.2,h)
                upright(x,y-9.,base,2.33,h)
                tooth(x,y-6.,base+h-8.,1.16)
            pointed(s*286.,y-4.,base+19.,w*.49,h*.681,"Belfry",False)
        pinnacled(286.*s,993.,926.,34.,93.)
        turret(228.*s,1033.,726.,29.,266.)
        # From the side aisles these read as stone, even when the camera
        # moves past the nearer return. No backing plate behind the glass.
        course(339.*s,1003.,-171.,111.,936.,172.,29.)
        course(602.*s,1047.,-174.,98.,691.,139.,28.)
        # Flying buttress and receding transept beyond the towers.
        x=s*688.
        for y,z,h in [(1084.,-176.,776.),(1454.,-176.,809.),(1761.,-176.,842.)]:
            course(x,y,z,81.,h,129.)
            cap(x,y+48.,z+h-19.,80.,132.,1.76)
            pinnacled(x,y+41.,z+h+8.,26.,74.)
            for off in (-17.,19.):
                for thickness,lift,mat in [(14.,-8.,STONE),(4.3,11.,CAP)]:
                    p=(x,y+off,412.+lift)
                    for j in range(1,23):
                        t=j/22
                        b=(s*(688.-165.*t),y+off,412.+208.*sin(.5*pi*t)+lift)
                        rod(p,b,thickness,mat,8)
                        p=b
                rod((x,y+off,584.),(s*507.,y+off,747.),11.,STONE,8)
                rod((x,y+off,595.),(s*507.,y+off,758.),4.,CAP,7)
        batch=side+"Aisle"
        course(603.*s,1186.,-174.,214.,610.,126.)
        openwork(625.*s,1174.,-36.,91.,397.,'HighGlass' if s<0 else 'Belfry')
        cap(627.*s,1192.,430.,156.,81.,1.81)
        box(423.*s,1817.,300.,533.,1198.,938.,STONE)
        # The portal frame is open all the way through. Return the two
        # reveals just past the hinge so they read as solid buttresses.
        course(202.*s,963.,-137.,152.,751.,63.,26.)
        box(137.*s,953.,42.,27.,74.,384.,RIB)
        for j in range(3):
            x=s*(169.+28.*j)
            pointed(x,935.,405.,22.,195.,"Belfry",False)
        cap(216.*s,943.,612.,89.,54.,.89)
        upright(212.*s,892.,268.,8.96,476.)
        for z in (375.,592.,696.):
            cap(212.*s,903.,z,24.,38.,.88)
            leaf(212.*s,876.,z+5.7,8.7,pi*.5)
        for n in range(5):
            x=s*(30.+41.*n)
            z=758.-n*9.
            pointed(x,956.,z,34.6,91.,"HighGlass",False)
        batch=side+"Choir"
        cloister(s)

    batch="WestScreen"
    # The stone over the portal supports the projecting rose and gable.
    course(0.,973.,168.,526.,791.,66.,26.)
    for s in (-1,1):
        course(s*160.,963.,-147.,66.,377.,73.)
    cap(0.,966.,819.,498.,78.,1.16)
    parapet(0.,923.,835.,462.,28.,18)
    box(0.,1506.,476.5,533.,847.,952.,STONE)
    for i in range(-6,7):
        pointed(i*34.,940.,860.,29.,86.,'Star' if i==0 else 'HighGlass',False)
    cap(0.,937.,946.,491.,76.,1.26)
    gable(0.,991.,964.,519.,289.)
    batch="Rose"
    rose()

    batch="Crossing"
    # A deeply set octagonal lantern over the crossing. Its projected
    # height changes at a different rate from the two bell towers.
    y=1649.
    roundel(0.,y,878.,[(0.,224.),(141.,208.),(152.,222.),(173.,223.),
                        (181.,188.),(586.,176.),(626.,164.)],STONE,8,pi/8)
    for i in range(8):
        a=pi/8+i*pi/4
        x=187.*cos(a)
        depth=y+187.*sin(a)
        upright(x,depth,1001.,15.,499.,RIB,8)
        turret(x,depth,1310.,28.4,245.)
    for j in range(-2,3):
        pointed(j*51.,y-192.,1171.,43.5,219.,"HighGlass",False)
    spire(0.,y,1463.,184.,862.,8)
    batch="Apse"
    # The elevated copper ridgeline is a series of standing seams.
    for i in (-1,1):
        for n in range(17):
            y=1033.+n*55.
            a=(i*256.,y,836.)
            b=(0.,y,1135.)
            rod(a,b,3.86,IRON,8)
            rod((a[0],y-4.,839.),(0.,y-4.,1138.),2.47,CAP,8)
            k=pieces[batch].add([a,b,(0.,y+56.,1135.),(a[0],y+56.,836.)])
            pieces[batch].face(ROOF,(k,k+1,k+2,k+3))
    # Four pairs at successive heights. The lower dragons reach almost
    # to the stone stair. Upper outlets break the tower silhouette.
    for s,side in [(-1,'Pine'),(1,'East')]:
        archivolts(s,side)
        gargoyle(side+'Feast','dragon',s*348.,814.,190.,s*.267,.332)
        gargoyle(side+'Watch','strix',s*570.,866.,483.,s*.506,.395,True)
        gargoyle(side+'Drip','dragon',s*688.,1091.,606.,s*.794,.529,True)
        gargoyle(side+'Bell','dragon',s*563.,917.,1004.,s*.916,.419,True)
    batch='Crown'
    roundel(0.,810.,424.,[(-28,7.),(0,6.),(22.,6.),(34.,8.),(44.,5.4),(55.,7.)],'Chisel',14)
    tooth(0.,810.,478.,.793,'Lime')
    for i in range(8):
        a=i*tau/8.
        leaf(11.*cos(a),799.,459.+12.*sin(a),5.,a)

    # The smaller measured doorway predates the new nave. Keep its
    # camera-facing gable, votives and articulating hardware at 1:1.
    for name,part in pieces.items():
        if name in ('Crown','PineLights','EastLights','PineCanopy','EastCanopy'):
            continue
        part.verts=[monument(v,name=='Crossing') for v in part.verts]
    stones=yard.index
    large=False
    yard=Yard(pieces,detail,'Courts')
    def section(label):
        nonlocal batch
        batch=label
        return pieces[batch]
    GreatChurch(section,detail,box,rod,roundel,upright,band,tooth,leaf,course,
                cusp,cap,pointed,pinnacled,parapet,crockets)
    for name,part in pieces.items():
        if not part.verts or not part.faces:
            raise ValueError('Empty section '+name)
        if len(part.verts)>65535:
            raise ValueError('Divide '+name+' into smaller groups')
    print(f'{len(panels)} distinct windows, {stones+yard.index} individually dressed stones')
    return pieces


if __name__ == "__main__":
    for name, part in compose().items():
        print(name, len(part.verts), sum(len(f)-2 for f in part.faces))
