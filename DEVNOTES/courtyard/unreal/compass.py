# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Compass constructions for the western rose and the small pierced screens.

World dimensions are centimetres. For a profile in the facade plane a
positive depth moves towards the observer. Only the glass has UV artwork.
"""
from math import cos, sin, pi, tau, hypot, sqrt, radians

RADIUS=153.
STEP=tau/18
# The hand-painted leads wander. Register each piece independently against
# its own stone rib. The centre star stays upright and undistorted.
LEADS=tuple(map(radians,(5.34,25.19,44.26,62.74,80.2,98.3,116.2,135.3,154.3,
                         174.4,195.,216.7,237.3,258.8,282.5,303.4,323.4,344.4,365.34)))


def glazing(part,x,y,z):
    def point(i,t,r):
        a=(i+t)*STEP
        q=min(1.,max(0.,(r-26.)/17.))
        b=a+q*(LEADS[i]+(LEADS[i+1]-LEADS[i])*t-a)
        f=r*.496/RADIUS
        return (x+r*cos(a),y,z+r*sin(a)),(.5+f*cos(b),.5+f*sin(b))
    for i in range(18):
        for j in range(6):
            t=j/6
            s=(j+1)/6
            for r,w in ((0.,26.),(26.,31.),(31.,39.),(39.,47.),(47.,RADIUS)):
                cut=[point(i,t,r),point(i,t,w),point(i,s,w)]
                if r:
                    cut.append(point(i,s,r))
                k=part.add(p for p,uv in cut)
                part.face('Wheel',tuple(range(k,k+len(cut))),[uv for p,uv in cut])


class Compass:
    def __init__(self,part,x,y,z,angle=0.):
        self.part=part
        self.x=x
        self.y=y
        self.z=z
        self.c=cos(angle)
        self.s=sin(angle)

    def at(self,u,v,d=0.):
        return self.x+u*self.c-v*self.s,self.y-d,self.z+u*self.s+v*self.c

    def polar(self,r,a,d=0.):
        return self.at(r*cos(a),r*sin(a),d)

    def mould(self,path,r,material='Rib',sides=7,closed=False):
        # Carry the cross section around the curve in the local radial
        # frame. One continuous roll, including the inside of a cusp.
        rings=[]
        for i,(x,z,d,*sizes) in enumerate(path):
            before=path[(i-1)%len(path) if closed else max(0,i-1)]
            after=path[(i+1)%len(path) if closed else min(len(path)-1,i+1)]
            dx=after[0]-before[0]
            dz=after[1]-before[1]
            n=max(.0001,hypot(dx,dz))
            radius=r*(sizes[0] if sizes else 1.)
            rings.append([self.at(x-dz/n*radius*cos(k*tau/sides),
                                  z+dx/n*radius*cos(k*tau/sides),
                                  d+radius*sin(k*tau/sides)) for k in range(sides)])
        if closed:
            rings.append(rings[0])
        self.part.strip(rings,material,not closed)

    def circle(self,x,z,d,R,r,material='Rib',n=32):
        self.mould([(x+R*cos(i*tau/n),z+R*sin(i*tau/n),d) for i in range(n)],
                   r,material,6,True)

    def boss(self,x,z,d,r,mat='Lime',n=10):
        self.part.strip([[self.at(x+radius*r*cos(k*tau/n),z+radius*r*sin(k*tau/n),d+r*rise)
                          for k in range(n)]
                         for radius,rise in ((.61,-1.),(1.,-.19),(.91,.39),(.47,.82),(.07,.96))],mat)

    def seed(self,x,z,d,r,t):
        # Six equal compass steps close the flower. The intersections
        # land at the neighbouring centres and at the central pivot.
        self.circle(x,z,d,r*2.,t*1.42,'Rib',40)
        self.circle(x,z,d+.4*t,r,t,'Lime',24)
        for i in range(6):
            a=tau*i/6.
            self.circle(x+r*cos(a),z+r*sin(a),d,r,t,'Rib',20)
            self.boss(x+1.731*r*cos(a+pi/6),z+1.731*r*sin(a+pi/6),d,t*1.67,'Bronze',6)
        self.boss(x,z,d,t*2.54,'Gold',8)

    def lens(self,u,v,d,length,width,t,mat='Rib'):
        # Two equal circles meet in a pointed lens. For the canonical
        # vesica the half-width is length/(2*sqrt(3)).
        a=length*.5
        b=(a*a-width*width)/(2.*width)
        for s in (-1,1):
            pts=[]
            for k in range(15):
                q=(k/7.-1.)*a
                h=s*(sqrt(max(0.,(b+width)**2-q*q))-b)
                pts.append((u+q,v+h,d))
            self.mould(pts,t,mat,6)

    def polaris(self,r,d):
        # Alternating ridges catch the light from eight different
        # directions. Four cardinal rays reach the circular rim.
        for i in range(8):
            a=i*tau/8
            length=r*(.982 if i%2==0 else .696)
            base=r*.256
            ridge=self.polar(r*.217,a,d+.213*r)
            tip=self.polar(length,a,d+.042*r)
            centre=self.at(0.,0.,d+.185*r)
            for s in (-1,1):
                edge=self.polar(base,a+s*pi/8,d+.016*r)
                k=self.part.add([centre,ridge,tip,edge])
                self.part.face('Gold' if s>0 else 'Bronze',(k,k+1,k+3))
                self.part.face('Gold' if s>0 else 'Bronze',(k+1,k+2,k+3))
        self.boss(0.,0.,d+.211*r,r*.097,'Gold',16)
        self.circle(0.,0.,d,r,r*.053,'Bronze',64)


def rose(pieces,x,y,z):
    # Two overlapping sixfold orders, separated by a third of an arc.
    # Divide the wheel into three six-petal families. Keep each family
    # on its own stone bed for the assembly pass.
    glazing(pieces['StainedRose'],x,y,z)
    frame=Compass(pieces['PolarMedallion'],x,y,z)
    frame.polaris(26.,4.2)
    for r,d,t,mat in [(28.,6.,1.4,'Rib'),(31.1,7.,2.12,'Lime'),
                      (34.,5.,1.16,'Rib'),(139.,6.8,2.36,'Rib'),
                      (152.,6.,2.91,'Lime')]:
        frame.circle(0.,0.,d,r,t,mat,144)
    for i in range(18):
        # Clamp the radial roll between its two capitals. Raise a lip
        # down its exposed centre, then return into the double cusp.
        rib=Compass(pieces['RoseShaft'+str(i%3)],x,y,z,i*STEP)
        profile=[(31.,.73),(34.,.96),(39.,1.27),(42.,1.52),(44.,.95),
                 (47.,.87),(55.,.98),(81.,1.21),(105.,1.32),(111.,1.54),
                 (112.5,2.2),(114.,1.8),(118.,1.52)]
        rib.mould([(r,0.,6.67,sz) for r,sz in profile],2.57,'Rib',12)
        rib.mould([(r,0.,7.+2.45*sz,sz) for r,sz in profile],.94,'Lime')
        for pos in (-1.,1.):
            rib.mould([(r,sz*pos*2.63,6.7,sz) for r,sz in profile],.847,'Chisel',6)
        for index,(u,w) in enumerate([(42.,4.1),(45.,3.34),(106.,4.26),(111.,5.73),(114.,5.29)]):
            rib.mould([(u,-w,6.23),(u,.0,9.18),(u,w,6.23)],.946,
                      'Bronze' if index==1 else 'Lime',7)
        rib.boss(40.,0.,9.6,2.56)
        lancet=Compass(pieces['RoseFoil'+str(i%3)],x,y,z,(i+.5)*STEP)
        # A pair of quarter circles above the painted medallion.
        for s in (-1.,1.):
            for r,d,t,mat in [(9.36,7.17,1.92,'Rib'),(7.13,6.9,.81,'Bronze')]:
                cap=[]
                for j in range(15):
                    a=j*pi/14
                    cap.append((115.83+r*sin(a),s*(9.27+r*cos(a)),d))
                lancet.mould(cap,t,mat,7)
            lancet.mould([(42.-7.2*sin(i*pi/12.),s*(6.72-6.72*i/12.),8.)
                           for i in range(13)],1.46,'Lime',7)
        lancet.boss(115.8,0.,7.,1.86,'Lime')
        lancet.lens(130.,0.,7.3,17.4,5.03,1.46,'Lime')
        lancet.boss(130.,0.,7.3,1.45,'Gold',7)
        for s in (-1.,1.):
            lancet.mould([(122.,s*15.,6.),(128.,s*14.,6.),
                           (134.,s*9.,6.),(138.,s*3.,6.)],1.51,'Chisel',8)
            for k in range(2):
                lancet.boss(135.+k*1.5,s*(11.8+3.4*k),7.,1.47,'Lime',7)
        lancet.circle(147.,0.,7.94,5.07,1.23,'Rib',18)
        for j in range(3):
            a=j*tau/3
            lancet.circle(147.+2.66*cos(a),2.66*sin(a),7.5,2.15,.82,'Chisel',12)
