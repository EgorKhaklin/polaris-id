# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Carve the west gargoyles, in cm. A separate solid for each design.

Run outside Blender. The sampling grid is temporary. Two levels of detail
are exported for the set and for live depth. The origin is the centre
of the mounting bed, +Y points along the channel away from the wall.
"""
import argparse
import os
from math import cos, sin, pi
from pathlib import Path
import struct

import fast_simplification
import numpy as np
from scipy import ndimage
from skimage import measure


class Block:
    def __init__(self, pitch):
        self.pitch = pitch
        self.low = np.array([0, -34, -43.],np.float32)
        self.high = np.array([87,179,134],np.float32)
        self.axes = [np.arange(a,b,pitch,dtype=np.float32) for a,b in zip(self.low,self.high)]
        self.field = np.full(tuple(map(len,self.axes)),20.,np.float32)

    def material(self,a,b):
        start=np.maximum(np.floor((np.array(a)-self.low)/self.pitch).astype(int),0)
        stop=np.ceil((np.array(b)-self.low)/self.pitch).astype(int)+1
        if min(stop-start)<1:
            raise ValueError("Cut outside block")
        area=tuple(slice(x,y) for x,y in zip(start,stop))
        x,y,z=(v[region] for v,region in zip(self.axes,area))
        return self.field[area],(x[:,None,None],y[None,:,None],z[None,None,:])

    @staticmethod
    def mill(body,d,k,remove):
        # Blend only adjacent beds. A sharp cut preserves the drill marks
        # in the eye, throat and channel through the creature's mouth.
        if remove:
            d=-d
        if k>.0:
            gap=np.maximum(k-np.abs(body-d),0.)
            np.maximum(body,d,out=body) if remove else np.minimum(body,d,out=body)
            body+=gap*gap*((.25 if remove else -.25)/k)
        elif remove:
            np.maximum(body,d,out=body)
        else:
            np.minimum(body,d,out=body)

    def mass(self,p,r,k=1.56,*,pitch=0,yaw=0,remove=False):
        tilt=abs(sin(pitch))
        turn=abs(sin(yaw))
        pad=(k+2.1)*max(r)/min(r)
        reach=np.array([r[0]+r[1]*turn+r[2]*turn*tilt,
                        r[1]+r[0]*turn+r[2]*tilt,
                        r[2]+r[1]*tilt])+min(18.,pad)
        field,xyz=self.material(p-reach,p+reach)
        a,b,c=[u-v for u,v in zip(xyz,p)]
        if yaw:
            a,b=cos(yaw)*a-sin(yaw)*b,sin(yaw)*a+cos(yaw)*b
        if pitch:
            b,c=cos(pitch)*b+sin(pitch)*c,cos(pitch)*c-sin(pitch)*b
        d=(np.sqrt((a/r[0])**2+(b/r[1])**2+(c/r[2])**2)-1.)*min(r)
        self.mill(field,d,k,remove)

    def line(self,*points,k=1.2,remove=False):
        # Sweep a varying-radius chisel from one knot to the next.
        for p,q in zip(points,points[1:]):
            a=np.asarray(p[:3],np.float32)
            b=np.asarray(q[:3],np.float32)
            u,v=p[3],q[3]
            delta=b-a
            margin=max(u,v)+k+2
            body,xyz=self.material(np.minimum(a,b)-margin,np.maximum(a,b)+margin)
            d=[x-y for x,y in zip(xyz,a)]
            t=np.clip(sum(x*y for x,y in zip(d,delta))/max(.001,delta@delta),0.,1.)
            dist=np.sqrt(sum((x-t*y)**2 for x,y in zip(d,delta)))-u-(v-u)*t
            self.mill(body,dist,k,remove)

    def mesh(self):
        thickness=self.pitch
        data=self.field
        # Remove isolated chips left in the air. Keep the undercuts and
        # the drilled throat, then polish only below chisel scale.
        labels,n=ndimage.label(data<0.)
        if n>1:
            counts=np.bincount(labels.ravel())
            discard=(labels!=0)&(labels!=np.argmax(counts[1:])+1)
            data[discard]=np.abs(data[discard])+.2
        del labels
        data=ndimage.gaussian_filter(data,.522,mode='reflect')
        data=np.concatenate((data[:0:-1],data))
        low=self.low.copy()
        low[0]-=thickness*(len(self.axes[0])-1)
        pts,faces,_,_=measure.marching_cubes(data,0.,allow_degenerate=False,gradient_direction='ascent')
        pts=pts*thickness+low
        return pts,faces



def crouch(b,owl):
    m=b.mass
    line=b.line
    # The block passes into the wall. The paws grasp its projecting
    # corners and the forelegs fold back on either side of the breast.
    m((0,6,22),(22,33,18),4.2)
    m((0,41,33),(21,48,24),5.,pitch=.152)
    m((0,66,40),(26,29,31),6.,pitch=.29)
    m((0,88,49),(19,33,23),5.,pitch=.19)
    m((0,84,31),(18,27,13),4.,pitch=.27)
    m((19,19,24),(12,22,19),5.,pitch=-.2)
    line((21,16,31,10.3),(25,34,17,9.1),(24,17,3,6.9),(23,30,1,4.9),k=3.)
    line((17,66,50,13.),(24,67,37,10.),(26,56,16,7.8),
         (24,78,9,6.8),(23,88,7,5.),k=2.9)
    line((18,80,44,3.),(23,76,39,4.9),(26.9,62,24,4.2),
         (28,60,18,3.1),(25.2,83,11,1.9),k=2.9)
    m((22,89,6.6),(10.8,9.5,6.6),2.4)
    for j in range(4):
        x=13.6+j*5.62
        y=98.-1.1*abs(1.48-j)
        lift=1.1*sin(j*2.3)
        line((x,88.,9.,2.6),(x+.77,y-4.,9.5+lift,3.62),(x+1.,y,5.61,2.61),
             (x+.54,y+.29,.7,.81),(x,y-1.2,-1.4,.29),k=.77)
        line((x-.31,89.,11.,.46),(x+.41,y-3.,12.96+lift,.79),k=.31)
        line((x+1.,29,3.,3.62),(x+.7,35.,2.,2.73),(x,36.,-1.,.97),k=.69)
    line((4.,50.,13.,4.),(7.,70.,10.2,3.),(9.,83.,18.,.73),k=1.6)
    # Interlacing vertebrae and raised folds from jaw to shoulder.
    for j in range(7):
        y=3.+j*9.8
        z=48.+.281*y+3.*sin((y-24.)*.066)
        line((0,y,z-6,5.),(0,y-2.,z+2.,3.6),(0,y-6.8,z+7.,.41),k=1.9)
    for j in range(5):
        line((5.,64.+j*3.,67.-j*1.34,2.3),(17.,70.+j*4.3,61.-j*2.,3.9),
            (22.4,76.+j*3.,46.-j*2.,2.8),(17.,83.+j*3.2,30.-j,2.4),
            (6.,87.+j*3.,21.+j*.92,.83),k=1.23)


def wings(b,owl):
    m=b.mass
    line=b.line
    # The scapular edge is thicker than the web between the stone ribs.
    line((19,57,54,10.),(29,68,67,7.7),(34,67,78,6.4),
        (41,49,98,4.8),(54,28,113,2.21),(57,21,118,.62),k=3.1)
    line((21.,58.,58.,7.),(29,65,77,5.81),(34,69,90,3.),
        (34,73,94,1.93),(32.3,75.,93.,.61),k=1.14)
    line((28.,66.,73.,4.),(31,72.,79.,3.6),(36,77.,84.,1.6),
        (34.,79.,86.,.38),k=.991)
    m((28,53,66),(6.8,25.,14.),3.,pitch=.36,yaw=.14)
    # Rib tips sweep back from the wrist to the lower primary feathers.
    knuckle=np.array((32,63,78),np.float32)
    tips=np.array([(56,23,117),(63,7,86),(60,2,55),(51,3,33),
                   (38,12,23),(25,38,41)],np.float32)
    if owl:
        tips[0]=[55,21,110]
    def finger(i,t):
        pt=(1-t)*knuckle+t*tips[i]
        return pt+np.array([7.,-6.,5.+i*1.8],np.float32)*(t*(1.-t)*4)
    for j in range(len(tips)-1):
        for k in range(19):
            u=k/18
            chain=[]
            wave=1.-(.173 if owl else .241)*sin(pi*u)
            for i in range(7):
                f=i/6.
                t=wave*f
                a=finger(j,t)
                c=finger(j+1,t)
                x,y,z=a*(1.-u)+c*u
                x-=1.9*sin(pi*f)*sin(pi*u)
                chain.append((x,y,z,1.79-.87*f))
            line(*chain,k=.097)
    for j in range(len(tips)):
        chain=[]
        for i in range(9):
            t=i/8
            chain.append((*finger(j,t),4.2*(1-t)**.83+.47))
        line(*chain,k=1.3)
    # A second fan of overlapping coverts. It is visible on the front
    # side of the wing even at a very shallow viewing angle.
    for j in range(8 if owl else 5):
        a=j/(7 if owl else 4)
        line((23.+3.*a,72.,63.-7.*a,3.49),(32.+5.*a,64.,69.-19.*a,3.66),
            (39.+5.*a,49.,85.-45.*a,2.87),(47.-3.*a,29.,98.-61.*a,.43),k=.71)


def dragon(b):
    m=b.mass
    line=b.line
    # Broad leonine cheeks, raised muzzle, hooked upper lip. Undercut
    # behind the lip so that backlighting reveals the full open throat.
    m((0,105,52),(22.,26.,24.),3.86,pitch=-.091)
    m((16,109,49),(10.6,16.,14.7),3.2,pitch=-.24)
    m((0,128,52),(14.1,22.6,11.8),3.1,pitch=-.143)
    m((8.,141.,48.4),(10.44,12.72,8.91),2.6,pitch=-.15)
    m((0.,148.,44.),(8.82,9.13,7.74),2.52,pitch=-.21)
    line((0.,132.,53.,6.),(0.,154.,43.,3.2),(0.,157.2,36.1,.41),k=1.8)
    # A downturned jaw with angular hinges and folds at the jowl.
    m((0.,115.,26.),(20.,20.,10.9),3.22,pitch=-.48)
    m((0.,135.,14.),(14.7,19.,6.7),2.2,pitch=-.342)
    line((18.,110.,37.,6.4),(17.4,124.,26.,5.1),(15.,138.,16.,2.91),
        (10.4,148.3,11.4,2.71),(0.,152.,9.3,2.7),k=1.6)
    line((15.,111.,30.,3.),(12.,122.,19.,3.9),(9.,139.,10.,2.3),
        (6.,145.,5.,1.62),(5.,141.,1.,.32),k=1.11)
    line((.0,112.,22.,7.6),(.0,126.,13.,5.),(.0,131.,5.,3.),(.0,130.,.3,.39),k=1.41)
    # Flaring ridges from the nose to the ear.
    line((11.,144.,44.,4.),(16.,132.,46.,4.1),(23.,115.,48.,5.1),
        (27.,103.,55.,3.6),(31.,94.,61.,.41),k=1.83)
    line((18.,130.,43.,2.11),(23.,119.,43.,3.4),(24.,112.,45.,2.1),k=.99)
    line((15.,115.,43.,3.7),(21.,110.,36.,3.9),(23.,102.,28.,1.5),
        (22.,98.,24.,.53),k=1.46)
    line((5.,143.,58.,2.69),(3.,134.,61.4,2.7),(6.,124.,67.,4.9),
        (12.,112.,73.2,4.7),(20.,94.,79.,3.33),k=1.21)
    # A pair of swept horns with fluted roots.
    line((12.,104.,69.,8.84),(18.,96.,77.,6.43),(25.,92.,87.,5.13),
        (27.,87.,100.,3.8),(26.,81.,108.,2.6),(23.,74.,113.,.381),k=2.31)
    line((15.6,107.,70.,2.2),(22.,98.,81.,2.16),(27.,95.,91.,1.31),
         (28.4,89.,100.,.47),k=.67)
    for j in range(4):
        line((12.+j*2.33,97.-j*2.4,76.+3.75*j,4.4-.51*j),
             (19.+j*2.2,100.-j*2.6,77.+3.86*j,4.-.43*j),k=.79)
    line((19.,105.,62.,5.),(27.,99.,67.,5.47),
         (31.,89.,72.,3.34),(37.,83.,82.,.47),k=1.72)
    m((29.,101.,68.),(4.,11.,4.),.81,pitch=-.53,yaw=-.51,remove=True)
    # Carved eyelid wraps a polished bead, with a deeply drilled pupil.
    line((6.,126.,65.,4.24),(15.,121.,68.6,5.),(26.,110.,70.,4.),
         (28.,101.,74.,.84),k=1.26)
    m((15.,123.,60.),(8.93,7.67,6.39),1.21,yaw=-.49,remove=True)
    m((14.9,120.7,59.8),(5.43,4.2,4.06),.73,pitch=-.141)
    m((16.32,124.6,59.66),(1.53,1.61,2.04),.42,remove=True)
    line((8.7,125.6,57.3,1.34),(15.,123.8,55.4,1.64),
        (20.7,117.,56.21,1.28),(23.,111.,59.72,1.23),k=.67)
    # Breathing slits and drain. Place the upper canines after the gouge.
    m((9.,149.3,54.),(4.32,6.13,3.14),.86,pitch=.422,yaw=.536,remove=True)
    m((0.,140.,31.),(22.3,31.,9.46),1.14,pitch=.019,remove=True)
    line((0.,75.,39.,9.4),(0.,112.,36.,10.3),(0.,153.,30.,9.1),k=.98,remove=True)
    for j in range(5):
        y=145.-j*5.03
        x=11.7+1.08*j
        d=11.2 if j==0 else 3.74+.43*(j%2)
        line((x,y,42.+.36*j,2.24),(x-.2,y+.4,38.,1.46),
            (x-.88,y-.31,38.-d,.29),k=.26)
        z=14.+j*2.96
        line((x-.4,y-2.,z,1.98),(x-.8,y-2.,z+3.56,.61),k=.33)


def strix(b):
    # The second pair of outlets carries the owl of the opening titles.
    # Brow feathers shelter the eyes. The hook overhangs the lower bill.
    m=b.mass
    line=b.line
    m((0,103,54),(30,32,30),5.,pitch=-.23)
    m((13,115,50),(17.7,18,22),3.4,pitch=-.17)
    line((15,104,77,9),(23,98,83,6.3),(29,91,93,2.6),(33,86,99,.3),k=2.6)
    line((14,124,71,4.4),(26,119,75,4.3),(34,107,83,1.8),(38,98,84,.46),k=1.3)
    for i in range(4):
        line((20,116-i*3.,65+2*i,3.1),(28+i,119-i*4.,63+3*i,2.71),
             (34+i,114.-i*4.,59+5.2*i,.24),k=1.1)
    # Collar. Its lower feathers descend from the mandible to the wall.
    for i in range(6):
        line((21.8,109.-2.*i,53.-i*4,4.),
             (27.,104.-2.15*i,48.-3.*i,3.7),(27.,86.-1.4*i,39.-3.*i,.26),k=1.39)
        line((26.,118.-i,55.-3.*i,3.83),
             (29.,112.-1.4*i,49.-3.1*i,3.02),(33.,109.-i,46.-i*3.2,.49),k=1.21)
    for j in range(4):
        line((6.,80.+j*6.,23.-j*1.5,4.1),(10.,82.+5.*j,19.-j,2.7),
             (14.,78.+j*4.,11.-j,.5),k=.9)
    m((0,119,33),(17.,21.,10.),3.77,pitch=-.36)
    m((0,130,18),(11.,17.,6.6),3.,pitch=-.43)
    line((16.7,110.,39.,5.6),(15.3,119.,30.,5.4),
         (10.2,133.1,19.,3.2),(4.7,141.,12.,2.21),(0.,145.,9.,.8),k=1.9)
    m((0.,129.,46.),(9.1,18.,14.),3.27,pitch=-.11)
    line((0,131,56,6.1),(0,144,50,6.4),(0,150,40,4.51),
         (0.,151.9,32.,1.44),(0.,150.,28.,.27),k=1.82)
    line((6,136,55,3.29),(7,143,51,2.91),(2,149,42,2.11),k=.82)
    m((0.,144.,32.),(26.2,26.,9.18),1.41,pitch=.16,remove=True)
    line((0,78,39,10.3),(0,111,36,9.9),(0,145,29,6.8),remove=True)
    m((6.4,143.2,50.7),(1.35,4.41,1.86),.39,pitch=-.42,yaw=-.31,remove=True)
    # Radial shields around each eye, tapering into a heart shape.
    m((14.6,131,58),(13.64,10.86,13.3),2.64,yaw=.245,remove=True)
    for i in range(18):
        ang=(i+.39)*pi/9.
        a,c=cos(ang),sin(ang)
        if a<-.68:
            continue
        line((14.6+11.5*a,127.-4.1*a,58+11.68*c,1.74),
             (14.6+15.2*a,124.-3.2*a,58+15.93*c,2.63),
             (14.6+19.15*a,116.-3.4*a,58+21.11*c,.33),k=.96)
    m((14.6,125.6,58.),(7.11,7.1,7.43),.64)
    m((14.76,132.31,57.2),(2.89,2.1,3.46),.24,remove=True)
    line((2,135,58.,3.84),(9,133,64,4.42),(17,129,68.1,4.34),
         (25.31,124,70.1,3.27),(30.,114.,74.3,.84),k=1.6)
    line((6.,132.,56.,1.9),(12.,131.,50.,1.71),(19.,128.2,50.,1.6),
         (24.,124.,54.,1.2),(26.,120.,61.,1.32),k=.62)


def roughen(positions):
    # Three bands of chisel chatter across the cut, each one locked to
    # the stone in space, with a broader depression on the weather side.
    x,y,z=positions.T
    for i,scale in enumerate((.233,.48,.68)):
        positions[:,i]+=.181*np.sin(.181*y+5*i)*np.cos(.161*x+.094*z)
        positions[:,i]+=.096*np.sin(scale*x+1.4*i)*np.sin(scale*z+.41*y)
        positions[:,i]+=.056*np.sin(1.578*z+1.139*i+1.391*y)*np.sin(x+.467*i)


def sculpt(folder,design,pitch):
    block=Block(pitch)
    crouch(block,design=='strix')
    wings(block,design=='strix')
    (dragon if design=='dragon' else strix)(block)
    print('Surface extraction',design,block.field.shape,flush=True)
    pts,faces=block.mesh()
    roughen(pts)
    print(design,'rough',len(pts),len(faces),flush=True)
    for mode,count in [('master',95200),('film',18800),('depth',5812)]:
        verts,tri=fast_simplification.simplify(pts,faces,target_count=count,agg=7.)
        if len(verts)>65535 or not np.isfinite(verts).all():
            raise ValueError('Carving out of bounds')
        print(design,mode,len(verts),len(tri),flush=True)
        with (folder/(design+'-'+mode+'.dat')).open('wb') as f:
            f.write(struct.pack('<II',len(verts),len(tri)))
            f.write(verts.astype('<f4').tobytes())
            f.write(tri.astype('<u2').tobytes())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pitch',type=float,default=.475)
    p.add_argument('--design',choices=('dragon','strix','both'),default='both')
    opts=p.parse_args()
    out=Path(os.environ['POLARIS_SET'])/'carvings'
    out.mkdir(parents=True,exist_ok=True)
    for item in (['dragon','strix'] if opts.design=='both' else [opts.design]):
        sculpt(out,item,opts.pitch)
