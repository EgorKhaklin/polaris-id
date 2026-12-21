# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Dress individual stones from related beds of freestone.

The front arris may lose a flake. The corner splays are cut separately
on each return, and the back of each block remains flat on its bed.
"""
from math import sin,cos,pi
import random
from beds import survey

ROCKS={'Stone':'Bed','Lime':'BedLime','Rib':'BedLime','StoneCold':'BedShade',
       'StoneWarm':'BedWarm','Chisel':'Bed','Distressed':'BedOxide'}


class Yard:
    def __init__(self,pieces,detail,label='Ashlar'):
        self.label=label
        self.groups=pieces
        self.detail=detail
        self.index=0
        self.rng=random.Random(15489371)
        self.used=set()

    def course(self,name,x,y,base,width,height,depth,step,material):
        # Mark a single datum through each lift of the building. A row
        # can start at a plinth or bear against a cornice. All interior
        # beds follow the same slightly irregular rise around the tower.
        seed=round((x+1103)*107+(y+100)*19+(base+384)*89+height*7)
        layout=random.Random(seed)
        phase=round(step/4.)*4.
        end=base+height
        beds=[base]
        for i in range(int((base-49.)/phase)-2,int((end-49.)/phase)+3):
            u=49.+phase*i+.939*sin(i*1.287)+.736*sin(i*.628)
            if u>base+.54*step and u<end-.54*step:
                beds.append(u)
        beds.append(end)
        prior=[]
        for j,(low,top) in enumerate(zip(beds,beds[1:])):
            pitch=top-low
            level=.5*(low+top)
            course=int(round((low-49.)/phase))
            finish=layout.uniform(.53,.88) if pitch>17 else .514
            # Shift every perp joint by at least a quarter stone where
            # the bond permits it. Large quoins turn the corner. Alternate
            # courses have their long faces on the return.
            row=self.bond(width,step,layout,course,prior)
            prior=row[1:-1]
            mood=.42*sin(level*.014+x*.004+y*.009)+.25*sin(.033*level-.019*x)
            base_colour=.19*sin(course*1.71)+mood*.107
            cutback=depth>65. and width>28.
            head=min(depth,step*(1.92 if course%2 else 1.11))
            if depth-head<.83*step:
                head=depth
            if not cutback:
                head=depth
            # Mortar lives between stones. Keep the inner core a little
            # behind the corner returns and out of the flaked front edges.
            for k,(a,b) in enumerate(zip(row,row[1:])):
                px=x-.5*width+(a+b)*.5
                dy=layout.uniform(-.779,.753)
                angle=layout.uniform(-.0052,.0052)
                e=material
                if material=='Stone':
                    # The block is from the same bed as its neighbours.
                    # More exposed outer quoins are selected from harder
                    # beds. Replacements are interspersed, never tiled.
                    value=layout.random()+base_colour
                    if k in (0,len(row)-2):
                        value+=.051
                    e=('StoneCold' if value<.152 else 'StoneWarm' if value>.77
                       else 'Distressed' if .271<value<.354 else material)
                self.block(name,px,y+.5*head+dy,level,b-a-finish,head-.33,pitch-.517,
                           e,layout.uniform(.366,1.14),angle)
            if head>=depth:
                continue
            # The first block wraps. The perpendicular joints run to the
            # same courses on the sides of the projecting piers. The core
            # is hidden against the next staggered return.
            length=depth-head
            strip=min(22.3,.49*width)
            for sign in (-1,1):
                intervals=self.bond(length,step,layout,course+sign,[])
                for a,b in zip(intervals,intervals[1:]):
                    dy=layout.uniform(-.517,.683)
                    q='StoneWarm' if layout.random()>.81 else material
                    self.block(name,x+sign*(width*.5-strip*.5+dy),y+head+(a+b)*.5,level,
                               b-a-finish,strip,pitch-.528,q,layout.uniform(.538,1.113),.5*pi*sign)

    def bond(self,width,step,rng,course,previous):
        pitch=step*1.83
        count=max(1,int(round(width/pitch)))
        if count<2 and width<2.27*step:
            return [0.,width]
        nearest=max(1,count+int(course%2==0 and width>step*2.31))
        best=None
        score=-1e6
        for attempt in range(11):
            n=nearest
            if attempt>6 and count>1:
                n=count+(attempt%2)
            run=[pitch*rng.uniform(.712,1.221) for _ in range(n)]
            if n>1:
                run[0]*=.69 if course%2==0 else 1.1
            scale=width/sum(run)
            stops=[0.]
            for part in run[:-1]:
                stops.append(stops[-1]+part*scale)
            stops.append(width)
            middle=stops[1:-1]
            # Reward the weakest joint. No tiny sliver is left at the
            # jamb when the last stone closes the course.
            clearance=min((abs(i-p) for i in previous for p in middle),default=step*.517)
            weight=min(step*.563,clearance)-max(0.,step*.851-min(run)*scale)*2.
            if weight>score:
                score,best=weight,stops
            if weight>=step*.532:
                break
        return best

    def block(self,name,x,y,z,w,d,h,mat,bevel,turn=0.):
        i=self.index
        self.index+=1
        rng=self.rng
        cut=rng.uniform
        # Dimensions, wear and UVs belong to the stone on all three
        # output meshes. Never seed the material from the frame number.
        W,D,H=.5*w,.5*d,.5*h
        bed=min(W,H,D)
        damp=min(1.,max(0.,(.215-z/566.)))
        loss=(.91+damp*.41+cut(-.18,.18))*min(1.05,bed*.33)
        edge=min(bevel*loss,bed*.43)
        facet=[min(bed*.47,cut(.41,2.17)*edge) for j in range(4)]
        skew=cut(-.146,.146)
        scars=[min(W*.27,edge*(.16+rng.random()**4*4.16)) for j in range(6)]
        left=facet[0]
        right=facet[1]
        joint=cut(.197,.813)
        chip=[cut(-.011,.089) for j in range(3)]
        # Keep the opening of the joint small even where the coarse
        # face has scaled off. A few mm of mortar remain visible.
        rings=[]
        cs,sn=cos(turn),sin(turn)
        line=[(-H,.87),(-H+edge,.039),(H-1.19*edge,.036),(H,1.)]
        measured=self.detail=='master' and mat in ROCKS
        if measured:
            # Sample a different portion of the 8K scan per block. Keep
            # the stochastic stream independent of the level of detail.
            project,read=survey(random.Random(41907+i*631+(0 if self.label=='Ashlar' else 37)))
            mean=read(0.,0.)
            line[2:2]=[(-.318*H,.023),(.337*H,.019)]
        for level,(lift,wear) in enumerate(line):
            v=lift/H
            width=W-wear*edge*.43
            front=-D+wear*edge+.17*v*loss
            back=D-wear*edge*.51
            a=width-min(.46*width,left+.32*wear*scars[2])
            b=width-min(.46*width,right+.22*wear*scars[3])
            row=[(-width,front+left,0.),(-a,front+.32*scars[0]*wear,.0)]
            if self.detail!='depth':
                # The chip starts on one bed, feathers out and disappears
                # by the course above it. An isolated glint at the nose
                # needs an actual plane, even on the far tower.
                k=i%2
                scale=max(0.,1.-abs(level-(len(line)-1)*k)/1.47)
                for j,t in enumerate((joint-.092,joint,joint+.092)):
                    e=scale*scars[4+int(j==2)]*(1. if j==1 else chip[j])
                    row.append((-a+t*(a+b),front+e+chip[j]*v,-v*min(e*.61,.39*edge)))
                if measured:
                    # Split each span in the same proportions from one
                    # course to the next so the mesh never folds at a chip.
                    for t in (.47*(joint-.092),joint+.092+.53*(.908-joint)):
                        row.append((-a+t*(a+b),front,0.))
                    row.sort()
            row.extend(((b,front+.36*scars[1]*wear,0.),
                        (width,front+right,.0),(width,back-facet[2],0.),
                        (width-facet[2],back,0.),(-width+facet[3],back,0.),
                        (-width,back-facet[3],0.)))
            if measured:
                def rough(t,dz):
                    amplitude=min(11.7,.86*bed)
                    return max(-.81,min(1.31,amplitude*(read(t/W,(lift+dz)/H)-mean)))
                row=[(t,q-rough(t,dz),dz) if j<8 else (t,q,dz)
                     for j,(t,q,dz) in enumerate(row)]
            rings.append([(x+cs*(a+skew*v)-sn*q,y+sn*(a+skew*v)+cs*q,z+lift+dz)
                          for a,q,dz in row])
        # Pure translation or a mirror never produces a second copy.
        # Test the local tools and the texture transform independently.
        section=(i//376)
        group=self.groups[self.label+'%02d'%section]
        start=len(group.verts)
        if self.detail=='depth':
            # Preserve the independent fall, pivot and visible edge in
            # the live backup. Chips remain in the projected photograph.
            rings=[[ring[k] for k in (0,3,5,6)] for ring in rings[1:3]]
        group.strip(rings,ROCKS[mat] if measured else mat)
        bearing=cut(-.162,.162)+pi*(i%2)
        angle=cos(bearing),sin(bearing)
        grain=cut(.834,1.374)
        zero=(cut(.002,.998),cut(.002,.998))
        keys=(round(w,3),round(h,3),round(edge,4),round(skew,4),round(joint,4))
        patch=tuple(round(x,5) for x in (*zero,*angle,grain))
        if keys in self.used or patch in self.used:
            raise ValueError('Duplicate block in '+name)
        self.used.update((keys,patch))
        if self.detail=='master':
            surface=None
            if measured:
                surface=(x,y,z,W,D,H,cs,sn,*project(0,0),*project(1,0),*project(0,1))
            group.cuts.append((start,len(group.verts),angle,zero,grain,surface))
