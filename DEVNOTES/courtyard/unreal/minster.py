# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The later church around the original 2.52 m oak double doors.

The west screen is set out from the old chapel. Its centre line, threshold
and paving level never move. The north aisle is visible from the opening
bend. A crossing, a short eastern arm and a polygonal chevet close the nave.
"""
from math import pi, tau, sin, cos, atan2
import random

MODULE=3.2
CROSSING=5618.
PAVING=-166.
STONE,RIB,CAP,IRON,SLATE='Stone','Rib','Snow','Iron','Shingle'

def monument(p,lantern=False):
    x,y,z=p
    return x*MODULE,(y-943.)*MODULE+943.+(CROSSING-3202.2 if lantern else 0.),(z-PAVING)*MODULE+PAVING


def GreatChurch(section,detail,box,rod,roundel,upright,band,tooth,leaf,
                course,cusp,cap,pointed,pinnacled,parapet,crockets):
    # The archivolts place each wedge with its joint plane normal to
    # the intrados. Hand cutting changes the bevel on both arrises.
    rng=random.Random(1148)
    def arch(part,x,y,base,r,h,t,depth,number,theme=STONE):
        shift=(h*h-r*r)/(2*r)
        radius=r+shift
        total=atan2(h,shift)
        for s in (-1.,1.):
            for j in range(number):
                def corner(u,dr,q):
                    angle=total*u
                    return (x+s*((radius+dr)*cos(angle)-shift),q,base+(radius+dr)*sin(angle))
                gap=.62/max(1.,radius)
                a=j/number+gap*.48
                b=(j+1)/number-gap*.47
                # A stone cut off on the crown stops exactly at the
                # vertical meeting plane of the two arcs.
                face=y+rng.uniform(-1.8,1.3)
                k=rng.uniform(.631,1.43)
                e=rng.uniform(.3,.89)
                skin=rng.choice((theme,theme,theme,'StoneCold','StoneWarm','Chisel'))
                rings=[]
                for v,clip in ((face,k),(face+1.33,.001),(face+depth,0.)):
                    row=[corner(a+clip/radius,clip,v),corner(b-clip/radius,clip,v),
                         corner(b-clip/radius,t+e-clip,v),corner(a+clip/radius,t+e-clip,v)]
                    rings.append([(s*max(0.,s*(p-x))+x,q,z) for p,q,z in row])
                part.strip(rings,skin)
    def shaft(x,y,z,height,r):
        n=11 if r>7 else 8
        for level in range(max(1,round(height/87.))):
            piece=height/max(1,round(height/87.))
            roundel(x,y,z+level*piece,[(0.,r*.971),(.87,r),(piece-.81,r),
                    (piece-.22,r*.969)],rng.choice(('Lime',RIB,RIB,'Chisel')),n)
        roundel(x,y,z,[(-4.,r*1.54),(6.,r*1.53),(8.,r*1.18),(13.,r*1.3),
                       (18.,r*1.14),(22.,r)],'Chisel',n)
        roundel(x,y,z+height,[(-24.,r),(-22.,1.23*r),(-19.,r),
                    (-7.,r*1.44),(-3.,r*1.51),(0.,r*1.47),(3.,r*1.68)],'Lime',n)
        if r>6.:
            for a in (-.712,0.,.712):
                leaf(x+sin(a)*r,y-cos(a)*r-2.,z+height-12.,r*.82,a+1.86)
    def tracery(x,y,z,r,sides,seed):
        band(x,y,z,r,r*.046,RIB,36,6)
        for j in range(sides):
            a=j*tau/sides+seed
            f=sin(pi/sides)
            size=r/(1.+f)
            band(x+size*cos(a),y-1.9,z+size*sin(a),.98*f*size,.0291*r,
                 'Lime' if j%3 else 'Chisel',18,6)
            if r>42:
                leaf(x+.976*r*cos(a),y-4.7,z+.976*r*sin(a),.081*r,a)
        band(x,y-3.,z,r*(1-f)/(1+f),r*.044,RIB,29,6)

    # West portico. The two doors, effigies and steep first gable all
    # remain at their original height. The three upper galleries explain
    # the scale of the enormous rose and carry the eye up to the towers.
    section('Vestibule')
    course(0.,959.,186.,981.,1054.,113.,31.)
    course(0.,904.,1082.,1533.,291.,149.,37.)
    course(0.,922.,1397.,1463.,225.,103.,37.)
    cap(0.,885.,1298.,1534.,115.,2.229)
    cap(0.,908.,1592.,1490.,78.,2.61)
    for s,side in [(-1,'Pine'),(1,'East')]:
        x=s*557.
        section(side+'PorchReturn')
        # Staggered returns link the measured niche to the new outside
        # piers. Backing stone remains 30–90 cm behind the mouldings.
        course(s*341.,904.,-166.,431.,395.,127.,26.)
        course(s*551.,857.,-174.,548.,1269.,171.,34.)
        course(s*330.,783.,-171.,87.,682.,189.,29.)
        course(s*733.,706.,-169.,129.,1072.,204.,31.)
        course(s*678.,785.,-169.,121.,742.,183.,27.)
        # The sill dies into the recessed side of the jamb. Do not
        # project its nose across all three shafts and the statue bay.
        cap(s*553.,827.,-31.,307.,108.,1.37)
        course(s*542.,788.,-179.,319.,148.,119.,24.)
        cap(s*546.,815.,-126.,306.,76.,.82,False)
        cap(s*736.,771.,256.,129.,178.,1.221)
        cap(s*736.,783.,881.,153.,216.,1.627)
        for a in (-1.,1.):
            shaft(s*(729.+a*47.),696.,-124.,471.,12.4)
            shaft(s*(729.+a*47.),703.,357.,516.,11.9)
        # Deep side lights of the narthex. A separate, narrower lancet
        # behind each aperture changes the sightline on the north bend.
        part=section(side+'OuterRings')
        arch(part,x,763.,265.,164.,267.,32.,79.,16)
        for m,(size,depth,rad) in enumerate(((109.,825.,7.6),(126.,806.,8.9),
                                              (142.,778.,9.8),(162.,766.,4.3))):
            cusp(x,depth,265.,size,267.-(164-size),rad,'Lime' if m==2 else RIB,19)
            for u in [-1.,1.]:
                shaft(x+u*size,depth,-13.,278.,rad)
        part=section(side+'Screens')
        for i in [-1,1]:
            pointed(x+48.3*i,848.,6.,84.,309.,'HighGlass' if i==s else 'Lancet',False)
            for z in (66.,147.,231.):
                box(x+48.3*i,839.,z,79.,2.34,2.7,IRON,.314)
        tracery(x,829.,362.,51.,6,.32*s)
        # The blind arcade stands proud of the backing, with both
        # ends carried to the bed below the snow. The glazing rebated
        # into this wall starts above the top weathering.
        for i in range(5):
            xx=x+(i-2)*55.2
            box(xx,787.,-82.,46.8,4.9,82.,'Patina',.93)
            cusp(xx,778.,-97.,26.9,47.,3.52,RIB,7)
            cusp(xx,775.,-97.,23.1,41.,1.82,'Lime',7)
            tracery(xx,775.,-78.,13.1,4,.43*s+.29*i)
            if not i:shaft(xx-27.6,778.,-161.,64.,4.12)
            shaft(xx+27.6,778.,-161.,64.,4.12)
        cap(x,784.,-159.,291.,74.,1.32,False)
        # Stepped stops lead the shadow of the cornice into the arch.
        for i in range(10):
            xx=x+(i-4.5)*27.6
            rod((xx,785.,-52.),(xx,765.,-31.),4.38,'Chisel',7,1.24)
            tooth(xx,768.,-41.,.83)
        cap(x,785.,551.,338.,194.,1.6)
        # A gable composed of stone slates on a sloping cornice.
        for sign in (-1,1):
            a=(x+sign*196.,739.,420.)
            b=(x,742.,708.)
            rod(a,b,13.1,'Chisel',10)
            rod((a[0],737.,a[2]+12.),(x,741.,718.),5.13,CAP,8)
            crockets(a,b,16.,9,sign)
        pinnacled(x,745.,699.,16.,32.)
        tracery(x,747.,611.,42.,5,.871)
        for i in (-1,1):
            pinnacled(x+159.*i,754.,383.,20.,107.)
        # The outer order rises above the old tympanum. Here the actual
        # gaps between voussoirs are visible as the camera passes beneath.
        part=section(side+'Portico')
        for i in range(3):
            px=s*(311.+26.*i)
            shaft(px,750.-11.*i,-111.,537.,12.33-i*1.27)
            cap(px,770.-11.*i,425.,32.,58.,.841,False)
        # A set-back, polygonal foot carries the bundled shafts. The
        # nearest corner clears the octagonal plinth of the attendant.
        bx,by=s*346.,737.
        roundel(bx,by,-177.,[(0.,56.),(10.,56.),(11.,58.),(15.,58.),
              (17.,56.8),(18.,53.1),(19.,52.),(32.,52.),(33.,50.9),
              (33.5,52.),(46.,51.6),(47.,52.8),(49.,54.3),(53.,54.1),
              (55.,52.9),(55.9,51.6),(57.,52.6),(59.,52.5),(62.,48.9),
              (65.,47.5),(67.,47.7)],'Chisel',12,pi/12)
        for i in range(3):
            xx=s*(311.+26.*i)
            yy=750.-11.*i
            shaft_r=12.33-i*1.27
            roundel(xx,yy,-106.,[(0.,shaft_r*1.46),(2.,shaft_r*1.61),
                (4.,shaft_r*1.6),(5.3,shaft_r*1.47),(8.4,shaft_r*1.29),
                (10.,shaft_r*1.33)],RIB,16)
        for j in range(3):
            z=60.+181.*j
            shaft(s*758.,683.,z,145.,7.9)
        # The flanking pinnacles are tied into the fabric with steep
        # water tables. The feet disappear into the coping, never float.
        for u in (667.,751.):
            pinnacled(s*u,779.,871.,31.4,149.)
        for i in range(3):
            xx=s*(448.+89.*i)
            pointed(xx,823.,751.,73.,291.,'Belfry' if i==1 else 'HighGlass',False)
            shaft(xx+s*43.,792.,721.,316.,6.6)
    part=section('Procession')
    arch(part,0.,760.,421.,302.,419.,24.,151.,19)
    arch(part,0.,717.,421.,332.,449.,36.,191.,22)
    for r,h,y,t,material in [(295.,412.,755.,6.7,RIB),(320.,433.,747.,11.4,'Lime'),
                              (331.,445.,722.,7.,'Chisel'),(364.,483.,714.,9.1,'Lime')]:
        cusp(0.,y,421.,r,h,t,material,24)
    for s in (-1,1):
        for j in range(15):
            a=(j+.5)/15*atan2(461.,(461.**2-348.**2)/696.)
            offset=(461.**2-348.**2)/696.
            u=s*((348.+offset)*cos(a)-offset)
            v=421.+(348.+offset)*sin(a)
            leaf(u,712.,v,13.,a*s)
        for edge in (405.,421.):
            rod((edge*s,739.,603.),(0.,762.,1053.),9.1,RIB,10)
        crockets((401.*s,739.,618.),(0.,762.,1074.),22.,17,s)
    section('Triforium')
    for i in range(-3,4):
        h=372.-abs(i)*63.
        x=i*62.
        pointed(x,891.,422.,54.,h,'Lancet' if i==0 else 'HighGlass',False)
        shaft(x+27.,875.,407.,.65*h,3.7)
    tracery(0.,766.,952.,49.,8,.19)
    cap(0.,837.,1072.,1381.,184.,1.64)
    # The gallery includes 17 individually illuminated niches, dressed
    # with an independent capital and a pierced four-leaf balustrade.
    for j in range(-8,9):
        if j in (-8,0,6):
            section('Queens'+str(j+8))
        x=j*81.
        pointed(x,892.,1121.,63.,158.,'Belfry' if (j+1)%5 else 'HighGlass',False)
        shaft(x-39.,794.,1094.,134.,6.27)
        cusp(x,796.,1228.,39.4,55.,4.6,RIB,6)
        leaf(x,786.,1290.,8.4,.24*j)
        if j%2==0:
            tooth(x,788.,1307.,1.36)
    section('Balustrade')
    parapet(0.,807.,1322.,1354.,79.,23)
    for j in range(-6,7):
        x=j*97.
        cusp(x,861.,1529.,44.,66.,4.8,RIB,6)
        upright(x-44.,861.,1397.,5.1,132.)
        tracery(x,863.,1477.,29.3,4,j*.061)
        box(x,906.,1494.,91.,31.,185.,'Patina',.89)
    # Return a solid slab up to the snow shelf below the rose.
    section('RoseApron')
    cap(0.,843.,1391.,1407.,216.,1.416)
    for s in [-1.,1.]:
        shaft(s*718.,823.,1084.,529.,20.)
        pinnacled(s*718.,823.,1613.,31.,101.)
        for i in range(6):
            x=s*(145.+i*91.)
            box(x,879.,1661.,13.,46.,76.,'Chisel',.87)
            tooth(x,848.,1691.,1.45)


    # The north oratory faces the winter track. Its deep, shaded
    # procession porch fills the interval under the 5 lancets of the
    # older chapel. Use real openings, each on the original bay pitch.
    for s,side in [(-1.,'Pine'),(1.,'East')]:
        centre=s*964.*MODULE
        face=943.+((1266. if s<0. else 1447.)-943.)*MODULE
        spring=483. if s<0 else 414.
        y=face-285.
        part=section(side+'Oratory')
        for height,w,thick,material in [(-166.,1148.,47.,'Distressed'),
                (-125.,1111.,32.,STONE),(-96.,1066.,28.,'Chisel')]:
            box(centre,face-167.,height,w,469.+(height+96.)*-.87,thick,material,4.5)
        base=-83.
        for j in range(6):
            x=centre+(j-2.5)*221.
            plinth=45. if j in (0,5) else 29.2
            roundel(x,y,base,[(0.,plinth*1.38),(23.,plinth*1.37),
                    (38.,plinth*1.11),(49.,plinth*1.23),(53.,plinth)],'Chisel',8,pi/8.)
            upright(x,y,base+51.,plinth*.865,spring-base-49.,'Stone',10)
            for a in (-1.,1.):
                shaft(x+a*.79*plinth,y-5.,base+43.,spring-base-44.,9.5)
            shaft(x,y-plinth+2.,base+42.,spring-base-41.,10.47)
            cap(x,y,spring-14.,1.99*plinth,2.*plinth,1.43,False)
            rod((x,y+9.,spring),(x,face+21.,spring),15.5,'Chisel',8)
            if j in (0,5):
                course(x,y-92.,-191.,113.,spring+326.,152.,29.)
                cap(x,y-21.,spring+111.,144.,194.,2.61)
                pinnacled(x,y-37.,spring+147.,41.,183.)
        for j in range(-2,3):
            x=centre+j*221.
            part=section(side+'Vesper'+str(j+2))
            arch(part,x,y-28.,spring,85.,151.,28.,88.,11)
            cusp(x,y-34.,spring,82.,149.,7.2,'Lime',9)
            cusp(x,y-41.,spring,108.,176.,4.7,'Chisel',11)
            for a in (-1.,1.):
                # The vault crosses diagonally behind each open bay.
                rod((x+a*88.,y+11.,spring),(x,face-126.,spring+160.),8.4,RIB)
                rod((x-a*88.,face-22.,spring),(x,face-126.,spring+160.),8.4,RIB)
                tooth(x+a*101.,y-39.,spring+16.,1.77)
            box(x,face-133.,spring+189.,224.,351.,38.,'Chisel',2.7)
            tracery(x,y+32.,spring+75.,30.,4,.77)
            if s>0.:
                pointed(x,face-28.,73.,134.,415.,'HighGlass' if j==-1 else 'Belfry',False)
        section(side+'OratoryEaves')
        cap(centre,y+142.,spring+196.,1177.,342.,2.6)
        parapet(centre,y-41.,spring+238.,1149.,71.,17)
        # Overlapping copper plates form a water table against the
        # string course. Patchy snow lays along individual standing seams.
        for j in range(20):
            x=centre+(j-9.5)*58.
            a=(x,y-42.,spring+238.)
            b=(x,face-5.,spring+342.)
            mat='Copper' if j%3 else 'Shingle'
            q=section(side+'OratoryEaves')
            k=q.add([(x+dx,u,v) for dx,(p,u,v) in ((-30,a),(30,a),(30,b),(-30,b))])
            q.face(mat,(k,k+1,k+2,k+3))
            rod(a,b,rng.uniform(2.4,6.8),CAP if rng.random()<.77 else IRON,7)
        for edge in (-1.,1.):
            x=centre+edge*524.
            # Clustered corner shafts rise all the way into the finial.
            for a in (-1.,1.):
                shaft(x+a*53.,face-133.,spring+296.,638.,14.)
            cap(x,face-39.,spring+923.,166.,217.,2.18)
            shaft(x,face-159.,spring+320.,606.,19.6)
            for i in range(3):
                tracery(x,face-154.,spring+418.+i*174.,37.,4,i*.249+edge)

    # Returns of the massive outer piers. Their lower stages used to
    # end above the snow and left the faces bare below the first ledge.
    for s,side in [(-1.,'Pine'),(1.,'East')]:
        x=s*915.2
        y=549.4
        section(side+'Stylobate')
        course(x,446.,-208.,371.,149.,781.,31.)
        cap(x,792.,-72.,399.,716.,2.39)
        # The main lantern bracket keys into a vertical return over
        # the sill. Its pendant clears the jamb across its full swing.
        box(s*570.,841.,-6.,23.,54.,78.,'Chisel',2.5)
        box(s*570.,817.,-6.,12.,4.1,67.,'Iron',1.4)
        for h in (-31.,18.):
            cap(s*570.,841.,h,24.,49.,.56,False)
        for j,dx in enumerate((-133.,-92.,92.,133.)):
            shaft(x+dx,y-7.,-34.,879.,15.7 if j in (0,3) else 11.)
            for z in (171.,357.,631.):
                roundel(x+dx,y-7.,z,[(0.,17.),(4.,20.),(10.,20.),(15.,15.7)],'Rib',10)
        part=section(side+'Tabernacle')
        cap(x,y+22.,96.,163.,138.,1.57)
        # Long blind niche and pierced canopy. Its back is subdued
        # slate and the glazed upper slit reads from the side of the walk.
        box(x,y-5.,321.,152.,14.,401.,'Patina',2.8)
        for sign in (-1.,1.):
            for j in (0.,1.):
                shaft(x+sign*(63.+16.*j),y-18.-24.*j,116.,388.,7.7)
            a=(x+sign*121.,y-68.,454.)
            b=(x,y-68.,764.)
            rod(a,b,8.7,RIB,9)
            rod((a[0],a[1],465.),(x,b[1],771.),4.8,CAP,7)
            crockets(a,b,10.4,12,sign)
        arch(part,x,y-41.,505.,58.,122.,24.,64.,12)
        cusp(x,y-51.,505.,58.,122.,4.7,'Lime',13)
        tracery(x,y-39.,649.,37.,5,.67)
        pinnacled(x,y-59.,739.,14.,46.)
        for j in (-1,1):
            pointed(x+j*29.8,y-14.,150.,52.,296.,'Belfry',False)
            leaf(x+j*48.,y-62.,537.,12.,j*.893)
        tracery(x,y-22.,496.,46.,6,.36)
        cap(x,y+8.,822.,273.,166.,1.68)
        # Masonry fillets, with real side returns, tie an older outer
        # arcade to the setback and carry the little pyramidal roofs.
        for k in (0,1):
            xx=x+s*(167.+k*32.)
            shaft(xx,738.+31.*k,-35.,812.,18.9)
            box(xx,858.+36.*k,340.,53.,208.,888.,STONE,2.)
            cap(xx,743.+31.*k,741.,51.,67.,2.)
            pinnacled(xx,745.+31.*k,781.,23.,177.)
        # Terminate the outer jambs on the recessed sill. Keep the
        # whole 2.26–3.05 m envelope of each original niche free. The
        # inner jamb already has three shafts on its projecting foot.
        shaft(s*378.,759.,-110.,526.,7.3)
        # The outer shaft lands on its own return. The two mouldings
        # stop short of the side window and do not pass through it.
        for lift,r in ((-108.,9.7),(9.,8.7),(142.,9.4),(316.,8.8)):
            roundel(s*378.,759.,lift,[(0.,7.3),(1.,r),(2.4,r),
                  (3.,r-.9),(4.,r),(6.1,7.36)],'Chisel',10)
        for u in (-1.,1.):
            tooth(x+u*109.,y-44.,792.,1.74)

    # A thin inner arcade holds the glass over the original gable,
    # leaving space for both the copper ridge and its shadow.
    section('Matins')
    for i in range(-3,4):
        level=422.+(372.-abs(i)*63.)*.742
        x=i*62.
        shaft(x-30.,838.,424.,level-421.,5.1)
        cusp(x,839.,level,29.8,(372.-abs(i)*63.)*.258+5.,4.6,'Chisel',8)
        for j in range(2):
            box(x,858.,438.+(level-438.)*(.19+.46*j),55.,6.,2.6,'Bronze',.31)
    shaft(216.,838.,424.,138.,5.1)
    for s in (-1.,1.):
        # A pair of nested, almost black spandrels at the springing.
        for j in range(2):
            tracery(s*(250.-33.*j),823.,466.+92.*j,33.-j*5.,5,.61*s)
        # A recessed springer behind the finial, clear of its ball.
        shaft(s*269.,816.,307.,122.,11.8)
        for j in range(4):
            x=s*(56.+j*54.)
            leaf(x,809.,809.-j*56.,12.-j*1.389,j*1.763+s)
    band(0.,774.,952.,62.,7.,'Lime',44,8)
    for i in range(16):
        a=tau*i/16.
        leaf(65.*cos(a),763.,952.+65.*sin(a),7.5,a)
    tooth(0.,748.,1051.,2.1,'Lime')

    # The high nave extends back to an octagonal lantern and a choir.
    # Side lights are built in their own plane and turned into the
    # flank, so that their grooves return as far as the masonry behind.
    def flank(part,s,x,y):
        part.verts=[(s*(x-b),y-s*a,c) for a,b,c in part.verts]
    # The exposed return of the winter chapel is seen in profile as
    # the camera rounds the firs. Its local axes are perpendicular to
    # the west screen. Set its rain gutter below the outer roof seam.
    for s,side in [(-1.,'Pine'),(1.,'East')]:
        north=s<0.
        q0=1976.6 if north else 2555.8
        height=1734.8 if north else 1523.6
        for j in range(3):
            bay=q0+263.+464.*j
            part=section(side+'WinterLight'+str(j))
            for edge in (-1.,1.):
                u=213.*edge
                box(u,-24.,height*.489,42.,86.,height+189.,'Chisel',3.42)
                shaft(u,-69.,-123.,height+54.,15.71)
                shaft(u-22.7*edge,-46.,-103.,height+21.,8.76)
                cap(u,-45.,height-272.,68.,89.,2.11,False)
                rod((u,-69.,height-268.),(u,-103.,height-188.),8.37,RIB,7)
            for low,span in ((-152.,2.61),(313.,2.7),(height-625.,2.17),(height-115.,2.63)):
                cap(0.,-9.,low,429.,79.,span,low>0.)
            for i in (-1.,1.):
                pointed(83.*i,-24.,height-562.,133.,412.,
                        'HighGlass' if north and (j==1 or i<0) else 'Belfry',False)
                for level in (97.,211.,308.):
                    box(83.*i,-33.,height-562.+level,126.,5.,4.4,IRON,.71)
                shaft(i*163.,-41.,height-581.,323.,8.83)
            shaft(0.,-42.,height-581.,323.,11.44)
            # Carved arcades in the shadow of the high windows.
            for i in (-1.,0.,1.):
                centre=108.*i
                box(centre,-4.,580.,82.,12.,420.,'Patina',1.97)
                shaft(centre-53.,-25.,361.,418.,8.43)
                cusp(centre,-33.,755.,46.,94.,8.,RIB,11)
                tracery(centre,-23.,689.,33.9,5,1.43*s)
                if i==1.:shaft(centre+53.,-25.,361.,418.,8.43)
            for i in range(11):
                u=(i-5)*39.
                rod((u,-22.,height-108.),(u,-87.,height-23.),6.8,'Chisel',8)
                tooth(u,-61.,height-64.,1.33)
            cap(0.,-53.,height-36.,464.,149.,2.49)
            flank(part,s,3670.4,bay)

        # North and south buttresses carry the first flying arch. The
        # long shafts break at the water tables on the way to the crest.
        for j,y in enumerate((1394.2,2578.2,3560.6)):
            x=s*2201.6
            height=(600.+j*33.+166.)*3.2-166.
            section(side+'Outfall'+str(j))
            cap(x,y+74.,-167.,318.,294.,3.1)
            cap(x,y+112.,-97.,292.,326.,2.71)
            for k in range(3):
                u=x+(k-1)*87.3
                depth=y-(16. if k==1 else 7.)
                for z0,z1 in ((-59.,528.),(573.,1273.),(1321.,height-132.)):
                    shaft(u,depth,z0,z1-z0,16.9 if k==1 else 12.6)
                    if k!=1:
                        shaft(u+(k-1)*19.8,depth+4.,z0,z1-z0,5.61)
                cap(u,depth+22.,height-135.,68.,89.,1.91)
                tooth(u,depth,height-114.,2.8)
            for level in (525.,1272.):
                cap(x,y+134.,level,281.,388.,3.04)
                for k in range(7):
                    u=x+(k-3)*37.3
                    rod((u,y+1.,level-43.),(u,y-39.,level+2.),11.1,'Chisel',7,.72)
            for level in (-21.,657.,1397.):
                for edge in (-1.,1.):
                    xx=x+edge*43.
                    cusp(xx,y-11.,level+258.,27.,57.,5.91,'Chisel',9)
                    tracery(xx,y-9.,level+207.,23.41,5,level*.017)
            for offset in (91.,284.):
                shaft(x+s*138.,y+offset,-107.,height+44.,12.4)
                for level in (214.,942.,1657.):
                    roundel(x+s*138.,y+offset,level,[(0.,12.6),(3.,16.3),(8.,16.47),
                            (11.,14.3),(16.,15.9),(18.,12.54)],'Chisel',11)
    def vault(x0,y,z0,x1,z1,rise,s):
        for rail in (0.,152.):
            for width,dy,lift,mat in ((29.,0.,0.,'Chisel'),(8.,-18.,27.,RIB),
                                      (7.,20.,21.,CAP)):
                def at(t):
                    return (s*(x0+t*(x1-x0)),y+dy,
                            z0+rail+t*(z1-z0)+rise*4.*t*(1.-t)+lift)
                for j in range(13):
                    rod(at(j/13.),at((j+1)/13.),width,mat,8)
            for j in range(1,7):
                v=j/7.
                xyz=(s*(x0+v*(x1-x0)),y,z0+v*(z1-z0)+rise*4.*v*(1.-v))
                if not rail:
                    upright(*xyz,8.4,153.,'Lime',7)
                    roundel(*xyz,[(72.,7.),(86.,11.),(107.,7.)],'Chisel',7)
    for s,side in [(-1.,'Pine'),(1.,'East')]:
        # Bring the upper belfry out of the tower block. Insets face
        # sideways, perpendicular to the main openings on the west.
        for j,(u,lower) in enumerate([(1266.,41.),(1679.,-86.)]):
            part=section(side+'Watch'+str(j))
            box(0.,32.,1842.,387.,74.,3642.,STONE,11.)
            for i in range(4):
                z=lower+i*827.
                for a in (-1,1):
                    pointed(81.*a,-12.,z+141.,123.,525.,
                        'Belfry' if i==3 or (i+j)%3==0 else 'HighGlass',False)
                    upright(161.*a,-23.,z+51.,15.,656.,RIB,10)
                cap(0.,0.,z+717.,368.,133.,3.2)
                shaft(0.,-31.,z+33.,679.,12.)
                for a in (-1,1):
                    box(192.*a,-37.,z+397.,51.,124.,795.,'Chisel',5.)
            flank(part,s,1854.,u)
        for j in range(10):
            y=1977.+j*689.
            xx=848.
            # The outer aisle is half the height of the nave. The
            # flying struts rise out of the water tables in pairs.
            section(side+'Heavy'+str(j))
            box(s*745.,y,1511.,192.,695.,3379.,STONE,5.)
            box(s*1472.,y,826.,1346.,688.,1965.,'StoneCold',7.)
            for t in (0,.49):
                z=1842.+t*282.
                rod((s*2141.,y-322.+t*374.,z),(s*846.,y-322.+t*374.,2432.),14.,CAP)
            for i in range(12):
                q=y-344.+i*57.48
                a=(s*2154.,q,1811.)
                b=(s*854.,q,2416.)
                c=(s*854.,q+58.,2416.)
                d=(s*2154.,q+58.,1811.)
                roof=section(side+'NorthRoof'+str(j))
                k=roof.add((a,b,c,d))
                roof.face('Shingle' if (i+j)%4 else 'Copper',(k,k+1,k+2,k+3))
                rod(a,b,8.12,CAP if i%4==1 else IRON,7)
            part=section(side+'Clerestory'+str(j))
            # A high gallery of two tall lights beneath a rose.
            for a in (-1,1):
                pointed(a*119.,-34.,2419.,199.,692.,
                        'HighGlass' if (j+a)%4 else 'Lancet',False)
                shaft(a*237.,-51.,2389.,842.,15.)
                for b in range(4):
                    box(a*119.,-47.,2543.+114.*b,177.,4.,4.,IRON,.89)
            cap(0.,-37.,2354.,669.,111.,2.13)
            cap(0.,-37.,3327.,684.,116.,2.72)
            cusp(0.,-46.,2898.,243.,371.,13.,'Lime',9)
            tracery(0.,-54.,3137.,89.,6,.13*j)
            for a in (-1,1):
                box(a*310.,-75.,2849.,66.,138.,949.,'Stone',3.)
                upright(a*277.,-136.,2410.,9.7,898.,RIB,8)
            flank(part,s,xx,y)
            lower=section(side+'Passage'+str(j))
            for a in (-1.,1.):
                pointed(a*117.,-19.,193.,181.,782.,'HighGlass' if j%4==1 else 'Belfry',False)
                pointed(a*117.,-21.,1077.,176.,572.,'Belfry' if a==s else 'HighGlass',False)
                shaft(a*243.,-32.,93.,1572.,14.)
            cap(0.,-17.,1007.,606.,84.,2.57)
            cap(0.,-17.,1739.,703.,117.,2.85)
            flank(lower,s,2150.,y)
            section(side+'Brace'+str(j))
            bx=2294.+sin(j*2.17)*8.
            end=y+335.
            height=1956.+97.*sin(.73*j)
            for base,lift,size in [(-185.,831.,256.),(646.,766.,219.),(1412.,height-1412.,166.)]:
                box(s*bx,end,base+.5*lift,size*1.32,size,lift,'Stone',8.)
                cap(s*bx,end,base+lift-28.,size*1.37,size,2.86)
                for a in (-1.,1.):
                    upright(s*(bx+size*.63),end+a*size*.447,base+12.,12.,lift-16.,RIB,8)
                if s<0 or j%3==0:
                    for i in range(1,round(lift/47.)):
                        z=base+lift*i/round(lift/47.)
                        box(s*(bx+.66*size),end,z,3.,size,3.,'Patina',.87)
            pinnacled(s*bx,end,height,68.,233.)
            vault(bx,end,height+31.,985.,2872.,173.,s)
            vault(2234.,end,height+461.,985.,3291.,102.,s)
            # Low copper gutters turned down the buttress.
            rod((s*(bx+71.),end-44.,height+39.),(s*(bx+124.),end-45.,1882.),14.1,'Copper',8)
    # The lead ridge is folded at every seam, including the small
    # turrets where the transepts cross. Snow lies on the windward lip.
    part=section('CopperSpine')
    for j in range(69):
        u=2220.+94.*j
        for s in (-1,1):
            foot=(s*844.,u,3397.)
            peak=(0.,u,4055.)
            k=part.add([foot,peak,(0.,u+95.,4055.),(s*844.,u+95.,3397.)])
            part.face('Copper' if (j+1)%4 else 'Shingle',(k,k+1,k+2,k+3))
            rod(foot,peak,7.6,'Hoarfrost' if j%3 or s<0 else IRON,7)
        if j%3==2:
            tooth(0.,u,4057.,3.83,RIB)
    # Two arms and their stair turrets. Leave space between the older
    # chapels and the crossing. The sky is visible through the bridges.
    for s,side in [(-1.,'Pine'),(1.,'East')]:
        section(side+'Transept')
        box(s*1981.,CROSSING,1572.,3234.,1466.,3488.,'Stone',7.)
        for u in (-1.,1.):
            y=CROSSING+u*672.
            for j in range(5):
                x=s*(1331.+536.*j)
                box(x,y,1568.,144.,284.,3448.,'Chisel',7.)
                cap(x,y,2991.,169.,301.,2.8)
                pinnacled(x,y,3292.,63.,179.)
        part=section(side+'EastEnd')
        for j in range(-3,4):
            x=159.*j
            pointed(x,-54.,621.,124.,1192.,'Belfry' if j%2 else 'Lancet',False)
            shaft(x-74.,-81.,512.,1383.,16.2)
        cap(0.,-54.,1904.,1205.,136.,4.5)
        cap(0.,-52.,3165.,1412.,172.,3.5)
        tracery(0.,-79.,2514.,528.,12,.243*s)
        for x in (-618.,618.):
            box(x,-44.,1591.,161.,329.,3594.,'Chisel',4.7)
            pinnacled(x,-135.,3378.,78.,360.)
        flank(part,s,3601.,CROSSING)
        part=section(side+'CrossingRoof')
        for a in (-1,1):
            x=s*3642.
            y=CROSSING+a*761.
            k=part.add(((x,y,3320.),(x,CROSSING,4032.),(0.,CROSSING,4032.),
                        (0.,y,3320.),(x,CROSSING,3320.)))
            part.face('Copper',(k,k+1,k+2,k+3))
            part.face('Stone',(k,k+4,k+1))
            for j in range(35):
                q=s*(98.+103.7*j)
                rod((q,y,3321.),(q,CROSSING,4033.),11.,CAP,8)
            rod((x,y,3320.),(x,CROSSING,4032.),27.,RIB,8)
    section('Chevet')
    roundel(0.,8445.,-199.,[(0.,2172.),(1831.,2172.),(1902.,2194.),
            (1978.,2173.),(2666.,1012.),(3463.,857.),(3614.,871.)],'Stone',14,pi/14)
    roundel(0.,8445.,3342.,[(0.,881.),(726.,7.)],'Shingle',14,pi/14)
