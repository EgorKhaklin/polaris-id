# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Vigil. The original score for Polaris ID, in seconds and MIDI pitches."""

import soundfile as sf

from acoustics import RATE
from seating import Orchestra, note

SILVER=628800
ASH=628798
COLD=555984
HONEY=628799


def choir(o,start,score,volume,pan=.047,send=.614,soft=False):
    at=start
    for line in score:
        if isinstance(line,float):
            at+=line
            continue
        o.solo(at,line,volume,pan,send)
        # A single breath in the rafters, meeting the ground voice on
        # its third and sixth harmonics. Offset the onset of the balcony.
        seconds=sum(v[0] for v in line)
        notes=[(d,p,v,.113 if d<.51 else .169) for d,p,v,*_ in line]
        o.phrase(at+.062,notes,volume-(2.36 if soft else 5.63),pan-.181,send+.19,opening=.36,air=.151)
        at+=seconds


def fall(o,start,root,top,pan,vol,wet):
    for i,(key,delay) in enumerate(zip((root,top,note(root)+12),(0.,.019,.044))):
        o.key(start+delay,key,3.62-i*.24,vol-i*2.7,pan+.139*i,wet,'piano')


def motif(o,start,sound,vol,kind='course',pan=-.22,speed=1.,wet=.524):
    # A weighted downbeat, two tied pairs and a displaced answer in the
    # last half of the bar. Leave the low open string vibrating underneath.
    accents=[.0,-3.89,-1.18,-4.29,-1.97,-4.13,-3.3]
    steps=[0.,.604,1.019,1.586,2.009,2.576,2.807]
    lengths=[2.19,1.368,1.407,1.606,1.036,.703,.74]
    for i,pitch in enumerate(sound):
        if pitch is None:continue
        t=start+steps[i]*speed+o.rng.uniform(-.012,.012)
        d=lengths[i]*speed
        gain=vol+accents[i]+o.rng.uniform(-.39,.39)
        if kind=='course':
            o.course(t,pitch,d,gain,pan,wet,.069 if i in (1,4) else 0.)
        else:
            o.key(t,pitch,d*1.19,gain,pan,wet,kind)


def strings(o,at,length,chord,volume,attack=.73):
    # Sextet with independent bows and breathing room in the inner voices.
    for k,(n,part,gain,pan,lead) in enumerate(zip(chord,
            ['cello','violas','violins','bow','horn','flute'],
            [0.,-4.31,-6.56,-7.31,-8.45,-10.4],
            [.29,-.166,-.429,.192,.43,-.31],
            [-.32,-.169,-.086,-.214,.118,.076])):
        if n is None:continue
        offset=lead*attack+o.rng.uniform(-.033,.033)
        o.desk(at+offset,n,length+.461*attack-offset,volume+gain,pan,part,attack,.417+.039*k)


def timpani(o,at,vol,key='D2',roll=False):
    o.drum(at,'stone',vol-.3,.03,-1.69,.364)
    o.drum(at-.007,'frame',vol-3.84,-.236,-4.72,.396)
    o.pulse(at+.023,key,1.53,vol-3.72,.10)
    if roll:
        for i,(d,k) in enumerate([(-.429,-9.7),(-.264,-7.6),(-.107,-8.81)]):
            o.drum(at+d,'dark',vol+k,.24,-3.+i,.52)


def prelude(o):
    # Smoke and the moon. A bare fifth. The piano is felt before the pick.
    o.desk(.892,'D2',6.08,-33.24,.227,'cello',1.34,.419)
    o.key(1.045,'A3',3.1,-31.4,.05,.693)
    o.key(1.059,'E4',3.5,-34.3,.21,.717,'harp')
    o.course(1.812,'D3',3.14,-28.3,-.281,.681)
    o.desk(2.194,'A3',3.921,-38.75,-.382,'violas',1.445,.58)
    o.desk(2.534,'F4',4.623,-40.3,.383,'violas',1.326,.694)
    for t,n,v,d in [(2.416,'A3',-31.,2.48),(2.817,'F4',-26.8,1.79),
                    (3.372,'E4',-29.2,1.396),(3.835,'A4',-25.7,2.2),
                    (4.619,'G4',-32.3,1.302)]:
        o.course(t,n,d,v,-.284,.558)
    fall(o,5.003,'Bb2','F3',-.015,-28.61,.521)
    o.key(5.618,'D5',3.118,-32.3,.347,.793,'harp')
    o.desk(4.686,'Bb2',3.91,-32.93,.296,'cello',.848)
    o.desk(5.007,'F4',4.12,-34.69,-.342,'violins',.972)
    o.desk(5.69,'D4',2.54,-33.81,.23,'bow',.723,.542)
    o.desk(6.13,'A4',2.096,-39.21,-.169,'flute',.732,.678)
    o.course(6.419,'A3',1.576,-31.41,-.32,.613)
    o.course(6.997,'C4',1.263,-29.3,-.28,.597)
    # The steps, the carved screen, the spire and a held breath.
    timpani(o,8.191,-27.6,'G1')
    o.drum(9.786,'dark',-33.9,.29,-1.56)
    o.toll(8.189,'D4',-36.6,.58)
    strings(o,8.2,3.38,['G2','D3','G4','A4','D3'],-28.68,.884)
    motif(o,8.2,['G3','D4','Bb4','A4','G4',None,'D4'],-28.17,pan=-.28)
    choir(o,7.616,[[(.971,'D4',.62,ASH),(1.196,'G4',.823,HONEY),(.516,'A4',.866,COLD),
                    (.471,'Bb4',.88,COLD),(.333,'A4',.741,COLD),(.316,'G4',.751,HONEY),
                    (1.723,'D5',.974,COLD),(.41,'C5',.768,COLD),(.956,'A4',.82,SILVER)]],
          -23.6,.083,.548)
    timpani(o,11.393,-24.42,'D2',True)
    strings(o,11.396,3.437,['D2','A3','F4','E5','D3','A4'],-26.94,.547)
    fall(o,11.393,'D2','D3',.127,-25.34,.428)
    motif(o,11.407,['D3','A3','F4','E4','A4','G4','E4'],-24.95,pan=-.261)
    o.key(12.406,'F5',2.64,-30.74,.41,.647,'harp')
    o.key(13.39,'A5',2.441,-31.39,.392,.653,'harp')
    o.drum(12.593,'bass',-32.31,-.128,-1.62)
    o.drum(13.008,'frame',-31.64,.26,-2.61)
    o.drum(13.995,'brush',-35.98,.17,1.11)
    # Tenors return the call as the clerestory clears the trees.
    # The two additional measures carry the long arc into the courtyard.
    strings(o,14.571,3.53,['F2','C4','A4','G4','C3','C5'],-27.24,.847)
    o.toll(14.614,'C4',-38.2,.292)
    o.drum(14.583,'stone',-27.13,-.126,-1.961,.443)
    motif(o,14.592,['F3','C4','A4','G4','C5',None,'A4'],-26.7,pan=-.281)
    choir(o,14.276,[[(1.011,'A4',.7,SILVER),(.551,'G4',.76,HONEY),
                (.432,'A4',.813,COLD),(1.464,'C5',.907,COLD),
                (.921,'Bb4',.81,SILVER),(.713,'G4',.838,HONEY),
                (.411,'A4',.826,HONEY),(1.067,'F4',.707,ASH)]],-25.54,-.081,.64)
    o.drum(16.171,'brush',-34.33,.277,.674)
    o.drum(16.964,'frame',-32.17,-.181,-3.1)
    strings(o,17.827,3.52,['C3','G3','E4','D5','G3'],-28.34,1.07)
    o.desk(17.441,'D3',2.324,-34.4,.41,'cello',.792,.47)
    o.key(17.791,'C2',3.21,-32.7,-.151,.546)
    o.pulse(17.815,'C2',2.1,-29.21,-.23)
    motif(o,17.807,['C3','G3','E4',None,'G4','E4',None],-27.58,'piano',-.243)
    o.key(18.826,'E5',2.27,-31.976,.364,.597,'harp')
    o.course(19.391,'E4',1.41,-30.21,-.31,.644)
    o.drum(19.815,'rim',-34.2,.144,-2.93)
    o.desk(19.758,'C4',3.08,-37.4,.37,'horn',.923,.692)
    # A suspended ninth over the descent. The section pulls back as
    # the two soles first meet the snow. Keep the arrival almost alone.
    strings(o,21.013,2.94,['Bb2','F3','A4',None,'D3'],-31.7,1.061)
    o.desk(20.67,'D5',1.841,-32.68,.26,'bow',.414,.589)
    o.desk(22.201,'C5',1.166,-33.63,.241,'bow',.34,.585)
    o.desk(23.073,'A4',1.54,-34.4,.244,'bow',.647,.633)
    o.key(21.032,'F4',2.27,-27.12,-.104,.591)
    o.course(22.039,'D4',1.87,-29.87,-.298,.63)
    o.key(22.652,'A4',2.31,-31.6,.198,.638)
    o.key(23.05,'C5',1.994,-33.73,.281,.61)
    o.key(23.793,'E4',1.87,-36.4,-.107,.478,'harp')
    procession(o)


def procession(o):
    # The traveller. Low wood, paired strings and a reply from the choir.
    o.key(24.215,'D3',3.76,-28.7,-.061,.438)
    o.desk(23.866,'D2',4.34,-30.13,.228,'cello',1.14,.364)
    o.desk(24.479,'F3',3.079,-35.03,-.21,'violas',.91,.407)
    o.desk(24.682,'A4',3.319,-37.93,-.381,'violins',.839,.421)
    o.phrase(24.882,[(1.884,'D3',.96),(.75,'F3',.772),(1.903,'E3',.81)],-35.07,.18,.716,low=True)
    for t,n,v in [(25.216,'F4',-27.69),(25.81,'E4',-30.4),(26.217,'A4',-26.3),(26.766,'G4',-32.5)]:
        o.course(t,n,1.92,v,-.265,.53)
    o.drum(25.812,'dark',-34.58,.16,-1.327)
    o.drum(27.012,'brush',-36.12,-.25,.849)
    # Golden seam in the oak. Raise the leading tone under the palms.
    strings(o,27.352,3.48,['A2','E3','A4','C#5','A2'],-28.86,.929)
    o.course(27.403,'A3',2.142,-29.271,-.248,.586)
    o.course(28.012,'E4',1.87,-31.163,-.218,.587)
    o.key(28.409,'C#5',2.149,-29.194,.21,.602)
    o.drum(28.998,'low',-30.91,-.073,-1.45)
    o.drum(29.804,'frame',-31.287,.298,-5.166)
    choir(o,26.513,[[(.807,'F4',.683,ASH),(1.245,'E4',.793,ASH),(.429,'G4',.74,HONEY),
                  (1.297,'A4',1.,SILVER),(.32,'C#5',.93,COLD),(1.657,'D5',.986,COLD),
                  (.407,'C5',.871,COLD),(.77,'A4',.781,SILVER)]],-23.16,.032,.57)
    # Step into the nave. The bass arrives after both hinges have lifted.
    timpani(o,30.6,-23.64,'D2',True)
    o.toll(30.611,'D4',-34.6,-.317)
    strings(o,30.58,3.389,['D2','D3','F4','A4','A2','F5'],-26.94,.721)
    fall(o,30.613,'D2','A2',-.137,-25.27,.452)
    motif(o,30.632,['D3','A3','F4','E4','A4','F4','D4'],-24.6,pan=-.331)
    o.drum(32.182,'bass',-32.28,.124,-2.91)
    o.key(31.605,'F5',2.61,-30.697,.361,.669,'harp')
    o.key(32.619,'E5',2.26,-32.75,.339,.71,'harp')
    # The last chord comes to rest on the card. Keep the last harp
    # resonance under the dissolve and let the stone returns decay.
    strings(o,33.816,2.697,['D2','A3','D4','F4','A2'],-31.16,.826)
    o.course(33.812,'D3',2.36,-27.33,-.312,.484)
    o.key(34.41,'A3',2.89,-29.591,.152,.419)
    o.key(34.817,'F4',2.749,-26.462,.246,.564)
    o.key(35.393,'D4',2.895,-28.21,.074,.557)
    o.key(35.408,'A5',2.324,-37.351,.31,.787,'harp')


if __name__ == '__main__':
    ensemble = Orchestra(39.5)
    prelude(ensemble)
    performance = ensemble.mix()
    master = performance * .872 / abs(performance).max()
    sf.write('Vigil.flac', master, RATE, subtype='PCM_24')
