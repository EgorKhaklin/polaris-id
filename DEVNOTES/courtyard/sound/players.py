# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Voicing, bowing, singing and plucking for the Polaris chamber ensemble."""
from functools import lru_cache
from pathlib import Path

import numpy as np
import soundfile as sf
from scipy.ndimage import gaussian_filter1d

from acoustics import RATE, TAU, band, clock, db, drift, ease, fade, hz, level, resonance, samples, seat, space, stone, unit


def note(name):
    if isinstance(name,(float,int,np.number)):
        return name
    step = {'C':0,'D':2,'E':4,'F':5,'G':7,'A':9,'B':11}
    return 12*(1+int(name[-1]))+step[name[0].upper()]+name.count('#')-name[1:].count('b')


def library():
    index={}
    for name,prefix,octaves in [
        ('cello','VSCO/susvib_',1),('bow','VSCO/LLVln_ArcoVib_',0),
        ('harp','VSCO/KSHarp_',0),('piano','VCSL/JHPiano_NoSus_Close_',0),
        ('voice','Legato/vowel_a_',-1),
        ('violins','VSCO/VlnEns_susVib_',1),('violas','VSCO/ViolaEns_susvib_',1),
        ('flute','VSCO/LDFlute_susvib_',1),('horn','VSCO/MOHorn_sus_',1),
        ('psaltery','VCSL/Strumstick_Finger_',1),('bells','VCSL/TB_hit_',1)
    ]:
        items=[]
        for f in sorted(Path('.').glob(prefix+'*.wav')):
            namepart=str(f)[len(prefix):]
            stem=namepart.split('_Main_')[-1] if name=='psaltery' else namepart
            key=note(stem.split('_')[0].split('.')[0])+12*octaves
            if name=='harp' and f.name.startswith('KSHarp_D2_'):
                key=38
            if name=='bow' and key>=90:
                continue
            items.append((key,f))
        assert items, 'Missing instrument '+name
        index[name]=items
    return index


def centre(y,rate,key,extent):
    """Resolve gentle tuning differences, including instruments with a weak fundamental."""
    n = min(len(y),int(extent*rate))
    block = y[:n]
    size = 2**(n*4-1).bit_length()
    spectrum=np.abs(np.fft.rfft(block*np.hanning(n),n=size))
    candidates=hz(key+np.linspace(-.9,.9,361))*size/rate
    partial=np.arange(1,10)
    frequency=np.outer(candidates,partial)
    amp=np.interp(frequency.ravel(),np.arange(len(spectrum)),spectrum).reshape(frequency.shape)
    best=gaussian_filter1d((amp/partial**.4).sum(axis=1),5)
    return key+(np.argmax(best)-180)*.005


@lru_cache(maxsize=46)
def source(name,key,path):
    data,rate=sf.read(path,always_2d=True,dtype='float32')
    sustained=name in ('voice','cello','bow','violins','violas','flute','horn')
    data=data[:rate*(10 if sustained else 6)]
    sound=data.mean(axis=1)
    step=round(rate*.010)
    energy=((sound[:len(sound)//step*step].reshape(-1,step)**2).mean(axis=1)+1e-16)**.5
    start=max(0,int(np.argmax(energy>energy.max()*.068))-1)*step
    if name=='piano':
        start=0
    data=data[start:]
    sound=sound[start:]
    skip=int(.315*rate) if sustained else 0
    key=centre(sound[skip:],rate,key,1.64 if sustained else .926)
    if name in ('piano','bells','psaltery'):
        key=np.rint(key)+.11*(key-np.rint(key))
    if sustained:
        # Compensate for bow-pressure changes over the long samples without
        # removing bow attacks, vibrato or the accelerando into each bow.
        env=gaussian_filter1d(energy,20)
        scale=np.quantile(env,.70)
        balance=1/np.maximum(env,.31*scale)**.74
        corr=np.interp(np.arange(len(data))+start,np.arange(len(balance))*step,balance)
        data*=corr[:,None]
        loud=level(data[skip:int(rate*3.2)])
    else:
        loud=level(data[:int(rate*.186)])
    return data/max(.0001,loud),rate,key


def resample(data,at):
    # Catmull–Rom fractional sampling around the evolving pitch trajectory.
    i=np.floor(at).astype(np.int32)
    v=(at-i).astype(np.float32)[:,None]
    k=np.clip(i,1,len(data)-3)
    y0,y1,y2,y3=data[k-1],data[k],data[k+1],data[k+2]
    left=2*y0-5*y1+4*y2-y3
    right=3*(y1-y2)+y3-y0
    out=y1+.5*v*((y2-y0)+v*(left+v*right))
    out[i>=len(data)-3]=0.
    return out


class Ensemble:
    def __init__(self,length,seed=5249):
        self.rng=np.random.default_rng(seed)
        self.instruments=library()
        self.length=length
        self.direct=space(length)
        self.rear=space(length)
        self.room=space(length)

    def place(self,x,start,vol,pan,send):
        seat(self.direct,x,start,db(vol),pan)
        # A shorter timber room for hammers, a long stone return for air.
        seat(self.room,x,start,db(vol)*.227*min(1.,send*2.8),pan)
        seat(self.rear,x,start,db(vol)*send,pan*.66)

    def sample(self,inst,n,t,transpose=0,curve=None,offset=0):
        key,path=min(self.instruments[inst],key=lambda item:abs(item[0]-n+transpose))
        data,rate,centre_note=source(inst,key,path)
        rate_ratio=2**((n-centre_note)/12)
        if curve is None:
            at=(offset+rate_ratio*t)*rate
        else:
            at=offset*rate+np.cumsum((rate_ratio*rate/RATE)*2**(curve/12))
        limit=len(data)/rate-(.36 if inst in ('voice','cello','bow','violins','violas','flute','horn') else .07)
        if at[-1]>limit*rate and inst in ('voice','cello','bow','violins','violas','flute','horn'):
            # Exchange bows across a long held note.
            frame=at/rate
            begin=limit-.48
            mix=ease((frame-begin)/.414)[:,None]*np.pi/2
            result=resample(data,at)*np.cos(mix)
            second=np.maximum(frame-begin+.466,.015)*rate
            result+=resample(data,second)*np.sin(mix)
            return result
        return resample(data,at)

    def key(self,at,n,length=1.64,vol=-28,pan=0,send=.35,kind='piano'):
        n=note(n)
        t=clock(length)
        sound=self.sample(kind,n,t)
        hammered=kind=='piano'
        cutoff=np.clip(3170+(vol+31)*207+19*(n-57),1347,6410) if hammered else 5741
        y=band(sound,max(26,hz(n)*.37),cutoff)
        f=fade(t,.003 if hammered else .013,min(.54,length*.41))
        f*=np.exp(-t*(.29 if hammered else .56))
        self.place(y*f[:,None],at,vol,pan,send)

    def pulse(self,at,n,length=1.3,vol=-30,pan=0):
        n=note(n)
        t=clock(length)
        base=hz(n)
        drum=self.rng.normal(size=len(t))
        body=unit(band(drum,base*.77,base*1.16))
        phase=TAU*base*(t+.0043*(1-np.exp(-59*t)))
        modal=np.cos(phase)+.432*np.cos(phase*1.529+.32)+.31*np.cos(phase*2.238)
        hit=band(unit(band(drum,271,558)),164,710)
        wave=(body*.46+modal)*np.exp(-t*5.92)+.71*hit*np.exp(-t*35)
        self.place(wave*fade(t,.014,.3),at,vol,pan,.26)

    def string_course(self,at,n,length=1.45,vol=-30,pan=-.145,send=.39,glide=0):
        """Pluck paired courses at different positions and pressures.
        Integrate the modes of a stiff string, a wooden box and a plectrum.
        """
        n=note(n)
        rng=self.rng
        t=clock(length)
        fundamental=hz(n)
        pick=rng.uniform(.139,.247)
        sound=np.zeros_like(t)
        rise=.079*np.exp(-t*22)
        if glide!=0:
            rise+=glide*(1-ease(t/.091))
        phase=TAU*fundamental*np.cumsum(2**(rise/12))/RATE
        for i in range(1,min(24,int(7500./fundamental))):
            mode=i*(1+1.51e-5*i*i)
            release=1.29+.141*i+.0373*i*i
            weight=(np.sin(i*np.pi*pick)*np.cos(i*.237))/i**1.15
            sphere=.49+.97*np.exp(-((i*fundamental-402)/153)**2)
            phi=phase*mode
            sound+=weight*sphere*(np.sin(phi)+.633*np.sin(phi*1.00258+.13*i))*np.exp(-t*release)
        grain=unit(band(rng.standard_normal(len(t)),693,5120))
        picknoise=grain*np.exp(-45*t)*.062
        wood=unit(band(sound,202,518))*.104*np.exp(-t*8.4)
        y=band(sound+picknoise+wood,73,4330)
        y/=level(y[:samples(.24)])
        self.place(y*fade(t,rng.uniform(.003,.009),min(.25,length*.31)),at,vol,pan,send)
        self.key(at+.014,n+.018,min(2.95,length*1.54),vol-6.4,pan-.115,send+.096,'harp')

    def phrase(self,at,syllables,vol=-25,pan=.02,send=.724,low=False,opening=1.,air=.23):
        """Perform connected notes in one breath. Every note gives duration,
        pitch, dynamic, and optionally the duration of the preceding glide.
        """
        rng=self.rng
        length=sum(n[0] for n in syllables)
        t=clock(length)
        midi=note(syllables[0][1])
        pitch=np.full_like(t,float(midi))
        dynamics=np.full_like(t,syllables[0][2],dtype=float)
        buzz=np.full_like(t,t[0])
        offset=0.
        dyn=syllables[0][2]
        for i,event in enumerate(syllables):
            seconds,n,level0,*rest=event
            next_key=note(n)
            lead=rest[0] if rest else np.clip(.075+.019*abs(next_key-midi),.106,.246)
            if i:
                width=min(seconds*1.18,lead)
                q=(t-offset)/width
                port=ease(q+.51)
                pitch+=(next_key-midi)*port
                pitch+=np.sign(next_key-midi)*.042*np.exp(-((q-.43)/.252)**2)
                dynamics+=(level0-dyn)*ease(.43+(t-offset)/(.078+width*1.15))
                dynamics-=.145*np.exp(-((t-offset)/(.048+.146*width))**2)
            buzz+=ease((t-offset)/.422)*ease((offset+seconds+.064-t)/.207)
            dyn=level0
            midi=next_key
            offset+=seconds
        # The singer arrives slightly under the first vowel, moving
        # between pitches ahead of each bar. Preserve the actual breath.
        pitch-=.261*np.exp(-t*11.)+.117*np.exp(-(t[-1]-t)*6.7)
        pitch+=.019*drift(t,rng,2.65)+.007*drift(t,rng,18)
        cycles=np.cumsum(5.02+.18*drift(t,rng,1.85))/RATE
        tremolo=np.sin(TAU*cycles+rng.uniform(0,TAU))
        pitch+=(.029+.081*buzz)*tremolo
        timing=fade(t,min(.28,length*.27),min(.48,length*.27))
        expression=timing*dynamics*(.96+.032*drift(t,rng,4.)+.047*tremolo*buzz)
        if low:
            centre=note(syllables[0][1])
            sampled=self.sample('voice',centre,t,0,pitch-centre,.38).mean(axis=1)
            voice=unit(band(sampled,101,2730,2))
            self.place(voice*expression,at,vol,pan,send)
            return
        # A real held vowel (owstu, CC0), retuned as one connected air
        # column. Do not reset the phase on a change of pitch or dynamic.
        y,sr=sf.read('Cantus/555984.mp3',dtype='float32',always_2d=True)
        ratio=2**((pitch-73.)/12)
        pos=np.cumsum(ratio)/RATE
        start=rng.uniform(.791,max(.81,min(3.52,9.08-pos[-1])))
        assert pos[-1]+start<9.97, 'Vocal breath too long'
        sung=resample(y,(pos+start)*sr).mean(axis=1)
        voice=unit(band(sung,161,6432))
        # The vowel opens into the peak of the phrase. A second, wide,
        # quieter harmonic layer follows the formants independently.
        phase=TAU*np.cumsum(hz(pitch+.053+.03*drift(t,rng,3.4)))/RATE
        f0=hz(pitch)
        op=ease((dynamics-.48)/.73)*opening
        form=np.zeros_like(t)
        for j in range(1,13):
            f=f0*j
            modal=.16+.91*np.exp(-((f-(481.+412*op))/229)**2)
            modal+=.418*np.exp(-((f-(994.+325*op))/260)**2)
            modal+=.114*np.exp(-((f-2751)/372)**2)
            form+=modal*np.cos(j*phase+.075*j)/(j**1.27)
        airbed=unit(band(rng.standard_normal(len(t)),1571,6731))
        silk=.27*resonance(airbed,2742,2.4)+.38*airbed
        soprano=voice+.155*unit(form)+air*.376*silk
        self.place(soprano*expression,at,vol,pan,send)
        # Short intake of breath before each phrase.
        t=clock(.48)
        inhale=unit(band(rng.standard_normal(len(t)),1113,4351))
        self.place(inhale*fade(t,.212,.233)*air,at-.397,vol-17,pan,.57)

    def mix(self):
        rng=self.rng
        x=self.direct.copy()
        x+=.724*stone(self.room,1.46,rng,.012,.71)
        x+=.831*stone(self.rear,4.16,rng,.039,1.27)
        return band(x,31,17250,2).astype(np.float32)
