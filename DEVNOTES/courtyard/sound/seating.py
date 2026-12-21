# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Instrument desks and phrasing for the Polaris premiere."""
from functools import lru_cache
from pathlib import Path

import numpy as np
import soundfile as sf
from scipy.ndimage import gaussian_filter1d

from acoustics import (
    RATE, TAU, band, clock, drift, ease, fade, hz, level, samples, unit,
)
from players import Ensemble, note, resample


@lru_cache(maxsize=28)
def percussion(path):
    y,sr=sf.read(path,dtype='float32',always_2d=True)
    energy=np.square(y).mean(axis=1)
    start=max(0,np.argmax(energy>energy.max()*.004)-int(sr*.015))
    y=y[start:]
    return y/level(y[:round(.164*sr)]),sr


@lru_cache(maxsize=5)
def vowel(ident):
    # Fit a smoothly moving centre to the first four harmonics of a held
    # vowel. Keep the overtones, formant changes and non-periodic breath.
    low,high,tonic={
        555984:(.629,8.84,73.),
        628800:(.506,2.782,67.),
        628798:(.144,1.471,62.54),
        628799:(1.19,2.06,65.59),
    }[ident]
    audio,sr=sf.read('Cantus/'+str(ident)+'.mp3',always_2d=True,dtype='float32')
    mono=audio.mean(axis=1)
    starts=np.arange(low,high,.012)
    a=round(.041*sr)
    indices=np.rint(starts*sr).astype(int)[:,None]+np.arange(-a,a)[None,:]
    frames=mono[indices]
    weight=np.hanning(2*a)
    grid=np.arange(-1.4,1.4,.009)+tonic
    angles=hz(grid)*8192/sr
    peaks=[]
    energy=[]
    for frame in frames:
        spectrum=abs(np.fft.rfft(frame*weight,n=8192))
        power=np.zeros_like(grid)
        for h in (1,2,3,4):
            power+=np.interp(angles*h,np.arange(len(spectrum)),spectrum)**.71
        peaks.append(grid[np.argmax(power)])
        energy.append(level(frame))
    pitch=gaussian_filter1d(peaks,1.6)
    envelope=gaussian_filter1d(energy,8.)
    envelope/=np.median(envelope)
    return audio,sr,starts,pitch,envelope


class Orchestra(Ensemble):
    def desk(self,at,n,length,vol,pan=0,kind='cello',soft=.547,send=.362,bend=0.,lift=.107):
        n=note(n)
        t=clock(length)
        rng=self.rng
        wind=kind in ('flute','horn')
        tuning=rng.uniform(-.053,.052)*np.exp(-3.7*t)+.017*drift(t,rng,2.07)
        tuning+=.011*np.sin(TAU*t*4.61)
        tuning+=bend*ease((.168-t)/.157)
        tuning-=lift*ease((t+.21-length)/.22)
        position=rng.uniform(.305,1.36) if soft>.148 else rng.uniform(.017,.064)
        y=self.sample(kind,n,t,curve=tuning,offset=position)
        top={'horn':2308,'flute':7182,'cello':3611,'violins':5271,'violas':4832,'bow':6378}
        y=band(y,max(38,hz(n)*.5),top[kind],2)
        a=min(length*.43,.032+soft*.681)
        d=min(length*.37,.087+soft*.503)
        timing=fade(t,a,d)
        bow=.812+.137*np.sin(np.pi*t/length)+.077*np.sin(5.61*t/length-.62)
        pressure=1.+.023*drift(t,rng,2.93 if wind else 4.03)
        if kind=='bow':
            pressure+=.05*ease(t/.32)*np.sin(t*TAU*5.2)
        self.place(unit(y)*(pressure*timing*bow)[:,None],at,vol,pan,send)

    def course(self,at,n,length,vol,pan=-.22,send=.415,glide=0.):
        # One picked wooden body and two differently tensioned strings.
        # The second contact is a few milliseconds later on a down stroke.
        rng=self.rng
        n=note(n)
        t=clock(length)
        curve=glide*ease(1.-t/.088)+.054*np.exp(-t*29.1)+.012*drift(t,rng,5.7)
        y=self.sample('psaltery',n,t,curve=curve)
        top=np.clip(3711.+(vol+28)*178.,2470.,6730.)
        y=band(y,hz(n)*.65,top,2)
        y/=level(y[:samples(.174)])
        env=fade(t,.009,min(length*.36,.46))*np.exp(-t*.52)
        self.place(y*env[:,None],at,vol-1.36,pan,send)
        self.string_course(at+rng.uniform(.007,.018),n+.052,length*.86,vol-7.63,pan+.169,send+.041,glide)
        if length>1.54:
            self.key(at+.011,n-12.,min(2.75,length),vol-9.66,pan-.168,send*.76,'harp')

    def drum(self,at,kind,vol,pan=0.,tune=0,send=.391):
        names={'frame':'VCSL/HDrumL_Hit_v2_rr*_Sum','rim':'VCSL/HDrumS_HitMuted_v2_rr*_Sum',
               'dark':'VCSL/HDrumL_HitMuted_v2_rr*_Sum','stone':'VSCO/BDrumNewhit_v4*',
               'brush':'VCSL/HDrumL_Hand_*','grain':'VCSL/Darbuka_2_hit_vl1_rr*',
               'bass':'VCSL/Darbuka_1_hit_vl1_rr*','low':'VSCO/BDrumNewhit_v2*'}
        names=sorted(Path('.').glob(names[kind]+'.wav'))
        rng=self.rng
        source,sr=percussion(names[rng.integers(len(names))])
        ratio=2**((tune+rng.uniform(-.186,.186))/12.)
        t=clock(min(3.,len(source)/sr/ratio))
        data=resample(source,t*sr*ratio)
        bottom,top=(33,1451) if kind in ('stone','low') else (53,4148)
        data=band(data,bottom,top,2)
        self.place(data*fade(t,.006,.19)[:,None],at-.011,vol,pan,send)

    def toll(self,at,n,vol,pan=.41):
        # The bell's upper partials carry over a long interval. Keep the
        # hammer and the resonant cavity on separate sides of the room.
        t=clock(4.61)
        y=self.sample('bells',note(n)+12,t*.5)
        y=band(y,158,3308)
        self.place(y*fade(t,.014,1.24)[:,None],at,vol,pan,.91)

    def solo(self,at,phrase,vol=-22,pan=0.,send=.47):
        # Each tuple is duration, pitch, dynamic and optionally vowel ID.
        # Use short overlapping breaths to reopen the mouth on emphasis.
        rng=self.rng
        length=sum(ev[0] for ev in phrase)
        t=clock(length)
        offset=0.
        midi=note(phrase[0][1])
        prev=phrase[0][2]
        curve=np.full_like(t,midi,dtype=float)
        dynamic=np.full_like(t,prev,dtype=float)
        vibrato=np.zeros_like(t)
        entries=[]
        for i,(d,key,v,*which) in enumerate(phrase):
            entries.append((offset,d,which[0] if which else (628800 if note(key)>66. else 628798)))
            pitch=note(key)
            span=min(.273,.411*d,.118+abs(pitch-midi)*.0137)
            q=(t-offset)/span
            if i:
                curve+=(pitch-midi)*ease(q+.42)
                curve+=np.sign(pitch-midi)*.098*np.exp(-((q-.63)/.276)**2)
                dynamic+=(v-prev)*ease(q+.58)
                dynamic-=min(.19,.058*abs(pitch-midi))*np.exp(-(q*1.77)**2)
            vibrato+=ease((t-offset)/.539)*ease((offset+d+.072-t)/.182)
            prev=v
            midi=pitch
            offset+=d
        curve-=.303*np.exp(-t*9.)+.128*np.exp(-(length-t)*7.1)
        phase=TAU*np.cumsum(5.16+.25*drift(t,rng,2.68))/RATE
        curve+=.025*drift(t,rng,2.62)+.011*drift(t,rng,11.2)
        curve+=(.027+.136*vibrato)*np.sin(phase)
        body=np.zeros_like(t)
        for i,(start,d,ident) in enumerate(entries):
            src,sr,stamps,fund,env=vowel(ident)
            attack=min(.229,.414*d,.42*entries[i-1][1]) if i else .039
            nextd=entries[min(i+1,len(entries)-1)][1]
            release=min(.229,.414*nextd,.42*d) if i<len(entries)-1 else .062
            a=samples(max(0.,start-attack))
            b=min(len(t),samples(start+d+release))
            local=t[a:b]
            if len(local)<8:continue
            key=curve[a:b]
            # Split a sustain into natural lengths of source, independent
            # of the pitch controller. Adjacent breaths overlap in power.
            relative=np.cumsum(2**((key-np.median(fund))/12))/RATE
            duration=relative[-1]
            lo,hi=stamps[0],stamps[-1]
            overlap=min(.239,(hi-lo)*.211)
            available=hi-lo
            repeats=max(1,int(np.ceil((duration-overlap)/(available-overlap))))
            step=duration/repeats
            line=np.zeros_like(relative)
            for k in range(repeats):
                join=min(overlap,step*.47)
                ta=max(0.,k*step-join*.5)
                tb=min(duration,(k+1)*step+join*.5)
                pos=rng.uniform(lo,max(lo,hi-(tb-ta)))
                sel=np.flatnonzero((relative>=ta)&(relative<=tb))
                read=pos+relative[sel]-ta
                traced=np.interp(read,stamps,fund)
                velocity=2**((key[sel]-traced)/12)
                indices=pos*sr+np.cumsum(velocity)*sr/RATE
                volume=np.clip(np.interp(indices/sr,stamps,env),.42,1.95)**.77
                y=resample(src,indices).mean(axis=1)/volume
                w=np.ones_like(sel,dtype=float)
                if k:w*=np.sin(ease((relative[sel]-ta)/join)*np.pi*.5)
                if k+1<repeats:w*=np.sin(ease((tb-relative[sel])/join)*np.pi*.5)
                line[sel]+=y*w
            y=unit(band(line,134,6740,2))
            q=np.sin(ease(.5+(local-start)/(2.*attack))*np.pi*.5)
            q*=np.sin(ease(.5+(start+d-local)/(2.*release))*np.pi*.5)
            # Soften the bright vowel without narrowing the whole ensemble.
            if ident==628800:
                y=band(y,None,3843.,2)*.731
            elif ident==628799:
                y*=.918
            body[a:b]+=y*q
        shape=fade(t,min(.291,.3*length),min(.452,.29*length))
        sound=body*dynamic*shape*(.931+.039*drift(t,rng,4.8)+.062*np.sin(phase)*vibrato)
        self.place(sound,at,vol-.71,pan,send+.037)
        # A narrow upper octave of air lets the near microphone breathe.
        air=unit(band(rng.standard_normal(len(t)),2291,6854))
        self.place(air*shape*dynamic,at,vol-34.,pan-.067,send)
