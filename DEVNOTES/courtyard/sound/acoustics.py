# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Offline rendering utilities, in seconds, Hz and dB relative to full scale."""

import numpy as np
from scipy import signal

RATE = 48_000
TAU = np.pi * 2
LEAD = 24.2


def samples(seconds):
    return round(seconds * RATE)


def clock(seconds):
    return np.arange(samples(seconds), dtype=np.float64) / RATE


def db(value):
    return 10 ** (value / 20)


def level(sound):
    return np.sqrt(np.mean(sound**2) + 1e-20)


def unit(sound):
    return sound / level(sound)


def hz(n):
    return 440 * 2 ** ((n - 69) / 12)


def clip(x):
    return np.clip(x, 0, 1)


def ease(x):
    u = clip(x)
    return u * u * (3 - 2 * u)


def fade(t, attack=0.003, release=0.03):
    return ease(t / attack) * ease((t[-1] - t) / release)


def band(sound, low=None, high=None, order=2):
    if low and high:
        freq, kind = (low, high), 'bandpass'
    elif low:
        freq, kind = low, 'highpass'
    elif high:
        freq, kind = high, 'lowpass'
    else:
        return sound
    coeff = signal.butter(order, freq, kind, output='sos', fs=RATE)
    return signal.sosfilt(coeff.astype(np.float32), sound.astype(np.float32), axis=0)


def drift(t, rng, rate):
    return np.interp(t * rate, np.arange(int(t[-1]*rate)+2), rng.standard_normal(int(t[-1]*rate)+2))


def space(seconds):
    return np.zeros((samples(seconds), 2), np.float32)


def seat(bus, sound, start, gain, pan=0):
    i=samples(start)
    stop=min(len(bus),i+len(sound))
    pos=max(0,i)
    if stop<=pos:
        return
    data=sound[pos-i:stop-i]
    phi=TAU*(np.clip(pan,-1,1)+1)/8
    balance=gain*np.array((np.cos(phi),np.sin(phi)))*np.sqrt(2.)
    if data.ndim==1:
        data=data[:,None]
    bus[pos:stop]+=data*balance


def resonance(x, freq, q):
    b,a=signal.iirpeak(freq,q,fs=RATE)
    return unit(signal.lfilter(b,a,x))


def stone(sound, time, rng, delay=0.024, span=1.0):
    """A separate stereo image for the diffuse tail and the first returns."""
    t=clock(time+delay)
    centre=np.zeros(len(t),np.float32)
    room=np.zeros((len(t),2),np.float32)
    for ear in (centre,room[:,0],room[:,1]):
        for bottom,top,speed,amp in [(48,370,1.02,.54),(345,2620,.84,.75),(2390,10100,.569,.48)]:
            scatter=unit(band(rng.standard_normal(len(t)),bottom,top))
            ear+=scatter*amp*np.exp(-6.907*t/(time*speed))*ease((t-delay-.012)/.13)
    # At first the reflected fronts are discrete. Density grows with
    # the number of possible paths through the side aisles.
    room+=centre[:,None]*.56
    room/=np.sqrt(np.sum(room**2,axis=0))
    for side in range(2):
        for delta,weight in ((.0007,.418),(.013,.27),(.019,.25),(.038,.308),(.057,.251),(.072,.2),(.093,.163)):
            arrival=delay+delta*span+rng.uniform(0,.008)
            i=samples(arrival)
            room[i:i+7,side]+=np.hanning(7)*(weight/3)
    result=space(len(sound)/RATE)
    centre=sound.mean(axis=1)
    for side in range(2):
        x=sound[:,side]*.33+centre*.67
        result[:,side]=signal.oaconvolve(x,room[:,side])[:len(sound)]
    return result
