# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Write the quiet one-shot track. Field-recorded snow with a synthesised breath, glass, doors and wind."""

from pathlib import Path

import numpy as np
import soundfile as sf

from acoustics import (
    LEAD, RATE, TAU, band, clock, db, drift, ease, fade, hz,
    level, resonance, seat, space, stone, unit,
)


def events(lead=LEAD):
    rng = np.random.default_rng(181905)
    track = space(lead+7.68)

    def lay(x, start, loudness, direction):
        seat(track, x, start, db(loudness), direction)

    def breath():
        t = clock(1.032)
        # Diffuse lips at very low pressure, followed by a short,
        # narrower jet. A hood absorbs the very high band.
        phase = ease(t / .297) * ease((.919-t)/.41)
        air = rng.standard_normal(len(t))
        source = unit(band(air, 210, 2300))
        air = .65*unit(band(source, 600, 1150))+.185*unit(band(air, 3100, 6030))
        air += .82*resonance(source,472,1.92) + .12*resonance(source,1192,4.8)
        air *= phase*(.78+.128*drift(t,rng,42)+.133*np.cos(t*14.5-3.1))
        air+=.38*unit(band(source,942,2248))*np.exp(-((t-.3)/.12)**2)
        lay(air, .061,-43.3,-.174)
        flutter = unit(band(source,162,471))
        lay(flutter*phase*ease((t-.204)/.251),.113,-50.1,-.03)
        # A close settling sound as the wick stops burning.
        t = clock(.103)
        steam = unit(band(rng.normal(size=len(t)),2600,9412,3))
        lay(steam*np.exp(-t*54.7)*fade(t,.004),.807,-52,.018)
        t = clock(.72)
        cloth = unit(band(rng.normal(size=len(t)),370,2865))
        lay(cloth*np.sin(np.pi*t/.72)**3,.019,-56,-.39)

    def glass():
        # Let distant glass answer the stone. Send the next
        # two partials to opposite sides as the stone comes into focus.
        for note,start,side,peak in [(86,7.37,-.56,-54),(93,8.21,.39,-53),(81,9.58,-.26,-52),(74,11.41,.28,-48)]:
            t = clock(2.87)
            amp = np.exp(-abs(t-1.09)*np.where(t<1.09,4.4,2.84))
            grain = .87+.094*np.cos(t*8.71+.07)
            tone = np.sin(hz(note)*t*TAU+.43*drift(t,rng,1.71))
            lay((tone + .23*unit(band(rng.normal(size=len(t)),1200,5200)))*amp*grain*fade(t,.17,.38),
                start-1.09,peak,side)
        t = clock(11.51)
        veil = unit(band(rng.normal(size=len(t)),420,1736))
        sweep = unit(band(rng.normal(size=len(t)),74,460))
        rush = .91*np.exp(-((t-8.42)/1.32)**2)+.37*np.exp(-((t-4.38)/1.33)**2)
        lay((veil*.46+sweep*.706)*rush*fade(t,.6,.95),1.96,-47.7,.18)
        for _ in range(47):
            start = 8.61+rng.uniform(-.87,3.19)
            t = clock(.594)
            x = 1+rng.uniform(-.004,.004)
            ring = hz(rng.choice([86,89,93,96,98]))*x
            shards = np.sin(TAU*ring*t)+.26*np.sin(TAU*ring*2.425*t)
            lay(shards*np.exp(-t*rng.uniform(7,19))*fade(t,.009,.088),
                start,rng.uniform(-68,-58),rng.uniform(-.9,.9))

    # Winter boots in real snow. Vary the unweighted approach to the crust
    # without shifting the instant of maximum compression away from a heel.
    woods, rate = sf.read('field/forest.mp3',frames=48*44100,always_2d=True)
    contact = [35.19, 37.1, 2.48, 38.41, 39.72, 41.06, 42.47, 44.45, 9.23, 9.9, 11.21]
    tempo = [.941,.964,.889,.927,1.,.982,1.014,.939,.975,1.,.938]

    def plant(i, begin, force, pan, hardness):
        t=clock(.587)
        seconds=(t-.177)*tempo[i]+contact[i]
        space=np.arange(len(woods))/rate
        mid=np.interp(seconds,space,woods[:,0]*.49+woods[:,1]*.51)
        side=np.interp(seconds,space,woods[:,1]-woods[:,0])
        # Cold, porous ground absorbs the scuff. Roll some air into the
        # first step, then let the chips slip away beneath each sole.
        x=band(mid,79,9260,2)
        x+=.15*band(mid,182,921,2)+.38*band(mid,1572,7310,2)
        focus=ease(t/.082)*ease((.572-t)/.163)
        grain=band(side,167,7351,2)
        power=level(x[(t>=.127)&(t<.221)])
        stride=focus*(.89+.11*np.cos((t-.18)*11))
        lay(np.stack((x-.23*grain,x+.23*grain),axis=1)*stride[:,None]/power,begin-.137,
            force-1+20*np.log10(1-.963*hardness),pan)
        if hardness>.02:
            # Snow thins on the stone steps. The tread gives way to
            # a dark leather tap followed by a much lighter toe.
            impulse=unit(band(rng.normal(size=len(t)),87,880))
            step=impulse+.59*resonance(impulse,139,3.5)+.17*resonance(impulse,741,4.3)
            damp=ease(t/.013)*np.exp(-t*24)
            tap=ease((t-.118)/.011)*np.exp(-np.maximum(0,t-.118)*32)
            lay(step*(damp+.35*tap)*hardness,begin-.006,force+3.9,pan)

    def hinge(start, side, pitch):
        # The wooden body carries most of the weight. Only two brief
        # weak modes are audible above it while the bearings slide.
        t=clock(1.954)
        push=ease(t/.38)*ease((t[-1]-t)/.71)
        slip=push*(.82+.18*drift(t,rng,21))
        speed=np.sin(np.pi*t/t[-1])
        friction=unit(band(rng.normal(size=len(t)),61,753))
        wood = .33*friction
        for f,quality,gain in [(67,6,.43),(127,8,.52),(216,9,.21),(326,5,.15)]:
            wood += gain*resonance(friction,f*pitch,quality)
        movement = np.cumsum((pitch*113+2.6*drift(t,rng,6)+18.6*speed)/RATE)*TAU
        creak = .69*np.sin(movement) + .49*np.sin(movement*2.034+.5) + .235*np.sin(movement*3.226+.32)
        stress = .69*np.exp(-((t-.46)/.17)**2)+.276*np.exp(-((t-1.22)/.18)**2)
        lay(wood*slip + .494*creak*stress*push, start, -49.8,side)
        # The gloves land separately. Soft leather damps high frequencies.
        t=clock(.444)
        knock=unit(band(rng.normal(size=len(t)),94,572,2))
        knock+=.762*resonance(knock,169,4.5)
        lay(knock*ease(t/.009)*np.exp(-t*25)*fade(t),start-.216,-50.6,.66*side)
        t=clock(.347)
        ring=.67*np.sin(t*TAU*pitch*829)+.42*np.sin(t*TAU*pitch*1321)
        lay(ring*np.exp(-t*23)*fade(t),start-.098,-58.2,side)

    def shutter():
        # The volume of stone that catches each impact grows with height.
        # Motions of the light bronze and of the old timber are offset.
        strikes=((8.19,-.35,1.28),(9.92,.38,.94),(11.4,.05,.73))
        for t0,side,speed in strikes:
            t=clock(1.97)
            fall=unit(band(rng.standard_normal(len(t)),60*speed,158*speed))
            rise=unit(band(rng.standard_normal(len(t)),284,1830))
            strike=np.exp(-np.abs(t-.76)*np.where(t<.76,5.,3.21))
            lay((.76*fall+.14*rise)*strike*fade(t,.075,.3),t0-.76,-48.42,side)
        for t0,side in ((lead+1.19,-.41),(lead+2.42,-.28),(lead+4.41,.16),(lead+5.11,.35)):
            t=clock(.871)
            fibre=unit(band(rng.standard_normal(len(t)),643,2194))
            lay(fibre*fade(t,.364,.437),t0-.29,-62.6,side)

    breath()
    glass()
    # Distant contacts below the moving camera before the close
    # tracking shot. A longer, low-passed return through the snow.
    for i,start in enumerate((lead-3.91,lead-3.23,lead-2.55,lead-1.87,lead-1.19,lead-.51)):
        plant(i,start,-65.6+1.77*i,-.514+.046*i,0.)
    # The same contact instants used by the legs and footprint renderer.
    times = (.17,.87,1.55,2.25,2.85,3.35,4.07,4.79,5.34,5.89,6.53)
    for i,at in enumerate(times):
        weight = [-49.2,-47.9,-48.8,-47.4,-48.3,-48.4,-49.7,-50.1,-52.,-52.9,-54.][i]
        plant(i,lead+at,weight,(-.44+.14*min(i,3))+(.084 if i%2 else -.084),ease((i-4.9)/3.6))
    hinge(lead+5.294,-.36,.92)
    hinge(lead+5.382,.47,1.087)
    t=clock(lead+1.29)
    for side in (-1,1):
        wind=unit(band(rng.normal(size=len(t)),92,967))
        lay(wind*fade(t,1.34,2.48)*(.72+.14*drift(t,rng,1.9)),5.69,-65,side*.72)
    t=clock(9.52)
    for side in (-1,1):
        ice=unit(band(rng.normal(size=len(t)),69,377,2))
        fall=unit(band(rng.normal(size=len(t)),501,3690))
        gust=.46+.21*drift(t,rng,3.74)+.104*drift(t,rng,11.2)
        lay((ice+.46*fall)*fade(t,2.7,3.3)*gust,lead-2.6,-62.1,side*.5)
    shutter()
    track += .096*stone(track,1.97,rng,.031)
    track*=fade(clock(len(track)/RATE),.027,.532)[:,None]
    return band(track,41,14200,2)


if __name__ == '__main__':
    sf.write(Path('Threshold.flac'),events(),RATE,subtype='PCM_24')
