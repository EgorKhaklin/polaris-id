// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    if (!document.documentElement.classList.contains('lock')) return;
    const pre = document.querySelector('#pre');
    const approach = pre.querySelector('.approach');
    const court = pre.querySelector('.courtyard');
    const presenter = pre.querySelector('.presenter');
    const taper = pre.querySelector('.taper');
    let flame = window.polarisTaper?.(taper,presenter);
    const canvas = pre.querySelector('.exterior');
    const enter = pre.querySelector('#enter');
    const duration = 5200;
    const clamp = n => Math.max(0, Math.min(1, n));
    const ease = n => clamp(n) ** 2 * (3 - 2 * clamp(n));
    const audio = document.querySelector('#soundtrack');
    const steps = new Audio('threshold.mp3');
    const credit = pre.querySelector('.credit');
    // The film leaves out a stretch between the moon and the cathedral. Its
    // clock counts what is seen, and the sound goes on from the same place.
    let lead=window.polarisStride.lead,cut=null,skipped=0;
    // The door asks. The hands lie on the wood, the walk stops, and it is
    // the answer that opens the leaves. Seconds from the first touch.
    const touch=duration-220,answer=1.75,open=3.05;
    const words=[['door-ask','Are you 18 or older?'],['door-yes','Yes.']].map(([style,text])=>{
        const line=document.createElement('p');
        line.className=style;
        line.textContent=text;
        approach.append(line);
        return line;
    });
    const glow=document.createElement('div');
    glow.className='door-glow';
    court.append(glow);
    let asking=false,asked=0,before=0;
    const lifetime = new AbortController();
    const signal = lifetime.signal;
    let start = null, hiddenAt = null, lag = 0, sync = true, preparing;
    let resumeScore=false,resumeSteps=false,leaving=false;
    let creditAt=document.timeline.currentTime || performance.now(),release=null,inactive=0;
    document.addEventListener('plr-resume',({detail:{since,until}})=>{
        inactive+=until-since;
        creditAt+=until-Math.max(creditAt,since);
        if(release!==null)release+=until-Math.max(release,since);
    },{signal});

    // The snow is mastered quietly in the file so both playback paths
    // use the same level. Start both tracks inside the one user gesture.
    function play(track) {
        track.play().catch(() => { if (track === audio) sync = false; });
    }
    async function begin() {
        if (start !== null || leaving || signal.aborted) return;
        enter.disabled = true;
        if(window.polarisScore) window.polarisScore.prepare(steps,lead,!!cut);
        else audio.volume=.82;
        // A click can precede the picture. Authorize both tracks within the
        // gesture and stay with the candle until the film can run through.
        const ready=film?.prime() || preparing;
        if (ready && !renderer) {
            approach.classList.add('invited','waiting');
            enter.setAttribute('aria-busy','true');
            for (const stream of [audio,steps]) {
                stream.play().catch(()=>{});
                stream.pause();
            }
            await ready;
            approach.classList.remove('waiting');
            enter.removeAttribute('aria-busy');
            if (leaving || signal.aborted) return;
        }
        if (!film && !renderer) return leave();
        if(document.hidden) {
            await new Promise(resolve=>document.addEventListener('visibilitychange',resolve,{once:true,signal}));
            if(leaving||signal.aborted)return;
        }
        start = performance.now();
        film?.start();
        if(cut) audio.currentTime=cut.left;
        play(audio);
        play(steps);
        approach.classList.add('walking');
        document.dispatchEvent(new Event('plr-walk'));
    }
    // Without a picture, dissolve from the last live exposure to the page.
    function leave() {
        // Once the leaves turn, the way out is through them. See concert.js.
        if (leaving || release!==null || signal.aborted) return;
        leaving = true;
        // A keyboard goes on from the head of the page.
        if (pre.contains(document.activeElement)) document.addEventListener('plr-settled',()=>{
            document.querySelector('.brand')?.focus({preventScroll:true});
        },{once:true});
        // The picture goes out before the page comes up.
        pre.classList.add('dimmed');
        document.dispatchEvent(new Event('plr-leave'));
        setTimeout(()=>{
            steps.pause();
            pre.classList.add('leaving');
        },270);
    }
    // A picture that is waiting for data keeps the sound waiting with it.
    let heldAt=null;
    function hold(on) {
        if (on) {
            heldAt=performance.now();
            resumeScore=!audio.paused;
            resumeSteps=!steps.paused;
            audio.pause();
            steps.pause();
        } else if (heldAt!==null) {
            start+=performance.now()-heldAt;
            heldAt=null;
            if (resumeScore&&!audio.muted&&!audio.ended) play(audio);
            if (resumeSteps&&!steps.ended) play(steps);
        }
    }
    // The way out can be read from the invitation to the last picture.
    pre.querySelector('.skip').addEventListener('click',leave,{signal});
    window.addEventListener('keydown',event=>{
        if (event.key==='Escape') leave();
    },{signal});
    document.addEventListener('visibilitychange', () => {
        if (start === null || heldAt !== null) return;
        if (document.hidden) {
            hiddenAt = performance.now();
            resumeScore=!audio.paused;
            resumeSteps=!steps.paused;
            audio.pause();
            steps.pause();
        } else if (hiddenAt !== null) {
            start += performance.now() - hiddenAt;
            hiddenAt = null;
            if (resumeScore&&!audio.muted&&!audio.ended) play(audio);
            if (resumeSteps && !steps.ended) play(steps);
        }
    });
    document.addEventListener('plr-open', () => {
        // The last notes carry through the swing. The card landing
        // owns the end of the fade even if a frame was delayed.
        delete window.polarisOverture;
        if (leaving) {
            // The dissolve carries this exposure. It ends with plr-settled.
            steps.pause();
            return;
        }
        if ((!renderer && !film) || start === null || pre.classList.contains('dissolve')) {
            finishShot();
            return;
        }
        release = document.timeline.currentTime||performance.now();
        function swing(now) {
            if (signal.aborted) return;
            if(document.hidden) {requestAnimationFrame(swing);return;}
            const ms = now - release;
            if (ms >= 2230) { finishShot(); return; }
            if (resized) resize();
            const v = cameraAt(duration+ms,(now-inactive)/1000,9);
            film?.passage(v,ms,ease((ms-1280)/645));
            window.polarisPassage?.(v);
            renderer?.(v);
            court.style.setProperty('--opening',ease((ms-175)/1550));
            // The words give way with the wood.
            const gone=1-ease((ms-140)/430);
            for (const line of [...words,glow]) line.style.opacity=gone.toFixed(3);
            court.style.transform='scale('+(1+.02*(1-ease(ms/1900))).toFixed(5)+')';
            requestAnimationFrame(swing);
        }
        requestAnimationFrame(swing);
    }, { once: true });
    function finishShot() {
        lifetime.abort();
        steps.pause();
        approach.hidden = true;
        pre.classList.remove('parting');
        for (const c of approach.querySelectorAll('canvas')) c.width = 0;
        renderer = null;
    }
    // Left while the leaves turn, what is seen of them dissolves over the page.
    document.addEventListener('plr-settled', () => {
        if (release===null || document.hidden || leaving) return finishShot();
        pre.classList.add('parting');
        pre.animate([{opacity:1},{opacity:0}],{duration:380,easing:'ease-out',fill:'forwards'})
            .finished.then(finishShot,finishShot);
    }, { once: true, signal });

    let w, h, fit, zoom, skyX, skyY, renderer, resized = true;
    pre.classList.add('winter');
    // Let the first images arrive first. Give both tracks a shared runway
    // before Enter, including when the browser defers long media downloads.
    setTimeout(()=>{
        if(!signal.aborted&&start===null) {
            audio.preload='auto';
            steps.preload='auto';
        }
    },620);
    const film=window.polarisFilm?.(pre,court,signal,{leave,hold,progress(part) {
        enter.parentNode.style.setProperty('--loaded',part.toFixed(3));
    }});
    if(film) {
        cut=film.cut;
        lead-=cut.left;
    }
    // The real-time set is for inspection. A visitor sees the film or the page.
    if(!film) {
        document.documentElement.classList.remove('screening');
        if(new URLSearchParams(location.search).get('render')==='live')prepareLive();
        else leave();
    }
    // The offline capture already provides these scripts.
    function loadSet() {
        if (window.polarisCourtyard) return Promise.resolve();
        const scripts=['moonlight','mantle','snowfield','hand','gate','arcade',
            'woodland','grove','winter','wake','constellation','atmosphere','tracery','west','courtyard'];
        return Promise.all(scripts.map(name=>new Promise((resolve,reject)=>{
            const script=document.createElement('script');
            script.async=false;
            script.src=name+'.js';
            script.onload=resolve;
            script.onerror=()=>reject(new Error('Cannot load '+name));
            document.head.appendChild(script);
        })));
    }
    function prepareLive() {
        if (location.protocol==='file:' ||
            !canvas.getContext('webgl',{alpha:true,antialias:true,depth:true})) return leave();
        const images = ['abbey','smoked-oak','powder','guardians','blued','gloves','luna','twill','lutetia','wax',
            'firn-diff','firn-disp','firn-nor_gl','firn-arm','calfskin','smoked-oak-normal','smoked-oak-arm',
            'blued-normal','ashlar','ashlar-normal','ashlar-arm',
            'tympanum','rose','lancet','needles','escutcheon'].map(name => {
                const directory = /^(firn-|twill|calfskin|smoked-oak|blued|ashlar|lutetia|needles)/.test(name) ? 'materials/' : 'cathedral/';
                return window.PolarisGL.photograph(name === 'luna' ? 'luna.jpg' : directory+name+'.webp',signal);
            });
        const asset = name => fetch('cathedral/'+name+'.bin',{signal}).then(r => {
            if (!r.ok) throw new Error('The courtyard model is unavailable');
            return r.arrayBuffer();
        });
        preparing = Promise.all([loadSet(),asset('threshold'),asset('mantle'),asset('cowl'),asset('cape'),asset('gate'),asset('arcade'),asset('relief'),...images]).then(async ([,model,coat,cowl,cape,gate,arcade,relief,...photos]) => {
            if (signal.aborted || start!==null) {
                photos.forEach(p=>p.close?.());
                return;
            }
            const draw = await window.polarisCourtyard(canvas,photos,model,signal,[coat,cowl,cape],gate,arcade,relief);
            if(start!==null || signal.aborted) return;
            renderer = draw;
            if (resized) resize();
            const first=cameraAt(0,performance.now()*.001,9);
            // Register a single full-depth exposure before lifting the
            // lens to the moon. Invisible until the candle goes out.
            elevation(first);
            first.imprint=-1;
            renderer?.(first);
            pre.classList.toggle('projected',!!renderer);
        }).catch(err => {
            if (signal.aborted) return;
            console.warn('The courtyard is unavailable.',err);
            leave();
        }).finally(()=>{ preparing=null; });
    }
    function resize() {
        w = court.clientWidth;
        h = court.clientHeight;
        fit = Math.max(w*.925/1060, h*.925/1090);
        const width=film?Math.max(w,h*film.aspect):w;
        const height=film?width/film.aspect:h;
        zoom = Math.max(width/815,height/493)*.925;
        const across = width*.925/zoom, down = height*.925/zoom;
        skyX = Math.max(across/2+5,313 + across*(height>=width ? -.105 : .155));
        skyY = Math.max(down/2+6,183 + down*(height>=width ? .18 : .079));
        presenter.style.setProperty('--wick-x',(w/2+(313-skyX)*zoom/.925)+'px');
        presenter.style.setProperty('--wick-y',(h/2+(183-skyY)*zoom/.925)+'px');
        if (film) {resized=false;return;}
        const magnification = window.visualViewport?.scale || 1;
        const density = Math.min(Math.min(devicePixelRatio, 2.5)*magnification,
            Math.min(5120,3840*magnification) / Math.max(1, w, h));
        canvas.width = Math.round(w * density);
        canvas.height = Math.round(h * density);
        resized = false;
    }
    window.addEventListener('resize', () => { resized = true; }, { signal });
    window.visualViewport?.addEventListener('resize', () => { resized = true; }, { signal });

    const {follow}=window.polarisFlight;
    function cameraAt(elapsed,t,age) {
        const seconds = elapsed/1000;
        const progress=clamp(elapsed/duration);
        const cue = seconds-5.2;
        const panFromMoon = 1 - ease((age - 4.20)/4.48);
        const tiltFromMoon = 1 - ease((age - 4.62)/4.27);
        const centre = (994-Math.min(967,1250-h*.925/fit/2))/.925;
        const scale = fit+(zoom-fit)*tiltFromMoon;
        // The lens and the cloth share one continuous gait. A change of
        // stride length must not change the camera speed on impact.
        const {body,feet,phase}=window.polarisStride.sample(seconds);
        const narrow=w<h;
        const {stride,lookDown,hands,over,left,right,brace,impact,crossing,beat,eye,lens}
            =window.polarisFlight.rig(seconds,phase,narrow);
        const followLens=1-(w/h>2.1?.218:w/h>1.11?.132:.054)*(1-follow((seconds-1.68)/1.51));
        const focal=scale*929*lens*followLens;
        return {
            width:w,height:h,progress,t,age,cue,focal,body,feet,
            gait: [phase,1-follow((seconds-4.23)/.90),seconds<4.52?1:0],
            eye,
            x:(626.5-skyX)*scale/.925*panFromMoon,
            y:(centre + ((994-skyY)/.925-centre)*tiltFromMoon)*scale*tiltFromMoon,
            pan: -.102*(1-follow(seconds/1.85))+(narrow?.107:.073)*follow((seconds-.24)/2.1)
                +.114*follow((seconds-2.41)/1.16)-((narrow?.107:.073)+.114)*follow((seconds-3.699)/1.48),
            tilt:-(narrow?.073:.134)*over-(narrow ? .127 : .181)*lookDown-.318*hands-.012*stride-.019*brace-.005*impact+.003*crossing*Math.cos(2*beat),
            roll:.0043*Math.sin(phase-.58)*stride+.018*(left-right)+.004*crossing*Math.sin(beat-.24)
        };
    }
    function elevation(v) {
        window.polarisFlight.survey(v,w,h);
    }
    const register=window.polarisFlight.register;
    function skyAt(time) {
        return Math.max(3.12,4.18+(time-4.17)*.829);
    }
    // The question stands on the closed doors, waits, and is answered.
    function question(now) {
        const still=!film||film.rest((lead+5.2)*1000,now);
        if (still) asked+=Math.min(60,now-before)*.001;
        before=now;
        if (!still) return false;
        const yes=ease((asked-answer)/.36);
        words[0].style.opacity=ease((asked-.12)/.42).toFixed(3);
        words[1].style.opacity=yes.toFixed(3);
        words[1].style.transform='scale('+(.94+.06*yes).toFixed(4)+')';
        // The candles on the steps still burn, and the answer warms the wood.
        const flicker=.5+.07*Math.sin(now*.0083)+.05*Math.sin(now*.0171+1.3);
        glow.style.opacity=(ease(asked/.9)*flicker+.42*yes).toFixed(3);
        court.style.transform='scale('+(1+.02*ease(asked/open)).toFixed(5)+')';
        if (asked>.24 && !steps.paused) steps.pause();
        if (asked<open) return false;
        film?.wake();
        if (!steps.ended) play(steps);
        return true;
    }
    function frame(now) {
        if (leaving) return pre.classList.contains('leaving') ? 0 : 1;
        if (asking) return question(now) ? 0 : 1;
        if (resized) resize();
        // Follow the media clock through decoder startup without depending
        // on playback for navigation.
        if (start !== null && sync) {
            const position=(steps.error?audio.currentTime-(cut?.left||0):steps.currentTime-skipped)*1000;
            // Some mobile audio clocks report in chunks. Lock only at
            // startup, then let the camera interpolate between samples.
            if(position<1) lag=clamp((now-start)/930)*930;
            else {
                const slip=now-start-lag-position;
                lag+=Math.max(-.85,Math.min(.85,slip*.047));
            }
            if(lag>=930||steps.paused||steps.error) sync=false;
        }
        let elapsed = start === null ? 0 : Math.max(0, now - start - lag);
        if (film && start!==null) elapsed=film.elapsed(now,elapsed);
        const arrival=start===null?undefined:elapsed*.001;
        // The breath on the candle has died away and the wind has not risen.
        if (cut && !skipped && arrival>=cut.at-.3 && !steps.paused) {
            skipped=cut.left;
            window.polarisScore?.wind(1.6);
            steps.currentTime+=skipped;
        }
        elapsed=Math.max(0,elapsed-1000*lead);

        const t = (now-inactive) / 1000;
        const creditTime = (now - creditAt) / 1000 - .65;
        // The flame remains alive for as long as the viewer waits.
        // Follow the very same clock as the negative for the exhale,
        // the ember and the moon. No CSS timeout can expose the walk.
        if (flame) {
            const done=arrival>=1.34;
            flame(creditTime,done,arrival??-1);
            if(done)flame=null;
        }
        if (start===null) return duration+lead*1000;
        if(!presenter.hidden) {
            const fade=ease((arrival-.855)/1.09);
            presenter.style.opacity=1-fade;
            credit.style.opacity=1-ease((arrival-.024)/.661);
            if(arrival>=1.949) presenter.hidden=true;
        }
        if (!film) {
            const shotTime=skyAt(arrival);
            const view=cameraAt(elapsed,t,shotTime);
            register(view,arrival);
            renderer?.(view);
        }
        if (start!==null && elapsed>=touch) {
            asking=true;
            before=now;
        }
        return Math.max(1,duration - elapsed);
    }
    enter.addEventListener('click', begin, { once: true });
    approach.classList.add('invited');
    approach.hidden = false;
    window.polarisOverture = frame;
})();
