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
    const dust = pre.querySelector('.motes').getContext('2d');
    const canvas = pre.querySelector('.exterior');
    const enter = pre.querySelector('#enter');
    const duration = 5200;
    const clamp = n => Math.max(0, Math.min(1, n));
    const ease = n => clamp(n) ** 2 * (3 - 2 * clamp(n));
    const audio = document.querySelector('#soundtrack');
    const steps = new Audio('threshold.mp3');
    const credit = pre.querySelector('.credit');
    const lead=window.polarisStride.lead;
    const lifetime = new AbortController();
    const signal = lifetime.signal;
    let start = null, hiddenAt = null, lag = 0, sync = true, preparing;
    let resumeScore=false,resumeSteps=false;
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
        if (start !== null || signal.aborted) return;
        enter.disabled = true;
        if(window.polarisScore) window.polarisScore.prepare(steps);
        else audio.volume=.82;
        // A click can precede the first decoded frame. Authorise both
        // tracks within the gesture while the film or the live set loads.
        const ready=film?.prime() || preparing;
        if (ready && !renderer) {
            approach.classList.add('invited','waiting');
            enter.setAttribute('aria-busy','true');
            for (const stream of [audio,steps]) {
                stream.play().catch(()=>{});
                stream.pause();
            }
            let limit;
            await Promise.race([ready,new Promise(resolve=>{
                limit=setTimeout(resolve,2400);
            })]);
            clearTimeout(limit);
            approach.classList.remove('waiting');
            enter.removeAttribute('aria-busy');
            if (signal.aborted) return;
        }
        if(document.hidden) {
            await new Promise(resolve=>document.addEventListener('visibilitychange',resolve,{once:true,signal}));
            if(signal.aborted)return;
        }
        start = performance.now();
        film?.start();
        play(audio);
        play(steps);
        approach.classList.add('walking');
        document.dispatchEvent(new Event('plr-walk'));
    }
    document.addEventListener('visibilitychange', () => {
        if (start === null) return;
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
            requestAnimationFrame(swing);
        }
        requestAnimationFrame(swing);
    }, { once: true });
    function finishShot() {
        lifetime.abort();
        approach.hidden = true;
        for (const c of approach.querySelectorAll('canvas')) c.width = 0;
        renderer = null;
    }
    document.addEventListener('plr-settled', finishShot, { once: true, signal });

    const portrait = innerWidth < innerHeight;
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
    let film=window.polarisFilm?.(pre,court,signal,()=>{
        film=null;
        resized=true;
        if (start===null) prepareLive();
    });
    if(!film) {
        document.documentElement.classList.remove('screening');
        prepareLive();
    }
    // The offline capture already provides these scripts. On the site
    // load them only if the visitor is actually using the real-time set.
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
            !canvas.getContext('webgl',{alpha:true,antialias:true,depth:true})) return;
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
            if (!signal.aborted) console.warn('Using the still courtyard.',err);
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
        if (dust) {
            dust.canvas.width = canvas.width;
            dust.canvas.height = canvas.height;
            dust.setTransform(density, 0, 0, density, 0, 0);
        }
        resized = false;
    }
    window.addEventListener('resize', () => { resized = true; }, { signal });
    window.visualViewport?.addEventListener('resize', () => { resized = true; }, { signal });

    // Prepaint the soft falloff once for the flames and their reflections.
    function halo(color) {
        const canvas = document.createElement('canvas');
        canvas.width = canvas.height = 256;
        const ctx = canvas.getContext('2d');
        const gradient = ctx.createRadialGradient(128, 128, 0, 128, 128, 128);
        for (const [stop, alpha] of [[0, 1], [.1, .72], [.29, .33], [.56, .09], [1, 0]]) {
            gradient.addColorStop(stop, 'rgba(' + color + ',' + alpha + ')');
        }
        ctx.fillStyle = gradient;
        ctx.fillRect(0, 0, 256, 256);
        return canvas;
    }
    const light = halo('255,187,85');

    // Each flake has a fixed position in the court and its own fall speed.
    // The nearest flakes defocus and pass the lens as the camera advances.
    const crystal = halo('207,225,246');
    const flakes = Array.from({ length: portrait ? 380 : 760 }, () => ({
        x: Math.random() - .5, y: Math.random(), depth: .09 + Math.random() * .91,
        speed: .084 + Math.random() * .059, phase: Math.random() * 6.28, radius: .3 + Math.random() * .8
    }));
    function snowfall(view, t, pitch) {
        if (!dust) return;
        dust.clearRect(0, 0, w, h);
        const fade = 1 - ease((view.progress - .71) / .25);
        for (const flake of flakes) {
            const depth = flake.depth - view.eye[2]/929;
            if (depth < .046) continue;
            const drift = Math.sin(t*.81 + flake.phase)*21 + Math.sin(t*2.4 + flake.depth)*6;
            const dx = (view.x - view.eye[0]*fit)/w + .67;
            const x = w/2 + (((flake.x + dx)%1-.5)*w + drift) * flake.depth / depth;
            const y = h/2 + (((flake.y + t*flake.speed + (view.y+view.focal*view.tilt)/h + 1)%1)-.5)*h*flake.depth/depth;
            if (x < -12 || x > w + 12 || y < -12 || y > h + 12) continue;
            const blur = clamp((.31 - depth) * 4.6);
            const r = Math.max(.65, Math.min(fit, 1)) * flake.radius * (1.82+blur) / depth;
            const streak = Math.min(7, .96 * flake.depth / depth);
            dust.globalAlpha = fade * (.47 + .32 * Math.cos(t * 2 + flake.phase)) * (1 - .84 * blur);
            const sprite = !pitch && y > h*.67 && Math.abs(x - w/2) > w*.24 ? light : crystal;
            dust.drawImage(sprite, x-r, y-r, r*2, r*2 + streak);
        }
        dust.globalAlpha = 1;
    }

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
    function frame(now) {
        if (resized) resize();
        // Follow the media clock through decoder startup without depending
        // on playback for navigation.
        if (start !== null && sync) {
            const position=(steps.error?audio:steps).currentTime*1000;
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
            if (renderer) renderer(view);
            else {
                snowfall(view,t,shotTime<8.66);
                approach.style.opacity=1-ease((view.progress-.54)/.39);
            }
        }
        return duration - elapsed;
    }
    enter.addEventListener('click', begin, { once: true });
    approach.classList.add('invited');
    approach.hidden = false;
    window.polarisOverture = frame;
})();
