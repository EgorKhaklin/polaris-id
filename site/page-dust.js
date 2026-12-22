// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const root = document.documentElement;
    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    const key = 'plr-page-dust';
    const cover = 515, hold = 70, reveal = 720, limit = cover + hold + reveal + 360, patience = 9000;
    let cancel;
    // How far the light has gone out, from 0 to 1.
    let dusk = 0;

    // A picture that did not arrive leaves the ground it lies on, not an empty frame.
    document.addEventListener('error', e => {
        if (e.target.tagName === 'IMG' && !e.target.alt) e.target.classList.add('absent');
    }, true);
    document.addEventListener('load', e => {
        if (e.target.tagName === 'IMG') e.target.classList.remove('absent');
    }, true);

    // Accept the clean URLs served in production as well as the HTML files.
    function page(url) {
        return url.pathname.replace(/\/index\.html$/, '/').replace(/\.html$/, '') + url.search;
    }
    function route(url) {
        return page(url) + url.hash;
    }

    // This script runs in the head. Consume even a mismatched or expired flag
    // so a reload or history traversal cannot replay a previous navigation.
    try {
        const saved = sessionStorage.getItem(key);
        sessionStorage.removeItem(key);
        const flag = JSON.parse(saved);
        const age = flag && Date.now() - flag.start;
        const matches = flag && flag.path === route(location) && age >= 0;
        if (matches && age < patience && !reduced.matches) {
            root.classList.add('dust-entry');
            let opened = false;
            const open = () => {
                if (opened || !document.body) return;
                opened = true;
                clearTimeout(expiry);
                try {
                    // The light comes up in full, however long the way took.
                    play({ start: Math.max(flag.start, Date.now() - cover - hold), incoming: true });
                } finally {
                    root.classList.remove('dust-entry');
                }
            };
            // The words do not wait for every script of a slow page.
            const expiry = setTimeout(() => { open(); root.classList.remove('dust-entry'); }, Math.max(700, limit - age));
            document.addEventListener('DOMContentLoaded', open, { once: true });
        }
    } catch { /* Storage is optional. */ }

    // A wide penumbra closes on the north star, then opens from exactly
    // the same point in the next shot. Draw in normalised screen space
    // so a history traversal or slow first paint can always stop cleanly.
    function layer() {
        const canvas=document.createElement('canvas');
        const ctx=canvas.getContext('2d',{alpha:true});
        if(!ctx) return null;
        canvas.className='page-dust';
        canvas.setAttribute('aria-hidden','true');
        const ratio=Math.min(devicePixelRatio||1,2,2352/Math.max(innerWidth,innerHeight));
        const w=canvas.width=Math.ceil(innerWidth*ratio);
        const h=canvas.height=Math.ceil(innerHeight*ratio);
        const r=.5*Math.hypot(w,h);
        const unit=Math.min(w,h)*.0121;
        const cap=x=>Math.max(0,Math.min(1,x));
        const ease=x=>cap(x)**2*(3-2*cap(x));
        const seeds=Array.from({length:89},(_,i)=>[
            (i*2.39996323)%(2*Math.PI), (i*1.3737)%1, .19+((i+7)*.5473)%1
        ]);
        function illuminate(a,turn){
            ctx.save();
            ctx.translate(.5*w,.5*h);
            ctx.globalAlpha=a;
            const glow=ctx.createRadialGradient(0,0,0,0,0,unit*12);
            for(const [at,colour] of [[0,'#fff1be'],[.032,'#edd294cc'],[.125,'#d390424f'],[.38,'#c28c3f1a'],[1,'#c3973a00']])glow.addColorStop(at,colour);
            ctx.fillStyle=glow;
            ctx.fillRect(-12*unit,-12*unit,24*unit,24*unit);
            ctx.scale(unit,unit);
            ctx.fillStyle='#ffefce';
            for(const [angle,d,size] of seeds){
                const radius=.61+(d+.3)**2*(6+(1-a)*14);
                ctx.globalAlpha=a*(1-d)*(.38+.19*Math.sin(angle*6.8+turn*3));
                ctx.beginPath();
                ctx.arc(radius*Math.cos(angle+turn*.084),radius*Math.sin(angle+turn*.084),
                    .068*size,0,2*Math.PI);
                ctx.fill();
            }
            ctx.globalAlpha=a;
            ctx.rotate(.042*turn);
            ctx.beginPath();
            for(let i=0;i<16;i++){
                const b=i*Math.PI/8;
                const stretch=i%2?.08:i%4?.39:i%8?1.46:2.41;
                ctx.lineTo(stretch*Math.cos(b),stretch*Math.sin(b));
            }
            ctx.closePath();
            ctx.fill();
            ctx.restore();
        }
        function paint(progress,opening){
            const t=opening?1-cap(progress):cap(progress);
            const phase=ease(t);
            ctx.clearRect(0,0,w,h);
            if(phase<=0)return;
            const fill=ctx.createRadialGradient(w*.5,h*.5,0,w*.5,h*.5,r);
            for(let i=0;i<=12;i++){
                const at=i/12;
                const opacity=ease((t-.29*(1-at))/.71);
                fill.addColorStop(at,'rgba(5,7,11,'+opacity.toFixed(4)+')');
            }
            ctx.fillStyle=fill;
            ctx.fillRect(0,0,w,h);
            if(t>.27)illuminate(ease((t-.27)/.73),opening?1-t:t-1);
        }
        return {canvas,paint};
    }

    function play({ start = Date.now(), target, jump, url, incoming = false }) {
        // A second link goes on from the darkness the first one has reached.
        if (!incoming) start -= cover * dusk;
        if (cancel) cancel();
        let dust, frame, timeout;
        let covered = incoming;
        function stop() {
            cancelAnimationFrame(frame);
            clearTimeout(timeout);
            dust?.canvas.remove();
            root.classList.remove('dusting', 'dust-covered');
            cancel = null;
            dusk = 0;
        }
        function move(handoff) {
            covered = true;
            if (!url) return jump();
            if (handoff) {
                try {
                    sessionStorage.setItem(key, JSON.stringify({ path: route(url), start }));
                } catch { /* Navigate normally without a handoff. */ }
            }
            // The old page does not come back while the new one is on its way.
            clearTimeout(timeout);
            timeout = setTimeout(stop, patience);
            location.assign(url.href);
        }
        function finish() {
            stop();
            if (!covered) move(false);
        }
        function draw() {
            const elapsed = Date.now() - start;
            if (reduced.matches || elapsed >= limit) return finish();
            dusk = Math.min(1, covered ? 1 - (elapsed - cover - hold) / reveal : elapsed / cover);
            if (!covered && elapsed >= cover) {
                dust.paint(1, false);
                root.classList.add('dust-covered');
                move(true);
                if (url) return; // Stay opaque until pagehide or the deadline.
            }
            if (!covered) dust.paint(elapsed / cover, false);
            else if (elapsed >= cover + hold) {
                if (elapsed >= cover + hold + reveal) return stop();
                dust.paint((elapsed - cover - hold) / reveal, true);
            }
            frame = requestAnimationFrame(tick);
        }
        function tick() {
            try { draw(); } catch { finish(); }
        }
        try {
            if (reduced.matches || Date.now() - start >= limit) return finish();
            dust = layer();
            if (!dust) return finish();
            if (incoming) dust.paint(0, true);
            document.body.append(dust.canvas);
            root.classList.add('dusting');
            cancel = stop;
            timeout = setTimeout(finish, limit - (Date.now() - start));
            tick();
        } catch { finish(); }
    }

    window.pageDust = (target, jump) => play({ target, jump });

    /* Within the page the camera itself makes the way. A scene close by is
       reached in one move. For one further on it sets off, the light goes,
       and it comes up again with the camera about to arrive. The page says
       where a scene is seen best, and moves there, through place and move. */
    const cap = x => Math.max(0, Math.min(1, x));
    const smooth = x => cap(x) ** 2 * (3 - 2 * cap(x));
    let veil, dark = 0, halt;
    function shade(amount) {
        dark = amount;
        if (amount <= 0) {
            veil?.remove();
            veil = null;
            return;
        }
        if (!veil) {
            veil = document.createElement('div');
            veil.className = 'page-veil';
            veil.setAttribute('aria-hidden', 'true');
            document.body.append(veil);
        }
        veil.style.opacity = amount.toFixed(3);
    }
    function travel(goal, target) {
        halt?.(true);
        const move = window.pageDust.move;
        const from = window.scrollY, view = window.innerHeight;
        const way = goal - from, far = Math.abs(way) / view, dir = Math.sign(way);
        const direct = far <= 1.7 && dark === 0;
        const run = direct ? 470 + 560 * far : 400 * (1 - dark), first = dark;
        const picture = target.querySelector('.shot img');
        let stage = 0, start = performance.now(), frame, there = false, taken = false;
        function stop(again) {
            cancelAnimationFrame(frame);
            for (const type of ['wheel', 'touchstart', 'keydown']) window.removeEventListener(type, leave, true);
            halt = null;
            if (again) return;
            root.classList.remove('dusting', 'dust-covered');
            shade(0);
        }
        // The page belongs to the visitor again at the first touch.
        function leave(event) {
            if (event.type === 'keydown' && ['Shift', 'Control', 'Alt', 'Meta', 'Enter'].includes(event.key)) return;
            // In the dark the way is cut short: the page is put where it was going,
            // and from there on it moves with the hand alone.
            if (stage === 1) {
                if (!taken) move(goal);
                taken = true;
                return;
            }
            stage = 3;
            start = performance.now();
        }
        function tick(now) {
            const t = now - start;
            frame = requestAnimationFrame(tick);
            if (stage === 3) {
                const left = dark - .09;
                if (left <= 0) return stop();
                return shade(left);
            }
            if (direct) {
                move(from + way * smooth(cap(t / run) ** .86));
                // One frame more, so that the header has seen the last step as part of the jump.
                if (there) stop();
                there = t >= run;
            } else if (stage === 0) {
                const u = cap(t / Math.max(1, run));
                move(from + dir * view * .4 * u * u);
                shade(Math.max(first, smooth((u - .12) / .88)));
                if (u < 1) return;
                shade(1);
                root.classList.add('dust-covered');
                move(goal - dir * view * .32);
                stage = 1;
                start = now;
            } else if (stage === 1) {
                // It stays dark until there is something to see.
                if (t < 60 || (t < 450 && picture && !picture.complete)) return;
                stage = taken ? 3 : 2;
                start = now;
            } else {
                const u = cap(t / 980);
                move(goal - dir * view * .32 * (1 - u) ** 3);
                shade(1 - smooth(u / .62));
                if (there) stop();
                there = u >= 1;
            }
        }
        halt = stop;
        if (far < .01 && !dark) return stop();
        root.classList.add('dusting');
        for (const type of ['wheel', 'touchstart', 'keydown']) window.addEventListener(type, leave, { capture: true, passive: true });
        frame = requestAnimationFrame(tick);
    }

    // The window has turned: a jump under way ends here, and the page places itself.
    window.pageDust.rest = () => halt ? (halt(), true) : false;

    // Save the previous entry's scroll position before moving the viewport.
    function arrive(target, hash) {
        // The start of the page is the page itself, and its address says so.
        if (hash === '#hero') hash = '';
        if (location.hash !== hash) {
            try { history[halt ? 'replaceState' : 'pushState'](null, '', hash || location.pathname + location.search); } catch { location.hash = hash; }
        }
        if (!target.hasAttribute('tabindex')) {
            target.setAttribute('tabindex', '-1');
            target.addEventListener('blur', () => target.removeAttribute('tabindex'), { once: true });
        }
        target.focus({ preventScroll: true });
    }

    for (const type of ['pagehide', 'popstate']) {
        window.addEventListener(type, () => { cancel?.(); halt?.(); });
    }
    document.addEventListener('click', event => {
        if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
        const a = event.target.closest?.('a[href]');
        if (!a || a.hasAttribute('target') || a.hasAttribute('download') || reduced.matches) return;
        let url;
        try { url = new URL(a.href); } catch { return; }
        if (url.origin !== location.origin || !/^https?:$/.test(url.protocol)) return;

        if (a.getAttribute('href').startsWith('#')) {
            if (a.matches('.skip, .skip-link')) return;
            let id;
            try { id = decodeURIComponent(url.hash.slice(1)); } catch { return; }
            const target = document.getElementById(id);
            if (!target) return;
            event.preventDefault();
            const goal = window.pageDust.place?.(target);
            if (goal === undefined) {
                window.pageDust(target, () => {
                    arrive(target, url.hash);
                    target.scrollIntoView({ behavior: 'instant' });
                });
            } else {
                arrive(target, url.hash);
                travel(goal, target);
            }
            return;
        }
        if (page(url) === page(location)) return;
        event.preventDefault();
        play({ url });
    });
})();
