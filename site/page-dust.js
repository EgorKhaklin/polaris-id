// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const root = document.documentElement;
    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    const key = 'plr-page-dust';
    const cover = 515, hold = 70, reveal = 720, limit = cover + hold + reveal + 360;
    let cancel;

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
        if (matches && age < limit && !reduced.matches) {
            root.classList.add('dust-entry');
            const expiry = setTimeout(() => root.classList.remove('dust-entry'), limit - age);
            document.addEventListener('DOMContentLoaded', () => {
                clearTimeout(expiry);
                try {
                    play({ start: flag.start, incoming: true });
                } finally {
                    root.classList.remove('dust-entry');
                }
            }, { once: true });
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
        if (cancel) cancel();
        let dust, frame, timeout;
        let covered = incoming;
        function stop() {
            cancelAnimationFrame(frame);
            clearTimeout(timeout);
            dust?.canvas.remove();
            root.classList.remove('dusting', 'dust-covered');
            cancel = null;
        }
        function move(handoff) {
            covered = true;
            if (!url) return jump();
            if (handoff) {
                try {
                    sessionStorage.setItem(key, JSON.stringify({ path: route(url), start }));
                } catch { /* Navigate normally without a handoff. */ }
            }
            location.assign(url.href);
        }
        function finish() {
            stop();
            if (!covered) move(false);
        }
        function draw() {
            const elapsed = Date.now() - start;
            if (reduced.matches || elapsed >= limit) return finish();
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

    // The landing page supplies an instant scroll through Lenis when available.
    function scrollToTarget(target) {
        try {
            if (window.pageDust.scrollTo) return window.pageDust.scrollTo(target);
        } catch { /* Fall back to the browser's instant scroll. */ }
        target.scrollIntoView({ behavior: 'instant' });
    }

    function jump(target, hash) {
        // Save the previous entry's scroll position before moving the viewport.
        if (location.hash !== hash) {
            try { history.pushState(null, '', hash); } catch { location.hash = hash; }
        }
        scrollToTarget(target);
        if (!target.hasAttribute('tabindex')) {
            target.setAttribute('tabindex', '-1');
            target.addEventListener('blur', () => target.removeAttribute('tabindex'), { once: true });
        }
        target.focus({ preventScroll: true });
    }

    window.addEventListener('pagehide', () => cancel?.());
    window.addEventListener('popstate', () => cancel?.());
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
            window.pageDust(target, () => jump(target, url.hash));
            return;
        }
        if (page(url) === page(location)) return;
        event.preventDefault();
        play({ url });
    });
})();
