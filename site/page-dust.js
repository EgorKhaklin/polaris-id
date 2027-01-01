// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    // It stands in the head twice. The second one only counts when the first got lost on the way.
    if (window.polarisAsks) return;
    window.polarisAsks = true;
    const root = document.documentElement;
    // The bar at the top is the right one from the first picture on. Whoever presses Menu before the menu is there
    // gets it as soon as it is.
    root.classList.add('menu-ready');
    let pressed = false;
    document.addEventListener('click', event => {
        if (event.target.closest?.('#menu-btn') && document.querySelector('#menu')?.hidden) pressed = true;
    });
    document.addEventListener('load', event => {
        if (!pressed || !event.target.matches?.('script[src*="controls.js"]')) return;
        pressed = false;
        document.querySelector('#menu-btn').click();
    }, true);
    let visit = performance.getEntriesByType?.('navigation')[0]?.type;
    // A file can get lost on the way, on a train or behind a busy server. Nothing goes on without it: a picture is
    // asked for again by itself. A script or a stylesheet is fetched until it is here, and nothing changes on the
    // screen meanwhile. Then the page loads once more with all of them at hand, and that counts as the same visit.
    let missed = null, left = 0, busy = false;
    try {
        missed = JSON.parse(sessionStorage.getItem('plr-lost') || 'null');
        // The count is for the one load that was asked for here. Whoever refreshes by hand begins anew.
        sessionStorage.removeItem('plr-lost');
        if (missed?.path !== location.pathname) missed = null;
        if (missed?.visit === 'navigate' && visit === 'reload' && !window.history.state?.place) { visit = missed.visit; root.classList.remove('again'); }
    } catch { /* Then it is the first time. */ }
    // While a page is being left, by a refresh or a link, the browser drops what is still on its way. That is no loss,
    // and nothing here may get in the way of where the visitor is going. After a while the page has stayed after all.
    const leave = () => { left = performance.now(); };
    const leaving = () => left && performance.now()-left < 8000;
    const wait = time => new Promise(done => setTimeout(done, time));
    window.addEventListener('beforeunload', leave);
    window.addEventListener('load', () => { if (!busy) window.removeEventListener('beforeunload', leave); }, {once:true});
    window.addEventListener('pageshow', event => { if (event.persisted) left = 0; });
    const asked = new WeakMap(), wanted = new Set();
    document.addEventListener('error', event => {
        const lost = event.target;
        if (lost.tagName === 'IMG') {
            const turn = asked.get(lost) || 0;
            if (turn > 3 || !lost.src) return;
            asked.set(lost, turn+1);
            setTimeout(() => { if (lost.isConnected && !lost.naturalWidth) lost.src = lost.src; }, [400,1200,2500,4000][turn]);
        } else if (lost.tagName === 'SCRIPT' || lost.tagName === 'LINK' && lost.rel === 'stylesheet') askAgain(lost);
    }, true);
    function askAgain(lost) {
        const address = lost.src || lost.href;
        if (!address.startsWith(location.origin)) return;
        // Without one of its stylesheets nothing is shown, and no place in it is worth remembering.
        if (lost.tagName === 'LINK') {
            root.classList.add('bare');
            root.style.cssText = 'visibility:hidden;background:#07080b;contain:strict;height:100vh';
        }
        wanted.add(address);
        if (!busy) bring();
    }
    async function bring() {
        busy = true;
        root.classList.add('asking');
        window.addEventListener('beforeunload', leave);
        const here = new Set();
        for (const pause of [60,300,900,1800,2600]) {
            await wait(pause);
            for (const address of wanted) {
                if (here.has(address)) continue;
                // The next page needs the line for itself.
                while (leaving()) await wait(200);
                try {
                    const answer = await fetch(address, {cache:'reload'});
                    if (!answer.ok) continue;
                    await answer.arrayBuffer();
                    here.add(address);
                } catch { /* Not yet. */ }
            }
            // What is here does not wait long for what may never come.
            if (here.size === wanted.size || here.size && pause > 300) break;
        }
        while (leaving()) await wait(200);
        const turn = missed?.turn || 0;
        if (here.size && turn < 4) {
            try {
                sessionStorage.setItem('plr-lost', JSON.stringify({path:location.pathname, visit, turn:turn+1}));
                location.reload();
                return;
            } catch { /* It could go round for ever. The page stays. */ }
        }
        wanted.forEach(without);
        wanted.clear();
        busy = false;
        window.removeEventListener('beforeunload', leave);
        root.classList.remove('asking','bare');
        root.style.cssText = '';
    }
    // Without its main script the page is the plain one, with every word in sight, and without the menu the bar holds the links.
    function without(address) {
        if (/\/bp\.js(\?|$)/.test(address)) root.classList.remove('js','restoring-head','waking','menu-ready');
        if (/\/controls\.js(\?|$)/.test(address)) root.classList.remove('menu-ready');
    }
    // A typeface that got lost is cast once more from the same rule.
    document.fonts?.addEventListener?.('loadingerror', event => {
        const name = family => family.replace(/["']/g, ''), gone = new Set(event.fontfaces?.map(face => name(face.family)));
        for (const sheet of document.styleSheets) {
            let rules = [];
            try { rules = sheet.cssRules; } catch { /* Not ours. */ }
            for (const rule of rules) {
                const own = key => rule.style.getPropertyValue(key);
                if (rule.type === 5 && gone.has(name(own('font-family')))) recast(name(own('font-family')), new URL(/url\(["']?([^"')]+)/.exec(own('src'))[1], sheet.href),
                    {weight:own('font-weight') || 'normal', style:own('font-style') || 'normal', unicodeRange:own('unicode-range') || 'U+0-10FFFF', display:own('font-display') || 'auto'});
            }
        }
    });
    const cast = new Set();
    async function recast(family, address, about) {
        if (cast.has(address.href)) return;
        cast.add(address.href);
        for (const pause of [200,700,1800,4000]) {
            await wait(pause);
            while (leaving()) await wait(200);
            try {
                document.fonts.add(await new FontFace(family, 'url("'+address.href+'")', about).load());
                return;
            } catch { /* Once more. */ }
        }
    }
    // The first script and the stylesheets come before this one, and it did not hear them go.
    const first = window.polarisFirst ? null : document.querySelector('script[src*="pre.js"]');
    if (first) { root.classList.add('js'); askAgain(first); }
    for (const link of document.querySelectorAll('head link[rel="stylesheet"]:not([media])')) {
        // Chrome keeps the rules of a sheet that did not arrive under lock, like those of another site.
        let bare = true;
        try { bare = !link.sheet?.cssRules.length; } catch { /* So it did not arrive. */ }
        if (bare) askAgain(link);
    }
    if (visit === 'reload' || visit === 'back_forward') root.classList.add('revisit');
    // A rapid second reload can interrupt the first before the browser has
    // restored its scroll position. Keep the article's last completed view
    // on this history entry only. The homepage manages its own scenes.
    if (!root.classList.contains('night')) {
        const saved = visit === 'reload' && window.history?.state?.reading;
        if (saved && saved.width === window.innerWidth && Number.isFinite(saved.y) && saved.y > 0) {
            const watch = new AbortController();
            const stop = () => watch.abort();
            const restore = () => {
                if (saved.width === window.innerWidth && document.querySelector('.folio-entry')) {
                    window.scrollTo({top:saved.y, behavior:'instant'});
                }
            };
            for (const type of ['wheel','touchstart','pointerdown','keydown']) {
                window.addEventListener(type, stop, {passive:true, capture:true, signal:watch.signal});
            }
            // The first picture is that place already, never the top of the page.
            const seek = () => {
                if (root.classList.contains('bare')) return;
                if (!watch.signal.aborted) restore();
                const there = watch.signal.aborted || document.readyState !== 'loading' || Math.abs(window.scrollY-saved.y) < 2;
                root.style.visibility = there ? '' : 'hidden';
                if (!there) requestAnimationFrame(seek);
            };
            root.classList.add('restoring-place');
            window.history.scrollRestoration = 'manual';
            seek();
            document.addEventListener('readystatechange', restore, {once:true, signal:watch.signal});
            window.addEventListener('load', restore, {once:true, signal:watch.signal});
            window.addEventListener('pageshow', () => {
                stop();
                requestAnimationFrame(() => {
                    root.classList.remove('restoring-place');
                    window.history.scrollRestoration = 'auto';
                });
            }, {once:true});
        }
        window.addEventListener('pageshow', () => {
            if (!document.querySelector('.folio-entry')) return;
            let first = true, pending;
            function bookmark() {
                clearTimeout(pending);
                if (root.classList.contains('bare')) return;
                const reading = {width:window.innerWidth, y:Math.round(window.scrollY)};
                try {
                    const previous = window.history.state?.reading;
                    if (previous?.width === reading.width && previous.y === reading.y) return;
                    window.history.replaceState({...window.history.state, reading}, '');
                } catch { /* Native restoration remains available. */ }
            }
            // Instant scrolls can emit scrollend every frame. Save the first
            // stop promptly and coalesce the rest so navigation stays available.
            document.addEventListener('scrollend', () => {
                if (first) {
                    first = false;
                    bookmark();
                    return;
                }
                clearTimeout(pending);
                pending = setTimeout(bookmark, 140);
            });
            document.addEventListener('visibilitychange', () => { if (document.hidden) bookmark(); });
            window.addEventListener('pagehide', bookmark);
        }, {once:true});
    }
    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    const key = 'plr-page-dust';
    const cover = 380, reveal = 470, limit = cover + reveal + 360, patience = 9000;
    let active;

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
            const from = Array.isArray(flag.from) && flag.from.every(Number.isFinite) ? flag.from : [.5,.5];
            // The spark is there before the page is: page-dust.css draws it.
            root.style.setProperty('--dust-x',from[0]*100+'%');
            root.style.setProperty('--dust-y',from[1]*100+'%');
            root.classList.add('dust-entry');
            let opened = false;
            const open = () => {
                if (opened || !document.body) return;
                opened = true;
                clearTimeout(expiry);
                try {
                    // The light comes up in full, however long the way took.
                    play({incoming:true,from});
                } finally {
                    root.classList.remove('dust-entry');
                }
            };
            // The words do not wait for every script of a slow page.
            const expiry = setTimeout(() => { open(); root.classList.remove('dust-entry'); }, Math.max(700, limit - age));
            document.addEventListener('DOMContentLoaded', open, { once: true });
        }
    } catch { /* Storage is optional. */ }

    // A page that is opened from elsewhere has no spark yet. There the pen comes by
    // itself, and the first letter of the title waits for it, though never for long.
    if (!root.matches('.dust-entry,.night,.revisit') && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
        root.classList.add('pen-comes');
        setTimeout(() => root.classList.remove('pen-comes'),2400);
    }

    // Where the light of a page gathers: under the finger, or at the link that the
    // keyboard is on. In shares of the window, so that the next page can use it.
    let press;
    window.addEventListener('pointerdown', e => { press = {x:e.clientX,y:e.clientY,at:performance.now()}; }, {capture:true,passive:true});
    function origin(link) {
        const w = innerWidth || 1, h = innerHeight || 1;
        if (press && performance.now()-press.at < 1500) return [press.x/w,press.y/h];
        const box = (link || document.activeElement)?.getBoundingClientRect?.();
        if (!box?.width || box.height > h*.6 || box.bottom < 0 || box.top > h) return [.5,.5];
        return [Math.min(.98,Math.max(.02,(box.left+Math.min(box.width/2,160))/w)),Math.min(.97,Math.max(.03,(box.top+box.height/2)/h))];
    }

    // What the spark does where it arrives. Every picture has one light that can be
    // lit: a flame, the lantern on the rail, the star in the wax, the sand in the neck
    // of the glass. Until the spark is there, the picture waits in moonlight. Places
    // are in shares of the photograph, reaches in shares of its height.
    const lights = {
        desk: {at:[.37,.168], flame:[.021,.05]},
        vigil: {at:[.77,.211], flame:[.03,.07]},
        archive: {at:[.75,.843]},
        hourglass: {at:[.782,.411], falls:.235},
        signet: {at:[.681,.527], rays:true},
        portico: {at:[.6471,.789], own:true}
    };
    const inside = p => p && p[0] > 0 && p[0] < 1 && p[1] > 0 && p[1] < 1;
    const smooth = x => x <= 0 ? 0 : x >= 1 ? 1 : x*x*(3-2*x);
    const middle = (node,x = .5,y = .5) => { const box = node.getBoundingClientRect(); return [(box.left+box.width*x)/innerWidth,(box.top+box.height*y)/innerHeight]; };

    // The moonlight over a picture, and the light that takes it away from one point.
    function dusk(shot, spot, light) {
        const sheet = document.createElement('canvas'), ctx = sheet.getContext?.('2d');
        if (!ctx) return null;
        sheet.className = 'page-dusk';
        sheet.setAttribute('aria-hidden','true');
        const W = shot.clientWidth || 1, H = shot.clientHeight || 1, k = Math.sqrt(16000/(W*H));
        const w = sheet.width = Math.max(8,Math.round(W*k)), h = sheet.height = Math.max(8,Math.round(H*k));
        const pixels = ctx.createImageData(w,h), ink = pixels.data, way = new Float32Array(w*h), dark = new Float32Array(w*h);
        const box = shot.getBoundingClientRect(), [x0,y0] = spot(), scale = light.high ? light.high*k : h;
        const px = (x0*innerWidth-box.left)*k, py = (y0*innerHeight-box.top)*k;
        let far = 0, frame, start = 0, ended = false;
        for (let y=0,i=0; y<h; y++) for (let x=0; x<w; x++,i++) {
            const dx = (x+.5-px)/scale, dy = (y+.5-py)/scale;
            let d = Math.hypot(dx,dy);
            if (light.rays) {
                // It runs along the points of the star first.
                const turn = 2*Math.atan2(dy,dx);
                d *= 1-.55*Math.max(Math.pow(Math.abs(Math.cos(turn)),16),.7*Math.pow(Math.abs(Math.sin(turn)),16))*Math.exp(-d*2);
            }
            way[i] = d*(1+.10*Math.sin(x*.19+1.3*Math.sin(y*.13))*Math.sin(y*.17+.8));
            far = Math.max(far,way[i]);
            if (light.flame) { const [a,b] = light.flame, u = dx/a, v = (dy+b*.35)/b; dark[i] = Math.exp(-u*u-v*v); }
        }
        // Night, then firelight, then the picture as it was painted.
        const night = light.night || [27,38,60], fire = light.fire || [255,196,136];
        function paint(t) {
            const reach = .1*smooth(t/.12)+(far+.75)*Math.pow(smooth(t),1.25), flutter = 1-.20*(1-t)*(.5+.5*Math.sin(t*47))*smooth(t*8);
            const lift = 1-smooth(t/.10);
            for (let i=0,n=0; i<way.length; i++,n+=4) {
                const near = (reach-way[i])/.75, a = smooth(near*1.7)*flutter, b = smooth(near-.12)*(.72+.28*t), hide = 1-.94*dark[i]*lift;
                for (let c=0; c<3; c++) ink[n+c] = hide*(night[c]*(1-a)+a*(fire[c]*(1-b)+255*b));
                ink[n+3] = 255;
            }
            ctx.putImageData(pixels,0,0);
        }
        paint(0);
        // It lies on the picture alone, under the words.
        shot.classList.add('in-dusk');
        shot.append(sheet);
        const lasts = light.lasts || 1250;
        const late = setTimeout(end,6000);
        function end() { ended = true; cancelAnimationFrame(frame); clearTimeout(late); sheet.remove(); shot.classList.remove('in-dusk'); }
        const step = now => {
            if (ended) return;
            const t = Math.max(0,now-start)/lasts;
            if (t >= 1) return end();
            paint(t);
            frame = requestAnimationFrame(step);
        };
        return {strike() { if (!start) { start = performance.now(); step(start); } }, end};
    }

    let task, last;
    const goalOf = hash => { try { return hash.length > 1 && document.getElementById(decodeURIComponent(hash.slice(1))) || null; } catch { return null; } };
    // Where the spark goes on this page, and what happens there.
    function errand(target) {
        task?.done();
        const picture = document.querySelector('.setting'), print = picture?.querySelector('img');
        const plate = lights[picture?.dataset.plate], began = performance.now();
        let made = null, struck = false;
        const job = {
            spot: () => null,
            // It waits for a picture that is still on its way, though not for long.
            wait: () => false,
            strike() { if (!struck) { struck = true; made?.strike(); } },
            done() { job.strike(); made?.end(); if (task === job) task = null; }
        };
        const patient = test => () => !test() && performance.now()-began < 1900;
        if (plate && print) {
            const wide = +print.getAttribute('width') || 1672, high = +print.getAttribute('height') || 941;
            const at = (x,y) => {
                const box = print.getBoundingClientRect(), place = getComputedStyle(print).objectPosition.split(' ').map(parseFloat), scale = Math.max(print.offsetWidth/wide,print.offsetHeight/high);
                return [(box.left+(print.offsetWidth-wide*scale)*place[0]/100+wide*scale*x)/innerWidth,(box.top+(print.offsetHeight-high*scale)*place[1]/100+high*scale*y)/innerHeight,high*scale];
            };
            job.spot = () => at(...plate.at);
            if (!inside(job.spot())) return null;
            if (plate.falls) job.fall = plate.falls*job.spot()[2]/innerHeight;
            if (plate.own) {
                // The canal lights its own lamps, from this lantern on.
                window.pageDust.lamp = {lit:0};
                made = {strike() { window.pageDust.lamp.lit = performance.now(); }, end() {}};
                job.wait = patient(() => picture.classList.contains('alive') || picture.classList.contains('plain'));
            } else {
                made = dusk(picture,job.spot,{...plate,high:job.spot()[2]});
                job.wait = patient(() => print.complete && print.naturalWidth);
            }
        } else if (picture && document.querySelector('.way > .polestar')) {
            // Off course: the spark is the star that still points north.
            const star = document.querySelector('.way > .polestar');
            job.spot = () => middle(star);
            if (!inside(job.spot())) return null;
            const veil = dusk(picture,job.spot,{high:innerHeight,fire:[206,214,240]});
            star.classList.add('star-waits');
            made = {strike() { star.classList.replace('star-waits','star-lit'); veil?.strike(); }, end() { veil?.end(); }};
        } else if (target?.id === 'what-we-do') {
            // The lamp in the window across the court. Its light is on her face.
            const shot = target.querySelector('.cloister-pair > .shot > picture img'), lamp = target.querySelector('.lamp');
            if (!shot || !lamp) return null;
            job.spot = () => { const box = shot.getBoundingClientRect(), k = box.width/1672; return [(box.left+888*k)/innerWidth,(box.top+(731+369)*k)/innerHeight]; };
            if (!inside(job.spot())) return null;
            lamp.classList.add('lamp-waits');
            made = {strike() { lamp.classList.remove('lamp-waits'); lamp.classList.add('lamp-comes'); setTimeout(() => lamp.classList.remove('lamp-comes'),1500); }, end() { lamp.classList.remove('lamp-waits'); }};
        } else if (target?.id === 'reader') {
            // The reader waits on its pillar in the dark, still without a card. The star
            // of the card is the spark itself, so it stays there.
            const desk = target.querySelector('.terminal'), gate = target.querySelector('.gate.built');
            if (!desk?.offsetWidth) return null;
            const sun = middle(desk,.4287,.4088);
            if (!inside(sun)) return null;
            job.home = true;
            job.spot = () => place() || middle(desk,.4287,.4088);
            const veil = gate && dusk(gate,() => sun,{high:innerHeight*1.1,lasts:1350,night:[74,98,142]});
            desk.classList.add('stands','desk-waits');
            const watch = setInterval(() => {
                if (!desk.matches('.lit,.printed') && performance.now()-began < 6000) return;
                clearInterval(watch);
                setTimeout(() => desk.classList.remove('stands'),320);
            },60);
            const wake = () => { if (desk.classList.contains('desk-waits')) { desk.classList.replace('desk-waits','desk-comes'); setTimeout(() => desk.classList.remove('desk-comes'),1200); } };
            made = {strike() { wake(); veil?.strike(); }, end() { desk.classList.remove('desk-waits'); veil?.end(); }};
        } else if (target?.id === 'built-for') {
            // The candle beside the mask, which has been taken off.
            const shot = target.querySelector(':scope > .shot'), print = shot?.querySelector('picture img');
            if (!print?.offsetWidth) return null;
            job.spot = () => { const box = print.getBoundingClientRect(); return [(box.left+box.width*.9379)/innerWidth,(box.top+box.width*.505)/innerHeight]; };
            if (!inside(job.spot())) return null;
            const part = print.offsetWidth/innerHeight;
            made = dusk(shot,job.spot,{high:innerHeight,flame:[.0165*part,.040*part]});
            job.wait = patient(() => print.complete && print.naturalWidth);
        } else if (root.classList.contains('night') && (!target || target.id === 'hero') && scrollY < 4) {
            // The star on the card. The nave comes up behind it.
            const stage = document.getElementById('stage'), nave = document.querySelector('.hero > .shot');
            if (!stage || !nave || !root.classList.contains('pre-done')) return null;
            job.spot = () => middle(stage,.737,.418);
            if (!inside(job.spot())) return null;
            const veil = dusk(nave,job.spot,{high:innerHeight*1.1,lasts:1400});
            stage.classList.add('card-waits');
            made = {strike() { stage.classList.remove('card-waits'); stage.classList.add('card-comes'); setTimeout(() => stage.classList.remove('card-comes'),1100); veil?.strike(); }, end() { stage.classList.remove('card-waits'); veil?.end(); }};
        } else return null;
        return task = job;
    }

    // The doors and the reader are built when a visitor comes to them. The dark waits
    // for these two, though not for long, so that nothing is missing once it lifts.
    function built(goal) {
        if (!root.classList.contains('night')) return true;
        if (window.polarisPassage?.ready?.() === false) return false;
        const desk = goal?.id === 'reader' && goal.querySelector('.terminal');
        return !desk || desk.classList.contains('printed') || !!goal.querySelector('.gate.built') && !!desk.querySelector('img.bare') || !goal.offsetHeight;
    }

    // The certifications open as a room of their own, above everything else on the
    // page. What has to be seen there goes up with them.
    const room = () => document.querySelector('dialog[open]');
    function lift(node) {
        if (node.popover || !node.showPopover || !room()) return;
        try { node.popover = 'manual'; node.showPopover(); } catch { /* It stays below. */ }
    }

    // The home page has this spark in its story. There it goes back to its place.
    function place() {
        for (const guide of (room() || document).querySelectorAll('.guide')) {
            const north = guide.querySelector('.north');
            if (!north || !(+getComputedStyle(guide).opacity > .04)) continue;
            const box = north.getBoundingClientRect(), x = (box.left+box.width/2)/innerWidth, y = (box.top+box.height/2)/innerHeight;
            if (box.width && x > 0 && x < 1 && y > 0 && y < 1) return [x,y];
        }
        return null;
    }

    // The one spark. It is drawn once and then only moved.
    const size = 320;
    function spark() {
        const body = document.createElement('div'), canvas = document.createElement('canvas');
        const ctx = canvas.getContext?.('2d'), k = Math.min(2,devicePixelRatio || 1), c = size*k/2;
        if (!ctx) return null;
        body.className = 'page-spark';
        body.setAttribute('aria-hidden','true');
        canvas.width = canvas.height = size*k;
        const round = (r,stops) => {
            const g = ctx.createRadialGradient(c,c,0,c,c,r*k);
            for (const [at,tone] of stops) g.addColorStop(at,tone);
            ctx.fillStyle = g;
            ctx.fillRect(0,0,2*c,2*c);
        };
        round(160,[[0,'#ffd08a3d'],[.2,'#f7b66b2b'],[.42,'#f0a85417'],[.68,'#d9843b08'],[1,'#d9843b00']]);
        round(30,[[0,'#ffc87499'],[.3,'#ffb45a3d'],[1,'#ffb45a00']]);
        for (const [length,turn] of [[42,0],[42,Math.PI],[50,Math.PI/2],[50,-Math.PI/2]]) {
            const g = ctx.createLinearGradient(0,0,length*k,0);
            g.addColorStop(0,'#fff3d8');g.addColorStop(.25,'#ffe2ac99');g.addColorStop(1,'#ffc87400');
            ctx.save();
            ctx.translate(c,c);
            ctx.rotate(turn);
            ctx.fillStyle = g;
            ctx.beginPath();
            ctx.moveTo(0,-1.5*k);
            ctx.quadraticCurveTo(length*.2*k,-.45*k,length*k,0);
            ctx.quadraticCurveTo(length*.2*k,.45*k,0,1.5*k);
            ctx.fill();
            ctx.restore();
        }
        round(6.5,[[0,'#fffdf6'],[.42,'#fff6e0'],[.7,'#ffe3b08c'],[1,'#ffd28a00']]);
        body.append(canvas);
        const echoes = Array.from({length:6},(_,i) => {
            const echo = document.createElement('i');
            echo.style.opacity = 0;
            body.prepend(echo);
            return {echo,late:22+i*20,part:.42*(1-i/7)};
        });
        const at = {x:.5,y:.5};
        let frame;
        const move = (node,x,y,scale) => { node.style.transform = `translate(${(x*innerWidth-size/2).toFixed(2)}px,${(y*innerHeight-size/2).toFixed(2)}px) scale(${scale.toFixed(3)})`; };
        function show(x,y,scale,opacity) {
            at.x = x;at.y = y;
            lift(body);
            move(canvas,x,y,scale);
            canvas.style.opacity = opacity.toFixed(3);
        }
        const ease = x => x <= 0 ? 0 : x >= 1 ? 1 : x*x*(3-2*x);
        const star = {
            body, at, flying:false,
            rest(x,y) {
                cancelAnimationFrame(frame);
                star.flying = false;
                root.classList.remove('spark-coming');
                for (const {echo} of echoes) echo.style.opacity = 0;
                show(x,y,.4,0);
            },
            // The light of the page comes together here while the dark closes.
            gather(amount) { show(at.x,at.y,.3+.75*ease(amount/.8)-.05*ease((amount-.8)/.2),ease(amount/.24)); },
            wait(time) { show(at.x,at.y,1+.07*Math.sin(time*.006),1); },
            path(to) {
                const from = [at.x,at.y], w = innerWidth, h = innerHeight;
                const end = to || [from[0],from[1]-.022];
                const dx = (end[0]-from[0])*w, dy = (end[1]-from[1])*h, far = Math.hypot(dx,dy);
                // It leaves in an arc over the straight way, as a thrown light does.
                const lift = to ? Math.min(.2*far,.16*h) : 0, mid = [(from[0]+end[0])/2,(from[1]+end[1])/2-lift/h];
                return u => { const v = 1-u; return [v*v*from[0]+2*v*u*mid[0]+u*u*end[0],v*v*from[1]+2*v*u*mid[1]+u*u*end[1]]; };
            },
            // It goes on over the open page and is taken in by the light it was sent to.
            // Where the story has a place of its own for it, it looks for that at first.
            // Some scenes are still being set up when a page opens: `seek` asks again.
            fly(job, look = 0, seek, title) {
                const born = performance.now();
                // First to the title of the page. It is the pen that writes its first letter.
                let come = title && star.path(title.spot()), wrote = 0;
                let way, goal, start, time, after, landed = 0, home = false;
                star.flying = true;
                star.job = job;
                star.title = title;
                const leave = end => {
                    goal = end;
                    way = star.path(goal);
                    start = performance.now();
                    time = goal ? 580 : 380;
                    after = goal && !home && !job?.home ? job?.fall ? 430 : 300 : 0;
                    if (goal && job?.home) root.classList.add('spark-coming');
                };
                // Quick off the mark and gentle on arrival, ahead of the light it brings.
                const pace = t => 1-Math.pow(1-Math.min(1,t/time),2.3);
                const step = now => {
                    if (!star.flying) return;
                    if (title) {
                        const t = now-born;
                        if (t < 300) { const k = ease(t/300), [x,y] = come(1-(1-t/300)**2); show(x,y,1-.5*k,1); frame = requestAnimationFrame(step); return; }
                        wrote ||= now;
                        const done = Math.min(1,(now-wrote)/title.time);
                        title.write(done);
                        show(...title.spot(),.5+.08*Math.sin(now*.012),1);
                        if (done < 1) { frame = requestAnimationFrame(step); return; }
                        title.dry();
                        title = star.title = null;
                    }
                    if (!way && !job && look && (job = seek?.())) star.job = job;
                    const own = look && !job ? place() : null;
                    if (!way) {
                        if (job) leave(job.spot());
                        else if (own) { home = true; root.classList.add('spark-coming'); leave(own); }
                        else if (now-born < look) { star.wait(now-born); frame = requestAnimationFrame(step); return; }
                        else leave(null);
                    }
                    if (home && own) [goal[0],goal[1]] = own;
                    if (job) [goal[0],goal[1]] = job.spot();
                    const t = Math.max(0,now-start), [x,y] = way(pace(t));
                    if (job && t >= time && !landed) {
                        if (job.wait()) { star.wait(t-time); at.x = x; at.y = y; for (const {echo} of echoes) echo.style.opacity = 0; frame = requestAnimationFrame(step); return; }
                        landed = now;
                        job.strike();
                    }
                    const since = job ? landed ? now-landed : 0 : Math.max(0,t-time);
                    if (since > after || !job && t >= time+after) return star.end();
                    const over = after ? since/after : 0, fade = goal ? 1-ease(job?.fall ? (over-.45)/.55 : over) : 1-ease(t/time);
                    const drop = job?.fall ? job.fall*over*over : 0;
                    show(x,y+drop,1+(goal ? job?.fall ? -.35*over : .55*ease(over) : .5*t/time),fade);
                    if (goal) for (const {echo,late,part} of echoes) {
                        const [ex,ey] = way(pace(Math.max(0,t-late)));
                        move(echo,ex,ey,.34*part/.42+.1);
                        echo.style.opacity = landed ? 0 : (part*ease(t/140)*fade*Math.min(1,Math.hypot((ex-x)*innerWidth,(ey-y)*innerHeight)/14)).toFixed(3);
                    }
                    frame = requestAnimationFrame(step);
                };
                step(born);
            },
            end() { cancelAnimationFrame(frame);star.flying = false;star.title?.done();star.title = null;star.job?.strike();root.classList.remove('spark-coming');body.remove(); }
        };
        return star;
    }

    // The dark itself: a small sheet of smoke, drawn soft and stretched over the
    // window. It closes in on the spark from every edge and opens again along
    // the way that the spark takes. No image capture, no filters.
    function layer(from) {
        const sheet = document.createElement('canvas');
        const ctx = sheet.getContext?.('2d');
        if (!ctx) return null;
        sheet.className = 'page-dust';
        sheet.setAttribute('aria-hidden', 'true');
        const W = innerWidth || 1, H = innerHeight || 1, k = Math.sqrt(30000/(W*H));
        const w = sheet.width = Math.max(8,Math.round(W*k)), h = sheet.height = Math.max(8,Math.round(H*k));
        const cells = w*h, pixels = ctx.createImageData(w,h), ink = pixels.data;
        const smoke = new Float32Array(cells), order = new Float32Array(cells), glow = new Float32Array(cells), ember = new Float32Array(cells);
        const ground = [5,7,11], soft = .36;
        let seed = 4711, opening = null;
        const grain = () => (seed = (Math.imul(1664525,seed)+1013904223) >>> 0)/4294967296;
        // Smoke has long curls and short ones.
        for (const [step,part] of [[Math.max(w,h)/5,.62],[Math.max(w,h)/11,.30],[Math.max(w,h)/26,.14]]) {
            const cols = Math.ceil(w/step)+2, knots = Float32Array.from({length:cols*(Math.ceil(h/step)+2)},() => 2*grain()-1);
            for (let y=0,i=0; y<h; y++) {
                const v = y/step, j = Math.floor(v), b = (v-j)*(v-j)*(3-2*(v-j));
                for (let x=0; x<w; x++,i++) {
                    const u = x/step, n = Math.floor(u), a = (u-n)*(u-n)*(3-2*(u-n)), q = j*cols+n;
                    smoke[i] += part*((knots[q]*(1-a)+knots[q+1]*a)*(1-b)+(knots[q+cols]*(1-a)+knots[q+cols+1]*a)*b);
                }
            }
        }
        // A little grain keeps the dark from showing its steps.
        const speck = Float32Array.from({length:1024},() => grain()-.5);
        const clamp = x => x < 0 ? 0 : x > 1 ? 1 : x;
        function close([cx,cy]) {
            const px = cx*w, py = cy*h, near = .62*Math.min(w,h);
            for (let y=0,i=0; y<h; y++) for (let x=0; x<w; x++,i++) {
                const dx = x+.5-px, dy = y+.5-py, far = Math.hypot(dx,dy);
                // Round about the spark, and on time at all four edges.
                const ex = Math.abs(dx)/(dx < 0 ? Math.max(px,.12*w) : Math.max(w-px,.12*w)), ey = Math.abs(dy)/(dy < 0 ? Math.max(py,.16*h) : Math.max(h-py,.16*h));
                const edge = Math.pow(ex*ex*Math.sqrt(ex)+ey*ey*Math.sqrt(ey),.4), t = clamp(edge/.8), mix = t*t*(3-2*t);
                const d = far/near*.8*(1-mix)+edge*mix;
                order[i] = clamp(1-.86*d-.30*smoke[i]*clamp(.25+d));
                glow[i] = ember[i] = Math.exp(-2.3*far/near);
            }
            opening = false;
        }
        function open(way) {
            const steps = 8, legs = Array.from({length:steps},(_,s) => {
                const [x,y] = way(s/steps), [X,Y] = way((s+1)/steps), dx = (X-x)*w, dy = (Y-y)*h;
                return [x*w,y*h,dx,dy,dx*dx+dy*dy || 1];
            });
            let last = 0;
            for (let y=0,i=0; y<h; y++) for (let x=0; x<w; x++,i++) {
                let first = Infinity, close = Infinity;
                for (let s=0; s<steps; s++) {
                    const [a,b,dx,dy,l] = legs[s], px = x+.5-a, py = y+.5-b, t = clamp((px*dx+py*dy)/l);
                    const qx = px-t*dx, qy = py-t*dy, d = Math.sqrt(qx*qx+qy*qy);
                    if (d < close) close = d;
                    if (d+.05*w*(s+t) < first) first = d+.05*w*(s+t);
                }
                order[i] = Math.max(0,first+.17*w*smoke[i]*clamp(.2+3*first/w));
                last = Math.max(last,order[i]);
                glow[i] = Math.exp(-3.6*close/Math.min(w,h));
            }
            for (let i=0; i<cells; i++) order[i] = Math.pow(order[i]/last,.8);
            opening = true;
        }
        close(from);
        function paint(progress) {
            const p = opening ? 1-Math.pow(1-progress,1.2) : .8*progress+.2*progress*progress*(3-2*progress);
            for (let i=0,n=0; i<cells; i++,n+=4) {
                const t = clamp((p*(1+soft)-order[i])/soft), s = t*t*(3-2*t), a = opening ? 1-s : s;
                // The spark lights the smoke that is thin enough to let it through.
                const rim = 4*a*(1-a)*.62*glow[i]+.10*a*ember[i], shake = speck[i&1023];
                ink[n] = ground[0]+221*rim+shake;
                ink[n+1] = ground[1]+138*rim+shake;
                ink[n+2] = ground[2]+58*rim+shake;
                ink[n+3] = 255*a;
            }
            ctx.putImageData(pixels,0,0);
        }
        return {sheet,paint,open,star:spark()};
    }

    // One clock for the menu, section links and both halves of page navigation.
    // The image behind the dark is switched only at full coverage.
    function play({ jump, url, from, incoming = false, fromMenu = false, toggle = false, target }) {
        const previous = active;
        const showMenu = toggle && !fromMenu;
        const visibleMenu = previous ? previous.visibleMenu : fromMenu;
        const reverse = toggle && previous && visibleMenu === showMenu;
        const start = performance.now();
        const first = incoming ? 1 : (previous?.amount || 0);
        const closing = (1-first)*cover;
        const inputs = ['wheel','touchstart','pointerdown','keydown'];
        let frame, timeout, interrupted, covered = incoming, shut = 0, opened = 0;
        previous?.stop(true);
        // There is only one spark. A new way ends the last errand at once.
        if (last?.flying && last !== previous?.film?.star) last.end();
        task?.done();
        const trip = active = {
            film: previous?.film,
            amount: first,
            revealing: incoming || !!previous?.revealing,
            visibleMenu, target, stop
        };

        function stop(keepFilm = false) {
            if (active !== trip) return;
            cancelAnimationFrame(frame);
            clearTimeout(timeout);
            if (target) for (const type of inputs) window.removeEventListener(type,leave,true);
            target?.classList.remove('menu-destination');
            if (!keepFilm) {
                trip.film?.sheet.remove();
                // A spark on its way finishes it over the open page.
                if (!trip.film?.star?.flying) trip.film?.star?.end();
            }
            root.classList.remove('dusting','dust-covered','menu-arriving','menu-departing');
            window.pageDust.destination = null;
            active = null;
        }
        function change(handoff) {
            covered = true;
            trip.visibleMenu = showMenu;
            if (!url) return jump?.();
            if (handoff) {
                try {
                    sessionStorage.setItem(key,JSON.stringify({path:route(url), start:Date.now(), from:trip.film.star ? [trip.film.star.at.x,trip.film.star.at.y] : from}));
                } catch { /* Navigate normally without a handoff. */ }
                // Stay covered until pagehide, with a way out if navigation fails.
                clearTimeout(timeout);
                timeout = setTimeout(stop,patience);
            }
            location.assign(url.href);
        }
        function finish() {
            if (active !== trip) return;
            stop();
            if (!covered && !interrupted && !reverse) change(false);
        }
        function leave(event) {
            if (interrupted || (event.type === 'keydown' && ['Shift','Control','Alt','Meta','Enter'].includes(event.key))) return;
            if ((event.type === 'pointerdown' || event.type === 'touchstart') && event.target.closest?.('a[href]')) return;
            window.pageDust.destination = null;
            if (!trip.amount) return stop();
            interrupted = {at:performance.now(), amount:trip.amount};
        }
        function paint(amount) {
            trip.amount = amount;
            trip.film.paint(trip.revealing ? 1-amount : amount);
            if (!covered || reverse) if (!trip.film.star?.flying) trip.film.star?.gather(amount);
        }
        // The dark lets go of the page where the spark passes.
        function release() {
            const {film} = trip, sent = film.star && (incoming || target) && !showMenu;
            const goal = trip.goal = target || goalOf(location.hash);
            const title = film.star && incoming && !goal ? window.polarisInk?.title() : null;
            const seek = () => errand(goal), job = sent ? seek() : null;
            // The home page behind its closed doors has no use for it yet.
            const story = !job && !showMenu && document.querySelector('.guide') && (!incoming || root.classList.contains('pre-done'));
            trip.revealing = true;
            film.open(film.star ? film.star.path(title?.spot() || job?.spot()) : () => from);
            film.star?.fly(job,!story ? 0 : incoming ? 1400 : 320,sent ? seek : null,title);
        }
        function draw(now) {
            if (reduced.matches) return finish();
            const elapsed = Math.max(0,now-start);
            if (trip.waiting) {
                // The next page is on its way. The spark stays awake.
                trip.film.star?.wait(elapsed);
            } else if (interrupted) {
                const t = Math.max(0,(now-interrupted.at)/130);
                if (t>=1) return stop();
                paint(interrupted.amount*(1-t*t*(3-2*t)));
            } else if (reverse) {
                // A second tap before the cut returns the same way.
                const amount = first-elapsed/(trip.revealing ? reveal : cover);
                if (amount<=0) return stop();
                paint(amount);
            } else if (elapsed < closing) {
                paint(first + elapsed/cover);
            } else {
                if (!covered) {
                    paint(1);
                    root.classList.add('dust-covered');
                    change(true);
                    if (url) trip.waiting = true;
                }
                if (!trip.waiting && !opened) {
                    const first = !shut;
                    shut ||= now;
                    if (!showMenu && now-shut < 900 && !built(target || goalOf(location.hash))) {
                        if (first) {
                            paint(1);
                            clearTimeout(timeout);
                            timeout = setTimeout(finish,900+limit);
                        }
                        trip.film.star?.wait(elapsed);
                    } else {
                        opened = first ? start+closing : now;
                        if (!first) { clearTimeout(timeout); timeout = setTimeout(finish,limit); }
                        release();
                    }
                }
                if (opened) {
                    const t = Math.max(0,now-opened)/reveal;
                    // The certifications rise out of the dark by themselves. It stays
                    // closed behind them, or the scene they lie over would show through.
                    const behind = !trip.film.sheet.popover && (room() || trip.goal?.id === 'testing' && t<.5);
                    if (t>=(behind ? 1.4 : 1)) return stop();
                    paint(behind ? 1 : Math.max(0,1-t));
                }
            }
            frame = requestAnimationFrame(tick);
        }
        function tick(now) {
            if (active !== trip) return;
            try { draw(now); } catch { finish(); }
        }
        try {
            if (reduced.matches) return finish();
            from ||= origin();
            if (!trip.film) {
                trip.film = layer(from);
                if (!trip.film) {
                    const sheet = document.createElement('div');
                    sheet.className = 'page-veil';
                    sheet.setAttribute('aria-hidden','true');
                    trip.film = {sheet, open() { this.up = true; }, paint(p) { sheet.style.opacity = this.up ? 1-p : p; }};
                }
                document.body.append(trip.film.sheet);
                lift(trip.film.sheet);
            }
            if (trip.film.star && !reverse) {
                document.body.append(trip.film.star.body);
                trip.film.star.rest(...from);
                last = trip.film.star;
            }
            root.classList.add('dusting');
            if (visibleMenu && !showMenu) root.classList.add('menu-departing');
            if (!visibleMenu && showMenu) root.classList.add('menu-arriving');
            if (target) {
                window.pageDust.destination = target;
                if (visibleMenu) target.classList.add('menu-destination');
                for (const type of inputs) window.addEventListener(type,leave,{capture:true,passive:true});
            }
            timeout = setTimeout(finish,limit);
            tick(start);
        } catch { finish(); }
    }
    window.pageDust = (target,jump) => play({target,jump});
    window.pageDust.menu = open => play({toggle:true,fromMenu:!open});
    // The certifications are a room of their own, not a place on the page.
    window.pageDust.enter = (link,jump) => play({jump, from:origin(link), fromMenu:!!link.closest?.('#menu')});
    // A resize lets the page measure and place the destination afresh.
    window.pageDust.rest = () => active?.target ? (active.stop(),true) : false;

    // Save the previous entry's scroll position before moving the viewport.
    function arrive(target, hash) {
        // The start of the page is the page itself, and its address says so.
        if (hash === '#hero') hash = '';
        if (location.hash !== hash) {
            try { history[active?.target ? 'replaceState' : 'pushState'](null, '', hash || location.pathname + location.search); } catch { location.hash = hash; }
        }
        if (!target.hasAttribute('tabindex')) {
            target.setAttribute('tabindex', '-1');
            target.addEventListener('blur', () => target.removeAttribute('tabindex'), { once: true });
        }
        target.focus({ preventScroll: true });
    }

    for (const type of ['pagehide', 'popstate']) {
        window.addEventListener(type, () => {
            if (last?.flying) last.end();
            task?.done();
            active?.stop();
        });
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
            arrive(target, url.hash);
            play({target, from:origin(a), fromMenu:!!a.closest?.('#menu'), jump:() => {
                if (goal === undefined) target.scrollIntoView({behavior:'instant'});
                else window.pageDust.move(goal);
            }});
            return;
        }
        if (page(url) === page(location)) return;
        event.preventDefault();
        play({ url, from: origin(a), fromMenu: !!a.closest?.('#menu') });
    });
})();
