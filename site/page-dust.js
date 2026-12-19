// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const root = document.documentElement;
    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    const key = 'plr-page-dust';
    const cover = 400, hold = 100, reveal = 500, limit = 1100;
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
        if (flag && flag.path === route(location) && age >= 0 && age < limit && !reduced.matches) {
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

    // Smooth noise at two wavelengths bends each front into lobes. Independent
    // scatter at the scale of a single cell breaks loose flecks off the edge.
    function noise(cols, rows, span) {
        const stride = Math.ceil(cols / span) + 1;
        const grid = Float32Array.from({ length: stride * (Math.ceil(rows / span) + 1) }, () => Math.random() - .5);
        function mix(a, b, t) { return a + (b - a) * t * t * (3 - 2 * t); }
        return (x, y) => {
            const u = x / span, v = y / span;
            const i = Math.floor(v) * stride + Math.floor(u);
            const a = mix(grid[i], grid[i + 1], u % 1);
            const b = mix(grid[i + stride], grid[i + stride + 1], u % 1);
            return mix(a, b, v % 1);
        };
    }

    function field(cols, rows) {
        const wide = cols >= rows;
        const seeds = [];
        for (let i = 0; i < 6; i++) {
            const u = (i % 3 + .15 + Math.random() * .7) / 3;
            const v = (Math.floor(i / 3) + .1 + Math.random() * .8) / 2;
            const angle = Math.random() * Math.PI;
            seeds.push({ x: cols * (wide ? u : v), y: rows * (wide ? v : u),
                cos: Math.cos(angle), sin: Math.sin(angle) });
        }
        const span = Math.sqrt(cols * rows / seeds.length);
        const broad = noise(cols, rows, span * .52);
        const fine = noise(cols, rows, span * .18);
        const times = new Float32Array(cols * rows);
        let near = Infinity, far = -Infinity;
        for (let y = 0; y < rows; y++) {
            for (let x = 0; x < cols; x++) {
                let distance = Infinity;
                for (const seed of seeds) {
                    const dx = x - seed.x, dy = y - seed.y;
                    const a = dx * seed.cos + dy * seed.sin;
                    const b = dy * seed.cos - dx * seed.sin;
                    distance = Math.min(distance, a * a * .55 + b * b * 1.65);
                }
                const time = Math.sqrt(distance) + span * (.36 * broad(x, y) + .14 * fine(x, y))
                    + 4 * (Math.random() - .5);
                times[y * cols + x] = time;
                near = Math.min(near, time);
                far = Math.max(far, time);
            }
        }
        // Blend distance with area reached. A far corner should not take up
        // the last third of the animation while most of the screen sits still.
        const order = Array.from(times.keys()).sort((a, b) => times[a] - times[b]);
        order.forEach((i, rank) => {
            const distance = (times[i] - near) / (far - near || 1);
            times[i] = (distance + Math.sqrt(rank / (times.length - 1 || 1))) / 2;
        });
        return times;
    }

    function layer(target) {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        if (!ctx) return null;
        canvas.className = 'page-dust';
        canvas.setAttribute('aria-hidden', 'true');
        const scale = Math.min(2, devicePixelRatio || 1);
        canvas.width = Math.ceil(innerWidth * scale);
        canvas.height = Math.ceil(innerHeight * scale);
        const size = Math.round(Math.max(12, innerWidth / 72) * scale);
        const cols = Math.ceil(canvas.width / size), rows = Math.ceil(canvas.height / size);
        const stroke = Math.max(1, Math.round(scale));
        const mid = Math.round((size - stroke) / 2);
        const style = getComputedStyle(root);
        const color = name => style.getPropertyValue('--' + name).trim();
        const paper = target?.classList.contains('paper');
        const ground = color('nave-ground'), gold = color('gold');
        const face = paper ? color('paper') : ground;
        const ink = color(paper ? 'paper-ink' : 'nave-ink');
        let times, states;

        function reset(opening) {
            times = field(cols, rows);
            states = new Uint8Array(times.length);
            if (opening) {
                ctx.fillStyle = ground;
                ctx.fillRect(0, 0, canvas.width, canvas.height);
            }
        }

        // Each square changes twice. Its leading edge carries a small plus,
        // then it settles to solid ground or opens onto the actual page.
        function paint(progress, opening) {
            for (let i = 0; i < times.length; i++) {
                if (states[i] === 2) continue;
                const age = progress - times[i] * .89;
                const next = age >= .11 ? 2 : age >= 0 ? 1 : 0;
                if (states[i] === next) continue;
                states[i] = next;
                const x = i % cols * size, y = Math.floor(i / cols) * size;
                if (opening && next === 2) {
                    ctx.clearRect(x, y, size, size);
                    continue;
                }
                ctx.fillStyle = opening ? face : ground;
                ctx.fillRect(x, y, size, size);
                if (next === 1) {
                    const arm = Math.round(size * (.12 + .09 * Math.random()));
                    ctx.fillStyle = opening ? ink : gold;
                    ctx.fillRect(x + mid - arm, y + mid, stroke + 2 * arm, stroke);
                    ctx.fillRect(x + mid, y + mid - arm, stroke, stroke + 2 * arm);
                }
            }
        }
        return { canvas, reset, paint };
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
                dust.reset(true);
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
            dust = layer(target);
            if (!dust) return finish();
            dust.reset(incoming);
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
