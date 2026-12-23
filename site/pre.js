// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const root = document.documentElement.classList;
    const home = !document.currentScript.hasAttribute('data-contact');
    const motion = matchMedia('(prefers-reduced-motion: reduce)');
    let seen = false;

    // The visit marker: the opening plays once per visit. Contact can precede the first opening.
    try {
        seen = (sessionStorage.getItem('plr-pre') || '').startsWith('1');
    } catch {
        seen = true;
    }
    function remember() {
        try {
            sessionStorage.setItem('plr-pre', seen ? '1' : '0');
        } catch { /* The opening can still play on this page. */ }
    }
    window.addEventListener('pageshow', event => {
        if (!event.persisted) return;
        try {
            seen = (sessionStorage.getItem('plr-pre') || '').startsWith('1');
        } catch { /* Keep the in-memory marker. */ }
    });
    if (!home) return;
    // A refresh or a step back returns to a page that has been read. What
    // was on the screen is there at once, without making its entrance again.
    const visit = performance.getEntriesByType?.('navigation')[0]?.type;
    if (visit === 'reload' || visit === 'back_forward') root.add('again');
    const query = new URLSearchParams(location.search);
    const automatic = (!seen || query.has('doors')) &&
        !motion.matches && !location.hash && !navigator.connection?.saveData;
    root.add('js');
    // Without its main script the page is the plain one, with every word in sight.
    document.addEventListener('error', event => {
        if (event.target.matches?.('script[src$="bp.js"]')) root.remove('js');
    }, true);

    // The short opening cues the room and card when the latch releases.
    if (automatic) {
        const controller = new AbortController();
        const { signal } = controller;
        const assets = ['quarter-sawn', 'escutcheon'].map((file, i) => {
            const image = new Image();
            image.fetchPriority = i ? 'auto' : 'high';
            image.src = 'cathedral/' + file + '.webp';
            return image;
        });
        root.add('arriving');
        const hold = 1570, swing = 3000;
        let frame, limit, budget, ended = false;
        const gate = window.polarisDoors = { signal, assets, swing, end: clear };
        function clear(event) {
            if (ended) return;
            ended = true;
            cancelAnimationFrame(frame);
            clearTimeout(limit);
            clearTimeout(budget);
            delete window.polarisDoors;
            // On a slow line, give the bandwidth of doors that will not be
            // seen back to the page behind them.
            if (!root.contains('posed')) for (const image of assets) image.removeAttribute('src');
            function dispose() {
                controller.abort();
                root.remove('arriving', 'posed', 'opening', 'forged');
            }
            // An early scroll or tap keeps its native effect. Return the
            // controls now and let the last visible wood dissolve over them.
            const portal = document.querySelector('.portal');
            if (event && /^(pointerdown|wheel|touchstart|keydown)$/.test(event.type) &&
                portal && root.contains('posed') && !motion.matches && portal.animate) {
                root.add('opening');
                const dissolve = portal.animate([{ opacity: 1 }, { opacity: 0 }], {
                    duration: 185, easing: 'ease-out', fill: 'both'
                });
                dissolve.finished.then(dispose, dispose);
            } else dispose();
            if (event?.type !== 'pagehide' || event.persisted) gate.finish?.();
        }
        // Missing materials or scripts must never hold up the real page.
        limit = setTimeout(clear, 1550);
        for (const name of ['pointerdown', 'wheel', 'keydown', 'touchstart', 'pagehide', 'hashchange']) {
            window.addEventListener(name, clear, { passive: true, capture: true, signal });
        }
        motion.addEventListener('change', clear, { signal });
        const ready = new Promise(resolve => {
            document.addEventListener('DOMContentLoaded', resolve, { once: true });
        });
        ready.then(async () => {
            if (ended || scrollY > 1) return clear();
            const portal = document.querySelector('.portal');
            if (!portal || !gate.exposure) return clear();
            const draw = await Promise.race([
                gate.ready, new Promise(resolve => { budget = setTimeout(resolve, 730); })
            ]);
            if (ended) return;
            const render = draw || await gate.print(portal);
            if (ended) return;
            clearTimeout(limit);
            clearTimeout(budget);
            limit = setTimeout(clear, hold + swing + 920);
            frame = requestAnimationFrame(() => {
                if (ended) return;
                root.toggle('forged', !!draw);
                root.add('posed');
                seen = true;
                remember();
                // Count the hold only after the first closed view has
                // had a frame to reach the screen, even on a cold GPU.
                let start;
                render(-hold/swing, gate.exposure(0));
                function expose(now) {
                    if (ended) return;
                    if (start === undefined) start = now;
                    if (gate.start === undefined && now - start >= hold) {
                        gate.start = now;
                        root.add('opening');
                        gate.release?.(now);
                    }
                    const elapsed = gate.start === undefined ? now - start - hold : now - gate.start;
                    if (elapsed >= swing) return clear();
                    const t = elapsed/swing;
                    gate.camera = gate.exposure(Math.max(0, t));
                    render(t, gate.camera);
                    frame = requestAnimationFrame(expose);
                }
                frame = requestAnimationFrame(expose);
            });
        }).catch(clear);
    }
    document.addEventListener('plr-open', () => {
        seen = true;
        remember();
    }, { once: true });
})();
