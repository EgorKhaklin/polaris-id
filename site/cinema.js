// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const root = document.documentElement;
    const base = new URL('cathedral/', document.currentScript.src);
    const upright = matchMedia('(max-width: 599.98px), (max-aspect-ratio: 1/1)');
    const quiet = matchMedia('(prefers-reduced-motion: reduce)');
    const shots = [...document.querySelectorAll('.shot')];
    const visible = new Map();
    const nearby = new Set();
    const loaded = new WeakMap();
    let ready = false;

    function load(shot) {
        const plate = shot.dataset.plate;
        const portrait = { nave: 'portrait' };
        const name = (upright.matches && portrait[plate]) || plate;
        const moving = !quiet.matches;
        const version = name + moving;
        const previous = loaded.get(shot);
        if (previous?.version === version) return previous.ready;
        const pending = { version };
        loaded.set(shot, pending);
        const pictures = [];
        const decodes = [];
        // Each end of the fade already contains the stone, both banks and the flame tips.
        for (const bank of moving ? ['west', 'east'] : ['']) {
            const file = bank ? name + '-' + bank : name;
            const picture = document.createElement('picture');
            const source = document.createElement('source');
            source.type = 'image/avif';
            source.srcset = new URL(file + '.avif', base).href;
            const image = new Image();
            image.decoding = 'async';
            image.alt = '';
            image.className = bank === 'east' ? 'east' : bank ? 'print west' : 'print';
            if (plate === 'nave') image.fetchPriority = 'high';
            else if (bank === 'east') image.fetchPriority = 'low';
            picture.append(source, image);
            pictures.push(picture);
            image.src = new URL(file + '.webp', base);
            decodes.push(image.decode());
        }
        // Commit both banks together. A slow orientation change must never clear
        // the old print or replace a newer request. Keep the proof on failure.
        pending.ready = Promise.all(decodes).then(() => {
            if (loaded.get(shot) !== pending) return false;
            const old = [...shot.children];
            for (const picture of pictures) picture.lastElementChild.classList.add('exposed');
            shot.append(...pictures);
            const clear = () => old.forEach(picture => picture.remove());
            if (quiet.matches || root.classList.contains('lock')) clear();
            else {
                const fade = pictures[0].lastElementChild.animate(
                    [{ opacity: 0 }, { opacity: 1 }], { duration: 850, easing: 'ease-in-out' });
                fade.finished.then(clear, clear);
            }
            return true;
        }, () => false);
        return pending.ready;
    }

    function render() {
        const menu = root.classList.contains('menu-open');
        root.classList.toggle('sleeping', document.hidden);
        // Leave the opening's candlelight running until the first observer
        // sample. Clearing 'entered' even for one paint restarts the fade at 0.
        if (!ready || (nave && !visible.has(nave))) return;
        let current = null;
        let most = 0;
        for (const shot of shots) {
            const inMenu = shot.parentElement.id === 'menu';
            const height = visible.get(shot) || 0;
            if (!document.hidden && (inMenu ? menu : nearby.has(shot) || height)) {
                shot.classList.add('develop');
                load(shot);
            }
            // A body background continues behind the opaque contact footer.
            const area = shot.parentElement === document.body ? Math.min(height, innerHeight / 2) : height;
            if (!document.hidden && !quiet.matches && inMenu === menu && area > most) {
                current = shot;
                most = area;
            }
            shot.classList.toggle('entered', height > 0 && !quiet.matches);
        }
        for (const shot of shots) {
            shot.classList.toggle('running', shot === current);
        }
    }
    function observe() {
        if (!('IntersectionObserver' in window)) {
            const measure = () => {
                for (const shot of shots) {
                    const rect = shot.getBoundingClientRect();
                    visible.set(shot, Math.max(0, Math.min(rect.bottom, innerHeight) - Math.max(rect.top, 0)));
                }
                render();
            };
            window.addEventListener('scroll', measure, { passive: true });
            window.addEventListener('resize', measure);
            measure();
            return;
        }
        const viewport = new IntersectionObserver(entries => {
            for (const entry of entries) {
                visible.set(entry.target, entry.intersectionRect.height);
            }
            render();
        }, { threshold: [0, .001, .25, .5, .75, 1] });
        const preload = new IntersectionObserver(entries => {
            for (const entry of entries) {
                if (entry.isIntersecting) nearby.add(entry.target);
                else nearby.delete(entry.target);
            }
            render();
        }, { rootMargin: '640px 0px' });
        for (const shot of shots) {
            viewport.observe(shot);
            preload.observe(shot);
        }
    }
    function paper() {
        // The small print reserves its own column. Keep it if the engraving fails.
        const plate = document.querySelector('.armillary');
        if (plate) {
            const develop = () => {
                const print = new Image();
                print.fetchPriority = 'low';
                print.src = new URL('armillary.webp', base);
                print.decode().then(() => { plate.src = print.src; }, () => {});
            };
            if (plate.complete) develop();
            else plate.addEventListener('load', develop, { once: true });
        }
        const sheets = document.querySelectorAll('.paper');
        if (!sheets.length) return;
        if (!('IntersectionObserver' in window)) {
            for (const sheet of sheets) sheet.classList.add('develop');
            return;
        }
        const observer = new IntersectionObserver(entries => {
            for (const entry of entries) {
                if (!entry.isIntersecting) continue;
                entry.target.classList.add('develop');
                observer.unobserve(entry.target);
            }
        }, { rootMargin: '640px 0px' });
        for (const sheet of sheets) observer.observe(sheet);
        const gilt = new IntersectionObserver(entries => {
            for (const entry of entries) {
                entry.target.classList.toggle('visible-rule', entry.isIntersecting);
                if (entry.isIntersecting) entry.target.classList.add('glint');
            }
        });
        for (const rule of document.querySelectorAll('.proof,.steps')) gilt.observe(rule);
    }
    function begin() {
        requestAnimationFrame(() => requestAnimationFrame(() => {
            ready = true;
            observe();
            paper();
            render();
        }));
    }
    const nave = document.querySelector('.hero .shot');
    if (nave) {
        // bp.js owns the clock. Load just the nave behind the closed doors and
        // start the candlelight at the reveal. Hold all other plates until rest.
        document.addEventListener('plr-prepare', event => {
            event.detail.push(load(nave));
        }, { once: true });
        document.addEventListener('plr-revealed', () => {
            if (!quiet.matches) nave.classList.add('entered', 'running');
        }, { once: true });
        document.addEventListener('plr-settled', begin, { once: true });
    } else begin();
    if (document.getElementById('menu')) {
        new MutationObserver(render).observe(document.getElementById('menu-btn'), { attributes: true, attributeFilter: ['aria-expanded'] });
    }
    document.addEventListener('visibilitychange', render);
    quiet.addEventListener('change', render);
    upright.addEventListener('change', render);
    render();
})();
