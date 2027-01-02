// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const root = document.documentElement;
    const back = ['reload', 'back_forward'].includes(performance.getEntriesByType('navigation')[0]?.type);
    const base = new URL('cathedral/', document.currentScript.src);
    const upright = matchMedia('(max-width: 599.98px), (max-aspect-ratio: 1/1)');
    const quiet = matchMedia('(prefers-reduced-motion: reduce)');
    const shots = [...document.querySelectorAll('.shot')];
    const visible = new Set();
    let sampled = false;
    const nearby = new Set();
    const loaded = new WeakMap();
    const arrive = image => window.PolarisGL ? window.PolarisGL.arrive(image) : image.decode();
    let ready = false;
    // A photograph that was replaced under its own name has a new address, so
    // that a browser which still keeps the earlier one asks again.
    const edition = name => name === 'cloister-court' ? '?5' : ['athena','athena-dusk','masque-tall','take/vault','take/vault-tall'].includes(name) ? '?2' : '';

    function load(shot) {
        const plate = shot.dataset.plate;
        if (plate === 'nave' && shot.closest('.hero')) {
            const frame = shot.querySelector('.print');
            return frame.decode().then(() => true, () => false);
        }
        const portrait = { nave: 'portrait' };
        const inMenu = shot.parentElement.id === 'menu';
        const whole = { masque: 'masque-tall', ribs: inMenu ? 'take/vault' : 'take/vault-tall', cloister: 'cloister-court', floor: 'floor-court' };
        // The statue waits in the dark for the lamp, and is lit where nothing moves.
        if (!quiet.matches) whole.athena = 'athena-dusk';
        const name = (upright.matches && portrait[plate]) || whole[plate] || plate;
        const single = inMenu || ['take/vault-tall','cloister-court','masque-tall','athena','athena-dusk','floor-court'].includes(name);
        const moving = !quiet.matches && !single;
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
            // The court and its floor are kept in one form only.
            if (!file.endsWith('-court') && !file.startsWith('take/')) source.srcset = new URL(file + '.avif' + edition(file), base).href;
            const image = new Image();
            image.decoding = 'async';
            image.alt = '';
            image.className = bank === 'east' ? 'east' : bank ? 'print west' : 'print';
            if (plate === 'nave') image.fetchPriority = 'high';
            else if (bank === 'east') image.fetchPriority = 'low';
            if (source.srcset) picture.append(source);
            picture.append(image);
            pictures.push(picture);
            image.src = new URL(file + '.webp' + edition(file), base);
            decodes.push(arrive(image));
        }
        // The mask and the wood around it once more, closer up. The edges melt into the photograph.
        if (name === 'masque-tall') {
            const picture = document.createElement('picture'), near = new Image();
            near.decoding = 'async';
            near.alt = '';
            near.className = 'closer';
            picture.append(near);
            near.src = new URL('masque-near.webp?2', base);
            pictures.push(picture);
            decodes.push(arrive(near).catch(() => {}));
        }
        // What the great arch of the last scene shows, twice as fine as the wall around it.
        if (name === 'cloister-court' && shot.closest('#close')) {
            const picture = document.createElement('picture'), garden = new Image();
            garden.decoding = 'async';
            garden.alt = '';
            garden.className = 'closer';
            picture.append(garden);
            garden.src = new URL('cloister-garden.webp?2', base);
            pictures.push(picture);
            decodes.push(arrive(garden).catch(() => {}));
        }
        // The mask lies in moonlight until its candle is lit.
        const unlit = plate === 'masque' && !quiet.matches ? new Image() : null;
        if (unlit) {
            unlit.src = new URL('masque-unlit.webp?3', base);
            decodes.push(arrive(unlit).catch(() => {}));
        }
        // Commit both banks together. A slow orientation change must never clear
        // the old print or replace a newer request. Keep the proof on failure.
        pending.ready = Promise.all(decodes).then(() => {
            if (loaded.get(shot) !== pending) return false;
            shot.classList.remove('print-failed');
            const old = [...shot.children];
            for (const picture of pictures) picture.lastElementChild.classList.add('exposed');
            shot.append(...pictures);
            previous?.air?.disconnect();
            if (single && !inMenu) pending.air = window.polarisAir?.(shot, plate, false, unlit);
            // Let the lamp develop with the photograph, even on a first visit.
            if (name === 'athena-dusk') lamp(pictures[0]);
            const clear = () => old.forEach(picture => picture.remove());
            if (quiet.matches || !visible.has(shot) || back && performance.now() < 3500) clear();
            else {
                const [fade] = [pictures[0], ...pictures.filter(picture => picture.querySelector('.closer'))].map(picture => picture.lastElementChild.animate(
                    [{ opacity: 0 }, { opacity: 1 }], { duration: 850, easing: 'ease-in-out' }));
                fade.finished.then(clear, clear);
            }
            return true;
        }, () => {
            if (loaded.get(shot) === pending) {
                shot.classList.add('print-failed');
                if (previous) loaded.set(shot, previous);
                else loaded.delete(shot);
            }
            return false;
        });
        return pending.ready;
    }

    // The light of the lamp that is carried past her. concert.css moves it with the page.
    function lamp(print) {
        const light = document.createElement('div'), pool = document.createElement('div');
        light.className = 'lamp';
        pool.className = 'pool';
        const picture = document.createElement('picture'), source = document.createElement('source'), image = new Image();
        source.type = 'image/avif';
        source.srcset = new URL('lamp.avif?2', base).href;
        image.decoding = 'async';
        image.alt = '';
        picture.append(source, image);
        pool.append(picture);
        light.append(pool);
        image.src = new URL('lamp.webp?2', base);
        print.after(light);
        arrive(image).then(() => light.classList.add('lit'), () => {});
    }

    function render() {
        const menu = root.classList.contains('menu-court');
        root.classList.toggle('sleeping', document.hidden);
        // Leave the opening's candlelight running until the first observer
        // sample. Clearing 'entered' even for one paint restarts the fade at 0.
        if (!ready || !sampled) return;
        const live = !document.hidden && !quiet.matches;
        for (const shot of shots) {
            const inMenu = shot.parentElement.id === 'menu';
            const exposed = visible.has(shot);
            const wanted = inMenu ? menu : nearby.has(shot) || exposed || window.pageDust?.destination?.contains(shot);
            if (!document.hidden && wanted) {
                shot.classList.add('develop');
                load(shot);
            }
            // Both sides of a chapter boundary can be on screen at once.
            // A preload only decodes the photograph. Convection and snowfall
            // begin with the first exposed strip, never at a majority vote.
            shot.classList.toggle('entered', exposed && !quiet.matches);
            shot.classList.toggle('running', live && exposed && inMenu === menu && !shot.closest('.unseen'));
        }
    }
    function observe() {
        if (!('IntersectionObserver' in window)) {
            const measure = () => {
                for (const shot of shots) {
                    const rect = shot.getBoundingClientRect();
                    if (rect.bottom > 0 && rect.top < innerHeight) visible.add(shot);
                    else visible.delete(shot);
                }
                sampled = true;
                render();
            };
            window.addEventListener('scroll', measure, { passive: true });
            window.addEventListener('resize', measure);
            measure();
            return;
        }
        const viewport = new IntersectionObserver(entries => {
            for (const entry of entries) {
                if (entry.isIntersecting && entry.intersectionRatio > 0) visible.add(entry.target);
                else visible.delete(entry.target);
            }
            sampled = true;
            render();
        }, { threshold: [0, .000001] });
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
    }
    // passage.js has the rooms ready in the order of the page, and asks for their pictures here.
    window.polarisPlates = {
        load(shot) {
            shot.classList.add('develop');
            return load(shot);
        }
    };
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
        document.addEventListener('plr-revealed', () => {
            if (!quiet.matches) nave.classList.add('entered', 'running');
        }, { once: true });
        document.addEventListener('plr-settled', begin, { once: true });
    } else begin();
    if (document.getElementById('menu')) {
        // The link closes the menu before the document handles its destination.
        // On the next frame we can decode that room while the menu still covers it.
        new MutationObserver(() => requestAnimationFrame(render)).observe(document.getElementById('menu-btn'), {
            attributes: true, attributeFilter: ['aria-expanded']
        });
    }
    document.addEventListener('visibilitychange', render);
    document.addEventListener('plr-unseen', render);
    quiet.addEventListener('change', render);
    upright.addEventListener('change', render);
    render();
})();
