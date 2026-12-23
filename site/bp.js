// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
/* The landing page's motion. Everything here is an enhancement: the page reads complete without it.
   - the automatic entrance cues the hall, card, type and controls from one release;
   - the card rises into place from its rendered frames, and settles back as the page scrolls on;
   - a lens over the card shows the same card with its body turned to glass;
   - the pinned section opens a five-layer WebGL card as the visitor scrolls;
   - words and blocks rise into place as they enter the screen. */
(function () {
    'use strict';

    var root = document.documentElement;
    var motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    var reduce = motion.matches;
    var phone = window.matchMedia('(max-width: 600px), (min-width: 601px) and (max-width: 959px) and (max-height: 499px) and (orientation: landscape) and (pointer: coarse)');
    function $(s, r) { return (r || document).querySelector(s); }
    function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }
    function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }
    function lerp(a, b, t) { return a + (b - a) * t; }
    function smooth(t) { return t * t * (3 - 2 * t); }

    /* ---- words ---------------------------------------------------------- */
    $$('[data-split]').forEach(function (el) {
        var words = el.textContent.trim().split(/\s+/);
        el.textContent = '';
        words.forEach(function (word, i) {
            var outer = document.createElement('span');
            var inner = document.createElement('span');
            outer.className = 'w';
            inner.textContent = word;
            inner.style.setProperty('--late', Math.min(i * 34, 300) + 'ms');
            outer.appendChild(inner);
            el.appendChild(outer);
            if (i < words.length - 1) { el.appendChild(document.createTextNode(' ')); }
        });
        el.setAttribute('data-r', '');
    });

    /* ---- reveals -------------------------------------------------------- */
    var again = root.classList.contains('again');
    var visited = again;
    /* After a refresh, everything down to the lower edge of the window is already in its place. The rest waits. */
    function resume() {
        again = false;
        var unread = $$('[data-r]').filter(function (el) {
            var seen = el.getBoundingClientRect().top < window.innerHeight;
            el.classList.add(seen ? 'in' : 'unread');
            if (seen && io) { io.unobserve(el); }
            return !seen;
        });
        root.classList.remove('again');
        void document.body.offsetWidth;
        unread.forEach(function (el) { el.classList.remove('unread'); });
    }
    var io = 'IntersectionObserver' in window ? new IntersectionObserver(function (entries) {
        if (again) { resume(); }
        entries.forEach(function (e) {
            if (!e.isIntersecting) { return; }
            // A list arrives whole. Its last row can rest below the line that starts a reveal.
            (e.target.matches('.disclosures > *') ? $$(':scope > [data-r]', e.target.parentNode) : [e.target]).forEach(function (el) {
                el.classList.add('in');
                io.unobserve(el);
            });
        });
    }, { rootMargin: '0px 0px -10% 0px' }) : null;
    function observeReveal(el) {
        if (el.closest('.hero') || io && el.closest('.why')) { return; }
        var sibs = el.parentNode ? $$(':scope > [data-r]', el.parentNode) : [];
        if (sibs.length > 1 && !el.hasAttribute('data-split')) { el.style.transitionDelay = (Math.min(sibs.indexOf(el) * 78, 240)) + 'ms'; }
        if (io) { io.observe(el); } else { el.classList.add('in'); }
    }
    /* The lines beside the statue come one at a time as she comes up the window. Each has a mark that
       runs from its own place in the scroll to the end of the scene, so whoever comes up from below finds all three.
       Back above its mark a line goes again, as the light on her does. */
    function watchStatue() {
        var lines = $$('.why .statement > span');
        if (!io || !lines.length) { return; }
        var reach = new IntersectionObserver(function (entries) {
            var late = 0;
            entries.forEach(function (e) {
                var line = lines[marks.indexOf(e.target)], told = e.isIntersecting || e.boundingClientRect.top < 0;
                if (line.classList.contains('in') === told) { return; }
                /* a link brings all three at once: they still come in turn */
                line.style.setProperty('--wait', (told ? .42 * late++ : 0).toFixed(2) + 's');
                line.classList.toggle('in', told);
            });
        });
        var marks = lines.map(function (line, n) {
            var mark = document.createElement('i');
            mark.style.setProperty('--n', n);
            return line.closest('.why').appendChild(mark);
        });
        marks.forEach(function (mark) { reach.observe(mark); });
    }
    /* The wall behind her is the wall of the dial: where the middle of the dial is, seen from her scene, and
       how wide its rim is. */
    function hang() {
        var why = $('.why'), row = $('.why-row'), dial = $('.iris');
        if (!why || !row || !dial || !('ResizeObserver' in window)) { return; }
        var how = dial.closest('.how');
        function level() {
            var a = why.getBoundingClientRect(), b = dial.getBoundingClientRect(), c = how.getBoundingClientRect();
            [[why, a.left, a.bottom - row.offsetHeight], [how, c.left, c.top]].forEach(function (room) {
                room[0].style.setProperty('--dial-x', (b.left + b.width / 2 - room[1]).toFixed(2) + 'px');
                room[0].style.setProperty('--dial-y', (b.top + b.height / 2 - room[2]).toFixed(2) + 'px');
                room[0].style.setProperty('--rim', (b.width * .885).toFixed(2) + 'px');
            });
        }
        var plumb = new ResizeObserver(level);
        [why, row, dial, how].forEach(function (box) { plumb.observe(box); });
    }
    hang();
    function watchReveals() { $$('[data-r]').forEach(observeReveal); watchStatue(); }
    watchReveals();

    var hero = $('#hero');
    var stage = $('#stage');
    var heroRoom = $('#hero > .shot');
    var still = $('#still');
    var xray = $('#xray');
    var stills = $$('.stage-still');
    var xrays = $$('.stage-xray');
    // Move a round window over the original image. Its child undoes the window transform.
    var aperture = document.createElement('div');
    var glass = document.createElement('div');
    aperture.className = 'aperture';
    glass.className = 'glass';
    aperture.setAttribute('aria-hidden', 'true');
    aperture.append(glass);
    stage.append(aperture);
    xrays.forEach(function (image) { glass.append(image); });
    var callout = $('#callout');
    var closeAsk = $('.close-ask');
    var closeFrame = $('.close-frame');
    var pager = $('#pager');
    var lens = $('#lens');
    var h1 = $('.h1');
    var band = $('#band');
    var tile = $('#tile');
    var closeSec = $('#close');
    var closeBg = $('#close-bg');
    var readerSec = $('#reader');
    var readerPanel = $('.reader-panel');
    var receiver = $('#receiver');
    var footWord = $('#foot-word');
    var footprints = $('.walk mask path'), hearth = $('.walk .home');
    var top = $('#top');

    /* ---- smooth scrolling ----------------------------------------------- */
    /* A phone scrolls by itself, ahead of this script. Nothing here may add to its movement or it would shake. */
    var wheeled = window.matchMedia('(any-hover: hover) and (any-pointer: fine)').matches;
    var lenis = null;
    if (window.Lenis && !reduce && wheeled) {
        try { lenis = new window.Lenis({ lerp: 0.1 }); } catch (e) { lenis = null; }
    }
    function moveTo(y) {
        if (lenis) { lenis.scrollTo(y, { immediate: true, force: true }); }
        else { window.scrollTo({ top: y, behavior: 'instant' }); }
    }
    /* where a scene is seen best: whole, in the middle of the window under the header, or from its top if it is taller */
    var framed = ['#who-acts', '#built-for', '#how-it-works', '#reader', '.proof'].map(function (at) {
        var parts = $$(at + ' > :not(.shot)');
        /* the first of these opens with the globe, by itself: the five windows are a scene of their own */
        return { section: $(at), parts: at === '#who-acts' ? parts.slice(0, 1) : parts };
    });
    /* Where the header and a whole scene do not fit into the window together, a link puts the header away.
       That is so in every low window, and in a short upright one for the scenes that need its room. */
    function low() { return window.innerHeight < 500; }
    function stand(node) {
        for (var y = 0; node; node = node.offsetParent) { y += node.offsetTop; }
        return y;
    }
    function placeOf(section) {
        if (section === hero) { return 0; }
        var view = window.innerHeight;
        var end = root.scrollHeight - view;
        var found = framed.filter(function (f) { return f.section === section && f.parts.length; })[0];
        if (!found) {
            var at = Math.min(end, stand(section) - (parseFloat(getComputedStyle(section).scrollMarginTop) || 0));
            var row = section.id === 'what-we-do' && $('.why-row');
            if (!row) { return at; }
            /* where she stands whole in the window, with all three lines and the light on the owl */
            return Math.round(stand(section) - parseFloat(getComputedStyle(row).scrollMarginTop));
        }
        var from = Math.min.apply(null, found.parts.map(stand));
        var to = Math.max.apply(null, found.parts.map(function (part) { return stand(part) + part.offsetHeight; }));
        var wide = window.innerWidth;
        var column = wide <= view || (wide <= 760 && !(wide >= 540 && view <= 540));     /* as in the styles */
        /* the mask is in the window from its brow down */
        var over = column && section.id === 'built-for' ? parseFloat(getComputedStyle($('.shot', section)).backgroundSize) * .27 + 12 : 0;
        found.bare = low() || (column && view <= 700 && over + to - from > view - top.offsetHeight - 24);
        var head = found.bare ? 0 : top.offsetHeight;
        /* the floor under the sphere lies below its box */
        if (section.id === 'who-acts') { to += .32 * $('.atlas').offsetHeight; }
        var spare = view - head - (to - from);
        var above = spare / 2;
        /* the sphere stands close under the header, so nothing of the dial is left beside it */
        if (section.id === 'who-acts') { above = Math.max(26, Math.min(above, view * .07)); }
        /* the label stands clear of the shade under the header */
        if (section.id === 'built-for') { above = Math.max(above, Math.min(spare - 12, head * .65)); }
        /* in one column the end of the last text is not part of the scene, and a low window lets the last row wait below */
        if (column) { above = over ? Math.max(spare - view * .02, over) : Math.min(spare / 2, view * .045); }
        /* on a phone on its side the list stands beside the mask */
        if (view <= 540 && wide > view && section.id === 'built-for') { above = Math.min(spare - view * .02, view * .08); }
        var least = Math.max(low() ? 22 : 24, view * (section.matches('.proof') && !low() ? .07 : .025));
        /* on the smallest phone the last line is worth more than the air over the first */
        if (column && spare > -12 && spare < least + 6) { least = Math.max(6, spare - 6); }
        found.at = Math.round(clamp(from - head - Math.max(least, above), 0, end));
        return found.at;
    }
    var bound = null;                                       /* the scene the last link was for */
    if (window.pageDust && !reduce) {
        window.pageDust.place = function (section) { bound = section; return placeOf(section); };
        window.pageDust.move = moveTo;
    }

    /* ---- the sixteen keys ------------------------------------------------ */
    /* They come to light one after another and swing to rest. A name in the list lights its own key. */
    (function () {
        var board = $('.keys'), list = $('.ledger'), keys = $$('.keys i');
        if (!board || !list || !keys[0].animate) { return; }
        var names = $$(':scope > li', list);
        function light(e) {
            var at = names.indexOf(e.target.closest('li'));
            keys.forEach(function (key, n) { key.classList.toggle('lit', n === at); });
        }
        function dark() { keys.forEach(function (key) { key.classList.remove('lit'); }); }
        list.addEventListener('pointerover', function (e) { if (e.pointerType === 'mouse') { light(e); } });
        list.addEventListener('pointerleave', dark);
        list.addEventListener('focusin', light);
        list.addEventListener('focusout', dark);
        if (reduce || !io) { return; }
        var swinging = new WeakMap();
        function swing(key, far, late) {
            var now = swinging.get(key);
            if (now && now.playState === 'running') { return; }
            swinging.set(key, key.animate([0, 1, -.72, .5, -.33, .2, -.1, 0].map(function (k) {
                return { transform: 'rotate(' + (far * k).toFixed(2) + 'deg)', easing: 'cubic-bezier(.37,0,.63,1)' };
            }), { duration: 2600, delay: late }));
        }
        keys.forEach(function (key) {
            key.addEventListener('pointerenter', function (e) { if (e.pointerType === 'mouse') { swing(key, e.movementX < 0 ? 5 : -5, 0); } });
        });
        new IntersectionObserver(function (entries, watch) {
            if (!entries[entries.length - 1].isIntersecting) { return; }
            watch.disconnect();
            keys.forEach(function (key, n) {
                var late = (n % 8) * 90 + (n > 7 ? 160 : 0);
                key.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 700, delay: late, fill: 'backwards', easing: 'ease-out' });
                swing(key, n % 2 ? 2.4 : -2.4, late);
            });
        }, { rootMargin: '0px 0px -18% 0px' }).observe(board);
    }());

    /* ---- the sixteen, on a phone ---------------------------------------- */
    /* Five names give the number a face. The other eleven come when they are asked for. */
    (function () {
        var names = $('.ledger'), rest = names && names.children[5];
        if (!rest) { return; }
        var row = document.createElement('li');
        row.className = 'more';
        row.innerHTML = '<button type="button"><span>Show all 16</span><i class="vw" aria-hidden="true"></i></button>';
        names.insertBefore(row, rest);
        names.classList.add('folded');
        var button = row.firstChild;
        button.addEventListener('click', function () {
            var open = names.classList.contains('folded'), before = button.getBoundingClientRect().top;
            names.classList.toggle('folded', !open);
            names.insertBefore(row, open ? null : rest);
            button.firstChild.textContent = open ? 'Show fewer' : 'Show all 16';
            if (open) { $('a', rest).focus({ preventScroll: true }); return; }
            /* folded, the row stays under the finger that folded it */
            var y = window.scrollY + button.getBoundingClientRect().top - before;
            measure();
            if (lenis) { lenis.resize(); lenis.scrollTo(y, { immediate: true, force: true }); } else { window.scrollTo(0, y); }
            button.focus({ preventScroll: true });
        });
    }());

    /* ---- menu ----------------------------------------------------------- */
    var menu = $('#menu');
    var menuBtn = $('#menu-btn');
    if (menu) { menu.inert = true; menu.hidden = false; }
    function menuFocus(open) {
        [top, $('main'), $('footer')].forEach(function (node) { node.inert = open; });
        menu.inert = !open;
        menu.toggleAttribute('data-lenis-prevent', open);
        if (open) {
            menu.scrollTop = 0;
            $('a', menu).focus({ preventScroll: true });
        }
        else { menuBtn.focus({ preventScroll: true }); }
        document.dispatchEvent(new Event('plr-menu'));
    }
    function closeMenu() {
        if (!root.classList.contains('menu-open')) { return; }
        root.classList.remove('menu-open');
        menuFocus(false);
        if (menuBtn) { menuBtn.setAttribute('aria-expanded', 'false'); }
        if (lenis && introDone) { lenis.start(); }
    }
    if (menuBtn) {
        matchMedia('(min-width: 960px) and (min-height: 500px)').addEventListener('change', function (event) {
            if (!event.matches || !root.classList.contains('menu-open')) { return; }
            closeMenu();
            ($('.nav [aria-current]') || $('.nav a')).focus({ preventScroll: true });
        });
        menuBtn.addEventListener('click', function () {
            var open = !root.classList.contains('menu-open');
            root.classList.toggle('menu-open', open);
            menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
            menuFocus(open);
            if (lenis) { if (open) { lenis.stop(); } else { lenis.start(); } }
        });
    }
    if ($('#menu-close')) { $('#menu-close').addEventListener('click', closeMenu); }
    if (menu) { menu.addEventListener('click', function (ev) { if (!ev.target.closest('nav')) { closeMenu(); } }); }
    window.addEventListener('popstate', closeMenu);
    $$('#menu a').forEach(function (a) { a.addEventListener('click', closeMenu); });
    document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { closeMenu(); } });

    /* ---- the lens ------------------------------------------------------- */
    /* x, y, r: the reticle in the frame (0..1); cx, cy, cr: the same on the screen, in px; px, py: the pointer */
    var L = { x: 0.4, y: 0.47, r: 0, px: 0, py: 0, cx: -1e4, cy: -1e4, cr: 0, open: 0, hold: false, above: false, moved: -1e9, time: 0 };
    /* The card's sides, in the order they are shown. stops: two places on it, the first where its inside opens, in the frame
       (0..1 of its width and height); box: the card in the frame, the furthest the reticle can be taken;
       mm: the plane map from the frame to millimeters on the side shown, from its top left corner. All of it is
       read off the drawn card's own camera (DEVNOTES/courtyard/stills.cjs prints it). pic: the side's name in the addresses
       of its pictures; the first side's pictures are in the page itself. */
    var VIEWS = [
        { stops: [[0.4711, 0.4246], [0.8194, 0.6052]], box: [0.3579, 0.8874, 0.2493, 0.6893] },
        { pic: 'back', stops: [[0.817, 0.405], [0.447, 0.5977]], box: [0.3834, 0.8879, 0.24, 0.7113] },
        { pic: 'macro', stops: [[0.4871, 0.5017], [0.7303, 0.3489]], box: [0.4003, 0.8955, 0.1198, 0.7817] }
    ];
    /* v: the side shown, which stays until a visitor turns the card; said: when the answer sets out along its stars */
    var C = { v: 0, said: Infinity, touched: false, swung: 0, next: 0 };
    L.x = VIEWS[0].stops[0][0];
    L.y = VIEWS[0].stops[0][1];
    function pictureIn(im) { return !!im && im.complete && im.naturalWidth > 0; }
    /* how many sides can be shown: the first, and each next one whose two pictures have arrived */
    function sides() {
        if (modeled) { return VIEWS.length; }
        var n = 1;
        while (n < VIEWS.length && pictureIn(stills[n]) && pictureIn(xrays[n])) { n += 1; }
        return n;
    }
    /* The words belong to the side that is in sight, and change with it. */
    function labels() {
        callout.setAttribute('aria-live', C.touched ? 'polite' : 'off');
        hero.classList.add('changed');
        $$('.callout-item').forEach(function (c) {
            var on = +c.getAttribute('data-v') === C.v;
            c.classList.toggle('on', on);
            c.setAttribute('aria-hidden', String(!on));
        });
    }
    function showView(v, now) {
        var n = sides();
        v = ((v % n) + n) % n;
        if (v === C.v) { return; }
        C.v = v;
        stills.forEach(function (im, i) { im.classList.toggle('on', i === v); });
        xrays.forEach(function (im, i) { im.classList.toggle('on', i === v); });
        labels();
        if (v === 0) { C.said = now + 1050; }
    }
    function turnCard(by) {
        C.touched = true;
        if (stage.classList.contains('machined')) { window.polarisCard.turn(by); }
        else { showView(C.v + by, performance.now()); }
    }
    /* The modeled card has all three sides and its own x-ray. The printed sides are fetched only where it cannot
       be drawn, and join the round when they are in. Their addresses are built here from the sides' names and the
       three widths, so the script takes no address from the page */
    var WIDTHS = [1600, 2560, 3840];
    var modeled = false;
    var closePrint = closeBg && $('img', closeBg);
    var bandPrint = $('#band-poster');
    var closeSource = closePrint && closePrint.getAttribute('src');
    function print(im, base, edition) {
        if (im.hasAttribute('src')) { return; }
        var end = '.webp' + (edition || '');
        im.srcset = WIDTHS.map(function (w) { return base + w + end + ' ' + w + 'w'; }).join(', ');
        im.src = base + WIDTHS[0] + end;
    }
    function loadPrints() {
        modeled = false;
        root.classList.add('flat');
        if (readerPanel) { readerPanel.inert = false; }
        if (closePrint && !closePrint.hasAttribute('src')) { closePrint.src = closeSource; }
        print(xray, 'card/xray-still-');
        if (bandPrint) { print(bandPrint, 'card/exploded-still-', '?2'); }
        decoded(xray).then(function (drawn) { if (drawn) { stage.classList.add('printed'); } });
        [[stills, 'hero'], [xrays, 'xray']].forEach(function (kind) {
            kind[0].forEach(function (im, i) {
                var side = VIEWS[i] && VIEWS[i].pic;
                if (!side) { return; }
                print(im, 'card/view-' + side + '-' + kind[1] + '-');
                decoded(im).then(function () { if (sides() > 1) { pager.inert = false; } });
            });
        });
    }
    function drawnCard() {
        modeled = true;
        root.classList.remove('flat');
        pager.inert = false;
        if (closePrint && !closePrint.complete) { closePrint.removeAttribute('src'); }
    }
    function loadViews() {
        var card = !reduce && window.polarisCard;
        if (!card) { loadPrints(); return; }
        card.available.then(function (drawn) {
            if (!drawn || reduce) { loadPrints(); return; }
            drawnCard();
        });
    }
    /* The card is gone for a moment. The side in sight stands there in print until it is back. */
    function standIn() {
        var side = VIEWS[C.v].pic;
        if (!side) { return; }
        print(stills[C.v], 'card/view-' + side + '-hero-');
        print(xrays[C.v], 'card/view-' + side + '-xray-');
    }
    /* The band and the last scene share a card of their own. */
    document.addEventListener('plr-flat', loadPrints);
    document.addEventListener('plr-lost', standIn);
    document.addEventListener('drawable', function (event) {
        if (!reduce && event.target.classList && event.target.classList.contains('specimen')) { drawnCard(); }
        else { loadViews(); }
    });
    /* The same turn for a key, or for a press that is not drawn along. */
    if (pager) {
        var turner = $('button', pager);
        turner.addEventListener('click', function () { turnCard(1); });
        turner.addEventListener('keydown', function (ev) {
            var by = { ArrowRight: 1, ArrowLeft: -1 }[ev.key];
            if (by) { ev.preventDefault(); turnCard(by); }
        });
    }
    /* whether a point of the window is on the card, by the box and the camera of the last frame */
    function onCard(x, y) {
        var r = L.rect;
        if (!r) { return false; }
        var u = (x - r.left) / r.width, v = (y - r.top) / r.height, box = VIEWS[C.v].box;
        var eye = stage.classList.contains('machined') && window.polarisCard?.camera;
        if (!eye) { return u > box[0] && u < box[1] && v > box[2] && v < box[3]; }
        var hit = eye.trace(u, v);
        return !!hit && Math.abs(hit[0]) < 42.8 && Math.abs(hit[1]) < 26.99;
    }
    function lookAt(ev) {
        L.hold = true;
        L.px = ev.clientX;
        L.py = ev.clientY;
        L.above = ev.pointerType !== 'mouse';
        L.moved = performance.now();
    }
    function letGo() { L.hold = false; }
    function shut() { letGo(); L.open = 0; hero.classList.remove('chase'); }
    /* the middle of it can be taken hold of even while it stands edge on */
    function inReach(x, y) {
        if (onCard(x, y)) { return true; }
        var r = L.rect, eye = stage.classList.contains('machined') && window.polarisCard?.camera;
        if (!r || !eye) { return false; }
        var mid = eye.project(0, 0), up = eye.project(0, 22);
        return Math.hypot((x - r.left) - mid[0] * r.width, (y - r.top) - mid[1] * r.height) < Math.hypot((up[0] - mid[0]) * r.width, (up[1] - mid[1]) * r.height);
    }
    /* the card answers the pointer: it moves a little the other way, eased, and comes back when the pointer leaves */
    var PAR = { tx: 0, ty: 0, x: 0, y: 0 };
    var grip;
    if (stage) {
        /* The card is taken in the hand: drawn sideways it turns with the pointer, all the way round, and let go it
           comes down on a side. A finger that goes up or down scrolls the page as everywhere else. */
        stage.addEventListener('pointerdown', function (ev) {
            if (grip || !introDone || ev.button !== 0 || !ev.isPrimary) { return; }
            var solid = stage.classList.contains('machined');
            if (!(solid ? inReach(ev.clientX, ev.clientY) : onCard(ev.clientX, ev.clientY))) { return; }
            if (ev.pointerType === 'mouse') { ev.preventDefault(); }
            var rect = stage.getBoundingClientRect();
            grip = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, width: rect.width, solid: solid, turn: 0, dy: 0, far: 0 };
            try { stage.setPointerCapture(ev.pointerId); } catch (e) { /* the hand is followed all the same */ }
            stage.classList.add('held');
        });
        stage.addEventListener('pointermove', function (ev) {
            if (!grip || grip.id !== ev.pointerId) { return; }
            var dx = grip.x - ev.clientX, dy = grip.y - ev.clientY;
            /* half a turn for a little less than the width of the card */
            grip.turn = dx / (.42 * grip.width);
            grip.dy = dy / grip.width;
            grip.far = Math.max(grip.far, Math.hypot(dx, dy));
            if (grip.far > 6) { letGo(); }
        });
        ['pointerup', 'pointercancel', 'lostpointercapture'].forEach(function (type) {
            stage.addEventListener(type, function (ev) {
                if (!grip || grip.id !== ev.pointerId) { return; }
                var held = grip;
                drop();
                if (type !== 'pointerup') { return; }
                if (held.far > 6) {
                    C.touched = true;
                    /* a printed card has no edge to turn on: its next side comes up */
                    if (!held.solid && Math.abs(held.turn) > .16) { showView(C.v + Math.sign(held.turn), performance.now()); }
                } else if (!reduce) { lookAt(ev); }     /* a press that does not turn it looks into it there */
            });
        });
    }
    function drop() { grip = null; stage.classList.remove('held'); }
    if (hero && !reduce && window.matchMedia('(hover: hover) and (pointer: fine)').matches) {
        /* read on the document: the header lies over the top of the first screen and would keep those moves */
        document.addEventListener('pointermove', function (ev) {
            if (reduce || ev.pointerType !== 'mouse') { return; }
            if ((window.scrollY || 0) > M.heroH * 0.6) { PAR.tx = 0; PAR.ty = 0; return; }
            PAR.tx = -(ev.clientX / Math.max(1, M.vw) - 0.5) * 2 * 0.7 * M.rem;
            PAR.ty = -(ev.clientY / Math.max(1, M.vh) - 0.5) * 2 * 0.45 * M.rem;
        });
        document.documentElement.addEventListener('pointerleave', function () { PAR.tx = 0; PAR.ty = 0; });
    }
    if (hero) {
        /* a mouse on the card looks into it: the glass opens under the hand, goes with it and closes behind it */
        hero.addEventListener('pointermove', function (ev) {
            if (!introDone || ev.pointerType !== 'mouse' || grip) { return; }
            var on = onCard(ev.clientX, ev.clientY);
            stage.classList.toggle('over', on);
            if (reduce) { return; }
            if (on && L.r < .12) { lookAt(ev); } else { L.hold = false; }
        });
        hero.addEventListener('pointerleave', function (ev) { if (ev.pointerType === 'mouse') { letGo(); stage.classList.remove('over'); } });
    }

    /* ---- measurements --------------------------------------------------- */
    var M = { vw: 0, vh: 0, heroH: 1, bandTop: 0, bandH: 1, closeTop: 0, closeEnd: 0, secs: [], portrait: false, gutter: 28, rem: 16 };
    function measure() {
        /* where the card's last window comes to rest, and where the scene is over */
        if (closeSec) {
            M.closeTop = closeSec.offsetTop + (parseFloat(getComputedStyle(closeSec).paddingTop) || 0);
            M.closeEnd = closeSec.offsetTop + closeSec.offsetHeight;
        }
        M.vw = window.innerWidth;
        M.vh = window.innerHeight;
        if (closeSec && receiver) {
            /* the reader's screen, in the page, and the stretch in which its card is lifted off */
            var spot = receiver;
            M.device = { left: 0, top: 0, width: receiver.offsetWidth, height: receiver.offsetHeight };
            while (spot) { M.device.left += spot.offsetLeft; M.device.top += spot.offsetTop; spot = spot.offsetParent; }
            M.liftFrom = readerSec.offsetTop + M.vh * .17;
            M.liftTo = M.closeTop - M.vh * .07;
            /* the pole star, as the closing picture shows it: from the left, and up from its end */
            var chart = $('.polestar').getBoundingClientRect(), view = $('.heaven'), ground = view.getBoundingClientRect().bottom;
            M.pole = { x: chart.left + chart.width * .2811, up: ground - chart.top - chart.height * .3427, k: chart.width / 180 };
            /* the picture passes until it comes to rest there, and leaves with the scene */
            var rest = parseFloat(getComputedStyle(view).top) || 0;
            M.view = { end: closeSec.offsetTop + view.offsetHeight, rest: rest + view.offsetHeight };
            M.still = closeSec.offsetTop - rest;
            /* where the name comes to rest under the star */
            [closeSec, $('.foot')].forEach(function (part) { part.style.setProperty('--stand', footWord.offsetTop + 'px'); });
            /* the first dark of the wall over the name, in the page, and the lower edge of the button, in the window */
            M.brow = $('.foot').offsetTop + footWord.offsetTop - .04 * Math.max(window.innerWidth, 1.7768 * window.innerHeight);
            M.said = closeAsk.offsetTop + closeAsk.offsetHeight;
            /* the threshold of the lit door, where the picture comes to rest */
            M.door = M.view.rest - ground + hearth.getBoundingClientRect().bottom;
        }
        M.portrait = M.vw < 600 || M.vw <= M.vh;            /* the same test as the styles' upright block */
        if (phone.matches) {
            M.portrait = !(M.vw > M.vh && M.vh <= 499);
        }
        M.head = top.offsetHeight;
        M.rem = parseFloat(getComputedStyle(root).fontSize) || 16;
        M.gutter = (top && parseFloat(getComputedStyle(top).paddingLeft)) || 1.75 * M.rem;
        if (hero) {
            M.heroH = hero.offsetHeight;
            M.cardW = stage.getBoundingClientRect().width;
            M.clearance = Math.max(35, callout.offsetTop - top.offsetHeight + 10);
        }
        if (band) {
            M.bandTop = band.offsetTop;
            M.bandH = band.offsetHeight;
            /* the opening stands a little longer than it takes the vault to come up: the card changes hands there */
            M.heroEnd = M.bandTop + M.vh * .09;
            /* at once: the layers already lift, and the opening's own canvas ends above them */
            M.handAt = M.bandTop;
            M.stage = { left: stage.offsetLeft, top: stage.offsetTop, width: tile.offsetWidth, height: tile.offsetHeight };
            /* the styles may place the stage by its middle */
            var set = getComputedStyle(stage).translate.split(' ');
            if (set[0] !== 'none') {
                M.stage.left += parseFloat(set[0]) * (/%$/.test(set[0]) ? stage.offsetWidth / 100 : 1);
                M.stage.top += (parseFloat(set[1]) || 0) * (/%$/.test(set[1] || '') ? stage.offsetHeight / 100 : 1);
            }
            M.pinH = tile.offsetHeight;
            /* the line where the room after it is half there */
            var after = band.nextElementSibling;
            M.nextTop = after.offsetTop - (parseFloat(getComputedStyle(after).scrollMarginTop) || 0);
        }
        /* a link from another page, and the keyboard, find the same places */
        framed.forEach(function (f) {
            if (f.section) { f.section.style.scrollMarginTop = (stand(f.section) - placeOf(f.section)) + 'px'; }
        });
        M.secs = $$('main section, .foot').map(function (s) {
            var y = s === hero ? 0 : s.offsetTop;               /* it stands still while the page moves */
            return { top: y, bottom: y + s.offsetHeight, paper: s.classList.contains('paper'), id: s.id };
        });
        /* the wall of the five nations stands still between these two places */
        var wall = $('.admitted');
        var wallTop = wall ? stand(wall) : 0;
        M.wall = wall && !reduce ? [wallTop, wallTop + wall.offsetHeight - wall.firstElementChild.offsetHeight] : null;
        M.parts = $$('main section, .what-intro, .admitted, .proof, .caps, .foot').map(function (s) {
            var y = s === hero ? 0 : stand(s);
            return { top: y, bottom: y + s.offsetHeight };
        });
    }
    // Measure direction from the most recent turning point. Ignore small
    // changes of direction and the bounce past the ends on touch devices.
    var compactHead = matchMedia('(max-width:959px), (max-height:499px)');
    var edge = 0, tucked = false, near = false, linked = 0, wasLed = false;
    // A mouse at the top edge asks for the header, and keeps it.
    window.addEventListener('pointermove', function (e) {
        if (e.pointerType !== 'mouse') { return; }
        near = e.clientY < (tucked ? 26 : (M.head || 0) + 12);
    }, { passive: true });
    document.documentElement.addEventListener('pointerleave', function (e) {
        if (e.clientY <= 0 || e.clientX <= 0 || e.clientX >= window.innerWidth - 1) { near = false; }
    });
    // It is let go when the wheel turns down: a hand that has clicked a link often lies still there.
    window.addEventListener('wheel', function (e) { if (e.deltaY > 0) { near = false; } }, { passive: true });
    // Without motion the browser follows a link by itself, in one step, as it always does on the way back.
    document.addEventListener('click', function (e) {
        if (reduce && e.target.closest && e.target.closest('a[href^="#"]')) { linked = performance.now() + 400; }
    });
    window.addEventListener('popstate', function () { linked = performance.now() + 400; });
    var upright = matchMedia('(max-width: 600px) and (max-aspect-ratio: 4/5)'), nations = $('.admitted');
    function bare(y) {
        if (upright.matches && nations && (root.classList.contains('dusting') ? bound === nations : M.wall && Math.abs(M.wall[0] - y) < 4)) { return true; }
        return M.vh < 500 || framed.some(function (f) {
            return f.bare && (root.classList.contains('dusting') ? f.section === bound : Math.abs(f.at - y) < 4);
        });
    }
    function travelHead(sy) {
        var end = M.secs[M.secs.length-1].bottom - M.vh;
        var y = clamp(sy, 0, Math.max(0, end));
        var next = tucked;
        var led = root.classList.contains('dusting') || performance.now() < linked || (!again && !tucked && y - edge > M.vh);
        /* on the way down, or by a link, it stays out of the way of the wall that fills the window */
        var held = M.wall && y > M.wall[0] - 4 && y < M.wall[1] + 24 && (!root.classList.contains('dusting') || y > M.wall[1] - 4);
        if (led || wasLed) { near = false; }
        wasLed = led;
        if (place.away && y - place.from > 54) { place.away = false; }
        if (led) { next = y >= 19 && !!(held || bare(y)); }
        else if (near || y < 19 || (reduce && M.vh >= 500)) { next = false; }
        else if (tucked) { edge = Math.max(edge, y); if (edge-y > 18) { next = false; } }
        else { edge = Math.min(edge, y); if (y-edge > (held ? 2 : 54) && y > 60) { next = true; } }
        if (next !== tucked || y < 19 || near || led) { edge = y; }
        if (next === tucked) { return; }
        tucked = next;
        top.classList.toggle('tucked', tucked);
    }
    /* The reader's place: the scene at the window's middle and how far through it, written as the page moves.
       When the window changes size (a phone turned, a window dragged) the page is put back at that place, since
       the scenes are other heights then. A phone's bars sliding away move nothing. */
    var place = { i: -1, f: 0, w: 0, h: 0, busy: 0, bound: null, away: false, from: 0 };
    function notePlace(sy) {
        if (place.busy || !M.secs.length) { return; }
        var mid = sy + M.vh * 0.5;
        place.i = -1;
        place.run = (sy - M.still) / M.vh;                   /* the closing scene is told from where it comes to rest */
        if (sy < 2) { return; }                              /* at the very top the page stays at the top */
        for (var i = 0; i < M.parts.length; i += 1) {
            if (mid >= M.parts[i].top && mid < M.parts[i].bottom) {
                place.i = i;
                place.f = (mid - M.parts[i].top) / Math.max(1, M.parts[i].bottom - M.parts[i].top);
            }
        }
    }
    function backToPlace() {
        var s = M.parts[place.i];
        if (!s && !place.bound) { return; }
        var y = place.bound ? placeOf(place.bound) : Math.max(0, Math.round(s.top + place.f * (s.bottom - s.top) - M.vh * 0.5));
        if (!place.bound && !reduce && place.run > -.4 && place.run < 1.2) { y = Math.round(M.still + place.run * M.vh); }
        if (lenis) { lenis.resize(); lenis.scrollTo(y, { immediate: true, force: true }); } else { window.scrollTo(0, y); }
        /* turned onto its side, the window has no room for the header over the scene; turned back, it has */
        var away = place.bound ? bare(y) : M.vh < 500 || (tucked && !place.away);
        place.away = !place.bound && M.vh < 500 && (place.away || !tucked);
        edge = place.from = y;
        tucked = away && y >= 19;
        top.classList.toggle('tucked', tucked);
    }
    function resized() {
        // Browser chrome changes the visible height, not the svh composition.
        // ResizeObserver still measures any real change to the sections.
        if (phone.matches && M.vw === window.innerWidth && M.head) {
            M.vh = window.innerHeight;
            return;
        }
        var turned = place.w && (Math.abs(window.innerWidth - place.w) > 1 || (!phone.matches && window.innerHeight !== place.h));
        measure();
        place.w = M.vw;
        place.h = M.vh;
        if (!turned) { return; }
        shut();
        /* in the middle of a jump the place is the one the link was for */
        if (window.pageDust?.rest?.()) { place.bound = bound; }
        backToPlace();
        /* a turned phone settles its sizes over a few frames: measure and place once more when it has */
        place.busy += 1;
        window.setTimeout(function () {
            measure();
            if (!root.classList.contains('dusting')) { backToPlace(); }
            place.busy -= 1;
            if (!place.busy) { place.bound = null; }
        }, 320);
    }
    window.addEventListener('resize', resized);
    window.addEventListener('load', measure);
    if ('ResizeObserver' in window) {
        var layout = new ResizeObserver(measure);
        $$('main section, .foot').forEach(function (section) { layout.observe(section); });
    }
    measure();
    place.w = M.vw;
    place.h = M.vh;

    /* ---- deferred band -------------------------------------------------- */
    function prepareBand() {
        if (reduce || !band || !window.polarisCard || !('IntersectionObserver' in window)) { return; }
        var upcoming = new IntersectionObserver(function (entries) {
            if (entries.some(function (entry) { return entry.isIntersecting; })) {
                upcoming.disconnect();
                window.PolarisGL.quietly(window.polarisCard.prime);
            }
        }, { rootMargin: '150% 0px' });
        upcoming.observe(band);
    }

    /* ---- opening -------------------------------------------------------- */
    var entry = !reduce && window.polarisDoors;
    var INTRO_MS = 1400;
    var holdAt = document.timeline.currentTime || performance.now();
    var releaseAt = null;
    var introDone = false;
    var tracks = [];
    var live = false;
    // Milliseconds from the release of the doors. The doorway is already
    // moving when the nave comes to life. Only then does the card rise out of
    // the dark, followed by the title, glass and controls.
    var beat = {
        appear: 965, fly: 865, land: 2265, headline: 1660,
        title: 2140, rest: entry ? entry.swing : 0
    };
    function track(element, keys, at, duration, easing) {
        var animation = element.animate(keys, {
            delay: at, duration: Math.min(duration, beat.rest - at), easing: easing || 'cubic-bezier(.32,0,.18,1)', fill: 'both'
        });
        animation.startTime = releaseAt;
        tracks.push(animation);
        return animation;
    }
    function fade(element, at, duration) {
        return track(element, [{ opacity: 0 }, { opacity: 1 }], at, duration);
    }
    function rise(element, at, distance) {
        track(element, [
            { transform: 'translateY(' + distance + ')', opacity: 0 },
            { transform: 'translateY(0)', opacity: 1 }
        ], at, 1050);
    }
    function placeInstruments() {
        var rect = stage.getBoundingClientRect();
        positionLens(holdAt, rect);
    }
    function score() {
        // Read geometry only once, after the fonts and prints are ready. The
        // glass keeps its place until the last beat.
        placeInstruments();
        hero.classList.add('shown');
        h1.classList.add('in');
        hero.classList.add('near', 'live');
        // The fallback print gets the same lift while a GPU is
        // unavailable. The real model rotates about its own axes.
        track(still, [
            { transform: 'translateY(7%) scale(.82)' },
            { transform: 'translateY(0) scale(1)' }
        ], beat.fly, INTRO_MS, 'cubic-bezier(.36,0,.23,1)');
        fade(stage, beat.appear, 865);
        fade(top, 1980, 965);
        // The last reflection travels along the foil as the card lands.
        track($('.card-rim i', stage), [
            { transform: 'translateX(0)', opacity: 0 },
            { transform: 'translateX(105%)', opacity: .94, offset: .32 },
            { transform: 'translateX(295%)', opacity: 0 }
        ], beat.land - 65, 1330, 'cubic-bezier(.32,.05,.23,1)');
        $$('.w > span', h1).forEach(function (word, i) {
            rise(word, beat.headline + 95 * i, '102%');
        });
        fade($('.aim', h1), beat.headline + 640, 700);
        rise($('.callout-item.on .name'), beat.title, '.55rem');
    }
    function unlock() {
        root.classList.add('pre-done');
        document.dispatchEvent(new Event('plr-open'));
    }
    function reveal() {
        if (root.classList.contains('pre-gone')) { return; }
        root.classList.add('pre-gone');
        document.dispatchEvent(new Event('plr-revealed'));
    }
    function settle(now) {
        if (introDone) { return; }
        introDone = true;
        var early = +getComputedStyle(callout).opacity > .5;
        if (releaseAt === null) { root.classList.add('pre-done'); }
        reveal();
        root.classList.add('doors-gone');
        hero.classList.remove('seq');
        hero.classList.add('shown', 'live', 'near');
        h1.classList.add('in');
        tracks.forEach(function (animation) { animation.cancel(); });
        tracks.length = 0;
        /* the question has been read; light goes along the stars of the card to its sun, and that is the answer */
        C.said = now + (releaseAt === null ? 900 : 150);
        /* asked, answered: then the controls */
        if (releaseAt !== null && !reduce) { hero.classList.add('asking'); }
        // A skipped visit needs the glass in place at first paint, too.
        if (releaseAt === null) { placeInstruments(); }
        hero.classList.add('carousel');
        // The page has been readable for a while: the instruments come up in it.
        if (releaseAt === null && !reduce && !root.classList.contains('again') && now > 2600) {
            (early ? [stage, pager] : [stage, callout, pager]).forEach(function (part) {
                part?.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 700, easing: 'ease-out' });
            });
        }
        loadViews();
        prepareBand();
        document.dispatchEvent(new Event('plr-settled'));
    }
    function opening(now) {
        if (releaseAt === null) { return; }
        var t = now - releaseAt;
        if (t >= beat.appear - 360 && live && !reduce) {
            var cardBounds=stage.getBoundingClientRect();
            var roomBounds=hero.getBoundingClientRect();
            window.polarisCard?.hero({
                now: now, view: 0, x: 0, y: 0, rect: cardBounds, room: roomBounds,
                arrival: clamp((t - beat.fly) / INTRO_MS, 0, 1),
                density: smooth(clamp((t - beat.appear) / 620, 0, 1)),
                lens: function (camera) {
                    positionLens(now, cardBounds, camera);
                    return [L.x, 1 - L.y, L.r, 0];
                }
            });
        }
    }

    function decoded(image) {
        return image.decode().then(function () { return true; }, function () { return false; });
    }
    function wake() {
        Promise.resolve(window.polarisCard?.available).then(function (drawn) { live = !!drawn; });
    }
    // Reserve the pager's place and include it in the score. Its controls become
    // available with the second pair of images, fetched only after the opening.
    pager.hidden = false;
    pager.inert = true;
    if (entry) {
        entry.release = function (now) {
            releaseAt = now;
            score();
            unlock();
            reveal();
            loadViews();
        };
        entry.finish = function () { settle(performance.now()); };
        wake();
    } else {
        settle(holdAt);
        if (!reduce) { wake(); }
    }
    function interrupt() {
        if (!introDone && releaseAt !== null) { settle(performance.now()); }
    }
    window.addEventListener('scroll', interrupt, { passive: true });
    // Lenis can consume a wheel before native scroll fires.
    window.addEventListener('wheel', interrupt, { passive: true });
    window.addEventListener('resize', interrupt);
    document.addEventListener('click', function (event) {
        if (event.target.closest('a,button')) { interrupt(); }
    }, true);
    motion.addEventListener('change', function () {
        reduce = motion.matches;
        if (reduce) {
            loadPrints();
            letGo();
            settle(performance.now());
            PAR.tx = PAR.ty = PAR.x = PAR.y = 0;
            if (lenis) {
                lenis.destroy();
                lenis = null;
            }
        } else {
            wake();
            loadViews();
            prepareBand();
        }
        measure();
    });

    function positionLens(now, rect, camera) {
        var V = VIEWS[C.v];
        var dt = L.time ? Math.min(.085, Math.max(0, (now - L.time) / 1000)) : 0;
        L.time = now;
        // Clamp the ring and its outside ticks, even if the glass is fully open.
        var resting = M.portrait ? .105 : .082;
        /* on the back it is smaller, and clear of the maker's name */
        var ring = resting * (C.v === 1 ? (M.portrait ? .64 : .76) : .86);
        L.ring = L.ring === undefined || reduce || !introDone || Math.abs(ring - L.ring) < .0004 ? ring : L.ring + (ring - L.ring) * (1 - Math.exp(-6 * dt));
        var clearance = L.hold || L.open > .02 ? 0 : rect.width * L.ring + M.rem * .8;
        var leftLimit = (clearance - rect.left) / rect.width;
        var rightLimit = (M.vw - clearance - rect.left) / rect.width;
        /* a hand that rests holds the glass open for a few seconds, then the card is whole again */
        if (L.hold && now - L.moved > 5200) { L.hold = false; }
        L.rect = rect;
        if (L.hold && !introDone) { letGo(); }
        var chase = L.hold;
        var dock = camera?.station[0];
        var snap = camera && camera.project(dock[0],dock[1]);
        if (chase) {
            /* held, its middle goes as far as the card does, to the edge and into the corners, and the ring
               hangs over. Under a finger the view sits a little above the fingertip, which would otherwise cover it */
            var fy = L.above ? L.py - L.cr * 0.55 : L.py;
            var tx = clamp((L.px - rect.left) / rect.width, Math.max(V.box[0], leftLimit), Math.min(V.box[1], rightLimit));
            var ty = clamp((fy - rect.top) / rect.height, V.box[2], V.box[3]);
            if (camera) {
                var hit = camera.trace((L.px-rect.left)/rect.width, (fy-rect.top)/rect.height);
                var target = snap;
                if (hit && camera.alignment > .32) {
                    /* the card is 85.6 by 53.98 millimeters */
                    target = camera.project(clamp(hit[0],-42.8,42.8),clamp(hit[1],-26.99,26.99));
                }
                tx = clamp(target[0],leftLimit,rightLimit);
                ty = target[1];
            }
            var follow = L.open < .02 ? 1 : 1 - Math.exp(-13.39 * dt);
            L.x += (tx - L.x) * follow;
            if (phone.matches && M.portrait) {
                // The glass stays under the header, even on a drag.
                ty = Math.max(ty, (M.head + 18 + L.cr - rect.top) / rect.height);
            }
            L.y += (ty - L.y) * follow;
        } else if (L.open < .02) {
            /* closed, it waits over the chip, where the X-ray opens; closing, it stays where it was let go */
            var stop = snap || V.stops[0];
            L.x = stop[0];
            L.y = stop[1];
        }
        L.x = clamp(L.x, leftLimit, rightLimit);
        if (phone.matches && M.portrait) {
            L.y = Math.max(L.y,(M.head + 18 + L.ring * rect.width - rect.top) / rect.height);
        }
        /* the card is whole until a hand is on it */
        L.open += ((chase ? 1 : 0) - L.open) * (1 - Math.exp(-(chase ? 7.4 : 5.6) * dt));
        if (!chase && L.open < .004) { L.open = 0; }
        L.r = L.ring * L.open;
        var alignment = camera ? camera.alignment : 1;
        if (introDone && !reduce) { alignment *= 1 - smooth(clamp(8 * M.sy / (M.heroH * .9), 0, 1)); }
        if (alignment !== L.alignment) {
            L.alignment = alignment;
            hero.style.setProperty('--face-on',alignment.toFixed(3));
        }
        var cx = L.x * rect.width;
        var cy = L.y * rect.height;
        var cr = L.r * rect.width;
        L.cx = rect.left + cx;
        L.cy = rect.top + cy;
        L.cr = cr;
        // The two matrices multiply to the identity, even during a change of view.
        if (cr > .5) {
            var scale = L.r * 2;
            var ox = cx - cr;
            var oy = cy - cr;
            aperture.style.transform = 'matrix(' + [scale, 0, 0, scale, ox, oy] + ')';
            glass.style.transform = 'matrix(' + [1 / scale, 0, 0, 1 / scale, -ox / scale, -oy / scale] + ')';
        }
        aperture.style.opacity = cr <= .5 ? '0' : '1';
        if (lens && alignment > 0) {
            lens.style.transform = 'translate3d(' + cx.toFixed(1) + 'px,' + cy.toFixed(1) + 'px,0) scale(' + (L.r / resting).toFixed(4) + ')';
        }
        hero.classList.toggle('chase', chase);
    }

    /* A room that has dissolved, or has yet to come up, stands in the window unseen. Nothing in it need move. */
    function unseen(room, on) {
        on = on && !reduce;
        if (!room || room.classList.contains('unseen') === on) { return; }
        room.classList.toggle('unseen', on);
        document.dispatchEvent(new Event('plr-unseen'));
    }

    /* The end of the story, in its own time: the star opens under the Bear, a breath in which nothing moves but the
       snow, and the first half of the line. The snow fills the footprints one after another, from the sill to the lit
       door, and the rest of the line stands where nobody has left a trace. Then the button. Whoever goes on or touches
       anything has the whole line at once, and the button a moment after it; whoever comes back finds all of it there.
       The page is never held. The night passes as it is scrolled, stands still, and the words are gone before the
       wall that brings the name could cut them. */
    var LATE = .22;                                     /* how long after the picture rests the star is there, in windows */
    var last = { since: 0, said: 0, kept: 0, snow: 0, laid: -1, touched: 0, wheel: 0, state: '', bear: -1, gone: -1, left: -1, clear: false };
    ['wheel', 'touchstart', 'keydown', 'pointerdown'].forEach(function (name) {
        window.addEventListener(name, function () {
            var t = performance.now();
            /* the rest of a turn of the wheel is not a new one */
            if (name !== 'wheel' || t - last.wheel > 180) { last.touched = t; }
            if (name === 'wheel') { last.wheel = t; }
        }, { passive: true });
    });
    function finale(run, now, sy) {
        var here = run > -.035;
        if (here && !last.since) { last.since = now; }
        var t = here ? now - last.since : 0;
        if (here && !last.said && (t > 1200 || run > .12 || last.touched > last.since + 700)) { last.said = now; }
        if (!here && !last.said) { last.since = 0; }
        if (last.said) {
            last.snow = Math.max(last.snow, clamp((now - last.said - 450) / 1900, 0, 1), clamp((run - .12) / .26, 0, 1));
            if (!last.kept && (last.snow > .94 || run > .12 || last.touched > last.said + 300)) { last.kept = now; }
        }
        if (last.snow !== last.laid) {
            last.laid = last.snow;
            footprints.style.strokeDashoffset = (-1.05 * last.snow).toFixed(3);
        }
        /* the star, the line, the rest of it, the button */
        var state = !here ? '' : !last.said ? 'lit' : !last.kept ? 'lit said' : now - last.kept < 500 ? 'lit said kept' : 'lit said kept asked';
        if (state !== last.state) {
            last.state = state;
            ['lit', 'said', 'kept', 'asked'].forEach(function (name) { closeSec.classList.toggle(name, state.indexOf(name) >= 0); });
        }
        var gone = smooth(clamp((run - .04) / (M.portrait ? .4 : .44), 0, 1));
        /* over the cloister there is no Bear until the card has brought it */
        var bear = M.crossed ? 1 : 0;
        if (gone !== last.gone || bear !== last.bear) {
            last.gone = gone;
            last.bear = bear;
            window.polarisSky?.draw(bear, gone);
        }
        var wall = M.brow - sy;
        var left = clamp((wall - M.said) / (M.vh * .1), 0, 1);
        if (left !== last.left) {
            last.left = left;
            closeFrame.style.opacity = left < 1 ? left.toFixed(3) : '';
            closeAsk.style.pointerEvents = left < .4 ? 'none' : '';
        }
        /* the light at home goes out before the name reaches it, and the star stays */
        var hour = smooth(clamp((wall - M.door) / (M.vh * .13), 0, 1));
        if (hour !== last.hour) {
            last.hour = hour;
            hearth.style.opacity = hour < 1 ? hour.toFixed(3) : '';
        }
        var clear = here && wall > M.head;
        if (clear !== last.clear) {
            last.clear = clear;
            root.classList.toggle('starlit', clear);
        }
    }
    if (closeAsk && !reduce) {
        /* the keyboard brings it into view, wherever the page is */
        closeAsk.addEventListener('focus', function () {
            if (!closeAsk.matches(':focus-visible') || (M.sy > M.still + M.vh * LATE && M.sy < M.still + M.vh * (LATE + .4))) { return; }
            last.said = last.said || 1;
            last.kept = last.kept || 1;
            moveTo(M.still + M.vh * (LATE + .05));
        });
    }

    /* ---- one loop ------------------------------------------------------- */
    function frame(now) {
        if (!introDone) {
            if (!document.hidden) { opening(now); }
            window.requestAnimationFrame(frame);
            return;
        }
        if (lenis) { lenis.raf(now); }
        if (document.hidden || root.classList.contains('menu-open')) {
            C.t0 = now;
            window.requestAnimationFrame(frame);
            return;
        }
        var sy = M.sy = window.scrollY || 0;
        notePlace(sy);

        /* the hero as the page scrolls on */
        var end = reduce ? M.heroH : M.heroEnd || M.heroH;
        /* how far the page is through the vault: the room after it rises over it, and the card has opened, and
           gone, before that one is here */
        var from = M.bandTop - M.vh * .15;
        var progress = band ? .72 * clamp((sy - from) / Math.max(1, M.nextTop - from - M.vh * .97), 0, 1) : 0;
        var told = smooth(clamp((progress - .05) / .11, 0, 1)).toFixed(3);
        if (band && told !== M.told) {
            M.told = told;
            band.style.setProperty('--told', told);
        }
        if (hero && sy >= end && M.way !== 2) {
            M.way = 2;
            if (band) { band.classList.remove('waiting'); }
            hero.style.setProperty('--leave', reduce ? '0' : '1');
            hero.style.setProperty('--hush', reduce ? '0' : '1');
            if (band) { band.style.setProperty('--enter', '1'); band.style.setProperty('--greet', '1'); }
            unseen(hero, true);
            unseen(band, false);
        }
        if (band) {
            /* the soft edge is above the window by now and need not be drawn */
            var held = sy > M.bandTop + M.vh * .3;
            if (held !== M.held) { M.held = held; band.classList.toggle('held', held); }
        }
        if (L.open && sy >= end) { shut(); }
        if (hero && sy < end) {
            var p = clamp(sy / (M.heroH * 0.9), 0, 1);
            var away = !reduce && p > .004;
            // Read the three boxes together before writing this frame's transforms.
            var covered = hero.classList.contains('covered');
            /* One card for both rooms. It turns where it stands while the room around it changes. */
            var carried = away && !reduce && !!band && root.classList.contains('night') && stage.classList.contains('machined');
            var carry = carried ? clamp(sy / M.bandTop, 0, 1) : 0;
            if (carried !== M.carried) {
                M.carried = carried;
                M.way = -1;
                hero.classList.toggle('carried', carried);
            }
            var orbits = (!away || p <= .14) && !covered && stage && xray;
            if (away && !orbits && L.alignment !== 0) {
                L.alignment = 0;
                hero.style.setProperty('--face-on','0');
            }
            // The annotation leaves early. The mirror on the wet stone
            // still needs the current eye and scale throughout the turn.
            /* the opening goes out where it stands, and the vault rises in its place */
            var way = reduce ? 1 : sy / M.vh;
            var handed = carried && sy >= M.handAt && band.classList.contains('ready');
            var out = !reduce && (carried ? handed : way >= .82);
            if (orbits || (!reduce && !covered && !out && stage && window.polarisCard)) {
                var rect = stage.getBoundingClientRect();
                var hr = hero.getBoundingClientRect();
            }
            // Leave the mobile caption in place while navigation retracts.
            if (sy !== M.copyY || M.copyWidth !== M.vw || M.copyHeight !== M.vh) {
                M.copyY = sy;
                M.copyWidth = M.vw;
                M.copyHeight = M.vh;
                callout.style.opacity = phone.matches ? '' : (1 - smooth(clamp(sy / M.clearance, 0, 1))).toFixed(3);
            }
            // The live card goes back the way it came when leaving the first side.
            var frames = away && !carried && C.v === 0 && live && stage.classList.contains('machined');
            hero.classList.toggle('seq', frames);
            var density = away && !frames && !carried ? 1 - smooth(clamp(p * 1.7, 0, 1)) : 1;
            if (band && !reduce) {
                band.classList.toggle('waiting', carried && !handed);
                if (carried) { band.classList.add('met'); window.polarisCard.summon(); }
            }
            if (way !== M.way || out !== hero.classList.contains('unseen')) {
                M.way = way;
                /* the nave is dark before the ribs are more than a hint: one building at a time */
                var gone = clamp((way - .05) / .42, 0, 1);
                unseen(hero, out);
                unseen(heroRoom, carried && gone === 1);
                unseen(band, way <= .02);
                hero.classList.toggle('hushed', way > .3);
                hero.style.setProperty('--leave', reduce ? 0 : smooth(gone).toFixed(3));
                /* its words are gone before the next ones reach their place */
                hero.style.setProperty('--hush', reduce ? 0 : smooth(clamp((way - .03) / .3, 0, 1)).toFixed(3));
                if (band) {
                    /* its words come up in their place, as soon as those of the opening are gone */
                    band.style.setProperty('--enter', smooth(clamp((way - .2) / .38, 0, 1)).toFixed(3));
                    band.style.setProperty('--greet', smooth(clamp((way - .355) / .14, 0, 1)).toFixed(3));
                }
            }
            stage.style.opacity = density < 1 ? density.toFixed(4) : '';
            hero.classList.toggle('away', away);
            if (away) { letGo(); if (grip) { drop(); } }
            if (!orbits && L.open) { shut(); }
            var follow = 1 - Math.exp(-4.35 * Math.min(0.1, Math.max(0, (now - (PAR.at || now)) / 1000)));
            var trail = reduce || !wheeled ? 0 : sy;
            PAR.at = now;
            PAR.x += (PAR.tx - PAR.x) * follow;
            PAR.y += ((sy > 0 ? Math.min(PAR.ty, 0) : PAR.ty) - PAR.y) * follow;
            if (stage && !carried) { stage.style.transform = 'translate3d(' + PAR.x.toFixed(2) + 'px,' + (PAR.y - trail * 0.07).toFixed(2) + 'px,0)'; }
            if (h1) { h1.style.transform = 'translate3d(0,' + (-trail * 0.13).toFixed(1) + 'px,0)'; h1.style.opacity = reduce ? '1' : (1 - smooth(clamp((way - .03) / .32, 0, 1))).toFixed(3); }

            var drawn = false;
            if (!reduce && !covered && !out) {
                drawn = window.polarisCard?.hero({
                    now: now, rect: rect, room: hr, density: density, said: (now - C.said) / 1000, lens: function (camera) {
                        if (orbits) { positionLens(now,rect,camera); }
                        return [L.x, 1-L.y, L.r, (1-smooth(clamp(8*p,0,1)))*camera.alignment*clamp(L.r*40,0,1)];
                    },
                    x: -PAR.x / M.rem, y: -PAR.y / M.rem, grip: grip, arrival: frames ? 1 - p : 1,
                    carry: carried ? { way: carry, progress: progress, left: M.stage.left, top: M.stage.top, width: M.stage.width, height: M.stage.height } : null
                });
                if (carried) {
                    var kept = 1 - smooth(carry), course = window.polarisCard.course;
                    stage.style.transform = 'translate3d(' + (PAR.x * kept + course[0]).toFixed(2) + 'px,' + ((PAR.y - trail * 0.07) * kept + course[1]).toFixed(2) + 'px,0)';
                }
            }
            if (drawn && window.polarisCard.side !== C.v) { showView(window.polarisCard.side, now); }
            /* Left alone, it stirs once its answer is given, so that a hand knows it can turn it, and then it turns
               itself to its other two sides, each when the last has been read. Whoever takes it has it from then on. */
            if (!drawn || C.touched || away || grip || L.hold || pager.contains(document.activeElement)) { C.next = now + 4000; }
            else if (C.swung < 3 && now > Math.max(C.next, C.said + 4200)) {
                C.swung += 1;
                C.next = now + (C.swung === 1 ? 5200 : 10500);
                if (C.swung === 1) { window.polarisCard.nudge(1.6); } else { window.polarisCard.turn(1); }
            }
            if (orbits && !drawn) { positionLens(now,rect); }
        }

        /* a card that is being brought here is drawn by the one who brings it, up to the last moment */
        if (!reduce && band && window.polarisCard && (sy < M.bandTop + M.bandH || M.away !== '1.000' || M.gone !== '1.000')) {
            var near = (M.nextTop - sy) / M.vh;
            /* the card leaves with the page, over her arches, and closes on its way */
            var past = Math.max(0, .98 - near), rise = past < .24 ? past * past / .48 : past - .12;
            var gone = smooth(clamp((past - (M.portrait ? .36 : .56)) / (M.portrait ? .3 : .24), 0, 1)).toFixed(3);
            /* the windows of the vault go dark first, and its stone is out before hers is there. An upright window
               is long: what is left of the stone sinks away while her arches come up, so that no half of it is empty */
            var away = (M.portrait ? .56 * smooth(clamp((.94 - near) / .42, 0, 1)) + .44 * smooth(clamp((.5 - near) / .42, 0, 1)) :
                smooth(clamp((1.12 - near) / .32, 0, 1))).toFixed(3);
            if (rise !== M.rise) {
                M.rise = rise;
                band.style.setProperty('--rise', rise.toFixed(4));
            }
            /* upright, the words are gone before her arches come up behind them */
            var quit = smooth(clamp(M.portrait ? (1.06 - near) / .1 : (.9 - near) / .24, 0, 1)).toFixed(3);
            if (quit !== M.quit) { M.quit = quit; band.style.setProperty('--quit', quit); }
            var lid = smooth(clamp((1.2 - near) / .2, 0, 1)).toFixed(3);
            if (lid !== M.lid) { M.lid = lid; band.style.setProperty('--lid', lid); }
            if (gone !== M.gone || away !== M.away) {
                M.gone = gone;
                M.away = away;
                band.style.setProperty('--gone', gone);
                band.style.setProperty('--away', away);
                if (sy >= M.heroH) { unseen(band, away === '1.000' && gone === '1.000'); }
            }
            if (gone < 1 && sy > M.bandTop - M.vh * (M.carried ? .12 : .88) && !(M.carried && sy < M.handAt && band.classList.contains('ready'))) { window.polarisCard.manual(progress, now, rise, (1.02 - near) / .26); }
        }

        /* one flight, one star, one breath, and then the last line */
        if (!reduce && closeSec && M.device) {
            var lift = clamp((sy - M.liftFrom) / (M.liftTo - M.liftFrom), 0, 1);
            var near = sy > M.liftFrom - M.vh && sy < M.closeEnd;
            if (near) { window.polarisCard?.summon(); }
            /* The card comes up to the window until only its stars are left, and in the dark the rooms
               change. Then the night goes round the one star that stays, and comes to rest over the
               cloister. From then on nothing moves but the sky. */
            var run = clamp((sy - M.still) / M.vh, -1.2, 1.3);
            var came = clamp((run + .84) / .5, 0, 1), over = clamp((run + .36) / (LATE + .33), 0, 1);
            var floor = Math.max(M.view.end - sy, Math.min(M.view.rest, M.closeEnd - sy));
            if (near || (M.lift && !lift)) {
                var cast = window.polarisCard?.coda(lift, came, now, { left: M.device.left, top: M.device.top - sy, width: M.device.width, height: M.device.height });
                window.polarisSky?.cross({ cast: cast, star: { x: M.pole.x, y: floor - M.pole.up }, k: M.pole.k, came: cast ? came : 0, over: over, width: M.vw, height: M.vh });
            }
            M.crossed = over > 0;
            finale(run - LATE, now, sy);
            if (lift !== M.lift) {
                M.lift = lift;
                /* the words have gone before the card comes to where they stood */
                var part = smooth(clamp((lift - .005) / .2, 0, 1));
                readerPanel.style.setProperty('--part', part.toFixed(3));
                var away = part > .6 && !root.classList.contains('flat');
                /* the keyboard may still be in there, or on its way back */
                readerPanel.inert = away && !readerPanel.querySelector(':focus-visible');
                if (away) { window.polarisReader?.settle(); }
            }
            if (lift === 1) { window.polarisReader?.settle(); }
        }

        /* the header takes the color of the section under it, and marks where the page is */
        if (top && M.secs.length) {
            var probe = sy + M.gutter * 1.6;
            var paper = false;
            var here = '';
            for (var i = 0; i < M.secs.length; i += 1) {
                if (probe >= M.secs[i].top && probe < M.secs[i].bottom) { paper = M.secs[i].paper; }
                if (sy + M.vh * 0.5 >= M.secs[i].top && sy + M.vh * 0.5 < M.secs[i].bottom) { here = M.secs[i].id; }
            }
            travelHead(sy);
            if (root.classList.contains('night')) { paper = false; }
            if (paper !== top.classList.contains('on-paper')) { top.classList.toggle('on-paper', paper); }
            var veil = smooth(clamp(sy / Math.max(1, M.vh * (compactHead.matches ? .29 : .66)), 0, 1)).toFixed(4);
            if (veil !== M.veil) {
                M.veil = veil;
                top.style.setProperty('--veil', veil);
            }
            var moved = sy > M.vh * 0.3;
            if (moved !== top.classList.contains('scrolled')) { top.classList.toggle('scrolled', moved); }
            if (here !== top.getAttribute('data-here')) {
                top.setAttribute('data-here', here);
                $$('.nav a, #menu a').forEach(function (a) {
                    var current = a.getAttribute('href') === '#' + here;
                    a.classList.toggle('on', current);
                    if (current) { a.setAttribute('aria-current', 'location'); }
                    else { a.removeAttribute('aria-current'); }
                });
            }
            if (!M.awake) { M.awake = true; root.classList.add('awake'); }
        }

        window.requestAnimationFrame(frame);
    }
    window.requestAnimationFrame(frame);

    /* A control the keyboard comes back to is brought into view with its scene, not under the next one. */
    [[hero, function () { return 0; }], [readerPanel, function () { return placeOf(readerSec); }],
    [$('#how-title') && $('#how-title').closest('section'), function (section) { return M.portrait ? window.scrollY : placeOf(section); }]].forEach(function (pair) {
        if (!pair[0] || reduce) { return; }
        pair[0].addEventListener('focusin', function (e) {
            if (!e.target.matches(':focus-visible')) { return; }
            window.requestAnimationFrame(function () {
                if (!pair[0].contains(document.activeElement)) { return; }     /* a held key has gone on already */
                var y = pair[1](pair[0]);
                if (Math.abs(window.scrollY - y) > M.vh * .12) { moveTo(y); }
            });
        });
    });
    /* the way back by keyboard leads through the reader, whose words are put away while the card is gone */
    if (closeAsk && readerPanel) {
        closeAsk.addEventListener('keydown', function (e) {
            if (e.key === 'Tab' && e.shiftKey) { readerPanel.inert = false; }
        });
    }

    /* On paper the reader has given its answer. */
    window.addEventListener('beforeprint', function () { window.polarisReader?.settle(); });

    /* ---- the place ------------------------------------------------------ */
    /* A page refreshed again before it has arrived can lose its place. It is kept with the page's own entry in the
       history. A visitor who has already moved on is never taken back. */
    (function () {
        var state = window.history.state;
        var left = visited && state && state.wide === window.innerWidth ? state.place : null;
        var resting = 0;
        function goBack() {
            if (typeof left !== 'number' || Math.abs(window.scrollY - left) < 4) { return; }
            window.scrollTo({ top: left, behavior: 'instant' });
            if (lenis) { lenis.scrollTo(left, { immediate: true, force: true }); }
        }
        ['wheel', 'touchstart', 'pointerdown', 'keydown'].forEach(function (type) {
            window.addEventListener(type, function () { left = null; }, { passive: true, capture: true, once: true });
        });
        goBack();
        window.addEventListener('load', function () { goBack(); window.setTimeout(goBack, 60); }, { once: true });
        window.addEventListener('scroll', function () {
            window.clearTimeout(resting);
            resting = window.setTimeout(function () {
                if (document.readyState !== 'complete') { return; }
                try {
                    window.history.replaceState(Object.assign({}, window.history.state,
                        { place: Math.round(window.scrollY), wide: window.innerWidth }), '');
                } catch (e) { /* The browser keeps the place on its own. */ }
            }, 160);
        }, { passive: true });
    })();
})();
