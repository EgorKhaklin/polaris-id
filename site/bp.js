// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
/* The landing page's motion. Everything here is an enhancement: the page reads complete without it.
   - the automatic entrance cues the hall, card, type and controls from one release;
   - Replay alone loads the candle, walk, original score and following scenes;
   - the card rises into place from its rendered frames, and settles back as the page scrolls on;
   - a lens over the card shows the same card with its body turned to glass;
   - the pinned section opens a five-layer WebGL card as the visitor scrolls;
   - words and blocks rise into place as they enter the screen. */
(async function () {
    'use strict';

    var root = document.documentElement;
    if (window.polarisScreening) {
        var limit;
        try {
            await Promise.race([window.polarisScreening(), new Promise(function (_, reject) {
                limit = setTimeout(function () { reject(new Error('Film load timed out')); }, 7000);
            })]);
        } catch (error) {
            root.classList.remove('lock', 'screening');
            root.classList.add('pre-skip');
        } finally {
            clearTimeout(limit);
            delete window.polarisScreening;
        }
    }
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
            inner.style.transitionDelay = (Math.min(i * 34, 300)) + 'ms';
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
        if (el.closest('.hero')) { return; }
        var sibs = el.parentNode ? $$(':scope > [data-r]', el.parentNode) : [];
        if (sibs.length > 1 && !el.hasAttribute('data-split')) { el.style.transitionDelay = (Math.min(sibs.indexOf(el) * 78, 240)) + 'ms'; }
        if (io) { io.observe(el); } else { el.classList.add('in'); }
    }
    function watchReveals() { $$('[data-r]').forEach(observeReveal); }
    if (root.classList.contains('lock')) { document.addEventListener('plr-settled', watchReveals, { once: true }); }
    else { watchReveals(); }

    /* The face is a plane. Project its local axes and origin through the same camera as
       site_seq.py (hero_camera, pose_arrive). Homogeneous screen coordinates relative to
       the center of the 16:9 stage, in units of stage width. The last row is depth. */
    function faceAt(s) {
        var remaining = Math.pow(1 - s, 3);
        var rad = Math.PI / 180;
        var pitch = (24 + 2.2 * Math.sin(1.1) - 23 * remaining) * rad;
        var yaw = (-17 - 44 * remaining) * rad;
        var lift = 17 + 1.1 * Math.sin(2) - 11.5 * remaining;
        var sin = Math.sin, cos = Math.cos;
        var run = Math.hypot(62, 238);
        var distance = Math.hypot(run, 89);
        function project(x, y, z) {
            var right = (238 * x - 62 * y) / run;
            var forward = (62 * x + 238 * y) / run;
            var up = (89 * forward + run * z) / distance;
            var depth = (run * forward - 89 * z) / distance;
            return [1.5 * right + .13 * depth, -1.5 * up - .05 * depth, depth];
        }
        var x = project(cos(yaw), sin(yaw), 0);
        var y = project(-sin(yaw) * cos(pitch), cos(yaw) * cos(pitch), sin(pitch));
        var front = .76 * sin(pitch);
        var o = project(62 + front * sin(yaw), 238 - front * cos(yaw), lift + .76 * cos(pitch) - 112);
        return x.map(function (v, i) { return [v, y[i], o[i]]; });
    }

    /* Map a rendered pose back to the face, then to its new pose. The determinant
       cancels when normalizing the homogeneous matrix. No per-frame JS or canvas. */
    function registerFace(source, target, width) {
        function cross(a, b) {
            return [a[1]*b[2] - a[2]*b[1], a[2]*b[0] - a[0]*b[2], a[0]*b[1] - a[1]*b[0]];
        }
        var inverse = source.map(function (_, i) { return cross(source[(i + 1) % 3], source[(i + 2) % 3]); });
        var m = target.map(function (row) {
            return inverse.map(function (col) { return row[0]*col[0] + row[1]*col[1] + row[2]*col[2]; });
        });
        var z = m[2][2];
        return 'matrix3d(' + [
            m[0][0]/z, m[1][0]/z, 0, m[2][0]/z/width,
            m[0][1]/z, m[1][1]/z, 0, m[2][1]/z/width,
            0, 0, 1, 0, m[0][2]/z*width, m[1][2]/z*width, 0, 1
        ] + ')';
    }

    /* Only the changing reflections need separate exposures. Each dissolves OVER
       its opaque predecessor, which retires underneath it. The last exposure is
       the actual responsive still, at identity before the reticle opens. */
    var exposures = [0, 4, 9, 15, 29];
    var peaks = [0, .30, .46, .61, .89];
    function flightTrack(width, i) {
        var source = faceAt(exposures[i] / 29);
        var from = peaks[i - 1] || 0;
        var covered = peaks[i + 1] || 1;
        var to = Math.min(1, covered + .04);
        var count = Math.ceil((to - from) * 72);
        var keys = [];
        for (var j = 0; j <= count; j += 1) {
            var u = lerp(from, to, j / count);
            // Gather speed before the cubic settle baked into pose_arrive.
            var pose = faceAt(u * u * (2 - u));
            var opacity = i ? smooth(clamp((u - from) / (peaks[i] - from), 0, 1)) : 1;
            if (u > covered) { opacity = (to - u) / (to - covered); }
            keys.push({ transform: registerFace(source, pose, width), opacity: opacity });
        }
        return { keys: keys, delay: from * INTRO_MS, duration: (to - from) * INTRO_MS };
    }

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
    var forge = $('#forge');
    var closeAsk = $('.close-ask');
    var closeFrame = $('.close-frame');
    var pager = $('#pager');
    var pagerI = $('#pager-i');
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
    var framed = ['#what-we-do', '#built-for', '#how-it-works', '#reader', '.proof'].map(function (at) {
        var parts = $$(at + ' > :not(.shot)');
        /* the first of these opens with the globe, by itself: the five windows are a scene of their own */
        return { section: $(at), parts: at === '#what-we-do' ? parts.slice(0, 1) : parts };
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
            var row = section.id === 'why-now' && $('.why-row');
            if (!row) { return at; }
            /* upright her words stand clear of the lower edge */
            if (window.innerWidth <= view) { return Math.max(at, Math.round(stand(row) + row.offsetHeight - view * .91)); }
            /* her question stands alone: clear of the header, with the next heading still below the window */
            return Math.round(Math.min(at, stand(row) - top.offsetHeight - view * .025, stand($('.how-head')) - view));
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
        if (section.id === 'what-we-do') { to += .32 * $('.atlas').offsetHeight; }
        var spare = view - head - (to - from);
        var above = spare / 2;
        /* the sphere stands close under the header, so nothing of the dial is left beside it */
        if (section.id === 'what-we-do') { above = Math.max(26, Math.min(above, view * .07)); }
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

    /* ---- the card's two views ------------------------------------------- */
    var view = 'surface';
    var iris = { open: 0, velocity: 0, time: 0 };
    function moveIris(now) {
        var goal = view === 'inside' ? 1 : 0;
        var dt = iris.time ? Math.min(.085, Math.max(0, (now - iris.time) / 1000)) : 0;
        iris.time = now;
        // Closed-form damped motion keeps the velocity when someone reverses
        // direction. The opening starts at the exact edge of the loupe.
        var delta = iris.open - goal;
        var rate = 8.8;
        var slope = iris.velocity + rate * delta;
        var drag = Math.exp(-rate * dt);
        if (reduce || Math.abs(delta) + Math.abs(iris.velocity) < .001) {
            iris.open = goal;
            iris.velocity = 0;
        } else {
            iris.open = goal + (delta + slope * dt) * drag;
            iris.velocity = (iris.velocity - rate * slope * dt) * drag;
        }
        return dt;
    }
    $$('#seg button').forEach(function (b) {
        b.addEventListener('click', function () {
            view = b.getAttribute('data-view');
            $$('#seg button').forEach(function (o) {
                var on = o === b;
                o.classList.toggle('on', on);
                o.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
            labels();
            if (hero) { hero.classList.toggle('inside', view === 'inside'); }
        });
    });

    /* ---- the lens ------------------------------------------------------- */
    /* x, y, r: the reticle in the frame (0..1); cx, cy, cr: the same on the screen, in px; px, py: the pointer */
    var L = { x: 0.4, y: 0.47, r: 0, px: 0, py: 0, cx: -1e4, cy: -1e4, cr: 0, open: 0, hold: false, touch: false, id: -1, moved: -1e9 };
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
    var C = { v: 0, said: Infinity };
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
    function labels() {
        hero.classList.add('changed');
        $$('.callout-item').forEach(function (c) {
            var v = c.getAttribute('data-v');
            var on = c.getAttribute('data-for') === view && (v === null || +v === C.v);
            c.classList.toggle('on', on);
            c.setAttribute('aria-hidden', String(!on));
        });
    }
    function showView(v, now) {
        var n = sides();
        var direction = Math.sign(v - C.v);
        v = ((v % n) + n) % n;
        if (v !== C.v) {
            C.v = v;
            stills.forEach(function (im, i) { im.classList.toggle('on', i === v); });
            xrays.forEach(function (im, i) { im.classList.toggle('on', i === v); });
            labels();
            if (pagerI) {
                var digit = document.createElement('span');
                digit.textContent = '0' + (v + 1);
                // Each numeral owns its own exposure, including during
                // a fast reversal. Leave the current one in place until
                // its light fades, without resetting the previous one.
                var old = pagerI.lastElementChild;
                if (!reduce && pagerI.animate) {
                    if (!old) {
                        old = document.createElement('span');
                        old.textContent = pagerI.textContent;
                        pagerI.replaceChildren(old);
                    }
                    old.setAttribute('aria-hidden', 'true');
                    var activeStyle = getComputedStyle(old);
                    var outset = { opacity: activeStyle.opacity, translate: activeStyle.translate };
                    var faded = old.animate([outset, { opacity: 0, translate: '0 ' + (-direction * .37) + 'em' }],
                        { duration: 315, easing: 'ease-out', fill: 'forwards' });
                    faded.finished.then(function () { old.remove(); }, function () { old.remove(); });
                    pagerI.append(digit);
                    digit.animate([{ opacity: 0, translate: '0 ' + (direction * .37) + 'em' },
                        { opacity: 1, translate: 'none' }], { duration: 470, easing: 'cubic-bezier(.24,.05,.16,1)' });
                } else { pagerI.replaceChildren(digit); }
            }
            if (v === 0) { C.said = now + 1050; }
        }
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
    function loadViews() {
        var card = !reduce && window.polarisCard;
        if (!card) { loadPrints(); return; }
        card.available.then(function (drawn) {
            if (!drawn || reduce) { loadPrints(); return; }
            modeled = true;
            root.classList.remove('flat');
            pager.inert = false;
            if (closePrint && !closePrint.complete) { closePrint.removeAttribute('src'); }
        });
    }
    stage.addEventListener('webglcontextlost', loadPrints, true);
    /* The band and the last scene share a card of their own. */
    document.addEventListener('plr-flat', loadPrints);
    document.addEventListener('drawable', loadViews);
    if ($('#pager-prev')) { $('#pager-prev').addEventListener('click', function () { showView(C.v - 1, performance.now()); }); }
    if ($('#pager-next')) { $('#pager-next').addEventListener('click', function () { showView(C.v + 1, performance.now()); }); }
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
        L.moved = performance.now();
    }
    function letGo() { L.hold = false; L.touch = false; L.id = -1; }
    function shut() { letGo(); L.open = 0; hero.classList.remove('chase'); }
    /* the card answers the pointer: it moves a little the other way, eased, and comes back when the pointer leaves */
    var PAR = { tx: 0, ty: 0, x: 0, y: 0 };
    var grip;
    if (stage) {
        // Dragging the body rocks the sample under the light. The lens
        // has its own capture, and a vertical touch still scrolls normally.
        stage.addEventListener('pointerdown', function (ev) {
            if (grip || !introDone || reduce || ev.button !== 0 || (ev.pointerType !== 'mouse' && ev.target.closest('.lens')) || !stage.classList.contains('machined')) { return; }
            var rect = stage.getBoundingClientRect();
            var hit = window.polarisCard?.camera?.trace((ev.clientX-rect.left)/rect.width, (ev.clientY-rect.top)/rect.height);
            if (!hit || Math.abs(hit[0])>42.8 || Math.abs(hit[1])>26.99) { return; }
            if (ev.pointerType !== 'mouse') { letGo(); }
            grip = { id: ev.pointerId, x: ev.clientX, y: ev.clientY, width: rect.width, dx: 0, dy: 0 };
            stage.setPointerCapture(ev.pointerId);
            stage.classList.add('held');
        });
        stage.addEventListener('pointermove', function (ev) {
            if (grip && grip.id === ev.pointerId) {
                grip.dx = (grip.x-ev.clientX) / grip.width;
                grip.dy = (grip.y-ev.clientY) / grip.width;
                if (Math.hypot(grip.dx, grip.dy) > .02) { letGo(); }
            }
        });
        ['pointerup','pointercancel','lostpointercapture'].forEach(function (type) {
            stage.addEventListener(type, function (ev) {
                if (!grip || grip.id!==ev.pointerId) { return; }
                if (type==='pointerup' && Math.abs(grip.dx)>.131) { showView(C.v+Math.sign(grip.dx),performance.now()); }
                /* a press that does not turn the card looks into it there */
                else if (type==='pointerup' && view === 'surface' && Math.hypot(grip.dx, grip.dy) < .02) { lookAt(ev); }
                grip = null;
                stage.classList.remove('held');
            });
        });
        /* the printed card cannot be turned by hand, but a finger looks into it all the same */
        stage.addEventListener('pointerup', function (ev) {
            if (!introDone || reduce || ev.pointerType === 'mouse' || view !== 'surface' || ev.target.closest('.lens') || stage.classList.contains('machined')) { return; }
            if (onCard(ev.clientX, ev.clientY)) { lookAt(ev); }
        });
    }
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
            if (!introDone || reduce || ev.pointerType !== 'mouse' || L.touch || grip) { return; }
            if (view === 'surface' && L.r < .12 && onCard(ev.clientX, ev.clientY)) { lookAt(ev); }
            else { L.hold = false; }
        });
        hero.addEventListener('pointerleave', function (ev) { if (ev.pointerType === 'mouse') { letGo(); } });
    }
    if (lens) {
        /* a finger: put on the reticle it carries it, and lets it go when lifted */
        lens.addEventListener('pointerdown', function (ev) {
            if (!introDone || reduce || ev.pointerType === 'mouse') { return; }
            L.hold = true;
            L.touch = true;
            L.id = ev.pointerId;
            L.px = ev.clientX;
            L.py = ev.clientY;
            L.moved = performance.now();
            try { lens.setPointerCapture(ev.pointerId); } catch (e) { /* the finger is followed all the same */ }
            ev.preventDefault();
        });
        lens.addEventListener('pointermove', function (ev) {
            if (L.touch && ev.pointerId === L.id) { L.px = ev.clientX; L.py = ev.clientY; L.moved = performance.now(); }
        });
        ['pointerup', 'pointercancel', 'lostpointercapture'].forEach(function (name) {
            lens.addEventListener(name, function (ev) { if (L.touch && ev.pointerId === L.id) { letGo(); } });
        });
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
        if (staged) { discardStage(); }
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

    /* ---- opening score -------------------------------------------------- */
    var pre = $('#pre');
    var skipPre = root.classList.contains('pre-skip') || !pre || reduce;
    var entry = skipPre && !reduce && window.polarisDoors;
    var approach = !skipPre && window.polarisOverture;
    var MIN_SHOW = 1900;
    var MAX_SHOW = 4700;
    var INTRO_MS = 1400;
    var holdAt = document.timeline.currentTime || performance.now();
    var releaseAt = null;
    var introDone = false;
    var prepared = false;
    var tracks = [];
    var flight = [];
    var lighting = [];
    var canFly = false;
    var liveFlight = false;
    var flightWidth;
    var staged = null;
    var releaseWidth;
    document.addEventListener('plr-resume', function (event) {
        if (introDone) { return; }
        var gap = event.detail.until - Math.max(holdAt, event.detail.since);
        holdAt += gap;
        if (releaseAt === null) { return; }
        releaseAt += gap;
        tracks.concat(flight).forEach(function (animation) {
            if (animation.startTime !== null) { animation.startTime += gap; }
        });
    });

    // The owl follows the first decoded wood. All later beats are milliseconds
    // from the latch lifting. The first 220 ms unseat the leaves.
    var beat = { owl: 150, part: 220, swing: 3350, appear: 1850, headline: 2130 };
    beat.fly = beat.part + 1860;
    beat.land = beat.fly + INTRO_MS;
    beat.clear = beat.part + beat.swing;
    beat.title = beat.land + 520;
    beat.rest = beat.land + 1600;
    // The automatic entrance has its own short score. The doorway is
    // already moving when the nave comes to life. Only then does the card
    // rise out of the dark, followed by the title, glass and controls.
    if (entry) {
        beat = {
            part: 0, appear: 965, fly: 865, land: 2265, headline: 1660,
            title: 2140, rest: entry.swing
        };
    }
    function span(at, duration) {
        return entry ? Math.min(duration, beat.rest - at) : duration;
    }

    function track(element, keys, at, duration, easing, origin) {
        var animation = element.animate(keys, {
            delay: at, duration: span(at, duration), easing: easing || 'cubic-bezier(.32,0,.18,1)', fill: 'both'
        });
        animation.startTime = origin === undefined ? releaseAt : origin;
        tracks.push(animation);
        return animation;
    }
    function fade(element, at, duration, origin) {
        return track(element, [{ opacity: 0 }, { opacity: 1 }], at, duration, undefined, origin);
    }
    function rise(element, at, distance) {
        track(element, [
            { transform: 'translateY(' + distance + ')', opacity: 0 },
            { transform: 'translateY(0)', opacity: 1 }
        ], at, 1050);
    }
    function cancelAll(list) {
        list.forEach(function (animation) { animation.cancel(); });
        list.length = 0;
    }
    function makeFlight(width, start) {
        cancelAll(flight);
        flightWidth = width;
        lighting.concat(still).forEach(function (image, i) {
            var spec = flightTrack(width, i);
            var animation = image.animate(spec.keys, {
                delay: spec.delay, duration: spec.duration, fill: 'both'
            });
            if (start === null) { animation.pause(); }
            else { animation.startTime = start; }
            flight.push(animation);
        });
    }
    function placeInstruments() {
        var rect = stage.getBoundingClientRect();
        positionLens(holdAt, rect);
        return rect.width;
    }
    function score() {
        // Read geometry only once, after the fonts and prints are ready. The
        // glass keeps its place until the last beat.
        var width = placeInstruments();
        hero.classList.add('shown');
        h1.classList.add('in');
        if (entry) {
            hero.classList.add('near', 'live');
            // The fallback print gets the same lift while a GPU is
            // unavailable. The real model rotates about its own axes.
            track(still, [
                { transform: 'translateY(7%) scale(.82)' },
                { transform: 'translateY(0) scale(1)' }
            ], beat.fly, INTRO_MS, 'cubic-bezier(.36,0,.23,1)');
        } else if (!liveFlight) { makeFlight(width, releaseAt + beat.fly); }
        fade(stage, beat.appear, entry ? 865 : 480);
        fade(top, entry ? 1980 : beat.fly + 120, entry ? 965 : 860);
        // The last reflection travels along the foil as the card lands.
        track($('.card-rim i', stage), [
            { transform: 'translateX(0)', opacity: 0 },
            { transform: 'translateX(105%)', opacity: .94, offset: .32 },
            { transform: 'translateX(295%)', opacity: 0 }
        ], beat.land - 65, 1330, 'cubic-bezier(.32,.05,.23,1)');
        $$('.w > span', h1).forEach(function (word, i) {
            rise(word, beat.headline + 95 * i, '102%');
        });
        rise($('.callout-item.on .name'), beat.title, '.55rem');
    }
    function unlock() {
        approach = null;
        root.classList.add('pre-done');
        root.classList.remove('lock');
        if (lenis) { lenis.start(); }
        [top, $('main'), $('footer')].forEach(function (node) { node.inert = false; });
        document.dispatchEvent(new Event('plr-open'));
    }
    function reveal() {
        if (root.classList.contains('pre-gone')) { return; }
        root.classList.add('pre-gone');
        document.dispatchEvent(new Event('plr-revealed'));
    }
    // Build the projection keys and register the glass while the wood is
    // still opaque. Pause at the first key, then start every track from the
    // same release timestamp. A rotation invalidates the measured positions.
    function timeDoors() {
        track($('.pre-owl'), [{ opacity: 1 }, { opacity: 0 }], 0, 700, 'cubic-bezier(.65,0,.35,1)');
        pre.style.setProperty('--unseat', beat.part + 'ms');
        pre.style.setProperty('--swing', beat.swing + 'ms');
    }
    function doorAnimations() {
        return pre.getAnimations({ subtree: true }).filter(function (animation) {
            return ['unseat', 'part', 'catch'].includes(animation.animationName);
        });
    }
    function stageOpening() {
        var first = tracks.length;
        score();
        timeDoors();
        pre.classList.add('staged');
        staged = { first: first, cues: tracks.slice(first).concat(doorAnimations()) };
        staged.cues.concat(flight).forEach(function (a) { a.pause(); a.currentTime = 0; });
    }
    function discardStage() {
        if (!staged) { return; }
        pre.classList.remove('staged');
        tracks.splice(staged.first);
        cancelAll(staged.cues);
        cancelAll(flight);
        staged = null;
        hero.classList.remove('shown');
    }
    function release(now) {
        releaseAt = now;
        if (phone.matches) { releaseWidth = M.vw; }
        if (staged) {
            staged.cues.forEach(function (a) { a.startTime = now; });
            flight.forEach(function (a) { a.startTime = now + beat.fly; });
            staged = null;
            unlock();
            return;
        }
        score();
        timeDoors();
        unlock();
        // Keep CSS's hinge and bevel keyframes, including the pseudo-elements,
        // but anchor them to the same document time as every other track.
        doorAnimations().forEach(function (animation) { animation.startTime = now; });
    }
    function settle(now) {
        if (introDone) { return; }
        introDone = true;
        var early = +getComputedStyle(callout).opacity > .5;
        if (staged) { discardStage(); }
        if (releaseAt === null) {
            if (skipPre) { root.classList.add('pre-done'); root.classList.remove('lock'); }
            else { unlock(); }
        }
        reveal();
        root.classList.add('doors-gone');
        hero.classList.remove('seq', 'entering');
        hero.classList.add('shown', 'live', 'near');
        h1.classList.add('in');
        cancelAll(tracks);
        cancelAll(flight);
        /* the question has been read; light goes along the stars of the card to its sun, and that is the answer */
        C.said = now + (releaseAt === null ? 900 : 150);
        /* asked, answered: then the controls */
        if (releaseAt !== null && !reduce) { hero.classList.add('asking'); }
        // A skipped visit needs the glass in place at first paint, too.
        if (releaseAt === null) { placeInstruments(); }
        hero.classList.add('carousel');
        // The page has been readable for a while: the instruments come up in it.
        if (releaseAt === null && !reduce && !root.classList.contains('again') && now > 2600) {
            (early ? [stage, pager] : [stage, callout, pager, $('.vouch')]).forEach(function (part) {
                part?.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 700, easing: 'ease-out' });
            });
        }
        loadViews();
        prepareBand();
        document.dispatchEvent(new Event('plr-settled'));
    }
    function opening(now) {
        if (releaseAt === null) {
            if (entry) { return; }
            var elapsed = now - holdAt;
            // Prepare the original score behind the invitation and walk.
            if (approach && approach(now) > 0) { return; }
            var leaving = pre.classList.contains('leaving');
            if (prepared && !leaving && elapsed >= MIN_SHOW) { release(now); }
            // Never run a half-loaded swing or hold the page hostage to a failed request.
            else if (leaving || elapsed >= MAX_SHOW) {
                // A missing print gets a dissolve to the readable page. Never
                // reveal a partial sequence or swap a late frame into a flight.
                releaseAt = now;
                discardStage();
                hero.classList.add('shown', 'live');
                h1.classList.add('in');
                placeInstruments();
                pre.classList.add('dissolve');
                unlock();
                reveal();
                track(pre, [{ opacity: 1 }, { opacity: 0 }], 0, 700);
            }
            return;
        }
        var t = now - releaseAt;
        if (t >= beat.appear - 360 && liveFlight && !reduce) {
            var cardBounds=stage.getBoundingClientRect();
            var roomBounds=hero.getBoundingClientRect();
            window.polarisCard?.hero({
                now: now, view: 0, x: 0, y: 0, rect: cardBounds, room: roomBounds,
                arrival: clamp((t - beat.fly) / INTRO_MS, 0, 1),
                density: entry ? smooth(clamp((t - beat.appear) / 620, 0, 1)) : 1,
                lens: function (camera) {
                    positionLens(now, cardBounds, camera);
                    return [L.x, 1 - L.y, L.r, 0];
                }
            });
        }
        if (entry) { return; }
        if ((!liveFlight && !flight.length) || pre.classList.contains('dissolve')) {
            if (t >= 700) { settle(now); }
            return;
        }
        if (t >= beat.part) { reveal(); }
        if (t >= beat.fly && t < beat.land && !hero.classList.contains('seq')) { hero.classList.add('seq'); }
        if (t >= beat.land && !hero.classList.contains('live')) {
            hero.classList.remove('seq');
            hero.classList.add('near', 'live', 'entering');
        }
        if (t >= beat.clear && !root.classList.contains('doors-gone')) { root.classList.add('doors-gone'); }
        if (t >= beat.rest) { settle(now); }
    }

    function decoded(image) {
        return image.decode().then(function () { return true; }, function () { return false; });
    }
    function prime(src) {
        var image = new Image();
        image.src = src;
        return decoded(image);
    }
    async function prepareFlight(prints) {
        // The instrument and the fallback prints describe the same arc.
        // Reserve the bandwidth and decoded surfaces for one of them.
        if (window.polarisCard && await window.polarisCard.available) {
            liveFlight = true;
            return true;
        }
        if (!prints || reduce) { return false; }
        if (!lighting.length) {
            exposures.slice(0, -1).forEach(function (index) {
                var image = new Image();
                image.className = 'arrival';
                image.alt = '';
                image.src = 'card/arrive/f-' + ('00' + index).slice(-3) + '.webp';
                stage.insertBefore(image, still);
                lighting.push(image);
            });
        }
        print(xray, 'card/xray-still-');
        return Promise.all(lighting.concat(xray).map(decoded)).then(function (results) {
            canFly = results.every(Boolean);
            return canFly;
        });
    }
    function prepareOpening() {
        var doors = phone.matches || matchMedia('(max-width: 899px)').matches ? 'doors-small' : 'doors';
        var wood = approach ? Promise.resolve(true) :
            Promise.all([prime('cathedral/' + doors + '.webp'), prime('cathedral/doors-west.webp'),
            prime('cathedral/doors-east.webp'), prime('khaklin.svg')]).then(function (results) {
            if (introDone || releaseAt !== null || !results.every(Boolean)) { return false; }
            var first = Math.max(holdAt, document.timeline.currentTime);
            $$('.pre-door').forEach(function (leaf) { fade(leaf, 0, 440, first); });
            var owl = fade($('.pre-owl'), beat.owl, 1100, first);
            return owl.finished.then(function () { return true; }, function () { return false; });
        });
        var needs = [wood, decoded(still), decoded($('.brand img')), prime('grain.png'),
            prepareFlight(true), document.fonts.ready];
        document.dispatchEvent(new CustomEvent('plr-prepare', { detail: needs }));
        Promise.all(needs).then(function (results) {
            prepared = results.every(Boolean);
            if (phone.matches && prepared && !introDone && releaseAt === null) { stageOpening(); }
        });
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
        prepareFlight();
    } else if (skipPre) {
        settle(holdAt);
        if (!reduce) { prepareFlight(); }
    } else {
        [top, $('main'), $('footer')].forEach(function (node) { node.inert = true; });
        if (lenis) { lenis.stop(); }
        prepareOpening();
    }
    function interrupt() {
        if (!introDone && releaseAt !== null) { settle(performance.now()); }
    }
    // The film is over, or was left while the doors turned: the page stands
    // whole, and then the light goes along the stars of the card once more.
    document.addEventListener('plr-fin', function () {
        interrupt();
        C.said = performance.now() + 1700;
    }, { once: true });
    window.addEventListener('scroll', interrupt, { passive: true });
    // Lenis can consume a wheel before native scroll fires.
    window.addEventListener('wheel', interrupt, { passive: true });
    window.addEventListener('resize', function () {
        if (phone.matches && releaseWidth === window.innerWidth) { return; }
        interrupt();
    });
    document.addEventListener('click', function (event) {
        if (event.target.closest('a,button')) { interrupt(); }
    }, true);
    motion.addEventListener('change', function () {
        reduce = motion.matches;
        if (reduce) {
            loadPrints();
            letGo();
            settle(performance.now());
            cancelAll(flight);
            PAR.tx = PAR.ty = PAR.x = PAR.y = 0;
            if (lenis) {
                lenis.destroy();
                lenis = null;
            }
        } else {
            prepareFlight();
            prepareBand();
        }
        measure();
    });

    function positionLens(now, rect, camera) {
        var V = VIEWS[C.v];
        var dt = moveIris(now);
        // Clamp the ring and its outside ticks, even if the glass is fully open.
        var resting = M.portrait ? .105 : .082;
        /* on the back it is smaller, and clear of the maker's name */
        var ring = resting * (C.v === 1 ? (M.portrait ? .64 : .76) : .86);
        L.ring = L.ring === undefined || reduce || !introDone || Math.abs(ring - L.ring) < .0004 ? ring : L.ring + (ring - L.ring) * (1 - Math.exp(-6 * dt));
        var clearance = rect.width * L.ring + M.rem * .8;
        var leftLimit = (clearance - rect.left) / rect.width;
        var rightLimit = (M.vw - clearance - rect.left) / rect.width;
        /* a hand that rests holds the glass open for a few seconds, then the card is whole again */
        if (L.hold && !L.touch && now - L.moved > 5200) { L.hold = false; }
        L.rect = rect;
        if (L.hold && (view === 'inside' || !introDone)) { letGo(); }
        var chase = L.hold;
        var dock = camera?.station[0];
        var snap = camera && camera.project(dock[0],dock[1]);
        if (chase) {
            /* held, the whole ring keeps to the card and to the window. Under a finger the view sits a little
               above the fingertip, which would otherwise cover it */
            var fy = L.touch ? L.py - L.cr * 0.55 : L.py;
            var tall = L.ring * rect.width / rect.height;
            var lo = Math.max(V.box[0] + L.ring + .035, leftLimit);
            var hi = Math.min(V.box[1] - L.ring - .015, rightLimit);
            var tx = clamp((L.px - rect.left) / rect.width, lo, Math.max(lo, hi));
            var ty = clamp((fy - rect.top) / rect.height, V.box[2] + tall + .01, Math.max(V.box[2] + tall + .01, V.box[3] - tall - .01));
            if (camera) {
                var hit = camera.trace((L.px-rect.left)/rect.width, (fy-rect.top)/rect.height);
                var target = snap;
                if (hit && camera.alignment > .32) {
                    /* what the ring covers of the card, in millimeters, from the card's own axes on the screen */
                    var mid = camera.project(0,0), ax = camera.project(1,0), ay = camera.project(0,1);
                    var a0 = (ax[0]-mid[0]) * rect.width, a1 = (ax[1]-mid[1]) * rect.height;
                    var b0 = (ay[0]-mid[0]) * rect.width, b1 = (ay[1]-mid[1]) * rect.height;
                    var reach = L.ring * rect.width * 1.09 / Math.max(.001, Math.abs(a0*b1-a1*b0));
                    var wide = Math.max(0, 42 - reach * Math.hypot(b0,b1)), high = Math.max(0, 26.2 - reach * Math.hypot(a0,a1));
                    target = camera.project(clamp(hit[0],-wide,wide),clamp(hit[1],-high,high));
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
        L.r = lerp(L.ring * Math.max(L.open, smooth(clamp(iris.open * 4, 0, 1))), .86, iris.open * iris.open);
        var alignment = (camera ? camera.alignment : 1) * (1 - smooth(clamp(iris.open / .28, 0, 1)));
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
       The page is never held. After the line has been read the night passes, stands still, and the words are gone
       before the wall that brings the name could cut them. */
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
        var gone = smooth(clamp((run - (M.portrait ? .36 : .38)) / (M.portrait ? .36 : .4), 0, 1));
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

    if (forge && !reduce) {
        forge.addEventListener('focusin', function (e) {
            if (!M.closed || !e.target.matches(':focus-visible')) { return; }
            var from = M.bandTop - M.vh * .3;
            moveTo(Math.round(from + .86 * (M.nextTop - from - M.vh * .97)));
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
        var from = M.bandTop - M.vh * .3;
        var progress = band ? clamp((sy - from) / Math.max(1, M.nextTop - from - M.vh * .97), 0, 1) : 0;
        /* the card is whole again, and its answer may be tried */
        var tried = reduce ? 1 : smooth(clamp((progress - .6) / .1, 0, 1)).toFixed(3);
        if (band && tried !== M.tried) {
            M.tried = tried;
            band.style.setProperty('--test', tried);
        }
        var closed = !reduce && (tried < .5 || M.nextTop - sy < M.vh * .8);
        if (forge && closed !== M.closed) {
            M.closed = closed;
            forge.classList.toggle('closed', closed);
            if (closed) { window.polarisForge?.leave(); }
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
            // Scrub the same registered exposures in reverse when leaving the first side.
            var frames = away && !carried && C.v === 0 && (canFly || (liveFlight && stage.classList.contains('machined')));
            if (frames && !liveFlight) {
                if (!flight.length || flightWidth !== M.cardW) { makeFlight(M.cardW, null); }
                var scrub = (1 - p) * INTRO_MS;
                if (flight[0].currentTime !== scrub) {
                    flight.forEach(function (animation) { animation.currentTime = scrub; });
                }
            } else if (flight.length) { cancelAll(flight); }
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
            if (away) { letGo(); }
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
                    now: now, view: C.v, rect: rect, room: hr, density: density, said: (now - C.said) / 1000, lens: function (camera) {
                        if (orbits) { positionLens(now,rect,camera); }
                        return [L.x, 1-L.y, L.r, (1-smooth(clamp(8*p,0,1)))*lerp(camera.alignment,1,iris.open)*clamp(L.r*40,0,1)];
                    },
                    x: -PAR.x / M.rem, y: -PAR.y / M.rem, grip: grip, arrival: frames ? 1 - p : 1,
                    carry: carried ? { way: carry, progress: progress, left: M.stage.left, top: M.stage.top, width: M.stage.width, height: M.stage.height } : null
                });
                if (carried) {
                    var kept = 1 - smooth(carry), course = window.polarisCard.course;
                    stage.style.transform = 'translate3d(' + (PAR.x * kept + course[0]).toFixed(2) + 'px,' + ((PAR.y - trail * 0.07) * kept + course[1]).toFixed(2) + 'px,0)';
                }
            }
            if (orbits && !drawn && !hero.classList.contains('performing')) { positionLens(now,rect); }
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
                if (document.readyState !== 'complete' || root.classList.contains('lock')) { return; }
                try {
                    window.history.replaceState(Object.assign({}, window.history.state,
                        { place: Math.round(window.scrollY), wide: window.innerWidth }), '');
                } catch (e) { /* The browser keeps the place on its own. */ }
            }, 160);
        }, { passive: true });
    })();
})();
