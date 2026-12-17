// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
/* The landing page's motion. Everything here is an enhancement: the page reads complete without it.
   - the doors hold for the opening frames and stills, then swing apart;
   - the card rises into place from its rendered frames, and settles back as the page scrolls on;
   - a lens over the card shows the same card with its body turned to glass;
   - the band pins while a tile opens to the full screen and the card comes apart, frame by frame;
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
            inner.style.transitionDelay = (Math.min(i * 34, 300)) + 'ms';
            outer.appendChild(inner);
            el.appendChild(outer);
            if (i < words.length - 1) { el.appendChild(document.createTextNode(' ')); }
        });
        el.setAttribute('data-r', '');
    });

    /* ---- reveals -------------------------------------------------------- */
    var io = 'IntersectionObserver' in window ? new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
            if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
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

    /* ---- frame sequences ------------------------------------------------ */
    function Seq(canvas, dir, n) {
        this.canvas = canvas;
        this.ctx = canvas ? canvas.getContext('2d') : null;
        this.dir = dir;
        this.n = n;
        this.frames = [];
        this.ready = false;
        this.started = false;
        this.cur = -1;
    }
    Seq.prototype.load = function (onDone) {
        var self = this;
        if (this.started || !this.ctx) { return; }
        this.started = true;
        for (var i = 0; i < self.n; i += 1) {
            var image = new Image();
            image.src = self.dir + 'f-' + ('00' + i).slice(-3) + '.webp';
            self.frames.push(image);
        }
        Promise.all(self.frames.map(decoded)).then(function (results) {
            self.ready = results.every(Boolean);
            onDone(self.ready);
        });
    };
    Seq.prototype.draw = function (i) {
        i = clamp(Math.round(i), 0, this.n - 1);
        if (i === this.cur || (!this.ready && !pictureIn(this.frames[i]))) { return; }
        this.cur = i;
        /* the frames have a transparent ground: the last one must not show through the next */
        this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
        this.ctx.drawImage(this.frames[i], 0, 0, this.canvas.width, this.canvas.height);
    };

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
    var lensRead = $('#lens-read');
    var wireEnd = $('#wire-end');
    var segTag = $('.seg-tag');
    var pager = $('#pager');
    var pagerI = $('#pager-i');
    var hatch = $$('#hatch i');
    var lens = $('#lens');
    var wireLine = $('#wire-line');
    var wireNode = $('#wire-node');
    var h1 = $('.h1');
    var band = $('#band');
    var tile = $('#tile');
    var bandStage = $('#band-stage');
    var bandLabel = $('.band-label');
    var closeSec = $('#close');
    var closeBg = $('#close-bg');
    var top = $('#top');
    var EXPLODE = 32;
    var explode = new Seq($('#seq-explode'), 'card/explode/', EXPLODE);

    /* ---- smooth scrolling ----------------------------------------------- */
    var lenis = null;
    if (window.Lenis && !reduce) {
        try { lenis = new window.Lenis({ lerp: 0.1 }); } catch (e) { lenis = null; }
    }
    function scrollToEl(el) {
        if (lenis) { lenis.scrollTo(el, { duration: 1.4 }); } else { el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth' }); }
    }
    document.addEventListener('click', function (ev) {
        if (ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) { return; }
        var a = ev.target.closest ? ev.target.closest('a[href^="#"]') : null;
        if (!a || a.target || a.hasAttribute('download')) { return; }
        var target = document.getElementById(a.hash.slice(1));
        if (!target) { return; }
        ev.preventDefault();
        closeMenu();
        if (!a.closest('.nav, #menu, .foot-cols') || !target.matches('#what-we-do, #built-for, #how-it-works')) {
            scrollToEl(target);
            return;
        }

        function jump() {
            // Save the previous entry's scroll position before moving the viewport.
            if (location.hash !== a.hash) {
                try { history.pushState(null, '', a.hash); } catch (e) { location.hash = a.hash; }
            }
            if (lenis) { lenis.scrollTo(target, { immediate: true, force: true }); }
            else { target.scrollIntoView({ behavior: 'instant' }); }
            if (!target.hasAttribute('tabindex')) {
                target.setAttribute('tabindex', '-1');
                target.addEventListener('blur', function () { target.removeAttribute('tabindex'); }, { once: true });
            }
            target.focus({ preventScroll: true });
        }
        if (window.pageDust) { window.pageDust(target, jump); } else { jump(); }
    });

    /* ---- menu ----------------------------------------------------------- */
    var menu = $('#menu');
    var menuBtn = $('#menu-btn');
    if (menu) { menu.hidden = false; }
    function menuFocus(open) {
        [top, $('main'), $('footer')].forEach(function (node) { node.inert = open; });
        menu.inert = !open;
        if (phone.matches) {
            menu.toggleAttribute('data-lenis-prevent', open);
            if (open) { menu.scrollTop = 0; }
        }
        if (open) { $('a', menu).focus({ preventScroll: true }); }
        else { menuBtn.focus({ preventScroll: true }); }
    }
    function closeMenu() {
        if (root.classList.contains('menu-open')) { menuFocus(false); }
        root.classList.remove('menu-open');
        if (menuBtn) { menuBtn.setAttribute('aria-expanded', 'false'); }
        if (lenis && introDone) { lenis.start(); }
    }
    if (menuBtn) {
        menuBtn.addEventListener('click', function () {
            var open = !root.classList.contains('menu-open');
            root.classList.toggle('menu-open', open);
            menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
            menuFocus(open);
            if (lenis) { if (open) { lenis.stop(); } else { lenis.start(); } }
        });
    }
    if ($('#menu-close')) { $('#menu-close').addEventListener('click', closeMenu); }
    $$('#menu a').forEach(function (a) { a.addEventListener('click', closeMenu); });
    document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { closeMenu(); } });

    /* ---- the card's two views ------------------------------------------- */
    var view = 'surface';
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
    var L = { x: 0.4, y: 0.47, r: 0, px: 0, py: 0, cx: -1e4, cy: -1e4, cr: 0, hold: false, touch: false, id: -1, moved: -1e9 };
    /* The card's sides, in the order they are shown. stops: the two places the reticle rests on, in the frame
       (0..1 of its width and height); box: the card in the frame, the furthest the reticle can be taken;
       mm: the plane map from the frame to millimeters on the side shown, from its top left corner. All of it is
       read off the renders' own cameras (brand/card-blueprint, site-geom). pic: the side's name in the addresses
       of its pictures; the first side's pictures are in the page itself. */
    var VIEWS = [
        { stops: [[0.457, 0.427], [0.8318, 0.5995]], box: [0.363, 0.888, 0.262, 0.677], mm: [212.72, 24.731, -93.445, -3.7777, 175.17, -44.411, 0.020264, 0.4338] },
        { pic: 'back', stops: [[0.5207, 0.4363], [0.8423, 0.5308]], box: [0.345, 0.906, 0.219, 0.757], mm: [177.24, -50.148, -44.2, 41.616, 144.33, -63.126, -0.22373, 0.41659] },
        { pic: 'macro', stops: [[0.4954, 0.4237], [0.762, 0.488]], box: [0.36264, 0.89268, 0.22708, 0.70772], mm: [177.892969, -50.249395, -49.635778, 33.381821, 178.935273, -65.075792, -0.573036, 1.004702] }
    ];
    var GLIDE = 950;                 /* from one place to the next */
    var DWELL = 1700;                /* resting on a place */
    /* v: the side shown; s: which of its two places; moving: gliding there (from fx, fy, since t0), else resting since t0 */
    var C = { v: 0, s: 0, moving: false, t0: 0, fx: 0, fy: 0, held: false, hn: -1 };
    L.x = VIEWS[0].stops[0][0];
    L.y = VIEWS[0].stops[0][1];
    function pictureIn(im) { return !!im && im.complete && im.naturalWidth > 0; }
    /* how many sides can be shown: the first, and each next one whose two pictures have arrived */
    function sides() {
        var n = 1;
        while (n < VIEWS.length && pictureIn(stills[n]) && pictureIn(xrays[n])) { n += 1; }
        return n;
    }
    function labels() {
        hero.classList.add('changed');
        $$('.callout-item').forEach(function (c) {
            var v = c.getAttribute('data-v');
            c.classList.toggle('on', c.getAttribute('data-for') === view && (v === null || +v === C.v));
        });
    }
    function glide(now) { C.moving = true; C.t0 = now; C.fx = L.x; C.fy = L.y; }
    function showView(v, now) {
        var n = sides();
        v = ((v % n) + n) % n;
        if (v !== C.v) {
            C.v = v;
            stills.forEach(function (im, i) { im.classList.toggle('on', i === v); });
            xrays.forEach(function (im, i) { im.classList.toggle('on', i === v); });
            labels();
            if (pagerI) { pagerI.textContent = '0' + (v + 1); }
        }
        C.s = 0;
        glide(now);
    }
    /* The other sides are fetched once the opening settles, and join the round when they are in. Their addresses
       are built here from the sides' names and the three widths, so the script takes no address from the page */
    var WIDTHS = [1600, 2560, 3840];
    function loadViews() {
        [[stills, 'hero'], [xrays, 'xray']].forEach(function (kind) {
            kind[0].forEach(function (im, i) {
                var side = VIEWS[i] && VIEWS[i].pic;
                if (!side || im.hasAttribute('src')) { return; }
                var base = 'card/view-' + side + '-' + kind[1] + '-';
                im.srcset = WIDTHS.map(function (w) { return base + w + '.webp ' + w + 'w'; }).join(', ');
                im.src = base + WIDTHS[0] + '.webp';
                decoded(im).then(function () { if (sides() > 1) { pager.inert = false; } });
            });
        });
    }
    if ($('#pager-prev')) { $('#pager-prev').addEventListener('click', function () { showView(C.v - 1, performance.now()); }); }
    if ($('#pager-next')) { $('#pager-next').addEventListener('click', function () { showView(C.v + 1, performance.now()); }); }
    function inLens(x, y) {
        var dx = x - L.cx;
        var dy = y - L.cy;
        return dx * dx + dy * dy <= L.cr * L.cr;
    }
    function letGo() { L.hold = false; L.touch = false; L.id = -1; }
    /* the card answers the pointer: it moves a little the other way, eased, and comes back when the pointer leaves */
    var PAR = { tx: 0, ty: 0, x: 0, y: 0 };
    var heroHud = $('.hero-hud');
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
        /* a mouse: the reticle follows it only while it is inside the reticle; outside, the reticle is let go */
        hero.addEventListener('pointermove', function (ev) {
            if (!introDone || reduce || ev.pointerType !== 'mouse' || L.touch) { return; }
            if (inLens(ev.clientX, ev.clientY)) {
                L.hold = true;
                L.px = ev.clientX;
                L.py = ev.clientY;
                L.moved = performance.now();
            } else {
                L.hold = false;
            }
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

    /* ---- the small sky marks: every star flickers but the pole star ------ */
    var skies = $$('.hud-stars').map(function (el) {
        return { el: el, stars: $$('i', el).slice(1), on: false, opening: !!el.closest('.pre') };
    });
    if (skies.length && !reduce && 'IntersectionObserver' in window) {
        var LEVELS = [0.12, 0.25, 0.42, 0.68, 1];
        var seen = new IntersectionObserver(function (entries) {
            entries.forEach(function (e) {
                skies.forEach(function (s) { if (s.el === e.target) { s.on = e.isIntersecting; } });
            });
        });
        skies.forEach(function (s) { seen.observe(s.el); });
        window.setInterval(function () {
            if (!introDone || reduce || document.hidden) { return; }
            skies.forEach(function (s) {
                if (!s.on || s.opening === root.classList.contains('pre-gone')) { return; }
                s.stars.forEach(function (st) {
                    if (Math.random() < 0.2) { st.style.opacity = LEVELS[(Math.random() * LEVELS.length) | 0]; }
                });
            });
        }, 410);
    }

    /* ---- measurements --------------------------------------------------- */
    var M = { stageH: 0, vw: 0, vh: 0, heroH: 1, bandTop: 0, bandH: 1, closeTop: 0, secs: [], portrait: false, gutter: 28, side: 28, rem: 16 };
    function measure() {
        M.vw = window.innerWidth;
        M.vh = window.innerHeight;
        M.portrait = M.vw < 600 || M.vw <= M.vh;            /* the same test as the styles' upright block */
        if (phone.matches) {
            M.portrait = !(M.vw > M.vh && M.vh <= 499);
            M.head = top.offsetHeight;
        }
        M.rem = parseFloat(getComputedStyle(root).fontSize) || 16;
        /* in a very wide window the gutter is a computed length and reads as no number: the plain one stands in */
        M.gutter = (parseFloat(getComputedStyle(root).getPropertyValue('--gutter')) || 1.75) * M.rem;
        /* where the words begin: the gutter, or the edge of the centered frame of a very wide window */
        M.side = (top && parseFloat(getComputedStyle(top).paddingLeft)) || M.gutter;
        if (hero) { M.heroH = hero.offsetHeight; M.cardW = stage.getBoundingClientRect().width; }
        if (bandStage) { M.stageH = bandStage.offsetHeight; }
        if (band) {
            M.bandTop = band.offsetTop;
            M.bandH = band.offsetHeight;
            // The tile fills the pin before its transform. This excludes the scrollbar and phone chrome.
            M.pinW = tile.offsetWidth;
            M.pinH = tile.offsetHeight;
        }
        if (closeSec) { M.closeTop = closeSec.offsetTop; }
        M.secs = $$('main > section, .foot').map(function (s) {
            return { top: s.offsetTop, bottom: s.offsetTop + s.offsetHeight, paper: s.classList.contains('paper'), id: s.id };
        });
    }
    // Only the four chapter openings reserve headroom. Reuse the original
    // links, focus order and sun. No scroll listener or per-frame layout read.
    function chapterHead(sy) {
        var chapter = M.secs[0];
        for (var i = 1; i < M.secs.length; i++) {
            var next = M.secs[i];
            if (next.top >= sy + M.vh || chapter.top + M.head > sy) { break; }
            if (next.paper || next.id === 'built-for') { chapter = next; }
        }
        var y = chapter.top + 'px';
        if (top.style.getPropertyValue('--chapter') !== y) { top.style.setProperty('--chapter', y); }
        return chapter.paper;
    }
    /* The reader's place: the section at the window's middle and how far through it, written as the page moves.
       When the window changes width (a phone turned, a window dragged) the page is put back at that place, since
       the sections are other heights then. A change of height alone (a phone's bars sliding away) moves nothing. */
    var place = { id: '', f: 0, w: 0, busy: 0 };
    function notePlace(sy) {
        if (place.busy || !M.secs.length) { return; }
        var mid = sy + M.vh * 0.5;
        place.id = '';
        if (sy < 2) { return; }                              /* at the very top the page stays at the top */
        for (var i = 0; i < M.secs.length; i += 1) {
            if (mid >= M.secs[i].top && mid < M.secs[i].bottom) {
                place.id = M.secs[i].id || String(i);
                place.i = i;
                place.f = (mid - M.secs[i].top) / Math.max(1, M.secs[i].bottom - M.secs[i].top);
            }
        }
    }
    function backToPlace() {
        if (!place.id || !M.secs[place.i]) { return; }
        var s = M.secs[place.i];
        var y = Math.max(0, Math.round(s.top + place.f * (s.bottom - s.top) - M.vh * 0.5));
        if (lenis) { lenis.scrollTo(y, { immediate: true, force: true }); } else { window.scrollTo(0, y); }
    }
    function resized() {
        // Browser chrome changes the visible height, not the svh composition.
        // ResizeObserver still measures any real change to the sections.
        if (phone.matches && M.vw === window.innerWidth && M.head) {
            M.vh = window.innerHeight;
            return;
        }
        if (staged) { discardStage(); }
        var turned = place.w && Math.abs(window.innerWidth - place.w) > 1;
        measure();
        place.w = M.vw;
        if (!turned) { return; }
        backToPlace();
        /* a turned phone settles its sizes over a few frames: measure and place once more when it has */
        place.busy += 1;
        window.setTimeout(function () { measure(); backToPlace(); place.busy -= 1; }, 320);
    }
    window.addEventListener('resize', resized);
    window.addEventListener('load', measure);
    if ('ResizeObserver' in window) {
        var layout = new ResizeObserver(measure);
        $$('main > section, .foot').forEach(function (section) { layout.observe(section); });
    }
    measure();
    place.w = M.vw;

    /* ---- deferred band -------------------------------------------------- */
    function loadBand() {
        if (reduce || !band || explode.started) { return; }
        explode.load(function (ok) {
            if (ok) {
                explode.draw(0);
                band.classList.add('ready');
            }
        });
    }
    function prepareBand() {
        if (reduce || !band || !('IntersectionObserver' in window)) { return; }
        var upcoming = new IntersectionObserver(function (entries) {
            if (entries.some(function (entry) { return entry.isIntersecting; })) {
                upcoming.disconnect();
                loadBand();
            }
        }, { rootMargin: '320px' });
        upcoming.observe(band);
    }

    /* ---- opening score -------------------------------------------------- */
    var pre = $('#pre');
    var skipPre = root.classList.contains('pre-skip') || !pre || reduce;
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
    var flightWidth;
    var wireOrigin;
    var staged = null;
    var releaseWidth;

    // The owl follows the first decoded wood. All later beats are milliseconds
    // from the latch lifting. The first 220 ms unseat the leaves.
    var beat = { owl: 150, part: 220, swing: 3350, appear: 1180, headline: 1330 };
    beat.fly = beat.part + 1200;
    beat.land = beat.fly + INTRO_MS;
    beat.clear = beat.part + beat.swing;
    beat.lens = beat.land + 100;
    beat.wire = beat.land + 450;
    beat.code = beat.land + 690;
    beat.title = beat.land + 850;
    beat.line = beat.land + 1010;
    beat.tag = beat.land + 1180;
    beat.switch = beat.land + 1350;
    beat.pager = beat.land + 1460;
    beat.stars = beat.land + 1580;
    beat.rest = beat.stars + 1050;

    function track(element, keys, at, duration, easing, origin) {
        var animation = element.animate(keys, {
            delay: at, duration: duration, easing: easing || 'cubic-bezier(.32,0,.18,1)', fill: 'both'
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
        positionLens(holdAt, rect, hero.getBoundingClientRect(), segTag.getBoundingClientRect());
        return rect.width;
    }
    function score() {
        // Read geometry only once, after the fonts and prints are ready. Keep
        // both ends of the wire and the glass stationary until the last beat.
        var width = placeInstruments();
        hero.classList.add('shown');
        h1.classList.add('in');
        makeFlight(width, releaseAt + beat.fly);
        fade(stage, beat.appear, 480);
        track($('.shot', hero), [{ transform: 'scale(1.08)' }, { transform: 'scale(1)' }],
            beat.part, 3400, 'cubic-bezier(.39,.01,.22,1)');
        $$('.w > span', h1).forEach(function (word, i) {
            rise(word, beat.headline + 95 * i, '102%');
        });
        var center = lens.style.transform;
        track(lens, [
            { transform: center + ' scale(1.055)', opacity: 0 },
            { transform: center + ' scale(1)', opacity: 1 }
        ], beat.lens, 1160);
        fade(aperture, beat.lens, 1160);
        var wire = $('#wire');
        wire.style.transformOrigin = wireOrigin;
        track(wire, [
            { transform: 'scale(.12)', opacity: 0 },
            { transform: 'scale(1)', opacity: 1 }
        ], beat.wire, 970, 'cubic-bezier(.4,0,.2,1)');
        rise($('.callout-item.on .code'), beat.code, '.45rem');
        rise($('.callout-item.on .name'), beat.title, '.55rem');
        rise($('.callout-item.on .line'), beat.line, '.55rem');
        fade(segTag, beat.tag, 950);
        rise($('#seg'), beat.switch, '.45rem');
        rise(pager, beat.pager, '.45rem');
        fade(heroHud, beat.stars, 1050);
    }
    function unlock() {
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
        C.t0 = now;
        // A skipped visit needs the glass in place at first paint, too.
        if (releaseAt === null) { placeInstruments(); }
        hero.classList.add('carousel');
        loadViews();
        prepareBand();
        document.dispatchEvent(new Event('plr-settled'));
    }
    function opening(now) {
        if (releaseAt === null) {
            var elapsed = now - holdAt;
            if (prepared && elapsed >= MIN_SHOW) { release(now); }
            // Never run a half-loaded swing or hold the page hostage to a failed request.
            else if (elapsed >= MAX_SHOW) {
                // A missing print gets a dissolve to the readable page. Never
                // reveal a partial sequence or swap a late frame into a flight.
                releaseAt = now;
                hero.classList.add('shown', 'live');
                h1.classList.add('in');
                placeInstruments();
                pre.classList.add('dissolve');
                unlock();
                track(pre, [{ opacity: 1 }, { opacity: 0 }], 0, 700);
            }
            return;
        }
        var t = now - releaseAt;
        if (!flight.length) {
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
    function prepareFlight() {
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
        return Promise.all(lighting.map(decoded)).then(function (results) {
            canFly = results.every(Boolean);
            return canFly;
        });
    }
    function prepareOpening() {
        var doors = phone.matches || matchMedia('(max-width: 899px)').matches ? 'doors-small' : 'doors';
        var wood = Promise.all([prime('cathedral/' + doors + '.webp'), prime('cathedral/doors-west.webp'),
            prime('cathedral/doors-east.webp'), prime('khaklin.svg')]).then(function (results) {
            if (introDone || releaseAt !== null || !results.every(Boolean)) { return false; }
            var first = Math.max(holdAt, document.timeline.currentTime);
            $$('.pre-door').forEach(function (leaf) { fade(leaf, 0, 440, first); });
            var owl = fade($('.pre-owl'), beat.owl, 1100, first);
            return owl.finished.then(function () { return true; }, function () { return false; });
        });
        var needs = [wood, decoded(still), decoded(xray), decoded($('.brand img')), prime('grain.png'),
            prepareFlight(), document.fonts.ready];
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
    if (skipPre) {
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
            letGo();
            settle(performance.now());
            cancelAll(flight);
            PAR.tx = PAR.ty = PAR.x = PAR.y = 0;
            if (lenis) { lenis.destroy(); lenis = null; }
        } else {
            prepareFlight();
            prepareBand();
        }
        measure();
    });

    function positionLens(now, rect, hr, tb) {
        var V = VIEWS[C.v];
        // Clamp the ring and its outside ticks, even if the glass is fully open.
        var resting = M.portrait ? .105 : .082;
        var clearance = rect.width * resting + M.rem * .8;
        if (phone.matches && M.portrait) { clearance = Math.max(76, clearance); }
        var leftLimit = (clearance - rect.left) / rect.width;
        var rightLimit = (M.vw - clearance - rect.left) / rect.width;
        /* a mouse resting inside the reticle holds it for a few seconds, then it goes back to its reading */
        if (L.hold && !L.touch && now - L.moved > 5200) { L.hold = false; }
        if (L.hold && (view === 'inside' || !introDone)) { letGo(); }
        var chase = L.hold;
        if (chase) {
            /* held, it keeps to the card (a little past its edges and no further) and to the window. Under a
               finger the view sits a little above the fingertip, which would otherwise cover it */
            var fy = L.touch ? L.py - L.cr * 0.55 : L.py;
            var lo = Math.max(V.box[0] - 0.02, leftLimit);
            var hi = Math.min(V.box[1] + 0.02, rightLimit);
            var tx = clamp((L.px - rect.left) / rect.width, lo, Math.max(lo, hi));
            var ty = clamp((fy - rect.top) / rect.height, V.box[2] - 0.045, V.box[3] + 0.045);
            L.x += (tx - L.x) * 0.2;
            if (phone.matches && M.portrait) {
                // The coordinate readout rides above the glass, even on a drag.
                ty = Math.max(ty, (M.head + 40 + L.cr - rect.top) / rect.height);
            }
            L.y += (ty - L.y) * 0.2;
            C.held = true;
        } else {
            var rests = introDone && view !== 'inside' && !reduce;
            if (rests && phone.matches && !M.portrait && C.v === 0 && C.s === 0) {
                // Give the front its full first dwell after the deferred card images load.
                var loading = function (image) { return !image.complete; };
                rests = !stills.some(loading) && !xrays.some(loading) && (explode.ready || !explode.frames.some(loading));
            }
            if (C.held) { C.held = false; glide(now); }          /* let go: back to the place it was reading */
            if (C.moving) {
                var gk = reduce ? 1 : clamp((now - C.t0) / GLIDE, 0, 1);
                var ge = gk < 0.5 ? 4 * gk * gk * gk : 1 - Math.pow(2 - 2 * gk, 3) / 2;
                var stop = V.stops[C.s];
                /* on a narrow screen a place near the card's edge is read from where the whole reticle still shows */
                var sx = clamp(stop[0], leftLimit, rightLimit);
                L.x = lerp(C.fx, sx, ge);
                L.y = lerp(C.fy, stop[1], ge);
                if (gk >= 1) { C.moving = false; C.t0 = now; }
            } else if (!rests) {
                C.t0 = now;
            } else if (now - C.t0 > DWELL) {
                /* one place, then the other, then the card turns to its next side */
                if (C.s === 0) { C.s = 1; glide(now); } else { showView(C.v + 1, now); }
            }
        }
        /* the marks beside the count fill as this side's time runs */
        if (hatch.length) {
            var el = (C.s ? GLIDE + DWELL : 0) + (C.moving ? Math.min(now - C.t0, GLIDE) : GLIDE + Math.min(now - C.t0, DWELL));
            var hn = Math.min(hatch.length, Math.ceil(el / (2 * (GLIDE + DWELL)) * hatch.length));
            if (hn !== C.hn) { C.hn = hn; hatch.forEach(function (m, i) { m.classList.toggle('on', i < hn); }); }
        }
        if (view !== 'inside') { L.x = clamp(L.x, leftLimit, rightLimit); }
        var tr = view === 'inside' ? 1.12 : resting;
        if (!L.set || reduce) { L.set = true; L.r = tr; }                  /* first shown: already its full size */
        L.r += (tr - L.r) * (view === 'inside' ? .105 : .14);
        if (Math.abs(tr - L.r) < .0001) { L.r = tr; }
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
        if (lens) { lens.style.transform = 'translate3d(' + cx.toFixed(1) + 'px,' + cy.toFixed(1) + 'px,0)'; }
        if (lensRead) {
            var q = V.mm;
            var qw = q[6] * L.x + q[7] * L.y + 1;
            var mx = (q[0] * L.x + q[1] * L.y + q[2]) / qw;
            var my = (q[3] * L.x + q[4] * L.y + q[5]) / qw;
            var read = mx >= 0 && mx <= 85.6 && my >= 0 && my <= 53.98 ? 'X ' + mx.toFixed(1) + '  Y ' + my.toFixed(1) + ' mm' : '';
            if (read !== L.read) { L.read = read; lensRead.textContent = read; }
        }
        hero.classList.toggle('chase', chase);
        if (wireLine && segTag) {
            /* the leader: from the reticle's rim to just left of the tag, a circle at each end */
            var ax = rect.left - hr.left + cx;
            var ay = rect.top - hr.top + cy;
            var bx = tb.left - hr.left - M.rem * 0.75;
            var by = tb.top - hr.top + tb.height / 2;
            var dx = bx - ax;
            var dy = by - ay;
            var dl = Math.sqrt(dx * dx + dy * dy) || 1;
            var rim = dl > cr + 2 ? cr : dl;                     /* with the reticle over the tag there is no line */
            var sx = (ax + dx / dl * rim).toFixed(1);
            var sy2 = (ay + dy / dl * rim).toFixed(1);
            if (!introDone) { wireOrigin = sx + 'px ' + sy2 + 'px'; }
            if (!wireLine.hasAttribute('vector-effect')) {
                wireLine.setAttribute('x2', '1');
                wireLine.setAttribute('vector-effect', 'non-scaling-stroke');
            }
            wireLine.style.transform = 'matrix(' + [bx - sx, by - sy2, -dy / dl, dx / dl, sx, sy2] + ')';
            if (wireNode) { wireNode.style.transform = 'translate(' + sx + 'px,' + sy2 + 'px)'; }
            if (wireEnd) { wireEnd.style.transform = 'translate(' + bx + 'px,' + by + 'px)'; }
        }
    }

    /* ---- one loop ------------------------------------------------------- */
    function frame(now) {
        if (!introDone) {
            if (!document.hidden) { opening(now); }
            window.requestAnimationFrame(frame);
            return;
        }
        if (lenis) { lenis.raf(now); }
        if (document.hidden) { window.requestAnimationFrame(frame); return; }
        var sy = window.scrollY || 0;
        notePlace(sy);

        /* the hero as the page scrolls on */
        if (hero && sy < M.heroH * 1.15) {
            var p = clamp(sy / (M.heroH * 0.9), 0, 1);
            var away = !reduce && p > .004;
            // Read the three boxes together before writing this frame's transforms.
            var orbits = !away && stage && xray;
            if (orbits) {
                var rect = stage.getBoundingClientRect();
                var hr = hero.getBoundingClientRect();
                var tb = segTag.getBoundingClientRect();
            }
            // Scrub the same registered exposures in reverse when leaving the first side.
            var frames = away && canFly && C.v === 0;
            if (frames) {
                if (!flight.length || flightWidth !== M.cardW) { makeFlight(M.cardW, null); }
                var scrub = (1 - p) * INTRO_MS;
                if (flight[0].currentTime !== scrub) {
                    flight.forEach(function (animation) { animation.currentTime = scrub; });
                }
            } else if (flight.length) { cancelAll(flight); }
            hero.classList.toggle('seq', frames);
            stage.style.opacity = away && !frames ? (1 - clamp(p * 1.7, 0, 1)).toFixed(3) : '';
            hero.classList.toggle('away', away);
            if (away) { letGo(); C.t0 = now; }
            PAR.x += (PAR.tx - PAR.x) * 0.07;
            PAR.y += ((sy > 0 ? Math.min(PAR.ty, 0) : PAR.ty) - PAR.y) * 0.07;
            if (stage) { stage.style.transform = 'translate3d(' + PAR.x.toFixed(2) + 'px,' + ((reduce ? 0 : sy * 0.16) + PAR.y).toFixed(2) + 'px,0)'; }
            if (heroHud) { heroHud.style.transform = 'translate3d(' + (-PAR.x * 0.55).toFixed(2) + 'px,' + (-PAR.y * 0.55).toFixed(2) + 'px,0)'; }
            if (h1) { h1.style.transform = 'translate3d(0,' + (reduce ? 0 : -sy * 0.075).toFixed(1) + 'px,0)'; h1.style.opacity = reduce ? '1' : (1 - p * 1.3).toFixed(3); }

            /* During the opening this is measured once, under the doors. */
            if (orbits) {
                positionLens(now, rect, hr, tb);
            }
        }

        /* the band: a tile opens to the full screen while the card comes apart */
        if (!reduce && band && tile && sy >= M.bandTop - M.vh - 2 && sy < M.bandTop + M.bandH) {
            var bp = clamp((sy - M.bandTop) / Math.max(1, M.bandH - M.pinH), 0, 1);
            if (phone.matches) {
                // One continuous push, with the frame, label and folio in
                // register throughout. Never squeeze the render into a square.
                tile.style.transform = 'none';
                bandLabel.style.opacity = '1';
                bandStage.style.transform = 'scale(' + lerp(.84, 1, smooth(bp)) + ')';
                explode.draw(clamp((bp - .04) / .9, 0, 1) * (EXPLODE - 1));
            } else {
                // Finish the title fade before the tile leaves its column, in either scroll direction.
                var fadeEnd = 0.1;
                var e = smooth(clamp((bp - fadeEnd) / (0.36 - fadeEnd), 0, 1));
                var side = M.portrait ? Math.min(M.pinW * 0.56, M.pinH * 0.44) : Math.min(M.pinW * 0.27, M.pinH * 0.46);
                var left0 = M.portrait ? (M.pinW - side) / 2 : M.pinW - M.side - side;
                var top0 = M.portrait ? M.pinH * 0.5 : (M.pinH - side) / 2;
                // Center the opening on the tile. Counter the stretch so the card keeps its aspect.
                var kx = lerp(side / M.pinW, 1, e);
                var ky = lerp(side / M.pinH, 1, e);
                var ddx = (left0 + side / 2 - M.pinW / 2) * (1 - e);
                var ddy = (top0 + side / 2 - M.pinH / 2) * (1 - e);
                tile.style.transform = 'translate3d(' + ddx + 'px,' + ddy + 'px,0) scale(' + kx + ',' + ky + ')';
                if (bandStage) {
                    var k0 = Math.min(.82, side * 1.5 / (M.stageH || M.vh));
                    var zoom = lerp(k0, 1, e);
                    bandStage.style.transform = 'scale(' + zoom / kx + ',' + zoom / ky + ')';
                }
                if (bandLabel) {
                    bandLabel.style.opacity = (1 - smooth(clamp(bp / fadeEnd, 0, 1))).toFixed(3);
                }
                explode.draw(clamp((bp - 0.12) / 0.76, 0, 1) * (EXPLODE - 1));
                band.classList.toggle('end', bp > 0.9);
            }
            if (sy > M.bandTop - M.vh) { loadBand(); }
        }

        /* the closing picture drifts behind its line */
        if (!reduce && closeBg && sy > M.closeTop - M.vh && sy < M.closeTop + M.vh) {
            closeBg.style.transform = 'translate3d(0,' + ((sy - M.closeTop) * 0.046).toFixed(1) + 'px,0)';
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
            if (phone.matches) { paper = chapterHead(sy); }
            if (paper !== top.classList.contains('on-paper')) { top.classList.toggle('on-paper', paper); }
            var moved = sy > M.vh * 0.3;
            if (moved !== top.classList.contains('scrolled')) { top.classList.toggle('scrolled', moved); }
            if (here !== top.getAttribute('data-here')) {
                top.setAttribute('data-here', here);
                $$('.nav a').forEach(function (a) { a.classList.toggle('on', a.getAttribute('href') === '#' + here); });
            }
        }

        window.requestAnimationFrame(frame);
    }
    window.requestAnimationFrame(frame);
})();
