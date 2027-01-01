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
    /* The two scripts at the head of the page ask for each other when one is lost on the way. When both are gone
       this one does it, a few times at the most. */
    if (!window.polarisFirst && !window.pageDust) {
        try {
            var last = JSON.parse(sessionStorage.getItem('plr-lost') || 'null'), turn = last && last.path === location.pathname ? last.turn : 0;
            if (turn < 4) {
                var entry = performance.getEntriesByType && performance.getEntriesByType('navigation')[0];
                sessionStorage.setItem('plr-lost', JSON.stringify({ path: location.pathname, visit: last && turn ? last.visit : entry && entry.type, turn: turn + 1 }));
                setTimeout(function () { location.reload(); }, 200 * (turn + 1) * (turn + 1));
                return;
            }
        } catch (error) { /* The page is read as it stands. */ }
    }
    var motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    var reduce = motion.matches;
    var phone = window.matchMedia('(max-width: 600px), (min-width: 601px) and (max-width: 959px) and (max-height: 499px) and (orientation: landscape) and (pointer: coarse)');
    function $(s, r) { return (r || document).querySelector(s); }
    function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }
    function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }
    function lerp(a, b, t) { return a + (b - a) * t; }
    function smooth(t) { return t * t * (3 - 2 * t); }

    /* One camera move for both aspect ratios. The ceiling darkens before
       the assembled card leaves, at full size, over the next set of arches. */
    function cardExit(near) {
        var past = Math.max(0, .98 - near);
        return {
            rise: past < .24 ? past * past / .48 : past - .12,
            shut: clamp((1.02 - near) / .26, 0, 1),
            quit: smooth(clamp((.9 - near) / .24, 0, 1)),
            away: smooth(clamp((1.12 - near) / .32, 0, 1)),
            gone: smooth(clamp((past - .56) / .24, 0, 1))
        };
    }

    /* Coordinates are measured before transforms. An open book can grow
       by several screens without stretching either of its two transitions. */
    function passage(top, bottom, height, id) {
        if (id === 'what-we-do' && top > 0) {
            return {
                shift: 0,
                alpha: smooth(clamp((1 - top / height) / .2, 0, 1)),
                zoom: 1 + .91 * smooth(clamp((top / height - .05) / .68, 0, 1))
            };
        }
        var distance = top > 0 ? top : id === 'reader' ? 0 : Math.min(0, bottom - height);
        var phase = Math.min(1, Math.abs(distance) / height);
        return {
            shift: distance ? -distance : 0,
            alpha: 1 - smooth(clamp((phase - .29) / .42, 0, 1))
        };
    }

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

    /* ---- written capitals ------------------------------------------------ */
    /* pen.js writes them. Here is which line begins with one, and when the pen comes. */
    var ink = window.polarisInk, pens = {};
    function sign(ini, time, wait) { if (ink) { ink.sign(ini, time, wait); } }
    function signed(ini) { if (ink) { ink.signed(ini); } }
    /* by the scroll. passage.js calls it for its scenes: where the pen begins, where the letter is dry, where the page is */
    [['invited', '#how-title', '#how-title'], ['proof', '#how-it-works .verse p', '#how-it-works .verse p'], ['north', '.what-intro .statement', '.what-intro > div'], ['mask', '.built-l h2', '.built-l'], ['peace', '.close-line', '.close-line'], ['token', '.film-title p > span', '.film-title p > span'], ['door', '#reader-question', '#reader-question'], ['real', '#band .band-label .asks', '#band .band-label .asks'], ['issued', '.why .statement > span', '.why .statement > span']].forEach(function (one) {
        var line = $(one[1]), home = $(one[2]), first = line && ($('.w > span', line) || line), text = first && first.firstChild;
        if (!text || text.nodeType !== 3) { return; }
        var words = text.data.trim(), end = words.search(/\s|$/), group = document.createElement('span'), parts = ink && ink.capital(words.charAt(0));
        if (!parts) { return; }
        function rest(string) { var node = document.createElement('span'); node.className = 'ini-r'; node.textContent = string; return node; }
        group.className = 'ini-w';
        parts.forEach(function (part) { group.appendChild(part); });
        group.appendChild(rest(words.slice(1, end)));
        first.replaceChild(group, text);
        if (end < words.length) { group.after(rest(words.slice(end))); }
        home.classList.add('has-ini');
        pens[one[0]] = { ini: parts[0], home: home, said: '', at: -1, now: -1, moved: 0, last: 0, turn: null };
        if (one[0] === 'issued') {
            line.children[0].classList.add('inked');
            /* the other words of its line come after it */
            $$('.w:not(.inked) > span', line).forEach(function (node) { node.style.setProperty('--late', '480ms'); });
        }
    });
    /* The page's scroll leads the pen, down and up. Where the page comes to rest in the middle of a letter, the pen goes
       on alone to its end, so nobody is ever left with half of one. From there the scroll takes over without a jump:
       turn is where that was, in the scroll and in the ink. */
    var inkFrame = 0;
    function inkTo(one, p) {
        if (one.now === p) { return; }
        one.now = p;
        var said = p === 1 ? '' : smooth(clamp((p - .5) / .4, 0, 1)).toFixed(3), more = p === 1 ? '' : smooth(clamp((p - .66) / .34, 0, 1)).toFixed(3);
        ink.write(one.ini, p);
        if (one.said !== said) { one.said = said; one.home.style.setProperty('--rest', said); }
        if (one.more !== more) { one.more = more; one.home.style.setProperty('--more', more); }
    }
    function inkOn(now) {
        inkFrame = 0;
        Object.keys(pens).forEach(function (name) {
            var one = pens[name], dt = one.last ? Math.min(60, now - one.last) : 0;
            one.last = 0;
            if (!(one.at > 0 && one.at < 1) || one.now === 1) { return; }
            one.last = now;
            if (performance.now() - one.moved > 130) {
                one.turn = [one.at, Math.min(1, one.now + dt / 850)];
                inkTo(one, one.turn[1]);
            }
            if (!inkFrame) { inkFrame = requestAnimationFrame(inkOn); }
        });
    }
    var pen = window.polarisPen = function (name, begin, dry, at) {
        var one = pens[name];
        if (!one || reduce) { return false; }
        var p = begin === null ? 1 : clamp((at - begin) / (dry - begin), 0, 1), turn = one.turn = p === 0 || p === 1 ? null : one.turn;
        if (!(Math.abs(p - one.at) < .004)) { one.moved = performance.now(); }
        one.at = p;
        inkTo(one, !turn ? p : p < turn[0] ? turn[1] * p / turn[0] : 1 - (1 - turn[1]) * (1 - p) / (1 - turn[0]));
        if (p > 0 && p < 1 && one.now < 1 && !inkFrame) { inkFrame = requestAnimationFrame(inkOn); }
        return true;
    };

    /* ---- reveals -------------------------------------------------------- */
    var again = root.classList.contains('again');
    var visited = again;
    /* After a refresh, everything down to the lower edge of the window is already in its place. The rest waits. */
    function resume() {
        again = false;
        var height = window.innerHeight, seen = [], unread = [];
        $$('[data-r]').forEach(function (el) {
            if (io && el.closest('.why')) { return; }
            (el.getBoundingClientRect().top < height ? seen : unread).push(el);
        });
        seen.forEach(function (el) {
            el.classList.add('in');
            if (io) { io.unobserve(el); }
        });
        unread.forEach(function (el) { el.classList.add('unread'); });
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
        function reveal(line, told, delay) {
            line.style.setProperty('--wait', (told ? delay : 0).toFixed(2) + 's');
            line.classList.toggle('in', told);
            var ini = $('.ini', line);
            if (ini && told && !again) { sign(ini, 950, delay * 1000 + 40); } else if (ini) { signed(ini); }
        }
        var reach = new IntersectionObserver(function (entries) {
            var late = 0;
            entries.forEach(function (e) {
                var told = e.isIntersecting || e.boundingClientRect.top < 0;
                var line = lines[marks.indexOf(e.target)];
                if (!line || line.classList.contains('in') === told) { return; }
                /* a link brings all three at once: they still come in turn */
                reveal(line, told, .42 * late + (late && pens.issued ? .4 : 0));
                late += 1;
            });
        });
        var marks = lines.map(function (line, n) {
            var mark = document.createElement('i');
            mark.style.setProperty('--n', n);
            return line.closest('.why').appendChild(mark);
        });
        marks.forEach(function (mark) { reach.observe(mark); });
    }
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
    var closeCopy = $('.close-copy');
    var closeLine = $('.close-line', closeCopy || document);
    var closeFrame = $('.close-frame');
    var pager = $('#pager');
    var lens = $('#lens');
    var band = $('#band');
    var tile = $('#tile');
    var closeSec = $('#close');
    var readerSec = $('#reader');
    var readerPanel = $('.reader-panel');
    var receiver = $('#receiver');
    var footWord = $('#foot-word');
    /* the woman who leans on it, where there is one */
    var leaning = footWord && footWord.querySelector('.leaning'), leanShade = leaning && footWord.querySelector('.lean-shade g g'), ROBE = [300, 264, 1228, 1266];
    if (leaning) {
        Promise.all([].map.call(footWord.querySelectorAll('img'), function (picture) { return window.PolarisGL ? window.PolarisGL.arrive(picture) : picture.decode(); })).then(function () { leaning.drawn = true; }, function () { leaning.drawn = true; });
    }
    var footprints = $('.walk mask path'), hearth = $('.walk .home');
    var top = $('#top');

    /* ---- smooth scrolling ----------------------------------------------- */
    /* A phone scrolls by itself, ahead of this script. Nothing here may add to its movement or it would shake. */
    var wheeled = window.matchMedia('(any-hover: hover) and (any-pointer: fine)').matches;
    var lenis = null;
    function smoothWheel() {
        if (!window.Lenis || reduce || !wheeled || lenis) { return; }
        try { lenis = new window.Lenis({ lerp: .16 }); } catch (e) { lenis = null; }
    }
    smoothWheel();
    /* Other things move the page as well: a key, the scroll bar, a link, the browser's own search. The wheel goes on
       from where the page is then. Left alone it can miss such a jump, and the next turn of the wheel took the
       visitor back to where the wheel had stood before. */
    var led = null;
    function roll(now) {
        var y = window.scrollY;
        if (led !== null && Math.abs(y - (lenis.isScrolling === 'smooth' ? led : lenis.targetScroll)) > 2) { lenis.reset(); }
        lenis.raf(now);
        led = window.scrollY;
    }
    function moveTo(y) {
        if (lenis) { lenis.scrollTo(y, { immediate: true, force: true }); }
        else { window.scrollTo({ top: y, behavior: 'instant' }); }
    }
    /* A press on something that is still on its way in brings its scene to rest. */
    if (window.polarisStage) {
        window.polarisStage.glide = function (section) {
            var y = stand(section);
            if (window.scrollY > y - 3) { return; }
            if (lenis) { lenis.scrollTo(y, { duration: .8 }); } else { window.scrollTo({ top: y, behavior: 'smooth' }); }
        };
        /* So many pixels further, but not back over where that scene begins. */
        window.polarisStage.lean = function (section, by) {
            var y = Math.max(Math.min(window.scrollY, stand(section)), window.scrollY + by);
            if (Math.abs(y - window.scrollY) < 3) { return; }
            if (lenis) { lenis.scrollTo(y, { duration: .7 }); } else { window.scrollTo({ top: y, behavior: 'smooth' }); }
        };
    }
    // When the record opens, its room returns to document flow. Match
    // the page to the pinned view before the panel takes up any space.
    var record = $('#testing');
    if (record) {
        record.firstElementChild.addEventListener('click', function () {
            var room = record.closest('#who-acts');
            var rest = M.film && M.film.place(room);
            if (record.open) { return; }
            if (rest != null) { moveTo(rest); }
            else if (room.classList.contains('held')) { moveTo(stand(room)); }
        }, true);
    }
    // Open the native disclosure before measuring a bookmarked destination.
    function showRecord() {
        var book = $('#testing');
        if (book && /^#(testing|certified|sandboxes|evidence)$/.test(location.hash)) {
            if (!window.polarisPassage?.open(location.hash.slice(1))) { book.open = true; }
        }
    }
    showRecord();
    window.addEventListener('hashchange', showRecord);
    /* where a scene is seen best: whole, in the middle of the window under the header, or from its top if it is taller */
    var framed = ['#who-acts', '#built-for', '#how-it-works', '#reader', '.proof'].map(function (at) {
        var parts = $$(at + ' > :not(.shot,.ball,.room-view), ' + at + ' > .room-view > *');
        /* the first of these opens with the globe, by itself: the five windows are a scene of their own */
        return { section: $(at), parts: at === '#who-acts' ? parts.slice(0, 1) : parts };
    });
    /* Where the header and a whole scene do not fit into the window together, a link puts the header away.
       That is so in every low window, and in a short upright one for the scenes that need its room. */
    function low() { return window.innerHeight < 500; }
    function stand(node) {
        var y = 0;
        while (node) {
            y += node.offsetTop;
            // A fixed view still has a place in the page, at its section.
            node = node.classList.contains('room-view') ? node.parentElement : node.offsetParent;
        }
        return y;
    }
    function placeOf(section) {
        if (section === hero) { return 0; }
        var rest = M.film && M.film.place(section);
        if (rest != null) { return rest; }
        if (section.id === 'what-we-do' && portraitRooms.matches) {
            return stand(section) - (parseFloat(getComputedStyle(section).scrollMarginTop) || 0);
        }
        if (section.id === 'how-it-works' || (portraitRooms.matches && section.tagName === 'SECTION')) { return stand(section); }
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
    if (window.pageDust) {
        window.pageDust.place = function (section) { bound = section; return placeOf(section); };
        window.pageDust.move = moveTo;
    }

    /* ---- the sixteen keys ------------------------------------------------ */
    /* The keys are already hanging when the wall arrives. Only the swing is staggered. */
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
                var late = (n % 8) * 24 + (n > 7 ? 64 : 0);
                swing(key, n % 2 ? 2.4 : -2.4, late);
            });
        }, { rootMargin: '0px 0px 48px 0px' }).observe(board);
    }());

    document.addEventListener('plr-menu', function () {
        if (!lenis) return;
        if (root.classList.contains('menu-open') || root.classList.contains('record-open')) lenis.stop();
        else if (introDone) lenis.start();
    });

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
        pager.style.setProperty('--side', C.v);
        callout.setAttribute('aria-live', C.touched ? 'polite' : 'off');
        hero.classList.add('changed');
        $$('.callout-item').forEach(function (c) {
            var on = +c.getAttribute('data-v') === C.v, ini = $('.ini', c);
        /* it writes itself while the card turns. Whatever leaves is a whole letter. */
        if (ini && on && !c.classList.contains('on')) { sign(ini, 700, 110); } else if (ini && !on) { signed(ini); }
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
    var bandPrint = $('#band-poster');
    function print(im, base, edition) {
        if (im.hasAttribute('src')) { return; }
        var end = '.webp' + (edition || '');
        im.srcset = WIDTHS.map(function (w) { return base + w + end + ' ' + w + 'w'; }).join(', ');
        im.src = base + WIDTHS[0] + end;
    }
    /* Without the drawn card the way up to it is shorter, and longer again when it is back. That can happen while
       the visitor is far down the page. The scene he stands in stays before him. */
    function flatten(on) {
        if (root.classList.contains('flat') === on) { return; }
        root.classList.toggle('flat', on);
        if (introDone && M.awake && place.i > -1) { measure(); backToPlace(); }
    }
    function loadPrints() {
        modeled = false;
        flatten(true);
        if (readerPanel) { readerPanel.inert = false; }
        print(xray, 'card/xray-still-', '?2');
        if (bandPrint) { print(bandPrint, 'card/exploded-still-', '?3'); }
        decoded(xray).then(function (drawn) { if (drawn) { stage.classList.add('printed'); } });
        [[stills, 'hero'], [xrays, 'xray']].forEach(function (kind) {
            kind[0].forEach(function (im, i) {
                var side = VIEWS[i] && VIEWS[i].pic;
                if (!side) { return; }
                print(im, 'card/view-' + side + '-' + kind[1] + '-', '?2');
                decoded(im).then(function () { if (sides() > 1) { pager.inert = false; } });
            });
        });
    }
    function drawnCard() {
        modeled = true;
        flatten(false);
        pager.inert = false;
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
    var M = { sy: 0, vw: 0, vh: 0, heroH: 1, bandTop: 0, bandH: 1, closeTop: 0, closeEnd: 0, secs: [], portrait: false, gutter: 28, rem: 16 };
    var portraitRooms = matchMedia('(max-width: 760px) and (min-height: 541px), (max-aspect-ratio: 1/1)');
    M.offering = window.polarisOffering?.($('.offering'), $('#how-it-works'), reduce);
    // From the seal to the reader the page is one shot with its own clock.
    M.film = window.polarisPassage;
    var scrollTimelines = window.CSS && CSS.supports('animation-timeline:view()') && CSS.supports('animation-range:entry 0% entry 100%');
    function moveRooms(sy) {
        if (M.lastFrame === sy || !M.rooms) { return; }
        M.lastFrame = sy;
        // Reuse this loop until the camera settles after the last scroll sample.
        var moving = portraitRooms.matches && !reduce;
        var h = M.pinH || M.vh;
        /* The camera over the arches first: his hand and the light are read from where it leaves him. */
        if (M.offering && !reduce) M.rooms.forEach(function (room) {
            if (room.arches) M.offering.enter(moving && !M.fall && passage(room.top - sy, room.bottom - sy, h, room.id));
        });
        if (M.offering && M.offering.show(sy)) M.lastFrame = null;
        if (M.film) M.film.show(sy);
        M.rooms.forEach(function (room) {
            var el = room.node;
            // The mobile dissolve pins two scenes to the same rectangle.
            // Intersection alone cannot distinguish the transparent one.
            var carrying = M.offering && room.id === 'how-it-works' && el.classList.contains('carrying');
            var dark = moving && !carrying && !(M.fall && room.arches) && (room.top - sy >= h * .71 || room.id !== 'reader' && room.bottom - sy <= h * .29);
            if (room.dark !== dark) { room.dark = dark; unseen(el, dark); }
            // During a dissolve, let the viewport hold a screenful of type.
            // The reader has only an entrance. As soon as it reaches the top,
            // release it so the card can travel with the rest of the page.
            var held = moving && (room.fits || room.readerHeight > 0) && Math.abs(room.top - sy) < .85 * h &&
                (room.id !== 'reader' || sy <= room.top);
            if (room.held !== held) {
                room.held = held;
                if (held && room.readerHeight) {
                    el.style.setProperty('--reader-height', room.readerHeight + 'px');
                }
                el.classList.toggle('held', held);
            }
            if (room.id === 'how-it-works') {
                // Wait for the room to settle before moving in on the seal.
                // A short reversal should not restart the shot.
                var approach = (room.top - sy) / h;
                var threshold = M.offering ? .01 : .14;
                // Release the close-up before the glove clears its room.
                var retreat = carrying ? .06 : .69;
                if (approach < threshold || approach > retreat || sy > room.bottom) {
                    el.classList.toggle('arrived', approach < threshold && sy <= room.bottom);
                }
                if (!scrollTimelines && room.exchange) {
                    var exit = 1 - (room.bottom - sy) / h;
                    var fade = moving && exit > .25 ? String(1 - smooth(clamp((exit - .25) / .25, 0, 1))) : '';
                    if (fade !== room.fade) { room.fade = fade; room.exchange.style.opacity = fade; }
                }
            }
            if (scrollTimelines && !room.arches) {
                var passing = moving && (room.top - sy > h * .5 || room.id !== 'reader' && room.bottom - sy < h * .5);
                if (room.passing !== passing) { el.classList.toggle('passing', passing); room.passing = passing; }
                return;
            }
            var pose = moving && !carrying && passage(room.top - sy, room.bottom - sy, h, room.id);
            var shift = !held && pose && pose.alpha && pose.shift;
            var offset = shift ? '0 ' + shift.toFixed(2) + 'px' : '';
            var opacity = pose && pose.alpha < 1 ? String(+pose.alpha.toFixed(3)) : '';
            if (room.arches && M.offering && !reduce) return;
            if (room.arches) {
                if (scrollTimelines && sy >= room.top) { offset = opacity = ''; }
                var scale = pose && pose.alpha && pose.zoom > 1 ? String(+pose.zoom.toFixed(4)) : '';
                if (room.arches.style.scale !== scale) { room.arches.style.scale = scale; }
                if (!scrollTimelines) {
                    var pause = moving ? clamp(sy - room.top, 0, .42 * h) : 0;
                    if (pause !== room.pause) {
                        room.pause = pause;
                        room.arches.style.translate = room.arches.nextElementSibling.style.translate = pause ? '0 ' + pause + 'px' : '';
                    }
                    var departing = moving ? clamp(1 - (room.bottom - sy) / h, 0, 1) : 0;
                    var ink = departing > .06 ? String(1 - smooth(clamp((departing - .06) / .29,0,1))) : '';
                    if (room.ink !== ink) { room.ink = ink; room.arches.nextElementSibling.style.opacity = ink; }
                }
            }
            if (room.offset !== offset) { el.style.translate = offset; room.offset = offset; }
            if (room.opacity !== opacity) { el.style.opacity = opacity; room.opacity = opacity; }
            el.classList.toggle('passing', !!pose && pose.alpha < .5);
        });
    }
    function measure() {
        /* where the card's last window comes to rest, and where the scene is over */
        if (closeSec) {
            M.closeTop = closeSec.offsetTop + (parseFloat(getComputedStyle(closeSec).paddingTop) || 0);
            M.closeEnd = closeSec.offsetTop + closeSec.offsetHeight;
        }
        M.vw = window.innerWidth;
        M.vh = window.innerHeight;
        if (closeSec && receiver) {
            /* on the way out the reader hangs in the window, not in the page */
            window.polarisPassage?.unwalk?.();
            /* the reader's screen, in the page, and the stretch in which its card is lifted off */
            var dish = receiver.parentElement, spot = dish;
            /* the reader stands still for a while before its card leaves: the page goes on by that much above it */
            var kept = readerSec.clientTop, readerAt = readerSec.offsetTop + kept, readerEnd = stand(readerPanel) + kept + readerPanel.offsetHeight;
            M.device = { left: 0, top: stand(dish) + kept, width: dish.offsetWidth, height: dish.offsetHeight };
            while (spot) { M.device.left += spot.offsetLeft; spot = spot.offsetParent; }
            M.sceneH = closeFrame.offsetHeight || M.vh;
            M.liftTo = M.closeTop - M.sceneH * .07;
            M.liftFrom = Math.min(M.liftTo - M.sceneH * .42, Math.max(readerAt + M.sceneH * .17,
                readerEnd - M.sceneH * .83));
            // On a short screen, release the card while its top edge is
            // still in view. The floating layer must already be pinned.
            M.partFrom = M.liftFrom;
            M.liftFrom = Math.min(M.liftFrom, Math.max(M.closeTop - M.sceneH * 1.075,
                readerAt, M.device.top + .34 * M.device.height - .145 * M.sceneH));
            /* The reader stands on its pillar. Where the whole page of it fits in the window, it stays
               where it is from the first step on, and only the words leave. */
            if (readerEnd <= readerAt + M.vh) { M.partFrom = M.liftFrom = readerAt; }
            M.skyCast = null;
            /* the pole star, as the closing picture shows it: from the left, and up from its end */
            var chart = $('.polestar').getBoundingClientRect(), view = $('.heaven'), ground = view.getBoundingClientRect().bottom;
            M.pole = { x: chart.left + chart.width * .2811, up: ground - chart.top - chart.height * .3427, k: chart.width / 180 };
            /* the picture passes until it comes to rest there, and leaves with the scene */
            var rest = parseFloat(getComputedStyle(view).top) || 0;
            M.view = { end: closeSec.offsetTop + view.offsetHeight, rest: rest + view.offsetHeight };
            M.still = closeSec.offsetTop - rest;
            /* The woman leans on the name as on a wall, one elbow on the crown of the O and the other on the tip of the A, so the
               letters say how tall she is. In an upright window they are small. There her elbows lie on the O and on the R, and on a
               phone, where the name takes the whole width, on the bowl of the P and on the R
               if the window is high enough.
               Her head stays clear of the header, for which a low window has a slightly smaller name. On a phone turned sideways
               she needs all of the height, and the small name in the header makes room for the great one. */
            if (leaning) {
                var amid = M.vw < 1.08 * M.vh, low = !amid && M.vh <= 540 || amid && M.vh <= 600, free = low ? 8 : M.vw < 1440 ? 58 : 40, tall, post;
                var floor = $('.foot');
                floor.style.removeProperty('--in');
                var high = floor.offsetTop + footWord.offsetTop + footWord.offsetHeight - (floor.offsetTop + floor.offsetHeight - M.vh), fits;
                [[!amid, .9556, 336.9, 1290], [M.vw <= 660, 2.176, 446, 1262], [true, 1.7, 416, 1262]].some(function (way) {
                    if (!way[0]) { return false; }
                    tall = way[1];
                    post = [way[2], way[3]];
                    fits = (high - free) / (98.4 + 105.7 * tall) / (footWord.offsetWidth / 616.2);
                    return !amid || fits >= 1;
                });
                footWord.style.setProperty('--k', tall);
                footWord.style.setProperty('--from', ((post[0] + 1) / 6.162).toFixed(3) + '%');
                if (fits < 1 && fits > .8) {
                    floor.style.setProperty('--in', (51.3 * (1 - fits)).toFixed(3) + '%');
                    M.closeEnd = closeSec.offsetTop + closeSec.offsetHeight;
                }
            }
            /* where the name comes to rest under the star */
            var foot = $('.foot'), wordTop = footWord.offsetTop;
            /* the first dark of the wall over the name, in the page, and the lower edge of the button, in the window */
            M.brow = foot.offsetTop + wordTop - .04 * Math.max(M.vw, 1.7768 * M.sceneH);
            M.said = closeAsk.offsetTop + closeAsk.offsetHeight;
            /* the great name puts the last words out one after the other, slowly, and before its upper edge is where
               they stand. First the button, then the line. Where the name comes to rest they are gone in any case. */
            M.name = foot.offsetTop + wordTop;
            var least = M.name - Math.min(foot.offsetTop + foot.offsetHeight - M.vh, M.closeEnd - M.sceneH) + .03 * M.vh;
            /* the line is set from its middle */
            var under = closeLine.offsetTop + closeLine.offsetHeight / 2;
            var gone = Math.max(least, under + .05 * M.vh), asked = Math.max(least, M.said + .04 * M.vh);
            M.lean = null;
            if (leaning) {
                var unit = footWord.offsetWidth / 616.2, u = function (x) { return post[0] + (x - post[1]) * .1817 * tall; };
                /* where she stands: at the end of the page, or before it, where the end of it takes the name up under the header */
                var stands = Math.max(least - .03 * M.vh, free + (105.7 * tall - 7.6) * unit);
                leanShade.setAttribute('transform', 'translate(' + post[0] + ' 4.6) scale(' + (.1817 * tall).toFixed(5) + ') translate(' + -post[1] + ' -632)');
                /* the edges of her robe, under her arms and on the floor, for the shadows of the letters */
                footWord.robe = [u(ROBE[0]), u(ROBE[1]), u(ROBE[2]), u(ROBE[3])];
                M.lean = { rest: stands, crown: (low ? 58 : free) - (7.6 - 105.7 * tall) * unit - 4 };
                /* the last words have gone before anyone stands there */
                gone = Math.max(gone, stands + .50 * M.vh);
                asked = Math.max(asked, gone + .12 * M.vh);
            }
            M.hush = [asked, .27 * M.vh, gone, M.lean ? .34 * M.vh : .4 * M.vh];
            if (last) { last.left = last.quiet = -1; }
            /* the threshold of the lit door, where the picture comes to rest */
            var lit = hearth.getBoundingClientRect();
            M.door = M.view.rest - ground + lit.bottom;
            /* the same door, and the top of its picture, for the walk that ends in front of it */
            var frame = getComputedStyle(closeSec.querySelector('.polestar')), wide = parseFloat(frame.width) / .10766;
            M.goal = { x: lit.left + lit.width / 2, y: M.view.rest - ground + lit.top + lit.height / 2, top: rest,
                wide: wide, high: wide, left: (M.vw - wide) * (parseFloat(getComputedStyle(closeSec).getPropertyValue('--lean')) || .5), foot: M.view.rest - ground + chart.bottom + .40245 * wide };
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
            var after = M.next = band.nextElementSibling;
            M.nextTop = after.offsetTop - (portraitRooms.matches ? 0 : parseFloat(getComputedStyle(after).scrollMarginTop) || 0);
      /* The camera goes down from the card to the court over this stretch of the page (passage.js). It is added at the
         end of the vault, so the card opens and closes where it always has. */
      M.fall = null;
      if (!reduce && M.film && M.film.descend && after.querySelector('.why-row')) {
        var landing = after.offsetTop - (parseFloat(getComputedStyle(after.querySelector('.why-row')).scrollMarginTop) || 0);
        M.nextTop -= parseFloat(getComputedStyle(band).scrollMarginBottom) || 0;
        M.fall = { from: M.nextTop - .86 * (portraitRooms.matches && M.pinH || M.vh), to: landing - (portraitRooms.matches ? .08 : .34) * M.vh, at: null };
      /* the first of her words comes when the camera has all but stopped */
      var word = after.querySelector(':scope > i');
      if (word) {
        after.style.removeProperty('--wait');
        var heard = after.offsetTop + word.offsetTop - M.vh;
        M.fall.to = Math.max(after.offsetTop, Math.min(M.fall.to, M.fall.from + (heard - M.fall.from) / .91));
        var early = M.fall.from + .91 * (M.fall.to - M.fall.from) - heard;
        if (early > 1) after.style.setProperty('--wait', early.toFixed(1) + 'px');
      }
      }
        }
        /* a link from another page, and the keyboard, find the same places */
        framed.forEach(function (f) {
            if (f.section) { f.margin = (stand(f.section) - placeOf(f.section)) + 'px'; }
        });
        M.secs = $$('main section, .foot').map(function (s) {
            var frame = $(':scope > .room-view', s);
            // Keep the reader's place in the document while its contents are
            // fixed. An open disclosure can make it taller than its flight path.
            var readerHeight = s === readerSec && frame && portraitRooms.matches && !reduce
                ? (frame.offsetHeight ? frame : s).getBoundingClientRect().height : 0;
            var y = s === hero ? 0 : s.offsetTop;               /* it stands still while the page moves */
            return { node: s, top: y, bottom: y + s.offsetHeight, paper: s.classList.contains('paper'), id: s.id,
                readerHeight: readerHeight,
                fits: !!frame && Math.max(s.offsetHeight, frame.offsetHeight) <= (M.pinH || M.vh),
                arches: s.id === 'what-we-do' && $('.shot', s),
                exchange: s.id === 'how-it-works' && $('.exchange', s) };
        });
        M.rooms = M.secs.filter(function (s) {
            return (M.film && !reduce ? ['what-we-do'] : ['what-we-do','how-it-works','who-acts','built-for','reader']).indexOf(s.id) >= 0;
        });
        M.lastFrame = null;
        if (M.offering) M.offering.measure(reduce, portraitRooms.matches);
        else if (M.film && !reduce) M.film.measure(M.vw, M.vh);
        /* the wall of the five nations stands still between these two places */
        var wall = $('.admitted');
        /* over the globe the wall is a layer of its own */
        if (wall && wall.closest('.record-hall')) { wall = null; }
        var wallTop = wall ? stand(wall) : 0;
        M.wall = wall && wall.offsetHeight && !reduce ? [wallTop, wallTop + wall.offsetHeight - wall.firstElementChild.offsetHeight] : null;
        M.parts = $$('main section, .what-intro, .admitted, .proof, .caps, .foot').filter(function (s) { return s.offsetHeight && !s.closest('.record-hall'); }).map(function (s) {
            var y = s === hero ? 0 : stand(s);
            return { top: y, bottom: y + s.offsetHeight };
        });
        /* Finish reading the layout before changing styles on any section. */
        if (foot && M.wordTop !== wordTop) {
            M.wordTop = wordTop;
            closeSec.style.setProperty('--stand', wordTop + 'px');
            foot.style.setProperty('--stand', wordTop + 'px');
        }
        framed.forEach(function (f) {
            if (f.section && f.section.style.scrollMarginTop !== f.margin) { f.section.style.scrollMarginTop = f.margin; }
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
        if (root.classList.contains('restoring-head')) {
            edge = y;
            if (!tucked) { tucked = true; top.classList.add('tucked'); }
            return;
        }
        var next = tucked;
        var led = root.classList.contains('dusting') || performance.now() < linked || (!again && !tucked && y - edge > M.vh);
        /* on the way down, or by a link, it stays out of the way of the wall that fills the window */
        var held = M.wall && y > M.wall[0] - 4 && y < M.wall[1] + 24 && (!root.classList.contains('dusting') || y > M.wall[1] - 4);
        if (led || wasLed) { near = false; }
        wasLed = led;
        if (place.away && y - place.from > 54) { place.away = false; }
        if (led) { next = y >= 19 && !!(held || bare(y)); }
        else if (near || y < 19 || (reduce && M.vh >= 500)) { next = false; }
        else if (!reduce && y >= M.liftFrom && y < M.liftTo) { next = true; edge = y; }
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
    var place = { i: -1, f: 0, w: 0, h: 0, pending: false, timer: 0, bound: null, away: false, from: 0 };
    var coarse = window.matchMedia('(pointer: coarse)');
    function notePlace(sy) {
        if (place.timer || !M.secs.length) { return; }
        /* On rotation WebKit can clamp scrollY to the shorter page before
           resize fires. Keep the position measured in the previous view. */
        var told = window.polarisView;
        if ((told ? told.w : window.innerWidth) !== place.w || (told ? told.h : window.innerHeight) !== place.h) { return; }
        var mid = sy + M.vh * 0.5;
        place.i = -1;
        place.run = (sy - M.still) / (M.sceneH || M.vh);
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
        if (!place.bound && !reduce && place.run > -.4 && place.run < 1.2) { y = Math.round(M.still + place.run * (M.sceneH || M.vh)); }
        if (lenis) { lenis.resize(); lenis.scrollTo(y, { immediate: true, force: true }); } else { window.scrollTo(0, y); }
        /* turned onto its side, the window has no room for the header over the scene; turned back, it has */
        var away = place.bound ? bare(y) : M.vh < 500 || (tucked && !place.away);
        place.away = !place.bound && M.vh < 500 && (place.away || !tucked);
        edge = place.from = y;
        tucked = away && y >= 19;
        top.classList.toggle('tucked', tucked);
    }
    /* A scroll or a new link takes priority over any remaining resize correction. */
    function releasePlace() {
        if (!place.timer) { return; }
        window.clearTimeout(place.timer);
        place.timer = 0;
        place.bound = null;
    }
    function fitWindow() {
        place.pending = false;
        shut();
        measure();
        if (!place.timer) { return; }
        /* in the middle of a jump the place is the one the link was for */
        if (window.pageDust?.rest?.()) { place.bound = bound; }
        backToPlace();
    }
    function finishResize() {
        measure();
        if (!root.classList.contains('dusting')) { backToPlace(); }
        releasePlace();
    }
    function resized() {
        var w = window.innerWidth, h = window.innerHeight;
        if (w === place.w && h === place.h) { return; }
        /* Sliding browser bars leave the svh layout of a phone or a tablet in place. A narrow desktop
           window can change height independently, as can a window crossing square. */
        var bars = coarse.matches && w === place.w && (w <= h) === (w <= place.h) && (phone.matches || Math.abs(h - place.h) < 130);
        place.w = w;
        place.h = h;
        if (bars) { M.vh = h; return; }
        /* Keep one anchor throughout a drag and correct once after the final frame. */
        if (!place.pending) {
            place.pending = true;
            window.requestAnimationFrame(fitWindow);
        }
        window.clearTimeout(place.timer);
        /* A phone is turned in one go. Nobody draws at its edge. */
        place.timer = window.setTimeout(finishResize, coarse.matches ? 90 : 320);
    }
    ['wheel', 'touchstart', 'pointerdown', 'keydown', 'click', 'popstate'].forEach(function (type) {
        window.addEventListener(type, releasePlace, { passive: true, capture: true });
    });
    window.addEventListener('resize', resized);
    window.addEventListener('load', measure);
    if ('ResizeObserver' in window) {
        var layout = new ResizeObserver(measure);
        /* The reader's own frame is only there while the reader is held: it comes and goes with the scrolling, and says nothing about the layout. */
        $$('main section, .room-view, .foot').forEach(function (section) { if (!section.matches('#reader > .room-view')) { layout.observe(section); } });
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
    var INTRO_MS = 1180;
    var holdAt = document.timeline.currentTime || performance.now();
    var releaseAt = null;
    var introDone = false;
    var tracks = [];
    var live = false;
    // Milliseconds from the release of the doors. The doorway is already
    // moving when the nave comes to life. Only then does the card rise out of
    // the dark, followed by the title, glass and controls.
    var beat = {
        appear: 690, fly: 600, land: 1780,
        title: 1180, rest: entry ? entry.swing : 0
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
        hero.classList.add('near', 'live');
        // The fallback print gets the same lift while a GPU is
        // unavailable. The real model rotates about its own axes.
        track(still, [
            { transform: 'translateY(7%) scale(.82)' },
            { transform: 'translateY(0) scale(1)' }
        ], beat.fly, INTRO_MS, 'cubic-bezier(.36,0,.23,1)');
        fade(stage, beat.appear, 865);
        fade(top, 1460, 890);
        // The last reflection travels along the foil as the card lands.
        track($('.card-rim i', stage), [
            { transform: 'translateX(0)', opacity: 0 },
            { transform: 'translateX(105%)', opacity: .94, offset: .32 },
            { transform: 'translateX(295%)', opacity: 0 }
        ], beat.land - 65, 1330, 'cubic-bezier(.32,.05,.23,1)');
        var motto = $('.callout-item.on .name');
        rise(motto, beat.title, '.28em');
        rise($('.yes', motto), beat.title + 370, '.25em');
        fade($('.explore', hero), beat.land, 580);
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
        if (releaseAt === null && !reduce && !visited && now > 2600) {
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
        return (window.PolarisGL ? window.PolarisGL.arrive(image) : image.decode()).then(function () { return true; }, function () { return false; });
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
        if (M.film) M.film.compose(reduce);
        if (M.offering) M.offering.compose(reduce);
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
            smoothWheel();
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
        if (L.visible !== (cr > .5)) {
            L.visible = cr > .5;
            aperture.style.opacity = L.visible ? '1' : '0';
        }
        if (lens && alignment > 0 && (L.r || !L.closed)) {
            L.closed = !L.r;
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
       door, and the rest of the line stands where nobody has left a trace. Then the button. Each waits for the one
       before it, however fast the page is scrolled, and whoever walks in from the doors again sees it again.
       The page is never held. The night passes as it is scrolled, stands still, and the words are gone before the
       wall that brings the name could cut them. */
    var LATE = .09;                                     /* how long after the picture rests the star is there, in windows */
    var last = { since: 0, said: 0, kept: 0, snow: 0, laid: -1, touched: 0, wheel: 0, state: '', bear: -1, gone: -1, left: -1, clear: false, quick: false, at: 0 };
    ['wheel', 'touchstart', 'keydown', 'pointerdown'].forEach(function (name) {
        window.addEventListener(name, function () {
            var t = performance.now();
            /* the rest of a turn of the wheel is not a new one */
            if (name !== 'wheel' || t - last.wheel > 180) { last.touched = t; }
            if (name === 'wheel') { last.wheel = t; }
        }, { passive: true });
    });
    function finale(run, now, sy) {
        /* walked in through the doors, it begins as soon as the visitor has arrived */
        var here = run > (M.film && M.film.walk ? (last.state ? -LATE - .035 : -LATE - .012) : last.state ? -.09 : -.035);
        if (here && !last.since) { last.since = now; }
        var t = here ? now - last.since : 0;
        /* whoever hurries on hears it sooner, so that nobody leaves without the last line */
        var haste = here ? smooth(clamp((run - .06) / .3, 0, 1)) : 0, dt = Math.min(100, now - (last.at || now));
        if (here && !last.said && (t > 1200 || t > 700 - 560 * haste && (run > .12 || last.touched > last.since))) { last.said = now; }
        /* back at the doors all of it is still to come */
        if (!here && !last.quick) {
            last.since = last.said = last.kept = 0;
            last.snow = Math.max(0, last.snow - Math.min(100, now - (last.at || now)) / 900);
        }
        last.at = now;
        if (last.said) {
            if (now - last.said > 200 - 140 * haste) { last.snow = Math.min(1, last.snow + dt / (1300 - 950 * haste)); }
            if (!last.kept && last.snow > .94) { last.kept = now; }
        }
        if (last.snow !== last.laid) {
            last.laid = last.snow;
            footprints.style.strokeDashoffset = (-1.05 * last.snow).toFixed(3);
        }
        haste = Math.round(5 * haste) / 5;
        if (haste !== last.haste) { last.haste = haste; closeSec.style.setProperty('--haste', haste); }
        /* the star, the line, the rest of it, the button */
        if (here && last.kept) { last.quick = false; }
        var state = !here ? '' : !last.said ? 'lit' : !last.kept ? 'lit said' : now - last.kept < 1050 - 700 * haste && last.state.indexOf('asked') < 0 ? 'lit said kept' : 'lit said kept asked';
        if (state !== last.state) {
            last.state = state;
            ['lit', 'said', 'kept', 'asked'].forEach(function (name) { closeSec.classList.toggle(name, state.indexOf(name) >= 0); });
        }
        var gone = smooth(clamp((run - .04) / (M.portrait ? .4 : .44), 0, 1));
        /* over the cloister there is no Bear until the card has brought it */
        /* seen through the doors, the sky is there and the Bear is not */
        var bear = M.crossed ? 1 : M.out ? .001 : 0;
        if (gone !== last.gone || bear !== last.bear) {
            last.gone = gone;
            last.bear = bear;
            window.polarisLift?.land(closeSec, bear === 1 ? gone : null);
            window.polarisSky?.draw(bear, gone);
        }
        var wall = M.brow - sy;
        var name = M.name - sy;
        var left = smooth(clamp((name - M.hush[0]) / M.hush[1], 0, 1)), quiet = smooth(clamp((name - M.hush[2]) / M.hush[3], 0, 1));
        var asks = state.indexOf('asked') >= 0;
        if (left !== last.left || asks !== last.asks) {
            last.left = left;
            last.asks = asks;
            closeAsk.style.opacity = left < 1 ? (asks ? left.toFixed(3) : '0') : '';
            closeAsk.style.transition = left < 1 ? 'none' : '';
            closeAsk.style.pointerEvents = left < .4 ? 'none' : '';
            /* out of sight it is out of reach, for the keyboard too. The sentence can still be read aloud. */
            closeAsk.style.visibility = left ? '' : 'hidden';
        }
        if (quiet !== last.quiet) {
            last.quiet = quiet;
            closeLine.style.opacity = quiet < 1 ? quiet.toFixed(3) : '';
        }
        if (M.lean) {
            /* She stands in the light of the night from the first, and it grows with the name. While it comes to its place
               the star brightens, its light goes over her face, her shoulder and her hands, and last the rose has its
               color again. All of it is a matter of the page alone: on the way up it goes the same way. */
            var there = !!leaning.drawn && name < 1.3 * M.vh;
            var come = there ? smooth(clamp((M.lean.rest + .86 * M.vh - name) / (.70 * M.vh), 0, 1)) : 0;
            var glow = there ? clamp((M.lean.rest + .44 * M.vh - name) / (.41 * M.vh), 0, 1) : 0;
            if (there !== last.there || come !== last.come || glow !== last.glow) {
                last.there = there;
                last.come = come;
                last.glow = glow;
                var kiss = clamp(glow / .4, 0, 1) * (1 - .7 * smooth(clamp((glow - .5) / .5, 0, 1)));
                footWord.style.setProperty('--come', come.toFixed(3));
                footWord.style.setProperty('--face', smooth(glow).toFixed(3));
                footWord.style.setProperty('--rose', smooth(clamp((glow - .65) / .35, 0, 1)).toFixed(3));
                closeSec.style.setProperty('--kiss', kiss.toFixed(3));
                footWord.cloth = there ? 1 : 0;
                footWord.classList.toggle('leant', come === 1);
                footWord.classList.toggle('starred', glow === 1);
                footWord.classList.toggle('unleant', !there);
            }
            /* where the last of the page takes her up under the header, the small name there makes room for the great one */
            var crown = there && name < M.lean.crown;
            if (crown !== last.crown) { last.crown = crown; root.classList.toggle('crowned', crown); }
        }
        /* the first letter of the last line is written when its time has come */
        var wet = clamp((last.ink || 0) + (here && last.said ? dt / (1050 - 700 * haste) : -dt / 320), 0, 1);
        if (wet !== last.ink) { last.ink = wet; pen('peace', 0, 1, wet); }
        /* the light at home goes out before the name reaches it, and the star stays */
        var hour = smooth(clamp((wall - M.door) / (M.sceneH * .13), 0, 1));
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
            if (!closeAsk.matches(':focus-visible') || (M.sy > M.still + M.sceneH * LATE && M.sy < M.still + M.sceneH * (LATE + .4))) { return; }
            last.said = last.said || 1;
            last.kept = last.kept || 1;
            last.quick = true;
            moveTo(M.still + M.sceneH * (LATE + .05));
        });
    }

    /* ---- one loop ------------------------------------------------------- */
    function moveStage(x, y) {
        var left = x.toFixed(2), up = y.toFixed(2);
        if (M.stageX === left && M.stageY === up) { return; }
        M.stageX = left;
        M.stageY = up;
        stage.style.transform = 'translate3d(' + left + 'px,' + up + 'px,0)';
    }
    /* A scaled viewport can round the sticky offsets differently on each
       scroll. Anchor the whole view only where all three layers already rest.
       The measured section edges are rounded to whole CSS pixels. */
    function anchorClosing(sy) {
        if (!closeSec) { return; }
        /* From the reader on it is seen through the doors, at its place from the first. */
        var out = !!M.out;
        if (out !== M.outdoors) {
            M.outdoors = out;
            closeSec.classList.toggle('outdoors', out);
            readerSec.classList.toggle('outdoors', out);
        }
        var anchored = !reduce && (out || sy >= M.still + 1) && sy <= M.closeEnd - M.sceneH + 1;
        if (anchored !== M.anchored) {
            M.anchored = anchored;
            closeSec.classList.toggle('anchored', anchored);
        }
    }
    function closing(sy, now) {
        var film = !reduce && window.polarisStage && window.polarisPassage?.walk, w = film ? clamp((sy - M.liftFrom) / (M.still - M.liftFrom), 0, 1) : 1;
        M.out = !!film && w < 1 && (w > 0 || !!window.polarisStage.shut) && sy > M.liftFrom - 1.2 * M.vh;
        anchorClosing(sy);
        /* one flight, one star, one breath, and then the last line */
        if (!reduce && closeSec && M.device) {
            var lift = clamp((sy - M.liftFrom) / (M.liftTo - M.liftFrom), 0, 1);
            var near = sy > M.liftFrom - M.sceneH && sy < M.closeEnd;
            if (near) { window.polarisCard?.summon(); }
            /* The card comes up to the window until only its stars are left, and in the dark the rooms
               change. Then the night goes round the one star that stays, and comes to rest over the
               cloister. From then on nothing moves but the sky. */
            var run = clamp((sy - M.still) / M.sceneH, -1.2, 1.3);
            var came = clamp((run + .84) / .5, 0, 1), over = clamp((run + .36) / (LATE + .33), 0, 1);
            var floor = Math.max(M.out ? M.view.rest : M.view.end - sy, Math.min(M.view.rest, M.closeEnd - sy));
            /* Out through the doors the card goes ahead, up into that sky, and is its star before the walk is over. */
            var ahead = null, yard = film && near ? film(w, M.goal, sy - M.liftFrom) : null;
            if (yard) {
                lift = clamp(w / .4, 0, 1);
                came = clamp((w - .43) / .55, 0, 1);
                over = came;
                ahead = { x: yard.ox + (M.pole.x - yard.ox) * yard.s, y: yard.oy + (floor - M.pole.up - yard.oy) * yard.s, k: M.pole.k * yard.s };
                if (yard.guide) { ahead = yard.guide(ahead); }
                closeSec.classList.toggle('ajar', w > 0);
            }
            if (near || lift !== M.lift) {
                /* At full size the engraved stars no longer move. Keep their
                   projection until the visitor reverses or the layout changes. */
                if (came < 1 || ahead) { M.skyCast = null; }
                var cast = M.skyCast || window.polarisCard?.coda(lift, came, now, { left: M.device.left, top: M.device.top - M.liftFrom, width: M.device.width, height: M.device.height }, ahead);
                if (came === 1 && !ahead) { M.skyCast = cast; }
                if (window.polarisStage) { Object.assign(window.polarisStage, { lift: lift, came: cast ? came : 0, cast: cast ? cast[0] : null }); }
            window.polarisSky?.cross({ cast: cast, star: { x: M.pole.x, y: floor - M.pole.up }, k: M.pole.k, came: cast ? came : 0, over: over, width: M.vw, height: M.sceneH, ahead: ahead });
            }
            M.crossed = over >= 1;
            finale(run - LATE, now, sy);
            if (lift !== M.lift) {
                M.lift = lift;
                /* the words have gone before the card comes to where they stood */
                var part = smooth(clamp(((sy - M.partFrom) / (M.liftTo - M.partFrom) - .005) / .2, 0, 1));
                M.part = part;
                readerSec.style.setProperty('--part', part.toFixed(3)); readerPanel.style.setProperty('--part', part.toFixed(3));
                var away = part > .6 && !!window.polarisCard;
                /* the keyboard may still be in there, or on its way back */
                readerPanel.inert = away && !readerPanel.querySelector(':focus-visible');
                if (part > .985 && away) {
                    window.polarisReader?.settle();
                    /* nobody walks out on a refused card */
                    var first = readerPanel.querySelector('input[name=case][value=active]');
                    if (first && !first.checked) { first.click(); }
                }
            }
            if (lift === 1) { window.polarisReader?.settle(); }
        }
        window.polarisPassage?.caught?.();
    }

    var mainFrame = 0;
    function syncFrame() {
        if (document.hidden || root.classList.contains('menu-open')) {
            if (mainFrame) { window.cancelAnimationFrame(mainFrame); }
            mainFrame = 0;
        } else if (!mainFrame) {
            mainFrame = window.requestAnimationFrame(frame);
        }
    }
    /* The page moves on after a frame that failed: whatever went wrong in it, the next one is asked for. */
    function frame(now) {
        mainFrame = 0;
        try { scene(now); }
        finally { syncFrame(); }
    }
    /* With the one long shot the words of the vault are faded each where it stands. A value that the whole scene inherits
       would have the browser work out the style of everything in it anew for every picture. */
    var voice = null, said = { greet: 0, quit: 0 };
    function spoken() {
        var direct = !reduce && root.classList.contains('take') && !root.classList.contains('flat');
        if (direct && !voice) {
            var label = band.querySelector('.band-label'), first = label && label.querySelector('.asks'), then = label && label.querySelector('.tells');
            if (first && then) { voice = { label: label, first: first, then: then }; M.told = null; }
        } else if (!direct && voice) {
            [voice.label, voice.first, voice.then].forEach(function (node) { node.style.opacity = node.style.transform = ''; });
            voice = null;
            M.told = null;
            band.style.setProperty('--greet', said.greet);
            band.style.setProperty('--quit', said.quit);
        }
        return voice;
    }
    function utter(name, value) {
        said[name] = value;
        if (!voice) { band.style.setProperty('--' + name, value); return; }
        var heard = (said.greet * (1 - said.quit)).toFixed(3), up = said.quit > 0 ? 'translateY(' + (-3 * said.quit).toFixed(3) + 'svh)' : 'none';
        if (heard !== voice.heard) { voice.heard = heard; voice.label.style.opacity = heard; }
        if (up !== voice.up) { voice.up = up; voice.label.style.transform = up; }
    }
    function tell(told) {
        if (!voice) { band.style.setProperty('--told', told); return; }
        voice.first.style.opacity = clamp(1 - 2.3 * told, 0, 1).toFixed(3);
        voice.first.style.transform = 'translateY(' + (-.42 * told).toFixed(3) + 'em)';
        voice.then.style.opacity = clamp(2.2 * told - 1.2, 0, 1).toFixed(3);
        voice.then.style.transform = 'translateY(' + (.42 - .42 * told).toFixed(3) + 'em)';
    }
    function scene(now) {
        if (!introDone) {
            if (!document.hidden) { opening(now); }
            return;
        }
        if (lenis) { roll(now); }
        if (document.hidden || root.classList.contains('menu-open')) {
            C.t0 = now;
            return;
        }
        var sy = M.sy = window.polarisView ? window.polarisView.y : window.scrollY || 0;
        notePlace(sy);
        moveRooms(sy);

        /* the hero as the page scrolls on */
        var end = reduce ? M.heroH : M.heroEnd || M.heroH;
        /* how far the page is through the vault: the room after it rises over it, and the card has opened, and
           gone, before that one is here */
        var vaultH = portraitRooms.matches && M.pinH || M.vh;
        /* the light has gone through all of the card's stars before it opens */
        var from = M.bandTop + (root.classList.contains('through') && !root.classList.contains('flat') ? .03 : -.15) * vaultH;
        var progress = band ? .72 * clamp((sy - from) / Math.max(1, M.nextTop - from - vaultH * .97), 0, 1) : 0;
        var told = smooth(clamp((progress - .05) / .11, 0, 1)).toFixed(3);
        if (band && voice !== spoken()) { utter('greet', said.greet); }
        if (band && told !== M.told) {
            M.told = told;
            tell(told);
        }
        if (hero && sy >= end && M.way !== 2) {
            M.way = 2;
            if (band) { band.classList.remove('waiting'); }
            hero.style.setProperty('--leave', reduce ? '0' : '1');
            hero.style.setProperty('--hush', reduce ? '0' : '1');
            if (band) { band.style.setProperty('--enter', '1'); utter('greet', '1'); }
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
            var out = !reduce && (carried ? handed : way >= (window.polarisTake && window.polarisTake.wanted ? M.bandTop / M.vh - .18 : .82));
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
            var density = modeled && away && !frames && !carried ? 1 - smooth(clamp(p * 1.7, 0, 1)) : 1;
            if (band && !reduce) {
                band.classList.toggle('waiting', carried && !handed);
                if (carried) { band.classList.add('met'); window.polarisCard.summon(); }
            }
            if (way !== M.way || out !== hero.classList.contains('unseen')) {
                M.way = way;
                /* the nave is dark before the ribs are more than a hint: one building at a time */
                var rising = carried && !!(M.film && M.film.rise), risen = sy / M.bandTop;
                var gone = rising ? clamp((risen - .43) / .13, 0, 1) : clamp((way - .05) / .42, 0, 1);
                unseen(hero, out);
                unseen(heroRoom, carried && gone === 1);
                unseen(band, way <= .02);
                hero.classList.toggle('hushed', way > .3);
                /* the photographs that these two fade are not in sight while the one long shot stands behind the page */
                var filmed = carried && root.classList.contains('take');
                if (!filmed) { hero.style.setProperty('--leave', reduce ? 0 : smooth(gone).toFixed(3)); }
                /* its words are gone before the next ones reach their place */
                hero.style.setProperty('--hush', reduce ? 0 : smooth(clamp((way - .03) / .3, 0, 1)).toFixed(3));
                if (band) {
                    /* its words come up in their place, as soon as those of the opening are gone */
                    if (!filmed) band.style.setProperty('--enter', smooth(rising ? clamp((risen - .44) / .15, 0, 1) : clamp((way - .2) / .38, 0, 1)).toFixed(3));
                    if (rising) { pen('real', .745, .87, risen); }
                    utter('greet', smooth(rising ? clamp((risen - .745) / .085, 0, 1) : clamp((way - .355) / .14, 0, 1)).toFixed(3));
                }
            }
            if (density !== M.density) {
                M.density = density;
                stage.style.opacity = density < 1 ? density.toFixed(4) : '';
            }
            hero.classList.toggle('away', away);
            if (away) { letGo(); if (grip) { drop(); } }
            if (!orbits && L.open) { shut(); }
            var follow = 1 - Math.exp(-4.35 * Math.min(0.1, Math.max(0, (now - (PAR.at || now)) / 1000)));
            var trail = reduce || !wheeled ? 0 : sy;
            PAR.at = now;
            PAR.x += (PAR.tx - PAR.x) * follow;
            PAR.y += ((sy > 0 ? Math.min(PAR.ty, 0) : PAR.ty) - PAR.y) * follow;
            /* The card can keep turning while the page and the pointer are still. */
            if (stage && !carried) { moveStage(PAR.x, PAR.y - trail * .07); }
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
                    moveStage(PAR.x * kept + course[0], (PAR.y - trail * .07) * kept + course[1]);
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

        if (!reduce && band && window.polarisTake && window.polarisTake.wanted) { window.polarisTake.see(sy, M.bandTop, M.fall); }
        /* a card that is being brought here is drawn by the one who brings it, up to the last moment */
        if (!reduce && band && M.fall) {
          /* one camera from the card to the court */
          var u = (sy - M.fall.from) / (M.fall.to - M.fall.from);
          if (u < 1 || M.fall.at !== 1) {
            M.fall.at = u >= 1 ? 1 : 0;
            var close = (M.nextTop - sy) / vaultH, exit = cardExit(close), here = window.polarisCard && window.polarisCard.sun;
            /* where the sun of the card is in this very picture, not in the one before */
            var sunAt = function (tilted) {
                var at = (window.polarisCard.where && window.polarisCard.where(progress, now, 0, exit.shut, tilted)) || here;
                return at && at[0] ? [at[0] * M.vw, at[1] * (M.pinH || M.vh)] : null;
            };
            var lean = M.film.descend(u, here ? sunAt : null, now) || {tilt:0, lens:1, hidden:false, there:false};
            /* the words go first */
            var hushed = smooth(clamp((1.02 - close) / .17, 0, 1)).toFixed(3);
            if (hushed !== M.quit) { M.quit = hushed; utter('quit', hushed); }
            /* the card passes overhead as the camera tilts */
            var past = lean.tilt > .62 ? '1' : '0';
            if (past !== M.gone) { M.gone = past; band.style.setProperty('--gone', past); }
            if (sy >= M.heroH) { unseen(band, lean.there); }
            unseen(M.next, lean.hidden);
            if (past === '0' && sy > M.bandTop - M.vh * (M.carried ? .12 : .88) && !(M.carried && sy < M.handAt && band.classList.contains('ready'))) {
              window.polarisCard?.manual(progress, now, 0, exit.shut, lean);
            }
          }
        }
        else if (!reduce && band && (sy < M.bandTop + M.bandH || M.away !== '1.000' || M.gone !== '1.000')) {
            var near = (M.nextTop - sy) / vaultH;
            var flight = cardExit(near);
            var rise = flight.rise;
            var gone = flight.gone.toFixed(3);
            var away = flight.away.toFixed(3);
            if (rise !== M.rise) {
                M.rise = rise;
                band.style.setProperty('--rise', rise.toFixed(4));
            }
            /* upright, the words are gone before her arches come up behind them */
            var quit = flight.quit.toFixed(3);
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
            if (gone < 1 && sy > M.bandTop - M.vh * (M.carried ? .12 : .88) && !(M.carried && sy < M.handAt && band.classList.contains('ready'))) {
                window.polarisCard?.manual(progress, now, rise, flight.shut);
            }
        }

        if (M.film && M.film.rise && M.bandTop) {
            /* the light goes up ahead of whoever scrolls on, and is home before the card opens */
            var bright = window.polarisCard, onward = !reduce && bright ? sy / M.bandTop : -1;
            if (onward < 1.06 && !M.carried) { onward = -1; }
            M.film.rise(onward, bright && (sy >= M.handAt && band.classList.contains('ready') ? { sun: [bright.sun[0] * M.vw, bright.sun[1] * (M.pinH || M.vh)] } : { start: bright.start, chip: bright.chip, brim: bright.brim, sun: bright.mark }), now);
        }
        closing(sy, now);
        /* where a room is not ready yet there is the dark, and never half of it */
        M.film?.veil?.(now);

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
            /* While following a link, the star belongs to the destination. */
            if (window.pageDust?.destination) { here = window.pageDust.destination.id; }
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
    }
    document.addEventListener('visibilitychange', syncFrame);
    document.addEventListener('plr-menu', syncFrame);
    window.addEventListener('pageshow', syncFrame);
    syncFrame();

    /* A control the keyboard comes back to is brought into view with its scene, not under the next one. */
    [[hero, function () { return 0; }], [readerSec, function () {
        /* on a phone held upright the reader is taller than the window */
        var y = placeOf(readerSec);
        return clamp(window.scrollY, y, y + (M.portrait ? Math.max(0, readerSec.offsetHeight - M.vh) : 0));
    }],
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
        var left = visited && state && state.wide === window.innerWidth && !root.classList.contains('moved-early') ? state.place : null;
        /* Or the scene that a link on another page has named. The scenes are fixed to the window as they load, so
           the browser cannot find their place by itself. A refresh before anything was noted goes there again. */
        var named = (!visited || !Number.isFinite(state?.place)) && /^#(?!hero$)[\w-]+$/.test(location.hash) ? document.getElementById(location.hash.slice(1)) : null;
        if (named && !(named instanceof HTMLElement)) { named = null; }
        if (named) {
            left = 0;
            if (record && record.contains(named)) { named = record.closest('section'); }
            document.addEventListener('plr-woken', showRecord, { once: true });
        }
        var resting = 0;
        function goBack() {
            if (named && left !== null) { left = placeOf(named); }
            if (typeof left !== 'number' || Math.abs(window.scrollY - left) < 4) { return; }
            window.scrollTo({ top: left, behavior: 'instant' });
            if (lenis) { lenis.scrollTo(left, { immediate: true, force: true }); }
        }
        ['wheel', 'touchstart', 'pointerdown', 'keydown'].forEach(function (type) {
            window.addEventListener(type, function () {
                if (left === null || root.classList.contains('waking')) { return; }
                left = null;
                root.classList.remove('restoring-head');
            }, { passive: true, capture: true });
        });
        /* The page is dark after a refresh until the scene it returns to is drawn. */
        if (root.classList.contains('waking')) {
            var asked = performance.now(), steady = 0;
            requestAnimationFrame(function wait() {
                if (!root.classList.contains('waking')) { return; }
                /* The walk knows whether the one room that is wanted stands. What the others still fetch is not waited for. */
                var whole = (document.readyState === 'complete' || M.film && root.classList.contains('through')) && M.awake && (!M.film || M.film.ready()) && (!M.offering || M.offering.ready());
                steady = whole ? steady + 1 : 0;
                /* the scene is asked again once the page stands where it was */
                if (steady === 1) { goBack(); }
                if (steady < 5 && performance.now() - asked < 3200) { requestAnimationFrame(wait); return; }
                requestAnimationFrame(function () { requestAnimationFrame(function () { window.polarisWake?.(); }); });
            });
        }
        goBack();
        if (typeof left === 'number') requestAnimationFrame(goBack);
        window.addEventListener('load', function () {
            goBack();
            window.setTimeout(function () {
                goBack();
                if (root.classList.contains('restoring-head')) {
                    requestAnimationFrame(function () {
                        travelHead(window.scrollY);
                        root.classList.remove('restoring-head');
                    });
                }
            }, 60);
        }, { once: true });
        function rememberView() {
            resting = 0;
            if (document.readyState !== 'complete' || !M.awake || root.classList.contains('restoring-head') || root.classList.contains('bare')) return;
            try {
                /* A fling can cross the landing between the last paint and pagehide.
                   Sample the same scroll position for the card, stars and history. */
                var y = window.scrollY;
                if (y !== M.sy && (M.lift > 0 || y >= M.liftFrom)) {
                    closing(y, performance.now());
                    M.sy = y;
                }
                window.history.replaceState(Object.assign({}, window.history.state, {
                    place: Math.round(y), wide: window.innerWidth, tucked: tucked,
                    flight: window.polarisLift?.save(M.part, window.polarisReader?.wallet),
                    sky: window.polarisSky?.snapshot(),
                    orbit: M.crossed ? last.gone : null,
                    wallet: !!window.polarisReader?.wallet,
                    rooms: M.secs.filter(s => s.bottom > y && s.top < y + M.vh).map(s => s.id),
                    flat: root.classList.contains('flat'), exposure: window.polarisExposure?.(hero,band),
                    cloister: !!closeSec && M.closeTop > 0 && y >= M.closeTop - M.vh * .5
                }), '');
            } catch (e) { /* The browser keeps the place on its own. */ }
        }
        function pauseView() {
            if (resting || M.lift > 0 || window.scrollY >= M.liftFrom || window.polarisReader?.wallet || state?.wallet) {
                window.clearTimeout(resting);
                rememberView();
            }
        }
        window.addEventListener('pagehide', pauseView);
        document.addEventListener('visibilitychange', function () {
            if (document.hidden) { pauseView(); }
        });
        /* A refresh in the middle of a fling comes back to where the page was, not to where the fling
           began. What is written at pagehide is too late for the browser that is already reloading, so a
           moving page also listens for the leaving itself, and notes its place now and then for the
           browsers that never announce it. */
        var noted = 0;
        function settleView() {
            window.removeEventListener('beforeunload', pauseView);
            rememberView();
        }
        window.addEventListener('scroll', function () {
            var now = performance.now();
            window.clearTimeout(resting);
            if (!resting) {
                noted = now;
                window.addEventListener('beforeunload', pauseView);
            } else if (now - noted > 700) {
                noted = now;
                rememberView();
            }
            resting = window.setTimeout(settleView, 160);
        }, { passive: true });
    })();
})();
