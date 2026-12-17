// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The footer shared by the landing and contact pages.
(function () {
    'use strict';
    var reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
    /* ---- the word at the foot: gold dust under the pointer ---------------
       The word is drawn on a canvas and cut into small cells. A cell the pointer's reach has just taken in is
       thrown outward and springs back to its place; cells within reach are gold, and so is the dust in flight. */
    var footWord = document.getElementById('foot-word');
    if (footWord && window.matchMedia('(hover: hover) and (pointer: fine)').matches) {
        (function () {
            var CELL = 7;
            var REACH = 150;
            var PAD = 64;                                   /* the canvas stands this far above and below the word */
            var art = footWord.querySelector('svg');
            var shape = art && art.querySelector('path') && window.Path2D ? new window.Path2D(art.querySelector('path').getAttribute('d')) : null;
            var letterA = art && art.querySelector('path.foot-a') && window.Path2D ? new window.Path2D(art.querySelector('path.foot-a').getAttribute('d')) : null;
            var vb = art ? art.viewBox.baseVal : null;
            var tone = window.getComputedStyle(footWord).color;
            var gold = window.getComputedStyle(document.documentElement).getPropertyValue('--gold').trim() || '#ddca9b';
            var crimson = window.getComputedStyle(document.documentElement).getPropertyValue('--lambda').trim() || '#a51d1d';
            var ofA;
            var canvas = document.createElement('canvas');
            var ctx = canvas.getContext('2d');
            var base = document.createElement('canvas');    /* the word at rest */
            var gilt = document.createElement('canvas');    /* the same word in gold */
            var w = 0;
            var h = 0;
            var dpr = 1;
            var n = 0;
            var hx; var hy; var cx; var cy; var vx; var vy; var near;
            var px = -1e4;
            var py = -1e4;
            var inside = 0;
            var reach = 0;
            var ready = false;
            var nearby = false;
            var queued = false;
            if (!shape || !vb || !vb.width || !ctx) { return; }
            canvas.className = 'foot-dust';
            canvas.setAttribute('aria-hidden', 'true');
            footWord.appendChild(canvas);

            function drawWord(c, scale, color, box, part) {
                /* the page's own drawing of the word, at the place and size the page gave it */
                var g = c.getContext('2d');
                var at = art.getBoundingClientRect();
                var k = at.width / vb.width;
                g.setTransform(scale, 0, 0, scale, 0, 0);
                if (!part) { g.clearRect(0, 0, w, h); }
                g.setTransform(scale * k, 0, 0, scale * k, scale * (at.left - box.left - vb.x * k), scale * (at.top - box.top + PAD - vb.y * k));
                g.fillStyle = color;
                g.fill(part || shape);
                g.setTransform(scale, 0, 0, scale, 0, 0);
            }

            function build() {
                if (!nearby || reduced.matches || document.hidden) { return; }
                ready = false;
                footWord.classList.remove('dusty');
                var box = footWord.getBoundingClientRect();
                w = Math.round(box.width);
                h = Math.round(box.height) + 2 * PAD;
                if (w < 40 || box.height < 12) { return; }
                dpr = Math.min(window.devicePixelRatio || 1, 2);
                [canvas, base, gilt].forEach(function (c) { c.width = w * dpr; c.height = h * dpr; });
                drawWord(base, dpr, tone, box);
                drawWord(gilt, dpr, gold, box);
                if (letterA) { drawWord(gilt, dpr, crimson, box, letterA); }
                var probe = document.createElement('canvas');
                probe.width = w;
                probe.height = h;
                drawWord(probe, 1, '#fff', box);
                var data;
                try { data = probe.getContext('2d').getImageData(0, 0, w, h).data; } catch (err) { return; }
                var dataA = null;
                if (letterA) {
                    /* the A is read from a canvas of its own: one read per canvas */
                    var probeA = document.createElement('canvas');
                    probeA.width = w;
                    probeA.height = h;
                    drawWord(probeA, 1, '#fff', box, letterA);
                    try { dataA = probeA.getContext('2d').getImageData(0, 0, w, h).data; } catch (err2) { dataA = null; }
                }
                var A = [];
                var X = [];
                var Y = [];
                var x; var y; var xx; var yy; var a; var v;
                for (y = CELL / 2; y < h; y += CELL) {
                    for (x = CELL / 2; x < w; x += CELL) {
                        a = 0;
                        for (yy = y - CELL / 2; yy < y + CELL / 2; yy++) {
                            for (xx = x - CELL / 2; xx < x + CELL / 2; xx++) {
                                v = data[(Math.min(h - 1, yy | 0) * w + Math.min(w - 1, xx | 0)) * 4 + 3];
                                if (v > a) { a = v; }
                            }
                        }
                        if (a > 6) { X.push(x); Y.push(y); A.push(dataA && dataA[(Math.min(h - 1, y | 0) * w + Math.min(w - 1, x | 0)) * 4 + 3] > 6 ? 1 : 0); }
                    }
                }
                n = X.length;
                if (!n) { return; }
                hx = Float32Array.from(X);
                hy = Float32Array.from(Y);
                cx = Float32Array.from(X);
                cy = Float32Array.from(Y);
                vx = new Float32Array(n);
                vy = new Float32Array(n);
                near = new Uint8Array(n);
                ofA = Uint8Array.from(A);
                ready = true;
                footWord.classList.add('dusty');
                footWord.setAttribute('data-cells', String(n));
                draw();
            }

            function draw() {
                queued = false;
                if (!ready || !nearby || reduced.matches || document.hidden) { return; }
                var box = footWord.getBoundingClientRect();
                var mx = px - box.left;
                var my = py - box.top + PAD;
                var half = CELL / 2;
                var alive;
                var i;
                reach += (inside - reach) * (inside > reach ? 0.22 : 0.1);
                if (reach < 0.004 && !inside) { reach = 0; }
                var R = REACH * reach;
                alive = reach > 0;
                ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
                ctx.clearRect(0, 0, w, h);
                ctx.drawImage(base, 0, 0, w, h);
                ctx.fillStyle = gold;
                for (i = 0; i < n; i++) {
                    var dx = hx[i] - mx;
                    var dy = hy[i] - my;
                    var d2 = dx * dx + dy * dy;
                    var taken = reach > 0 && d2 < R * R;
                    if (taken && !near[i]) {
                        /* thrown outward, a little to one side, harder the nearer it was */
                        var d = Math.sqrt(d2) || 1;
                        var turn = (Math.random() - 0.5) * 1.4;
                        var co = Math.cos(turn);
                        var si = Math.sin(turn);
                        var push = (3 + Math.random() * 9) * (1 - d / REACH * 0.4);
                        vx[i] += (dx / d * co - dy / d * si) * push;
                        vy[i] += (dx / d * si + dy / d * co) * push;
                    }
                    near[i] = taken ? 1 : 0;
                    var ox = cx[i] - hx[i];
                    var oy = cy[i] - hy[i];
                    if (ox * ox + oy * oy > 0.04 || vx[i] * vx[i] + vy[i] * vy[i] > 0.01) {
                        vx[i] = (vx[i] - ox * 0.045) * 0.9;
                        vy[i] = (vy[i] - oy * 0.045) * 0.9;
                        cx[i] += vx[i];
                        cy[i] += vy[i];
                        alive = true;
                    } else {
                        cx[i] = hx[i];
                        cy[i] = hy[i];
                    }
                    var off = Math.sqrt((cx[i] - hx[i]) * (cx[i] - hx[i]) + (cy[i] - hy[i]) * (cy[i] - hy[i]));
                    if (!taken && off < 1.2) { continue; }
                    ctx.clearRect(hx[i] - half, hy[i] - half, CELL, CELL);
                    if (off < 1.2) {
                        /* at home and within reach: the letter itself, in gold */
                        ctx.drawImage(gilt, (hx[i] - half) * dpr, (hy[i] - half) * dpr, CELL * dpr, CELL * dpr, hx[i] - half, hy[i] - half, CELL, CELL);
                    } else {
                        var sp = Math.sqrt(vx[i] * vx[i] + vy[i] * vy[i]);
                        ctx.fillStyle = ofA[i] ? crimson : gold;
                        if (sp > 2.2) { ctx.fillRect(cx[i] - 2 - sp * 0.6, cy[i] - 1, 4 + sp * 1.2, 2); } else { ctx.fillRect(cx[i] - 1.5, cy[i] - 1.5, 3, 3); }
                    }
                }
                if (alive) { queue(); }
            }

            function queue() {
                if (ready && !queued) { queued = true; window.requestAnimationFrame(draw); }
            }

            function look() {
                if (!nearby || !ready || reduced.matches) { return; }
                var box = footWord.getBoundingClientRect();
                inside = (px > box.left - 20 && px < box.right + 20 && py > box.top && py < box.bottom) ? 1 : 0;
                if (inside || reach) { queue(); }
            }

            document.addEventListener('pointermove', function (ev) {
                if (ev.pointerType === 'touch') { return; }
                px = ev.clientX;
                py = ev.clientY;
                look();
            }, { passive: true });
            window.addEventListener('scroll', function () { if (px > -1e3) { look(); } }, { passive: true });
            document.addEventListener('pointerleave', function () { inside = 0; queue(); });
            var again = 0;
            window.addEventListener('resize', function () {
                ready = false;
                window.clearTimeout(again);
                again = window.setTimeout(build, 200);
            });
            function refresh() {
                if (document.hidden || reduced.matches || !nearby) { return; }
                if (!ready) { build(); }
                look();
                queue();
            }
            if ('IntersectionObserver' in window) {
                var observer = new IntersectionObserver(function (entries) {
                    nearby = entries[0].isIntersecting;
                    refresh();
                }, { rootMargin: '540px' });
                observer.observe(footWord);
            } else {
                nearby = true;
                refresh();
            }
            document.addEventListener('visibilitychange', refresh);
            reduced.addEventListener('change', refresh);
        })();
    }
})();
