// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A stepped window clock drives the landing page's own resize handlers.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../site/bp.js'), 'utf8');
const handlers = source.slice(source.indexOf('var place ='), source.indexOf("window.addEventListener('load', measure)"));

function page({ touch = false, width = 1200, height = 800, closing = false } = {}) {
    const frames = new Map(), timers = new Map(), moves = [];
    let id = 0, reads = 0;
    const window = Object.assign(new EventTarget(), {
        innerWidth: width, innerHeight: height,
        matchMedia: () => ({ matches: touch }),
        requestAnimationFrame(fn) { frames.set(++id, fn); return id; },
        setTimeout(fn) { timers.set(++id, fn); return id; },
        clearTimeout(key) { timers.delete(key); },
        scrollTo(x, y) { moves.push(y); }
    });
    const M = { head: 60, still: 12000, secs: [{}] };
    function measure() {
        reads++;
        M.vw = window.innerWidth;
        M.vh = window.innerHeight;
        M.parts = [{top: M.vh, bottom: M.vh * 3}];
        if (closing) {
            M.sceneH = M.vh;
            M.still = M.vw === 390 ? 6810.56 : 3297.37;
            M.parts = [{top: M.still - M.sceneH, bottom: M.still + 3 * M.sceneH}];
        }
    }
    const ctx = vm.createContext({
        window, M, measure, shut() {}, reduce: false, lenis: null,
        phone: { get matches() { return window.innerWidth <= 600; } },
        root: {classList: {contains: () => false}}, top: {classList: {toggle() {}}},
        tucked: false, edge: 0, bound: {}, bare: () => false, placeOf: () => 1234
    });
    vm.runInContext(handlers, ctx);
    measure();
    Object.assign(ctx.place, {w: width, h: height});
    ctx.notePlace(height * 1.5);
    function flush(queue) {
        const work = [...queue.values()];
        queue.clear();
        work.forEach(fn => fn());
    }
    return {
        window, M, moves, timers, get reads() { return reads; },
        resize(w, h) {
            window.innerWidth = w;
            window.innerHeight = h;
            window.dispatchEvent(new Event('resize'));
        },
        paint() { flush(frames); },
        settle() { flush(timers); },
        note: ctx.notePlace
    };
}

test('a drag measures once per frame and settles once at the original reading position', () => {
    const p = page();
    for (let width = 1199; width >= 1100; width--) p.resize(width, 700);
    p.paint();
    assert.equal(p.reads, 2);
    assert.deepEqual(p.moves, [1050]);
    p.note(0); // transient browser position during reflow
    p.resize(1099, 600);
    p.paint();
    assert.equal(p.timers.size, 1);
    p.settle();
    assert.deepEqual(p.moves, [1050, 900, 900]);
    assert.equal(p.timers.size, 0);
});

test('new input wins over pending and delayed scroll corrections', () => {
    for (const type of ['wheel', 'touchstart', 'pointerdown', 'keydown', 'click', 'popstate']) {
        for (const beforePaint of [false, true]) {
            const p = page();
            p.resize(850, 660);
            if (!beforePaint) p.paint();
            p.window.dispatchEvent(new Event(type));
            p.paint();
            p.settle();
            assert.equal(p.M.vw, 850);
            assert.deepEqual(p.moves, beforePaint ? [] : [990], type);
            p.note(0);
            p.resize(840, 650);
            p.paint();
            assert.equal(p.moves.length, beforePaint ? 0 : 1);
        }
    }
});

test('sliding touch browser bars leave the page alone, desktop height changes reframe it', () => {
    for (const touch of [true, false]) {
        const p = page({touch, width: 390, height: 844});
        p.resize(390, 760);
        p.paint();
        assert.equal(p.M.vh, 760);
        assert.deepEqual(p.moves, touch ? [] : [1140]);
        p.resize(390, 350);
        p.paint();
        assert.equal(p.moves.at(-1), 525);
    }
});

test('an early scroll from rotating the phone preserves the position in the closing scene', () => {
    const p = page({touch:true,width:390,height:844,closing:true});
    p.note(7310);
    // WebKit can clamp the page to the shorter document before firing resize.
    Object.assign(p.window,{innerWidth:844,innerHeight:390});
    p.note(4021);
    p.resize(844,390);
    p.paint();
    p.settle();
    assert.deepEqual(p.moves,[3528,3528]);
    p.note(3528);
    Object.assign(p.window,{innerWidth:390,innerHeight:844});
    p.note(3567);
    p.resize(390,844);
    p.paint();
    p.settle();
    assert.deepEqual(p.moves.slice(2),[7310,7310]);
});

test('a sliding address bar does not change the scale of the closing scene on rotation', () => {
    const p = page({touch:true,width:390,height:844,closing:true});
    p.resize(390,914);
    p.note(7310);
    p.resize(844,390);
    p.paint();
    assert.deepEqual(p.moves,[3528]);
});

test('a turn during a link transition keeps its destination until the last adjustment', () => {
    const p = page();
    p.window.pageDust = { rest: () => true };
    p.resize(1199, 800);
    p.paint();
    p.window.pageDust.rest = () => false;
    p.resize(800, 1200);
    p.paint();
    p.settle();
    assert.deepEqual(p.moves, [1234, 1234, 1234]);
    p.note(0);
    p.resize(900, 1000);
    p.paint();
    assert.equal(p.moves.length, 3);
});
