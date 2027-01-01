// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Plays displays of different speeds to the shared resolution clock in
// site/scene.js. A display is a function from the share of the resolution
// in use to the length of the next frame in milliseconds.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../site/scene.js'), 'utf8');

function stage(fine = 2) {
    const kept = [];
    const queue = [];
    let now = 1000;
    const window = {};
    vm.runInContext(source, vm.createContext({
        window,
        devicePixelRatio: fine,
        document: { hidden: false, documentElement: { classList: { contains: () => false } }, addEventListener() {} },
        performance: { now: () => now },
        addEventListener() {},
        navigator: { userAgent: '' },
        matchMedia: () => ({ matches: true, addEventListener() {} }),
        sessionStorage: { getItem: () => null, setItem: (...entry) => kept.push(entry) },
        requestAnimationFrame: fn => queue.push(fn)
    }), { filename: 'scene.js' });
    const share = window.PolarisGL.share;
    return {
        kept,
        share,
        // The clock stops for good once the question is closed.
        open: () => { share(); return queue.length > 0; },
        rest(ms) { now += ms; for (const fn of queue.splice(0)) fn(now); },
        // Returns the share in use at the end, and every share that was used.
        play(seconds, display) {
            const end = now + seconds * 1000, used = new Set();
            let last = share();
            while (now < end) {
                last = share();
                used.add(last);
                now += display(last, now);
                for (const fn of queue.splice(0)) fn(now);
            }
            return { last, used };
        }
    };
}
const steady = () => 16.7;

test('a display that keeps up is never touched, and a lone hitch does not count', () => {
    const view = stage();
    let hitch = 0;
    const { used } = view.play(60, (_, now) => now - hitch > 3000 ? (hitch = now, 400) : 16.7);
    assert.deepEqual([...used], [1]);
});

test('a slow graphics processor gives up pixels and keeps the gain', () => {
    // From a phone a little behind to one that draws three frames a second.
    for (const cost of [26, 60, 330]) {
        const view = stage();
        const display = share => Math.max(16.7, cost * share * share);
        const { last } = view.play(25, display);
        assert.ok(display(last) < cost * .8, `${cost} ms was left at ${display(last)} ms`);
        assert.ok(view.open(), 'the question stays open');
    }
});

test('pixels are returned when giving them up buys no time', () => {
    // Low power mode holds the page at 30 frames a second. A busy
    // processor is as late at any size.
    for (const pace of [33.4, 70]) {
        const view = stage();
        assert.equal(view.play(25, () => pace).last, 1);
        // The answer stands as long as the beat does.
        assert.deepEqual([...view.play(30, () => pace).used], [1]);
    }
});

test('sharpness comes back after something else was busy', () => {
    // Late by another time in every frame: no display that saves power, something that has work to do.
    const view = stage();
    let turn = 0;
    assert.ok(view.play(4, () => turn++ % 2 ? 60 : 180).last < 1);
    assert.equal(view.play(25, steady).last, 1);
});

test('a step up that costs frames is tried once more, and then not for two minutes', () => {
    const view = stage();
    // Smooth at .7 and below, late above it.
    const display = share => share > .7 ? 30 : 16.7;
    view.play(40, display);
    assert.deepEqual([...view.play(60, display).used], [.7]);
});

test('a rest between scenes is not a late frame', () => {
    const view = stage();
    for (let i = 0; i < 40; i++) {
        assert.equal(view.play(.6, steady).last, 1);
        view.rest(1900);
    }
});

test('half a second of trouble is forgiven', () => {
    const view = stage();
    for (let i = 0; i < 10; i++) {
        assert.equal(view.play(3, steady).last, 1);
        assert.equal(view.play(.5, () => 45).last, 1);
    }
});

test('the lines of the card keep the pixels they need', () => {
    // A scene says how many pixels it has to a point. On a slow display it is
    // still given 1.4 of them where they are small, and one where they are not.
    for (const [fine, worth, least] of [[2, 2, .7], [3, 2, .7], [1, 1, 1], [1, 2, .5]]) {
        const view = stage(fine);
        assert.equal(view.share(worth), 1, 'nothing is given up without need');
        assert.equal(view.play(25, share => 330 * share * share).last, .48);
        assert.ok(Math.abs(view.share(worth) - least) < 1e-9, `${fine} and ${worth} left ${view.share(worth)}`);
    }
});

test('nothing about the display is written down', () => {
    // privacy.html names every entry the site keeps in session storage.
    const view = stage();
    view.play(25, share => 60 * share * share);
    view.play(25, () => 33.4);
    assert.deepEqual(view.kept, []);
});
