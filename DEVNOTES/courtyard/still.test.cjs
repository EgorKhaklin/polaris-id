// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Building a scene holds up the page. PolarisGL.quietly in site/scene.js
// waits for a page at rest. Here a hand moves the page on a stepped clock.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../site/scene.js'), 'utf8');

function stage(idle) {
    let now = 5000, id = 0;
    const timers = new Map(), heard = {}, layers = new Set(), window = {};
    if (idle) window.requestIdleCallback = fn => { timers.set(++id, [now + 4, fn]); };
    vm.runInContext(source, vm.createContext({
        window, console: { warn() {} },
        document: { hidden: false, documentElement: { classList: { contains: name => layers.has(name) } }, addEventListener() {}, querySelector: () => null },
        performance: { now: () => now },
        sessionStorage: { getItem: () => null, setItem() {} },
        requestAnimationFrame() {},
        navigator: { userAgent: '' },
        matchMedia: () => ({ matches: true, addEventListener() {} }),        // a mouse, and so a computer
        requestIdleCallback: window.requestIdleCallback,
        addEventListener: (type, fn) => { (heard[type] ??= []).push(fn); },
        setTimeout: (fn, ms) => { timers.set(++id, [now + ms, fn]); return id; },
        clearTimeout: id => timers.delete(id)
    }), { filename: 'scene.js' });
    const built = [];
    return {
        built, layers, quietly: window.PolarisGL.quietly,
        build: (name, first) => window.PolarisGL.quietly(() => built.push([name, now]), first),
        fail: () => window.PolarisGL.quietly(() => { throw new Error('no context'); }),
        names: () => built.map(x => x[0]).join(''),
        touch: fingers => heard[fingers ? 'touchstart' : 'touchend'].forEach(fn => fn({ touches: { length: fingers } })),
        pass(ms, moving) {
            for (const end = now + ms; now < end;) {
                now += 10;
                if (moving) heard.scroll.forEach(fn => fn({}));
                for (const [key, [due, fn]] of [...timers]) if (due <= now) { timers.delete(key); fn(); }
            }
        }
    };
}

test('the scene at the doors builds no drawing during the closing flight', () => {
    const at = name => fs.readFileSync(path.join(__dirname, '../../site/'+name), 'utf8');
    assert.doesNotMatch(at('reader.js'),/PolarisGL|getContext|quietly/);
    // The card is the one of the vault, asked for while the page is still on its way there, and prepared in a quiet moment.
    assert.match(at('passage.js'),/from:\(\) => sheets\[1\]\[0\]-\.5\*view\.height,run:async \(\) => \{\s*window\.polarisCard\?\.summon\(\);/);
    assert.match(at('presentation.js'),/function summon\(\) \{\s*if\(called\) return;\s*called=true;\s*window\.PolarisGL\.quietly\(prime,true\);/);
});

test('a scroll that starts at the last moment still comes first', () => {
    const page = stage(true);
    page.build('a');
    page.pass(40);
    assert.equal(page.names(), '');
    page.pass(900, true);
    assert.equal(page.names(), '');
    page.pass(400);
    assert.equal(page.names(), 'a');
});

for (const idle of [true, false]) {
    const how = idle ? '' : ', without idle callbacks';
    test('nothing is built while the page moves' + how, () => {
        const page = stage(idle);
        page.pass(20, true);
        page.build('a');
        page.pass(4000, true);
        assert.equal(page.names(), '');
        page.pass(120);
        assert.equal(page.names(), '', 'a pause between two strokes is not rest');
        page.pass(300);
        assert.equal(page.names(), 'a');
    });

    test('what is on screen already waits only so long for a page that keeps moving' + how, () => {
        const page = stage(idle);
        page.pass(20, true);
        page.build('b');
        page.build('a', true);
        page.pass(500, true);
        assert.equal(page.names(), '');
        page.pass(400, true);
        assert.equal(page.names(), 'a', 'the scene further down still waits');
        page.pass(500);
        assert.equal(page.names(), 'ab');
    });

    test('nothing is built under a finger' + how, () => {
        const page = stage(idle);
        page.touch(1);
        page.build('a');
        page.pass(1500);
        assert.equal(page.names(), '');
        page.touch(0);
        page.pass(400);
        assert.equal(page.names(), 'a');
    });

    test('a finger that never lifts does not hold a scene back for good' + how, () => {
        const page = stage(idle);
        page.touch(1);
        page.build('a');
        page.pass(3600);
        assert.equal(page.names(), 'a');
    });

    test('nothing is built while the doors open' + how, () => {
        const page = stage(idle);
        page.layers.add('arriving');
        page.layers.add('opening');
        page.build('a');
        page.pass(9000);
        assert.equal(page.names(), '');
        page.layers.delete('opening');
        page.layers.delete('arriving');
        page.pass(400);
        assert.equal(page.names(), 'a');
    });

    test('behind closed doors everything that waits is built' + how, () => {
        const page = stage(idle);
        page.layers.add('arriving');
        page.layers.add('posed');
        page.build('a');
        page.pass(700);
        assert.equal(page.names(), 'a');
    });

    test('scenes are built one at a time, the one on screen first' + how, () => {
        const page = stage(idle);
        page.build('b');
        page.build('c');
        page.build('a', true);
        page.pass(2000);
        assert.equal(page.names(), 'abc');
        for (let i = 1; i < 3; i++) assert.ok(page.built[i][1] - page.built[i - 1][1] >= 180, 'too close together');
    });

    test('a scene that cannot be built does not hold up the rest' + how, () => {
        const page = stage(idle);
        page.build('a');
        page.fail();
        page.build('b');
        page.pass(1500);
        assert.equal(page.names(), 'ab');
        page.build('c');
        page.pass(600);
        assert.equal(page.names(), 'abc');
    });

    test('a scroll between two scenes stops the second' + how, () => {
        const page = stage(idle);
        page.build('a');
        page.build('b');
        page.pass(120);
        assert.equal(page.names(), 'a');
        page.pass(1500, true);
        assert.equal(page.names(), 'a');
        page.pass(500);
        assert.equal(page.names(), 'ab');
    });
}
