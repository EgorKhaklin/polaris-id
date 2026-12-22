// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Smoke once in the air has to drift out. Runs site/incense.js with a
// graphics context that only counts, and does the sudden things a hand does.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../site/incense.js'), 'utf8');

async function room() {
    let now = 1000, frames = [], canvas;
    const said = { draws: 0, clears: 0 };
    const gl = new Proxy({}, { get: (_, name) => {
        if (name === 'drawArrays') return () => { said.draws++; };
        if (name === 'clear') return () => { said.clears++; };
        if (name === 'getExtension') return kind => /color_buffer/.test(kind) ? {} : null;
        if (name === 'isContextLost') return () => false;
        return /^[A-Z_0-9]+$/.test(String(name)) ? 1 : () => ({});
    } });
    const layers = new Set(['pre-skip']), heard = {};
    const listen = (type, fn) => { (heard[type] ||= []).push(fn); };
    const foot = { contains: node => node === foot };
    const hero = { classList: { contains: () => false } };
    const document = {
        hidden: false,
        documentElement: { classList: { contains: name => layers.has(name) } },
        querySelector: name => ({ '.hero': hero, '.foot': foot })[name] || null,
        createElement: () => canvas = { setAttribute() {}, addEventListener() {}, remove() {}, getContext: () => gl },
        body: { append() {} }, addEventListener: listen
    };
    const window = { addEventListener: listen };
    vm.runInContext(source, vm.createContext({
        window, document, matchMedia: () => ({ matches: true, addEventListener() {} }),
        innerWidth: 1440, innerHeight: 900,
        requestAnimationFrame: fn => frames.push(fn), cancelAnimationFrame() { frames = []; }
    }), { filename: 'incense.js' });
    const fire = (type, detail = {}) => { for (const fn of heard[type] || []) fn({ type, pointerType: 'mouse', target: {}, timeStamp: now, ...detail }); };
    const self = {
        said, layers, document, foot, fire,
        seen: () => !!canvas && !canvas.hidden,
        step(ms = 16) { now += ms; for (const fn of frames.splice(0)) fn(now); },
        sweep(n, detail) { for (let i = 0; i < n; i++) { fire('pointermove', { clientX: 200 + i * 14, clientY: 400 + i * 4, ...detail }); self.step(); } }
    };
    fire('pointermove', { clientX: 190, clientY: 400 });
    for (let i = 0; i < 6; i++) { self.step(); await new Promise(setImmediate); }
    self.sweep(20);
    assert.ok(self.seen(), 'there is smoke to begin with');
    said.clears = 0;
    return self;
}

const sudden = {
    'a press': hand => { hand.fire('pointerdown', { buttons: 1 }); hand.fire('pointerup'); hand.fire('click'); },
    'a press and a drag': hand => { hand.fire('pointerdown', { buttons: 1 }); hand.sweep(12, { buttons: 1 }); hand.fire('pointerup'); },
    'a drag the browser takes over': hand => { hand.fire('pointerdown', { buttons: 1 }); hand.fire('dragstart'); hand.fire('pointercancel'); },
    'the right button': hand => { hand.fire('pointerdown', { button: 2 }); hand.fire('contextmenu'); },
    'the wheel': hand => { hand.fire('wheel'); hand.fire('scroll'); },
    'the footer': hand => hand.sweep(5, { target: hand.foot }),
    'a form field': hand => hand.sweep(5, { target: { closest: () => ({}) } }),
    'leaving for another page': hand => { hand.layers.add('dusting'); hand.sweep(5); },
    'leaving the window': hand => { hand.fire('pointerout'); hand.fire('blur'); }
};
for (const [name, act] of Object.entries(sudden)) {
    test(name + ' does not wipe the smoke away', async () => {
        const hand = await room();
        act(hand);
        const { draws } = hand.said;
        for (let i = 0; i < 60; i++) hand.step();
        assert.ok(hand.seen(), 'still there a second later');
        assert.ok(hand.said.draws > draws, 'and still moving');
        assert.equal(hand.said.clears, 0);
        for (let i = 0; i < 260; i++) hand.step();
        assert.ok(!hand.seen(), 'gone in its own time');
    });
}

test('nothing is drawn in a tab that cannot be seen', async () => {
    const hand = await room();
    hand.document.hidden = true;
    hand.fire('visibilitychange');
    const { draws } = hand.said;
    for (let i = 0; i < 10; i++) hand.step();
    assert.equal(hand.said.draws, draws);
});
