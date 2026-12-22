// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Drive the same two scripts the browser runs, with a stepped display
// clock and no GPU. The fallback and the GL pass share the hinge curves.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = name => fs.readFileSync(path.join(__dirname, '../../site', name), 'utf8');

function page({seen = false, hash = '', search = '', reduce = false, saveData = false, visit = 'navigate'} = {}) {
    const window = new EventTarget();
    const document = new EventTarget();
    const layers = new Set();
    const motion = Object.assign(new EventTarget(), {matches: reduce});
    const pending = new Map();
    const timers = new Map();
    let next = 0;
    const leaves = [{style: {}}, {style: {}}];
    const badges = [];
    const requests = [];
    const held = new Map();
    const portal = {
        style: {setProperty() {}},
        append: node => badges.push(node),
        querySelectorAll: () => leaves
    };
    document.currentScript = {hasAttribute: () => false};
    document.documentElement = {classList: {
        add: (...names) => names.forEach(name => layers.add(name)),
        remove: (...names) => names.forEach(name => layers.delete(name)),
        toggle: (name, show) => show ? layers.add(name) : layers.delete(name),
        contains: name => layers.has(name)
    }};
    document.querySelector = selector => selector === '.portal' ? portal : new EventTarget();
    document.createElement = () => ({});
    document.head = {append: node => requests.push(node.href)};
    const context = vm.createContext({
        window, document, matchMedia: () => motion,
        innerWidth: 390, innerHeight: 844, scrollY: 0,
        location: {hash, search}, navigator: {connection: {saveData}},
        AbortController, URLSearchParams,
        performance: {now: () => 0, getEntriesByType: kind => kind === 'navigation' ? [{type: visit}] : []},
        sessionStorage: {
            getItem: () => seen ? '1' : null,
            setItem: (_, value) => { seen = value === '1'; }
        },
        Image: class {
            constructor() { this.style = {}; }
            set src(file) { requests.push(file); held.set(this, file); }
            removeAttribute(name) { if (name === 'src') held.delete(this); }
            async decode() {}
        },
        setTimeout(fn) { timers.set(++next, fn); return next; },
        clearTimeout: id => timers.delete(id),
        requestAnimationFrame(fn) { pending.set(++next, fn); return next; },
        cancelAnimationFrame: id => pending.delete(id)
    });
    for (const name of ['pre.js', 'portal.js']) vm.runInContext(source(name), context, {filename: name});
    return {
        window, layers, leaves, badges, requests, held, timers, pending,
        seen: () => seen,
        async start() {
            document.dispatchEvent(new Event('DOMContentLoaded'));
            await new Promise(resolve => setImmediate(resolve));
        },
        frame(now) {
            const batch = Array.from(pending.values());
            pending.clear();
            for (const fn of batch) fn(now);
        }
    };
}

test('one intact owl fades before either hinge moves and the room starts at release', async () => {
    const view = page();
    const gate = view.window.polarisDoors;
    const events = [];
    gate.release = time => events.push(time);
    gate.finish = () => events.push('end');
    await view.start();
    view.frame(490);
    view.frame(520); // start of the hold after the closed frame is on screen
    assert.equal(view.badges.length, 1);
    assert.equal(view.seen(), true);
    const marked = () => view.badges[0].style.opacity;
    let opacity = 1;
    for (let ms = 0; ms < 1570; ms += 10) {
        view.frame(520 + ms);
        assert.ok(marked() <= opacity && marked() >= 0);
        if (ms < 930) assert.equal(marked(), 1);
        if (ms === 1220) assert.ok(marked() > .4 && marked() < .6);
        if (ms >= 1540) assert.equal(marked(), 0);
        opacity = marked();
        assert.ok(gate.camera.angles.every(angle => angle === 0));
        assert.equal(view.layers.has('opening'), false);
        assert.deepEqual(events, []);
    }
    let previous = [0, 0];
    for (let ms = 0; ms < 3000; ms += 15) {
        view.frame(2090 + ms);
        assert.deepEqual(events, [2090]);
        assert.equal(marked(), 0);
        assert.equal(view.layers.has('opening'), true);
        const {angles} = gate.camera;
        assert.ok(angles.every((angle, i) => angle >= previous[i] && angle - previous[i] < .02));
        previous = angles;
    }
    assert.ok(previous.every(angle => angle > 1.49 && angle < Math.PI / 2));
    view.frame(5090);
    assert.deepEqual(events, [2090, 'end']);
    assert.equal(view.window.polarisDoors, undefined);
    assert.equal(view.layers.has('arriving'), false);
    assert.equal(view.pending.size + view.timers.size, 0);
    assert.ok(!view.requests.some(file => /film|mp[34]|score/.test(file)));
});

test('the first action or an asset timeout always gives the page back', async () => {
    for (const reason of ['keydown', 'wheel', 'touchstart', 'pointerdown', 'hashchange', 'timeout']) {
        const view = page();
        let settled = 0;
        view.window.polarisDoors.finish = () => settled++;
        if (reason === 'timeout') {
            for (const fn of view.timers.values()) fn();
        } else {
            await view.start();
            view.frame(30);
            view.window.dispatchEvent(new Event(reason));
        }
        await view.start();
        view.frame(2000);
        assert.equal(settled, 1);
        assert.equal(view.layers.has('arriving'), false);
        assert.equal(view.pending.size + view.timers.size, 0);
        // Doors that were never shown give their downloads back. Doors on
        // the screen keep their pictures while they dissolve.
        const doors = [...view.held.values()].filter(file => /quarter-sawn|escutcheon/.test(file));
        assert.equal(doors.length, reason === 'timeout' ? 0 : 2, reason);
    }
});

test('only a refresh or a step back puts the page back without its entrance', () => {
    for (const [visit, expected] of [['navigate', false], ['reload', true], ['back_forward', true]]) {
        assert.equal(page({seen: true, visit}).layers.has('again'), expected, visit);
    }
});

test('direct links, repeat visits and device preferences skip all opening assets', () => {
    for (const flags of [{hash: '#reader'}, {reduce: true}, {seen: true}, {saveData: true},
        {search: '?intro', reduce: true}, {search: '?doors', hash: '#hero'}]) {
        const view = page(flags);
        assert.deepEqual(view.requests, []);
        assert.equal(view.window.polarisDoors, undefined);
        assert.equal(view.layers.has('lock'), false);
    }
    assert.ok(page({seen: true, search: '?doors'}).window.polarisDoors);
    const film = page({search: '?intro'});
    assert.equal(film.layers.has('lock'), true);
    assert.equal(film.window.polarisDoors, undefined);
    assert.ok(film.requests.includes('film.js'));
});
