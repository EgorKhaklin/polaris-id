// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Runs site/film.js against a clip that behaves as Safari's does on a
// phone. It loads the header and stops until it is told to play. Paused
// before it has shown a picture, its clock reads 0 and runs on unseen, and
// the next play starts from wherever it got to.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../site/film.js'), 'utf8');
const LENGTH = 24.1;

function stage({ first = 90, refuse = false, blocked = false, leap = 0, stops = Infinity } = {}) {
    let now = 1000, id = 0;
    const timers = new Map(), layers = new Set(['lock']);
    const said = { left: 0, holds: [] };
    class Clip extends EventTarget {
        constructor() {
            super();
            Object.assign(this, { style: {}, paused: true, readyState: 0, networkState: 0, duration: NaN, playbackRate: 1, seeking: false });
            // Where it is, whether a picture has been shown, and whether it
            // runs on unseen.
            Object.assign(this, { true: 0, shown: false, hidden: false, since: 0, leap: 0, ended: false });
        }
        canPlayType() { return 'probably'; }
        setAttribute() {}
        removeAttribute() {}
        remove() { this.removed = true; }
        load() {}
        get buffered() { const to = this.readyState > 2 ? LENGTH : 0; return { length: to ? 1 : 0, start: () => 0, end: () => to }; }
        get currentTime() { return this.shown ? this.true : 0; }
        set currentTime(at) { this.true = at; this.hidden = false; this.shown = true; this.ended = false; }
        before() {}
        set src(file) {
            // A new source pauses the clip and starts it from nothing.
            Object.assign(this, { file, paused: true, readyState: 0, networkState: 2, true: 0, shown: false, hidden: false });
            if (blocked) { timers.set(++id, [now + 40, () => this.dispatchEvent(new Event('error'))]); return; }
            timers.set(++id, [now + 200, () => {
                this.readyState = 1; this.networkState = 1; this.duration = LENGTH;
                this.dispatchEvent(new Event('loadedmetadata'));
                this.dispatchEvent(new Event('suspend'));
            }]);
        }
        play() {
            if (refuse) return Promise.reject(new Error('NotAllowedError'));
            if (this.paused) {
                this.paused = false;
                this.since = now;
                this.shown ||= this.hidden;
                this.hidden = false;
                this.true += this.leap;
                this.leap = 0;
            }
            return new Promise(done => timers.set(++id, [now + 40, () => { this.readyState = 4; done(); }]));
        }
        pause() { if (!this.paused && !this.shown) this.hidden = true; this.paused = true; }
        run(ms) {
            if (this.paused && !this.hidden || this.readyState < 3) return;
            if (!this.paused && now - this.since > first) this.shown = true;
            if (this.true < stops) this.true += ms / 1000 * this.playbackRate;
        }
    }
    const clip = new Clip(), window = new EventTarget(), document = new EventTarget();
    Object.assign(document, { hidden: false, createElement: kind => kind === 'video' ? clip : { getContext: () => null, remove() {} }, documentElement: { classList: { contains: n => layers.has(n), add: n => layers.add(n), remove: n => layers.delete(n) } } });
    const context = vm.createContext({
        window, document, location: { protocol: 'https:', search: '?intro' }, URLSearchParams, AbortController,
        innerWidth: 390, innerHeight: 844, performance: { now: () => now },
        setTimeout: (fn, ms) => { timers.set(++id, [now + ms, fn]); return id; },
        setInterval: () => 0,
        clearInterval() {}
    });
    vm.runInContext(source, context, { filename: 'film.js' });
    function turn() {
        [context.innerWidth, context.innerHeight] = [context.innerHeight, context.innerWidth];
        window.dispatchEvent(new Event('resize'));
    }
    const end = new AbortController();
    const film = window.polarisFilm({ classList: { add() {} } }, { append() {} }, end.signal,
        { leave: () => { said.left++; }, hold: on => said.holds.push(on), progress() {} });
    async function pass(ms, each) {
        for (const to = now + ms; now < to;) {
            now += 10;
            clip.run(10);
            for (const [key, [due, fn]] of [...timers]) if (due <= now && timers.delete(key)) fn();
            for (let i = 0; i < 6; i++) await null;
            each?.(now);
        }
    }
    return { clip, film, said, pass, turn, layers, end, now: () => now, leapOnStart: () => { clip.leap = leap; } };
}

test('the walk starts at its first picture, however long the visitor waits', async () => {
    for (const wait of [300, 1200, 9000]) {
        const { clip, film, pass } = stage();
        await pass(700 + wait);
        assert.equal(film.prime(), null, 'the film is ready');
        film.start();
        await pass(500);
        assert.ok(clip.true > .2 && clip.true < .6,
            `half a second in, after a wait of ${wait} ms, the picture stood at ${clip.true.toFixed(2)} s`);
    }
});

test('a clip that starts further on is sent back to the beginning', async () => {
    const { clip, film, pass, leapOnStart, now } = stage({ leap: 4.2 });
    await pass(2000);
    leapOnStart();
    film.start();
    const begun = now();
    await pass(600, t => film.elapsed(t, t - begun));
    assert.ok(clip.true < .8, `the picture stood at ${clip.true.toFixed(2)} s`);
});

test('a film that cannot load or play gives way to the page once', async () => {
    const blocked = stage({ blocked: true });
    await blocked.pass(500);
    assert.equal(blocked.said.left, 1);
    assert.ok(!blocked.layers.has('screening'));
    const refused = stage({ refuse: true });
    await refused.pass(500);
    refused.film.start();
    await refused.pass(500);
    assert.equal(refused.said.left, 1);
});

test('the sound waits with a picture that stops, then the page takes over', async () => {
    const { film, pass, said, now } = stage({ stops: 2 });
    await pass(1500);
    film.start();
    const begun = now();
    await pass(2700, t => film.elapsed(t, t - begun));
    assert.deepEqual(said.holds, [true]);
    assert.equal(said.left, 0, 'it is given time to go on');
    await pass(3600, t => film.elapsed(t, t - begun));
    assert.equal(said.left, 1);
});

test('a phone turned during the walk goes on from the same step in the other cut', async () => {
    const { clip, film, pass, turn, said, now } = stage();
    await pass(1500);
    assert.match(clip.file, /tall/);
    assert.ok(film.aspect < 1);
    film.start();
    const begun = now();
    let at = 0;
    const walk = t => { at = film.elapsed(t, at + 10); };
    await pass(6000, walk);
    const before = clip.true, seen = [];
    turn();
    assert.match(clip.file, /wide/);
    assert.ok(film.aspect > 1);
    assert.deepEqual(said.holds, [true], 'the sound waits');
    await pass(150, t => seen.push(film.elapsed(t, t - begun)));
    assert.ok(seen.every(ms => Math.abs(ms - before * 1000) < 1), 'the walk keeps its place while the other cut loads');
    await pass(1500, walk);
    assert.deepEqual(said.holds, [true, false], 'the sound goes on with the picture');
    assert.ok(clip.true > before && clip.true < before + 1.5, `from ${before.toFixed(2)} s to ${clip.true.toFixed(2)} s`);
    // Turned back before the other cut has arrived.
    const again = clip.true;
    turn();
    await pass(60, walk);
    turn();
    await pass(1500, walk);
    assert.match(clip.file, /wide/);
    assert.ok(clip.true > again && clip.true < again + 1.6);
    assert.equal(said.left, 0);
});

test('a phone turned before the walk changes the cut and waits', async () => {
    const { clip, film, pass, turn, said } = stage();
    await pass(1500);
    turn();
    assert.match(clip.file, /wide/);
    await pass(1500);
    assert.equal(film.prime(), null, 'the other cut is ready');
    film.start();
    await pass(500);
    assert.ok(clip.true > .2 && clip.true < .6);
    assert.deepEqual([said.holds.length, said.left], [0, 0]);
});
