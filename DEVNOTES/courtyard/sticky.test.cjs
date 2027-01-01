// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// What is sticky stands still while the page goes by. Inside something that
// is cut off one way only (overflow: clip visible) Safari on an iPhone sets
// it down on whole points, and it trembles. Here the front page's own sheets
// are asked, as a phone held upright reads them, what is around it.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const site = path.join(__dirname, '../../site');
const page = fs.readFileSync(path.join(site, 'index.html'), 'utf8');
const sheets = [...page.matchAll(/<link rel="stylesheet" href="([\w.-]+)(?:\?v=[a-f0-9]+)?"/g)].map(found => found[1]);
const phone = { width: 390, height: 699, 'aspect-ratio': 390 / 699 };
const known = {
    'prefers-reduced-motion: no-preference': true, 'prefers-reduced-motion: reduce': false,
    'hover: hover': false, 'hover: none': true, 'pointer: fine': false, 'pointer: coarse': true,
    'any-hover: hover': false, 'any-pointer: fine': false, 'forced-colors: active': false, 'forced-colors: none': true,
    'orientation: portrait': true, 'orientation: landscape': false, 'scripting: none': false
};

// The elements of the page, each with the one it stands in.
function tree(html) {
    const all = [], open = [];
    // One pass: a comment, a script and a sheet match first and hold no tag.
    const parts = /<!--[\s\S]*?-->|<(script|style)\b[\s\S]*?<\/\1>|<(\/?)([a-zA-Z][\w-]*)((?:"[^"]*"|[^">])*?)(\/?)>/g;
    for (const [, , end, tag, words, shut] of html.matchAll(parts)) {
        if (!tag) continue;
        if (end) {
            assert.equal(open.pop()?.tag, tag);
            continue;
        }
        const has = Object.fromEntries([...words.matchAll(/([\w-]+)(?:="([^"]*)")?/g)].map(([, name, value]) => [name, value ?? '']));
        const element = { tag, has, id: has.id, names: (has.class || '').split(/\s+/).filter(Boolean), up: open.at(-1) };
        all.push(element);
        if (!shut && !/^(area|br|col|hr|img|input|link|meta|source|wbr)$/.test(tag)) open.push(element);
    }
    return all;
}

// Split at a sign that stands in no bracket.
function split(text, sign) {
    const parts = [''];
    let deep = 0;
    for (const c of text) {
        deep += /[([]/.test(c) - /[)\]]/.test(c);
        if (!deep && sign.test(c)) parts.push('');
        else parts[parts.length - 1] += c;
    }
    return parts.map(part => part.trim()).filter(Boolean);
}
const steps = selector => split(selector.replace(/\s*([>+~])\s*(?![^(]*\))/g, ' $1 '), /\s/);
// The weight of a selector where it holds for the element, or null.
function weigh(selector, element) {
    let best = null;
    for (const one of split(selector, /,/)) {
        const found = walk(steps(one), element);
        if (found && (!best || compare(found, best) > 0)) best = found;
    }
    return best;
}
const compare = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
const add = (a, b) => a && b && a.map((n, i) => n + b[i]);
function walk(path, element) {
    const own = simple(path.at(-1), element);
    if (!own || path.length === 1) return own;
    const sign = path.at(-2);
    if (sign === '>') return element.up ? add(own, walk(path.slice(0, -2), element.up)) : null;
    if (/^[+~]$/.test(sign)) return null;       // no section on this page is told by its neighbor
    for (let up = element.up; up; up = up.up) {
        const rest = walk(path.slice(0, -1), up);
        if (rest) return add(own, rest);
    }
    return null;
}
function simple(text, element) {
    let weight = [0, 0, 0], left = text;
    while (left) {
        const inner = left.match(/^:(is|where|not|has)\(/);
        let take, plus;
        if (inner) {
            let end = inner[0].length, deep = 1;
            while (deep) deep += (left[end] === '(') - (left[end++] === ')');
            take = left.slice(0, end);
            const body = take.slice(inner[0].length, -1);
            if (inner[1] === 'has') plus = null;
            else if (inner[1] === 'not') plus = weigh(body, element) ? null : [0, 1, 0];
            else plus = weigh(body, element);
            if (plus && inner[1] === 'where') plus = [0, 0, 0];
        } else {
            const [word, kind, name] = left.match(/^([#.]?)([\w-]+|\*)/) || left.match(/^(\[|::?)([\w-]+)[^\]:.#[]*\]?/) || assert.fail('cannot read ' + text);
            take = word;
            if (kind === '#') plus = element.id === name && [1, 0, 0];
            else if (kind === '.') plus = element.names.includes(name) && [0, 1, 0];
            else if (kind === '[') {
                const value = word.match(/="?([^"\]]*)"?\]/)?.[1];
                plus = name in element.has && (value === undefined || element.has[name] === value) && [0, 1, 0];
            } else if (kind) plus = word === ':root' && element.tag === 'html' && [0, 1, 0];
            else plus = (name === '*' || element.tag === name) && [0, 0, +(name !== '*')];
        }
        if (!plus) return null;
        weight = add(weight, plus);
        left = left.slice(take.length);
    }
    return weight;
}

const number = text => text.trim().split('/').map(parseFloat).reduce((a, b) => a / b);
const order = { '<': (a, b) => a < b, '<=': (a, b) => a <= b, '>': (a, b) => a > b, '>=': (a, b) => a >= b };
function feature(text) {
    let m = text.match(/^(min|max)-(width|height|aspect-ratio)\s*:\s*(.+)$/);
    if (m) return m[1] === 'min' ? phone[m[2]] >= number(m[3]) : phone[m[2]] <= number(m[3]);
    m = text.match(/^(?:([\d.]+px)\s*(<=?)\s*)?(width|height|aspect-ratio)\s*(<=?|>=?)\s*([\d./ px]+)$/);
    if (m) return (!m[1] || order[m[2]](number(m[1]), phone[m[3]])) && order[m[4]](phone[m[3]], number(m[5]));
    const answer = known[text.replace(/\s*:\s*/, ': ')];
    assert.notEqual(answer, undefined, 'a query this test cannot read: ' + text);
    return answer;
}
const holds = one => one.split(/\band\b/).every(part => {
    const word = part.trim();
    return word === 'screen' || word === 'all' || word !== 'print' && feature(word.replace(/^\(|\)$/g, '').trim());
});
// "not" turns the whole query round, not only its first word.
const seen = query => query.split(',').some(one => /^\s*not\b/.test(one) ? !holds(one.replace(/^\s*not\b/, '')) : holds(one));

// Every rule that speaks of standing still or of cutting off, in the order of the sheets.
function rules(css) {
    const found = [], within = [];
    let from = 0;
    for (let i = 0; i < css.length; i++) {
        if (css[i] === '{') within.push(css.slice(from, i).trim());
        else if (css[i] === '}') {
            const words = css.slice(from, i), head = within.pop();
            for (const [, name, value] of (';' + words).matchAll(/;\s*(position|overflow(?:-[xy]|-anchor)?)\s*:\s*([^;]+)/g)) {
                if (!head.startsWith('@') && within.every(at => !at.startsWith('@media') || seen(at.slice(6)))) found.push({ head, name, value: value.trim() });
            }
        } else continue;
        from = i + 1;
    }
    return found;
}

function cascade() {
    const all = tree(page), said = sheets.flatMap(name => rules(fs.readFileSync(path.join(site, name), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')));
    all[0].names.push('js', 'night', 'awake');
    const value = (element, name) => {
        let last = null, held = [-1, 0, 0];
        for (const rule of said) {
            if (rule.name !== name) continue;
            const weight = weigh(rule.head, element);
            if (weight && compare(weight, held) >= 0) [last, held] = [rule.value, weight];
        }
        return last;
    };
    return {all, value};
}

test('portrait crossfades cannot drag the scroll position with a moving anchor', () => {
    const {all, value} = cascade();
    for (const id of ['what-we-do', 'how-it-works', 'who-acts', 'built-for', 'reader']) {
        const room = all.find(el => el.id === id);
        assert.equal(value(room, 'overflow-anchor'), 'none', id);
    }
});

test('nothing around what stands still is cut off one way only', () => {
    const {all, value} = cascade();
    const still = all.filter(element => value(element, 'position') === 'sticky');
    const name = element => element.id || element.names.join('.') || element.tag;
    assert.deepEqual(still.map(name), ['hero', 'band-pin', 'offering-view', 'five', 'shot', 'heaven', 'close-frame']);
    const cut = [];
    for (const element of still) for (let up = element.up; up && up.tag !== 'body'; up = up.up) {
        const how = [value(up, 'overflow'), value(up, 'overflow-x'), value(up, 'overflow-y')].filter(Boolean).join(' ');
        if (how && !/^(visible|clip)$/.test(how)) cut.push(`${name(element)} stands in ${name(up)}, overflow: ${how}`);
    }
    assert.deepEqual(cut, []);
});

test('all three closing layers stay fixed during the pause and scroll together outside it', () => {
    const {all, value} = cascade();
    const scene = all.find(el => el.id === 'close');
    const layers = all.filter(el => el.up === scene);
    assert.deepEqual(layers.map(el => el.names[0]), ['shot', 'heaven', 'close-frame']);
    const script = fs.readFileSync(path.join(site, 'bp.js'), 'utf8');
    const fn = script.match(/function anchorClosing\(sy\) \{[\s\S]*?\n    \}/);
    assert.ok(fn, 'the closing scene needs one shared viewport anchor');
    let changes = 0;
    const closeSec = {classList: {toggle(name, on) {
        changes++;
        scene.names = scene.names.filter(n => n !== name);
        if (on) scene.names.push(name);
    }}};
    const M = {still:6810.56, closeEnd:8802, sceneH:844, vh:844};
    const readerSec = {classList: {toggle(name) { assert.equal(name, 'outdoors'); }}};
    const context = vm.createContext({closeSec, readerSec, M, reduce:false});
    vm.runInContext(fn[0], context);
    function check(y, position) {
        context.anchorClosing(y);
        assert.deepEqual(layers.map(layer => value(layer, 'position')), Array(3).fill(position), String(y));
    }
    check(6808, 'sticky');
    check(6935, 'fixed');
    const start = changes;
    M.vh = 902;
    for (const y of [7310.5, 7310.25, 7309, 7510, 7940, 7326]) check(y, 'fixed');
    assert.equal(changes, start, 'scrolling inside the hold must not change layers');
    check(7961, 'sticky');
    check(7500, 'fixed');
    check(6660, 'sticky');
    check(7350, 'fixed');
    context.reduce = true;
    check(7350, 'sticky');
    // It is told first whether the scene is seen through the doors.
    assert.match(script, /function closing\(sy, now\) \{\s*var film = [^;]+;\s*M\.out = [^;]+;\s*anchorClosing\(sy\)/);
});

test('the invitation, globe and mask hold one viewport position through both fades', () => {
    const html = fs.readFileSync(path.join(site, 'index.html'), 'utf8');
    const css = fs.readFileSync(path.join(site, 'type.css'), 'utf8');
    const script = fs.readFileSync(path.join(site, 'bp.js'), 'utf8');
    const fn = script.match(/function moveRooms\(sy\) \{[\s\S]*?\n    \}/);
    for (const id of ['how-it-works', 'who-acts', 'built-for']) {
        const section = html.split('id="' + id + '"')[1].split('</section>')[0];
        assert.match(section, /<div class="room-view">/);
        for (const scrollTimelines of [false,true]) {
            const state = new Set();
            const node = {style:{}, classList:{toggle(key, on) { if (on) state.add(key); else state.delete(key); }}};
            const room = {id, node, fits:true, top:4338, bottom:5182};
            const M = {rooms:[room], pinH:844, vh:844};
            const env = vm.createContext({M, scrollTimelines, portraitRooms:{matches:true}, reduce:false,
                unseen(){}, passage:top=>({shift:-top,alpha:.95})});
            vm.runInContext(fn[0],env);
            for (const y of [3936,4234.5,4337.75,4338,4338.25,4450,4734,4412.5,3930.5]) {
                M.vh = y < 4300 ? 844 : 904;
                env.moveRooms(y);
                assert.ok(state.has('held'),id + ' at ' + y);
                assert.ok(!node.style.translate);
            }
            env.moveRooms(7100);
            assert.ok(!state.has('held'), 'release offscreen layers');
            room.fits = false;
            env.moveRooms(4340);
            assert.ok(!state.has('held'), 'let a long answer scroll');
            room.fits = true;
            env.reduce = true;
            env.moveRooms(4341);
            assert.ok(!state.has('held'), 'respect reduced motion');
        }
    }
    assert.match(css,/\.held > \.room-view\s*\{[^}]*position:\s*fixed/);
    assert.match(css,/\.held\s*\{[^}]*animation-name:\s*fade-room-in, fade-room-out/);
    for (const k of ['fade-room-in','fade-room-out']) {
        const rule = css.split('@keyframes ' + k + ' {')[1].split('\n    }')[0];
        assert.match(rule,/opacity/);
        assert.doesNotMatch(rule,/transform|translate/);
    }
});

test('text on reading pages enters without moving against the scroll', () => {
    const css = fs.readFileSync(path.join(site,'folio.css'), 'utf8');
    const reveal = css.split('@keyframes read-line {')[1].split('\n        }')[0];
    const arrival = css.split('@keyframes arrive {')[1].split('\n')[0];
    assert.match(arrival, /opacity/);
    assert.doesNotMatch(arrival, /translate|transform/);
    assert.match(reveal, /opacity/);
    assert.doesNotMatch(reveal, /translate|transform/);
});

test('the reader holds on return and releases in time for the card to leave', () => {
    const js = fs.readFileSync(path.join(site,'bp.js'),'utf8');
    const css = fs.readFileSync(path.join(site,'type.css'),'utf8');
    const html = fs.readFileSync(path.join(site,'index.html'),'utf8');
    const reader = html.split('<section id="reader"')[1].split('</section>')[0];
    assert.match(reader, /class="room-view">\s*<div class="reader-title"/);
    const move = js.match(/function moveRooms\(sy\) \{[\s\S]*?\n    \}/)[0];
    const stand = js.match(/function stand\(node\) \{[\s\S]*?\n    \}/)[0];
    for (const scrollTimelines of [false,true]) {
        let fixed = false;
        const node = {style:{},offsetTop:5418,classList:{
            contains:()=>false, toggle(key, on) { if (key==='held') fixed=on; }
        }};
        const frame = {offsetTop:0, classList:{contains:k=>k==='room-view'},parentElement:node,offsetParent:null};
        const device = {offsetTop:183,classList:{contains:()=>false},get offsetParent(){return fixed?frame:node;}};
        const room = {id:'reader',node,top:5418,bottom:6439,fits:true};
        const M = {rooms:[room],pinH:844,vh:844};
        const env = vm.createContext({M,scrollTimelines,portraitRooms:{matches:true},reduce:false,
            unseen(){},passage:top=>({shift:-Math.max(0,top),alpha:.9})});
        vm.runInContext(stand+'\n'+move,env);
        for (const offset of [301,7,.5,0,-.5,-11,-176,-334,-42,-.5,0,.5,73,212,-100,-800]) {
            M.vh = offset < 0 ? 912 : 844;
            env.moveRooms(room.top+offset);
            assert.equal(fixed,offset<=0 && offset>-717, String(offset));
            assert.equal(env.stand(device),5601,'device stays in page coordinates');
            if (fixed) assert.ok(!node.style.translate);
        }
        room.fits=false;
        env.moveRooms(room.top-10);
        assert.ok(!fixed,'a long disclosure remains scrollable');
        // An open reader can reserve its full measured height during the return.
        const sizes = [];
        node.style.setProperty = (k, v) => sizes.push([k,v]);
        room.readerHeight = 1291.25;
        room.held = undefined;
        env.moveRooms(room.top-30);
        assert.ok(fixed);
        env.moveRooms(room.top-100);
        assert.deepEqual(sizes,[['--reader-height','1291.25px']]);
        env.moveRooms(room.top+32);
        assert.ok(!fixed,'the full expanded reader must scroll past the viewport');
    }
    assert.match(css,/#reader\.held\s*\{[^}]*animation-name:\s*fade-room-in/);
    assert.match(css,/#reader\.held > \.room-view\s*\{[^}]*min-height:\s*inherit/);
    assert.match(js,/top: stand\(receiver\)/);
});
