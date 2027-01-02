// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The two quiet pages between the scenes: plain reading, and a film that waits under them.
//   node --test DEVNOTES/courtyard/calm.test.cjs
'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const site = path.join(__dirname,'../../site');
const source = name => fs.readFileSync(path.join(site,name),'utf8');
const page = id => source('index.html').split(`id="${id}"`)[1].split('</section>')[0];

test('everything on a quiet page can be read at once, and only its candle moves', () => {
    for (const id of ['invitation','people']) {
        const html = page(id);
        assert.doesNotMatch(html,/<(details|button|input|canvas)\b|data-split|data-r\b|\shidden\b/);
        assert.ok(html.replace(/<[^>]+>/g,' ').trim().split(/\s+/).length > 80,id+' says something');
    }
    const css = source('calm.css');
    assert.doesNotMatch(css,/transition:|position: (sticky|fixed)|will-change/);
    // The flame and its light, while they can be seen, and only what the chip moves by itself.
    const moving = [...css.matchAll(/([^{}]+)\{[^{}]*animation:/g)].map(found => found[1].trim());
    assert.deepEqual(moving,['.candle.burning .flame-tip','.candle.burning .warmth']);
    for (const [,frames] of css.matchAll(/@keyframes [\w-]+ \{((?:[^{}]+\{[^{}]+\})+)/g)) assert.doesNotMatch(frames.replace(/(scale|rotate|opacity): [^;]+;/g,''),/:/);
    assert.match(css,/@media \(prefers-reduced-motion: no-preference\) \{\s*\.candle\.burning/);
    assert.deepEqual([...page('people').matchAll(/<dt>([^<]+)<\/dt>/g)].map(found => found[1]),['You','Organizations','Wallet makers','Verifier developers','Issuers']);
});

test('the quiet pages say only what the project says elsewhere, word for word', () => {
    const told = source('llms.txt').replace(/\s+/g,' '), plain = page('invitation').replace(/<[^>]+>/g,' ').replace(/\s+/g,' ');
    for (const sentence of ['An authority issues an ID, a person holds it, and anyone can check the signature offline.',
        'If the ID is lost, the authority ends it and the person goes through recovery to receive a new one.']) {
        assert.ok(told.includes(sentence),'llms.txt: '+sentence);
        assert.ok(plain.includes(sentence),'the page: '+sentence);
    }
    assert.match(plain,/The card opens with a PIN and locks after three wrong tries\./);
    assert.match(plain,/Prove only what’s asked, such as your age, your name or simply a yes\. Everything else stays private\./);
});

test('their pictures wait until they are near, and a phone gets the small one', () => {
    for (const id of ['invitation','people']) {
        const [img] = page(id).match(/<img[^>]+>/);
        assert.match(img,/loading="lazy"/);
        assert.match(img,/width="\d+" height="\d+"/);
        for (const [,file] of img.matchAll(/(cathedral\/[\w/-]+\.webp)(?:\?\d+)? \d+w/g)) assert.ok(fs.statSync(path.join(site,file)).size < 120000,file);
        assert.match(img,/cathedral\/s\/[\w-]+\.webp(\?\d+)? 800w/);
    }
});

// The film's clock from passage.js, with a page of its own: a window of 800, the pages of paper 1,000 and 1,300 high.
function clock() {
    const code = source('passage.js'), cut = (from,to) => code.slice(code.indexOf(from),code.indexOf(to,code.indexOf(from)));
    const room = vm.createContext({clamp:(v,a = 0,b = 1) => Math.min(b,Math.max(a,v)),far:s => s,view:{height:800},GLOBE:{top:.95,hold:1.75},MASK:{hold:3.1},READER:4.2,DARK:3.6,
        PASS:{from:3.46,to:4,more:.35},aloft:3,held:() => 5.22,extra:[0,0],stay:208,long:q => q <= 1.8 ? q : q+3,
        uncovers:() => 1.45,covers_:() => 5.5,sheets:[[4600,6040],[10120,11460]],ball_:6040,gate_:11748,holds:[9456,0,11956]});
    vm.runInContext('const broad=PASS.to-PASS.from+PASS.more;const slowed='+code.match(/const slowed = (r => [^\n]+);/)[1]+';'+cut('    function whence(y) {\n','    function pose(at,')+';this.whence=whence;',room);
    return room;
}

test('under a page that covers the window the film rests, and a third of a window before it ends the next scene is there', () => {
    const {whence,sheets} = clock(), high = 800;
    for (const [top,bottom] of sheets) {
        assert.equal(whence(top+1),-9);
        assert.equal(whence(bottom-1.36*high),-9);
        assert.ok(whence(bottom-1.34*high) > 0,'the next scene is drawn before the lower edge comes up');
    }
});

test('on either side of the quiet pages the film only goes forward, and it never shows the way back into the room', () => {
    const {whence,sheets,covers_,uncovers} = clock();
    let last = 0;
    for (let y = sheets[0][1]-1070; y < sheets[1][0]; y += 4) {
        const t = whence(y);
        assert.ok(t >= last && t >= uncovers() && t <= covers_(),`${y}: ${t}`);
        last = t;
    }
    last = 0;
    for (let y = sheets[1][1]-1070; y < sheets[1][1]+2400; y += 4) { const t = whence(y); assert.ok(t >= last,`${y}: ${t}`); last = t; }
});

test('between the scenes there is always one light: down the margin, and never over a word', () => {
    const code = source('passage.js');
    // While it goes along with the reader the one of the film is out, and so is the star it came from.
    assert.match(code,/glow = beam\.glow\*alive\*\(courier\.goal \? 0 : 1\);/);
    assert.match(code,/pole:lamp\.pole\*\(courier\.goal \? 1-courier\.goal\.glow : 1\),/);
    // The margin: less than half of the page's own padding from the edge of the window.
    assert.match(code,/x:width-\.46\*courier\.pad/);
    assert.match(source('passage.css'),/\.courier\.courier, \.guide\.over \{ z-index: 8; \}/);
});
