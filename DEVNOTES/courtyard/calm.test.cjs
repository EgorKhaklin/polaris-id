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
    assert.match(code,/const margin = \(at,high = \.44\) => \(\{x:\.46\*courier\.pad,/);
    // It writes the first letter itself, and the pen has no light of its own.
    assert.match(source('calm.css'),/\.calm\.led \.ini-nib \{ visibility: hidden; \}/);
    assert.match(source('passage.css'),/\.courier\.courier, \.guide\.over \{ z-index: 8; \}/);
});

// The way of the light and of the rose over the first page, from passage.js, in a window of 1,000 by 800 with the words of a wide page.
function glide() {
    const code = source('passage.js'), cut = (from,to) => code.slice(code.indexOf(from),code.indexOf(to,code.indexOf(from)));
    const line = name => code.match(new RegExp('\n    const '+name+' = [^\n]+'))[0];
    const room = vm.createContext({Math,view:{width:1000,height:800},aloft:3,chartOf:{unit:10},start:4320,sheets:[[4600,6040],[9000,9900]],heads:[4850,9200],
        slide:[3552,4104],quill:[[4120,4320],[8560,8848]],leave_:[4336,4656],berth_:{x:460,y:190,size:250,out:[-240,-416]},rose:{x:690,y:390,size:260,ratio:1.14,angle:36,alpha:1},
        spot:{x:690,y:390},scale:.605,courier:{pad:60,x:0,y:0},ball_:6040,gate_:11748,GLOBE:{top:.95},uncovers:() => 1.45,moment:s => s,
        inks:[{ini:0,x:60,y:4810,w:67,h:100},{ini:1,x:60,y:9180,w:67,h:100}],
        window:{polarisInk:{tip:() => [-.33,.334,0]}},stops_:{rose:() => ({x:500,y:260,size:70}),star:() => ({x:500,y:200,size:30}),axis:() => ({x:600,y:500,size:30})}});
    vm.runInContext('const clamp=(v,a=0,b=1)=>Math.min(b,Math.max(a,v)),mix=(a,b,t)=>a+(b-a)*t,smooth=(a,b,v)=>{const t=clamp((v-a)/(b-a));return t*t*(3-2*t);};'
        +'const bend=(a,b,c,t)=>a.map((v,i)=>(1-t)**2*v+2*t*(1-t)*b[i]+t*t*c[i]);'
        +line('margin')+line('seam_')+line('aside_')+line('nib')+'\n'+cut('    function blown(y) {\n','    function fly(time)')+';this.blown=blown;this.escort=escort;this.aside_=aside_;',room);
    return room;
}

test('the first page comes in from the right, stands, and only then goes on', () => {
    const {aside_,slide} = glide(), stay = +source('passage.js').match(/const STAY = (\.\d+);/)[1];
    assert.ok(aside_(slide[0]) >= 1000,'it starts beside the window');
    assert.equal(aside_(slide[1]),0);
    let last = Infinity;
    for (let y = slide[0]; y <= slide[1]; y += 8) { assert.ok(aside_(y) <= last); last = aside_(y); }
    // The browser holds it for exactly as long as the script believes.
    assert.ok(source('passage.css').includes(`.glide::after { content: ""; display: block; height: ${Math.round(100*(1+stay))}svh; }`));
});

test('the rose waits beside the title until it is written, and is gone before the film rests', () => {
    const {blown,slide,quill,leave_,rose,sheets} = glide();
    assert.equal(blown(slide[0]),rose);
    const there = blown(slide[1]);
    for (let y = slide[1]; y <= leave_[0]; y += 8) { const at = blown(y); assert.ok(Math.hypot(at.x-there.x,at.y-there.y) < 1 && at.alpha === 1,`${y}`); }
    assert.ok(leave_[0] > quill[0][1],'the title is written first');
    assert.equal(blown(leave_[1]).alpha,0);
    // It never jumps, also where its own scene ends and only this page knows of it.
    for (let y = slide[0]+4, last = blown(slide[0]); y <= leave_[1]; y += 4) { const at = blown(y); assert.ok(Math.hypot(at.x-last.x,at.y-last.y) < 24 && Math.abs(at.size-last.size) < 4,`${y}`); last = at; }
    assert.ok(leave_[1] < sheets[0][1]);
    assert.match(source('passage.js'),/y < leave_\[1\] && berth_ \? BLOOM : whence\(y\)/);
});

test('the light leaves the rose and writes the first letter in one move', () => {
    const {escort,slide,quill} = glide(), first = slide[0]-16, way = [];
    for (let y = first; y <= quill[0][0]; y += 8) way.push(escort(y));
    assert.ok(Math.hypot(way[0].x-500,way[0].y-260) < 1,'it sets out beside the rose');
    const last = way.at(-1), steps = way.slice(1).map((at,i) => Math.hypot(at.x-way[i].x,at.y-way[i].y));
    assert.ok(Math.hypot(last.x-(60-.33*67),last.y-(210+.334*100)) < 2,'it arrives where the stroke begins');
    // Once it is on its way it never stops before the letter.
    steps.slice(8).forEach((step,i) => assert.ok(step > 1.5,`${i}: ${step}`));
    assert.ok(Math.max(...steps) < 24);
    assert.ok(way.every(at => at.glow === 1));
});

test('the dark before the doors parts along the seam the light has drawn', () => {
    const {escort,gate_} = glide(), code = source('passage.js'), css = source('passage.css'), film = gate_-.86*800, at = escort(film);
    assert.equal(at.x,500);
    assert.match(code,/if \(q >= DARK\) return \{\.\.\.seam_\(1\),glow:1\};/);
    assert.match(css,/\.parting \{[^}]*pointer-events: none;/);
    assert.match(code,/leaf\.setAttribute\('aria-hidden','true'\)/);
});
