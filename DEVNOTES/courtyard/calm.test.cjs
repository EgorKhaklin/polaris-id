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

// The camera's way from the courtyard to the first page, from passage.js, in a window of 1,000 by 800 with the words of a wide page.
function glide() {
    const code = source('passage.js'), cut = (from,to) => code.slice(code.indexOf(from),code.indexOf(to,code.indexOf(from)));
    const line = name => code.match(new RegExp('\n    const '+name+' = [^\n]+'))[0];
    const room = vm.createContext({Math,view:{width:1000,height:800},aloft:3,chartOf:{unit:10},start:4600,court:{offsetTop:1700},sheets:[[4600,6040],[9000,9900]],heads:[4850,9200],slide:[0,1],parted:0,quill:null,
        courier:{pad:60,x:0,y:0},ball_:6040,gate_:11748,GLOBE:{top:.95},uncovers:() => 1.45,moment:s => s,
        inks:[{ini:0,x:60,y:4810,w:67,h:100},{ini:1,x:60,y:9180,w:67,h:100}],
        window:{polarisInk:{tip:ini => ini < 2 ? [-.33,.334,0] : ini}},stops_:{rose:() => ({x:500,y:260,size:70}),star:() => ({x:500,y:200,size:30}),axis:() => ({x:600,y:500,size:30})}});
    vm.runInContext('const clamp=(v,a=0,b=1)=>Math.min(b,Math.max(a,v)),mix=(a,b,t)=>a+(b-a)*t,smooth=(a,b,v)=>{const t=clamp((v-a)/(b-a));return t*t*(3-2*t);};'
        +'const bend=(a,b,c,t)=>a.map((v,i)=>(1-t)**2*v+2*t*(1-t)*b[i]+t*t*c[i]);{const {height}=view;'+cut('            const home = sheets[0][0], run = ','        const film = globe.offsetTop+')
        +line('margin')+line('seam_')+line('pan_')+line('cubic')+line('nib')+'\n'+cut('    function escort(y) {\n','    function fly(time)')+';this.escort=escort;this.aside_=aside_;this.pan_=pan_;',room);
    return room;
}

test('the camera goes over to the first page, and courtyard and page move as one', () => {
    const {aside_,pan_,slide,sheets} = glide();
    assert.equal(pan_(slide[0]),0);
    assert.ok(aside_(slide[0]) >= 1000,'the page starts beside the window');
    assert.equal(aside_(slide[1]),0);
    for (let y = slide[0], last = -1; y <= slide[1]; y += 8) { assert.ok(pan_(y) >= last); last = pan_(y); assert.ok(Math.abs(pan_(y)+aside_(y)-1160) < 1e-6); }
    // The page is there before the browser lets go of it, and it holds it for exactly one window.
    assert.ok(slide[1] < sheets[0][0]);
    assert.match(source('passage.css'),/\.glide::after \{ content: ""; display: block; height: 100svh; \}/);
});

test('the rose stays in his hand until both have left the picture', () => {
    const film = source('passage.js'), court = source('offering.js');
    // Rose, hand and the photograph of him are moved by the same measure.
    assert.match(film,/held_ = rose && \{\.\.\.rose,x:rose\.x-swerved\}/);
    // The same number, not one worked out again from the scroll: his photograph follows that more softly (offering.js, follow).
    assert.match(court,/scene\?\.pose\(cue\.at,rose,him,[^;]+,swerve\);/);
    assert.match(film,/function pose\(at, flower, statue, spark, swerve = 0\) \{[^}]*swerved = swerve;/);
    assert.match(film,/hand:him && \{\.\.\.him,x:him\.x-swerved,/);
    assert.match(court,/const swerve = scene\?\.swerve\?\.\(position\) \|\| 0;/);
    assert.match(court,/'translate3d\('\+\(x-swerve\)/);
    // Safari tells a late place for everything in a pinned scene while it scrolls. Only what is told from the scene's own corner is right.
    assert.match(court,/const here_ = crack\.getBoundingClientRect\(\), pinned = view\.getBoundingClientRect\(\), box = \{x:here_\.x-pinned\.x,y:here_\.y-pinned\.y,/);
    // Hand and arm have the same share of the moonlight, and keep it. They are put away only when they are outside.
    const arm = +court.match(/dusk: (\.\d+)\*ease\(\.74,1\)/)[1], hand = +film.match(/own:1-(\.\d+)\*smooth\(\.74,1,beat\)/)[1];
    assert.equal(arm,hand);
    assert.ok(arm <= .6,'the hand can be seen');
    assert.match(court,/const left = swerve >= 1\.159\*width;/);
});

test('the light flies ahead to the right and writes the first letter in one move', () => {
    const {escort,pan_,parted,quill,slide} = glide(), way = [];
    for (let y = parted; y <= quill[0][0]; y += 8) { const at = escort(y); way.push({...at,wall:at.x+pan_(y),y0:y}); }
    assert.ok(Math.hypot(way[0].x-500,way[0].y-260) < 1,'it sets out beside the rose');
    assert.ok(parted < slide[0],'before the camera does');
    const last = way.at(-1), steps = way.slice(1).map((at,i) => at.wall-way[i].wall);
    assert.ok(Math.hypot(last.wall-(1160+60-.33*67),last.y-(210+.334*100)) < 12,'it arrives where the stroke begins');
    // On the wall it only ever goes to the right, and never stops.
    steps.slice(1).forEach((step,i) => assert.ok(step > .8,`${i}: ${step}`));
    assert.ok(Math.max(...steps) < 24);
    // In the window it is ahead of the rose, and always to be seen.
    assert.ok(Math.max(...way.map(at => at.x)) > 680);
    assert.ok(way.every(at => at.x > 0 && at.x < 1000 && at.y > 0 && at.y < 800 && at.glow === 1));
});

test('the dark before the doors parts along the seam the light has drawn', () => {
    const {escort,gate_} = glide(), code = source('passage.js'), css = source('passage.css'), film = gate_-.86*800, at = escort(film);
    assert.equal(at.x,500);
    assert.match(code,/if \(q >= DARK\) return \{\.\.\.seam_\(1\),glow:1\};/);
    assert.match(css,/\.parting \{[^}]*pointer-events: none;/);
    assert.match(code,/leaf\.setAttribute\('aria-hidden','true'\)/);
});

test('by the globe it writes the first letter of the title before it goes in', () => {
    // The title beside the globe, as on a computer, and over it, as on a phone.
    for (const [say,right,axis,words] of [['beside',350,[740,230],[60,470,230,300]],['over',870,[430,420],[150,850,190,310]]]) {
        const room = glide(), film = 6040+(1.45-.95)*800, [from,dry] = [film-.60*800,film-.34*800], way = [];
        room.inks[2] = {ini:3,x:60,y:200,w:64,h:95,right};
        room.quill[2] = [from,dry,film];
        room.stops_.axis = () => ({x:axis[0],y:axis[1],size:30});
        for (let y = from-.40*800; y <= film; y += 8) {
            room.window.polarisInk.tip = ini => ini < 2 ? [-.33,.334,1] : y < from+.82*(dry-from) ? [1.46,.25,0] : [1.59,.09,.9];
            way.push({...room.escort(y),y0:y});
        }
        const at = y => way.reduce((a,b) => Math.abs(b.y0-y) < Math.abs(a.y0-y) ? b : a);
        assert.ok(Math.hypot(at(from).x-(60+1.46*64),at(from).y-(200+.25*95)) < 9,say+': it comes to where the stroke begins');
        assert.equal(at((from+dry)/2).pen,3);
        assert.ok(Math.hypot(way.at(-1).x-axis[0],way.at(-1).y-axis[1]) < 14,say+': and is at the globe when its film begins');
        // All the way there is one light, and it crosses none of the words.
        const [x0,x1,y0,y1] = words;
        for (const p of way) { assert.equal(p.glow,1); if (p.y0 > dry) assert.ok(!(p.x > x0+80 && p.x < x1 && p.y > y0 && p.y < y1),`${say}: ${p.x.toFixed(0)},${p.y.toFixed(0)}`); }
        for (let i = 1; i < way.length; i++) assert.ok(Math.hypot(way[i].x-way[i-1].x,way[i].y-way[i-1].y) < 40,`${say} ${i}`);
    }
    const code = source('passage.js');
    assert.match(code,/window\.polarisPen\?\.\('north',0,1,dimmed\('sphere'\) \? -9 : tee\)/);
    assert.match(code,/\['--enter',\.77\+\(aloft \? WRITE : 0\)-uncovers\(\)\]/);
});

test('the envelope lies there by itself', () => {
    assert.match(page('invitation'),/calm-letter\.webp\?3/);
    assert.doesNotMatch(source('calm.css'),/wax|glove/);
    // And nobody fetches the arm that held it, nor the letter of the old film.
    assert.doesNotMatch(source('passage.js'),/hand-arm|hand-side|cathedral\/letter|letter-relief/);
    assert.ok(!fs.existsSync(path.join(site,'cathedral/hand-arm.bin')));
});

test('the soft edge of a sheet lies outside of it, where the room under it is still drawn', () => {
    // globe.test.cjs holds how many rows more than the sheets leave are drawn. The edge has to fit into them.
    assert.match(source('calm.css'),/\.calm::before, \.calm::after \{[^}]*height: 15svh;/);
    assert.ok(+source('passage.js').match(/spare = (\.\d+), bare/)[1] >= .15+.05);
});

test('the two courts are painted while the page rests before them, and the entrance doors turn undisturbed', () => {
    const code = source('passage.js'), css = source('passage.css');
    // Asked for after a pause of the scroll, and only on the way to the scene.
    assert.match(code,/clearTimeout\(warming\);\s*warming = setTimeout\(warm,360\);/);
    assert.match(code,/room\?\.classList\.toggle\('warm',on && scroll >= from && scroll <= to\)/);
    // As good as unseen until the scene begins, and never longer.
    for (const rule of [/#what-we-do\.aloft\.warm \.offering-view \{ visibility: visible; opacity: \.004; \}/,/#close\.outdoors\.warm:not\(\.ajar\) > \.shot \{ visibility: visible; opacity: \.004; \}/]) assert.match(css,rule);
    assert.match(code,/async function fetchAhead\(\) \{[^}]*classList\.contains\('opening'\)\) await rest/);
});

test('upright the first words stand below the candles', () => {
    assert.match(source('passage.css'),/@media \(max-aspect-ratio: 1\/1\) \{ \.night #hero \.callout \{ top: 71svh; \} \}/);
});

test('the light on the rose comes and goes evenly, without a jump where another part of the page takes it over', () => {
    const code = source('passage.js'), cut = (from,to) => code.slice(code.indexOf(from),code.indexOf(to,code.indexOf(from)));
    const room = vm.createContext({Math,view:{height:800},parted:3550,slide:[3686,4536],scroll:0,courier:{x:0,y:0}});
    vm.runInContext('const clamp=(v,a=0,b=1)=>Math.min(b,Math.max(a,v)),mix=(a,b,t)=>a+(b-a)*t,smooth=(a,b,v)=>{const t=clamp((v-a)/(b-a));return t*t*(3-2*t);};'+cut('    function shone(at) {\n','    function escort(y) {\n')+';this.shone=shone;',room);
    const rose = {x:600,y:400,size:200}, told = (y,x) => { room.scroll = y; room.courier = {x,y:250}; return room.shone(rose); };
    // Where it takes over, the light is exactly where it was.
    assert.deepEqual({...told(3550,300)},{x:300,y:250,left:1});
    // And on its whole way it moves on from step to step.
    let last = told(3550,300);
    for (let k = 1; k <= 120; k++) {
        const now = told(3550+8*k,300+6*k);
        assert.ok(Math.hypot(now.x-last.x,now.y-last.y) < 12 && Math.abs(now.left-last.left) < .02,`${k}`);
        last = now;
    }
});
