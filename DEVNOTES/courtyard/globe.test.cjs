// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The light at the globe: one light, on one unbroken way through the rings and out to the star.
//   node --test DEVNOTES/courtyard/globe.test.cjs
'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname,'../../site/tower.js'),'utf8');
const room = vm.createContext({Buffer,console,document:{createElement:() => ({}),documentElement:{classList:{contains:() => false}}},matchMedia:() => ({matches:false,addEventListener() {}}),navigator:{userAgent:''},performance:{now:() => 0}});
room.window = room;
vm.runInContext(source,room,{filename:'tower.js'});
const {skyMap:sky,towerCore:core,towerLayout,globeWay} = room;
const heaven = sky.unpack(room.towerStars);
// Where words, seal, candle and the mask's picture stand, as passage.js tells it, for a computer, a phone and a phone on its side.
const windows = [[1470,712],[393,852],[852,393]].map(([w,h]) => {
    const k = Math.max(w,1.06*h)/1672, upright = h > w;
    return towerLayout(w,h,{grain:.55*k,calm:upright ? [20,90,w-20,300] : [.06*w,.2*h,.5*w,.7*h],seal:upright ? [.48*w,.33*h] : [.62*w,.5*h-10],wick:[w-105*k,h-780*k],mask:{k,left:w-1672*k,high:h-731*k}});
});
const way = layout => {
    const steps = [];
    for (let y = sky.place(.30); y <= sky.place(4.2); y += .01) {
        const s = sky.time(y);
        steps.push({s,...core.light(s,layout,heaven,sky.map(s,layout,0))});
    }
    return steps;
};

test('the light never jumps between the letter and its star', () => {
    for (const layout of windows) {
        const steps = way(layout), most = .045*Math.hypot(layout.width,layout.height);
        steps.slice(1).forEach((p,i) => {
            const far = Math.hypot(p.x-steps[i].x,p.y-steps[i].y);
            assert.ok(far < most,`${layout.width} by ${layout.height}: ${far.toFixed(0)} px in a hundredth of a window, at ${p.s.toFixed(3)}`);
        });
    }
});

test('it goes through the globe: in front of the earth, behind it, and out beyond the rings', () => {
    for (const layout of windows) {
        const inside = way(layout).filter(p => p.s > .47 && p.s < .88), cam = s => core.eye(s,layout);
        assert.ok(inside.every(p => p.inside === 1 && p.deep > 0),'all the way it is a part of the room');
        const earth = p => globeWay.project(cam(p.s),[0,0,0]);
        assert.ok(inside[0].deep < earth(inside[0])[2],'it goes in on the near side');
        const hidden = inside.filter(p => { const [x,y,z] = earth(p), wide = .186*cam(p.s).f/z; return p.deep > z && Math.hypot(p.x-x,p.y-y) < wide; });
        assert.ok(hidden.length > 1,'the earth hides it for a moment');
        assert.ok(inside.at(-1).deep > 20,'it leaves on the far side');
    }
});

test('there is one light: the star is lit by the spark that arrives there', () => {
    for (const layout of windows) for (const p of way(layout)) {
        if (p.s > .47 && p.s < sky.CUT[0]) assert.equal(p.inside,1);
        if (p.star > .5 && p.s < 1) { const end = core.light(.9,layout,heaven,sky.map(.9,layout,0)); assert.ok(Math.hypot(p.x-end.x,p.y-end.y) < .06*Math.max(layout.width,layout.height)); }
    }
    assert.match(source,/\(sp\.star \|\| 0\)\*\(1-\(sp\.inside \|\| 0\)\)/);
});

test('the room is drawn no farther and no finer than it can be seen', () => {
    const page = fs.readFileSync(path.join(__dirname,'../../site/passage.js'),'utf8');
    // Full sharpness only when the page rests, too, and only the rows that the paper leaves, with a good piece to spare.
    assert.match(source,/const kind = asleep && !going \? 'rest' : 'move';/);
    assert.match(source,/gl\.enable\(gl\.SCISSOR_TEST\); rows\(top_,low_,w,h\); const o = core\.draw\(/);
    assert.match(source,/const \[top_,low_\] = quiet \|\| dry \? \[0,1\] : clear_/);
    const spare = +page.match(/spare = (\.\d+), bare = \[clamp\(\(sheets\[0\]\[1\]-scroll\)\/high-spare\),clamp\(\(sheets\[1\]\[0\]-scroll\)\/high\+spare\)\]/)[1];
    assert.ok(spare >= .2);
});
