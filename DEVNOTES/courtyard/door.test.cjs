// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The card before the closed doors: a scene that tells and asks for nothing.
//   node --test DEVNOTES/courtyard/door.test.cjs
'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const site = path.join(__dirname,'../../site');
const source = name => fs.readFileSync(path.join(site,name),'utf8');
const scene = () => source('index.html').split('<section id="reader"')[1].split('</section>')[0];

// The script of the scene with a clock of its own, a card of 270 by 340 and four signs in a row below it.
function hall({reduce = false} = {}) {
    let time = 1000;
    const place = (x,y,w,h,parent) => ({offsetLeft:x,offsetTop:y,offsetWidth:w,offsetHeight:h,clientWidth:w,clientHeight:h,offsetParent:parent});
    const section = {}, room = place(0,0,393,852,section), home = place(60,110,270,340,room);
    const signs = [0,1,2,3].map(i => {
        const lit = new Set();
        return {lit,querySelector:() => place(30+90*i,480,42,42,room),
            classList:{toggle(name,on) { if (on) lit.add(name); else lit.delete(name); }}};
    });
    Object.assign(section,{querySelector:() => home,querySelectorAll:() => signs});
    const window = {}, listen = {};
    vm.runInNewContext(source('reader.js'),{window,document:{getElementById:() => section,documentElement:{addEventListener() {}}},
        matchMedia:() => ({matches:reduce,addEventListener() {}}),ResizeObserver:class { observe() {} },
        addEventListener(name,then) { listen[name] = then; },innerWidth:393,performance:{now:() => time}});
    return {reader:window.polarisReader,signs,listen,at:ms => time = ms,lit:() => signs.map(sign => +sign.lit.has('lit')).join('')};
}

test('the scene at the doors has nothing to press, and all three cases can be read at once', () => {
    const html = scene();
    assert.doesNotMatch(html,/<(input|button|select|form|canvas|a)\b/);
    assert.doesNotMatch(source('reader.js'),/getUserMedia|mediaDevices|fetch\(|PolarisGL|getContext/,'no sensor, no request and no drawing of its own');
    const cases = [...html.matchAll(/<div class="([^"]+)"><dt>([^<]+)<\/dt><dd><strong>([^<]+)<\/strong> <span>([^<]+)<\/span>/g)].map(found => found.slice(1));
    assert.deepEqual(cases.map(([kind,name,word]) => [kind.split(' ')[0],name,word]),[
        ['yes','Active','It opens.'],['no','Revoked','It stays shut.'],['no','Stolen','It stays shut.']]);
    // What happens to somebody who is forced is told once, in the certificates room.
    assert.equal(source('index.html').match(/Under duress/g).length,1);
    assert.match(source('index.html'),/Under duress<\/small>[\s\S]{0,200}Enter a second PIN\. The card accepts it like the first\./);
    assert.ok(cases.every(([,,,why]) => why.length > 20));
    assert.deepEqual([...html.matchAll(/<\/i><span>([^<]+)<\/span><\/li>/g)].map(found => found[1]),['PIN','Fingerprint','Face','Iris']);
    // No rule hides one of the cases until something has been done.
    assert.doesNotMatch(source('reader.css'),/\.cases[^{]*\{[^}]*(visibility: hidden|display: none)/);
});

test('the light goes from the star to the four signs in their order and comes home', () => {
    const {reader,at,lit} = hall();
    at(2000);
    const rest = reader.spark(2000);
    assert.equal(lit(),'0000');
    reader.kindle(true);
    const seen = [];
    let last = rest, widest = 0;
    for (let t = 2000; t <= 7000; t += 16) {
        const spark = reader.spark(t);
        // It never jumps, however fast the pictures come.
        widest = Math.max(widest,Math.hypot(spark.x-last.x,spark.y-last.y));
        last = spark;
        if (seen.at(-1) !== lit()) seen[seen.length] = lit();
        if (t === 2400) assert.ok(Math.hypot(spark.x-reader.sun[0],spark.y-reader.sun[1]) < 1,'it rests on the star first');
    }
    assert.deepEqual(seen,['0000','1000','1100','1110','1111']);
    assert.ok(widest < 34,'one step of '+widest.toFixed(1)+' px');
    assert.ok(Math.hypot(last.x-reader.sun[0],last.y-reader.sun[1]) < 1,'it ends on the star');
    assert.equal(reader.told,1);
});

test('whoever walks on finds every sign lit, and whoever turns back finds them dark', () => {
    const {reader,at,lit} = hall();
    at(2000);
    reader.finish();
    assert.equal(lit(),'0000','nothing is lit before the light is there');
    reader.kindle(true);
    reader.spark(2900);
    reader.finish();
    assert.equal(lit(),'1111');
    const {x,y} = reader.spark(3000);
    assert.ok(Math.hypot(x-reader.sun[0],y-reader.sun[1]) < 1,'the light is back on the card at once');
    reader.kindle(false);
    assert.equal(lit(),'0000');
});

test('the card and the light on its star are told the same place within one picture', () => {
    const {reader,listen} = hall();
    listen.pointermove({pointerType:'mouse',clientX:380});
    const one = reader.stance(5000), two = reader.stance(5000);
    assert.deepEqual([...one.angles],[...two.angles]);
    assert.ok(Math.abs(reader.stance(5016).angles[1]-one.angles[1]) < .02,'the pointer turns it gently');
    const touch = hall();
    touch.listen.pointermove({pointerType:'touch',clientX:380});
    assert.deepEqual([...touch.reader.stance(9000).angles],[...hall().reader.stance(9000).angles],'a finger does not turn it');
});

test('without motion every sign is lit from the start', () => {
    assert.equal(hall({reduce:true}).lit(),'1111');
});

test('the window holds the room until its words are gone, and no script carries it', () => {
    const css = source('reader.css'), passage = source('passage.js'), bp = source('bp.js');
    assert.match(css,/#reader\.coming > \.room-view\.room-view \{ position: fixed; \}/);
    assert.match(passage,/reader\.classList\.toggle\('coming',y > holds\[2\]-[^;]+ && y < holds\[2\]\+\.6\*height\)/);
    assert.match(bp,/M\.partFrom = M\.liftFrom = readerAt;/);
    assert.match(bp,/readerRoom\.style\.opacity = there < \.999/);
    assert.doesNotMatch(passage+bp,/setProperty\('--(part|dawn|px|py)'/);
});
