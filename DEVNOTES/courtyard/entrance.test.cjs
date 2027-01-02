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

function page({seen = false, hash = '', search = '', reduce = false, saveData = false, visit = 'navigate', state = null, scrollRestoration = 'auto'} = {}) {
    const window = new EventTarget();
    window.history = {state, scrollRestoration};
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
        AbortController, URLSearchParams, Event,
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
        window, document, layers, leaves, badges, requests, held, timers, pending,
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

test('a burst of reloads at the credits starts with the sharp courtyard even with an older hash', () => {
    const state = {place:7900,wide:390,cloister:true};
    for(const visit of ['reload','back_forward']) {
        const run=page({seen:true,hash:'#what-we-do',visit,state});
        assert.ok(run.layers.has('returning-end'));
        assert.deepEqual(run.requests,['cathedral/cloister-court.webp?5']);
        assert.equal(run.layers.has('arriving'),false);
    }
    for(const opts of [{visit:'navigate',state},{visit:'reload',state:{...state,cloister:false}},
        {visit:'reload',state:{...state,wide:1240}}]) {
        const run=page({seen:true,...opts});
        assert.equal(run.layers.has('returning-end'),false);
        assert.equal(run.requests.some(name=>name.includes('cloister')),false);
    }
});

test('return to the saved chapter before deferred animation scripts run, unless the reader already moved',()=>{
    for(const [visit,width,moved,expected] of [['navigate',390,false,0],['reload',390,false,1],
        ['back_forward',390,false,1],['reload',390,true,0],['reload',800,false,0]]) {
        const {document,window}=page({seen:true,visit,state:{place:2640,wide:width}});
        const positions=[];
        window.scrollTo=options=>positions.push(options.top);
        if(moved)window.dispatchEvent(new Event('wheel'));
        document.readyState='interactive';
        document.dispatchEvent(new Event('readystatechange'));
        assert.deepEqual(positions,expected?[2640]:[]);
    }
});

test('the browser cannot anchor a sticky scene a second time during a reload',()=>{
    for (const tucked of [true,false]) {
        const options={seen:true,visit:'reload',state:{wide:390,place:4068,tucked}};
        const view=page(options);
        assert.ok(view.layers.has('restoring-place'));
        view.window.dispatchEvent(new Event('load'));
        view.frame(16);
        assert.ok(!view.layers.has('restoring-place'));
        const interrupted=page(options);
        interrupted.window.dispatchEvent(new Event('touchstart'));
        assert.ok(!interrupted.layers.has('restoring-place'));
    }
    assert.ok(!page({seen:true}).layers.has('restoring-place'));
    assert.match(source('concert.css'),/html\.restoring-place\s*\{\s*overflow-anchor: none/);
});

test('restore only the visible prints and never trust a resource URL from history',()=>{
    const state={place:2030,wide:390,rooms:['what-we-do','how-it-works','../../other','what-we-do'],flat:true};
    const run=page({seen:true,visit:'reload',state});
    // The letter is drawn and has no print to wait for.
    assert.deepEqual(run.requests,['cathedral/athena-dusk.avif?2']);
    assert.ok(run.layers.has('flat'));
    assert.deepEqual(page({seen:true,visit:'navigate',state}).requests,[]);
    assert.deepEqual(page({seen:true,visit:'reload',state:{...state,wide:1280}}).requests,[]);
});

test('a flat vault reload starts its visible poster before the lazy image can defer it',()=>{
    const state={place:1477,wide:390,rooms:['band'],flat:true};
    const view=page({seen:true,visit:'reload',state});
    assert.ok(view.requests.includes('card/exploded-still-1600.webp?3'));
    assert.ok(!page({seen:true,visit:'reload',state:{...state,flat:false}}).requests.some(url=>url.startsWith('card/')));
    assert.ok(source('pre.js').includes("poster.loading='eager'"));
    assert.ok(source('pre.js').includes("hero.classList.add('away')"));
});

test('an interrupted lift preserves one camera',()=>{
    const view=page({seen:true});
    const pose=[.45,-.4,.19,.41,.33,240], offset=[0,15,1,0];
    const from={angles:[.38,-.22,-.27],x:95,y:93,span:98,offset:[0,27,1.18,0],spent:1};
    const lift=view.window.polarisLift;
    lift.record(pose,offset,from,.43,.99,8,.2,-.1);
    const flight=lift.save(.75);
    assert.ok(!('wallet' in flight));
    assert.ok(!('spent' in flight.from));
    const state={wide:390,place:5800,flight};
    const resume=(data,extra={})=>page({seen:true,visit:'reload',state:{...state,flight:data},...extra}).window.polarisLift.resume;
    assert.deepEqual([...resume(flight).pose],pose);
    assert.equal(resume(flight).part,.75);
    for (const bad of [{pose:[1,2,3]},{offset:[0,NaN,0,0]},{height:730},{from:{...from,span:0}},{amount:2}]) {
        assert.equal(resume({...flight,...bad}),null);
    }
    for(const extra of [{reduce:true},{visit:'navigate'},{state:{...state,wide:620}}])assert.equal(resume(flight,extra),null);
    const back=page({seen:true,visit:'reload',state:{...state,tucked:false}});
    assert.equal(back.requests.some(name=>/reader|wallet/.test(name)),false);
    assert.ok(back.layers.has('restoring-head'));
    const scenes=new Map([...back.held].map(([image,file])=>[file,image]));
    const front=scenes.get('card/hero-still-1600.webp?2');
    assert.equal(front?.fetchPriority,'high');
    assert.equal(front.sizes,source('index.html').match(/id="still"[^>]* sizes="([^"]+)"/)[1]);
    assert.equal(front.srcset,source('index.html').match(/id="still"[^>]* srcset="([^"]+)"/)[1]);
    assert.equal(front.decoding,'sync');
    assert.ok(source('index.html').indexOf('src="pre.js?')<source('index.html').indexOf('rel="stylesheet"'));
    assert.equal(view.requests.length,0);
    lift.clear();
    assert.equal(lift.save(.75),null);
});

test('a printed lift uses exactly the same plane as the live camera',()=>{
    const lift=page({seen:true}).window.polarisLift;
    const eye=source('presentation.js');
    const code=eye.slice(eye.indexOf('    function camera('),eye.indexOf('    // The sun on its face, in card coordinates'));
    const camera=vm.runInNewContext(code+';camera',{sin:Math.sin,cos:Math.cos,ease:x=>x,window:{polarisPattern:{}}});
    const start=camera([.69,.081,-.065,.628,.454,788.8],1600,900);
    for(const [w,h]of [[390,844],[1440,900],[844,390]]){
        const p=[.54,-.37,.2,.51,.45,.48*w],end=camera(p,w,h);
        const m=lift.matrix(p,[0,0,0,0],w,h);
        assert.ok(Math.abs(m[3]*1600*.628+m[7]*900*.454+m[15]-1)<.001);
        for(const x of [-42.8,0,42.8])for(const y of [-26.99,0,26.99]){
            const [u,v]=start.project(x,y),[a,b]=end.project(x,y);
            const k=m[3]*1600*u+m[7]*900*v+m[15];
            assert.ok(Math.abs((m[0]*1600*u+m[4]*900*v+m[12])/k-w*a)<.01);
            assert.ok(Math.abs((m[1]*1600*u+m[5]*900*v+m[13])/k-h*b)<.01);
        }
    }
});

test('refresh during the lift saves the last rendered frame even between scroll events',()=>{
    const code=source('bp.js');
    assert.match(code,/flight: window\.polarisLift\?\.save\(M\.part/);
    assert.match(code,/window\.addEventListener\('pagehide', pauseView\)/);
    const pause=code.match(/function pauseView\(\)[\s\S]*?\n        }/)[0];
    for(const [resting,lift,count] of [[0,.01,1],[0,.55,1],[0,1,1],[24,0,1],[0,0,0]]){
        let n=0;
        vm.runInNewContext(pause+';pauseView()',{window:{clearTimeout(){}},state:null,resting,M:{lift},rememberView(){n++}});
        assert.equal(n,count);
    }
    assert.match(source('concert.css'),/\.assembly \.lift-print\s*\{[^}]*transform-origin: 0 0/);
    assert.match(source('concert.css'),/#close \.assembly \{[^}]*overflow: clip/);
});

test('a refresh between a scroll and its animation frame never saves the previous sky at the new position',()=>{
    const code=source('bp.js');
    const remember=code.match(/function rememberView\(\)[\s\S]*?\n        }/)[0];
    const pause=code.match(/function pauseView\(\)[\s\S]*?\n        }/)[0];
    for(const [from,to,pending] of [[7400,6800,1],[6800,7400,1],[5100,6200,0],[6800,6800,1]]) {
        const M={sy:from,awake:true,lift:from>5500?1:0,crossed:from>=7100,secs:[],liftFrom:5500,vh:844};
        let saved,calls=0,place=from;
        const window={innerWidth:390,scrollY:to,clearTimeout(){},history:{replaceState(s){saved=s;}},
            polarisSky:{snapshot:()=>!M.crossed&&place>6500?{y:place}:null},
            polarisLift:{save:()=>place<=6500?{y:place}:null}};
        vm.runInNewContext(remember+';'+pause+';pauseView()',{M,window,performance:{now:()=>505},state:null,resting:pending,
            document:{readyState:'complete'},root:{classList:{contains:()=>false}},closeSec:true,last:{gone:1},tucked:true,
            closing(y){calls++;place=y;M.crossed=y>=7100;}});
        assert.equal(saved?.place,to);
        assert.equal(saved.orbit,to>=7100?1:null);
        assert.equal(saved.sky?.y,to>6500&&to<7100?to:undefined);
        assert.equal(saved.flight?.y,to<=6500?to:undefined);
        assert.equal(calls,Number(to!==from));
    }
});

test('a refresh at the doors brings back the card and its words, and keeps nothing else',()=>{
    const state={place:5440,wide:390,rooms:['reader'],wallet:true};
    const back=page({seen:true,visit:'reload',state});
    assert.equal('wallet' in back.window.polarisLift,false);
    assert.equal(back.requests.some(name=>/reader|wallet/.test(name)),false);
    assert.doesNotMatch(source('bp.js'),/wallet/);
    assert.match(source('presentation.js'),/if\(hung\) flight\?\.record\(null\)/);
});

test('the dark and seven points survive a reload after the card has become the sky',()=>{
    const sky={height:844,veil:1,light:1,drawn:.84,opacity:1,points:Array.from({length:7},(_,i)=>[99+i*19,170+i*48])};
    const state={wide:390,place:6400,sky};
    const read=options=>page({seen:true,visit:'reload',state,...options}).window.polarisLift.sky;
    assert.deepEqual(read({}).points,sky.points);
    for (const data of [{points:[[2,3]]},{points:sky.points.map(()=>[Infinity,3])},{height:450},{veil:-1}]){
        assert.equal(read({state:{...state,sky:{...sky,...data}}}),null);
    }
    assert.equal(read({reduce:true}),null);
    assert.equal(read({visit:'navigate'}),null);
    assert.match(source('bp.js'),/sky: window\.polarisSky\?\.snapshot\(\)/);
    assert.match(source('firmament.js'),/function cross\([^\n]*\{\s*window\.polarisLift\?\.clearSky\(\)/);
});

test('the fixed Little Dipper never appears in advance of the flying stars',()=>{
    const css=source('concert.css'),bp=source('bp.js');
    assert.match(css,/html\.js\.night #close:not\(\.landed\) \.polestar\s*\{\s*visibility: hidden/);
    assert.match(bp,/M\.crossed = over >= 1/);
    assert.match(bp,/orbit: M\.crossed \? last\.gone : null/);
    for (const orbit of [0,.28,.8,1,null,-1,2]) {
        const {window}=page({seen:true,visit:'reload',state:{wide:390,place:7130,orbit}});
        const chart={setAttribute(key,value){this[key]=value;}};
        const section={querySelector:()=>chart,classList:{toggle(name,on){section.landed=on;}}};
        window.polarisLift.land(section,orbit);
        const arrived=Number.isFinite(orbit)&&orbit>=0&&orbit<=1;
        assert.equal(section.landed,arrived);
        if (arrived) assert.equal(chart.transform,'rotate('+17*(1-orbit)+' 1014.6 123.4)');
    }
});

test('a rapid refresh cannot replace the restored scene with the native zero position',()=>{
    const state = {wide:390,place:7123};
    const restored = page({seen:true,visit:'reload',state});
    assert.equal(restored.window.history.scrollRestoration,'manual');
    restored.window.dispatchEvent(new Event('pageshow'));
    assert.equal(restored.window.history.scrollRestoration,'manual');
    restored.frame(16);
    assert.equal(restored.window.history.scrollRestoration,'auto');
    const interrupted = page({seen:true,visit:'reload',state,scrollRestoration:'manual'});
    interrupted.window.dispatchEvent(new Event('pageshow'));
    assert.equal(interrupted.window.history.scrollRestoration,'manual');
    interrupted.frame(16);
    assert.equal(interrupted.window.history.scrollRestoration,'auto');
    for(const other of [null,{wide:768,place:7123},{wide:390,place:0}]) {
        assert.equal(page({seen:true,visit:'reload',state:other}).window.history.scrollRestoration,'auto');
    }
    assert.equal(page({seen:true,visit:'navigate',state}).window.history.scrollRestoration,'auto');
});

test('a reload does not animate the masthead across the restored room',()=>{
    for(const tucked of [true,false]){
        const state={place:3200,wide:390,tucked};
        const run=page({seen:true,visit:'reload',state});
        assert.equal(run.layers.has('restoring-head'),tucked);
    }
    assert.match(source('bp.js'),/tucked: tucked/);
});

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
    for (let ms = 0; ms < 1180; ms += 10) {
        view.frame(520 + ms);
        assert.ok(marked() <= opacity && marked() >= 0);
        if (ms < 690) assert.equal(marked(), 1);
        if (ms === 920) assert.ok(marked() > .4 && marked() < .6);
        if (ms >= 1150) assert.equal(marked(), 0);
        opacity = marked();
        assert.ok(gate.camera.angles.every(angle => angle === 0));
        assert.equal(view.layers.has('opening'), false);
        assert.deepEqual(events, []);
    }
    let previous = [0, 0];
    for (let ms = 0; ms < 3200; ms += 12) {
        view.frame(1700 + ms);
        assert.deepEqual(events, [1700]);
        assert.equal(marked(), 0);
        assert.equal(view.layers.has('opening'), true);
        const {angles} = gate.camera;
        assert.ok(angles.every((angle, i) => angle >= previous[i] && angle - previous[i] < .02));
        previous = angles;
    }
    assert.ok(previous.every(angle => angle > 1.49 && angle < Math.PI / 2));
    view.frame(4900);
    assert.deepEqual(events, [1700, 'end']);
    assert.equal(view.window.polarisDoors, undefined);
    assert.equal(view.layers.has('arriving'), false);
    assert.equal(view.pending.size + view.timers.size, 0);
    assert.ok(view.requests.every(file => /quarter-sawn|escutcheon|portico-/.test(file)), 'the opening loads its doors and its owl, nothing else');
});

test('the doors stay shut until the hall behind them is there, and not without end', async () => {
    for (const late of [400, 1900, Infinity]) {
        const view = page(), gate = view.window.polarisDoors, take = view.window.polarisTake = {wanted:true,on:false};
        let released = null, drawn = 0;
        gate.release = time => { released = time; };
        await view.start();
        view.frame(490);
        const camera = gate.exposure;
        gate.exposure = t => { drawn++; return camera(t); };
        for (let ms = 0; ms <= 4400 && released === null; ms += 10) {
            if (ms >= late) take.on = true;
            view.frame(520 + ms);
        }
        // Never earlier than before, never more than 2.6 seconds later; and the owl has its half second to fade once the hall is there.
        const wait = released - 520;
        if (late === 400) assert.ok(wait >= 1180 && wait < 1200, 'a hall in time holds nothing up: ' + wait);
        if (late === 1900) assert.ok(wait >= 1900 + 480 && wait < 1900 + 520, 'opens as soon as the hall is there: ' + wait);
        if (late === Infinity) assert.ok(wait >= 1180 + 2590 && wait <= 1180 + 2620, 'a hall that never comes does not keep them shut: ' + wait);
    }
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
        {search: '?doors', hash: '#hero'}]) {
        const view = page(flags);
        assert.deepEqual(view.requests, []);
        assert.equal(view.window.polarisDoors, undefined);
    }
    assert.ok(page({seen: true, search: '?doors'}).window.polarisDoors);
});
