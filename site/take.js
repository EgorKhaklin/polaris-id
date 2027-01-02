// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// One shot from the hall floor up under the star vault and down through the nave to Athena. It is drawn behind the page: the card,
// the words and the light that flies ahead belong to the page and stand in front of it. Every picture is a function of the scroll.
(() => {
    'use strict';
    const {min,max,abs,exp,round,sqrt,hypot,sin,cos,PI} = Math, root = document.documentElement, clamp = (v,a = 0,b = 1) => min(b,max(a,v)), smooth = (a,b,v) => { v = clamp((v-a)/(b-a)); return v*v*(3-2*v); }, mix = (a,b,k) => a+(b-a)*k, even = (a,b,k,v) => { v = clamp((v-a)/(b-a)); return (v < k ? v*v/(2*k) : v > 1-k ? 1-k-(1-v)*(1-v)/(2*k) : v-k/2)/(1-k); }, /* at one pace, with a soft beginning and a soft end */ pulse = (v,a,b,c,d) => smooth(a,b,v)*(1-smooth(c,d,v)), NIGHT = 'cathedral/night/', way_ = window.flight;
    const T = window.polarisTake = {wanted:false,live:false,on:false,failed:false,way:-1,u:-9,t:0,ms:{},frames:null};
    // Who wants no motion keeps the photographs of the hall and of the vault. So does everybody for whom nothing can be drawn in space: it is the same church.
    const quiet = matchMedia('(prefers-reduced-motion: reduce)');
    if (!root.classList.contains('take-long')) return;
    const main = document.querySelector('main'), pin = document.querySelector('#band .band-pin'), t0 = performance.now();
    if (!main || !pin) return;
    const cv = document.createElement('canvas'); cv.className = 'take-film'; cv.setAttribute('aria-hidden','true');
    // The context belongs to whoever draws the building. Here it is only asked for, so that the page knows at once whether there is one.
    const gl = window.cathedral && cv.getContext('webgl2',{alpha:true,antialias:false,depth:false,stencil:false,premultipliedAlpha:true,powerPreference:'high-performance'});
    // A phone that runs out of memory throws the whole page away and loads it again. A note says how often the page went down in this tab while the flight was in sight; a quiet minute takes one back.
    const note = v => { try { if (v === undefined) return min(2,+sessionStorage.getItem('plr-flight') || 0); sessionStorage.setItem('plr-flight',v); } catch {} return 0; }, falls = note(), aloft = on => note(on ? falls+1 : performance.now()-t0 > 60000 ? max(0,falls-1) : falls);
    let scene = null, star = null, low = null;
    // When it cannot go on, the photographs stay where they are, so that nothing moves under the reader.
    const give = why => { if (T.failed) return; T.failed = true; try { scene?.dispose?.(); } catch {} scene = null; if (!/lost|twice/.test(why)) aloft(false); T.keeps = false; T.live = T.on = false; T.why = String(why); root.classList.remove('take','take-front'); cv.remove(); star?.remove(); low?.remove(); document.dispatchEvent(new Event('plr-take')); };
    if (!gl) { give(window.cathedral ? 'no webgl2' : 'no building'); return; }
    T.wanted = true; main.prepend(cv);
    const win = window.polarisView || {get y() { return scrollY; },get w() { return innerWidth; },get h() { return innerHeight; }};      // see pre.js
    let stirred = -1e4; addEventListener('scroll',() => { stirred = performance.now(); },{passive:true}); T.calm = () => performance.now()-stirred > 350;      // whether the page lies still
    const guide = (name,parent) => { const n = document.createElement('div'); n.className = 'guide '+name; n.setAttribute('aria-hidden','true'); for (let i = 0; i < 6; i++) { const s = document.createElement('i'); s.className = 'spark'; s.style.opacity = 0; n.append(s); } for (const c of ['halo','north']) { const s = document.createElement('i'); s.className = c; n.append(s); } parent.append(n); return n; };
    star = guide('take-star',main); low = guide('low-star',pin);
    // A phone gets the small paintings. So does whoever lost the picture's memory once, or whose page went down in the middle of it: the second try asks for much less, a third is not made.
    const small = min(screen.width,screen.height) < 700, touch = matchMedia('(pointer: coarse)'); let lean = small || falls > 0;
    T.keeps = !small;                                                                                     // a computer keeps the card's two pictures in its memory as long as the visitor is on the page
    /* ---- who draws it ---- */
    const breath = () => new Promise(r => document.hidden ? setTimeout(r,20) : requestAnimationFrame(r));
    let dirty = true, turn = 0, begun = false, lost = 0; const OVER = {}, call = () => dispatchEvent(new Event('scroll'));
    // Whoever comes back to a place far below does not wait for the flight, and it does not wait for them: it is made ready once they are near.
    const start = () => { if (begun || T.failed) return; if (falls > 1) { give('it went down twice'); return; } begun = true; if (!document.hidden) aloft(true); begin().catch(e => { if (e !== OVER) give(e); }); };
    async function begin() {
        const mine = ++turn, over = () => { if (mine !== turn) { made?.dispose?.(); throw OVER; } }; let made = null;
        made = await window.cathedral.open(cv,{files:NIGHT,lean,phone:!!window.PolarisGL?.phone}); over(); scene = made; T.sharp = () => made.window.scale; T.held = () => made.pace?.held ?? 1; T.ms.first = performance.now()-t0; size(true);
        if (scene.light) window.polarisCard && (window.polarisCard.room = scene.light);
        // The first picture is drawn, unseen, before anything is taken away for it.
        if (T.t < .004) { paint(performance.now(),true); if (blank()) throw new Error('it draws nothing'); await breath(); over(); T.live = true; call(); }
        await scene.whole; over(); T.live = T.whole = true; dirty = true; T.ms.all = performance.now()-t0; call();
        // The card under the vault is made ready while the page still lies in the hall, not with the first turn of the wheel.
        if (T.keeps) window.polarisCard?.summon?.();
    }
    /* ---- where the page is, and what the camera makes of it ---- */
    let marks = null, sized = '', still = 0, lastT = -1, lastDraw = 0, frameId = 0, odd = false, asleep = false; const wake = [];
    // 0 on the floor of the hall, .335 under the star, .52 when the camera leaves it, 1 with her.
    const moment = y => marks ? way_.clock(y,{top:marks[0],from:marks[1],to:marks[2]}) : 0;
    // What lights the card depends on the place on the page alone: the same step back shows the same picture.
    const lightCard = y => { const card = window.polarisCard, L_ = window.polarisCardLight; if (!card || !L_) return; const on = T.wanted && !T.failed, L = L_(on ? max(0,y) : 0,...marks); for (const k in L) if (card[k] && (on || k === 'moon')) L[k].forEach((v,i) => card[k][i] = v); };
    // In front of the statue, as long as she is seen through its arch. It is told with the scrolling and not with the next picture, and already while the wall is closed:
    // a slow phone is a picture or two behind after a quick swipe, and she would shine through the stone.
    const fore = () => { const front = !!T.on && T.t > .775 && T.u < 1; if (front !== T.front) { T.front = front; root.classList.toggle('take-front',front); } };
    T.see = (y,top,fall) => { marks = [top,fall ? fall.from : top+1e6,fall ? fall.to : top+2e6]; T.way = y/top; T.u = fall ? (y-fall.from)/(fall.to-fall.from) : -9; T.t = moment(y); fore(); lightCard(y); if (T.u < 3) start(); nap(); if (!T.on) dim(); if (!frameId) wakeUp(); };
    // Until the flight can be shown, its first photograph stands there, and goes dark as the visitor walks on: it would no longer be the right place.
    let dimmed = -1, risen = -1e9, from_ = 0; const dim = () => { const k = round(100*smooth(.05,.34,T.way))/100; if (k !== dimmed) root.style.setProperty('--dim',dimmed = k); };
    // Somewhere on the way the picture comes out of that dark; over the photograph of the vault it simply takes its place.
    const comeOn = () => { T.on = true; const vault = T.way > .92 && T.u < .06 && document.querySelector('#band .shot img')?.complete; risen = performance.now(); from_ = vault ? 0 : smooth(.05,.34,T.way); root.classList.add('take'); document.dispatchEvent(new Event('plr-take')); wakeUp(); };
    const veil = now => from_*(1-smooth(0,1,(now-risen)/1100));
    const inside = () => T.wanted && !T.failed && T.u < 1.002;
    T.seen = () => inside() && T.way > .004 ? T.u > .5 || T.way > .06 ? 1 : smooth(.012,.06,T.way) : 0;
    const pair = document.querySelector('#what-we-do .cloister-pair') ;
    // The height of the picture is told by the browser when it changes. To ask for it in every picture would have the whole page laid out anew each time.
    let tall = cv.clientHeight || 0; if (window.ResizeObserver) new ResizeObserver(() => { const now = cv.clientHeight || 0; if (now && now !== tall) { tall = now; wakeUp(); } }).observe(cv);
    // The bars of a phone slide away with the first swipe and the window grows, but the page stays laid out as it was: so does the picture, or the arch would part from the court behind it.
    let held = [0,0]; const bars = d => d === 0 || touch.matches && (small || abs(d) < 130), high_ = () => { const w = win.w, h = win.h; if (framed && framed.w === w && bars(framed.h-h)) held = [w,framed.h]; else if (held[0] !== w || !bars(h-held[1])) held = [w,h]; return held[1]; };
    const size = force => { if (asleep && !force) return [win.w,high_(),max(win.h,tall)]; const D = min(lean && !small ? 1.5 : 2,devicePixelRatio || 1), w = win.w, h = max(win.h,tall), key = [w,h,D].join(); if (key !== sized || force === true) { sized = key; scene?.size(w,high_(),h,D); dirty = true; } return [w,high_(),h]; };
    // A room or two further down its large pictures are given back, and fetched again when the visitor turns round.
    // To give them back takes the chip a moment: it waits until the page lies still. To fetch them it does not wait.
    let napping = 0; const nap = () => { if (window.PolarisGL?.phone || !scene || !T.whole) return; const past = T.u > 1 && marks ? (win.y-marks[2])/win.h : 0, far = past > (T.keeps ? 3 : 1.2); clearTimeout(napping); if (far === asleep) return; if (far ? !T.calm() && !(small && past > 2) : window.PolarisGL?.hasty?.()) { napping = setTimeout(nap,far ? 300 : 90); return; } asleep = far; if (far) { scene.rest?.(); cv.width = cv.height = 1; sized = ''; } else Promise.resolve(size(true) && scene.wake?.()).then(() => { dirty = true; wakeUp(); },give); };
    // How the page frames the court behind the arch: where the arch stands in the window, how long the lens is, where her face is. The page knows (fall.plan); until it does, a good guess.
    let framed = null, guess = null;
    const frame = () => { const [w,h,high] = size(), key = w+'x'+h+'x'+high; if (guess?.key !== key) guess = Object.assign(way_.frame(w,h,high),{key}); return framed && framed.w === w && framed.h === h ? framed : guess; };
    // The camera of this moment: the scene's own, or the one that was agreed on. v: how far the visitor is under the arch.
    function pose(t) { const F = frame(), c = scene?.view?.(t) || way_.camera(t,F); return {t,F,v:t > .765 ? way_.under(t) : 0,...c,lamp:scene?.sparkAt?.(t) || way_.spark(t,F),open:t > .838}; }
    const back = (s,[px,py],z) => { const q = s.tilt*PI/180, a = (px-s.x)/s.f*z, u = (s.y-py)/s.f*z; return [s.eye[0]+a,s.eye[1]+u*cos(q)+z*sin(q),s.eye[2]+u*sin(q)-z*cos(q)]; };
    // Close to the arch the light is held before the stone that is seen beside it. The arch as in stone.glsl, in halves of its width.
    const opening = (x,y) => y < -.1 ? abs(x)-1 : hypot(abs(x)+1,y+.1)-2;
    const inFront = (s,[px,py],z) => {
        const q = s.tilt*PI/180, X = (px-s.x)/s.f, Y = (s.y-py)/s.f, d = [X,Y*cos(q)+sin(q),cos(q)-Y*sin(q)], o = [s.eye[0]/2.25,(s.eye[1]-4.35)/2.25-.1,(-50.9-s.eye[2])/2.25]; if (!(d[2] > .02) || o[2] > .74) return z;
        const at = k => opening(o[0]+d[0]*k,o[1]+d[1]*k); let far = 99;
        for (const [a,b,off] of [[0,.34,.3],[.34,.74,0]]) {
            if (o[2] >= b) continue; const ka = max(0,(a-o[2])/d[2]), kb = (b-o[2])/d[2], A = at(ka)-off, B = at(kb)-off;
            if (A > 0 && o[2] < a) { far = min(far,ka); break; } if (B > 0) { far = min(far,ka+(kb-ka)*clamp(A/(A-B))); break; } far = min(far,kb-4*B);
        }
        return min(z,max(.35,2.25*far-.45));
    };
    // How much of the light the stone gets. While it is with the card it lights the card alone: the vault hangs some twenty meters above and knows only the moon.
    const reach_ = t => mix(1,.10,smooth(.185,.245,t))*(1-smooth(.262,.312,t))+.75*smooth(.545,.580,t)*(1-smooth(.600,.665,t))+smooth(.600,.665,t), strength = t => (.55+.45*smooth(.05,.12,t))*smooth(.030,.085,t)*(1-.6*smooth(.93,1,t))*reach_(t);
    /* ---- the light ---- */
    // It belongs to the page: it warms on the mark of the card, flies up through the building, and comes home over the card's edge.
    const flight = {time:0,seconds:0,warm:0,lift:0,from:null,spot:null,shown:false}; let bright = null;
    const place = (node,x,y,k,turn = 0) => { node.style.transform = 'translate('+x.toFixed(2)+'px,'+y.toFixed(2)+'px) scale('+k.toFixed(4)+') rotate('+turn.toFixed(2)+'deg)'; };
    const bend = (a,b,c,k) => [0,1].map(i => (1-k)*(1-k)*a[i]+2*k*(1-k)*b[i]+k*k*c[i]);
    const dark = () => { if (!flight.shown) return; flight.shown = false; star.style.opacity = low.style.opacity = 0; wake.length = 0; flight.time = flight.warm = flight.lift = 0; flight.from = flight.spot = null; };
    function light(spot, size, glow, behind, flicker, step) {
        glow *= 1-veil(performance.now()); star.style.opacity = (glow*(1-behind)).toFixed(3); low.style.opacity = (glow*behind).toFixed(3); if (!(glow > 0)) { wake.length = 0; return; }
        const [x,y] = spot; wake.unshift([x,y]); wake.length = min(wake.length,9); const [px,py] = wake[1] || spot, stir = clamp(hypot(x-px,y-py)/step/(6*size));
        for (const [node,seen] of [[star,behind < 1],[low,behind > 0]]) { if (!seen) continue; const parts = node.children; place(parts[7],x,y,size/320*flicker,sin(flight.seconds*.6)*3); place(parts[6],x,y,size*2.1/320);
            for (let i = 0; i < 6; i++) { let left = (i+1)*(.07+.004*i)*size, [a,b] = spot; for (let n = 1; n < wake.length && left > 0; n++) { const run = hypot(wake[n][0]-a,wake[n][1]-b), part = min(1,left/(run || 1)); a = mix(a,wake[n][0],part); b = mix(b,wake[n][1],part); left -= run; } place(parts[i],a,b,size*(.165-.016*i)/320*8); parts[i].style.opacity = (stir*(.56-.065*i)).toFixed(3); } }
    }
    const beatOf = time => { const step = flight.time ? min(.06,max(.001,(time-flight.time)/1000)) : .016; flight.time = time; flight.seconds += step; return step; };
    const reach = s => { const L = s.lamp, small_ = min(win.w,win.h); return {p:L.p,at:L.at,z:L.z,size:clamp(.42*s.f/max(1.2,L.z),.052*small_,.23*small_)}; };
    T.rise = (way, ends, time) => {
        if (T.failed || !T.wanted) return false;
        if (!T.on) { if (T.live && (way <= .012 || T.whole)) comeOn(); }
        const card = window.polarisCard; if (card) card.leaving = way > .012 && way < .6;
        if (!T.on) return true;
        if (T.u > -.12) return true;                                                                    // from here on the way down has it
        if (!(way > .012 && ends) || way > 1.12) { bright = null; dark(); return true; }
        flight.shown = true; const step = beatOf(time), b = flight.seconds, flicker = 1+.035*sin(b*7.1)+.025*sin(b*12.7+1), s = pose(T.t), go = reach(s), h = high_(), w = win.w, little = min(w,h);
        // Home over the edge of the card, or out from its mark.
        const live = ends.start || ends.sun, [,,facing = 1,great = 1] = live, nearly = (now,to_,rate) => abs(to_-now) < .002 || way >= .3 ? to_ : now+(to_-now)*(1-exp(-step*rate));
        flight.warm = nearly(flight.warm,smooth(.012,.045,way),26); flight.lift = nearly(flight.lift,even(.06,.37,.3,way)*smooth(.35,.8,flight.warm),30); const out = flight.lift;
        if (!(out > 0)) flight.from = null; else flight.from ||= [live[0],live[1]];
        const from = flight.from ? [0,1].map(i => mix(live[i],flight.from[i],smooth(0,.3,out))) : [live[0],live[1]], brim = ends.brim || ends.sun, chip = ends.chip || ends.sun, over = even(.650,.838,.25,way), down = clamp((way-.838)/.062);
        let spot, size_, glow, behind = 0, z = go.z;
        if (way < .650) { spot = bend(from,[mix(from[0],go.at[0],.35),min(from[1],go.at[1])-.10*h],go.at,out); size_ = mix(little*mix(great ? .13 : .04,.21,.4*flight.warm+.6*smooth(0,.12,out)),go.size,smooth(.1,1,out)); glow = flight.warm*mix(facing,1,smooth(.12,.4,out)); z = mix(1.5,go.z,out**2.2); }
        else if (way < .838) { spot = bend(go.at,[mix(go.at[0],brim[0],.75),mix(go.at[1],brim[1],.35)],brim,over); size_ = mix(go.size,.17*little,over); glow = 1; behind = smooth(.073,.295,over)*(1-smooth(.822,.838,way)); z = mix(go.z,1.9,over); }
        else if (way < .93) { spot = [mix(brim[0],chip[0],down*down),mix(brim[1],chip[1],down*down)]; size_ = little*mix(.17,.1,down); glow = 1-smooth(.888,.908,way); z = 1.85; }
        else { spot = ends.sun; size_ = little*.2; glow = pulse(way,.945,1.01,1.03,1.115); z = 1.85; }
        const calm = way > .735 ? 0 : smooth(.3,.8,out); spot = [spot[0]+calm*.003*w*sin(b*.9),spot[1]+calm*.005*h*sin(b*1.3+1)];
        bright = {p:back(s,spot,max(.6,z)),at:spot,z:max(.6,z),k:glow}; light(spot,size_,glow,behind,flicker,step); return true;
    };
    T.descend = (u, sun, time, plan, rest) => {
        if (!T.on) return null;
        if (plan && !(framed && framed.of === plan)) framed = Object.assign(way_.frame(plan.width,plan.height,plan.high),{lens:plan.lens,z:plan.z,y:plan.y,axis:plan.axis,face:plan.face,of:plan});
        const s = pose(T.t), there = u >= 1, v = s.v, tilt = T.t > .72 ? 1.43 : max(0,(90-s.tilt)*PI/180), L = s.lamp;
        if (u > -.12 && !there) {
            flight.shown = true; const step = beatOf(time), b = flight.seconds, flicker = 1+.035*sin(b*7.1)+.025*sin(b*12.7+1), off = smooth(.0,.16,u), from = off < 1 && (typeof sun === 'function' ? sun({tilt,lens:s.f/high_()}) : sun) || [.76*win.w,.5*high_()], little = min(win.w,win.h);
            const sway = smooth(.1,.2,u)*(1-smooth(.7,.9,v)), home = rest ? smooth(.62,.985,v) : 0, goal = rest ? [rest.x,rest.y] : L.at, at = [0,1].map(i => mix(mix(from[i],L.at[i],off),goal[i],home)), spot = [at[0]+sway*.004*win.w*sin(b*.9),at[1]+sway*.006*high_()*sin(b*1.3+1)], glow = smooth(-.12,.02,u)*(rest ? 1 : 1-smooth(.92,1,v)), size_ = mix(mix(.16*little*mix(.7,1,smooth(-.05,.1,u)),clamp(.42*s.f/max(1.2,L.z),.052*little,.23*little),off),rest?.size || 0,home);
            const z = off < 1 ? mix(1.85,max(.4,L.z),off**2) : max(.4,L.z); bright = {p:back(s,spot,z),at:spot,z,k:max(glow,.001)}; light(spot,size_,glow,0,flicker,step);
        } else if (there) { bright = null; dark(); }
        return {tilt,lens:s.f/high_(),hidden:!s.open,there,look:s.tilt*PI/180,zoom:.93+.07*smooth(.2,.8,v),risen:smooth(.842,.872,T.t),kindle:smooth(.54,.88,v)};
    };
    /* ---- one picture ---- */
    function paint(now, unseen) {
        const t = T.t; if (abs(t-lastT) > 2e-5) still = 0; else still += min(.05,(now-lastDraw)/1000); lastT = t; const gap = now-lastDraw; lastDraw = now;
        // On its first steps it lights the stone from where it is seen. From then on it lights it from its place on the way, not from its place in the window:
        // behind the card it would otherwise stand two steps from the eye and flood the whole vault with its light.
        const s = pose(t), k = strength(t); let spark = {at:s.lamp.at,z:s.lamp.z,p:s.lamp.p,strength:0};
        if (bright && T.way < .3) spark = {at:bright.at,z:bright.z,p:bright.p,strength:bright.k*(.35+.65*smooth(.05,.2,T.way))}; else if (bright) spark.strength = k*(T.u > .1 ? bright.k : 1);
        const close = smooth(.815,.832,t); if (close > 0) { const z0 = max(.4,s.lamp.z), z = mix(z0,inFront(s,s.lamp.at,z0),close); spark.z = z; spark.p = back(s,s.lamp.at,z); }
        const veiled = veil(now); if (veiled > 0) dirty = true;
        // The card hangs in this room: a board of its size, so far from the eye. It takes the light of candles and moon from what is behind and below it.
        const hung = window.polarisCard?.hung; let board = null;
        if (hung && !T.plain && hung.there > .01 && now-hung.at < 400 && t < .2) { const Z = 5.6, [m,r,u] = [hung.middle,hung.right,hung.up].map(([x,y,near]) => back(s,[x,y],Z/near)); board = {c:m,u:r.map((v,i) => v-m[i]),v:u.map((v,i) => v-m[i]),k:hung.there*(1-smooth(.08,.2,t))}; if (board.k < .02) board = null; }
        T.shown = scene.draw(t,now/1000,{board,moving:still < .1 && !unseen,swift:window.PolarisGL?.crisp?.() ?? 1,camera:{eye:s.eye,tilt:s.tilt,f:s.f,x:s.x,y:s.y},spark,veil:veiled,unseen:!!unseen}); T.frames?.push(gap);
    }
    // A few points of the first picture, read back once: where a driver draws nothing, or one color only, the photograph is better.
    const blank = () => { if (scene.blank) return scene.blank(); if (gl.isContextLost()) return false; const W = cv.width, H = cv.height, p = new Uint8Array(4*W), seen = new Set(); gl.bindFramebuffer(gl.FRAMEBUFFER,null); for (const y of [.12,.3,.55]) { gl.readPixels(0,round(H*y),W,1,gl.RGBA,gl.UNSIGNED_BYTE,p); for (let x = 0; x < W; x += 7) seen.add(p[4*x]>>3); } T.tones = seen.size; return seen.size < 4 || gl.getError() === gl.OUT_OF_MEMORY; };
    function tick(now) {
        fore();
        frameId = 0; if (T.failed) return; const seen = T.on && scene && !asleep && T.u < 1.01 && !document.hidden; cv.style.visibility = seen ? 'visible' : 'hidden'; if (seen) frameId = requestAnimationFrame(tick);
        if (!seen || T.halt) return;
        size(); if (still > .5 && !dirty && abs(T.t-lastT) < 2e-5 && (odd = (odd+1)%(scene.pace?.full > 20 ? 3 : 2))) return;                    // at rest only flames, smoke and grain move: every other picture is enough, on a slow chip every third
        // While the entrance doors turn they have the chip to themselves: behind them stands the picture that is already there.
        if (lastDraw && root.classList.contains('opening') && win.y < 2) return;
        dirty = false; paint(now);
    }
    const wakeUp = () => { if (!frameId && !T.failed) frameId = requestAnimationFrame(tick); };
    addEventListener('resize',() => { dirty = true; wakeUp(); }); document.addEventListener('visibilitychange',() => { if (begun && !T.failed) aloft(!document.hidden); dirty = true; wakeUp(); }); addEventListener('pagehide',() => { if (!T.failed || falls > 1) aloft(false); });
    // A step back in the browser can bring the page as it was left; a phone can take the picture's memory away meanwhile. Then it is made once more, behind its photograph.
    addEventListener('pageshow',e => { if (!e.persisted) return; if (begun && !T.failed) aloft(true); sized = ''; dirty = true; wakeUp(); });
    cv.addEventListener('webglcontextlost',e => { e.preventDefault(); lean = true; turn++; T.live = T.whole = T.on = asleep = false; try { scene?.dispose?.(); } catch {} scene = null; dark(); root.classList.remove('take','take-front'); T.front = false; dim(); clearTimeout(lost); lost = setTimeout(() => give('context lost'),document.hidden ? 60000 : 9000); });
    cv.addEventListener('webglcontextrestored',() => { clearTimeout(lost); if (T.failed) return; T.again = (T.again || 0)+1; if (T.again > 3) { give('context lost again'); return; } sized = ''; dirty = true; begun = false; start(); });
    quiet.addEventListener('change',() => { if (quiet.matches) { give('no motion wanted'); root.classList.remove('take-long'); } });
    T.pose = pose; T.scene = () => scene; T.cv = cv; setTimeout(() => { if (win.y < 2*win.h) start(); },0);
})();
