// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The armillary sphere as numbers: every ring, screw and molding. Runs in the page and in node (dump.js, for Blender).
// One unit is the radius of the sphere, 20 centimeters. y is up, z comes to the visitor. The sill is at y = FLOOR.
// A vertex: place 3, normal 3, along 3 (the way the lathe or the file went), u, v, strip, group, stuff.
// strip: which engraving; group: 0 stands still, 1 cage, 2 sun, 3 moon, 4 earth; stuff: 0 brass, 1 blued steel, 2 screw, 3 silver, 4 gilt star, 5 rose gold.
(root => {
'use strict';
const TAU = 2*Math.PI, {sin,cos,PI,hypot,min,max,abs} = Math, rad = PI/180;
const FLOOR = -1.64, LEAN = 73.843*rad, YAW = 82.148*rad, OBLIQUE = 23.44*rad;
const STRIP = {none:0,horizonTop:1,horizonUnder:2,meridian:3,zodiac:4,equator:5,colure:6,plain:7,horizonRim:8,zodiacIn:9,turned:10,screw:11,earth:12};
function build(fine = 1) {
    const V = [], I = [], J = [];                             // J: the thinner net, for a picture that moves
    let group = 0, stuff = 0, place = p => p, turn = n => n;
    const put = (p,n,t,u,v,strip) => { V.push(...place(p),...turn(n),...turn(t),u,v,strip,group,stuff); return V.length/14-1; };
    const quad = (a,b,c,d) => { I.push(a,b,c,a,c,d); J.push(a,b,c,a,c,d); }, fine_ = (a,b,c,d) => I.push(a,b,c,a,c,d), thin_ = (a,b,c,d) => J.push(a,b,c,a,c,d);
    // Round about n pieces, across the points of one row: the thinner net takes every second piece, and only the points it is given.
    const wrap = (base,n,m,keep) => { const step = n%2 ? 1 : 2; for (let i = 0; i < n; i += step) for (let j = 0; j < keep.length-1; j++) if (keep[j+1] > keep[j]) thin_(base+i*m+keep[j],base+(i+step)*m+keep[j],base+(i+step)*m+keep[j+1],base+i*m+keep[j+1]); };
    const seg = n => n > 90 ? max(90,Math.round(n*fine)) : n;        // the large rings are round with fewer pieces too; small things keep all of theirs
    // Turning about the axes, one after the other.
    const rot = (...steps) => v => { let [x,y,z] = v; for (const [axis,a] of steps) { const c = cos(a), s = sin(a); if (axis === 'x') [y,z] = [y*c-z*s,y*s+z*c]; else if (axis === 'y') [x,z] = [x*c+z*s,z*c-x*s]; else [x,y] = [x*c-y*s,x*s+y*c]; } return [x,y,z]; };
    const at = (turning,offset = [0,0,0]) => { turn = turning; place = p => { const q = turning(p); return [q[0]+offset[0],q[1]+offset[1],q[2]+offset[2]]; }; };
    const still = v => v;
    // A profile (r, h) turned about y. Faces: [strip, points with normals]. Corners are rounded, so that every edge takes the light.
    function band(r0,r1,h0,h1,b,strips,n = 176,round = 3) {
        n = seg(n);
        const face = [];                                     // r, h, nr, nh, v, strip
        const flat = (ax,ay,bx,by,nx,ny,strip) => face.push([[ax,ay,nx,ny,-1,strip],[bx,by,nx,ny,1,strip]]);
        const corner = (cx,cy,from) => { const arc = []; for (let i = 0; i <= round; i++) { const a = from+i/round*PI/2; arc.push([cx+b*cos(a),cy+b*sin(a),cos(a),sin(a),2,0]); } face.push(arc); };
        flat(r1,h0+b,r1,h1-b,1,0,strips[0]); corner(r1-b,h1-b,0);
        flat(r1-b,h1,r0+b,h1,0,1,strips[1]); corner(r0+b,h1-b,PI/2);
        flat(r0,h1-b,r0,h0+b,-1,0,strips[2]); corner(r0+b,h0+b,PI);
        flat(r0+b,h0,r1-b,h0,0,-1,strips[3]); corner(r1-b,h0+b,1.5*PI);
        for (const part of face) {
            const base = V.length/14, m = part.length;
            for (let i = 0; i <= n; i++) { const a = i/n*TAU, c = cos(a), s = sin(a); for (const [r,h,nr,nh,v,strip] of part) put([r*c,h,-r*s],[nr*c,nh,-nr*s],[-s,0,-c],i/n,v,strip ?? 0); }
            for (let i = 0; i < n; i++) for (let j = 0; j < m-1; j++) { const a = base+i*m+j; fine_(a,a+m,a+m+1,a+1); }
            wrap(base,n,m,[0,m-1]);
        }
    }
    // Something turned on the lathe: points [r, y], a crease where the angle is sharp.
    function lathe(points,n = 96,strip = STRIP.turned) {
        n = seg(n);
        const side = points.slice(1).map((p,i) => { const dr = p[0]-points[i][0], dy = p[1]-points[i][1], l = hypot(dr,dy) || 1; return [dy/l,-dr/l]; });
        const row = [];
        points.forEach((p,i) => {
            const a = side[i-1], b = side[i];
            if (a && b && a[0]*b[0]+a[1]*b[1] > .78) { const x = a[0]+b[0], y = a[1]+b[1], l = hypot(x,y); row.push([p,[x/l,y/l],true]); }
            else { if (a) row.push([p,a,false]); if (b) row.push([p,b,true]); }
        });
        let run = 0; const base = V.length/14, m = row.length;
        for (let i = 0; i <= n; i++) { const a = i/n*TAU, c = cos(a), s = sin(a); run = 0; row.forEach(([p,nn],j) => { if (j) run += hypot(p[0]-row[j-1][0][0],p[1]-row[j-1][0][1]); put([p[0]*c,p[1],-p[0]*s],[nn[0]*c,nn[1],-nn[0]*s],[-s,0,-c],i/n,run,strip); }); }
        for (let i = 0; i < n; i++) for (let j = 0; j < m-1; j++) { if (!row[j][2]) continue; const a = base+i*m+j; fine_(a,a+m,a+m+1,a+1); }
        for (let j = 0; j < m-1; j++) if (row[j][2]) wrap(base,n,m,[j,j+1]);
    }
    const arc = (cx,cy,r,from,to,n = 6) => Array.from({length:n+1},(_,i) => { const a = (from+(to-from)*i/n)*rad; return [cx+r*cos(a),cy+r*sin(a)]; });
    function ball(c,r,n,strip) {
        const w = seg(n), h = seg(n/2), base = V.length/14;
        for (let i = 0; i <= w; i++) for (let j = 0; j <= h; j++) { const a = i/w*TAU, b = (j/h-.5)*PI, q = [cos(b)*cos(a),sin(b),-cos(b)*sin(a)]; put(c.map((k,x) => k+r*q[x]),q,[-sin(a),0,-cos(a)],i/w,2*j/h-1,strip); }
        for (let i = 0; i < w; i++) for (let j = 0; j < h; j++) { const a = base+i*(h+1)+j; fine_(a,a+h+1,a+h+2,a+1); }
        wrap(base,w,h+1,Array.from({length:h+1},(_,j) => j).filter(j => h%2 || j%2 === 0));
    }
    // A screw: a low dome with a slot. o where, d which way it looks out.
    function screw(o,d,r = .014) {
        const keep = [place,turn,stuff], up = abs(d[1]) > .9 ? [1,0,0] : [0,1,0];
        const cross = (a,b) => [a[1]*b[2]-a[2]*b[1],a[2]*b[0]-a[0]*b[2],a[0]*b[1]-a[1]*b[0]], unit = a => { const l = hypot(...a); return a.map(k => k/l); };
        const x = unit(cross(up,d)), z = unit(cross(x,d)), inner = v => [0,1,2].map(i => x[i]*v[0]+d[i]*v[1]+z[i]*v[2]);
        const [p0,t0] = keep; place = p => { const q = inner(p); return p0(q.map((k,i) => k+o[i])); }; turn = n => t0(inner(n)); stuff = 2;
        const n = seg(20), rows = [[1,0,1,0],[1,.22,.96,.28],[.9,.42,.62,.78],[.55,.56,.25,.97],[0,.62,0,1]], base = V.length/14;
        for (let i = 0; i <= n; i++) { const a = i/n*TAU, c = cos(a), s = sin(a); for (const [q,h,nr,nh] of rows) put([q*r*c,h*r-.001,-q*r*s],[nr*c,nh,-nr*s],[1,0,0],q*c,q*s,STRIP.screw); }
        for (let i = 0; i < n; i++) for (let j = 0; j < 4; j++) { const a = base+i*5+j; quad(a,a+5,a+6,a+1); }
        [place,turn,stuff] = keep;
    }
    // An arm of the stand: a molded bar that runs along a curve in the plane r, y and is turned to its place.
    function arm(way,facing) {
        at(rot(['y',facing]));
        const n = way.length, form = [];
        // The section: a flat bar with a bead along its outer edge.
        const add = (x,y,nx,ny,crease) => form.push([x,y,nx,ny,crease]);
        const box = (w,h,b) => { for (const [cx,cy,f] of [[w-b,h-b,0],[-w+b,h-b,90],[-w+b,-h+b,180],[w-b,-h+b,270]]) for (let i = 0; i <= 3; i++) { const a = (f+i*30)*rad; add(cx+b*cos(a),cy+b*sin(a),cos(a),sin(a)); } };
        box(1,1,.34);
        const m = form.length, base = V.length/14;
        let run = 0;
        for (let i = 0; i < n; i++) {
            const [r,y,w,t] = way[i], p = way[max(0,i-1)], q = way[min(n-1,i+1)], l = hypot(q[0]-p[0],q[1]-p[1]) || 1, T = [(q[0]-p[0])/l,(q[1]-p[1])/l], N = [T[1],-T[0]];
            if (i) run += hypot(r-way[i-1][0],y-way[i-1][1]);
            for (let j = 0; j <= m; j++) { const [a,b,na,nb] = form[j%m], u = abs(na)/w, v = abs(nb)/t, s = hypot(u,v) || 1; put([r+N[0]*b*t,y+N[1]*b*t,a*w],[N[0]*Math.sign(nb)*v/s,N[1]*Math.sign(nb)*v/s,Math.sign(na)*u/s],[T[0],T[1],0],run,b,STRIP.turned); }
        }
        for (let i = 0; i < n-1; i++) for (let j = 0; j < m; j++) { const a = base+i*(m+1)+j; quad(a,a+1,a+m+2,a+m+1); }
        at(still);
    }

    // ---- what stands still ----
    at(still);
    band(1.012,1.205,-.021,.021,.0065,[STRIP.horizonRim,STRIP.horizonTop,STRIP.plain,STRIP.horizonUnder],208);
    // The meridian: a flat ring that stands in the notches of the horizon.
    at(rot(['x',PI/2],['y',YAW]));
    band(.915,.996,-.019,.019,.006,[STRIP.plain,STRIP.meridian,STRIP.plain,STRIP.meridian],200);
    // Where they cross: small blocks with two screws each.
    at(rot(['y',YAW])); for (const s of [-1,1]) for (const z of [-1,1]) { screw([s*1.052,-.021,z*.05],[0,-1,0],.0125); screw([s*1.052,.021,z*.05],[0,1,0],.0125); }
    at(still);
    // The stand, turned in one piece: plate, neck, vase, collar, cup.
    const F = FLOOR;
    lathe([[0,F],[.432,F],[.440,F+.006],[.440,F+.026],...arc(.426,F+.040,.016,-40,90,6),[.408,F+.056],[.402,F+.062],[.396,F+.062],
        ...arc(.392,F+.118,.054,268,190,8).map(([r,y]) => [r-.004,y]),[.330,F+.112],[.324,F+.118],[.324,F+.128],...arc(.306,F+.138,.017,-20,100,6),[.292,F+.156],
        [.270,F+.163],[.225,F+.176],[.180,F+.194],[.142,F+.218],[.114,F+.248],[.097,F+.280],[.090,F+.300],[.098,F+.306],...arc(.095,F+.320,.0145,-75,85,7),[.084,F+.337],[.078,F+.342],
        [.074,F+.356],[.079,F+.380],[.092,F+.405],[.103,F+.432],[.105,F+.455],[.098,F+.478],[.083,F+.498],[.066,F+.514],[.056,F+.526],[.054,F+.534],[.064,F+.540],...arc(.064,F+.552,.013,-70,90,6),[.058,F+.567],[.050,F+.572],
        [.047,F+.590],[.050,F+.612],[.060,F+.628],[.074,F+.638],[.080,F+.641],[.080,F+.652],[.072,F+.657],[.040,F+.662],[0,F+.662]],112);
    for (let i = 0; i < 6; i++) { const a = (i+.5)/6*TAU; screw([.372*cos(a),F+.079,.372*sin(a)],[0,1,0],.013); }
    // Four arms from the collar up to the horizon.
    const reach = [];
    for (let i = 0; i <= seg(56); i++) {
        const t = i/seg(56), a = (-84+78.6*t)*rad, r = 1.128+.02*sin(PI*t);
        reach.push([r*cos(a),r*sin(a)*(1-.0)+.0,.030-.008*sin(PI*t),.019+.013*(1-t)**2]);
    }
    for (let i = 0; i < 4; i++) {
        const f = PI/4+i*PI/2+.0; arm(reach,f);
        // Its shoe under the ring, with a screw through it.
        const c = cos(f), s = -sin(f);
        at(rot(['y',f]),[0,0,0]); const keep = place; at(rot(['y',f])); lathe0(1.108,-.047); at(still);
        screw([1.108*c,.021,1.108*s],[0,1,0],.015);
    }
    function lathe0(x,y) { const p = place, t = turn; place = q => p([q[0]+x,q[1]+y,q[2]]); lathe([[0,-.030],[.018,-.030],[.026,-.024],[.028,-.016],[.022,-.010],[.024,-.004],[.034,.004],[.040,.014],[.040,.0262],[0,.0262]],28); place = p; turn = t; }

    // ---- the cage, about its own axis ----
    group = 1; at(still);                      // the page turns and leans the groups itself
    const R = .862, W = .0072;
    const hoop = (r,y,w,strip,n) => band(r-W,r+W,y-w/2,y+w/2,.0032,[strip,STRIP.plain,STRIP.plain,STRIP.plain],n,2);
    hoop(R,0,.064,STRIP.equator,168);
    for (const s of [-1,1]) { hoop(R*cos(OBLIQUE),s*R*sin(OBLIQUE),.034,STRIP.colure,160); hoop(R*sin(OBLIQUE),s*R*cos(OBLIQUE),.030,STRIP.colure,96); }
    // The two colures go through the poles. One of them carries a strand of rose gold: the meridian of Paris.
    for (const [a,rose] of [[0,0],[PI/2,1]]) { at(rot(['x',PI/2],['y',a+2.3372*rad])); stuff = rose ? 5 : 0; band(R-W-.0125,R-W+.0005,-.021,.021,.0032,[STRIP.colure,STRIP.plain,STRIP.plain,STRIP.plain],168,2); stuff = 0; }
    // The zodiac, broad, outside of all.
    const tilt = rot(['z',OBLIQUE],['y',2.3372*rad]);
    at(tilt); band(R+W-.0005,R+W+.0125,-.098,.098,.0036,[STRIP.zodiac,STRIP.plain,STRIP.zodiacIn,STRIP.plain],208,2);
    // Screws where the rings are joined.
    const out = v => { const l = hypot(...v); return v.map(k => k/l); };
    for (let i = 0; i < 4; i++) { const a = i*PI/2; screw([(R+.0195)*cos(a),.0,-(R+.0195)*sin(a)],[cos(a),0,-sin(a)],.0125); for (const h of [-.072,.072]) screw([(R+.0195)*cos(a),h,-(R+.0195)*sin(a)],[cos(a),0,-sin(a)],.0085); }
    at(rot(['y',2.3372*rad]));
    for (let i = 0; i < 4; i++) { const a = i*PI/2, c = cos(a), s = -sin(a); for (const k of [-1,1]) { const r = R*cos(OBLIQUE)+W, y = k*R*sin(OBLIQUE); screw([r*c,y,r*s],[c,0,s],.0095); const q = R*sin(OBLIQUE)+W; screw([q*c,k*R*cos(OBLIQUE),q*s],[c,0,s],.009); } }
    at(still);
    // The axle, with its collars at the poles, and the star. It leans like the cage and doesn't turn.
    group = 5;
    const thin = .0092;
    lathe([[0,-1.128],...arc(0,-1.100,.028,-88,55,9),[.014,-1.074],[.012,-1.066],[.019,-1.060],[.019,-1.050],[.013,-1.044],[.0125,-1.000],[thin,-.990],[thin,-.905],[.026,-.902],[.032,-.894],[.032,-.884],[.022,-.876],[.016,-.862],[.021,-.846],[.024,-.836],[.018,-.822],[.012,-.806],[thin,-.790],[thin,-.236],[.014,-.228],[.022,-.214],[.026,-.200],[.020,-.186],[.020,-.170],[0,-.170]],36);
    lathe([[0,.170],[.020,.170],[.020,.186],[.026,.200],[.022,.214],[.014,.228],[thin,.236],[thin,.790],[.012,.806],[.018,.822],[.024,.836],[.021,.846],[.016,.862],[.022,.876],[.032,.884],[.032,.894],[.026,.902],[thin,.905],[thin,.990],[.0125,1.000],[.013,1.018],
        [.026,1.024],[.030,1.032],[.026,1.040],[.015,1.046],[.012,1.056],[.0145,1.070],[.022,1.084],[.0255,1.098],[.022,1.112],[.013,1.126],[.0085,1.138],[.0125,1.143],[.0125,1.150],[.007,1.156],[.0052,1.170],[.0042,1.190],[0,1.196]],36);
    // The star on the tip: eight rays, cut, thick in the middle. It stands across the axis, its long ray upright, and is seen through the rings.
    stuff = 4; at(v => [-v[1],1.246+v[2],v[0]].map((k,i) => i === 1 ? k : k)); turn = v => [-v[1],v[2],v[0]];
    { const c = [0,0,0], thick = .017, ray = i => i%4 === 0 ? .098 : i%2 === 0 ? .052 : .0; const pts = []; for (let i = 0; i < 16; i++) { const a = i*PI/8, r = i%2 ? .0185 : i%4 === 0 ? (i%8 === 0 ? .112 : .078) : .043; pts.push([r*sin(a),r*cos(a)]); }
      const f = rot(['y',0]);
      for (const z of [-1,1]) for (let i = 0; i < 16; i++) { const p = pts[i], q = pts[(i+1)%16], A = [0,0,z*thick], B = [p[0],p[1],0], C = [q[0],q[1],0];
        const e = B.map((k,j) => k-A[j]), g = C.map((k,j) => k-A[j]); let N = [e[1]*g[2]-e[2]*g[1],e[2]*g[0]-e[0]*g[2],e[0]*g[1]-e[1]*g[0]]; const l = hypot(...N)*(N[2]*z < 0 ? -1 : 1); N = N.map(k => k/l);
        const ids = [A,B,C].map(k => put(k.map((m,j) => m+c[j]),N,[0,1,0],0,0,0)); for (const list of [I,J]) z > 0 ? list.push(ids[0],ids[2],ids[1]) : list.push(...ids); } }
    stuff = 0; at(still);
    // ---- the sun and the moon on rings of their own ----
    group = 2; at(tilt); band(.640,.652,-.013,.013,.003,[STRIP.colure,STRIP.plain,STRIP.plain,STRIP.plain],136,2); at(still);
    { const p = tilt([.646,0,0]); stuff = 4; const keep = place; at(tilt); ball([.646,0,0],.036,28,STRIP.none); at(still); stuff = 0; }
    group = 3; const slant = rot(['z',OBLIQUE+5.1*rad],['y',1.9]); at(slant); band(.430,.439,-.010,.010,.0026,[STRIP.plain,STRIP.plain,STRIP.plain,STRIP.plain],112,2); stuff = 3; ball([.4345,0,0],.025,26,STRIP.none); stuff = 0; at(still);
    // ---- the earth ----
    group = 4; stuff = 1; ball([0,0,0],.186,96,STRIP.earth); stuff = 0;
    // ---- snow and ice ----
    group = 0; at(still);
    const wave_ = seed => { const f = [...Array(26)].map((_,i) => { const h = k => { const v = Math.sin(seed*127.1+i*311.7+k*74.7)*43758.5453; return v-Math.floor(v); }; return [i+1,(h(1)*2-1)/(1+i*.55),h(2)*TAU]; }); return a => f.reduce((sum,[k,m,p]) => sum+m*sin(k*a+p),0); };
    const ramp = (a,b,x) => { const t = max(0,min(1,(x-a)/(b-a))); return t*t*(3-2*t); };
    function crust(Rm,Y,H,seed,ranges,wide,n,m = 9) {
        n = seg(n); const g = wave_(seed), e = wave_(seed+3.7), rows = [];
        for (let i = 0; i <= n; i++) { const a = i/n*TAU; let k = 0; for (const [p,q] of ranges) k = max(k,ramp(0,.16,a-p*rad)*ramp(0,.16,q*rad-a)); k = max(0,k*(1+.42*g(a))-.18); const w = wide*min(1,k*1.5)*(1+.16*e(a*3)); rows.push([a,k,w,g(a),e(a*3)]); }
        const P = rows.map(([a,k,w,g1,g2]) => [...Array(m)].map((_,j) => { const t = 2*j/(m-1)-1, r = Rm+wide*.10*g1+w*t, y = Y+H*min(1.2,k)*Math.pow(max(0,1-t*t),.4)*(1+.10*g2*cos(t*2+g1))-.0015; return [r*cos(a),y,-r*sin(a)]; }));
        const base = V.length/14;
        for (let i = 0; i <= n; i++) for (let j = 0; j < m; j++) { const p = P[i][j], u1 = P[(i+1)%n][j], u0 = P[(i-1+n)%n][j], v1 = P[i][min(m-1,j+1)], v0 = P[i][max(0,j-1)], x = [0,1,2].map(c => v1[c]-v0[c]), z = [0,1,2].map(c => u1[c]-u0[c]); let N = [z[1]*x[2]-z[2]*x[1],z[2]*x[0]-z[0]*x[2],z[0]*x[1]-z[1]*x[0]]; const l = hypot(...N) || 1, s = N[1] < 0 ? -1 : 1; N = N.map(c => s*c/l); put(p,N,[0,0,0],i/n*8,j/(m-1),0); }
        for (let i = 0; i < n; i++) if (rows[i][1] > 0 && rows[i+1][1] > 0) for (let j = 0; j < m-1; j++) { const a = base+i*m+j; quad(a,a+m,a+m+1,a+1); }
    }
    stuff = 6; crust(.372,F+.064,.042,5,[[20,165],[200,232]],.030,360); crust(.24,F+.166,.020,9,[[40,140]],.030,240); crust(1.135,.0205,.040,15,[[12,74],[98,160],[196,214],[300,338]],.050,560);
    stuff = 7;
    { const h = (i,k) => { const v = Math.sin(i*91.7+k*47.3+3.1)*43758.5453; return v-Math.floor(v); }; let id = 0;
      for (const [c,n,s] of [[-22,7,7],[-52,4,5],[205,5,6],[248,3,4]]) for (let i = 0; i < n; i++) { id++; const b = (c+(h(id,1)+h(id,2)+h(id,3)-1.5)*2*s)*rad, l = .030+.10*h(id,4)**2.2, r = .0055+.045*l, o = [1.196*cos(b),-.0185,-1.196*sin(b)], base = V.length/14, m = seg(11), w = 10;
        for (let j = 0; j <= m; j++) for (let k = 0; k <= w; k++) { const t = j/m, a = k/w*TAU, q = r*Math.pow(1-t,.75)*(1+.10*sin(t*21+id))+.0006; put([o[0]+q*cos(a),o[1]-l*t,o[2]-q*sin(a)],[cos(a)*.96,-.28,-sin(a)*.96],[0,-1,0],t,k/w,0); }
        for (let j = 0; j < m; j++) for (let k = 0; k < w; k++) { const a = base+j*(w+1)+k; quad(a,a+w+1,a+w+2,a+1); } } }
    stuff = 0;
    return {vertices:new Float32Array(V),faces:new Uint32Array(I),thin:new Uint32Array(J),FLOOR,LEAN,OBLIQUE,STRIP,tip:1.246};
}
// The same rings as the light sees them: middle, half height, radius, tilt. For shadows and mirror images in the shader.
root.globeModel = {build,FLOOR,LEAN,OBLIQUE,STRIP};
})(typeof window === 'undefined' ? globalThis : window);
// The tower window: five orders of columns, a broad arch over the sill that two of them carry, a tall traceried head above, the wall and the table inside.
// The sill comes from sill.bin. Everything here is swept from one plan, and what light reaches each edge of the plan is worked out once.
(root => {
'use strict';
const {sin,cos,PI,hypot,min,max,atan2,sqrt,abs,acos,floor:floor_} = Math, F = -1.64, rad = PI/180;
// o: how far out from the middle of the first column; z: depth. The plan steps outwards towards the room.
const SHAFTS = [[0,-.78,.105],[.16,-.36,.155],[.44,.10,.125],[.64,.55,.185],[1.04,.92,.14]], THIN = [[.085,-.585,.042],[.30,-.125,.045],[.50,.315,.040],[.86,.755,.050]], HOOD = [1.40,1.165,.075];
const STEPS = [[.07,-1.06],[.07,-.60],[.28,-.60],[.28,-.14],[.52,-.14],[.52,.30],[.78,.30],[.78,.74],[1.14,.74],[1.14,1.16],[1.95,1.16]];
const CIRCLES = [...SHAFTS,...THIN,HOOD], MOON = [.50,.62,-.72];
// The least one can say about light in a plan: how much of the night outside, and of the dark room, a point sees.
function blocked(o, z, dx, dz) {
    for (const [cx,cz,r] of CIRCLES) { const a = cx-o, b = cz-z, t = a*dx+b*dz; if (t > 1e-3 && a*a+b*b-t*t < r*r*.985 && t*t > (a*a+b*b-r*r)*1.0 && a*a+b*b > r*r*1.002) return true; }
    for (let i = 1; i < STEPS.length; i++) { const [ax,az] = STEPS[i-1], [bx,bz] = STEPS[i], ex = bx-ax, ez = bz-az, det = dx*ez-dz*ex; if (abs(det) < 1e-9) continue; const t = ((ax-o)*ez-(az-z)*ex)/det, k = ((ax-o)*dz-(az-z)*dx)/det; if (t > 2e-3 && k >= 0 && k <= 1) return true; }
    return false;
}
function light(o, z, no, nz, side) {
    let night = 0, room = 0, all = 0, moon = 0; o += no*.004; z += nz*.004;
    for (let i = 0; i < 48; i++) { const a = (i+.5)/48*2*PI, dx = cos(a), dz = sin(a), c = dx*no+dz*nz; if (c <= 0) continue; all += c; if (dx > 0 && dz < 0 && z > -1.0 || blocked(o,z,dx,dz)) continue; if (dz < 0) night += c*min(1,-dz*2.2); else room += c; }
    for (let i = 0; i < 5; i++) { const a = atan2(MOON[2],side*MOON[0])+(i-2)*.022, dx = cos(a), dz = sin(a); if (dx*no+dz*nz > 0 && !(dx > 0 && z > -1.0) && !blocked(o,z,dx,dz)) moon += .2; }
    return [night/all,room/all,moon];
}
// win: {left,right: the middle of the first column on each side, low: where the broad arch begins, r1,a1,r2: its two arcs, tall: where the high arch begins, lights}
// The carved bodies (globe/carve.py): capital and foot, each as a fine and as a thin net. Places in shaft radii, normals, and how open each point lies.
let bodies = null;
function unpack(b) {
    if (!b) return null; if (bodies) return bodies; const n = new Uint32Array(b,0,8); let at = 32; const out = [];
    for (let i = 0; i < 4; i++) { const v = n[2*i], f = n[2*i+1], p = new Int16Array(b,at,3*v); at += 6*v+(v%2 ? 2 : 0); const q = new Int8Array(b,at,4*v); at += 4*v; const t = new Uint16Array(b,at,3*f); at += 6*f+(f%2 ? 2 : 0); out.push({v,p,q,t}); }
    return bodies = {capital:out.slice(0,2),foot:out.slice(2,4)};
}
function room(win, carved) {
    const stone = unpack(carved);
    const V = [], I = [], J = [], {left,right,low,tall} = win, H = (right-left)/2, mid = (right+left)/2, rise = win.rise || 1.76*H;
    const put = (p,n,u,v,k,l) => { V.push(...p,...n,u,v,k,...l); return V.length/12-1; };
    const both = (...f) => { I.push(...f); J.push(...f); };
    // J is the thinner net for a picture that moves: keep says which rows it needs, and across it takes every second line.
    const mesh = (rows,cols,base,flip,keep) => { const quad = (I,a,b,c,d) => I.push(a,b,c,a,c,d); for (let c = 0; c < cols-1; c += 16) for (let j = 0; j < rows-1; j++) for (let k = c; k < min(cols-1,c+16); k++) { const a = base+j*cols+k; for (const list of keep ? [I] : [I,J]) quad(list,a,a+1,a+cols+1,a+cols); }
        if (keep) for (let j = 0; j < keep.length-1; j++) for (let k = 0; k < cols-1; k += 2) quad(J,base+keep[j]*cols+k,base+keep[j]*cols+k+2,base+keep[j+1]*cols+k+2,base+keep[j+1]*cols+k); };
    // the two ways a plan can be led: up and over the sill, up and into the high head. Gives place and direction for a point o out from the edge.
    const R0 = (H*H+rise*rise)/(2*H), ways = [
        (o,t) => {                                          // t 0..1 straight, 1..2 first arc, 2..3 second arc
            const {r1,r2} = win, a1 = win.a1*rad; if (t <= 1) return [H+o,F+(low-F)*t,1,0,(low-F)*t];
            if (t <= 2) { const a = a1*(t-1); return [H-r1+(r1+o)*cos(a),low+(r1+o)*sin(a),cos(a),sin(a),low-F+(r1+.3)*a]; }
            const cx = H-r1-(r2-r1)*cos(a1), cy = low-(r2-r1)*sin(a1), end = acos(max(-1,min(1,-cx/(r2+o)))), a = a1+(end-a1)*(t-2); return [cx+(r2+o)*cos(a),cy+(r2+o)*sin(a),cos(a),sin(a),low-F+(r1+.3)*a1+(r2+.3)*(a-a1)];
        },
        (o,t) => { if (t <= 1) return [H+o,F+(tall-F)*t,1,0,(tall-F)*t]; const cx = H-R0, end = acos(max(-1,min(1,-cx/(R0+o)))), a = end*(t-1); return [cx+(R0+o)*cos(a),tall+(R0+o)*sin(a),cos(a),sin(a),tall-F+(R0+.3)*a]; }
    ];
    const times = [[0,.12,.25,.4,.55,.7,.85,1,...Array.from({length:14},(_,i) => 1+(i+1)/14),...Array.from({length:12},(_,i) => 2+(i+1)/12)],[0,.05,.1,.15,.2,.3,.4,.6,.8,1,...Array.from({length:26},(_,i) => 1+(i+1)/26)]];
    // plan: list of [o,z,no,nz]
    function sweep(plan, way, order, from = 0) {
        const T = times[way].filter(t => t >= from); let run = 0; const across = plan.map((p,i) => run += i ? hypot(p[0]-plan[i-1][0],p[1]-plan[i-1][1]) : 0);
        for (const s of [1,-1]) { const base = V.length/12, L = plan.map(p => light(...p,s));
            for (const t of T) plan.forEach(([o,z,no,nz],i) => { const [h,y,c,d,u] = ways[way](o,t); put([mid+s*h,y,z],[s*no*c,no*d,nz],u,across[i]+order*8,3,L[i]); });
            mesh(T.length,plan.length,base,s < 0); }
    }
    const roll = ([o,z,r],n = 16,from = -.15,to = 1.15) => Array.from({length:n+1},(_,k) => { const a = PI*(from+(to-from)*k/n); return [o-r*sin(a),z-r*cos(a),-sin(a),-cos(a)]; });
    const step = (a,b,n = 7) => { const dx = b[0]-a[0], dz = b[1]-a[1], l = hypot(dx,dz), no = -dz/l*1, nz = dx/l; return Array.from({length:n},(_,i) => [a[0]+dx*i/(n-1),a[1]+dz*i/(n-1),no,nz]); };
    STEPS.slice(0,-1).forEach((a,i) => { const way = i < 4 ? 0 : 1; if (i < 9) sweep(step(a,STEPS[i+1]),way,i); });
    THIN.forEach((c,i) => sweep(roll(c,10),i < 2 ? 0 : 1,20+i)); sweep(roll(HOOD,12),1,30,1);
    SHAFTS.forEach((c,i) => sweep(roll(c,18),i < 2 ? 0 : 1,12+i));
    // feet and capitals, turned on the lathe and then carved
    const lathe = (s,[o,z,r],line,y0,order,leaves) => {
        const n = leaves ? 40 : 22, base = V.length/12, m = line.length, X = mid+s*(H+o), deep = (z+1.06)/2.2, own = light(o-r*1.02,z,-1,0,s), front = light(o,z+r*1.02,0,1,s), back = light(o,z-r*1.02,0,-1,s);
        for (let j = 0; j < m; j++) { const a = line[max(0,j-1)], b = line[min(m-1,j+1)], l = hypot(b[1]-a[1],b[0]-a[0]) || 1, nr = (b[1]-a[1])/l, ny = -(b[0]-a[0])/l, carve = leaves ? line[j][2] || 0 : 0;
            for (let k = 0; k <= n; k++) { const t = -.25+1.5*k/n, a = PI*t, c = -sin(a), d = -cos(a), wave = cos(a*8+(line[j][3] || 0)), R = line[j][0]*r+carve*r*(.5+.5*wave)*1.0, slope = -carve*4*sin(a*8+(line[j][3] || 0))*1.0/max(.4,line[j][0]);
                const e = c < 0 ? -c : 0, l0 = back.map((v,q) => v*max(0,-d)**2+front[q]*max(0,d)**2+own[q]*e*e), cave = leaves ? .55+.45*(.5+.5*wave)*(carve ? 1 : 1) : 1, under = ny < -.2 ? .55 : 1;
                const nx = nr*c-slope*d*-1, nz = nr*d-slope*c*1, q = hypot(nx,ny,nz) || 1; put([X+s*R*c,y0+line[j][1],z+R*d],[s*nx/q,ny/q,nz/q],y0+line[j][1]-F,order*8+t*r*PI,3,l0.map(v => v*cave*under)); } }
        mesh(m,n+1,base,s < 0);
    };
    // a capital: ring, bell, two rows of leaves that lean out and curl over at the tip, a molded plate
    const leaf = (a, t) => { const w = .5*Math.pow(max(0,1-t),.42)*(.80+.30*sin(t*2.6))*(1-.16*abs(sin(t*13))), d = abs(a)/max(.02,w); return d >= 1 ? 0 : Math.pow(1-d*d,.35)*(1-.35*Math.exp(-((a/.045)**2))); };
    const capital = (s,[o,z,r],y0,order) => {
        const n = 88, L = [-.52,-.49,-.478,-.470,-.458,-.444,-.430,-.420,-.412,...Array.from({length:26},(_,i) => -.40+.325*i/25),-.070,-.066,-.058,-.050,-.034,-.030,-.024,-.012,0,.018,.034,.046,.052], m = L.length, G = [], X = mid+s*(H+o), own = light(o-r*1.02,z,-1,0,s), front = light(o,z+r*1.02,0,1,s), back = light(o,z-r*1.02,0,-1,s);
        const ring = [[-.53,1],[-.485,1],[-.476,1.18],[-.456,1.27],[-.432,1.25],[-.418,1.06],[-.405,1.04],[-.30,1.08],[-.20,1.18],[-.12,1.34],[-.072,1.44],[-.066,1.56],[-.05,1.62],[-.033,1.62],[-.024,1.70],[0,1.75],[.034,1.75],[.046,1.66],[.053,1.0]], bell = y => { let i = 0; while (i < ring.length-2 && y > ring[i+1][0]) i++; const [a,p] = ring[i], [b,q] = ring[i+1]; return p+(q-p)*max(0,min(1,(y-a)/(b-a))); };
        for (let j = 0; j < m; j++) for (let k = 0; k <= n; k++) {
            const t = -.25+1.5*k/n, a = PI*t, y = L[j]; let R = bell(y), out = 0, shade = 1;
            if (y > -.402 && y < -.073) { const c = 8/(2*PI)*a, f1 = c-Math.round(c), c2 = c+.5, f2 = c2-Math.round(c2), t1 = (y+.40)/.200, t2 = (y+.33)/.245, l1 = t1 < 1 ? leaf(f1,max(0,t1)) : 0, l2 = t2 > 0 && t2 < 1 ? leaf(f2,t2) : 0, c1 = .13+.62*Math.pow(max(0,t1),3.2), cc = .10+.62*Math.pow(max(0,t2),3.0); out = max(l1*c1,l2*cc*(l1 > .1 ? .35 : 1)); shade = .42+.58*min(1,out*2.6+.18); }
            G.push([X-s*sin(a)*r*(R+out),y0+y,z-cos(a)*r*(R+out),a,shade]);
        }
        const base = V.length/12, g = (j,k) => G[max(0,min(m-1,j))*(n+1)+max(0,min(n,k))];
        for (let j = 0; j < m; j++) for (let k = 0; k <= n; k++) {
            const p = g(j,k), u = g(j,k+1), v = g(j,k-1), b = g(j+1,k), d = g(j-1,k), A = [u[0]-v[0],u[1]-v[1],u[2]-v[2]], B = [b[0]-d[0],b[1]-d[1],b[2]-d[2]]; let N = [A[1]*B[2]-A[2]*B[1],A[2]*B[0]-A[0]*B[2],A[0]*B[1]-A[1]*B[0]]; const l = hypot(...N) || 1, turn = N[0]*(p[0]-X)+N[2]*(p[2]-z) < 0 ? -1 : 1; N = N.map(q => q/l*turn);
            const e = max(0,sin(p[3])), dz = -cos(p[3]), l0 = back.map((q,i) => (q*max(0,-dz)**2+front[i]*max(0,dz)**2+own[i]*e*e)*p[4]*(N[1] < -.25 ? .6 : 1)); put(p.slice(0,3),N,p[1]-F,order*8+p[3]*r,3,l0);
        }
        mesh(m,n+1,base,s < 0,L.map((_,j) => j).filter(j => j < 9 || j > 34 || j%2 === 1));
    };
    // A carved body on a shaft: y0 and high say where it begins and how high it is; near: whether it is close enough for the fine net.
    const set = (s,[o,z,r],what,y0,high,all,order,near) => {
        const X = mid+s*(H+o), own = light(o-r*1.02,z,-1,0,s), front = light(o,z+r*1.02,0,1,s), back = light(o,z-r*1.02,0,-1,s), L = .78, k = (floor_((y0+high/2-F)/L+order*.39)+.5-order*.39)*L, sy = high/all;
        const lay = ({v,p,q,t}) => { const base = V.length/12;
            for (let i = 0; i < v; i++) { const x = p[3*i]/8000, y = p[3*i+1]/8000, w = p[3*i+2]/8000; let a = q[4*i]/r, b = q[4*i+1]/sy, c = q[4*i+2]/r; const l = hypot(a,b,c) || 1; a /= l; b /= l; c /= l; const e = hypot(a,c) || 1, up = b*b, open = q[4*i+3]/127*(b < -.25 ? .78 : 1), side = max(0,-a/e), d = c/e;
                put([X+s*x*r,y0+y*sy,z+w*r],[s*a,b,c],k+(y/all-.5)*.60,order*8+(atan2(x,w)+PI)*r,3,back.map((g,n) => ((g*max(0,-d)**2+front[n]*max(0,d)**2+own[n]*side*side)*(1-up)+.5*(own[n]+front[n])*up)*open)); }
            return Array.from(t,n => n+base); };
        const thin = lay(stone[what][1]); J.push(...thin); if (near) for (const n of lay(stone[what][0])) I.push(n); else I.push(...thin);
    };
    const arc = (cx,cy,r,a,b,n) => Array.from({length:n},(_,i) => { const t = (a+(b-a)*i/(n-1))*rad; return [cx+r*cos(t),cy+r*sin(t)]; });
    for (const s of [1,-1]) SHAFTS.forEach((c,i) => {
        const r = c[2], k = 1/r, foot = [[1.75,-.02],[1.75,.18],[1.62,.215],...arc(1.42*r,.28,.066,-80,85,8).map(([x,y]) => [x*k,y]),[1.36,.352],[1.33,.37],...arc(1.42*r,.435,.082,218,140,7).map(([x,y]) => [x*k,y]),[1.27,.505],...arc(1.16*r,.545,.040,-80,90,7).map(([x,y]) => [x*k,y]),[1.05,.592],[1.0,.62]];
        const head = i < 2 ? low : tall;
        if (stone) { set(s,[c[0],c[1],r*1.012],'foot',F-.02,.64,4.18,40+i,i < 3); set(s,c,'capital',head-.53,.583,3.80,50+i,i < 2); }
        else { lathe(s,c,foot,F,40+i); capital(s,c,head,50+i); }
    });
    // stone between the broad arch and the beam above it, and the beam
    const beam = win.beam ?? low+win.r1+1.0, z0 = -.14;
    for (const s of [1,-1]) { const base = V.length/12, T = times[0].filter(t => t >= 1); for (const t of T) { const [h,y] = ways[0](.28,t), hh = t < 1.001 ? H+.60 : h; put([mid+s*hh,t < 1.001 ? low : y,z0],[0,0,1],hh,y,7,[.03,.5,0]); put([mid+s*(t < 1.001 ? H+.60 : h+(H+.60-h)*0),beam,z0],[0,0,1],hh,beam,7,[.03,.5,0]); } mesh(T.length,2,base,s > 0);
        { const b = V.length/12; const [h] = ways[0](.28,1); for (const [x,y] of [[h,low],[H+.60,low],[H+.60,beam],[h,beam]]) put([mid+s*x,y,z0],[0,0,1],x,y,7,[.03,.5,0]); s > 0 ? both(b,b+1,b+2,b,b+2,b+3) : both(b,b+2,b+1,b,b+3,b+2); } }
    { const line = [[-.14,-.14],[-.10,-.10],[-.02,-.08],[.03,-.05],[.05,-.01],[.03,.03],[-.02,.05],[-.05,.07],[-.05,.10],[-.30,.16]], base = V.length/12; line.forEach(([z,y],i) => { const a = line[max(0,i-1)], b = line[min(line.length-1,i+1)], l = hypot(b[0]-a[0],b[1]-a[1]); for (const x of [-H-.6,0,H+.6]) put([mid+x,beam+y,z],[0,-(b[0]-a[0])/l*-1*-1,(b[1]-a[1])/l],x+20,y+90,3,[.08,.5,0]); }); mesh(line.length,3,base,false); }
    // the traceried head: one sheet, cut and carved by the shader
    { const b = V.length/12; for (const [x,y] of [[-H-.6,beam],[H+.6,beam],[H+.6,tall+rise+.6],[-H-.6,tall+rise+.6]]) put([mid+x,y,z0-.02],[0,0,1],x,y,5,[.03,.4,0]); both(b,b+1,b+2,b,b+2,b+3); }
    // the wall inside, round the outermost order
    for (const s of [1,-1]) { const base = V.length/12, T = times[1]; for (const t of T) { const [h,y] = ways[1](1.14,t); put([mid+s*h,t ? y : F-400,1.16],[0,0,1],0,0,4,[0,1,0]); put([mid+s*(t <= 1 ? 900 : 900*(2-t)),t <= 1 ? (t ? y : F-400) : tall+(t-1)*900,1.16],[0,0,1],0,0,4,[0,1,0]); } mesh(T.length,2,base,s < 0); }
    { const b = V.length/12; for (const [x,y] of [[-900,F-.55],[900,F-.55],[900,F-400],[-900,F-400]]) put([x,y,.90],[0,0,1],0,0,4,[0,1,0]); both(b,b+1,b+2,b,b+2,b+3); }
    // the table that the letter lies on
    { const y = win.table ?? -2.95, x0 = -4.0, x1 = 2.7, z1 = 1.75, z2 = 19, e = .05, line = [[z1+.02,y-.20,-1,0],[z1,y-.17,-1,0],[z1,y-e,-1,0],[z1+e*.3,y-e*.3,-.7,.7],[z1+e,y,0,1],[z2,y,0,1]], base = V.length/12;
      for (const [z,yy,nz,ny] of line) for (const x of [x0,x0+e,x1-e,x1]) put([x,x === x1 || x === x0 ? yy-e*.7 : yy,z],x === x1 ? [.7,ny*.7,nz*.7] : x === x0 ? [-.7,ny*.7,nz*.7] : [0,ny,nz],x,z,6,[0,1,0]); mesh(line.length,4,base,true);
      const b = V.length/12; for (const [z,yy] of [[z1,y-e*.7],[z2,y-e*.7],[z2,y-.2],[z1,y-.2]]) put([x1,yy,z],[1,0,0],x1,z,6,[0,1,0]); both(b,b+1,b+2,b,b+2,b+3); }
    return {vertices:new Float32Array(V),faces:new Uint32Array(I),thin:new Uint32Array(J),stride:12,win:{...win,H,mid,rise,beam}};
}
root.roomModel = room;
})(typeof window === 'undefined' ? globalThis : window);
// Builds what stands in the tower, away from the page (a worker), or in it where there is none.
(root => {
'use strict';
function sill(b) {
    // The file holds a coarse net. Between its knots the snow is round: every piece across is cut in three, every one along in two (Catmull and Rom's curve).
    const [H,W] = new Uint32Array(b,0,2), r = new Float32Array(b,8,6), v0 = new Uint16Array(b,32,H), q = new Uint16Array(b,32+2*(H+H%2),3*H*W), A = 3, B = 2, w = (W-1)*A+1, h = (H-1)*B+1, V = new Float32Array(9*h*w), I = new Uint32Array(6*(h-1)*(w-1)), v = new Float32Array(h), row = new Float32Array(3*H*w);
    const curve = (a,b,c,d,t) => b+.5*t*(c-a+t*(2*a-5*b+4*c-d+t*(3*(b-c)+d-a))), clip = (n,m) => n < 0 ? 0 : n > m ? m : n, knot = (j,i,k) => q[3*(j*W+clip(i,W-1))+k];
    for (let j = 0; j < H; j++) for (let i = 0; i < w; i++) { const n = Math.floor(i/A), t = i/A-n; for (let k = 0; k < 3; k++) row[3*(j*w+i)+k] = curve(knot(j,n-1,k),knot(j,n,k),knot(j,n+1,k),knot(j,n+2,k),t); }
    for (let j = 0; j < h; j++) { const n = Math.floor(j/B), t = j/B-n, [a,c,d,e] = [n-1,n,n+1,n+2].map(m => 3*w*clip(m,H-1)); v[j] = v0[n]*(1-t)+v0[clip(n+1,H-1)]*t; for (let i = 0; i < w; i++) for (let k = 0; k < 3; k++) V[9*(j*w+i)+k] = r[k]+(r[k+3]-r[k])*curve(row[a+3*i+k],row[c+3*i+k],row[d+3*i+k],row[e+3*i+k],t)/65535; }
    // Under the nose the stone was cut to a line and still stands so: what the coarse net bends there is taken out.
    for (let j = 0; j < h; j++) for (const k of [1,2]) { let mean = 0; for (let i = 0; i < w; i++) mean += V[9*(j*w+i)+k]/w; for (let i = 0; i < w; i++) { const o = 9*(j*w+i), t = Math.min(1,Math.max(0,(-1.78-V[o+1])/.09)); if (V[o+2] > 0) V[o+k] += (mean-V[o+k])*t; } }
    const P = (j,i,k) => V[9*(j*w+i)+k];
    for (let j = 0; j < h; j++) for (let i = 0; i < w; i++) {
        const a = [0,1,2].map(k => P(j,Math.min(w-1,i+1),k)-P(j,Math.max(0,i-1),k)), c = [0,1,2].map(k => P(Math.min(h-1,j+1),i,k)-P(Math.max(0,j-1),i,k)), at = 9*(j*w+i), x = V[at];
        const m = [a[1]*c[2]-a[2]*c[1],a[2]*c[0]-a[0]*c[2],a[0]*c[1]-a[1]*c[0]], l = Math.hypot(...m) || 1; V[at+3] = m[0]/l; V[at+4] = m[1]/l; V[at+5] = m[2]/l;
        V[at+6] = x < -2.5 ? (x+9.5)/7*.34 : .34+(x+2.5)/5.8*.66; V[at+7] = 1-v[j]/65535;
    }
    // Sixteen pieces wide at a time: the card then finds the corners of the row before still at hand. thin: only the knots, for a picture that moves.
    const net = (I,down,across) => { let n = 0; const wide = 16*across; for (let c = 0; c < w-1; c += wide) for (let j = 0; j < h-1; j += down) for (let i = c; i < Math.min(w-1,c+wide); i += across) { const o = j*w+i, x = across, y = down*w; I[n++] = o; I[n++] = o+1*x; I[n++] = o+y+x; I[n++] = o; I[n++] = o+y+x; I[n++] = o+y; } return I; };
    net(I,1,1); const thin = net(new Uint32Array(6*(H-1)*(W-1)),B,A);
    if (V[9*((h >> 1)*w+(w >> 1))+4] < 0) for (let i = 0; i < h*w; i++) for (let k = 3; k < 6; k++) V[9*i+k] *= -1;
    return {vertices:V,faces:I,thin};
}
const STRIDE = {globe:14,room:12,sill:9}, make = {globe:([fine]) => root.globeModel.build(fine),room:([win,carved]) => root.roomModel(win,carved),sill:([b]) => sill(b)};
// Every face looks the way its normals do, so that the ones that look away can be left out before they cost anything. The faces come sorted by what they are
// made of (parts), first all of them, then the thinner net, that one in handfuls with the ball that each fits in: what stands outside of the picture need not be drawn.
const PARTS = {globe:['brass','frost'],room:['column','wall','head','table'],sill:['sill']}, OF = {globe:(V,o) => V[o+13] > 5.5 ? 1 : 0,room:(V,o) => [,,,0,1,2,3,0][Math.round(V[o+8])],sill:() => 0}, HAND = 3*256;
function slim(g, what) {
    const V = g.vertices, stride = STRIDE[what], names = PARTS[what], F = new Uint32Array(g.faces.length+(g.thin || g.faces).length), parts = {}; let at = 0;
    const ball = (from, to) => { const lo = [9e9,9e9,9e9], hi = [-9e9,-9e9,-9e9]; for (let n = from; n < to; n++) for (let k = 0; k < 3; k++) { const v = V[stride*F[n]+k]; if (v < lo[k]) lo[k] = v; if (v > hi[k]) hi[k] = v; } return [(lo[0]+hi[0])/2,(lo[1]+hi[1])/2,(lo[2]+hi[2])/2,Math.hypot(hi[0]-lo[0],hi[1]-lo[1],hi[2]-lo[2])/2]; };
    for (const thin of [false,true]) {
        const list = thin ? g.thin || g.faces : g.faces, kind = names.length > 1 ? Uint8Array.from({length:list.length/3},(_,i) => OF[what](V,stride*list[3*i])) : null;
        names.forEach((name,k) => {
            const from = at; for (let i = 0; i < list.length; i += 3) {
                if (kind && kind[i/3] !== k) continue; let b = list[i+1], c = list[i+2]; const p = stride*list[i], q = stride*b, r = stride*c, ux = V[q]-V[p], uy = V[q+1]-V[p+1], uz = V[q+2]-V[p+2], vx = V[r]-V[p], vy = V[r+1]-V[p+1], vz = V[r+2]-V[p+2];
                if ((uy*vz-uz*vy)*(V[p+3]+V[q+3]+V[r+3])+(uz*vx-ux*vz)*(V[p+4]+V[q+4]+V[r+4])+(ux*vy-uy*vx)*(V[p+5]+V[q+5]+V[r+5]) < 0) [b,c] = [c,b]; F[at++] = list[i]; F[at++] = b; F[at++] = c;
            }
            const part = parts[name] ||= {}; if (!thin) Object.assign(part,{at:from,count:at-from}); else { const balls = []; for (let i = from; i < at; i += HAND) balls.push(...ball(i,Math.min(at,i+HAND))); Object.assign(part,{thinAt:from,thinCount:at-from,balls:new Float32Array(balls),ball:ball(from,at),hand:HAND}); }
        });
    }
    return {vertices:V,faces:F,parts,win:g.win};
}
root.towerBuild = {make:(what,...args) => slim(make[what](args),what)};
if (typeof document === 'undefined' && typeof postMessage === 'function' && typeof window === 'undefined') onmessage = ({data:[id,what,...args]}) => { try { const g = slim(make[what](args),what); postMessage([id,g],[g.vertices.buffer,g.faces.buffer]); } catch (e) { postMessage([id,null,String(e)]); } };
})(typeof window === 'undefined' ? globalThis : window);
