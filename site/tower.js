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
// The camera's way through the scene, and what moves in it. Pure functions of q (screens of scroll since the letter landed).
(root => {
'use strict';
const {sin,cos,tan,PI,exp,min,max,abs,hypot} = Math, rad = PI/180;
const clamp = (v,a = 0,b = 1) => min(b,max(a,v)), mix = (a,b,t) => a+(b-a)*t, smooth = (a,b,v) => { const t = clamp((v-a)/(b-a)); return t*t*(3-2*t); }, soft = (a,b,v) => { const t = clamp((v-a)/(b-a)); return t*t*t*(t*(6*t-15)+10); };
// LEAN: the axis from the upright, YAW: from the right round to the window. Together they are the look from the resting eye to Polaris, so that the axis runs parallel to it, out through the window. LAMP: where the light hangs in the room while it is that star.
const FAR = 5.5, EYE = -.62, LEAN = 73.843*rad, YAW = 82.148*rad, TIP = 1.246, LAMP = [TIP*sin(37.5*rad),TIP*cos(37.5*rad),0];
// The plane of the inner wall.
const PLANE = 1.18, DESK = -2.95;                                                     // and the table's top
// layout: {width,height,x,y,unit} where the middle of the sphere stands and how long one unit is; pane: {x,y,wide} the window in the mask's picture.
function camera(q, layout) {
    const {x,y,unit} = layout, f = unit*FAR;
    // Up from the table: the eye hangs over the letter and looks straight down on it, then lifts its look along the planks to the window.
    const {h,z} = layout.desk, t = clamp((q-1.02)/.54), up = t*t*(3-2*t), pitch = -90*rad*(1-up);
    let eye = [0,mix(DESK+h,EYE,up),mix(z,FAR,up)], cx = x, cy = y-f*EYE/FAR;
    // Back over the same table: the eye draws away from the window and looks down on the planks, then sinks until it sees the mask from where its picture was painted.
    // gone: how much of the way is over, for the spark; back: how far the eye has come on it.
    const gone = clamp((q-2.04)/.66), back = glide(gone); let lens = f, tip = pitch;
    if (back > 0) { const [z_,y_,p_] = key(back,BACK), last = lastly(layout), w = soft(.08,.98,back); eye = [0,y_,z_]; tip = p_*rad; lens = mix(f,last.f,w); cx = mix(cx,last.cx,w); cy = mix(cy,last.cy,w); }
    return {eye,pitch:tip,f:lens,cx,cy,back,gone,up,cx0:x,cy0:y-f*EYE/FAR};
}
// The mask's picture is a sheet that stands upright on the table: DEEP in front of where the eye comes to rest, HORIZON the row at the height of that eye.
// layout.mask: {k,left,high}, css px to one point of the picture and where its corner lies in the window.
const BACK = [[0,5.5,-.62,0],[.22,7.4,-.30,-12],[.45,10.2,-.25,-16],[.70,13,-.75,-9],[1,15,-1.34,0]], DEEP = 3.2, HORIZON = 1071, AXIS = 1206, LENS = 865;
// The owner: "the desk looks like it is moving while the spark is moving". So they take turns. The eye draws back until the whole desk lies before it and stops; the spark goes over the desk, and nothing else moves;
// when it has lifted off, the eye goes on to the mask. HALT: from when to when it rests, and where on its way (BACK).
const HALT = [.46,.74,.53], glide = t => t < HALT[0] ? HALT[2]*smooth(0,HALT[0],t) : t <= HALT[1] ? HALT[2] : HALT[2]+(1-HALT[2])*smooth(HALT[1],1,t);
const lastly = layout => { const {k,left,high} = layout.mask; return {f:LENS*k,cx:left+AXIS*k,cy:high+HORIZON*k}; };
const EASEL = BACK.at(-1)[1]-DEEP, inRoom = (col, row) => [(col-AXIS)/LENS*DEEP,BACK.at(-1)[2]-(row-HORIZON)/LENS*DEEP,EASEL];
// Through the moments without a stop: a number that goes on the same way keeps its pace there, only one that turns back comes to rest.
function key(s, rows) {
    let i = 0; while (i < rows.length-2 && s > rows[i+1][0]) i++; const a = rows[i], b = rows[i+1], l = b[0]-a[0], t = clamp((s-a[0])/l), t2 = t*t, t3 = t2*t;
    const pace = (j,n) => { if (j < 1 || j > rows.length-2) return 0; const [u,v,w] = [rows[j-1],rows[j],rows[j+1]], g = (v[n]-u[n])/(v[0]-u[0]), h = (w[n]-v[n])/(w[0]-v[0]); return g*h > 0 ? 2*g*h/(g+h) : 0; };
    return a.slice(1).map((v,m) => { const n = m+1; return (2*t3-3*t2+1)*a[n]+(t3-2*t2+t)*l*pace(i,n)+(3*t2-2*t3)*b[n]+(t3-t2)*l*pace(i+1,n); });
}
function project(cam, p) {
    const dx = p[0]-cam.eye[0], dy = p[1]-cam.eye[1], dz = p[2]-cam.eye[2], c = cos(cam.pitch), s = sin(cam.pitch);
    const Y = dy*c+(-dz)*-s*1, depth = -dz*c+dy*s;                                   // the eye looks along -z, turned down by pitch
    const yy = dy*c+dz*s, zz = -dz*c+dy*s;
    return [cam.cx+cam.f*dx/zz,cam.cy-cam.f*yy/zz,zz];
}
// The point `depth` in front of the eye that stands at x, y in the window.
function unproject(cam, x, y, depth) {
    const X = (x-cam.cx)/cam.f*depth, Y = -(y-cam.cy)/cam.f*depth, c = cos(cam.pitch), s = sin(cam.pitch);
    return [cam.eye[0]+X,cam.eye[1]+Y*c+depth*s,cam.eye[2]+Y*s-depth*c];
}
const pole = lean => [TIP*sin(lean)*cos(YAW),TIP*cos(lean),-TIP*sin(lean)*sin(YAW)];
root.globeWay = {glide,key,inRoom,EASEL,DEEP,LENS,DESK,camera,project,unproject,pole,FAR,EYE,LEAN,YAW,LAMP,TIP,clamp,mix,smooth,soft};
})(typeof window === 'undefined' ? globalThis : window);
// How the rings stand: turns for the vertex shader and the bands that throw shadows and are mirrored.
(root => {
'use strict';
const {sin,cos,PI} = Math, OB = 23.44*PI/180, AT = 2.3372*PI/180, R = .862;
const ry = a => [cos(a),0,-sin(a), 0,1,0, sin(a),0,cos(a)], rz = a => [cos(a),sin(a),0, -sin(a),cos(a),0, 0,0,1];   // by columns
const mul = (a,b) => { const o = []; for (let c = 0; c < 3; c++) for (let r = 0; r < 3; r++) o.push(a[r]*b[3*c]+a[3+r]*b[3*c+1]+a[6+r]*b[3*c+2]); return o; };
const app = (m,v) => [0,1,2].map(r => m[r]*v[0]+m[3+r]*v[1]+m[6+r]*v[2]);
const slant = (ob,a) => [-sin(ob)*cos(a),cos(ob),sin(ob)*sin(a)];
// group, axis, radius, half width, how far along the axis
const BANDS = [[1,[0,1,0],R,.032,0],[1,[0,1,0],R*cos(OB),.017,R*sin(OB)],[1,[0,1,0],R*cos(OB),.017,-R*sin(OB)],[1,[0,1,0],R*sin(OB),.015,R*cos(OB)],[1,[0,1,0],R*sin(OB),.015,-R*cos(OB)],
    [1,[sin(AT),0,cos(AT)],R-.0132,.021,0],[1,[sin(AT+PI/2),0,cos(AT+PI/2)],R-.0132,.021,0],[1,slant(OB,AT),R+.0132,.098,0],[2,slant(OB,AT),.646,.013,0],[3,slant(OB+5.1*PI/180,1.9),.4345,.010,0],
    [0,[Math.SQRT1_2,0,Math.SQRT1_2],1.137,-.03,0],[0,[Math.SQRT1_2,0,-Math.SQRT1_2],1.137,-.03,0]];
function pose(spin, lean = 73.843*PI/180, yaw = 82.148*PI/180) {       // spin: cage, sun, moon, earth
    const L = mul(ry(yaw),rz(-lean)), turn = [[1,0,0,0,1,0,0,0,1],...spin.map(a => mul(L,ry(a))),L], A = [], B = [];
    for (const [g,axis,r,h,off] of BANDS) { const a = app(turn[g],axis); A.push(...a,r); B.push(a[0]*off,a[1]*off,a[2]*off,h); }
    return {turn:turn.flat(),bandA:A,bandB:B};
}
root.globePose = pose;
})(typeof window === 'undefined' ? globalThis : window);
// The map of the northern sky: what stands where at each moment of the scene. Pure functions of s (screens of scroll since the letter is out).
(root => {
'use strict';
const {sin,cos,tan,PI,min,max,abs,hypot,exp,log} = Math, deg = PI/180, clamp = (v,a = 0,b = 1) => min(b,max(a,v)), mix = (a,b,t) => a+(b-a)*t, smooth = (a,b,v) => { const t = clamp((v-a)/(b-a)); return t*t*(3-2*t); };
const reach = dec => 2/deg*tan((90-dec)*deg/2);           // the chart is seen from the pole: one step is a degree there
function unpack(T) {
    const raw = typeof atob === 'function' ? atob(T.data) : Buffer.from(T.data,'base64').toString('binary'), n = raw.length/6, stars = new Float32Array(4*n), u = i => raw.charCodeAt(i)+256*raw.charCodeAt(i+1);
    for (let i = 0; i < n; i++) { const ra = u(6*i)/65535*360, dec = u(6*i+2)/65535*180-90, v = u(6*i+4); stars.set([reach(dec),ra*deg,(v >> 8)/255*8.5-1.5,(v&255)/255*2.4-.4],4*i); }
    // the figures: every line with its two stars, and when in the drawing of its figure it is drawn
    const pieces = [], at = i => { const r = stars[4*i], a = stars[4*i+1]; return [r*sin(a),-r*cos(a)]; };
    T.figures.forEach(([name,runs],f) => { let all = 0; const parts = []; for (const run of runs) for (let i = 1; i < run.length; i++) { const [a,b] = [at(run[i-1]),at(run[i])], l = hypot(a[0]-b[0],a[1]-b[1]); parts.push([run[i-1],run[i],all,l]); all += l; } for (const [a,b,t,l] of parts) pieces.push(stars[4*a],stars[4*a+1],stars[4*b],stars[4*b+1],t/all,(t+l)/all,f,stars[4*a+2]*10+0,stars[4*b+2]); });
    return {stars,count:n,pieces:new Float32Array(pieces),names:T.figures.map(f => f[0]),runs:T.figures.map(f => f[1]),merak:T.merak,dubhe:T.dubhe,polaris:T.polaris};
}
// When what happens, in screens.
const WAY = {rise:[0,.56],touch:.55,leave:[.90,1.70],draw:1.44,whole:2.62,find:[2.66,3.12],home:[3.12,3.92],words:3.96,back:4.66,end:5.38};
// The flight into the sky is left out: when the globe has come to rest the film goes on from the moment the eye would be back. The camera stands the same at both ends.
// What only the sky brings (its slow trails, the Bear, the line to the pole) comes while the words do: came.
const CUT = [.88,3.92], came = s => s < 2.4 ? 0 : smooth(CUT[1],CUT[1]+.42,s);
// The pace. Everything here is written in the film's own time s; the page scrolls through it slower wherever much light passes the eye, so that no small
// step of the wheel ever changes the picture by a jump. Every row: from, to, how many windows of scroll one of the film's takes more (or less) from there on.
const PACE = [[0,.12,1.55],[.25,.37,-.60],[.33,.50,-.55],[.54,.64,-.40],[.80,.94,0],[.98,1.07,1.05],[1.12,1.22,-.5],[1.34,1.48,-.55],[3.36,3.50,.45],[3.72,3.90,-.45],[4.24,4.32,1.1],[4.54,4.62,-1.1],[4.66,4.80,.9],[4.98,5.07,2.0],[5.10,5.34,-2.9]];
const paced = s => { let y = s; for (const [a,b,more] of PACE) if (s > a) { const t = min(1,(s-a)/(b-a)); y += more*((b-a)*(t*t*t-t*t*t*t/2)+max(0,s-b)); } return y; };
const place = s => s <= CUT[0] ? paced(s) : paced(CUT[0])+max(0,paced(s)-paced(CUT[1]));
const LONG = place(5.6)-5.6;
// from windows of scroll to the film's time
function time(y) { if (y <= 0) return y; let a = y >= place(5.6) ? y-LONG : 0, b = y >= place(5.6) ? a : 5.6; for (let n = 0; n < 26; n++) { const m = (a+b)/2; place(m) < y ? a = m : b = m; } return (a+b)/2; }
const BEGIN = [[1.44,1.84],[1.76,1.94],[1.87,2.05],[1.98,2.24],[2.16,2.33]];     // the five round the pole
const begins = n => BEGIN[n] || [2.18+(n-5)*.018,2.38+(n-5)*.018];
// The eye: the way of the room, and the flight out over the globe into the sky and back.
const {camera,project,key} = root.globeWay, STAND = 1.8;                               // STAND: the room's own measure while the eye rests before the globe
const old = s => s < .8 ? 1+s : s > WAY.back-.24 ? s-WAY.back+2.04 : STAND;       // up from the table, at rest, back into the room
// The look rises while the eye steps out, and comes down before it steps back in. Hills and stars are both endlessly far away, so they fall and rise
// together, and as long as any land can be seen nothing else moves the sky. bare: how far the look has to rise until the last hill has left the picture.
const LOOK = {out:[1.08,1.36],in:[3.80,3.38],most:66*deg}, CREST = .0548, NEAR = 2.00;
const bare = layout => { const c = camera(STAND,layout); return Math.atan(CREST)+Math.atan((layout.height-c.cy)/c.f)+1.2*deg; };
function lift(s, layout) {                                                         // the look, in measures of bare: 1 when the land has gone
    const [a,b] = s < 2.4 ? LOOK.out : LOOK.in, x = (s-a)/(b-a); return x <= 0 ? 0 : x < 1 ? x*x*(2.05-1.05*x*x*.5-.525) : 1+.95*(x-1)+2.2*(x-1)*(x-1);
}
function look(s, layout, most) { const own = bare(layout), v = lift(s,layout); return v <= 1 ? own*v : own+(most-own)*(1-exp(-own*(v-1)/(most-own))); }
function eye(s, layout) {
    const cam = camera(old(s),layout), u = smooth(...WAY.leave,s)*(1-smooth(...WAY.home,s)); if (u > 0) { const win = layout.window, e = smooth(0,.80,u); cam.eye = [mix(cam.eye[0],(win.left+win.right)*.12,e),mix(cam.eye[1],min(win.low+1.45,2.15),smooth(0,.50,u)),mix(cam.eye[2],-4.2,e)]; cam.away = u; } else cam.away = 0;
    cam.up_ = cam.pitch; if (s > .8 && s < WAY.back-.24) { cam.pitch += look(s,layout,LOOK.most); cam.up_ = look(s,layout,bare(layout)+3*deg); }      // up_: the same look for the stars, which stop when the land has gone; from there on the map has a way of its own
    return cam;
}
// How the chart lies on the picture: a matrix from the chart (in degrees round the pole, turned) to css px, by columns.
// At rest the chart is a sheet endlessly far away behind the hills, and a camera that turns sees it turn with them.
function sheet(layout, cam) {
    const [x,y,k] = layout.sky.rest, c = camera(STAND,layout), f = cam.f, q = c.f, S = sin(cam.up_), C = cos(cam.up_), X = (x-c.cx)/q, Y = -(y-c.cy)/q, D = C+Y*S, g = -k/q*S/D, K = k*f/q/D, px = cam.cx+f*X/D, py = cam.cy-f*(Y*C-S)/D;
    return {x:px,y:py,k:K,depth:D,m:[K,0,0, cam.cx*g,cam.cy*g+K*C,g, px,py,1]};
}
const turnBack = m => { const [a,b,c,d,e,f,g,h,i] = m, A = e*i-f*h, B = f*g-d*i, C = d*h-e*g, D = a*A+b*B+c*C; return [A,c*h-b*i,b*f-c*e,B,a*i-c*g,c*d-a*f,C,b*g-a*h,a*e-b*d].map(v => v/D); };
// layout.sky: rest {x,y,k,turn} in css px, near, far
function map(s, layout, time = 0, cam = eye(s,layout)) {
    const {width,height} = layout, R = layout.sky.rest, N = layout.sky.near, F = layout.sky.far, G = layout.sky.find;
    // real: 1 while the chart is bound to the land, 0 while it is a map
    const [a,b] = [LOOK.out[1],LOOK.in[1]], real = s < 2.4 ? 1-smooth(a,NEAR,s) : smooth(3.0,b,s), at = sheet(layout,cam), A = sheet(layout,eye(a,layout)), B = sheet(layout,eye(b,layout));
    let {x,y,k,m} = at; const [px,py,lk,turn] = key(s,[[a,A.x,A.y,log(A.k),R[3]],[NEAR,N[0],N[1],log(N[2]),N[3]],[WAY.whole,F[0],F[1],log(F[2]),F[3]],[2.96,G[0],G[1],log(G[2]),G[3]],[b,B.x,B.y,log(B.k),R[3]]]);
    if (real < 1) {
        const w = real, g = w*m[5], O = s < 2.4 ? A : B; x = px+w*(x-O.x); y = py+w*(y-O.y); k = exp(lk+w*log(k/O.k));
        const j = [(at.m[3]-at.x*at.m[5])/at.k,(at.m[4]-at.y*at.m[5])/at.k]; m = [k,0,0, k*w*j[0]+x*g,k*mix(1,j[1],w)+y*g,g, x,y,1];
    }
    const gone = smooth(WAY.back,WAY.back+.42,s), first = smooth(.10,.62,s), out = came(s), home = smooth(...WAY.home,s);
    return {x,y,k,m,turn:(turn+.12*time+3.2*smooth(WAY.words-.1,WAY.back+.1,s))*deg,
        limit:-1.2+6.5*first+2.7*out-7*smooth(WAY.back+.38,WAY.back+.62,s),                          // the faintest star that has come out
        arc:.42*came(s),
        grown:Array.from({length:30},(_,n) => n || s < 2.4 ? 0 : smooth(CUT[1]+.03,CUT[1]+.26,s)),
        figures:.55*(1-smooth(3.10,3.50,s)),                                                       // the engraving stays with the map, the lines go home with it
        lines:(1-.42*home)*(1-smooth(WAY.back-.1,WAY.back+.2,s)),
        net:[mix(0,120,smooth(1.86,2.5,s)),.9*came(s)*(1-.72*home)*(1-gone)],
        rim:[clamp((s-2.14)/.44),(1-smooth(3.08,3.40,s))],
        names:[.62*smooth(2.30,2.62,s)*(1-.55*smooth(2.7,2.9,s))*(1-smooth(3.10,3.36,s)),.9*smooth(2.66,2.76,s)*(1-smooth(3.12,3.4,s)),.9*smooth(2.76,2.86,s)*(1-smooth(3.12,3.4,s)),smooth(3.06,3.18,s)*(1-smooth(3.34,3.6,s))],
        point:pointer(s),lead:1-.45*smooth(3.4,3.95,s)-.55*smooth(WAY.back-.1,WAY.back+.1,s),focus:smooth(2.60,2.80,s)*(1-.0*home),pole:came(s),milky:(.72-.07*came(s))*(1-gone)};
}
// how far the line from Merak has come: to Dubhe at .3, to the pole at 1 (the same measure as the pen's)
const pointer = s => { const t = s < 2.4 ? 0 : clamp((s-CUT[1]-.20)/.34); return t < .30 ? .28*smooth(.06,.30,t) : .30+.70*smooth(.34,1,t); };
const spot = ({m,turn}, r, a) => { const u = r*sin(a-turn), v = -r*cos(a-turn), h = m[2]*u+m[5]*v+m[8]; return [(m[0]*u+m[3]*v+m[6])/h,(m[1]*u+m[4]*v+m[7])/h]; };
// Where the light is while it draws the map: along the Bear, waiting over the chart, then Merak, Dubhe, five times as far to Polaris, and at last the pole.
function pen(s, sky, m, tip) {
    const at = i => spot(m,sky.stars[4*i],sky.stars[4*i+1]), run = sky.runs[0][0], first = at(run[0]);
    if (s < BEGIN[0][0]) { const t = smooth(1.0,BEGIN[0][0],s)**1.2, a = tip; return [mix(a[0],first[0],t),mix(a[1],first[1],t)-.10*m.height_*sin(PI*t)]; }
    const p = sky.pieces, g = m.grown[0]; if (g < 1) { for (let i = 0; i < p.length; i += 9) if (p[i+6] === 0 && g <= p[i+5]+1e-6) { const t = clamp((g-p[i+4])/(p[i+5]-p[i+4])), a = spot(m,p[i],p[i+1]), b = spot(m,p[i+2],p[i+3]); return [mix(a[0],b[0],t),mix(a[1],b[1],t)]; } }
    let last = first; for (let i = 0; i < p.length; i += 9) if (p[i+6] === 0) last = spot(m,p[i+2],p[i+3]);
    const M = at(sky.merak), D = at(sky.dubhe), P = at(sky.polaris), O = [m.x,m.y];
    if (s < WAY.find[0]) { const t = smooth(BEGIN[0][1],WAY.find[0],s), mid = [mix(last[0],M[0],.5)+.16*m.height_*sin(PI*t),mix(last[1],M[1],.5)]; return [0,1].map(n => (1-t)*(1-t)*last[n]+2*t*(1-t)*mid[n]+t*t*M[n]); }
    const t = clamp((s-WAY.find[0])/(WAY.find[1]-WAY.find[0])); if (t < .30) { const e = smooth(.06,.30,t); return [mix(M[0],D[0],e),mix(M[1],D[1],e)]; }
    const e = smooth(.34,1,t), to = smooth(3.14,3.34,s); return [0,1].map(n => mix(D[n],mix(P[n],O[n],to),e));
}
root.skyMap = {CUT,key,place,time,LONG,unpack,map,spot,pen,eye,old,turnBack,WAY,begins,smooth,clamp,mix};
})(typeof window === 'undefined' ? globalThis : window);
// Stars to magnitude 6.9 (place, brightness, color), the figures and three names. Data: d3-celestial, (c) 2015 Olaf Frohn, BSD license, after the Hipparcos catalog.
(root => { root.towerStars = {data:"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WQI82EP05gvg5Dz0txakmUL00hinuCL0WR5Am2r0fx+jgEz0pB+d26P0Uipt57H0+i+r4tz0DTfb2EX08DeorJX0Hjkozab0GT85lJf0zT+opJH0n0Gviov0zkIXhhn06EKJgST0ikRWoaH0V0VDi8/0elvTh9P0+ls9qIP0wmZnlFn0+WlWypP0G23Qx0b0nm6/jND08HN8x8P0vXVv09L0mXcSzjX073cxfqH0HIXVpEH0CIrb3f/0Z5WCt7T0357giKf0eqGQ3cv0S64CyjT0W7zThM30Q8Ryvt306thPkL70MtvixmX0m9uTu430VN6smS70vN5uo9v0DOTyti300+1PptX0I/bw2Zf06/jXoMD0/vyXyyn0hf/K1tn0pwKxe8r0xQZIf7X04Aiuf7z0txVh6yf06hh4yGL0exkSykH0rxs74Vf0KCB0yi30ViBKt0T0vSDC1270gCEV0W70hiVQfzf0fyvpmKH0qSuxsFv0zi4ukGr0MDGRlln0dzGW1s30NTRw10D08jbcxT/0Rz/Fukr0m0XftI70oEXFkB709kdLv630MEmVfL3090rahjD0+koN45H0skulrNn0YUx11p70vk2AiR/0m1A9lpz05V8MwSz0kGXzpjP04Wb16pv0iWeaf4b07mhduNj0pWxvnVH0M299s5P0gG8YkIX0cIBGvYb0h4N7qD70hIfpr530xY7Yws/0eo8R3FP0j5BTiI70pJHyjsb0NppYulL0H55IjrD0FKAQ5m70PqPhwNf0Z7Nbko70sbT/8pT05blNl1P0sLyA38f06LzWqUr0lb18gdv0GsZMqpf0z8Zqfln0aMfouU3018j7rCn098mXmSP0McyHlCf0YM/PnCz019B/vif04NAQsNH05NG7oSr0PtOC1Gn0RdVDrSv0/9k0hIz08ttWy5/0Yt5tsZf0+d/+v5X0B+HMlV30YenR6Db0SuzjgzP0ouw6xSb09/GSs9r0AfQNhT303/QsvdH07/htemL0FAF7uYv0XwyQ0Vn0YgzXoU/0rg+lviT02xCwnJ70CBXM1DP0wRhO0WD0yh+svZT0Aii6g170OyuijJz05zCp0Uz0xTRkz930bzUkhSX08TjYmyj0u0aSoYf0FEjjjU70cEz8is/0EVUshDv0JVdssmT0ZFwhnEX0uV/rsiz06HAig7H0b3i31Zn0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",figures:[['UMa',[[123,19,43,46,123,17,37,20],[46,197,152,232],[197,91,99],[91,144],[19,188,129,227,43],[43,551,106,102],[171,106]]],['Cas',[[126,59,35,39,42]]],['Cep',[[357,138,49,369,348,135,313,155,112,115,49],[115,155]]],['Dra',[[211,40,71,796,211,100,359,107,64,292,120,192,248,240],[359,167],[100,247]]],['UMi',[[402,889,92,30,402,356,437,23]]],['Per',[[243,74,284,81,221,93,415,18,83,220,272,306,230,32,583,122,634,2627,32],[376,325,279,93],[306,322,289]]],['Aur',[[21,2,108,61,14,58,21,207,2,94,196]]],['Cyg',[[111,50,38,77,218,234],[10,38,264,96]]],['Lyr',[[428,574,1,428,361,117,160,428]]],['Her',[[214,69,72,150,352,269,368,578],[72,270],[150,105],[254,339,105,270,103,141,198,246],[70,69]]],['Boo',[[517,60,0,172,95,153,147,44,0,228],[95,347,537,304,347]]],['CrB',[[334,191,36,236,573,335,924]]],['And',[[33,28,118,27],[460,314,425,118,424,404,185],[404,340,237],[28,252,535,383,175],[340,913]]],['Gem',[[121,78,98,461,12,9,311,154,291,22,128],[154,173]]],['Leo',[[11,149,26,54,34,125,11],[26,142,260,88]]],['Peg',[[399,84,48,27,73,51,353,139,161,45],[51,48,157,283,225,336]]],['Cam',[[475,297,385,569,450,354],[385,683,549]]],['Lyn',[[481,434,584,380,280,239,104]]],['CVn',[[80,373]]],['LMi',[[509,659,231,351,509,543]]],['Tri',[[140,90,296,140]]],['Lac',[[471,219,431,553,534,521,431,554,471],[534,520,337]]],['Tau',[[87,7,136,187,222,162,14],[187,137,209,266],[209,181,400]]],['Aql',[[62,6,204,116,258,130,89,6,130,143]]],['Del',[[300,186,224,394,478,186]]],['Ari',[[180,25,57,259]]],['Com',[[420,366,436]]],['Vul',[[689,482,564,621,518]]],['Sge',[[458,194,156],[459,194]]]],merak:43,dubhe:19,polaris:23,names:[[47.2,3.1372,0,2,1,341,46],[30.13,6.23,1,349,1,672,46],[13.75,0.1426,2,680,1,922,46],[35.46,4.2141,3,2,50,189,95],[4.11,1.7811,4,197,50,543,95],[57.67,0.8288,5,551,50,781,95],[34.45,1.611,6,789,50,993,95],[46.37,5.4823,7,2,98,216,143],[51.05,4.9402,8,224,98,364,143],[54.51,4.7272,9,372,98,658,143],[48.83,3.9478,10,666,98,881,143],[42.37,0.2747,12,2,147,356,192],[44.53,1.89,17,364,147,513,192]],called:[[43,521,147,630,192],[19,638,147,738,192],[23,746,147,859,192]]}; })(typeof window === 'undefined' ? globalThis : window);
// Where everything stands for one shape of the window (css px). calm: the words; seal, wick: where the spark comes from and goes to; pane: the window in the mask's picture.
(root => {
'use strict';
const near = 5.5/(5.5+.78), {camera,project,LAMP} = root.globeWay;
function layout(w, h, given = {}) {
    const wide = w > h, a = wide ? Math.min(.36*w,.64*h) : Math.min(.84*w,.44*h); const full = .385*a; let unit = full, deep = .60*h;
    // Upright it stands below the words, on the same sill. Where the window is low it is a little smaller, so that nothing of it runs through the last line.
    if (!wide && given.calm) { const foot = deep+1.7*unit, fits = (foot-given.calm[3]-8)/2.78; if (fits < unit) { unit = Math.max(.7*unit,fits); deep = foot-1.7*unit; } }
    const l = {width:w,height:h,unit};
    if (wide) {
        const x = w-Math.max(.238*w,1.30*unit+.045*w), left = -(x-.040*w)/(unit*near), right = 1.98, W = right-left;
        Object.assign(l,{x,y:.46*h,calm:[.06*w-8,.19*h,.515*w,.71*h],seal:[.705*w,.48*h],wick:[w-.0497*w,.2*h],pane:{x:.687*w,y:.244*h,wide:.0691*w},window:{left,right,low:.70,r1:1.5,a1:58,r2:1.05*W,beam:4.2,tall:.86*W}});
    } else {
        const right = (.5*w-.055*w)/(unit*near), more = full/unit;                          // the window stays as high as it was
        Object.assign(l,{x:.5*w,y:deep,calm:[.06*w,.10*h,.94*w,.36*h],seal:[.5*w,.6*h],wick:[.8*w,.25*h],pane:{x:.35*w,y:.25*h,wide:.12*w},window:{left:-right,right,low:3.25*more+(deep-.60*h)/(unit*near),r1:.8*more,a1:48,r2:3.4*more,beam:5.5*more,tall:8.2*more}});
    }
    { const k = (wide ? Math.min(w,1.78*h) : 1.65*w)/1672; l.mask = {k,left:w-1672*k,high:.07*h-731*k}; }
    for (const k of ['mask','calm','seal','wick','pane']) if (given[k]) l[k] = given[k];
    l.desk = {h:1.9,z:3.5,grain:given.grain || (wide ? .84*w/1672 : 1.06*h/1672)};              // how high the eye hangs over the letter, and where; grain: css px to one point of the letter's picture
    // the sky at four moments: where the pole is, how long a degree is, how far it has turned
    const c = camera(1.8,l), [x,y] = project(c,LAMP); l.desk.seal = [(l.seal[0]-c.cx)/c.f*l.desk.h,l.desk.z+(l.seal[1]-c.cy)/c.f*l.desk.h];
    const k = (c.cy-y)/43, n = wide ? .0150*h : .0190*w, f = wide ? Math.min(.0063*h,.0063*w) : .0092*w, t = (wide ? -72 : -50)*Math.PI/180, m = wide ? [.50*w,.52*h] : [.50*w,.40*h], r = wide ? 39 : 34.5;
    l.sky = {rest:[x,y,k,246],near:[m[0]-r*n*Math.sin(t),m[1]+r*n*Math.cos(t),n,236],far:[.5*w,.5*h,f,241],find:[wide ? .66*w : .60*w,wide ? .47*h : .47*h,wide ? .0098*h : .0135*w,244],rim:[69,77]};
    return l;
}
root.towerLayout = layout;
})(typeof window === 'undefined' ? globalThis : window);
// What the graphics card does. Light is counted as in the film version: irradiance of the spark KIND/(d*d), of the moon MOON.
(root => {
const HEAD = `#version 300 es
precision highp float; precision highp int;
#define PI 3.14159265
`;
const LENS = `uniform vec3 eye; uniform vec2 tilt; uniform vec4 lens;   // tilt: cos, sin of the pitch; lens: 2f/w, 2f/h, middle of the picture
vec4 seen(vec3 p){ vec3 d=p-eye; float y=d.y*tilt.x+d.z*tilt.y,z=-d.z*tilt.x+d.y*tilt.y; return vec4(lens.z*z+lens.x*d.x,lens.w*z+lens.y*y,z-.8,z); }
`;
// The light of the night, already blurred for six kinds of polish, one under the other.
const NIGHT = `uniform sampler2D air; uniform vec4 power;      // power: sky, moon, spark, whole picture
vec3 strip(vec3 d,float k){ vec2 q=vec2(atan(d.x,-d.z)/(2.*PI)+.5,acos(clamp(d.y,-1.,1.))/PI); return texture(air,vec2(q.x,(k+(q.y*62.+1.)/64.)/6.)).rgb; }
vec3 sky(vec3 d,float rough){ float k=clamp(rough,0.,1.)*5.,i=min(floor(k),4.); return mix(strip(d,i),strip(d,i+1.),k-i)*power.x; }
`;
const RINGS = `#define BANDS 12
const vec3 MERID=vec3(${Math.sin(root.globeWay.YAW).toFixed(5)},0.,${Math.cos(root.globeWay.YAW).toFixed(5)});      // which way the flat meridian looks
uniform vec4 bandA[BANDS],bandB[BANDS];                 // axis and radius; middle and half its width (negative: only the lower half stands there)
float soft(float a,float e,float w){ return 1.-smoothstep(e-w,e+w,a); }
// What is left of a ray of light on its way: w0 its width at the start, w1 how fast it grows, far how long it is.
float clearway(vec3 o,vec3 d,float w0,float w1,float far,float from){
  float left=1.,mid=-dot(o,d); { vec3 p=o+d*clamp(mid,0.,far); float r=1.27+w0+w1*max(mid,0.)*1.5; if(dot(p,p)>r*r) return 1.; }      // it passes the globe altogether
  for(int i=0;i<BANDS;i++){                              // both places where the ray goes through the ring's own cylinder, at once; graze: how deep it goes in, for a wide light only touching it hardly dims
    vec4 A=bandA[i],B=bandB[i]; vec3 q=o-B.xyz; float da=dot(d,A.xyz),qa=dot(q,A.xyz),a=1.-da*da,b=dot(q,d)-da*qa,s=b*b-a*(dot(q,q)-qa*qa-A.w*A.w);
    if(s<=0.||a<1e-5) continue; float graze=s/(4.*a*A.w); s=sqrt(s); float H=abs(B.w); vec2 t=(vec2(-s,s)-b)/a,w=w0+w1*max(t,0.),k=clamp((H+w-abs(qa+t*da))/(2.*w),0.,1.);
    k*=k*(3.-2.*k)*min(vec2(1.),H/w)*min(vec2(1.),graze/w)*step(vec2(from),t)*step(t,vec2(far)); if(B.w<0.) k*=step(o.y+t*d.y,vec2(-.03)); left*=(1.-k.x)*(1.-k.y);
  }
  float t=-o.y/d.y; if(t>from&&t<far){ float r=length(o.xz+t*d.xz),w=w0+w1*t; left*=1.-soft(r,1.205,w)*(1.-soft(r,1.012,w)); }
  t=-dot(o,MERID)/dot(d,MERID); if(t>from&&t<far){ float r=length(o+t*d),w=w0+w1*t; left*=1.-soft(r,.996,w)*(1.-soft(r,.915,w))*min(1.,.05/w); }
  float b=dot(o,d); if(b<0.&&-b<far){ float r=sqrt(max(0.,dot(o,o)-b*b)),w=w0-w1*b; if(-b>from+.1) left*=1.-soft(r,.186,w); }
  return left;
}
`;
const FOOT = `// The foot and its neck in the way of the light
float plinth(vec3 o,vec3 d,float w0,float w1,float far){ float left=1.; { vec3 c=vec3(0.,-1.4,0.),q=o-c; float t=clamp(-dot(q,d),0.,far); vec3 p=q+d*t; float r=.62+w0+w1*t*1.5; if(dot(p,p)>r*r) return 1.; }
  for(int i=0;i<4;i++){ vec2 g=i==0?vec2(-1.60,.436):i==1?vec2(-1.50,.31):i==2?vec2(-1.43,.17):vec2(-1.0,.075); float t=(g.x-o.y)/d.y; if(t>.02&&t<far) left*=1.-soft(length(o.xz+t*d.xz),g.y,w0+w1*t); }
  vec2 D=d.xz,O=o.xz; float a=dot(D,D); if(a>1e-5){ float t=clamp(-dot(O,D)/a,0.,far),y=o.y+t*d.y,r=y<-1.36?.10+.25*pow(clamp((-1.36-y)/.24,0.,1.),2.):y<-1.12?.09:.06; if(y<-.98&&y>-1.62) left*=1.-soft(length(O+t*D),r,w0+w1*t); }
  return left; }
`;
const SNOW = `uniform highp sampler3D chance;
vec3 hash3(vec3 p){ p=fract(p*vec3(.1031,.1030,.0973)); p+=dot(p,p.yxz+33.33); return fract((p.xxy+p.yxx)*p.zyx); }
// Smooth noise from a small block of chance numbers (32 a side): one look gives three of them, each with its own places.
vec3 lumps(vec3 p){ vec3 i=floor(p),f=p-i; f=f*f*(3.-2.*f); return textureLod(chance,(i+f+.5)/32.,0.).xyz; }
float lump(vec3 p){ return lumps(p).x; }
// The grain of old snow: small crystals that catch the light one by one. pix: how long a pixel is.
vec3 grains(vec3 p,vec3 n,float pix){ vec3 g=vec3(0.); float k=1.; for(int i=0;i<3;i++){ float cell=i==0?.034:i==1?.014:.0062,w=smoothstep(.55,.22,pix/cell); if(w<=0.) break; vec3 q=p/cell+float(i)*7.3; vec3 d=lumps(q)-.5; g+=d*w*(i==0?.42:i==1?.55:.60); } return normalize(n+g-n*dot(g,n)); }
float glints(vec3 p,vec3 n,vec3 h,float pix){ float sum=0.; float level=max(0.,log2(pix*3.2/.0065)),f=fract(level),c0=.0065*exp2(floor(level));
  for(int i=0;i<2;i++){ float cell=i==0?c0:c0*2.; vec3 q=p/cell+float(i)*17.,id=floor(q),r=hash3(id+3.1),m=normalize(hash3(id*1.7+11.)*2.-1.+n*.6); vec3 o=(fract(q)-.5-(r-.5)*.5); float near=smoothstep(.30,.05,length(o-n*dot(o,n)))*step(.86,r.x); sum+=near*pow(max(0.,dot(m,h)),220.)*(i==0?1.-f:f); } return sum; }
`;
const THINGS = `// What stands on the desk (globe/study.py), for the shadows that the spark throws. Round: x, z, radius, height. Blocks: x, z, half their size; cos and sin of their turn, from and to which height.
const vec4 ROUND[5]=vec4[5](vec4(1.55,3.85,.235,.885),vec4(-.22,5.78,.146,.231),vec4(-.12,6.66,.287,.053),vec4(-.12,6.66,.086,.287),vec4(-.10,4.92,.058,.432));
const vec4 BLOCK[5]=vec4[5](vec4(-3.01,2.72,.59,.84),vec4(-3.06,2.74,.48,.68),vec4(1.64,5.60,.50,.70),vec4(-2.05,4.52,1.02,.71),vec4(1.74,2.62,.82,.24)),STAND[5]=vec4[5](vec4(.9992,.040,.0,.58),vec4(.9638,.2667,.58,.80),vec4(.9394,-.3429,.0,.365),vec4(.1395,-.9902,.0,.155),vec4(.9943,.1064,.0,.26));
float thrown(vec3 p,vec3 l,float r){ float left=1.,y=p.y+2.95; vec3 L=l*r; vec2 d=L.xz; float dd=max(dot(d,d),1e-4);
  for(int i=0;i<5;i++){ vec4 R=ROUND[i]; vec2 o=p.xz-R.xy; float t=clamp(-dot(o,d)/dd,0.,1.),w=.008+.030*t/(1.06-t),e=length(o+d*t),h=y+t*L.y; if(e>R.z+w||h>R.w+w) continue; float full=1.; if(i==0&&h>.061&&h<.823){ R.z=.020+.143*sqrt(max(0.,1.-pow((abs(h-.442)-.204)/.184,2.))); full=.62; } left*=1.-full*smoothstep(R.z+w,R.z-w,e)*smoothstep(R.w+w,R.w-w,h)*smoothstep(.0,.04,t*r); }
  for(int i=0;i<5;i++){ vec4 B=BLOCK[i],S=STAND[i]; vec2 o=p.xz-B.xy; vec3 O=vec3(S.x*o.x-S.y*o.y,y-.5*(S.z+S.w),S.y*o.x+S.x*o.y),D=vec3(S.x*d.x-S.y*d.y,L.y,S.y*d.x+S.x*d.y),H=vec3(B.z,.5*(S.w-S.z),B.w); D+=vec3(lessThan(abs(D),vec3(1e-4)))*2e-4; vec3 a=(-H-O)/D,b=(H-O)/D,mn=min(a,b),mx=max(a,b); float n=max(max(mn.x,mn.y),max(mn.z,.0)),f=min(min(mx.x,mx.y),min(mx.z,1.)); left*=1.-smoothstep(.0,.03+.10*n,(f-n)*r-.012); }
  { vec3 A=vec3(-.19,-2.84,5.79),q=vec3(.43,1.05,-.49),o=p-A; float a=dot(L,L),b=dot(L,q),c=dot(q,q),e=dot(L,o),f=dot(q,o),k=a*c-b*b; float s=clamp((b*f-c*e)/max(k,1e-4),0.,1.),t=clamp((b*s+f)/c,0.,1.); s=clamp((b*t-e)/a,0.,1.); float w=.010+.030*s/(1.06-s),R=.010+.045*smoothstep(.30,.42,t)*smoothstep(1.,.86,t),z=length(o+L*s-q*t); left*=1.-.85*smoothstep(R+w,R-w,z)*smoothstep(.02,.08,s*r)*min(1.,R/w); }
  return left; }
`;
const TONE = `float grain(vec2 v){ return fract(52.9829189*fract(dot(v,vec2(.06711056,.00583715)))); }
vec3 print(vec3 c){ c*=power.w; c=max(c,0.); vec3 k=min(c,1.); k=mix(k,1.-exp(-c*1.55)*.98,smoothstep(.45,1.1,c)); k=mix(12.92*k,1.055*pow(max(k,.0001),vec3(1./2.4))-.055,step(.0031308,k)); return k+(grain(gl_FragCoord.xy)-.5)/255.; }
`;
const metalV = HEAD+LENS+`
in vec3 vertex,normal,along; in vec4 mark; in float stuff;            // mark: u, v, engraving, group
uniform mat3 turn[6];
out vec3 P,N,T; out vec4 M; flat out int S,G;
void main(){ int g=int(mark.w+.5); mat3 R=turn[g]; P=R*vertex; N=R*normal; T=R*along; M=mark; S=int(stuff+.5); G=g; gl_Position=seen(P); }`;
const metalF = HEAD+LENS+NIGHT+RINGS+SNOW+TONE+`
centroid in vec3 P,N,T; centroid in vec4 M; flat in int S,G; out vec4 ink;
uniform sampler2D cuts,worn,world; uniform vec3 spark,moon; uniform float still,shy; // shy: 1 once the light is the star: far away it glints softly

const vec3 WARM=vec3(1.,.60,.27),COLD=vec3(.60,.76,1.);
// the rows of the engraving: first line and height, of 768
const vec2 ROW[10]=vec2[10](vec2(736,32),vec2(0,128),vec2(128,128),vec2(512,80),vec2(256,160),vec2(592,64),vec2(656,48),vec2(736,32),vec2(704,32),vec2(416,96));
float ggx(float ax,float ay,float th,float bh,float nh){ float q=th*th/(ax*ax)+bh*bh/(ay*ay)+nh*nh; return 1./(PI*ax*ay*q*q); }
float shade(float nl,float nv,float a){ float k=a*a; return .5/(nl*sqrt(nv*nv*(1.-k)+k)+nv*sqrt(nl*nl*(1.-k)+k)+1e-5); }
vec3 lamp(vec3 n,vec3 t,vec3 b,vec3 v,vec3 l,vec3 f0,vec3 flat_,float ax,float ay){ float nl=dot(n,l); if(nl<=0.) return vec3(0.); vec3 h=normalize(l+v); float nh=dot(n,h),nv=max(.02,dot(n,v)),vh=max(0.,dot(v,h)); vec3 F=f0+(1.-f0)*pow(1.-vh,5.); return (flat_/PI+F*ggx(ax,ay,dot(t,h),dot(b,h),nh)*shade(nl,nv,.5*(ax+ay)))*nl; }
// What a mirror ray meets: the other rings, seen as blurred as the polish is. Their own light is counted once more.
vec3 mirror(vec3 o,vec3 d,float rough,vec3 brass){
  float near=1e9,cover=0.; vec3 n=vec3(0.); float w1=.75*rough*rough+.01,left=1.; vec3 sum=vec3(0.);
  for(int i=0;i<BANDS;i++){
    vec4 A=bandA[i],B=bandB[i]; vec3 q=o-B.xyz; float da=dot(d,A.xyz),qa=dot(q,A.xyz),a=1.-da*da,b=dot(q,d)-da*qa,s=b*b-a*(dot(q,q)-qa*qa-A.w*A.w); if(s<=0.||a<1e-5) continue; s=sqrt(s); float H=abs(B.w);
    vec2 T=(vec2(-s,s)-b)/a,W=.0015+w1*max(T,0.),K=clamp((H+W-abs(qa+T*da))/(2.*W),0.,1.); K*=K*(3.-2.*K)*min(vec2(1.),H/W)*step(vec2(.035),T); if(B.w<0.) K*=step(o.y+T*d.y,vec2(-.03));
    for(int k=0;k<2;k++){ float t=T[k],f=K[k]; if(f<.004) continue;
      vec3 p=o+t*d,m=(q+t*d-(qa+t*da)*A.xyz)/A.w; if(dot(m,d)>0.) m=-m; vec3 l=spark-p; float r2=dot(l,l); l/=sqrt(r2); float e=max(0.,dot(normalize(l-d),m)),g=max(0.,dot(m,l)); sum+=f*brass*(sky(reflect(d,m),.55)*.85+WARM*power.z/r2*g*(.10+1.1*pow(e,14.))); left*=1.-f; cover+=f; }
  }
  for(int k=0;k<2;k++){ float t=k==0?-o.y/d.y:-dot(o,MERID)/dot(d,MERID); if(t<.035) continue; vec3 p=o+t*d; float w=.0015+w1*t,r=k==0?length(p.xz):length(p),f=k==0?soft(r,1.205,w)*(1.-soft(r,1.012,w)):soft(r,.996,w)*(1.-soft(r,.915,w)); if(f<.004) continue; vec3 m=k==0?vec3(0.,-sign(d.y),0.):-sign(dot(d,MERID))*MERID,l=spark-p; float r2=dot(l,l); l/=sqrt(r2); float e=max(0.,dot(normalize(l-d),m)),g=max(0.,dot(m,l)); sum+=f*brass*(sky(reflect(d,m),.55)*.85+WARM*power.z/r2*g*(.10+1.1*pow(e,14.))); left*=1.-f; cover+=f; }
  { float b=dot(o,d),r=sqrt(max(0.,dot(o,o)-b*b)); if(b<-.2){ float f=soft(r,.186,.002-w1*b); sum+=f*vec3(.012,.02,.05)*2.; left*=1.-f; cover+=f; } }
  return sky(d,rough)*left+(cover>0.?sum/cover*(1.-left):vec3(0.));
}
void frozen(vec3 V,vec3 n,float pix){
  if(dot(n,V)<0.) n=-n; vec3 l=spark-P; float r=length(l); l/=r; vec3 light;
  if(S==6){
    vec3 m=grains(P,n,pix); float up=clamp(n.y*.5+.5,0.,1.); vec3 c=vec3(.80,.85,.92);
    light=c*mix(strip(m,5.),strip(vec3(0.,1.,0.),5.),.25)*power.x*mix(.55,1.,up);
    if(power.y>0.){ float s=clearway(P+n*.012,moon,.003,.012,9.,.05); light+=c*COLD*power.y/PI*max(0.,(dot(m,moon)+.18)/1.18)*s; light+=COLD*power.y*s*glints(P,n,normalize(moon+V),pix)*9.; }
    if(power.z>0.){ float s=clearway(P+n*.012,l,.002,.022/r,r-.03,.04); light+=c*WARM*power.z/(r*r+.01)/PI*max(0.,(dot(m,l)+.25)/1.25)*s; light+=WARM*power.z/(r*r+.05)*s*glints(P,n,normalize(l+V),pix)*2.4; }
  } else {
    float nv=max(.05,dot(n,V)),F=.03+.97*pow(1.-nv,5.); vec3 R=reflect(-V,n),B=refract(-V,n,.76); light=sky(R,.06)*F*1.2+sky(B,.25)*.62*(1.-F)*vec3(.80,.93,1.);
    light+=COLD*power.y*(.9*pow(max(0.,dot(n,normalize(moon+V))),420.)*3.+.10*pow(max(0.,dot(B,moon)),6.)); light+=WARM*power.z/(r*r+.05)*(pow(max(0.,dot(n,normalize(l+V))),380.)*2.2+.06*pow(max(0.,dot(B,l)),5.));
  }
  ink=vec4(print(light),1.);
}
void main(){
  vec3 V=normalize(eye-P),n=normalize(N),t=normalize(T-n*dot(n,T)+1e-5),b=cross(n,t);
  if(S>5){ frozen(V,n,length(fwidth(P))); return; }
  float u=M.x,v=M.y,pix=length(fwidth(P)); int row=int(M.z+.5);
  // the skin of the metal
  vec2 q=row>=10?vec2(u*2.3,v*1.7):vec2(u*5.6,v*.07+float(row)*.37+float(G)*.21); vec4 w1=texture(worn,q*.42),w2=texture(worn,q.yx*1.9+.37),w3=texture(worn,vec2(q.x*2.2,q.y*9.));
  float big=w1.r,mid=mix(w1.g,w2.g,.5),fine=w3.b,spot=smoothstep(.60,.70,w2.a);
  float cut=0.,soot=0.,rim=smoothstep(1.,1.9,abs(v)); vec3 bump=vec3(0.);
  if(row>0&&row<10&&abs(v)<=1.0001&&S!=2){
    vec2 r=ROW[row],c=vec2(u,(r.x+.5+(1.-(v+1.)*.5)*(r.y-1.))/768.),px=vec2(4096.,768.); vec2 gx=dFdx(c)*px,gy=dFdy(c)*px; float spread=max(length(gx),length(gy)); vec2 k=textureGrad(cuts,c,dFdx(c),dFdy(c)).rg; float s=(k.r-.5)*12.,sharp=smoothstep(-.5,.5,s/max(.55,.7*spread));
    float far=smoothstep(1.2,2.4,spread); cut=mix(sharp,k.g,far); soot=mix(smoothstep(-3.4,.4,s),k.g*1.3,far);
    vec2 e=vec2(1.)/px; float du=textureGrad(cuts,c+vec2(e.x,0.),dFdx(c),dFdy(c)).r-textureGrad(cuts,c-vec2(e.x,0.),dFdx(c),dFdy(c)).r,dv=textureGrad(cuts,c-vec2(0.,e.y),dFdx(c),dFdy(c)).r-textureGrad(cuts,c+vec2(0.,e.y),dFdx(c),dFdy(c)).r;
    float edge=smoothstep(-1.4,-.2,s)*(1.-smoothstep(.8,2.2,s))*(1.-far); bump=(t*du+b*dv*(1.))*edge*3.2; }
  float hole=row==11?0.:smoothstep(.5,0.,abs(fract(0.)));
  float skin=(big-.5)*1.5+(mid-.5)*1.7+.33*soot-.55*rim+(row==10?.10:.04); skin=max(smoothstep(-.05,.95,skin),spot*.5); float full=max(skin,cut*.93);
  vec3 brass=vec3(.70,.44,.165)*mix(vec3(1.),vec3(.93,.80,.70),smoothstep(.35,.7,mid)),dark=mix(vec3(.055,.030,.014),vec3(.020,.016,.012),smoothstep(.4,.65,big)),base; float metal=mix(1.,.55,full),rough=mix(.19+.16*fine,.56,full)+(mid-.5)*.20,gloss=0.;
  if(S==5) brass=vec3(.74,.34,.20)*mix(vec3(1.),vec3(.93,.8,.7),smoothstep(.35,.7,mid));
  base=mix(brass,dark,full);
  if(S==1){                                                 // the earth
    float s=(texture(world,vec2(fract(u+.5),.5-v*.5)).r-.5)*24.,pw=fwidth(s)*.7,land=smoothstep(0.,1.5,s),coast=1.-smoothstep(max(.0,1.2-pw),2.+pw,abs(s-.6));
    vec2 g=abs(fract(vec2(u*24.,v*12.)+.5)-.5),f=fwidth(vec2(u*24.,v*12.)); vec2 ln=(1.-smoothstep(vec2(.014)-f*.0,vec2(.030)+f*1.2,g))*min(vec2(1.),vec2(.030)/(vec2(.012)+f*.8)); float net=max(ln.x*smoothstep(1.,.93,abs(v)),ln.y);
    float rose=1.-smoothstep(.0,.004+fwidth(u),abs(u-.50649)); float gold=max(coast,net*.6)*smoothstep(.25,.5,mid);
    base=mix(mix(vec3(.012,.030,.095),vec3(.030,.030,.105),smoothstep(.35,.65,big)),vec3(.055,.060,.095),land*.75); base=mix(base,vec3(.74,.46,.17),gold); base=mix(base,vec3(.80,.32,.20),rose); metal=1.; rough=mix(.15+.14*mid,.32,max(gold,rose)); gloss=.35; }
  else if(S==2){ float slot=1.-smoothstep(.13,.19,abs(v)); base=mix(vec3(.16,.17,.20),vec3(.006),slot); metal=1.-.7*slot; rough=mix(.27,.7,slot); }
  else if(S==3){ base=vec3(.62,.64,.68)*mix(1.,.62,smoothstep(.3,.75,mid)); metal=1.; rough=.26+.12*mid; }
  else if(S==4){ base=vec3(.86,.58,.24)*mix(1.,.62,smoothstep(.3,.75,mid)); metal=1.; rough=.20+.12*mid; }
  n=normalize(n-bump+(t*(w2.b-.5)+b*(w3.b-.5))*.045*(1.-full*.4)); if(dot(n,V)<.02) n=normalize(n+V*(.02-dot(n,V)));
  // edges finer than a pixel are evened out, so that nothing glitters
  vec3 dn=fwidth(n); float a=rough*rough; a=sqrt(clamp(a*a+min(.18,.25*dot(dn,dn)),.0016,1.)); rough=sqrt(a);
  float asp=S==1||S==2?1.:.71,ax=a/asp,ay=a*asp; vec3 f0=mix(vec3(.04),base,metal),flat_=base*(1.-metal);
  vec3 o=P+n*.004,R=reflect(-V,n); float nv=max(.02,dot(n,V));
  vec3 F=f0+(max(vec3(1.-rough),f0)-f0)*pow(1.-nv,5.);
  vec3 light=mirror(o,R,rough,vec3(.62,.38,.14))*F*mix(1.,.55,cut)+flat_*strip(n,5.)*power.x*.9;
  if(gloss>0.) light+=sky(R,.1)*(.04+.96*pow(1.-nv,5.))*gloss;
  vec3 l=spark-P; float r=length(l); l/=r; float ls=min(.35,.022/r*.5),axs=min(1.,ax+ls),ays=min(1.,ay+ls);
  // (light that wouldn't show is not asked for its shadow)
  if(dot(n,l)>0.&&power.z>0.){ vec3 k=WARM*power.z/(r*r+.005)*lamp(n,t,b,V,l,f0,flat_,axs,ays)*(ax*ay)/(axs*ays); k/=1.+max(k.r,k.g)*mix(.34,1.5,shy); if(k.r+k.g>.0006) light+=k*clearway(o,l,.0012,.022/r,r-.03,.03); }
  if(dot(n,moon)>0.&&power.y>0.){ vec3 k=COLD*power.y*lamp(n,t,b,V,moon,f0,flat_,min(1.,ax+.01),min(1.,ay+.01)); if(k.r+k.g>.0006) light+=k*clearway(o,moon,.0012,.012,9.,.03); }
  // light that runs from the tip along the axle and the scales
  ink=vec4(print(light),1.);
}`;

// ---- the sky, the country and the roofs ----
const skyV = HEAD+`in vec2 corner; out vec2 at; void main(){ at=corner; gl_Position=vec4(corner*2.-1.,.99999,1.); }`;
// the sky itself: its blue, the Milky Way, and the net and the rim of an old star map round the pole
const skyF = HEAD+LENS+NIGHT+TONE+`in vec2 at; out vec4 ink; uniform vec2 view,shake; uniform float dawn,dots,sky_h; uniform vec4 chart,plan,rim,calm; uniform mat3 back; uniform sampler2D milky,cuts,clouds;    // chart: pole (css px), a degree, turn; plan: how far the net reaches, its strength, Milky Way, hush; rim: from, to, drawn, strength
const vec3 GOLD=vec3(226.,186.,124.)/255.;
float wire(float d,float pix){ return exp(-pow(d/(pix*.62),2.)); }
void main(){ vec2 n=at*2.-1.; vec2 d=vec2((n.x-lens.z)/lens.x,(n.y-lens.w)/lens.y); vec3 r=normalize(vec3(d.x,d.y*tilt.x+tilt.y,-tilt.x+d.y*tilt.y)); float e=r.y/max(.05,length(r.xz));
  vec3 c=mix(vec3(8.,18.5,36.),vec3(4.6,12.6,28.5),smoothstep(.02,.20,e)); c=mix(c,vec3(1.7,6.6,18.8),smoothstep(.16,.52,e)); c=mix(c,vec3(1.2,3.6,11.5),smoothstep(.5,1.6,e)*.8); c*=1.+.30*smoothstep(-.7,.7,r.x)*smoothstep(.9,.1,e);      // the breath of light over the mountains, more of it where the moon stands
  vec2 s=(vec2(at.x,1.-at.y)-shake*vec2(.5,-.5))*view,p; { vec3 h=back*vec3(s,1.); p=h.xy/h.z; } float R=length(p),A=atan(p.x,-p.y)+chart.w,pix=1./(chart.z*dots);
  c+=vec3(3.6,6.6,13.)*exp(-dot(s-chart.xy,s-chart.xy)/(view.y*view.y)*4.2);
  float away=length(max(max(calm.xy-s,s-calm.zw),0.)),quiet=mix(1.,smoothstep(0.,90.,away)*.8+.2,plan.w);
  float hazy=texture(milky,vec2(sin(A),cos(A))*R/340.+.5).r; float in_=smoothstep(rim.y+.3,rim.y-.3,R)*rim.w*smoothstep(.0,.6,rim.z); c+=mix(vec3(24.,33.,52.),vec3(62.,58.,66.),hazy)*hazy*plan.z*quiet*smoothstep(.0,.30,e+.02); c=mix(c,c*1.12+vec3(1.4,2.6,5.2)*(1.-.5*smoothstep(0.,rim.x,R)),in_);
  // thin cloud, still over the hills, in the light of the moon that stands outside of the window on the right (globe/clouds.py)
  if(r.z<-.05){ float n_=1./-r.z; vec2 q=vec2((r.x*n_+1.9)/3.2,1.-r.y*n_/.95); float cl=texture(clouds,clamp(q,vec2(.002),vec2(.998))).r*step(0.,q.x)*step(q.x,1.)*step(0.,q.y); c=c*(1.-.30*cl)+vec3(30.,41.,60.)*cl*mix(.55,1.,quiet); }
  // circles every ten degrees, lines every two hours
  float g=0.; if(plan.y>.001){ float dec=90.-2.*atan(R*PI/360.)*180./PI,near=abs(fract(dec/10.)-.5),step_=10./(fwidth(dec)+1e-6); float ring=wire((.5-near)*step_,1.),h=abs(fract(A/(PI/6.))-.5),line=wire((.5-h)*(PI/6.)*R/pix,1.)*smoothstep(9.,14.,R); float strong=abs(dec-40.)<4.?1.:.62; g=(ring*strong*step(5.,90.-dec)+line*.62)*smoothstep(plan.x+2.,plan.x-6.,R)*smoothstep(rim.x+.2,rim.x-.2,R)*plan.y*.30; g=min(g,.34); }
  if(rim.w>.001&&R>rim.x-3.&&R<rim.y+3.){ float v=(R-rim.x)/(rim.y-rim.x),u=A/(2.*PI)+.2192; float drawn=smoothstep(0.,.02,rim.z*1.04-fract(A/(2.*PI)-chart.w/(2.*PI)+.001)); vec2 q=vec2(u,(.5+(1.-clamp(v,0.,1.))*127.)/768.); vec2 gx=vec2(1./(2.*PI*R)*pix*4096.,0.); float spread=max(gx.x,pix/(rim.y-rim.x)*127.); vec4 k=textureLod(cuts,q,max(0.,log2(spread))); float cut=mix(smoothstep(-.5,.5,(k.r-.5)*12./max(.55,.7*spread)),k.g,smoothstep(1.2,2.4,spread)); g+=cut*step(0.,v)*step(v,1.)*drawn*rim.w*.85; }
  c+=GOLD*GOLD*150.*g*quiet;
  c=mix(vec3(7.,8.,11.)*.5,c,dawn); ink=vec4(c/255.*power.w+(grain(gl_FragCoord.xy)-.5)/255.,1.); }`;
// A painted plate that stands `far` away. from, size: the picture in the window of the camera at rest (tangent units).
const plateV = HEAD+LENS+`in vec2 corner; uniform vec4 frame; uniform float far; uniform vec2 wide; out vec2 at;
void main(){ vec2 q=vec2(mix(wide.x,wide.y,corner.x),corner.y*(far>900.?2.4:1.)); at=q; vec2 d=frame.xy+frame.zw*q; vec3 p=vec3(0.,-.62,5.5)+vec3(d.x,d.y,-1.)*far; vec3 e=far>900.?p-vec3(0.,-.62,5.5)+eye:p; gl_Position=seen(e); gl_Position.z=.9999*gl_Position.w; }`;
const plateF = HEAD+NIGHT+TONE+`in vec2 at; out vec4 ink; uniform sampler2D plate; uniform vec4 calm; uniform float dawn,dots,high,fold,hush; uniform vec3 spark2;
void main(){ vec2 q=at; if(fold>.5){ q.x=abs(q.x); q.x=q.x>1.?2.-q.x:q.x; } if(q.x<0.||q.x>1.) discard; float under=max(0.,q.y-.94); vec4 c=texture(plate,vec2(q.x,fold>.5?min(q.y,.94+.05*(1.-exp(-under*20.))):q.y)); if(fold>.5) c=vec4(mix(c.rgb,vec3(.030,.050,.082),smoothstep(0.,.10,under))*exp(-under*.9),mix(c.a,1.,step(.0001,under))); vec2 s=vec2(gl_FragCoord.x,high-gl_FragCoord.y)/dots; float away=length(max(max(calm.xy-s,s-calm.zw),0.));
  float dim=dawn*mix(1.,mix(.42,1.,smoothstep(0.,230.,away)),hush); ink=vec4((c.rgb*dim*power.w+(grain(gl_FragCoord.xy)-.5)/255.)*c.a,c.a); }`;
// ---- the stars: one instance is a star, first its trail, then its point. Places are css px round the pole ----
const PLACE = `uniform vec2 shake; uniform vec4 chart,calm,ball; uniform vec2 view,ground; uniform float dots,hush,disc;
uniform mat3 dome; vec2 lay(vec2 p){ vec3 h=dome*vec3(p,1.); return h.z>.03?h.xy/h.z:vec2(-9999.); } vec2 where(float r,float a){ return lay(r*vec2(sin(a),-cos(a))); }      // dome: the chart as the camera sees it, a flat map or a sheet behind the hills
vec4 put(vec2 p){ return vec4(p/view*vec2(2.,-2.)+vec2(-1.,1.)+shake,.9999,1.); }
float quiet(vec2 p,float near,float reach,float left){ float away=length(max(max(calm.xy-p,p-calm.zw),0.)); return mix(1.,mix(left,1.,smoothstep(near,reach,away)),hush)*smoothstep(ground.y,ground.x,p.y)*mix(ball.w,1.,smoothstep(.93,1.06,length(p-ball.xy)/ball.z)); }
`;
const starV = HEAD+PLACE+`in vec2 corner; in vec4 star;   // star: distance from the pole, right ascension, magnitude, color
uniform vec4 go; uniform float trail,size; out vec2 at; out vec4 tint;    // go: arc, faintest, seconds, -
void main(){
  float a=star.y-chart.w,m=star.z,own=clamp((6.2-m)/5.,0.,1.),beat=fract(star.y*57.3+star.x*3.7); vec2 p=where(star.x,a);
  float alpha=smoothstep(m-.1,m+1.1,go.y)*(.22+.78*own*own)*(1.+.12*sin(go.z*(1.1+beat*2.)+beat*40.))*quiet(p,0.,60.,.30)*mix(1.,mix(1.,.34,smoothstep(67.,69.,star.x)),disc);
  vec3 hue=mix(mix(vec3(.72,.83,1.),vec3(1.,.97,.93),smoothstep(-.1,.55,star.w)),vec3(1.,.80,.56),smoothstep(.6,1.6,star.w)); float back=go.x*(.8+.4*beat);
  float s=corner.x; vec2 q=where(star.x,a+back*s),o; float half_=1.;
  if(trail>.5){ vec2 r=where(star.x,a+back*s+.004)-where(star.x,a+back*s-.004); r=normalize(vec2(-r.y,r.x)+1e-6); float real=(.42+.55*own)*size,thick=max(real,1.12/dots),pad=thick*.9+.6/dots; o=r*corner.y*(thick+pad); at=vec2(s,corner.y*(thick+pad)/thick); alpha=min(alpha*1.25,.95)*real/thick*.60*pow(1.-s,1.3)*(1.-.94*smoothstep(15.,36.,star.x))*smoothstep(1.5,5.,abs(back)*star.x*chart.z)*mix(1.,quiet(q,0.,60.,.30),.7); }
  else { q=p; float real=(1.25+5.6*own*own)*size*.62,core=max(real,1.05/dots); half_=core*3.1+.6/dots; at=(corner*2.-1.); o=at*half_; at*=half_/core; alpha=min(alpha*1.25,1.)*pow(real/core,1.5); }
  tint=vec4(hue,min(1.,alpha)); if(alpha<.006){ gl_Position=vec4(2.,2.,2.,1.); return; }
  gl_Position=put(q+o);
}`;
const starF = HEAD+`in vec2 at; in vec4 tint; out vec4 ink; uniform float trail; uniform vec4 power;
void main(){ float k; if(trail>.5) k=exp(-1.6*at.y*at.y)*smoothstep(1.,.86,at.x); else { float r=length(at); k=.96*exp(-r*r*2.6)+.10*exp(-r*r*.55); } ink=vec4(tint.rgb*k*tint.a*power.w,0.); }`;
// the lines of the figures: a piece from star to star, drawn from its beginning
const lineV = HEAD+PLACE+`in vec2 corner; in vec4 ends; in vec4 piece; in float last; uniform float grown[30],size,strength,focus; out vec3 at; out float tone; out vec2 pos;
void main(){ vec2 a=where(ends.x,ends.y-chart.w),b=where(ends.z,ends.w-chart.w),d=b-a; if(min(a.x,b.x)<-9000.){ gl_Position=vec4(2.,2.,2.,1.); return; } float l=length(d); d/=max(l,.01); vec2 n=vec2(-d.y,d.x); int f=int(piece.z+.5); float g=clamp((grown[f]-piece.x)/(piece.y-piece.x),0.,1.);
  float g0=(2.+max(0.,4.6-piece.w*.1)*1.05)*size,g1=(2.+max(0.,4.6-last)*1.05)*size,from=g0,to=min(l-g1,l*g); if(to<=from){ gl_Position=vec4(2.,2.,2.,1.); return; }
  float real=(f<5?.80:.62)*size,w=max(real,1.10/dots),pad=w*.9+.6/dots; vec2 p=a+d*mix(from,to,corner.x)+n*corner.y*(w+pad); at=vec3(corner.y*(w+pad)/w,(1.-corner.x)*(to-from),g<1.&&g>0.?1.:0.); tone=(f==0?1.:f<5?mix(1.,.40,focus):.62*mix(1.,.45,focus))*strength*real/w; pos=p; gl_Position=put(p); }`;
const lineF = HEAD+PLACE+`in vec3 at; in float tone; in vec2 pos; out vec4 ink; void main(){ float r=length(pos-chart.xy)/chart.z; ink=vec4(vec3(.93,.735,.455)*exp(-1.3*at.x*at.x)*(tone*.80+at.z*exp(-at.y/22.)*.8)*quiet(pos,4.,64.,0.)*smoothstep(67.6,66.4,r),0.); }`;
// ---- the figures of the old atlas, engraved under the lines: a piece of the sheet for each, laid on its own stars ----
const figureV = HEAD+PLACE+`in vec2 corner; in vec4 piece,frame; in vec2 side,start; in float which; uniform float grown[30],strength,focus; out vec2 at,pos; out float tone,near; flat out float done;
void main(){ int f=int(which+.5); done=grown[f]; vec2 c=frame.xy+frame.zw*corner.x+side*corner.y; float s=sin(chart.w),k=cos(chart.w); vec2 p=lay(vec2(c.x*k+c.y*s,c.y*k-c.x*s)); near=length(c-start)*1.45/(length(frame.zw)+length(side)); at=mix(piece.xy,piece.zw,corner); pos=p; tone=strength*(f==0?mix(1.,.72,focus):mix(1.,.34,focus)); gl_Position=done<=0.||strength<.004?vec4(2.,2.,2.,1.):put(p); }`;
const figureF = HEAD+PLACE+`in vec2 at,pos; in float tone,near; flat in float done; out vec4 ink; uniform sampler2D figures; void main(){ float v=texture(figures,at).r,far=(1.-v)*8.,pix=length(fwidth(at))*.7071*2048.,w=max(.62,pix*.62),k=smoothstep(w+pix*.75,w-pix*.75,far)*min(1.,.62/w*1.25); float shown=smoothstep(near-.10,near+.02,done*1.12); ink=vec4(vec3(.78,.60,.36)*k*tone*shown*quiet(pos,4.,64.,0.)*smoothstep(67.6,66.4,length(pos-chart.xy)/chart.z),0.); }`;
// home: a place in the room, so that whatever stands in front of it covers it; its last number 0: only a place in the picture.
const glintV = HEAD+LENS+`in vec2 corner; uniform vec4 spot,home; uniform vec2 view,shake; out vec2 at; void main(){ at=corner*2.-1.; if(home.w>.5){ vec4 c=seen(home.xyz); gl_Position=vec4(c.xy+at*spot.z/view*vec2(2.,-2.)*c.w,c.z,c.w); } else gl_Position=vec4((spot.xy+at*spot.z)/view*vec2(2.,-2.)+vec2(-1.,1.)+shake,0.,1.); }`;
const glintF = HEAD+`in vec2 at; uniform vec4 spot; out vec4 ink; void main(){ float r=length(at); vec2 a=abs(at); float ray=exp(-46.*a.x-4.6*a.y)+exp(-46.*a.y-6.4*a.x); float k=(.20*exp(-13.*r*r)+.7*exp(-190.*r*r)+.7*ray)*(1.-smoothstep(.6,1.,r))*spot.w; ink=vec4(vec3(1.,.83,.52)*k,0.); }`;
// the names, in the letters of the rim: always upright, small, and only while the map is a map
const nameV = HEAD+PLACE+`in vec2 corner; in vec4 spot,piece; in float when; uniform float size; uniform vec4 shown; out vec2 at; out float tone; void main(){ vec2 p=where(spot.x,spot.y-chart.w); float h=spot.z*size,w=h*(piece.z-piece.x)/(piece.w-piece.y)*5.12; int i=int(when+.5); tone=i<100?shown.x:i==100?shown.y:i==101?shown.z:shown.w; vec2 o=i<100?vec2(-.5,-.5):i==101?vec2(.10,-1.25):i==100?vec2(-1.12,-.1):vec2(.10,-1.35); if(i>=100) o.y*=1.; p+=vec2(corner.x*w+o.x*w,(1.-corner.y)*h+o.y*h); at=mix(piece.xw,piece.zy,corner); tone*=quiet(p,4.,40.,0.); gl_Position=tone<.004?vec4(2.,2.,2.,1.):put(p); }`;
const nameF = HEAD+`in vec2 at; in float tone; out vec4 ink; uniform sampler2D names; void main(){ ink=vec4(vec3(.93,.775,.53)*smoothstep(.16,.72,texture(names,at,-.2).r)*tone,0.); }`;
const leadV = HEAD+`in vec2 corner; uniform vec4 lead; uniform vec2 view,shake; uniform float size; out vec2 at; out float far; void main(){ vec2 a=lead.xy,d=lead.zw-lead.xy; float l=length(d); d/=max(l,.01); float w=6.*size; vec2 p=a+d*mix(-w,l+w,corner.x)+vec2(-d.y,d.x)*(corner.y*2.-1.)*w; at=vec2(mix(-w,l+w,corner.x),(corner.y*2.-1.)*w); far=l; gl_Position=vec4(p/view*vec2(2.,-2.)+vec2(-1.,1.)+shake,.9999,1.); }`;
const leadF = HEAD+`in vec2 at; in float far; out vec4 ink; uniform float size; uniform vec4 marks; void main(){ // marks: where the measured way begins, one measure, how far it is drawn, strength
  float x=at.x,y=at.y/size,go=smoothstep(marks.z,marks.z-1.,x)*smoothstep(-1.,0.,x),core=exp(-1.5*y*y)*.95+exp(-.16*y*y)*.16,t=(x-marks.x)/marks.y,n=floor(t+.5),tick=n>.5&&n<5.5?exp(-pow((t-n)*marks.y/size,2.)*1.4)*smoothstep(4.6,3.6,abs(y)):0.;
  float head=exp(-max(0.,marks.z-x)/(34.*size)); ink=vec4(vec3(1.,.80,.50)*(core*(.62+.7*head)+tick*.8)*go*marks.w,0.); }`;
// ---- stone and snow ----
const stoneV = HEAD+LENS+SNOW+`in vec3 vertex,normal,mark,lit; out vec3 P,N,own3; out vec2 at; flat out int K; uniform sampler2D color; uniform vec4 head; void main(){ P=vertex; if(mark.z<.5){ float e=head.y+.78+.16*smoothstep(-1.90,-1.84,P.y); P.x=clamp(P.x,head.x-e,head.x+e); } N=normal; at=mark.xy; own3=lit; K=int(mark.z+.5);
  if(K==0&&P.y>-1.8){ float k=textureLod(color,at,2.).g; k=smoothstep(.45,.75,k); if(k>0.) P.y+=k*((lump(P/.110)-.5)*.013+(lump(P/.040+3.)-.5)*.0036); }      // old snow is lumpy, also where it stands against the sky
  gl_Position=seen(P); }`;
const stoneF = HEAD+LENS+NIGHT+RINGS+FOOT+SNOW+TONE+THINGS+`in vec3 P,N,own3; in vec2 at; flat in int K; out vec4 ink; uniform sampler2D color,own,form,worn,boards,matte,letter,shade; uniform vec4 plank,card; uniform float easel; uniform vec3 spark,moon; uniform vec4 calm; uniform float dots,high,hush,range;
uniform vec4 open; uniform vec3 vault; uniform vec4 head;   // open: left and right edge, where the broad arch begins, its crown; vault: r1, cos, sin of a1; head: middle, half, where the high arch begins, its height
const vec3 WARM=vec3(1.,.60,.27),COLD=vec3(.60,.76,1.);
float hash(vec2 p){ p=fract(p*vec2(.1031,.1030)); p+=dot(p,p.yx+33.33); return fract((p.x+p.y)*p.y); }
// hewn stone: tone and hollows. q: along and across in units, s: which block
vec3 hewn(vec2 q,float s,out vec2 slope,out float hollow){ vec4 a=texture(worn,q*.23+s*.37),b=texture(worn,q.yx*.61+s*.71),d=texture(worn,q*1.9+.3),f=texture(worn,q.yx*5.3+.7); float grit=(f.b-.5)*.45+(f.g-.5)*.3; float pit=smoothstep(.66,.92,b.a); hollow=1.-.30*pit; slope=(vec2(b.b,d.b)-.5)*.34+(vec2(d.r,d.g)-.5)*.34+(vec2(f.b,f.g)-.5)*.30; return vec3(.094,.096,.101)*(.62+.42*a.r+.34*b.g+.18*(d.b-.5)+.26*grit)*mix(vec3(1.),vec3(.96,.98,1.05),a.a)*(1.-.18*pit); }
// how far the broad arch is away: less than 0 inside the opening
float arch(vec2 p){ float H=(open.y-open.x)*.5; p.x=abs(p.x-(open.x+open.y)*.5); if(p.y<open.z) return p.x-H; vec2 c=vec2(H-vault.x,open.z); vec2 d=p-c; if(d.x>0.&&d.y*vault.y<d.x*vault.z) return length(d)-vault.x; float r2=open.w; c-=(r2-vault.x)*vault.yz; return length(p-c)-r2; }
// the moon through the window, on whatever stands in the room
float beam(vec3 p,float w0){ float t=-p.z/moon.z; vec3 q=p+moon*t; float w=w0+.040*t; float lip=p.y-moon.y*(p.z-1.24)/moon.z; return smoothstep(w,-w,arch(q.xy)+.10)*smoothstep(-w,w,q.y+1.62)*smoothstep(-.13,.17,lip+1.70+.10*(lump(vec3(p.x*1.3,4.,2.))-.5)); }
vec2 plank_(vec2 u,float b,float set_,float at_,out float own){float f=fract(u.x*5.);own=1.;if(set_<.5&&b>=0.&&b<5.)return u;float g=set_>.5?floor(b/3.)+177.:b;vec2 h=fract(sin(vec2(g*12.9898+1.,g*78.233+4.))*4375.5453);own=.78+.46*h.y;return vec2((mod(floor(h.x*5.)+at_,5.)+f)/5.,(h.y<.5?-u.y:u.y)+h.x*3.7+g*.37);}
float lancet(vec2 p,float w,float y){ p.x=abs(p.x); if(p.y<y) return p.x-w; float R=2.1*w; return length(p-vec2(w-R,y))-R; }
float foil(vec2 p,float r){ float d=length(p)-r*.42; float a=atan(p.y,p.x); a=mod(a+PI/4.,PI/2.)-PI/4.; vec2 q=length(p)*vec2(cos(a),sin(a)); return min(d,length(q-vec2(r*.56,0.))-r*.40); }
// how much of a light behind the mask and the candle gets past them to a place on the table
vec3 paperlight=vec3(1.,1.,0.); float lie=1.,note=0.,onpaper=0.; vec3 byroom=vec3(-1.);   // how much of the letter by the mask lies at this point: thin paper takes the candle's light from everywhere
float past(vec3 p,vec3 l,float far){ if(easel<=0.||p.z<=easel||l.z>=0.) return 1.; float t=(easel-p.z)/l.z; if(t>far) return 1.; vec3 q=p+l*t; vec2 u=vec2(q.x-card.x,card.y-q.y)*card.zw; if(min(u.x,u.y)<-.1||max(u.x,u.y)>1.1) return 1.; vec2 e=smoothstep(vec2(-.02),vec2(.0),u); return 1.-textureLod(matte,u,clamp(log2(1.+t*28.),0.,7.)).r*e.x*e.y*smoothstep(.76,.73,u.y); }
// the openings of the traceried head, in its own measure (half its width is 1)
float tracery(vec2 p){ vec2 q=p; q.x=abs(q.x); float w=.262,g=.655,d=min(lancet(p,w,-.10),lancet(vec2(q.x-g,q.y),w,-.10)); d=min(d,foil(vec2(q.x-.335,q.y-.68),.30)); d=min(d,foil(p-vec2(0.,1.18),.33)); d=min(d,length(vec2(q.x-.80,q.y-.60))-.085); d=min(d,length(vec2(q.x-.36,q.y-1.10))-.065); d=min(d,length(p-vec2(0.,.415))-.075); return d; }
// the moldings under the nose of the sill, from its cross-section: how far they stand out, and how deep they lie
// the band under them: a row of quatrefoils, cut into square panels. How deep it is at a place.
float quatre(vec2 p,float r){ vec2 q=abs(p); float a=length(q-vec2(0.,r*.54))-r*.44,b=length(q-vec2(r*.54,0.))-r*.44,c=length(p)-r*.52; return min(min(a,b),c); }
// q.x counts panels from the left end, a whole number of them; wide: how wide one is
float sunk(vec2 p,float wide){ p.y+=2.735; vec2 q=vec2((fract(p.x)-.5)*wide,p.y); vec2 b=abs(q)-vec2(wide*.5-.048,.262); float box=length(max(b,0.))+min(max(b.x,b.y),0.),f=quatre(q,.258),eye=length(vec2(wide*.5-.028,.282)-abs(q)-.062)-.030;
  float n=floor(p.x+.5),joint=step(.64,hash(vec2(n,41.)))*exp(-pow((p.x-n)*wide/.0065,2.));
  return .030*smoothstep(.004,-.026,box)-.016*exp(-pow((f-.006)/.011,2.))+.072*smoothstep(-.004,-.036,f)+.03*smoothstep(.006,-.014,eye)-.022*exp(-pow((p.y+.330)/.020,2.))-.022*exp(-pow((p.y-.325)/.014,2.))+.03*joint*step(abs(p.y+.003),.327); }
const float RAISE[96]=float[96](1.233,1.234,1.236,1.238,1.239,1.239,1.240,1.240,1.239,1.238,1.237,1.236,1.234,1.231,1.229,1.225,1.221,1.217,1.212,1.206,1.199,1.190,1.181,1.179,1.179,1.180,1.180,1.179,1.173,1.164,1.166,1.175,1.181,1.185,1.188,1.189,1.189,1.189,1.187,1.184,1.179,1.172,1.164,1.160,1.154,1.150,1.144,1.125,1.110,1.099,1.091,1.084,1.079,1.074,1.070,1.067,1.064,1.061,1.059,1.057,1.055,1.054,1.053,1.053,1.052,1.052,1.052,1.054,1.062,1.071,1.077,1.080,1.083,1.084,1.084,1.083,1.081,1.078,1.072,1.064,1.050,1.045,1.045,1.045,1.041,1.029,1.021,1.020,1.020,1.020,1.020,1.020,1.020,1.020,1.020,1.020);const float HOLLOW[96]=float[96](.964,.981,.997,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,.965,.891,.814,.817,.863,.902,.931,.940,.874,.774,.816,.948,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,.891,.826,.798,.784,.783,.784,.790,.797,.802,.811,.818,.821,.827,.831,.831,.832,.831,.828,.824,.839,.943,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,1.000,.952,.932,.968,.996,.986,.870,.795,.807,.834,.857,.876,.891,.902,.910,.915,.918);
vec2 mold(float y){ float u=clamp((-1.72-y)/.60*95.,0.,94.99); int i=int(u); float f=u-float(i),a=RAISE[i],b=RAISE[i+1]; int j=max(i-1,0),k=min(i+2,95); float d=mix(b-RAISE[j],RAISE[k]-a,f)*.5*95./.60; return vec2(d,mix(HOLLOW[i],HOLLOW[i+1],f)); }
void main(){
  vec3 c,night,n=normalize(N),g=n; float m,snow=0.,wet=0.,pix=length(fwidth(P)),shut=0.; vec3 V=normalize(eye-P);
  if(K==0){ float low=smoothstep(-1.735,-1.86,P.y),soft=low*3.1; c=texture(color,at,soft).rgb; c*=c; night=texture(own,at,soft*.8).rgb; night*=night*range; vec3 f=texture(form,at,soft).rgb; n=vec3(f.x*2.-1.,0.,f.y*2.-1.); n.y=1.-abs(n.x)-abs(n.z); { float t=max(-n.y,0.); n.x+=n.x>=0.?-t:t; n.z+=n.z>=0.?-t:t; } n=normalize(n); m=f.b; vec2 mo=low>0.?mold(P.y):vec2(0.,1.); n=normalize(mix(n,normalize(vec3(n.x*.5,mo.x,1.)),low*.9)); c=mix(c,vec3(.031,.032,.035)*mix(.45,1.,smoothstep(0.,.055,c.g)),low*.75); night=mix(night,c*vec3(.55,.74,1.)*(.030+.30*max(0.,n.y)+.040*max(0.,n.z))*(1.-.80*smoothstep(0.,.7,-n.y))*mo.y*mo.y,low*.92); { float down=smoothstep(-3.35,-2.50,P.y); night*=down; c*=.15+.85*down; } m*=mix(1.,mo.y,low); snow=smoothstep(.30,.55,c.g); { vec2 sl; float ho; vec2 q=vec2(P.x,P.z-P.y); vec3 raw=hewn(q*1.15,2.,sl,ho),along=normalize(cross(vec3(1.,0.,0.),N)); float k=1.-snow; { float dm=min(min(abs(P.x+2.6),abs(P.x-.62)),1.13-P.z),flat_=smoothstep(.80,.96,N.y),in_=smoothstep(.050,.066,dm+(lump(P/.06)-.5)*.016),a=P.x<-2.6?-.72:P.x<.62?.92:-.88,ph=(P.x*cos(a)+P.z*sin(a))*92.+2.6*lump(P/.19)+1.2*lump(P/.07+5.),f=smoothstep(2.7,.9,fwidth(ph))*flat_*in_*(.25+.75*smoothstep(.25,.68,lump(P/.36+7.))); sl+=vec2(cos(a),-sin(a))*cos(ph)*.62*f; ho*=1.-.20*f*(.5-.5*sin(ph)); ho*=1.-.60*flat_*exp(-pow((dm-.058)/max(.007,pix),2.)); }
      c*=mix(1.,clamp(dot(raw,vec3(3.6))*1.02,.55,1.6),k*.85); vec3 dn=vec3(sl.x,0.,0.)-along*sl.y; n=normalize(n+(dn-n*dot(dn,n))*k*.75); night*=mix(1.,ho*(1.+.9*(dn.y*.3-dn.z*.7+dn.x*.3)),k); }
    { // the edge towards the room is molded: a slender roll, a hollow with small flowers of four petals in it, and a heavy roll below, with a sharp cut between each
      float front=smoothstep(.10,.42,N.z)*(1.-snow)*step(P.y,-1.64)*smoothstep(-2.02,-1.95,P.y),y=P.y+(lump(P/.23)-.5)*.004,r1=(y+1.703)/.0155,r2=(y+1.866)/.047,o1=smoothstep(1.04,.90,abs(r1)),o2=smoothstep(1.02,.94,abs(r2)),on=max(o1,o2),ry=o1>o2?r1:r2,hy=(y+1.7655)/.0455,in_=smoothstep(1.02,.92,abs(hy)); float ny=on*ry*.93+in_*(-hy)*.84+(1.-on)*(1.-in_)*.04; vec3 m_=normalize(vec3(N.x*.4+(lump(P/.05)-.5)*.10,ny,sqrt(max(.06,1.-ny*ny))));
      float cw=max(.0042,pix*.7),cut=exp(-pow((y+1.6865)/cw,2.))+exp(-pow((y+1.7195)/cw,2.))+exp(-pow((y+1.8135)/cw,2.))+exp(-pow((y+1.914)/cw,2.)),deep_=1.-.86*min(1.,cut); deep_*=1.-in_*(.52-.30*abs(hy))*step(-.2,hy)-.18*in_;
      vec2 v=vec2((fract(P.x/.146+.5)-.5)*.146,y+1.766); float r=length(v),a=atan(v.y,v.x),edge=.0375*(.74+.26*abs(cos(2.*a))),leaf=smoothstep(edge+.002,edge-.003,r),bud=smoothstep(.0125,.0095,r),worn_=smoothstep(.07,.17,hash(vec2(floor(P.x/.146+.5),9.))); leaf*=worn_; vec2 d=v/max(r,.001); float dome=clamp(r/edge,0.,1.);
      m_=normalize(mix(m_,normalize(vec3(d*dome*.85,.55)),leaf)); m_=normalize(mix(m_,normalize(vec3(v/.0125,.45)),bud*worn_)); deep_=mix(deep_,1.-.45*smoothstep(.75,1.,dome)-.40*exp(-pow((abs(sin(2.*a))-0.)*6.,2.))*smoothstep(.35,.9,dome)-.6*exp(-pow((r-.0135)/.003,2.)),leaf); deep_*=1.-.55*in_*(1.-leaf)*worn_*smoothstep(edge+.016,edge,r);
      n=normalize(mix(n,m_,front)); vec3 stone_=vec3(.080,.083,.090)*(.70+.6*lump(P/.09)+.35*(lump(P/.028)-.5)); c=mix(c,stone_,front*.85); night=mix(night,c*vec3(.55,.74,1.)*(.022+.74*max(0.,n.y)+.046*max(0.,n.z)+.16*max(0.,-n.x))*deep_*smoothstep(-2.02,-1.90,P.y),front*.92); m*=mix(1.,deep_,front); }
    night+=c*vec3(.55,.74,1.)*(1.-snow)*(.055*max(0.,n.z)+.02*max(0.,-n.y+.3))+vec3(.0024,.0034,.0048)*max(0.,N.z)*(1.-snow); { // Seen as flat as from the window, a grain shows its height and not its length: on what lies flat the grains are drawn long, so that they look round from here.
      vec2 from=P.xz-vec2(-.35,6.2); vec3 p=vec3(atan(from.x,-from.y)*6.2,P.y,length(from)*.40); vec3 f=fwidth(p); float px=max(f.x,max(f.y,f.z)); vec3 fine=grains(p,n,px); float s0=(lump(p/.0085)-.5)*smoothstep(.95,.45,px/.0085),s1=(lump(p/.018+4.)-.5)*smoothstep(.95,.45,px/.018),s2=(lump(p/.043+9.)-.5)*smoothstep(.95,.45,px/.043),sand=s0+s1*.7;
      g=normalize(mix(n,fine,mix(.55,1.,snow))); night*=1.+mix(sand*.42,s0*(s0<0.?.62:1.25)+s1*.36+s2*.12,snow); c*=1.+mix(sand*.50,s0*.30+s1*.12,snow); } float d=length(P.xz),e=P.y<-1.75?9.:max(0.,d-.432);
    if(P.y<-2.38&&P.y>-3.3&&N.z>.5){ float all=2.*(head.y+.74),many=floor(all/.64+.5),wide=all/many; vec2 q=vec2((P.x-head.x+all*.5)/wide,P.y); float own_=hash(vec2(floor(q.x),17.)); q.y+=(own_-.5)*.007; c=mix(c,vec3(.031,.032,.035)*(.82+.36*own_),.8*smoothstep(-3.30,-3.02,P.y)); float e=.0045,h=sunk(q,wide),wx=sunk(q+vec2(e/wide,0.),wide)-h,wy=sunk(q+vec2(0.,e),wide)-h; vec2 k=vec2(wx,wy)/e; float fade=smoothstep(.040,.012,pix); k*=fade; g=normalize(g+vec3(k*1.05,0.)); float in_=smoothstep(.045,.095,h),shade=1.-(.46*in_+.16*smoothstep(.0,.03,h))*mix(.7,1.,fade); night*=shade*(1.+clamp(1.25*k.y+.35*k.x,-.75,1.8))*(1.-in_*clamp((q.y+2.735)*2.6,-.45,.60)); c*=mix(1.,shade,.55); }
    // the foot stands in the snow: dark where they meet, then a rim of pressed, half melted snow
    wet=(1.-smoothstep(.05,.13,e))*step(P.y,-1.40); float near=1.-.80*exp(-e/.030)-.22*exp(-e/.15); night*=near; m*=near; c*=mix(vec3(1.),vec3(.50,.58,.70),wet*snow*.8); night*=mix(1.,.62,wet*snow); }
  else if(K==3||K==7){
    // molded stone, block after block: the joints run across, every order has its own
    float order=K==7?5.:floor(at.y/8.),u=at.x,L=.78,id,e; vec2 q; float tone,joint;
    if(K==7){ vec2 w=P.xy*vec2(1.35,2.3); w.x+=.5*mod(floor(w.y),2.); id=hash(floor(w)); vec2 f=abs(fract(w)-.5); e=min((.5-f.x)/1.35,(.5-f.y)/2.3); q=P.xy; }
    else { float k=u/L+order*.39; id=hash(vec2(floor(k),order)); e=min(fract(k),1.-fract(k))*L; q=vec2(u,fract(at.y/8.)*8.); }
    vec2 slope; float hollow; c=hewn(q,id*7.,slope,hollow); bool carved=K==3&&order>=40.; if(!carved){ e=max(0.,e-.018*smoothstep(.55,.88,texture(worn,q*1.7+id).a)); if(K==3){ float a=.80+.55*(id-.5),ph=(q.x*cos(a)+q.y*sin(a))*165.+3.4*texture(worn,q*.63+id).r,f=smoothstep(2.7,.9,fwidth(ph))*(.25+.75*step(.30,fract(id*7.3)))*smoothstep(.030,.044,e); f*=.30+.70*texture(worn,q*.9+id*.3).g; slope+=vec2(cos(a),sin(a))*cos(ph)*.30*f; hollow*=1.-.10*f*(.5-.5*sin(ph)); } }
    joint=exp(-pow(e/max(.0065,pix*.8),2.))*min(1.,.0065/max(.0065,pix*.8)*1.3); float worn_=exp(-e/.035); c*=(.80+.40*id)*(1.-.10*worn_); c*=1.-.72*joint;
    vec3 T=normalize(abs(n.y)<.9?cross(n,vec3(0.,1.,0.)):vec3(1.,0.,0.)),B=cross(n,T); g=normalize(n+(T*slope.x+B*slope.y)*.75); n=normalize(mix(n,g,.6));
    if(carved){ float lies=smoothstep(.50,.80,N.y+(lump(P/.045)-.5)*.55)*smoothstep(.62,-.05,P.z)*step(P.y,open.z+.2); c=mix(c,vec3(.40,.43,.47),lies*.9); hollow=mix(hollow,1.,lies); }
    float down=clamp(.5-.5*n.y,0.,1.),sky_=carved?.42+1.35*max(0.,dot(g,normalize(vec3(sign(head.x-P.x)*.62,.62,.30)))):1.; night=sky_*c*hollow*(1.-.6*joint)*(vec3(.36,.60,1.)*own3.x*1.25*(1.+.35*down)+vec3(.55,.74,1.)*own3.y*(.050+.05*max(0.,g.z)))*(.86+.5*(g.y-n.y)+.55*dot(g-n,vec3(-.4,.2,-.8))*2.); m=own3.z*max(0.,dot(g,moon))/PI*(1.-.6*joint); }
  else if(K==4){ // the wall of the room, seen by what little the window gives back
    // courses of uneven height, blocks of uneven length, and blind arches on slender shafts, the first one a step beside the window
    float a=abs(P.x-head.x)-head.y-.74,side=sign(P.x-head.x),y=P.y*1.55+.21*sin(P.y*2.3+1.)+.12*sin(P.y*5.1),row=floor(y); vec2 w=vec2(P.x*(.62+.42*hash(vec2(row,7.)))+hash(vec2(row,3.))*5.,y),f=abs(fract(w)-.5); float id=hash(floor(w)+.5),e=min((.5-f.x)/.8,(.5-f.y)/1.55);
    vec2 slope; float hollow; c=hewn(P.xy,id*9.,slope,hollow); float worn_=exp(-e/.06)*(.4+.8*hash(floor(w)+9.)),jw=max(.016,pix),joint=exp(-pow(e/jw,2.))*min(1.,.020/jw); c*=(.60+.72*id)*(1.-.30*worn_)*(1.-.72*joint);
    float cell=floor((a-.55)/3.1),x=a-.55-(cell+.5)*3.1; vec2 q=vec2(x,P.y); float d=a<.4?9.:max(lancet(q,1.02,2.7),-1.25-P.y),post=abs(abs(x)-1.02-.17); // d: into the arch; post: a shaft on each side of it
    vec2 to=normalize(vec2(-side*(a+2.2),1.6-P.y)); vec2 dx=vec2(side*sign(x),0.); vec2 dir=P.y<2.7?dx:normalize(vec2(side*(x-sign(x)*(1.02-2.142)),P.y-2.7)); if(d>-1.26-P.y+.0&&-1.25-P.y>lancet(q,1.02,2.7)) dir=vec2(0.,-1.);
    float in_=smoothstep(.0,-.09,d),lip=smoothstep(.0,.10,d)*smoothstep(.34,.20,d),bend=exp(-pow((d+.045)/.05,2.))-.8*exp(-pow((d-.05)/.04,2.))+.7*exp(-pow((d-.27)/.05,2.)); if(P.y<-1.25) lip=0.;
    float belt=P.y+1.42,ledge=exp(-pow((belt-.05)/.05,2.))-1.2*exp(-pow((belt+.11)/.07,2.)); float relief=clamp(bend*dot(dir,to)*1.5+ledge*.8*step(a,900.),-.85,1.9)*smoothstep(.12,.03,pix);
    g=normalize(n+vec3(slope*.8,0.)); float near=exp(-max(0.,a)*.21)*smoothstep(-4.2,-1.0,P.y),high=smoothstep(9.,3.,P.y),damp=smoothstep(.35,.75,lump(vec3(P.x*.31,P.y*.17,2.)));
    night=c*vec3(.55,.74,1.)*(.010*smoothstep(-7.,-1.5,P.y)+.070*near*mix(.55,1.,high))*(1.+1.4*(g.y-n.y)-1.0*slope.x*-side)*hollow*(1.+relief)*(1.-.62*in_)*(1.+.25*lip)*mix(1.,.62,damp); m=0.;
    if(d<0.&&a>.4){ // the blind arches are used: shelves deep inside them, no two books alike, here and there a gap, on some boards rolled charts
      vec2 k=q+vec2(-side*V.x,-V.y)/max(.2,V.z)*.20; float back=max(lancet(k,1.02,2.7),-1.25-k.y),own=cell*7.+side*3.+20.; vec3 lamp=vec3(.55,.74,1.)*(.012+.085*near*mix(.55,1.,high));
      if(back<0.){ const float TALL=1.50; float ry=(k.y+1.25)/TALL,shelf=floor(ry),y=fract(ry)*TALL,px_=max(fwidth(k.x),fwidth(k.y)); vec3 b=vec3(.004); float lit_=1.,turn_=0.; bool rolls=hash(vec2(shelf,own+1.))>.70;
        if(y<.12){ b=vec3(.060,.034,.019)*(.7+.7*texture(worn,vec2(k.x*.12,k.y*.9)+own*.1).r); lit_=.8+.9*smoothstep(.098,.12,y); }
        else if(rolls){ float up=y-.12,n_=floor(up/.24); vec2 z=vec2(k.x/.27+.5*mod(n_,2.),0.); float id=floor(z.x),r=length(vec2((fract(z.x)-.5)*.27,up-(n_+.5)*.24+.007)); float there=step(hash(vec2(id,n_+own+shelf*5.)),n_<1.?.94:n_<2.?.62:.22)*step(n_,2.5); b=mix(b,vec3(.20,.155,.095)*(.55+.6*hash(vec2(id+.3,n_+own)))*(.72+.28*sin(r*130.)*smoothstep(.012,.004,px_)),there*smoothstep(.115+px_,.115-px_,r)*smoothstep(.018,.040,r)); }
        else { float u=(k.x+1.02)/.24,id=floor(u);
          #define EDGE_(i) ((i)+.62*hash(vec2((i)*1.37+3.,shelf*4.1+own))-.31)
          if(u<EDGE_(id)) id-=1.; else if(u>EDGE_(id+1.)) id+=1.; float lo=EDGE_(id),hi=EDGE_(id+1.),t=(u-lo)/(hi-lo),wide=(hi-lo)*.24,h1=hash(vec2(id+.5,shelf+own*1.7)),h2=hash(vec2(id*2.3+9.,shelf*3.+own)),tall=.76+.49*h1; float v=(y-.12)/tall,gap=step(.88,h2);
          if(v<1.&&gap<.5){ b=h1<.22?vec3(.070,.016,.012):h1<.50?vec3(.066,.036,.019):h1<.66?vec3(.200,.150,.088):h1<.82?vec3(.018,.028,.021):vec3(.040,.022,.015); b*=.65+.7*hash(vec2(id,own+shelf*2.)); b*=.70+.55*texture(worn,k*vec2(1.7,.6)+h1).r; turn_=(t-.5)*1.7; float rib=0.; for(int i=1;i<5;i++) rib+=exp(-pow((v-float(i)*.2+.02)*tall/.018,2.)); float f_=smoothstep(.020,.008,px_); lit_=(1.-.75*pow(abs(t-.5)*2.,6.))*(1.+.55*rib*f_)*(1.-.5*smoothstep(.97,1.,v)); if(h2>.35&&h2<.62){ float g_=smoothstep(.020,.010,abs(abs(v-.68)-.055)*tall)+.5*smoothstep(.034,.014,abs(v-.68)*tall)*step(.3,fract(t*5.)); b=mix(b,vec3(.34,.22,.085),min(1.,g_)*.75*f_*step(abs(t-.5),.40)); } } }
        lit_*=1.-.72*exp(-(TALL-y)/.23); lit_*=.45+.55*smoothstep(.0,-.22,back); c=b; night=b*lamp*1.5*lit_*(1.+1.05*turn_*side*to.x*sign(1.)); g=n; }
      else { float deep=clamp(back/.28,0.,1.); night*=mix(.55,1.35,deep); } } }
  else if(K==6){ // the boards that the letter lies on: the same picture in the same place (TABLE in passage.js)
    float side=step(.5,n.y); vec2 p=plank.xy+P.xz*plank.zw,u=vec2(p.y/1180.+.36,p.x/1770.+.2)+(1.-side)*vec2(P.y*.4,0.); const vec3 L=vec3(.3,.59,.11); vec2 s=vec2(.0016,.0011);
    // It is a table: it has edges, rubbed pale, with a groove along them; at both ends a board lies across; and where one writes, leather is let into it
    float ends=min(P.x+4.0,2.7-P.x),rim=min(ends,P.z-1.75); bool across=side>.5&&ends<.62; if(across) u=vec2(.205+ends/.62*.19,p.y/1770.+.63); vec2 ux=dFdx(u),uy=dFdy(u); float jump=max(dot(ux,ux),dot(uy,uy)); if(jump>.01){ ux=vec2(.0008,0.); uy=vec2(0.,.0008); }
    // Every board is its own (plank_): the same sum stands in passage.js, for the boards round the letter.
    float one_board=floor(u.x*5.),first_=ceil(((plank.y+8.2*plank.w)/1180.+.36)*5./3.)*3.,broad_=across?0.:step(first_,one_board),mine=1.; vec2 lies=u; if(!across&&side>.5) u=plank_(u,one_board,broad_,broad_>.5?mod(one_board,3.):0.,mine);
    vec2 skin_=abs(P.xz-vec2(-1.62,5.80))-vec2(2.13,1.62)+.10; float d=length(max(skin_,0.))+min(max(skin_.x,skin_.y),0.)-.10,hide=side*smoothstep(pix,-pix,d),fill=0.;
    vec3 a=vec3(.2); vec2 e=vec2(0.); if(hide<1.){ a=textureGrad(boards,u,ux,uy).rgb; { // the letter lies on narrow boards; behind it, where the table is seen whole, they are as wide as a table's are: of three joints one is left
      float n5=floor(lies.x*5.+.5); fill=side*broad_*step(.5,mod(n5,3.))*smoothstep(.020,.012,abs(lies.x-n5/5.)); if(fill>0.) a=mix(a,textureGrad(boards,u+vec2(.1,0.),ux,uy).rgb,fill); }
    float t_=dot(a,L); e=(1.-fill)*2.*vec2(dot(textureGrad(boards,u-vec2(0.,s.y),ux,uy).rgb,L)-t_,dot(textureGrad(boards,u-vec2(s.x,0.),ux,uy).rgb,L)-t_)*vec2(.6,1.); e/=max(1.,length(e)*1.2); if(across) e=e.yx; }
    float t=dot(a,L);
    float cut=side*(1.-.6*exp(-pow((rim-.15)/max(.008,pix),2.)))*(1.-.7*exp(-pow((ends-.62)/max(.005,pix*.7),2.))*min(1.,.012/pix)); cut=mix(1.,cut,side);
    float wear=smoothstep(.35,.75,lump(vec3(P.x*.7,P.z*.9,8.))),mark=smoothstep(.52,.80,lump(vec3(P.x*1.3+P.z*.4,P.z*1.9,21.))),gap=smoothstep(.10,.03,t);
    c=a*a*mine; c=mix(c,vec3(dot(c,L)),.3)*vec3(1.04,.94,.82)*.62*(.86+.28*wear)*(1.-.22*mark); g=normalize(n+vec3(e.x,0.,e.y)*.8*side); c*=cut*(1.+.5*side*smoothstep(.06,.015,rim));
    { if(hide>0.){ vec4 a1=textureLod(worn,P.xz*.55,max(0.,log2(pix*.55*512.))),a2=textureLod(worn,P.zx*2.3+.4,max(0.,log2(pix*2.3*512.))); float rule=max(smoothstep(.011+pix,.011-pix,abs(d+.17)),.7*smoothstep(.0045+pix,.0045-pix,abs(d+.215)))*min(1.,.022/pix); vec3 skin=mix(vec3(.017,.027,.022),vec3(.042,.038,.028),.6*smoothstep(.45,.75,a1.r+.35*a2.g-.2)); skin=mix(skin,vec3(.30,.195,.075),rule*(.35+.65*a2.b)); c=mix(c,skin,hide); g=normalize(mix(g,normalize(n+(lumps(P/.02)-.5)*.25*smoothstep(.03,.008,pix)),hide)); gap*=1.-hide; mark*=1.-hide; wear=mix(wear,.15+.8*rule,hide); } c*=1.-.5*side*exp(-pow(d/max(.010,pix),2.))*min(1.,.016/pix); }
    { // the letter that he took lies here by the mask (build/note.py). Three pictures, one under the other, pieces of the mask's photograph: by the candle, against what a flat white thing would get there; by the light of the room; and what it leaves of both for the wood (build/letterroom.py)
      float deep_=15.-P.z; vec2 v=vec2((1206.+865.*P.x/deep_-540.)/460.,(1071.+865.*1.61/deep_-1420.)/232.); if(side>.5&&deep_>.1&&min(v.x,v.y)>.0&&max(v.x,v.y)<1.){
        vec2 dx_=dFdx(v)*vec2(.68,.68/3.),dy_=dFdy(v)*vec2(.68,.68/3.),w_=vec2(v.x,clamp(v.y,.008,.992)/3.); vec4 d=textureGrad(letter,w_,dx_,dy_); vec3 a_=textureGrad(letter,w_+vec2(0.,1./3.),dx_,dy_).rgb,k=textureGrad(letter,w_+vec2(0.,2./3.),dx_,dy_).rgb;
        float cover=d.a,rim_=smoothstep(.0,.17,min(min(v.x,1.-v.x),min(v.y,1.-v.y))); byroom=mix(c,a_*a_,cover); onpaper=cover; c=mix(c,d.rgb*d.rgb*2.,cover); paperlight=vec3(mix(mix(1.,k.r,rim_),1.,cover),mix(mix(1.,k.g,rim_),1.,cover),0.); g=normalize(mix(g,n,cover)); note=max(cover,rim_*.40); } }
    night=(byroom.x<0.?c:byroom)*vec3(.62,.76,1.)*(.05+.16*exp(-.16*length(P.xz-vec2(-2.5,3.2)))); m=max(0.,dot(g,moon))/PI*3.4; { vec3 k=texture(shade,(P.xz-vec2(-7.6,1.75))/vec2(10.8,6.6)).rgb; k=mix(vec3(1.),k,side); night*=mix(k.r,1.,.10)*mix(k.b*k.b,1.,.12); lie=k.r*k.b*k.b; m*=k.g; c*=mix(1.,k.b,.55); } night*=paperlight.g; m*=.35+.65*paperlight.g; shut=1.; wet=(.45+.55*max(0.,wear))*(1.-.5*mark)*(1.-gap)*side*.8*(1.-onpaper);
    { // old polish: seen flat, the boards give back a little of the window
      vec3 h=normalize(n+vec3(g.x*.25,0.,g.z*.25)),r=reflect(-V,h); if(r.z<-.02){ float t=-P.z/r.z,w=.22+.05*t; vec3 q=P+r*t; float up=1.-max(0.,dot(V,n)),f=(.05+.95*up*up*up*up*up)*wet; night+=vec3(.012,.024,.058)*1.7*f*lie*smoothstep(w,-w,arch(q.xy))*smoothstep(-w,w,q.y+1.5); } } }
  else { // the head of the window, carved as deep as the ray that looks at it goes
    float H=head.y,D=.62; vec3 r=-V/max(.05,abs(V.z)); vec2 p=vec2(P.x-head.x,P.y-head.z)/H; float d=0.,z=0.,w=.075; vec2 q=p; for(int i=0;i<14;i++){ d=tracery(q); float s=D*(1.-smoothstep(0.,w,d)); if(d<0.) s=D; if(z>=s-.012) break; z+=max(.012,(s-z)*.45); q=p+r.xy*z/H; }
    float h=.004; vec2 e=vec2(h,0.); vec2 slope=vec2(tracery(q+e)-tracery(q-e),tracery(q+e.yx)-tracery(q-e.yx))/(2.*h); float edge=d/w,pw=fwidth(p.x)+fwidth(p.y);
    vec2 sl; float hollow; c=hewn(P.xy,3.,sl,hollow); float flat_=smoothstep(.55,1.,edge),bend=1.-flat_; g=normalize(vec3(-slope*bend*1.25+sl*.3,.45+flat_)); night=c*(vec3(.36,.60,1.)*bend*(.10+.32*max(0.,1.-edge))+vec3(.55,.74,1.)*.035)*hollow*(1.+.5*g.y);
    // leaded panes with the night behind them
    vec2 y=q*H; vec2 dia=vec2(y.x+y.y*.62,y.x-y.y*.62)*1.55; vec2 fd=abs(fract(dia)-.5); vec2 cell=floor(dia); float lead=smoothstep(.0,.035+pw*H*1.2,.5-max(fd.x,fd.y)),bar=smoothstep(.0,.05+pw*H,abs(fract(y.y*.42)-.5)*2./.42*.5); float tint=hash(cell); vec2 in2=fract(dia)-.5; tint=clamp(tint+(hash(cell+7.)-.5)*in2.x*1.1+(hash(cell+3.)-.5)*in2.y*1.1,0.,1.); vec3 glass=mix(vec3(.0022,.0085,.026),vec3(.0065,.022,.062),tint*.62+.42*smoothstep(1.5,-.6,q.y))*lead*bar*(1.+1.2*exp(-2.2*dot(q-vec2(.3,.9),q-vec2(.3,.9))));
    float pane=smoothstep(pw*.8+.004,-pw*.8,d-.002)*smoothstep(-.014,-.017-pw*1.3,d); night=mix(night/max(power.x,.001),glass/1.,pane); m=0.; c*=1.-pane; if(d<0.) c*=0.; }
  vec3 o=P+n*.012,light=night*power.x;
  if(snow>0.) light*=1.+snow*.9*clamp(g.y-n.y+.6*(dot(g,normalize(vec3(.6,.35,-.7)))-dot(n,normalize(vec3(.6,.35,-.7)))),-.6,.8);
  if(power.y>0.&&m>.001&&(m*power.y*c.b>.0003||m*(snow+wet)>.004)){ vec3 w=shut>.5?vec3(.010,.028,9.):vec3(.004,.014,7.); float s=(shut>.5?beam(P,.01)*past(P,moon,99.):1.)*clearway(o,moon,w.x,w.y,w.z,.05)*plinth(o,moon,w.x,w.y,w.z); m*=1.+snow*clamp((dot(g,moon)-dot(n,moon))*2.2,-.75,1.1); light+=(shut>.5?mix(c,vec3(dot(c,vec3(.3,.59,.11))),.45)*vec3(.94,1.,1.10):c)*COLD*power.y*m*s; if(snow>.1) light+=COLD*power.y*smoothstep(.0,.12,m)*s*snow*glints(P,n,normalize(moon+V),pix)*(7.+9.*wet); if(wet*snow>0.) light+=COLD*power.y*s*wet*snow*pow(max(0.,dot(g,normalize(moon+V))),90.)*.5; if(shut>.5){ vec3 h=normalize(moon+V); float up=1.-max(0.,dot(V,g)); light+=COLD*power.y*s*wet*(.030*pow(max(0.,dot(g,h)),24.)+.075*pow(max(0.,dot(g,h)),150.))*(.35+1.6*up*up*up); } }
  vec3 l=spark-P; float r=length(l); l/=r; float w=mix(.0,.28,snow),nl=max(0.,(dot(g,l)+w)/(1.+w))*paperlight.r;
  if(power.z>0.&&nl>0.&&K!=4&&K!=5){ vec3 h=normalize(l+V); float k=pow(max(0.,dot(g,h)),mix(26.,60.,max(snow*.6,shut>.5?0.:wet)))*mix(.10,.16,snow);
    float reach=K>0?mix(exp(-1.15*max(0.,r-1.15)),1.05*exp(-.45*max(0.,r-1.6)),note):exp(-.22*max(0.,r-1.9)); vec3 warm=K>0?mix(vec3(1.,.70,.42)*.86,vec3(1.,.77,.51)*mix(1.18,2.6,smoothstep(5.,36.,power.z)),note):WARM; if(K==3) reach*=clamp(own3.x*2.6+own3.y*.8,0.,1.);
    vec3 e=warm*power.z/(r*r)*nl*reach*(c/PI*mix(vec3(1.),vec3(1.04,.98,.94),snow)+k*(K==6?.16*wet:K>0?.35:1.)+paperlight.b*.30);
    if(e.r>.0003){ float s=clearway(o,l,.003,.022/r,r-.04,.06); if(K==6) s*=mix(past(P,l,r),1.,max(onpaper,.80*note))*thrown(o,l,r); if(P.y<-.9) s*=plinth(o,l,.003,.022/r,r); light+=e*s; if(snow>.1) light+=WARM*power.z/(r*r)*s*reach*snow*glints(P,n,h,pix)*3.; } }
  vec2 s=vec2(gl_FragCoord.x,high-gl_FragCoord.y)/dots; float away=length(max(max(calm.xy-s,s-calm.zw),0.)); light*=mix(1.,mix(.62,1.,smoothstep(0.,240.,away)),hush);
  ink=vec4(print(light),1.);
}`;
// ---- the things on the desk: somebody was at work here. Their net, the light of the window on it and what they hide from each other come from globe/study.py. ----
const studyV = HEAD+LENS+`in vec3 spot; in vec2 octa,leaf; in vec4 made; uniform vec3 low,span; uniform vec4 paint[64]; out vec3 P,N,col; out vec2 uv; out vec4 how; flat out int S;
void main(){ P=low+spot*span; vec3 n=vec3(octa,1.-abs(octa.x)-abs(octa.y)); if(n.z<0.) n.xy=(1.-abs(n.yx))*vec2(n.x>=0.?1.:-1.,n.y>=0.?1.:-1.); N=normalize(n); vec4 c=paint[int(made.w*255.+.5)]; col=c.rgb*c.rgb; S=int(c.a+.5); float two=floor(made.z*255.+.5),w=floor(two/16.); how=vec4(made.x*made.x*4.,made.y,w/15.,(two-w*16.)/15.); uv=leaf; gl_Position=seen(P); }`;
const studyF = HEAD+LENS+NIGHT+RINGS+FOOT+SNOW+TONE+THINGS+`in vec3 P,N,col; in vec2 uv; in vec4 how; flat in int S; out vec4 ink; uniform sampler2D worn,pages; uniform vec3 spark,moon; uniform vec4 open; uniform vec3 vault;   // how: the window's light, how free it lies, how rubbed it is, the moon
const vec3 COLD=vec3(.60,.76,1.),WARM=vec3(1.,.70,.42);
ARCH
float pix; vec3 rough_(vec3 n,float cell,float k){ float w=smoothstep(.60,.18,pix/cell); if(w<=0.) return n; vec3 d=(lumps(P/cell)-.5)*k*w; return normalize(n+d-n*dot(n,d)); }
float line_(float x,float at,float w){ float p=fwidth(x); w=max(w,p*.7); return smoothstep(w,w*.35,abs(x-at))*min(1.,.9*w/max(w,p)); }
vec3 shine(vec3 n,vec3 v,vec3 l,float a,vec3 f0){ vec3 h=normalize(l+v); float nh=max(0.,dot(n,h)),nl=max(0.,dot(n,l)),nv=max(.05,dot(n,v)),q=a*a,d=nh*nh*(q-1.)+1.; vec3 f=f0+(1.-f0)*pow(1.-max(0.,dot(h,v)),5.); return f*(q/(PI*d*d)*nl*.25/mix(nl*nv,1.,.25+.5*a)); }
void main(){
  vec3 V=normalize(eye-P),n=normalize(N),g=n,c=col,f0=vec3(.04); float a=.45,metal=0.,thin=0.,wrap=0.,rub=how.z; pix=length(fwidth(P)); vec4 w1=texture(worn,P.xz*.31+vec2(P.y*.23,float(S)*.17)),w2=texture(worn,P.zx*1.3+P.y*.9);
  if(S==0||S==1){ // leather: its grain, what a hand has polished, what a shelf has rubbed away; lines tooled into the boards, gold on the back
    g=rough_(n,.021,.30); g=rough_(g,.009,.26); c*=.62+.52*w1.r+.36*w2.g; { vec3 old=lumps(P*2.3+float(S)*3.+col*40.); c*=(1.-.34*smoothstep(.52,.72,old.x))*(1.-.26*smoothstep(.50,.62,old.y)*smoothstep(.70,.60,old.y))*(1.+.25*smoothstep(.60,.80,old.z)); c*=mix(1.,.80,smoothstep(.10,.0,min(min(uv.x,1.-uv.x),min(uv.y,1.-uv.y)))*step(float(S),.5)); } float gold=0.,cut=0.;
    if(S==0){ vec2 e=min(uv,1.-uv); float d=min(e.x*1.35,e.y),in_=step(.004,d)*step(length(uv-.5),.9); if(abs(uv.x-.5)+abs(uv.y-.5)>.001){ cut=max(line_(d,.055,.0035),line_(d,.072,.0035)); vec2 q=abs(uv-.5)*vec2(1.3,1.); float z=q.x*1.35+q.y; cut=max(cut,max(line_(z,.200,.0035),line_(z,.185,.003))*step(.09,d)); cut*=in_; } }
    else { float k=abs(fract(uv.x*6.)-.5),v=abs(uv.y-.5); float up=step(v,.40); gold=max(line_(k,.40,.018),line_(k,.355,.008))*up; vec2 q=vec2((fract(uv.x*6.)-.5)*.27,(uv.y-.5)*.62); float r=length(q),t=atan(q.y,q.x); gold=max(gold,smoothstep(.030+.016*cos(4.*t)+fwidth(r),.030+.016*cos(4.*t)-fwidth(r),r)*step(.010,r)); gold*=smoothstep(.30,.62,w2.b+.25*w1.r-.45*rub); }
    c*=1.-.55*cut; g=normalize(g-n*0.); rub*=.45+.9*w2.g; c=mix(c,vec3(.150,.088,.048)*(.7+.6*w2.r),clamp(rub*.75,0.,.8)); a=mix(.40,.72,clamp(rub+.35*w1.a,0.,1.))+.2*cut; c=mix(c,vec3(.50,.32,.11),gold*.0); f0=mix(vec3(.045),vec3(.62,.41,.16),gold); metal=gold; a=mix(a,.34,gold); }
  else if(S==2){ float k=uv.y*46.+.8*lump(vec3(uv.x*9.,uv.y*20.,3.)),f=smoothstep(.55,.2,fwidth(uv.y)*46.); float s=lump(vec3(uv.x*3.,k,7.)); c*=mix(.80,.52+.62*s,f)*(.72+.42*w1.r); g=normalize(n+vec3(0.,(s-.5)*.7*f,0.)); a=.8; thin=.15; }
  else if(S==3){ vec3 t=texture(pages,uv).rgb; c*=t*t*.92; g=rough_(n,.055,.10); g=rough_(g,.012,.10); a=.75; thin=.42; }
  else if(S==4||S==12){ metal=1.; float t=smoothstep(.35,.80,w1.g+.30*w2.r-.35*rub); f0=mix(c,c*vec3(.34,.30,.27),t*.85)*(.75+.35*w2.g); a=mix(S==4?.24:.36,.62,t); g=rough_(n,.045,.07); g=rough_(g,.011,.08); c*=.10; }
  else if(S==5){ vec4 k=texture(worn,vec2(uv.x*.9,uv.y*.16)+.3); c*=.55+.75*k.r+.35*w2.g; c=mix(c,vec3(.13,.066,.030),clamp(rub*.5,0.,.6)); a=.30+.22*k.b; f0=vec3(.05); g=rough_(n,.03,.05); }
  else if(S==6){ c=vec3(0.); a=.06; g=rough_(n,.11,.05); }
  else if(S==7){ float k=lump(P/.0105); c*=mix(1.,.62+.76*k,smoothstep(.7,.25,pix/.0105)); g=rough_(n,.011,.9); a=.7; }
  else if(S==8){ float k=uv.x*290.+uv.y*9.+2.4*lump(vec3(uv.x*38.,uv.y*2.,1.)),f=smoothstep(.7,.25,fwidth(k))*(.35+.65*w2.g); c*=(.86+.16*mix(.5,.5+.5*sin(k*2.6),f))*(.80+.4*lump(vec3(uv.x*22.,uv.y*3.,5.)))*mix(vec3(1.),vec3(.50,.43,.36),smoothstep(.52,.80,uv.x+.10*sin(uv.x*21.)+.10*uv.y)*.85); g=normalize(n+vec3(.0,.08*sin(k*2.6)*f,.05*cos(k*2.6)*f)); a=.62; thin=.55; }
  else if(S==9){ c*=.7+.5*w1.r; f0=vec3(.055); a=mix(.10,.30,clamp(rub+.5*smoothstep(.5,.8,w2.a),0.,1.)); g=rough_(n,.12,.045); c=mix(c,vec3(.11,.095,.08),rub*.7); }
  else if(S==10){ c*=.82+.30*w1.r; a=.34; wrap=.45; thin=.25; g=rough_(n,.05,.10); }
  else if(S==11){ float k=.5+.5*sin((P.x+P.z)*520.)*smoothstep(.5,.2,pix*83.); c*=.7+.5*k; a=.9; }
  vec3 o=P+n*.012,base=c*(1.-metal),r=reflect(-V,g); float free=how.y*how.y,nv=max(0.,dot(V,g)),fr=pow(1.-nv,5.); vec3 F=f0+(max(vec3(1.-a),f0)-f0)*fr;
  vec3 room=vec3(.0009,.0012,.0020)*(1.+.6*r.y); if(r.z<-.02){ float t=-P.z/r.z,w=.10+(.05+.42*a)*t; vec3 q=P+r*t; room+=vec3(.019,.027,.044)*2.4*smoothstep(w,-w,arch(q.xy))*smoothstep(-w,w,q.y+1.5)*(1.-.35*a); }
  vec3 light=(base*vec3(.62,.76,1.)*(.185*how.x+.030*how.y)*(1.+1.1*dot(g-n,vec3(-.25,.35,-.9)))+room*F*free*(S==6?1.:1.+2.*metal))*power.x;
  if(power.y>0.&&how.w>.01){ float m=max(0.,(dot(g,moon)+wrap*.5)/(1.+wrap*.5))+thin*.5*max(0.,-dot(n,moon)); float s=beam(P,.01)*how.w; if(s>.004&&m>0.) s*=clearway(o,moon,.010,.028,9.,.05)*plinth(o,moon,.010,.028,9.); light+=COLD*power.y*s*(mix(base,vec3(dot(base,vec3(.3,.59,.11))),.28)*vec3(.97,1.,1.04)*(S==3?.55:S==2?.60:.80)*m/PI*3.4+shine(g,V,moon,max(.12,a*a),f0)*.9); }
  vec3 l=spark-P; float far=length(l); l/=far; float nl=dot(g,l),lit=max(0.,(nl+wrap)/(1.+wrap))+thin*.55*max(0.,-nl); vec3 e=WARM*.86*power.z/(far*far+.02);
  if(power.z>0.&&(e.r*exp(-.55*far))>.0004){ float s=thrown(o,l,far)*clearway(o,l,.003,.022/far,far-.04,.06)*plinth(o,l,.003,.022/far,far); vec3 d=base/PI*lit*exp(-1.15*max(0.,far-1.15)); d/=1.+.42*e.r*d.r; light+=e*s*d+e*s*shine(g,V,l,max(.05,a*a),f0)*exp(-.60*max(0.,far-1.4))*step(0.,nl); if(S==7) light+=WARM*power.z/(far*far)*s*exp(-.6*far)*glints(P,n,normalize(l+V),pix)*2.; }
  if(S==6){ float edge=fr*.75+.05; vec3 k=light+vec3(.0032,.0042,.0062)*power.x*edge*4.; ink=vec4(print(k),clamp(.05+.55*fr,0.,.7)); return; }
  light*=mix(.55,1.,how.y); ink=vec4(print(light),1.);
}`.replace('ARCH',() => stoneF.slice(stoneF.indexOf('// how far the broad arch is away'),stoneF.indexOf('float lancet(')));
// Snow, and only outside: every flake falls behind the window, from a step beyond the sill to far over the roofs. While the eye turns up to the stars it is left below.
const flakeV = HEAD+LENS+`in vec2 corner; in vec4 flake; uniform float now,size; uniform vec2 view; uniform vec3 spark; uniform vec4 power; out vec2 at; out vec4 tint;
void main(){ float far=mix(1.3,34.,flake.z*sqrt(flake.z)),d=far+5.5,f=fract(flake.y+now*(.56+.46*flake.w)/(1.10*d)),beat=now*(.33+.40*flake.w)+flake.x*40.; vec3 p=vec3(mix(-1.75,.95,fract(flake.x+.05*now/d))*d+.09*sin(beat)+.04*sin(beat*2.7),-.62+mix(.66,-.44,f)*d,-far-.12*cos(beat*.8)); { float h=p.y+far*.23; p.x+=.24*sin(h*1.05+now*.33+p.x*.35)+.12*sin(h*2.5-now*.57+p.x*.7); p.z+=.10*sin(h*1.7+now*.41); } vec4 c=seen(p);      // the eddies stand in the air, and all that falls through them swerves alike
  float real=(.0125+.0100*flake.w)*.5*lens.y*view.y/c.w,r=max(real,.60*size); at=corner*2.-1.; vec3 l=spark-p; float dim=real/r; tint=vec4(0.,0.,0.,((.34+.40*flake.w)*power.w+power.z*.05/(dot(l,l)+.3))*dim*sqrt(dim)*smoothstep(0.,.06,f)*smoothstep(1.,.94,f)*(1.-smoothstep(.34,.62,abs(tilt.y))));
  gl_Position=vec4(c.xy+at*r*1.9*2./view*c.w,c.z,c.w); }`;
const flakeF = HEAD+`in vec2 at; in vec4 tint; out vec4 ink; void main(){ float r=dot(at,at); ink=vec4(0.,0.,0.,tint.a*exp(-2.6*r)*(1.-smoothstep(.6,1.,r))); }`;
// ---- the lens, while the eye goes back over the table: what is out of focus, and the mask and the candle that stand there. ----
// The picture of the tower comes in, and every point of it is spread as far as its depth asks. The mask is a sheet that stands upright on the table; view and all lengths in css px.
const finishV = HEAD+`in vec2 corner; void main(){ gl_Position=vec4(corner*2.-1.,0.,1.); }`;
const finishF = HEAD+`uniform sampler2D one,unlit,matte; uniform vec4 pane,see,stand,spark,film_; uniform vec2 tilt; uniform mat3 sheet; uniform vec2 whole; uniform float phase; out vec4 ink;
// pane: points wide and high, points to a px, -; see: f, middle of the picture, height of the eye over the table; stand: depth of the window, 1/depth of the focus, how wide the lens is open, depth of the mask; spark: x, y, depth, strength; film_: how much of the mask has come, how much of the table under it, dimness at the side of the words, where that ends
const float TURN=2.39996;
const vec2 DISK[24]=vec2[24](vec2(0.1443,0.0000),vec2(-0.1843,0.1689),vec2(0.0282,-0.3215),vec2(0.2324,0.3031),vec2(-0.4264,-0.0754),vec2(0.4039,-0.2569),vec2(-0.1351,0.5026),vec2(-0.2577,-0.4961),vec2(0.5590,0.2041),vec2(-0.5815,0.2401),vec2(0.2803,-0.5991),vec2(0.2072,0.6605),vec2(-0.6244,-0.3618),vec2(0.7325,-0.1611),vec2(-0.4470,0.6359),vec2(-0.1033,-0.7970),vec2(0.6340,0.5343),vec2(-0.8532,0.0353),vec2(0.6223,-0.6193),vec2(-0.0416,0.9004),vec2(-0.5922,-0.7096),vec2(0.9380,0.1261),vec2(-0.7948,0.5531),vec2(0.2171,-0.9654));      // sqrt((i+.5)/24) along the golden turn
float circle(float d){ return stand.z*abs(1./max(d,.05)-stand.y); }
float jitter(vec2 p){ return fract(52.9829189*fract(dot(p,vec2(.06711056,.00583715)))); }
void main(){
  vec2 px=gl_FragCoord.xy,at=vec2(px.x,pane.y-px.y)/pane.z; float v=-(at.y-see.z)/see.x,down=v*tilt.x+tilt.y,D=stand.x; if(down<-.0005) D=min(D,-see.w/down);
  float r=circle(D)*pane.z*(1.-.94*film_.y*smoothstep(stand.w+.12,stand.w-.06,D)),start=(jitter(px)+phase)*6.2832; vec2 uv=px/whole,last=(pane.xy-1.)/whole; vec3 c; float falls=0.;
  if(r<.55){ vec4 t=textureLod(one,uv,0.); c=t.rgb*t.rgb; falls=t.a; } else { c=vec3(0.); int n=r<2.?10:r<6.?16:24; float all=0.,wide=sqrt(24./float(n)),lod=max(0.,log2(r*.42*wide)); vec2 pad=vec2(1.5*exp2(ceil(lod))); mat2 turn=r*wide*mat2(cos(start),sin(start),-sin(start),cos(start)); for(int i=0;i<n;i++){ vec4 t=textureLod(one,clamp(uv+turn*DISK[i]/whole,pad/whole,(pane.xy-pad)/whole),lod); float k=1.+3.*smoothstep(.12,.5,dot(t.rgb,vec3(.4,.5,.1))); c+=t.rgb*t.rgb*k; falls+=t.a; all+=k; } c/=all; falls/=float(n); }
  const vec3 WARM=vec3(1.,.62,.27); vec2 to=spark.xy-at; float far=length(to),s=min(circle(spark.z),1.2),behind=step(stand.w+.02,spark.z);
  vec3 glow=vec3(0.); if(spark.w>.002){ float n=min(1.,6./spark.z),core=clamp(max(1.3,s)+1.-far,0.,1.)*min(1.,pow(2.1/max(1.3,s),1.4)*1.5); vec2 a=abs(to); float ray=exp(-a.x*1.1-a.y*.085/n)+exp(-a.y*1.1-a.x*.115/n); glow=spark.w*(vec3(1.,.90,.70)*(core*1.4+.8*ray*exp(-s*.5))+vec3(1.,.66,.32)*(.16*exp(-far*far/(420.*n+s*s*6.))+.035*exp(-far*far/(5200.*n)))); }
  if(behind>.5) c+=glow;
  if(film_.x>.002){
    vec3 h=sheet*vec3(at,1.); vec2 u=h.xy/h.z; if(h.z>0.&&u.x>-.1&&u.x<1.1&&u.y>-.1&&u.y<1.1){
      float e=.5,w=circle(stand.w); vec3 hx=sheet*vec3(at.x+1.,at.y,1.); float per=abs(hx.x/hx.z-u.x); vec2 one_=per*vec2(1.,1018./1200.); float R=w*pane.z; vec4 sum=vec4(0.); float edge=0.,cover=0.,lod=max(0.,log2(max(1.,per*1018./pane.z)*max(1.,R*.34)));
      // The rim that the light catches, taken from the outline of the leather itself: a ring around the spot says how near the edge is and which way it looks.
      // Close to the light, and when it goes down behind the edge, every bit of the rim has it.
      float reach_=1.2+w*.62,deep_=max(0.,log2(max(1.,per*1018./pane.z)*max(1.,reach_*pane.z*.62))); vec2 out_=vec2(0.);
      vec3 any=textureLod(matte,u,max(0.,log2(max(1.,2.4*(w+reach_)*per*1018.)))).rgb; if(any.r+any.b>.002){
      float q_=far*far/(pane.w*pane.w); if(spark.w*exp(-q_/8.e4)>.003) for(int i=0;i<12;i++){ float a=(float(i)+jitter(px)*.6)*.5236; vec2 k=vec2(cos(a),sin(a)); vec3 m=textureLod(matte,u+k*reach_*one_,deep_).rgb; out_-=k*m.r*(1.-m.g*film_.x); }
      float turn_=length(out_)/12.; vec2 face_=out_/max(length(out_),.001); float ring_=14.+w*3.,facing=mix(smoothstep(.0,.88,dot(face_,to/max(far,1.))),1.,exp(-far*far/(ring_*ring_)));
      int n=R<.6?1:20; for(int i=0;i<n;i++){ float a=float(i)*TURN+start,q=n>1?sqrt((float(i)+.5)/float(n))*w:0.; vec2 p=u+q*vec2(cos(a),sin(a))*one_; if(p.x>1.) p.x=1.; vec3 m=textureLod(matte,p,lod).rgb; vec4 d=textureLod(unlit,p,lod); d.rgb*=d.a;
        float in_=step(0.,p.x)*step(0.,p.y)*step(p.y,1.),body=m.r*(1.-m.g*film_.x)*in_,all=max(body,m.b*film_.y*in_); sum+=vec4(d.rgb*d.rgb*all,all); cover+=body; }
      sum/=float(n); edge=smoothstep(.12,.36,turn_)*smoothstep(.05,.75,cover/float(n)); float near_=exp(-q_/1.0e4),wide=exp(-q_/8.e4); edge*=facing*mix(1.,.10,smoothstep(.69,.77,u.y))*mix(.18+11.*min(dot(sum.rgb,vec3(.3,.6,.1))/max(sum.a,.01),.10),1.,exp(-far*far/1300.)*behind);
      sum.rgb+=WARM*edge*(behind*(1.1*near_+.05*wide)+(1.-behind)*.3*near_)*spark.w;
      c=c*(1.-sum.a*film_.x)+sum.rgb*film_.x; falls*=1.-sum.a*film_.x; } } }
  if(behind<.5) c+=glow;
  c*=1.-film_.z*smoothstep(film_.w,film_.w*.30,at.x);
  ink=vec4(sqrt(min(c,1.)),falls*(1.-film_.z*smoothstep(film_.w,film_.w*.30,at.x)));
}`;
// ---- the finish of the film: the same last pass as in the walk through the cathedral (one-take/FINISH.md). All of it is off until the page turns it on. ----
// film: grain, softness of the lens, color, light lost at the edge, each 0 to 1. sheet: the window in points, which grain (24 a second), how much of the court's night.
const FILM = `uniform vec4 film,sheet;
float ss(float a,float b,float x){ return smoothstep(a,b,x); }
float corner_(vec2 at){ vec2 w=vec2(min(sheet.x,1.6*sheet.y),sheet.y),v=(at*2.-1.)*w; float r=dot(v,v)/dot(w,w); return r*r; }
float hash(vec2 p){ vec3 q=fract(vec3(p.xyx)*.1031); q+=dot(q,q.yzx+33.33); return fract((q.x+q.y)*q.z); }
float seed(vec2 p){ p=p/max(1.3,sheet.x/1100.)+vec2(37.,17.)*sheet.z; vec2 i=floor(p),f=p-i; return mix(mix(hash(i),hash(i+vec2(1.,0.)),f.x),mix(hash(i+vec2(0.,1.)),hash(i+1.),f.x),f.y)*2.-1.; }
vec3 finished(vec3 c,vec2 at){ const vec3 L=vec3(.30,.55,.15); float k=corner_(at);
  if(sheet.w>0.){ float lo=min(c.r,c.b),wide=c.b-c.r,l=dot(c,L),on=sheet.w*smoothstep(.004,.03,wide); if(on>0.){ float u=clamp((c.g-c.r)/wide,0.,1.); vec3 n=vec3(c.r,c.r+wide*mix(u,.58,.62),c.b); n=mix(n,vec3(dot(n,L)),.13); n*=l/max(dot(n,L),.0001); c=mix(c,n,on); } }      // the night of the court: a touch greener and grayer than the bare blue, just as bright
  c*=1.-.10*k*film.w; if(film.z>0.){ vec3 d=c+.42*(c-.24)*c*(1.-c); float l=dot(d,L); d+=vec3(-.0045,.0010,.0065)*(1.-ss(.03,.34,l))+vec3(.014,.003,-.013)*ss(.30,.85,l); c=mix(c,d,film.z); }
  if(film.x>0.){ float l=dot(c,L); c+=seed(gl_FragCoord.xy)*(.0070+.0110*ss(.02,.22,l)*(1.-ss(.45,.95,l)))*film.x; } return max(c,0.); }
`;
// Brass and snow, and the five kinds of stone, each in a program of its own: a small one is ready sooner than one large one, and what nobody sees yet can wait.
const kind = (k,wide) => ({v:stoneV.replace('flat out int K;','flat out int kind;').replace('K=int(mark.z+.5);','int K=int(mark.z+.5); kind=K;'),f:stoneF.replace('flat in int K;','flat in int kind;').replace('void main(){','void main(){ '+(wide ? 'int' : 'const int')+' K='+k+';')});
const sill = kind('0'), column = kind('kind==7?7:3',true), wall = kind('4'), head = kind('5'), table = kind('6');
const [ice,fire] = [metalF.indexOf('void frozen('),metalF.indexOf('void main(){')], frostF = metalF.slice(0,fire)+'void main(){ frozen(normalize(eye-P),normalize(N),length(fwidth(P))); }', brassF = metalF.slice(0,ice)+metalF.slice(fire).replace('if(S>5){ frozen(V,n,length(fwidth(P))); return; }','');
root.globeShaders = {brassV:metalV,brassF,frostV:metalV,frostF,sillV:sill.v,sillF:sill.f,columnV:column.v,columnF:column.f,wallV:wall.v,wallF:wall.f,headV:head.v,headF:head.f,tableV:table.v,tableF:table.f,FILM,HEAD,LENS,NIGHT,RINGS,FOOT,SNOW,TONE,metalV,metalF,skyV,skyF,plateV,plateF,starV,starF,lineV,lineF,leadV,leadF,nameV,nameF,glintV,glintF,figureV,figureF,studyV,studyF,stoneV,stoneF,flakeV,flakeF,finishV,finishF};
})(typeof window === 'undefined' ? globalThis : window);
// The tower window: draws the whole scene from numbers. No page in here, so that it can be tested without one.
(root => {
'use strict';
const {sin,cos,tan,PI,exp,min,max,abs,hypot,sqrt} = Math, TAU = 2*PI;
const {camera,project,unproject,pole,LEAN,LAMP,DESK,clamp,mix,smooth,key,inRoom,EASEL} = root.globeWay, EDGE = [654,625,1672,1825], SH = root.globeShaders;
// How everything stands at q. spring: how far the rings still are from their rest (the page lets them swing).
const {WAY,CUT,map,pen,spot,unpack,eye,old,turnBack} = root.skyMap, REST = 1.8;
// The window grows quiet for the words: from the moment the globe is there until they have been said, over the place where the film leaves the flight out.
const quiet_ = s => smooth(0,1,s < 2.4 ? .55*clamp((s-.56)/(CUT[0]-.56)) : .55+.45*clamp((s-CUT[1])/.30));
function moves(s, time, spring = [0,0,0,0]) {
    const q = old(s), come = 1-(1-clamp((q-1.02)/.80))**2.2, go = smooth(2.0,2.7,q), run = smooth(WAY.touch,1.5,Math.min(s,CUT[0])), rest = run*smooth(CUT[1],4.6,s);
    const spin = [5.24-2.5*(1-come)+.16*sin(time*.07)+.5*go-2.2*(run-rest),1.2+3.4*come+time*.034+1.5*(run-rest),2.2-4.6*come-time*.052-2.*(run-rest),.4+2.0*come+time*.026+run-rest].map((v,i) => v+spring[i]);
    return {spin,lean:LEAN-.16*(1-smooth(1.16,1.5,q)),dawn:1-.18*smooth(2.42,2.70,q)};
}
// art: pictures by name, sillRange, and the built shapes globe, sill, room. tools: link(gl,vs,fs,name), texture(gl,picture,slot,name), rest() between the big steps, build(what,...) for a new window
async function create(gl, art, tools) {
    const rest = tools.rest || (() => {});
    const make = (vs,fs,name) => tools.link(gl,vs,fs,name);
    const S = {}, buffers = [];
    const program = (key,vs,fs) => { const p = make(vs,fs,key), u = {}; for (let i = gl.getProgramParameter(p,gl.ACTIVE_UNIFORMS)-1; i >= 0; i--) { const n = gl.getActiveUniform(p,i).name; u[n.split('[')[0]] = gl.getUniformLocation(p,n); } S[key] = {p,u}; return S[key]; };
    // Where a buffer goes: [name, count, offset], stride in floats, and whether it counts per piece.
    function shape(prog, parts, index) {
        const vao = gl.createVertexArray(); gl.bindVertexArray(vao);
        for (const {buffer,stride,fields,each} of parts) { gl.bindBuffer(gl.ARRAY_BUFFER,buffer); for (const [name,n,at] of fields) { const l = gl.getAttribLocation(prog.p,name); if (l < 0) continue; gl.enableVertexAttribArray(l); gl.vertexAttribPointer(l,n,gl.FLOAT,false,4*stride,4*at); if (each) gl.vertexAttribDivisor(l,1); } }
        if (index) gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bindVertexArray(null); return vao;
    }
    const store = (data,kind = gl.ARRAY_BUFFER,use = gl.STATIC_DRAW) => { const b = gl.createBuffer(); gl.bindVertexArray(null); gl.bindBuffer(kind,b); gl.bufferData(kind,data,use); return b; };
    const stuff = {}; for (const k of ['brass','frost','sill','column','wall','head','table']) stuff[k] = program(k,SH[k+'V'],SH[k+'F']); const sky = program('sky',SH.skyV,SH.skyF), plate = program('plate',SH.plateV,SH.plateF), star = program('star',SH.starV,SH.starF), line = program('line',SH.lineV,SH.lineF), names = program('names',SH.nameV,SH.nameF), lead = program('lead',SH.leadV,SH.leadF), glint = program('glint',SH.glintV,SH.glintF), flake = program('flake',SH.flakeV,SH.flakeF);
    const {globe,sill} = art; await rest();
    // One net of corners, and a way to it for each of the programs that draw a part of it.
    const mold = (thing, stride, fields) => { const a = store(thing.vertices), b = store(thing.faces,gl.ELEMENT_ARRAY_BUFFER), parts = {}; for (const [k,part] of Object.entries(thing.parts)) parts[k] = {...part,name:k,prog:stuff[k],vao:shape(stuff[k],[{buffer:a,stride,fields}],b)}; return {a,b,parts}; };
    const G = mold(globe,14,[['vertex',3,0],['normal',3,3],['along',3,6],['mark',4,9],['stuff',1,13]]).parts;
    let R = null, first = art.room;                                            // the window is built for the shape of the screen
    function build(win) {
        const key = JSON.stringify(win); if (R && R.key === key) return R; if (R) { for (const p of Object.values(R.parts)) gl.deleteVertexArray(p.vao); gl.deleteBuffer(R.a); gl.deleteBuffer(R.b); }
        const room = first || root.towerBuild.make('room',win,art.carved); first = null; return R = {key,win:room.win,...mold(room,12,[['vertex',3,0],['normal',3,3],['mark',3,6],['lit',3,9]])};
    }
    // The things on the desk (globe/study.py): one net of 16 bytes a point, the glass at its end. The room is whole without them, too.
    const things = art.study && (() => {
        const d = new DataView(art.study), [points,faces,glass,colors] = [0,4,8,12].map(i => d.getUint32(i,true)), [x,y,z,X,Y,Z] = [16,20,24,28,32,36].map(i => d.getFloat32(i,true)), from = 40+4*colors, prog = program('study',SH.studyV,SH.studyF), vao = gl.createVertexArray();
        const own = new Uint8Array(art.study,40,4*colors), paint = new Float32Array(4*64); own.forEach((v,i) => { paint[i] = i%4 === 3 ? v : v/255; });
        const a = store(new Uint8Array(art.study,from,16*points)), b = store(new Uint8Array(art.study,from+16*points,6*faces),gl.ELEMENT_ARRAY_BUFFER); gl.bindVertexArray(vao); gl.bindBuffer(gl.ARRAY_BUFFER,a); gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,b);
        for (const [name,n,kind,at] of [['spot',3,gl.UNSIGNED_SHORT,0],['octa',2,gl.BYTE,6],['leaf',2,gl.UNSIGNED_SHORT,8],['made',4,gl.UNSIGNED_BYTE,12]]) { const l = gl.getAttribLocation(prog.p,name); if (l < 0) continue; gl.enableVertexAttribArray(l); gl.vertexAttribPointer(l,n,kind,true,16,at); }
        gl.bindVertexArray(null); gl.useProgram(prog.p); gl.uniform4fv(prog.u.paint,paint); gl.uniform3f(prog.u.low,x,y,z); gl.uniform3f(prog.u.span,X-x,Y-y,Z-z); return {prog,vao,solid:3*(faces-glass),glass:3*glass,ball:[(x+X)/2,(y+Y)/2,(z+Z)/2,Math.hypot(X-x,Y-y,Z-z)/2]};
    })();
    const L = mold(sill,9,[['vertex',3,0],['normal',3,3],['mark',3,6]]).parts.sill;
    await rest(); const quad = store(new Float32Array([0,0,1,0,0,1,1,1])), corner = {buffer:quad,stride:2,fields:[['corner',2,0]]};
    const Q = {sky:shape(sky,[corner]),plate:shape(plate,[corner]),glint:shape(glint,[corner]),lead:shape(lead,[corner])};
    const N = 14, ribbon = []; for (let i = 0; i <= N; i++) ribbon.push(i/N,-1,i/N,1);
    const heaven = unpack(root.towerStars), stars_ = {buffer:store(heaven.stars.map((v,i) => i === 4*heaven.polaris+2 ? 99 : v)),stride:4,fields:[['star',4,0]],each:true}, COUNT = heaven.count, strip = {buffer:store(new Float32Array(ribbon)),stride:2,fields:[['corner',2,0]]};
    const T = {trail:shape(star,[strip,stars_]),point:shape(star,[corner,stars_])};
    const said = []; { const box = ([a,b,c,d]) => [a/1024,b/200,c/1024,d/200]; for (const [r,a,f,...b] of root.towerStars.names) said.push(r,a,f < 5 ? 12.5 : 11,0,...box(b),f); root.towerStars.called.forEach(([i,...b],n) => said.push(heaven.stars[4*i],heaven.stars[4*i+1],n === 2 ? 17 : 15,0,...box(b),100+n)); }
    const NAMES = said.length/9, nameShape = shape(names,[corner,{buffer:store(new Float32Array(said)),stride:9,fields:[['spot',4,0],['piece',4,4],['when',1,8]],each:true}]);
    const LINES = heaven.pieces.length/9, lineShape = shape(line,[{buffer:store(new Float32Array([0,-1,1,-1,0,1,1,1])),stride:2,fields:[['corner',2,0]]},{buffer:store(heaven.pieces),stride:9,fields:[['ends',4,0],['piece',4,4],['last',1,8]],each:true}]);
    const engraved = art.figures && root.towerFigures ? program('figure',SH.figureV,SH.figureF) : null, FIGURES = root.towerFigures?.length || 0;     // only when they are there
    const figureShape = engraved && shape(engraved,[corner,{buffer:store(new Float32Array(root.towerFigures.flat())),stride:13,fields:[['which',1,0],['piece',4,1],['frame',4,5],['side',2,9],['start',2,11]],each:true}]);
    const snowing = []; { let s = 11; const r = () => (s = s*16807%2147483647)/2147483647; for (let i = 0; i < 4*1000; i++) snowing.push(r()); }
    const F = shape(flake,[corner,{buffer:store(new Float32Array(snowing)),stride:4,fields:[['flake',4,0]],each:true}]);
    const cards = {}; let slot = 0;
    { const n = 32, d = new Uint8Array(n*n*n*4); let s = 7; for (let i = 0; i < d.length; i++) { s = s*16807%2147483647; d[i] = s >> 11 & 255; } gl.activeTexture(gl.TEXTURE0+14); gl.bindTexture(gl.TEXTURE_3D,gl.createTexture()); gl.pixelStorei(gl.UNPACK_ALIGNMENT,1); gl.texImage3D(gl.TEXTURE_3D,0,gl.RGBA8,n,n,n,0,gl.RGBA,gl.UNSIGNED_BYTE,d); for (const k of [gl.TEXTURE_MIN_FILTER,gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_3D,k,gl.LINEAR); for (const k of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T,gl.TEXTURE_WRAP_R]) gl.texParameteri(gl.TEXTURE_3D,k,gl.REPEAT); cards.chance = 14; } for (const name of ['air','cuts','worn','world','land','roofs','milky','names','color','own','form','boards','matte','letter','clouds',...(engraved ? ['figures'] : [])]) { if (slot === 14) slot = 17; cards[name] = slot; await tools.texture(gl,art[name],slot++,name); await rest(); }
    for (const [name,slot] of [['pages',18],['shade',19]]) if (art[name]) { cards[name] = slot; await tools.texture(gl,art[name],slot,name); await rest(); }
    if (!art.shade) { cards.shade = 19; gl.activeTexture(gl.TEXTURE0+19); gl.bindTexture(gl.TEXTURE_2D,gl.createTexture()); gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,1,1,0,gl.RGBA,gl.UNSIGNED_BYTE,new Uint8Array([255,255,255,255])); gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR); }
    for (const {p,u} of Object.values(S)) { gl.useProgram(p); for (const [name,slot] of Object.entries(cards)) if (u[name]) gl.uniform1i(u[name],slot); }
    // one picture. s: {s, time, spring, swept, layout, spark:{x,y,depth,power,star}, wide, high (points), dots, nudge:[x,y] (points)}
    function draw(s) {
        let cam = eye(s.s,s.layout); const {layout,dots} = s, [over,above,width,height] = s.frame || [0,0,layout.width,layout.height], q = old(s.s), m = moves(s.s,s.time,s.spring), calm = layout.calm || [-999,-999,-998,-998];
        cam.cx += over; cam.cy += above;                                           // frame: how much more than the window is wanted at the left and above, and the whole size (for the pictures that stand in)
        const lit = cam; if (s.hold !== undefined) cam = eye(s.hold,layout);      // hold: look from another moment, to see what the light alone does
        const [jx,jy] = s.nudge || [0,0], lens = [2*cam.f/width,2*cam.f/height,2*(cam.cx+jx/dots)/width-1,1-2*(cam.cy+jy/dots)/height], tilt = [cos(cam.pitch),sin(cam.pitch)];
        const tip = LAMP, tipAt = project(cam,tip), pose = root.globePose(m.spin,m.lean), out = {cam,tip:tipAt,moves:m,sheet:cam.back > 0 ? easel(cam,EDGE) : null};
        const sp = s.spark || {power:0}, beyond = [tip[0]*1.7,tip[1]*1.7,.06], at = sp.star > .999 || !('x' in sp) ? beyond : (() => { const f = unproject(lit,sp.x,sp.y,sp.depth), t = beyond, k = sp.star || 0; return f.map((v,i) => mix(v,t[i],k)); })();
        const power = [m.dawn*(s.day ?? 1),1.25*m.dawn*(s.day ?? 1),3.98*(sp.power ?? 1)*(1+1.1*(sp.star || 0)),s.gain ?? 1], moon = [.50,.62,-.72].map(v => v/hypot(.50,.62,-.72));
        // The chart is laid again for the eye that the hand has moved a little.
        const chart = map(s.s,layout,s.time,cam);
        // When the star leaves, everything that pointed to it goes with it: the Bear, the line, the net, and the turning of the night.
        if (s.pole < 1 && s.s > 3) { chart.lines *= s.pole; chart.lead *= s.pole; chart.net[1] *= s.pole; chart.arc *= s.pole; }
        // The hand moves the eye, and the globe stands nearer than the stars: they stay with the hills. The axis runs parallel to the look at the pole star, wherever the eye is.
        const back = turnBack(chart.m); chart.height_ = height;
        out.chart = chart; const ball = project(cam,[0,0,0]), horizon = cam.cy-cam.f*tan(-cam.pitch), words = max(quiet_(s.s),s.words || 0)*(1-smooth(4.34,4.84,s.s));      // how far it has grown quiet behind the words
        const shake = [2*jx/s.wide,-2*jy/s.high], common = ({p,u}) => { gl.useProgram(p); if (u.shake) gl.uniform2fv(u.shake,shake); if (u.eye) gl.uniform3fv(u.eye,cam.eye); if (u.tilt) gl.uniform2fv(u.tilt,tilt); if (u.lens) gl.uniform4fv(u.lens,lens); if (u.power) gl.uniform4fv(u.power,power); if (u.dawn) gl.uniform1f(u.dawn,m.dawn*(s.day ?? 1)); if (u.calm) gl.uniform4fv(u.calm,calm); if (u.dots) gl.uniform1f(u.dots,dots); if (u.high) gl.uniform1f(u.high,s.high); if (u.view) gl.uniform2f(u.view,width,height);
            if (u.shy) gl.uniform1f(u.shy,sp.star || 0); if (u.spark) gl.uniform3fv(u.spark,at); if (u.moon) gl.uniform3fv(u.moon,moon); if (u.chart) gl.uniform4f(u.chart,chart.x,chart.y,chart.k,chart.turn); if (u.dome) gl.uniformMatrix3fv(u.dome,false,chart.m); if (u.back) gl.uniformMatrix3fv(u.back,false,back); if (u.hush) gl.uniform1f(u.hush,words); if (u.disc) gl.uniform1f(u.disc,chart.rim[1]*smooth(.2,.9,chart.rim[0])); if (u.ball) gl.uniform4f(u.ball,ball[0],ball[1],cam.f/max(.1,ball[2]),mix(1,.30,smooth(3.5,3.95,s.s))); if (u.ground) gl.uniform2f(u.ground,horizon-.055*cam.f,horizon-.012*cam.f); if (u.bandA) { gl.uniform4fv(u.bandA,pose.bandA); gl.uniform4fv(u.bandB,pose.bandB); } return u; };
        gl.viewport(0,0,s.wide,s.high); gl.depthMask(true); gl.clearColor(7/255,8/255,11/255,1); gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT); s.cull === false ? gl.disable(gl.CULL_FACE) : gl.enable(gl.CULL_FACE); gl.cullFace(gl.BACK); gl.frontFace(gl.CCW);
        // What stands outside of the picture costs nothing, not even a program. While the picture moves the nets are thinner; lighter: also hand by hand, and the globe too.
        const [la,lb,lc,ld] = lens, [cs,sn] = tilt, e = cam.eye, slope = [hypot(la,lc-1),hypot(la,lc+1),hypot(lb,ld-1),hypot(lb,ld+1)];
        const out_ = (B,i,mid,wide) => { const x = max(mid-wide,min(mid+wide,B[i]))-e[0], u = B[i+1]-e[1], v = B[i+2]-e[2], r = B[i+3]+(wide < 1e9 ? .24 : .01), y = u*cs+v*sn, z = -v*cs+u*sn, X = lc*z+la*x, Y = ld*z+lb*y; return z < -r || X-z > r*slope[0] || -X-z > r*slope[1] || Y-z > r*slope[2] || -Y-z > r*slope[3]; };
        const put = (from, n) => gl.drawElements(gl.TRIANGLES,n,gl.UNSIGNED_INT,4*from);
        function piece(o, set, mid = 0, wide = 9e9) {
            if (s.only ? s.only !== o.name : out_(o.ball,0,mid,wide)) return; const u = common(o.prog); set?.(u); gl.bindVertexArray(o.vao);
            if (!s.thin) return put(o.at,o.count); if (!s.lighter) return put(o.thinAt,o.thinCount);
            let from = -1; const N = o.balls.length/4, flush = n => { if (from >= 0) put(o.thinAt+from*o.hand,min(o.thinCount,n*o.hand)-from*o.hand); from = -1; }; for (let n = 0; n < N; n++) if (out_(o.balls,4*n,mid,wide)) flush(n); else if (from < 0) from = n; flush(N);
        }
        // first what stands in front, so that nothing is painted twice
        gl.enable(gl.DEPTH_TEST); gl.depthFunc(gl.LEQUAL); gl.disable(gl.BLEND);
        if (cam.away < .7) for (const o of [G.brass,G.frost]) { if (s.only && s.only !== o.name) continue; const u = common(o.prog); gl.uniformMatrix3fv(u.turn,false,pose.turn); if (cam.back > .1 && u.spark) { const w = smooth(.12,.34,cam.back); gl.uniform3fv(u.spark,[mix(at[0],beyond[0],w),mix(at[1],beyond[1],w),mix(at[2],.5,w)]); gl.uniform4f(u.power,power[0],power[1],power[2]*mix(1,.62,w),power[3]); } gl.bindVertexArray(o.vao); s.thin && (s.lighter || cam.back > .22) || cam.back > .5 ? put(o.thinAt,o.thinCount) : put(o.at,o.count); }
        if (cam.away < .8) {
            const {win,parts} = build(layout.window), deg = PI/180, set = u => { if (u.range) gl.uniform1f(u.range,art.sillRange); if (u.open) gl.uniform4f(u.open,win.left,win.right,win.low,win.r2); if (u.vault) gl.uniform3f(u.vault,win.r1,cos(win.a1*deg),sin(win.a1*deg)); if (u.plank) { const {h,z,grain} = layout.desk, k = lit.f/h/grain; gl.uniform4f(u.plank,(lit.cx0-layout.seal[0])/grain,(lit.cy0-layout.seal[1])/grain-z*k,k,k); } if (u.head) gl.uniform4f(u.head,win.mid,win.H+.40,win.tall,win.rise); };
            const up = .62*smooth(.0,.34,s.s)*(1-.95*smooth(.60,.95,cam.back)), // An upright window is half full of bare planks. The spark's light is off them before the eye goes on, or they would be seen to slide.
                hush = s.layout.height > s.layout.width ? smooth(.63,.735,cam.gone)*(1-smooth(.88,.99,cam.back)) : 0,
                low = u => gl.uniform4f(u.power,power[0]*max(up,.34*smooth(.5,.9,cam.back)),power[1]*up,power[2]*mix(1,11,s.candle || 0)*(1-.985*hush)*(1-(sp.star || 0)),power[3]);
            if (things && (s.only ? s.only === 'study' : !out_(things.ball,0,0,9e9))) { const u = common(things.prog); set(u); low(u); gl.bindVertexArray(things.vao); gl.drawElements(gl.TRIANGLES,things.solid,gl.UNSIGNED_SHORT,0); }
            piece(L,set,win.mid,win.H+1.26); for (const k of ['column','table','wall','head']) piece(parts[k],k !== 'table' ? u => { set(u); gl.uniform4f(u.power,power[0],power[1],power[2]*(1-.9*(sp.star || 0)),power[3]); } : u => { set(u); if (u.card) { const [X,Y,Z] = inRoom(EDGE[0],EDGE[1]), [X1,Y1] = inRoom(EDGE[2],EDGE[3]); gl.uniform4f(u.card,X,Y,1/(X1-X),1/(Y-Y1)); gl.uniform1f(u.easel,cam.back > 0 ? Z : 0); } low(u); });
            if (things && things.glass && (s.only ? s.only === 'study' : !out_(things.ball,0,0,9e9))) { const u = common(things.prog); set(u); low(u); gl.bindVertexArray(things.vao); gl.depthMask(false); gl.enable(gl.BLEND); gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA); gl.drawElements(gl.TRIANGLES,things.glass,gl.UNSIGNED_SHORT,2*things.solid); gl.disable(gl.BLEND); gl.depthMask(true); }
        }
        gl.disable(gl.CULL_FACE);
        gl.depthMask(false);
        { const u = common(sky), rim = layout.sky.rim; gl.uniform4f(u.plan,chart.net[0],chart.net[1]*(s.day ?? 1),chart.milky,words); gl.uniform4f(u.rim,rim[0],rim[1],chart.rim[0],chart.rim[0] > 0 ? chart.rim[1]*(s.day ?? 1) : 0); gl.bindVertexArray(Q.sky); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); }
        gl.enable(gl.BLEND); gl.blendFunc(gl.ONE,gl.ONE);
        const big = width < height ? max(.92,width/520) : max(.66,min(width,1.6*height)/1250 < 1 ? .4+.6*min(width,1.6*height)/1250 : min(width,1.6*height)/1250);
        if (chart.limit > -1.4 && (s.day ?? 1) > .01) {
            const u = common(star); gl.uniform4f(u.go,chart.arc+(s.swept || 0),chart.limit*(s.day ?? 1)-3*(1-(s.day ?? 1)),s.time,0); gl.uniform1f(u.size,big*mix(1,1.5,smooth(1.2,3,chart.k/layout.sky.far[2])));
            if (abs(chart.arc+(s.swept || 0)) > .002) { gl.uniform1f(u.trail,1); gl.bindVertexArray(T.trail); gl.drawArraysInstanced(gl.TRIANGLE_STRIP,0,2*N+2,COUNT); }
            gl.uniform1f(u.trail,0); gl.bindVertexArray(T.point); gl.drawArraysInstanced(gl.TRIANGLE_STRIP,0,4,COUNT);
            if (engraved && chart.grown[0] > 0 && chart.figures > .004) { const u = common(engraved); gl.uniform1fv(u.grown,chart.grown); gl.uniform1f(u.strength,chart.figures*(s.day ?? 1)); gl.uniform1f(u.focus,chart.focus); gl.bindVertexArray(figureShape); gl.drawArraysInstanced(gl.TRIANGLE_STRIP,0,4,FIGURES); }
            if (chart.grown[0] > 0 && chart.lines > .004) { const u = common(line); gl.uniform1fv(u.grown,chart.grown); gl.uniform1f(u.size,big*mix(1.06,1.4,smooth(1.2,3,chart.k/layout.sky.far[2]))); gl.uniform1f(u.strength,1.12*chart.lines*(s.day ?? 1)); gl.uniform1f(u.focus,chart.focus); gl.bindVertexArray(lineShape); gl.drawArraysInstanced(gl.TRIANGLE_STRIP,0,4,LINES); }
        }
        if (chart.point > 0 && chart.lead > .004) {      // Merak, Dubhe, and on
            const at = i => spot(chart,heaven.stars[4*i],heaven.stars[4*i+1]), M = at(heaven.merak), D = at(heaven.dubhe), P = [chart.x,chart.y], u = common(lead), one = hypot(D[0]-M[0],D[1]-M[1]), all = hypot(P[0]-D[0],P[1]-D[1]);
            const strokes = [[M,D,one*min(1,chart.point/.28),1e6],[D,P,(all-5*big)*clamp((chart.point-.30)/.70),all/5]]; gl.uniform1f(u.size,big); gl.uniform2f(u.view,width,height); gl.bindVertexArray(Q.lead);
            for (const [a,b,drawn,mark] of strokes) if (drawn > 1) { gl.uniform4f(u.lead,...a,...b); gl.uniform4f(u.marks,0,mark,drawn,chart.lead); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); }
        }
        if (chart.names[0]+chart.names[1]+chart.names[3] > .004) { const u = common(names); gl.uniform1f(u.size,big); gl.uniform4f(u.shown,...chart.names); gl.bindVertexArray(nameShape); gl.drawArraysInstanced(gl.TRIANGLE_STRIP,0,4,NAMES); }
        gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
        // The country far away, and the roofs of the cathedral nearer: valley/valley.py and valley/roofs.py, drawn for the eye at the window. left, top, width, height in tangents, 0 is the sphere and the horizon.
        const u = common(plate); gl.bindVertexArray(Q.plate);
        gl.uniform4f(u.frame,-1.58,.30,2.22,-.60);
        gl.uniform1i(u.plate,cards.land); gl.uniform1f(u.far,1000); gl.uniform1f(u.fold,1); gl.uniform2f(u.wide,-1,2); gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
        gl.uniform4f(u.frame,-1.62,.20,2.28,-.54); gl.uniform1i(u.plate,cards.roofs); gl.uniform1f(u.far,22); gl.uniform1f(u.fold,0); gl.uniform2f(u.wide,0,1); gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
        gl.blendFunc(gl.ONE,gl.ONE);
        // The flakes are not part of the picture that several frames make together, or each would leave a scratch. They go into its fourth channel, and the last pass lays them over it.
        gl.colorMask(false,false,false,true); gl.clearColor(0,0,0,0); gl.clear(gl.COLOR_BUFFER_BIT);
        if (s.flakes !== false) { const u = common(flake); gl.uniform1f(u.now,s.time+100); gl.uniform1f(u.size,dots); gl.uniform2f(u.view,s.wide,s.high); gl.bindVertexArray(F); gl.drawArraysInstanced(gl.TRIANGLE_STRIP,0,4,1000); } gl.colorMask(true,true,true,false);
        // Polaris itself stands two thirds of a degree beside the pole: the glow lies on the star, and moves over to the pole while the tip of the axis comes to meet it.
        const north = (sp.north || 0)*(s.day ?? 1), own = spot(chart,heaven.stars[4*heaven.polaris],heaven.stars[4*heaven.polaris+1]), to = smooth(3.14,3.34,s.s), at_ = north > 0 && cam.away ? [mix(own[0],chart.x,to),mix(own[1],chart.y,to)] : [chart.x,chart.y], glow = max(north,s.s > .98 && s.s < 3.4 ? 0 : (sp.star || 0)*(1-(sp.inside || 0))*(s.day ?? 1)), wide_ = .36*.5*cam.f/5.5*1.9;
        // The spark inside the globe, and a few smaller ones behind it while it moves. What stands in front of them covers them, and lets their light by on either side.
        if (sp.inside > .004) {
            const u = common(glint), dot = (p,size,much) => { gl.uniform4f(u.home,...unproject(lit,p.x,p.y,p.deep),1); gl.uniform4f(u.spot,0,0,size,much); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); }, girth = p => wide_*mix(2.3*clamp(5.5/p.deep,.5,1.3),1,p.star || 0), lit_ = mix(1.7,1,sp.star || 0);
            gl.enable(gl.DEPTH_TEST); gl.depthFunc(gl.LEQUAL); gl.bindVertexArray(Q.glint);
            const run = s.swift || 0, stir = min(1,abs(run)*1.5)*(1-(sp.star || 0)); if (stir > .02) for (let n = 1; n < 6; n++) { const p = light(s.s-Math.sign(run)*n*min(.011,.0035+.012*abs(run)),s.layout,heaven,chart); if (p.inside && p.deep) dot(p,girth(p)*(.62-.07*n),sp.inside*p.inside*stir*(.62-.1*n)); }
            dot(sp,girth(sp),sp.inside*lit_*(s.day ?? 1)); gl.uniform4f(u.home,0,0,0,0); gl.disable(gl.DEPTH_TEST);
            // The air round it is bright, too: that much of it is seen past the rings and round the edge of the earth.
            const air = .30*(1-(sp.star || 0)); if (air > .01) { gl.uniform4f(u.spot,sp.x,sp.y,1.35*girth(sp),sp.inside*air); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); }
        }
        if (sp.pen > .004) { const u = common(glint), far = smooth(1.0,1.75,s.s); gl.disable(gl.DEPTH_TEST); gl.uniform4f(u.spot,s.s < 1 ? tipAt[0] : sp.x,s.s < 1 ? tipAt[1] : sp.y,mix(wide_,27*big,far),mix(1,.74,far)*sp.pen); gl.bindVertexArray(Q.glint); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); }
        if (glow > .004) { const u = common(glint); gl.disable(gl.DEPTH_TEST); gl.uniform4f(u.spot,at_[0],at_[1],wide_,glow); gl.bindVertexArray(Q.glint); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); }
        gl.disable(gl.BLEND); gl.depthMask(true); gl.colorMask(true,true,true,true); gl.bindVertexArray(null);
        out.spark = at; return out;
    }
    // What the lens makes of it. one: the picture just drawn, with smaller ones of itself; o: what draw gave back; k: points to a css px.
    const lensed = art.unlit ? program('finish',SH.finishV,SH.finishF) : null, lensShape = lensed && shape(lensed,[corner]);
    if (lensed) { await tools.texture(gl,art.unlit,16,'unlit'); gl.useProgram(lensed.p); gl.uniform1i(lensed.u.unlit,16); gl.uniform1i(lensed.u.matte,cards.matte); gl.uniform1i(lensed.u.one,15); }
    function lens(o, s, one, w, h, k, W = w, H = h) {
        const {cam,sheet} = o, t = cam.back, u = lensed.u, near = cam.eye[2]-EASEL, pull = smooth(.60,.93,t), focus = mix(mix(1/cam.eye[2],1/max(cam.eye[2]-6.7,.8),smooth(.32,.47,t)),1/max(near,.5),pull)      /* from the window to the sheet with the year, while the light goes over it, and on to the mask */, {width,height} = s.layout, sp = s.spark; gl.disable(gl.DEPTH_TEST); gl.disable(gl.BLEND); gl.useProgram(lensed.p); gl.activeTexture(gl.TEXTURE15); gl.bindTexture(gl.TEXTURE_2D,one); gl.generateMipmap(gl.TEXTURE_2D); gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.uniform4f(u.pane,w,h,k,s.layout.mask.k/.698); gl.uniform2f(u.whole,W,H); gl.uniform4f(u.see,cam.f,cam.cx,cam.cy,cam.eye[1]-DESK); gl.uniform2f(u.tilt,cos(cam.pitch),sin(cam.pitch)); gl.uniform4f(u.stand,cam.eye[2],focus,.068*min(height,width*.62)*mix(.42,1,smooth(.46,.74,t)),near); gl.uniform4f(u.spark,sp.x,sp.y,sp.depth,sp.own || 0);
        gl.uniform1f(u.phase,s.phase || 0); gl.uniform4f(u.film_,near > .35 && !s.bare ? 1 : 0,smooth(.66,.90,t),.38*smooth(.75,1,t),width-.65*1672*s.layout.mask.k); gl.uniformMatrix3fv(u.sheet,false,near > .35 ? sheet : [1,0,0,0,1,0,0,0,1]); gl.bindVertexArray(lensShape); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); gl.bindVertexArray(null); gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
    }
    return {draw,lens:lensed && lens,programs:S,heaven};
}
// The way up from the letter: over the planks, up the front of the parapet, over its edge to the foot of the globe, and in front of the rings to the tip.
const UP = (x, z) => [[.06,x,-2.55,z-.22],[.14,x*.95,-2.61,Math.min(2.86,z-.40)],[.22,x*.85-.02,-2.60,Math.min(2.38,z-.60)],[.27,x*.5-.09,-2.49,Math.min(1.90,z-.80)],[.30,-.19,-2.18,1.60],[.335,-.22,-1.66,1.48],[.365,-.26,-1.40,1.38],[.40,-.31,-1.26,1.22],[.44,-.26,-1.0,1.27],[.475,-.17,-.50,1.33]];
// The way out of the window: off the tip, down under the arch where it warms the stone from below, out through the middle of the opening, and only then up.
// Places in the room, so that the light on the stone and the stone in front of it are right by themselves.
const OUT = [[1.06,.63,1.30,-.38],[1.10,.35,1.67,-1.05],[1.14,-.04,2.14,-2.2],[1.18,-.54,2.93,-4.5],[1.22,-.98,4.03,-7.6],[1.26,-1.18,5.26,-10.6],[1.36,-1.25,7.2,-14.2]];
// The way back to the candle, by how far the eye has come back.
const LOW = .285, HOME = [[.22,.62,.90,1.55],[.33,.10,-.45,3.0],[.45,-.95,-1.72,4.75],[.54,-1.50,-2.22,6.05],[.62,-1.05,-2.36,6.95],[.69,-.42,-2.34,7.55],[.75,.12,-2.12,8.35],[.82,.62,-1.62,9.75],[.90,1.20,-1.05,11.3]], WICK = [1567,826];
// SIGHT: when the light goes along the axis, from and to, and how far before the middle it goes in.
const SIGHT = [.50,.82,1.05], along = w => { const p = pole(LEAN).map(v => v/root.globeWay.TIP*w); p[2] -= .34*exp(-w*w/.09); return p; };      // and round the back of the earth, which hides it for a moment
// From when to when the light is a part of the room: in front of it, before, it is drawn over the picture (passage.js).
const within = s => smooth(.405,.465,s);
// The spark: from the seal through the globe along its axis to the pole star, up into the sky where it draws, home again, and at last to the candle.
function light(s, layout, heaven, chart) {
    const {height} = layout, tip = LAMP, rest = project(camera(REST,layout),tip), cam = eye(s,layout), bend = (a,b,c,t) => [0,1].map(n => (1-t)*(1-t)*a[n]+2*t*(1-t)*b[n]+t*t*c[n]);
    if (s < SIGHT[0]) {
        const foot = along(-SIGHT[2]), [x,z] = layout.desk.seal, y = DESK, q = project(cam,key(max(-.2,s),[[-.2,x,y+.02,z],[-.1,x,y+.12,z-.02],[.0,x+.01,y+.38,z-.14],...UP(x,z),[SIGHT[0],...foot]]));
        // The look comes up while the light goes to the foot of the globe. In the window that is one shallow bow to the near end of the axis, not a fall and a climb.
        if (s > LOW) { const a = light(LOW,layout), to = project(cam,foot), over = smooth(LOW,LOW+.09,s), p = bend([a.x,a.y],[mix(a.x,to[0],.36),max(a.y,to[1])+.24*height],to,smooth(LOW,SIGHT[0],s)); q[0] = mix(q[0],p[0],over); q[1] = mix(q[1],p[1],over); }
        return {x:q[0],y:q[1],depth:q[2],deep:q[2],inside:within(s),power:smooth(-.21,-.12,s),star:0};
    }
    // In between the rings, along the axis from its near end to the far one, and on in the same line, out of the window, to where the pole star stands. seen: how much of that line, as the eye sees it.
    if (s < SIGHT[1]) {
        const g = smooth(SIGHT[0],SIGHT[1],s), a = -.9515*SIGHT[2]/(5.5-.9515*SIGHT[2]), seen = mix(a,1,g), w = 5.5*seen/(.9515*max(.012,1-seen)), q = project(cam,along(w)), last = smooth(.93,1,g);
        return {x:mix(q[0],rest[0],last),y:mix(q[1],rest[1],last),depth:mix(min(q[2],7.2),5.44,smooth(.55,1,g)),deep:min(q[2],60),inside:1,power:1,star:smooth(.80,1,g)};
    }
    if (s < 1.0) return {x:rest[0],y:rest[1],depth:5.44,deep:60,inside:1,power:1,star:1,pen:0};
    if (s < WAY.home[1]) {
        const draws = heaven ? pen(max(s,WAY.draw+.0001),heaven,{...chart,height_:height}) : [rest[0],rest[1]], near = smooth(3.46,WAY.home[1],s), over = smooth(1.22,WAY.draw,s), far = smooth(.96,1.85,s)*10.56+5.44; let p = draws, depth = mix(far,5.44,near);
        if (over < 1) { const q = project(cam,s < OUT.at(-1)[0] ? key(s,[[1,tip[0],tip[1],.06],...OUT]) : OUT.at(-1).slice(1)); p = [mix(q[0],draws[0],over),mix(q[1],draws[1],over)]; depth = mix(q[2],far,over); }
        return {x:p[0],y:p[1],depth,power:max(1-smooth(1.15,1.6,s),near),star:s > 3.4 ? near : 0,pen:1-smooth(3.06,3.16,s),north:smooth(3.06,3.16,s)};
    }
    if (s < WAY.back) return {x:rest[0],y:rest[1],depth:5.44,power:1,star:1,north:smooth(CUT[1],CUT[1]+.3,s)};
    // Off the tip, in front of the rings into the room, low over the planks, behind the mask, and up to the wick.
    const t = cam.gone, q = project(cam,key(t,[[0,tip[0],tip[1],.06],[.10,tip[0],tip[1],.06],...HOME,[.97,...inRoom(...WICK)]]));
    return {x:q[0],y:q[1],depth:q[2]+.28*smooth(.90,.97,t),power:1,star:0,own:smooth(.03,.12,t)*(1-smooth(.975,1,t)),bare:smooth(.975,1,t),north:1-smooth(.0,.16,t)};
}
// The sheet with the mask as the eye sees it: from css px to its own measure, 0 to 1 across and down (a matrix by columns).
const easel = (cam, box) => root.skyMap.turnBack(board(cam,box));
// and from that measure to css px
function board(cam, [a,b,c,d]) {
    const o = project_(cam,inRoom(a,b)), x = project_(cam,inRoom(c,b)), y = project_(cam,inRoom(a,d)), m = [...x.map((v,i) => v-o[i]),...y.map((v,i) => v-o[i]),...o]; return m;
}
function project_(cam, p) { const dx = p[0]-cam.eye[0], dy = p[1]-cam.eye[1], dz = p[2]-cam.eye[2], c = cos(cam.pitch), s = sin(cam.pitch), y = dy*c+dz*s, z = -dz*c+dy*s; return [cam.cx*z+cam.f*dx,cam.cy*z-cam.f*y,z]; }
// How the mask's picture has to lie in the window at a moment, against where it lies at the end (css, three rows by columns).
function carry(s, layout) {
    const [a,b,c,d,e,f,g,h,i] = board(eye(s,layout),EDGE), [j,k,l,m,n,o,p,q,r] = easel(eye(WAY.back+.66,layout),EDGE), t = [a*j+d*k+g*l,b*j+e*k+h*l,c*j+f*k+i*l,a*m+d*n+g*o,b*m+e*n+h*o,c*m+f*n+i*o,a*p+d*q+g*r,b*p+e*q+h*r,c*p+f*q+i*r];
    return t.map(v => v/t[8]);
}
root.towerCore = {carry,create,moves,eye,light,old,WAY,map,pen};
})(typeof window === 'undefined' ? globalThis : window);
// The tower window and the map of the sky, live. What the page needs to know: await prime(), then draw(s, seconds) for every picture.
// s counts screens of scroll since the letter is out (skyMap.WAY says what happens when).
(root => {
'use strict';
const {min,max,abs,hypot,exp,round} = Math, WAY = root.skyMap.WAY, PICTURES = ['air','cuts','worn','world','land','roofs','milky','names','color','own','form','boards','matte','letter','clouds','unlit',...(root.towerFigures ? ['figures'] : [])];
const HALTON = Array.from({length:16},(_,i) => [2,3].map(b => { let f = 1, v = 0, n = i+1; while (n) { f /= b; v += f*(n%b); n = Math.floor(n/b); } return v-.5; }));
const FULL = `#version 300 es
in vec2 corner; out vec2 at; void main(){ at=corner; gl_Position=vec4(corner*2.-1.,0.,1.); }`, COPY = `#version 300 es
precision highp float; in vec2 at; uniform sampler2D one,falls; uniform vec4 part; uniform float grain,keep; out vec4 ink; FILM float g(vec2 v){ return fract(52.9829189*fract(dot(v,vec2(.06711056,.00583715)))); } void main(){ vec3 c=texture(one,at).rgb; if(film.y>0.){ vec2 o=1.35/sheet.xy; c=mix(c,(texture(one,at+o*vec2(1.,0.)).rgb+texture(one,at-o*vec2(1.,0.)).rgb+texture(one,at+o*vec2(0.,1.)).rgb+texture(one,at-o*vec2(0.,1.)).rgb)*.25,.55*corner_(at)*film.y); } float snow=texture(falls,clamp(at*part.xy+part.zw,vec2(.5),part.xy-.5)/vec2(textureSize(falls,0))).a; c+=(1.-c)*vec3(.80,.91,1.)*snow; ink=vec4(finished(c,at)+(g(gl_FragCoord.xy)-.5)*grain/255.,keep); }`,
// The picture may be drawn smaller than the window. Every one is shifted by part of a point, and each place of the large picture takes
// from it what fell closest: while nothing moves the large one grows as sharp as if it had been drawn whole.
GROW = `#version 300 es
precision highp float; in vec2 at; uniform sampler2D one; uniform vec4 part; uniform vec3 way; uniform float dust; out vec4 ink; FILM   // part: size of the small one, its shift; way: how much of it, how far things move, its scale; dust: grain, when it goes straight to the window
float g(vec2 v){ return fract(52.9829189*fract(dot(v,vec2(.06711056,.00583715)))); }
void main(){ vec2 p=at*part.xy+part.zw,c=clamp(floor(p)+.5,vec2(.5),part.xy-.5),d=(p-c)/way.z; vec3 a=texelFetch(one,ivec2(c),0).rgb; vec4 b=texture(one,clamp(p,vec2(.5),part.xy-.5)/vec2(textureSize(one,0))); vec3 k=mix(a,b.rgb,way.y);
  if(dust>0.){ k+=(1.-k)*vec3(.80,.91,1.)*b.a; if(film.y>0.){ vec2 z=vec2(textureSize(one,0)),o=1.35/sheet.xy*part.xy,q=clamp(p,vec2(2.5),part.xy-2.5); k=mix(k,(texture(one,(q+vec2(o.x,0.))/z).rgb+texture(one,(q-vec2(o.x,0.))/z).rgb+texture(one,(q+vec2(0.,o.y))/z).rgb+texture(one,(q-vec2(0.,o.y))/z).rgb)*.25,.55*corner_(at)*film.y); } k=finished(k,at); }
  ink=vec4(k+(g(gl_FragCoord.xy)-.5)*dust/255.,mix(way.x*exp(-1.5*dot(d,d)),way.x,way.y)); }`;
function tower(canvas, {path = '',boards = 'cathedral/boards.webp',mask = 'cathedral/masque-unlit.webp?3',mark = '',sizes,given = () => ({}),most = 4.2e6,lighter = false} = {}) {
    let gl = null, core = null, lay = null, ready = null, lost = false, wide = 0, high = 0, dots = 1, frame = 0, still = 0, clock = 0, before = null, crossed = null, calmed = 0, held = 0, last = null, drawn = 0, stale = true, dry = false, shown_ = [0,1];
    // How much of its full size the picture is drawn at, while it moves and while it rests. Slower machines get fewer points, never fewer pictures.
    // The sky is light work and the room is heavy: each has its own number (far, move), or the way back into the room would begin with the many points that only the sky can bear.
    const FIRST = devicePixelRatio > 1.4 ? .70 : min(1,Math.sqrt(2.1e6/(innerWidth*innerHeight*devicePixelRatio**2))), pace = {move:FIRST,far:FIRST,rest:1}, late = {move:0,far:0,rest:0}, fine = {move:0,far:0,rest:0}, wait = {move:100,far:100,rest:60}, raised = {move:0,far:0,rest:0};
    function judge(kind, ms) {
        if (ms > 220) return; if (ms > (kind === 'rest' ? 42 : 22.8)) { late[kind]++; fine[kind] = 0; } else if (++fine[kind]%12 === 0) late[kind] = max(0,late[kind]-1);
        if (late[kind] > 7) { pace[kind] = max(innerWidth > 1000 && !(devicePixelRatio > 1.4 && kind !== 'rest') ? .6 : .5,pace[kind]*.87); if (raised[kind]) wait[kind] = min(1500,2*wait[kind]); late[kind] = raised[kind] = 0; }
        else if (fine[kind] >= wait[kind] && pace[kind] < 1) { pace[kind] = min(1,pace[kind]*1.07); fine[kind] = 0; raised[kind] = 70; } else if (raised[kind]) raised[kind]--;
    }
    const spring = [0,0,0,0], speed = [0,0,0,0], target = {}; let swift = 0;
    const pause = () => new Promise(done => root.scheduler?.postTask ? root.scheduler.postTask(done,{priority:'user-visible'}) : setTimeout(done));
    // Three files at a time, and none is given up at the first failure: a small server or a weak line drops one now and then.
    let busy = 0; const queue = [], rest = time => new Promise(done => setTimeout(done,time));
    async function load(name, kind) {
        if (busy >= 3) await new Promise(go => queue.push(go)); else busy++;
        try { for (let n = 0;; n++) try { const answer = await fetch((name.endsWith('boards.webp') ? plank : name.endsWith('unlit.webp') ? face : path+name+mark),n ? {cache:'reload'} : {}); if (!answer.ok) throw new Error(name+' '+answer.status); return await answer[kind](); } catch (why) { if (n > 3) throw why; await rest([300,900,2200,4500][n]); } }
        finally { const go = queue.shift(); go ? go() : busy--; }
    }
    // A phone shows the room on some eight hundred points across. There these pictures come at half their size, which is the finest the chip would look at; HALF are numbers, and it makes them smaller itself.
    const phone = !!root.PolarisGL?.phone, SMALL = new Set(phone ? ['land','roofs','color','milky','own','clouds','study-pages','boards'] : []), HALF = new Set(phone ? ['cuts','form'] : []);
    const plank = SMALL.has('boards') ? path+'s/boards.webp'+mark : boards, face = SMALL.has('unlit') ? path+'s/masque-unlit.webp'+mark : mask;
    // The files may come long before the tower is built.
    // A large window gets the country and the roofs half as fine again.
    const broad = !phone && innerWidth > 900 && innerHeight > 560 && !lighter, file = name => (SMALL.has(name) ? 's/' : '')+name+(broad && (name === 'land' || name === 'roofs') ? '-wide' : '')+'.webp';
    let bag = null; const gather = () => bag ||= {pictures:PICTURES.map(name => load(file(name),'blob')),sill:load('sill.bin','arrayBuffer'),carved:load('carved.bin','arrayBuffer').catch(() => null),study:Promise.all([load('study.bin','arrayBuffer'),load(file('study-pages'),'blob'),load('study-shade.webp','blob')]).catch(() => null)};      // without the last three the desk is only empty
    const ahead = () => { const {pictures,sill,carved,study} = gather(); return Promise.all([...pictures,sill,carved,study]).then(() => true,() => { bag = null; return false; }); };
    // Of the large pictures only the files are kept, as they came: from them they are back on the chip in a moment (shed, refill).
    const files = {}, hung = new Map(); let bare = false, filling = null;
    async function picture(name, coming) {
        const blob = await coming; files[name] = blob;
        if (typeof createImageBitmap === 'function') try { return await createImageBitmap(blob,{premultiplyAlpha:'none',colorSpaceConversion:'none'}); } catch {}
        const image = new Image(); image.src = name === 'boards' ? plank : name === 'unlit' ? face : path+file(name)+mark; await image.decode(); return image;
    }
    function mason() {                                      // builds in a worker, or here
        let id = 0; const wait = new Map(); let hand = null;
        try { hand = new Worker(path+'tower-shapes.js'+mark); hand.onmessage = ({data:[n,g,e]}) => { const [yes,no] = wait.get(n); wait.delete(n); g ? yes(g) : no(new Error(e)); }; hand.onerror = e => { e.preventDefault?.(); for (const [,no] of wait.values()) no(new Error('no worker')); wait.clear(); hand = null; }; } catch { hand = null; }
        return {async make(what,...args) { if (hand) try { return await new Promise((yes,no) => { wait.set(++id,[yes,no]); hand.postMessage([id,what,...args]); }); } catch {} await pause(); return root.towerBuild.make(what,...args); },end() { hand?.terminate(); hand = null; }};
    }
    function compile(name, vs, fs) { const p = gl.createProgram(), parts = [[gl.VERTEX_SHADER,vs],[gl.FRAGMENT_SHADER,fs]].map(([k,t]) => { const s = gl.createShader(k); gl.shaderSource(s,t); gl.compileShader(s); gl.attachShader(p,s); return s; }); gl.linkProgram(p); return {p,parts,name}; }
    function check({p,parts,name}) { if (!gl.getProgramParameter(p,gl.LINK_STATUS)) { const why = parts.map(s => gl.getShaderInfoLog(s)).join(' ')+gl.getProgramInfoLog(p); throw new Error(name+': '+why); } parts.forEach(s => gl.deleteShader(s)); return p; }
    let widest = 0, samples = 0, slant = null;                                       // asked once, before the chip has work: the question makes it stop until everything is done
    async function texture(_, image, slot, name) {
        { const most_ = widest ||= gl.getParameter(gl.MAX_TEXTURE_SIZE); if (image.width > most_) { const less = document.createElement('canvas'); less.width = most_; less.height = round(image.height*most_/image.width); less.getContext('2d').drawImage(image,0,0,less.width,less.height); image.close?.(); image = less; } }
        let t = gl.createTexture(); const rough = ['cuts','worn','world','boards'].includes(name), mip = name !== 'air'; gl.activeTexture(gl.TEXTURE0+slot); gl.bindTexture(gl.TEXTURE_2D,t); gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,false); gl.pixelStorei(gl.UNPACK_COLORSPACE_CONVERSION_WEBGL,gl.NONE);
        if (name === 'air') { const sheet = document.createElement('canvas'); sheet.width = image.width; sheet.height = image.height; const pen = sheet.getContext('2d',{willReadFrequently:true}); pen.drawImage(image,0,0); const d = pen.getImageData(0,0,image.width,image.height).data, f = new Float32Array(d.length); for (let i = 0; i < d.length; i++) { const v = d[i]/255; f[i] = i%4 === 3 ? 1 : v*v*sizes.airRange; } gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA16F,image.width,image.height,0,gl.RGBA,gl.FLOAT,f); }
        else { const kind = ['worn','land','roofs','letter','unlit'].includes(name) ? gl.RGBA : gl.RGB; const {width:w,height:h} = image, high = max(64,Math.floor(524288/w));       // in strips, a little in each moment, so that no picture on the page waits for it
            gl.texStorage2D(gl.TEXTURE_2D,mip ? Math.floor(Math.log2(max(w,h)))+1 : 1,kind === gl.RGBA ? gl.RGBA8 : gl.RGB8,w,h);
            for (let y = 0; y < h && !gl.isContextLost(); y += high) { if (y) { await pause(); gl.activeTexture(gl.TEXTURE0+slot); gl.bindTexture(gl.TEXTURE_2D,t); } gl.pixelStorei(gl.UNPACK_SKIP_ROWS,y); gl.texSubImage2D(gl.TEXTURE_2D,0,0,y,w,min(high,h-y),kind,gl.UNSIGNED_BYTE,image); gl.pixelStorei(gl.UNPACK_SKIP_ROWS,0); } }
        // Made smaller once, by the chip itself: between four points a soft look gives exactly their average.
        if (HALF.has(name) && !gl.isContextLost()) { const w = image.width >> 1, h = image.height >> 1, less = gl.createTexture(), ends = [gl.createFramebuffer(),gl.createFramebuffer()]; gl.bindTexture(gl.TEXTURE_2D,less); gl.texStorage2D(gl.TEXTURE_2D,Math.floor(Math.log2(max(w,h)))+1,gl.RGB8,w,h);
            for (const [k,kind,of] of [[0,gl.READ_FRAMEBUFFER,t],[1,gl.DRAW_FRAMEBUFFER,less]]) { gl.bindFramebuffer(kind,ends[k]); gl.framebufferTexture2D(kind,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,of,0); } gl.disable(gl.SCISSOR_TEST); gl.blitFramebuffer(0,0,2*w,2*h,0,0,w,h,gl.COLOR_BUFFER_BIT,gl.LINEAR);
            gl.bindFramebuffer(gl.FRAMEBUFFER,null); ends.forEach(f => gl.deleteFramebuffer(f)); gl.deleteTexture(t); t = less; gl.bindTexture(gl.TEXTURE_2D,t); }
        if (mip) { gl.generateMipmap(gl.TEXTURE_2D); const e = gl.getExtension('EXT_texture_filter_anisotropic'); if (e && name !== 'land') gl.texParameterf(gl.TEXTURE_2D,e.TEXTURE_MAX_ANISOTROPY_EXT,slant ??= min(8,gl.getParameter(e.MAX_TEXTURE_MAX_ANISOTROPY_EXT))); }
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,mip ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR); gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR); gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,rough || name === 'air' ? gl.REPEAT : gl.CLAMP_TO_EDGE); gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,name === 'worn' || name === 'boards' ? gl.REPEAT : gl.CLAMP_TO_EDGE);
        image.close?.(); hung.set(slot,{t,name,from:name === 'pages' || name === 'shade' ? 'study-'+name : name});
    }
    async function make() {
        const options = {antialias:false,alpha:false,depth:false,stencil:false,powerPreference:'high-performance',preserveDrawingBuffer:false}; await root.PolarisGL?.lull?.();
        gl = root.PolarisGL?.context ? root.PolarisGL.context(canvas,options,null,'webgl2') : canvas.getContext('webgl2',options); if (!gl || typeof gl.createVertexArray !== 'function') throw new Error('no webgl2'); { const e = gl.getExtension('EXT_texture_filter_anisotropic'); slant = e ? min(8,gl.getParameter(e.MAX_TEXTURE_MAX_ANISOTROPY_EXT)) : 1; widest = gl.getParameter(gl.MAX_TEXTURE_SIZE); samples = gl.getParameter(gl.MAX_SAMPLES); }
        const hand = mason(), side = canvas.parentElement, size = () => [side.clientWidth || innerWidth,side.clientHeight || innerHeight]; lay = root.towerLayout(...size(),given());
        const SH = root.globeShaders, begun = {}, wants = {}; for (const [name,key = name] of [['sill'],['brass'],['wall'],['column'],['frost'],['sky'],['plate'],['glint'],['flake'],['table'],['head'],['star'],['line'],['names','name'],['lead'],['finish'],['study'],...(root.towerFigures ? [['figure']] : [])]) wants[name] = [key+'V',key+'F'];
        const {pictures,sill:bin,carved,study} = gather(), desk = study.then(async got => got && {study:got[0],pages:await picture('study-pages',got[1]),shade:await picture('study-shade',got[2])}).catch(() => null), loads = Promise.all(PICTURES.map((name,i) => picture(name,pictures[i]))), shapes = Promise.all([hand.make('globe',.5),bin.then(b => hand.make('sill',b)),carved.then(c => hand.make('room',lay.window,c)),carved]);
        const late = gl.getExtension('KHR_parallel_shader_compile'); for (const [name,[v,f]] of Object.entries(wants)) { begun[name] = compile(name,SH[v],SH[f]); await pause(); } begun.copy = compile('copy',FULL,COPY.replace('FILM',SH.FILM)); begun.grow = compile('grow',FULL,GROW.replace('FILM',SH.FILM));
        const [images,[globe,sill,room,cut],upon] = await Promise.all([loads,shapes,desk]).finally(() => { bag = null; hand.end(); });
        if (late) for (let n = 0; n < 900 && !Object.values(begun).every(b => gl.getProgramParameter(b.p,late.COMPLETION_STATUS_KHR)); n++) await new Promise(done => setTimeout(done,12));
        if (gl.isContextLost()) throw new Error('lost');
        const art = {globe,sill,room,carved:cut,sillRange:sizes.sillRange,...upon}; PICTURES.forEach((name,i) => { art[name] = images[i]; });
        const made = await root.towerCore.create(gl,art,{link:(_,v,f,name) => check(begun[name]),texture,rest:pause}); const p = check(begun.copy), w = check(begun.grow); target.grow = {p:w,one:gl.getUniformLocation(w,'one'),part:gl.getUniformLocation(w,'part'),way:gl.getUniformLocation(w,'way'),dust:gl.getUniformLocation(w,'dust'),film:gl.getUniformLocation(w,'film'),sheet:gl.getUniformLocation(w,'sheet')};
        target.copy = {p,one:gl.getUniformLocation(p,'one'),falls:gl.getUniformLocation(p,'falls'),part:gl.getUniformLocation(p,'part'),grain:gl.getUniformLocation(p,'grain'),keep:gl.getUniformLocation(p,'keep'),film:gl.getUniformLocation(p,'film'),sheet:gl.getUniformLocation(p,'sheet')}; const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER,b); gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([0,0,1,0,0,1,1,1]),gl.STATIC_DRAW); for (const [one,q] of [[target.copy,p],[target.grow,w]]) { one.vao = gl.createVertexArray(); gl.bindVertexArray(one.vao); const l = gl.getAttribLocation(q,'corner'); gl.enableVertexAttribArray(l); gl.vertexAttribPointer(l,2,gl.FLOAT,false,0,0); } gl.bindVertexArray(null);
        target.deep = !!(gl.getExtension('EXT_color_buffer_float') || gl.getExtension('EXT_color_buffer_half_float')); core = made; wide = 0; await warm(); return !lost;
    }
    // The graphics card finishes a shader only when it draws with it for the first time, and that can take half a second. So every kind of picture
    // is drawn once, very small and unseen, before anybody gets here: first each stuff for itself. One at a time, and without waiting on the spot.
    async function warm() {
        dry = true;
        for (const [s,only] of [...['sill','brass','wall','column','frost','table','head'].map(k => [.3,k]),[4.6,'study'],[.3],[1.3],[2.62],[3.05],[4.86]]) {
            if (lost || !core) break; draw(s,0,{size:.12,quiet:true,only}); const done = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE,0); gl.flush();
            for (let n = 0; done && n < 500 && !lost; n++) { const now = gl.clientWaitSync(done,0,0); if (now === gl.ALREADY_SIGNALED || now === gl.CONDITION_SATISFIED || now === gl.WAIT_FAILED) break; await rest(8); }
            gl.deleteSync(done); await pause();
        }
        drop(target.tiny,'a','b','d'); target.tiny = null; if (fit()) { shelf('move'); if (FIRST < 1) shelf('rest'); } dry = false; before = crossed = last = null; still = frame = calmed = held = drawn = 0; stale = true;
    }
    // The canvases behind the canvas. The drawing itself has one for motion and one for rest, each just as large as it needs: what stands empty would still be stored and fetched every time.
    const drop = (from, ...keys) => { for (const k of keys) if (from?.[k]) { gl.deleteFramebuffer(from[k].f); from[k].r.forEach(r => gl.deleteRenderbuffer(r)); from[k].t.forEach(t => gl.deleteTexture(t)); from[k] = null; } };
    const plain = (inner,soft,w,h,deep = 1) => { const t = gl.createTexture(); gl.activeTexture(gl.TEXTURE15); gl.bindTexture(gl.TEXTURE_2D,t); gl.texStorage2D(gl.TEXTURE_2D,deep,inner,w,h); gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAX_LEVEL,deep-1); for (const k of [gl.TEXTURE_MIN_FILTER,gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D,k,soft ? gl.LINEAR : gl.NEAREST); for (const k of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D,k,gl.CLAMP_TO_EDGE); const f = gl.createFramebuffer(); gl.bindFramebuffer(gl.FRAMEBUFFER,f); gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,t,0); return {f,t:[t],r:[],ok:gl.checkFramebufferStatus(gl.FRAMEBUFFER) === gl.FRAMEBUFFER_COMPLETE}; };
    function sheet(kind, w, h) {
        const old = target[kind]; if (old && old.w === w && old.h === h) return old; drop(old,'a','b','d');
        const n = min(kind === 'rest' && FIRST < 1 ? 2 : 4,samples ||= gl.getParameter(gl.MAX_SAMPLES)), many = (format) => { const r = gl.createRenderbuffer(); gl.bindRenderbuffer(gl.RENDERBUFFER,r); gl.renderbufferStorageMultisample(gl.RENDERBUFFER,n,format,w,h); return r; };
        const color = many(gl.RGBA8), deep = many(gl.DEPTH_COMPONENT24), f = gl.createFramebuffer(); gl.bindFramebuffer(gl.FRAMEBUFFER,f); gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.RENDERBUFFER,color); gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.DEPTH_ATTACHMENT,gl.RENDERBUFFER,deep);
        return target[kind] = {w,h,a:{f,r:[color,deep],t:[]},b:plain(gl.RGBA8,true,w,h,max(1,min(6,Math.floor(Math.log2(max(w,h))+1)))),d:null};
    }
    // Made once for each size of the window and then kept: a new one in the middle of the way would cost a picture or two.
    const shelf = (kind, w, h) => kind === 'tiny' ? sheet(kind,w,h) : kind === 'rest' && FIRST < 1 ? sheet(kind,wide,high) : sheet('move',max(2,round(wide*FIRST)),max(2,round(high*FIRST)));
    function room(w, h) { drop(target.move,'a','b','d'); drop(target.rest,'a','b','d'); drop(target.tiny,'a','b','d'); target.move = target.rest = target.tiny = null; drop(target,'c'); target.c = target.deep ? plain(gl.RGBA16F,false,w,h) : null; if (target.c && !target.c.ok) { target.deep = false; target.c = null; } still = 0; stale = true; }
    // How large the place is, is told by the browser when it changes. To ask in every picture would have the whole page's styles worked out in the middle of it.
    let roomy = null; const measure = () => { const side = canvas.parentElement; roomy = [side.clientWidth,side.clientHeight]; }; if (root.ResizeObserver) new ResizeObserver(measure).observe(canvas.parentElement); else addEventListener('resize',measure);
    function fit() {
        if (!roomy?.[0] || !roomy[1]) measure(); const [w,h] = roomy; if (!w || !h) return false;
        const ideal = min(devicePixelRatio || 1,2), top = min(ideal,Math.sqrt(most/(w*h))); dots = max(.75,top); const W = round(w*dots), H = round(h*dots);
        if (lay.width !== w || lay.height !== h) { lay = root.towerLayout(w,h,given()); before = null; }
        if (W !== wide || H !== high) { canvas.width = wide = W; canvas.height = high = H; room(W,H); before = null; }
        return true;
    }
    // How far the picture moved since the last one, in points: a few places in the tower and in the sky.
    // The spark counts for a part, too: it moves alone over the desk, and its light must not drag behind it.
    function moved(o, lamp) {
        const {cam,chart,tip,moves} = o, P = root.globeWay.project, at = [P(cam,[1.2,0,0]),P(cam,[lay.window.left,0,-.8]),P(cam,[lay.window.right,2,.6]),[chart.x,chart.y],[chart.x+60*chart.k*Math.sin(chart.turn),chart.y+60*chart.k*Math.cos(chart.turn)],[moves.spin[0]*lay.unit,0],[moves.spin[1]*lay.unit*.7,0],cam.back > 0 ? [.4*lamp.x,.4*lamp.y] : lamp.inside ? [lamp.x,lamp.y] : [0,0]];
        let far = 0; if (before) at.forEach((p,i) => { if (isFinite(p[0]) && (p[2] === undefined || p[2] > .3 && before[i][2] > .3)) far = max(far,hypot(p[0]-before[i][0],p[1]-before[i][1])); }); else far = 1e3; before = at; return far*dots;
    }
    // The finish of the film, 0 (off) to 1: a number for all of it, or {grain,soft,color,edge,night} each for itself.
    function film(one, finish) {
        const v = k => typeof finish === 'number' ? finish : finish[k] || 0; gl.uniform4f(one.film,pace.move < .56 ? 0 : v('grain'),v('soft'),v('color'),v('edge')); gl.uniform4f(one.sheet,wide,high,Math.floor(clock*24)%997,v('night'));
    }
    function draw(s, step, {day = 1,pole = 1,spark,words,candle = 0,finish = 0,quiet = false,size = 0,only,going = false,bare: clear_ = [0,1]} = {}) {
        if (!core || lost || dry && !quiet || !fit()) return null; step = min(.1,max(0,step)+held); held = 0; const now = performance.now(), asleep = calmed > 14 && s === crossed && pole === last?.pole && words === last?.words && day === last?.day && candle === last?.candle;
        // At rest every second picture is enough: nothing there moves faster than a snowflake.
        if (asleep && !quiet && step && last && !last.skipped) { held = step; last.skipped = true; return last; }
        // By the mask nothing in the window moves any more: the picture stays as it is.
        if (!quiet && last?.cam.back >= 1 && s === crossed && candle === last.candle && pole === last.pole && still > 16) { drawn = 0; return last; }
        // While the page goes by in front of a picture that stands still, it is drawn as one that moves: the full sharpness would be paid for just when the scroll needs the chip.
        const kind = asleep && !going ? 'rest' : 'move'; if (step && drawn && !quiet && !(asleep && going)) judge(kind === 'rest' ? kind : last?.gait || kind,now-drawn); drawn = now; if (!quiet) clock += step;
        // The rings are heavy: scrolling gives them a push, they swing past and come to rest.
        const rush = crossed === null || !step ? 0 : max(-3.2,min(3.2,(s-crossed)/step)), push = [2.6,-3.4,4.2,-3.0];
        for (let n = 0; n < 4; n++) for (let i = 0; i < 4; i++) { const k = [9,13,16,20][i], h = step/4; speed[i] += (rush*push[i]-k*spring[i]-1.9*speed[i])*h; spring[i] += speed[i]*h; }
        if (crossed !== null && !quiet) { for (const at of [WAY.touch,WAY.home[1]]) if (crossed < at !== s < at) { const way = s < at ? -1 : 1; speed[0] += 1.4*way; speed[1] -= 1.9*way; speed[2] += 2.3*way; } }
        crossed = s; if (!quiet) swift += (rush-swift)*(1-exp(-11*step));
        const chart = root.skyMap.map(s,lay,clock), lamp = spark || root.towerCore.light(s,lay,core.heaven,chart), view_ = root.towerCore.eye(s,lay); if (pole < 1) lamp.star = (lamp.star || 0)*pole, lamp.north = (lamp.north || 0)*pole, lamp.inside = (lamp.inside || 0)*pole, lamp.power *= .35+.65*pole;
        // lighter: for a computer that has run warm. While it moves in front of the window, half the points, and only the pieces that are in the picture; at rest all of them.
        const light = root.polarisLighter ?? lighter, away = light && kind === 'move' && !quiet ? root.globeWay.smooth(.62,.80,root.towerCore.eye(s,lay).away) : 1;
        const gait = kind === 'move' && view_.away > .8 ? 'far' : kind, part = size || (quiet ? 1 : away < 1 ? min(pace.move,root.globeWay.mix(.5,pace.move,away)) : kind === 'move' ? max(min(.45,pace[gait]),pace[gait]*(root.PolarisGL?.crisp?.() ?? 1)) : pace[gait]), w = max(2,round(wide*part)), h = max(2,round(high*part)), shift = HALTON[frame++%HALTON.length];
        // Only the rows that no sheet of paper covers (passage.js says from where to where, in parts of the height). Rows that come to be seen have no earlier pictures to be mixed with.
        const [top_,low_] = quiet || dry ? [0,1] : clear_, rows = (from,to,W,H) => gl.scissor(0,max(0,Math.floor((1-to)*H)),W,Math.ceil((to-from)*H)+1), had = shown_; shown_ = [top_,low_];
        const {a:raw,b:flat} = shelf(quiet && size ? 'tiny' : part > FIRST+.001 ? 'rest' : 'move',w,h); gl.bindFramebuffer(gl.FRAMEBUFFER,raw.f); gl.enable(gl.SCISSOR_TEST); rows(top_,low_,w,h); const o = core.draw({s,pole,time:clock,spring:quiet ? [0,0,0,0] : spring,layout:lay,spark:lamp,wide:w,high:h,dots:dots*part,day,words,swift,nudge:shift,thin:kind !== 'rest',lighter:light,only,candle}), far = moved(o,lamp); calmed = far < 1.1 ? calmed+1 : 0;
        gl.invalidateFramebuffer(gl.FRAMEBUFFER,[gl.DEPTH_ATTACHMENT]); gl.bindFramebuffer(gl.READ_FRAMEBUFFER,raw.f); gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER,flat.f); gl.blitFramebuffer(0,0,w,h,0,0,w,h,gl.COLOR_BUFFER_BIT,gl.NEAREST); gl.disable(gl.SCISSOR_TEST); gl.invalidateFramebuffer(gl.READ_FRAMEBUFFER,[gl.COLOR_ATTACHMENT0,gl.DEPTH_ATTACHMENT]);
        // On the way back over the table everything goes through the lens once more: what is out of focus, and the mask.
        let seen = flat; if (o.cam.back > 0 && core.lens) { const own = shelf(quiet && size ? 'tiny' : part > FIRST+.001 ? 'rest' : 'move',w,h); seen = own.d ||= plain(gl.RGBA8,true,own.w,own.h); gl.bindFramebuffer(gl.FRAMEBUFFER,seen.f); gl.disable(gl.SCISSOR_TEST); gl.viewport(0,0,w,h); core.lens(o,{layout:lay,spark:lamp,phase:kind === 'rest' ? still*.618034%1 : 0},flat.t[0],w,h,dots*part,own.w,own.h); }
        const {copy,grow} = target; gl.disable(gl.DEPTH_TEST); gl.activeTexture(gl.TEXTURE15); gl.viewport(0,0,wide,high);
        // Several pictures make one without steps. The faster it moves the less of the last ones stays.
        // While it moves fast nothing of the last ones is needed: then it goes straight to the window.
        // So it does while the page goes by: to keep a large picture of many costs as much as a third of the room, and only who stands still can see it.
        const quick = far > 6 || going && !quiet && far > .05; still = quick ? 0 : still+1; const straight = quick || !target.c, fresh = straight || stale ? 1 : max(1/(still+1),min(1,.11+far*.16)), run_ = min(1,max(0,(fresh-.35)*2.2,part < .99 ? .9-.09*still : 0));      // the first few of a rest are smoothed: one alone would show single points along bright rims
        stale = straight; gl.enable(gl.SCISSOR_TEST); if (dry) gl.scissor(0,0,1,1); else rows(top_,low_,wide,high); gl.bindFramebuffer(gl.FRAMEBUFFER,straight ? null : target.c.f); gl.useProgram(grow.p); gl.uniform1f(grow.dust,straight ? 1 : 0); film(grow,finish); gl.bindVertexArray(grow.vao); gl.uniform1i(grow.one,15); gl.uniform4f(grow.part,w,h,shift[0],-shift[1]); gl.uniform3f(grow.way,fresh,run_,part); gl.bindTexture(gl.TEXTURE_2D,seen.t[0]);
        if (fresh < 1 && !dry) for (const [from,to] of [[top_,min(had[0],low_)],[max(had[1],top_),low_]]) if (to > from) { rows(from,to,wide,high); gl.uniform3f(grow.way,1,run_,part); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); gl.uniform3f(grow.way,fresh,run_,part); rows(top_,low_,wide,high); }
        if (fresh < 1) { gl.enable(gl.BLEND); gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ZERO,gl.ONE); } gl.drawArrays(gl.TRIANGLE_STRIP,0,4); gl.disable(gl.BLEND);
        if (!straight) { gl.bindFramebuffer(gl.FRAMEBUFFER,null); gl.useProgram(copy.p); gl.bindVertexArray(copy.vao); gl.uniform1i(copy.one,15); gl.uniform1i(copy.falls,20); gl.uniform4f(copy.part,w,h,shift[0],-shift[1]); gl.activeTexture(gl.TEXTURE0+20); gl.bindTexture(gl.TEXTURE_2D,seen.t[0]); gl.activeTexture(gl.TEXTURE15); gl.bindTexture(gl.TEXTURE_2D,target.c.t[0]); gl.uniform1f(copy.grain,1); film(copy,finish); gl.uniform1f(copy.keep,1); gl.drawArrays(gl.TRIANGLE_STRIP,0,4); } gl.bindVertexArray(null); gl.disable(gl.SCISSOR_TEST);
        o.part = part; o.kind = kind; o.gait = gait; o.pole = pole; o.words = words; o.day = day; o.candle = candle; last = o;
        o.spark_ = lamp; return o;
    }
    canvas.addEventListener('webglcontextlost',e => { e.preventDefault(); lost = true; core = null; ready = null; bare = false; hung.clear(); for (const k of Object.keys(target)) delete target[k]; });
    canvas.addEventListener('webglcontextrestored',() => { lost = false; wide = 0; prime(); });
    const prime = () => ready ||= make().catch(why => { console.warn('The tower stays a picture.',why); core = null; return false; }); // asked again only by again()
    return {prime,ahead,draw,get ready() { return !!core && !lost && !dry; },get layout() { return lay; },get dots() { return dots*(last?.part || 1); },get pace() { return {...pace,kind:last?.kind}; },get heaven() { return core?.heaven; },
        again() { measure(); still = 0; if (lay) lay = {...lay,width:0}; },leave() { if (core && wide > 1) { canvas.width = canvas.height = 1; wide = high = 0; for (const k of ['move','rest','tiny']) { drop(target[k],'a','b','d'); target[k] = null; } drop(target,'c'); drawn = 0; before = null; } },
        // Far from here the pictures go, on the way back they come again, one after the other. Until the last one is there the page shows its still ones.
        get stock() { return !core || lost || filling ? undefined : bare ? false : dry ? undefined : true; },
        shed() {
            if (!core || lost || dry || bare || [...hung.values()].some(o => !files[o.from])) return; bare = dry = true; this.leave();
            for (const [slot,o] of hung) { gl.activeTexture(gl.TEXTURE0+slot); gl.bindTexture(gl.TEXTURE_2D,null); gl.deleteTexture(o.t); } gl.flush();
        },
        refill() {
            if (!bare || filling || lost) return filling; const list = [...hung], next = i => { const c = list[i] && picture(list[i][1].from,files[list[i][1].from]); c?.catch(() => {}); return c; };
            return filling = (async () => {
                let coming = next(0); for (let i = 0; i < list.length; i++) { const image = await coming; coming = next(i+1); if (lost || !core) return; await texture(null,image,list[i][0],list[i][1].name); gl.flush(); await pause(); }
                if (lost || !core) return; bare = dry = false; before = crossed = last = null; still = frame = calmed = held = drawn = 0; stale = true;
            })().catch(why => console.warn('The tower waits for its pictures.',why)).finally(() => { filling = null; });
        },
        // The surfaces again, before anything is drawn on them: one after the other, each in a picture of its own, and each is wiped once, since it is with the first touch that the chip really makes room.
        async wake() {
            const turn = () => new Promise(r => requestAnimationFrame(() => setTimeout(r,30))), fine = () => core && !lost && !dry && wide > 1, wipe = o => { if (!o) return; for (const k of ['a','b']) if (o[k]?.f) { gl.bindFramebuffer(gl.FRAMEBUFFER,o[k].f); gl.clearColor(0,0,0,1); gl.clear(gl.COLOR_BUFFER_BIT|(k === 'a' ? gl.DEPTH_BUFFER_BIT : 0)); } gl.bindFramebuffer(gl.FRAMEBUFFER,null); gl.flush(); };
            if (!core || lost || dry || !fit()) return; await turn(); if (!fine() || drawn) return; wipe(shelf('move')); await turn(); if (!fine() || drawn || FIRST >= 1) return; wipe(shelf('rest'));
        }};
}
root.polarisTower = tower;
})(window);
