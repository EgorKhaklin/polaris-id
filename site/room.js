// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The room behind "Tested and certified": one wall of cut stone, from the certificate down to
// the last thread. Everything on it is built, not painted: the frame, the five windows with
// their shafts and leaded glass, the sixteen keys. The light that flies along the wall
// (passage.js) is its lamp, and what it has lit goes on burning.
// The wall stands in the page: it is drawn a little taller than the window and moves with the
// words, so that stone and words never part, however fast somebody scrolls.
(() => {
    'use strict';
    const {min,max,abs,sin,cos,tan,atan2,hypot,sqrt,exp,floor,ceil,round,PI} = Math;
    const clamp = x => min(1,max(0,x)), ease = x => { x = clamp(x); return x*x*(3-2*x); };

    /* ---- shapes. A corner is 16 numbers: place 3, facing 3, outward 2, horizon 2, sky, window, kind, whether it stands alone, where on the stone 2 ---- */
    const STEP = 16, STONE = 1, WALL = 0, GLASS = 2, GOLD = 3, METAL = 4, IRON = 5, WOOD = 6;
    const shape = () => ({v:[],i:[]});
    const corner = (m,p,n,out = [0,0],rim = [-9,9],sky = 1,pane = 0,kind = STONE,uv = [0,0],lone = 0) => { m.v.push(p[0],p[1],p[2],n[0],n[1],n[2],out[0],out[1],rim[0],rim[1],sky,pane,kind,lone,uv[0],uv[1]); return m.v.length/STEP-1; };
    const quad = (m,a,b,c,d) => m.i.push(a,b,c,a,c,d);
    const unitary = v => { const l = hypot(...v) || 1; return v.map(x => x/l); };
    const add = (a,b) => { const from = a.v.length/STEP; for (const x of b.v) a.v.push(x); for (const x of b.i) a.i.push(x+from); return a; };
    // A molding as a mason draws it: from point to point, straight, round (+) or hollow (-).
    function molding(start,...runs) {
        const rows = [];
        let [a,z] = start, far = 0;
        for (const [b,y,bulge = 0,kind] of runs) {
            const da = b-a, dz = y-z, long = hypot(da,dz), count = bulge ? 9 : 2, row = {kind,list:[]};
            for (let k = 0; k < count; k++) {
                const t = k/(count-1);
                if (!bulge) row.list.push([a+da*t,z+dz*t,-dz/long,da/long,far+long*t]);
                else {
                    // An arc over the chord; the bulge is the tangent of a quarter of its angle.
                    const turn = 4*Math.atan(bulge), r = long/2/sin(turn/2), half = turn*(t-.5), up = r*cos(turn/2);
                    const mx = (a+b)/2+dz/long*up, mz = (z+y)/2-da/long*up, nx = -dz/long, nz = da/long, tx = da/long, tz = dz/long;
                    const sx = sin(half), cx = cos(half), dirx = nx*cx+tx*sx, dirz = nz*cx+tz*sx, sign = bulge > 0 ? 1 : -1;
                    row.list.push([mx+r*dirx,mz+r*dirz,dirx*sign,dirz*sign,far+long*t]);
                }
            }
            far += long; a = b; z = y;
            rows.push(row);
        }
        return rows;
    }
    // How much of the sky and how much of the window every point of a molding sees, and where its horizon lies on either side.
    function survey(rows,{pane,mirror,round:column} = {}) {
        const lines = [];
        for (const {list} of rows) for (let k = 1; k < list.length; k++) lines.push([list[k-1][0],list[k-1][1],list[k][0],list[k][1],0]);
        if (mirror) for (const l of lines.slice()) lines.push([-1-l[0],l[1],-1-l[2],l[3],0]);
        if (pane !== undefined) lines.push([-1,pane,0,pane,1]);
        const rounds = column ? [column,...(mirror ? [[-1-column[0],column[1],column[2]]] : [])] : [];
        const meet = (x,z,dx,dz,own) => {
            let near = 1e9, what = -1;
            for (const [ax,az,bx,bz,kind] of lines) {
                const ex = bx-ax, ez = bz-az, det = dx*ez-dz*ex;
                if (abs(det) < 1e-9) continue;
                const t = ((ax-x)*ez-(az-z)*ex)/det, u = ((ax-x)*dz-(az-z)*dx)/det;
                if (t > 1e-3 && u >= 0 && u <= 1 && t < near) { near = t; what = kind; }
            }
            for (const c of rounds) {
                if (own === c) continue;
                const fx = x-c[0], fz = z-c[1], b = fx*dx+fz*dz, h = b*b-(fx*fx+fz*fz-c[2]*c[2]);
                if (h > 0) { const t = -b-sqrt(h); if (t > 1e-3 && t < near) { near = t; what = 0; } }
            }
            return what;
        };
        return (x,z,nx,nz,own) => {
            const px = x+nx*.0015, pz = z+nz*.0015, base = atan2(nz,nx);
            let sky = 0, seen = 0, all = 0, low = -PI, high = 2*PI;
            for (let k = 0; k < 48; k++) {
                const s = (k+.5)/48*2-1, turn = base+Math.asin(s), what = meet(px,pz,cos(turn),sin(turn),own);
                all++;
                if (what < 0) sky++; else if (what === 1) seen++;
            }
            low = 0; high = PI;
            for (let k = 0; k <= 60; k++) { const t = PI*k/60; if (meet(px,pz,cos(t),sin(t),own) < 0 && cos(t)*nx+sin(t)*nz > -.35) { low = t-.03; break; } if (k === 60) low = high = 1.57; }
            for (let k = 60; k >= 0; k--) { const t = PI*k/60; if (meet(px,pz,cos(t),sin(t),own) < 0 && cos(t)*nx+sin(t)*nz > -.35) { high = t+.03; break; } }
            return [sky/all,seen/all,low,high];
        };
    }
    // A molding drawn along a way. The way gives, for a share of its length and a distance outward: place, outward, length so far.
    function sweep(m,rows,way,count,look,kind = STONE,own) {
        for (const row of rows) {
            const grid = row.list.map(([a,z,na,nz,far]) => {
                const [sky,seen,low,high] = look ? look(a,z,na,nz,own) : [1,0,-9,9], line = [];
                for (let k = 0; k <= count; k++) {
                    const {at,out,run} = way(k/count,a);
                    line.push(corner(m,[at[0],at[1],z],[out[0]*na,out[1]*na,nz],out,[low,high],sky,seen,row.kind ?? kind,[run,far]));
                }
                return line;
            });
            for (let j = 1; j < grid.length; j++) for (let k = 1; k <= count; k++) quad(m,grid[j-1][k-1],grid[j-1][k],grid[j][k],grid[j][k-1]);
        }
    }
    // Something turned: rings along an upright axis at (x,z). leaf lets carved leaves stand out of it.
    function turned(m,x,z,rings,sides = 20,{kind = STONE,sky = .8,pane = 0,leaf,flip = 1,cross = 0} = {}) {
        const grid = rings.map(([r,y],j) => {
            const [ra,ya] = rings[max(0,j-1)], [rb,yb] = rings[min(rings.length-1,j+1)], line = [];
            for (let k = 0; k <= sides; k++) {
                const turn = 2*PI*k/sides, more = leaf ? leaf(turn,y) : 0, R = r+more, slope = [(yb-ya),-(rb-ra)], n = unitary([cos(turn)*slope[0],slope[1],sin(turn)*slope[0]]), s = slope[0] < 0 ? -1 : 1;
                const e = .03, d = leaf ? (leaf(turn+e,y)-leaf(turn-e,y))/(2*e)/max(.01,R) : 0;
                const tilt = unitary([n[0]*s+sin(turn)*d,n[1]*s,n[2]*s-cos(turn)*d]);
                line.push(corner(m,[x+R*cos(turn),y,z+R*sin(turn)],tilt,[flip,0],[-9,9],sky*(.55+.45*clamp(.5+tilt[2]*.8)),pane*clamp(-flip*tilt[0]+.1),kind,[turn*r,y],1));
            }
            return line;
        });
        for (let j = 1; j < grid.length; j++) for (let k = 1; k <= sides; k++) quad(m,grid[j-1][k-1],grid[j-1][k],grid[j][k],grid[j][k-1]);
    }
    function box(m,[x0,x1],[y0,y1],[z0,z1],kind = STONE,sky = .8,bevel = 0) {
        const c = bevel, face = (pts,n) => { const f = pts.map(p => corner(m,p,n,[0,0],[-9,9],sky,0,kind,[p[0]+p[2],p[1]],1)); m.i.push(f[0],f[1],f[2],f[0],f[2],f[3]); };
        const X0 = x0+c, X1 = x1-c, Y0 = y0+c, Y1 = y1-c, Z1 = z1-c;
        face([[X0,Y0,z1],[X1,Y0,z1],[X1,Y1,z1],[X0,Y1,z1]],[0,0,1]);
        face([[X0,Y1,z1],[X1,Y1,z1],[x1,y1,Z1],[x0,y1,Z1]],unitary([0,1,c ? 1 : 0]));
        face([[X0,Y0,z1],[X1,Y0,z1],[x1,y0,Z1],[x0,y0,Z1]],unitary([0,-1,c ? 1 : 0]));
        face([[X0,Y0,z1],[X0,Y1,z1],[x0,y1,Z1],[x0,y0,Z1]],unitary([-1,0,c ? 1 : 0]));
        face([[X1,Y0,z1],[X1,Y1,z1],[x1,y1,Z1],[x1,y0,Z1]],unitary([1,0,c ? 1 : 0]));
        face([[x0,y1,z0],[x1,y1,z0],[x1,y1,Z1],[x0,y1,Z1]],[0,1,0]);
        face([[x0,y0,z0],[x1,y0,z0],[x1,y0,Z1],[x0,y0,Z1]],[0,-1,0]);
        face([[x0,y0,z0],[x0,y1,z0],[x0,y1,Z1],[x0,y0,Z1]],[-1,0,0]);
        face([[x1,y0,z0],[x1,y1,z0],[x1,y1,Z1],[x1,y0,Z1]],[1,0,0]);
    }
    // A wire bent along a line in the plane of the wall.
    function wire(m,points,r,closed,z = 0,kind = METAL,sides = 9) {
        const n = points.length, grid = [];
        for (let k = 0; k < n+(closed ? 1 : 0); k++) {
            const p = points[k%n], a = closed ? points[(k-1+n)%n] : points[max(0,k-1)], b = closed ? points[(k+1)%n] : points[min(n-1,k+1)], d = unitary([b[0]-a[0],b[1]-a[1]]), out = [d[1],-d[0]], line = [];
            for (let j = 0; j <= sides; j++) {
                const t = 2*PI*j/sides, q = [out[0]*cos(t),out[1]*cos(t),sin(t)];
                line.push(corner(m,[p[0]+q[0]*r,p[1]+q[1]*r,z+q[2]*r],q,[0,0],[-9,9],.72+.28*clamp(q[2]+.4),0,kind,[k*.1,j*.1],1));
            }
            grid.push(line);
        }
        for (let j = 1; j < grid.length; j++) for (let k = 1; k <= sides; k++) quad(m,grid[j-1][k-1],grid[j-1][k],grid[j][k],grid[j][k-1]);
    }

    /* ---- one window. The width of its glass is 1, its sill lies at 0 ---- */
    const DEEP = .46, SHAFT = [.232,-.108,.074];
    function lancet(high) {
        const jamb = molding([0,-DEEP],[0,-.405,0,IRON],[.018,-.405],[.072,-.352,.72],[.082,-.338],[.138,-.232,-.42],[.152,-.226],[.152,-.206],[.312,-.206],[.312,-.034],[.346,0,.4]);
        const look = survey(jamb,{pane:-DEEP,mirror:true,round:SHAFT});
        const whole = shape(), parts = shape(), panes = shape();
        const HIGH = (a) => Math.acos(min(1,.5/(1+a)));
        for (const side of [1,-1]) {
            const up = (from,to) => (t,a) => ({at:[side*(.5+a),from+(to-from)*t],out:[side,0],run:from+(to-from)*t});
            const over = (t,a) => { const e = HIGH(a)*t; return {at:[side*(-.5+(1+a)*cos(e)),high+(1+a)*sin(e)],out:[side*cos(e),sin(e)],run:high+e}; };
            sweep(whole,jamb,up(-.06,high),6,look);
            sweep(whole,jamb,over,22,look);
            // The shaft and, over its capital, the roll that goes on from it.
            const [ca,cz,cr] = SHAFT, circle = [{list:Array.from({length:25},(_,k) => { const t = 2*PI*k/24; return [ca+cr*cos(t),cz+cr*sin(t),cos(t),sin(t),cr*t]; })}], own = survey(jamb,{pane:-DEEP,mirror:true});
            sweep(whole,circle,up(.17,high-.2),2,own);
            sweep(whole,circle,over,22,own);
            // Base: plinth, two rolls and a hollow. Capital: ring, bell with leaves, slab.
            const x = side*(.5+ca), stand = {pane:.3,sky:.62,flip:side};
            box(parts,[x-.108,x+.108],[-.05,.09],[cz-.108,cz+.108],STONE,.7,.012);
            turned(parts,x,cz,[[.1,.09],[.106,.1],[.108,.112],[.104,.124],[.094,.13],[.088,.138],[.09,.148],[.094,.154],[.092,.164],[.082,.17],[cr,.176]],24,stand);
            const h = high-.21, leaf = (t,y) => { const u = clamp((y-h-.03)/.13); return .017*u*u*(.5+.5*cos(8*t))+.02*ease((u-.62)/.3)*(1-ease((u-.93)/.07))*max(0,cos(8*t)); };
            turned(parts,x,cz,[[cr,h],[.088,h+.004],[.093,h+.012],[.088,h+.022],[cr+.001,h+.028],[cr,h+.034],[.076,h+.07],[.082,h+.1],[.092,h+.13],[.104,h+.152],[.106,h+.165],[.1,h+.17]],48,{...stand,leaf});
            box(parts,[x-.122,x+.122],[high-.042,high+.006],[cz-.122,cz+.124],STONE,.8,.014);
        }
        // A drip over the arch, that ends in two small carved bosses.
        const drip = molding([.352,0],[.352,.045],[.372,.074,.4],[.41,.088,.3],[.436,.066,.5],[.442,.036,-.5],[.452,0]), brow = shape();
        for (const side of [1,-1]) {
            sweep(brow,drip,(t,a) => { const e = HIGH(a)*t; return {at:[side*(-.5+(1+a)*cos(e)),high+(1+a)*sin(e)],out:[side*cos(e),sin(e)],run:e}; },22,survey(drip));
            turned(brow,side*.902,.02,[[.0,-.1],[.03,-.095],[.055,-.075],[.066,-.045],[.07,-.01],[.064,.02],[.05,.036],[.0,.04]].map(([r,y]) => [r,high+y]),28,{leaf:(t,y) => .008*cos(6*t)*clamp((high+.04-y)*9),sky:.85});
        }
        // The sill leans outward, with a nose and a hollow under it.
        const bank = molding([-.02,-DEEP],[.02,.1],[.046,.128,.42],[.092,.134],[.15,.066,-.45],[.166,.062],[.176,.02],[.2,0]), under = survey(bank);
        const wide = .97;
        // The way along the sill has no outward: a is how far down.
        const rows = [], flat = shape();
        for (const row of bank) rows.push(...row.list);
        for (const side of [1,-1]) {
            const ids = rows.filter(r => r[1] >= -.01).map(([a,z]) => corner(flat,[side*wide,-a,z],[side,0,0],[0,0],[-9,9],.7,0,STONE,[z,a],1));
            for (let k = 2; k < ids.length; k++) flat.i.push(ids[0],ids[k-1],ids[k]);
        }
        const ledge = shape();
        for (const row of bank) {
            const grid = row.list.map(([a,z,na,nz,far]) => {
                const [sky] = under(a,z,na,nz);
                return Array.from({length:13},(_,k) => { const x = wide*(k/6-1); return corner(ledge,[x,-a,z],[0,-na,nz],[0,0],[-9,9],sky,a < .03 ? .62*exp(-max(0,abs(x)-.42)*7) : 0,STONE,[x,far],1); });
            });
            for (let j = 1; j < grid.length; j++) for (let k = 1; k < 13; k++) quad(ledge,grid[j-1][k-1],grid[j-1][k],grid[j][k],grid[j][k-1]);
        }
        add(ledge,flat);
        const g = [[-.54,-.05],[.54,-.05],[.54,high+1],[-.54,high+1]].map(([x,y]) => corner(panes,[x,y,-DEEP],[0,0,1],[0,0],[-9,9],1,0,GLASS,[x,y]));
        quad(panes,...g);
        return {still:[whole,panes],cast:[parts,brow,ledge]};
    }

    /* ---- the frame of the certificate: gilded, mitred, as wide as its size asks ---- */
    function frame(w,h,e) {
        const m = shape(), run = molding([0,.12],[.05,.3,.5,GOLD],[.16,.3,.7,GOLD],[.2,.24,0,WOOD],[.72,.62,-.34,WOOD],[.78,.66,0,GOLD],[.84,.86,0,GOLD],[1.22,1.02,.62,GOLD],[1.4,.8,.3,GOLD],[1.46,.72,0,WOOD],[1.62,.44,.4,WOOD],[1.68,0,0,WOOD]), look = survey(run);
        const sides = [[1,0,w/2,h/2],[-1,0,w/2,h/2],[0,1,h/2,w/2],[0,-1,h/2,w/2]];
        for (const [x,y,far,half] of sides) for (const row of run) {
            const grid = row.list.map(([a,z,na,nz,run]) => {
                const [sky,,low,high] = look(a,z,na,nz);
                return [-1,1].map(s => { const reach = s*(half+a*e), d = far+a*e; return corner(m,[x*d+(x ? 0 : reach),y*d+(y ? 0 : reach),z*e],[x*na,y*na,nz],[x,y],[low,high],sky,0,row.kind ?? GOLD,[reach/e,run]); });
            });
            for (let j = 1; j < grid.length; j++) quad(m,grid[j-1][0],grid[j-1][1],grid[j][1],grid[j][0]);
        }
        // The nail it hangs from.
        return m;
    }
    const nail = () => { const m = shape(); const grid = []; for (let j = 0; j <= 6; j++) { const u = j/6*PI/2, line = []; for (let k = 0; k <= 14; k++) { const t = 2*PI*k/14, n = [cos(t)*cos(u),sin(t)*cos(u),sin(u)]; line.push(corner(m,[n[0],n[1],1.7+.8*n[2]],n,[0,0],[-9,9],1,0,IRON,[0,0],1)); } grid.push(line); } for (let j = 1; j < 7; j++) for (let k = 1; k <= 14; k++) quad(m,grid[j-1][k-1],grid[j-1][k],grid[j][k],grid[j][k-1]); return m; };

    /* ---- sixteen keys. The nail is at 0, a cell of the wall is 560 high ---- */
    const loop = (n,f) => Array.from({length:n},(_,k) => f(2*PI*k/n));
    const ring = (x,y,r,q = r) => loop(36,t => [x+r*cos(t),y+q*sin(t)]);
    const BOWS = [
        m => { const r = 47; wire(m,ring(0,-r+3,r),7.6,true); return -2*r+1; },
        m => { const r = 31; for (const [x,y] of [[0,-28],[-33,-78],[33,-78]]) wire(m,ring(x,y,r),6.8,true); wire(m,ring(0,-62,9),4.6,true); return -104; },
        m => { wire(m,ring(0,-39,59,42),7.4,true); wire(m,ring(0,-62,15),4.4,true); return -82; },
        m => { const r = 29; for (const [x,y] of [[0,-26],[-31,-58],[31,-58],[0,-90]]) wire(m,ring(x,y,r),6.2,true); return -118; },
        m => { // A pointed arch with a small wheel in it.
            const w = 46, foot = -104, high = -52, line = [];
            for (let k = 0; k <= 12; k++) { const e = Math.acos(.5)*k/12; line.push([-w+2*w*cos(e),high+(56/ (2*w*sin(Math.acos(.5))))*2*w*sin(e)]); }
            const right = [[w-4,foot],...line], left = right.slice(0,-1).reverse().map(([x,y]) => [-x,y]);
            wire(m,[...right,...left],7,true);
            wire(m,ring(0,-66,15),4.6,true); for (const [x,y] of [[-38,-38],[38,-38],[0,-102]]) wire(m,[[x*.4,-66+(y+66)*.4],[x,y]],3,false);
            return foot;
        },
        m => { // A lozenge with bowed sides.
            const p = [[0,4],[53,-48],[0,-104],[-53,-48]], line = [];
            for (let k = 0; k < 4; k++) { const a = p[k], b = p[(k+1)%4]; for (let j = 0; j < 10; j++) { const t = j/10, s = 9*sin(PI*t), d = unitary([b[0]-a[0],b[1]-a[1]]); line.push([a[0]+(b[0]-a[0])*t-d[1]*s,a[1]+(b[1]-a[1])*t+d[0]*s]); } }
            wire(m,line,6.8,true); wire(m,ring(0,-50,15),4.4,true); wire(m,[[-50,-48],[-15,-50]],3,false); wire(m,[[15,-50],[50,-48]],3,false); wire(m,[[0,-65],[0,-100]],3.4,false); return -104;
        },
        m => { // A leaf turned upward.
            const line = []; for (let k = 0; k <= 16; k++) { const t = k/16, x = 60*sin(PI*Math.pow(t,.72))*(.35+.65*t), y = 6-104*t+14*sin(PI*t); line.push([x,y]); }
            line[16] = [0,-88]; const left = line.slice(1,-1).reverse().map(([x,y]) => [-x,y]);
            wire(m,[...line,...left],7,true); wire(m,ring(0,-70,11),4,true); return -92;
        },
        m => { // Two scrolls under a ring.
            wire(m,ring(0,-14,17),5,true);
            for (const s of [1,-1]) wire(m,Array.from({length:34},(_,k) => { const t = k/33, a = 1.9-6.4*t, r = 38*(1-.74*t); return [s*(29-13*(1-t)*.4+r*cos(a)*.9),-66+r*sin(a)*.98+4*t]; }),6,false);
            wire(m,[[0,-31],[0,-106]],4.6,false); return -104;
        }
    ];
    // Bow, length of the key, side and cut of its bit, metal.
    const KEYS = [[4,455,1,0,0],[0,398,-1,1,2],[1,482,1,2,0],[2,372,1,3,1],[3,436,-1,4,0],[7,472,1,1,1],[5,410,1,4,2],[6,444,-1,0,0],[0,430,1,2,1],[5,466,-1,4,0],[7,392,1,0,0],[4,490,1,1,2],[2,424,-1,3,0],[6,386,1,4,1],[3,470,1,3,0],[1,418,-1,2,0]];
    const BITS = [[[.0,.2,1],[.2,.32,.55],[.32,.52,1],[.52,.66,.5],[.66,1,1]],[[0,.18,1],[.18,.3,.62],[.3,.46,1],[.46,.58,.62],[.58,.74,1],[.74,.84,.62],[.84,1,1]],[[0,.4,1],[.4,.58,.4],[.58,1,1]],[[0,.26,1],[.26,.42,.45],[.42,.6,.8],[.6,.74,.45],[.74,1,1]],[[0,.3,.86],[.3,.44,.6],[.44,1,1]]];
    function key([bow,long,side,cut]) {
        const m = shape(), neck = BOWS[bow](m), end = -long, r = 10.4, c = (y,list) => list.map(([R,d]) => [R,y-d]);
        turned(m,0,0,[...c(neck+8,[[3,0],[11,3],[15,8],[11,13],[10,16],[17,20],[19,25],[17,30],[11,34],[10.6,40],[14,44],[14,49],[r,53]]),[r-.6,(neck+end)/2],...c(end+104,[[r,0],[13.5,3],[15,7],[13.5,11],[r,14]]),...c(end+8,[[r,0],[r-.6,4],[7.6,7],[4,9.4],[0,10]])],18,{kind:METAL,sky:.95});
        const top = end+84, high = 64, wide = 56;
        for (const [a,b,w] of BITS[cut]) box(m,side > 0 ? [r-3,r+wide*w] : [-r-wide*w,-r+3],[top-high*b,top-high*a],[-4.6,4.6],METAL,.95,1.4);
        return m;
    }

    /* ---- light, stone, glass, metal ---- */
    const HEAD = '#version 300 es\nprecision highp float;precision highp int;\n';
    const SOLID = HEAD+`layout(location=0) in vec3 p;layout(location=1) in vec3 n;layout(location=2) in vec4 o;layout(location=3) in vec4 s;layout(location=4) in vec2 u;
uniform vec2 size;uniform vec4 at;uniform vec3 eye;uniform vec3 lamp;uniform float thrown,lift;
out vec3 P,N;out vec4 O,S;out vec2 U;
void main(){float c=cos(at.w),d=sin(at.w);mat2 turn=mat2(c,d,-d,c);vec3 q=p*at.z;q.xy=turn*q.xy;q+=vec3(at.xy,lift);
P=q;N=vec3(turn*n.xy,n.z);O=vec4(turn*o.xy,o.zw);S=s;U=u;
if(thrown>.5){float h=clamp(q.z,0.,lamp.z*.8);q.xy=lamp.xy+(q.xy-lamp.xy)*lamp.z/(lamp.z-h);gl_Position=vec4(q.x/size.x*2.-1.,q.y/size.y*2.+1.,0.,1.);return;}
float w=(eye.z-q.z)/eye.z;gl_Position=vec4(2.*(eye.x*w+q.x-eye.x)/size.x-w,2.*(eye.y*w+q.y-eye.y)/size.y+w,-q.z*.001*w,w);}`;
    const FLAT = HEAD+`uniform vec2 size;out vec3 P,N;out vec4 O,S;out vec2 U;void main(){vec2 c=vec2(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.);P=vec3((c.x+1.)*.5*size.x,(c.y-1.)*.5*size.y,0.);N=vec3(0.,0.,1.);O=vec4(0.,0.,-9.,9.);S=vec4(1.,0.,0.,0.);U=vec2(0.);gl_Position=vec4(c,0.,1.);}`;
    const SHADE = HEAD+'out vec4 c;void main(){c=vec4(1.);}';
    // The stone of the cathedral gets joints that are really cut in: from the flat picture, once.
    const MASON = HEAD+`uniform sampler2D course;layout(location=0) out vec4 tone;layout(location=1) out vec4 lean;
const vec2 E=vec2(1536.,1024.);
vec3 at(ivec2 c){return texelFetch(course,ivec2(int(mod(float(c.x),E.x)),int(mod(float(c.y),E.y))),0).rgb;}
float hash(vec2 p){p=fract(p*vec2(.1031,.1130));p+=dot(p,p.yx+33.33);return fract((p.x+p.y)*p.x);}
float soft(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(hash(i),hash(i+vec2(1,0)),f.x),mix(hash(i+vec2(0,1)),hash(i+vec2(1,1)),f.x),f.y);}
float joint(vec2 q){float row=floor(mod(q.y,E.y)/256.),y=mod(q.y,256.);y=min(y-1.,257.-y);
vec2 v=row<1.?vec2(391.,1239.):row<2.?vec2(741.,1373.):row<3.?vec2(331.,1273.):vec2(735.,1395.);
float x=mod(q.x,E.x);vec2 d=abs(x-v);d=min(d,E.x-d);return min(y,min(d.x,d.y))+(soft(q*.031)-.38)*5.5+(soft(q*.17)-.5)*2.6;}
float lum(ivec2 c){return dot(at(c),vec3(.3,.59,.11));}
float broad(ivec2 c){return (lum(c)+lum(c+ivec2(2,1))+lum(c+ivec2(-1,2))+lum(c+ivec2(-2,-1))+lum(c+ivec2(1,-2)))*.2;}
float high(ivec2 c){float d=joint(vec2(c)),e=smoothstep(1.,13.,d);return 10.*(1.-(1.-e)*(1.-e))+17.*broad(c)*smoothstep(2.,8.,d);}
void main(){ivec2 c=ivec2(gl_FragCoord.xy);float d=joint(vec2(c)),stone=smoothstep(1.5,5.,d);vec3 a=at(c);
tone=vec4(mix(vec3(.30,.285,.265)*(.75+.5*soft(vec2(c)*.4)),a,stone),mix(.34,1.,smoothstep(0.,13.,d)));
vec2 g=vec2(high(c+ivec2(1,0))-high(c-ivec2(1,0)),high(c+ivec2(0,1))-high(c-ivec2(0,1)))*.5;
lean=vec4(vec2(-g.x,g.y)*.42*.5+.5,lum(c),stone);}`;
    // One text, three programs: solid things, the panes, the bare wall. Only the last two have holes, and only without holes can the chip leave out what stands behind.
    const BODY = kind => HEAD+`const bool WALLS=${kind === 'wall'},PANES=${kind === 'pane'};in vec3 P,N;in vec4 O,S;in vec2 U;out vec4 color;
uniform sampler2D tone,lean,hewn,grit,mask,house;
uniform vec2 size,page;uniform vec3 eye,lamp,moon;uniform float glow,course,time,kept,spin,metal,own,air;
uniform vec4 pane[5];uniform vec4 fire[5];uniform float rise;uniform vec4 plate;uniform vec4 row;uniform vec4 calm[9];uniform float struck[16];uniform vec4 hook[16];
const vec3 WARM=vec3(1.,.58,.25),CANDLE=vec3(1.,.50,.155),NIGHT=vec3(.30,.44,.74);
float hash(vec2 p){p=fract(p*vec2(.1031,.1130));p+=dot(p,p.yx+33.33);return fract((p.x+p.y)*p.x);}
float arch(vec2 g,float h){float x=abs(g.x);return g.y<h?max(x-.5,-g.y-.02):length(vec2(x+.5,g.y-h))-1.;}
float lancet(vec2 g){float x=abs(g.x);return g.y<rise?max(x-.5,-g.y):length(vec2(x+.5,g.y-rise))-1.;}
// What stands between the lamp and the bare wall.
float shade(vec2 q){vec2 t=1./vec2(textureSize(mask,0)),u=vec2(q.x/size.x,1.+q.y/size.y);float a=6.283*hash(gl_FragCoord.xy),m=0.;
vec2 d=clamp(length(q-lamp.xy)/320.,.35,1.6)*1.7*vec2(cos(a),sin(a));
for(int i=0;i<6;i++){m+=texture(mask,u+d*t*(.5+.3*float(i))).r;d=mat2(-.45,.893,-.893,-.45)*d;}
return 1.-.93*m/6.;}
float bright(vec3 d){float r2=dot(d,d),z=lamp.z;return z*z/(r2+.12*z*z)+.05*exp(-sqrt(r2)/(3.2*z));}
float ggx(vec3 N,vec3 V,vec3 L,float a){vec3 H=normalize(V+L);float h=max(dot(N,H),0.),v=max(dot(N,V),.05),l=max(dot(N,L),0.),b=h*h*(a*a-1.)+1.;return a*a/(3.1416*b*b)*.25/max(.05,mix(v,1.,a*.5)*mix(l,1.,a*.5))*l;}
void ashlar(vec2 q,out vec3 c,out vec3 n,out float sky){vec2 u=vec2(q.x,-q.y)/course;u.x/=1.5;vec2 dx=dFdx(u),dy=dFdy(u);float band=floor(u.y);u.x+=hash(vec2(band,3.7));
float r=floor(fract(u.y)*4.),x=fract(u.x);vec2 v=(r<1.?vec2(391.,1239.):r<2.?vec2(741.,1373.):r<3.?vec2(331.,1273.):vec2(735.,1395.))/1536.;
float id=x<v.x||x>v.y?floor(u.x+1.-v.y)*2.:floor(u.x)*2.+1.;
vec4 t=textureGrad(tone,u,dx,dy),l=textureGrad(lean,u,dx,dy);float h=hash(vec2(id*7.3,band*4.+r+11.));
vec4 w=texture(grit,q/course*.17),w2=texture(grit,q.yx/course*.71+.3);
c=t.rgb*t.rgb*mix(.62,1.22,h)*mix(.55,1.2,smoothstep(.3,.7,w.r*.6+w2.g*.4));c*=mix(vec3(1.),vec3(1.06,1.,.9),h*.6);
vec2 e=(l.xy-.5)*2.;e+=(vec2(hash(vec2(id,r+band*9.)),hash(vec2(r+band*9.,id+3.)))-.5)*.11;n=normalize(vec3(e,.42));sky=t.a;}
void dressed(vec3 q,vec3 n0,vec2 u,float s,out vec3 c,out vec3 n){vec3 T=normalize(abs(n0.z)>.9||s>.5?cross(vec3(0.,1.,0.),n0)+vec3(1e-4):vec3(-O.y,O.x,0.)),B=normalize(cross(n0,T));
vec2 v=u*.46,e=vec2(1.5/1024.);vec3 a=texture(hewn,v).rgb;float g=dot(a,vec3(.33)),gx=dot(texture(hewn,v+vec2(e.x,0.)).rgb,vec3(.33)),gy=dot(texture(hewn,v+vec2(0.,e.y)).rgb,vec3(.33));
c=a*a*mix(.72,1.15,texture(grit,u*.31).g)*vec3(1.08,1.02,.93);n=normalize(n0+(T*(g-gx)+B*(g-gy))*2.6);}
vec3 burn(vec2 g,vec4 f,float soft){vec2 d=g-vec2(f.x*.10,.36+.03*f.z);float r=sqrt(d.x*d.x*1.5+d.y*d.y*(d.y>0.?.30:1.2));float l=f.y*(1.22*exp(-1.95*r)+.10);
vec3 c=mix(vec3(.23,.058,.006),vec3(.92,.36,.045),smoothstep(.08,.72,l));c=mix(c,vec3(1.25,.80,.33),smoothstep(.62,1.3,l));return c*l*1.95;}
void main(){int kind=WALLS?0:PANES?2:int(S.z+.5);vec3 V=normalize(vec3(eye.xy,eye.z)-P),n=normalize(N),c=vec3(0.),toL=lamp-P;float d=length(toL);vec3 L=toL/d;float power=glow*bright(toL);
vec3 a=vec3(0.),light=vec3(0.),shine=vec3(0.);float sky=S.x,lit=1.;vec3 K=vec3(plate.x,plate.y+plate.w*.5+60.,190.)-P;float kd=length(K);K/=kd;float keep=kept*.34*exp(-pow(kd/360.,2.)*1.2);
// The candles behind the glass warm the air before the wall.
vec3 haze=vec3(0.);int mine=-1;float under=1.,side=1.;
for(int i=0;i<5;i++){if(fire[i].w<.5) continue;vec2 g=(P.xy-pane[i].xy)/pane[i].z;float wide=abs(g.x);if(wide>3.||g.y<-2.4||g.y>6.4) continue;float s=max(0.,lancet(g)),w=fire[i].y*smoothstep(3.,2.2,wide);
if(abs(g.x)<side&&g.y>-.3&&g.y<rise+1.5){mine=i;side=abs(g.x);}
haze+=CANDLE*w*(.040*exp(-s*1.7)+.085*exp(-s*5.)*smoothstep(3.6,0.,g.y)+.115*exp(-length((g-vec2(fire[i].x*.1,-.32))*vec2(.95,1.7))*1.6));
if(WALLS){float b=max(abs(g.x)-.97,0.);under*=1.-.62*smoothstep(-.62,-.2,g.y)*step(g.y,-.10)*exp(-b*9.);float o=length(max(vec2(abs(g.x)-.9,abs(g.y-rise*.5)-rise*.5-.6),0.));under*=1.-.28*exp(-o*3.4);}}
if(WALLS){
 if(mine>=0){vec2 g=(P.xy-pane[mine].xy)/pane[mine].z;if(g.y>0.&&N.z>.5&&S.w<.5&&O.w>8.&&lancet(g)<.343) discard;}
 float dark;ashlar(P.xy+page,a,n,dark);sky*=dark;if(power>.026)lit=mix(1.,shade(P.xy),smoothstep(.026,.055,power));float near=1e9;for(int i=0;i<9;i++){vec2 q=max(abs(P.xy-calm[i].xy)-calm[i].zw,0.);near=min(near,dot(q,q));}float still=exp(-near/2600.);power*=1.-.56*still;a*=1.-.30*still;
 if(plate.z>1.){vec2 q=abs(P.xy-plate.xy)-plate.zw*.5;float e=length(max(q,0.));under*=1.-.5*exp(-e/16.)*(P.y<plate.y?1.:.4);
  vec3 to=vec3(plate.x,plate.y+plate.w*.5+60.,190.);float t=20./to.z;vec2 z=P.xy+(to.xy-P.xy)*t;vec2 y=abs(z-plate.xy)-plate.zw*.5-18.;keep*=smoothstep(-70.,110.,length(max(y,0.))+min(max(y.x,y.y),0.));}
}else if(kind==1){dressed(P,n,U,S.w,a,n);
 // One stone meets the next every so often, also in the arch.
 if(S.w<.5){float j=abs(fract(U.x/.47+.5)-.5)*.47;float k=1.-smoothstep(.003,.011,j);a*=1.-.62*k;sky*=1.-.5*k;}
 float t=atan(L.z,dot(L.xy,O.xy));lit=smoothstep(O.z-.10,O.z+.12,t)*smoothstep(O.w+.10,O.w-.12,t);
 if(mine>=0){vec2 g=(P.xy-pane[mine].xy)/pane[mine].z;vec4 f=fire[mine];float up=g.y-.3;
  light+=CANDLE*f.y*S.y*(6.4*exp(-max(up,0.)*.58)+.8)*(1.+.35*f.x*sign(g.x)*exp(-g.y));}
}else if(PANES){
 vec4 f=mine<0?vec4(0.):fire[mine];vec2 g=U;float s=lancet(g);if(s>.02) discard;
 vec2 q=vec2(g.x/.25,(g.y-.12)/.355),k=vec2(q.x+q.y,q.x-q.y),id=floor(k+.5),w=abs(fract(k)-.5);float near=(.5-max(w.x,w.y))*.2045;
 vec2 e=fract(k+.5)-.5;float far=min(.5-abs(e.x),.5-abs(e.y))*.2045,px=fwidth(g.x);
 float h1=hash(id+7.1),h2=hash(id.yx+19.3),h3=hash(id+41.7);
 float bar=min(far,-s-.004);for(int i=0;i<3;i++)bar=min(bar,abs(g.y-.93-.93*float(i))-.004);
 float lead=smoothstep(.010-px,.010+px,bar),worn=texture(grit,g*vec2(.9,.5)).r;
 vec2 tilt=(vec2(h1,h2)-.5)*.15+(textureLod(grit,g*.42+h1,1.5).rg-.5)*.13;vec2 b=g+tilt*.36;
 vec3 back=burn(b,f,1.);
 // The house of the country stands between the candle and the glass: its shadow breathes with the flame.
 vec2 r=vec2(f.x*.10,.02),z=(b-r)*(1.+.035*f.z-.012*f.x*g.y)+r;z.x+=f.x*.030*z.y;
 float soft=.9+.9*z.y,dark=0.;if(z.y<2.02&&z.y>-.1&&abs(z.x)<.5){float cell=float(mine);dark=textureLod(house,vec2((z.x+.5+cell)/6.,1.-z.y*.5),soft).r;
  if(mine==3){vec2 m=z-vec2(0.,.69);float co=cos(spin),si=sin(spin);m=mat2(co,si,-si,co)*m+vec2(0.,.69);if(abs(m.x)<.5&&m.y>.0&&m.y<1.6)dark=max(dark,textureLod(house,vec2((m.x+.5+5.)/6.,1.-m.y*.5),soft).r);}}
 back*=mix(vec3(1.),vec3(.085,.055,.035),clamp(dark*1.06,0.,1.));
 vec3 tint=mix(vec3(1.,.86,.62),vec3(1.,1.02,1.),h3)*mix(.70,1.16,h2)*mix(.8,1.12,worn);
 vec3 gn=normalize(vec3(tilt*.9,1.));
 vec3 cold=vec3(.010,.020,.036)*(.45+1.3*h1)*(.45+.9*smoothstep(0.,rise+.8,g.y))*(1.-.75*min(1.,f.y));
 float open=smoothstep(.02,-.05,lancet(g+(lamp.xy-P.xy)/pane[max(mine,0)].z*(-P.z)/(lamp.z-P.z)));
 vec3 R=reflect(-V,gn);cold+=NIGHT*.11*pow(max(dot(R,moon),0.),14.)*(1.-.6*min(1.,f.y));
 shine=WARM*power*open*(min(ggx(gn,V,L,.09)*.26,.9)+.022*max(dot(gn,L),0.)*(.4+h1));
 vec3 cn=normalize(vec3((abs(e.x)>abs(e.y)?vec2(sign(e.x),sign(e.x)):vec2(sign(e.y),-sign(e.y)))*-.55*smoothstep(.0,.011,bar),1.));
 vec3 came=vec3(.020,.021,.024)*(moon.z*.8+WARM*power*open*max(dot(cn,L),0.)*16.)+WARM*power*open*ggx(cn,V,L,.36)*.10+back*.035;
 float ed=smoothstep(.0,.16,-s);
 c=mix(came,back*tint*lead*mix(.55,1.,ed)+cold+shine,lead);
}else if(kind==5||kind==4||kind==3||kind==6){
 vec3 F=vec3(.9,.62,.28);float rough=.33;vec4 w=texture(grit,kind==4?U*vec2(.004,.0021)+metal*.3+own*0.:U*.07);vec4 w2=texture(grit,kind==4?U*vec2(.011,.006)+.4:U*.23+.4);
 float t=atan(L.z,dot(L.xy,O.xy));if(O.w<8.)lit=smoothstep(O.z-.1,O.z+.12,t)*smoothstep(O.w+.1,O.w-.12,t);
 if(kind==3){// Leaf of gold on red ground, rubbed through where hands have been.
  float rub=smoothstep(.62,.84,w.r*.55+w2.g*.45);F=mix(vec3(1.,.70,.29),vec3(.44,.17,.07),rub*.5);rough=mix(.24,.55,rub)+.10*w2.r;n=normalize(n+vec3(w2.rg-.5,0.)*.16);
  if(S.x>0.&&U.y<.36){float b=fract(U.x*2.6)-.5;n=normalize(n+vec3(vec2(-O.y,O.x)*b*2.2*smoothstep(.5,.4,abs(b)),0.));sky*=mix(.35,1.,smoothstep(.5,.34,abs(b)));}
 }else if(kind==6){a=mix(vec3(.050,.021,.009),vec3(.016,.007,.004),smoothstep(.3,.7,texture(grit,vec2(U.x*.018,U.y*.9)).r));F=vec3(.05);rough=.42;}
 else if(kind==5){F=vec3(.16,.15,.145);rough=.5;}
 else{F=metal<.5?vec3(.86,.58,.26):metal<1.5?vec3(.74,.42,.22):vec3(.42,.42,.43);float old=smoothstep(.34,.70,w.r*.6+w2.b*.4);F*=mix(1.,.34,old);rough=mix(.27,.52,old);n=normalize(n+vec3(w2.rg-.5,0.)*.05);}
 float nl=max(dot(n,L),0.);vec3 R=reflect(-V,n);
 shine+=F*WARM*power*lit*(ggx(n,V,L,rough*rough)*2.6+.34*nl);
 vec3 above=normalize(vec3(-.25,.75,.62));
 shine+=F*(NIGHT*.075*smoothstep(-.1,.95,dot(R,moon))+vec3(.020,.017,.014))*sky;
 float mineLight=kind==4?own:keep*1.35;vec3 T=kind==4?above:K;
 shine+=F*WARM*mineLight*sky*(ggx(n,V,T,rough*rough+.05)*1.7+.30*max(dot(n,T),0.)+.16*smoothstep(-.5,1.,R.y)+.05);
}
if(!PANES&&(kind<2||kind==6)){float nl=max(dot(n,L),0.);
 float up=max(dot(n,moon),0.);float seen=1.;if(kind==1){float t=atan(moon.z,dot(moon.xy,O.xy));seen=smoothstep(O.z-.2,O.z+.25,t)*smoothstep(O.w+.2,O.w-.25,t);}
 light+=WARM*power*lit*nl*1.05;
 light+=WARM*glow*.018*exp(-d/420.)*sky;
 light+=NIGHT*(.120*up*seen+.034*sky)*under;
 light+=WARM*keep*max(dot(n,K),0.)*1.35*under;
 light+=haze*2.4*sky*max(.25,n.y*-.4+n.z*.8)*(kind==0?under:1.);
 if(WALLS&&row.z>1.&&all(lessThan(abs(P.xy-row.xy),row.zw*.5+130.))){float all=0.;for(int i=0;i<16;i++){vec2 r=(P.xy-hook[i].xy)*vec2(1.,.62)/hook[i].z;if(abs(r.x)>1.1||abs(r.y)>1.1)continue;all+=struck[i]*exp(-dot(r,r)*6.25);}light+=WARM*all*.10*max(.2,dot(n,vec3(-.212,.742,.636)));}
 // Worn stone has a faint shine where the lamp grazes it.
 float wet=kind==6?0.:.018;shine+=WARM*power*lit*ggx(n,V,L,.42)*wet;
 c=a*light+shine;}
else if(!PANES)c+=shine;
c+=haze*air;
vec2 v=vec2(P.x/size.x,(P.y-eye.y)/size.x)-vec2(.5,0.);c*=1.-.42*smoothstep(.30,.72,length(v*vec2(1.,.9)));
c*=1.06;c=clamp(c*(2.51*c+.03)/(c*(2.43*c+.59)+.14),0.,1.);c=pow(c,vec3(.4545));c=mix(vec3(.0196,.0225,.0314),vec3(1.),c);
color=vec4(c+(hash(gl_FragCoord.xy+fract(time)*61.)-.5)/200.,1.);}`;
    // Dust, that shows only where the light is.
    const MOTE = HEAD+`uniform vec2 size;uniform vec3 eye,lamp;uniform float glow,time,scale,top,kept;uniform vec4 pane[5];uniform vec4 fire[5];out float l;
float h(float n){return fract(sin(n)*43758.5453);}
void main(){float i=float(gl_VertexID);vec3 q=vec3(h(i*1.7)*size.x,h(i*2.9)*size.y,20.+h(i*4.3)*190.);
q.x+=26.*sin(time*(.05+.09*h(i))+i);q.y=mod(q.y+top*(1.+q.z/900.)-time*(3.+7.*h(i*6.1))+14.*sin(time*.17+i*2.),size.y);q.y=-q.y;
vec3 d=lamp-q;l=glow*exp(-dot(d,d)/(lamp.z*lamp.z*5.));for(int k=0;k<5;k++)if(fire[k].w>.5){vec2 g=(q.xy-pane[k].xy)/pane[k].z-vec2(0.,.9);l+=.34*fire[k].y*exp(-dot(g,g)*.55);}
l*=.35+.65*h(i*8.8);float w=(eye.z-q.z)/eye.z;gl_Position=vec4(2.*(eye.x*w+q.x-eye.x)/size.x-w,2.*(eye.y*w+q.y-eye.y)/size.y+w,-.9*w,w);gl_PointSize=scale*(1.1+2.2*h(i*3.3)*q.z/200.);}`;
    const SPECK = HEAD+'in float l;out vec4 c;void main(){vec2 p=gl_PointCoord*2.-1.;float r=max(0.,1.-dot(p,p));c=vec4(vec3(1.,.70,.38)*l*r*r*.62,1.);}';

    /* ---- the room ---- */
    let hall, oath, picture, five, list, bays, casts, nails = [], canvas, gl = null, R = null, asked = false, size = '', plan = null, stale = true, scale = 0, slow = 0, last = 0, alive = false, pinned = false, failed = false;
    const fires = Array.from({length:5},(_,i) => ({at:-1,level:0,i})), rings = Array.from({length:16},() => ({at:-1,level:0}));
    let kept = 0, high = 0, before = null, pace = 0, calmed = 0, steps = 0;
    const FILES = {course:'cathedral/course.webp',hewn:'cathedral/hewn.webp'};

    function program(vertex,fragment) {
        const p = gl.createProgram();
        for (const [kind,text] of [[gl.VERTEX_SHADER,vertex],[gl.FRAGMENT_SHADER,fragment]]) { const s = gl.createShader(kind); gl.shaderSource(s,text); gl.compileShader(s); gl.attachShader(p,s); (p.parts ||= []).push(s); }
        gl.linkProgram(p);
        return p;
    }
    function settled(p) {
        if (!gl.getProgramParameter(p,gl.LINK_STATUS)) throw Error('room: '+(p.parts.map(s => gl.getShaderInfoLog(s)).join(' ') || gl.getProgramInfoLog(p)));
        const names = {}, n = gl.getProgramParameter(p,gl.ACTIVE_UNIFORMS);
        for (let i = 0; i < n; i++) { const {name} = gl.getActiveUniform(p,i); names[name.replace('[0]','')] = gl.getUniformLocation(p,name); }
        return {p,at:names};
    }
    function upload(m) {
        const solid = [], glass = [];
        for (let k = 0; k < m.i.length; k += 3) (m.v[STEP*m.i[k]+12] === GLASS ? glass : solid).push(m.i[k],m.i[k+1],m.i[k+2]);
        const vao = gl.createVertexArray(), v = gl.createBuffer(), i = gl.createBuffer();
        gl.bindVertexArray(vao);
        gl.bindBuffer(gl.ARRAY_BUFFER,v); gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(m.v),gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,i); gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,new Uint32Array(solid.concat(glass)),gl.STATIC_DRAW);
        // place, facing, outward and horizon; then sky, window, kind and whether it stands alone; then where on the stone.
        const F = 4*STEP; [[0,3,0],[1,3,3],[2,4,6],[4,2,14]].forEach(([at,n,from]) => { gl.enableVertexAttribArray(at); gl.vertexAttribPointer(at,n,gl.FLOAT,false,F,4*from); });
        gl.enableVertexAttribArray(3); gl.vertexAttribPointer(3,4,gl.FLOAT,false,F,4*10);
        gl.bindVertexArray(null);
        return {vao,v,i,count:m.i.length,solid:solid.length,glass:glass.length,drop() { gl.deleteVertexArray(vao); gl.deleteBuffer(v); gl.deleteBuffer(i); }};
    }
    const load = async url => { const image = new Image(); image.src = url; await image.decode(); return image; };
    function texture(source,{levels = true,wrap = gl.REPEAT,w,h,format = gl.RGBA8,data = null} = {}) {
        const t = gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D,t);
        if (source) gl.texImage2D(gl.TEXTURE_2D,0,format,gl.RGBA,gl.UNSIGNED_BYTE,source);
        else gl.texImage2D(gl.TEXTURE_2D,0,format,w,h,0,format === gl.R8 ? gl.RED : gl.RGBA,gl.UNSIGNED_BYTE,data);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,wrap); gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,wrap);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,levels ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
        if (levels && (source || data)) gl.generateMipmap(gl.TEXTURE_2D);
        const more = levels && gl.getExtension('EXT_texture_filter_anisotropic');
        if (more) gl.texParameterf(gl.TEXTURE_2D,more.TEXTURE_MAX_ANISOTROPY_EXT,4);
        return t;
    }
    // Soft noise that repeats, in four sheets.
    function grit() {
        const n = 256, out = new Uint8Array(4*n*n);
        let seed = 90210; const roll = () => (seed = seed*16807%2147483647)/2147483647;
        for (let c = 0; c < 4; c++) {
            const sum = new Float32Array(n*n); let all = 0;
            for (let o = 0; o < 6; o++) {
                const f = 4<<o, w = Math.pow(.62,o), g = Float32Array.from({length:f*f},roll); all += w;
                for (let y = 0; y < n; y++) { const v = y*f/n, j = floor(v), b = ease(v-j), j1 = (j+1)%f; for (let x = 0; x < n; x++) { const u = x*f/n, i = floor(u), a = ease(u-i), i1 = (i+1)%f; sum[y*n+x] += w*((g[j*f+i]*(1-a)+g[j*f+i1]*a)*(1-b)+(g[j1*f+i]*(1-a)+g[j1*f+i1]*a)*b); } }
            }
            for (let k = 0; k < n*n; k++) out[4*k+c] = 255*clamp((sum[k]/all-.5)*1.5+.5);
        }
        return texture(null,{w:n,h:n,data:out});
    }
    // The five houses, and the sails of the mill apart from it, as sheets of shadow.
    function houses() {
        const S = 256, sheet = document.createElement('canvas'), g = sheet.getContext('2d');
        sheet.width = 6*S; sheet.height = 2*S;
        const draw = (node,cell,only) => {
            for (const part of node.children) {
                const sails = part.classList.contains('sails');
                if (part.tagName.toLowerCase() === 'g') { if (sails === only) draw(part,cell,false); else if (!only) draw(part,5,false); continue; }
                if (only) continue;
                const m = part.transform.baseVal.consolidate()?.matrix;
                g.save(); g.beginPath(); g.rect(cell*S,0,S,2*S); g.clip(); g.translate(cell*S,0); g.scale(S/100,S/100);
                if (m) g.transform(m.a,m.b,m.c,m.d,m.e,m.f);
                g.globalCompositeOperation = part.classList.contains('lit') ? 'destination-out' : 'source-over'; g.fillStyle = '#fff'; g.fill(new Path2D(part.getAttribute('d'))); g.restore();
            }
        };
        casts.forEach((cast,i) => draw(cast,i,false));
        g.globalCompositeOperation = 'destination-over'; g.fillStyle = '#000'; g.fillRect(0,0,sheet.width,sheet.height);
        return texture(sheet,{wrap:gl.CLAMP_TO_EDGE});
    }
    function target(w,h) {
        const t = texture(null,{levels:false,wrap:gl.CLAMP_TO_EDGE,w,h,format:gl.R8}), f = gl.createFramebuffer();
        gl.bindFramebuffer(gl.FRAMEBUFFER,f); gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,t,0); gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        return {t,f,w,h,drop() { gl.deleteTexture(t); gl.deleteFramebuffer(f); }};
    }
    // What is drawn on: color and depth with two samples a dot.
    function sheet(w,h) {
        const f = gl.createFramebuffer(), bufs = [[gl.RGBA8,gl.COLOR_ATTACHMENT0],[gl.DEPTH_COMPONENT24,gl.DEPTH_ATTACHMENT]].map(([format,at]) => {
            const b = gl.createRenderbuffer(), most = gl.getInternalformatParameter(gl.RENDERBUFFER,format,gl.SAMPLES);
            gl.bindFramebuffer(gl.FRAMEBUFFER,f); gl.bindRenderbuffer(gl.RENDERBUFFER,b);
            gl.renderbufferStorageMultisample(gl.RENDERBUFFER,most.includes(2) ? 2 : most[most.length-1] || 0,format,w,h);
            gl.framebufferRenderbuffer(gl.FRAMEBUFFER,at,gl.RENDERBUFFER,b);
            return b;
        });
        gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        return {f,drop() { bufs.forEach(b => gl.deleteRenderbuffer(b)); gl.deleteFramebuffer(f); }};
    }
    async function build() {
        // The browser's own smoothing of edges takes four samples and keeps them all: here two are taken, and thrown away as soon as they are one (sheet).
        gl = canvas.getContext('webgl2',{alpha:true,antialias:false,depth:false,powerPreference:'high-performance',preserveDrawingBuffer:false});
        if (!gl) throw Error('room: no webgl2');
        const mine = gl, wait = gl.getExtension('KHR_parallel_shader_compile');
        const programs = {body:program(SOLID,BODY('solid')),pane:program(SOLID,BODY('pane')),wall:program(FLAT,BODY('wall')),shade:program(SOLID,SHADE),mason:program(HEAD+'void main(){gl_Position=vec4(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.,0.,1.);}',MASON),mote:program(MOTE,SPECK)};
        const [course,hewn] = await Promise.all([load(FILES.course),load(FILES.hewn)]);
        // Other work goes on while the graphics card makes the programs ready.
        for (let n = 0; wait && n < 400 && Object.values(programs).some(p => !gl.getProgramParameter(p,wait.COMPLETION_STATUS_KHR)); n++) await new Promise(r => setTimeout(r,16));
        if (gl !== mine || gl.isContextLost()) return;
        const r = {}, pause = () => new Promise(done => setTimeout(done));
        for (const name in programs) r[name] = settled(programs[name]);
        r.hewn = texture(hewn); await pause();
        const raw = texture(course,{levels:false}); r.tone = texture(null,{w:1536,h:1024}); r.lean = texture(null,{w:1536,h:1024}); await pause();
        const f = gl.createFramebuffer(), none = r.none = gl.createVertexArray();
        gl.bindFramebuffer(gl.FRAMEBUFFER,f);
        gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,r.tone,0); gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT1,gl.TEXTURE_2D,r.lean,0);
        gl.drawBuffers([gl.COLOR_ATTACHMENT0,gl.COLOR_ATTACHMENT1]); gl.viewport(0,0,1536,1024); gl.disable(gl.DEPTH_TEST); gl.disable(gl.BLEND);
        gl.useProgram(r.mason.p); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D,raw); gl.uniform1i(r.mason.at.course,0); gl.bindVertexArray(none); gl.drawArrays(gl.TRIANGLES,0,3);
        gl.bindFramebuffer(gl.FRAMEBUFFER,null); gl.deleteFramebuffer(f); gl.deleteTexture(raw);
        for (const t of [r.tone,r.lean]) { gl.bindTexture(gl.TEXTURE_2D,t); gl.generateMipmap(gl.TEXTURE_2D); }
        await pause();
        r.grit = grit(); await pause();
        r.house = houses(); r.nail = upload(nail()); await pause();
        if (gl !== mine || gl.isContextLost()) return;
        R = r; stale = true; alive = true;
        hall.classList.add('carved');
    }

    // Where everything hangs, in the page of the room. Moving and turning of the page itself is left out.
    const spot = node => { let x = 0, y = 0; for (let n = node; n && n !== hall; n = n.offsetParent) { x += n.offsetLeft; y += n.offsetTop; } return [x,y]; };
    function measure() {
        const box = hall.getBoundingClientRect(), W = hall.clientWidth, H = hall.clientHeight;
        stale = false;
        const [ox,oy] = spot(picture), pw = picture.offsetWidth, ph = picture.offsetHeight, mat = $('.oidc',picture), edge = parseFloat(getComputedStyle(picture).getPropertyValue('--rim')) || max(12,min(26,.0125*W));
        const shown = nails.length && nails[0].offsetParent;
        plan = {W,H,box,phone:matchMedia('(max-width: 600px) and (max-aspect-ratio: 4/5)').matches,picture:{x:ox+mat.offsetLeft,y:oy+mat.offsetTop,w:mat.offsetWidth,h:mat.offsetHeight,edge,px:ox+pw/2,py:oy,ph,nail:oy-1.68*edge-.054*H},keys:shown ? nails.map(node => { const [x,y] = spot(node), s = getComputedStyle(node).translate.split(' ').map(parseFloat); return {x:x+.446*node.offsetWidth+(s[0]||0),y:y+.12*node.offsetHeight+(s[1]||0),unit:node.offsetHeight/560}; }) : null};
        // Words, and how far round them the stone keeps quiet.
        const words = [...hall.querySelectorAll('.oath .plainly,.oath .goes,.five .plainly,.record,.ledger,.caps li > p:last-child,.admitted ul')].slice(0,9).map(node => {
            const [x,y] = spot(node), w = node.offsetWidth, h = node.offsetHeight;
            if (!node.matches('.admitted ul')) return [x+w/2,y+h/2,w/2,h/2];
            const pad = parseFloat(getComputedStyle(node).paddingTop) || 0;
            return plan.phone ? null : [x+w/2,y+(pad+h)/2+6,w/2,max(0,(h-pad)/2-10)];
        }).filter(Boolean);
        plan.calm = words;
        plan.sticky = getComputedStyle(five).position === 'sticky';
        plan.oath = spot(oath)[1]; plan.five = spot(five.parentElement)[1];
        R.frame?.drop(); R.frame = upload(frame(plan.picture.w,plan.picture.h,edge));
        if (shown && !R.keys) R.keys = KEYS.map(k => ({...upload(key(k)),metal:k[4],long:k[1]}));
        // The height of the windows is what their place on the wall gives.
        const own = casts[0].getBoundingClientRect().width, bay = bays[1].getBoundingClientRect().left-bays[0].getBoundingClientRect().left;
        plan.glass = min(1,bay/1.97/own);
        const want = plan.phone ? 1.72 : round(100*(3.85/plan.glass-1.35))/100;
        if (want !== high) { high = want; for (const m of R.lancet || []) m.drop(); const {still,cast} = lancet(high); R.lancet = [...still,...cast].map(upload); R.lancet.solid = still.length; }
    }
    const $ = (q,from) => from.querySelector(q);

    // A flame: it trembles, sways, and now and then a draft bends it.
    function flame(t,i) {
        const s = i*2.399, wave = (a,b) => sin(a*t+b*s+b);
        let force = .84+.07*wave(1.7,3)+.05*wave(4.3,5)+.035*wave(9.1,7)+.02*wave(17.3,2), lean = .5*wave(.83,4)+.28*wave(2.1,6)+.12*wave(5.6,3);
        const span = 9.5+i*1.7, u = ((t+i*3.1)%span+span)%span;
        if (u < 2.6) { const blow = min(1,u/.16)*exp(-u/.52); force -= .5*blow; lean += (i%2 ? 1 : -1)*1.1*min(1,u/.12)*exp(-u/.8)*cos(8.2*u); }
        return [max(.1,force),max(-1.2,min(1.2,lean))];
    }

    let seenAt, busy = 0, odd = false;
    function draw(time,lamp) {
        if (!alive || !R || document.hidden) return;
        const now = time/1000;
        // While nobody moves anything only the flames do. Every other picture is enough for them.
        if (abs(hall.scrollTop-(seenAt ?? -1)) > .1 || abs(lamp.vx)+abs(lamp.vy) > 6 || lamp.on || lamp.home || lamp.ride) busy = now;
        seenAt = hall.scrollTop;
        if (now-busy > 7 && !stale && (odd = !odd)) return;
        const step = last ? min(.1,now-last) : .016;
        last = now;
        const W0 = hall.clientWidth, H0 = hall.clientHeight, stamp = W0+'x'+H0+'x'+hall.scrollHeight;
        if (stamp !== size) { size = stamp; stale = true; }
        if (stale) measure();
        const {W,H} = plan, top = hall.scrollTop;
        // Entering and leaving, the words slide: the wall goes with them.
        const slide = oath.getBoundingClientRect().top-(plan.oath-top), dy = -top+slide;
        const extra = round(.2*H), tall = H+2*extra;
        // On a phone the five windows stand still while the page moves under them: then the wall stays with them.
        const pane = five.getBoundingClientRect(), pin = plan.sticky && pane.top <= .5 && five.parentElement.getBoundingClientRect().bottom > pane.bottom+.5;
        if (pin !== pinned) { pinned = pin; (pin ? five : hall).prepend(canvas); canvas.classList.toggle('pinned',pin); }
        // Slow machines get fewer points, never fewer pictures. A new size is itself a stumble, so it waits until the page lies still.
        const speed = step > 0 ? (top-(before ?? top))/step : 0;
        before = top; pace += (speed-pace)*(1-exp(-step*18));
        calmed = abs(speed) > 2 ? 0 : calmed+step;
        slow = step > .024 ? min(90,slow+1) : max(0,slow-.5);
        if (!scale) scale = min(devicePixelRatio || 1,2);
        const most = matchMedia('(max-width: 860px)').matches ? 2.6e6 : 3.1e6;
        let fine = min(min(devicePixelRatio || 1,2),scale,sqrt(most/(W*tall)));
        if (slow > 40 && fine > 1 && calmed > .35 && steps < 2) { steps++; scale = max(.75,fine*.82); fine = scale; slow = 0; }
        const w = round(W*fine), h = round(tall*fine);
        if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; canvas.style.width = W+'px'; canvas.style.height = tall+'px'; R.mask?.drop(); R.mask = target(max(1,round(w/2)),max(1,round(h/2))); R.sheet?.drop(); R.sheet = sheet(w,h); }
        // The upper edge of the picture, in the window.
        let from = -extra;
        if (!pinned) { const most = hall.scrollHeight-tall, at = min(top-extra,most); from = at-top; canvas.style.transform = 'translate3d(0,'+at.toFixed(2)+'px,0)'; }
        else canvas.style.transform = 'translate3d(0,'+(-extra-pane.top).toFixed(2)+'px,0)';
        const Y = y => -(y-from), eye = [W/2,Y(H/2),1.5*max(H,.62*W)];
        // What has been lit goes on burning.
        const panes = [], blaze = [];
        fires.forEach((f,i) => {
            const cast = casts[i].getBoundingClientRect(), seen = cast.width > 0 && cast.right > -2*cast.width && cast.left < W+2*cast.width && cast.bottom > -.6*H && cast.top < 1.7*H;
            if (bays[i].classList.contains('lit') && f.at < 0) f.at = now;
            const age = f.at < 0 ? 0 : now-f.at, [force,lean] = flame(now,i), rise = f.at < 0 ? 0 : ease(age/.9)*(1+.35*exp(-age*2.2)*sin(age*9));
            f.level = rise*force;
            panes.push(cast.left+cast.width/2-plan.box.left,Y(cast.bottom),max(1,cast.width*plan.glass),0);
            blaze.push(lean*min(1,age),f.level,(force-.84)*3,seen ? 1 : 0);
        });
        kept += ((oath.classList.contains('lit') ? 1 : 0)-kept)*(1-exp(-step*2.1));
        const pic = plan.picture, turn = -(parseFloat(getComputedStyle(picture).rotate) || 0)*PI/180, pivot = [pic.px,pic.py-.054*H];
        const cx = pic.x+pic.w/2-pivot[0], cy = -(pic.y+pic.h/2-pivot[1]), at = [pivot[0]+cos(turn)*cx-sin(turn)*cy,Y(pivot[1]+dy)+sin(turn)*cx+cos(turn)*cy];
        const lift = .9+.1*(lamp.size/60), light = [lamp.x,Y(lamp.y),(W < 700 ? 84 : 112)*lift], shine = lamp.glow*(1+.05*sin(now*7.1)+.035*sin(now*12.7+1))*1.32;
        // The lamp pushes a key when it lights it, and the key swings on its nail until it has had enough.
        const keys = plan.keys && plan.keys.map((k,i) => {
            const ring = rings[i], y = k.y+dy;
            if (nails[i].classList.contains('struck') && ring.at < 0) ring.at = now;
            const age = ring.at < 0 ? 0 : now-ring.at, fast = 5.1*sqrt(430/KEYS[i][1]);
            ring.level = ring.at < 0 ? 0 : ease(age/.7);
            return {x:k.x,y:Y(y),unit:k.unit,level:ring.level,turn:ring.at < 0 ? 0 : (i < 8 ? 1 : -1)*.115*exp(-age*.62)*sin(fast*age),seen:y > -.7*H && y < 1.8*H};
        });

        gl.bindVertexArray(null);
        const place = (u,x,y,s,r = 0,lift = 0) => { gl.uniform4f(u.at,x,y,s,r); gl.uniform1f(u.lift,lift); };
        let part = 'all';
        const put = m => { const n = part === 'all' ? m.count : m[part]; if (!n) return; gl.bindVertexArray(m.vao); gl.drawElements(gl.TRIANGLES,n,gl.UNSIGNED_INT,part === 'glass' ? 4*m.solid : 0); };
        const seen = i => blaze[4*i+3] > .5, framed = pic.y+dy+pic.h > -.5*H && pic.y+dy < 1.5*H;
        const objects = (u,casting) => {
            for (let i = 0; i < 5; i++) if (seen(i)) { place(u,panes[4*i],panes[4*i+1],panes[4*i+2]); R.lancet.forEach((m,k) => { if (!casting || k >= R.lancet.solid) put(m); }); }
            if (part === 'glass') return;
            if (framed) {
                place(u,at[0],at[1],1,turn); put(R.frame);
                place(u,pivot[0],Y(pic.nail+dy),4.4); put(R.nail);
            }
            keys?.forEach((k,i) => {
                if (!k.seen) return;
                if (!casting) { gl.uniform1f(u.metal,R.keys[i].metal); gl.uniform1f(u.own,k.level); }
                place(u,k.x,k.y,k.unit,k.turn,9*k.unit/.4); put(R.keys[i]);
                place(u,k.x,k.y,4.4*k.unit/.4); put(R.nail);
            });
        };
        // First the shadows that the lamp throws on the wall.
        gl.disable(gl.BLEND); gl.disable(gl.DEPTH_TEST); gl.disable(gl.CULL_FACE);
        gl.bindFramebuffer(gl.FRAMEBUFFER,R.mask.f); gl.viewport(0,0,R.mask.w,R.mask.h); gl.clearColor(0,0,0,1); gl.clear(gl.COLOR_BUFFER_BIT);
        if (shine > .01) {
            const u = R.shade.at; gl.useProgram(R.shade.p);
            gl.uniform2f(u.size,W,tall); gl.uniform3f(u.eye,...eye); gl.uniform3f(u.lamp,...light); gl.uniform1f(u.thrown,1);
            objects(u,true);
        }
        gl.bindFramebuffer(gl.FRAMEBUFFER,R.sheet.f); gl.viewport(0,0,w,h);
        gl.enable(gl.DEPTH_TEST); gl.depthMask(true); gl.clearColor(.0275,.0314,.0431,1); gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
        // Above and below the window only as much as the next pictures can need, on the side where they come from.
        const over = -from, above = min(over,.05*H+max(0,-pace)*.09), under = min(tall-H-over,.05*H+max(0,pace)*.09), low = max(0,floor((tall-H-over-under)*fine));
        gl.enable(gl.SCISSOR_TEST); gl.scissor(0,low,w,min(h,ceil((tall-over+above)*fine))-low);
        [R.tone,R.lean,R.hewn,R.grit,R.mask.t,R.house].forEach((t,k) => { gl.activeTexture(gl.TEXTURE0+k); gl.bindTexture(gl.TEXTURE_2D,t); });
        const course = max(208,min(420,.168*W+.02*H)), hooks = [], marks = [];
        for (let i = 0; i < 16; i++) { const k = keys?.[i]; hooks.push(k ? k.x : 0,k ? k.y-230*k.unit : 0,k ? 470*k.unit : 1,0); marks.push(k ? k.level : 0); }
        const setup = ({p,at:u}) => {
            gl.useProgram(p);
            ['tone','lean','hewn','grit','mask','house'].forEach((name,k) => { if (u[name]) gl.uniform1i(u[name],k); });
            gl.uniform2f(u.size,W,tall); gl.uniform2f(u.page,plan.sticky ? W/2-panes[0] : 0,pane.top-plan.five-from); gl.uniform3f(u.eye,...eye); gl.uniform3f(u.lamp,...light); gl.uniform3f(u.moon,-.44,.62,.65);
            if (u.thrown) gl.uniform1f(u.thrown,0);
            gl.uniform1f(u.glow,shine); gl.uniform1f(u.course,course); gl.uniform1f(u.time,now%64); gl.uniform1f(u.kept,framed ? kept : 0); gl.uniform1f(u.spin,now*2*PI/26); gl.uniform1f(u.rise,high); gl.uniform1f(u.air,.42);
            gl.uniform4fv(u.pane,panes); gl.uniform4fv(u.fire,blaze);
            gl.uniform4f(u.plate,at[0],at[1],framed ? pic.w+3.36*pic.edge : 0,framed ? pic.h+3.36*pic.edge : 0);
            const ks = keys && keys.some(k => k.seen);
            if (ks) { const a = keys[0], b = keys[15]; gl.uniform4f(u.row,(a.x+b.x)/2,(a.y+b.y)/2-200*a.unit,abs(b.x-a.x)+100,abs(a.y-b.y)+560*a.unit); } else gl.uniform4f(u.row,0,0,0,0);
            gl.uniform4fv(u.calm,Array.from({length:9},(_,i) => { const c = plan.calm[i]; return c ? [c[0],Y(c[1]+dy),c[2],c[3]] : [-9e3,9e3,0,0]; }).flat());
            gl.uniform4fv(u.hook,hooks); gl.uniform1fv(u.struck,marks);
        };
        part = 'solid'; setup(R.body); objects(R.body.at,false);
        part = 'glass'; setup(R.pane); objects(R.pane.at,false);
        // The bare wall comes last: what stands before it is not worked out twice.
        setup(R.wall); gl.bindVertexArray(R.none); gl.drawArrays(gl.TRIANGLES,0,3);
        const m = R.mote.at; gl.useProgram(R.mote.p); gl.enable(gl.BLEND); gl.blendFunc(gl.ONE,gl.ONE); gl.depthMask(false);
        gl.uniform2f(m.size,W,tall); gl.uniform3f(m.eye,...eye); gl.uniform3f(m.lamp,...light); gl.uniform1f(m.glow,shine); gl.uniform1f(m.time,now%4096); gl.uniform1f(m.scale,fine); gl.uniform1f(m.top,dy); gl.uniform4fv(m.pane,panes); gl.uniform4fv(m.fire,blaze);
        gl.drawArrays(gl.POINTS,0,W < 700 ? 90 : 190); gl.depthMask(true); gl.disable(gl.BLEND);
        gl.bindFramebuffer(gl.READ_FRAMEBUFFER,R.sheet.f); gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER,null);
        gl.blitFramebuffer(0,0,w,h,0,0,w,h,gl.COLOR_BUFFER_BIT,gl.NEAREST); gl.disable(gl.SCISSOR_TEST);
        gl.invalidateFramebuffer(gl.READ_FRAMEBUFFER,[gl.COLOR_ATTACHMENT0,gl.DEPTH_ATTACHMENT]); gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        if (!canvas.classList.contains('drawn')) canvas.classList.add('drawn');
    }

    function open(dialog) {
        // Asked for ahead of time, while the page rests before the way in, and again when somebody goes in. It is built once.
        if (asked) return;
        asked = true;
        hall = dialog;
        oath = $('.oath',hall); picture = $('.framed',hall); five = $('.five',hall); list = $('.admitted ul',hall);
        if (!oath || !picture || !list || !window.WebGL2RenderingContext) return;
        bays = [...list.children]; casts = bays.map(bay => $('.cast',bay)); nails = [...hall.querySelectorAll('.keys i')];
        canvas = document.createElement('canvas');
        canvas.className = 'room'; canvas.setAttribute('aria-hidden','true');
        hall.prepend(canvas);
        // When the phone takes its memory away the wall goes dark until it is built again. Nothing older ever stands in for it.
        const end = error => { if (error) { console.warn(error.message || error); failed = true; } alive = false; R = null; hall.classList.remove('carved'); canvas.classList.remove('drawn'); };
        canvas.addEventListener('webglcontextlost',event => { event.preventDefault(); end(); });
        canvas.addEventListener('webglcontextrestored',() => { high = 0; size = ''; canvas.width = 1; build().catch(end); });
        new ResizeObserver(() => { stale = true; }).observe(oath);
        // A closed room keeps its stones, but not the large sheets it is drawn on.
        hall.addEventListener('close',() => {
            canvas.classList.remove('drawn'); canvas.width = canvas.height = 1; last = 0; before = null; pace = slow = 0;
            if (R) { R.sheet?.drop(); R.mask?.drop(); R.sheet = R.mask = null; }
        });
        document.fonts?.ready.then(() => { stale = true; });
        build().catch(end);
        polarisRoom.end = end;
    }
    window.polarisRoom = {open,draw(time,lamp) { try { draw(time,lamp); } catch (error) { polarisRoom.end(error); } },get alive() { return alive; },
        // Whether the wall can be seen, or will not come: then its words need not wait for it.
        get there() { return failed || !canvas || canvas.classList.contains('drawn'); }};
})();
