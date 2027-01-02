// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The way of the camera and of the spark, for any window. Nothing here draws. Meters, y up, the visitor looks toward -z.
//   flight.clock(y, {top, from, to})      story clock t (0 to 1) for a scroll position
//   flight.frame(w, h, picture)           what one window needs to know once: keep it until the window changes
//   flight.camera(t, frame)               {eye:[x,y,z], tilt (degrees, up is positive), f, x, y}
//   flight.spark(t, frame)                {p:[x,y,z] in the building, at:[x,y] in the window, z: meters ahead of the eye}
//   flight.see(camera, p)                 [x, y, z]: where a point of the building stands in the window, and how far ahead
//   flight.matrix(camera, w, high, near, far)   view and projection in one, column by column, for WebGL
// f is the focal length in points of the page (CSS pixels). x and y are the place in the window, in points from its top left corner, that the camera looks at straight ahead.
(root => {
    'use strict';
    const {min,max,sin,cos,tan,atan,PI,exp,log,hypot} = Math, clamp = (v,a = 0,b = 1) => min(b,max(a,v)), mix = (a,b,k) => a+(b-a)*k, ramp = (a,b,v) => { v = clamp((v-a)/(b-a)); return v*v*(3-2*v); };
    // t, x, y, z, tilt, focal length (share of the window's width), horizon below the middle (points of a window 1470 wide)
    const CAMERA = [[-.2,0,1.5,0,0,.5,123],[.045,0,1.5,0,0,.5,123],[.12,0,2.3,-.5,9,.52,90],[.20,0,4.2,-1.5,34,.56,40],[.28,0,6.2,-2.6,74,.63,8],[.325,0,6.9,-2.9,90,.682,0],[.52,0,6.9,-2.9,90,.682,0],[.575,0,7.6,-4.0,60,.62,0],[.635,0,8.6,-8.2,21,.60,0],[.70,0,8.3,-17.6,9,.60,0],[.76,0,7.8,-28.5,7.5,.62,0],[.815,0,7.2,-38.5,14,.66,0],[.865,0,6.6,-44.6,34,.74,0],[.905,0,6.3,-46.2,46,.78,0],[1.2,0,6.3,-46.2,46,.78,0]];
    // The first flight is a short one: once round the card's height and up to the star of the vault. The long one comes after the card: down the nave between the rows of
    // candles on its walls, from side to side, each row catching as it goes by (cathedral.js), and up to the rose window.
    // Its bends are as wide as the window lets one see: an upright window sees a narrow strip of the nave, a wide one the whole of it.
    const WIND = [.07,.29],
        WALL = -50.55, ring = a => [5.95*sin(a),20.42+5.95*cos(a),WALL];
    const SPARK = [[-.1,-5.037,1.525,-7.469],[.03,-5.037,1.525,-7.469],[.07,-3.6,3.2,-10.5],[.105,-2.3,5.6,-13],[.14,.3,8.6,-14.4],[.17,2.1,12.2,-14.6],[.20,1.7,16.6,-13.6],[.23,-.6,21,-12],[.26,-1.2,24.4,-10.4],[.29,0,25.6,-8.4],[.325,0,14,-4.2],[.345,.30,8.72,-2.78],[.40,.30,8.72,-2.78],[.41,-.2,8.72,-2.95],[.45,-.2,8.72,-2.95],[.46,.34,8.72,-3.1],[.515,.34,8.72,-3.1],[.540,.3,13.6,-5.4],[.556,1.7,15.5,-9.1],[.572,-2.5,15.2,-14.6],[.588,2.9,14.9,-21],[.604,-2.9,14.7,-27.6],[.619,2.7,14.7,-34.3],[.633,-2.2,15.1,-41],[.645,.7,17.8,-46],[.656,.2,23.2,-49.2],[.666,...ring(-.12)],...Array.from({length:12},(_,i) => [.670+.052*(i/11),...ring(-.12+3.26*i/11)]),
        // Off the window it comes down past the carved star, on the visitor's side of it; pulls out from the wall, dives, dips under the point of the arch (10.06 high), and goes through close below its stones and on.
        [.742,.02,14.0,WALL+.3],[.762,.34,13.0,WALL+.22],[.780,.66,12.25,WALL+.26],[.795,.62,11.5,WALL+.70],[.806,.36,10.62,WALL+1.02],[.819,.10,9.82,WALL+.62],[.832,-.05,9.34,WALL+.04],[.845,-.05,9.21,WALL-.62],[.858,.03,9.22,WALL-1.46],[.873,.11,9.17,WALL-2.75],[.890,.15,8.92,WALL-4.6],[.91,.16,8.35,WALL-6.7],[1,0,7,WALL-9],[1.2,0,7,WALL-9]];
    const PASS = [[.59,-.38],[.785,.22],[.835,.375],[.915,.59],[.968,.82],[1,1],[1.4,1]];
    const line = (K,t) => { let i = 0; while (i < K.length-2 && t >= K[i+1][0]) i++; const a = K[i], b = K[i+1], u = clamp((t-a[0])/(b[0]-a[0])); return a.slice(1).map((v,k) => v+(b[k+1]-v)*u); };
    // Between the lines everything glides: a soft window lies over them.
    const soft = (K,t,w,n = 33) => { let s = 0, o = null; for (let i = 0; i < n; i++) { const x = -1+2*(i+.5)/n, g = (1-x*x)**3, p = line(K,t+w*x); o = o ? o.map((v,k) => v+g*p[k]) : p.map(v => v*g); s += g; } return o.map(v => v/s); };
    const under = t => { const w = min(.03,max(.0001,1-t)); let s = 0, n = 0; for (let i = 0; i < 9; i++) { const x = (i-4)/4.5, g = (1-x*x)**2; s += g*line(PASS,t+w*x)[0]; n += g; } return clamp(s/n); };
    const bow = w => { w = clamp(w); return .335*(w < .724 ? 1.16*w : 1-2.1*(1-w)*(1-w)); };
    const clock = (y,{top,from,to}) => y <= 0 ? 0 : y < top ? bow(y/top) : y < from ? mix(.335,.52,(y-top)/max(1,from-top)) : .52+.48*clamp((y-from)/max(1,to-from));
    // The gate: half its width, its foot, its wall, where its arch begins (in half widths above the foot).
    const HALF = 2.25, FOOT = 4.35, GATE = -50.9, SPRING = -.1, RISE = 2.637;
    // picture: how tall the drawn picture is when it is taller than the window (a phone whose bars slide away). face: where her face stands in the window at the end.
    function frame(w,h,picture = h,face = null) {
        const side = w > h, lens = .78*max(w,1.2*h), z = lens/(side ? .39*w : .6*w), beta = atan((picture-.5*h)/lens), bare = min(2.1*atan(.5*h/lens),.84);
        return {w,h,picture,lens,z,y:max(.3,SPRING+RISE-z*tan(PI/2-beta-bare)),axis:(side ? .7 : .5)*w,face:face || [.75*w,.46*h]};
    }
    function camera(t,F) {
        const wide = min(.042,max(.0001,min(t < .5 ? t : 9,1-t))), [ex,ey,ez,tilt0,focal,horizon] = soft(CAMERA,t,wide), {w,h} = F; let f = focal*w, x = .5*w, y = .5*h+horizon/1470*w, tilt = tilt0, eye = [ex,ey,ez], v = 0;
        if (w/h < 1.5) { const k = max(1,min(2.6,1.5*h/w))**.8; f *= k; y = h/2+(y-h/2)*k; }                    // an upright window looks through a longer lens
        if (t > .765) {                                                                                        // from here the way under the arch, as the page frames the court behind it
            v = under(t); const e = ramp(.765,.865,t), low = F.y*(1-ramp(.1,.88,v)), far = -F.z+(F.z+.95)*ramp(.14,1,v), look = 90*(1-ramp(0,.82,v));
            f = exp(mix(log(f),log(F.lens),e)); x = mix(x,F.axis,e); y = mix(y,.5*h,e); tilt = mix(tilt,look,e); eye = [0,mix(ey,FOOT+HALF*(low-SPRING),e),mix(ez,GATE-HALF*far,e)];
        }
        return {eye,tilt,f,x,y,v};
    }
    const see = (c,p) => { const d = p.map((v,i) => v-c.eye[i]), q = c.tilt*PI/180, z = -d[2]*cos(q)+d[1]*sin(q), u = d[1]*cos(q)+d[2]*sin(q); return [c.x+c.f*d[0]/z,c.y-c.f*u/z,z]; };
    function flown(t,F) {
        const c = camera(t,F), to = soft(SPARK,t,.010,15), bend = ramp(WIND[0],WIND[0]+.05,t)*(1-ramp(WIND[1]-.04,WIND[1]+.02,t)); if (bend > 0) to[0] *= mix(1,min(2.1,max(.72,1.05*F.w/c.f)),bend);
        const near = 1-min(.19,.34/hypot(...to.map((v,i) => v-c.eye[i])))*ramp(.752,.778,t)*(1-ramp(.858,.874,t)), p = to.map((v,i) => c.eye[i]+(v-c.eye[i])*near), k = ramp(.868,.972,t); let [x,y,z] = see(c,p);
        if (!(z > .3)) { const q = c.tilt*PI/180, d = p.map((v,i) => v-c.eye[i]); z = .3; x = c.x+c.f*d[0]/z; y = c.y-c.f*(d[1]*cos(q)+d[2]*sin(q))/z; }
        if (k > 0) { x = mix(x,F.face[0],k)-.055*F.w*sin(PI*k)**2; y = mix(y,F.face[1],k); z = mix(z,13,k); }      // ahead to her face
        const a = (x-c.x)/c.f*z, b = (c.y-y)/c.f*z, q = c.tilt*PI/180; return {at:[x,y],z,p:[c.eye[0]+a,c.eye[1]+b*cos(q)+z*sin(q),c.eye[2]+b*sin(q)-z*cos(q)]};
    }
    // Under the arch the camera tilts back while the light goes ahead of it, and in the window the two together would shake it.
    // There it takes the middle of the way just before and just after: a matter of t alone, so it is the same going back.
    let last = null;
    function spark(t,F) {
        if (last && last.t === t && last.w === F.w && last.h === F.h && last.picture === F.picture && last.face === F.face[0]) return {at:[...last.at],z:last.z,p:[...last.p]};
        const wide = (.018*ramp(.770,.80,t)+.022*ramp(.855,.90,t))*(1-ramp(.955,1,t)); let one = null;
        if (wide < .0005) one = flown(t,F);
        else {
            let x = 0, y = 0, z = 0, n = 0; for (let i = 0; i < 11; i++) { const u = (i-5)/5.5, g = (1-u*u)**2, s = flown(t+wide*u,F); x += g*s.at[0]; y += g*s.at[1]; z += g*s.z; n += g; }
            x /= n; y /= n; z /= n; const c = camera(t,F), a = (x-c.x)/c.f*z, b = (c.y-y)/c.f*z, q = c.tilt*PI/180; one = {at:[x,y],z,p:[c.eye[0]+a,c.eye[1]+b*cos(q)+z*sin(q),c.eye[2]+b*sin(q)-z*cos(q)]};
        }
        last = {t,w:F.w,h:F.h,picture:F.picture,face:F.face[0],at:[...one.at],z:one.z,p:[...one.p]}; return one;
    }
    function matrix(c,w,high,near = .22,far = 150) {
        const q = c.tilt*PI/180, C = cos(q), S = sin(q), sx = 2*c.f/w, sy = 2*c.f/high, ox = 2*c.x/w-1, oy = 1-2*c.y/high, a = (far+near)/(far-near), b = -2*far*near/(far-near), [ex,ey,ez] = c.eye;
        // rows: right, up, ahead
        const R = [1,0,0,-ex], U = [0,C,S,-ey*C-ez*S], A = [0,S,-C,-ey*S+ez*C], X = R.map((v,i) => sx*v+ox*A[i]), Y = U.map((v,i) => sy*v+oy*A[i]), Z = A.map((v,i) => a*v+(i === 3 ? b : 0));
        return new Float32Array([0,1,2,3].flatMap(i => [X[i],Y[i],Z[i],A[i]]));
    }
    root.flight = {clock,frame,camera,spark,see,matrix,under,CAMERA,SPARK};
})(typeof globalThis === 'undefined' ? this : globalThis);
