// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The chamberstick and the bowed head move about separate joints. Project
// the flame using the very same wrist transform as the brass and wick.
(() => {
    'use strict';
    const portrait = document.querySelector('.keeper');
    if (!portrait || !document.documentElement.classList.contains('lock') ||
        location.protocol === 'file:' || !window.PolarisGL) return;
    const panel = portrait.parentNode;
    const photo = new Image();
    photo.src = 'cathedral/pilgrim.webp';
    const smooth = (a, b, t) => {
        const u = Math.min(1, Math.max(0, (t-a)/(b-a)));
        return u*u*(3-2*u);
    };
    function prepare() {
        const gl = portrait.getContext('webgl', {alpha: false, depth: true, antialias: true});
        if (!gl) return;
        let candle;
        try { candle=window.polarisBeeswax?.(gl); }
        catch (err) { console.warn('Using the painted candlestick.',err); }
        const {program, mesh, texture} = window.PolarisGL;
        const {object,u} = program(gl, `
            attribute vec3 rest;
            attribute vec3 skin;
            uniform vec4 hand, bow;
            uniform float inhale, wind;
            varying vec2 uv;
            varying vec3 pos;
            void main() {
                uv = rest.xy/680.;
                vec3 p = rest;
                // The shoulder lifts before the wrist settles. Hold the
                // chamberstick upright as the elbow takes its weight.
                p.y -= 6.4*inhale*skin.z;
                p.x += 2.1*inhale*skin.z;
                vec3 neck = p - vec3(155.,264.,20.);
                neck.xy = mat2(bow.x,bow.y,-bow.y,bow.x)*neck.xy;
                neck.z += bow.y*neck.x;
                vec3 head = neck + vec3(155.+bow.z,264.+bow.w,20.);
                p = mix(p,head,skin.x);
                float hem = (1.-smoothstep(0.,44.,abs(rest.x+.51*rest.y-393.)))*
                          smoothstep(132.,240.,rest.y)*skin.x;
                p.x += wind*hem*2.35;
                p.z += wind*hem*5.;
                vec3 forearm = rest-vec3(319.,460.,-36.);
                forearm.xy = mat2(hand.x,hand.y,-hand.y,hand.x)*forearm.xy;
                forearm.z += hand.w*.18;
                vec3 palm = forearm + vec3(319.+hand.z,460.+hand.w,-36.);
                p = mix(p,palm,skin.y);
                pos = p;
                gl_Position = vec4(p.xy*vec2(1.,-1.)/340. + vec2(-1.,1.),0.,1.);
            }`,`
            precision highp float;
            uniform sampler2D coat;
            uniform float carved;
            uniform vec3 candle;
            uniform vec4 thermal;
            varying vec2 uv;
            varying vec3 pos;
            void main() {
                vec3 cloth = texture2D(coat,uv).rgb;
                vec3 light = candle - pos;
                light.z -= 55.;
                float incident = 68000./(57500.+dot(light,light));
                float gold = smoothstep(.005,.18,cloth.r-cloth.b*.71);
                float velvet = smoothstep(.026,.32,cloth.r);
                float rim = max(0.,cloth.b-cloth.r);
                vec3 bounce = vec3(1.,.59,.25)*incident*(.072*velvet+.036*gold);
                vec3 result = cloth*(.738+vec3(.29,.23,.19)*incident) + bounce;
                result += vec3(.08,.14,.21)*rim;
                vec2 q = uv*680.-vec2(449.,208.4);
                float t = thermal.x;
                float power = thermal.y;
                float shift = thermal.z;
                float angle = thermal.w;
                // The plate contributes only the hood, gloves and cast
                // brass when the real pillar is in place. Relight the
                // chased metal on the dish and the wear on the leather.
                if(carved>.5 && q.y<131.24 && q.y>-27. && abs(q.x)<41.) result=vec3(0.);
                float dish=smoothstep(130.86,132.23,q.y)*(1.-smoothstep(155.,168.,q.y));
                float gild=smoothstep(.047,.44,cloth.r)*(1.-smoothstep(49.,68.,abs(q.x)));
                float glint=q.x-shift*.73+19.*sin(angle*21.);
                float hot=exp(-glint*glint*.009)*.42+.38*exp(-.006*pow(abs(glint+41.),2.));
                result+=vec3(1.,.763,.409)*hot*dish*gild*power;
                float leather=smoothstep(163.,200.,q.y)*(1.-smoothstep(250.,292.,q.y));
                float crease=max(0.,cloth.r-.031)*leather*exp(-.00013*glint*glint);
                result+=vec3(.274,.191,.112)*crease*power;
                float fillet=exp(-.00016*(q.y+12.)*(q.y+12.))*gold;
                result+=vec3(.117,.083,.041)*fillet*power*exp(-.00013*(q.x+117.)*(q.x+117.));
                // Cold rim light separates the back of the hood from the wall.
                result+=vec3(.103,.167,.221)*rim*(.56+.44*cos(t*.58));
                gl_FragColor = vec4(result,1.);
            }`, 'The candle bearer');
        const n = 96;
        const model = new Float32Array((n+1)*(n+1)*6);
        const faces = new Uint16Array(n*n*6);
        for (let j=0;j<=n;j++) {
            for (let i=0;i<=n;i++) {
                const x = 680*i/n, y = 680*j/n;
                const stick = smooth(340,380,x);
                const bend = smooth(52,330,x)*smooth(363,455,y)* (1-smooth(538,641,y));
                const arm = Math.max(stick,bend);
                const hood = (1-smooth(207,344,y-.26*(x-130)))*(1-stick);
                const chest = smooth(167,298,y)*(1-smooth(302,536,y))*(1-arm);
                const depth = 44*Math.hypot((x-174)/210,(y-203)/429)-86*arm;
                const a = j*(n+1)+i, b = a+n+1;
                model.set([x,y,depth,hood,arm,chest],a*6);
                if (j<n && i<n) {
                    faces.set([a,a+1,b,b,a+1,b+1],(j*n+i)*6);
                }
            }
        }
        const cloth = mesh(gl,object,model,{rest:3,skin:3});
        const index=gl.createBuffer();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,faces,gl.STATIC_DRAW);
        const tex = texture(gl,photo,0);
        cloth.bind();
        gl.viewport(0,0,portrait.width,portrait.height);
        return (t,done,air) => {
            if (done) {
                candle?.close();
                gl.deleteTexture(tex);
                gl.deleteBuffer(cloth.buffer);
                gl.deleteBuffer(index);
                gl.deleteProgram(object);
                portrait.width = 0;
                return;
            }
            const raise = smooth(-.84,1.22,t);
            const gust = smooth(-.02,.662,air.exit);
            const nod = .266*smooth(-.69,1.75,t)+.71*smooth(.01,.836,air.exit)+.076*breathing(t);
            function breathing(time){return Math.sin(1.48*time+.16)+.36*Math.cos(.82*time);}
            const breath = air.breath;
            const tilt = .047*(1-raise) - .012*Math.sin(t*2.4) + .025*gust;
            const c = Math.cos(tilt), s = Math.sin(tilt);
            const dx = 14*(1-raise) - 5.82*gust + .88*Math.sin(2.9*t);
            const dy = 39*(1-raise) - 2.91*breath + .37*Math.sin(t*4.9) - 2.93*gust;
            const x = 319 + 130*c + 251.6*s + dx;
            const y = 460 + 130*s - 251.6*c + dy;
            const lower = -.037*(1-raise)+.109*nod;
            gl.useProgram(object);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            cloth.bind();
            gl.uniform1f(u.carved,candle?1:0);
            gl.uniform4f(u.bow,Math.cos(lower),Math.sin(lower),18*nod,3.4*nod);
            gl.uniform4f(u.hand,c,s,dx,dy);
            gl.uniform1f(u.inhale,breath);
            gl.uniform1f(u.wind,air.wind);
            gl.uniform3f(u.candle,x+air.dx,y+air.dy,-38);
            gl.uniform4f(u.thermal,t,air.power,air.dx,tilt);
            gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
            if(candle) {
                candle.pillar(t,x,y,c,s,air);
                air.flame=candle.flame;
            }
            if (!panel.classList.contains('moving')) panel.classList.add('moving');
            return [x,y];
        };
    }
    photo.decode().then(() => {
        if (!panel.hidden) window.polarisKeeper = prepare();
    }).catch(() => { /* The static portrait still catches the firelight. */ });
})();
