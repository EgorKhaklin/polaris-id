// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Three working drawings on one plan: what a person holds at the left, the
// reader at the right, and between them only what crosses.
(() => {
    'use strict';
    const pattern=window.polarisPattern;
    if(!pattern) return;
    const {outline,contacts,land,dipper,handle,pole}=pattern;
    const {min,max,cos,sin,PI,hypot}=Math;
    const circle=2*PI;
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const white='#ffefc8',brass='#f1bd73',bronze='#c5905c',coal='#0a0d12';
    // Our card: midnight-blue enamel in a bright gold rim.
    const enamel=['#22386f','#101f4a','#060d26'],gilt=['#fff3cf','#f0c06a','#9b6a2c','#ffe7ae','#c98f42'];
    const limit=x=>min(1,max(0,x));
    const ease=x=>limit(x)**2*(3-2*limit(x));
    const plates=[...document.querySelectorAll('.caps figure')];
    // Two hands on one line: the old signature and the new.
    const HANDS=['M-11 4C-8-9-2-12-3-3-4 5-10 6-8 1-5-4 0-5 1-1 2 3 4 1 5-1 6-4 9-3 8 1 9 4 11 1 12-1 13-3 15-2 15 1 17 3 21-2 25-1 28 0 30-1 33-3',
        'M-12 0C-5-10 2-10-1-1-4 7-10 7-9 2-7-4 2-6 3-1 3 3 6 2 7-3 9-8 12-6 10 0 9 4 13 2 14-1 16-4 18-3 18 0 19 3 23 0 25-2 28-4 27 4 33 0'];
    const hands=HANDS.map(d=>new Path2D(d));

    // The same two hands as points along their length, for a light that writes them.
    const written=hands.map((hand,k)=>{
        const line=document.createElementNS('http://www.w3.org/2000/svg','path');
        line.setAttribute('d',HANDS[k]);
        const long=line.getTotalLength?.()||0;
        return long?Array.from({length:49},(_,i)=>{const p=line.getPointAtLength(long*i/48);return [p.x,p.y];}):[[-12,0],[33,0]];
    });
    // In the record one light goes from drawing to drawing (passage.js). It asks each of them
    // where it has to be, and nothing in a drawing moves before the light has touched it.
    const drawings=[];
    let guided=false;
    window.polarisDrawings={list:drawings,guide() { guided=true; for(const figure of plates) figure.classList.add('asleep'); }};

    function instrument(figure,number) {
        const canvas=document.createElement('canvas');
        let g=canvas.getContext('2d');
        if(!g||!g.roundRect) return;
        canvas.setAttribute('aria-hidden','true');
        figure.append(canvas);
        let dirty=true,display=0,raf=0,prior=0,inside=false,time=number*.769;
        let width,height,letter=30,wide=1,stamp=null;
        let target=0,hover=0,velocity=0;
        let mouse=0,pitch=0,yaw=0;
        let row=1,turn=0,kept=0;
        // Asleep until the light comes, then on its way for as many seconds as this takes, then at rest.
        const long=[3.1,2.9,5.3][number];
        let state='asleep',went=-1,called=false,poise=0,spot=[0,0],head=[0,0];
        const plane=figure.closest('li');
        // The lamp of the room in the units of this drawing (passage.js, room.js). Without one the light comes from the upper left.
        let lamp=null;
        const near=()=>{ const m=g.getTransform().inverse(); return m.transformPoint(new DOMPoint(lamp[2],lamp[3])); };
        // Where the lamp comes close, a rim of metal answers.
        function glint(weight,reach=26) {
            if(!lamp) return;
            const p=near(),r=reach/max(.2,g.getTransform().a/lamp[4]),halo=g.createRadialGradient(p.x,p.y,0,p.x,p.y,r);
            halo.addColorStop(0,'#fffaf0');halo.addColorStop(.3,'#ffe3a6cc');halo.addColorStop(1,'#ffc46a00');
            g.globalAlpha=1;g.strokeStyle=halo;g.lineWidth=weight*1.15;g.stroke();
        }
        function ink(alpha,color=brass,weight=.215) {
            g.globalAlpha=limit(alpha);
            g.strokeStyle=color;
            g.lineWidth=weight;
            g.stroke();
        }
        function fill(alpha,color=coal) {
            g.globalAlpha=limit(alpha);
            g.fillStyle=color;
            g.fill();
        }
        // The dial of a card that lies still is drawn once, and then printed.
        function rose(x,y,r) {
            const m=g.getTransform(),side=Math.ceil(2.2*r*m.a);
            if(stamp?.width!==side) {
                const page=g;
                stamp=document.createElement('canvas');
                stamp.width=stamp.height=side;
                g=stamp.getContext('2d');
                g.setTransform(m.a,0,0,m.d,side/2,side/2);
                g.lineCap=g.lineJoin='round';
                dial(0,0,r,0);
                g=page;
            }
            g.save();
            g.resetTransform();
            g.globalAlpha=1;
            g.drawImage(stamp,Math.round(m.a*x+m.e-side/2),Math.round(m.d*y+m.f-side/2));
            g.restore();
        }
        function join(path,alpha,color,weight=.215,dash) {
            g.beginPath();
            g.moveTo(...path[0]);
            for(let i=1;i<path.length;i++)g.lineTo(...path[i]);
            if(dash)g.setLineDash(dash);
            // A wire lies on the stone, and has its shade under it.
            if(lamp) { g.save();g.translate(.16,.34);ink(alpha*.8,'#000',weight*2.1);g.restore(); }
            ink(alpha,color,weight);
            glint(weight);
            if(dash) g.setLineDash([]);
        }
        function arc(x,y,r,alpha,color,weight=.19,start=0,end=circle) {
            g.beginPath();
            g.arc(x,y,r,start,end);
            ink(alpha,color,weight);
        }
        function bead(x,y,r,alpha,color=white) {
            g.beginPath();
            g.arc(x,y,r,0,circle);
            fill(alpha,color);
        }
        const names=new Map();
        function print(text,x,y,align,size) {
            const m=g.getTransform(),big=size*m.a,key=text+'|'+align+'|'+letter.toFixed(2)+'|'+big.toFixed(3);
            let slip=names.get(key);
            if(!slip) {
                if(names.size>24) names.clear();
                const page=document.createElement('canvas'),q=page.getContext('2d'),font='500 '+letter+'px Inter,sans-serif',edge=Math.ceil(24+big*letter*.5);
                q.font=font;
                const long=q.measureText(text).width*big,at=align==='left'?0:align==='right'?long:long/2;
                page.width=Math.ceil(long+2*edge);page.height=Math.ceil(big*letter*1.6+2*edge);
                const base=edge+Math.round(big*letter*1.15);
                q.setTransform(big,0,0,big,edge+at,base);
                q.font=font;q.textAlign=align;q.fillStyle='#f4c982';q.shadowColor='#000d';q.shadowBlur=3.5*m.a/lamp[4]+4;
                q.fillText(text,0,0);q.fillText(text,0,0);
                slip={page,x:edge+at,y:base};
                // Until the letters have come, nothing is kept.
                if(!document.fonts||document.fonts.check(font)) names.set(key,slip);
            }
            g.save();
            g.resetTransform();
            g.globalAlpha=1;
            g.drawImage(slip.page,Math.round(m.a*x+m.c*y+m.e-slip.x),Math.round(m.b*x+m.d*y+m.f-slip.y));
            g.restore();
        }
        function name(text,x,y,align='center',size=.1) {
            // With the lamp of the room every name has a soft shade, which is dear: it is set once and then printed.
            if(lamp) { print(text,x,y,align,size);return; }
            g.globalAlpha=1;
            g.fillStyle='#f4c982';
            // Set ten times larger, so that no browser rounds the letters apart.
            g.save();
            g.translate(x,y);
            g.scale(size,size);
            g.font='500 '+letter+'px Inter,sans-serif';
            g.textAlign=align;
            g.fillText(text,0,0);
            g.restore();
        }
        function star(x,y,r,strength=1) {
            const halo=g.createRadialGradient(x,y,0,x,y,r*5);
            halo.addColorStop(0,'#fff3c3');
            halo.addColorStop(.087,'#ffdda3aa');
            halo.addColorStop(.36,'#f7a2484c');
            halo.addColorStop(1,'#ce6d1c00');
            g.globalAlpha=strength;
            g.fillStyle=halo;
            g.fillRect(x-r*5,y-r*5,10*r,10*r);
            g.beginPath();
            for(let i=0;i<8;i++){
                const a=i*PI*.25,h=i%2?.19*r:r;
                g.lineTo(x+h*cos(a),y+h*sin(a));
            }
            g.closePath();
            fill(strength,white);
            bead(x,y,r*.23,strength);
        }
        // The light comes from the upper left, so every solid body leaves
        // its shadow on the wall below it and to the right.
        function blank(x,y,a,b,r,intensity,color=brass,weight=.231,solid=0,card=false) {
            let face=coal;
            if(solid>=.9) {
                let sx=.7,sy=1.1;
                // The shadow lies away from the lamp, and is longer the lower the lamp stands.
                if(lamp) { const p=near(),dx=x-p.x,dy=y-p.y,far=hypot(dx,dy)||1,long=min(1.5,.25+far/42);sx=dx/far*long;sy=dy/far*long+.25; }
                for(const [d,dark] of [[2.6,.2],[1.7,.26],[.8,.34]]) {
                    g.beginPath();
                    g.roundRect(x-a+d*sx,y-b+d*sy,a*2,b*2,r);
                    fill(dark,'#000');
                }
                face=g.createLinearGradient(x-a,y-b,x+a*.3,y+b);
                if(card) enamel.forEach((tone,k)=>face.addColorStop(k/2,tone));
                else { face.addColorStop(0,'#1f2733');face.addColorStop(.5,'#0d1219');face.addColorStop(1,'#07090d'); }
            }
            g.beginPath();
            g.roundRect(x-a,y-b,a*2,b*2,r);
            if(solid) fill(solid,face);
            if(solid>=.9) {
                // The lamp lies on the face as a soft sheen.
                if(lamp) {
                    const p=near(),sheen=g.createRadialGradient(p.x,p.y,0,p.x,p.y,34);
                    sheen.addColorStop(0,card?'#ffcf8c4d':'#ffcf8c38');sheen.addColorStop(1,'#ffb45a00');
                    fill(1,sheen);
                }
                const metal=g.createLinearGradient(x-a,y-b,x+a,y+b);
                if(card) gilt.forEach((tone,k)=>metal.addColorStop(k/4,tone));
                else { metal.addColorStop(0,color);metal.addColorStop(.45,'#8d6232');metal.addColorStop(.72,color);metal.addColorStop(1,'#6d4a26'); }
                ink(card?1:intensity,metal,weight*(card?1.9:1.35));
                glint(weight*(card?1.9:1.35),30);
                // A second, finer edge: the metal has a thickness.
                g.beginPath();
                g.roundRect(x-a+weight*1.5,y-b+weight*1.5,(a-weight*1.5)*2,(b-weight*1.5)*2,max(.1,r-weight*1.5));
                ink(.55,card?'#4a2f12':'#000',weight*.7);
                return;
            }
            ink(intensity,color,weight);
        }
        // Orthographic projection lets arcs and measurements remain true.
        function axis(x,y,z=0) {
            const a=x*cos(yaw)+y*sin(yaw);
            const b=(y*cos(yaw)-x*sin(yaw))*cos(pitch)-z*sin(pitch);
            return [a,b];
        }
        function onSheet(z,draw) {
            const x=axis(1,0),y=axis(0,1),offset=axis(0,0,z);
            g.save();
            g.transform(...x,...y,...offset);
            draw();
            g.restore();
        }
        function dial(x,y,r,t) {
            const n=90;
            for(let i=0;i<3;i++)arc(x,y,r*(1.04-.09*i),i===0?.73:.32,brass);
            for(let i=0;i<n;i++) {
                const a=i*circle/n+.01*t;
                const k=i%5?.94:.88;
                const u=r*cos(a),v=r*sin(a);
                join([[x+u,y+v],[x+k*u,y+k*v]],i%5?.31:.69,brass,i%5?.139:.247);
            }
            for(let i=0;i<16;i++){
                const angle=i*circle/16-.117*t;
                const h=i%2?.49:.705;
                const d=(a,b)=>[x+r*b*cos(a),y+r*b*sin(a)];
                join([d(angle-.116,.28),d(angle,h),d(angle+.116,.28)],.937,white,.25);
            }
            arc(x,y,r*.235,.96,white,.3);
            bead(x,y,r*.18,.86);
        }
        // An arc length parameter prevents a signal from accelerating
        // when it changes from an oblique wire to a shorter vertical run.
        function along(path,travel) {
            const lengths=[0];
            for(let i=1;i<path.length;i++) {
                lengths.push(lengths[i-1]+hypot(path[i][0]-path[i-1][0],path[i][1]-path[i-1][1]));
            }
            const d=lengths.at(-1)*limit(travel);
            const i=max(1,lengths.findIndex(a=>a>=d));
            const u=(d-lengths[i-1])/(lengths[i]-lengths[i-1]||1);
            return [0,1].map(k=>path[i-1][k]*(1-u)+path[i][k]*u);
        }
        function trace(path,travel,scale=1,power=1) {
            if(travel>0&&travel<1) star(...along(path,travel),scale,power*ease(9*travel)*ease(9*(1-travel)));
        }
        function module(x,y,a,light=0) {
            blank(x,y,6.52,5.68,.77,.86,brass,a,1);
            for(const [dx,dy,w,h,r] of [...contacts,land]) {
                blank(x+dx,y+dy,w,h,r,.73,white,a*.77);
                fill(.15+.7*light,brass);
            }
        }
        // The card lies at the left, turned a little out of the plan. So does
        // the phone, where the wallet makes the proof: a card alone cannot.
        function held(draw,phone) {
            pitch=.6+.05*sin(.53*time)+.12*hover;
            yaw=(phone?.14:.2)+.045*cos(.39*time)+mouse*.12;
            const face=2.6+1.6*hover,left=phone?-38.5:-21.8;
            const [body,inner]=phone?[[16.4,33,5.4],[14.6,31.2,3.8]]:[outline,[41.42,25.61,2.31]];
            const at=(x,y)=>axis(x,y,face).map((v,k)=>v*.67+(k?0:left));
            g.save();
            g.translate(left,0);
            g.scale(.67,.67);
            onSheet(-face,()=>blank(0,0,...body,.5,bronze,.34,1));
            onSheet(face,()=>{
                blank(0,0,...body,1,white,.4,1,!phone);
                blank(0,0,...inner,.5,brass,.2);
                if(phone) join([[-3.4,-27.6],[3.4,-27.6]],.85,brass,1.3);
                else module(-27.8,-2.98,.24);
                draw();
            });
            g.restore();
            return at;
        }
        function reader(x,y,lit) {
            blank(x,y,10,15.5,2.2,.85,brass,.34,.9);
            star(x,y,1.2+2.3*lit,.3+.7*lit);
            name('Reader',x,y-17.8);
        }
        // The light wakes the sun on the phone and crosses alone. The number stays in the
        // phone, and the line kept for it at the reader stays empty.
        function proof(t,u) {
            const sun=[0,-6.4],woken=ease(u/.5);
            const at=held(()=>{
                dial(...sun,11.6,t);
                for(let k=0;k<12;k++) {
                    const x=-11.3+k*1.7+(k>>2)*2;
                    join([[x,16.4],[x,20.4]],.8,bronze,.7);
                }
            },true);
            const p=head=at(...sun),route=[p,[12,p[1]],[16,0],[33,0]];
            name('Credential ID',at(16.4,20.6)[0]+3.4,at(0,20.6)[1],'left');
            join(route,.6+.25*woken,brass,.27);
            if(woken) star(...p,2,.9*woken);
            spot=along([...route,[43,0]],ease((u-.6)/1.5));
            const seen=ease((u-1.95)/.3);
            reader(43,0,seen*(1-.5*ease((u-2.6)/.9)));
            join([[36.5,10],[49.5,10]],.7,brass,.3,[1.1,.9]);
            name('Proof',25,-6.4);
        }
        // One card, two signatures, and the same check answers both. The light writes the old
        // one, takes it to the reader, comes back for the new one and is answered again.
        function pair(t,u) {
            const start=k=>k*2.65,part=k=>ease((u-start(k)-.2)/.85);
            const at=held(()=>{
                for(const [k,y] of [-10,11].entries()) {
                    join([[-12,y+6.4],[34,y+6.4]],.45,bronze,.2);
                    g.save();
                    g.translate(0,y);
                    g.globalAlpha=.5;
                    g.strokeStyle=bronze;
                    g.lineWidth=.5;
                    g.stroke(hands[k]);
                    const n=Math.round(48*part(k));
                    if(n) join(written[k].slice(0,n+1),1,k?white:brass,k?.78:.7);
                    g.restore();
                }
            });
            const way=[-10,11].map((y,k)=>[at(34,y),[16,k?8:-8],[21,k?3:-3],[33,k?3:-3]]);
            const pen=k=>{ const [x,y]=written[k][Math.round(48*part(k))];return at(x,y+(k?11:-10)); };
            head=at(written[0][0][0],written[0][0][1]-10);
            let seen=0;
            for(const k of [0,1]) {
                const since=u-start(k);
                join(way[k],(k?.95:.8)*(.65+.35*part(k)),k?brass:bronze,.3);
                if(since<0&&k) continue;
                seen=max(seen,ease((since-1.95)/.25)*(k?1-.5*ease((since-2.5)/.8):1-ease((since-2.35)/.4)));
                spot=since<1.05?pen(k):along([pen(k),...way[k],[43,0]],ease(since-1.05));
                if(!k&&since>2.1) spot=along([[43,0],pen(1)],ease((since-2.1)/.55));
            }
            reader(43,0,seen);
            name('Old',17,-11.2,'left');
            name('New',17,14.2,'left');
        }
        // Two PINs go in and the same light comes out. With either one the answer
        // carries a sealed mark for the issuer, and the reader cannot read it.
        function duress(t,u) {
            const step=(from,to)=>ease((u-from)/(to-from));
            const mid=-7.5,card=1.5,gate=y=>mid+(y-mid)*.3,level=r=>r?5:-20,line=level(row);
            const back=[[card,mid+10.8],[card,29],[-28,29]],out=[[card+17.1,mid],[31,mid]];
            head=[-49.6,state==='running'?line:level(1-turn%2)];
            spot=along([[-49.6,line],[-28,line],[-22.5,line],[-19.5,gate(line)],[card-17.1,gate(line)],[card+.4*pole[0],mid+.4*pole[1]],...out,[41,mid]],ease((u-.1)/2.35));
            // What the light has passed is lit.
            const past=x=>u<0?0:ease((spot[0]-x+2.4)/3.2);
            join(back,.8,brass,.28,[1.1,.8]);
            join(out,.6+.3*past(card+17.1),brass,.28);
            for(const r of [0,1]) {
                const y=level(r),mine=r===row;
                const route=[[-28,y],[-22.5,y],[-19.5,gate(y)],[card-17.1,gate(y)]];
                blank(-41,y,13,5.2,1.6,mine?.62+.38*past(-50):.62,mine&&u>=0?white:brass,.32,.9);
                for(let k=0;k<4;k++) {
                    const x=-49.6+k*5.7,full=mine?past(x):turn>1?1-step(0,.5):0;
                    // An empty place is unlit brass, one line and a half wide.
                    arc(x,y,1.3,1,full?brass:'#996c35',max(.25,162.9/wide));
                    if(full) bead(x,y,1.05,full);
                }
                join(route,mine?.55+.35*past(-28):.55,brass,.28);
            }
            // The card itself, no larger than it is beside a reader.
            g.save();
            g.translate(card,mid);
            g.scale(.4,.4);
            blank(0,0,...outline,1,white,.8,1,true);
            module(-27.8,-2.98,.24,past(card-13)*(1-past(card+14)));
            rose(...pole,13.4);
            g.restore();
            const lit=past(37)*(1-.5*step(2.7,3.6));
            const glow=g.createRadialGradient(41,mid,8,41,mid,19.5);
            glow.addColorStop(0,'#f7a248');
            glow.addColorStop(1,'#ce6d1c00');
            g.globalAlpha=.2*lit;
            g.fillStyle=glow;
            g.fillRect(21,mid-20,40,40);
            reader(41,mid,lit);
            blank(-41,29,13,4.4,1.6,.7,bronze,.3,.9);
            trace(back,(u-1.35)/1.15,.9,.8);
            kept=max(kept,step(2.4,2.75));
            if(kept) star(-41,29,1.5,kept*(.55+.45*step(2.4,2.75)));
            name('PIN',-54,-27.4,'left');
            name('Second PIN',-54,-2.4,'left');
            name('Sealed mark',-54,22.4,'left');
        }
        function render(now) {
            raf=0;
            if(document.hidden || !inside) return;
            const dt=min(.052,(now-prior)*.001);
            prior=now;
            if(!quiet.matches) time+=dt;
            if(dirty) {
                const rect=figure.getBoundingClientRect();
                wide=rect.width;
                // Lines and names: these three small sheets are never drawn coarser.
                const dpi=min(3,max(1.5,devicePixelRatio));
                // The light round the reader goes past the edge of the figure.
                width=canvas.width=Math.ceil(rect.width*1.06*dpi);
                height=canvas.height=Math.ceil(rect.height*dpi);
                dirty=false;
            }
            if(!width||!height) return;
            const scale=width/1.06/108.6;
            const held=window.polarisDrawings.lamp,box=held&&figure.getBoundingClientRect(),fine=box&&width/1.06/box.width;
            lamp=held&&box.width>0?[0,0,(held.x-box.left)*fine,(held.y-box.top)*fine,scale]:null;
            // The names never go under fourteen pixels.
            letter=min(52,max(24,140*108.6/wide));
            g.resetTransform();
            g.clearRect(0,0,width,height);
            // The first line drawn stands on the left line of the page.
            g.translate(54.2*scale,number?height*.5:max(30.6,27.8+.075*letter)*scale);
            g.scale(scale,scale);
            g.lineCap='round';g.lineJoin='round';
            const t=quiet.matches?1.9:time;
            const force=quiet.matches?0:target;
            const shift=force-hover;
            const a=velocity-9*shift;
            hover=force+(-shift+dt*a)*Math.exp(-9*dt);
            velocity=(velocity-9*dt*a)*Math.exp(-9*dt);
            mouse+=(display-mouse)*(1-Math.exp(-dt*5.9));
            // Whoever goes on before it is done finds it done. Without the light of the record a
            // drawing has a small one of its own, and begins again.
            if(guided) {
                if(state!=='asleep') went+=dt*(state==='rest'&&went<long?5:1);
                if(went>long) state='rest';
            } else if((went+=dt)>long+1.7) { went=-.4;row=1-++turn%2; }
            [duress,proof,pair][number](t,quiet.matches?99:went);
            if(!guided&&!quiet.matches&&went>0&&went<long) star(...spot,1.5);
            if(!figure.classList.contains('engraved')) figure.classList.add('engraved');
            if(!quiet.matches) raf=requestAnimationFrame(render);
        }
        function request() {
            if(!raf&&inside&&!document.hidden) raf=requestAnimationFrame(render);
        }
        function show(visible) {
            inside=visible;
            if(!inside){ cancelAnimationFrame(raf); raf=0; return; }
            prior=performance.now();
            request();
        }
        if(window.PolarisGL) {
            window.PolarisGL.observe(figure,show);
            window.PolarisGL.leave([figure],()=>{
                figure.classList.remove('engraved');
                canvas.width=canvas.height=1;
                dirty=true;
            });
        } else show(true);
        new ResizeObserver(()=>{dirty=true;request();}).observe(figure);
        // Each drawing begins when it can be seen: left to right in a
        // row, at once in a column.
        const first=new IntersectionObserver(entries=>{
            if(!entries.some(e=>e.isIntersecting)) return;
            first.disconnect();
            time=plane.previousElementSibling?.offsetTop===plane.offsetTop?-1.5:0;
            if(!guided) { went=-.4;kept=turn=0;row=1; }
        },{threshold:.45});
        first.observe(figure);
        quiet.addEventListener('change',request);
        plane.addEventListener('pointermove',e=>{
            if(e.pointerType!=='mouse'||quiet.matches) return;
            target=1;
            const rect=plane.getBoundingClientRect();
            display=(e.clientX-rect.left)/rect.width-.5;
        });
        plane.addEventListener('pointerleave',()=>{
            target=0;display=0;
        });
        // A drawing that is lit is shown again to whoever rests the pointer on it, or taps it.
        const call=()=>{ if(guided&&state==='rest') called=true; };
        figure.addEventListener('pointerenter',e=>{ if(e.pointerType==='mouse') poise=setTimeout(call,420); });
        figure.addEventListener('pointerleave',()=>{ clearTimeout(poise);called=false; });
        figure.addEventListener('click',call);
        // From the units of the drawing to the window.
        const place=([x,y])=>{
            const box=figure.getBoundingClientRect(),unit=box.width/108.6;
            return [box.left+unit*(54.2+x),box.top+unit*y+(number?.5*box.height:unit*max(30.6,27.8+.075*letter))];
        };
        drawings.push({
            start:()=>place(head),
            spot:()=>state==='running'?place(spot):null,
            size:()=>min(58,max(36,figure.clientWidth/14)),
            ready:()=>inside&&figure.classList.contains('engraved'),
            wanted:()=>state==='asleep'||called,
            begin() { called=false;state='running';went=0;row=1-turn++%2;figure.classList.remove('asleep');request(); },
            rest() { if(state==='running') state='rest'; }
        });
    }
    for(const [number,figure] of plates.entries()) instrument(figure,number);

    // On a phone the three drawings occupy one bay. Its native horizontal
    // scroller leaves the vertical gesture, zoom and momentum to the browser.
    const strip=document.querySelector('.caps');
    if(!strip||plates.length<2)return;
    const narrow=matchMedia('screen and (max-width: 600px) and (orientation: portrait)');
    const rail=document.createElement('div');
    rail.className='drawing-rail';
    rail.setAttribute('role','group');
    rail.setAttribute('aria-label','View a drawing');
    const pages=plates.map(figure=>figure.closest('li'));
    const stops=pages.map((page,i)=>{
        const button=document.createElement('button');
        button.type='button';
        button.setAttribute('aria-label',page.querySelector('h3').textContent);
        button.addEventListener('click',()=>{
            strip.scrollTo({left:page.offsetLeft-pages[0].offsetLeft,behavior:quiet.matches?'instant':'smooth'});
        });
        rail.append(button);
        return button;
    });
    let current=-1;
    function position() {
        const distance=pages[1].offsetLeft-pages[0].offsetLeft;
        const index=distance>0?Math.min(pages.length-1,Math.max(0,Math.round(strip.scrollLeft/distance))):0;
        if(current===index)return;
        current=index;
        stops.forEach((button,i)=>button.setAttribute('aria-pressed',String(i===index)));
    }
    function arrange() {
        strip.classList.toggle('swipe',narrow.matches);
        if(narrow.matches) {
            strip.before(rail);
            position();
        } else rail.remove();
    }
    strip.addEventListener('scroll',position,{passive:true});
    new ResizeObserver(position).observe(strip);
    narrow.addEventListener('change',arrange);
    arrange();
})();
