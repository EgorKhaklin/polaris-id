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
    const limit=x=>min(1,max(0,x));
    const ease=x=>limit(x)**2*(3-2*limit(x));
    const plates=[...document.querySelectorAll('.caps figure')];
    // Two hands on one line: the old signature and the new.
    const hands=['M-11 4C-8-9-2-12-3-3-4 5-10 6-8 1-5-4 0-5 1-1 2 3 4 1 5-1 6-4 9-3 8 1 9 4 11 1 12-1 13-3 15-2 15 1 17 3 21-2 25-1 28 0 30-1 33-3',
        'M-12 0C-5-10 2-10-1-1-4 7-10 7-9 2-7-4 2-6 3-1 3 3 6 2 7-3 9-8 12-6 10 0 9 4 13 2 14-1 16-4 18-3 18 0 19 3 23 0 25-2 28-4 27 4 33 0'].map(d=>new Path2D(d));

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
        let row=1,began=0,kept=0,answered=0;
        const plane=figure.closest('li');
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
            ink(alpha,color,weight);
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
        function name(text,x,y,align='center',size=.1) {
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
        function blank(x,y,a,b,r,intensity,color=brass,weight=.231,solid=0) {
            let face=coal;
            if(solid>=.9) {
                for(const [d,dark] of [[2.6,.2],[1.7,.26],[.8,.34]]) {
                    g.beginPath();
                    g.roundRect(x-a+d*.7,y-b+d*1.1,a*2,b*2,r);
                    fill(dark,'#000');
                }
                face=g.createLinearGradient(x-a,y-b,x+a*.3,y+b);
                face.addColorStop(0,'#1d222b');
                face.addColorStop(1,coal);
            }
            g.beginPath();
            g.roundRect(x-a,y-b,a*2,b*2,r);
            if(solid) fill(solid,face);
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
        function trace(path,travel,scale=1,power=1) {
            if(travel<0||travel>1) return;
            const lengths=[0];
            for(let i=1;i<path.length;i++) {
                lengths.push(lengths[i-1]+hypot(path[i][0]-path[i-1][0],path[i][1]-path[i-1][1]));
            }
            const d=lengths.at(-1)*travel;
            const i=max(1,lengths.findIndex(a=>a>=d));
            const u=(d-lengths[i-1])/(lengths[i]-lengths[i-1]||1);
            star(...[0,1].map(k=>path[i-1][k]*(1-u)+path[i][k]*u),scale,power);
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
                blank(0,0,...body,1,white,.4,1);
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
        // The star crosses. The number stays in the phone, and the line kept
        // for it at the reader stays empty.
        function proof(t) {
            const u=t%5.2,sun=[0,-6.4];
            const at=held(()=>{
                dial(...sun,11.6,t);
                for(let k=0;k<12;k++) {
                    const x=-11.3+k*1.7+(k>>2)*2;
                    join([[x,16.4],[x,20.4]],.8,bronze,.7);
                }
            },true);
            const p=at(...sun),route=[p,[12,p[1]],[16,0],[33,0]];
            name('Credential ID',at(16.4,20.6)[0]+3.4,at(0,20.6)[1],'left');
            join(route,.85,brass,.27);
            star(...p,2,.9);
            trace(route,(u-.5)/1.3,1.7);
            const seen=quiet.matches?1:ease((u-1.8)/.3)*(1-ease((u-4.6)/.6));
            answered=max(answered,seen);
            reader(43,0,.45*answered+.55*seen);
            join([[36.5,10],[49.5,10]],.7,brass,.3,[1.1,.9]);
            name('Proof',25,-6.4);
        }
        // One card, two signatures, and the same check answers both.
        function pair(t) {
            const u=t%6.4;
            const at=held(()=>{
                for(const [k,y] of [-10,11].entries()) {
                    join([[-12,y+6.4],[34,y+6.4]],.45,bronze,.2);
                    g.save();
                    g.translate(0,y);
                    g.globalAlpha=1;
                    g.strokeStyle=k?white:bronze;
                    g.lineWidth=k?.74:.66;
                    g.stroke(hands[k]);
                    g.restore();
                }
            });
            let seen=0;
            for(const [k,y] of [-10,11].entries()) {
                const route=[at(34,y),[16,k?8:-8],[21,k?3:-3],[33,k?3:-3]];
                join(route,k?.95:.8,k?brass:bronze,.3);
                trace(route,(u-.4-k*2.6)/1.1,1.5,k?1:.75);
                const rise=u-1.5-k*2.6;
                seen=max(seen,ease(rise/.2)*(1-ease((rise-1.5)/.7)));
            }
            answered=max(answered,seen);
            reader(43,0,quiet.matches?1:.45*answered+.55*seen);
            name('Old',17,-11.2,'left');
            name('New',17,14.2,'left');
        }
        // Two PINs go in and the same light comes out. The signal goes
        // back to the left, and the reader never has it.
        function duress(t) {
            if(quiet.matches) {row=1;began=0;}
            else if(t-began>4.6) {row=1-row;began=t;}
            const u=t-began;
            const step=(from,to)=>ease((u-from)/(to-from));
            const fade=1-step(3.9,4.5);
            const mid=-7.5,card=1.5;
            const back=[[card,mid+10.8],[card,29],[-28,29]],out=[[card+17.1,mid],[31,mid]];
            join(back,.8,brass,.28,[1.1,.8]);
            join(out,.9,brass,.28);
            for(const r of [0,1]) {
                const y=r?5:-20,mine=r===row;
                const route=[[-28,y],[-22.5,y],[-19.5,mid+(y-mid)*.3],[card-17.1,mid+(y-mid)*.3]];
                blank(-41,y,13,5.2,1.6,mine?1:.62,mine?white:brass,.32,.9);
                for(let k=0;k<4;k++) {
                    const x=-49.6+k*5.7;
                    // An empty place is unlit brass, one line and a half wide.
                    arc(x,y,1.3,1,mine?brass:'#996c35',max(.25,162.9/wide));
                    if(mine) bead(x,y,1.05,step(k*.11,k*.11+.09)*fade);
                }
                join(route,mine?.9:.55,brass,.28);
                if(mine) trace(route,(u-.48)/.32,1.5);
            }
            // The card itself, no larger than it is beside a reader.
            g.save();
            g.translate(card,mid);
            g.scale(.4,.4);
            blank(0,0,...outline,1,white,.8,1);
            module(-27.8,-2.98,.24,step(.72,.8)*(1-step(.86,1.3)));
            rose(...pole,13.4);
            g.restore();
            trace(out,(u-.8)/.24,1.5);
            answered=max(answered,step(1,1.18));
            const lit=.45*answered+.55*step(1,1.18)*fade;
            const glow=g.createRadialGradient(41,mid,8,41,mid,19.5);
            glow.addColorStop(0,'#f7a248');
            glow.addColorStop(1,'#ce6d1c00');
            g.globalAlpha=.2*lit;
            g.fillStyle=glow;
            g.fillRect(21,mid-20,40,40);
            reader(41,mid,lit);
            blank(-41,29,13,4.4,1.6,.7,bronze,.3,.9);
            if(row) {
                trace(back,(u-.84)/.6,.9);
                kept=max(kept,step(1.4,1.7));
            }
            if(kept) star(-41,29,1.5,kept*(row?.45+.55*step(1.4,1.7):1-.55*step(0,.5)));
            name('PIN',-54,-27.4,'left');
            name('Second PIN',-54,-2.4,'left');
            name('Duress signal',-54,22.4,'left');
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
            [duress,proof,pair][number](t);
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
            began=kept=answered=0;row=1;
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
    }
    for(const [number,figure] of plates.entries()) instrument(figure,number);
})();
