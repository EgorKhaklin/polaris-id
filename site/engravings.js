// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Working drawings taken through the same blanks and cutters as the
// lacquered object. The diagrams exaggerate depth to separate the sheets.
(() => {
    'use strict';
    const pattern=window.polarisPattern;
    if(!pattern) return;
    const {outline,thickness,contacts,land,dipper,handle,pole}=pattern;
    const {min,max,cos,sin,PI,hypot}=Math;
    const circle=2*PI;
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const white='#ffefc8',brass='#f1bd73',bronze='#c5905c',sky='#9cb9d6',coal='#0b1017';
    const limit=x=>min(1,max(0,x));
    const ease=x=>limit(x)**2*(3-2*limit(x));
    const plates=[...document.querySelectorAll('.caps figure')];

    function instrument(figure,number) {
        const canvas=document.createElement('canvas');
        const g=canvas.getContext('2d');
        if(!g||!g.roundRect) return;
        canvas.setAttribute('aria-hidden','true');
        figure.append(canvas);
        let dirty=true,portion=1,display=0,raf=0,prior=0,inside=false,time=number*.769;
        let width,height;
        let target=0,hover=0,velocity=0;
        let mouse=0,pitch=0,yaw=0;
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
        function blank(x,y,a,b,r,intensity,color=brass,weight=.231,solid=0) {
            g.beginPath();
            g.roundRect(x-a,y-b,a*2,b*2,r);
            if(solid) fill(solid,coal);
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
        function module(x,y,a,t) {
            blank(x,y,6.52,5.68,.77,.86,brass,a,1);
            for(const [j,[dx,dy,w,h,r]] of [...contacts,land].entries()) {
                blank(x+dx,y+dy,w,h,r,.73,white,a*.77);
                const light=.5+.5*sin(t*1.71-j*1.56);
                fill(.068+.17*light,brass);
            }
        }
        function guides() {
            for(let i=-8;i<=8;i++) {
                const x=i*7;
                const bright=i%4===0;
                join([[x,-36.5],[x,-36.5+(bright?1.8:.85)]],bright?.79:.34,brass,.18);
                join([[x,36.5],[x,36.5-(bright?1.8:.85)]],bright?.79:.34,brass,.18);
            }
            for(const i of [-1,1]){
                for(let j=-4;j<=4;j++) {
                    const x=i*56;
                    join([[x,j*7],[x-i*(j===0?2.4:1.2),j*7]],.5,brass,.18);
                }
            }
            join([[-51,0],[51,0]],.25,sky,.13,[1.52,1.28]);
            join([[0,31],[0,-31]],.25,sky,.13,[1.52,1.28]);
        }
        function proof(t) {
            pitch=.623+.077*sin(.53*t)+.18*hover;
            yaw=.203+.069*cos(.39*t)+mouse*.154;
            const reach=3.3+hover*3.1+1.38*sin(.91*t);
            onSheet(-reach,()=>{
                blank(0,0,...outline,.59,sky,.26,.73);
                for(let i=0;i<4;i++) blank(0,0,39.88-.53*i,24.07-.53*i,4.21-.49*i,.39,sky,.146);
            });
            for(const s of [-1,1])for(const r of [-1,1]){
                join([axis(40*s,26*r,-reach),axis(40*s,26*r,reach)],.59,brass,.19,[.48,.77]);
            }
            onSheet(reach,()=>{
                blank(0,0,...outline,1,white,.31,.77);
                blank(0,0,41.42,25.61,2.31,.62,brass,.151);
                module(-27.8,-2.98,.213,t);
                dial(...pole,14.94,t);
                for(const [x,y] of dipper) arc(x,y,1.18,.37,brass,.164);
                const path=dipper.slice(2).concat(dipper.slice(1,3),handle.slice(1));
                join(path,.9,brass,.247);
                for(const [x,y] of path.slice(0,-1)) bead(x,y,.571,.85);
                trace(path,(t*.24)%1,2.31);
                star(...pole,2.04+.69*sin(t*2.03));
                const tilt=-37+74*(.5+.5*cos(t*.72));
                join([[tilt,-23.5],[tilt,23.5]],.5,sky,.128);
                for(let k=0;k<3;k++) join([[8+k*10,18.92],[15+k*10,18.92]],.52,brass,.56);
            });
        }
        function duress(t) {
            const stop=12.62;
            const cool='#c4d3ed';
            const tilt=4.45+.485*hover;
            const y0=-.28;
            const step=(t/5.32)%1;
            const choice=step<.5?-1:1;
            const phase=(step*2)%1;
            arc(0,0,32,.18,sky);
            for(let i=0;i<60;i++) {
                const a=i*circle/60;
                join([[31.3*cos(a),31.3*sin(a)],[32.2*cos(a),32.2*sin(a)]],.34,sky,.186);
            }
            g.save();
            g.rotate(.051*sin(t*.49)+mouse*.065);
            g.scale(tilt,tilt);
            module(0,y0,.062,t);
            g.restore();
            for(const x of [-1,1]) {
                for(let j=-2;j<=1;j++) {
                    const y=(j+.5)*stop-1;
                    const tip=[x*45,(j+.5)*16.86];
                    const route=[[x*29,y],[x*34.15,y],[x*39,tip[1]],tip];
                    join(route,.69,brass,.228);
                    arc(...tip,.971,.73,white,.19);
                    if(x>0) continue;
                    const sign=j<0?-1:1;
                    const hot=sign===choice;
                    const line=[tip,[x*49,tip[1]],[x*49,sign*16.86]];
                    join(line,.48,hot?white:cool,.253);
                    if(hot) trace(route.slice().reverse(),phase/.43,1.45);
                }
            }
            for(const side of [-1,1]) {
                const active=side===choice;
                const power=active?.87:.26;
                const x=-49,y=side*16.86;
                arc(x,y,1.67,power,brass,.27);
                bead(x,y,.87,power,active?white:sky);
            }
            const paths=[[30,-19.93],[34.15,-19.93],[39,-25.29],[45,-25.29],[49,-25.29],[49,0]];
            for (const s of [-1,1]) {
                const wire=paths.map(([x,y])=>[x,s*y]);
                join(wire.slice(3),.54,brass,.221);
                trace(wire,(phase-.582)/.4,1.67);
            }
            star(49,0,1.24+ease((phase-.73)*3.81)*1.8);
        }
        function sheets(t) {
            const wave=ease(.57+.48*sin(t*.65));
            const open=.61+.18*wave+.21*hover;
            pitch=1.138+.042*sin(.48*t)+.157*open;
            yaw=.491+.127*cos(.386*t)+mouse*.236;
            for(const i of [-1,1]) for(const j of [-1,1]){
                const x=i*40,y=j*26;
                join([axis(x,y,-22.3),axis(x,y,22.3)],.54,sky,.196,[.56,.929]);
            }
            thickness.forEach((d,i)=>{
                const z=(i-2)*open*10.5;
                const lit=i===1||i===3;
                const hue=lit?white:brass;
                onSheet(z-5.63*d,()=>blank(0,0,...outline,.53,bronze,.23));
                onSheet(z,()=>{
                    blank(0,0,...outline,.857,hue,.395,.77);
                    if(i===2) {
                        for(let j=0;j<5;j++) blank(0,0,39.88-.536*j,24.07-.536*j,4.24-.49*j,.84,brass,.275);
                        module(-27.8,-2.98,.3,t);
                    } else {
                        blank(0,0,39.32,23.51,2.46,.46,hue,.165);
                    }
                    if(i===4) {
                        dial(...pole,13.85,t);
                        module(-27.8,-2.98,.26,t);
                    }
                    if(lit) {
                        const route=[[-32.8,0],[-6,0],[0,7],[29.81,7]];
                        join(route,.75,white,.459);
                        trace(route,(t*.336)%1,2.86);
                    }
                });
                const [x,y]=axis(-40,26,z);
                join([[-47,y],[x-1,y],[x,y]],.6,hue,.144);
                bead(-48,y,lit?.993:.616,lit?.96:.73);
            });
        }
        function render(now) {
            raf=0;
            if(document.hidden || !inside) return;
            const dt=min(.052,(now-prior)*.001);
            prior=now;
            if(!quiet.matches) time+=dt;
            const share=window.PolarisGL?.share()||1;
            if(dirty||share!==portion) {
                portion=share;
                const rect=figure.getBoundingClientRect();
                const dpi=share*min(2.5,max(1.5,devicePixelRatio));
                width=canvas.width=Math.ceil(rect.width*dpi);
                height=canvas.height=Math.ceil(rect.height*dpi);
                dirty=false;
            }
            if(!width||!height) return;
            const w=120;
            const h=76;
            const scale=min(width/w,height/h);
            g.resetTransform();
            g.clearRect(0,0,width,height);
            g.translate(width*.5,height*.5);
            g.scale(scale,scale);
            g.lineCap='round';g.lineJoin='round';
            const t=quiet.matches?[1.19,1.57,1.71][number]:time;
            const force=quiet.matches?0:target;
            const shift=force-hover;
            const a=velocity-9*shift;
            hover=force+(-shift+dt*a)*Math.exp(-9*dt);
            velocity=(velocity-9*dt*a)*Math.exp(-9*dt);
            mouse+=(display-mouse)*(1-Math.exp(-dt*5.9));
            guides();
            [proof,duress,sheets][number](t);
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
        if(window.PolarisGL)window.PolarisGL.observe(figure,show);
        else show(true);
        new ResizeObserver(()=>{dirty=true;request();}).observe(figure);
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
