// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Passive tracers in the wake of the nib. Alternate the sign of vortices
// shed into the air, soften their cores and let the filaments rise as they
// cool. No decoration during a shot, on touch or in reduced motion.
(() => {
    'use strict';
    const fine=matchMedia('(any-pointer: fine) and (prefers-reduced-motion: no-preference)');
    const root=document.documentElement;
    const cover=document.querySelector('.approach');
    const hero=document.querySelector('.hero');
    const footer=document.querySelector('.foot');
    let screen,ctx,dpi,width,height,frame=0,last=0,nib,group=0,phase=0;
    const vortices=[];
    const strands=Array.from({length:7},()=>[]);
    const life=1.36;
    const min=Math.min,max=Math.max,sin=Math.sin,cos=Math.cos;
    function allowed() {
        return fine.matches&&!document.hidden&&!hero?.classList.contains('performing')&&
            !root.classList.contains('dusting')&&
            (!hero||root.classList.contains('doors-gone')||root.classList.contains('pre-skip')||
             (cover?.classList.contains('invited')&&!cover.classList.contains('walking')));
    }
    function reset() {
        if(frame) cancelAnimationFrame(frame);
        if(ctx) ctx.clearRect(0,0,width,height);
        vortices.length=0;
        strands.forEach(s=>{s.length=0;});
        nib=null;
        frame=last=0;
        if(screen) screen.hidden=true;
    }
    function size() {
        reset();
        if(!ctx) return;
        width=innerWidth;
        height=innerHeight;
        dpi=min(2,devicePixelRatio,3400/max(width,height));
        screen.width=Math.round(width*dpi);
        screen.height=Math.round(height*dpi);
        ctx.setTransform(dpi,0,0,dpi,0,0);
        ctx.globalCompositeOperation='lighter';
        ctx.lineCap=ctx.lineJoin='round';
    }
    function deposit(e) {
        if(e.pointerType!=='mouse'||e.buttons||!allowed()||footer?.contains(e.target)||e.target.closest?.('input,textarea')) {
            if(frame) reset();
            return;
        }
        if(!ctx) {
            screen=document.createElement('canvas');
            screen.className='incense';
            screen.setAttribute('aria-hidden','true');
            ctx=screen.getContext('2d');
            if(!ctx) return;
            document.body.append(screen);
            size();
        }
        const x=e.clientX,y=e.clientY;
        const t=e.timeStamp*.001;
        const old=nib;
        if(!old||t-old.t>.14||Math.hypot(x-old.x,y-old.y)>210) {
            group++;
            nib={x,y,t};
            return;
        }
        const dx=x-old.x,dy=y-old.y;
        const length=Math.hypot(dx,dy);
        if(length<1.65) return;
        const ux=dx/length,uy=dy/length;
        const speed=min(1,length/max(.007,t-old.t)*.0011);
        const steps=Math.ceil(length/4.8);
        for(let n=1;n<=steps;n++){
            const a=n/steps;
            phase+=length/steps;
            const px=old.x+dx*a, py=old.y+dy*a;
            const f=sin(phase*.046+3.1*t);
            if(!vortices.length||phase-vortices.at(-1).at>30) {
                const sign=sin(phase*.054)>.0?1:-1;
                vortices.push({x:px+sign*uy*6,y:py-sign*ux*6,t,at:phase,
                    v:sign*(450+speed*980),vx:ux*27,vy:uy*27-17});
                if(vortices.length>12) vortices.shift();
            }
            strands.forEach((line,i)=>{
                const gap=(i-3)*(.42+.72*speed)+.8*sin(phase*.039+i*.62);
                line.push({x:px-uy*gap,y:py+ux*gap,t:old.t+(t-old.t)*a,id:group,
                    vx:ux*speed*35-uy*(i-3)*5,vy:uy*speed*35+ux*(i-3)*5,
                    heat:speed*(.81+.15*f)+.082});
                if(line.length>370) line.shift();
            });
        }
        nib={x,y,t};
        if(!frame) {
            screen.hidden=false;
            frame=requestAnimationFrame(flow);
        }
    }
    function advect(p,t,dt) {
        const age=max(0,t-p.t);
        const x=p.x,y=p.y;
        let u=9*sin(y*.033-t*.9)+7*cos(y*.092+t*2.6);
        let v=-14-11*age+6*sin(x*.057-t*1.13);
        for(const eddy of vortices) {
            const dx=x-eddy.x,dy=y-eddy.y;
            const r2=dx*dx+dy*dy;
            if(r2>21500) continue;
            const k=eddy.v/(142+r2);
            u-=k*dy;
            v+=k*dx;
        }
        const inertia=1-Math.exp(-dt*5.13);
        p.vx+=(u-p.vx)*inertia;
        p.vy+=(v-p.vy)*inertia;
        p.x+=p.vx*dt;
        p.y+=p.vy*dt;
    }
    function flow(now){
        frame=0;
        if(!allowed()) {reset();return;}
        const t=now*.001;
        const dt=min(.045,last?t-last:1/60);
        last=t;
        while(vortices.length&&t-vortices[0].t>.94) vortices.shift();
        for(const eddy of vortices) {
            eddy.x+=eddy.vx*dt;
            eddy.y+=eddy.vy*dt;
            eddy.v*=Math.exp(-dt*2.52);
        }
        ctx.clearRect(0,0,width,height);
        for(let i=0;i<strands.length;i++){
            const line=strands[i];
            while(line.length&&t-line[0].t>life) line.shift();
            line.forEach(p=>advect(p,t,dt));
            const amber=i<4;
            ctx.strokeStyle=amber?'rgb(255,199,122)':'rgb(173,212,248)';
            // Draw small overlapping groups, using the midpoint between
            // particles for continuity even on low-rate pointer devices.
            for(let begin=1;begin<line.length-1;) {
                const p=line[begin],back=line[begin-1];
                const age=max(0,(t-p.t)/life);
                const depth=(1-age)**2*(.47+.53*p.heat);
                const gap=Math.hypot(p.x-back.x,p.y-back.y);
                if(p.id!==back.id||gap>28||depth<.005){begin++;continue;}
                const count=min(line.length-1,begin+6);
                ctx.beginPath();
                ctx.moveTo((p.x+back.x)*.5,(p.y+back.y)*.5);
                let k=begin;
                for(;k<count;k++){
                    const a=line[k],b=line[k+1];
                    if(a.id!==b.id||Math.hypot(a.x-b.x,a.y-b.y)>28) break;
                    ctx.quadraticCurveTo(a.x,a.y,(a.x+b.x)*.5,(a.y+b.y)*.5);
                }
                if(i===1||i===4) {
                    ctx.lineWidth=7.+age*18;
                    ctx.globalAlpha=.027*depth;
                    ctx.stroke();
                }
                ctx.lineWidth=.56+age*1.5;
                ctx.globalAlpha=depth*(i===3?.154:.082);
                ctx.stroke();
                begin=k===begin?begin+1:k;
            }
        }
        if(strands[0].length>1) frame=requestAnimationFrame(flow);
        else reset();
    }
    fine.addEventListener('change',reset);
    window.addEventListener('resize',size);
    window.addEventListener('pointermove',deposit,{passive:true});
    window.addEventListener('pointerdown',reset,{passive:true});
    document.addEventListener('visibilitychange',reset);
})();
