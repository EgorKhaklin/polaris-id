// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Two camera setups share the machined object. The stage camera can
// turn over the card while the magnifier is in motion. The other camera
// travels with the score and is returned to the reader on interaction.
(() => {
    'use strict';
    const stage=document.getElementById('stage'),band=document.getElementById('band');
    const card=document.getElementById('laminate'),close=document.getElementById('close');
    if(!card||!stage||!window.polarisLaminator||location.protocol==='file:') return;
    const motion=matchMedia('(prefers-reduced-motion: reduce)');
    const {sin,cos,PI,exp}=Math;
    const tau=2*PI;
    const clip=x=>Math.min(1,Math.max(0,x));
    const ease=x=>clip(x)**2*(3-2*clip(x));
    const mix=(a,b,t)=>a+(b-a)*t;
    const specimen=document.createElement('canvas');
    specimen.setAttribute('aria-hidden','true');
    specimen.className='specimen';
    stage.insertBefore(specimen,stage.querySelector('.lens'));
    const home=card.parentNode;
    const holder=close.querySelector('.assembly');
    const first=window.polarisLaminator(specimen,()=>{
        projection=null;
        stage.classList.remove('machined');
    });
    const second=window.polarisLaminator(card,()=>{
        band.classList.remove('ready');
        close.classList.remove('ready');
        document.dispatchEvent(new Event('plr-flat'));
    });
    const prime=()=>second.prime().then(drawn=>{
        if(!drawn) document.dispatchEvent(new Event('plr-flat'));
        return drawn;
    });

    // A damped return for the bracket. Closed form keeps the damping and
    // angular velocity stable when refresh rates or tab visibility change.
    function oscillator(frequency) {
        let x=0,v=0;
        return (target,dt)=>{
            const w=frequency,d=target-x;
            const k=v-w*d;
            x=target+(-d+dt*k)*exp(-w*dt);
            v=(v-w*dt*k)*exp(-w*dt);
            return x;
        };
    }
    // Same right-handed axes, focal length and aspect as the vertex shader.
    // The lens is anchored in millimetres. To drag it, intersect the mouse
    // ray with the outward-facing enamel, even on the back of the card.
    let projection;
    function camera([pitch,yaw,roll,x,y,size],w,h) {
        function rotate(a,b,c) {
            const dx=a*cos(yaw)-c*sin(yaw),z=a*sin(yaw)+c*cos(yaw);
            const dy=b*cos(pitch)+z*sin(pitch);
            return [dx*cos(roll)-dy*sin(roll),dx*sin(roll)+dy*cos(roll),z*cos(pitch)-b*sin(pitch)];
        }
        const ex=rotate(1,0,0),ey=rotate(0,1,0),normal=rotate(0,0,1);
        const side=normal[2]<0?-1:1, z=side*.38;
        const f=246,k=size/85.6;
        function project(a,b){
            const p=rotate(a,b,z);
            const span=k*f/(f-p[2]);
            return [x+p[0]*span/w,y-p[1]*span/h];
        }
        function trace(u,v) {
            const rx=(u-x)*w/k,ry=(y-v)*h/k;
            const ray=axis=>rx*axis[0]+ry*axis[1]-f*axis[2];
            const d=ray(normal);
            const t=(z-f*normal[2])/d;
            if(t<.62||t>1.38||!Number.isFinite(t)) return null;
            return [ray(ex)*t+f*ex[2],ray(ey)*t+f*ey[2]];
        }
        const alignment=ease((Math.abs(normal[2])-.09)/.315);
        // Mirror the eye across the wet flags. The nave shader intersects
        // its rays with this same plane in millimetres, including on a turn.
        function floor(rect,room,strength) {
            const cx=(rect.left-room.left+x*rect.width)/room.width;
            const cy=(rect.top-room.top+y*rect.height)/room.width;
            const mm=k/room.width;
            const bottom=Math.abs(ex[1])*42.8+Math.abs(ey[1])*26.99;
            const clearance=(.647*room.height/room.width-cy)/mm;
            const rise=Math.max(bottom,clearance)+3.2;
            return {basis:[...ex,...ey,...normal],pose:[cx,cy,mm,-2*rise],strength};
        }
        return {trace,project,alignment,side,floor};
    }
    // Positions in the winding, module and foil, in card coordinates.
    const stations=[
        [[-27.8,2.98],[32.36,-17.87]],
        [[-27.8,2.98],[32.19,-15.25]],
        [[-27.8,2.98],[18.84,4.48]]
    ];
    const yawSpring=oscillator(7.6),pitchSpring=oscillator(8.57);
    const rock=oscillator(14.7),tilt=oscillator(15.4);
    const turnSpring=oscillator(8.79);
    let last=0,index=0,orientation=0;
    const poses=[
        [.69,.081,-.065,.628,.454,.493],
        [.586,PI-.16,.118,.626,.458,.478],
        [.772,tau+.375,.046,.631,.443,.496]
    ];
    let from=poses[0],pose=poses[0],to=poses[0],turnAt=-10,duration=1.39;
    let velocity=poses[0].map(()=>0),momentum=velocity;
    let bank=0,startBank=0;
    function hero({now,view,lens,x,y,grip,arrival=1,scale=1,rect,room,density=1}) {
        if(motion.matches) return;
        const t=now*.001,dt=Math.min(.12,(now-last)*.001);
        last=now;
        if(view!==index) {
            const dir=(view-index+3)%3===1?1:-1;
            from=pose;
            momentum=velocity;
            startBank=bank;
            const a=poses[index][1],b=poses[view][1];
            let rotation=b-a;
            if(dir>0&&rotation<-.5)rotation+=tau;
            if(dir<0&&rotation>.5)rotation-=tau;
            // Third position is an oblique view of the front. It only
            // needs a short tilt to return to the opening angle.
            if(index===2&&view===0) rotation=b+tau-a;
            if(index===0&&view===2) rotation=b-tau-a;
            orientation+=rotation;
            to=poses[view].slice();
            to[1]=poses[0][1]+orientation;
            // Rapid presses can queue several complete revolutions before
            // the first turn is over. Use the equivalent nearby orientation.
            while(Math.abs(to[1]-from[1])>PI*1.42) {
                orientation-=Math.sign(to[1]-from[1])*tau;
                to[1]=poses[0][1]+orientation;
            }
            duration=1.05+.34*clip(Math.abs(to[1]-from[1])/PI);
            index=view;
            turnAt=t;
        }
        const u=clip((t-turnAt)/duration),amount=ease(u);
        // Carry both angular momentum and the existing pitch/foreshortening
        // across a reversal. A new target must not reset the edge-on pose.
        const a=bank=(1-amount)*(startBank+4*amount*(1-startBank));
        pose=to.map((v,i)=>mix(from[i],v,amount)+momentum[i]*duration*u*(1-u)**3);
        velocity=to.map((v,i)=>(v-from[i])*6*u*(1-u)/duration+momentum[i]*(1-u)**2*(1-4*u));
        const travel=1-ease(arrival);
        const turn=turnSpring(pose[1],dt);
        const wx=yawSpring(x,dt),wy=pitchSpring(y,dt);
        const dx=rock(grip?Math.tanh(grip.dx*6.14)*1.12:0,dt);
        const dy=tilt(grip?Math.tanh(grip.dy*5.37)*.447:0,dt);
        const drift=(1-travel)*scale;
        const active=first.render(t,(width,height)=>{
            const pitch=pose[0]-.24*a-.59*travel+drift*(wy*.127+.027*cos(t*.637))+dy;
            const yaw=pose[1]+(turn-pose[1])*.21+1.159*travel+drift*(wx*.183+.037*sin(t*.541))+dx;
            const roll=pose[2]-.067*travel+.073*a+.013*cos(t*.714)*drift;
            const y=pose[4]+.113*travel+.0029*sin(.967*t)*drift-.009*a;
            const span=pose[5]*width*(1.-.092*a-.22*travel);
            const optic=[pitch,yaw,roll,pose[3]-.048*travel,y,span,0];
            projection=camera(optic,width,height);
            projection.station=stations[view];
            if(rect && room && room.width>0) {
                projection.reflection=projection.floor(rect,room,density*ease(arrival));
            }
            return optic;
        },typeof lens==='function'?()=>lens(projection):lens,[wx,wy]);
        if(active&&!stage.classList.contains('machined')) stage.classList.add('machined');
        return !!active;
    }
    // Let the page fetch the sequence of printed frames only when the
    // real card cannot draw. The first draw is warmed under the moon.
    let report;
    const available=new Promise(resolve=>{report=resolve;});
    const activate=()=>{
        if(motion.matches) return;
        first.prime().then(report,()=>report(false));
    };
    // The studio credit and exterior have priority on first load. The
    // card starts warming up while the moon is still above the steeple.
    if(document.documentElement.classList.contains('lock')) {
        setTimeout(activate,3870);
        document.addEventListener('plr-open',activate,{once:true});
    } else if (window.polarisDoors) {
        // Start the live card when the room opens. An interrupted visit
        // skips straight to rest, so it also needs a chance to start.
        document.addEventListener('plr-open',activate,{once:true});
        document.addEventListener('plr-settled',activate,{once:true});
    } else activate();
    motion.addEventListener('change',()=>{
        if(motion.matches) {
            stage.classList.remove('machined');
            close.classList.remove('ready');
            band.classList.remove('ready');
        } else activate();
    });
    function draw({time:t,amount,spin,shift=0,zoom=1}){
        return second.render(t,(w,h)=>{
            const portrait=w<=h*1.08;
            const turn=ease(spin);
            const pitch=.615+.417*amount+.067*turn+.019*cos(t*.76);
            const yaw=-.35+.59*turn+.055*sin(t*.66);
            const roll=.145-.41*turn+.018*sin(t*.48);
            const span=portrait?Math.min(w*.79,h*.467):Math.min(w*.468,h*.815);
            const x=portrait?.5:.689-.009*turn;
            const y=(portrait?.572:.527)+shift-1.3*sin(.85*t)/h;
            return [pitch,yaw,roll,x,y,span*zoom*(1-.079*amount+.042*turn),amount];
        });
    }
    let called=false;
    function summon() {
        if(called) return;
        called=true;
        window.PolarisGL.quietly(prime,true);
    }
    function relocate(parent) {
        if(card.parentNode===(parent||home)) return;
        band.classList.remove('ready');
        close.classList.remove('ready');
        (parent||home).appendChild(card);
    }
    function manual(progress,now) {
        if (motion.matches) return;
        if (card.parentNode===holder) relocate();
        if (card.parentNode!==home) return;
        const amount=ease((progress-.064)/.757);
        const spin=ease((progress+.129)/1.191);
        if(draw({time:now*.001,amount,spin})) band.classList.add('ready');
        else summon();
    }
    let mouseX=0,mouseY=0,previous=0;
    close.addEventListener('pointermove',e=>{
        if(e.pointerType==='mouse') {
            mouseX=e.clientX/innerWidth-.5;
            mouseY=e.clientY/innerHeight-.5;
        }
    });
    close.addEventListener('pointerleave',()=>{ mouseX=mouseY=0; });
    const returnX=oscillator(6.73),returnY=oscillator(6.1);
    function coda(scroll,now) {
        if(!holder||motion.matches) return;
        if(card.parentNode===home) relocate(holder);
        if(card.parentNode!==holder) return;
        const t=now*.001,dt=Math.min(.13,(now-previous)*.001);
        previous=now;
        const dx=returnX(mouseX,dt),dy=returnY(mouseY,dt);
        const rise=ease(1.13+scroll);
        const scan=1-ease(.85+scroll*1.42);
        const ok=second.render(t,(w,h)=>{
            const portrait=w<=h*1.08;
            const span=portrait?Math.min(.796*w,.51*h):Math.min(.417*w,.782*h);
            const pitch=.566+.13*sin(.36*t)+.237*dy+.346*(1-rise);
            const yaw=.195*sin(t*.461)-.146+.49*dx-.89*(1-rise);
            const roll=.138+.043*sin(t*.721)+.069*dx+.131*(1-rise);
            return [pitch,yaw,roll,portrait?.499:.71,(portrait?.315:.512)+.007*sin(t*.84)+.132*(1-rise),
                span*(.879+.121*rise),.41*scan];
        },[.5,.5,2,.637*scan],[dx,dy]);
        if(ok) close.classList.add('ready');
        else summon();
    }
    window.polarisCard={available,prime,draw,relocate,manual,hero,coda,get camera(){return projection;}};
})();
