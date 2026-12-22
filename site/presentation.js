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
    // The live card takes the place of a photograph, and of its description.
    const describe=(canvas,image)=>{
        canvas.setAttribute('role','img');
        canvas.setAttribute('aria-label',image?.alt||'');
        canvas.removeAttribute('aria-hidden');
    };
    describe(specimen,document.getElementById('still'));
    describe(card,document.getElementById('band-poster'));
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
            const clearance=((room.width>room.height?.647:.61)*room.height/room.width-cy)/mm;
            const rise=Math.max(bottom,clearance)+3.2;
            return {basis:[...ex,...ey,...normal],pose:[cx,cy,mm,-2*rise],strength};
        }
        return {trace,project,alignment,side,floor};
    }
    // Positions in the winding, module and foil, in card coordinates.
    const stations=[
        [[-27.8,2.98],[32.36,-17.87]],
        [[-35.2,4.6],[32.19,-15.25]],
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
    // Where the stage has to stand for the card to be on its way to the
    // next room, in pixels. See `carry` below.
    const course=[0,0];
    function hero({now,view,lens,x,y,grip,arrival=1,scale=1,rect,room,density=1,carry,said=-1}) {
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
        // On the way to the vault the card turns once through the light and
        // ends in the pose, place and size of the one that opens there.
        const go=carry?ease(carry.way):0,arc=sin(PI*go),kept=1-go;
        course[0]=course[1]=0;
        // The room lights the card, and the answer runs along its stars to the
        // sun. Both are left behind on the way to the vault.
        const lit=kept*ease(said/.2),run=clip(said/1.6),after=ease((said-2.3)/2.4);
        const answer=[mix(-1,46,run*(.6+.4*run)),lit*(1-.72*after),
            lit*ease((said-1.5)/.45)*(1-.42*after)];
        const active=first.render(t,(width,height)=>{
            const pitch=pose[0]-.24*a-.59*travel+drift*(wy*.127+.027*cos(t*.637))+dy;
            const yaw=pose[1]+(turn-pose[1])*.21+1.159*travel+drift*(wx*.183+.037*sin(t*.541))+dx;
            const roll=pose[2]-.067*travel+.073*a+.013*cos(t*.714)*drift;
            const y=pose[4]+.113*travel+.0029*sin(.967*t)*drift-.009*a;
            const span=pose[5]*width*(1.-.092*a-.22*travel);
            const optic=[pitch,yaw,roll,pose[3]-.048*travel,y,span,0];
            if(go) {
                const next=opened(t,carry.progress,carry.width,carry.height);
                next[1]+=tau*Math.round((yaw-next[1])/tau);
                course[0]=go*(next[3]*carry.width-carry.left-optic[3]*width);
                course[1]=go*(next[4]*carry.height-carry.top-optic[4]*height);
                optic[0]=mix(pitch,next[0],go)+.31*arc;
                optic[1]=mix(yaw,next[1],go)-.74*arc;
                optic[2]=mix(roll,next[2],go)-.05*arc;
                optic[5]=mix(span,next[5],go)*(1-.13*arc);
                optic[6]=next[6]*go;
                optic[8]=next[8].map(z=>z*go);
                optic[9]=next[9].map(z=>z*go);
            }
            projection=camera(optic,width,height);
            projection.station=stations[view];
            if(rect && room && room.width>0) {
                projection.reflection=projection.floor(rect,room,density*ease(arrival)*(1-ease(go*2.4)));
            }
            if(rect) hung={optic,answer,left:rect.left,top:rect.top,width:rect.width,height:rect.height};
            return optic;
        },typeof lens==='function'?()=>lens(projection):lens,[wx*kept,wy*kept],{hall:kept,answer});
        if(active&&!stage.classList.contains('machined')) stage.classList.add('machined');
        return !!active;
    }
    window.PolarisGL.leave([stage],first.rest);
    // Pinned, it never leaves the window by itself. Once the vault has taken
    // over and the page stays there, the first card needs no memory.
    let yielding=0;
    document.addEventListener('plr-unseen',()=>{
        clearTimeout(yielding);
        if(stage.closest('.unseen')) yielding=setTimeout(()=>{if(stage.closest('.unseen')) first.rest();},1300);
    });
    window.PolarisGL.leave([band,close],second.rest);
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
    function stand(t,amount,spin,w,h,shift=0,zoom=1) {
        const portrait=w<=h*1.08;
        const turn=ease(spin);
        const pitch=.615+.417*amount+.067*turn+.019*cos(t*.76);
        const yaw=-.35+.59*turn+.055*sin(t*.66);
        const roll=.145-.41*turn+.018*sin(t*.48);
        const span=portrait?Math.min(w*.79,h*.467):Math.min(w*.468,h*.815);
        const x=portrait?.5:.689-.009*turn;
        const y=(portrait?.572:.527)+shift-1.3*sin(.85*t)/h;
        return [pitch,yaw,roll,x,y,span*zoom*(1-.079*amount+.042*turn),amount];
    }
    // Five sheets, each with a weight of its own. The page says where one
    // should be, and it gets there a little late and settles. The top film
    // with the gold contacts goes first and the back of the print last. They
    // come together in the opposite order.
    const sheets=[[.18,.41,.2,8.1],[.25,.4,.05,7.3],[0,1,0,8],[.12,.42,0,8.8],[.03,.42,.16,9.7]];
    const lift=[0,0,0,0,0],pace=[0,0,0,0,0];
    let risen=-1,lit=0;
    function part(t,progress,shut) {
        // Both cameras may ask within one frame.
        const dt=t-risen;
        if(!dt) return;
        risen=t;
        for(let i=0;i<5;i++) {
            const [from,over,back,w]=sheets[i];
            const read=ease((progress-.52*from)/(.52*over))*(1-ease((progress-.43-.45*back)/.15));
            const aim=Math.max(read,window.polarisForge?.broken?.8:0)*(1-ease((shut-back)/.8));
            if(dt<0||dt>.4) {lift[i]=aim;pace[i]=0;}
            else {
                const z=.74,q=w*Math.sqrt(1-z*z),e=exp(-z*w*dt),c=cos(q*dt),s=sin(q*dt);
                const a=lift[i]-aim,b=(pace[i]+z*w*a)/q;
                lift[i]=aim+e*(a*c+b*s);
                pace[i]=e*((q*b-z*w*a)*c-(q*a+z*w*b)*s);
            }
        }
        // Once they all hang still, the chip is lit: a breath in, and it stays.
        const calm=dt<0||dt>.4?2:dt;
        lit=(lift[0]+lift[1]+lift[3]+lift[4])>3.8?Math.min(4,lit+calm):Math.max(0,Math.min(1.1,lit)-calm*2.4);
    }
    // The pose in the vault, by how far the page has come through it.
    let rift=0,seenAt=0;
    function opened(t,progress,w,h,shut=0) {
        part(t,progress,shut);
        const spread=ease((progress-.03)/.31)*(1-ease((progress-.44)/.2));
        const lean=Math.max(spread,.5*rift);
        const pose=stand(t,lean,ease((progress+.129)/1.191),w,h);
        // The face of the print stays in view between the sheets.
        pose[0]-=.11*lean;
        pose[6]=clip((lift[0]+lift[1]+lift[3]+lift[4])/4);
        // Upright, the nearest sheet would come too close to the glass, and
        // in a wide window the top one too close to the header.
        if(w<=h*1.08) {
            pose[5]*=1-.09*Math.max(spread,rift);
            pose[3]-=.018*pose[6];
            // and the words stand under the card.
            const low=w<600?clip((2.05-h/w)/.5):0;
            pose[4]-=(.085+.075*low)*ease((progress-.46)/.16);
        } else {
            pose[4]+=(h<500?.062:.045)*pose[6];
            pose[3]-=.012*pose[6];
            pose[5]*=1-(h<500?.1:.06)*pose[6];
        }
        // Open, they hang in still air and only just breathe.
        pose[8]=lift.map((x,i)=>window.polarisRack[i]*Math.max(0,x+.011*sin(t*.8+i*1.1)*x));
        pose[9]=lift.map((x,i)=>Math.sign(i-2)*4.4*4*clip(x)*(1-clip(x)));
        pose[10]=ease(lit/.8)+.55*exp(-(((lit-.95)/.42)**2));
        return pose;
    }
    function draw({time:t,amount,spin,shift=0,zoom=1,tilt=0}){
        return second.render(t,(w,h)=>{
            const pose=stand(t,amount,spin,w,h,shift,zoom);
            pose[0]-=tilt;
            return pose;
        });
    }
    // The film takes the card out of the nave. It leaves from where it hung last,
    // in the light it had there, and by way=1 it is the one that opens.
    let hung=null;
    function pass({time:t,way,amount,spin,shift,zoom,aside}) {
        const from=way<1?hung:null,k=from?way:1;
        return second.render(t,(w,h)=>{
            const to=stand(t,amount,spin,w,h,shift,zoom);
            to[3]+=aside;
            if(!from) return to;
            const o=from.optic;
            return [o[0],o[1],o[2],(from.left+o[3]*from.width)/w,(from.top+o[4]*from.height)/h,o[5],0].map((v,i)=>mix(v,to[i],k));
        },undefined,undefined,{hall:1-k,answer:from?from.answer.map((v,i)=>i?v*(1-k):v):[0,0,0]});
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
    function manual(progress,now,rise=0,shut=0) {
        if (motion.matches) return;
        if (card.parentNode===holder) relocate();
        if (card.parentNode!==home) return;
        const t=now*.001,dt=clip((now-seenAt)*.001/.1)*.1,broken=!!window.polarisForge?.broken;
        seenAt=now;
        rift+=(broken-rift)*(1-exp(-dt*(broken?11:9)));
        if(rift<.002&&!broken) rift=0;
        if(second.render(t,(w,h)=>{
            const pose=opened(t,progress,w,h,shut);
            pose[2]+=.05*rift;
            pose[0]-=.33*ease(shut);
            pose[4]-=rise;
            return pose;
        },[0,0,0,0],[0,0],{rift:rift*(1-ease(shut)),spent:rift*(1-ease(shut))})) band.classList.add('ready');
        else summon();
    }
    let mouseX=0,mouseY=0,previous=0;
    addEventListener('pointermove',e=>{
        if(e.pointerType==='mouse') {
            mouseX=e.clientX/innerWidth-.5;
            mouseY=e.clientY/innerHeight-.5;
        }
    },{passive:true});
    const returnX=oscillator(6.73),returnY=oscillator(6.1);
    // The last shot. The card on the reader is lifted off the glass and turns
    // through the light of the window. Then it comes up to the window, square to
    // it, and goes dark but for its stars: firmament.js takes the night from
    // there. Both scenes have the same camera, so the first frame here is the last
    // one there. The lift goes from 0, on the reader, to 1, and so does `near`.
    let origin=null,held=false,printed=0,tall=0;
    new ResizeObserver(()=>{ tall=holder.clientHeight; }).observe(holder);
    const toward=(a,b,k)=>Object.fromEntries(Object.keys(a).map(key=>[key,Array.isArray(a[key])
        ?a[key].map((v,i)=>mix(v,b[key][i],k)):mix(a[key]||0,b[key]||0,k)]));
    // Where it ends: its seven stars in the middle of the window, as large as they
    // go. In an upright window they hang down from the first of them.
    function square(w,h) {
        const {handle:[c,b,a,pole],dipper:[e,f,,d]}=window.polarisPattern;
        const roll=w<=h*1.08?1.05:0,s=sin(roll),n=cos(roll);
        const seven=[pole,a,b,c,d,e,f],at=seven.map(([x,y])=>[x*n+y*s,y*n-x*s]);
        const [xs,ys]=[0,1].map(i=>at.map(p=>p[i])),span=v=>Math.max(...v)-Math.min(...v),mid=v=>(Math.max(...v)+Math.min(...v))/2;
        const k=Math.min(.58*w/span(xs),.56*h/span(ys));
        return {seven,pose:[0,0,roll,.5-k*mid(xs)/w,.49-k*mid(ys)/h,k*85.6,0,0]};
    }
    // Returns where the seven stars of the card are in the window.
    function coda(lift,near,now,device) {
        if(!holder||motion.matches) return null;
        const wide=innerWidth,high=tall||innerHeight,end=square(wide,high);
        const cast=(pose,w,h)=>{
            const eye=camera(pose,w,h);
            return end.seven.map(([x,y])=>{ const at=eye.project(x,-y); return [at[0]*w,at[1]*h]; });
        };
        const closer=k=>end.pose.map((v,i)=>i===5?v*(.72+.28*k):v);
        // Without live cards the reader keeps its own. The stars come up all the same.
        if(document.documentElement.classList.contains('flat')) {
            if(held) {
                held=false;
                window.polarisReader?.lend(0);
                close.classList.remove('ready');
                holder.style.visibility='hidden';
            }
            return cast(closer(ease(near)),wide,high);
        }
        if(lift<=0&&!held) return null;
        if(card.parentNode===home) relocate(holder);
        if(card.parentNode!==holder) return null;
        const t=now*.001,dt=Math.min(.13,(now-previous)*.001);
        previous=now;
        const dx=returnX(mouseX,dt),dy=returnY(mouseY,dt);
        const reader=window.polarisReader,stance=reader?.stance;
        // The dark has it. There is nothing left to draw.
        if(near>=1) {
            holder.style.visibility='hidden';
            held=true;
            reader?.lend(1);
            return cast(end.pose,wide,high);
        }
        // It is met where the reader shows it, live or as a photograph. Should the
        // live one wake up while the card is away, its place there moves over.
        if(stance) origin=held&&origin?toward(origin,stance,1-exp(-5*dt)):stance;
        else if(!held||!origin) origin={angles:[.847,-.213,.038],x:.489*device.width,y:.505*device.height,
            span:Math.min(.575*device.width,.658*device.height),offset:[2.7,2.4,32,.126],spent:0};
        const from=origin;
        const go=ease(lift),place=ease(lift*1.72),arc=sin(PI*go),come=ease(near),still=1-come;
        let points=null;
        const ok=second.render(t,(w,h)=>{
            const portrait=w<=h*1.08;
            const span=portrait?Math.min(.796*w,.51*h):Math.min(.417*w,.782*h);
            const pitch=.566+.13*sin(.36*t)+.237*dy;
            const yaw=.195*sin(t*.461)-.146+.49*dx;
            const roll=.138+.043*sin(t*.721)+.069*dx;
            const x=(portrait?.499:mix(.71,.53,ease((lift-.25)/.7)))*w,y=((portrait?.315:.512)+.007*sin(t*.84))*h;
            const pose=[mix(from.angles[0],pitch,go)-.34*arc,mix(from.angles[1],yaw,go)-.71*arc,mix(from.angles[2],roll,go)+.09*arc,
                mix(device.left+from.x,x,place)/w,mix(device.top+from.y,y,place)/h,
                mix(from.span,span,go)*(1+.05*arc),0,.55*ease((lift-.58)/.42)*(1-ease(near/.5))];
            const last=square(w,h).pose;
            // It is square to the window before it is all the way there, and grows
            // by equal parts, as what comes nearer does.
            const face=ease(near/.8);
            for(let i=0;i<3;i++) pose[i]=mix(pose[i],last[i],face);
            for(let i=3;i<5;i++) pose[i]=mix(pose[i],last[i],come);
            pose[5]*=(last[5]/pose[5])**(near*near*(3-2*near));
            points=cast(pose,w,h);
            return pose;
        },[.5,.5,2,0],[dx*go*still,dy*go*still],{offset:from.offset.map(v=>v*(1-go)),spent:(from.spent||0)*(1-go),
            outside:ease((lift-.3)/.7),thin:ease((near-.5)/.4)});
        if(!ok) {
            summon();
            return near>0?cast(closer(come),wide,high):null;
        }
        // A photograph of the reader has one without its card. Until that is in,
        // this one comes up out of the dark, once the reader is out of the window,
        // or as soon as the live reader has taken the photograph's place.
        if(!held) printed=stance||reader?.bare?0:1;
        else if(stance&&printed) printed=Math.max(0,printed-dt/.42);
        const seen=mix(1,ease((lift-.42)/.24),printed)*(1-ease((near-.62)/.36));
        holder.style.opacity=seen<1?seen.toFixed(3):'';
        holder.style.visibility='';
        held=lift>0;
        reader?.lend(lift);
        close.classList.add('ready');
        // It lies on the reader again from the next frame on.
        if(!held) requestAnimationFrame(()=>{ if(!held) holder.style.visibility='hidden'; });
        return points;
    }
    window.polarisCard={available,prime,draw,relocate,manual,hero,coda,summon,course,get camera(){return projection;}};
    window.polarisCard.pass=pass;
})();
