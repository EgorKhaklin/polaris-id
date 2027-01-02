// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Two camera setups share the machined object. The stage camera can
// turn over the card while the magnifier is in motion. The other camera
// has the card in the vault and in the last scene.
(() => {
    'use strict';
    const stage=document.getElementById('stage'),band=document.getElementById('band');
    const card=document.getElementById('laminate'),close=document.getElementById('close');
    if(!card||!stage||!window.polarisLaminator) return;
    const localPrint=location.protocol==='file:';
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
    // The page takes its printed form only where a card is near. Further on
    // it would shorten the vault above a reader, and the page would jump.
    const near=()=>[stage,band,close].some(place=>{
        const box=place.getBoundingClientRect();
        return box.top<innerHeight*2 && box.bottom>-innerHeight;
    });
    let doubt=0,lacking=false;
    const miss=()=>{
        clearTimeout(doubt);
        doubt=0;
        lacking=true;
        if(!document.hidden && near()) doubt=setTimeout(()=>{
            doubt=0;
            if(document.hidden || !near()) return;
            lacking=false;
            document.dispatchEvent(new Event('plr-flat'));
        },4000);
    };
    window.addEventListener('scroll',()=>{if(lacking && !doubt && near()) miss();},{passive:true});
    document.addEventListener('visibilitychange',()=>{if(lacking)miss();});
    document.addEventListener('drawable',()=>{lacking=false;clearTimeout(doubt);});
    const first=window.polarisLaminator(specimen,()=>{
        projection=null;
        stage.classList.remove('machined');
        document.dispatchEvent(new Event('plr-lost'));
        miss();
    });
    const second=window.polarisLaminator(card,()=>{
        band.classList.remove('ready');
        close.classList.remove('ready');
        miss();
    });
    const prime=()=>localPrint?Promise.resolve(false):second.prime(true).then(drawn=>{
        if(!drawn) document.dispatchEvent(new Event('plr-flat'));
        // It is drawn once, unseen and at rest, so that its first picture under the vault does not have to wait for its memory.
        else if(window.polarisTake?.keeps) window.PolarisGL.quietly(()=>{
            if(!band.classList.contains('ready')&&card.parentNode===home) second.render(1,(w,h)=>opened(1,.35,w,h,0),undefined,undefined,{trace:[0,0],morn:[0,0],rim:[0,0,0],vault:[1,0]});
        });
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
    // The lens is anchored in millimeters. To drag it, intersect the mouse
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
        function project(a,b,raised=0){
            const p=rotate(a,b,z+raised);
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
        // its rays with this same plane in millimeters, including on a turn.
        function floor(rect,room,strength) {
            const cx=(rect.left-room.left+x*rect.width)/room.width;
            const cy=(rect.top-room.top+y*rect.height)/room.width;
            const mm=k/room.width;
            const bottom=Math.abs(ex[1])*42.8+Math.abs(ey[1])*26.99;
            const clearance=((room.width>room.height?.647:.61)*room.height/room.width-cy)/mm;
            const rise=Math.max(bottom,clearance)+3.2;
            return {basis:[...ex,...ey,...normal],pose:[cx,cy,mm,-2*rise],strength};
        }
        // The middle and two edges of it, in px of a picture that lies at `rect`, each with how much nearer than its middle it is.
        function hang(rect,dx=0,dy=0) {
            const at=(a,b)=>{const p=rotate(a,b,z),near=f/(f-p[2]);return [rect.left+x*rect.width+p[0]*k*near+dx,rect.top+y*rect.height-p[1]*k*near+dy,near];};
            return {span:size,middle:at(0,0),right:at(42.8,0),up:at(0,26.99)};
        }
        return {trace,project,alignment,side,floor,hang,face:normal[2]};
    }
    // The sun on its face, in card coordinates.
  const SUN=[18.84,4.48];
  // Positions in the winding, module and foil, in card coordinates.
    const stations=[
        [[-27.8,2.98],[32.36,-17.87]],
        [[-35.2,4.6],[32.19,-15.25]],
        [[-27.8,2.98],[18.84,4.48]]
    ];
    const yawSpring=oscillator(7.6),pitchSpring=oscillator(8.57);
    const tilt=oscillator(15.4);
    let last=0;
    // Room above the stage for a corner of the card as it turns over, in heights of the stage. concert.css has the same.
    const ROOM=.14;
    const poses=[
        [.69,.081,-.065,.628,.454,.493],
        [.586,-.16,.118,.626,.458,.478],
        [.772,.375,.046,.631,.443,.496]
    ];
    // It is turned by hand, and its whole attitude follows from one number: the
    // half turns it has made. On a whole number it rests on a side: the front,
    // the back, the front again from another angle, and the back.
    const sideOf=n=>[0,1,2,1][n&3];
    let turned=0,spin=0,rest=0,facing=0,grasp=null;
    function swing(dt,grip) {
        if(grip) {
            // Picked up where it is, even on its way round, and held by a short
            // stiff spring, so that it follows the hand and not each of its events.
            grasp??=turned;
            const w=36,aim=grasp+grip.turn,d=turned-aim,k=spin+w*d,e=exp(-w*dt);
            turned=aim+(d+k*dt)*e;
            spin=(spin-w*k*dt)*e;
        } else {
            if(grasp!==null) {
                // Let go, it keeps its speed. A third of the way over is enough.
                const ahead=turned+.24*spin,moved=ahead-grasp,near=Math.round(grasp);
                rest=Math.abs(moved)<.05?Math.round(ahead):moved>0?Math.floor(ahead+.7):Math.ceil(ahead-.7);
                rest=Math.max(near-2,Math.min(near+2,rest));
                grasp=null;
            }
            // It comes down on its side like a thing with a weight.
            const w=4.9,z=.87,q=w*Math.sqrt(1-z*z),e=exp(-z*w*dt),c=cos(q*dt),s=sin(q*dt);
            const d=turned-rest,b=(spin+z*w*d)/q;
            turned=rest+e*(d*c+b*s);
            spin=e*((q*b-z*w*d)*c-(q*d+z*w*b)*s);
        }
        if(Math.abs(turned-facing)>.54) facing=Math.round(turned);
    }
    function attitude() {
        const n=Math.floor(turned),f=turned-n,a=poses[sideOf(n)],b=poses[sideOf(n+1)];
        const pose=a.map((v,i)=>mix(v,b[i],i===1?f:ease(f)));
        pose[1]+=turned*PI;
        return pose;
    }
    // For a key or a press on the words, and a first small swing by itself.
    function turn(by) { const at=Math.round(turned); rest=Math.max(at-2,Math.min(at+2,rest+by)); }
    function nudge(push) { if(grasp===null&&Math.abs(turned-rest)<.02) spin+=push; }
    // Where the stage has to stand for the card to be on its way to the
    // next room, in pixels. See `carry` below.
    const course=[0,0];
    // Where the sun on its face is in the window while it is on that way.
    const mark=[0,0];
    // Where the light leaves it, on the side that is up: its sun, or on the back the small star on the ring
    // that is nearer the window. Where it comes back: over the upper edge, into the chip.
    const RING=[31,.42],CHIP=[-27.8,2.98],BRIM=[-27.8,37];
    // start: x and y in the window, how much of its side faces the window, and 1 for the great sun, 0 for the small star.
    // The side is chosen while the light still rests. `leaving` holds it for as long as the light is on its way.
    const start=[0,0,1,1],chip=[0,0],brim=[0,0];
    let born=0;
    // It begins to sway when it is first drawn, always out of the attitude its photograph shows: so nothing moves as it takes that one's place.
    let began=null;
    // How far the light has come from the chip through the stars, and how bright the chip and the sun are of it.
    const thread=[0,0],morn=[0,0],dawn=[0,0,0],rim=[0,0,0],moon=[0,0];
    // Where it hangs in the hall, for the shadow that it throws there (take.js).
    let hung=null;
    function hero({now,lens,x,y,grip,arrival=1,scale=1,rect,room,density=1,carry,said=-1}) {
        if(motion.matches) return;
        const t=now*.001,dt=Math.min(.12,(now-last)*.001);
        last=now;
        swing(dt,grip);
        // Edge on, it is lifted a little and leans into the turn.
        const pose=attitude(),a=sin(PI*turned)**2;
        const travel=1-ease(arrival);
        const wx=yawSpring(x,dt),wy=pitchSpring(y,dt);
        const dy=tilt(grip?Math.tanh(grip.dy*5.37)*.447:0,dt);
        const drift=(1-travel)*scale;
        // On the way to the vault the card turns once through the light and
        // ends in the pose, place and size of the one that opens there.
        const go=carry?ease(carry.way):0,arc=sin(PI*go),kept=1-go;
        const [wasX,wasY]=course;
        course[0]=course[1]=0;
        // The room lights the card, and the answer runs along its stars to the
        // sun. Both are left behind on the way to the vault.
        const lit=kept*ease(said/.2),run=clip(said/1.6),after=ease((said-2.3)/2.4);
        const answer=[mix(-1,46,run*(.6+.4*run)),lit*(1-.72*after),
            lit*ease((said-1.5)/.45)*(1-.42*after)];
        const active=first.render(t,(width,full)=>{
            // The canvas reaches out over the stage at the top. Everything here is told in the stage.
            const height=full/(1+ROOM);
            const sway=t-(began??=t);
            const pitch=pose[0]-.24*a-.59*travel+drift*(wy*.127+.027*cos(sway*.637))+dy;
            const yaw=pose[1]+1.159*travel+drift*(wx*.183+.037*sin(sway*.541));
            const roll=pose[2]-.067*travel+.073*a+.013*cos(sway*.714)*drift;
            const y=pose[4]+.113*travel+.0029*sin(.967*sway)*drift-.009*a;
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
            projection.station=stations[sideOf(facing)];
            if(rect) {
                const at=projection.project(SUN[0],SUN[1]);
                mark[0]=rect.left+at[0]*rect.width+course[0]-wasX;
                mark[1]=rect.top+at[1]*rect.height+course[1]-wasY;
                if(!window.polarisCard.leaving) born=sideOf(facing)===1?1:0;
                const up=born?-1:1;
                start[2]=ease((up*projection.face-.1)/.3);
                start[3]=1-born;
                [[born?RING:SUN,start],[CHIP,chip],[BRIM,brim]].forEach(([spot,out],i)=>{
                    const on=projection.project(spot[0],spot[1],i?0:.38*(up-projection.side));
                    out[0]=rect.left+on[0]*rect.width+course[0]-wasX;
                    out[1]=rect.top+on[1]*rect.height+course[1]-wasY;
                });
            }
            if(rect && room && room.width>0) {
                projection.reflection=projection.floor(rect,room,density*ease(arrival)*(1-ease(go*2.4)));
                hung=Object.assign(projection.hang({left:rect.left,top:rect.top,width,height},course[0]-wasX,course[1]-wasY),{at:now,there:density*ease(arrival)*(1-ease(go*1.6))});
            }
            const shown=optic.slice();
            shown[4]=(ROOM+optic[4])/(1+ROOM);
            return shown;
        },typeof lens==='function'?()=>{const [u,v,r,k]=lens(projection);return [u,v/(1+ROOM),r,k];}:lens,[wx*kept,wy*kept],{hall:kept*(1-moon[0]),answer,trace:thread,morn,dawn,rim,vault:moon});
        if(active&&!stage.classList.contains('machined')) stage.classList.add('machined');
        return !!active;
    }
    window.PolarisGL.leave([stage],()=>{if(!window.polarisTake?.keeps) first.rest();});
    // On a computer both are handed to and fro with every turn of the wheel, so they stay as long as one of their scenes is near.
    const from=node=>node.getBoundingClientRect().top+scrollY,gap=(a,b)=>Math.max(0,a-scrollY,scrollY-b)/innerHeight;
    window.PolarisGL.reside(specimen,{distance:()=>gap(0,from(band)+innerHeight),give:()=>first.rest(),take:()=>first.wake()});
    window.PolarisGL.reside(card,{distance:()=>Math.min(gap(from(band)-.5*innerHeight,from(band)+band.offsetHeight),gap(from(close)-(window.PolarisGL.slim()?1:2.2)*innerHeight,from(close)+close.offsetHeight)),give:()=>second.rest(),take:()=>second.wake()});
    // Pinned, it never leaves the window by itself. Once the vault has taken
    // over and the page stays there, the first card needs no memory.
    let yielding=0;
    document.addEventListener('plr-unseen',()=>{
        clearTimeout(yielding);
        // With the one long shot the two cards are handed to and fro at every turn of the wheel. Setting one up anew holds the page up, so a computer keeps both.
        if(stage.closest('.unseen')&&!window.polarisTake?.keeps) yielding=setTimeout(()=>{if(stage.closest('.unseen')&&!window.polarisTake?.keeps) first.rest();},1300);
    });
    window.PolarisGL.leave([band,close],()=>{if(!window.polarisTake?.keeps) second.rest();});
    // Let the page fetch the sequence of printed frames only when the
    // real card cannot draw. The first draw is warmed under the moon.
    let report;
    const available=new Promise(resolve=>{report=resolve;});
    const activate=()=>{
        if(motion.matches) return;
        if(localPrint) { report(false); return; }
        first.prime(true).then(drawn=>{
            // Behind the closed doors it is drawn once, seen by nobody: a first drawing takes the chip a tenth of a second, and that must not fall into the moment they open.
            if(drawn&&document.documentElement.classList.contains('arriving')&&!stage.classList.contains('machined')) first.render(0,(w,h)=>[0,0,0,.5,.5,.6*w,0]);
            report(drawn);
        },()=>report(false));
    };
    if (window.polarisDoors) {
        // The live card is made ready while the doors stand closed. An interrupted visit
        // skips straight to rest, so it also needs a chance to start.
        document.addEventListener('plr-stand',activate,{once:true});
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
    // should be, and it gets there a little late and settles. The top foil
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
            const aim=read*(1-ease((shut-back)/.8));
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
    function opened(t,progress,w,h,shut=0) {
        part(t,progress,shut);
        const spread=ease((progress-.03)/.31)*(1-ease((progress-.44)/.2));
        const pose=stand(t,spread,ease((progress+.129)/1.191),w,h);
        // The face of the print stays in view between the sheets.
        pose[0]-=.11*spread;
        pose[6]=clip((lift[0]+lift[1]+lift[3]+lift[4])/4);
        // Upright, the nearest sheet would come too close to the glass, and
        // in a wide window the top one too close to the header.
        if(w<=h*1.08) {
            pose[4]+=.045*pose[6];
            pose[5]*=1-.09*spread;
            pose[3]-=.018*pose[6];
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
    // Where the sun on its face is in the window, for the light that leaves it.
  const sun=[0,0],seen=[0,0];
  function poised(t,w,h,progress,rise,shut,lean) {
            const pose=opened(t,progress,w,h,shut);
            pose[0]-=.33*ease(shut);
            // The upright vault allows more space for its heading. Return
            // to the same exit height as the wide shot as the card closes.
            if(w<=h*1.08) pose[4]-=.045*ease(shut);
            pose[4]-=rise;
      if(lean) {
        // The camera tilts down, and the card goes by overhead: it hangs nearer than the ceiling.
        const from=Math.atan((.5-pose[4])/lean.lens),turn=Math.min(1.45,from+1.3*lean.tilt);
        pose[0]-=turn-from;
        pose[4]=.5-lean.lens*Math.tan(turn);
        pose[5]*=Math.min(2,(cos(from)/cos(turn))**.8);
      }
      return pose;
  }
  // The light asks before the card is drawn. Taken from the picture before, its place would jump whenever a picture came late.
  function where(progress,now,rise=0,shut=0,lean=null) {
      if(!seen[0]) return null;
      const at=camera(poised(now*.001,seen[0],seen[1],progress,rise,shut,lean),seen[0],seen[1]).project(SUN[0],SUN[1]);
      return [at[0],at[1]];
  }
  function manual(progress,now,rise=0,shut=0,lean=null) {
        if (motion.matches) return;
        if (card.parentNode===holder) relocate();
        if (card.parentNode!==home) return;
        const t=now*.001;
        if(second.render(t,(w,h)=>{
            const pose=poised(t,w,h,progress,rise,shut,lean);
            seen[0]=w;seen[1]=h;
      const eye=camera(pose,w,h),at=eye.project(SUN[0],SUN[1]);
      sun[0]=at[0];sun[1]=at[1];
            return pose;
        },undefined,undefined,{trace:thread,morn,rim,vault:moon})) band.classList.add('ready');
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
    const flight=window.polarisLift;
    let pickup=flight?.resume,shift=0,residualX=0,residualY=0;
    function release() {
        pickup=null;
        origin=null;
        flight?.clear();
        holder.style.visibility='hidden';
        close.classList.remove('ready');
        held=false;
        window.polarisReader?.lend(0);
    }
    motion.addEventListener?.('change',()=>{if(motion.matches)release();});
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
    // The reader can have the card raised, tilted, or high on a phone.
    // Project its actual center with the same lens as the laminate shader.
    function center([pitch,yaw,roll],span,[a,b,c]) {
        const x=a*cos(yaw)-c*sin(yaw),z=a*sin(yaw)+c*cos(yaw);
        const y=b*cos(pitch)+z*sin(pitch);
        const k=span/85.6*246/(246-z*cos(pitch)+b*sin(pitch));
        return [k*(x*cos(roll)-y*sin(roll)),-k*(x*sin(roll)+y*cos(roll))];
    }
    function glide(from,device,x,y,p) {
        const [dx,dy]=center(from.angles,from.span,from.offset);
        return [mix(device.left+from.x+dx,x,p),mix(device.top+from.y+dy,y,p)];
    }
    // Where it ends when it goes out through the doors ahead of the visitor: its
    // own star on the pole star over there, and the other six where the sky has them.
    function aloft({x,y,k},w,h) {
        const {seven}=square(w,h),roll=1.9635,s=sin(roll),n=cos(roll),mm=2.091*k,[u,v]=seven[0];
        return {seven,pose:[0,0,roll,(x-mm*(u*n+v*s))/w,(y-mm*(v*n-u*s))/h,mm*85.6,0,0]};
    }
    // Returns where the seven stars of the card are in the window.
    function coda(lift,near,now,device,goal) {
        if(!holder||motion.matches) return null;
        if(lift<=0) {
            if(held||pickup) release();
            return null;
        }
        const told=window.polarisView,wide=told?told.w:innerWidth,high=tall||(told?told.h:innerHeight),end=goal?aloft(goal,wide,high):square(wide,high);
        // The stars go with the card, also while it is still held off its own middle.
        const cast=(pose,w,h,[dx,dy,dz,turn]=[0,0,0,0])=>{
            const eye=camera(pose,w,h),c=cos(turn),s=sin(turn);
            return end.seven.map(([x,y])=>{ const at=eye.project(x*c+y*s+dx,x*s-y*c+dy,dz); return [at[0]*w,at[1]*h]; });
        };
        const flat=document.documentElement.classList.contains('flat');
        if(card.parentNode===home) relocate(holder);
        if(card.parentNode!==holder) return null;
        // Keep the surface angle and the pointer's influence across the new
        // performance clock. The new pointer takes over gradually.
        if(pickup) {
            origin={...pickup.from,spent:0};
            held=true;
            shift=pickup.time-now*.001;
            residualX=pickup.dx;
            residualY=pickup.dy;
            previous=now;
            pickup=null;
        }
        const t=now*.001+shift,dt=Math.min(.13,Math.max(0,(now-previous)*.001));
        previous=now;
        residualX*=exp(-3*dt);
        residualY*=exp(-3*dt);
        const dx=returnX(mouseX,dt)+residualX,dy=returnY(mouseY,dt)+residualY;
        const reader=window.polarisReader,stance=reader?.stance;
        // The dark has it. There is nothing left to draw.
        if(near>=1) {
            flight?.clear();
            holder.style.visibility='hidden';
            held=true;
            reader?.lend(1);
            return cast(end.pose,wide,high);
        }
        // It is met where the reader shows it, live or as a photograph. Should the
        // live one wake up while the card is away, its place there moves over.
        if(stance) origin=held&&origin?toward(origin,stance,1-exp(-5*dt)):stance;
        else if(!held||!origin) origin={angles:[.8846,.1946,-.2495],x:.345*device.width,y:.44*device.height,
            span:Math.min(.386*device.width,.66*device.height),offset:[0,3.11,1.18,.019],spent:0};
        const from=origin;
        const go=ease(lift),arc=sin(PI*go),come=goal?.at??ease(near),still=1-come;
        const offset=from.offset.map(v=>v*(1-go));
        let points=null;
        let current;
        const compose=(w,h)=>{
            const portrait=w<=h*1.08;
            const span=(portrait?Math.min(.796*w,.51*h):Math.min(.417*w,.782*h))*(goal?.74:1);
            const pitch=.566+.13*sin(.36*t)+.237*dy;
            const yaw=.195*sin(t*.461)-.146+.49*dx;
            const roll=.138+.043*sin(t*.721)+.069*dx;
            const x=(portrait?.499:mix(.71,.53,ease((lift-.25)/.7)))*w,y=((portrait?.406:.512)+.007*sin(t*.84))*h;
            const [cx,cy]=glide(from,device,x,y,go);
            const pose=[mix(from.angles[0],pitch,go)-.34*arc,mix(from.angles[1],yaw,go)-.71*arc,mix(from.angles[2],roll,go)+.09*arc,
                cx/w,cy/h,
                mix(from.span,span,go)*(1+.05*arc),0,.55*ease((lift-.58)/.42)*(1-ease(near/.5))];
            const last=w===wide&&h===high?end.pose:goal?end.pose.map((v,i)=>i===5?v*w/wide:v):square(w,h).pose;
            // It is square to the window before it is all the way there, and grows
            // by equal parts, as what comes nearer does.
            const face=ease((goal?.at??near)/.8);
            for(let i=0;i<3;i++) pose[i]=mix(pose[i],last[i],face);
            for(let i=3;i<5;i++) pose[i]=mix(pose[i],last[i],come);
            pose[5]*=(last[5]/pose[5])**(goal?come:near*near*(3-2*near));
            // Cancel the moving local pivot as the reader's offset unwinds.
            const [ox,oy]=center(pose,pose[5],offset);
            pose[3]-=ox/w;
            pose[4]-=oy/h;
            points=cast(pose,w,h,offset);
            current=pose;
            return pose;
        };
        const ok=!flat&&second.render(t,compose,[.5,.5,2,0],[dx*go*still,dy*go*still],{offset,spent:(from.spent||0)*(1-go),
            outside:ease((lift-.3)/.7),thin:ease((near-(goal?.40:.5))/.4),into:goal?1:0});
        if(!ok) {
            if(!flat) summon();
            compose(wide,high);
            flight?.show(holder,current,offset,wide,high);
        } else flight?.hide();
        // A photograph of the reader has one without its card. Until that is in,
        // this one comes up out of the dark, once the reader is out of the window,
        // or as soon as the live reader has taken the photograph's place.
        if(!held) printed=stance||reader?.bare?0:1;
        else if(stance&&printed) printed=Math.max(0,printed-dt/.42);
        const seen=mix(1,ease((lift-.42)/.24),printed)*(1-ease((near-(goal?.72:.62))/(goal?.16:.36)));
        flight?.record(current,offset,from,lift,seen,t,dx,dy);
        holder.classList.toggle('projected',!ok);
        holder.style.opacity=seen<1?seen.toFixed(3):'';
        holder.style.visibility='';
        held=true;
        reader?.lend(lift);
        close.classList.add('ready');
        return points;
    }
    window.polarisCard={leaving:false,get hung(){return hung;},available,manual,where,sun,mark,start,chip,brim,thread,morn,dawn,rim,moon,prime,hero,coda,summon,course,turn,nudge,get side(){return sideOf(facing);},get camera(){return projection;}};
})();
