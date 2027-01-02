// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The card before the closed doors. It hangs in the air of the hall, and the light that passage.js brings lands on its
// star. From there the light visits the four signs, one after the other, and comes home. Nothing is asked and nothing is
// tapped: this scene tells, and never talks to a reader or handles a credential. The card itself is drawn by
// presentation.js, in the same canvas in which it then goes out through the doors, so nothing changes hands on the way.
(() => {
    'use strict';
    const section=document.getElementById('reader'),home=section?.querySelector('.berth');
    if(!home) return;
    const signs=[...section.querySelectorAll('.proofs li')],marks=signs.map(sign=>sign.querySelector('i'));
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const {min,max,sin,cos,PI,exp,floor,hypot}=Math;
    const clip=x=>min(1,max(0,x)),ease=x=>clip(x)**2*(3-2*clip(x)),lerp=(a,b,t)=>a+(b-a)*t;
    // The engraved star, in millimeters from the middle of the card.
    const SUN=[18.84,4.48];
    // Seconds: the light rests on the star, goes over to a sign, stays there.
    const REST=.55,WAY=.56,STAY=.17,STEP=WAY+STAY;

    // The place of the card and of the signs, seen from the corner of the card's place. Measured when it changes, never while the page moves.
    let room=null;
    function measure() {
        const inside=node=>{ let x=0,y=0; for(;node&&node!==section;node=node.offsetParent) { x+=node.offsetLeft; y+=node.offsetTop; } return [x,y]; };
        const w=home.clientWidth,h=home.clientHeight;
        if(!w||!h) { room=null; return; }
        const [x0,y0]=inside(home);
        room={w,h,span:min(.96*w,.94*h*1.586),signs:marks.map(mark=>{
            const [x,y]=inside(mark),size=mark.offsetWidth;
            return {x:x-x0+size/2,y:y-y0+mark.offsetHeight/2,size};
        })};
    }
    const watch=new ResizeObserver(measure);
    for(const node of [home,...marks.slice(0,1)]) watch.observe(node);

    let target=0,pan=0,seen=0;
    addEventListener('pointermove',event=>{ if(event.pointerType==='mouse') target=event.clientX/innerWidth-.5; },{passive:true});
    document.documentElement.addEventListener('pointerleave',()=>{ target=0; });
    // How it hangs at one moment of the clock: everyone who asks within one picture is told the same.
    function stance(now) {
        if(!room) measure();
        if(!room) return null;
        if(now!==seen) {
            pan+=(target-pan)*(1-exp(-3.2*clip((now-seen)*.001)));
            seen=now;
        }
        const t=now*.001;
        return {angles:[.15+.036*sin(.61*t),-.2+.062*sin(.43*t)+.34*pan,-.03+.013*sin(.51*t+1)],
            x:.5*room.w,y:room.h*(.5+.011*sin(.74*t)),span:room.span,offset:[0,0,0,0],spent:0};
    }
    function onCard([a,b],{angles:[pitch,yaw,roll],x,y,span}) {
        const r=.38,u=a*cos(yaw)-r*sin(yaw),d=a*sin(yaw)+r*cos(yaw),v=b*cos(pitch)+d*sin(pitch);
        const k=span/85.6*246/(246-d*cos(pitch)+b*sin(pitch));
        return [x+k*(u*cos(roll)-v*sin(roll)),y-k*(u*sin(roll)+v*cos(roll))];
    }

    // When the light landed, and how many signs it has lit.
    const LONG=-1e6;
    let landed=null,lit=0;
    function light(count) {
        if(count===lit) return;
        lit=count;
        signs.forEach((sign,i)=>sign.classList.toggle('lit',i<count));
    }
    function kindle(on) {
        if(on&&landed===null) landed=performance.now();
        else if(!on&&landed!==null) { landed=null; light(0); }
    }
    // Whoever walks on does not wait for it: what is left is lit at once.
    function finish() {
        if(landed===null||landed===LONG) return;
        landed=LONG;
        light(signs.length);
    }
    // Where the light is, seen from the corner of the card's place, and how large.
    function spark(now) {
        const place=stance(now);
        if(!place) return null;
        const sun=onCard(SUN,place),out={x:sun[0],y:sun[1],span:place.span,glow:1,flare:0,ran:0,on:[...SUN,0]};
        if(landed===null) return out;
        const t=(now-landed)*.001-REST,leg=floor(t/STEP),n=signs.length;
        light(t<WAY?0:min(n,floor((t-WAY)/STEP)+1));
        if(t<0) return out;
        const after=t-n*STEP-WAY;
        if(after>=0) { out.flare=.8*exp(-2.6*after); return out; }
        const star={x:sun[0],y:sun[1],size:0},stops=[star,...room.signs,star];
        const a=stops[leg],b=stops[leg+1],raw=(t-leg*STEP)/WAY,k=ease(raw),far=hypot(b.x-a.x,b.y-a.y);
        // In a shallow arc, up and over. On the way home it rises to the star.
        out.x=lerp(a.x,b.x,k);
        out.y=lerp(a.y,b.y,k)-.16*far*sin(PI*k);
        // Between the signs it is a spark. On the star it is as wide as its rays.
        const girth=stop=>stop.size?4.6*stop.size:place.span;
        out.span=lerp(girth(a),girth(b),k);
        out.ran=raw<1?1:0;
        return out;
    }
    const still=()=>{ if(quiet.matches) light(signs.length); };
    still();
    quiet.addEventListener('change',still);
    window.polarisReader={kindle,finish,stance,spark,
        // How much of it has been told, from 0 to 1. The seam between the doors is lit by it.
        get told() { return lit/signs.length; },
        // Where the star of the card is before anything moves.
        get sun() { const place=stance(seen||performance.now()); return place&&onCard(SUN,place); }};
})();
