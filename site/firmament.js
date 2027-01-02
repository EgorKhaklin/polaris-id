// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The night over the cloister. The stars engraved on the card are its Little
// Bear. The card comes up to the window until nothing but those stars is left
// of it. Then the whole night goes round the pole star and comes to rest over
// the cloister, and from there it turns slowly on as the page is scrolled. It
// is drawn only when bp.js asks for another moment, and sleeps between.
(() => {
    'use strict';
    const chart=document.querySelector('.polestar'),frame=document.querySelector('#close .close-frame');
    const pattern=window.polarisPattern;
    if(!chart||!frame||!pattern||!window.polarisLift)return;
    const {sin,cos,PI,min,max,atan2,hypot,round}=Math;
    const tau=2*PI;
    const clip=x=>min(1,max(0,x));
    const ease=x=>clip(x)**2*(3-2*clip(x));
    const glide=x=>clip(x)**3*(clip(x)*(6*clip(x)-15)+10);
    const mix=(a,b,t)=>a+(b-a)*t;
    // The sky shown, in pixels of the photograph (744 to 1216 across, 731 to 1291 down), and the star in it.
    const wide=472,high=560;
    const pole=[270.6,169.4];
    // The seven of the card, in millimeters from its own star: the handle, then
    // round the bowl. The sky has them twice that, and lies down along the shoulder of the arch.
    const {handle,dipper}=pattern;
    const seven=[handle[3],handle[2],handle[1],handle[0],dipper[3],dipper[0],dipper[1]]
        .map(([x,y])=>[x-pattern.pole[0],y-pattern.pole[1]]);
    const scale=2.091,lean=-129.5*PI/180;
    const bear=seven.map(([x,y])=>[scale*(x*cos(lean)-y*sin(lean)),scale*(x*sin(lean)+y*cos(lean))]);
    // The night turns this far, against the clock. All seven stay in the open sky,
    // with half the height of the Bear and more between them and the firs below.
    const night=17*PI/180;
    const canvas=document.createElement('canvas');
    canvas.className='firmament';
    const ctx=canvas.getContext('2d');
    if(!ctx)return;

    // Over the cloister: behind the stone and the firs, whose outline is `edge`.
    const edge=new Image();
    let ready=false,stale=true,fine=1,last=[0,0],view=null;
    edge.onload=()=>{
        ready=true;
        chart.before(canvas);
        chart.closest('.close').classList.add('turning');
        draw(...last);
        // The mask can arrive while the visitor is standing still.
        if (view && exposure) blend();
    };
    new ResizeObserver(()=>{stale=true;if(ready)draw(...last);}).observe(chart);
    // Its sheet is laid out and drawn on once, unseen, while the page rests on the way here.
    function prime() {
        if(!edge.src) edge.src='cathedral/sky-line.webp?5';
        edge.decode().then(()=>window.PolarisGL?.quietly(()=>{
            const [drawn,gone]=last;
            if(!ready||!stale||drawn||view) return;
            draw(.001,gone);
            draw(drawn,gone);
        }),()=>{});
    }
    // How much of the Bear is drawn, and how far the night has gone: 0 to 1.
    function draw(drawn,gone) {
        last=[drawn,gone];
        if (!drawn && !view) {
            canvas.style.visibility='hidden';
            return;
        }
        if(!ready){
            if(!edge.src)edge.src='cathedral/sky-line.webp?5';
            return;
        }
        canvas.style.visibility='visible';
        if(stale) {
            // Its own size, not the size it has far away through the doors.
            const box={width:canvas.offsetWidth,height:canvas.offsetHeight},dpr=min(1.6,devicePixelRatio||1);
            if(!box.width)return;
            canvas.width=round(box.width*dpr);
            canvas.height=round(box.height*dpr);
            // One pixel of the window, whatever the size of the picture.
            fine=wide/box.width;
            stale=false;
        }
        const k=canvas.width/wide,left=night*(1-gone);
        ctx.globalCompositeOperation='source-over';
        ctx.setTransform(k,0,0,k,0,0);
        ctx.clearRect(0,0,wide,high);
        ctx.translate(pole[0]+(view?.dx||0),pole[1]+(view?.dy||0));
        const {paint,north}=window.polarisLift.starPainter();
        paint(ctx,fine,view||{
            places:bear.map(([x,y])=>[x*cos(left)-y*sin(left),x*sin(left)+y*cos(left)]),
            drawn,turn:left,zoom:1,swept:night-left,
            // No trails: nobody sees them with the naked eye, and between the flakes they look like scratches.
            trail:0,stars:1,more:0,near:0,low:1
        });
        // Until arrival the fixed SVG is hidden, including its pole star.
        if (view?.home) north(ctx,view.home,0,1);
        ctx.setTransform(1,0,0,1,0,0);
        ctx.globalAlpha=1;
        ctx.globalCompositeOperation='destination-in';
        ctx.drawImage(edge,0,0,canvas.width,canvas.height);
    }

    // The crossing. The dark comes over both rooms, and the night is drawn on it.
    const dark=document.createElement('i'),air=document.createElement('canvas');
    dark.className='between';
    air.className='crossing';
    frame.prepend(dark);
    frame.querySelector('.assembly').after(air);
    const sky=air.getContext('2d');
    let shown=false,fit='',still='',exposure=null;
    function blend() {
        exposure.opacity=ready&&view?1-view.home:1;
        air.style.opacity=exposure.opacity.toFixed(3);
    }
    function snapshot() {
        if (!exposure) return null;
        const {x,y,k,places,veil,light,drawn,opacity,optics}=exposure;
        return {height:innerHeight,veil,light,drawn,opacity,optics,
            points:places.map(([a,b])=>[x+k*a,y+k*b])};
    }
    // cast:   where the seven stand on the card, in pixels of the window
    // star:   where the pole star is over the cloister, and `k` that picture's scale
    // came:   how near the card has come, gone: how far the night has gone over
    // ahead:  the card has gone out before the visitor, up to its place in this very
    //         sky, and all that is drawn here are its own stars on the way
    function cross({cast,star,k,came,over,width,height,ahead}) {
        window.polarisLift?.clearSky();
        const active=came>0&&over<1;
        if(!active) {
            exposure=null;
            if(shown) {
                shown=false;
                still='';
                view=null;
                dark.style.opacity=air.style.opacity='0';
                dark.style.visibility=air.style.visibility='hidden';
                draw(...last);
            }
            return;
        }
        if(!shown) { shown=true; dark.style.visibility=air.style.visibility='visible'; }
        const dpr=min(width*height>1.2e6?1.5:2,devicePixelRatio||1),size=`${width} ${height} ${dpr}`;
        if(fit!==size) {
            fit=size;
            air.width=round(width*dpr);
            air.height=round(height*dpr);
        }
        if (ahead) {
            const [x,y]=cast[0],k=ahead.k,near=1-ease((came-.15)/.8),q=dpr*k;
            const places=cast.map(([a,b])=>[(a-x)/k,(b-y)/k]),light=ease((came-.12)/.5);
            const optics={k,came,turn:0,zoom:1,swept:0,trail:0,stars:0,more:0,near};
            view=null;
            still='';
            dark.style.opacity='0';
            sky.setTransform(1,0,0,1,0,0);
            sky.clearRect(0,0,air.width,air.height);
            sky.setTransform(q,0,0,q,x*dpr,y*dpr);
            const {paint,north}=window.polarisLift.starPainter(),drawn=ease((came-.2)/.5);
            paint(sky,1/k,{...optics,places,drawn});
            exposure={x,y,k,places,veil:0,light,drawn,optics};
            blend();
            north(sky,light,near,k,came);
            return;
        }
        // Once the card's stars stand still, only the page moves the sky.
        const now=came<1?'':[size,over,star.x,star.y,k].join();
        if(now&&now===still) return;
        still=now;
        const lift=ease((over-.4)/.46),veil=ease(came/.66)*(1-lift);
        dark.style.opacity=veil.toFixed(3);
        // From the card's own size and slant to the sky's. The size goes by equal
        // parts, not equal steps, as it does for an eye that moves away.
        const go=glide(over),far=[cast[3][0]-cast[0][0],cast[3][1]-cast[0][1]];
        const from=hypot(...far)/hypot(...bear[3])/k;
        let slant=atan2(far[1],far[0])-atan2(bear[3][1],bear[3][0]);
        while(slant<night)slant+=tau;
        const zoom=from**(1-go),turn=mix(slant,night,go),near=1-ease(go/.9);
        const x=mix(star.x,cast[0][0],1-go),y=mix(star.y,cast[0][1],1-go);
        const swept=min(slant-turn,.62*sin(PI*clip(over))**1.4);
        const state={
            places:over>0?bear.map(([a,b])=>[zoom*(a*cos(turn)-b*sin(turn)),zoom*(a*sin(turn)+b*cos(turn))])
                :cast.map(([a,b])=>[(a-cast[0][0])/k,(b-cast[0][1])/k]),
            drawn:ease((came-.22)/.62),turn,zoom,swept,trail:over>0?1:0,
            stars:ease((came-.62)/.38),more:1-ease((go-.25)/.6),near
        };
        const wasVisible=!!view;
        view=lift>0?{...state,dx:(x-star.x)/k,dy:(y-star.y)/k,home:ease((over-.88)/.12)}:null;
        if(view||wasVisible)draw(...last);
        // What is over the stone goes as the stone comes. In the open sky the same
        // stars are under it, in the same place.
        const q=dpr*k;
        sky.setTransform(1,0,0,1,0,0);
        sky.clearRect(0,0,air.width,air.height);
        sky.setTransform(q,0,0,q,x*dpr,y*dpr);
        const {paint,north}=window.polarisLift.starPainter();
        const optics={k,came,turn,zoom,swept,trail:state.trail,stars:state.stars*(1-lift),more:state.more,near};
        paint(sky,1/k,{...state,stars:optics.stars});
        // The one that stays: on the card it is under the sun, over the cloister it is the star.
        const light=ease((came-.12)/.5);
        exposure={x,y,k,places:state.places,veil,light,drawn:state.drawn,optics};
        blend();
        north(sky,light,near,k,came);
    }
    window.polarisSky={draw,cross,snapshot,prime};
})();
