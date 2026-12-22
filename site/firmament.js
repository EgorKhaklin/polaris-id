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
    if(!chart||!frame||!pattern)return;
    const {sin,cos,PI,min,max,sqrt,atan2,hypot,round}=Math;
    const tau=2*PI;
    const clip=x=>min(1,max(0,x));
    const ease=x=>clip(x)**2*(3-2*clip(x));
    const glide=x=>clip(x)**3*(clip(x)*(6*clip(x)-15)+10);
    const mix=(a,b,t)=>a+(b-a)*t;
    // The sky shown, in pixels of the photograph, and the star in it.
    const wide=420,high=300;
    const pole=[234.6,141.4];
    // The seven of the card, in millimeters from its own star: the handle, then
    // round the bowl. The sky has them two and a half times that, and lower down.
    const {handle,dipper}=pattern;
    const seven=[handle[3],handle[2],handle[1],handle[0],dipper[3],dipper[0],dipper[1]]
        .map(([x,y])=>[x-pattern.pole[0],y-pattern.pole[1]]);
    const scale=2.55,lean=-119.5*PI/180;
    const bear=seven.map(([x,y])=>[scale*(x*cos(lean)-y*sin(lean)),scale*(x*sin(lean)+y*cos(lean))]);
    const large=[0,1.3,1.4,1.4,1.1,1.8,2.1];
    // The night turns this far, against the clock. All seven stay clear of the firs.
    const night=17*PI/180;
    // The same stars on every visit, evenly spread over the sky they cross. The
    // cloister has room for the first fifty. The rest are seen only on the way.
    let seed=1187;
    const random=()=>(seed=(seed*16807)%2147483647)/2147483647;
    const field=Array.from({length:50},()=>[sqrt(900+random()*56000),random()*tau,random()]);
    const deep=Array.from({length:110},()=>[sqrt(300+random()*56000),random()*tau,random()]);
    const canvas=document.createElement('canvas');
    canvas.className='firmament';
    const ctx=canvas.getContext('2d');
    if(!ctx)return;

    // One star's light, printed once: a warm one and a cold one.
    function print(core,halo) {
        const sheet=document.createElement('canvas'),n=128;
        sheet.width=sheet.height=n;
        const c=sheet.getContext('2d'),fall=c.createRadialGradient(n/2,n/2,0,n/2,n/2,n/2);
        for(const [at,part] of [[0,1],[.05,.72],[.12,.4],[.26,.17],[.5,.05],[1,0]])
            fall.addColorStop(at,`rgba(${part>.7?core:halo},${part})`);
        c.fillStyle=fall;
        c.fillRect(0,0,n,n);
        return sheet;
    }
    const warm=print('255,241,205','255,206,128');

    // All of the night about the pole star, which is at the origin. Places are in
    // pixels of the photograph, `fine` is one pixel of the window in them.
    //   seven   where the stars of the Bear are
    //   drawn   how much of it the light has run through
    //   turn    how far the sky still has to go, `swept` how far it has just come
    //   zoom    how much larger everything is than over the cloister
    function paint(c,fine,{places,drawn,turn,zoom,swept,trail,stars,more,near}) {
        function arc(r,a,light,color) {
            if(swept<.004)return;
            c.strokeStyle=color;
            c.lineWidth=fine;
            for(const [part,share] of [[1,.4],[.6,.3],[.28,.3]]) {
                c.globalAlpha=light*share*trail;
                c.beginPath();
                c.arc(0,0,r,a+turn,a+turn+swept*part);
                c.stroke();
            }
        }
        function dot(x,y,r,light) {
            c.globalAlpha=light;
            c.beginPath();
            c.arc(x,y,r,0,tau);
            c.fill();
        }
        c.fillStyle='#d3e3ff';
        for(const [set,light] of [[field,stars],[deep,stars*more]]) {
            if(light<.01)continue;
            for(const [r,a,m] of set) {
                if(trail>0)arc(r*zoom,a,(.12+.23*m)*light*(1+.9*more),'#d3e3ff');
                dot(r*zoom*cos(a+turn),r*zoom*sin(a+turn),fine*(.5+.45*m)*(1+.35*near+.3*more),min(1,(.22+.5*m*m)*(1+.7*more))*light);
            }
        }
        if(drawn<=0)return;
        if(trail>0)for(const [x,y] of bear.slice(1))arc(hypot(x,y)*zoom,atan2(y,x),.35,'#ffe9c4');
        // The line leaves the star and lights each of the six as it gets there.
        const path=[...places,places[3]];
        const steps=path.slice(1).map(([x,y],i)=>hypot(x-path[i][0],y-path[i][1]));
        const all=steps.reduce((a,b)=>a+b);
        let way=drawn*all,been=0;
        c.beginPath();
        c.moveTo(...path[0]);
        for(let i=0;i<steps.length&&way>0;i++) {
            const part=min(1,way/steps[i]),[x,y]=path[i],[u,v]=path[i+1];
            c.lineTo(x+(u-x)*part,y+(v-y)*part);
            way-=steps[i];
        }
        c.lineJoin=c.lineCap='round';
        if(near>.02) {
            c.strokeStyle='#ffc877';
            c.globalAlpha=.13*near;
            c.lineWidth=fine*9;
            c.stroke();
        }
        c.strokeStyle='#efc889';
        c.lineWidth=mix(max(1,fine),1.7*fine,near);
        c.globalAlpha=mix(.42,.8,near);
        c.stroke();
        c.fillStyle='#fff1d6';
        for(let i=1;i<places.length;i++) {
            been+=steps[i-1];
            const [x,y]=places[i],lit=ease((drawn*all-been)/(.036*all)+.5);
            if(!lit)continue;
            const r=mix(max(large[i],.8*fine),(1.5+.75*large[i])*fine,near);
            if(near>.02) {
                const glow=fine*(9+9*large[i]);
                c.globalAlpha=.85*near*lit;
                c.drawImage(warm,x-glow,y-glow,2*glow,2*glow);
            }
            dot(x,y,r*2.6,.13*lit);
            dot(x,y,r*(.5+.5*lit),lit);
        }
    }

    // Over the cloister: behind the stone and the firs, whose outline is `edge`.
    const edge=new Image();
    let ready=false,stale=true,fine=1,last=[0,0],view=null;
    edge.onload=()=>{
        ready=true;
        chart.before(canvas);
        chart.closest('.close').classList.add('turning');
        draw(...last);
    };
    new ResizeObserver(()=>{stale=true;if(ready)draw(...last);}).observe(chart);
    // How much of the Bear is drawn, and how far the night has gone: 0 to 1.
    function draw(drawn,gone) {
        last=[drawn,gone];
        if(!ready){
            if(!edge.src)edge.src='cathedral/sky-edge.webp';
            return;
        }
        if(stale) {
            const box=canvas.getBoundingClientRect(),dpr=min(2,devicePixelRatio||1);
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
        paint(ctx,fine,view||{
            places:bear.map(([x,y])=>[x*cos(left)-y*sin(left),x*sin(left)+y*cos(left)]),
            drawn,turn:left,zoom:1,swept:night-left,
            // The way each star has come, brightest behind it. It goes as the night does.
            trail:ease(gone/.2)*(1-ease((gone-.7)/.3)),stars:1,more:0,near:0
        });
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
    let shown=false,fit='',still='';
    // cast:   where the seven stand on the card, in pixels of the window
    // star:   where the pole star is over the cloister, and `k` that picture's scale
    // came:   how near the card has come, gone: how far the night has gone over
    function cross({cast,star,k,came,over,width,height}) {
        const active=came>0&&over<1;
        if(!active) {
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
        view=lift>0?{...state,dx:(x-star.x)/k,dy:(y-star.y)/k}:null;
        if(view)draw(...last);
        // What is over the stone goes as the stone comes. In the open sky the same
        // stars are under it, in the same place.
        const q=dpr*k;
        sky.setTransform(1,0,0,1,0,0);
        sky.clearRect(0,0,air.width,air.height);
        sky.setTransform(q,0,0,q,x*dpr,y*dpr);
        const stay=1-ease((over-.88)/.12);
        air.style.opacity=stay.toFixed(3);
        paint(sky,1/k,{...state,stars:state.stars*(1-lift)});
        // The one that stays: on the card it is under the sun, over the cloister it is the star.
        const light=ease((came-.12)/.5),glow=mix(7,74/k,near);
        sky.globalAlpha=light*mix(.72,.6,near);
        sky.drawImage(warm,-glow,-glow,2*glow,2*glow);
        sky.globalAlpha=light*(1-.7*near*(1-ease((came-.7)/.3)));
        sky.fillStyle='#ffe9bf';
        sky.beginPath();
        sky.arc(0,0,mix(1.7,4.4/k,near),0,tau);
        sky.fill();
    }
    window.polarisSky={draw,cross};
})();
