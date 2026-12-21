// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A wick carried by a moving hand. The hot column entrains air as it
// rises. Flame, smoke, cloth, reflected light and dust see the same gust.
(() => {
    'use strict';
    const sat = x => Math.max(0,Math.min(1,x));
    const ease = x => sat(x)**2*(3-2*sat(x));
    const {sin,cos,exp,PI} = Math;
    const W=480, H=888, X=240, Y=700;
    const unit = .20*680/W;
    const width=304, height=304;
    const edge = X-width/2;
    function mist(rgb) {
        const a=document.createElement('canvas');
        a.width=a.height=160;
        const c=a.getContext('2d');
        const g=c.createRadialGradient(80,80,0,80,80,80);
        for(const [d,t] of [[0,1],[.09,.81],[.26,.4],[.5,.127],[.79,.016],[1,0]]) {
            g.addColorStop(d,'rgba('+rgb+','+t+')');
        }
        c.fillStyle=g;
        c.fillRect(0,0,160,160);
        return a;
    }
    function spot(c,map,x,y,r,h,a) {
        if(a<.0003)return;
        c.globalAlpha=sat(a);
        c.drawImage(map,x-r,y-h,2*r,2*h);
    }
    let released=Infinity;
    function draft(t){
        // Air arrives at the hood, reaches the wick, then falls away.
        const blow=ease((t-released-.122)/.447)*(1-.94*ease((t-released-.648)/.73));
        return .033*sin(4.77*t)+.021*sin(9.67*t+.49)+.013*cos(16.42*t+1)+.78*blow;
    }
    // Transport the side velocity of hot gas through a stack of cells.
    // Pressure along z changes the apparent radius and brightness.
    function column() {
        const n=38;
        const sx=new Float32Array(n),sz=new Float32Array(n),v=new Float32Array(n);
        let prev=-.94, velocity=0, lift=0, lastX, lastY;
        return (t,x,y)=>{
            const dt=Math.max(.001,t-prev);
            const target=lastX===undefined?0:Math.max(-35,Math.min(35,(x-lastX)/dt));
            velocity+=(target-velocity)*(1-exp(-dt*18));
            const up=lastY===undefined?0:Math.max(-40,Math.min(40,(y-lastY)/dt));
            lift+=(up-lift)*(1-exp(-dt*11));
            lastX=x;lastY=y;
            // Fixed time step keeps the jet stable during texture uploads.
            prev=Math.max(t-.35,prev);
            while(prev<t) {
                const h=Math.min(1/240,t-prev);
                prev+=h;
                const cross=draft(prev)-.0062*velocity;
                for(let i=n-1;i>0;i--) {
                    const f=i/(n-1), k=h*(132+67*f);
                    const eddy=8*sin(17*prev-f*4)+4*sin(39*prev-1.32*f);
                    const a=1-exp(-h*(11+12*f));
                    v[i]+=(v[i-1]-v[i])*k;
                    v[i]+=((1050*cross+eddy)*(.55+.8*f)-v[i])*a;
                    sx[i]+=(sx[i-1]-sx[i])*k+v[i]*h;
                    sz[i]+=(sz[i-1]-sz[i])*k+h*(52*cos(12*prev+f*3)+37*sin(5*prev-f*6));
                }
            }
            return {sx,sz,n,velocity,lift};
        };
    }
    // Small illuminated fibres in front of, beside and behind the flame.
    // Their projected radius increases as they leave the focal plane.
    function chamber(node) {
        const canvas=document.createElement('canvas');
        canvas.className='updraft';
        canvas.width=canvas.height=1536;
        node.append(canvas);
        const c=canvas.getContext('2d');
        if(!c) return ()=>{};
        c.setTransform(2,0,0,2,-130,150);
        const amber=mist('251,192,114');
        let state=889,previous=-.8;
        const rand=()=>((state=Math.imul(state,1664525)+1013904223>>>0)/4294967296);
        const particles=Array.from({length:248},()=>({
            x:112+640*rand(),y:-70+670*rand(),z:374*(rand()-.5),
            vx:3+4*rand(),vy:rand()*12,vz:0,r:rand()**2,phase:rand()*2*PI
        }));
        return (t,x,y,power)=>{
            c.clearRect(65,-75,768,768);
            const age=Math.min(.15,Math.max(0,t-previous));
            previous=t;
            for(const p of particles) {
                // Buoyant core broadens as it rises. A soft return flow
                // pulls surrounding air towards the candle.
                const d=x-p.x,e=y-p.y;
                const r2=d*d+p.z*p.z;
                const plume=exp(-r2/(2000+26*Math.max(0,e)))*ease((e+57)/119);
                const b=draft(t+(x-p.x)*.0011);
                const k=1-exp(-age*(3.9+5*p.r));
                p.vx+=k*(5+77*b+6*cos(p.phase+1.9*t)+d*plume*.52-p.vx);
                p.vy+=k*(11+7*p.r-5*sin(t*2-p.phase)-plume*142-p.vy);
                p.vz+=k*(6*sin(p.phase+t*4)-.61*plume*p.z-p.vz);
                p.x+=age*p.vx; p.y+=age*p.vy; p.z+=age*p.vz;
                const magnification=1040/(1040+p.z);
                const px=449+(p.x-449)*magnification,py=208+(p.y-208)*magnification;
                const falloff=5600/(5600+r2+e*e);
                const softness=Math.abs(p.z)/35;
                const a=power*(.46+1.87*p.r)*falloff*(.91+.72*cos(t*3+p.phase))/
                    (1+.28*softness*softness)*ease((py+75)/95)*ease((785-px)/130);
                if(p.y>674||p.y<-95||p.x>815) {
                    p.x=134+610*rand();p.y=rand()<.41?643:-77;p.vx=0;p.vy=9;p.vz=0;
                }
                if(a<.006)continue;
                const r=(1.38+1.09*p.r+softness)*magnification;
                spot(c,amber,px,py,r,r,a*1.95);
            }
        };
    }
    window.polarisTaper = (node,presenter) => {
        const fire=node.querySelector('.fire').getContext('2d');
        if(!fire)return;
        fire.canvas.width=W;
        fire.canvas.height=H;
        const gold=mist('255,141,40'), light=mist('255,204,118');
        const smoke=mist('168,183,200');
        const jet=column(), room=chamber(node);
        const plume=fire.createImageData(width,height);
        const air={power:1,wind:0,dx:0,dy:-24,breath:0};
        function extinguished(t) {
            const age = t-released-.836;
            // A short trail of cooling gas curves back into the wake.
            const ember=exp(-age*4.42);
            spot(fire,gold,X+6,Y+9,43,39,ember*.84);
            spot(fire,light,X+5,Y+11,7.3,6.1,ember*.89);
            let x=X+4,y=Y+8;
            for(let i=0;i<207;i++){
                const a=i/207;
                const v=age-a*.77;
                if(v<0)break;
                const curl=cos(age*5.6-a*13.5)+.62*sin(a*24-age*7);
                const r=3.9+34*a*(1+.31*curl);
                x+=.58*draft(t-a*.21)+a*(6.4*curl+.39);
                y-=2.34*(1+.16*cos(a*26+age*3));
                const strength=.074*ease(13*v)*(1-a)*(1-ease((age-.19)/.183));
                spot(fire,smoke,x,y,r,r*1.35,strength);
            }
        }
        function draw(t,done,exit){
            if(exit>=0&&released===Infinity)released=t-exit;
            air.exit=exit;
            if(done){
                window.polarisKeeper?.(0,true);
                delete window.polarisKeeper;
                node.hidden=true;
                for(const c of node.querySelectorAll('canvas'))c.width=0;
                return;
            }
            const flutter=sin(7.7*t)+.45*sin(13.7*t+1)+.22*sin(26*t);
            const gust=ease((exit-.135)/.438);
            const burn=1-ease((exit-.443)/.393);
            const energy=(.957+.032*flutter+.039*sin(PI*gust))*burn;
            air.power=energy;
            air.wind=draft(t+.11);
            air.breath=sin(t*1.76+.38);
            const [x,y]=window.polarisKeeper?.(t,false,air)||[449,208.4];
            const {sx,sz,n,lift}=jet(t,x,y);
            const h=Math.max(.1,(187+6.81*flutter+lift*.218-41*gust)*burn);
            const jetLength=burn**.71;
            air.dx=sx[18]*unit*jetLength;
            air.dy=-.42*h*unit;
            presenter.style.setProperty('--lit',energy);
            node.style.setProperty('--warmth',.24+.66*energy);
            node.style.setProperty('--firelight',.412*energy);
            node.style.setProperty('--wick-left',x/6.8+'%');
            node.style.setProperty('--wick-top',y/6.8+'%');
            node.style.setProperty('--light-x',(x+air.dx)/6.8+'%');
            node.style.setProperty('--light-y',(y+air.dy)/6.8+'%');
            room(t,x+air.dx,y+air.dy,energy);
            fire.clearRect(0,0,W,H);
            fire.globalCompositeOperation='lighter';
            if(!burn){
                extinguished(t);
                return;
            }
            if(air.flame) {
                air.flame(x,y,sx,sz,h*unit,unit*jetLength,burn,t);
                spot(fire,light,X+sx[15]*jetLength,Y-h*.34,133,147,.146*energy);
                spot(fire,gold,X+sx[7]*jetLength,Y-h*.22,132,144,.115*energy);
                return;
            }
            const data=plume.data;
            data.fill(0);
            for(let j=1;j<h;j++){
                const z=j/h;
                const i=z*(n-1),k=i|0,f=i-k;
                const bend=sx[k]*(1-f)+sx[k+1]*f;
                const thick=sz[k]*(1-f)+sz[k+1]*f;
                const axis=width/2+bend*jetLength;
                const radius=(41+thick*.43-1.5*flutter)*Math.sqrt(burn)*
                    (1-.72*exp(-14*z))*(1-z)**.90;
                const foot=ease(j/12);
                const heat=ease((z-.005)*6.4);
                const upper=ease((z-.42)*1.95);
                const tongue=sin(5.5*z+14*t+thick)*5*z;
                const intensity=255*foot*ease((1-z)*59)*ease(burn/.49);
                const a0=1/Math.max(.3,radius);
                const aa=2.4+.016*j;
                const hi=Math.min(width,axis+radius+aa);
                let idx=((height-1-j)*width)*4;
                for(let col=Math.max(0,Math.floor(axis-radius-aa));col<hi;col++){
                    const d=Math.abs(col-axis);
                    const edge=ease(.5+(radius-d)/(aa*2));
                    const hot=ease((radius-d)/15);
                    // Optical path through the near and far luminous skins.
                    // Even the cool fuel cone transmits some light.
                    const u=Math.min(1,d*a0);
                    const inner=ease((z-.041+.19*u*u)*6.05);
                    const blue=(1-heat)*(.56+.44*(1-hot));
                    const radiant=(.40+.6*inner)*heat;
                    const core=hot*(.3+.7*inner)*(1-.12*upper);
                    const o=idx+4*col;
                    data[o]=255*heat+83*blue;
                    data[o+1]=(111+144*core-25*upper+tongue)*heat+156*blue;
                    data[o+2]=(21+178*core-55*upper+tongue)*heat+255*blue;
                    data[o+3]=intensity*edge*sat(blue+radiant);
                }
            }
            fire.putImageData(plume,edge,Y-height+1);
            spot(fire,gold,X+sx[10]*jetLength,Y-h*.31,163,155,.31*burn);
            spot(fire,light,X+sx[17]*jetLength,Y-h*.48,86,156,(.29+flutter*.013)*burn);
            spot(fire,gold,X,Y-12,73,50,.17*burn);
            spot(fire,gold,X,Y,6,5,.75);
        }
        return draw;
    };
})();
