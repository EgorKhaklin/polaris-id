// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Register drifting crystals and firelight to the photographed opening,
// regardless of aspect ratio or the size of the current chapter.
(() => {
    'use strict';
    // Where the page is, without having it laid out for the answer (pre.js).
    const pageTop=()=>window.polarisView?window.polarisView.y:scrollY;
    // The openings of the cloister, traced on its photograph from row 731 on. The
    // walk out of the doors in passage.js looks through the same ones.
    const arcade='M957 794L903 794L770 794L711 793L717 785L716 767L705 750L707 733L703 728L703 427L706 415L709 397L714 382L716 372L712 365L719 357L719 350L711 338L713 323L718 290L731 258L744 233L757 213L770 193L790 173L805 160L820 153L830 156L844 162L848 155L845 145L850 133L863 122L880 114L897 110L913 113L922 122L925 132L924 137L933 138L943 143L952 156L957 158L962 156L971 143L981 138L990 137L989 132L992 122L1001 113L1017 110L1034 114L1051 122L1064 133L1069 145L1066 155L1070 162L1084 156L1094 153L1109 160L1124 173L1144 193L1157 213L1170 233L1183 258L1196 290L1201 323L1203 338L1195 350L1195 357L1202 365L1198 372L1200 382L1205 397L1208 415L1211 427L1211 728L1207 733L1209 750L1198 767L1197 785L1203 793L1144 794L1011 794Z '+
        // The narrow bays down the walk on either side, and the foils over the arch.
        'M471 434L476 416L479 416L479 435L480 451L480 669L478 726L466 723L466 509L469 469L471 449ZM1443 434L1438 416L1435 416L1435 435L1434 451L1434 669L1436 726L1448 723L1448 509L1445 469L1443 449ZM509 391L513 400L516 409L521 415L521.5 449L521 509L520 559L520 729L500 726L501.5 599L501.5 509L502.5 452L506 441L504 429L504 409ZM1405 391L1401 400L1398 409L1393 415L1392.5 449L1393 509L1394 559L1394 729L1414 726L1412.5 599L1412.5 509L1411.5 452L1408 441L1410 429L1410 409ZM494 247L498 259L497 267L503 270L505.5 279L504 288L498 295L496 305L494 315L491.5 317L492 302L489 295L485.5 292L487 281L493 276L492.5 259Z '+
        'M1420 247L1416 259L1417 267L1411 270L1408.5 279L1410 288L1416 295L1418 305L1420 315L1422.5 317L1422 302L1425 295L1428.5 292L1427 281L1421 276L1421.5 259ZM473 350L473 359L478 364L479 373L477 380L475 387L470 382L465.5 381L466 372L470 366L470.5 356ZM1441 350L1441 359L1436 364L1435 373L1437 380L1439 387L1444 382L1448.5 381L1448 372L1444 366L1443.5 356ZM361 488L365 495L366 529L364.5 709L357 712L359 599L360 509ZM1553 488L1549 495L1548 529L1549.5 709L1557 712L1555 599L1554 509ZM843 68L841 62L844.5 53L853 51L860.5 55.5L859 65L863.5 72.4L872 72.4L875.5 78L870 86.3L857 83L854 92L844.5 98.4L841 87.5L831 89L823 84L823.5 77.5L831 73.3Z '+
        'M1071 68L1073 62L1069.5 53L1061 51L1053.5 55.5L1055 65L1050.5 72.4L1042 72.4L1038.5 78L1044 86.3L1057 83L1060 92L1069.5 98.4L1073 87.5L1083 89L1091 84L1090.5 77.5L1083 73.3ZM868 33L885.5 18.5L880.5 41ZM1046 33L1028.5 18.5L1033.5 41ZM951.3 0L968.9 0L976 11L971.7 23.5L969.8 27L973.5 34L986.5 30L997.5 32.5L1005 42L1001.5 50.5L992 57L981 57L972.6 52L970.2 56L974.5 71.6L969 86L959.6 91L949.5 89L943.5 80.5L946.3 68L946.3 59.6L942 56L934.7 59.5L923.6 62L913 56L912 46L920 36L931 35.5L940.2 38L947.3 34.6L946.3 27L941.5 20.8L943.5 9Z';
    window.polarisArcade=arcade;
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const handheld=matchMedia('(pointer: coarse)');
    const upright=matchMedia('(max-width:760px) and (min-height:541px), (max-aspect-ratio:1/1)');
    // The mobile crossfade is invisible through 29% of the entrance. A
    // little hysteresis keeps a slight reversal from snuffing the wick.
    function wick(light,entry,dt) {
        if(entry<=.29)return 0;
        if(!light&&entry<.46)return 0;
        return Math.min(1,light+Math.min(.08,Math.max(0,dt))/1.55);
    }
    const sin=Math.sin,cos=Math.cos;
    const ease=x=>Math.max(0,Math.min(1,x))**2*(3-2*Math.max(0,Math.min(1,x)));
    function halo(color,radius=96) {
        const c=document.createElement('canvas');
        c.width=c.height=radius*2;
        const g=c.getContext('2d');
        const brush=g.createRadialGradient(radius,radius,0,radius,radius,radius);
        for(const [d,a] of [[0,.98],[.19,.64],[.39,.31],[.75,.047],[1,0]]) {
            brush.addColorStop(d,'rgba('+color+','+a+')');
        }
        g.fillStyle=brush;
        g.fillRect(0,0,c.width,c.height);
        return c;
    }
    const gold=halo('255,163,64'),ice=halo('196,223,255'),wax=halo('255,224,151');
    // Snowflakes project to a few pixels. Keep a small copy of the same
    // radial profile for the hundreds of draws behind the stonework.
    const crystal=halo('196,223,255',16);
    const particles=Array.from({length:377},()=>[Math.random(),Math.random(),Math.random(),Math.random()*6.28]);
    // The openings of the mask, just inside their gold rims.
    const eyes=new Path2D('M954 503C975 496 995 494 1012 498C1042 507 1062 533 1070 562C1073 582 1071 602 1066 614C1060 600 1045 594 1026 592C1008 591 990 590 981 582C962 570 953 540 954 503Z '+
        'M1177 634C1190 600 1207 566 1232 545C1258 526 1285 523 1313 527C1350 535 1395 558 1430 567L1452 571C1436 595 1412 616 1383 625C1345 636 1300 636 1270 627C1240 620 1210 620 1186 629Z');
    // Snow in the night air. Every flake has a distance, and everything follows from it: a far one is small and seems slow,
    // one close by is large, quick and out of focus, and there are few of those. They fall through the same air: its eddies
    // stand in space and turn slowly, so neighbors swerve together, each a little later than the one below it.
    // A larger flake is a clump of crystals, and no two of those are round in the same way.
    const clumps=Array.from({length:5},(_,k)=>{
        const c=document.createElement('canvas'),g=c.getContext('2d');
        c.width=c.height=40;
        let seed=71+k*97;
        const next=()=>(seed=seed*16807%2147483647)/2147483647;
        for(let i=0;i<9;i++) {
            const a=next()*6.28,far=i?next()*7.5:0,x=20+cos(a)*far,y=20+sin(a)*far*.8,r=5+next()*6.5,p=g.createRadialGradient(x,y,0,x,y,r);
            p.addColorStop(0,'rgba(206,228,255,.42)');
            p.addColorStop(.45,'rgba(200,225,255,.17)');
            p.addColorStop(1,'rgba(196,223,255,0)');
            g.fillStyle=p;
            g.fillRect(0,0,40,40);
        }
        return c;
    });
    function flurry(outline,size,boxes) {
        const edge=new Path2D(outline);
        const flakes=boxes.flatMap(([x0,x1,y0,y1,part,gain=1])=>Array.from(
            {length:Math.round((handheld.matches?220:380)*part)},()=>{
                const d=(gain>1.2?2.4:1.25)+12*Math.random()**.62,own=Math.random();
                return {x0:x0-20,w:x1-x0+40,y0:y0-20,h:y1-y0+40,d,gain,px:Math.random(),py:Math.random(),b:Math.random()*6.28,
                    beat:1.1+Math.random()*1.7,grown:.72+.56*own,speed:(95/d+6)*(.80+.42*own),
                    seen:gain*.76*Math.min(1,d/4.6)**.85*(d>9?1-(d-9)*.075:1),shape:clumps[Math.floor(Math.random()*5)]};
            }));
        // Near flakes, and the far ones in two halves: those move by less than a pixel from one picture to the next.
        const far=flakes.filter(f=>f.d>=5.5),parts=[flakes.filter(f=>f.d<5.5),far.filter((_,i)=>i%2),far.filter((_,i)=>!(i%2))];
        function fall(glow,t,scale,part) {
            // A room is small on a phone, and its flakes are not.
            const near=size*Math.max(1,.62/scale);
            // The wind comes and goes; it is never quite still.
            const wind=8.4*t+51*sin(t*.187)+17*sin(t*.431+1.1)+5*sin(t*1.07+2.6);
            for(const f of parts[part]) {
                const {d,b}=f,reach=near*(27/d+2.2),swing=t*f.beat+b;
                const y=f.y0+(f.py*f.h+t*near*f.speed+near*(3.4/d+.3)*(1+sin(2*swing)))%f.h;
                const across=f.px*f.w,eddy=sin(y*.017+t*.33+across*.011+d*.4)+.52*sin(y*.041-t*.57+across*.023)+.21*sin(y*.083+t*.91+b);
                const along=across+near*wind*(2.3/d+.10)+reach*eddy+near*(5.5/d+.5)*sin(swing);
                const r=near*(10.2/d+.72)*f.grown*(f.gain>1.2?1.5:f.gain>1?1.12:1);
                // As it tumbles it shows its flat side and its edge.
                const turned=.80+.20*sin(swing*1.9+b*3.);
                glow(d<5.5?f.shape:crystal,f.x0+along-f.w*Math.floor(along/f.w),y,r*(d<5.5?1.12*turned:1),r*(1.04+.55/d),f.seen*(.82+.18*sin(swing*2.3+b)));
            }
        }
        fall.edge=edge;
        return fall;
    }
    // A thin stream of fuel rises from the blackened wick. Sample the
    // breeze at the instant each parcel left the wick, so a draft travels
    // up the flame and the tip always follows the base.
    const draft=t=>sin(t*3.017)*4.6+sin(t*5.93+2.7)*2.37+sin(t*11.6)*1.3
        +Math.pow(.5+.5*cos(t*1.81),9)*7.2*cos(t*4.91);
    // The gas itself, on a sheet of 60 by 117 units with n dots to a unit. A
    // small flame is not white: it has a yellow heart and an orange skin.
    function vapor(n,small=false) {
        const plume=document.createElement('canvas');
        const w=plume.width=Math.round(60*n),rows=plume.height=Math.round(117*n),m=n/2;
        const g=plume.getContext('2d');
        const image=g.createImageData(w,rows);
        const data=image.data;
        const curve=x=>x<=0?0:x>=1?1:x*x*(3-2*x);
        return (t,height)=>{
            data.fill(0);
            for(let i=0;i<Math.min(rows,n*height);i++) {
                const h=i/(n*height),u=t-.137*h;
                const x0=w/2+n*h*(draft(u)*h-2.4+.98*sin(18.2*u+1.219*h));
                const r=m*(25.5-1.52*sin(u*12.21))*(1-Math.exp(-17*h))*Math.pow(1-h,.755);
                const lower=curve(19*h);
                const upper=curve(6.4*(h-.064));
                // The whole row is at one height. Only its distance to
                // the flame axis changes across these samples.
                const red=132+123*curve((h-.015)*13);
                const row=4*(rows-1-i)*w,end=Math.min(w,x0+r+7*m);
                for(let j=Math.max(0,Math.floor(x0-r-7*m));j<end;j++) {
                    const k=row+4*j;
                    const d=Math.abs(j-x0);
                    const edge=curve((r+4.1*m-d)/(7*m));
                    const core=curve((r+1.2*m-d)/(6.4*m));
                    const cone=curve((h-.193+.147*(d/(r+.1))**2)*8+.46);
                    const heat=cone*upper;
                    data[k]=red;
                    data[k+1]=146+109*(.61*core+.39*heat);
                    data[k+2]=235+core*20-145*upper*(1-heat*core);
                    data[k+3]=255*edge*lower*(.37+.63*cone);
                    if(small) {
                        // A cool, translucent base, a hot interior above the
                        // wick and an amber rim where the gas meets the air.
                        const hot=heat*core*(1-.48*curve((h-.57)*2.34));
                        data[k+1]+=(133+71*core+66*hot-data[k+1])*upper;
                        data[k+2]+=(25+48*core+161*hot-data[k+2])*upper;
                        data[k+3]*=(.58+.42*curve(5*h))*(1-curve((h-.79)*4.76));
                    }
                }
            }
            g.putImageData(image,0,0);
            return plume;
        };
    }
    function grainHeight(u) {
        return 396+217*u*(.72+.28*u);
    }
    function lastGrains(height,tail) {
        const end=height-3+18*tail;
        return {start:end-30,end};
    }
    // In the clean plate's coordinates, relative to the center of the neck.
    // Keep the original reflections on the sides of the glass.
    function glassMask(x,y) {
        const radius=Math.max(6,Math.min(92,(159-y)*.86+4));
        const edge=Math.min(1,Math.max(0,(radius+16-Math.abs(x))/16));
        const top=Math.min(1,Math.max(0,(y-21)/28));
        return edge*edge*(3-2*edge)*top*top*(3-2*top);
    }
    // A closed guide releases its canvases. Keep only its place in time
    // while the menu is open, the picture is offscreen or the tab is hidden.
    const sceneTimes=new WeakMap();
    function guideArt(plate) {
        return plate==='hourglass'||plate==='portico'||plate==='signet';
    }
    function keepTime(shot,plate,elapsed) {
        if(guideArt(plate))sceneTimes.set(shot,elapsed);
    }
    function transfer(t) {
        const run=36,flight=3.45;
        const upper=Math.max(0,1-t/run);
        const lower=Math.max(0,Math.min(1,(t-flight)/run));
        return {upper,lower,falling:1-upper-lower,
            tail:Math.min(1,Math.max(0,(t-run)/flight)),done:t>=run+flight};
    }
    // Scale only the soft snow and firelight. The photograph underneath
    // and the smaller scenes with fine moving detail keep their resolution.
    function atmosphere(plate,width,height) {
        if(plate!=='masque'&&plate!=='athena'&&plate!=='cloister')return 1;
        return Math.min(1,720/Math.sqrt(width*height));
    }
    // Limit the final backing store after the display density is known.
    // Only the falling snow and suspended dust use this additional cap.
    function airDensity(plate,width,height,dpi) {
        if(plate==='cloister')return Math.min(dpi,1060/Math.sqrt(width*height));
        if(plate!=='athena'&&plate!=='ribs')return dpi;
        return Math.min(dpi,720/Math.sqrt(width*height));
    }
    // Project three trains of waves onto the canal. The water nearest the
    // viewer has a longer apparent wavelength and a wider reflection.
    function canalWave(x,y,t,out) {
        const depth=(y-600)/341;
        const z=depth*(1.36-.36*depth);
        t*=.83;
        const wake=sin(x*.024+z*48-t*1.13);
        const cross=sin(x*.055-z*83-t*1.61+.75*wake);
        const crest=sin(x*.082+z*111-t*1.94+.89*cross);
        const swell=sin(x*.012-z*23+t*.59);
        out.dx=(1.3+1.15*depth)*(wake+.56*cross+.27*crest)+.52*swell;
        out.dy=(.39+.58*depth)*(.63*swell+.59*cross+.34*crest);
        out.gain=1+.084*cross+.056*wake+.108*crest;
    }
    // Keep the reflected lanterns in the original exposure. Each has a
    // different path through the waves. Feather their edges in dark water.
    function canalSurface(canal,lamps) {
        const surface=document.createElement('canvas');
        surface.width=canal.width;surface.height=canal.height;
        const g=surface.getContext('2d');
        const bounds=[[1036,1150],[1114,1308],[1253,1483],[1427,1600]];
        const tiles=lamps.map((lamp,i)=>{
            const [x,right]=bounds[i],w=right-x;
            const tile=document.createElement('canvas');
            tile.width=w+12;tile.height=canal.height;
            const p=tile.getContext('2d');
            const edge=p.createLinearGradient(6,0,6+(i?bounds[i-1][1]-x:1),0);
            edge.addColorStop(0,'transparent');
            edge.addColorStop(1,'#fff');
            function expose() {
                p.globalCompositeOperation='source-over';
                p.globalAlpha=1;
                p.drawImage(canal,1030-x,0);
                p.globalCompositeOperation='lighter';
                p.globalAlpha=.35*lamp.intensity;
                p.drawImage(lamp.reflection,lamp.c-x-32,lamp.start-599);
                if(i) {
                    p.globalAlpha=1;
                    p.globalCompositeOperation='destination-in';
                    p.fillStyle=edge;
                    p.fillRect(0,0,tile.width,tile.height);
                }
            }
            return {tile,expose,x,w,c:lamp.c};
        });
        const wave={};
        function band(start,end,t) {
            for(const {tile,x,w,c} of tiles) {
                let dy=0,dx=0;
                for(let y=start;y<end;y+=3) {
                    const step=Math.min(3,end-y);
                    const fade=Math.min(1,(y+step-start)/6,(end-y-step)/6);
                    canalWave(c,y+step,t,wave);
                    const next=wave.dy*fade;
                    // Adjacent rows share the same source boundary, so a crest
                    // crossing it cannot duplicate or drop a strip of image.
                    g.globalAlpha=Math.min(1,1+(wave.gain-1)*fade*.4);
                    g.drawImage(tile,6+(dx+wave.dx*fade)/2,y-599+dy,w,step+next-dy,x-1024,y-599,w,step);
                    dy=next;dx=wave.dx*fade;
                }
            }
        }
        return function reflect(t) {
            g.clearRect(0,0,surface.width,surface.height);
            for(const tile of tiles)tile.expose();
            band(614,758,t);
            band(808,941,t);
            return surface;
        };
    }
    function windOffset(seconds,speed) {
        return (seconds*speed)%768;
    }
    // One seamless sheet of vapour. Large long folds set the direction
    // of the wind. Smaller eddies give the wisps their frayed edges.
    function* cloudBank(seed,lit) {
        const field=document.createElement('canvas');
        field.width=256;field.height=88;
        const brush=field.getContext('2d'),pixels=brush.createImageData(256,88);
        const random=()=>((seed=Math.imul(1664525,seed)+1013904223)>>>0)/4294967296;
        const opacity=new Float32Array(256*88);
        for(let step=64;step>=4;step/=2){
            const rows=step/4,count=256/step;
            const values=Float32Array.from({length:count*(Math.ceil(88/rows)+1)},random);
            for(let y=0;y<88;y++){
                if(!(y%4))yield;
                const k=Math.floor(y/rows)*count,v=ease(y%rows/rows);
                for(let x=0;x<256;x++){
                    const a=k+Math.floor(x/step),b=k+(a+1)%count,u=ease(x%step/step);
                    const top=values[a]*(1-u)+values[b]*u;
                    const bottom=values[a+count]*(1-u)+values[b+count]*u;
                    opacity[y*256+x]+=(top*(1-v)+bottom*v-.5)*Math.sqrt(step/64);
                }
            }
        }
        for(let i=0;i<opacity.length;i++){
            if(!(i%1024))yield;
            const k=i*4,h=(i>>8)/87;
            pixels.data[k]=lit?155:3;
            pixels.data[k+1]=lit?189:12;
            pixels.data[k+2]=lit?225:26;
            pixels.data[k+3]=255*ease(.32+opacity[i])*ease(h*5)*ease((1-h)*5);
        }
        brush.putImageData(pixels,0,0);
        return field;
    }
    function desktopLight(light,position,dt) {
        // When scrolling overtakes the flame, finish the exposure smoothly
        // while the mask travels through the last third of the window.
        const exit=Math.min(1,Math.max(0,1-3*position));
        return Math.max(exit*exit*(3-2*exit),Math.min(1,light+Math.max(0,dt)/2.3));
    }
    function density(scale,dpi) {
        return Math.min(2,Math.max(1,Math.ceil(scale*dpi*2.6)/2));
    }
    function burner(plate) {
        const desk=plate==='desk';
        let gas,resolution=0;
        return function draw(ctx,t,power,size=1,samples=2) {
            if(samples!==resolution) {resolution=samples;gas=vapor(samples);}
            const height=75.8+12.5*(power-.56)+3.79*sin(10.38*t)+2.28*cos(19.33*t);
            const lean=draft(t-.137);
            const plume=gas(t,height);
            ctx.save();
            ctx.globalAlpha=1;
            ctx.globalCompositeOperation='source-over';
            if(desk) {ctx.translate(618.7,350.5);ctx.scale(.76,.806);}
            else if(plate==='masque') {ctx.translate(1567,142.5);ctx.scale(1.09,1.317);}
            else ctx.translate(1291.5,246.3);
            // Expose the dark stone behind the moving flame. The feather
            // dies out above the melt pool, leaving the wax lip untouched.
            ctx.save();
            ctx.globalAlpha=Math.min(1,6*size);
            if(plate==='masque') {
                // The foot of the photographed flame, between the lips.
                ctx.save();
                ctx.translate(0,-5.3);
                ctx.scale(1,.42);
                const foot=ctx.createRadialGradient(0,0,0,0,0,18);
                foot.addColorStop(0,'#120a06');
                foot.addColorStop(.72,'#120a06');
                foot.addColorStop(1,'#120a0600');
                ctx.fillStyle=foot;
                ctx.fillRect(-18,-18,36,36);
                ctx.restore();
            }
            ctx.scale(1,2.17);
            const shade=ctx.createRadialGradient(0,-22,0,0,-22,36);
            const [near,mid,rim]=desk?['#3d4751','#37414f','#2c364300']
                :plate==='masque'?['#1c0e06','#0c0705','#09060500']:['#50270e','#44210c','#39180600'];
            shade.addColorStop(0,near);
            shade.addColorStop(.64,mid);
            shade.addColorStop(1,rim);
            ctx.fillStyle=shade;
            ctx.fillRect(-36,-59,72,58.2);
            ctx.restore();
            ctx.scale(size,size);
            ctx.lineWidth=3.7;
            ctx.lineCap='round';
            ctx.beginPath();
            ctx.moveTo(.8,-1.53);
            ctx.quadraticCurveTo(1.54,-6.34,-.88,-7.27);
            ctx.strokeStyle='#1a100f';
            ctx.stroke();
            ctx.globalCompositeOperation='lighter';
            ctx.globalAlpha=.27+.175*power;
            ctx.drawImage(gold,lean*.43-44,-height*.46-69,88,138);
            ctx.globalAlpha=.235+.196*power;
            ctx.drawImage(wax,lean*.49-18,-height*.54-40,36,80);
            ctx.globalAlpha=.63;
            ctx.drawImage(gold,-3.65,-10.1,5.2,5.2);
            ctx.globalCompositeOperation='source-over';
            ctx.globalAlpha=1;
            ctx.drawImage(plume,-30,-117,60,117);
            ctx.restore();
            return lean;
        };
    }
    window.polarisAir=(shot,plate,manual=false,unlit=null,glass=null)=>{
        if(!shot || quiet.matches) return;
        const canvas=document.createElement('canvas');
        canvas.className='airfield';
        const ctx=canvas.getContext('2d');
        if(!ctx)return;
        const flame=['vigil','desk','masque'].includes(plate)?burner(plate):null;
        const sourceX={vigil:1291,desk:619,masque:1567}[plate];
        // These carry on past the ends of their section. The page sets
        // their width, and the first row of the camera's frame is rise.
        const rise={ribs:731,athena:731,masque:731,cloister:731,floor:0,desk:0}[plate];
        // Where anything moves in the room: left, top, right and bottom on
        // its photograph, and the pixels it is worth. The rest of the
        // picture is still and needs no canvas over it.
        const [left,top,right,bottom,worth]={
            athena:[-32,-552,1672,660,1.25],archive:[872,-8,1672,860,1.25],
            cloister:[10,-8,1676,948,1.9],desk:[88,4,872,866,1.5],
            floor:[56,-22,1134,582,1],
            hourglass:[1180,253,1424,698,1.6],portico:[1035,104,1614,941,1.25],
            signet:[955,93,1550,675,1.25],
            masque:[654,-106,1672,1094,1.5],vigil:[810,56,1552,896,1.5]
        }[plate]||[0,-14,1672,946,1];
        // The openings of each room, traced on its photograph. Snow falls
        // behind the stone, the statue and the bird, and nowhere else.
        const outside={
            athena:['M967 -219L989 -202L1009 -181L1029 -155L1049 -124L1069 -85L1083 -50L1097 -8L1111 28L1118 59L1121 89L1122 109L1127 149L1127 219L1128 289L1130 429L1130 546L1106 570L1080 588L1054 606L858 596L871 587L883 565L890 535L891 523L887 499L891 491L897 481L898 463L904 445L905 437L891 417L875 406L850 400L842 400L842 62L850 29L863 24L863 12L871 7L871 1L859 -15L859 -25L869 -29L877 -45L871 -61L879 -69L881 -79L867 -94L872 -107L881 -131L891 -153L909 -178L927 -196L947 -210Z '+
                'M1357 -123L1381 -109L1402 -83L1410 -52L1411 7L1394 2L1371 0L1340 2L1325 4L1325 -70L1332 -99Z '+
                'M1672 -159L1632 -139L1603 -109L1583 -70L1574 -38L1572 48L1571 64L1568 86L1572 95L1578 108L1582 118L1586 132L1588 144L1587 159L1583 169L1579 179L1578 189L1580 202L1579 214L1576 222L1569 228L1568 236L1564 246L1559 254L1551 263L1538 267L1524 268L1515 270L1516 286L1525 295L1532 306L1537 320L1538 332L1540 343L1551 353L1560 362L1566 374L1570 386L1572 398L1582 409L1595 424L1608 432L1620 443L1635 455L1650 470L1660 483L1672 499Z '+
                // West arches, in the coordinates of the owl's photograph.
                'M110 -122Q42 -87 9 -11L17 23L9 48L15 65L-14 93V619L272 604V127Q261 -32 110 -122Z '+
                'M517 -81Q455 -41 433 32L437 45L427 60L430 75L419 90V594L645 590V118L632 85L616 68L610 49Q604 -8 517 -81Z',1,
                [[838,1134,-222,610,.6],[1320,1416,-128,12,.07],[1512,1676,-164,484,.25],
                 [-18,276,-126,625,.53],[415,645,-88,599,.39]]],
            cloister:[arcade,1.1,
                [[700,1214,86,806,1,1.1],[462,526,242,742,.18,1.3],[1388,1452,242,742,.18,1.3],[354,368,486,714,.05,1.3],[1546,1560,486,714,.05,1.3],[818,1098,-8,102,.24,1.3]]],
            desk:['M579 232L582 224L592 220L600 220L596 210L598 197L603 189L613 186L620 190L626 197L628 208L626 220L635 222L642 229L644 237L644 345L635 350L620 345L592 342L579 339Z '+
                'M658 234L660 226L668 222L678 223L676 215L676 203L683 194L690 192L698 196L705 203L706 215L704 222L715 226L720 232L721 240L721 543L659 543L658 460L661 417L661 357L658 350Z '+
                'M748 239L754 230L762 230L761 212L765 204L774 197L783 204L789 215L788 225L785 232L797 235L803 240L806 249L807 543L748 543Z '+
                'M821 270L818 257L819 244L825 238L832 236L830 220L834 214L841 209L848 215L853 223L852 232L850 238L860 241L866 250L869 260L870 543L822 543Z '+
                'M725.2 19.8L726.8 19.8L732.8 24.5L738.2 32.8L739.2 37.5L736.8 41.2L737.2 43.5L744.5 44.8L750.5 52.8L750.8 56.5L749.2 63.2L746.8 66.5L740.5 70.5L741.2 72.8L744.2 74.5L747.5 72.2L751.5 71.5L758.2 73.5L761.2 77.8L760.8 81.5L767.5 83.5L770.8 87.5L773.8 92.8L774.8 97.5L773.2 102.5L768.2 106.8L765.8 107.2L765.2 104.5L763.8 104.2L763.8 107.5L759.5 112.2L755.5 112.2L748.5 109.5L747.5 110.5L748.8 111.5L748.8 117.2L745.8 122.5L740.8 127.2L734.5 130.8L732.5 130.8L729.2 127.5L720.8 120.8L715.5 114.2L714.2 109.5L715.2 105.2L714.2 104.2L709.5 106.2L705.5 106.2L700.8 104.2L698.5 101.8L697.8 97.8L696.5 96.8L689.8 97.8L684.8 95.8L680.8 86.2L680.8 81.2L683.8 74.5L687.2 72.2L692.2 71.2L690.8 65.5L693.2 62.8L698.5 62.5L702.5 63.5L709.5 68.5L712.5 66.5L713.5 62.8L706.5 56.2L703.5 51.2L703.2 44.2L705.2 40.8L708.2 39.2L711.5 38.8L714.5 40.2L717.5 39.5L717.5 37.8L714.5 33.5L714.5 28.2L718.5 22.5L724.8 20.2ZM693.5 28.2L696.2 29.5L696.5 31.8L692.2 43.5L692.8 48.8L690.5 50.8L684.8 52.2L679.2 57.2L677.2 57.2L675.2 55.5L677.5 42.5L682.8 34.5L693.2 28.5ZM761.5 41.5L767.2 46.5L767.8 51.5L771.2 53.5L773.8 57.2L774.8 65.2L774.5 67.5L772.8 67.2L769.2 63.2L762.5 60.2L761.2 58.2L761.5 52.5L759.2 45.5L761.2 41.8Z '+
                'M647.5 63.5L649.5 63.8L650.8 66.2L650.8 73.5L649.2 78.2L651.8 79.5L652.8 83.8L651.5 85.2L646.5 85.2L643.5 87.2L634.5 89.8L626.5 93.8L624.5 93.8L623.5 92.2L638.8 75.2L640.2 70.8L647.2 63.8ZM802.5 87.5L806.8 91.5L809.5 100.5L813.2 102.5L815.2 105.5L815.8 109.8L811.5 108.8L807.5 105.5L801.5 105.8L799.5 103.8L799.8 101.5L802.8 98.5L801.2 93.5L801.2 88.8L802.2 87.8ZM652.2 109.2L660.5 110.8L667.5 119.8L668.8 124.5L665.8 130.5L665.8 132.8L668.8 133.5L673.5 130.5L679.2 131.2L687.5 138.5L689.8 147.5L689.5 153.2L687.5 157.2L683.2 160.8L679.5 162.2L681.8 168.8L680.8 174.8L678.5 179.5L671.5 184.8L664.5 182.5L662.2 183.5L664.5 188.5L662.8 193.8L656.8 204.8L652.8 204.8L653.2 206.8L655.5 206.5L654.2 208.8L650.5 207.2L647.5 197.8L642.8 190.5L641.8 186.2L643.8 183.8L643.8 181.8L640.5 180.5L636.5 180.5L631.5 176.5L628.5 172.2L627.5 160.5L628.8 158.2L627.2 155.8L622.5 153.5L616.5 141.8L616.2 139.2L616.5 134.5L619.8 129.8L630.5 126.5L633.8 127.2L637.5 129.8L640.2 129.5L640.8 127.2L639.5 120.5L640.5 116.5L644.5 112.2L651.8 109.5Z '+
                'M799.2 127.5L807.8 133.8L813.2 142.2L814.5 146.5L813.2 151.2L814.2 153.8L815.5 155.2L820.2 151.5L826.2 151.5L832.5 158.2L835.2 165.2L834.5 174.2L833.5 173.2L829.8 177.8L824.2 176.5L823.8 178.8L827.5 187.5L828.2 193.5L826.8 196.5L823.2 199.5L817.8 196.8L813.8 199.5L817.5 205.8L814.2 214.2L812.5 219.5L808.5 219.2L806.2 209.5L800.5 202.2L799.8 197.5L792.8 194.2L786.5 187.5L783.5 180.5L783.5 175.5L778.8 170.5L772.8 156.8L772.8 151.8L776.5 146.2L783.5 145.2L790.5 148.5L791.8 147.2L790.2 137.5L790.8 133.8L794.8 128.8L798.8 127.8ZM723.5 148.5L726.8 150.8L728.2 154.2L731.5 157.2L733.8 152.5L740.5 148.5L741.5 149.2L741.8 152.5L739.5 157.2L736.2 160.2L736.2 162.5L734.5 171.8L732.5 173.5L731.2 172.2L728.2 161.2L722.8 151.5L723.5 148.8ZM597.2 154.5L598.5 154.5L599.5 156.2L599.2 163.2L601.5 166.2L601.5 167.8L595.5 170.2L591.8 174.8L588.5 176.5L588.5 174.2L590.5 171.8L594.5 156.8L596.8 154.8Z '+
                'M705.5 168.8L707.5 171.5L708.2 175.5L711.5 182.5L712.2 185.5L711.5 186.5L710.2 186.2L701.5 178.8L705.2 169.2ZM756.5 175.5L758.5 176.5L762.2 185.8L753.5 194.5L750.8 194.8L750.2 192.5L756.2 175.8Z',.6,[[574,868,192,546,1],[590,840,14,224,0.5]]],
            archive:['M1559 0H1642L1651 266L1630 272L1596 280L1567 296Z',.62,[[1556,1654,-6,298,1]]]
        }[plate];
        const fall=outside&&flurry(...outside);
        // The lead of the window over the charter stands in front of it.
        const lead=plate==='archive'?new Path2D(
            'M1556 4L1579.5 43L1608 81L1637 123L1650 146 M1559 104L1583 144L1612 187L1640 228L1652 249 '+
            'M1562 202L1587 247L1611 281 M1618 -2L1644 34 M1599 -2L1579.5 43L1558 99 '+
            'M1643 0L1633 16L1608 76L1583 144L1561 198 M1646 99L1636 123L1612 187L1587 247L1565 297 M1649 206L1640 228L1619 277'):null;
        const motes=['athena','cloister','hourglass','portico','signet'].includes(plate)?0
            :Math.round(98*Math.max(.42,(right-left)*(bottom-top)/1572000));
        // The original plate ends inside the pillar. Attach the same
        // canvas to the moving camera so the west arches can see it too.
        const courtyard=plate==='athena'&&shot.closest('.cloister-pair');
        (courtyard||shot).append(canvas);
        let dirty=true,portion=1,width=0,height=0,scale=1,offsetX=0,offsetY=0,dpi=1,frame=0;
        let fromX=0,fromY=0,xmin=0,xmax=0,ymin=0,ymax=0;
        let waiting=false;
        // The table lies in moonlight, a second picture over the photograph,
        // until the mask has come up the window. Then its candle is lit, in
        // the time a candle takes, however fast the page is moved.
        let lit=1,lamp=1,caught=true,woke=false,place=0,view=1,stood=9,last=0;
        if(!unlit?.naturalWidth)unlit=null;
        if(unlit&&(upright.matches||handheld.matches)) {lit=0;caught=false;}
        // The photograph was already in the window when it came.
        let late=shot.classList.contains('running');
        let roomHeight=1;
        const pin=unlit&&document.querySelector('.band-pin');
        function survey() {
            // A crossfading room is translated into place before it is
            // visible. Measure its place in the document, without transforms.
            view=pin?.offsetHeight||innerHeight;
            roomHeight=shot.parentElement.offsetHeight;
            place=0;
            for(let n=shot.parentElement;n;n=n.offsetParent) place+=n.offsetTop;
        }
        function kindle(t,pulse) {
            // Where the star on its brow is, in windows from the top.
            const stands=(place-pageTop()+offsetY+453*scale)/view;
            const film=window.polarisStage;
            if(film) {
                // The light in passage.js lights this candle, and takes the flame along.
                // In the tower's room the candle waits until the light has come down on it (passage.js, unveil).
                const due=shot.waits?0:film.wick;
                lit+=(due-lit)*(1-Math.exp(-Math.min(.09,Math.max(0,t-last))*(due>lit?7:13)));
                if(Math.abs(due-lit)<.004)lit=due;
                caught=lit>0;
            } else if(upright.matches||handheld.matches) {
                const top=place-pageTop();
                const entry=Math.min(view-top,top+roomHeight)/view;
                lit=wick(lit,entry,t-last);
                caught=lit>0;
            } else {
                // It burns for whoever comes back up the page, and where the
                // photograph was seen in full light before this could run.
                if(woke&&Math.abs(stands-stood)>.02) {
                    caught=stands<0||late&&!document.documentElement.classList.contains('dusting');
                    lit=+caught;
                }
                if(stands<.78)caught=true;
                if(caught)lit=desktopLight(lit,stands,t-last);
            }
            woke=late=false;
            stood=stands;
            last=t;
            if(lit===1)return;
            ctx.globalCompositeOperation='source-over';
            ctx.globalAlpha=1-ease((lit-.66)/.34);
            ctx.drawImage(unlit,left,top,right-left,bottom-top);
            if(lit>.06) {
                // Light is everywhere at once, first weak, and strongest near the wick.
                const open=ease((lit-.06)/.94);
                const flutter=1-.5*(1-lit)*(1-pulse);
                const light=ctx.createRadialGradient(1567,104,0,1567,104,1100+1240*open);
                for(const [d,a,rate] of [[0,1,.25],[.22,.95,.4],[.5,.6,.6],[.78,.17,.6],[1,0,1]])light.addColorStop(d,'rgba(0,0,0,'+(a*open**rate*flutter).toFixed(3)+')');
                ctx.globalCompositeOperation='destination-out';
                ctx.globalAlpha=1;
                ctx.fillStyle=light;
                ctx.fillRect(left,top,right-left,bottom-top);
            }
            ctx.globalCompositeOperation='lighter';
        }
        const observer=new ResizeObserver(()=>{
            dirty=true;
            if(glass&&!frame&&transfer(elapsed).done) {start();return;}
            // Take the measurements before the scene comes into view, once
            // for a whole drag of the window's edge.
            if(frame||waiting||!window.PolarisGL)return;
            waiting=true;
            window.PolarisGL.quietly(()=>{waiting=false;if(dirty&&shot.isConnected)resize();});
        });
        observer.observe(shot);
        if(unlit)observer.observe(shot.parentElement);
        function resize(){
            width=shot.clientWidth;
            height=shot.clientHeight;
            if(unlit)survey();
            const print=shot.querySelector('img');
            dirty=false;
            if(rise!==undefined && getComputedStyle(print).objectFit==='fill') {
                scale=print.offsetWidth/1672;
                offsetX=print.offsetLeft;
                offsetY=print.offsetTop+rise*scale;
            } else {
                scale=Math.max(width/1672,height/941);
                const position=getComputedStyle(print).objectPosition.split(' ');
                offsetX=(width-scale*1672)*(parseFloat(position[0])*.01);
                offsetY=(height-scale*941)*(parseFloat(position[1])*.01);
            }
            fromX=Math.floor(offsetX+left*scale);
            if(!courtyard)fromX=Math.max(0,fromX);
            fromY=Math.max(0,Math.floor(offsetY+top*scale));
            const wide=Math.max(1,Math.min(width,Math.ceil(offsetX+right*scale))-fromX);
            const high=Math.max(1,Math.min(height,Math.ceil(offsetY+bottom*scale))-fromY);
            xmin=(fromX-offsetX)/scale;
            xmax=xmin+wide/scale;
            ymin=(fromY-offsetY)/scale;
            ymax=ymin+high/scale;
            // Smoke, snow and candlelight have no hard edges to keep.
            dpi=atmosphere(plate,wide,high)*portion*
                Math.min(handheld.matches?1.5:worth,devicePixelRatio,2560/Math.max(wide,high));
            dpi=airDensity(plate,wide,high,dpi);
            if(plate==='portico'||plate==='signet')dpi=Math.min(dpi,1/scale);
            canvas.width=Math.max(1,Math.floor(wide*dpi));
            canvas.height=Math.max(1,Math.floor(high*dpi));
            Object.assign(canvas.style,{inset:'auto',left:fromX+'px',top:fromY+'px',width:wide+'px',height:high+'px'});
        }
        function glow(sprite,x,y,w,h,a) {
            if(!lamp||x+w<xmin||x-w>xmax||y+h<ymin||y-h>ymax)return;
            ink.globalAlpha=Math.max(0,Math.min(1,a*lamp));
            ink.drawImage(sprite,x-w,y-h,2*w,2*h);
        }
        // All flakes fall on sheets of their own, and the shape of the openings is cut out of each once. To clip every
        // flake by itself costs Safari three pictures out of four: it works the shape out anew for each.
        // Three sheets: what is near is drawn for every picture, of the far flakes one half in turn.
        // free: a coarse map of the openings. What would fall behind the stone is not drawn at all.
        let ink=ctx,sheets=null,stencil=null,cutFor='',half=0,free=null;
        const COLS=48,ROWS=32;
        function snow(t) {
            const w=canvas.width,h=canvas.height,k=dpi*scale,ex=dpi*(offsetX-fromX),ey=dpi*(offsetY-fromY),place=[k,0,0,k,ex,ey],now=[w,h,...place].join(),anew=cutFor!==now;
            sheets||=[0,1,2].map(()=>document.createElement('canvas').getContext('2d'));
            stencil||=document.createElement('canvas').getContext('2d');
            if(anew) {
                cutFor=now;
                for(const {canvas:c} of [...sheets,stencil]) {c.width=w;c.height=h;}
                stencil.setTransform(...place);
                stencil.fill(fall.edge);
                const small=document.createElement('canvas'),pen=small.getContext('2d',{willReadFrequently:true});
                small.width=COLS;small.height=ROWS;
                pen.setTransform(k*COLS/w,0,0,k*ROWS/h,ex*COLS/w,ey*ROWS/h);
                pen.fill(fall.edge);
                const seen=pen.getImageData(0,0,COLS,ROWS).data;
                free=new Uint8Array(COLS*ROWS);
                for(let y=0;y<ROWS;y++) for(let x=0;x<COLS;x++) if(seen[4*(y*COLS+x)+3])
                    for(let b=Math.max(0,y-1);b<=Math.min(ROWS-1,y+1);b++) for(let a=Math.max(0,x-1);a<=Math.min(COLS-1,x+1);a++) free[b*COLS+a]=1;
            }
            const flake=(sprite,x,y,fw,fh,a)=>{
                // A flake as large as a mesh of the map is drawn in any case.
                if(fw*k<.8*w/COLS) {
                    const i=Math.floor((x*k+ex)*COLS/w),j=Math.floor((y*k+ey)*ROWS/h);
                    if(i<-1||j<-1||i>COLS||j>ROWS||!free[Math.max(0,Math.min(ROWS-1,j))*COLS+Math.max(0,Math.min(COLS-1,i))]) return;
                }
                glow(sprite,x,y,fw,fh,a);
            };
            half=3-Math.max(1,half);
            sheets.forEach((sheet,part)=>{
                if(part&&part!==half&&!anew) return;
                sheet.resetTransform();
                sheet.globalAlpha=1;
                sheet.clearRect(0,0,w,h);
                sheet.globalCompositeOperation='lighter';
                sheet.setTransform(...place);
                ink=sheet;
                fall(flake,t,scale,part);
                ink=ctx;
                sheet.resetTransform();
                sheet.globalAlpha=1;
                sheet.globalCompositeOperation='destination-in';
                sheet.drawImage(stencil.canvas,0,0);
                sheet.globalCompositeOperation='source-over';
            });
            ctx.save();
            ctx.resetTransform();
            ctx.globalAlpha=1;
            ctx.globalCompositeOperation='lighter';
            for(const sheet of sheets) ctx.drawImage(sheet.canvas,0,0);
            ctx.restore();
        }
        const picture=shot.querySelector('img');
        // Decode a crop once, rather than asking the browser to resample the
        // full photograph on every frame. Bright relief reflects more of
        // the passing light than paper, stone or the recesses of the stamp.
        function detail(x,y,w,h,shine=false) {
            const tile=document.createElement('canvas');
            tile.width=w;tile.height=h;
            const g=tile.getContext('2d');
            g.drawImage(picture,x,y,w,h,0,0,w,h);
            if(shine) {
                g.translate(w/2,h/2);
                g.scale(w/2,h/2);
                const fall=g.createRadialGradient(0,0,0,0,0,1);
                fall.addColorStop(0,'#fff');
                fall.addColorStop(.45,'#ffffffed');
                fall.addColorStop(1,'transparent');
                g.fillStyle=fall;
                g.globalCompositeOperation='destination-in';
                g.fillRect(-1,-1,2,2);
            }
            return tile;
        }
        // Prepare a single feathered strip of bare glass to uncover behind
        // the receding grains. Both versions of the glass share the same lens.
        function bareGlass() {
            const tile=document.createElement('canvas');
            tile.width=288;tile.height=472;
            const g=tile.getContext('2d');
            const alpha=g.createImageData(288,472);
            for(let y=21;y<406;y++) {
                for(let x=34;x<252;x++)alpha.data[(y*288+x)*4+3]=255*glassMask(x-143,y);
            }
            g.putImageData(alpha,0,0);
            g.globalCompositeOperation='source-in';
            g.drawImage(glass,0,0);
            // The empty bulb reflects cooler light. Carry the original
            // warm shadow from beside the thread into the lower glass.
            const shadow=detail(1314,411,9,190);
            const paint=shadow.getContext('2d');
            const fade=paint.createLinearGradient(0,0,0,40);
            fade.addColorStop(0,'transparent');
            fade.addColorStop(1,'rgba(0,0,0,.8)');
            paint.globalCompositeOperation='destination-in';
            paint.fillStyle=fade;
            paint.fillRect(0,0,9,190);
            g.globalCompositeOperation='source-atop';
            g.drawImage(shadow,117,179,52,190);
            return tile;
        }
        // Borrow the texture of the grains from the center of the stream.
        let thread,empty,pile,lip,trail;
        function sand(t) {
            const {upper,lower,tail,done}=transfer(t);
            if(!thread) {
                empty=bareGlass();
                pile=detail(1187,607,232,90);
                lip=detail(1209,280,172,33);
                thread=document.createElement('canvas');
                thread.width=12;
                thread.height=672;
                const g=thread.getContext('2d');
                for(let i=0;i<6;i++) {
                    g.setTransform(1,0,0,i%2?-1:1,0,112*(i+i%2));
                    g.drawImage(picture,1297,468,12,112,0,0,12,112);
                }
            }
            // Volume in the narrowing upper cone varies with height cubed.
            // The photograph supplies the glancing light across the surface.
            const r=Math.cbrt(upper),level=393-101*r;
            ctx.save();
            ctx.globalCompositeOperation='source-over';
            ctx.beginPath();
            ctx.moveTo(1180,253);ctx.lineTo(1424,253);
            ctx.lineTo(1424,level+13*r);ctx.lineTo(1180,level-13*r);
            ctx.closePath();ctx.clip();
            ctx.drawImage(empty,1160,232);
            ctx.restore();
            if(r>0) {
                ctx.save();
                ctx.globalCompositeOperation='source-over';
                ctx.translate(1302,level);
                ctx.scale(r,r);
                ctx.beginPath();
                ctx.moveTo(-89,-11);
                ctx.quadraticCurveTo(-52,-13,75,7);
                ctx.lineTo(70,15);
                ctx.quadraticCurveTo(-22,6,-85,-3);ctx.closePath();ctx.clip();
                ctx.drawImage(lip,-93,-12);
                ctx.restore();
            }
            ctx.save();
            ctx.globalCompositeOperation='source-over';
            const apex=613-23*lower;
            ctx.beginPath();
            ctx.rect(1294,396,18,apex-396);ctx.clip();
            const flow=t*56%224;
            ctx.drawImage(thread,0,224-flow,12,217,1297,396,12,217);
            // Merge with the fixed grains in the throat and on the mound.
            ctx.globalCompositeOperation='destination-in';
            const fade=ctx.createLinearGradient(0,396,0,613);
            fade.addColorStop(0,'transparent');
            fade.addColorStop(.09,'rgba(0,0,0,.87)');
            fade.addColorStop(.94,'rgba(0,0,0,.86)');
            fade.addColorStop(1,'transparent');
            ctx.fillStyle=fade;
            ctx.fillRect(1297,396,12,217);
            ctx.restore();
            if(tail>0) {
                // Feather the trailing grains on a separate narrow strip
                // so the glass itself is never clipped by the falling edge.
                if(!trail) {
                    trail=document.createElement('canvas');
                    trail.width=52;trail.height=205;
                }
                const g=trail.getContext('2d');
                const {start,end}=lastGrains(grainHeight(tail),tail);
                const veil=g.createLinearGradient(0,start-393,0,end-393);
                veil.addColorStop(0,'black');
                veil.addColorStop(1,'transparent');
                g.globalCompositeOperation='copy';
                g.drawImage(empty,117,161,52,205,0,0,52,205);
                g.globalCompositeOperation='destination-in';
                g.fillStyle=veil;
                g.fillRect(0,0,52,205);
                ctx.save();
                ctx.globalCompositeOperation='source-over';
                ctx.drawImage(trail,1277,393);
                ctx.restore();
            }
            // Only the pile grows. The curved sides, rim, foot and reflected
            // highlights remain fixed as the tip rises towards the neck.
            ctx.save();
            ctx.globalCompositeOperation='source-over';
            ctx.beginPath();
            ctx.moveTo(1190,580);ctx.lineTo(1416,580);
            ctx.quadraticCurveTo(1419,659,1379,689);
            ctx.lineTo(1228,689);ctx.quadraticCurveTo(1190,660,1190,580);
            ctx.clip();
            ctx.translate(1303,692);ctx.scale(1+.04*lower,1+23/79*lower);
            ctx.translate(-1303,-692);
            ctx.beginPath();
            ctx.moveTo(1198,665);ctx.bezierCurveTo(1246,654,1286,617,1303,612);
            ctx.bezierCurveTo(1315,613,1352,649,1407,664);
            ctx.lineTo(1407,694);ctx.lineTo(1198,694);ctx.closePath();ctx.clip();
            ctx.drawImage(pile,1187,607);
            ctx.restore();
            if(done)return;
            // A few facets catch light inside the thread. Grains slide
            // away from the apex on either side, without a splash.
            for(let i=0;i<32;i++) {
                const u=(i*.618034+t/3.45)%1;
                if(u<tail||grainHeight(u)>apex)continue;
                const x=1302.6+sin(i*78.31)*(.74+u);
                glow(wax,x,grainHeight(u),1.3,2.2,.51*sin(Math.PI*u));
            }
            for(let i=0;i<12;i++) {
                const u=(i*.381966+t/2.4)%1;
                const x=(9+14*sin(i*7.3)**2)*u*(.56+.44*u);
                glow(wax,1302.6+(i%2?x:-x),apex+x*.65,1.35,1.2,.5*sin(Math.PI*u));
            }
        }
        // Trace the stone in the photograph's own coordinates. Each opening
        // narrows twice. Leave a rim of still pixels against the silhouette.
        const balusters=plate==='portico'?new Path2D(
            'M121 171Q132 191 121 225Z '+
            'M169 153H190Q191 163 202 168L204 182Q208 202 192 242Q185 270 200 284H158Q177 262 163 234Q151 206 156 173L167 162Z '+
            'M247 153H268L271 162L280 171Q286 199 272 232Q260 260 278 284H236Q255 260 242 232Q230 203 234 171L245 161Z '+
            'M324 153H344L346 161L356 171Q363 198 350 232Q337 259 354 284H312Q333 259 319 231Q305 197 311 170L323 161Z '+
            'M402 153H420L422 161L432 171Q439 202 425 233Q413 262 429 284H390Q408 264 398 233Q384 204 388 171L400 159Z '+
            'M479 153H497L502 163L510 170Q517 198 504 228Q488 260 505 284H470Q486 261 474 233Q461 201 466 173L477 161Z '+
            'M556 153H573L578 162L587 172Q594 203 580 232Q567 259 585 284H546Q564 261 551 231Q539 201 544 173L554 163Z '+
            'M635 153H648L652 162L662 172Q669 203 653 233Q641 260 657 284H625Q642 262 628 232Q615 204 620 174L632 163Z'
        ):null;
        const canalSky=plate==='portico'?new Path2D(
            'M1047 314C1061 201 1177 122 1288 109L1295 112Q1330 107 1366 112L1375 108C1479 125 1566 207 1586 297L1566 303V292H1548V310L1514 321V309H1498V328L1466 343L1477 355V395L1407 408L1396 390L1388 410L1371 416L1362 396Q1356 348 1316 327L1316 304L1306 292L1304 264H1300L1298 292L1288 304V327Q1244 351 1240 395L1232 411L1223 406L1209 387L1194 407L1169 411L1165 394H1061V316Z'
        ):null;
        const forestSky=plate==='cloister'?new Path2D(
            'M744 100H1230V511L1207 511L1189 513L1183 506L1171 512L1165 509L1153 504L1147 507L1141 502L1135 506L1129 521L1117 526L1111 531L1105 537L1093 541L1087 547L1075 555L1063 551L1051 556L1039 556L1027 558L1021 561L1015 560L1003 556L991 559L979 558L973 556L967 554L961 547L955 546L949 541L943 533L937 534L931 528L925 518L919 521L913 522L907 509L901 502L895 496L889 489L883 481L877 485L871 489L865 497L859 502L853 496L847 502L841 509L835 514L829 510L823 508L817 504L811 511L805 509L799 506L793 500L787 496L781 494L775 489L769 485L763 484L757 476L751 468L745 460L744 459Z'
        ):null;
        // The clouds are seen through the great opening alone, as far as its stone; below, the outline of roofs and mountains ends them.
        const greatArch=plate==='cloister'?new Path2D(arcade.slice(0,arcade.indexOf('Z')+1)):null;
        let banks,building,cloudStart,canal,water,lights,relief;
        function* skyLayers() {
            return [yield* cloudBank(1927,true),yield* cloudBank(1051,false)];
        }
        function clouds(t,edge) {
            const canalView=edge===canalSky;
            // Generate the exact same noise in small pieces. Only the exposed
            // scene advances it, with no extra timer running in the background.
            if(!banks) {
                building??=skyLayers();
                const until=performance.now()+1.5;
                do {
                    const part=building.next();
                    if(part.done) {
                        banks=part.value;
                        building=null;
                        cloudStart=t;
                        break;
                    }
                } while(manual || performance.now() < until);
                if(!banks)return;
            }
            const amount=manual?1:ease((t-cloudStart)/.48);
            ctx.save();
            if(greatArch)ctx.clip(greatArch);
            ctx.clip(edge);
            ctx.globalCompositeOperation='source-over';
            // Keep the arch, towers and spires fixed as two bands of air
            // drift behind them. The second wind also shades the moon.
            const x=canalView?1036:700,y=canalView?103:112,w=canalView?768:1024,h=canalView?256:430;
            for(let i=0;i<2;i++) {
                const shift=windOffset(t,canalView?(i?7.2:3.8):(i?4.7:2.1))*w/768;
                ctx.globalAlpha=amount*(canalView ? (i ? .32 : .137) : (i ? .235 : .059));
                ctx.drawImage(banks[i],x-shift,y+i*14,w,h);
                if(shift>(canalView?202:500))ctx.drawImage(banks[i],x-shift+w,y+i*14,w,h);
            }
            ctx.restore();
        }
        // The air moves in front of the moon, well behind the stonework.
        // Windows in the dome stay steady. Each street lamp has its own wick.
        function lightAt(x,t) {
            const gust=sin(t*.84+x*.037);
            return .235+.064*gust+.051*sin(2.1*t+x+.68*gust)
                +.028*cos(4.7*t+x*.31)+.018*sin(7.4*t+x*.17);
        }
        const waterfront=plate==='portico'?new Path2D(
            'M1037 616L1167 634L1280 646L1389 664L1474 679L1570 696L1597 698L1593 749L1589 758H1044Z'
        ):null;
        function nightLights() {
            // Only warm pixels of the original exposure catch the light.
            // Keep the dark frames and the sky outside each pane untouched.
            function gild(x,y,w,h) {
                const tile=detail(x-w/2,y-h/2,w,h,true);
                const g=tile.getContext('2d');
                let pixels;
                try {pixels=g.getImageData(0,0,w,h);}
                catch(error) {
                    if(error.name==='SecurityError')return tile;
                    throw error;
                }
                const d=pixels.data;
                for(let i=0;i<d.length;i+=4) {
                    d[i+3]*=ease((d[i]-d[i+2]-3)/63)*ease((d[i]-30)/93);
                    d[i]=d[i]*1.8+44;
                    d[i+1]=d[i+1]*1.5+20;
                    d[i+2]=d[i+2]*1.22+8;
                }
                g.putImageData(pixels,0,0);
                return tile;
            }
            const lamps=[
                [1087,578,36,1091,625],[1187,567,68,1193,643],
                [1371,565,84,1381,670],[1556,548,122,1538,696]
            ].map(([x,y,size,c,start])=>({
                x,y,c,start,intensity:0,lantern:gild(x,y,size,size),reflection:gild(c,(758+start)/2,76,758-start)
            }));
            const panes=[[1494,467,30,90],[1530,462,32,90],[1552,455,32,90],[1591,447,32,98],
                [1209,506,24,34],[1209,451,60,42],[1299,422,156,81],[1302,318,28,30]]
                .map(([x,y,w,h])=>[x,y,gild(x,y,w,h)]);
            return {lamps,panes};
        }
        function ripple(t) {
            clouds(t,canalSky);
            if(!canal) {
                canal=detail(1024,599,586,342);
                lights=nightLights();
                water=canalSurface(canal,lights.lamps);
            }
            const {lamps,panes}=lights;
            for(const lamp of lamps)lamp.intensity=lightAt(lamp.x,t);
            const surface=water(t);
            ctx.save();
            ctx.globalCompositeOperation='source-over';
            ctx.clip(waterfront);
            ctx.drawImage(surface,1024,599);
            ctx.restore();
            ctx.save();
            ctx.globalCompositeOperation='source-over';
            ctx.translate(947,656);
            ctx.clip(balusters);
            ctx.drawImage(surface,77,-57);
            ctx.restore();
            // Reflected light reaches the same crests as the displaced image.
            // Its source is the matching lamp, seen through the moving water.
            for(const lamp of lamps) {
                const {x,y,lantern}=lamp;
                ctx.globalAlpha=lamp.intensity;
                ctx.drawImage(lantern,x-lantern.width/2,y-lantern.height/2);
            }
            for(const [x,y,tile] of panes) {
                ctx.globalAlpha=.12+.063*sin(.64*t+x)+.04*sin(1.36*t+y);
                ctx.drawImage(tile,x-tile.width/2,y-tile.height/2);
            }
        }
        function polish(t) {
            // A broad strip of reflected window light travels from the
            // brass into the stamped wax. Only the relief itself reflects.
            if(!relief) {
                relief=detail(left,top,right-left,bottom-top);
                const layer=relief.getContext('2d');
                const mask=document.createElement('canvas');
                mask.width=relief.width;mask.height=relief.height;
                const g=mask.getContext('2d');
                function facet(x,y,rx,ry,tilt,strength) {
                    g.save();
                    g.translate(x-left,y-top);
                    g.rotate(tilt);g.scale(rx,ry);
                    const soft=g.createRadialGradient(0,0,.53,0,0,1);
                    soft.addColorStop(0,'white');
                    soft.addColorStop(.57,'rgba(255,255,255,.89)');
                    soft.addColorStop(1,'transparent');
                    g.fillStyle=soft;
                    g.globalAlpha=strength;
                    g.fillRect(-1,-1,2,2);
                    g.restore();
                }
                facet(1380,284,143,174,-.59,1);
                facet(1128,507,173,153,.08,.69);
                layer.globalCompositeOperation='destination-in';
                layer.drawImage(mask,0,0);
            }
            const x=1270+365*cos(t*.49+.12*sin(t*.37));
            ctx.drawImage(relief,left,top);
            ctx.globalCompositeOperation='destination-in';
            const shine=ctx.createLinearGradient(x-109,318,x+109,412);
            for(const [at,a] of [[0,0],[.27,.05],[.44,.4],[.51,.76],[.67,.13],[1,0]]){
                shine.addColorStop(at,'rgba(0,0,0,'+a+')');
            }
            ctx.fillStyle=shine;
            ctx.fillRect(left,top,right-left,bottom-top);
            ctx.globalCompositeOperation='lighter';
        }

        function draw(t) {
            lastPaint=t;
            // The stream of sand, engraved lines and reflected light are
            // only a few pixels wide. A scale change makes them shimmer.
            const share=guideArt(plate)?1:window.PolarisGL?.share()||1;
            if(dirty||share!==portion) {portion=share;resize();}
            ctx.resetTransform();
            ctx.clearRect(0,0,canvas.width,canvas.height);
            ctx.setTransform(dpi*scale,0,0,dpi*scale,dpi*(offsetX-fromX),dpi*(offsetY-fromY));
            ctx.globalCompositeOperation='lighter';
            const pulse=.72+.128*sin(7.42*t)+.08*sin(13.73*t+1.78)+.059*cos(23.39*t);
            if(plate==='athena'){
                snow(t);
                // Moonlight comes and goes in the night outside, and so
                // does the shaft of it that crosses the vault.
                const moon=.5+.5*sin(t*.271);
                const drift=84*cos(.173*t),light=.047+.024*sin(t*.387);
                glow(ice,1001+drift,268,382,409,light);
                ctx.save();
                ctx.clip(fall.edge);
                glow(ice,123+drift,270,382,409,light);
                glow(ice,529+drift,276,354,409,light);
                for(const [x,y] of [[35,462],[510,422]]) {
                    glow(wax,x,y,26,43,.18*pulse);
                    glow(gold,x,y,81,97,.093*pulse);
                }
                ctx.restore();
                for(let i=0;i<3;i++) glow(ice,1604-88*i,-440+76*i,96,112,.016+.026*moon);
                for(let i=0;i<34;i++) {
                    const [px,py,z,b]=particles[i];
                    const u=(px+t*.0061*(.4+z))%1;
                    const x=1650-272*u+(py-.5)*(64+46*u)+7*sin(t*.31+b);
                    const y=-486+236*u+(py-.5)*(64+46*u)+5*cos(t*.27+b);
                    glow(ice,x,y,1.1+1.5*z,1.1+1.5*z,sin(3.1416*u)*(.16+.3*moon)*(.5+.5*cos(t*.83+b)));
                }
                for(const [x,y] of [[890,371],[1632,338]]) {
                    glow(wax,x,y,26,43,.18*pulse);
                    glow(gold,x,y,81,97,.093*pulse);
                }
                glow(ice,1348,101,353,152,.073+.026*sin(.36*t));
            } else if(plate==='archive'){
                snow(t);
                ctx.save();
                ctx.clip(fall.edge);
                // The lead stands in front of the snow.
                ctx.globalCompositeOperation='destination-out';
                ctx.globalAlpha=1;
                ctx.lineWidth=6.6;
                ctx.strokeStyle='#000';
                ctx.stroke(lead);
                ctx.restore();
                // Moonlight on the ledge, a lamp out of sight on the desk.
                glow(ice,1604,205,150,190,.05+.02*sin(t*.33));
                glow(ice,1560,318,120,38,.04+.018*cos(t*.41));
                glow(gold,1110,556,235,118,.078*pulse);
                glow(gold,1440,792,250,66,.07*pulse);
                glow(wax,1209,772,17,34,.1*pulse);
            } else if(plate==='cloister'){
                // The stars are drawn by the page. The lamps here are out.
                clouds(t,forestSky);
                snow(t);
                ctx.save();
                ctx.clip(fall.edge);
                glow(ice,979+107*sin(t*.14),326,346,476,.036+.021*sin(t*.28));
                ctx.restore();
            } else if(plate==='desk') {
                snow(t);
                ctx.save();
                ctx.clip(fall.edge);
                glow(ice,715+52*sin(.136*t),307,194,276,.047+.023*sin(t*.184));
                ctx.restore();
                const bend=flame(ctx,t,pulse,1,density(scale,dpi));
                // Warm falloff on the wax, polished stem, glass inkwell,
                // seal and tabletop. Each highlight moves along its own normal.
                glow(gold,619+.4*bend,325,111,135,.136*pulse);
                glow(wax,604+bend*.63,361,66,24,.23*pulse);
                glow(gold,616,434,68,156,.104*pulse);
                glow(wax,626+.53*bend,569,42,4,.37*pulse);
                glow(wax,639-.26*bend,621,18,3,.28*pulse);
                glow(wax,677+.47*bend,725,23,17,.172*pulse);
                glow(gold,683-1.51*bend,806,82,51,.283*pulse);
                glow(wax,637+.95*bend,850,42,3,.262*pulse);
                glow(gold,382,793,193,66,.08*pulse);
                glow(gold,321+.33*bend,797,19,7,.142*pulse);
                glow(wax,407+.21*bend,644,6,2,.426*pulse);
                glow(gold,201,377,109,373,.056*pulse);
            } else if(plate==='floor') {
                // The moon on wet stone.
                glow(ice,790,420,340,120,.032+.018*sin(t*.31));
                glow(ice,745,365,120,46,.03+.022*cos(t*.53));
            } else if(plate==='masque') {
                // The wick, brow of the mask, stamped star and polished
                // oak catch different parts of the same wavering flame.
                if(unlit)kindle(t,pulse);
                // The moon on the far side of the mask needs no candle.
                lamp=1;
                glow(ice,985+23*sin(t*.36),394,96,112,.037+.023*cos(t*.42));
                const burn=ease(lit/.7);
                lamp=ease((lit-.06)/.94);
                shot.glimmer=lamp;                 // the boards of the tower take their light from it
                const bend=burn>0?flame(ctx,t,pulse,burn**.7,density(scale,dpi)):0;
                glow(gold,1567+bend,99,96,118,.21*pulse);
                glow(gold,1567+bend,99,250,250,.115*pulse);
                glow(wax,1566+bend*.6,163,69,54,.118*pulse);
                glow(gold,1547+bend,356,114,146,.055*pulse);
                glow(wax,1343+bend*.68,451-bend*.46,47,32,.159*pulse);
                glow(wax,1332+bend*1.49,376,119,8,.248*pulse);
                glow(wax,1140+bend*.6,453,21,15,.218*pulse);
                glow(gold,1371+bend,740,89,38,.097*pulse);
                glow(gold,1592+bend*1.9,853,165,69,.18*pulse);
                glow(gold,798+bend*.64,632,136,77,.036*pulse);
                // The gilt lids take the light. Nothing burns behind them.
                const rim=ctx.createRadialGradient(1440+bend,556,0,1440+bend,556,210);
                rim.addColorStop(0,'rgba(255,196,110,'+(.46*pulse*lamp).toFixed(3)+')');
                rim.addColorStop(1,'rgba(255,170,80,0)');
                ctx.globalAlpha=1;
                ctx.lineWidth=2.6;
                ctx.strokeStyle=rim;
                ctx.stroke(eyes);
            } else if(plate==='hourglass') {
                sand(t);
            } else if(plate==='portico') {
                ripple(t);
            } else if(plate==='signet') {
                polish(t);
            } else if(plate==='vigil') {
                // Keep the fuel zone fixed. The moving hot gas and its
                // copper reflections have one source of illumination.
                const bend=flame(ctx,t,pulse,1,density(scale,dpi));
                glow(gold,1291+bend,208,127,148,.143*pulse);
                glow(gold,1302+bend,318,158,196,.135*pulse);
                glow(wax,1269+bend*.8,253,53,32,.23*pulse);
                glow(gold,1281,570,197,126,.096*pulse);
                glow(wax,1284-1.86*bend,611,9,61,.083*pulse);
                glow(gold,1106+bend*2,792,87,51,.176*pulse);
                glow(gold,1180,804,367,88,.068*pulse);
                glow(gold,979,273,139,157,.054*(1.-.38*sin(t*.91)));
            }
            // Small out-of-focus dust follows convection above the flame.
            // There is none in the open walks, where the air is cold.
            for(let i=0;i<motes;i++) {
                const [px,py,z,b]=particles[i];
                const u=(py*(bottom-top)+t*(6.+z*11.))/(bottom-top)%1;
                const y=bottom-u*(bottom-top);
                const x=left+px*(right-left)+29*sin(b+t*.316)+8*sin(.946*t+.017*y);
                const v=(.5+.5*cos(b+t*.637))*Math.min(1,9*u*(1-u))*Math.min(1,14*px*(1-px));
                const r=1.16+z*z*4.6;
                const near=flame?Math.exp(-Math.abs(x-sourceX)*.004):.23;
                glow(wax,x,y,r,r,(.123+near*.39)*v);
            }
            ctx.globalAlpha=1;
        }
        let previous=0,elapsed=sceneTimes.get(shot)||0,lastPaint=elapsed;
        let shown=0,odd=false,seen=true;
        let look=0,veiled=false,warmed=false;
        function tick(now) {
            frame=0;
            if(!shot.isConnected) {disconnect();return;}
            if(document.hidden||quiet.matches||!seen||!shot.classList.contains('running')) {previous=0;return;}
            // The page can hide a whole scene that still lies in the window (the garden, while the doors before it are shut). Then
            // nothing falls there; every now and then it is asked whether it is to be seen again.
            if(look--<=0||veiled) {
                look=8;
                veiled=!manual&&getComputedStyle(shot).visibility==='hidden';
                // Its sheets are laid out while it is still hidden, in a quiet moment, and not when the doors begin to open.
                if(veiled&&!warmed) {warmed=true;window.PolarisGL?.quietly(()=>{if(veiled&&shot.isConnected) draw(elapsed);});}
                if(veiled) {previous=0;frame=-1;setTimeout(()=>{if(frame===-1) frame=requestAnimationFrame(tick);},90);return;}
            }
            if(previous)elapsed+=Math.max(0,Math.min(.076,(now-previous)*.001));
            previous=now;
            // The translated mask can intersect the viewport through the
            // entire neighboring scene. Only the crossfade needs light.
            if(unlit&&!dirty&&!lit&&upright.matches&&
                (place-pageTop()>=view*.71||place+roomHeight-pageTop()<=view*.29)){
                last=elapsed;
                frame=requestAnimationFrame(tick);
                return;
            }
            // Snow, dust and candlelight drift by about a pixel a frame. On
            // a phone, and on a display of twice the usual rate, every
            // second frame looks the same and leaves the other to the scroll.
            odd=!odd;
            if(glass&&transfer(elapsed).done) {draw(elapsed);previous=0;return;}
            // The reflections move slowly. Keep the same cadence on
            // high-refresh screens and leave time for scrolling.
            const due=plate==='portico'?now-shown>=1000/30-2:odd||!handheld.matches&&now-shown>12;
            if(dirty||due) {draw(elapsed);shown=now;}
            frame=requestAnimationFrame(tick);
        }
        function start(){
            if(document.hidden||quiet.matches||!seen||!shot.classList.contains('running')){
                cancelAnimationFrame(frame);
                if(unlit&&!document.hidden&&(upright.matches||handheld.matches)){
                    lit=0;
                    caught=false;
                }
                // A page that is asked to stand still stands in full light.
                if(quiet.matches&&unlit) {unlit=null;lit=1;draw(elapsed);}
                previous=frame=0;
            } else if(!frame) {
                if(unlit) {survey();woke=true;dirty=true;}
                tick(performance.now());
            }
        }
        const running=new MutationObserver(start);
        // The snow or the flame may stand in one part of a long photograph.
        const watch=manual||!('IntersectionObserver' in window)?null:new IntersectionObserver(entries=>{
            seen=entries[entries.length-1].isIntersecting;
            start();
        },{rootMargin:'40px 0px'});
        watch?.observe(canvas);
        if(!manual){
            running.observe(shot,{attributes:true,attributeFilter:['class']});
            document.addEventListener('visibilitychange',start);
            quiet.addEventListener('change',start);
            start();
        }
        // The ribs of the vault are fixed to the window: their section says when they are far.
        const stay=manual?null:window.PolarisGL?.leave([shot.closest('#band')||shot],()=>{
            canvas.width=canvas.height=1;
            dirty=true;
        });
        function disconnect() {
            keepTime(shot,plate,lastPaint);
            cancelAnimationFrame(frame);
            stay?.();
            watch?.disconnect();
            observer.disconnect();
            running.disconnect();
            document.removeEventListener('visibilitychange',start);
            quiet.removeEventListener('change',start);
            canvas.remove();
            for(const one of [...(sheets||[]),stencil]) if(one) one.canvas.width=one.canvas.height=0;
        }
        return {draw,disconnect};
    };
})();
