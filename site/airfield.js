// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Register drifting crystals and firelight to the photographed opening,
// regardless of aspect ratio or the size of the current chapter.
(() => {
    'use strict';
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const handheld=matchMedia('(pointer: coarse)');
    const sin=Math.sin,cos=Math.cos;
    function halo(colour) {
        const c=document.createElement('canvas');
        c.width=c.height=192;
        const g=c.getContext('2d');
        const brush=g.createRadialGradient(96,96,0,96,96,96);
        for(const [d,a] of [[0,.98],[.19,.64],[.39,.31],[.75,.047],[1,0]]) {
            brush.addColorStop(d,'rgba('+colour+','+a+')');
        }
        g.fillStyle=brush;
        g.fillRect(0,0,192,192);
        return c;
    }
    const gold=halo('255,163,64'),ice=halo('196,223,255'),wax=halo('255,224,151');
    const particles=Array.from({length:377},()=>[Math.random(),Math.random(),Math.random(),Math.random()*6.28]);
    const opening=new Path2D('M709 795 L709 372 Q710 169 864 113 Q928 95 961 158 Q993 91 1061 119 Q1198 185 1203 379 L1203 799 L903 802 Z');
    // Bright centres on the right bank of the gallery, in camera space.
    const gallery=[[198,623,48],[784,689,27],[838,613,16],[891,622,16],[956,584,9],
        [1013,580,12],[1053,641,14],[1096,561,12],[1109,603,15],[1134,521,18],
        [1150,435,25],[1169,504,25],[1190,580,15],[1212,473,26],[1231,596,21],
        [1263,395,29],[1301,380,27],[1360,425,42],[1367,578,37],[1457,416,57],
        [1512,525,33],[1615,647,36],[1642,660,19],[1667,561,19]];
    // The Little Dipper as it turns about the pole, in the clear sky over
    // the cloister: place and brightness. The faint ones fill the field.
    const dipper=[[1028.1,144.7,0.33],[1049.1,165.6,0.39],[1080.1,172.7,0.36],
        [1081.4,190.5,0.17],[1116.6,186.4,0.72],[1110.4,167.0,0.97]];
    const field=[[983,149,.2],[1004,166,.26],[972,171,.15],[1037,115,.2],[1031,181,.17],
        [1102,197,.2],[1146,199,.24],[1052,136,.13],[1072,187,.14]];
    const pole=[1014.6,123.4];
    // A thin stream of fuel rises from the blackened wick. Sample the
    // breeze at the instant each parcel left the wick, so a draft travels
    // up the flame and the tip always follows the base.
    function burner(plate) {
        const desk=plate==='desk';
        const plume=document.createElement('canvas');
        plume.width=120;
        plume.height=234;
        const g=plume.getContext('2d');
        const image=g.createImageData(120,234);
        const data=image.data;
        const clamp=x=>Math.max(0,Math.min(1,x));
        const curve=x=>clamp(x)**2*(3-2*clamp(x));
        const draft=t=>sin(t*3.017)*4.6+sin(t*5.93+2.7)*2.37+sin(t*11.6)*1.3
            +Math.pow(.5+.5*cos(t*1.81),9)*7.2*cos(t*4.91);
        return function draw(ctx,t,power) {
            const height=75.8+12.5*(power-.56)+3.79*sin(10.38*t)+2.28*cos(19.33*t);
            const lean=draft(t-.137);
            data.fill(0);
            for(let i=0;i<2*height;i++) {
                const h=i/(2*height),u=t-.137*h;
                const x0=60+2*h*(draft(u)*h-2.4+.98*sin(18.2*u+1.219*h));
                const r=(25.5-1.52*sin(u*12.21))*(1-Math.exp(-17*h))*Math.pow(1-h,.755);
                const lower=curve(19*h);
                const upper=curve(6.4*(h-.064));
                for(let j=Math.max(0,Math.floor(x0-r)-7);j<Math.min(120,x0+r+7);j++) {
                    const k=4*((233-i)*120+j);
                    const d=Math.abs(j-x0);
                    const edge=curve((r+4.1-d)/7);
                    const core=curve((r+1.2-d)/6.4);
                    const cone=curve((h-.193+.147*(d/(r+.1))**2)*8+.46);
                    const heat=cone*upper;
                    data[k]=132+123*curve((h-.015)*13);
                    data[k+1]=146+109*(.61*core+.39*heat);
                    data[k+2]=235+core*20-145*upper*(1-heat*core);
                    data[k+3]=255*edge*lower*(.37+.63*cone);
                }
            }
            g.putImageData(image,0,0);
            ctx.save();
            ctx.globalAlpha=1;
            ctx.globalCompositeOperation='source-over';
            if(desk) {ctx.translate(618.7,350.5);ctx.scale(.76,.806);}
            else if(plate==='masque') {ctx.translate(1567,139);ctx.scale(1.09,1.317);}
            else ctx.translate(1291.5,246.3);
            // Expose the dark stone behind the moving flame. The feather
            // dies out above the melt pool, leaving the wax lip untouched.
            ctx.save();
            ctx.scale(1,2.17);
            const shade=ctx.createRadialGradient(0,-22,0,0,-22,36);
            shade.addColorStop(0,desk?'#3d4751':'#50270e');
            shade.addColorStop(.64,desk?'#37414f':'#44210c');
            shade.addColorStop(1,desk?'#2c364300':'#39180600');
            ctx.fillStyle=shade;
            ctx.fillRect(-36,-59,72,58.2);
            ctx.restore();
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
    window.polarisAir=(shot,plate,manual=false)=>{
        if(!shot || quiet.matches) return;
        const canvas=document.createElement('canvas');
        canvas.className='airfield';
        const ctx=canvas.getContext('2d');
        if(!ctx)return;
        const flame=['vigil','desk','masque'].includes(plate)?burner(plate):null;
        const sourceX={vigil:1291,desk:619,masque:1567}[plate];
        // Only snow outside the arcade. Keep the bird's beak, raised
        // forearm, diadem and profile clear of the distant flakes.
        const courtyard=plate==='athena'?new Path2D(
            'M839 0H1275Q1211 51 1170 64L1155 146Q1163 191 1196 206L1207 251L1203 305L1229 313L1249 348L1276 377L1267 414L1203 462L1101 548L967 602L862 624L883 582L889 505L905 453Q897 393 839 399Z '+
            'M676 36L796 13L790 389L720 497L680 584Z M1593 0H1672V403L1613 386Z'):null;
        const casement=plate==='desk'?new Path2D(
            'M578 339V245 Q580 218 610 199 Q643 217 644 246V339Z '+
            'M657 544V246 Q658 219 687 197 Q722 224 721 245V544Z '+
            'M747 544V242 Q753 214 775 197 Q801 212 807 241V544Z '+
            'M821 544V265 Q822 247 841 226 Q866 249 865 268V544Z'):null;
        shot.append(canvas);
        let dirty=true,portion=1,width=0,height=0,scale=1,offsetX=0,offsetY=0,dpi=1,frame=0;
        let waiting=false;
        const observer=new ResizeObserver(()=>{
            dirty=true;
            // Take the measurements before the scene comes into view, once
            // for a whole drag of the window's edge.
            if(frame||waiting||!window.PolarisGL)return;
            waiting=true;
            window.PolarisGL.quietly(()=>{waiting=false;if(dirty&&shot.isConnected)resize();});
        });
        observer.observe(shot);
        function resize(){
            width=shot.clientWidth;
            height=shot.clientHeight;
            // Smoke, snow and candlelight have no hard edges to keep.
            dpi=portion*Math.min(1.5,devicePixelRatio,2560/Math.max(1,width,height));
            canvas.width=Math.max(1,Math.floor(width*dpi));
            canvas.height=Math.max(1,Math.floor(height*dpi));
            scale=Math.max(width/1672,height/941);
            const position=getComputedStyle(shot.querySelector('img')).objectPosition.split(' ');
            offsetX=(width-scale*1672)*(parseFloat(position[0])*.01);
            offsetY=(height-scale*941)*(parseFloat(position[1])*.01);
            dirty=false;
        }
        function glow(sprite,x,y,w,h,a) {
            ctx.globalAlpha=Math.max(0,Math.min(1,a));
            ctx.drawImage(sprite,x-w,y-h,2*w,2*h);
        }
        function draw(t) {
            const share=window.PolarisGL?.share()||1;
            if(dirty||share!==portion) {portion=share;resize();}
            ctx.resetTransform();
            ctx.clearRect(0,0,canvas.width,canvas.height);
            ctx.setTransform(dpi*scale,0,0,dpi*scale,dpi*offsetX,dpi*offsetY);
            ctx.globalCompositeOperation='lighter';
            const pulse=.72+.128*sin(7.42*t)+.08*sin(13.73*t+1.78)+.059*cos(23.39*t);
            if(courtyard){
                ctx.save();
                ctx.clip(courtyard);
                for(const [px,py,z,b] of particles) {
                    const y=(py*663+t*(14+45*z))%663;
                    const wind=px+t*.021*(z+.27);
                    const x=661+(wind-Math.floor(wind))*1057+24*cos(t*.67+b)+6*sin(t*1.26+y*.012);
                    const r=.72+z*z*4.85;
                    glow(ice,x,y,r,r*1.42,(.26+.23*cos(t*1.35+b))*(1.-.48*z));
                }
                glow(ice,1001+84*cos(.173*t),268,382,409,.056+.028*sin(t*.387));
                ctx.restore();
                for(const [x,y] of [[644,277],[890,371],[1632,338]]) {
                    glow(wax,x,y,26,43,.18*pulse);
                    glow(gold,x,y,81,97,.093*pulse);
                }
                glow(gold,823,787,384,286,.111*pulse);
                glow(gold,1223,342,115,122,.047*pulse);
                glow(ice,1348,101,353,152,.073+.026*sin(.36*t));
            } else if(plate==='cloister'){
                // Stars breathe a little. The pole star holds still.
                for(const group of [dipper,field]) for(const [x,y,m] of group) {
                    const air=.8+.13*sin(t*1.13+x)+.07*sin(t*2.71+y);
                    glow(ice,x,y,1.05+m*1.15,1.05+m*1.15,(.5+.5*m)*air);
                    if(m>.3)glow(ice,x,y,5*m+1.8,5*m+1.8,.19*m*air);
                }
                glow(ice,pole[0],pole[1],11,11,.2);
                glow(ice,pole[0],pole[1],.66,12.6,.9);
                glow(ice,pole[0],pole[1],12.6,.66,.9);
                glow(wax,pole[0],pole[1],2.5,2.5,1);
                glow(ice,pole[0],pole[1],1.9,1.9,1);
                ctx.save();
                ctx.clip(opening);
                for (let i=0;i<particles.length;i++) {
                    const [px,py,z,b]=particles[i];
                    const d=.4+z;
                    const y=(py*831+t*(39.+31*d))%831;
                    const wind=px-t*.017*d;
                    const x=641+(wind-Math.floor(wind))*686+25*cos(t*.59+b)+11*sin(t*1.239+y*.008);
                    const r=d*d*2.03+.87;
                    glow(ice,x,y,r,r*1.54,.234+.22*sin(t*1.72+b));
                }
                glow(ice,979+107*sin(t*.14),326,346,476,.036+.021*sin(t*.28));
                ctx.restore();
                glow(gold,94,618,81,69,.26*pulse);
                glow(wax,94,618,19,23,.35*pulse);
                glow(gold,90,810,28,136,.138*pulse);
            } else if(plate==='desk') {
                ctx.save();
                ctx.clip(casement);
                for(let i=0;i<157;i++) {
                    const [px,py,z,b]=particles[i];
                    const y=(py*400+t*(14+35*z))%400+165;
                    const blown=px-t*.013*(z+.37);
                    const x=543+(blown-Math.floor(blown))*373+12*sin(t*.65+b+y*.011);
                    const r=z*z*2.88+.84;
                    glow(ice,x,y,r,1.4*r,.19+.14*sin(b+t*1.22));
                }
                glow(ice,715+52*sin(.136*t),307,194,276,.047+.023*sin(t*.184));
                ctx.restore();
                const bend=flame(ctx,t,pulse);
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
            } else if(plate==='gallery') {
                for(const [x,y,r] of gallery) {
                    const draft=sin(t*4.02-x*.019);
                    const intensity=.4*pulse+.29+.17*cos(t*8.67+y)+.09*draft;
                    glow(gold,x+draft*r*.115,y,r*4.6,r*5.2,intensity*.42);
                    glow(wax,x,y,r,r*1.68,intensity*.38);
                    glow(gold,x,y+r*3,r*1.84,r*4.87,intensity*.136);
                }
            } else if(plate==='masque') {
                // The wick, brow of the mask, stamped star and polished
                // oak catch different parts of the same wavering flame.
                const bend=flame(ctx,t,pulse);
                glow(gold,1567+bend,119,129,223,.165*pulse);
                glow(wax,1566+bend*.6,163,69,54,.118*pulse);
                glow(gold,1547+bend,356,114,146,.055*pulse);
                glow(wax,1343+bend*.68,451-bend*.46,47,32,.159*pulse);
                glow(wax,1332+bend*1.49,376,119,8,.248*pulse);
                glow(wax,1140+bend*.6,453,21,15,.218*pulse);
                glow(gold,1371+bend,740,89,38,.097*pulse);
                glow(gold,1592+bend*1.9,853,165,69,.18*pulse);
                glow(gold,798+bend*.64,632,136,77,.036*pulse);
                glow(ice,985+23*sin(t*.36),394,96,112,.037+.023*cos(t*.42));
            } else if(plate==='vigil') {
                // Keep the fuel zone fixed. The moving hot gas and its
                // copper reflections have one source of illumination.
                const bend=flame(ctx,t,pulse);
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
            for(let i=0;i<98;i++) {
                const [px,py,z,b]=particles[i];
                const y=944-((py*956+t*(6.+z*11.))%956);
                const x=px*1669+29*sin(b+t*.316)+8*sin(.946*t+.017*y);
                const v=.5+.5*cos(b+t*.637);
                const r=1.16+z*z*4.6;
                const near=flame?Math.exp(-Math.abs(x-sourceX)*.004):.23;
                glow(courtyard||plate==='cloister'?ice:wax,x,y,r,r,(.123+near*.39)*v);
            }
            ctx.globalAlpha=1;
        }
        let previous=0,elapsed=0,odd=false;
        function tick(now) {
            frame=0;
            if(!shot.isConnected) {disconnect();return;}
            if(document.hidden||quiet.matches||!shot.classList.contains('running')) {previous=0;return;}
            if(previous)elapsed+=Math.max(0,Math.min(.076,(now-previous)*.001));
            previous=now;
            // Snow, dust and candlelight drift by about a pixel a frame. On
            // a phone every second frame looks the same and leaves the
            // other to the scroll.
            odd=!odd;
            if(odd||!handheld.matches||dirty) draw(elapsed);
            frame=requestAnimationFrame(tick);
        }
        function start(){
            if(document.hidden||quiet.matches||!shot.classList.contains('running')){
                cancelAnimationFrame(frame);
                previous=frame=0;
            } else if(!frame)tick(performance.now());
        }
        const running=new MutationObserver(start);
        if(!manual){
            running.observe(shot,{attributes:true,attributeFilter:['class']});
            document.addEventListener('visibilitychange',start);
            quiet.addEventListener('change',start);
            start();
        }
        function disconnect() {
            cancelAnimationFrame(frame);
            observer.disconnect();
            running.disconnect();
            document.removeEventListener('visibilitychange',start);
            quiet.removeEventListener('change',start);
            canvas.remove();
        }
        return {draw,disconnect};
    };
})();
