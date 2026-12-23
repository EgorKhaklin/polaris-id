// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Register drifting crystals and firelight to the photographed opening,
// regardless of aspect ratio or the size of the current chapter.
(() => {
    'use strict';
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const handheld=matchMedia('(pointer: coarse)');
    const sin=Math.sin,cos=Math.cos;
    const ease=x=>Math.max(0,Math.min(1,x))**2*(3-2*Math.max(0,Math.min(1,x)));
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
    // The openings of the mask, just inside their gold rims.
    const eyes=new Path2D('M954 503C975 496 995 494 1012 498C1042 507 1062 533 1070 562C1073 582 1071 602 1066 614C1060 600 1045 594 1026 592C1008 591 990 590 981 582C962 570 953 540 954 503Z '+
        'M1177 634C1190 600 1207 566 1232 545C1258 526 1285 523 1313 527C1350 535 1395 558 1430 567L1452 571C1436 595 1412 616 1383 625C1345 636 1300 636 1270 627C1240 620 1210 620 1186 629Z');
    // Snow in the night air. The far flakes are many, small and slow. The
    // near ones are few, large, soft and quick. One wind carries them all,
    // and each rocks from side to side on its own way down.
    function flurry(outline,size,boxes) {
        const edge=new Path2D(outline);
        const flakes=boxes.flatMap(([x0,x1,y0,y1,part])=>Array.from(
            {length:Math.round((handheld.matches?190:310)*part)},
            ()=>[x0-16,x1-x0+32,y0-16,y1-y0+32,Math.random()**1.9,
                Math.random(),Math.random(),Math.random()*6.28,.62+Math.random()*.9]));
        function fall(glow,ctx,t,scale) {
            // A room is small on a phone, and its flakes are not.
            const near=size*Math.max(1,.62/scale);
            const wind=near*(8.4*t+51*sin(t*.187)+17*sin(t*.431+1.1)+5*sin(t*1.07+2.6));
            ctx.save();
            ctx.clip(edge);
            for(const [x0,w,y0,h,z,px,py,b,f] of flakes) {
                const a=t*f+b,sway=near*(2.4+8.6*z);
                const y=y0+(py*h+t*near*(17+61*z)+.34*sway*(1+sin(2*a)))%h;
                const along=px*w+wind*(.28+z)+sway*sin(a);
                const r=near*(1.85+1.6*z+6.2*z*z*z);
                glow(ice,x0+along-w*Math.floor(along/w),y,r,r*(1.08+.3*z),
                    (.74-.47*z)*(.85+.15*cos(t*1.31+b)));
            }
            ctx.restore();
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
        const clamp=x=>Math.max(0,Math.min(1,x));
        const curve=x=>clamp(x)**2*(3-2*clamp(x));
        return (t,height)=>{
            data.fill(0);
            for(let i=0;i<Math.min(rows,n*height);i++) {
                const h=i/(n*height),u=t-.137*h;
                const x0=w/2+n*h*(draft(u)*h-2.4+.98*sin(18.2*u+1.219*h));
                const r=m*(25.5-1.52*sin(u*12.21))*(1-Math.exp(-17*h))*Math.pow(1-h,.755);
                const lower=curve(19*h);
                const upper=curve(6.4*(h-.064));
                for(let j=Math.max(0,Math.floor(x0-r-7*m));j<Math.min(w,x0+r+7*m);j++) {
                    const k=4*((rows-1-i)*w+j);
                    const d=Math.abs(j-x0);
                    const edge=curve((r+4.1*m-d)/(7*m));
                    const core=curve((r+1.2*m-d)/(6.4*m));
                    const cone=curve((h-.193+.147*(d/(r+.1))**2)*8+.46);
                    const heat=cone*upper;
                    data[k]=132+123*curve((h-.015)*13);
                    data[k+1]=146+109*(.61*core+.39*heat);
                    data[k+2]=235+core*20-145*upper*(1-heat*core);
                    data[k+3]=255*edge*lower*(.37+.63*cone);
                    if(small) {
                        data[k+1]+=(150+92*core-data[k+1])*upper;
                        data[k+2]+=(36+122*core*(1-.45*h)-data[k+2])*upper;
                    }
                }
            }
            g.putImageData(image,0,0);
            return plume;
        };
    }
    function burner(plate) {
        const desk=plate==='desk';
        const gas=vapor(2);
        return function draw(ctx,t,power,size=1) {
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
    window.polarisAir=(shot,plate,manual=false,unlit=null)=>{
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
            athena:[438,-552,1672,1074,1.25],archive:[872,-8,1672,860,1.25],
            cloister:[10,84,1216,948,1.5],desk:[88,4,872,866,1.5],
            floor:[56,-22,1134,582,1],
            masque:[654,-106,1672,1094,1.5],vigil:[810,56,1552,896,1.5]
        }[plate]||[0,-14,1672,946,1];
        // The openings of each room, traced on its photograph. Snow falls
        // behind the stone, the statue and the bird, and nowhere else.
        const outside={
            athena:['M967 -219L989 -202L1009 -181L1029 -155L1049 -124L1069 -85L1083 -50L1097 -8L1111 28L1118 59L1121 89L1122 109L1127 149L1127 219L1128 289L1130 429L1130 546L1106 570L1080 588L1054 606L858 596L871 587L883 565L890 535L891 523L887 499L891 491L897 481L898 463L904 445L905 437L891 417L875 406L850 400L842 400L842 62L850 29L863 24L863 12L871 7L871 1L859 -15L859 -25L869 -29L877 -45L871 -61L879 -69L881 -79L867 -94L872 -107L881 -131L891 -153L909 -178L927 -196L947 -210Z '+
                'M1357 -123L1381 -109L1402 -83L1410 -52L1411 7L1394 2L1371 0L1340 2L1325 4L1325 -70L1332 -99Z '+
                'M1672 -159L1632 -139L1603 -109L1583 -70L1574 -38L1572 48L1571 64L1568 86L1572 95L1578 108L1582 118L1586 132L1588 144L1587 159L1583 169L1579 179L1578 189L1580 202L1579 214L1576 222L1569 228L1568 236L1564 246L1559 254L1551 263L1538 267L1524 268L1515 270L1516 286L1525 295L1532 306L1537 320L1538 332L1540 343L1551 353L1560 362L1566 374L1570 386L1572 398L1582 409L1595 424L1608 432L1620 443L1635 455L1650 470L1660 483L1672 499Z '+
                'M647 10L670 22L670 614L665 686L646 709L632 679L620 619L613 514L613 156L631 91Z',1,
                [[838,1134,-222,640,.6],[1320,1416,-128,12,.07],[1512,1676,-164,484,.25],[608,694,6,732,.08]]],
            cloister:['M711 338L713 323L718 290L731 258L744 233L757 213L770 193L790 173L805 160L820 153L830 156L844 162L848 155L845 145L850 133L863 122L880 114L897 110L913 113L922 122L925 132L924 137L933 138L943 143L952 156L961 160L968 152L969 145L973 139L983 134L991 136L994 131L992 122L997 113L1007 105L1020 102L1037 105L1052 110L1059 117L1066 127L1067 141L1073 149L1078 144L1079 139L1087 136L1098 140L1113 152L1130 165L1145 182L1158 200L1170 219L1182 240L1192 264L1198 287L1201 307L1191 315L1189 327L1194 337L1194 353L1199 370L1205 378L1211 390L1209 397L1214 405L1216 457L1217 557L1219 623L1220 737L1217 745L1216 757L1206 770L1204 780L1204 799L1157 803L903 801L770 797L711 793L717 785L716 767L705 750L707 733L703 728L703 427L706 415L709 397L714 382L716 372L712 365L719 357L719 350Z',1.1,[[700,1212,86,806,1]]],
            desk:['M579 232L582 224L592 220L600 220L596 210L598 197L603 189L613 186L620 190L626 197L628 208L626 220L635 222L642 229L644 237L644 345L635 350L620 345L592 342L579 339Z '+
                'M658 234L660 226L668 222L678 223L676 215L676 203L683 194L690 192L698 196L705 203L706 215L704 222L715 226L720 232L721 240L721 543L659 543L658 460L661 417L661 357L658 350Z '+
                'M748 239L754 230L762 230L761 212L765 204L774 197L783 204L789 215L788 225L785 232L797 235L803 240L806 249L807 543L748 543Z '+
                'M821 270L818 257L819 244L825 238L832 236L830 220L834 214L841 209L848 215L853 223L852 232L850 238L860 241L866 250L869 260L870 543L822 543Z',.6,[[574,868,192,546,1]]],
            archive:['M1559 0H1642L1651 266L1630 272L1596 280L1567 296Z',.62,[[1556,1654,-6,298,1]]]
        }[plate];
        const fall=outside&&flurry(...outside);
        // The lead of the window over the charter stands in front of it.
        const lead=plate==='archive'?new Path2D(
            'M1556 4L1579.5 43L1608 81L1637 123L1650 146 M1559 104L1583 144L1612 187L1640 228L1652 249 '+
            'M1562 202L1587 247L1611 281 M1618 -2L1644 34 M1599 -2L1579.5 43L1558 99 '+
            'M1643 0L1633 16L1608 76L1583 144L1561 198 M1646 99L1636 123L1612 187L1587 247L1565 297 M1649 206L1640 228L1619 277'):null;
        const motes=plate==='athena'||plate==='cloister'?0
            :Math.round(98*Math.max(.42,(right-left)*(bottom-top)/1572000));
        shot.append(canvas);
        let dirty=true,portion=1,width=0,height=0,scale=1,offsetX=0,offsetY=0,dpi=1,frame=0;
        let fromX=0,fromY=0;
        let waiting=false;
        // The table lies in moonlight, a second picture over the photograph,
        // until the mask has come up the window. Then its candle is lit, in
        // the time a candle takes, however fast the page is moved.
        let lit=1,lamp=1,caught=true,woke=false,place=0,view=1,stood=9,last=0;
        if(!unlit?.naturalWidth)unlit=null;
        // The photograph was already in the window when it came.
        let late=shot.classList.contains('running');
        function survey() {
            view=innerHeight;
            place=shot.parentElement.getBoundingClientRect().top+scrollY;
        }
        function kindle(t,pulse) {
            // Where the star on its brow is, in windows from the top.
            const stands=(place-scrollY+offsetY+453*scale)/view;
            if(woke&&Math.abs(stands-stood)>.02) {
                // It burns for whoever comes back up the page, and where the
                // photograph was seen in full light before this could run.
                caught=stands<0||late&&!document.documentElement.classList.contains('dusting');
                lit=+caught;
            }
            woke=late=false;
            stood=stands;
            if(stands<.78)caught=true;
            if(caught)lit=Math.min(1,lit+Math.max(0,t-last)/2.3);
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
            fromX=Math.max(0,Math.floor(offsetX+left*scale));
            fromY=Math.max(0,Math.floor(offsetY+top*scale));
            const wide=Math.max(1,Math.min(width,Math.ceil(offsetX+right*scale))-fromX);
            const high=Math.max(1,Math.min(height,Math.ceil(offsetY+bottom*scale))-fromY);
            // Smoke, snow and candlelight have no hard edges to keep.
            dpi=portion*Math.min(handheld.matches?1.5:worth,devicePixelRatio,2560/Math.max(wide,high));
            canvas.width=Math.max(1,Math.floor(wide*dpi));
            canvas.height=Math.max(1,Math.floor(high*dpi));
            Object.assign(canvas.style,{inset:'auto',left:fromX+'px',top:fromY+'px',width:wide+'px',height:high+'px'});
        }
        function glow(sprite,x,y,w,h,a) {
            ctx.globalAlpha=Math.max(0,Math.min(1,a*lamp));
            ctx.drawImage(sprite,x-w,y-h,2*w,2*h);
        }
        function draw(t) {
            const share=window.PolarisGL?.share()||1;
            if(dirty||share!==portion) {portion=share;resize();}
            ctx.resetTransform();
            ctx.clearRect(0,0,canvas.width,canvas.height);
            ctx.setTransform(dpi*scale,0,0,dpi*scale,dpi*(offsetX-fromX),dpi*(offsetY-fromY));
            ctx.globalCompositeOperation='lighter';
            const pulse=.72+.128*sin(7.42*t)+.08*sin(13.73*t+1.78)+.059*cos(23.39*t);
            if(plate==='athena'){
                fall(glow,ctx,t,scale);
                // Moonlight comes and goes in the night outside, and so
                // does the shaft of it that crosses the vault.
                glow(ice,1001+84*cos(.173*t),268,382,409,.047+.024*sin(t*.387));
                const moon=.5+.5*sin(t*.271);
                for(let i=0;i<3;i++) glow(ice,1604-88*i,-440+76*i,96,112,.016+.026*moon);
                for(let i=0;i<34;i++) {
                    const [px,py,z,b]=particles[i];
                    const u=(px+t*.0061*(.4+z))%1;
                    const x=1650-272*u+(py-.5)*(64+46*u)+7*sin(t*.31+b);
                    const y=-486+236*u+(py-.5)*(64+46*u)+5*cos(t*.27+b);
                    glow(ice,x,y,1.1+1.5*z,1.1+1.5*z,sin(3.1416*u)*(.16+.3*moon)*(.5+.5*cos(t*.83+b)));
                }
                for(const [x,y] of [[644,277],[890,371],[1632,338]]) {
                    glow(wax,x,y,26,43,.18*pulse);
                    glow(gold,x,y,81,97,.093*pulse);
                }
                glow(ice,1348,101,353,152,.073+.026*sin(.36*t));
            } else if(plate==='archive'){
                fall(glow,ctx,t,scale);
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
                fall(glow,ctx,t,scale);
                ctx.save();
                ctx.clip(fall.edge);
                glow(ice,979+107*sin(t*.14),326,346,476,.036+.021*sin(t*.28));
                ctx.restore();
            } else if(plate==='desk') {
                fall(glow,ctx,t,scale);
                ctx.save();
                ctx.clip(fall.edge);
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
                const bend=burn>0?flame(ctx,t,pulse,burn**.7):0;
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
        let previous=0,elapsed=0,shown=0,odd=false,seen=true;
        function tick(now) {
            frame=0;
            if(!shot.isConnected) {disconnect();return;}
            if(document.hidden||quiet.matches||!seen||!shot.classList.contains('running')) {previous=0;return;}
            if(previous)elapsed+=Math.max(0,Math.min(.076,(now-previous)*.001));
            previous=now;
            // Snow, dust and candlelight drift by about a pixel a frame. On
            // a phone, and on a display of twice the usual rate, every
            // second frame looks the same and leaves the other to the scroll.
            odd=!odd;
            if(odd||dirty||!handheld.matches&&now-shown>12) {draw(elapsed);shown=now;}
            frame=requestAnimationFrame(tick);
        }
        function start(){
            if(document.hidden||quiet.matches||!seen||!shot.classList.contains('running')){
                cancelAnimationFrame(frame);
                // A page that is asked to stand still stands in full light.
                if(quiet.matches&&unlit) {unlit=null;lit=1;draw(elapsed);}
                previous=frame=0;
            } else if(!frame) {
                if(unlit) {survey();woke=true;}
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
            cancelAnimationFrame(frame);
            stay?.();
            watch?.disconnect();
            observer.disconnect();
            running.disconnect();
            document.removeEventListener('visibilitychange',start);
            quiet.removeEventListener('change',start);
            canvas.remove();
        }
        return {draw,disconnect};
    };
    // The four candles on the reader's table. ledge.py models them unlit and
    // prints where each wick is: across and down, in parts of the picture,
    // then how tall its flame stands and how far the camera sees it lean.
    const wicks=[[0.7112,0.4428,0.0315,0.174],[0.7559,0.4083,0.0384,0.205],
        [0.7744,0.4918,0.0271,0.231],[0.8190,0.4507,0.0350,0.259]];
    const box=[.66,.33,.21,.19];
    const table=document.querySelector('.ledge');
    function tapers() {
        if(quiet.matches) {quiet.addEventListener('change',tapers,{once:true});return;}
        const canvas=document.createElement('canvas'),ctx=canvas.getContext('2d');
        if(!ctx)return;
        const reader=table.closest('.reader'),light=table.querySelector('picture + picture');
        const gas=vapor(1.5,true);
        let frame=0,previous=0,t=0,odd=false,seen=false,level=.7,wide=0,high=0;
        const size=new ResizeObserver(()=>{wide=table.clientWidth;high=table.clientHeight;});
        function draw() {
            const dpi=Math.min(3,Math.max(devicePixelRatio||1,1));
            const w=Math.round(wide*box[2]*dpi),h=Math.round(high*box[3]*dpi);
            if(canvas.width!==w||canvas.height!==h) {canvas.width=w;canvas.height=h;}
            else ctx.clearRect(0,0,w,h);
            let sum=0;
            wicks.forEach(([x,y,tall,lean],i)=>{
                const own=t*(1+.043*i)+i*19.7;
                const power=.5+.3*sin(own*3.1)*sin(own*1.27+i)+.2*sin(own*7.9)*cos(own*2.3);
                sum+=power;
                const height=75.8+9*(power-.5)+3.2*sin(10.38*own)+1.9*cos(19.33*own);
                const plume=gas(own,height),unit=tall*high*dpi/75.8*(.46+.54*level);
                ctx.save();
                ctx.translate((x-box[0])*wide*dpi,(y-box[1])*high*dpi);
                ctx.rotate(lean);
                ctx.scale(1.28*unit,unit);
                // The gas begins about the middle of the wick.
                ctx.drawImage(plume,-30,-99,60,117);
                ctx.restore();
            });
            // They redden as they sink.
            ctx.globalCompositeOperation='source-atop';
            ctx.fillStyle='rgba(255,112,30,'+(.42*(1-level)).toFixed(3)+')';
            ctx.fillRect(0,0,w,h);
            ctx.globalCompositeOperation='source-over';
            // The light on the wood moves with the flames that throw it.
            light.style.opacity=(.86+.14*Math.min(1,sum/4*1.45)).toFixed(3);
        }
        function tick(now) {
            frame=0;
            if(!seen||document.hidden) {previous=0;return;}
            const step=previous?Math.min(.076,(now-previous)*.001):0;
            previous=now;
            t+=step;
            const goal=reader.classList.contains('refused')?.2:reader.classList.contains('read')?1:.7;
            level+=(goal-level)*(1-Math.exp(-step/.28));
            odd=!odd;
            if((odd||!handheld.matches)&&wide) {
                draw();
                if(!canvas.isConnected) {table.append(canvas);table.classList.add('burning');}
            }
            frame=requestAnimationFrame(tick);
        }
        const wake=()=>{if(!frame&&seen&&!document.hidden)frame=requestAnimationFrame(tick);};
        const watch=new IntersectionObserver(entries=>{seen=entries[entries.length-1].isIntersecting;wake();},{rootMargin:'60px 0px'});
        size.observe(table);
        watch.observe(table);
        document.addEventListener('visibilitychange',wake);
        quiet.addEventListener('change',()=>{
            // Where nothing may move, the still flames of the picture stand again.
            cancelAnimationFrame(frame);
            size.disconnect();
            watch.disconnect();
            document.removeEventListener('visibilitychange',wake);
            table.classList.remove('burning');
            light.style.opacity='';
            canvas.remove();
            tapers();
        },{once:true});
    }
    if(table)tapers();
})();
