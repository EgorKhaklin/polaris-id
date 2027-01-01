// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Tool paths for the two faces of PC-0001. Units are millimetres. The
// alpha channel drives both metal coverage and the depth of the etching.
// Keep the star, owl and lettering from the original Polaris artwork.
(() => {
    'use strict';
    // The engraving, working solid and instrument drawings share one
    // set of dimensions. The origin is at the centre of the laminate.
    const outline=[42.8,26.99,3.18];
    const thickness=[.102,.135,.25,.163,.11];
    const contacts=[];
    for(const s of [-1,1]) for(let j=0;j<4;j++) {
        contacts.push([s*3.83,(j-1.5)*2.665,2.29,1.263,j===0||j===3?.355:.142]);
    }
    const land=[0,0,1.393,5.227,.213];
    const dipper=[[-22.65,13.31],[-13.83,15.6],[-11.74,8.8],[-19.18,5.77],[-22.65,13.31]];
    const pole=[18.84,-4.48];
    const handle=[dipper[2],[-4.19,.26],[5.05,-3.17],pole];
    window.polarisPattern={outline,thickness,contacts,land,dipper,handle,pole};
    let material;
    // Draws one face, or both, on a sheet of n by n dots.
    function etch(ctx,n,sun,owl,only=-1) {
        const half=n/2;
        const {sin,cos,PI}=Math,tau=PI*2;
        function start(face){
            ctx.save();
            ctx.translate(n/2,half*(face+.5));
            ctx.scale(n/85.6,half/53.98);
            ctx.strokeStyle=ctx.fillStyle='#fff';
            ctx.beginPath();
            ctx.roundRect(-41.92,-26.11,83.84,52.22,2.37);
            ctx.clip();
        }
        function stroke(strength,width){
            ctx.globalAlpha=strength;
            ctx.lineWidth=width;
            ctx.stroke();
        }
        function arc(x,y,r,strength,width=.057,a=0,b=tau) {
            ctx.beginPath();
            ctx.arc(x,y,r,a,b);
            stroke(strength,width);
        }
        function border(inset,width,a) {
            ctx.beginPath();
            ctx.roundRect(inset-42.8,inset-26.99,85.6-inset*2,53.98-inset*2,Math.max(.12,3.18-inset));
            stroke(a,width);
        }
        const ourA=new Path2D('M334.8 -2.6 381.1 99.1H360L328 20.3ZM334.8 -2.6 335.6 12.4 298.7 99.6H289L327.1 14.8Q327.3 14.3 328.3 12.1Q329.3 9.9 330.5 7Q331.7 4.2 332.6 1.5Q333.4 -1.1 333.5 -2.6ZM302.9 89.7Q301.2 93.9 303.4 96.3Q305.6 98.6 308.4 98.6H309.6V100H279.7V98.6Q279.7 98.6 280.3 98.6Q280.9 98.6 280.9 98.6Q284.1 98.6 287.6 96.5Q291.2 94.4 293.4 89.6ZM356.1 89.7 376.8 89.6Q379 94.4 382.6 96.5Q386.1 98.6 389.4 98.6Q389.4 98.6 390 98.6Q390.5 98.6 390.5 98.6V100H349.5V98.6H350.8Q353.5 98.6 355.6 96.3Q357.6 93.9 356.1 89.7Z'),ours=[279.7,390.5];
        function lettering(text,x,y,size,spacing,opacity,align='right',family='Cinzel') {
            ctx.save();
            ctx.globalAlpha=opacity;
            ctx.scale(.01,.01);
            ctx.font='600 '+size*100+'px "'+family+'"';
            const advances=[...text].map(c=>ctx.measureText(c).width+spacing*100), own=text==='POLARIS'?ctx.measureText('I').actualBoundingBoxAscent/100:0;
            const total=advances.reduce((a,b)=>a+b)-spacing*100;
            let dx=x*100-(align==='center'?total*.5:align==='left'?0:total);
            for (const [i,c] of [...text].entries()){
                // The name has an A of its own, as in the masthead and at the foot of the page.
                if (own&&c==='A') {
                    ctx.save();
                    ctx.translate(dx+(advances[i]-spacing*100-(ours[1]-ours[0])*own)*.5-ours[0]*own,y*100-100*own);
                    ctx.scale(own,own);
                    ctx.fill(ourA);
                    ctx.restore();
                } else ctx.fillText(c,dx,y*100);
                dx+=advances[i];
            }
            ctx.restore();
        }
        function rosette(cx,cy,r,amplitude,freq,cycles,count,strength,width) {
            // A rose engine divides each stroke into lobes. Successive
            // passes advance the cutter by a fraction of one tooth.
            for(let j=0;j<count;j++){
                const phi=j/count;
                ctx.beginPath();
                for(let k=0;k<=1440;k++){
                    const a=k*tau/1440;
                    const R=r+amplitude*cos(a*freq+phi*cycles*tau);
                    const u=a+.014*sin(freq*a-phi*tau);
                    ctx.lineTo(cx+cos(u)*R,cy+sin(u)*R);
                }
                stroke(strength,width);
            }
        }
        function star(x,y,size,power) {
            ctx.beginPath();
            for(let n=0;n<8;n++){
                const a=n*PI/4;
                const r=size*(n%2?.224:1);
                ctx.lineTo(x+cos(a)*r,y+sin(a)*r);
            }
            ctx.closePath();
            ctx.globalAlpha=power;
            ctx.fill();
        }
        if(only!==1) {
        start(0);
        border(1.28,.074,.33);
        border(1.65,.046,.15);
        const [cx,cy]=pole;
        ctx.save();
        // Leave a quiet area around the wordmark.
        ctx.beginPath();
        ctx.rect(-44,-28,88,56);
        ctx.roundRect(4.8,14.,34.94,8.83,1.34);
        ctx.clip('evenodd');
        for(const r of [8.23,11.37,16.41,16.87,23.89,32.56,43.4,56.61]){
            arc(cx,cy,r,r===16.87?.349:.19,r===16.87?.087:.057);
        }
        rosette(cx,cy,14.84,1.21,23,1,11,.11,.056);
        for(let i=0;i<120;i++) {
            const a=i*tau/120-.011;
            const major=i%10===0;
            const r=major?18.24:i%5===0?17.83:17.37;
            ctx.beginPath();
            ctx.moveTo(cx+16.94*cos(a),cy+16.94*sin(a));
            ctx.lineTo(cx+r*cos(a),cy+r*sin(a));
            stroke(major?.69:.33,major?.113:.071);
            if(i%5===0) {
                ctx.beginPath();
                ctx.moveTo(cx+8.23*cos(a),cy+8.23*sin(a));
                ctx.lineTo(cx+13.45*cos(a),cy+13.45*sin(a));
                stroke(.19,.052);
            }
        }
        // A sparse field around the seven fixed points of Ursa Minor.
        let seed=957;
        const rand=()=>((seed=Math.imul(seed,16807)>>>0)/4294967296);
        for(let j=0;j<360;j++) {
            const x=rand()*82-41,y=rand()*49-24.5;
            const d=Math.hypot(x-cx,y-cy);
            if(d<8.4 || (Math.abs(x+27.8)<9.3&&Math.abs(y+2.98)<8.7))continue;
            const m=rand()**6;
            star(x,y,.086+.21*m,.17+.38*m);
        }
        for(const path of [dipper,handle]) {
            ctx.beginPath();
            for(const p of path) ctx.lineTo(...p);
            stroke(.71,.121);
        }
        for(const [i,p] of [...dipper.slice(0,-1),...handle.slice(1,3)].entries()){
            const r=i===0?.39:i===2?.327:.261;
            ctx.beginPath();
            ctx.arc(...p,r,0,tau);
            ctx.globalAlpha=1;
            ctx.fill();
            arc(...p,r+.29,.32,.062);
        }
        ctx.restore();
        ctx.globalAlpha=1;
        ctx.drawImage(sun,cx-7.05,cy-7.05,14.1,14.1);
        lettering('POLARIS',37.64,20.61,4.32,1.33,1);
        ctx.restore();
        }
        if(only===0) return;
        start(1);
        border(1.18,.083,.53);
        border(1.57,.062,.25);
        rosette(0,-.42,34.8,3.4,27,1,16,.125,.055);
        for(let sign of [-1,1]) {
            for(let i=0;i<18;i++){
                arc(sign*68.,-2,29.7+i*.356,.194,.071);
            }
            arc(0,-.42,30.4,.31,.089);
            star(31*sign,-.42,.96,.91);
        }
        ctx.globalAlpha=1;
        ctx.drawImage(owl,-22.12,-8.13,44.24,14.03);
        lettering('PC-0001   /   REV A',0,20.35,1.84,.26,.91,'center','JetBrains Mono');
        ctx.restore();
    }
    // Only its alpha is needed (laminate.js). So it is drawn strip by strip on a low canvas, and of every strip one byte
    // for each dot is kept: no step takes longer than a picture, and the whole sheet weighs a quarter.
    async function engrave(sun,owl) {
        // On a phone the card is at most 1000 dots wide: two thousand are enough there.
        const n=Math.min(innerWidth,innerHeight)*(devicePixelRatio||1)>1100&&Math.min(innerWidth,innerHeight)>600?4096:2048,high=n/16;
        const strip=document.createElement('canvas'),data=new Uint8Array(n*n);
        strip.width=n;
        strip.height=high;
        const ctx=strip.getContext('2d',{willReadFrequently:true});
        for(let y=0;y<n;y+=high) {
            await window.PolarisGL?.pause();
            ctx.setTransform(1,0,0,1,0,0);
            ctx.clearRect(0,0,n,high);
            ctx.translate(0,-y);
            etch(ctx,n,sun,owl,+(y>=n/2));
            const dots=ctx.getImageData(0,0,n,high).data;
            for(let i=3,j=y*n;i<dots.length;i+=4) data[j++]=dots[i];
        }
        strip.width=strip.height=1;
        return {width:n,height:n,data,small(size) {
            const sheet=document.createElement('canvas');
            sheet.width=sheet.height=size;
            etch(sheet.getContext('2d'),size,sun,owl);
            return sheet;
        }};
    }
    window.polarisArtwork=()=>{
        if(!material){
            const sun=new Image(),owl=new Image();
            sun.src='mark.webp';
            owl.src='khaklin.svg';
            material=Promise.all([sun.decode(),owl.decode(),
                document.fonts.load('600 82px Cinzel'),document.fonts.load('400 16px "JetBrains Mono"')])
                .then(()=>engrave(sun,owl));
        }
        return material;
    };
})();
