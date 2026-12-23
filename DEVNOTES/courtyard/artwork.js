// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Both print runs and the standalone sizing tool call this compositor.
// The short side determines the type size. Each room has its own framing.
(() => {
    'use strict';
    const scenes={
        polaris:{room:'basilica',title:'Identity token system.',label:'Home',focus:[.5,.49]},
        contact:{room:'desk',title:'Write to us.',label:'Contact',focus:[.286,.676]},
        privacy:{room:'masque',title:'Privacy notice.',label:'Privacy',focus:[.692,.57]},
        rights:{room:'archive',title:'Rights and licenses.',label:'Rights',focus:[.75,.68]},
        missing:{room:'west-tower',title:'Off course.',label:'404',focus:[.321,.406]}
    };
    const sources={mark:'mark.webp',name:'wordmark.svg',needle:'cathedral/compass.svg'};
    for(const [key,scene] of Object.entries(scenes))sources[key]='cathedral/'+scene.room+'.webp';
    const {min,max,round,PI,cos,sin}=Math;
    const bound=(n,a,b)=>max(a,min(b,n));
    async function load(src) {
        const photos={};
        await Promise.all(Object.entries(src).map(async ([name,path])=>{
            const im=new Image();
            im.src=path;
            await im.decode();
            photos[name]=im;
        }));
        await document.fonts.load('550 66px Cinzel');
        return photos;
    }
    function gradient(c,x0,y0,x1,y1,stops) {
        const g=c.createLinearGradient(x0,y0,x1,y1);
        stops.forEach(([at,tone])=>g.addColorStop(at,tone));
        return g;
    }
    function pool(c,x,y,rx,ry,stops) {
        c.save();
        c.translate(x,y);
        c.scale(rx,ry);
        const g=c.createRadialGradient(0,0,0,0,0,1);
        stops.forEach(([at,tone])=>g.addColorStop(at,tone));
        c.fillStyle=g;
        c.fillRect(-1,-1,2,2);
        c.restore();
    }
    function chamber(c,images,id,w,h,poster,split) {
        const image=images[id];
        const ratio=w/h;
        const {focus:[fx,fy]}=scenes[id];
        // Keep the flame and the sealed envelope in the small crop.
        // Flat banners extend the dark ground past the photograph.
        const region=min(w,2.38*h),row=min(h,2.07*w);
        const k=max(region/image.width,row/image.height);
        const W=image.width*k,H=image.height*k;
        const side=split && id!=='polaris';
        const centerSafe=!split && ratio>1.38 && ratio<=2.35;
        const shift=centerSafe?(id==='contact'?.146:id==='privacy'?-.111:0):0;
        const left=side?w*.64-region*.5:(w-region)*.5;
        const top=(h-row)*.5;
        const centreX=side?w*.695:w*.5;
        const x=bound(centreX-W*fx,left+region-W,left)+w*shift;
        // The owl in the wax stands above the title, not behind it.
        const lift=id==='rights'&&centerSafe?h*.2:0;
        const y=bound(h*(id==='contact'?.61:.5)-H*fy,top+row-H,top)-lift;
        c.fillStyle='#06080c';
        c.fillRect(0,0,w,h);
        c.save();
        c.globalAlpha=id==='polaris'?.89:1;
        c.drawImage(image,x,y,W,H);
        c.restore();
        if(x>0 || x+W<w){
            const fade=min(W*.23,w*.136);
            const edge=x>0?x:0,end=min(w,x+W);
            c.fillStyle=gradient(c,0,0,w,0,[
                [edge/w,x>0?'#06080c':'#06080c00'],[(edge+fade)/w,'#06080c00'],
                [(end-fade)/w,'#06080c00'],[end/w,end<w?'#06080c':'#06080c00']
            ]);
            c.fillRect(0,0,w,h);
        }
        if(lift){
            c.fillStyle=gradient(c,0,y+H-h*.2,0,y+H,[[0,'#06080c00'],[.86,'#06080c'],[1,'#06080c']]);
            c.fillRect(0,y+H-h*.2,w,h);
        }
        const long=h>row;
        if(long) {
            const pad=top/h,fade=row*.22/h;
            c.fillStyle=gradient(c,0,0,0,h,[
                [pad,'#06080c'],[pad+fade,'#06080c00'],
                [1-pad-fade,'#06080c00'],[1-pad,'#06080c']
            ]);
            c.fillRect(0,0,w,h);
        }
        if(poster && !split){
            c.fillStyle=gradient(c,0,0,0,h,[
                [0,'#040609ec'],[.14,'#02050b96'],[.33,'#04061100'],
                [.55,'#02070a00'],[.784,'#040507ba'],[1,'#040507eb']
            ]);
            c.fillRect(0,0,w,h);
        } else if(split) {
            c.fillStyle=gradient(c,w*.12,0,w*.65,0,[[0,'#06080c'],[.48,'#050609a1'],[1,'#06080c00']]);
            c.fillRect(0,0,w,h);
        }
        pool(c,w*.5,h*.48,w*.68,h*.83,[[0,'#00020800'],[.47,'#03050a00'],[.78,'#00030a4c'],[1,'#00020a9d']]);
        // The little pictures need recognisable lit surfaces, even on
        // dark display themes where gold lettering would turn to dots.
        if(!poster){
            c.save();
            c.globalCompositeOperation='screen';
            c.globalAlpha=min(w,h)<400?.42:.24;
            c.drawImage(c.canvas,0,0,w,h);
            c.restore();
        }
    }
    function specimen(c,photo,w,h,poster,split) {
        const small=min(w,h);
        const span=split?min(w*.395,h*1.35):poster?min(w*.87,h*.826):min(w*1.015,h*1.20);
        const depth=span*photo.height/photo.width;
        const x=split?w*.5+min(w*.189,.858*h):w*.5;
        const y=h*(poster&&!split?.462:.49);
        const base=y+depth*.446;
        pool(c,x,y,span*.72,depth*.67,[[0,'#ffd18030'],[.62,'#ffad410b'],[1,'#ffa35d00']]);
        // Contact shadow, a broad penumbra and reflected brass on stone.
        pool(c,x,base,span*.48,depth*.106,[[0,'#010307dc'],[.56,'#03030886'],[1,'#01020600']]);
        if(!poster) {
            c.save();
            c.translate(x,base+depth*.46);
            c.scale(1,-.83);c.globalAlpha=.086;
            c.drawImage(photo,-span*.5,-depth*.5,span,depth);
            c.restore();
        }
        c.save();
        c.shadowColor='#010107de';
        c.shadowBlur=small*.038;
        c.shadowOffsetY=small*.036;
        c.shadowOffsetX=-small*.006;
        c.drawImage(photo,x-span*.5,y-depth*.5,span,depth);
        c.restore();
    }
    function specks(c,w,h,id) {
        let seed=67413;
        const rand=()=>((seed=Math.imul(1664525,seed)+1013904223>>>0)/4294967296);
        const u=min(w,h)/630;
        c.save();
        for(let i=0;i<244;i++){
            const x=w*rand(),y=h*rand(),r=(.28+2.5*rand()**6)*u;
            if(x>w*.27&&x<w*.73&&y<h*.74)continue;
            c.fillStyle=id==='missing'?'#e0edff':'#ffdc9b';
            c.globalAlpha=(.05+.57*rand()**2)*sin(y/h*PI);
            c.beginPath();c.arc(x,y,r*.64,0,2*PI);c.fill();
        }
        c.restore();
    }
    function frame(c,w,h) {
        const scale=min(w,h)/630;
        for(const a of [-1,1])for(const b of [-1,1]){
            c.save();
            c.translate(a===1?0:w,b===1?0:h);
            c.scale(a*scale,b*scale);
            c.translate(26,26);
            c.fillStyle='#f1c689';
            c.globalAlpha=.78;
            c.beginPath();
            c.moveTo(0,10);c.bezierCurveTo(0,1.8,1.8,0,10,0);
            c.bezierCurveTo(1.8,0,0,-1.8,0,-10);
            c.bezierCurveTo(0,-1.8,-1.8,0,-10,0);
            c.bezierCurveTo(-1.8,0,0,1.8,0,10);c.fill();
            for(let j=0;j<2;j++){
                c.fillStyle=gradient(c,10,0,156,0,[[0,'#e0ad719a'],[1,'#a4774700']]);
                c.fillRect(11,-.5,150,1.12);
                c.transform(0,1,1,0,0,0);
            }
            c.restore();
        }
    }
    function lettering(c,images,w,h,title,split) {
        const u=min(w,h),tall=h>w*1.26;
        const x=split?w*.5-min(w*.191,.82*h):w*.5;
        const center=split?.383:tall?.216:.119;
        const logo=split?min(h*1.5,w*.382):tall?u*1.18:u;
        const d=logo*.119,gap=logo*.021,length=logo*.397;
        const left=x-(d+length+gap)*.5;
        const bar=h*center;
        c.save();
        c.shadowColor='#030203f5';
        c.shadowBlur=.018*u;
        c.shadowOffsetY=.006*u;
        c.drawImage(images.mark,left,bar-d*.5,d,d);
        c.drawImage(images.name,left+d+gap,bar-length*.0625,length,length*.125);
        const y=h*(split?.61:tall?.747:w<=h?.816:.823);
        let size=u*(split?.129:.093);
        c.textAlign='center';
        c.textBaseline='alphabetic';
        c.font='550 '+size+'px Cinzel';
        let metrics=c.measureText(title);
        const room=split?min(w*.412,h*1.535):min(w*.812,h*.856);
        if(metrics.width>room){
            size*=room/metrics.width;
            c.font='550 '+size+'px Cinzel';
            metrics=c.measureText(title);
        }
        c.fillStyle=gradient(c,x,y-size*.45,x,y+size*.49,[[0,'#f7d9a0'],[.46,'#fff7e6'],[1,'#ffe5b6']]);
        c.fillText(title,x,y+.5*(metrics.actualBoundingBoxAscent-metrics.actualBoundingBoxDescent));
        const stem=h*(split?.775:tall?.814:w<=h?.907:.921);
        const half=u*(split?.364:.241),r=u*(split?.042:.027);
        c.fillStyle=gradient(c,x-half,stem,x+half,stem,[[0,'#d2833200'],[.45,'#fcda93'],[.55,'#fcda93'],[1,'#d2833200']]);
        c.fillRect(x-half,stem,half-1.66*r,u*.0023);
        c.fillRect(x+1.66*r,stem,half-1.66*r,u*.0023);
        c.drawImage(images.needle,x-r,stem-r,2*r,2*r);
        c.restore();
    }
    function paint(canvas,images,id,w,h,caption=true) {
        const scene=scenes[id];
        if(!scene||![w,h].every(n=>Number.isInteger(n)&&n>0&&n<=16384)||w*h>67108864)throw Error('Choose dimensions from 1 to 16,384 px, up to 64 megapixels.');
        canvas.width=w;canvas.height=h;
        const c=canvas.getContext('2d',{alpha:false});
        c.imageSmoothingQuality='high';
        const poster=caption&&min(w,h)>=136;
        const split=poster&&w/h>2.35;
        chamber(c,images,id,w,h,poster,split);
        if(min(w,h)>=200)specks(c,w,h,id);
        if(id==='polaris')specimen(c,images.card,w,h,poster,split);
        if(poster){
            if(min(w,h)>=260)frame(c,w,h);
            lettering(c,images,w,h,scene.title,split);
        }
        return canvas;
    }
    window.PolarisPress={load,paint,sources,scenes};
})();
