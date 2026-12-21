// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Draw the gold Polaris sun on dark enamel. Maskable artwork leaves a
// clear rim. The smallest tab icons have fewer, wider rays at pixel scale.
'use strict';
const path=require('node:path');
const fs=require('node:fs');
const site=path.resolve(process.env.POLARIS_SITE||path.join(__dirname,'../../site'));
const sizes=[16,32,48,64,96,120,152,167,180,192,256,512];
function container(pngs) {
    const header=Buffer.alloc(6+16*pngs.length);
    header.writeUInt16LE(1,2);
    header.writeUInt16LE(pngs.length,4);
    let end=header.length;
    pngs.forEach(([size,bytes],index)=>{
        const p=6+index*16;
        header[p]=header[p+1]=size;
        header.writeUInt16LE(1,p+4);
        header.writeUInt16LE(32,p+6);
        header.writeUInt32LE(bytes.length,p+8);
        header.writeUInt32LE(end,p+12);
        end+=bytes.length;
    });
    return Buffer.concat([header,...pngs.map(([,png])=>png)]);
}
async function die([src,n,masked]) {
    const image=new Image();
    image.src=src;
    await image.decode();
    const canvas=document.createElement('canvas');
    const scale=n<128?8:n<=512?4:n<=1024?2:1;
    canvas.width=canvas.height=n*scale;
    const ctx=canvas.getContext('2d');
    const unit=n*scale/1024;
    ctx.translate(512*unit,512*unit);
    ctx.scale(unit,unit);
    const tau=Math.PI*2;
    const alloy=(stops)=>{
        const g=ctx.createLinearGradient(-300,-430,330,445);
        stops.forEach(([stop,tone])=>g.addColorStop(stop,tone));
        return g;
    };
    const enamel=alloy([[0,'#141e2e'],[.56,'#090a10'],[1,'#1a0e0a']]);
    const leaf=alloy([[0,'#b67533'],[.23,'#f7d48d'],[.44,'#fff5cf'],[.56,'#d9a65d'],[.76,'#ffe5aa'],[1,'#a46129']]);
    const ink=n<=32?'#ffe4a3':leaf;
    ctx.fillStyle=enamel;
    ctx.fillRect(-512,-512,1024,1024);
    const aura=ctx.createRadialGradient(0,-37,90,0,0,508);
    aura.addColorStop(0,'#ba774246');aura.addColorStop(1,'#4b372309');
    ctx.fillStyle=aura;ctx.fillRect(-512,-512,1024,1024);
    const radius=masked?348:n>=96?384:467;
    if(n>=96){
        ctx.save();
        ctx.strokeStyle=leaf;
        ctx.globalAlpha=.61;
        ctx.lineWidth=n>=180?3.4:6;
        const arc=(r)=>{
            ctx.beginPath();ctx.arc(0,0,r,0,tau);ctx.stroke();
        };
        arc(radius+43);
        if(n>=180)arc(radius+72);
        ctx.beginPath();
        for(let k=0;k<96;k++) {
            if(n<180&&k%4)continue;
            const h=k%12===0?41:k%4===0?22:9;
            ctx.moveTo(0,radius+46);ctx.lineTo(0,radius+46+h);
            ctx.rotate(tau/96*(n<180?4:1));
        }
        ctx.stroke();
        ctx.globalAlpha=.25;arc(radius*.71);
        ctx.restore();
    }
    if(n<48){
        const rays=n===16?8:16;
        ctx.fillStyle=ink;
        for(let i=0;i<rays;i++){
            ctx.beginPath();
            ctx.moveTo(-210/rays*3.5,180);
            ctx.lineTo(0,i%2?378:485);
            ctx.lineTo(210/rays*3.5,180);
            ctx.fill();ctx.rotate(tau/rays);
        }
        ctx.beginPath();ctx.arc(0,0,n===16?157:148,0,tau);ctx.fill();
    }else{
        // The actual silhouette, using the same master as the live card.
        ctx.save();
        ctx.globalCompositeOperation='destination-out';
        ctx.drawImage(image,-radius,-radius,2*radius,2*radius);
        ctx.globalCompositeOperation='destination-over';
        ctx.fillStyle=ink;ctx.fillRect(-512,-512,1024,1024);
        ctx.restore();
    }
    const output=document.createElement('canvas');
    output.width=output.height=n;
    const c=output.getContext('2d');
    c.imageSmoothingQuality='high';
    c.drawImage(canvas,0,0,n,n);
    return output.toDataURL('image/png').split(',')[1];
}
async function icons(chromium,output=site,full=false) {
    fs.mkdirSync(output,{recursive:true});
    const browser=await chromium.launch({channel:process.env.CHROME_CHANNEL||'chrome',
        headless:true,args:['--disable-background-networking']});
    try {
        const page=await browser.newPage();
        const stamp='data:image/webp;base64,'+fs.readFileSync(path.join(site,'mark.webp')).toString('base64');
        const entries=[];
        for(const masked of [false,true]) {
            const steps=full?require("./editions.json")[masked?"Maskable":"Icons"]:masked?[192,512]:sizes;
            for(const n of steps){
                const data=Buffer.from(await page.evaluate(die,[stamp,n,masked]),'base64');
                if(!masked&&[16,32,48].includes(n))entries.push([n,data]);
                const prefix=masked?'icon-maskable-':'icon-';
                fs.writeFileSync(path.join(output,prefix+n+'.png'),data);
            }
        }
        fs.writeFileSync(path.join(output,'favicon.ico'),container(entries));
    } finally {await browser.close();}
}
module.exports=icons;
module.exports.die=die;
if(require.main===module)icons(require('playwright').chromium,process.argv[2],process.argv.includes("--all"))
    .catch(error=>{console.error(error);process.exitCode=1;});
