// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A full glazier's sheet. Each cell belongs to one light in the church.
// Keep the lead and the silver stain in the same texture coordinates.
'use strict';
const fs=require('node:fs');
const path=require('node:path');

function clerestory(start){
    const canvas=document.createElement('canvas');
    canvas.width=canvas.height=4096;
    const c=canvas.getContext('2d',{willReadFrequently:true});
    const {sin,cos,PI,floor}=Math;
    const tau=2*PI;
    // Stained jewels, oxidised lead, grisaille, two strengths of silver stain.
    const palette=['#270e1a','#401620','#68251e','#aa4521','#5d4230','#a45e21',
        '#e09e53','#f0c477','#fae5a1','#efdcbc','#dad5bd','#a5a67b',
        '#2b4e50','#1d343c','#13223a','#2c4261','#485171','#3e2632','#9b7764'];
    const colours=new Set();
    function cut(j){
        let value=Math.imul(j+start+173,2654435761);
        const random=()=>((value=Math.imul(value,1664525)+1013904223)>>>0)/4294967296;
        const n=(k)=>floor(k*random());
        c.save();
        c.scale(4096/(24*160),1);
        c.translate((j%24)*160,floor(j/24)*512);
        c.beginPath();
        c.rect(0,0,160,512);
        c.clip();
        c.lineJoin='round';
        c.lineCap='round';
        const glass=()=>palette[[0,1,2,3,4,5,6,7,10,11,12,13,14,15,16,17][n(16)]];
        const border=palette[4+n(4)];
        const ground=glass();
        const tint=glass();
        const sun=palette[6+n(5)];
        const height=85+n(44);
        const step=4+n(4);
        const phase=random()*tau;
        c.fillStyle=ground;
        c.fillRect(0,0,160,512);
        function paint(fill,edge='#140e0a',weight=2.24) {
            if(fill) { c.fillStyle=fill;c.fill(); }
            c.lineWidth=weight;
            c.strokeStyle=edge;
            c.stroke();
        }
        function line(x,z,r,y,shade,weight) {
            c.beginPath();c.moveTo(x,z);c.lineTo(r,y);paint(null,shade,weight);
        }
        function round(x,y,r,col,edge,w){
            c.beginPath();c.arc(x,y,r,0,tau);paint(col,edge,w);
        }
        function seal(x,z,r,p,angle,ink){
            c.save();c.translate(x,z);c.rotate(angle);
            round(0,0,r,ink);
            round(0,0,.89*r,glass(),border,r*.048);
            for(let k=0;k<p;k++){
                c.rotate(tau/p);
                c.beginPath();c.moveTo(0,0);
                c.bezierCurveTo(.37*r,-.29*r,.65*r,-.34*r,.81*r,0);
                c.bezierCurveTo(.65*r,.34*r,.37*r,.29*r,0,0);
                paint(k%2===0?sun:palette[4+n(5)],'#1e130c',r*.076);
                line(.18*r,0,.63*r,0,border,.048*r);
            }
            round(0,0,r*.141,sun,'#42230e',r*.085);
            c.restore();
        }
        const pitch=18+random()*21;
        for(let y=-62;y<521;y+=pitch) {
            for(let x=-43;x<201;x+=pitch*2) {
                const dx=x+random()*4;
                c.beginPath();c.moveTo(dx,y-pitch);
                c.lineTo(x+pitch,y);c.lineTo(dx,y+pitch);c.lineTo(x-pitch,y);
                c.closePath();paint(random()>.77?glass():tint);
            }
        }
        const repeat=3+n(3);
        for(let i=0;i<repeat;i++){
            const y=157+i*(317/(repeat-1));
            const radius=27+random()*24;
            for(const edge of [-1,1]){
                c.beginPath();
                c.moveTo(80,y-height*.68);
                c.bezierCurveTo(80+edge*74,y-height*.26,80+edge*74,y+height*.27,80,y+height*.68);
                paint(null,'#180f0a',7.4);
                paint(null,border,3.4);
                round(80+edge*53.,y,3+n(5),sun);
            }
            seal(80,y,radius,step+(i%2),phase+i*tau/step,i%2?tint:ground);
        }
        // Lead follows the stone shoulders on both sides. Vary the width
        // of the painted vine and let the knots close where the arcs meet.
        for(const sign of [-1,1]){
            const edge=t=>[80+sign*(70-70*t*t),124-118*t];
            for(const w of [15,9,3.6]) {
                const a=w===15?'#100a0a':w===9?border:sun;
                line(80+sign*70,124,80+sign*70,507,a,w);
                c.beginPath();c.moveTo(80+sign*70,124);
                for(let k=0;k<=20;k++)c.lineTo(...edge(k/20));
                paint(null,a,w);
            }
            for(let y=133;y<512;y+=12+n(15))round(80+sign*69,y,5+n(4),glass(),'#301806',1.7);
            for(let k=1;k<=8;k++)round(...edge(k/8),5.41,k%2?border:glass());
        }
        seal(80,78,31+random()*7,step+1,phase,border);
        for(let y=3;y<512;y+=height) {
            line(0,y,160,y,'#100c0a',3.+random()*3);
            line(0,y-2.37,160,y-2.37,'#52372b',.94);
        }
        // Individual firing irregularities, hand-applied grisaille
        // and glass bubbles. Static in the light, never camera noise.
        for(let k=0;k<740;k++){
            c.fillStyle=random()<.46?'rgba(23,11,7,.36)':'rgba(255,224,171,.24)';
            c.beginPath();
            c.ellipse(160*random(),512*random(),.31+random()*2.81,.33+random()*1.48,
                          phase+random()*.97,0,tau);
            c.fill();
        }
        c.restore();
        const sample=c.getImageData(floor(j%24*4096/24),floor(j/24)*512,169,512);
        const block=sample.data;
        const a=1.4+2.6*random(),b=random()*94,d=random()*31;
        const base=.44+.48*random();
        let key=2166136261;
        for(let i=0;i<block.length;i+=4) {
            const x=(i/4)%169,y=floor(i/676);
            const caustic=sin(x*.115+d+sin(y*.067)*a)*.092+cos(y*.067+b+sin(x*.122))*.086;
            const pin=sin(x*.448+b+cos(y*.161))*.084+.142*(random()-.5);
            const gain=(1.04+caustic+pin)*base*(1.+.216*sin(y*.017+d));
            for(let k=0;k<3;k++)block[i+k]=block[i+k]*gain;
            key=Math.imul(key^block[i],16777619);
        }
        if(colours.has(key))throw Error('Duplicate glass');
        colours.add(key);
        c.putImageData(sample,floor(j%24*4096/24),floor(j/24)*512);
    }
    for(let i=0;i<192;i++)cut(i);
    return canvas.toDataURL('image/png').split(',')[1];
}

async function cathedral(chromium,out){
    const browser=await chromium.launch({channel:process.env.CHANNEL||'chrome',headless:true,
        args:['--mute-audio','--disable-background-networking']});
    try{
        const page=await browser.newPage();
        for(const [i,name] of ['Clerestory','NorthLights'].entries()){
            const image=await page.evaluate(clerestory,192*i);
            fs.writeFileSync(path.join(out,'T_'+name+'.png'),Buffer.from(image,'base64'));
        }
        console.log('384 distinct glazings');
    }finally{await browser.close()}
}
if(require.main===module)cathedral(require('playwright').chromium,path.join(process.env.POLARIS_SET,'texture'))
    .catch(error=>{console.error(error);process.exitCode=1});
module.exports=cathedral;
