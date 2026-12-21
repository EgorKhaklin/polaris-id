// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Sample the same joints and camera paths as the negative. All distances
// are world centimetres. Positive local Y points towards the paving.
'use strict';
const fs=require('node:fs'),path=require('node:path');
const site=process.env.POLARIS_SITE||path.resolve(__dirname,'../../../site');
const flight=require(path.join(site,'flight.js'));
global.window={polarisFlight:flight};
require(path.join(site,'stride.js'));
const {polarisHinges,polarisStride}=window;
const {abs,cos,sin,max,min,hypot}=Math;
const read=name=>fs.readFileSync(path.join(site,'cathedral',name+'.bin'));
function model(name) {
    const data=read(name);
    let start=12+16*data.readUInt32LE(8);
    return Array.from({length:data.readUInt32LE(0)},(_,i)=>{
        const off=start+i*10;
        return [data.readInt16LE(off)/16,data.readInt16LE(off+2)/16,data.readInt16LE(off+4)/16,data[off+9]];
    });
}
const panel=model('gate');
const margin={};
const records=[];
function distance(label,cm,t,detail='') {
    if(!Number.isFinite(cm)) throw Error('Nonfinite '+label);
    if(!margin[label]||cm<margin[label].cm)margin[label]={cm,t,detail};
}
function probe(t,eye,label,r) {
    records.push([t,eye[0],eye[2],-eye[1],r,label]);
}
const hz=240;
const camera=(t,narrow)=>{
    const s=t-flight.lead;
    const shot=flight.rig(max(0,s),polarisStride.sample(s).phase,narrow);
    return s<=0 ? flight.position(t,shot.eye[0]) : shot.eye;
};
for(let k=0;k<=Math.round((flight.lead+7.4)*hz);k++) {
    const t=k/hz,s=t-flight.lead;
    const wide=camera(t,false),thin=camera(t,true);
    probe(t,wide,1,5);probe(t,thin,2,5);
    if(s>=-polarisStride.runIn&&s<4.52) {
        const {body,feet}=polarisStride.sample(s);
        for(const h of [51,93,129,157])probe(t,[body[0],body[1]-h,body[2]],3,h==157?17:24);
        for(const a of [0,8]) {
            probe(t,feet.slice(a+4,a+7),4,7);
            probe(t,feet.slice(a,a+3),5,5.1);
        }
    }
    if(s<5.18)continue;
    const hinges=polarisHinges(s-5.2);
    for(let side=0;side<2;side++){
        const theta=hinges[side],ring=hinges[side+2],c=cos(ring),b=sin(ring);
        const sign=2*side-1;
        if(theta>0 && flight.sealOpacity(s-5.2)>0)throw Error('Owl visible after the latch at '+t);
        let middle=1e4,outer=1e4,base=1e4,eye=1e4,depth=1e4;
        for(const v of panel) {
            let [x,y,z,kind]=v;
            if(kind===4) {
                const u=y-.76,w=z+4.1;
                y=.76+u*c+w*b;z=-4.1-u*b+w*c;
            }
            const [a,h,d]=flight.leaf(sign*max(.018,x),y,z,theta);
            middle=min(middle,a*sign);
            outer=min(outer,125.5-abs(a));
            base=min(base,120-h);
            depth=min(depth,h+186);
            eye=min(eye,(wide[0]-a)**2+(wide[1]-h)**2+(wide[2]-d)**2);
        }
        distance('leaf to midplane',middle,t,side);
        distance('leaf to stone reveal',outer,t,side);
        distance('leaf to sill',base,t,side);
        distance('leaf to head',depth,t,side);
        distance('eye to leaf vertex',Math.sqrt(eye),t,side);
    }
}
const cloth=require(path.join(site,'mantle.js'));
const lamps=[[-372,364,81],[-181,542,70],[-176,738,62],[176,738,58],[181,542,74],[372,364,81]];
const clothMargins=new Map();
for(const name of ['mantle','cape','cowl']){
    const packed=read(name);
    const data=cloth.decode(packed.buffer.slice(packed.byteOffset,packed.byteOffset+packed.byteLength));
    const mesh=new Float32Array(data.size);
    for(let i=-polarisStride.runIn*hz;i<4.52*hz;i++) {
        const t=i/hz,{body:[x,y,z]}=polarisStride.sample(t);
        cloth.interpolate(data,mesh,t);
        for(const [lx,lz,h] of lamps){
            if(abs(x-lx)>158||abs(z-lz)>170)continue;
            const scale=h/76;
            for(let j=0;j<data.size;j+=3){
                const high=165-y-mesh[j+1];
                if(high>h+19)continue;
                const radius=hypot(mesh[j]+x-lx,mesh[j+2]+z-lz);
                const d=min(max(radius-15.62*scale,high-56.9*scale),
                            max(radius-7.5*scale,high-h));
                if(!clothMargins.has(lx)||clothMargins.get(lx).d>d)
                    clothMargins.set(lx,{name,t,d});
            }
        }
    }
}
for(const [x,test] of clothMargins)distance('cloth to '+x,test.d,test.t,test.name);
for(const [key,value] of Object.entries(margin)) {
    console.log(key, value.cm.toFixed(4),'cm',value.t.toFixed(4),'s');
    if(!(value.cm>0))process.exitCode=1;
}
const output=process.env.POLARIS_SET;
if(output)fs.writeFileSync(path.join(output,'camera','sweep.bin'),Buffer.from(new Float64Array(records.flat()).buffer));
console.log(panel.length,'vertices per leaf,',records.length,'capsule samples at',hz,'Hz');
