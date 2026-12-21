// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Each view is projected back onto its original stone in the compositor.
// Export a small set of views for the interactive backup and a dense
// sequence for the moving camera in the film.
'use strict';
const fs=require('node:fs'),path=require('node:path');
const set=path.resolve(process.env.POLARIS_SET);
const site=path.resolve(process.env.POLARIS_SITE||path.join(__dirname,'../../../site'));
const flight=require(path.join(site,'flight.js'));
// Sample the gait itself, including step-up, sway and weight transfer.
const window={polarisFlight:flight};
require('node:vm').runInNewContext(fs.readFileSync(path.join(site,'stride.js'),'utf8'),{window});
const stride=window.polarisStride;
const {atan,atan2,tan,sin,cos,PI}=Math;
const mix=(a,b,t)=>a+(b-a)*t;
const clamp=x=>Math.max(0,Math.min(1,x));
const smooth=x=>clamp(x)**2*(3-2*clamp(x));
function camera(time,w,h) {
    const s=Math.max(0,time-flight.lead);
    const moving=flight.rig(s,stride.sample(s).phase);
    const [x,y,z]=s>0?moving.eye:flight.position(time);
    const {high:crown,floor,pan:bearing}=flight.aim([x,y,z],time);
    const entrance=flight.follow((time-15.33)/(flight.lead-15.33));
    const a=x,b=-y,c=z;
    const pan=smooth(s/1.46);
    const ground=atan((y-223)/(840-z));
    const angle=mix((ground+crown)*.491,.121,entrance)-.204*moving.lookDown-.129*moving.hands;
    const theta=mix(-bearing,-.079,pan);
    // Overscan both bell towers and the far end of the north transept.
    const half=mix(Math.max(.984,tan(.5*(crown-ground))*w/h+.169),.984,entrance)+pan*.091;
    const d=1666.;
    return {time,eye:[a,c,b],look:[a+d*sin(theta),c+d*cos(theta),b+d*tan(angle)],fov:atan(half)*360/PI};
}
function setup(stage) {
    const contact=stage==='proof';
    const master=stage==='film';
    const size=contact?[1344,1200]:master?[3120,2592]:[2544,2112];
    // Preserve the shutter centre for every exposed frame. Sparse views
    // of the parapet and the glass cause doubled edges on a moving dolly.
    const rate=60, first=304, last=1840;
    const times=master?Array.from({length:last-first+1},(_,i)=>(first+i)/rate):
        [5.2,8.54,11.88,13.54,15.15,16.61,17.93,19.31,20.57,21.9,23.13,24.2,25.34,26.27,26.97,27.43,27.92,28.35];
    const frames=times.map(t=>camera(t,...size));
    // Sample both sides of the approach on the moving axis. Keep
    // the plate format uniform through the first-person transition.
    for(const t of [28.78,29.24,29.59,29.84,30.08,30.38,30.67]){
        if(!master)frames.push(camera(t,...size));
    }
    const coverage=frames.length;
    if(stage==='sculpt'){
        frames.push(
            {time:28.61,eye:[-200,149,165],look:[-587,832,452],fov:55},
            {time:28.62,eye:[-5991,-1227,1641],look:[-1227,2664,2191],fov:81},
            {time:28.63,eye:[-1459,-223,491],look:[-1134,533,956],fov:43},
            {time:28.64,eye:[781,-221,2035],look:[32,882,2302],fov:72});
    }
    for(const frame of frames){
        frame.leaves=Array.from(window.polarisHinges(frame.time-flight.lead-5.2));
    }
    return {size,frames,coverage,rate:master?rate:0,moon:flight.moon,samples:contact?2:master?6:8,
        door:flight.door,continuous:true,exposure:-.26,bloom:.048};
}
if(require.main===module) {
    const spec=setup(process.argv[2]);
    const output=path.join(set,'camera','lens.json');
    fs.writeFileSync(output,JSON.stringify(spec,null,2)+'\n');
    console.log(output,spec.size,spec.frames.length);
}
module.exports=setup;
