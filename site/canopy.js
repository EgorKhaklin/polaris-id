// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// West tower spruce. A cubic spine per bough, branchlets at alternating
// nodes, a layer of settling snow and individual radial needles underneath.
(() => {
    'use strict';
    const {sin,cos,PI,hypot,min,max}=Math;
    const tau=2*PI;
    const add=(a,b)=>[a[0]+b[0],a[1]+b[1],a[2]+b[2]];
    const sub=(a,b)=>[a[0]-b[0],a[1]-b[1],a[2]-b[2]];
    const scale=(a,r)=>[a[0]*r,a[1]*r,a[2]*r];
    const unit=a=>scale(a,1/(hypot(...a)||1));
    const cross=(a,b)=>[a[1]*b[2]-a[2]*b[1],a[2]*b[0]-a[0]*b[2],a[0]*b[1]-a[1]*b[0]];
    const mix=(a,b,t)=>add(a,scale(sub(b,a),t));
    function grow() {
        let seed=0x572589;
        const random=()=>((seed=Math.imul(seed,1664525)+1013904223|0)>>>0)/4294967296;
        const noise=()=>random()-.5;
        const up=[0,-.76,.65];
        const data=new Float32Array(10*465000);
        let size=0;
        function put({p,load,phase},normal,raw,type){
            const offset=size;
            data[offset]=p[0];data[offset+1]=p[1];data[offset+2]=p[2];
            data[offset+3]=normal[0];data[offset+4]=normal[1];data[offset+5]=normal[2];
            data[offset+6]=load;data[offset+7]=phase;
            data[offset+8]=raw;data[offset+9]=type;
            size+=10;
        }
        function tri(a,b,c,id){
            put(a[0],a[1],a[2],id);put(b[0],b[1],b[2],id);put(c[0],c[1],c[2],id);
        }
        function cubic([a,b,c,d],s) {
            return mix(mix(mix(a,b,s),mix(b,c,s),s),mix(mix(b,c,s),mix(c,d,s),s),s);
        }
        function limb(parent,controls,length,radius,load,phase,cover,scaleFactor=1){
            const points=[parent.p,...controls];
            const profile=[];
            const k=radius>3?9:6;
            const wave=random()*6;
            const mag=1.25*scaleFactor;
            const section=(node,xv,yv,d,powder,step)=>{
                const ring=[];
                for(let i=0;i<k;i++) {
                    const a=(i/k-.25)*tau;
                    const angular=add(scale(xv,sin(a)),scale(yv,cos(a)));
                    const snow=max(0,cos(a)+.43+noise()*.17)*powder;
                    const breadth=.88+noise()*.21+snow*1.23;
                    const p=add(node.p,scale(angular,breadth*d));
                    const base={p,load:node.load,phase:node.phase};
                    ring.push([base,angular,min(1,snow*(1.2+.25*cos(step*4+a)))]);
                }
                return ring;
            };
            let previous;
            for(let i=0;i<=length;i++){
                const u=i/length;
                const p=cubic(points,u);
                const tangent=unit(sub(cubic(points,u+.01),cubic(points,u-.01)));
                const xv=unit(cross(up,tangent)),yv=unit(cross(tangent,xv));
                const jitter=sin(u*PI);
                const node={
                    p:add(p,[mag*noise()*jitter,mag*noise()*jitter,mag*noise()*jitter]),
                    load:parent.load+load*u*u,
                    phase:parent.phase+(phase-parent.phase)*u
                };
                const radiusAt=radius*(1.02-.91*u)*(.91+.13*sin(u*wave*3.2)+random()*.19);
                const powder=cover*(.68+.28*cos(u*17+wave)+random()*.34);
                const ring=section(node,xv,yv,radiusAt,powder,i);
                if(previous)for(let k1=0;k1<k;k1++){
                    const j=(k1+1)%k;
                    tri(previous[k1],previous[j],ring[k1],0);
                    tri(previous[j],ring[j],ring[k1],0);
                }
                profile.push({...node,xv,yv,tangent,radius:radiusAt});
                previous=ring;
            }
            return profile;
        }
        function needles(twig,energy,coat) {
            for(let i=0;i<twig.length-1;i++){
                const a=twig[i],b=twig[i+1];
                for(let j=0;j<8;j++){
                    const t=(j+random()*.91)/8;
                    const spin=j*2.39996+i*1.2+noise()*.52;
                    const angle=add(scale(a.xv,sin(spin)),scale(a.yv,cos(spin)));
                    const normal=unit(add(angle,scale(a.tangent,-.36)));
                    const axis=unit(add(add(angle,scale(a.tangent,1.03+random()*.62)),[.11,.39,-.24]));
                    const fence=unit(cross(axis,[0,0,1]));
                    const place=add(mix(a.p,b.p,t),scale(angle,a.radius*.62));
                    const length=energy*(.51+.64*random());
                    const root=a.load+(b.load-a.load)*t;
                    const phase=a.phase+(b.phase-a.phase)*t;
                    const white=coat*max(0,cos(spin)+.35)*(.48+random()*.62);
                    const width=.37+random()*.68;
                    tri([{p:add(place,scale(fence,-width)),load:root,phase},normal,white],
                        [{p:add(place,scale(fence,width)),load:root,phase},angle,white],
                        [{p:add(place,scale(axis,length)),load:root+.061,phase:phase+.17},axis,white*.71],1);
                }
            }
        }
        function planted(path,radius,count,spread,h,thick) {
            const controls=path.map(([x,y,z])=>[836+(x-836)*(1+z/1280),470+(y-470)*(1+z/1280),z]);
            const wave=1.5+random()*4;
            const branch=limb({p:controls[0],load:0,phase:wave},controls.slice(1),48,radius,h,wave+.83,thick);
            for(let i=0;i<count;i++) {
                const s=(.04+.93*i/count);
                const node=branch[Math.floor(s*48)];
                const hand=i%2?-1:1;
                const len=spread*(.44+random()*.81)*(1.25-.863*s);
                const out=unit(add(add(scale(node.tangent,.72+random()*.95),scale(node.xv,hand*(.42+random()*.87))),
                    [noise()*.38,.86+random()*.63,-.25+noise()*.75]));
                const end=add(node.p,add(scale(out,len),[0,len*.224,-len*.083]));
                const cover=thick*(.33+random()*.92);
                const lateral=limb(node,[add(node.p,scale(out,len*.42)),add(mix(node.p,end,.75),[5*noise(),-3,6*noise()]),end],
                    10,radius*(.115+.22*random())*(1.34-.55*s),.17+.29*random(),wave+2.83*s+1.2*noise(),cover);
                needles(lateral,12,cover);
                for(let j=1;j<9;j++){
                    const start=lateral[j];
                    const side=j%2?-1:1;
                    const d=unit(add(add(scale(out,.55),[.14,.72+random(),-.18]),
                        scale(start.xv,side*(.52+random()*.81))));
                    const l=(.45+random()*.66)*(len*.31+8)*(1.31-.078*j);
                    const a=add(start.p,scale(d,l*.35));
                    const b=add(start.p,scale(d,l*.72));
                    const c=add(start.p,add(scale(d,l),[2*noise(),3.19,-3*random()]));
                    const twig=limb(start,[a,b,c],4,1.2+random()*1.5,.23*random()+.13,start.phase+.51,cover*.81,.57);
                    needles(twig,7.8+random()*5,cover*.87);
                }
            }
        }
        planted([[-85,-106,111],[130,-38,95],[253,-28,36],[472,77,32]],10,19,91,.83,.99);
        planted([[66,-110,34],[240,7,-18],[317,120,-6],[453,138,-36]],13,21,116,.95,1.26);
        planted([[-116,-123,70],[68,3,68],[13,148,96],[98,217,66]],14,16,149,.73,.93);
        planted([[-110,-155,-88],[141,15,-67],[177,216,-99],[233,360,-119]],19,24,134,.76,1.21);
        planted([[-207,194,11],[-16,317,0],[31,376,11],[67,457,0]],12,12,94,.96,.87);
        planted([[-217,506,-18],[-28,617,-20],[109,613,-44],[151,677,-71]],10,16,93,.84,1.14);
        planted([[-220,632,-74],[-43,642,-106],[67,726,-94],[98,779,-78]],12,17,132,.9,1.06);
        if(size>data.length)throw Error('Spruce is over capacity.');
        return data.subarray(0,size);
    }
    const vertex=`
        attribute vec3 place,normal;
        attribute vec4 load;
        varying vec3 source,n;
        varying vec2 layer;
        uniform vec4 crop;
        uniform float time;
        void main(){
            // Cantilever compliance runs continuously through each
            // junction. The upper displacement modes lag the first.
            float k=load.x;
            float phase=time-k*.26+place.z*.0017;
            float wave=.53*sin(1.26*phase+.3)+.28*sin(1.73*phase)+.27*sin(2.94*phase);
            float spring=sin(time*3.34+load.y)+.28*cos(time*5.8+load.y);
            vec3 bend=vec3(7.8*wave+1.71*spring,3.63*wave-.86*spring,2.87*wave);
            vec3 w=place+k*bend;
            vec2 pixel=(w.xy-vec2(836.,470.))/(1.+w.z/1280.)+vec2(836.,470.);
            vec2 uv=(pixel-crop.zw)/crop.xy;
            gl_Position=vec4(uv*vec2(2.,-2.)+vec2(-1.,1.),w.z/440.,1.);
            n=normal;
            layer=load.zw;
            source=place;
        }`;
    const fragment=`
        precision highp float;
        varying vec3 source,n;
        varying vec2 layer;
        uniform sampler2D air;
        void main(){
            vec3 N=normalize(n);
            vec3 L=normalize(vec3(.59,-.53,.93));
            float detail=texture2D(air,source.xy*.0036+source.z*.0009).r;
            float f=texture2D(air,source.zy*.0017).r;
            float crust=smoothstep(.247,.68,layer.x+.31*(detail-.5)+.28*(f-.5));
            float exposed=clamp(dot(N,L)*.91+.18,0.,1.);
            vec3 base=mix(vec3(.022,.027,.031),vec3(.012,.021,.026),layer.y);
            vec3 cold=vec3(.413,.598,.838);
            float border=pow(max(0.,1.-abs(N.z)),3.);
            float crystal=pow(detail,8.)*.5;
            vec3 silver=cold*(.125+.47*exposed+.91*border*exposed+crystal);
            vec3 ice=silver*(.58+.29*detail+.24*f);
            vec3 leaf=base*(.56+.32*exposed+.68*detail)+cold*.12*border*exposed;
            float shade=clamp(.63+source.x*.0011,.46,1.);
            gl_FragColor=vec4(mix(leaf,ice,crust)*shade,1.);
        }`;
    window.polarisBoughs=gl=>{
        const {mesh,program}=window.PolarisGL;
        const {object,u}=program(gl,vertex,fragment,'Spruce');
        const branches=mesh(gl,object,grow(),{place:3,normal:3,load:4});
        gl.uniform1i(u.air,2);
        return (t,crop)=>{
            gl.useProgram(object);
            gl.uniform4fv(u.crop,crop);
            gl.uniform1f(u.time,t);
            branches.bind();
            gl.enable(gl.DEPTH_TEST);
            gl.clear(gl.DEPTH_BUFFER_BIT);
            gl.drawArrays(gl.TRIANGLES,0,branches.count);
            gl.disable(gl.DEPTH_TEST);
        };
    };
})();
