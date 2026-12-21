// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Unreal renders the stonework from a moving Cine Camera. Reproject each
// exposure onto its original model before changing the gate, focus or time.
// Every rib and pinnacle writes real depth for the snow and the light pass.
(() => {
    'use strict';
    const {program,texture,photograph}=window.PolarisGL;
    const holders=`
        // Mounts for the two pairs of buttress lanterns and the outer
        // aisle. The origin is the hinge, 25 cm above the flame.
        vec3 pivot(vec3 p) {
            float a=abs(p.x);
            float side=sign(p.x);
            if(a>643.)return vec3(712.*side,-171.,1043.);
            return vec3((a>459.?570.:347.)*side,-10.,775.);
        }
        vec2 swing(vec3 point,float seconds){
            // Steady-state response of a damped pendulum to the same
            // three gusts as the trees. Gravity and the inertia of the
            // bronze filter high-frequency flutter out of the motion.
            float t=seconds+.0035*point.x-.0027*point.z+.0014*point.y;
            vec2 response=vec2(sin(1.64*t+.31-.126),cos(.74*t-1.86-.064))*.0111;
            response+=vec2(sin(2.567*t+1.8-.202),sin(1.64*t+.31-.126))*.0063;
            response+=vec2(cos(.74*t-1.86-.064),sin(4.13*t-.456))*.0047;
            return response-vec2(.014,.002);
        }
        vec3 hinge(vec3 d,vec2 angle){
            float h=d.y*(1.-.5*dot(angle,angle))-dot(d.xz,angle);
            d.xz+=d.y*angle;
            d.y=h;
            return d;
        }
        varying vec4 fitting;
    `;
    const vertex=`${holders}
        attribute vec3 coordinate;
        uniform mat3 basisA,basisB;
        uniform vec3 originA,originB,datum,units;
        varying vec3 world,filmA,filmB;
        ${window.polarisFlight.course}
        attribute vec4 heart;
        uniform float develop;
        varying vec2 caught;
        vec3 raiseStone(vec3 p){
            caught=vec2(0.);
            if(develop>3.74)return p;
            vec3 centre=heart.xyz*units+datum;
            float seed=fract(dot(heart.xyz,vec3(.00921,.00527,.00138)));
            float key=fract(seed*42.81+centre.z*.004);
            float scale=heart.w<0.?mod(-heart.w,256.):heart.w;
            float mass=smoothstep(39.,177.,scale);
            float t=develop-arrival(centre,0.)+.151*(seed-.5)+.29*mass;
            // Develop the backing first. Each dressed stone takes shape
            // inside its own bounding box, leaving the reveals, carved
            // niches and their neighbouring courses undisturbed.
            float seat=smoothstep(-1.03-key*.29,-.29,t);
            float reach=smoothstep(-1.26-.28*key,-.38+.09*seed,t);
            float shape=(1.-seat)*(1.-mass);
            vec3 cut=vec3(.49,.87,.32)*shape;
            caught=vec2(.46*shape*reach,exp(-14.*abs(t+.28)));
            return p-(p-centre)*cut;
        }

        void main(){
            world=coordinate*units+datum;
            filmA=basisA*(world-originA);
            filmB=basisB*(world-originB);
            fitting=vec4(0.);
            if(heart.w<0.) {
                vec3 mount=pivot(world);
                vec3 d=world-mount;
                fitting=vec4(d,floor(-heart.w/256.));
                if(abs(d.z)<11. && d.y>1.3)
                    world=mount+hinge(d,swing(mount,time));
            }
            gl_Position=project(raiseStone(world));
        }
    `;
    // The same UE exposure lights the towers, carved entrance, oak and
    // pavement. Apply one grade in the film's colour space. Animate the
    // practical sources around this base, keeping the cast shadows.
    const light=`
        uniform sampler2D early,late;
        uniform float amount;
        uniform vec2 referenceZ;
        vec3 pane(vec3 q) {
            vec2 uv=.5+q.xy/max(.01,q.z);
            vec2 edge=min(uv,1.-uv);
            return vec3(uv,smoothstep(.0,.017,min(edge.x,edge.y))*step(2.,q.z));
        }
        vec4 imageAt(vec3 filmA,vec3 filmB) {
            vec3 a=pane(filmA),b=pane(filmB);
            vec2 pair=vec2(1.-amount,amount)*vec2(a.z,b.z);
            vec4 e=texture2D(early,a.xy);
            vec4 l=texture2D(late,b.xy);
            // Visibility must agree with the surface in each exposure.
            // A bright far lancet cannot leak through a nearer column and
            // the lantern cannot leave a second silhouette in the snow.
            if(referenceZ.x>0.) {
                vec2 d=max(vec2(.1),vec2(filmA.z,filmB.z));
                vec2 depth=clamp(162.+66.*log2(d/referenceZ),4.,254.);
                vec2 gap=abs(255.*vec2(e.a,l.a)-depth);
                pair*=1.-smoothstep(vec2(1.25),vec2(3.23),gap);
            }
            vec3 c=e.rgb*pair.x+l.rgb*pair.y;
            float confidence=pair.x+pair.y;
            c/=max(.0001,confidence);
            return vec4(c,smoothstep(.0,.43,confidence));
        }
        vec3 night(vec3 c,vec3 world,float glazing) {
            // Light moving across the face follows the same cloud cover
            // as the snow. The windows have a warmer, independent pulse.
            float glass=glazing*smoothstep(.047,.294,c.r-c.b)*smoothstep(.142,.574,c.r);
            float bay=floor(world.x/36.)+11.*floor(-world.y/71.);
            float vapour=noise(world.xy*.005+vec2(.107,-.06)*time);
            float shaft=sin(.0024*world.x-.0028*world.y-.004*world.z+time*.22);
            float key=.626+.356*moonLux.x+.031*shaft+.087*(vapour-.5);
            vec3 dark=c*key*vec3(.663,.739,.868);
            dark+=vec3(.004,.008,.017)*(.633+.513*key);
            float oscillation=1.+.026*sin(time*2.12+bay)+.041*sin(time*.917+bay*.43);
            vec3 hue=c*vec3(.879,.806,.717)*oscillation;
            vec3 result=mix(dark,hue,glass);
            float age=smoothstep(715.,1576.,world.z);
            result=mix(result,result*vec3(.61,.687,.829)+vec3(.027,.035,.05),age*.42);
            return result;
        }
    `;
    const receiving=light+`
        uniform mat3 basisA,basisB;
        uniform vec3 originA,originB;
        vec4 incident(vec3 p) {
            vec4 lit=imageAt(basisA*(p-originA),basisB*(p-originB));
            vec3 dusk=night(lit.rgb,p,0.);
            // The amber part of an exposure comes from a lamp. Its
            // spectrum is independent of the moving clouds.
            float pool=smoothstep(.027,.31,lit.r-lit.b);
            return vec4(mix(dusk,lit.rgb*vec3(.883,.817,.762),pool),lit.a);
        }
    `;
    const supported=gl=>gl.getParameter(gl.MAX_TEXTURE_IMAGE_UNITS)>=10;
    const fragment=`${holders}
        uniform sampler2D ashlar;
        ${light}
        varying vec2 caught;
        varying vec3 world,filmA,filmB;
        vec3 brass(vec3 point,vec3 n) {
            vec3 mount=pivot(point);
            vec3 d=fitting.xyz;
            float skin=fitting.w;
            float side=sign(point.x);
            float cluster=step(459.,abs(point.x));
            float seed=2.11*side+cluster*.37;
            float fire=firelight(seed);
            vec3 viewer=normalize(eye-point);
            vec3 D=vec3(-.49+.37*windAt(mount,time),24.7-.9*fire,.14)-d;
            vec3 sun=normalize(vec3(-.42,-1.,.56));
            vec3 coat=reflect(-viewer,n);
            float fall=1./(1.+.014*dot(D,D));
            float spill=fire*fall;
            vec2 mark=vec2(d.x+.71*d.z,d.y+.34*d.z);
            float speckle=noise(mark*3.72);
            float etch=noise(mark*.82)+.16*speckle;
            float edge=pow(max(0.,1.-abs(dot(n,viewer))),3.);
            float lobe=pow(max(0.,dot(coat,sun)),9.);
            if(skin>3.5) {
                // The eye sees the taper through a warm, rippled pane.
                vec3 flame=D-viewer*dot(viewer,D);
                float r=dot(flame*vec3(.79,.266,.79),flame);
                float wick=exp(-r*.37);
                float fit=smoothstep(16.,20.,d.y)*(1.-smoothstep(31.,35.,d.y));
                vec3 glass=vec3(.334,.156,.051)*(.63+.46*etch);
                glass+=vec3(1.,.579,.189)*(.193+.41*exp(-r*.046)+.32*wick)*fire;
                glass+=vec3(.291,.342,.439)*wick;
                float ref=pow(max(0.,dot(coat,sun)),13.);
                glass+=silver*moonLux.x*(.27*edge+.45*ref);
                return glass*(.43+.57*fit);
            }
            float moonlight=.161+.59*max(.0,dot(n,sun));
            if(skin>2.5)return (.291+.121*speckle+.26*moonlight)*moonLux.x*silver+amber*.117*spill;
            float copper=step(1.5,skin);
            vec3 metal=mix(vec3(.028,.027,.031),vec3(.25,.147,.069),copper);
            float wear=.63+.684*etch;
            float broad=max(.0,dot(normalize(D),n));
            float glint=pow(max(.0,dot(normalize(D),coat)),4.7);
            float line=pow(max(0.,-.48*coat.y+.66*coat.z-.34*coat.x),9.);
            vec3 spec=vec3(.047+.217*edge+.46*lobe+.29*line);
            vec3 cold=silver*(metal*moonlight+spec*(.244+.76*copper))*moonLux.x;
            vec3 bounce=amber*(metal*.52+vec3(.127+.73*broad)+vec3(.83)*glint);
            return cold*wear+spill*bounce*(.47+.53*copper)*wear;
        }
        void main() {
            #ifdef WITH_NORMALS
                vec3 N=normalize(cross(dFdx(world),dFdy(world)));
            #endif
            if(fitting.w>.5) {
                #ifndef WITH_NORMALS
                    vec3 N=normalize(fitting.xyz-vec3(0.,24.,.01));
                #endif
                vec3 colour=brass(world,N)+vec3(.14,.22,.32)*caught.x;
                gl_FragColor=vec4(airPath(colour,world),1.);
                return;
            }
            vec4 image=imageAt(filmA,filmB);
            vec2 stone=vec2(world.x+.27*world.z,world.y);
            vec3 under=texture2D(ashlar,fract(stone/279.)).rgb;
            vec3 c=mix(under*silver*.219,image.rgb,image.a);
            vec3 result=night(c,world,1.);
            // Rays through the smaller bracketed lights. Constrain each
            // pool to the return that carries the ironwork.
            float xx=abs(world.x);
            float which=step(459.,xx);
            vec3 mount=pivot(world);
            vec3 lamp=mount+hinge(vec3(0.,26.,0.),swing(mount,time));
            float k=firelight(2.11*sign(world.x)+which*.37);
            vec3 radius=(world-lamp)/vec3(56.,107.,89.);
            float pool=exp(-dot(radius,radius)*1.43);
            float bead=exp(-length(radius*vec3(2.01,1.13,2.82))*6.);
            result+=amber*(pool*.035+bead*.46)*k;
            float edge=smoothstep(788.,1001.,world.z)*(1.-smoothstep(-184.,-9.,world.y));
            float inlay=smoothstep(.21,.48,c.r-c.b);
            float glasswork=exp(-abs(xx-459.)*.014);
            result+=amber*.041*glasswork*inlay*edge*firelight(sign(world.x));
            result+=vec3(.143,.228,.341)*caught.x+vec3(.089,.067,.045)*caught.y;
            gl_FragColor=vec4(airPath(result,world),1.);
        }
    `;
    function parse(gl,bytes) {
        const parts=[],patterns=[];
        const header=new Uint32Array(bytes,0,3);
        const packed=header[0]===0x31544650; // PFT1
        const count=header[packed?1:0];
        let k=packed?12:4;
        if(packed)for(let i=0;i<header[2];i++) {
            const size=new Uint32Array(bytes,k,1)[0];
            patterns.push(new Uint16Array(bytes,k+4,size));
            k=(k+4+2*size+3)&~3;
        }
        function store(target,data) {
            const buffer=gl.createBuffer();
            gl.bindBuffer(target,buffer);
            gl.bufferData(target,data,gl.STATIC_DRAW);
            return buffer;
        }
        for(let i=0;i<count;i++) {
            const [n,m,count]=new Uint32Array(bytes,k,3);
            const box=Array.from(new Float32Array(bytes,k+12,6));
            k+=36;
            const spans=new Uint16Array(bytes,k,count*5);
            const centres=new Int16Array(bytes,k,count*5);
            const pivot=new Int16Array(n*4);
            for(let j=0,first=0;j<count*5;j+=5) {
                const item=centres.subarray(j+1,j+5);
                const last=spans[j];
                for(;first<last;first++) pivot.set(item,first*4);
            }
            const solids=store(gl.ARRAY_BUFFER,pivot);
            k+=count*10;
            const vertices=store(gl.ARRAY_BUFFER,new Int16Array(bytes,k,n*3));
            // The web version shares connectivity only. Restore offsets
            // within this draw, keeping peak scratch memory to one section.
            k+=6*n;
            let faces;
            if(packed) {
                faces=new Uint16Array(m);
                const layout=new Uint16Array(bytes,k,count);
                let offset=0,first=0;
                for(let j=0;j<count;j++){
                    const template=patterns[layout[j]];
                    for(let q=0;q<template.length;q++)faces[offset++]=first+template[q];
                    first=spans[j*5];
                }
                if(offset!==m||first!==n)throw new Error('Incomplete mesh layout');
                k+=2*count;
            } else {
                faces=new Uint16Array(bytes,k,m);
                k+=2*m;
            }
            const indices=store(gl.ELEMENT_ARRAY_BUFFER,faces);
            parts.push({vertices,solids,indices,box,m,centre:box.slice(0,3),units:box.slice(3).map(v=>v/32767)});
            k=(k+3)&~3;
        }
        if (k!==bytes.byteLength)throw new Error('Incomplete west front');
        return parts;
    }
    const norm=v=>v.map(x=>x/Math.hypot(...v));
    function expose(frame,aspect) {
        const axis=([x,y,z])=>[x,-z,y];
        const origin=axis(frame.eye);
        const [x,y,z]=norm(axis(frame.look).map((v,i)=>v-origin[i]));
        const [a,,c]=norm([z,0,-x]);
        const h=.5/Math.tan(frame.fov*Math.PI/360.);
        const v=h*aspect;
        const basis=new Float32Array([a*h,y*c*v,x, 0,(z*a-x*c)*v,y, c*h,-y*a*v,z]);
        return {...frame,basis,origin};
    }
    window.polarisWest=async(gl,projection,air,signal)=>{
        const moving=!!window.polarisStock;
        const read=async(name,as)=>{
            const r=await fetch('cathedral/'+name,{signal});
            if(!r.ok)throw Error('Failed to load '+name);
            return r[as]();
        };
        const [bytes,record]=await Promise.all([read('west.bin','arrayBuffer'),read('plates.json','json')]);
        const parts=parse(gl,bytes);
        const frames=record.frames.map(f=>expose(f,record.aspect));
        function interval(time) {
            if(record.rate && moving) {
                const index=Math.round((time-frames[0].time)*record.rate);
                const at=frames[Math.max(0,Math.min(frames.length-1,index))];
                return [at,at];
            }
            let k=1;
            while(k<frames.length-1 && frames[k].time<time)k++;
            return [frames[k-1],frames[k]];
        }
        const stock=new Set();
        let a,b,mix=0;
        async function ensure(f) {
            if(f.tex)return;
            const photo=await photograph('cathedral/'+f.name,signal);
            if(signal.aborted) {photo.close?.();return;}
            f.tex=texture(gl,photo,4);
            stock.add(f);
        }
        async function prime(time){
            const next=interval(time);
            for(const old of stock) {
                if(next.includes(old)) continue;
                gl.deleteTexture(old.tex);
                old.tex=null;
                stock.delete(old);
            }
            for(const item of next)await ensure(item);
            [a,b]=next;
        }
        // The negative is read in order. The live backup only needs a few
        // key exposures and can be scrubbed or resized without fetching again.
        if(moving) {
            await prime(frames[0].time);
            window.primeWest=prime;
        } else {
            await Promise.all(frames.map(ensure));
        }
        const normals=gl.getExtension('OES_standard_derivatives')?
            '#extension GL_OES_standard_derivatives : enable\n#define WITH_NORMALS\n':'';
        const shader=program(gl,projection+vertex,normals+air+fragment,'Unreal west front');
        const centre=gl.getAttribLocation(shader.object,'heart');
        const coord=gl.getAttribLocation(shader.object,'coordinate');
        const u=shader.u;
        gl.useProgram(shader.object);
        for(const [name,index] of [['ashlar',1],['early',3],['late',4],['noiseMap',7]])gl.uniform1i(u[name],index);
        signal.addEventListener('abort',()=>{
            for(const f of stock)gl.deleteTexture(f.tex);
            for(const part of parts){gl.deleteBuffer(part.solids);gl.deleteBuffer(part.vertices);gl.deleteBuffer(part.indices);}
            gl.deleteProgram(shader.object);
        },{once:true});
        const full=supported(gl);
        function bind(first) {
            gl.activeTexture(gl.TEXTURE0+first);
            gl.bindTexture(gl.TEXTURE_2D,a.tex);
            gl.activeTexture(gl.TEXTURE0+first+1);
            gl.bindTexture(gl.TEXTURE_2D,b.tex);
        }
        shader.align=time=>{
            if(!moving)[a,b]=interval(time);
            mix=a===b?0:Math.max(0,Math.min(1,(time-a.time)/(b.time-a.time)));
            if(full)bind(8);
        };
        shader.light=(u,unit=8)=>{
            if(!u.early)return;
            gl.uniform1i(u.early,unit);
            gl.uniform1i(u.late,unit+1);
            gl.uniform2f(u.referenceZ,a.depth||0,b.depth||0);
            gl.uniform1f(u.amount,mix);
            gl.uniform3fv(u.originA,a.origin);
            gl.uniform3fv(u.originB,b.origin);
            gl.uniformMatrix3fv(u.basisA,false,a.basis);
            gl.uniformMatrix3fv(u.basisB,false,b.basis);
        };
        shader.draw=(inside,develop)=>{
            gl.uniform1f(u.develop,develop);
            if(!full)bind(3);
            shader.light(u,full?8:3);
            gl.enableVertexAttribArray(coord);
            gl.enableVertexAttribArray(centre);
            for(const part of parts){
                if(develop>3.74 && !inside(...part.box))continue;
                gl.uniform3fv(u.datum,part.centre);
                gl.uniform3fv(u.units,part.units);
                gl.bindBuffer(gl.ARRAY_BUFFER,part.solids);
                gl.vertexAttribPointer(centre,4,gl.SHORT,false,8,0);
                gl.bindBuffer(gl.ARRAY_BUFFER,part.vertices);
                gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,part.indices);
                gl.vertexAttribPointer(coord,3,gl.SHORT,false,6,0);
                gl.drawElements(gl.TRIANGLES,part.m,gl.UNSIGNED_SHORT,0);
            }
        };
        return shader;
    };
    window.polarisWest.surface=gl=>supported(gl)?receiving:
        'vec4 incident(vec3 p) { return vec4(0.); }\n';
})();
