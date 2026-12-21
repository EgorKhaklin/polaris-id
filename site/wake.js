// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Contact-scale snow and cold-air condensation. Compute the trajectories
// while the sky is overhead. Playback samples this cache in simulation
// time, including on low-power devices that miss a frame on the approach.
(() => {
    'use strict';
    const {min,max,sin,cos,exp,abs,sqrt,PI}=Math;
    const clamp=x=>min(1,max(0,x));
    const ease=x=>clamp(x)**2*(3-2*clamp(x));
    const vertex=`
        attribute vec3 vertex;
        attribute vec4 particle;
        varying vec3 tint;
        varying vec4 life;
        uniform float density;
        void main() {
            gl_Position=project(vertex);
            float d=max(.1,gl_Position.w);
            float vapour=step(.5,particle.w);
            float frost=particle.z;
            float size=particle.x*sensor.z*density/d;
            float fade=smoothstep(13.,51.,d);
            float blur=(1.-smoothstep(21.,154.,d))*8.9*(1.-vapour);
            float soft=clamp(size+blur,1.2,174.);
            gl_PointSize=soft;
            float visibility=min(1.,size/soft);
            float catchLight=.87+.12*sin(time*4.67+frost*87.);
            vec3 color=mix(vec3(.524,.689,.914),vec3(.826,.63,.414),.56*smoothstep(490.,819.,vertex.z));
            tint=color*mix(.721,1.22,frost)*catchLight;
            life=vec4(particle.y*fade*visibility,frost,vapour,blur);
        }
    `;
    const fragment=`
        varying vec3 tint;
        varying vec4 life;
        void main() {
            vec2 q=gl_PointCoord-.5;
            float r=dot(q,q);
            if(r>.24) discard;
            float amount=life.x;
            if(life.z>.5) {
                vec2 st=3.7*q+vec2(7.68,2.39)*life.y;
                float a=noise(st+time*vec2(.29,.356));
                float b=noise(st*2.6+time*vec2(.252,-.22)+1.41*a);
                float bell=max(0.,1.-4.21*r);
                amount*=bell*bell*(.33+.51*a+.61*b);
            } else {
                amount*=exp(-r*16.75)*(1.-smoothstep(.017,.218,r));
                amount*=1.-.29*smoothstep(.07,4.3,life.w);
            }
            gl_FragColor=vec4(tint,amount);
        }
    `;
    window.polarisWake=async(gl,projection,air,dress,signal,breathe)=>{
        const {mesh,program}=window.PolarisGL;
        const {object,u}=program(gl,projection+vertex,air+fragment,'Winter on wool');
        const {fps,frames,preRoll}=dress[1];
        const body=Array.from({length:frames},(_,k)=>window.polarisStride.sample(k/fps-preRoll));
        const paths=[];
        let seed=2937;
        const rand=()=>((seed=(Math.imul(1664525,seed)+1013904223)>>>0)/4294967296);
        const sample=new Float32Array(6);
        function trajectory(start,finish,variant,vapour) {
            const length=finish-start+1;
            const data=new Float32Array(5*length);
            paths.push({start,finish,data,variant,vapour});
            return function(k,x,y,z,width,alpha) {
                const i=5*(k-start);
                data[i]=x;data[i+1]=y;data[i+2]=z;
                data[i+3]=width;data[i+4]=alpha;
            };
        }
        function crystal() {
            // Importance sample the small subset that will actually reach
            // the moving cowl or shoulder. Backtrack the incoming drift
            // from that contact, then integrate forward on release.
            const hood=rand()<.49;
            const at=dress[hood?1:2].anchor(rand(),hood?.074+.393*rand():.095+.61*rand());
            const contact=Math.floor(rand()**1.39*(frames-8));
            at(contact,sample);
            if(sample[4]>-.167||rand()>-sample[4]*1.45) return;
            const variant=rand();
            const size=.33+.71*variant;
            const start=max(0,contact-50);
            const last=frames-1;
            const record=trajectory(start,last,variant,0);
            const speed=47+rand()*67;
            const angle=rand()*PI*2;
            let x,y,z,vx=0,vy=0,vz=0;
            let stuck=true;
            const grip=165+rand()**.57*2010;
            const opacity=.39+.41*variant;
            for(let j=0;j<3;j++)sample[j]+=body[contact].body[j];
            for(let k=start;k<contact;k++) {
                const age=(k-contact)/fps;
                const wind=sin(angle+age*2.14)-sin(angle);
                const sway=cos(age*2.87+angle)-cos(angle);
                record(k,sample[0]-age*22+wind*6.47,sample[1]+age*speed+sway*1.3,sample[2]-age*11+sway*4.91,
                    size,.29*ease((k-start)/11));
            }
            let nx=0,ny=0,nz=0;
            let slip=0,depart=0;
            for(let k=contact;k<=last;k++) {
                if(stuck) {
                    at(k,sample);
                    const pose=body[k].body;
                    nx=sample[3];ny=sample[4];nz=sample[5];
                    for(let j=0;j<3;j++)sample[j]+=pose[j]+sample[j+3]*(size*.092);
                    if(k!==contact) {
                        const dx=(sample[0]-x)*fps,dy=(sample[1]-y)*fps,dz=(sample[2]-z)*fps;
                        const ax=(vx-dx)*fps,ay=(vy-dy)*fps+981,az=(vz-dz)*fps;
                        const pressure=ax*nx+ay*ny+az*nz;
                        const friction=grip+.72*max(0,-pressure);
                        const shear=sqrt(max(0,ax*ax+ay*ay+az*az-pressure*pressure));
                        const stress=max(0,shear-friction)+max(0,pressure-grip*.31);
                        slip=slip*.74+stress/(fps*fps);
                        if(k>contact+2 && (slip>1.11 || ny>.055)) {
                            stuck=false;
                            depart=k;
                            vx+=nx*23;vy+=ny*23;vz+=nz*23;
                        } else {vx=dx;vy=dy;vz=dz;}
                    }
                    x=sample[0];y=sample[1];z=sample[2];
                } else {
                    const gust=sin(k/fps*3.81+angle);
                    const drag=1-exp(-6.22/fps);
                    vx+=(-22+gust*16-vx)*drag;
                    vy+=(speed-vy)*drag;
                    vz+=(-11+cos(k/fps*2.13+angle)*8-vz)*drag;
                    x+=vx/fps;y+=vy/fps;z+=vz/fps;
                }
                const wet=stuck?1-.42*ease((k-contact)/65):.56*(1-ease((k-depart)/31));
                record(k,x,y,z,size,opacity*wet);
            }
        }
        function breath(first,span) {
            // A warm jet decelerates in the surrounding air. Buoyancy lifts
            // it as it thickens, then the condensed droplets evaporate.
            for(let i=0;i<91;i++) {
                const q=rand(),t=first+q*span;
                const start=Math.round((preRoll+t)*fps);
                const stop=min(frames-1,start+Math.ceil((.75+rand()*.67)*fps));
                const {body:pose,phase}=body[start];
                const direction=pose[3]-.117+.074*sin(phase-.46);
                const angle=rand()*PI*2;
                const power=sin(q*PI);
                const speed=85+122*power+45*rand();
                let x=pose[0]+25*sin(direction)+1.72*sin(phase-.32);
                let y=pose[1]-161.2+rand()*.61;
                let z=pose[2]+25*cos(direction);
                let vx=sin(direction)*speed+29*cos(angle),vy=29*sin(angle)+12;
                let vz=cos(direction)*speed+16*cos(angle);
                const record=trajectory(start,stop,rand(),1);
                const w=11.7+rand()*10.6;
                for(let k=start;k<=stop;k++) {
                    const u=(k-start)/(stop-start);
                    const curl=sin(angle+u*7.14+q*.71);
                    const drift=cos(3.1*k/fps+.018*x-.019*z);
                    const entrain=1-exp(-3.79/fps);
                    vx+=(-29+13*curl+14*drift-vx)*entrain;
                    vy+=(-13+curl*12-vy)*entrain-8/fps;
                    vz+=(-7+drift*12-vz)*entrain;
                    x+=vx/fps;y+=vy/fps;z+=vz/fps;
                    const fade=ease(u*5.4)*(1-ease((u-.207)/.793));
                    record(k,x,y,z,3+w*sqrt(u),.032*fade*(.72+.48*power));
                }
            }
        }
        for(let i=0;i<4;i++) {
            for(let n=0;n<143;n++) crystal();
            await breathe();
        }
        for(let i=1;i<5;i++)if(preRoll>i*3)breath(-i*3+.29,.67);
        breath(.21,.55);
        breath(2.68,.69);
        const values=new Float32Array(paths.length*7);
        const cloud=mesh(gl,object,values,{vertex:3,particle:4});
        gl.bindBuffer(gl.ARRAY_BUFFER,cloud.buffer);
        gl.bufferData(gl.ARRAY_BUFFER,values.byteLength,gl.DYNAMIC_DRAW);
        gl.uniform1i(u.noiseMap,7);
        signal.addEventListener('abort',()=>{
            gl.deleteProgram(object);
            gl.deleteBuffer(cloud.buffer);
        },{once:true});
        return {object,u,draw(seconds,width) {
            const t=min(frames-1,max(0,(seconds+preRoll)*fps));
            const k=Math.floor(t),f=t-k;
            let i=0;
            for(const {start,finish,data,variant,vapour} of paths){
                if(k<start||k>=finish) continue;
                const a=5*(k-start);
                if(data[a+4]+data[a+9]<.001)continue;
                for(let j=a;j<a+5;j++)values[i++]=data[j]+f*(data[j+5]-data[j]);
                values[i++]=variant;values[i++]=vapour;
            }
            if(!i)return;
            cloud.bind();
            gl.bufferSubData(gl.ARRAY_BUFFER,0,values.subarray(0,i));
            gl.uniform1f(u.density,gl.drawingBufferWidth/width);
            gl.depthMask(false);
            gl.drawArrays(gl.POINTS,0,i/7);
            gl.depthMask(true);
        }};
    };
})();
