// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// World-space snowfall. Each crystal has an individual terminal speed,
// flutter and shutter trail. Powder displaced by the heel and toe follows
// a short ballistic arc before falling back into the print.
(() => {
    'use strict';
    const vertex=`
        attribute vec4 seed, strike;
        uniform float density,cue,opening;
        varying vec4 particle;
        varying vec2 drift;
        void main() {
            float x=seed.x,y=seed.y,z=seed.z,k=seed.w;
            float rate=41.+67.*k;
            float angle=time*(1.14+x)+k*47.;
            // Four nested volumes cover the flight and the distant roof.
            // The wrapping cell changes at the eye, but a crystal's world
            // position, speed and flutter stay fixed until it is invisible.
            float size=max(576.,strike.x);
            vec3 driftRate=vec3(-21.-11.*k,rate,-11.-4.1*k);
            vec3 phase=seed.xyz*(2.*size)+driftRate*time;
            vec3 p=eye+mod(phase-eye+size,2.*size)-size;
            float arc=p.y*.037+time*2.06+8.42*z;
            p.x+=9.6*sin(angle)+6.2*sin(arc);
            p.y+=2.1*cos(arc)+.67*sin(angle*2.);
            p.z+=4.3*cos(angle);
            float gust=windAt(p,time-.23*k);
            p.x-=(9.26+4.14*k)*gust;
            p.y+=2.15*gust;
            vec2 velocity=vec2(-28.+12.7*cos(angle)*(1.14+x)+13.*cos(arc),rate-4.3*sin(arc));
            float scale=.15+.427*k;
            float weight=.456*(.57+.42*sin(3.3*angle));
            float spray=0.;
            float distance=length(p-eye);
            float shell=(1.-smoothstep(.73*size,.984*size,distance));
            shell*=smoothstep(.43*strike.y,strike.y*.84+4.,distance);
            float far=smoothstep(740.,2990.,size);
            if(strike.w==0.) {
                // Large far crystals represent the unresolved scattering
                // of a group. Vary the grouping with the passing gusts.
                scale*=1.+.71*far;
                weight*=shell*(.95+.22*gust)*(1.-.33*far);
                if(weight<.002||p.y>166.) {
                    gl_Position=vec4(2.); gl_PointSize=0.; return;
                }
            }
            if(abs(strike.w)>.001) {
                float yaw=strike.z;
                float toe=step(.51,k);
                float age=cue+5.2-strike.w-.087*z-.139*toe;
                float up=39.+(1.-x*x)*y*117.;
                float duration=2.*up/981.;
                if(age<0.||age>duration) {
                    gl_Position=vec4(2.); gl_PointSize=0.; return;
                }
                float side=sign(x-.5);
                vec2 dir=vec2(side*(19.+72.*x),-12.-59.*(1.-k));
                vec2 offset=vec2(side*(3.+z*3.45),mix(-2.,16.,toe)+y*5.7);
                vec2 delta=mat2(cos(yaw),-sin(yaw),sin(yaw),cos(yaw))*(offset+dir*age);
                p=vec3(strike.x+delta.x,164.8-up*age+490.5*age*age,strike.y+delta.y);
                scale=.17+k*.39;
                velocity=vec2(dir.x,981.*age-up);
                weight=(.37+.22*z)*(1.-smoothstep(.58,1.,age/duration));
                spray=1.;
            }
            gl_Position=project(p);
            float range=max(.1,gl_Position.w);
            float optics=sensor.z*density/range;
            float unfocused=1.-smoothstep(27.,198.,range);
            float travel=min(1.,max(.0,cue+1.45));
            float blur=1.+unfocused*5.83+(1.-smoothstep(195.,714.,range))*.21;
            float resolution=clamp(sensor.y/1173.,.78,1.83);
            float radius=clamp(scale*optics*(2.21+blur*1.06),(1.36+1.17*far)*resolution,42.);
            float path=min(1.6,length(velocity)*optics*.0067/radius);
            gl_PointSize=radius*(1.+path);
            drift=normalize(velocity)*path;
            weight*=(1.-travel)*smoothstep(14.,63.,range)*(1.-.81*unfocused);
            // A sheltered pocket under the porch, with wind-blown
            // powder still reaching the first step. Snow falls beyond
            // both sides of the church and above its roofs.
            float nave=(1.-smoothstep(220.,410.,abs(p.x)))*smoothstep(-480.,-208.,p.y);
            weight*=opening*(1.-nave*smoothstep(709.,919.,p.z));
            weight*=1.-smoothstep(161.,166.,p.y);
            float brightness=.54+.46*smoothstep(.05,.78,k);
            vec2 s=vec2(abs(p.x),p.z);
            float distanceToLight=min(min(length(s-vec2(181.,542.)),length(s-vec2(372.,364.))),
                min(length(s-vec2(176.,738.)),length(s-vec2(166.,856.))));
            float warm=(1.-smoothstep(6.,95.,distanceToLight))*smoothstep(10.,109.,p.y);
            vec3 light=mix(vec3(.82,.89,1.),vec3(1.,.668,.295),warm);
            particle=vec4(light*brightness,weight);
            if(spray>.5) particle.rgb=mix(particle.rgb,vec3(.55,.75,1.)*.73,.61);
        }
    `;
    const fragment=`
        varying vec4 particle;
        varying vec2 drift;
        void main(){
            vec2 q=gl_PointCoord-.5;
            vec2 d=drift*.52;
            vec2 o=q-d*clamp(dot(q,d)/(.01+dot(d,d)),-.51,.51);
            float r2=dot(o,o);
            float amount=(.79*exp(-r2*49.)+.21*exp(-r2*18.))*particle.a;
            gl_FragColor=vec4(particle.rgb,amount);
        }
    `;
    window.polarisWeather=(gl,projection,air,signal)=>{
        const {mesh,program}=window.PolarisGL;
        const {object,u}=program(gl,projection+vertex,air+fragment,'Powder in the air');
        const points=[];
        let n=9517;
        const random=()=>((n=Math.imul(n,1664525)+1013904223|0)>>>0)/4294967296;
        const feet=window.polarisStride?.prints||[];
        for(let i=0;i<feet.length;i+=4) {
            for(let j=0;j<136;j++) points.push(random(),random(),random(),random(),...feet.subarray(i,i+4));
        }
        const layers=[[576,0,11821],[1520,576,25911],[3540,1520,33461],[7230,3540,31984]];
        for(const [size,inner,count] of layers){
            for(let i=0;i<count;i++)points.push(random(),random(),random(),random(),size,inner,0,0);
        }
        const sheet=mesh(gl,object,new Float32Array(points),{seed:4,strike:4});
        signal.addEventListener('abort',()=>{
            gl.deleteBuffer(sheet.buffer);
            gl.deleteProgram(object);
        },{once:true});
        return {object,u,draw(width,seconds=12) {
            sheet.bind();
            const fall=Math.max(0,Math.min(1,(seconds-2.19)/3.72));
            gl.uniform1f(u.opening,fall*fall*(3-2*fall));
            gl.uniform1f(u.density,gl.drawingBufferWidth/width);
            gl.depthMask(false);
            gl.drawArrays(gl.POINTS,0,sheet.count);
            gl.depthMask(true);
        }};
    };
    // When the leaves part, the cold air close to the floor runs inward.
    // Higher up, warm air carries dust out into the porch. Integrate drag
    // in world space and solve contacts in the rotating frame of each leaf.
    window.polarisDraught=(gl,projection,signal)=>{
        const {program,mesh}=window.PolarisGL;
        const {object,u}=program(gl,projection+`
            attribute vec4 point;
            attribute vec2 state;
            uniform float cue,density;
            varying vec4 tone;
            void main(){
                gl_Position=project(point.xyz);
                float range=max(1.,gl_Position.w);
                float focus=1.-smoothstep(19.,98.,range);
                float size=(.054+.137*point.w)*sensor.z/range;
                float radius=min(32.,max(1.38,size*1.52+focus*6.));
                gl_PointSize=radius*density;
                float twinkle=.66+.34*cos(state.x*6.37+time*6.29);
                float a=(.13+.29*point.w)*state.y*twinkle;
                a*=smoothstep(16.,55.,range)*(1.-smoothstep(1.4,1.98,cue));
                a*=1.-.91*focus;
                tone=vec4(1.,.771,.446,a);
            }
        `,`
            precision mediump float;
            varying vec4 tone;
            void main(){
                vec2 uv=gl_PointCoord*2.-1.;
                float f=dot(uv,uv);
                gl_FragColor=vec4(tone.rgb,tone.a*(.72*exp(-6.5*f)+.28*max(0.,1.-f)));
            }
        `,'Air at the threshold');
        let n=1957;
        const rand=()=>((n=Math.imul(n,1664525)+1013904223)>>>0)/4294967296;
        const count=932;
        const data=new Float32Array(count*6);
        const velocity=new Float32Array(count*3);
        for(let j=0;j<count;j++) {
            const i=j*6;
            data[i]=(rand()-.5)*194;
            data[i+1]=rand()*209-105;
            data[i+2]=934+330*rand()**1.35;
            data[i+3]=rand()**1.55;
            data[i+4]=rand()*6.28;
            velocity[j*3]=2-5*rand();
            velocity[j*3+1]=rand()*4;
        }
        const layer=mesh(gl,object,data,{point:4,state:2});
        function advance(dt,t) {
            const [left,right]=window.polarisHinges(t);
            const c1=Math.cos(left),c2=Math.cos(right),s1=Math.sin(left),s2=Math.sin(right);
            const gap=126*(2-c1-c2);
            const jet=1-Math.exp(-gap*.16);
            for(let i=0,k=0;i<data.length;i+=6,k+=3) {
                const x=data[i],y=data[i+1],z=data[i+2]-929;
                const r=data[i+3],phase=data[i+4];
                const lambda=dt*(9.6-5.1*r);
                const plume=Math.exp(-Math.abs(x+.1*z)/(4+gap*.6+Math.abs(z)*.294));
                const stack=Math.tanh((y-6)*.035)*jet*plume;
                const spin=t*5.1+phase+.034*z;
                const curl=Math.sin(spin+.047*x);
                const vx=6*curl-12*jet-Math.sign(z)*.42*x*Math.abs(stack);
                const vy=(r*9.3-4)+5.4*Math.cos(spin)+13*stack;
                const vz=127*stack+5*curl;
                velocity[k]+=(vx-velocity[k])*lambda;
                velocity[k+1]+=(vy-velocity[k+1])*lambda;
                velocity[k+2]+=(vz-velocity[k+2])*lambda;
                data[i]+=velocity[k]*dt;
                data[i+1]+=velocity[k+1]*dt;
                data[i+2]+=velocity[k+2]*dt;
                // Touch the interior face, then travel along it until
                // the free edge releases the particle into the gap.
                const side=x<0?-1:1;
                const c=x<0?c1:c2,s=x<0?s1:s2;
                const reach=126-Math.abs(data[i]),height=data[i+2]-929;
                const normal=c*height-s*reach, along=c*reach+s*height;
                if(normal<5.1 && normal>-4 && along>=0 && along<=126) {
                    data[i]+=s*side*(5.1-normal);
                    data[i+2]+=c*(5.1-normal);
                    velocity[k]+=.32*side*s;
                    velocity[k+2]+=.32*c;
                }
                data[i+5]=jet*(.16+.84*plume)*Math.min(1,(t-.21)*3);
            }
        }
        let previous=.21;
        signal.addEventListener('abort',()=>{
            gl.deleteProgram(object);
            gl.deleteBuffer(layer.buffer);
        },{once:true});
        return {object,u,draw(cue,width){
            while(previous<cue){
                const dt=Math.min(1/90,cue-previous);
                previous+=dt;
                advance(dt,previous);
            }
            layer.bind();
            gl.bufferSubData(gl.ARRAY_BUFFER,0,data);
            gl.uniform1f(u.density,gl.drawingBufferWidth/width);
            gl.depthMask(false);
            gl.drawArrays(gl.POINTS,0,count);
            gl.depthMask(true);
        }};
    };
})();
