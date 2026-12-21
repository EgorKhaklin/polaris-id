// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Two spruces frame the courtyard. A load of powder curves each limb,
// increases its inertia and damps the higher frequencies at the tips.
(() => {
    'use strict';
    const {sin,cos}=Math;
    function grow(side) {
        const [mx,,mz]=window.polarisMoonlight.ray;
        let seed=side<0?1753:7918;
        function random() {
            seed=(Math.imul(seed,1664525)+1013904223)>>>0;
            return seed/4294967296;
        }
        const data=new Float32Array(9*78*(8*6+9*24+29*3*36));
        const shade=new Float32Array(9*6*78*(1+9+3*29));
        let fill=0;
        let at=0;
        const arms=[];
        function add(p) {
            data.set(p,at);
            data[at+8]=arms.length-1;
            at+=9;
        }
        const x=side<0?-573:632;
        const z=side<0?489:563;
        // Ring strips, with the dark foliage below the snow-catching
        // upper surface. Positions and compliance coincide at each fork.
        function stalk(a,b,r,s,crown,weight,wood) {
            const dx=b[0]-a[0],dy=b[1]-a[1],dz=b[2]-a[2];
            const d=1/(Math.hypot(dx,dz)||1);
            const u=dz*d,v=-dx*d;
            const tilt=dy*d;
            const n=1/Math.sqrt(1+tilt*tilt);
            const along=n*tilt;
            const ring=(p,R)=>{
                const rad=R*(wood?.83:1.09+weight*.52);
                const lip=R*(.66+weight*(wood?1.7:1.36));
                return [
                    [p[0]+rad*u,p[1],p[2]+rad*v,p[3],-.04,weight,crown,wood],
                    [p[0]-along*v*lip,p[1]-n*lip,p[2]+along*u*lip,p[3],1.,weight,crown,wood],
                    [p[0]-rad*u,p[1],p[2]-rad*v,p[3],-.04,weight,crown,wood],
                    [p[0]+along*v*R,p[1]+n*R,p[2]-along*u*R,p[3],-.96,weight,crown,wood]
                ];
            };
            const left=ring(a,r),right=ring(b,s);
            // Each needle spray is narrower than the moon's penumbra.
            // Project the same endpoints onto a ribbon facing the light.
            const u0=mz*dy+dz, u1=mx*dz-mz*dx, u2=-mx*dy-dx;
            const len=Math.hypot(u0,u1,u2)||1;
            for(const [v,w] of [[a,-r],[a,r],[b,s],[a,-r],[b,s],[b,-s]]){
                const q=w*(wood>0?1.1:1.84)/len;
                shade[fill++]=v[0]+q*u0;
                shade[fill++]=v[1]+q*u1;
                shade[fill++]=v[2]+q*u2;
                shade[fill++]=v[3];
                fill+=4;
                shade[fill++]=arms.length-1;
            }
            for(let i=0;i<4;i++) {
                const j=(i+1)%4;
                add(left[i]); add(right[i]); add(left[j]);
                add(right[i]); add(right[j]); add(left[j]);
            }
            if(wood>0) return;
            // Lateral sprays of fine, drooping needles break up the
            // silhouette even where there is very little snow cover.
            for(let k=0;k<4;k++) {
                const t=.23*k+random()*.22;
                const side=(k%2?1:-1);
                const spread=side*(r+1.83+random()*4.12);
                const x=a[0]+t*dx,z=a[2]+t*dz,y=a[1]+t*dy;
                const g=a[3]*(1-t)+b[3]*t;
                const lift=random()*3.-1.;
                const fall=3.1+6.9*random();
                const wet=.85*weight*random();
                add([x,y+lift,z,g,.49,wet,crown,0]);
                add([x+v*1.39,y+lift+2.39,z-u*1.39,g,.02,wet,crown,0]);
                add([x+u*spread+.18*dx,y+fall+.15*dy,z+v*spread+.18*dz,g+.12,-.36,wet,crown,0]);
            }
        }
        const span=side<0?493:538;
        const height=y=>Math.min(1,Math.max(0,(155-y)/(span+66)));
        // A tapered bole, from below the frost line to the terminal bud.
        // Ring joints are shared, including the slight lean of the leader.
        const axis=y=>{
            const h=height(y);
            return [x+h*(1.7*sin(y*.016)+side*8.3*h),y,
                z+h*(2.15*cos(.024*y)-7*h),0];
        };
        const ring=y=>{
            const p=axis(y),h=height(y);
            const radius=.38+12.6*(1.-h)**.91+10.2*Math.exp(-Math.abs(y-151)/22);
            return Array.from({length:8},(_,i)=>{
                const a=i*Math.PI/4+.46*h;
                const r=radius*(1+.083*sin(8.5*i+.039*y));
                return [p[0]+cos(a)*r,y,p[2]+sin(a)*r,0,.12*cos(a)-.13,0.,0.,1.];
            });
        };
        function bole(j){
            // Give one segment to each limb. Keep shadow and beauty
            // geometry contiguous under the same frustum test.
            const y=k=>189-k*(span+100)/78;
            const a=ring(y(j)),b=ring(y(j+1));
            for(let i=0;i<8;i++){
                const n=(i+1)%8;
                add(a[i]);add(b[i]);add(b[n]);add(b[n]);add(a[n]);add(a[i]);
            }
            for(const q of [a[4],a[0],b[0],a[4],b[0],b[4]]) {
                shade.set(q,fill);
                shade[fill+8]=j;
                fill+=9;
            }
        }
        // Spiralling whorls with a few weaker growth years. More snow
        // collects on the leeward side. Each tip turns back up to the sky.
        for(let k=0;k<13;k++) {
            const whorl=117-span*k/12;
            const opening=.118+.88*(1-k/12)**.81;
            const turn=k*2.39996+.26*sin(k+side);
            for(let j=0;j<6;j++) {
                const azimuth=turn+j*Math.PI/3+.42*(random()-.5);
                const ax=-side*cos(azimuth),az=sin(azimuth);
                const L=(131+random()*71)*opening*(1-.12*sin(k*1.83+side));
                const dip=(.12+.19*random())*L;
                const arm=whorl+(random()-.5)*27;
                const origin=axis(arm);
                const weight=.46+.43*random()+.12*ax;
                const curv=Math.min(1,L/42)*17.1*(random()-.5);
                function centre(t) {
                    const sweep=t*t*curv;
                    const sag=t*(dip*(1.37+.54*weight)-2.1)-t**5*Math.min(22,L*.24);
                    return [origin[0]+ax*L*t+az*sweep,
                        arm+sag+.88*sin(t*8+k)-9.5*t*(1.-opening),
                        origin[2]+az*L*t-ax*sweep,t*t*.71+.12];
                }
                const armature={ax,az,weight,span:L,flex:14+22*(1.-L/195),
                    x:0,y:0,vx:0,vy:0,lost:0,tip:centre(1)};
                arms.push(armature);
                bole(arms.length-1);
                // Bough and flattened lateral sprays. Twig directions
                // alternate along the rachis instead of forming paired fans.
                for(let i=0;i<9;i++){
                    const t=i/9,p=centre(t),q=centre(t+1/9);
                    const radius=.37+.69*opening;
                    stalk(p,q,(4.1-3.1*t)*radius,(3.75-3.1*t)*radius,1.1*t,weight,1);
                }
                for(let i=0;i<29;i++) {
                    const hand=i%2?1:-1;
                    const a=azimuth+hand*(.57+.91*random());
                    const t=.09+(i+random()*.8)*.031;
                    const p=centre(t);
                    const run=(.63+.43*random())*Math.min(56,L*.61)*(1.26-.69*t);
                    const sag=run*(.38+random()*.58+.12*weight);
                    const l=-side*cos(a)*run,h=sin(a)*run;
                    const load=weight*(.41+.84*random());
                    const shade=.33+.32*t+.32*random();
                    let start=p;
                    let r=(1.78+1.95*random())*(.68+opening*.41);
                    for(let n=1;n<=3;n++) {
                        const s=n/3;
                        const end=[p[0]+l*s+random()-1,
                            p[1]+s*s*sag*.72+1.25*random()-s*2.1,
                            p[2]+h*s+random(),p[3]+.59*s*s];
                        const b=n===3?.24:(1.61+random()*2.23)*(.71+opening*.43);
                        stalk(start,end,r,b,shade,load,0);
                        if (Math.abs(end[0])<Math.abs(armature.tip[0])) armature.tip=end;
                        start=end;
                        r=b;
                    }
                }
            }
        }
        return [data.subarray(0,at),arms,shade];
    }
    // Two coupled bending modes per weighted bough. A gust excites
    // lateral swing and vertical flexion. A released load changes the
    // resting height, leaving the tip free to recoil.
    function sway(arms,mist) {
        const bends=new Float32Array(4*arms.length);
        let clock=-1,next=0;
        const integrate=(dt,t)=>{
            for(let i=0;i<arms.length;i++) {
                const a=arms[i],tip=a.tip;
                const phi=t-.12+.0035*tip[0]-.0027*tip[2]+.0014*tip[1];
                const gust=.59*sin(1.64*phi+.31)+.31*sin(2.567*phi+1.8)
                    +.23*cos(.74*phi-1.86)+.12*sin(4.13*phi+.007*tip[1]);
                const inertia=.79+.4*a.weight*(1.-a.lost);
                const k=a.flex/inertia, c=.93*Math.sqrt(k);
                const load=a.span*(.011+.028*Math.abs(a.az));
                const dx=-load*gust+.39*sin(phi*5.1+a.ax);
                const dy=load*.49*gust+.47*sin(3.6*phi)-a.lost*(4.1+1.6*a.weight);
                const ax=k*(dx-a.x)-c*a.vx;
                const ay=1.24*k*(dy-a.y)-1.13*c*a.vy-.73*a.vx;
                a.vx+=ax*dt;
                a.vy+=ay*dt;
                a.x+=a.vx*dt;
                a.y+=a.vy*dt;
                const j=i*4;
                bends[j]=a.x;
                bends[j+1]=a.y;
                bends[j+2]=a.x*a.az*.31-.26*gust;
                bends[j+3]=a.lost;
                a.lost*=1.-dt*.023;
                const shear=(Math.abs(ay)+.65*Math.abs(ax)+1.41*Math.abs(a.vx))*a.weight;
                if(t>next && a.lost<.09 && tip[1]<96 && a.weight>.53 &&
                   Math.abs(tip[0])<528 && shear>14.9+2.8*sin(i*6.04)) {
                    mist.fall(t,tip,bends,j,a.vx,a.vy,i);
                    a.lost=.36;
                    next=t+1.69+.61*(1+sin(3.37*i));
                }
            }
        };
        return t=>{
            if(clock<0||t<clock-.05||t-clock>.46) {
                clock=t-.46;
                next=t+.51;
            }
            while(clock<t) {
                const h=Math.min(t-clock,1/120);
                clock+=h;
                integrate(h,clock);
            }
            return bends;
        };
    }
    function snowfall(gl,projection,signal) {
        const {program,mesh}=window.PolarisGL;
        const {object,u}=program(gl,projection+`
            attribute vec4 start;
            attribute vec4 velocity;
            uniform float density;
            varying vec2 crystal;
            void main(){
                float age=time-start.w;
                if(age<0.||age>3.94||velocity.w<=0.){
                    gl_Position=vec4(2.); gl_PointSize=1.; return;
                }
                // Linear Stokes drag. Clusters fall faster and break up
                // while the powder entrains the moving air.
                float size=velocity.w;
                float settling=58.+size*96.;
                float tau=settling/981.;
                float phi=velocity.x+age*2.6;
                vec3 flow=vec3(-22.-11.*windAt(start.xyz,time-.14),settling,-12.);
                vec3 pos=start.xyz+flow*age+(velocity.xyz-flow)*tau*(1.-exp(-age/tau));
                pos.xz+=age*vec2(1.77*cos(phi),sin(phi));
                gl_Position=project(pos);
                float d=max(35.,gl_Position.w);
                gl_PointSize=clamp((.23+size*.55)*sensor.z/d,1.,9.)*density;
                float life=smoothstep(.01,.11,age)*(1.-smoothstep(1.91,3.89,age));
                life*=1.-smoothstep(147.,163.,pos.y);
                crystal=vec2(life*(.089+.32*size)*(.84+.16*cos(3.*phi)),size);
            }
        `,`
            precision mediump float;
            varying vec2 crystal;
            uniform vec2 moonLux;
            void main(){
                vec2 q=2.*gl_PointCoord-1.;
                float d=dot(q,q);
                gl_FragColor=vec4(vec3(.53,.67,.87)*moonLux.x,crystal.x*exp(-3.5*d));
            }
        `,'Powder from the spruces');
        // Two trees, each able to shed again before the previous tuft
        // has reached the snow below.
        const particles=new Float32Array(4*8*69);
        const sheet=mesh(gl,object,particles,{start:4,velocity:4});
        let writes=0,dirty=false,last=-10;
        signal.addEventListener('abort',()=>{
            gl.deleteProgram(object);
            gl.deleteBuffer(sheet.buffer);
        },{once:true});
        return {object,u,fall(t,p,shift,j,vx,vy,seed){
            const at=(writes++%4)*69*8;
            const r=()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed/4294967296;};
            for(let i=0;i<69;i++) {
                const radius=r()**1.1;
                const delay=r()*.32;
                particles.set([p[0]+shift[j]*p[3]+(r()-.5)*9+delay*vx,
                    p[1]+shift[j+1]*p[3]+r()*3,p[2]+shift[j+2]*p[3]+(r()-.5)*8,t+delay,
                    vx*.7+(r()-.5)*76,vy*.7+23*r()-10,(r()-.5)*75,.088+.83*radius],at+i*8);
            }
            dirty=true;
            last=t;
        },draw(t,width){
            if(t-last>4.28)return;
            sheet.bind();
            if(dirty) {
                gl.bufferSubData(gl.ARRAY_BUFFER,0,particles);
                dirty=false;
            }
            gl.uniform1f(u.density,gl.drawingBufferWidth/width);
            gl.depthMask(false);
            gl.drawArrays(gl.POINTS,0,sheet.count);
            gl.depthMask(true);
        }};
    }
    const vertex=window.polarisMoonlight.caster+`
        attribute vec3 point;
        attribute float give,member;
        #ifdef FLOAT_MAP
        uniform sampler2D pose;
        #else
        uniform vec4 bends[78];
        #endif
        attribute vec4 sprig;
        uniform float moonPass;
        varying vec3 world;
        varying vec2 rest;
        varying vec4 surface;
        void main() {
            #ifdef FLOAT_MAP
            vec4 bend=texture2D(pose,vec2((member+.5)/78.,.5));
            #else
            vec4 bend=bends[int(member+.5)];
            #endif
            // Same motion at a fork on both the parent and lateral twig.
            // Fine detail is bound to the bark, not to the camera or air.
            float arm=max(0.,give-.12);
            float pulse=sin(time*4.37+point.y*.032+point.z*.018);
            vec3 flutter=vec3(.27,.39,-.18)*pulse*arm*arm;
            float high=1.-smoothstep(-449.,115.,point.y);
            float gust=sin(.827*time+.008*point.z)+.31*sin(time*1.623+point.y*.001);
            world=point+bend.xyz*arm+flutter+vec3(-2.39,0.,.91)*(gust*high*high);
            rest=vec2(abs(point.x)+.67*point.z,point.y);
            surface=sprig-vec4(0.,.61*bend.w*arm,0.,0.);
            if(moonPass>.5){
                gl_Position=moonView(world);
                gl_Position.z=max(-.997,gl_Position.z);
            } else gl_Position=project(world);
        }
    `;
    const fragment=`
        uniform float moonPass;
        varying vec3 world;
        varying vec2 rest;
        varying vec4 surface;
        void main() {
            if(moonPass>.5) {
                float h=(1.-gl_FragCoord.z)*255.;
                gl_FragColor=vec4(floor(h)/255.,fract(h),0.,1.);
                return;
            }
            float sky=surface.x;
            float weight=surface.y;
            float tip=surface.z;
            vec2 uv=rest;
            float scales=noise(uv*.124);
            float needles=noise(vec2(uv.x*1.57+.57*uv.y,uv.y*.497));
            float spines=noise(uv*2.68);
            float upper=sky+.82*(needles-.5)+.47*(scales-.5);
            float snow=smoothstep(.27,.56,upper+.49*(weight-.46));
            float frost=smoothstep(.29,.67,scales*.49+weight*.57);
            vec3 base=vec3(.023,.033,.047)*(.62+.6*needles+.27*tip);
            vec3 branch=vec3(.037,.036,.04)*(.64+.59*scales);
            vec3 cold=vec3(.192,.241,.357)*moonLux.x;
            float facing=.38+.48*sky+.146*(spines-.5);
            vec3 ice=cold*(.54+.34*scales+.23*needles)*facing;
            vec3 col=mix(mix(base,branch,surface.w),ice,snow*(.37+.63*frost));
            // Under the skirt only reflected light from the snow survives.
            float radius=length(world.xz-(world.x<0.?vec2(-573.,489.):vec2(632.,563.)));
            float edge=smoothstep(22.,132.,radius)+.51*(1.-smoothstep(-397.,-159.,world.y));
            col*=.29+.25*tip+.19*scales+.36*edge;
            col+=base*.318*(1.-smoothstep(75.,173.,world.y));
            col*=.824+.193*smoothstep(-.4,1.,sign(world.x)*(world.x-sign(world.x)*599.)/158.)+
                .069*scales;
            col*=1.-.41*smoothstep(86.,163.,world.y);
            float lamp=exp(-.007*length(world-vec3(305.*sign(world.x),143.,534.)));
            col+=amber*.023*lamp*(1.+snow);
            gl_FragColor=vec4(airPath(col,world),1.);
        }
    `;
    window.polarisWoodland=async(gl,projection,air,signal,breathe)=>{
        const {program,mesh}=window.PolarisGL;
        const lookup=gl.getParameter(gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS)>0&&gl.getExtension('OES_texture_float');
        const {object,u}=program(gl,projection+(lookup?'\n#define FLOAT_MAP\n':'')+vertex,air+fragment,'Spruce boughs');
        if(lookup)gl.uniform1i(u.pose,3);
        gl.uniform1i(u.noiseMap,7);
        const branches=[],mist=snowfall(gl,projection,signal);
        signal.addEventListener('abort',()=>{
            for(const part of branches) {
                gl.deleteBuffer(part.mesh.buffer);
                gl.deleteBuffer(part.shadow.buffer);
                if (part.table) gl.deleteTexture(part.table);
            }
            gl.deleteProgram(object);
        },{once:true});
        for(const side of [-1,1]) {
            await breathe();
            const [points,arms,shade]=grow(side);
            let table;
            if(lookup){
                table=gl.createTexture();
                gl.activeTexture(gl.TEXTURE3);
                gl.bindTexture(gl.TEXTURE_2D,table);
                gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,78,1,0,gl.RGBA,gl.FLOAT,null);
                for(const k of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,k,gl.CLAMP_TO_EDGE);
                for(const k of [gl.TEXTURE_MIN_FILTER,gl.TEXTURE_MAG_FILTER])gl.texParameteri(gl.TEXTURE_2D,k,gl.NEAREST);
            }
            const boxes=[];
            const span=points.length/arms.length;
            for(let start=0;start<points.length;start+=span){
                let x=Infinity,y=x,z=x,X=-x,Y=X,Z=X;
                for(let j=start;j<start+span;j+=9){
                    x=Math.min(x,points[j]);X=Math.max(X,points[j]);
                    y=Math.min(y,points[j+1]);Y=Math.max(Y,points[j+1]);
                    z=Math.min(z,points[j+2]);Z=Math.max(Z,points[j+2]);
                }
                boxes.push([.5*(x+X),.5*(y+Y),.5*(z+Z),.5*(X-x)+17,.5*(Y-y)+13,.5*(Z-z)+9]);
            }
            const layout={point:3,give:1,sprig:4,member:1};
            branches.push({table,boxes,mesh:mesh(gl,object,points,layout),
                shadow:mesh(gl,object,shade,layout),update:sway(arms,mist)});
        }
        return {object,u,mist,draw(t,inside,fromSky=false){
            gl.uniform1f(u.moonPass,fromSky?1:0);
            for (const part of branches) {
                const current=part.time===t;
                if(!current) {
                    part.time=t;
                    part.motion=part.update(t);
                }
                if(part.table) {
                    gl.activeTexture(gl.TEXTURE3);
                    gl.bindTexture(gl.TEXTURE_2D,part.table);
                    if(!current) gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,78,1,gl.RGBA,gl.FLOAT,part.motion);
                } else gl.uniform4fv(u.bends,part.motion);
                const sheet=fromSky?part.shadow:part.mesh;
                sheet.bind();
                // A bough always owns a contiguous vertex range, so
                // neighbouring visible branches cost a single draw.
                const stride=sheet.count/part.boxes.length;
                let start=-1;
                for(let i=0;i<=part.boxes.length;i++){
                    if(i<part.boxes.length && inside(...part.boxes[i])) {
                        if(start<0) start=i;
                    } else if(start>=0) {
                        gl.drawArrays(gl.TRIANGLES,start*stride,(i-start)*stride);
                        start=-1;
                    }
                }
            }
        }};
    };
})();
