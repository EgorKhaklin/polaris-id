// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Turn the candle about its wick. Model the pool, cooled folds of wax,
// fresh runs and the three plies of cotton as separate connected surfaces.
// Positions are relative to the bright end of the wick. +Z faces the lens.
(() => {
    'use strict';
    const {sin,cos,PI,min,max,exp}=Math;
    const tau=PI*2;
    const smooth=(a,b,v)=>{
        const f=min(1,max(0,(v-a)/(b-a)));
        return f*f*(3-2*f);
    };
    function dip() {
        const vertices=[],elements=[];
        function turn(n,m,section) {
            const start=vertices.length/7;
            const points=[];
            const point=(i,j)=>points[max(0,min(m,j))*n+(i+n)%n];
            for(let j=0;j<=m;j++) for(let i=0;i<n;i++)points.push(section(i*tau/n,j));
            for(let j=0;j<=m;j++) for(let i=0;i<n;i++) {
                const [x,y,z,material]=point(i,j);
                const right=point(i+1,j),left=point(i-1,j);
                const down=point(i,j+1),up=point(i,j-1);
                const ax=right[0]-left[0],ay=right[1]-left[1],az=right[2]-left[2];
                const bx=down[0]-up[0],by=down[1]-up[1],bz=down[2]-up[2];
                const X=ay*bz-az*by, Y=az*bx-ax*bz, Z=ax*by-ay*bx;
                const l=1/Math.max(.000001,Math.hypot(X,Y,Z));
                vertices.push(x,y,z,X*l,Y*l,Z*l,material);
                const a=start+j*n+i,b=start+j*n+(i+1)%n;
                if(j<m)elements.push(a,b,b+n,a,b+n,a+n);
            }
        }
        // Height of the scalloped lip, with a small melted spillway
        // behind the moving drop. Gravity leaves the pool level.
        const crest=u=>10.48+1.86*cos(3*u)+1.54*sin(6*u)+.87*sin(13*u)
            +.711*sin(21*u+1.1)+.25*sin(43*u+2.)+.091*sin(68*u);
        const rim=[
            [.06,16.85,0],[2.1,16.39,0],[5.3,16.22,0],[11.4,16.2,0],
            [15.4,16.17,0],[17.,16.,.01],[18.15,15.53,.07],
            [19.,15.14,.17],[20.,14.12,.43],[20.66,12.72,.72],[21.41,11.62,.9],
            [22.1,10.33,1],[23.6,9.44,1],[24.8,9.27,1],[25.68,9.39,1],
            [26.84,9.77,1],[27.48,10.45,1],[27.82,11.37,.97],
            [27.97,12.74,.92],[28.,14.,.86],[28.,15.75,.59],[28.,17.72,.31]
        ];
        const runs=[[-1.73,49,1.33],[-1.57,92,1.54],[-1.33,31,2.34],[-1.18,101,2.75],
            [-.91,50,1.71],[-.762,36,2.27],[-.49,63,2.22],[-.34,43,1.62],
            [-.143,24,1.8],[.17,49,2.86],[.47,57,2.65],[.568,83,1.57],[.79,54,2.2],
            [.93,26,2.39],[1.28,108,1.61],[1.46,45,1.43],[1.62,62,2.01],[1.82,96,1.93]];
        const count=139;
        turn(197,count,(u,j)=>{
            let [r,y,w]=rim[j] || [27.63,19.2+(j-rim.length)*.985,.12];
            if(j===count)y=132.86;
            // Only a few percent departure from roundness.
            r+=smooth(10,20,r)*(.34*sin(u*6+.014*y)+.23*sin(13*u+.027*y)+.174*cos(24*u-.022*y));
            y+=w*(crest(u)-10.48);
            let surface=smooth(6,13,j);
            if(j>9) {
                const theta=u>PI?u-tau:u;
                let peak=0;
                for(const [angle,tip,width] of runs) {
                    if (Math.abs(theta-angle)>.47 || y>tip+6)continue;
                    const flow=(theta-angle)*28+.54*sin(2.81*angle+y*.14)+.51*cos(8*angle+y*.071);
                    const spread=width*(.78+.59*exp(-.037*(y-14))+.25*exp(-.34*Math.abs(y-tip)));
                    const dist=(flow/spread)**2+(max(0,y-tip)/width)**2;
                    const bead=min(1,max(0,1.24-dist));
                    const lip=width*(.778+.31*exp(-.21*Math.abs(y-tip)));
                    peak=max(peak,lip*Math.sqrt(bead)*smooth(9,16,j));
                }
                r+=peak+.36*exp(-.08*Math.abs(y-17));
                const ripple=sin(8*u-y*.032)+.47*cos(33*u+.23*y)+.55*sin(y*.33-3*u);
                r+=.168*ripple+.079*sin(17*u+1.4*y)+.044*cos(46*u-2.11*y);
                r+=.31*sin(2.*u+.26*y)*cos(u*13.-.45*y)*exp(-.014*y);
                surface+=min(1,peak*.56);
            }
            return [r*sin(u),y,r*cos(u),surface];
        });
        // The last run is still moving. The shoulder follows the body of
        // the drop, but the contact line stays pinned to the old wax.
        turn(32,85,(u,j)=>{
            const f=j/85;
            const y=31+43*f;
            const size=(.79+.23*sin(2.3*f)+.87*exp(-.5*((f-.937)/.041)**2))
                *Math.sqrt(max(.00009,min(1,(1.-f)*21)));
            const x=4.43+.42*sin(f*5.9)+.57*sin(4.31*f);
            return [x+size*sin(u),y,27.37+size*cos(u),3+f];
        });
        for(let j=0;j<3;j++) turn(12,71,(u,k)=>{
            const t=k/71;
            const turn=32*t+tau*j/3;
            const width=.89*(1-.28*smooth(.72,1.,t))*(.97+.07*sin(75*t));
            const x=.934*cos(turn)+.43*sin(4.4*t)+4.11*smooth(.58,1.13,t);
            const y=18.9-29.4*t+1.83*smooth(.82,1,t);
            return [x+width*sin(u),y,.61*sin(turn)+width*cos(u),5+t];
        });
        return [new Float32Array(vertices),new Uint16Array(elements)];
    }
    const body=`
        attribute vec3 model,normal;
        attribute float material;
        uniform vec4 joint;
        uniform vec4 heat;
        varying vec3 pos,n;
        varying float kind;
        void main(){
            vec3 p=model;
            kind=material;
            n=normal;
            float time=heat.x;
            float angle=.066+.078*smoothstep(-.66,1.7,time);
            mat2 yaw=mat2(cos(angle),-sin(angle),sin(angle),cos(angle));
            if (kind>=3.&&kind<4.5) {
                float fall=smoothstep(-.41,2.74,time);
                p.y+=25.*fall*(kind-3.);
                p.x+=1.1*fall*(kind-3.);
                p.z+=.211*fall;
            }
            if (kind>4.5) n=-normal;
            p.xz=yaw*p.xz;
            n.xz=yaw*n.xz;
            pos=p;
            // Look down into the pool at the beginning of the pull.
            float pitch=mix(.221,.103,smoothstep(-.61,1.49,time));
            float plane=pitch*(1.-smoothstep(34.,132.,p.y));
            vec2 q=vec2(p.x,p.y+p.z*plane);
            q*=1.+p.z*(.00087-.00053*smoothstep(-.58,1.52,time))*(1.-smoothstep(38.,126.,p.y));
            vec2 screen=joint.xy+mat2(joint.z,joint.w,-joint.w,joint.z)*q;
            gl_Position=vec4(screen*vec2(1.,-1.)/340.+vec2(-1.,1.),-p.z/56.,1.);
        }
    `;
    const surface=`
        precision highp float;
        uniform vec4 heat;
        varying vec3 pos,n;
        varying float kind;
        float hash(vec3 p){
            p=fract(p*vec3(.1031,.0973,.1099));
            p+=dot(p,p.yzx+29.87);
            return fract((p.x+p.y)*p.z);
        }
        void main(){
            float t=heat.x;
            float lit=heat.y;
            float fibre=hash(floor(pos*4.2));
            if(kind>4.5){
                float h=kind-5.;
                float spark=smoothstep(.69,.967,h+.101*fibre);
                float ash=1.-smoothstep(.04,.21,h);
                vec3 col=vec3(.259,.119,.043)*(.79+.36*fibre)+ash*.412;
                col+=vec3(.63,.221,.047)*pow(max(0.,dot(normalize(n),normalize(vec3(1.,-.24,.46)))),4.);
                col+=vec3(.374,.162,.042)*smoothstep(.18,.79,h);
                col+=spark*mix(vec3(.61,.074,.006),vec3(1.,.71,.109),fibre)*lit;
                gl_FragColor=vec4(col,1.);return;
            }
            float water=1.-smoothstep(.003,.89,kind);
            float run=smoothstep(1.,1.63,kind);
            float fresh=step(2.7,kind);
            vec3 V=normalize(vec3(-pos.x*.001,-.19,.994));
            vec3 N=normalize(n);
            vec3 lamp=vec3(heat.z*.59,heat.w,7.);
            vec3 ray=lamp-pos;
            float range=length(ray);
            vec3 L=ray/range;
            vec3 grain=vec3(sin(3.*pos.x+pos.y),cos(1.3*pos.z+pos.x),0.);
            N=normalize(N+(grain*.043+(fibre-.5)*vec3(.09,.081,.012))*(1.-.8*water-.73*fresh));
            float falloff=1./(1.+.000269*range*range);
            float skin=clamp(.47+.52*dot(L,N),0.,1.);
            float fresnel=pow(1.-max(.0,dot(N,V)),4.);
            float fibreShade=.964+.056*fibre;
            // A thicker optical path removes blue, then green. Side and
            // base of the pillar go dark while the top remains translucent.
            float d=max(0.,pos.y-13.6);
            float r=length(pos.xz);
            vec3 trans=exp(-d*vec3(.024,.033,.052));
            float clouds=sin(.387*pos.x+.19*pos.y)+cos(.19*pos.y-.31*pos.z)+sin(.182*pos.y+.2*pos.x);
            float sheath=.95+.024*clouds+.087*sin(pos.x*.571+.031*pos.y);
            vec3 wax=vec3(.69,.516,.352)*(.145+.58*skin)*falloff;
            wax+=vec3(.971,.49,.14)*trans*(.62+.61*skin)*sheath;
            wax+=vec3(.141,.11,.079)*(.641+.68*dot(N,normalize(vec3(.941,.07,.64))))*(1.-.64*water);
            wax*=.858+.145*skin+.127*run;
            // The returning light from the altar grazes the far right
            // and separates the frozen rivulets from the cylinder.
            vec3 key=normalize(vec3(.9,-.09,.12));
            float scatter=.051+.78*max(0.,dot(N,key));
            float rimLight=exp(-abs(pos.x+24.)*.38);
            wax+=vec3(.383,.239,.125)*scatter*(.89+.193*run);
            wax+=rimLight*vec3(.089,.092,.134)*(.31+.69*abs(N.x));
            wax+=vec3(.051,.039,.021)*(fibre-.47);
            wax*=1.-.154*smoothstep(115.,133.,pos.y);
            float wet=max(max(water,run*.41),fresh);
            float flare=max(0.,dot(normalize(L+V),N));
            float shine=.21*pow(flare,11.)+pow(flare,66.)*(.19+1.37*wet);
            shine+=.163*pow(max(.0,dot(normalize(vec3(.74,-.41,.53)),N)),26.);
            float rim=pow(max(0.,dot(N,normalize(vec3(-.931,-.239,.103)))),4.);
            float ripple=sin(2.42*r-t*4.)*.339+.12*sin(r*3.+t*7.);
            float glint=exp(-abs(pos.x-heat.z*.4+ripple)*.65)*smoothstep(1.,14.,pos.z);
            vec3 pool=mix(vec3(.399,.179,.041),vec3(.987,.678,.263),smoothstep(2.,18.,r));
            pool+=vec3(1.7,1.3,.71)*glint;
            vec3 material=mix(wax,pool,water)*fibreShade;
            material+=vec3(1.,.79,.47)*(shine+.36*wet*fresnel)*falloff;
            material+=vec3(.156,.187,.236)*rim;
            // Soft shoulder keeps the warm colour of overexposed edges.
            vec3 rgb=material*lit;
            vec3 excess=max(rgb-.71,vec3(0.));
            rgb=min(rgb,vec3(.71))+.29*(1.-exp(-excess/.29));
            gl_FragColor=vec4(rgb,1.);
        }
    `;
    // The vertical cells come from candle.js. Carry velocity and radius
    // through the column, then integrate smoke, hot soot and blue gas
    // along the viewing ray in the small rectangle that surrounds it.
    const plumeVertex=`
        attribute vec2 screen;
        uniform vec3 wick;
        varying vec2 q;
        void main(){
            q=vec2((screen.x-.5)*188.,screen.y*123.-22.);
            vec2 position=wick.xy+vec2(q.x,-q.y);
            gl_Position=vec4(position*vec2(1.,-1.)/340.+vec2(-1.,1.),0.,1.);
        }
    `;
    const plumeSurface=`
        precision highp float;
        uniform sampler2D profile;
        uniform vec4 power;
        varying vec2 q;
        float exp2d(float d,float k){return exp(-d*d*k);}
        float hill(float d){return 1./(1.+d*d);}
        vec3 flame(float x,float y) {
            float h=power.x;
            float t=power.y;
            float rise=clamp(y/h,0.,1.);
            vec4 jet=texture2D(profile,vec2((rise*37.+.5)/38.,.5));
            float bend=(jet.x+jet.y/255.-.5)*156.;
            float wind=jet.z-.5;
            float hot=power.z;
            float r=.3+sqrt(hot)*(8.68+wind*2.33+.265*cos(19.*t))*
                pow(max(0.,1.-rise),.818)*(1.-.25*exp(-11.*rise));
            float centre=bend+.34*sin(9.6*rise+8.4*t)*rise;
            float u=(x-centre)*mix(.91,1.19,rise);
            float foot=smoothstep(-.77,1.09,y);
            float top=1.-smoothstep(.73,1.018,y/h);
            float contrast=pow(.115+.885*hot,.33);
            vec3 acc=vec3(0.);
            float stepSize=r*.116;
            if(abs(u)<r+2.45&&y>-.81&&y<h+1.39) {
                for (int i=0;i<20;i++) {
                    float z=(float(i)-9.5)*stepSize;
                    float radial=length(vec2(u,z));
                    float d=radial/r;
                    // The lower centre contains unburned vapour. The
                    // brightest zone is a shell around that dark cone.
                    float rim=1.-smoothstep(r-.89,r+.58,radial);
                    float gas=foot*exp2d((d-.778),6.1)*exp2d(rise-.083,63.);
                    float core=1.-smoothstep(.09,.241,rise+.104*d);
                    float tail=.486+.514*exp2d(rise-.43,7.);
                    float skin=exp2d(d-.699,8.1);
                    float ash=(1.-core)*foot*tail*(1.-.11*abs(wind));
                    float current=.18*smoothstep(.16,.44,rise)+.31*skin;
                    float orange=smoothstep(.48,1.,rise);
                    vec3 blue=vec3(.038,.221,.783)*gas;
                    vec3 inner=mix(vec3(1.81,.725,.239),vec3(1.21,.319,.029),orange);
                    vec3 outer=mix(vec3(1.17,.491,.117),vec3(1.13,.242,.023),orange);
                    vec3 energy=inner*ash*(.278+current)+outer*.175*ash*skin+blue*.28;
                    acc+=energy*stepSize*rim*top;
                }
            }
            vec3 col=1.-exp(-acc*.926*contrast);
            float halo=hill(u*.094)*hill((y-h*.4)*.057)*smoothstep(-20.,0.,y);
            col+=vec3(.17,.043,.011)*halo;
            float bottom=exp2d(x-.5,.067)*exp2d(y-1.,.226);
            col+=vec3(.4,.23,.107)*bottom;
            float taper=1.-smoothstep(75.,93.,abs(x));
            col*=taper*(1.-smoothstep(68.,100.,y));
            return col;
        }
        void main(){
            vec3 color=flame(q.x,q.y)*smoothstep(.004,.463,power.z);
            gl_FragColor=vec4(color,1.);
        }
    `;
    window.polarisBeeswax=gl=>{
        const {program,mesh,quad}=window.PolarisGL;
        const wax=program(gl,body,surface,'The beeswax');
        const fire=program(gl,plumeVertex,plumeSurface,'The flame');
        const [geometry,indices]=dip();
        const solid=mesh(gl,wax.object,geometry,{model:3,normal:3,material:1});
        const vapour=mesh(gl,fire.object,new Float32Array(quad.flat()),{screen:2});
        const index=gl.createBuffer();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,indices,gl.STATIC_DRAW);
        const jet=gl.createTexture(),gas=new Uint8Array(38*4);
        gl.activeTexture(gl.TEXTURE1);
        gl.bindTexture(gl.TEXTURE_2D,jet);
        for (const filter of [gl.TEXTURE_MIN_FILTER,gl.TEXTURE_MAG_FILTER])
            gl.texParameteri(gl.TEXTURE_2D,filter,gl.LINEAR);
        for (const axis of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])
            gl.texParameteri(gl.TEXTURE_2D,axis,gl.CLAMP_TO_EDGE);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,38,1,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
        gl.activeTexture(gl.TEXTURE0);
        return {
            pillar(t,x,y,c,s,air) {
                gl.useProgram(wax.object);
                gl.enable(gl.DEPTH_TEST);
                gl.depthFunc(gl.LEQUAL);
                gl.clear(gl.DEPTH_BUFFER_BIT);
                solid.bind();
                gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
                gl.uniform4f(wax.u.joint,x,y,c,s);
                gl.uniform4f(wax.u.heat,t,air.power,air.dx,air.dy);
                gl.drawElements(gl.TRIANGLES,indices.length,gl.UNSIGNED_SHORT,0);
                gl.disable(gl.DEPTH_TEST);
            },
            flame(x,y,sx,sz,h,strength,burn,t){
                if (burn<.004) return;
                for(let j=0;j<38;j++) {
                    const at=4*j;
                    const f=Math.min(255,Math.max(0,255*(sx[j]*strength/156+.5)));
                    gas[at]=Math.floor(f);
                    gas[at+1]=Math.round((f-gas[at])*255);
                    gas[at+2]=Math.max(0,Math.min(255,128+sz[j]*9.));
                }
                gl.activeTexture(gl.TEXTURE1);
                gl.bindTexture(gl.TEXTURE_2D,jet);
                gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,38,1,gl.RGBA,gl.UNSIGNED_BYTE,gas);
                gl.useProgram(fire.object);
                vapour.bind();
                gl.uniform1i(fire.u.profile,1);
                gl.uniform3f(fire.u.wick,x+.55,y+1.55,0);
                gl.uniform4f(fire.u.power,Math.max(.1,h),t,burn,0);
                gl.enable(gl.BLEND);
                gl.blendFunc(gl.ONE,gl.ONE);
                gl.drawArrays(gl.TRIANGLES,0,6);
                gl.disable(gl.BLEND);
                gl.activeTexture(gl.TEXTURE0);
            },
            close() {
                for(const b of [solid.buffer,vapour.buffer,index])gl.deleteBuffer(b);
                for(const p of [wax,fire])gl.deleteProgram(p.object);
                gl.deleteTexture(jet);
            }
        };
    };
})();
