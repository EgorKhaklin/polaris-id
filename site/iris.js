// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// An iris for the wallet's selective disclosure example. The sixteen
// leaves, ring gear, pinions and index are separate solids in one mesh.
// All coordinates are in units of the outer radius, +z towards the viewer.
(() => {
    'use strict';
    const chapter=document.querySelector('#how-it-works');
    const face=chapter?.querySelector('.iris');
    const print=face?.querySelector('img');
    const canvas=face?.querySelector('canvas');
    if(!canvas||!window.PolarisGL) return;
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const rows=[...chapter.querySelectorAll('.disclosures li')];
    const entry=chapter.querySelector('.entry');
    const {min,max,abs,cos,sin,PI,exp,hypot}=Math;
    const tau=2*PI, quarter=PI/2;
    const clamp=x=>min(1,max(0,x));
    const ease=x=>clamp(x)**2*(3-2*clamp(x));
    const {prepare,mesh,texture}=window.PolarisGL;

    function machining() {
        const data=[],cells=[];
        // Each spindle stores the centre of rotation and the train to
        // which it belongs. 0 is the case, 1 the toothed ring with the
        // hand on it, 2 the pinions and 3 the spring steel leaves.
        let x0=0,y0=0,train=0;
        function axle(x=0,y=0,t=0) {x0=x;y0=y;train=t;}
        function point(x,y,z,a,b,c,alloy) {
            data.push(x,y,z,a,b,c,alloy,x0,y0,train);
        }
        function net(n,m,fn) {
            const origin=data.length/10;
            for(let i=0;i<=n;i++)for(let j=0;j<=m;j++) {
                fn(i,j,i/n,j/m);
                const k=origin+i*(m+1)+j;
                if(i<n&&j<m) cells.push(k,k+1,k+m+1,k+1,k+m+2,k+m+1);
            }
        }
        // Profiles run outwards. Chamfers get their own normals to catch
        // the local candle and the tall windows above the workbench.
        function lathe(x,y,path,alloy,n=192) {
            const profile=[];
            for(let k=1;k<path.length;k++){
                const [r,h]=path[k-1], [s,z]=path[k];
                const d=hypot(r-s,h-z);
                if(!d) continue;
                for(const [u,v] of [path[k-1],path[k]]) profile.push([u,v,(h-z)/d,(s-r)/d]);
            }
            net(n,profile.length-1,(i,j,t)=>{
                const [r,h,nr,nz]=profile[j],u=cos(t*tau),v=sin(t*tau);
                point(x+r*u,y+r*v,h,nr*u,nr*v,nz,alloy);
            });
        }
        function ring(r,R,z,h,bevel,kind,n=192,x=0,y=0){
            lathe(x,y,[[r,z],[r,h-bevel],[r+bevel,h],[R-bevel,h],[R,h-bevel],[R,z]],kind,n);
        }
        function rim(r,z,b,kind=0) {
            net(216,6,(_,j,t,s)=>{
                const a=PI*(1-s),u=cos(t*tau),v=sin(t*tau);
                const r1=r+b*cos(a);
                point(u*r1,v*r1,z+b*sin(a),u*cos(a),v*cos(a),sin(a),kind);
            });
        }
        function strap(x,y,a,d,h,z,thick,kind) {
            const u=cos(a),v=sin(a);
            net(4,2,(i,j)=>{
                const s=i%4===0||i===1?1:-1;
                const side=i===0||i>=3?1:-1;
                const dx=s*d*(j===2?.93:1),dy=side*h*(j===2?.79:1);
                const dz=j===0?0:j===1?thick*.81:thick;
                const nx=j===2?0:s*.24,ny=j===2?0:side*.96;
                point(x+dx*u-dy*v,y+dy*u+dx*v,z+dz,nx*u-ny*v,ny*u+nx*v,j===2?1:.17,kind);
            });
            const mid=data.length/10;
            for(const s of [-1,1])for(const q of [-1,1]){
                point(x+d*s*u*.93-h*q*v*.79,y+d*s*v*.93+h*q*u*.79,z+thick,0,0,1,kind);
            }
            cells.push(mid,mid+1,mid+2,mid+1,mid+2,mid+3);
        }
        // A round pin, pressed in and polished off. Nothing here is slotted.
        function pin(x,y,r,z,kind=4) {
            lathe(x,y,[[0,z],[r*.6,z],[r,z-r*.3],[r,z-r*.9]],kind,20);
        }
        // The common pitch module makes the wheel and its eight pinions
        // conjugate. An 84-tooth ring drives each 12-tooth wheel 7:1.
        function gear(x,y,r,count,bore,z,h,phase,kind) {
            const module=.608/42;
            const outline=[];
            for(let i=0;i<count;i++) {
                for(const [t,dr] of [[-.388,-1.25],[-.315,-1.15],[-.178,.84],[-.144,1],[.144,1],[.178,.84],[.315,-1.15],[.388,-1.25]]){
                    const a=(i+t)*tau/count+phase;
                    const R=r+dr*module;
                    outline.push([R*cos(a),R*sin(a),cos(a),sin(a)]);
                }
            }
            const n=outline.length;
            net(n,4,(i,j)=>{
                const [u,v,c,s]=outline[i%n],f=outline[(i+1)%n],p=outline[(i+n-1)%n];
                const len=hypot(f[1]-p[1],p[0]-f[0]);
                const nx=(f[1]-p[1])/len,ny=(p[0]-f[0])/len;
                if(j===0) return point(x+bore*c,y+bore*s,z+h,0,0,1,kind);
                const cut=j===1||j===2?.0046:0;
                const k=j===1?0:j===2?.717:1;
                point(x+u-cut*c,y+v-cut*s,j===4?z:j===3?z+h-.0046:z+h,nx*k,ny*k,j===1?1:j===2?.71:0,kind);
            });
        }
        // Case, stepped mouldings and the black enamel chapter ring.
        lathe(0,0,[[0,-.108],[.96,-.108],[.991,-.111],[1,-.119],[1,-.186],[.981,-.202]],5);
        ring(.773,.992,-.157,.074,.012,2);
        ring(.792,.944,.069,.083,.004,3);
        ring(.954,.989,.021,.092,.009,0);
        rim(.944,.09,.008);
        rim(.933,.085,.0024);
        rim(.808,.086,.004);
        rim(.789,.092,.006);
        ring(.508,.565,-.086,.081,.007,2);
        ring(.523,.555,.081,.092,.003,1);
        rim(.514,.087,.005);
        rim(.533,.093,.003);
        rim(.559,.071,.008);
        // The centre is a die under the shutter, never part of a leaf.
        lathe(0,0,[[0,-.089],[.501,-.089],[.516,-.101]],6);
        rim(.481,-.089,.009,2);
        rim(.467,-.088,.004);
        rim(.366,-.087,.003,1);
        axle(0,0,1);
        gear(0,0,.608,84,.54,-.059,.066,0,1);
        ring(.566,.578,.003,.02,.004,0);
        axle();
        // The wheels stand between the numerals, so each of the four places
        // where the hand stops is clear ground.
        for(let i=0;i<8;i++){
            const a=(i+.5)*tau/8;
            const x=(.608+.608/7)*cos(a),y=(.608+.608/7)*sin(a);
            const phase=a+PI+(PI-84*a)/12;
            axle(x,y,2);
            gear(x,y,.608/7,12,.052,-.064,.071,phase,1);
            for(let j=0;j<4;j++) {
                const b=j*quarter+phase;
                strap(x+.033*cos(b),y+.033*sin(b),b,.025,.0098,-.049,.052,1);
            }
            lathe(x,y,[[0,.015],[.025,.015],[.029,.01],[.029,-.072]],0,24);
            axle();
            pin(x,y,.012,.022);
        }
        // A canted leaf slides under its neighbour as it turns. Keeping
        // the cutting edge above the tail avoids a seam at the last leaf.
        for(let i=0;i<16;i++) {
            const a=i*tau/16,u=cos(a),v=sin(a);
            const x=.566*u,y=.566*v;
            axle(x,y,3);
            net(32,8,(_,j,t)=>{
                const d=t*.657-.026,r=d/.566;
                const curve=.072*sin(PI*r);
                const w=.311-.157*t;
                const depth=[0,0,.002,.004,.008,.014,.046,w*.637,w][j];
                const y1=curve-depth;
                const z=.044-depth*.12-d*.136-[.004,.0015,0,0,0,0,0,0,0][j];
                const slope=.4*cos(PI*r);
                const edge=[-1,-.71,-.34,.0,.146,.146,.146,.146,.146][j];
                const l=1/hypot(slope*edge,edge,1);
                point(x-d*u-y1*v,y-d*v+y1*u,z,-l*edge*(v-slope*u),l*edge*(u+slope*v),l,j<4?9:7+i%2);
            });
            axle();
            pin(.543*u,.543*v,.0075,.1);
        }
        // The hand is bolted to the toothed ring by a collar and turns with
        // it. Its tip stops at the inner edge of the blue ring, short of the
        // numeral it shows.
        axle(0,0,1);
        net(20,5,(_,j,t)=>{
            const b=quarter+.2*(t-.5),r=[.567,.567,.571,.6,.604,.604][j];
            const z=[.004,.036,.041,.041,.036,.004][j],n=[-1,-.7,0,0,.7,1][j];
            point(r*cos(b),r*sin(b),z,n*cos(b),n*sin(b),Math.sqrt(1-n*n),0);
        });
        for(const q of [-1,1]) pin(.5855*cos(quarter+q*.07),.5855*sin(quarter+q*.07),.0085,.046);
        for(const q of [-1,1]) {
            const foot=data.length/10,edge=[[.013,.588],[.021,.632],[.0012,.766]];
            for(const [,y] of [[0,.588],[0,.632],[0,.766]]) point(0,y,.062,q*.42,0,.907,10);
            for(const [x,y] of edge) point(q*x,y,.05,q*.42,0,.907,10);
            for(const [x,y] of edge) point(q*x,y,.05,q,.1,.1,10);
            for(const [x,y] of edge) point(q*x,y,.034,q,.1,.1,10);
            for(const k of [0,1]) for(const [m,n] of [[0,3],[6,9]])
                cells.push(foot+m+k,foot+m+k+1,foot+n+k,foot+m+k+1,foot+n+k+1,foot+n+k);
        }
        if(data.length/10>65535) throw new RangeError('Iris requires another draw index.');
        // Only the leaves are cut to shape in the shader. Drawn on their
        // own and last, they leave the graphics chip free to skip every
        // surface of the rest that another one hides.
        const solid=[],leaves=[];
        for(let i=0;i<cells.length;i+=3) {
            const kind=data[cells[i]*10+6];
            (kind>6.5&&kind<9.5?leaves:solid).push(cells[i],cells[i+1],cells[i+2]);
        }
        return [new Float32Array(data),new Uint16Array(solid.concat(leaves)),solid.length];
    }

    // A ruled plate at the back of the iris and the fixed Roman dial.
    // The alpha also acts as a height field for the cut edge of the gold.
    function dial() {
        const glass=document.createElement('canvas');
        const half=1024;
        glass.width=glass.height=2*half;
        const g=glass.getContext('2d');
        g.translate(half,half);
        g.scale(half,half);
        g.strokeStyle=g.fillStyle='white';
        function path(points,w,a=1,solid=false) {
            g.globalAlpha=a;
            g.lineWidth=w;
            g.beginPath();
            for(const p of points) g.lineTo(...p);
            if(solid) g.fill(); else g.stroke();
        }
        function scribe(r,w,a=1) {
            g.beginPath();
            g.arc(0,0,r,0,tau);
            g.globalAlpha=a;
            g.lineWidth=w;
            g.stroke();
        }
        // Set by the ink, not by the advance: every word is centered on x
        // and every capital on y.
        function words(text,x,y,size,weight,space=0) {
            g.save();
            g.scale(.001,.001);
            g.font=weight+' '+size*1000+'px Cinzel, Georgia, serif';
            g.globalAlpha=1;
            g.textAlign='left';
            const ink=[...text].map(c=>g.measureText(c));
            const last=ink[ink.length-1];
            const width=ink.slice(0,-1).reduce((n,m)=>n+m.width+space*1000,0);
            let pos=x*1e3-(width+last.actualBoundingBoxRight-ink[0].actualBoundingBoxLeft)/2;
            const foot=y*1e3+(ink[0].actualBoundingBoxAscent-ink[0].actualBoundingBoxDescent)/2;
            [...text].forEach((c,i)=>{
                g.fillText(c,pos,foot);
                pos+=ink[i].width+space*1000;
            });
            g.restore();
            return (width+last.actualBoundingBoxRight+ink[0].actualBoundingBoxLeft)/1e3;
        }
        function flare(x,y,n,r,h,base,k=1) {
            const shape=[];
            for(let i=0;i<n*2;i++) {
                const a=i*PI/n;
                const d=i%2?base:i%4?h:r;
                shape.push([x+cos(a)*d,y+sin(a)*d]);
            }
            path(shape,0,k,true);
        }
        // Words on the plate follow its rim: over the top, or under the foot.
        function arc(text,r,size,foot) {
            g.save();
            g.scale(.001,.001);
            g.globalAlpha=1;
            g.textAlign='center';
            g.font='600 '+size*1000+'px Cinzel, Georgia, serif';
            const gap=size*150,wide=[...text].map(c=>g.measureText(c).width+gap);
            let s=-wide.reduce((a,b)=>a+b,0)/2;
            [...text].forEach((c,i)=>{
                const a=(s+wide[i]/2)/(r*1000);
                s+=wide[i];
                g.save();
                g.rotate(foot?-a:a);
                g.fillText(c,0,(foot?1:-1)*r*1000);
                g.restore();
            });
            g.restore();
        }
        for(const r of [.925,.353,.342])scribe(r,.0024,.64);
        for(let i=0;i<240;i++) {
            g.save();g.rotate(tau*i/240);
            const major=i%5===0;
            if(i%60) path([[0,-.928],[0,major?-.909:-.918]],major?.0046:.0019,.93);
            if(i%15===0&&i%60) flare(0,-.858,4,.023,.023,.006);
            g.restore();
        }
        for(let i=0;i<4;i++) {
            // The last one is wider and stands a little further out, so that
            // it is as clear of the ring as of the minute track.
            const r=i===3?.866:.855;
            words(['I','II','III','IV'][i],r*sin(i*quarter),-r*cos(i*quarter),.087,600);
        }
        // What the leaves cover: these two are on the card and are not shown.
        arc('NAME',.384,.102,false);
        arc('BIRTH DATE',.454,.102,true);
        for(const s of [-1,1]) flare(.418*s,0,4,.03,.03,.007);
        // The answer, alone on the center of the instrument.
        words('18',-.105,0,.331,500,-.011);
        path([[.08,0],[.244,0]],.022);
        path([[.162,-.082],[.162,.082]],.022);
        return glass;
    }

    const vertex=`
        attribute vec3 pos,normal;
        attribute vec4 part;
        uniform vec3 view;
        uniform vec4 motion;
        uniform float casting;
        varying vec3 p,n,local,eye;
        varying vec4 lightSpace;
        const vec2 slope=vec2(-.62,.73);
        mat2 turn(float a){
            return mat2(cos(a),sin(a),-sin(a),cos(a));
        }
        void main(){
            float w=part.w;
            float delta=w<.5?0.:w<1.5?motion.x:w<2.5?-7.*motion.x:motion.y;
            mat2 spin=turn(delta);
            vec3 point=vec3(spin*(pos.xy-part.yz)+part.yz,pos.z);
            vec3 axis=vec3(spin*normal.xy,normal.z);
            local=vec3(pos.xy,part.x);
            p=point;
            lightSpace=vec4((point.xy-slope*point.z)*.825,-point.z*3.8,1.);
            if(casting>.5) {
                gl_Position=lightSpace;
                return;
            }
            // Perspective with a long lens, square to the face: every ring
            // keeps one center at every depth. Only the light moves.
            vec3 c=vec3(0.,0.,5.31);
            c.yz=turn(-view.y)*c.yz;
            c.xz=turn(-view.x)*c.xz;
            eye=c-p;
            n=axis;
            gl_Position=vec4(view.z*point.xy,-point.z*.72,1.-point.z/5.31);
        }`;
    const depth=`
        precision highp float;
        varying vec3 p,local;
        void main(){
            if(local.z>6.5&&local.z<9.5&&dot(p.xy,p.xy)>.318) discard;
            gl_FragColor=vec4(vec3(gl_FragCoord.z),1.);
        }`;
    const fragment=`
        precision highp float;
        varying vec3 p,n,local,eye;
        varying vec4 lightSpace;
        uniform sampler2D cut,room,occluders;
        uniform vec4 motion,beat;
        uniform vec2 texel,hush;
        float sat(float f) {return clamp(f,0.,1.);}
        float sq(float f) {return f*f;}
        float noise(vec2 x){
            vec3 s=fract(x.xyx*vec3(.1031,.1069,.1171));
            s+=dot(s,s.yzx+33.33);
            return fract((s.x+s.y)*s.z);
        }
        float lit(vec3 v,vec2 d){
            float z=texture2D(occluders,v.xy+texel*d).r;
            return smoothstep(-.004,.003,z-v.z);
        }
        float keyLight(vec3 N){
            vec3 q=lightSpace.xyz*.5+.5;
            q.z-=.006+.006*(1.-max(N.z,0.));
            return .2*(lit(q,vec2(0.))+lit(q,vec2(1.2,.6))+lit(q,vec2(-.6,1.2))+
                       lit(q,vec2(.6,-1.2))+lit(q,vec2(-1.2,-.6)));
        }
#ifndef BLADE
        // The plate lies deep under the leaves, so the edge of the shade they
        // throw on it is soft: many looks at the lamp, spread over its width.
        float deepLight(){
            vec3 q=lightSpace.xyz*.5+.5;
            q.z-=.012;
            float s=0.,at=6.2832*fract(52.98*fract(dot(gl_FragCoord.xy,vec2(.06711,.00584))));
            for(int i=0;i<24;i++){
                float k=float(i)+.5,a=k*2.39996+at;
                s+=lit(q,vec2(cos(a),sin(a))*sqrt(k/24.)*.027/texel);
            }
            return s/24.;
        }
#endif
        vec3 candle(vec3 R,vec3 L,float gloss){
            vec3 t=R-normalize(L);
            float d=t.x*t.x+.42*t.y*t.y+t.z*t.z;
            return vec3(1.,.738,.398)*(1.19*exp(-d*15.)+3.4*exp(-d*gloss));
        }
        vec3 windowLight(vec3 R,vec3 L){
            vec3 t=R-normalize(L);
            float w=exp(-sq(t.x*4.)-sq(t.y*1.63)-sq(t.z*3.7));
            return vec3(.58,.782,1.)*w*(1.4+.82*pow(.5+.5*cos(t.x*35.),6.));
        }
        void main(){
            float id=local.z,r=length(p.xy);
#ifdef BLADE
            const bool leaf=true;
            if(r>.564) discard;
#else
            const bool leaf=false;
#endif
            vec3 V=normalize(eye),N=normalize(n);
            vec2 radial=p.xy/max(.001,r);
            vec2 uv=local.xy*vec2(.5,-.5)+.5;
            float etch=0.;
            if(abs(id-3.)<.5||abs(id-6.)<.5) {
                etch=texture2D(cut,uv,-.8).a;
                vec2 slope=vec2(texture2D(cut,uv+vec2(.00068,0.),-.8).a,
                                texture2D(cut,uv+vec2(0.,.00068),-.8).a)-etch;
                N=normalize(N+vec3(-slope.x,slope.y,0.)*.26);
            }
            float satin=noise(floor(local.xy*721.));
            float g=(noise(floor(local.xy*1392.))-.5);
            float a=atan(p.y,p.x+.00001);
            float brushed=noise(vec2(floor(length(local.xy)*884.),floor(a*5.)));
            // The ring, the wheels and the hand are turned and polished. The
            // case keeps its brushed face.
            float cleaned=r<.787&&(id<1.5||id>9.5||abs(id-4.)<.5)?1.:0.;
            float rough=1.-.8*cleaned;
            float grain=.025*(satin-.5)+.012*g+.024*(brushed-.5);
            N=normalize(N+rough*vec3(radial*(grain*1.52)+vec2(.023*g,.019*satin),0.));
            vec3 gold=vec3(.935,.704,.399);
            vec3 brass=vec3(.8,.57,.305);
            vec3 alloy=id<.5?gold:id<1.5?brass:id<2.5?vec3(.072,.07,.068):
                id<3.5?vec3(.071,.089,.111):id<4.5?gold*.8:id<5.5?vec3(.033,.039,.047):
                id<6.5?vec3(.064,.101,.145):id<7.5?vec3(.168,.185,.209):id<8.5?vec3(.153,.172,.195):id<9.5?brass:vec3(1.12,.985,.76);
#ifdef BLADE
            // The gold line on the edge of a leaf, as fine as the screen draws.
#ifdef GL_OES_standard_derivatives
            float w=clamp(fwidth(id),.02,.6);
#else
            const float w=.3;
#endif
            alloy=mix(id<7.5?vec3(.168,.185,.209):vec3(.153,.172,.195),brass*.86,smoothstep(8.4-w,8.4+w,id));
#endif
            alloy=mix(alloy,gold,etch);
            float vis=keyLight(N);
#ifndef BLADE
            if(abs(id-6.)<.5) vis=mix(1.,deepLight(),.72);
#endif
            vec3 L=normalize(vec3(-.62,.73,1.));
            vec3 R=reflect(-V,N);
            vec3 vault=texture2D(room,clamp(R.xy*vec2(.64,-.78)+.5,.01,.99)).rgb;
            float side=sat(.51-dot(p,vec3(.61,-.82,0.))*.39);
            float fres=pow(1.-sat(dot(V,N)),3.);
            float glint=pow(sat(dot(R,L)),65.);
            vec3 fire=candle(R,vec3(.56,.24,.97)-p*.46,98.)*(.63+beat.w*.065);
            vec3 blue=windowLight(R,vec3(-.67,.37,.66)-p*.34);
            vec3 glimmer=fire+blue+windowLight(R,vec3(-.83,-.78,.35)-p*.5)*.74;
            vec3 light=vec3(.205,.223,.247)+.162*side+
               max(dot(N,L),0.)*vec3(.49,.414,.326)*vis+vault*.75+glimmer*(.49+.28*vis)+.92*glint*vis;
            // Fine radial machining catches lights in broad anisotropic bands.
            float turn=dot(radial,normalize(vec2(-.56,.46)+V.xy));
            float stripe=pow(abs(turn),36.)+.52*pow(abs(turn),5.);
            light*=.537+.706*stripe+.158*mix(brushed,.5,.8*cleaned)+.12*g*rough;
            // An edge that looks up at the lamp is bright, the opposite one dark.
            light*=1.+.72*cleaned*dot(N.xy,vec2(-.647,.762));
            float glancing=dot(radial,normalize(vec2(.911,.12)+V.xy));
            light+=vec3(1.,.86,.71)*pow(abs(glancing),62.)*(.6+.36*vis);
            float shade=.88+.12*vis,spared=0.;
            if(r<.783&&r>.557&&p.z<.041) shade*=.62+.37*vis;
            if(leaf) {
                shade*=.77+.2*cos(16.*(a-motion.y)+11.*r)+.09*vis;
                shade*=1.-.57*smoothstep(.43,.528,r);
            }
            if(abs(id-6.)<.5){
                shade=.42+.38*vis+.2*smoothstep(.09,.45,motion.y);
                light+=vec3(.103,.174,.25)*max(0.,1.-1.5*r);
                float seal=beat.y*exp(-sq((r-.298)*32.));
                float passing=beat.x*exp(-sq((p.x+.42*p.y-.63*beat.z)*5.8));
                light+=vec3(.96,.78,.49)*(seal*.467+passing*.44);
                // The lamp is on the two names until the leaves cover them.
                // Then it is on the answer.
                float answer=1.-smoothstep(.3,.33,r);
                light+=etch*mix(1.7,mix(.12,1.5,hush.y),answer);
                spared=answer*mix(.35,1.,etch);
            } else if(abs(id-3.)<.5) {
                // The numeral the hand has reached is lit.
                light+=etch*(.35+1.9*exp(-sq(9.*(1.-cos(a-motion.x-1.570796))*4.))*step(.79,r)*step(r,.905));
            }
            vec3 col=alloy*light*shade;
            col+=fres*(.09+.34*glimmer)*shade;
            col+=vec3(.012,.014,.019)*(.69+.6*mix(satin,.5,.8*cleaned));
            col*=1.-.62*hush.x*(1.-spared);
            col=1.-exp(-col*1.37);
            gl_FragColor=vec4(pow(max(col,vec3(.0001)),vec3(.914)),1.);
        }`;

    async function build() {
        canvas.width=canvas.height=1;
        const gl=canvas.getContext('webgl',{alpha:true,antialias:true,depth:true});
        if(!gl) return null;
        const [room,front,blade,shadow]=await Promise.all([
            // Only a reflection. Without it the brass mirrors a dark room.
            window.PolarisGL.photograph('cathedral/basilica-map.webp').catch(()=>{
                const dark=document.createElement('canvas');
                dark.width=dark.height=4;
                const g=dark.getContext('2d');
                g.fillStyle='#1d1712';
                g.fillRect(0,0,4,4);
                return dark;
            }),
            prepare(gl,vertex,fragment,'Iris'),
            prepare(gl,vertex,(gl.getExtension('OES_standard_derivatives')?'#extension GL_OES_standard_derivatives : enable\n':'')
                +'#define BLADE\n'+fragment,'Iris leaves'),
            prepare(gl,vertex,depth,'Iris depth')
        ]);
        const [parts,faces,solid]=machining();
        const fields={pos:3,normal:3,part:4};
        const main=mesh(gl,front.object,parts,fields);
        const cut=[['pos',3,0],['normal',3,12],['part',4,24]]
            .map(([name,count,offset])=>[gl.getAttribLocation(blade.object,name),count,offset]);
        const indices=gl.createBuffer();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,indices);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,faces,gl.STATIC_DRAW);
        const turnShadow=gl.getAttribLocation(shadow.object,'part');
        const posShadow=gl.getAttribLocation(shadow.object,'pos');
        await document.fonts.load('500 32px Cinzel');
        texture(gl,dial(),0,false,gl.ALPHA);
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        texture(gl,room,1);
        const size=Math.min(innerWidth<600?1024:1536,
            gl.getParameter(gl.MAX_TEXTURE_SIZE),gl.getParameter(gl.MAX_RENDERBUFFER_SIZE));
        const light=gl.createFramebuffer();
        gl.bindFramebuffer(gl.FRAMEBUFFER,light);
        gl.activeTexture(gl.TEXTURE2);
        const map=gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D,map);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,size,size,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
        for(const axis of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,axis,gl.CLAMP_TO_EDGE);
        gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,map,0);
        const buffer=gl.createRenderbuffer();
        gl.bindRenderbuffer(gl.RENDERBUFFER,buffer);
        gl.renderbufferStorage(gl.RENDERBUFFER,gl.DEPTH_COMPONENT16,size,size);
        gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.DEPTH_ATTACHMENT,gl.RENDERBUFFER,buffer);
        if(gl.checkFramebufferStatus(gl.FRAMEBUFFER)!==gl.FRAMEBUFFER_COMPLETE) return null;
        gl.enable(gl.DEPTH_TEST);
        for(const {object,u} of [front,blade]) {
            gl.useProgram(object);
            gl.uniform1i(u.cut,0);
            gl.uniform1i(u.room,1);
            gl.uniform1i(u.occluders,2);
            gl.uniform2f(u.texel,1/size,1/size);
        }
        let change=-100,odd=false;
        function draw(turn,opening,yaw,pitch,time,level,dusk) {
            if(gl.isContextLost()) return false;
            // The ring carries the hand a quarter further at every step and
            // drives the eight wheels. Its cam shuts the leaves on the way to
            // the second. Only parts in motion need a new occlusion map.
            const positions=[-quarter*turn,opening,0,0];
            // While they move, every second frame is enough.
            if(abs(change-turn)>.0001&&((odd=!odd)||abs(change-turn)<.002||abs(change-turn)>.2)) {
                gl.useProgram(shadow.object);
                gl.bindFramebuffer(gl.FRAMEBUFFER,light);
                gl.viewport(0,0,size,size);
                gl.clearColor(1,1,1,1);
                gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
                gl.uniform4fv(shadow.u.motion,positions);
                gl.uniform1f(shadow.u.casting,1);
                gl.bindBuffer(gl.ARRAY_BUFFER,main.buffer);
                gl.vertexAttribPointer(posShadow,3,gl.FLOAT,false,40,0);
                gl.vertexAttribPointer(turnShadow,4,gl.FLOAT,false,40,24);
                gl.enableVertexAttribArray(posShadow);
                gl.enableVertexAttribArray(turnShadow);
                gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
                change=turn;
            }
            gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            gl.viewport(0,0,canvas.width,canvas.height);
            gl.clearColor(0,0,0,0);
            gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
            const scan=clamp((turn-1)*1.02);
            function pose({object,u}) {
                gl.useProgram(object);
                gl.uniform4fv(u.motion,positions);
                gl.uniform1f(u.casting,0);
                gl.uniform4f(u.beat,sin(PI*scan)**2,level,2*scan-1,
                    .39*sin(time*3.8+.3*sin(time))+.17*sin(time*11.1));
                gl.uniform3f(u.view,yaw,pitch,.885);
                gl.uniform2f(u.hush,dusk,ease(turn));
            }
            pose(front);
            main.bind();
            gl.drawElements(gl.TRIANGLES,solid,gl.UNSIGNED_SHORT,0);
            pose(blade);
            for(const [at,count,offset] of cut) if(at>=0) {
                gl.enableVertexAttribArray(at);
                gl.vertexAttribPointer(at,count,gl.FLOAT,false,40,offset);
            }
            gl.drawElements(gl.TRIANGLES,faces.length-solid,gl.UNSIGNED_SHORT,solid*2);
            return true;
        }
        return draw;
    }

    let age=0,readout=0,speed=0,target=0,manual=false;
    let dusk=0,lull=0,sunk=false,written=false;
    let aimX=0,aimY=0,pan=0,tilt=0,held=null;
    let visible=false,renderer=null,primed=false,frame=0,last=0,resize=true,portion=1;
    const controls=[];
    // The page works the shutter: open while both names come into the light,
    // closed on the answer when the dial stands in the middle of the window.
    // The hand only ever goes from one numeral to the next. A choice made by
    // hand holds until the page has moved on.
    let middle=0,home=.5,clear=.85,page=0,feet=[0,0,0,0],entered=0;
    let step=0,since=0,pace=0,chosen=0,passed=false;
    const survey=()=>{
        // Laid out, not drawn.
        const stand=e=>{let y=0;for(;e;e=e.offsetParent)y+=e.offsetTop;return y;};
        middle=stand(face)+face.offsetHeight/2;
        // From here up both names are in the window.
        clear=1-.25*face.offsetHeight/innerHeight;
        feet=rows.map(row=>stand(row)+row.offsetHeight*.7-innerHeight);
        entered=stand(entry)+entry.offsetHeight+4-innerHeight;
        // Where the dial stands when a link has led here.
        const landing=window.pageDust?.place?.(chapter);
        if(landing) home=max(.45,(middle-landing)/innerHeight);
    };
    new ResizeObserver(survey).observe(document.body);
    addEventListener('resize',survey);
    addEventListener('load',survey);
    function stage(dt) {
        const c=(middle-scrollY)/innerHeight,moved=(scrollY-page)/innerHeight;
        page=scrollY;
        // How fast the page goes down, in windows a second. A jump is no pace.
        if(dt) pace+=((abs(moved)>.5?0:min(3,moved/dt))-pace)*(1-exp(-9*dt));
        if(manual) {step=target;since=0;return step;}
        // A step is read from when the hand has arrived and the light is back.
        if(step?abs(readout-step)<.05&&lull<=0:c<clear) since+=dt;
        if(step>2) return step;
        // A visitor on the move gets the next step sooner, and the leaves set
        // off early enough to be shut in the middle of the window. At rest
        // there is time to read, and no step comes on outside the window.
        const going=pace>.12;
        const line=[home+.05,home-.1,home-.2][step];
        if(going?since>[.3,.35,.3][step]&&c-.4*pace<line
            :since>[1.3,2.5,2.1][step]&&c<home+.15&&scrollY>feet[step+1]) {step++;since=0;}
        return step;
    }
    function mark(index) {
        if(target===index&&controls[index]?.getAttribute('aria-pressed')==='true') return;
        target=index;
        rows.forEach((row,i)=>{
            row.classList.toggle('cued',i===index);
            controls[i].setAttribute('aria-pressed',String(i===index));
        });
    }
    function select(index) {
        manual=true;
        chosen=scrollY;
        mark(index);
        request();
    }
    function render(now) {
        frame=0;
        if(!visible||document.hidden||!renderer) return;
        const dt=last?min(.16,max(0,(now-last)*.001)):0;
        last=now;
        const share=window.PolarisGL.share(min(3,max(1.5,devicePixelRatio)));
        if(resize||share!==portion){
            portion=share;
            const width=canvas.getBoundingClientRect().width;
            const n=min(1792,Math.round(share*width*min(3,max(1.5,devicePixelRatio))));
            if(!n) return;
            if(canvas.width!==n) canvas.width=canvas.height=n;
            resize=false;
        }
        if(!quiet.matches) age+=dt;
        if(manual&&!held&&!quiet.matches&&abs(scrollY-chosen)>.16*innerHeight) manual=false;
        const near=middle-scrollY>.25*innerHeight;
        const place=quiet.matches?3:stage(dt);
        if(!manual&&quiet.matches) mark(3);
        // Solve an angular spring exactly for the elapsed display time.
        // Slowing the detent near the end avoids the one-frame click of
        // a different gear phase at 60/120 Hz.
        if(quiet.matches) {
            readout=target;speed=pan=tilt=0;
        } else {
            const spring=held?17:manual?5.45:6+5*clamp(pace*2);
            const desired=held?held.position:manual?target:place;
            const travel=readout-desired,v=speed+spring*travel;
            readout=desired+(travel+dt*v)*exp(-spring*dt);
            speed=(speed-spring*dt*v)*exp(-spring*dt);
            if(abs(speed)<.00015&&abs(travel)<.00012){readout=desired;speed=0;}
            // A step is lit when the hand has reached its numeral.
            if(!manual) mark(max(0,min(3,Math.floor(readout+.04))));
            pan+=(aimX-pan)*(1-exp(-4*dt));
            tilt+=(aimY-tilt)*(1-exp(-4*dt));
        }
        // While the leaves close, everything but the answer goes dark for a
        // breath. A dial that is already leaving closes in full light.
        if(quiet.matches) dusk=0;
        else {
            const closing=readout>.03&&readout<.97&&speed>.02&&(near||sunk);
            lull=closing?.3:max(0,lull-dt);
            dusk+=((lull>0?1:0)-dusk)*(1-exp(-(lull>0?7.5:4)*dt));
            if(dusk<.002) dusk=0;
        }
        if(sunk!==(lull>0)) chapter.classList.toggle('sunk',sunk=lull>0);
        // The entry is written when the hand sets off for the last step and all
        // of the line is in the window. For a visitor who goes by without a
        // stop it is there as soon as all of its place is in the window. It stays
        // until the dial is opened again.
        const inside=(scrollY-entered)/innerHeight;
        const write=readout>2.4&&inside>0||readout>.97&&lull<=0&&inside>0||written&&readout>.5;
        if(write!==written) chapter.classList.toggle('written',written=write);
        // Wide open the whole plate shows. Closed, nothing but the answer does.
        const opening=1.34-.61*ease(readout);
        const yaw=.055+pan*.24+.028*sin(age*.331);
        const pitch=.045+tilt*.16+.022*sin(age*.471);
        const level=ease(readout-2);
        if(renderer(readout,opening,yaw,pitch,age,level,dusk))face.classList.add('polished');
        else return;
        if(!quiet.matches)request();
    }
    function request(){
        if(!frame&&visible&&renderer&&!document.hidden)frame=requestAnimationFrame(render);
    }
    function engage(){
        if(controls.length) return;
        rows.forEach((li,i)=>{
            const title=li.querySelector('h3');
            const button=document.createElement('button');
            button.type='button';
            button.setAttribute('aria-describedby',li.querySelector('p:last-child').id);
            button.textContent=title.textContent;
            title.replaceChildren(button);
            button.addEventListener('click',()=>select(i));
            button.addEventListener('keydown',e=>{
                const next={ArrowDown:(i+1)%4,ArrowRight:(i+1)%4,ArrowUp:(i+3)%4,
                    ArrowLeft:(i+3)%4,Home:0,End:3}[e.key];
                if(next===undefined) return;
                e.preventDefault();
                controls[next].focus({preventScroll:true});
                select(next);
            });
            controls.push(button);
        });
        // Drag a hand with the pointer, tap a Roman numeral, or simply
        // read the steps. A vertical touch always keeps the page free.
        function pointer(e) {
            const rect=canvas.getBoundingClientRect();
            const x=(e.clientX-rect.left)/rect.width-.5,y=(e.clientY-rect.top)/rect.height-.5;
            const phase=Math.atan2(x,-y)/quarter;
            return {x,y,r:hypot(x,y),phase:phase<-.5?phase+4:phase};
        }
        canvas.addEventListener('pointerdown',e=>{
            if(!e.isPrimary||e.button!==0||held) return;
            const {x,y,r,phase}=pointer(e);
            if(r>.476)return;
            held={id:e.pointerId,x,y,r,phase,turned:0,from:readout,position:readout,drag:false};
            canvas.setPointerCapture(e.pointerId);
            request();
        });
        canvas.addEventListener('pointermove',e=>{
            const {x,y,r,phase}=pointer(e);
            if(e.pointerType==='mouse') {aimX=x*2;aimY=-y*2;}
            if(!held||e.pointerId!==held.id||r<.135) return;
            if(!held.drag) {
                // A finger that goes up or down is scrolling the page.
                const across=abs(x-held.x),along=abs(y-held.y),touch=e.pointerType!=='mouse';
                if(hypot(across,along)<=(touch?.055:.035)||touch&&along>=across) return;
                held.drag=true;
            }
            // A mouse turns the hand around the dial from where it is. A
            // finger draws it sideways: the width of the dial is all four.
            // The small turns are added up, so it can go all the way round.
            const round=phase-held.phase;
            held.phase=phase;
            held.turned=min(3-held.from,max(-held.from,held.turned+(round>2?round-4:round<-2?round+4:round)));
            held.position=min(3,max(0,held.from+(e.pointerType==='mouse'?held.turned:(x-held.x)*3.4)));
            select(Math.round(held.position));
        });
        function release(e) {
            if(!held||held.id!==e.pointerId)return;
            const stop=held;
            held=null;
            if(e.type==='pointerup'&&!stop.drag) {
                select(stop.r<.296?(target+1)%4:min(3,max(0,Math.round(stop.phase))));
            }
            aimX=aimY=0;
            request();
        }
        canvas.addEventListener('lostpointercapture',release);
        canvas.addEventListener('pointerup',release);
        canvas.addEventListener('pointercancel',release);
        canvas.addEventListener('pointerleave',()=>{aimX=aimY=0;});
    }
    // The page is served with a print of the closed dial, for a browser that
    // cannot run the shutter. Where it can, the print stands open until the
    // live one is there, or as that one was left.
    function plate(open) {
        const src=open&&!quiet.matches?'card/dial-open.webp':'card/dial.webp?2';
        if(print.getAttribute('src')!==src) print.src=src;
    }
    // A picture that did not arrive never shows as a broken frame. It is
    // asked for again, and the live dial does not wait for it.
    let missed=0;
    print.addEventListener('error',()=>{
        face.classList.add('unprinted');
        if(missed++<4) setTimeout(()=>{print.src=print.getAttribute('src');},1500*missed);
    });
    print.addEventListener('load',()=>{missed=0;face.classList.remove('unprinted');});
    addEventListener('online',()=>{
        if(face.classList.contains('unprinted')) print.src=print.getAttribute('src');
    });
    async function prime() {
        if(primed||location.protocol==='file:') return;
        primed=true;
        try {
            renderer=await build();
            if(renderer) {engage();if(step>2)settle(3);request();}
        } catch(e) {console.warn('Using the engraved plate.',e);}
        if(!renderer) {plate(false);chapter.classList.remove('live');}
    }
    // The entry stays unwritten until the dial has shown it.
    if(window.WebGLRenderingContext&&location.protocol!=='file:') {
        // The four steps can be reached by the keyboard before the dial is there.
        engage();
        plate(true);
        chapter.classList.add('live');
    }
    // The dial as the play leaves it, and as it starts.
    function settle(at) {
        readout=step=at;
        speed=since=lull=dusk=0;
        manual=false;
        chapter.classList.toggle('sunk',sunk=false);
        chapter.classList.toggle('written',written=at>2);
        if(controls.length) mark(at);
        plate(at<3);
    }
    function observe(state) {
        visible=state;
        last=0;
        const c=(middle-scrollY)/innerHeight;
        if(!quiet.matches) {
            // Gone by the top, it has been seen. A visitor who comes up from
            // below finds it so, and one who is led here again sees it anew.
            if(!state&&c<0||state&&c<.1&&!step) {settle(3);passed=true;}
            else if(state?passed&&c>.2:c>1) {settle(0);passed=false;}
        }
        if(state){page=scrollY;pace=0;prime();request();}
    }
    // Whoever went by before the dial could play still finds the line written.
    if(entry&&'IntersectionObserver'in window) {
        let late=0;
        new IntersectionObserver(entries=>{
            clearTimeout(late);
            if(entries[entries.length-1].isIntersecting) late=setTimeout(()=>{
                if(!written&&!quiet.matches&&(!renderer||!visible)) {settle(3);passed=true;}
            },650);
        },{threshold:.4}).observe(entry);
    }
    function update(){resize=true;request();}
    window.PolarisGL.observe(face,observe,prime,1200);
    window.PolarisGL.leave([face],()=>{
        if(!renderer) return;
        plate(readout<.5);
        face.classList.remove('polished');
        canvas.width=canvas.height=1;
        resize=true;
    });
    if('ResizeObserver'in window)new ResizeObserver(update).observe(face);
    window.addEventListener('resize',update);
    canvas.addEventListener('webglcontextlost',e=>{
        e.preventDefault();
        renderer=null;
        settle(3);
        face.classList.remove('polished');
    });
    canvas.addEventListener('webglcontextrestored',()=>{primed=false;resize=true;prime();});
    document.addEventListener('visibilitychange',()=>{last=0;request();});
    quiet.addEventListener('change',request);
    // The film carries the dial to its own stage and turns it there.
    let task;
    window.polarisDial={
        prime:()=>task||(task=prime().then(()=>!!renderer)),
        relocate(node) {
            (node||face).append(canvas);
            resize=true;
            if(!node) {canvas.width=canvas.height=1;request();}
        },
        draw(t,reading) {
            if(!renderer) return false;
            if(resize) {
                canvas.width=canvas.height=max(1,min(1792,Math.round(canvas.clientWidth*min(2.5,max(1.5,devicePixelRatio)))));
                resize=false;
            }
            // The same breath: the names go dark while the leaves close over them.
            return renderer(reading,1.34-.61*ease(reading),.055+.028*sin(t*.331),.045+.022*sin(t*.471),t,0,.8*ease(4*reading*(1-reading)));
        }
    };
})();
