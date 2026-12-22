// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// An iris for the wallet's selective disclosure example. The sixteen
// leaves, ring gear, pinions and index are separate solids in one mesh.
// All coordinates are in units of the outer radius, +z towards the viewer.
(() => {
    'use strict';
    const chapter=document.querySelector('#how-it-works');
    const face=chapter?.querySelector('.iris');
    const canvas=face?.querySelector('canvas');
    if(!canvas||!window.PolarisGL) return;
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const rows=[...chapter.querySelectorAll('.disclosures li')];
    const {min,max,abs,cos,sin,PI,exp,hypot}=Math;
    const tau=2*PI, quarter=PI/2;
    const clamp=x=>min(1,max(0,x));
    const ease=x=>clamp(x)**2*(3-2*clamp(x));
    const {prepare,mesh,texture}=window.PolarisGL;

    function machining() {
        const data=[],cells=[];
        // Each spindle stores the centre of rotation and the train to
        // which it belongs. 0 is the case, 1 the cam, 2 the pinions,
        // 3 the spring steel leaves and 4 the chapter hand.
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
        function screw(x,y,a,r,z) {
            lathe(x,y,[[0,z],[r*.72,z],[r,z-r*.22],[r,z-r*.62]],4,16);
            strap(x,y,a,r*.76,r*.106,z,z*.003+.0006,5);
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
                const cut=j===1||j===2?.0028:0;
                const k=j===1?0:j===2?.717:1;
                point(x+u-cut*c,y+v-cut*s,j===4?z:j===3?z+h-.0028:z+h,nx*k,ny*k,j===1?1:j===2?.71:0,kind);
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
        rim(.77,-.077,.012,1);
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
        ring(.551,.578,.003,.027,.005,0);
        for(let i=0;i<16;i++){
            const a=i*tau/16;
            screw(.584*cos(a),.584*sin(a),a+.45,.008,.014);
        }
        for(let i=0;i<8;i++){
            const a=i*tau/8;
            const x=(.608+.608/7)*cos(a),y=(.608+.608/7)*sin(a);
            const phase=a+PI+(PI-84*a)/12;
            axle(x,y,2);
            gear(x,y,.608/7,12,.052,-.064,.071,phase,0);
            for(let j=0;j<4;j++) {
                const b=j*quarter+phase;
                strap(x+.033*cos(b),y+.033*sin(b),b,.025,.0098,-.049,.052,2);
            }
            lathe(x,y,[[0,.015],[.025,.015],[.029,.01],[.029,-.072]],0,24);
            axle();
            screw(x,y,a*.45,.016,.026);
            // Curved fixed bridges separate the eight cut-outs.
            const angle=a+PI/8;
            const cx=.688*cos(angle),cy=.688*sin(angle);
            net(28,10,(_,j,t)=>{
                const b=angle+.47*(t-.5);
                const f=sin(PI*t),w=.051+.065*f*f;
                const r=.69+[-w,-w,-w+.006,-w+.01,-w+.018,0,w-.02,w-.014,w-.006,w,w][j];
                const z=[.011,.024,.034,.036,.037,.037,.037,.036,.034,.024,.011][j];
                const across=[-1,-.84,-.44,-.25,0,0,0,.25,.44,.84,1][j];
                point(r*cos(b),r*sin(b),z,across*cos(b),across*sin(b),Math.sqrt(1-across*across),2);
            });
            ring(.028,.042,.037,.052,.003,1,24,cx,cy);
            screw(cx,cy,tau*.117*i,.028,.055);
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
            screw(.543*u,.543*v,a*1.57,.012,.102);
        }
        // A separate annulus rides above the fixed wheels. Its lance
        // crosses the chapter ring and points at one of four detents.
        axle(0,0,4);
        rim(.765,.118,.008);
        function spear(scale,z,kind) {
            const foot=data.length/10;
            const outline=[[0,.827],[.028,.779],[.02,.757],[.047,.697],[0,.612],[-.047,.697],[-.02,.757],[-.028,.779]];
            point(0,.759,z+.027,0,0,1,kind);
            for(const [x,y] of outline)point(x*scale,.759+(y-.759)*scale,z,Math.sign(x)*.64,(y-.759)*2.7,.71,kind);
            for(let i=0;i<8;i++)cells.push(foot,foot+i+1,foot+(i+1)%8+1);
        }
        spear(1,.128,0);
        lathe(0,.699,[[0,.173],[.021,.173],[.029,.16],[.029,.143]],1,32);
        lathe(0,.699,[[0,.186],[.01,.183],[.018,.173]],10,24);
        if(data.length/10>65535) throw new RangeError('Iris requires another draw index.');
        return [new Float32Array(data),new Uint16Array(cells)];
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
        function words(text,x,y,size,weight,space) {
            g.save();
            g.scale(.001,.001);
            g.font=weight+' '+size*1000+'px Cinzel, Georgia, serif';
            g.globalAlpha=1;
            let width=0;
            for(const letter of text) width+=g.measureText(letter).width+space*1000;
            let pos=x*1e3-(width-space*1e3)/2;
            for(const letter of text) {
                g.fillText(letter,pos,y*1e3);
                pos+=g.measureText(letter).width+space*1000;
            }
            g.restore();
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
        for(const r of [.823,.831,.925,.424,.353,.342,.302])scribe(r,.0024,.64);
        for(let i=0;i<240;i++) {
            const a=tau*i/240;
            const dist=min(i%60,60-i%60);
            g.save();g.rotate(a);
            const major=i%5===0;
            path([[0,-.928],[0,major?-.909:-.918]],major?.0046:.0019,.93);
            if(dist>4) {
                if(i%15===0) {
                    path([[0,-.836],[0,-.908]],.0019,.61);
                    flare(0,-.874,4,.023,.023,.006);
                } else if(major) path([[0,-.834],[0,-.871]],.004,.77);
                else path([[0,-.834],[0,-.847]],.002,.73);
            }
            if(i%2===0) path([[0,-.454],[0,i%10?-.439:-.426]],i%10?.002:.004,.84);
            g.restore();
        }
        for(let i=0;i<4;i++){
            words(['I','II','III','IV'][i],.872*sin(i*quarter),-.872*cos(i*quarter)+.033,.089,600,.001);
        }
        for(let j=0;j<19;j++) {
            const points=[];
            for(let i=0;i<=1200;i++) {
                const u=tau*i/1200;
                const d=.389+.026*sin(u*26+j*tau/19);
                const a=u+.012*cos(u*26+j*tau/19);
                points.push([d*cos(a),d*sin(a)]);
            }
            path(points,.0012,.56);
        }
        for(let i=0;i<64;i++) {
            g.save();g.rotate(i*tau/64);
            if(i%4) path([[0,-.303],[0,-.329]],.002,.52);
            else flare(0,-.32,4,.011,.015,.0035);
            g.restore();
        }
        words('18',-.061,.094,.285,500,-.011);
        path([[.108,-.017],[.26,-.017]],.019);
        path([[.184,-.093],[.184,.059]],.019);
        flare(0,-.204,16,.069,.043,.027);
        for(const s of [-1,1]){
            for(let i=0;i<3;i++) {
                const x=s*(.096+i*.044);
                flare(x,-.204+.022*i,4,.006,.016,.003,.9);
            }
        }
        words('POLARIS',0,.208,.055,600,.013);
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
            float delta=w<.5?0.:w<1.5?motion.x:w<2.5?-7.*motion.x:w<3.5?motion.y:motion.z;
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
            // Perspective with a long lens. Reconstruct the eye in local
            // space so the highlights follow the glass while it turns.
            point.xz=turn(view.x)*point.xz;
            point.yz=turn(view.y)*point.yz;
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
        uniform vec2 texel;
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
            bool leaf=id>6.5&&id<9.5;
            if(leaf&&r>.564) discard;
            vec3 V=normalize(eye),N=normalize(n);
            vec2 radial=p.xy/max(.001,r);
            vec2 uv=local.xy*vec2(.5,-.5)+.5;
            float etch=0.;
            if(abs(id-3.)<.5||abs(id-6.)<.5) {
                etch=texture2D(cut,uv).a;
                vec2 slope=vec2(texture2D(cut,uv+vec2(.00068,0.)).a,
                                texture2D(cut,uv+vec2(0.,.00068)).a)-etch;
                N=normalize(N+vec3(-slope.x,slope.y,0.)*.26);
            }
            float satin=noise(floor(local.xy*721.));
            float g=(noise(floor(local.xy*1392.))-.5);
            float a=atan(p.y,p.x+.00001);
            float brushed=noise(vec2(floor(length(local.xy)*884.),floor(a*5.)));
            float grain=.025*(satin-.5)+.012*g+.024*(brushed-.5);
            N=normalize(N+vec3(radial*(grain*1.52)+vec2(.023*g,.019*satin),0.));
            vec3 gold=vec3(.935,.704,.399);
            vec3 brass=vec3(.743,.489,.237);
            vec3 alloy=id<.5?gold:id<1.5?brass:id<2.5?vec3(.378,.236,.113):
                id<3.5?vec3(.071,.089,.111):id<4.5?vec3(.37,.397,.41):id<5.5?vec3(.033,.039,.047):
                id<6.5?vec3(.064,.101,.145):id<7.5?vec3(.168,.185,.209):id<8.5?vec3(.153,.172,.195):id<9.5?brass:vec3(.19,.445,.68);
            alloy=mix(alloy,gold,etch);
            float vis=keyLight(N);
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
            light*=.537+.706*stripe+.158*brushed+.12*g;
            float glancing=dot(radial,normalize(vec2(.911,.12)+V.xy));
            light+=vec3(1.,.86,.71)*pow(abs(glancing),62.)*(.6+.36*vis);
            float shade=.88+.12*vis;
            if(r<.783&&r>.557&&p.z<.041) shade*=.62+.37*vis;
            if(leaf) {
                shade*=.77+.2*cos(16.*(a-motion.y)+11.*r)+.09*vis;
                shade*=1.-.57*smoothstep(.43,.528,r);
            }
            if(abs(id-6.)<.5){
                shade=.42+.38*vis+.2*smoothstep(.09,.45,motion.y);
                light+=vec3(.103,.174,.25)*max(0.,1.-1.5*r);
                float seal=beat.y*exp(-sq((r-.391)*26.));
                float passing=beat.x*exp(-sq((p.x+.42*p.y-.63*beat.z)*5.8));
                light+=vec3(.96,.78,.49)*(seal*.467+passing*.44);
                light+=.66*etch;
            }
            vec3 col=alloy*light*shade;
            col+=fres*(.09+.34*glimmer)*shade;
            col+=vec3(.012,.014,.019)*(.69+.6*satin);
            if(id>9.5) col+=vec3(1.,.711,.279)*(.71+.6*exp(-sq(54.*(r-.699))));
            float nearHand=exp(-sq(10.*(r-.7))-sq(9.*sin(a-motion.z-1.570796)));
            col+=vec3(.475,.234,.069)*nearHand*step(0.,sin(a-motion.z));
            col=1.-exp(-col*1.37);
            gl_FragColor=vec4(pow(max(col,vec3(.0001)),vec3(.914)),1.);
        }`;

    async function build() {
        const gl=canvas.getContext('webgl',{alpha:true,antialias:true,depth:true});
        if(!gl) return null;
        const [room,front,shadow]=await Promise.all([
            window.PolarisGL.photograph('cathedral/basilica-map.webp'),
            prepare(gl,vertex,fragment,'Iris'),
            prepare(gl,vertex,depth,'Iris depth')
        ]);
        const [parts,faces]=machining();
        const fields={pos:3,normal:3,part:4};
        const main=mesh(gl,front.object,parts,fields);
        const indices=gl.createBuffer();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,indices);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,faces,gl.STATIC_DRAW);
        const turnShadow=gl.getAttribLocation(shadow.object,'part');
        const posShadow=gl.getAttribLocation(shadow.object,'pos');
        await document.fonts.load('500 32px Cinzel');
        texture(gl,dial(),0);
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
        gl.useProgram(front.object);
        gl.uniform1i(front.u.cut,0);
        gl.uniform1i(front.u.room,1);
        gl.uniform1i(front.u.occluders,2);
        gl.uniform2f(front.u.texel,1/size,1/size);
        let change=-100;
        function draw(turn,opening,yaw,pitch,time,level) {
            if(gl.isContextLost()) return false;
            // Pin at radius 0.566, coupled by a shallow helical cam.
            // Only parts in motion need a new occlusion map.
            const positions=[-.456*opening,opening,-quarter*turn,0];
            if(abs(change-turn)>.0001) {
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
            gl.useProgram(front.object);
            gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            gl.viewport(0,0,canvas.width,canvas.height);
            gl.clearColor(0,0,0,0);
            gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
            const scan=clamp((turn-1)*1.02);
            gl.uniform4fv(front.u.motion,positions);
            gl.uniform1f(front.u.casting,0);
            gl.uniform4f(front.u.beat,sin(PI*scan)**2,level,2*scan-1,
                .39*sin(time*3.8+.3*sin(time))+.17*sin(time*11.1));
            gl.uniform3f(front.u.view,yaw,pitch,.885);
            main.bind();
            gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
            return true;
        }
        return draw;
    }

    let age=0,readout=0,speed=0,target=0,manual=false;
    let aimX=0,aimY=0,pan=0,tilt=0,held=null;
    let visible=false,renderer=null,primed=false,frame=0,last=0,resize=true,portion=1;
    const controls=[];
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
        mark(index);
        request();
    }
    function render(now) {
        frame=0;
        if(!visible||document.hidden||!renderer) return;
        const dt=last?min(.06,max(0,(now-last)*.001)):0;
        last=now;
        const share=window.PolarisGL.share();
        if(resize||share!==portion){
            portion=share;
            const width=canvas.getBoundingClientRect().width;
            const n=min(1792,Math.round(share*width*min(3,max(1.5,devicePixelRatio))));
            if(!n) return;
            if(canvas.width!==n) canvas.width=canvas.height=n;
            resize=false;
        }
        if(!quiet.matches) age+=dt;
        if(!manual) mark(quiet.matches?3:min(3,Math.floor((age+.72)/4.3)));
        // Solve an angular spring exactly for the elapsed display time.
        // Slowing the detent near the end avoids the one-frame click of
        // a different gear phase at 60/120 Hz.
        if(quiet.matches) {
            readout=target;speed=pan=tilt=0;
        } else {
            const spring=held?17:5.45;
            const desired=held?held.position:target;
            const travel=readout-desired,v=speed+spring*travel;
            readout=desired+(travel+dt*v)*exp(-spring*dt);
            speed=(speed-spring*dt*v)*exp(-spring*dt);
            if(abs(speed)<.00015&&abs(travel)<.00012){readout=desired;speed=0;}
            pan+=(aimX-pan)*(1-exp(-4*dt));
            tilt+=(aimY-tilt)*(1-exp(-4*dt));
        }
        const opening=.025+.951*ease(readout)+.16*ease(readout-1)+.149*ease(readout-2);
        const yaw=.235+pan*.248+.048*sin(age*.331);
        const pitch=.157+tilt*.191+.036*sin(age*.471);
        const level=ease(readout-1);
        if(renderer(readout,opening,yaw,pitch,age,level))face.classList.add('polished');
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
            held={id:e.pointerId,x,y,r,phase,position:readout,drag:false};
            canvas.setPointerCapture(e.pointerId);
            request();
        });
        canvas.addEventListener('pointermove',e=>{
            const {x,y,r,phase}=pointer(e);
            if(e.pointerType==='mouse') {aimX=x*2;aimY=-y*2;}
            if(!held||e.pointerId!==held.id||r<.135) return;
            if(hypot(x-held.x,y-held.y)>.035) held.drag=true;
            if(!held.drag) return;
            held.position=min(3,max(0,phase));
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
    async function prime() {
        if(primed||location.protocol==='file:') return;
        primed=true;
        try {
            renderer=await build();
            if(renderer) {engage();request();}
        } catch(e) {console.warn('Using the engraved plate.',e);}
    }
    function observe(state) {
        visible=state;
        last=0;
        if(state){prime();request();}
    }
    function update(){resize=true;request();}
    window.PolarisGL.observe(face,observe,prime,650);
    if('ResizeObserver'in window)new ResizeObserver(update).observe(face);
    window.addEventListener('resize',update);
    canvas.addEventListener('webglcontextlost',e=>{
        e.preventDefault();
        renderer=null;
        face.classList.remove('polished');
    });
    canvas.addEventListener('webglcontextrestored',()=>{primed=false;prime();});
    document.addEventListener('visibilitychange',()=>{last=0;request();});
    quiet.addEventListener('change',request);
})();
