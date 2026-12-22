// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// PC-0001, an illustration of a proposed card. All three cameras share
// the same rounded solids, inlays, contact pads, bonds and five windings.
(() => {
    'use strict';
    if (!window.PolarisGL) return;
    const {prepare,texture,mesh}=window.PolarisGL;
    const {sin,cos,PI}=Math;
    const tau=PI*2;
    let model;
    function machine() {
        // x,y in the card plane, +z out of the gilded face, in mm.
        // At rest the five sheets add up to 760 micrometres.
        const {thickness,outline,contacts,land}=window.polarisPattern;
        const layers=[],data=[];
        let channel=0,core;
        function ring(x,y,w,h,r,z,angle,kind,steps=16) {
            const line=[];
            for(let k=0;k<4;k++) {
                const cx=x+(w-r)*(k===0||k===3?1:-1);
                const cy=y+(h-r)*(k<2?1:-1);
                for(let j=0;j<=steps;j++) {
                    const a=(k+j/steps)*PI/2;
                    const u=cos(a),v=sin(a);
                    line.push([cx+r*u,cy+r*v,z,u*sin(angle),v*sin(angle),cos(angle),channel,kind]);
                }
            }
            return line;
        }
        function bridge(a,b) {
            for(let i=0;i<a.length;i++) {
                const j=(i+1)%a.length;
                data.push(...a[i],...a[j],...b[i],...a[j],...b[j],...b[i]);
            }
        }
        function billet(x,y,w,h,r,z,d,kind,steps=16,bevel=.067) {
            const b=Math.min(d*.43,r*.7,bevel);
            for(const s of [-1,1]) {
                const top=ring(x,y,w-b,h-b,r-b,z+s*d/2,s<0?PI:0,kind,steps);
                for(let i=0;i<top.length;i++) {
                    const j=(i+1)%top.length;
                    data.push(x,y,z+s*d/2,0,0,s,channel,kind,
                        ...top[s<0?j:i],...top[s<0?i:j]);
                }
            }
            let prev;
            for(const a of [-PI/2,-.67,0,PI,PI+.67,PI*1.5]) {
                const side=a>=PI?1:-1,theta=a>=PI?a-PI:a;
                const cut=b*(1-cos(theta));
                const next=ring(x,y,w-cut,h-cut,r-cut,z+side*(d/2-b)+b*sin(theta),PI/2-theta,kind+16,steps);
                if(prev) bridge(prev,next);
                prev=next;
            }
        }
        // Sweep a round section along a wire, using its tangent and
        // the sheet normal. Keep the winding and its leads continuous.
        function wire(path,r,kind,sides=8) {
            let previous;
            for(let i=0;i<path.length;i++) {
                const p=path[i],a=path[i-1]||p,b=path[i+1]||p;
                const dx=b[0]-a[0],dy=b[1]-a[1],dz=b[2]-a[2];
                const len=Math.hypot(dx,dy),l=Math.hypot(len,dz);
                const rx=dy/len,ry=-dx/len;
                const next=[];
                for(let j=0;j<sides;j++) {
                    const theta=j*tau/sides;
                    const x=rx*cos(theta)+dz/l*ry*sin(theta);
                    const y=ry*cos(theta)-dz/l*rx*sin(theta);
                    const z=len/l*sin(theta);
                    next.push([p[0]+r*x,p[1]+r*y,p[2]+r*z,x,y,z,channel,kind]);
                }
                if(previous) bridge(next,previous);
                previous=next;
            }
        }
        function wind() {
            // The return from the outer turn crosses on the underside.
            const turn=[[-33.45,1.24,-.037],[-34.51,1.24,-.117],[-39.37,1.24,-.117],
                        [-39.75,1.09,-.102],[-39.88,.75,-.027]];
            for(let i=0;i<5;i++) {
                const inset=2.92+i*.536, w=42.8-inset,h=26.99-inset,r=4.24-i*.493;
                if(i) turn.push([-w-.536,-6.48,.022],[-w,-10.6,.022]);
                for(let k=0;k<4;k++) {
                    const x=(k===0||k===3?-1:1)*(w-r),y=(k<2?-1:1)*(h-r);
                    for(let j=0;j<=16;j++){
                        const a=(2+k+j/16)*PI/2;
                        turn.push([x+r*cos(a),y+r*sin(a),.022]);
                    }
                }
            }
            turn.push([-37.736,5.21,.022],[-37.62,4.871,.022],[-37.21,4.72,.022],[-33.51,4.72,.022]);
            wire(turn,.086,5,10);
        }
        let below=-.38;
        for(channel=0;channel<5;channel++) {
            const first=data.length/8;
            const d=thickness[channel];
            billet(0,0,...outline,below+d*.5,d,channel);
            below+=d;
            if(channel===2) {
                core=data.length/8-first;
                wind();
                billet(-27.8,2.98,6.49,5.63,.82,-.009,.176,6);
                for(const y of [1.24,4.72]) billet(-33.41,y,.751,.414,.27,.071,.119,5,5);
                for(const s of [-1,1]) {
                    for(let i=0;i<7;i++) {
                        const offset=i-3;
                        const x=-27.8+offset*1.412;
                        billet(x,2.98+s*4.18,.351,.512,.087,.059,.078,5,3);
                        const bond=[];
                        for(let j=0;j<=6;j++) {
                            const u=j/6;
                            bond.push([x-offset*.737*u,2.98+s*(4.08-1.846*u),.094+.052*sin(u*PI)]);
                        }
                        wire(bond,.052,9,6);
                    }
                }
                billet(-27.8,2.98,2.61,2.52,.22,.092,.068,7,7);
            }
            if(channel===4) {
                billet(-27.8,2.98,6.28,5.49,.72,.314,.09,6);
                // Eight isolated contacts around the central land.
                for(const [x,y,w,h,r] of contacts) billet(-27.8+x,2.98+y,w,h,r,.374,.064,8,6);
                billet(-27.8,2.98,...land.slice(2),.366,.068,8,6);
            }
            layers.push([first,data.length/8-first]);
        }
        // Optional instrument geometry uses the same millimetres and
        // camera. Only allocate its vertex buffer for the reader scene.
        const vertices=new Float32Array(data);
        data.length=0;
        return {layers,core,vertices,instrument(build) {
            build(billet);
            const desk=new Float32Array(data);
            data.length=0;
            return desk;
        }};
    }
    const vertex=`
        attribute vec3 at, normal;
        attribute vec2 part;
        uniform vec3 angles,lens;
        uniform vec2 origin;
        uniform vec4 offset;
        uniform float separation;
        varying vec3 local,N0,toEye;
        varying vec2 id;
        mat2 rotation(float a) {
            float c=cos(a),s=sin(a);
            return mat2(c,s,-s,c);
        }
        vec3 place(vec3 p) {
            p.xz=rotation(angles.y)*p.xz;
            p.yz=rotation(-angles.x)*p.yz;
            p.xy=rotation(angles.z)*p.xy;
            return p;
        }
        void main() {
            local=at;
            id=part;
            float open=separation;
            float index=part.x-2.;
            float delay=index*.27*open*(1.-open);
            float z=index*open*13.54+delay;
            if(part.y==8. || part.y==24.) z+=open*2.1;
            vec3 p=at;
            p.x+=index*1.65*open;
            p.z+=z;
            if(part.x<4.5) {
                p.xy=rotation(offset.w)*p.xy;
                p.xyz+=offset.xyz;
            }
            vec3 pos=place(p);
            N0=place(normal);
            float distance=246.;
            toEye=vec3(0.,0.,distance)-pos;
            float w=toEye.z;
            vec2 screen=pos.xy*lens.z*distance+origin*w;
            gl_Position=vec4(screen*2./lens.xy,w-140.,w);
        }
    `;
    const fragment=`
        precision highp float;
        uniform sampler2D printing,room;
        uniform float time,separation,reverse,expression;
        uniform vec2 pointer,resolution;
        uniform vec4 aperture;
        varying vec3 local,N0,toEye;
        varying vec2 id;
        const vec3 gold=vec3(1.,.701,.345);
        const vec3 silver=vec3(.59,.776,1.);
        const vec3 silk=vec3(1.,.894,.688);
        float hash(vec2 p) {
            vec3 q=fract(vec3(p.xyx)*vec3(.1031,.103,.0973));
            q+=dot(q,q.yzx+33.33);
            return fract((q.x+q.y)*q.z);
        }
        float box(vec2 p,vec2 d,float r) {
            vec2 q=abs(p)-d+r;
            return length(max(q,0.))+min(max(q.x,q.y),0.)-r;
        }
        float line(float x,float spread) {
            float s=x/spread;
            return 1./(1.+s*s);
        }
        // A broad north-facing window, reflected candle banks and the
        // warmer rose window behind the viewer. Keep the lights fixed as
        // the surface moves through them.
        vec3 environment(vec3 R,vec3 P,float grain,float rough) {
            vec2 uv=vec2(.5)+R.xy*.48;
            vec2 d=vec2(.017,.023)*rough;
            vec3 nave=.25*(texture2D(room,uv+d).rgb+texture2D(room,uv-d).rgb
                +texture2D(room,uv+vec2(-d.x,d.y)).rgb+texture2D(room,uv+vec2(d.x,-d.y)).rgb);
            float foil=1.-rough;
            float fall=.78-.26*R.y;
            float run=R.x+.26*R.y-.19*pointer.x-.11*sin(.673*time)+P.y*.003;
            float height=R.y+.09*pointer.y;
            float a=line(run+.21,.106+.27*rough);
            float b=line(run-.29,.052+.17*rough);
            float arch=pow(max(0.,.5+.5*sin((height-run*.18)*41.)),14.);
            float candle=.94+.045*sin(time*6.97)+.06*sin(time*4.194);
            float back=line(R.x+.46,.37)*line(height-.3,.27);
            float gloss=.39*line(run-.12,.019+.061*rough);
            vec3 light=silver*(.32*a+.241*b+.056*arch*foil);
            light+=silk*(.51*back+.54*gloss+.06*grain);
            light+=gold*line(height+.41,.05+rough*.24)*candle*.73*(.58+.41*cos(14.*R.x));
            return light+nave*fall*.57;
        }
        void main() {
            vec2 p=local.xy;
            float spread=separation;
            float layer=id.x;
            float kind=floor(mod(id.y,16.)+.5);
            bool edge=id.y>15.5;
            vec2 st=gl_FragCoord.xy/resolution;
            float radius=length((st-aperture.xy)*vec2(1.,resolution.y/resolution.x));
            float scan=aperture.w*(1.-smoothstep(aperture.z-.0012,aperture.z+.00034,radius));
            vec3 N=normalize(N0),V=normalize(toEye);
            float view=clamp(dot(N,V),0.,1.);
            float rim=pow(1.-view,4.);
            vec2 chip=p-vec2(-27.8,2.98);
            float socket=box(chip,vec2(6.32,5.56),.8);
            if(layer>2.5 && socket<.0 && kind<4.5) discard;
            // On the reverse the carrier is closer to the eye than the
            // bond wires. A transparent fragment would still write depth.
            if(reverse>.5&&scan>.45&&layer==2.&&kind==6.) discard;
            // Behind closed enamel nothing shows. Leave those sheets out,
            // except by the rim, where they are seen from the side.
            float border=box(p,vec2(42.1,26.29),2.61);
            if(spread<.0005&&scan<.0005&&border<-3.&&view>.35&&!edge&&
                (reverse>.5?layer>1.5:layer<2.5&&socket>.6)) discard;
            float face=step(3.,layer);
            float toward=mix(face,1.-face,reverse);
            float warm=.46+.54*max(0.,dot(normalize(vec3(.06,.92,.51)),N));
            float speck=hash(floor(p*19.76));
            float grain=.64*speck+.36*hash(floor(p*7.812))-.5;
            float brush=hash(floor(vec2(p.x*.289+speck*.3,p.y*29.+p.x*.18+speck*.63)))-.5;
            float sweep=.59*sin(time*.47+.83*spread)+.46*pointer.x+.24*pointer.y;
            float u=.013*p.x+.007*p.y-sweep+.026*layer;
            float sheen=line(u,.124)+.22*line(u-.23,.023);
            vec3 R=reflect(-V,N);
            vec3 sky=environment(R,local,grain,.55);
            vec3 col=vec3(.025);
            float alpha=1.;
            if(edge) {
                float soft=.31+.41*warm+.32*rim;
                vec3 band=layer<.5||layer>3.5?vec3(.081,.074,.068):gold*.346;
                col=band*soft+sky*.35+gold*sheen*.361;
                if(kind>4.5) col=gold*(.36+warm*.4)+sky*.73;
                col+=silk*(.12*view+.049*grain);
                alpha=mix(1.,.7,scan);
                if(layer>3.5&&kind>4.5) alpha=1.-.92*scan;
            } else if(kind==1.||kind==3.) {
                // Artwork is mirrored for the reverse impression. Alpha
                // represents the height of the die above the black enamel.
                vec2 q=vec2(.5+p.x/85.6,.5-p.y/53.98);
                if(layer<2.) q.x=1.-q.x;
                q.y=q.y*.5+(layer<2.?.5:0.);
                vec2 texel=vec2(1./2048.,0.);
                float metal=texture2D(printing,q,-.57).a;
                float cut=texture2D(printing,q+texel,-.49).a-texture2D(printing,q-texel,-.49).a;
                float lift=texture2D(printing,q+texel.yx,-.49).a-texture2D(printing,q-texel.yx,-.49).a;
                float faceLight=clamp(.46+warm*.47+sheen*.26,0.,1.3);
                float lacquer=.012+.024*warm+.027*sheen+.038*grain+.012*brush;
                vec3 coal=vec3(.021,.022,.028)+lacquer*vec3(1.,.954,.934);
                coal+=sky*(.068+.176*rim)+gold*.041*line(u+.58,.34);
                float rake=.0125*p.x+.0056*p.y+.14*R.x-.29*pointer.x;
                coal+=silver*.081*line(rake+.31+.23*sin(time*.563),.13);
                coal+=silk*(.13+.21*sheen)*line(border+.12,.083);
                vec3 pressed=normalize(N+.27*vec3(cut,-lift,grain*.051));
                vec3 burnish=environment(reflect(-V,pressed),local,brush,.105);
                float gleam=pow(clamp(dot(V,pressed),0.,1.),5.);
                vec3 alloy=mix(gold,silk,.28+.19*sheen);
                vec3 leaf=alloy*(.67*faceLight+.24*sheen+.115*gleam+.117*grain)+burnish*(.65+.137*expression);
                col=mix(coal,leaf,pow(metal,.86));
                col+=silk*max(.0,.23*cut+.16*lift);
                col*=1.-.82*line(socket,.327)*face;
                col+=gold*.28*line(socket-.52,.089)*face;
                // The lens progressively clears the enamel. The two foils
                // are separate surfaces with a transparent core between.
                float glass=1.-(1.-scan)*(1.-spread*.45);
                col=mix(col,col+vec3(.009,.021,.045)+silver*rim*.23,glass);
                alpha=mix(1.,.034+metal*.32,glass);
                if(toward<.5) alpha*=.318+.559*spread;
            } else if(kind==0.||kind==4.) {
                col=silver*(.133+.155*warm)+sky*.58+gold*(.129*sheen+line(border,.104)*.62);
                col+=vec3(.005*grain);
                alpha=.034+.163*spread+.26*rim+.061*sheen;
                if(toward<.5&&scan>.1) alpha+=.17;
            } else if(kind==2.) {
                float shadow=exp(-.3*max(0.,socket));
                col=mix(vec3(.049,.044,.035),vec3(.047,.082,.124),scan);
                col+=silver*(.064*line(border,.114)+.043*sheen+.014*grain);
                col+=vec3(.068,.043,.029)*(1.-scan);
                col*=1.-.69*shadow;
                alpha=.69+scan*.051;
            } else if(kind==5.) {
                // Copper follows the real five turns. Let a glint travel
                // along the winding as the module is exposed.
                float angle=atan(p.y,p.x);
                float contact=.5+.5*cos(angle-time*1.93-2.51*spread);
                float charge=pow(contact,32.)*max(scan,spread);
                vec3 copper=vec3(1.,.493,.195);
                col=copper*(.46+warm*.34+.39*sheen)+sky*.28+silk*(.72+.34*expression)*charge;
            } else if(kind==6.) {
                col=vec3(.043,.035,.029)+gold*.43*line(box(chip,vec2(6.16,5.29),.61),.079);
                if(layer>3.5) alpha=1.-scan*(1.-reverse);
                else {
                    col+=silver*.119*line(box(chip,vec2(5.91,5.06),.61),.052);
                }
            } else if(kind==7.) {
                vec2 grid=fract(p*vec2(1.78,.86));
                float circuit=line(min(abs(grid.x-.5),abs(grid.y-.5)),.053);
                float sub=hash(floor(p*vec2(2.74,4.5)));
                float glint=line(sin(.61*time+chip.x*.285-chip.y*.145),.186);
                col=vec3(.036,.068,.113)+sky*.24+silver*(.183*circuit+.22*sub+.374*glint);
                col+=gold*.61*line(box(chip,vec2(2.47,2.38),.2),.057);
            } else if(kind==8.) {
                float polish=.52+.197*warm+.35*sheen+.137*brush+.074*grain;
                vec3 highlight=environment(reflect(-V,normalize(N+vec3(brush*.16,grain*.03,.013))),local,grain,.16);
                col=mix(gold,silk,.539)*polish+highlight*.437+silk*.121*line(chip.x,.11);
                alpha=1.-.965*scan;
            } else {
                col=silk*(.57+warm*.293)+sky*.478;
            }
            // Occlusion cast by the sheet above relaxes with separation.
            float offset=(4.-layer)*spread;
            float overlap=box(p-vec2(5.,-10.)*offset,vec2(42.8,26.99),3.18);
            float shade=.39*(1.-smoothstep(-7.,4.,overlap))*smoothstep(.02,.24,spread)/(1.+.69*offset);
            if(layer<3.5) col*=1.-shade;
            gl_FragColor=vec4(col,alpha);
        }
    `;
    function create(canvas,onLost,device) {
        let loading,draw;
        async function init(gl,sheet,ceiling) {
            if(!model)model=machine();
            const [{object,u},stand]=await Promise.all([
                prepare(gl,vertex,fragment,'Polaris reference card'),
                device?.(gl,model.instrument,vertex)
            ]);
            const solid=mesh(gl,object,model.vertices,{at:3,normal:3,part:2});
            gl.useProgram(object);
            solid.bind();
            texture(gl,sheet,0,true);
            texture(gl,ceiling,1);
            gl.uniform1i(u.printing,0);
            gl.uniform1i(u.room,1);
            gl.enable(gl.BLEND);
            gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            gl.enable(gl.DEPTH_TEST);
            gl.depthFunc(gl.LEQUAL);
            gl.enable(gl.CULL_FACE);
            let dirty=true,width,height,owner,share=1;
            const max=gl.getParameter(gl.MAX_RENDERBUFFER_SIZE);
            new ResizeObserver(()=>{dirty=true;}).observe(canvas);
            return (time,pose,aperture,light,settings)=>{
                const portion=window.PolarisGL.share();
                if(dirty||share!==portion||owner!==canvas.parentNode) {
                    share=portion;
                    width=canvas.clientWidth;
                    height=canvas.clientHeight;
                    if(width<2||height<2)return false;
                    // A full-height 3x phone and a large Retina display
                    // otherwise allocate several multisampled 4K surfaces.
                    const budget=Math.max(1,Math.sqrt(3100000/(width*height)));
                    const dpi=share*Math.min(Math.min(3840,max)/Math.max(width,height),
                        budget,2.5,Math.max(1.53,devicePixelRatio));
                    canvas.width=Math.round(width*dpi);
                    canvas.height=Math.round(height*dpi);
                    gl.viewport(0,0,canvas.width,canvas.height);
                    gl.uniform2f(u.resolution,canvas.width,canvas.height);
                    dirty=false;
                    owner=canvas.parentNode;
                }
                const [pitch,yaw,roll,x,y,size,open]=pose(width,height);
                const reverse=cos(yaw)*cos(pitch)<0;
                function setup(loc) {
                    gl.uniform1f(loc.time,time);
                    gl.uniform1f(loc.expression,window.polarisScore?.meter()||0);
                    gl.uniform3f(loc.angles,pitch,yaw,roll);
                    gl.uniform2f(loc.origin,width*(x-.5),height*(.5-y));
                    gl.uniform3f(loc.lens,width,height,size/85.6);
                    gl.uniform1f(loc.separation,open);
                    if(settings) gl.uniform4fv(loc.offset,settings.offset);
                }
                gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
                if(stand) {
                    stand(setup,settings);
                    gl.useProgram(object);
                    solid.bind();
                }
                setup(u);
                gl.uniform1f(u.reverse,+reverse);
                gl.uniform4fv(u.aperture,typeof aperture==='function'?aperture():aperture||[0,0,0,0]);
                gl.uniform2fv(u.pointer,light||[0,0]);
                for(let j=0;j<5;j++){
                    const i=reverse?4-j:j;
                    const [at,length]=model.layers[i];
                    if(i===2) {
                        // Transparent carrier writes no depth over its
                        // embedded windings, even looking from behind.
                        const core=model.core;
                        gl.depthMask(false);
                        gl.drawArrays(gl.TRIANGLES,at,core);
                        gl.depthMask(true);
                        gl.drawArrays(gl.TRIANGLES,at+core,length-core);
                    } else gl.drawArrays(gl.TRIANGLES,at,length);
                }
                return true;
            };
        }
        function prime() {
            if (loading) return loading;
            const gl=canvas.getContext('webgl',{alpha:true,antialias:true,depth:true});
            if(!gl) return loading=Promise.resolve(false);
            loading=Promise.resolve().then(()=>Promise.all([window.polarisArtwork(),window.PolarisGL.vault()]))
                .then(async ([sheet,ceiling])=>{ draw=await init(gl,sheet,ceiling);return true; })
                .catch(err=>{console.warn('Using the printed card.',err);return false;});
            return loading;
        }
        canvas.addEventListener('webglcontextlost',e=>{
            e.preventDefault();
            draw=null;
            onLost();
        });
        canvas.addEventListener('webglcontextrestored',()=>{loading=null;prime();});
        return {prime,render:(...args)=>draw?.(...args)};
    }
    window.polarisLaminator=create;
})();
