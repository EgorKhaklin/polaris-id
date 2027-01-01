// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The same relief drives the silhouette, the wax and the rubbed gilt.
// The wax is pressed onto the lacing. Keep their axes together as the
// reader tips the binding towards the light.
(() => {
    'use strict';
    const link=document.querySelector('.impression');
    const canvas=link?.querySelector('canvas');
    const matrix=link?.querySelector('.matrix');
    const glue=window.PolarisGL;
    if(!canvas||!glue||location.protocol==='file:')return;
    const still=matchMedia('(prefers-reduced-motion: reduce)');
    const basis=`
        uniform mat3 model;
        uniform sampler2D material;
        varying vec2 uv;
        varying vec3 surface;
    `;
    const vs=basis+`
        attribute vec2 cut;
        void main() {
            uv=cut;
            float thickness=texture2D(material,uv).r*.21186;
            vec3 shape=vec3((uv-.5)*vec2(2.,-2.),thickness-.089);
            surface=model*shape;
            gl_Position=vec4(surface.xy,-surface.z,1.-surface.z/5.72);
        }`;
    const fs='precision highp float;\n'+basis+`
        ${glue.lightResponse}
        uniform vec3 fire;
        uniform float breathe;
        float height(vec2 p) { return texture2D(material,p).x; }
        float lobe(float c,float spread) {
            float d=c*c*(spread-1.)+1.;
            return spread*spread/(d*d);
        }
        void main(){
            vec3 m=texture2D(material,uv).rgb;
            if(m.x<.022)discard;
            const vec2 span=vec2(1.62/1024.,0.);
            vec2 dh=vec2(height(uv+span.xy)-height(uv-span.xy),height(uv-span.yx)-height(uv+span.yx));
            vec3 N=normalize(model*vec3(-33.48*dh,1.));
            vec3 V=normalize(vec3(0.,0.,5.72)-surface);
            vec3 D=fire-surface;
            vec3 L=normalize(D);
            vec3 W=normalize(vec3(-.68,.85,-.16));
            vec3 H=normalize(L+V);
            float key=dot(L,N);
            float fog=.5+.5*dot(N,W);
            float occl=m.y*m.y;
            float diffuse=pow(clamp(.25+.75*key,0.,1.),1.65);
            float grazing=pow(clamp(1.-dot(N,V),0.,1.),3.);
            float power=breathe*8.5/(4.+dot(D,D));
            float light=diffuse*power;
            float rim=lobe(max(0.,dot(normalize(V+W),N)),.093);
            float shine=lobe(max(dot(N,H),0.),.044);
            float edge=.31+.69*occl;
            vec3 amber=vec3(1.,.623,.299);
            vec3 ice=vec3(.46,.61,1.);
            vec3 resin=vec3(.256,.012,.009);
            // Light transmitted through the thin poured lip is redder
            // than the skylight reflected from the upper surface.
            vec3 wax=resin*(.062+light+.138*fog)*edge;
            wax+=vec3(.099,.004,.003)*max(0.,-key)*(.4+.6*m.x)*m.y;
            wax+=ice*(.013*fog*occl+.21*rim+.032*grazing);
            wax+=amber*(.201*shine+.034*grazing)*power*edge;
            vec3 foil=vec3(.92,.504,.16);
            vec3 metal=foil*(.046+light*.71+.15*fog)*edge;
            metal+=foil*(1.44*shine+.3*lobe(max(dot(N,H),0.),.24))*power;
            metal+=vec3(.8,.88,1.)*(.56*rim+.08*grazing)*occl;
            vec3 color=mix(wax,metal,min(1.,m.z*1.1));
            color=color/(.84+.59*color);
            gl_FragColor=vec4(finishLight(pow(max(color,vec3(0.)),vec3(.51))),1.);
        }`;
    async function mold(){
        canvas.width=canvas.height=1;
        const gl=glue.context(canvas,{alpha:true,antialias:true,depth:true});
        if(!gl || !gl.getParameter(gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS)) return;
        const [{object,u},map]=await Promise.all([
            glue.prepare(gl,vs,fs,'Sealing wax'),glue.photograph('cathedral/intaglio.webp')
        ]);
        if(gl.isContextLost()){map.close?.();return;}
        const n=canvas.clientWidth<175?112:208,side=n+1;
        const points=new Float32Array(side*side*2);
        const indices=new Uint16Array(n*n*6);
        let next=0;
        for(let y=0;y<=n;y++)for(let x=0;x<=n;x++){
            const k=y*side+x;
            points[k*2]=x/n;points[k*2+1]=y/n;
            if(y<n&&x<n) {
                indices[next++]=k;indices[next++]=k+side;indices[next++]=k+1;
                indices[next++]=k+1;indices[next++]=k+side;indices[next++]=k+side+1;
            }
        }
        gl.useProgram(object);
        glue.mesh(gl,object,points,{cut:2}).bind();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,gl.createBuffer());
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,indices,gl.STATIC_DRAW);
        glue.texture(gl,map,0,true);
        gl.uniform1i(u.material,0);
        gl.enable(gl.DEPTH_TEST);
        gl.clearColor(0,0,0,0);
        const {sin,cos}=Math;
        return (t,w,x,y,twist)=>{
            if(canvas.width!==w) {
                canvas.width=canvas.height=w;
                gl.viewport(0,0,w,w);
            }
            const ax=sin(x),bx=cos(x),ay=sin(y),by=cos(y),az=sin(twist),bz=cos(twist);
            gl.uniformMatrix3fv(u.model,false,[
                by*bz+ay*ax*az,bx*az,-ay*bz+by*ax*az,
                -by*az+ay*ax*bz,bx*bz,ay*az+by*ax*bz,
                ay*bx,-ax,by*bx]);
            gl.uniform3f(u.fire,1.35+.56*cos(.31*t),2.46+.49*sin(.372*t),1.9+.38*sin(.52*t));
            gl.uniform1f(u.breathe,1.13+.056*cos(4.11*t)+.028*sin(t*7.96)+.021*sin(t*13.7));
            gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
            gl.drawElements(gl.TRIANGLES,indices.length,gl.UNSIGNED_SHORT,0);
        };
    }
    function spring(damping,frequency){
        let p=0,v=0;
        return (target,dt)=>{
            const a=p-target,b=(v+a*damping)/frequency,c=Math.cos(frequency*dt),s=Math.sin(frequency*dt);
            const d=Math.exp(-damping*dt);
            const x=d*(a*c+b*s);
            v=d*frequency*(b*c-a*s)-damping*x;
            return p=target+x;
        };
    }
    const sway=spring(5.58,5.7),dip=spring(6.94,6.26),roll=spring(4.2,4.51);
    let frame=0,visible=false,render,pending=false,last=0,time=0;
    let px=0,py=0,press=0,ready=false,dirty=true,side=0;
    let motion='',painted=0,portion=1;
    function tick(now) {
        frame=0;
        if(!visible||!render||still.matches)return;
        const share=glue.share();
        if(share!==portion){portion=share;dirty=true;}
        // Only the fire is moving at rest. Save the faster cadence for
        // the spring motion when the seal is in someone's hands.
        if(!dirty&&now-painted<39&&!px&&!py&&!press&&!motion){
            frame=requestAnimationFrame(tick);
            return;
        }
        painted=now;
        if(dirty) {
            side=Math.min(960,Math.ceil(share*canvas.clientWidth*Math.max(2,devicePixelRatio)));
            dirty=false;
        }
        const dt=last?Math.max(0,Math.min(.084,(now-last)*.001)):0;
        last=now;
        time+=dt;
        const shift=sway(px,dt),lean=dip(py+.28*press,dt),twist=roll(px-.35*press,dt);
        const pose=Math.abs(lean)+Math.abs(shift)+Math.abs(twist)<.002?''
            :'perspective(65rem) rotateX('+(4-8*lean)+'deg) rotateY('+(-3+9*shift)+'deg) rotateZ('+(-5+2*twist)+'deg)';
        if(motion!==pose)matrix.style.transform=motion=pose;
        render(time,side,-.234+.109*lean,.14+.126*shift,-.146-.033*twist);
        if(!ready){link.classList.add('struck');ready=true;}
        frame=requestAnimationFrame(tick);
    }
    function schedule() {
        if(render&&!frame&&visible&&!still.matches)frame=requestAnimationFrame(tick);
    }
    function warm(){
        if(!pending&&!render&&!still.matches) {
            pending=true;
            mold().then(draw=>{pending=false;render=draw;schedule();}).catch(()=>{pending=false;});
        }
    }
    function expose(on){
        visible=on;
        if(!on || still.matches) {
            cancelAnimationFrame(frame);
            frame=last=0;
            if(still.matches){link.classList.remove('struck');matrix.style.transform=motion='';ready=false;}
        } else {warm();schedule();}
    }
    link.addEventListener('pointermove',event=>{
        if(event.pointerType==='touch'||!visible||still.matches)return;
        const box=link.getBoundingClientRect();
        px=2*(event.clientX-box.left)/box.width-1;
        py=2*(event.clientY-box.top)/box.height-1;
    });
    const leave=()=>{px=py=press=0;};
    link.addEventListener('pointerleave',leave);
    link.addEventListener('pointercancel',leave);
    link.addEventListener('pointerdown',()=>{press=1;});
    link.addEventListener('pointerup',()=>{press=0;});
    link.addEventListener('focus',()=>{if(link.matches(':focus-visible'))px=-.44;});
    link.addEventListener('blur',leave);
    canvas.addEventListener('webglcontextlost',event=>{
        event.preventDefault();link.classList.remove('struck');ready=pending=false;render=null;
    });
    canvas.addEventListener('webglcontextrestored',()=>{dirty=true;warm();});
    new ResizeObserver(()=>{dirty=true;}).observe(canvas);
    still.addEventListener('change',()=>expose(visible));
    glue.observe(canvas,expose,warm,420);
    glue.leave([link],()=>{
        if(!render) return;
        link.classList.remove('struck');
        canvas.width=canvas.height=1;
        ready=false;
    });
})();
