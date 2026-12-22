// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A brass armillary. The horizon and meridian carry the rotating
// equator, ecliptic and polar circles on a single inclined axle.
(() => {
    'use strict';
    const place=document.querySelector('.atlas');
    const canvas=document.querySelector('#armillary');
    if (!place || !canvas || !window.PolarisGL || location.protocol==='file:') return;
    const motion=matchMedia('(prefers-reduced-motion: reduce)');
    const {prepare,texture}=window.PolarisGL;
    const circle=Math.PI*2;
    const sin=Math.sin,cos=Math.cos;
    function turn(p,a,b) {
        const [x,y,z]=p;
        const z1=y*sin(a)+z*cos(a);
        return [x*cos(b)-z1*sin(b),y*cos(a)-z*sin(a),x*sin(b)+z1*cos(b)];
    }
    function instrument() {
        const xyz=[],triangles=[];
        function grid(n,m,point) {
            const start=xyz.length/10;
            for(let i=0;i<=n;i++) for(let j=0;j<=m;j++) {
                xyz.push(...point(i/n*circle,j,i));
                const a=start+i*(m+1)+j;
                if(i<n&&j<m) triangles.push(a,a+m+1,a+1,a+1,a+m+1,a+m+2);
            }
        }
        function bezel(radius,half,depth,tilt,swivel,rotor,kind=0,y=0) {
            const corners=[
                [-1,-.7,-.71,-.707],[-.87,-1,0,-1],[.87,-1,0,-1],[1,-.7,.71,-.707],
                [1,.7,.71,.707],[.87,1,0,1],[-.87,1,0,1],[-1,.7,-.71,.707],[-1,-.7,-.71,-.707]
            ];
            grid(164,corners.length-1,(t,j)=>{
                const [l,r,ny,d]=corners[j];
                const v=radius+depth*r;
                const p=turn([v*cos(t),l*half,v*sin(t)],tilt,swivel);
                p[1]+=y;
                return [...p,...turn([d*cos(t),ny,d*sin(t)],tilt,swivel),t,l,rotor,kind];
            });
        }
        function lathe(profile,rotor=1,kind=2) {
            grid(52,profile.length-1,(t,j)=>{
                const [h,r]=profile[j];
                const [h0,r0]=profile[Math.max(0,j-1)];
                const [h1,r1]=profile[Math.min(j+1,profile.length-1)];
                const a=Math.atan2(r0-r1,h1-h0);
                return [r*cos(t),h,r*sin(t),cos(a)*cos(t),sin(a),cos(a)*sin(t),t,0,rotor,kind];
            });
        }
        function gem(x,y,z,size,rotor,kind=2) {
            grid(36,20,(t,j)=>{
                const b=(j/20-.5)*Math.PI;
                const u=cos(t)*cos(b), v=sin(b),w=sin(t)*cos(b);
                return [x+size*u,y+size*v,z+size*w,u,v,w,t,v,rotor,kind];
            });
        }
        // Fixed gimbal, with a geared gold zodiac band around its rim.
        bezel(.981,.033,.013,Math.PI/2,0,0,1);
        bezel(1.012,.017,.094,.047,.006,0,1);
        bezel(.925,.008,.011,.047,.006,0,2);
        bezel(1.102,.011,.009,.047,.006,0,2);
        // Moving meridians and tropics.
        bezel(.904,.021,.009,Math.PI/2,.12,1);
        bezel(.894,.012,.008,Math.PI/2,Math.PI/2+.12,1);
        bezel(.893,.054,.011,.409,.21,1,1);
        bezel(.897,.011,.009,0,0,1);
        for(const s of [-1,1]) {
            bezel(.8,.012,.009,0,0,1,2,s*.37);
            bezel(.481,.016,.01,0,0,1,2,s*.737);
            gem(0,.963*s,0,.053,1);
        }
        lathe([[-1.109,.002],[-1.066,.041],[-1.03,.026],[-.923,.018],[-.879,.044],
            [-.813,.028],[-.736,.016],[-.371,.009],[-.275,.014],[-.241,.034],
            [-.203,.046],[.203,.046],[.241,.034],[.275,.014],[.371,.009],[.736,.016],
            [.813,.028],[.879,.044],[.923,.018],[1.04,.021],[1.059,.04],[1.083,.027],
            [1.155,.009],[1.217,.001]]);
        gem(0,0,0,.211,1,3);
        bezel(.214,.008,.004,0,0,1,2);
        for (const y of [-.108,.108]) bezel(.183,.005,.003,0,0,1,2,y);
        for(let i=0;i<12;i++) {
            const t=i*circle/12;
            gem(.895*cos(t),0,.895*sin(t),.016,1);
        }
        // The fixed axis ends in a small eight-ray Polaris finial.
        gem(0,1.157,0,.031,1,4);
        return [new Float32Array(xyz),new Uint16Array(triangles)];
    }
    const vs=`
        attribute vec3 vertex,normal;
        attribute vec4 surface;
        uniform vec3 angles,lens;
        varying vec3 p,n,material;
        mat2 rot(float a) {
            float s=sin(a),c=cos(a);
            return mat2(c,s,-s,c);
        }
        vec3 pose(vec3 v) {
            if(surface.z>.5) {
                v.xz=rot(angles.x)*v.xz;
                v.xy=rot(-.654)*v.xy;
            }
            v.xz=rot(angles.y-.226)*v.xz;
            v.yz=rot(angles.z+.19)*v.yz;
            return v;
        }
        void main(){
            p=pose(vertex);
            n=pose(normal);
            material=surface.xyw;
            float w=5.72-p.z;
            gl_Position=vec4(p.xy*lens.xy*lens.z,w-3.4,w);
        }
    `;
    const fs=`
        precision highp float;
        uniform sampler2D sky;
        uniform float time,expression;
        varying vec3 p,n,material;
        const vec3 gold=vec3(1.,.741,.38);
        const vec3 pearl=vec3(1.,.94,.759);
        float ray(float a,float width) {return 1.-smoothstep(.0,width,abs(fract(a+.5)-.5));}
        void main(){
            vec3 N=normalize(n),V=normalize(vec3(0.,0.,5.72)-p);
            vec3 R=reflect(-V,N);
            vec3 L=normalize(vec3(-.56,.76,.63));
            float windows=pow(max(0.,dot(R,L)),16.);
            float fire=pow(max(0.,dot(R,normalize(vec3(.76,-.48,.33)))),8.);
            float edge=pow(1.-abs(dot(N,V)),2.);
            vec3 room=texture2D(sky,.5+.47*R.xy).rgb;
            float filament=abs(sin(R.y*7.3-R.x*2.38+time*.37));
            float taper=pow(filament,27.);
            float brightness=.125+.165*max(0.,dot(N,L))+.42*edge+.23*filament;
            vec3 color=gold*(brightness+.47*fire)+room*.86+pearl*(.83*windows+(.34+.23*expression)*taper);
            float kind=material.z;
            if(kind<1.5) {
                float t=material.x/6.283185;
                float k=material.y;
                float divider=ray(t*24.,.033);
                float major=ray(t*72.,.116)*smoothstep(-.41,-.33,k);
                float small=ray(t*360.,.214)*smoothstep(.18,.24,k);
                float engrave=max(divider,max(major,small));
                float border=smoothstep(.64,.74,abs(k));
                color*=.88+.2*border;
                color=mix(color*(1.-.882*engrave),color,border);
                color+=.09*pearl*ray(k*1.5,.12);
            } else if(kind>2.5 && kind<3.5) {
                float meridian=ray(material.x*3.819719,.076);
                float latitude=ray(material.y*9.,.108);
                color=room*.82+vec3(.018,.032,.067)*(1.+brightness)+
                    gold*.31*max(meridian,latitude)+pearl*(.79*windows+.18*edge+.23*fire);
            } else if (kind>3.5) color=pearl+gold*.45;
            gl_FragColor=vec4(color*(.59+.47*smoothstep(-.93,.65,p.z)),1.);
        }
    `;
    let pending,draw,visible=false,cue=false,ra=0;
    let targetX=0,targetY=0,x=0,y=0;
    const host=place.querySelector('.instrument');
    async function make(photo) {
        const gl=canvas.getContext('webgl',{antialias:true,alpha:true,depth:true});
        if(!gl) return;
        const {object,u}=await prepare(gl,vs,fs,'Armillary');
        const [geometry,faces]=instrument();
        const buffer=gl.createBuffer(),index=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
        gl.bufferData(gl.ARRAY_BUFFER,geometry,gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,faces,gl.STATIC_DRAW);
        for(const [name,count,offset] of [['vertex',3,0],['normal',3,3],['surface',4,6]]) {
            const i=gl.getAttribLocation(object,name);
            gl.vertexAttribPointer(i,count,gl.FLOAT,false,40,offset*4);
            gl.enableVertexAttribArray(i);
        }
        texture(gl,photo,0);
        gl.uniform1i(u.sky,0);
        gl.enable(gl.DEPTH_TEST);
        let dirty=true,portion=1;
        new ResizeObserver(()=>{dirty=true;}).observe(canvas);
        return (t,zoom=1,tilt=0)=>{
            const share=window.PolarisGL.share();
            if(dirty||share!==portion) {
                portion=share;
                const d=share*Math.min(2.5,Math.max(1.5,devicePixelRatio));
                canvas.width=Math.max(1,Math.min(2480,Math.round(canvas.clientWidth*d)));
                canvas.height=Math.max(1,Math.min(2480,Math.round(canvas.clientHeight*d)));
                gl.viewport(0,0,canvas.width,canvas.height);
                dirty=false;
            }
            const W=canvas.width,H=canvas.height,S=Math.min(W,H);
            gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
            gl.uniform3f(u.lens,S/W,S/H,4.57*zoom);
            gl.uniform3f(u.angles,t*.237,.369*Math.sin(t*.47)+x+tilt,.091*Math.cos(t*.51)+y);
            gl.uniform1f(u.time,t);
            gl.uniform1f(u.expression,window.polarisScore?.meter()||0);
            gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
            return true;
        };
    }
    function prime(){
        if(!pending) {
            pending=window.PolarisGL.vault().then(async image=>{draw=await make(image);return !!draw;})
                .catch(err=>{console.warn('Using the armillary engraving.',err);return false;});
        }
        return pending;
    }
    let time=0,last=0;
    function update(now) {
        ra=0;
        if(cue||!visible||document.hidden) return;
        const dt=last?Math.min(.09,Math.max(0,(now-last)/1000)):0;
        last=now;
        time+=dt;
        const response=1-Math.exp(-3.27*dt);
        x+=(targetX-x)*response;
        y+=(targetY-y)*response;
        if(draw?.(motion.matches?0:time)) place.classList.add('modelled');
        if(!motion.matches) ra=requestAnimationFrame(update);
    }
    function begin(){
        if(!visible||cue||document.hidden) return;
        prime().then(ok=>{if(ok&&!ra) ra=requestAnimationFrame(update);});
    }
    window.PolarisGL.observe(place,on=>{
        visible=on;
        last=0;
        if(on)begin();
        else {cancelAnimationFrame(ra);ra=0;}
    },()=>{if(!motion.matches)prime();});
    place.addEventListener('pointermove',e=>{
        if (e.pointerType!=='mouse'||motion.matches) return;
        const rect=place.getBoundingClientRect();
        targetX=((e.clientX-rect.left)/rect.width-.5)*1.21;
        targetY=((e.clientY-rect.top)/rect.height-.5)*.59;
    });
    place.addEventListener('pointerleave',()=>{targetX=targetY=0;});
    motion.addEventListener('change',begin);
    window.polarisSphere={prime,draw:(...args)=>draw?.(...args),relocate(node){
        cue=!!node;
        x=y=0;
        (node||host).append(canvas);
        if(!cue) begin();
    }};
})();
