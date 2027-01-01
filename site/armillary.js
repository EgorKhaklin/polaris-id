// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A brass armillary. The horizon and meridian carry the rotating
// equator, ecliptic and polar circles on a single inclined axle. The horizon
// rests in a cradle of four arms on one foot.
(() => {
    'use strict';
    const place=document.querySelector('.atlas');
    const canvas=document.querySelector('#armillary');
    if (!place || !canvas || !window.PolarisGL || location.protocol==='file:') return;
    const motion=matchMedia('(prefers-reduced-motion: reduce)');
    const {prepare,texture}=window.PolarisGL;
    // Set while the passage runs as one shot. It then owns the timing.
    const film=()=>window.polarisStage;
    const circle=Math.PI*2;
    // The Rose Line, measured east from the zero of the blue globe.
    const paris=(2+20/60+14/3600)*circle/360;
    const sin=Math.sin,cos=Math.cos;
    const ease=(a,b,v)=>{const k=Math.min(1,Math.max(0,(v-a)/(b-a)));return k*k*(3-2*k);};
    function instrument() {
        const xyz=[],triangles=[];
        function grid(n,m,point) {
            const start=xyz.length/12;
            for(let i=0;i<=n;i++) for(let j=0;j<=m;j++) {
                xyz.push(...point(i/n*circle,j,i));
                const a=start+i*(m+1)+j;
                if(i<n&&j<m) triangles.push(a,a+m+1,a+1,a+1,a+m+1,a+m+2);
            }
        }
        // Each ring is made flat. How it is hinged and how it is swung come with
        // it, so the page can fold the sphere away into one disc.
        function bezel(radius,half,depth,tilt,swivel,rotor,kind=0,y=0) {
            const corners=[
                [-1,-.7,-.71,-.707],[-.87,-1,0,-1],[.87,-1,0,-1],[1,-.7,.71,-.707],
                [1,.7,.71,.707],[.87,1,0,1],[-.87,1,0,1],[-1,.7,-.71,.707],[-1,-.7,-.71,-.707]
            ];
            // A bevel thinner than a pixel breaks up into beads. The slim rings are round instead.
        if(half<.034&&depth<.02) {
            corners.length=0;
            for(let i=0;i<=12;i++) {
                const a=i/12*circle,l=Math.sign(cos(a))*Math.abs(cos(a))**.62,r=Math.sign(sin(a))*Math.abs(sin(a))**.62;
                const u=Math.sign(l)*Math.abs(l)**2.2/half,v=Math.sign(r)*Math.abs(r)**2.2/depth,s=Math.hypot(u,v)||1;
                corners.push([l,r,u/s,v/s]);
            }
        }
            grid(164,corners.length-1,(t,j)=>{
                const [l,r,ny,d]=corners[j];
                const v=radius+depth*r;
                return [v*cos(t),l*half+y,v*sin(t),d*cos(t),ny,d*sin(t),t,l,rotor,kind,tilt,swivel];
            });
        }
        function lathe(profile,rotor=1,kind=2) {
            grid(52,profile.length-1,(t,j)=>{
                const [h,r]=profile[j];
                const [h0,r0]=profile[Math.max(0,j-1)];
                const [h1,r1]=profile[Math.min(j+1,profile.length-1)];
                const a=Math.atan2(r0-r1,h1-h0);
                return [r*cos(t),h,r*sin(t),cos(a)*cos(t),sin(a),cos(a)*sin(t),t,0,rotor,kind,0,0];
            });
        }
        function gem(x,y,z,size,rotor,kind=2,fine=1,point=1) {
            grid(36*fine,20*fine,(t,j)=>{
                const b=(j/20/fine-.5)*Math.PI;
                const u=cos(t)*cos(b), v=sin(b),w=sin(t)*cos(b);
                const [a,c,d]=[u,v,w].map(s=>size*Math.sign(s)*Math.abs(s)**point);
                return [x+a,y+c,z+d,u,v,w,t,v,rotor,kind,0,0];
            });
        }
        // One arm of the cradle, from under the horizon down to the foot.
        function arm(turn) {
            grid(36,14,(t,j)=>{
                const s=t/circle,a=s*1.47,d=j/14*circle;
                const r=1.045+.115*sin(s*1.9),thick=.021+.012*sin(s*Math.PI)**2+.011*s;
                const out=cos(d),side=sin(d),R=r+thick*out;
                const h=R*cos(a),n=out*cos(a);
                return [h*cos(turn)-thick*side*sin(turn),-R*sin(a)-.018,h*sin(turn)+thick*side*cos(turn),
                    n*cos(turn)-side*sin(turn),-out*sin(a),n*sin(turn)+side*cos(turn),d,1-s,0,5,0,0];
            });
        }
        // Fixed gimbal, with a geared gold zodiac band around its rim.
        bezel(.981,.033,.013,Math.PI/2,0,0,.5);
        bezel(1.012,.017,.094,.047,.006,0,.5);
        bezel(.925,.008,.011,.047,.006,0,2);
        bezel(1.102,.011,.009,.047,.006,0,2);
        // Moving meridians and tropics.
        bezel(.904,.023,.009,Math.PI/2,paris,1,-1);
        bezel(.894,.012,.008,Math.PI/2,Math.PI/2+paris,1,2);
        bezel(.893,.054,.011,.409,.21,1,1);
        bezel(.897,.011,.009,0,0,1,2);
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
        gem(0,0,0,.211,1,3,2);
        bezel(.214,.008,.004,0,0,1,2);
        for (const y of [-.108,.108]) bezel(.183,.005,.003,0,0,1,2,y);
        for(let i=0;i<12;i++) {
            const t=i*circle/12;
            gem(.895*cos(t),0,.895*sin(t),.016,1);
        }
        // The fixed axis ends in a small cut star.
        gem(0,1.187,0,.115,1,4,1,4.2);
        for(let i=0;i<4;i++) arm(circle*(i+.5)/4);
        lathe([[-1.36,.001],[-1.36,.37],[-1.335,.378],[-1.315,.355],[-1.302,.27],[-1.27,.165],
            [-1.235,.115],[-1.2,.128],[-1.175,.16],[-1.15,.128],[-1.128,.05],[-1.1,.034],[-1.075,.001]],0,5);
        return [new Float32Array(xyz),new Uint16Array(triangles)];
    }
    const vs=`
        attribute vec3 vertex,normal;
        attribute vec4 surface;
        attribute vec2 hinge;
        uniform vec3 angles,lens;
        uniform highp float open;
        uniform float shed,rise,stand;
        uniform highp float portrait;
        varying vec3 p,n,material,made,along;
        varying float reach;
        mat2 rot(float a) {
            float s=sin(a),c=cos(a);
            return mat2(c,s,-s,c);
        }
        vec3 pose(vec3 v,vec2 h,float rotor) {
            // One ring after another stands up out of the disc.
            float from=.1+.1*h.y;
            v.yz=rot(h.x*smoothstep(from,from+.52,open))*v.yz;
            v.xz=rot(h.y)*v.xz;
            if(rotor>.5) {
                v.xz=rot(angles.x)*v.xz;
                v.xy=rot(-.654*smoothstep(.12,.74,open))*v.xy;
            }
            v.xz=rot(angles.y-.226)*v.xz;
            // In portrait, start nearly edge on so the separate rings read
            // as a stack even at the smallest size.
            v.yz=rot(angles.z+.19+mix(.95,.065,portrait)*(1.-smoothstep(0.,.62,open)))*v.yz;
            return v;
        }
        void main(){
            // The axle, the tropics and the star come out of the blue world.
            vec3 q=vertex;
            float grow=max(.03,smoothstep(.36,.96,open));
            if(surface.z>.5&&hinge.x==0.&&dot(q,q)>.0676) q.y*=grow;
            // The fixed brass rim and the moving meridians seat in turn.
            if(hinge.x!=0.) q.y+=portrait*mix(.36,-.24,surface.z)*(1.-smoothstep(.0,.36,open));
            p=pose(q,hinge,surface.z);
    made=vertex;
    along=pose(vec3(-sin(surface.x),0.,cos(surface.x)),hinge,surface.z);
            n=pose(normal,hinge,surface.z);
            if(surface.w>4.5) {
                // The foot stays flat on the floor.
                p=vertex;
                n=normal;
        // An arm is drawn up out of the foot, and its end is a point until it has met the ring.
        if(surface.y>0.) {
            float s=1.-surface.y,b=sin(s*3.14159),slim=1.-clamp((1.24*smoothstep(.02,mix(.62,.4,portrait),open)-surface.y)/.24,0.,1.);
            p-=normal*(.021+.012*b*b+.011*s)*slim*slim;
        }
                p.xz=rot(angles.y-.226)*p.xz;
                n.xz=rot(angles.y-.226)*n.xz;
                p.yz=rot((angles.z+.19)*smoothstep(-1.1,-.1,p.y))*p.yz;
            }
            reach=distance(p,pose(vec3(0.,1.187*grow,0.),vec2(0.),1.));
            material=surface.xyw;
            float w=5.72-p.z;
            gl_Position=vec4(p.xy*lens.xy*lens.z+vec2(0.,rise*w),w-3.4,w);
            // Seen from the lamp, every ring lies flat on the floor.
            if(surface.w>4.5&&stand<.5) gl_Position=vec4(2.,2.,2.,1.);
            else if(shed>.5) gl_Position=vec4((p.xz+vec2(-.31,-.24)*(p.y+1.36)-vec2(-.36,-.28))/1.72,0.,1.);
        }
    `;
    // The floor below: a pool of lamplight, and in it the shadow of the
    // rings. What is close to the floor casts a sharp shadow. What is high
    // above it casts a soft one.
    const ground=`
        attribute vec2 vertex;
        uniform vec3 lens;
        uniform float rise;
        varying vec2 q;
        varying vec3 edge;
        void main(){
            q=vertex*vec2(2.5,2.1);
            float w=5.72-q.y;
            gl_Position=vec4(vec2(q.x,-1.36)*lens.xy*lens.z+vec2(0.,rise*w),0.,w);
            edge=vec3(gl_Position.xy,w);
        }
    `;
    const pool=`
        precision highp float;
        uniform sampler2D shade;
        uniform float noon;
        varying vec2 q;
        varying vec3 edge;
        float noise(vec2 v){return fract(sin(dot(v,vec2(41.7,289.3)))*43758.5453);}
        void main(){
            vec2 c=(q-vec2(-.36,-.28))/3.44+.5;
            float near=0.,far=0.,a=.37;
            for(int i=0;i<14;i++) {
                float r=sqrt((float(i)+.5)/14.);
                vec2 o=r*vec2(cos(a),sin(a));
                near+=texture2D(shade,c+.009*o).r;
                far+=texture2D(shade,c+.034*o,1.5).g;
                a+=2.39996;
            }
            float shadow=1.-(1.-.86*near/14.)*(1.-.72*min(1.,1.3*far/14.));
            vec2 d=(q-vec2(-.16,-.12))/vec2(1.95,1.62);
            float light=exp(-2.34*dot(d,d))*(1.-smoothstep(.49,1.,length(d)))*
                (1.-smoothstep(.59,1.,abs(edge.x/edge.z)));
            // Premultiplied canvas. Even outside the shadow, a lit pixel
            // needs enough coverage for its brightest channel (red).
            float grain=(noise(gl_FragCoord.yx)-.5)/255.;
            vec3 lit=vec3(1.,.74,.47)*max(0.,(.18+.24*noon)*(1.-shadow)+grain)*light;
            float occlusion=.74*shadow*light;
            gl_FragColor=vec4(lit,max(occlusion,lit.r));
        }
    `;
    const fs=`#extension GL_OES_standard_derivatives : enable
        precision highp float;float sq(float x){return x*x;}
        ${window.PolarisGL.lightResponse}
        uniform sampler2D sky;
        uniform float time,shed,wave,noon,open,pixel;
        uniform highp float portrait;
varying vec3 p,n,material,made,along;
        varying float reach;
        const vec3 gold=vec3(1.,.741,.38);
        const vec3 pearl=vec3(1.,.94,.759);
        float ray(float a,float width) {return 1.-smoothstep(.0,width,abs(fract(a+.5)-.5));}
// A mark finer than the screen fades into the metal instead of flickering. f: marks per pixel.
float mark(float a,float width,float f) {
    float wide=width+.8*f;
    return (1.-smoothstep(0.,wide,abs(fract(a+.5)-.5)))*width/wide*(1.-smoothstep(.27,.5,f));
}
float seed(vec3 v) {return fract(sin(dot(v,vec3(41.7,289.3,113.9)))*43758.5453);}
float wear(vec3 v) {
    vec3 i=floor(v),f=fract(v);
    f*=f*(3.-2.*f);
    vec2 o=vec2(1.,0.);
    return mix(mix(mix(seed(i),seed(i+o.xyy),f.x),mix(seed(i+o.yxy),seed(i+o.xxy),f.x),f.y),
        mix(mix(seed(i+o.yyx),seed(i+o.xyx),f.x),mix(seed(i+o.yxx),seed(i+1.),f.x),f.y),f.z);
}
        void main(){
            // The arms of the cradle grow from the foot up to the ring.
            if(material.z>4.5&&material.y>1.24*smoothstep(.02,mix(.62,.4,portrait),open)) discard;
            if(shed>.5) {
                float high=smoothstep(-1.1,.35,p.y);
                gl_FragColor=vec4(1.-high,high,0.,1.);
                return;
            }
            vec3 N=normalize(n),V=normalize(vec3(0.,0.,5.72)-p);
            vec3 R=reflect(-V,N);
            vec3 L=normalize(vec3(.56,.76,.63));
            float windows=pow(max(0.,dot(R,L)),16.);
            float fire=pow(max(0.,dot(R,normalize(vec3(-.76,-.48,.33)))),8.);
            float edge=sq(1.-abs(dot(N,V)));
            vec3 room=texture2D(sky,.5+.47*R.xy).rgb;
            float filament=abs(sin(R.y*7.3-R.x*2.38+time*.37));
            float taper=pow(filament,27.);
        // How far the mirror image runs from one pixel to the next. What is too fine for a pixel is evened out.
        float rush=0.;
        #ifdef GL_OES_standard_derivatives
        vec2 slip=fwidth(R.xy);
        rush=smoothstep(.1,.5,max(slip.x,slip.y));
        #endif
        filament=mix(filament,.62,rush);
        taper=mix(taper,.09,rush);
        windows=mix(windows,min(windows,.3),rush);
            float brightness=.125+.165*max(0.,dot(N,L))+.42*edge+.23*filament;
            vec3 color=gold*(brightness+.16*fire)+room*.58+pearl*(.66*windows+.25*taper);
            float kind=material.z;
            if(kind<1.5) {
                float t=material.x/6.283185;
                float k=material.y;
                // How much of the way round one pixel sees.
        float turn=pixel*(5.72-p.z)/(6.283*max(.1,length(made.xz))*max(.1,length(along.xy)));
        float divider=mark(t*24.,.033,24.*turn);
                float major=mark(t*72.,.116,72.*turn)*smoothstep(-.41,-.33,k);
                float small=abs(kind)<.75?0.:mark(t*360.,.214,360.*turn)*smoothstep(.18,.24,k);
                float engrave=max(divider,max(major,small));
                float border=smoothstep(.64,.74,abs(k));
                color*=.88+.2*border;
                color=mix(color*(1.-.882*engrave),color,border);
                color+=.09*pearl*ray(k*1.5,.12);
                // A strand of red gold set into the graduated meridian.
                // The bevel, shadows and reflections belong to the ring.
                if(kind<-.5) {
                    float groove=1.-smoothstep(.29,.52,abs(k));
                    color*=mix(vec3(1.),vec3(1.22,.55,.51),groove);
                    color+=vec3(.29,.060,.032)*groove*(1.-engrave);
                }
            } else if(kind>2.5 && kind<3.5) {
                float meridian=ray(material.x*3.819719,.076);
                float latitude=ray(material.y*9.,.108);
                float thread=ray((material.x-${paris.toFixed(8)})/3.141593,.031);
                color=room*.82+vec3(.018,.032,.067)*(1.+brightness)+
                    gold*.14*max(meridian,latitude)+pearl*(.79*windows+.18*edge+.23*fire)
                    +vec3(.94,.35,.22)*thread*(.48+.55*filament);
            } else if (kind>4.5) {
        // Cast and turned, but the same metal: it shows the room, not a color of its own.
        color=gold*(.075+.24*max(0.,dot(N,L))+.4*edge+.06*filament+.2*fire)+room*gold*1.1+pearl*(.62*windows+.05*taper);
        if(material.y==0.) color*=(1.-.2*mark(length(made.xz)*31.,.16,31.*pixel*(5.72-p.z)/max(.12,abs(N.z)+.2)))*mix(.5,1.,smoothstep(-1.12,-1.19,made.y)+smoothstep(-1.1,-1.08,made.y));
        else color*=mix(.42,1.,smoothstep(0.,.15,material.y));
    }
            else if (kind>3.5) color=mix(gold*.8,pearl*1.3,.35+.65*max(0.,dot(N,L)));
            // Old brass: brown where no hand has come, bright where many have.
    if(kind<2.5||kind>4.5) {
        float age=kind>4.5?wear(made*4.6+3.):.62*wear(made*6.3+11.)+.38*wear(made*21.);
        color=mix(dot(color,vec3(.3,.59,.11))*vec3(1.02,.76,.46),color,.62+.38*age)*mix(.74,1.08,age);
    }
            // The star is a light, and the brass next to it takes it.
            if(kind<3.5||kind>4.5) color+=gold*.75*exp(-15.*reach*reach);
            // Once it is whole, light runs from the star down over every ring.
            if(wave>0.) color+=(gold*.5+pearl*.4)*exp(-30.*(reach-wave)*(reach-wave))*(1.-smoothstep(1.7,2.4,wave));
            // One lamp, high on the right, where the star is. The far side of every ring falls away from it.
            float lamp=mix(.44,1.12,smoothstep(-1.1,.7,dot(p,L)));
            // The lamp is at its full height when the sphere stands in the middle of the window.
            // The cradle stands in the pool of light on the floor.
            if(kind>4.5) lamp=max(lamp,.82);
            lamp*=.62+.56*noon;
            gl_FragColor=vec4(finishLight(color*lamp*(.59+.47*smoothstep(-.93,.65,p.z))),1.);
        }
    `;
    // The star at the pole: a soft halo and four thin rays.
    const pole=`
        attribute vec2 vertex;
        uniform vec4 spot;
        uniform vec2 span;
        varying vec2 q;
        void main(){q=vertex;gl_Position=vec4(spot.xy+vertex*span,0.,1.);}
    `;
    const glint=`
        precision highp float;
        uniform vec4 spot;
        varying vec2 q;
        void main(){
            float r=length(q);
            vec2 a=abs(q);
            float ray=exp(-46.*a.x-4.6*a.y)+exp(-46.*a.y-6.4*a.x);
            float light=(.3*exp(-13.*r*r)+.7*exp(-190.*r*r)+.8*ray)*(1.-smoothstep(.6,1.,r));
            float shine=min(1.,light*spot.z);
            gl_FragColor=vec4(vec3(1.,.83,.52)*shine,shine);
        }
    `;
    let pending,draw,visible=false,ra=0,dirty=true;
    let targetX=0,targetY=0,x=0,y=0;
    const host=place.querySelector('.instrument');
    async function make(photo) {
        canvas.width=canvas.height=1;
        const gl=window.PolarisGL.context(canvas,{antialias:true,alpha:true,depth:true});
        if(!gl) return;
        gl.getExtension('OES_standard_derivatives');
        const {object,u}=await prepare(gl,vs,fs,'Armillary');
        const [geometry,faces]=instrument();
        const buffer=gl.createBuffer(),index=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
        gl.bufferData(gl.ARRAY_BUFFER,geometry,gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,faces,gl.STATIC_DRAW);
        const parts=[['vertex',3,0],['normal',3,3],['surface',4,6],['hinge',2,10]]
            .map(([name,count,offset])=>[gl.getAttribLocation(object,name),count,offset*4]);
        function rings() {
            gl.useProgram(object);
            gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
            for(const [i,count,offset] of parts) {
                gl.enableVertexAttribArray(i);
                gl.vertexAttribPointer(i,count,gl.FLOAT,false,48,offset);
            }
        }
        const floor=await prepare(gl,ground,pool,'Lamplight');
        const square=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,square);
        gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,1,1]),gl.STATIC_DRAW);
        const corner=gl.getAttribLocation(floor.object,'vertex');
        const star=await prepare(gl,pole,glint,'Pole star');
        const tip=gl.getAttribLocation(star.object,'vertex');
        gl.useProgram(floor.object);
        gl.uniform1i(floor.u.shade,1);
        const size=256,shade=texture(gl,new ImageData(size,size),1);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.generateMipmap(gl.TEXTURE_2D);
        const plane=gl.createFramebuffer();
        gl.bindFramebuffer(gl.FRAMEBUFFER,plane);
        gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,shade,0);
        gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        rings();
        // The room mirrored in a slim ring is a hundred times smaller than its picture. Without smaller copies of it the ring would glitter.
        const mirror=document.createElement('canvas');
        mirror.width=mirror.height=512;
        mirror.getContext('2d').drawImage(photo,0,0,512,512);
        texture(gl,mirror,0,true);
        mirror.width=1;
        gl.uniform1i(u.sky,0);
        let portion=1;
        new ResizeObserver(()=>{dirty=true;}).observe(canvas);
        return (t,zoom=1,tilt=0)=>{
            const share=window.PolarisGL.share(Math.min(2.5,Math.max(1.5,devicePixelRatio)));
            if(dirty||share!==portion) {
                portion=share;
                const wide=canvas.clientWidth,high=canvas.clientHeight;
                const d=Math.min(share*Math.min(2.5,Math.max(1.5,devicePixelRatio)),2480/Math.max(1,wide,high));
                canvas.width=Math.max(1,Math.round(wide*d));
                canvas.height=Math.max(1,Math.round(high*d));
                dirty=false;
            }
            const W=canvas.width,H=canvas.height,S=H/1.32;
            // The sphere hangs in the upper square of the canvas and the floor
            // lies below it.
            const rise=1-S/H;
            gl.uniform3f(u.angles,t*.237,.369*Math.sin(t*.47)+x+tilt,.091*Math.cos(t*.51)+y);
            gl.uniform1f(u.open,open);
            gl.uniform1f(u.portrait,+portrait.matches);
            gl.uniform1f(u.wave,wave);
            gl.uniform1f(u.noon,noon);
            gl.uniform1f(u.stand,1);
            gl.bindFramebuffer(gl.FRAMEBUFFER,plane);
            gl.viewport(0,0,size,size);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.disable(gl.DEPTH_TEST);
            gl.enable(gl.BLEND);
            gl.blendFunc(gl.ONE,gl.ONE);
            gl.uniform1f(u.shed,1);
            gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
            gl.uniform1f(u.shed,0);
            gl.disable(gl.BLEND);
            gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            gl.activeTexture(gl.TEXTURE1);
            gl.bindTexture(gl.TEXTURE_2D,shade);
            gl.generateMipmap(gl.TEXTURE_2D);
            gl.viewport(0,0,W,H);
            gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
            gl.useProgram(floor.object);
            gl.bindBuffer(gl.ARRAY_BUFFER,square);
            gl.vertexAttribPointer(corner,2,gl.FLOAT,false,0,0);
            gl.enableVertexAttribArray(corner);
            gl.uniform3f(floor.u.lens,S/W,S/H,4.57*zoom);
            gl.uniform1f(floor.u.rise,rise);
            gl.uniform1f(floor.u.noon,noon);
            gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
            rings();
            gl.enable(gl.DEPTH_TEST);
            gl.uniform3f(u.lens,S/W,S/H,4.57*zoom);
            gl.uniform1f(u.rise,rise);
            gl.uniform1f(u.pixel,2/(4.57*zoom*S));
            gl.uniform1f(u.time,t);
            gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
            // Where the tip of the axle is, by the same turns as in the shader.
            const lean=.654*ease(.12,.74,open),length=1.187*Math.max(.03,ease(.36,.96,open));
            const yaw=.369*sin(t*.47)+x+tilt-.226,pitch=.091*cos(t*.51)+y+.19+(portrait.matches?.065:.95)*(1-ease(0,.62,open));
            const px=length*sin(lean),py=length*cos(lean),pz=px*sin(yaw);
            const Y=py*cos(pitch)-pz*sin(pitch),w=5.72-(py*sin(pitch)+pz*cos(pitch));
            const scale=4.57*zoom/w;
            gl.useProgram(star.object);
            gl.disable(gl.DEPTH_TEST);
            gl.enable(gl.BLEND);
            gl.blendFunc(gl.ONE,gl.ONE);
            gl.bindBuffer(gl.ARRAY_BUFFER,square);
            gl.vertexAttribPointer(tip,2,gl.FLOAT,false,0,0);
            gl.enableVertexAttribArray(tip);
            gl.uniform4f(star.u.spot,px*cos(yaw)*scale*S/W,Y*scale*S/H+rise,ease(.5,1,open)*(.5+.6*noon)*(film()?.star??1),0);
            // Where the star will be once the rings have closed. The light in
            // passage.js waits there, and leaves from there.
            if(film()) {
                const a=.722,b=.942,lift=.091*cos(t*.51)+y+.19,c=a*sin(yaw);
                const far=4.57*zoom/(5.72-(b*sin(lift)+c*cos(lift)));
                film().tip=[a*cos(yaw)*far*S/W,(b*cos(lift)-c*sin(lift))*far*S/H+rise];
            }
            gl.uniform2f(star.u.span,.36*scale*S/W,.36*scale*S/H);
            gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
            gl.disable(gl.BLEND);
            rings();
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
    // The graphics card can be taken away. The engraving stands in until it is back.
    canvas.addEventListener('webglcontextlost',e=>{
        e.preventDefault();
        draw=pending=null;
        place.classList.remove('modeled','assembling');
    });
    canvas.addEventListener('webglcontextrestored',()=>{dirty=true;draw=pending=null;prime();begin();});
    let time=0,last=0;
    // The portrait scene dissolves in over its predecessor. An observer
    // sees it long before a visitor does. Start as the rings come through
    // the dissolve. Once moving, the assembly finishes on its own clock.
    const portrait=matchMedia('(max-width:760px) and (min-height:541px), (max-aspect-ratio:1/1)');
    const chapter=place.closest('section');
    const frame=document.querySelector('.band-pin');
    let top=0,span=1;
    function assembly(distance,value,dt) {
        if(distance>=.7) return 0;
        if(distance>.56&&value===0) return 0;
        return Math.min(1,value+dt/1.65);
    }
    let open=1,wave=0,settled=true,middle=0,whole=false,noon=1;
    const survey=()=>{
        middle=place.offsetHeight*.4;
        for(let node=place;node;node=node.offsetParent) middle+=node.offsetTop;
        // A fixed view has no offset parent. Its chapter still owns the scroll distance.
        if(chapter.classList.contains('held')) middle+=chapter.offsetTop;
        top=0;
        for(let node=chapter;node;node=node.offsetParent) top+=node.offsetTop;
        span=frame?.offsetHeight||innerHeight;
    };
    new ResizeObserver(survey).observe(document.body);
    const asked=()=>film()?film().open:motion.matches||whole?1:Math.min(1,Math.max(0,(.98-(middle-scrollY)/innerHeight)/.31));
    // Its light is at its height while it stands in the middle of the window, and
    // sinks as it leaves.
    const height=()=>motion.matches?1:Math.exp(-((Math.max(0,Math.abs((middle-scrollY)/innerHeight-.48)-.2)/.26)**2));
    function unfold(dt) {
        if(film()) open+=(film().open-open)*(1-Math.exp(-14*dt));
        else if(portrait.matches&&!motion.matches) open=assembly((top-scrollY)/span,open,dt);
        else {
            const goal=asked();
            open+=(goal-open)*(1-Math.exp(-8.4*dt));
            if(Math.abs(goal-open)<.002) open=goal;
        }
        if(open<.6) {settled=false;wave=0;}
        if(open>.985&&!settled) {settled=true;wave=.001;}
        if(wave>0) {wave+=dt*2.6;if(wave>2.4) wave=0;}
    }
    function update(now) {
        ra=0;
        if(!visible||document.hidden) return;
        const dt=last?Math.min(.09,Math.max(0,(now-last)/1000)):0;
        last=now;
        time+=dt;
        const response=1-Math.exp(-3.27*dt);
        x+=(targetX-x)*response;
        y+=(targetY-y)*response;
        unfold(dt);
        noon=film()?film().noon:portrait.matches?1:height();
        const distance=(top-scrollY)/span;
        const rest=!film()&&portrait.matches&&(distance>=.7||distance<=-1);
        if(rest&&!motion.matches) {last=0;return;}
        // Behind another scene one picture is enough: the first one, so that it is there when the film comes to it.
        const unseen=film()&&film().orb===0&&!dirty&&Math.abs(film().open-open)<.002&&place.classList.contains('modeled');
        if(!unseen&&draw?.(motion.matches?0:time)) place.classList.add('modeled');
        if(!motion.matches&&!(!film()&&portrait.matches&&open===0&&distance>.56)) ra=requestAnimationFrame(update);
        else last=0;
    }
    function begin(){
        // On the walk the globe stands in the tower window (tower.js). This one is for a page without it.
        if(!visible||document.hidden||film()||document.documentElement.classList.contains('take-long')&&!motion.matches) return;
        const late=!draw&&!place.classList.contains('modeled');
        if(portrait.matches&&!motion.matches) place.classList.add('assembling');
        prime().then(ok=>{
            if(!ok) {place.classList.remove('assembling');return;}
            if(!visible||ra) return;
            if(late&&visible&&!film()) whole=true;
            survey();
            if(film()||motion.matches||!portrait.matches) open=asked();
            else if(late||scrollY<top-.7*span||!place.classList.contains('modeled')) open=0;
            settled=open>.6;
            ra=requestAnimationFrame(update);
        });
    }
    function approach(){
        if(film()||!portrait.matches||motion.matches||!draw) return;
        const distance=(top-scrollY)/span;
        if(distance>=.7) {open=0;settled=false;wave=0;}
        if(visible&&!ra&&distance<.7&&distance>-1) ra=requestAnimationFrame(update);
    }
    addEventListener('scroll',approach,{passive:true});
    portrait.addEventListener('change',begin);
    // It is built ahead, so nothing holds it back once it can be seen.
    window.PolarisGL.observe(place,on=>{
        visible=on;
        last=0;
        if(on)begin();
        else {cancelAnimationFrame(ra);ra=0;whole=false;}
    });
    // It is the largest thing to build. passage.js asks for it long before a visitor can be here.
    window.polarisSphere={prime};
    window.PolarisGL.leave([place],()=>{
        if(!draw) return;
        place.classList.remove('modeled');
        canvas.width=canvas.height=1;
        dirty=true;
    });
    place.addEventListener('pointermove',e=>{
        if (e.pointerType!=='mouse'||motion.matches) return;
        const rect=place.getBoundingClientRect();
        targetX=((e.clientX-rect.left)/rect.width-.5)*1.21;
        targetY=((e.clientY-rect.top)/rect.height-.5)*.59;
    });
    place.addEventListener('pointerleave',()=>{targetX=targetY=0;});
    motion.addEventListener('change',begin);
})();
