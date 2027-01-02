// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Two solid leaves. Render their relief once down the normal, then
// trace shadows in those coordinates while the wood turns in the light.
(() => {
    'use strict';
    const gate=window.polarisDoors;
    const canvas=document.querySelector('.portal canvas');
    if (!gate || !canvas) return;
    const common=`
        precision highp float;
        uniform vec3 eye;
        uniform vec4 gate; // focal length, aspect, panel width, radius of die
        uniform vec2 pivot;
        uniform float side, time, mark, boss, magnify;
        uniform sampler2D casting;
        const float pin=.495;
        vec3 turn(vec3 v) {
            return vec3(pivot.x*v.x+side*pivot.y*v.z, v.y, pivot.x*v.z-side*pivot.y*v.x);
        }
        vec2 atlas(vec2 xy) {
            return vec2(abs(xy.x)*1.98,.5+xy.y*gate.y*.88);
        }
        vec2 die(vec2 xy) { return .5+.5*xy/gate.w; }
        float rim(float r){ return 1.-smoothstep(.968,1.,r); }
        // The light is on the other side. It finds the seam behind the seal
        // first, then runs up and down it until the leaves give way.
        float dawn(){ return smoothstep(-1.34,-.36,time)*(1.-smoothstep(.5,1.5,time)); }
        float along(float y){
            float reach=1.75*smoothstep(-1.4,-.12,time);
            return 1.-smoothstep(max(0.,reach-.6),reach+.02,abs(y));
        }
    `;
    const vertex=`#version 300 es
        ${common}
        layout(location=0) in vec3 place;
        layout(location=1) in vec3 normal;
        layout(location=2) in vec2 inlay;
        uniform bool cutting;
        uniform float frameHeight;
        out vec3 pos, local, face;
        out vec2 finish;
        void main(){
            local=vec3(side*place.x,place.y,-place.z);
            finish=inlay;
            face=vec3(side*normal.x,normal.y,-normal.z);
            if (inlay.x<0.) {
                vec2 uv=die(local.xy);
                float h=textureLod(casting,uv,.28).r;
                float raised=gate.w*(.031*rim(length(local.xy)/gate.w)+.089*h);
                local.z-=raised;
            }
            if(cutting) {
                gl_Position=vec4(atlas(local.xy)*2.-1.,0.,1.);
            } else {
                // Place the axle just inside the forward knuckle.
                vec3 hinge=vec3(side*pin,0.,-.065*gate.z-.092*gate.w);
                pos=hinge+turn(local-hinge);
                vec3 ray=pos-eye;
                gl_Position=vec4(2.*gate.x*magnify*ray.xy*vec2(1.,-gate.y*frameHeight),ray.z-.057,ray.z);
            }
        }
    `;
    const fragment=`#version 300 es
        ${common}
        in vec3 pos, local, face;
        in vec2 finish;
        out vec4 color;
        uniform sampler2D oak, relief;
        uniform bool cutting;
        const vec3 flame=vec3(1.,.619,.282);
        const vec3 night=vec3(.464,.608,.89);
        float grain(vec2 p) {
            vec3 q=fract(p.xyx*vec3(.113,.103,.094));
            q+=dot(q,q.yzx+17.32);
            return fract((q.x+q.z)*q.y);
        }
        float lobe(vec3 V, vec3 N, vec3 L, float width){
            float s=max(0.,dot(normalize(L+V),N));
            float d=1.-s*s*(1.-width);
            return width*width/(d*d);
        }
        float reliefAt(vec2 xy) {
            return textureLod(relief,atlas(xy),0.).r*.119*gate.z;
        }
        // The same light in the coordinate system of a carved panel.
        // Each step widens the penumbra, proportional to its throw.
        float shade(vec3 L){
            vec3 d=vec3(pivot.x*L.x-side*pivot.y*L.z,L.y,pivot.x*L.z+side*pivot.y*L.x);
            vec3 p=local;
            float cover=0.,travel=.004;
            for(int i=0;i<7;i++){
                vec3 x=p+gate.z*travel*d;
                float delta=(reliefAt(x.xy)+x.z)/gate.z;
                float depth=smoothstep(.002+travel*.047,.005+travel*.295,delta);
                cover=max(cover,depth*step(.0,x.x*side));
                travel*=1.887;
            }
            return 1.-.82*cover;
        }
        // The iron and brass see high narrow lights, the warmer nave,
        // and the moving pair of side candles. The clear coat on the oak
        // reflects a much wider and softer image.
        vec3 metalLight(vec3 n,vec3 v,vec3 key,vec3 fill,float gloss,
                         float rough,float visibility,float pulse) {
            vec3 c=normalize(vec3(.08,-.16,.68)-pos);
            vec3 h=reflect(-v,n);
            float strip=exp(-abs(h.y+.61)*21.)*smoothstep(-.26,.39,-h.z);
            float warm=lobe(v,n,key,rough)*visibility+.71*lobe(v,n,fill,rough*1.36)*pulse;
            float glint=lobe(v,n,c,.051)*pivot.y;
            float reflected=pow(1.-clamp(dot(v,n),0.,1.),4.);
            vec3 spec=flame*(warm+glint*.48+.12*reflected);
            spec+=night*(.45*lobe(v,n,normalize(vec3(-.26,-.71,-.36)),rough*1.6)+strip*.14);
            return spec*gloss;
        }
        vec3 brass(vec3 v,vec3 key,vec3 fill,float pulse){
            vec2 uv=die(local.xy);
            vec2 p=uv*2.-1.;
            float r=length(p);
            const vec2 d=vec2(1.3/512.,0.);
            float h=texture(casting,uv).r;
            vec2 dx=vec2(texture(casting,uv+d).r,texture(casting,uv-d).r);
            vec2 dy=vec2(texture(casting,uv+d.yx).r,texture(casting,uv-d.yx).r);
            vec2 slope=vec2(dx.x-dx.y,dy.x-dy.y)*8.76;
            slope-=p*1.8*smoothstep(.967,.992,r);
            float impression=grain(floor(uv*577.));
            float patina=texture(oak,uv*.29+.23).g;
            float rub=.61+.19*impression+.71*patina;
            vec3 n=normalize(turn(vec3(-slope+(impression-.5)*.081,-1.)));
            float mainLight=max(0.,dot(n,key));
            float rimLight=max(0.,dot(n,fill));
            float leaf=smoothstep(.34,.58,h);
            float glaze=.091+.598*leaf+.117*length(slope);
            vec3 alloy=mix(vec3(.144,.075,.039),vec3(.727,.467,.204),leaf);
            float cavity=max(0.,dot(dx+dy,vec2(.25))-h);
            float occlusion=1.-.82*smoothstep(.01,.179,cavity);
            vec3 col=alloy*(.29+.99*mainLight+.24*rimLight)*rub*occlusion;
            col+=metalLight(n,v,key,fill,min(1.13,glaze),mix(.094,.032,leaf),1.,pulse);
            col+=night*(.027+.064*leaf)*max(0.,-n.y);
            // A reflection crosses the relief before the two leaves part.
            // Only the burnished facets of the seal catch the grazing light.
            float sweep=mix(-1.26,1.26,smoothstep(-1.05,-.27,time));
            float across=dot(p,vec2(.94,.342))-sweep+.17*n.x;
            float catchLight=exp(-22.*across*across)*occlusion*leaf;
            col+=vec3(1.,.79,.48)*catchLight*(.083+.25*rimLight+.09*mainLight);
            // It comes up through the metal along the seam and in every cut.
            float under=dawn()*(.55*exp(-abs(p.x)*7.)+.45*exp(-r*1.4));
            col+=vec3(1.,.6,.23)*under*(1.35*(1.-occlusion)+.5*(1.-leaf)*(1.-.6*r)+.22*leaf);
            return col;
        }
        vec3 carved(vec3 v, vec3 key, vec3 fill,float pulse){
            vec2 gatePos=vec2(local.x*2.,local.y*gate.y*2.);
            // Align the trunk with the long boards, milling grooves and
            // end grain across the lower rails. Offset each board along
            // the tree so opposite leaves have different figure and wear.
            vec2 a=local.yx/gate.z;
            float slat=floor(abs(a.y)*7.);
            float id=grain(vec2(slat,side));
            bool rail=abs(gatePos.y-.82-.046*gate.z*gate.y)<.078*gate.z*gate.y &&
                      abs(a.y)>.102 && abs(a.y)<.954+step(1.,abs(a.y));
            vec2 uv=rail?a.yx*.31+vec2(.07,.28):
                vec2(a.x*.257+id,a.y*.56+.01*id);
            vec3 cut=texture(oak,uv,-.38).rgb;
            float fiber=texture(oak,uv*vec2(.47,3.55)+.173).g;
            float flake=texture(oak,uv.yx*2.+.415).r;
            float dust=grain(floor(local.xy/gate.z*1316.));
            float hue=.91+.36*id;
            float rub=clamp(.28+1.47*cut.g+.54*fiber+.41*flake, .48, 1.48);
            float metal=clamp(finish.x,0.,1.);
            float wear=smoothstep(.25,.84,rub*.81+.16*(dust-.5));
            vec3 patina=mix(vec3(.195,.097,.044),vec3(.608,.337,.139),wear);
            float lines=texture(oak,uv*vec2(.254,6.27)+.426).r;
            vec3 wood=max(vec3(.037,.018,.014),vec3(.174,.089,.045)*
                (.021+2.64*cut+.99*fiber+1.65*(fiber-.28)+.18*flake+1.2*(lines-.346))*hue);
            vec3 base=mix(wood,patina,metal);
            vec3 scatter=vec3(fiber*1.95+cut.g+.24*dust-1.,flake*2.47-.79,.0);
            vec3 n=normalize(turn(normalize(face)+scatter*(.058+.104*metal)));
            float facing=max(0.,dot(n,key));
            float response=max(0.,dot(n,fill));
            float visibility=shade(key);
            float y=gatePos.y;
            float x=abs(gatePos.x);
            float corner=exp(-dot(vec2((x-.858)*4.,(y-.762)*2.),vec2((x-.858)*4.,(y-.762)*2.)));
            float high=exp(-2.49*(y+.63)*(y+.63)-.96*x*x);
            float opening=pivot.y;
            float seam=abs(local.x);
            float focus=smoothstep(.001,.126,opening)*(1.-smoothstep(.55,.96,opening));
            float glow=exp(-seam*34.)*focus;
            float rough=mix(.154,.044,metal)*(.77+.56*flake+.3*dust);
            vec3 ambient=vec3(.107,.107,.149)+night*max(.0,-n.y)*.11;
            vec3 bright=vec3(.86,.84,.75)*(.14+.85*high+.099*pulse)*facing*visibility;
            bright+=vec3(.86,.69,.49)*(.25+1.21*corner)*pulse*response;
            vec3 col=base*(ambient+bright);
            float chase=.83+.19*cos(9.2*local.x+2.9*y+.41*time);
            col+=metal*flame*(.109+.163*high+.114*corner)*visibility*wear*chase;
            float sheen=(.066+.76*metal)*(.45+.55*wear)*(.37+.74*high+.57*corner);
            col+=metalLight(n,v,key,fill,sheen,rough,visibility,pulse);
            float pick=pow(max(.0,dot(n,normalize(vec3(.13,-.42,-.63)-side*vec3(.05,0.,0.)))),11.);
            col+=flame*(metal*.122*pick+.020*max(0.,n.y)*rub);
            col*=.72+.28*visibility;
            col*=.884-.33*opening*opening;
            float footLight=(.83+.17*sin(5.*time+side*1.9))*(.28+.72*pulse);
            col+=vec3(1.,.525,.147)*corner*footLight*(.11*base.r+.054*metal+.062)*
                (.39+.63*max(0.,n.y))*(1.-opening);
            col*=.724+.276*max(high,corner);
            col+=flame*((.055+.165*metal)*glow+(.063+.114*metal)*opening*exp(-seam*12.));
            col+=flame*(.192+.21*focus)*exp(-abs(seam-.00165)*701.);
            float lit=dawn()*along(y)*(1.-smoothstep(.12,.7,opening));
            // Bright enough to lose its color in the middle, never to turn yellow.
            float beam=lit*(1.5*exp(-seam*620.)+.34*exp(-seam*62.)*(.4+rub)+.085*exp(-seam*14.)*(.3+1.4*metal+.5*facing)*visibility);
            col+=mix(vec3(1.,.56,.24),vec3(1.,.84,.62),smoothstep(.35,1.4,beam))*(1.-exp(-1.25*beam));
            float distanceFromSeal=length(local.xy)/gate.w;
            if (boss<.5) {
                float contact=.42+.58*smoothstep(.995,1.29,distanceFromSeal);
                float shadow=.4+.6*smoothstep(.985,1.35,length(local.xy/gate.w-vec2(.05,.082)));
                col*=mix(1.,contact*shadow,mark);
                col*=mix(.44+.56*smoothstep(.00028,.0021,seam),1.,min(1.,lit*1.4));
                col*=.38+.62*smoothstep(.0,.054,pin-seam);
            }
            col*=max(.15,finish.y);
            return col;
        }
        void main(){
            if(cutting) {
                color=vec4(clamp(-local.z/(gate.z*.119),0.,1.),0.,0.,1.);
                return;
            }
            vec3 v=normalize(eye-pos);
            float pulse=1.+.063*sin(time*8.27+side*2.7)+.023*cos(time*17.-side);
            vec3 key=normalize(vec3(-.412+.063*sin(1.04*time),-.414,-.491)-pos);
            vec3 fill=normalize(vec3(.44*side,.291+.018*cos(time*1.67),-.287)-pos);
            vec3 rgb=finish.x> -1.5 && finish.x<-.5 ? brass(v,key,fill,pulse) :
                carved(v,key,fill,pulse);
            color=vec4(max(rgb,vec3(0.)),boss>.5 ? mark : 1.);
        }
    `;
    const clamp=v=>Math.max(0,Math.min(1,v));
    const ease=t=>t*t*t*(10+t*(6*t-15));
    // A short stillness between the dissolve and the moving seam.
    const seconds=(gate.swing||2400)/1000;
    function seal(t) { return 1-ease(clamp((seconds*t+.49)/.459)); }
    function exposure(t) {
        const draw=ease(clamp((t-.204)/.796));
        const settle=Math.sin(Math.PI*draw);
        const angles=[-1,1].map(side => {
            const q=clamp((t-(side<0 ? .011 : .037))/.963);
            // Integrated acceleration with no sudden start or stop.
            return (1-(1-q)**3*(1+3*q))*(side<0 ? 1.511 : 1.502);
        });
        return {draw,angles,time:t*3,x:-.0098*settle,y:.0064*settle};
    }

    async function prepare() {
        const {signal,assets}=gate;
        // The carving is a very fine mesh, and multisampling shades every
        // small edge of it again: twice the work of the whole picture. A
        // dense display already hides the steps it would smooth.
        const gl=canvas.getContext('webgl2',{
            alpha:true,depth:true,antialias:devicePixelRatio<1.75,stencil:false,powerPreference:'low-power'
        });
        if (!gl) return;
        const glue=window.PolarisGL;
        const extension=gl.getExtension('WEBGL_lose_context');
        const compiling=glue.prepare(gl,vertex,fragment,'Gothic joinery');
        const [{object,u},...maps]=await Promise.all([compiling,...assets.map(glue.pixels)]);
        if (signal.aborted) {
            maps.forEach(image=>image.close?.());
            extension?.loseContext();
            return;
        }
        const textures=maps.map((image,i)=>{
            const tex=glue.texture(gl,image,i,!i);
            gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
            if (i) gl.generateMipmap(gl.TEXTURE_2D);
            gl.uniform1i(i?u.casting:u.oak,i);
            return tex;
        });
        const vertexBuffer=gl.createBuffer(),indexBuffer=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,vertexBuffer);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,indexBuffer);
        for (const [at,n,offset] of [[0,3,0],[1,3,12],[2,2,24]]) {
            gl.enableVertexAttribArray(at);
            gl.vertexAttribPointer(at,n,gl.FLOAT,false,32,offset);
        }
        const relief=gl.createTexture();
        const target=gl.createFramebuffer();
        gl.activeTexture(gl.TEXTURE2);
        gl.bindTexture(gl.TEXTURE_2D,relief);
        for(const edge of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) {
            gl.texParameteri(gl.TEXTURE_2D,edge,gl.CLAMP_TO_EDGE);
        }
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
        gl.depthFunc(gl.LEQUAL);
        gl.clearColor(0,0,0,0);
        let dirty=true,portion=1,focus,count,frame,lastWidth,lastHeight;
        signal.addEventListener('abort',()=>{
            canvas.remove();
            gl.deleteFramebuffer(target);
            textures.concat(relief).forEach(t=>gl.deleteTexture(t));
            gl.deleteBuffer(vertexBuffer);
            gl.deleteBuffer(indexBuffer);
            gl.deleteProgram(object);
            // To give the chip back takes a tenth of a second: not while the page moves.
            Promise.resolve(window.PolarisGL?.lull?.()).then(()=>extension?.loseContext());
        },{once:true});
        window.addEventListener('resize',()=>{dirty=true;},{signal});

        function measure() {
            const w=canvas.clientWidth, h=canvas.clientHeight;
            if (!w || !h) return false;
            const scale=gate.proofHeight ? 1 : portion*Math.min(devicePixelRatio,Math.min(w,h)<600?2:2.5,Math.sqrt(2860000/(w*h)),4096/Math.max(w,h));
            const x=Math.round(w*scale),y=Math.round(h*scale);
            dirty=false;
            if(canvas.width!==x || canvas.height!==y) {
                canvas.width=x;
                canvas.height=y;
                gl.viewport(0,0,x,y);
            }
            if(w===lastWidth && h===lastHeight)return true;
            lastWidth=w;lastHeight=h;
            const frameHeight=gate.proofHeight||1;
            const aspect=w/(h*frameHeight),model=gate.joinery(aspect);
            gl.uniform1f(u.frameHeight,frameHeight);
            count=model.indices.length;
            frame=model.frame;
            gl.uniform1f(u.magnify,gate.proofSeal ? 3.91 : 1);
            gl.bufferData(gl.ARRAY_BUFFER,model.vertices,gl.STATIC_DRAW);
            gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,model.indices,gl.STATIC_DRAW);
            focus=Math.max(.786,.59/aspect);
            gl.uniform4f(u.gate,focus,aspect,model.unit,model.radius);
            // Store the nearest surface of the relief. One atlas serves
            // both leaves and all frames, with the light transformed back
            // into each leaf for visibility tests in the fragment shader.
            const across=Math.min(1536,Math.max(640,canvas.width>>1));
            const down=Math.min(2048,Math.max(840,Math.round(canvas.height*frameHeight*1.14)));
            gl.texImage2D(gl.TEXTURE_2D,0,gl.R8,across,down,0,gl.RED,gl.UNSIGNED_BYTE,null);
            gl.bindFramebuffer(gl.FRAMEBUFFER,target);
            gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,relief,0);
            gl.uniform1i(u.relief,0);
            gl.uniform1i(u.cutting,1);
            gl.uniform1f(u.side,1);
            gl.viewport(0,0,across,down);
            gl.disable(gl.DEPTH_TEST);
            gl.enable(gl.BLEND);
            gl.blendEquation(gl.MAX);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.drawElements(gl.TRIANGLES,frame,gl.UNSIGNED_INT,0);
            gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            gl.uniform1i(u.relief,2);
            gl.uniform1i(u.cutting,0);
            gl.disable(gl.BLEND);
            gl.blendEquation(gl.FUNC_ADD);
            gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            gl.enable(gl.DEPTH_TEST);
            gl.viewport(0,0,canvas.width,canvas.height);
            return true;
        }
        return (t,motion) => {
            const share=gate.proofHeight ? 1 : glue.share();
            if (share!==portion) {portion=share;dirty=true;}
            if (dirty && !measure()) return;
            gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
            gl.uniform1f(u.time,t*3);
            gl.uniform3f(u.eye,motion.x,motion.y,-focus+(.486+.057*focus)*motion.draw);
            const opacity=seal(t);
            gl.uniform1f(u.mark,opacity);
            gl.uniform1f(u.boss,0);
            if (!gate.proofSeal) {
                for(const side of [-1,1]) {
                    const arc=motion.angles[side<0?0:1];
                    gl.uniform2f(u.pivot,Math.cos(arc),Math.sin(arc));
                    gl.uniform1f(u.side,side);
                    gl.drawElements(gl.TRIANGLES,frame,gl.UNSIGNED_INT,0);
                }
            }
            if (opacity>0) {
                gl.uniform1f(u.boss,1);
                gl.uniform1f(u.side,1);
                gl.uniform2f(u.pivot,1,0);
                // Resolve the visible face before blending so that the
                // seat and rim do not shine through the chased metal.
                if (opacity<1) {
                    gl.colorMask(false,false,false,false);
                    gl.drawElements(gl.TRIANGLES,count-frame,gl.UNSIGNED_INT,frame*4);
                    gl.colorMask(true,true,true,true);
                    gl.enable(gl.BLEND);
                }
                gl.drawElements(gl.TRIANGLES,count-frame,gl.UNSIGNED_INT,frame*4);
                gl.disable(gl.BLEND);
            }
        };
    }
    canvas.addEventListener('webglcontextlost',gate.end,{signal:gate.signal});
    gate.exposure=exposure;
    // Render the exact same carvings, hinge clock and camera path on
    // machines without a 3D context. A single still covers both leaves.
    gate.print=async portal=>{
        const ratio=innerWidth/Math.max(innerHeight,1);
        const shape=ratio<.55?'phone':ratio<.84?'tablet':ratio<1.19?'square':
            ratio<1.539?'classic':ratio<2.07?'wide':'scope';
        const picture=new Image();
        picture.src='cathedral/portico-'+shape+'.webp';
        const emblem=new Image();
        emblem.src='cathedral/portico-owl.webp';
        emblem.alt='';
        emblem.className='portal-owl';
        await Promise.all([picture.decode(),emblem.decode()]);
        portal.append(emblem);
        portal.style.setProperty('--oak','url("'+picture.src+'")');
        const leaves=Array.from(portal.querySelectorAll('.portal-leaf'));
        const focal=Math.max(.786,.59/ratio);
        return (t,move)=>{
            emblem.style.opacity=seal(t);
            const shift=(-move.x*100)+'vw,'+(-move.y*100)+'vw,'+
                ((.486+.057*focal)*move.draw*100)+'vw';
            leaves.forEach((leaf,i)=>{
                const angle=move.angles[i]*(i?-1:1);
                leaf.style.transform='translate3d('+shift+') rotateY('+angle+'rad)';
            });
        };
    };
    if(!gate.joinery || !window.PolarisGL)return;
    gate.ready=prepare().catch(error=>{
        if(!gate.signal.aborted) console.warn('Using the oak stills.',error);
    });
    document.dispatchEvent(new Event('plr-doors'));
})();
