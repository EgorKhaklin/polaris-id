// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Six continuous planks per leaf, relieved ironwork, a brass rosette and
// an articulated hoop. The same hardware casts the shadows on the wood.
(() => {
    'use strict';
    const depthVertex=`
        attribute vec3 vertex;
        varying float relief;
        void main() {
            vec3 p=vertex/16.;
            relief=clamp(-p.z*.125,0.,1.);
            gl_Position=vec4(2.*vec2(p.x,p.y+169.)/vec2(126.53,290.)-1.,p.z/32.,1.);
        }
    `;
    const depthFragment=`
        precision highp float;
        varying float relief;
        void main() {gl_FragColor=vec4(vec3(relief),1.);}
    `;
    const vertex=`
        attribute vec3 vertex,normal;
        attribute float material;
        uniform float side, hinge;
        varying vec3 wood,pos,slope;
        varying float metal;
        void main() {
            wood=vertex/16.;
            wood.x=max(wood.x,.018);
            vec3 n=normal;
            if(abs(material-4.)<.5) {
                mat2 swing=mat2(cos(hinge),-sin(hinge),sin(hinge),cos(hinge));
                vec2 pivot=vec2(.76,-4.1);
                wood.yz=pivot+swing*(wood.yz-pivot);
                n.yz=swing*n.yz;
            }
            wood.x*=side;
            n.x*=side;
            pos=leaf(wood);
            slope=n;
            metal=material;
            gl_Position=project(pos);
        }
    `;
    const fragment=`
        uniform sampler2D oak, bark, finish, oxide, ironMap, reliefMap, imprint;
        uniform float side,cue,sealOpacity;
        varying vec3 wood,pos,slope;
        varying float metal;
        float occlusion(vec2 uv,float threshold,float level) {
            float h=texture2D(reliefMap,uv,level).r*8.;
            return smoothstep(threshold,threshold+.92,h);
        }
        // Blocking of the diffuse sky and a broad orange penumbra from
        // the candles below. Heights and ray offsets are in centimetres.
        float relief(vec2 p,float height) {
            vec2 size=vec2(126.53,290.);
            vec2 uv=p/size;
            vec2 ray=normalize(vec2(173.-p.x,268.-p.y))/size;
            float h=height+.104;
            float a=.38*occlusion(uv+ray*.66,h,.47);
            a+=.28*occlusion(uv+ray*1.89,h+.23,1.6);
            a+=.17*occlusion(uv+ray*3.84,h+.47,2.31);
            a+=.17*occlusion(uv+ray*6.7,h+.91,3.14);
            float b=occlusion(uv,h,2.64)*.31+occlusion(uv,h,4.4)*.19;
            return (1.-a*.89)*(1.-b);
        }
        float glint(vec3 V,vec3 N,vec3 L,float polish) {
            vec3 H=normalize(V+L);
            float d=max(0.,dot(H,N));
            return pow(d,polish);
        }
        // A reflection of the low lantern and the bank on the step.
        // Their angular size changes with distance. Give each a narrow
        // core and a rough, warmer skirt on the burnished edges.
        float candleImage(vec3 ray,vec3 source,float roughness) {
            vec3 lamp=source-pos;
            float d2=max(36.,dot(lamp,lamp));
            float d=max(0.,1.-dot(ray,lamp*inversesqrt(d2)));
            float lobe=1./(1.+d/(roughness+11./d2));
            return lobe*lobe*(.57+.43*min(1.,16200./d2));
        }
        vec3 metalwork(vec3 V,vec3 L,vec3 sky,float fire,float rise,vec3 base) {
            vec2 uv=vec2(abs(wood.x),wood.y)/38.+wood.z*.013;
            vec3 pits=texture2D(oxide,uv).rgb;
            vec3 micro=texture2D(ironMap,uv).rgb-.5;
            float edge=1.-clamp(dot(base,V),0.,1.);
            float gold=smoothstep(2.55,3.,metal);
            float wear=.27+.61*gold+.29*edge+pits.r*.62;
            if (metal>4.5) wear*=.61;
            vec3 N=normalize(base+vec3(micro.xy,0.)*.67+.076*(pits-.23));
            float patch=noise(wood.xy*1.75)+.48*noise(wood.xy*.29);
            float polish=22.+56.*wear;
            float hot=glint(V,N,L,polish);
            float cool=glint(V,N,sky,polish*.77);
            vec3 reflection=reflect(-V,N);
            float roughness=mix(.048,.009,clamp(wear-.13,0.,1.));
            float lamps=candleImage(reflection,vec3(side*149.,61.,908.),roughness)*firelight(2.6*side)
                +candleImage(reflection,vec3(side*179.,112.,768.),roughness*1.55)*firelight(8.7*side);
            float horizon=exp(-abs(reflection.y-.12)*6.)*smoothstep(-.17,.54,-reflection.z);
            float strip=exp(-abs(reflection.y+.216)*11.)*smoothstep(.14,.77,abs(reflection.x));
            float bounce=smoothstep(-.49,.92,dot(N,L));
            vec3 steel=vec3(.109,.096,.097)+pits*.09;
            vec3 brass=vec3(.263,.158,.074)+pits*.163;
            vec3 tint=mix(steel,brass,gold);
            vec3 rgb=tint*(.27+.19*patch+.33*max(0.,dot(N,sky)));
            rgb+=tint*vec3(1.,.704,.36)*bounce*fire;
            rgb+=silver*(cool*.59+.21*strip+.087*edge)*wear;
            rgb+=amber*(.093*edge+hot*.79+.14*strip)*wear*fire;
            rgb+=amber*rise*max(0.,reflection.x*side)*.21;
            rgb+=(vec3(1.,.617,.27)*lamps*(.21+.53*gold)+silver*horizon*.061)*wear;
            // The narrow iron stile is chased by hand. Raised lips catch
            // skylight and the fine incised rays stay dark within the cut.
            if(metal<2.5 && abs(wood.x)<6.24) {
                float x=abs(wood.x)-3.38;
                float y=mod(wood.y+159.6,18.)-9.;
                float r=length(vec2(x,y*.68));
                float theta=atan(x,y*.68+.00001);
                float ray=1.25+.59*pow(abs(cos(theta*4.)),5.);
                float pattern=min(abs(abs(x)-1.92),abs(abs(x)-2.24));
                pattern=min(pattern,abs(r-ray));
                pattern=min(pattern,abs(r-.68));
                float mark=1.-smoothstep(.036,.122,pattern);
                float scratch=noise(wood.xy*vec2(37.,12.));
                float grain=noise(wood.xy*vec2(8.2,11.9));
                float lip=exp(-abs(pattern-.136)*21.)*smoothstep(.31,.91,grain);
                float detail=(1.-smoothstep(120.,313.,length(eye-pos)))*smoothstep(-.56,.12,-wood.z);
                vec3 cut=(.021*scratch+.018*grain-.021)*silver+vec3(.11,.065,.031)*lip;
                cut+=vec3(.072,.044,.017)*step(abs(x),2.73)*smoothstep(1.83,2.17,abs(x))*grain;
                rgb+=(cut-mark*rgb*.53)*detail;
                // Sink the washer into the stile. The cut follows the
                // actual 18 cm spacing, halfway between engraved stars.
                float bore=length(vec2(x,abs(y)-9.));
                float outer=smoothstep(1.43,1.7,bore)*(1.-smoothstep(1.71,2.26,bore));
                float inner=1.-smoothstep(1.057,1.222,bore);
                rgb*=1.-detail*(.49*inner+.29*outer);
                float line=exp(-abs(bore-1.342)*28.);
                rgb+=detail*line*(silver*.074+amber*.085*fire)*(.51+grain);
            } else if(metal>4.5) {
                float facet=noise(wood.xy*vec2(14.,7.5));
                float tool=noise(wood.xy*vec2(8.6,67.));
                float lip=smoothstep(.38,.8,edge)*(1.-smoothstep(.8,.99,edge));
                rgb*=.91+.17*facet;
                rgb+=lip*(.029+.061*tool)*mix(silver,amber,smoothstep(-.54,.46,N.y));
            }
            // Vary the reflection across hammered rivets and the swing
            // rings as the warm nave enters the reflected field.
            float flame=exp(-abs(reflection.x-.56*side)*18.-abs(reflection.y-.43)*9.);
            rgb+=amber*flame*(.22+.76*fire)*wear;
            return rgb*(.82+.21*patch);
        }
        void main() {
            float r=abs(wood.x);
            float a=side<0.?turn.x:turn.y;
            float rise=sin(a);
            float flicker=firelight(side*4.7);
            vec2 p=vec2(r,wood.y+169.);
            vec3 V=normalize(eye-pos);
            vec3 L=normalize(vec3(side*164.,89.,860.)-pos);
            vec3 sky=normalize(vec3(-.41,-.63,-.72));
            float fire=(.37+.66*smoothstep(-145.,113.,wood.y))*(.54+.58*smoothstep(17.,122.,r))*flicker;
            vec3 n=normalize(slope);
            mat2 rotation=mat2(cos(a),-side*rise,side*rise,cos(a));
            vec3 color;
            if (metal>1.5) {
                n.xz=rotation*n.xz;
                if(dot(n,V)<0.) n=-n;
                color=metalwork(V,L,sky,fire,rise,n);
            } else {
                // Planks run from the sill to the lintel. The facing
                // grain and the exposed edge use different cuts.
                vec2 uv=vec2(wood.y/213.+side*.143,r*.667/126.53+.058);
                if (wood.z>.4) uv.y+=max(0.,wood.z-.4)*.0039;
                vec3 alb=texture2D(oak,uv,-.53).rgb;
                vec3 properties=texture2D(finish,uv).rgb;
                vec3 local=texture2D(bark,uv,-.47).rgb*2.-1.;
                vec3 pores=texture2D(bark,uv*vec2(2.91,3.72),-.31).rgb-.5;
                float fine=texture2D(oak,uv+vec2(.0004,.00037),-.42).r;
                float relief=alb.r-fine;
                vec3 grains=vec3(-side*(local.y+.24*pores.y),local.x+.26*pores.x,0.);
                n=normalize(n+.351*grains);
                n.xz=rotation*n.xz;
                if (dot(n,V)<0.) n=-n;
                vec3 wash=vec3(.29,.301,.35)*moonLux.x*(.38+.71*max(dot(n,sky),0.));
                float light=clamp(.23+.85*max(0.,dot(n,L)),0.,1.);
                float sheen=glint(V,n,sky,39.)*.26+glint(V,n,L,27.)*.29*fire;
                float polish=max(0.,1.-properties.g);
                float resin=clamp(alb.r*2.41,0.,1.);
                vec3 grain=pow(max(vec3(.012),alb),vec3(1.07,1.17,1.26));
                grain*=.76+.47*resin;
                grain+=.52*relief;
                vec3 warm=vec3(.93,.59,.29)*light*fire;
                color=grain*(wash+warm)*(.21+.79*properties.r);
                color+=mix(silver,amber,.37)*sheen*polish*(.58+resin);
                color+=vec3(.021,.017,.014)*resin;
                // Generations of palms have polished the oak between
                // the meeting rail and ring, mostly across the ridges.
                vec2 hand=(vec2(r,wood.y)-vec2(19.,-11.))/vec2(11.,27.);
                float oil=exp(-dot(hand,hand)*.73)*(.46+.54*resin);
                vec3 ray=reflect(-V,n);
                float rim=smoothstep(-.67,.04,-ray.y)*smoothstep(.0,.61,-ray.z);
                float scuff=noise(wood.xy*vec2(22.4,1.3)+pores.xy*.31);
                color*=1.-.16*oil;
                color+=oil*rim*silver*(.02+.049*scuff);
                if (metal>.5) color*=.86;
                if (wood.z>.4) color*=mix(.17,.78,smoothstep(.56,6.,wood.z));
                color*=.28+.72*smoothstep(.09,.48,r);
                color+=amber*rise*.48*(1.-smoothstep(.07,.87,r));
            }
            color*=relief(p,-wood.z)*(.33+.67*smoothstep(0.,7.,min(126.88-r,min(p.y,290.-p.y))));
            // Transfer the overall exposure of the oak before hand
            // contact. Keep the specular reflection on the moving rings.
            vec4 woodLight=incident(pos);
            float weight=(1.-smoothstep(.005,.18,a))*woodLight.a;
            color=mix(color,woodLight.rgb,weight*(metal<.5?.473:.128));
            float opening=smoothstep(.09,1.54,a);
            color=mix(color,color*.39+amber*(.032+.11*max(0.,n.x*side)),opening);
            // Light escaping between the two leaves reflects in the metal
            // end grain before the view inside is wide enough to see.
            float gap=smoothstep(.019,.41,turn.x+turn.y);
            float spill=gap*(1.-smoothstep(.06,.88,a));
            float edge=exp(-r*.27);
            color+=vec3(1.,.59,.256)*spill*(.17*edge+.029*exp(-r*.039));
            if (cue>-.671 && cue<1.077 && r<60. && wood.y>-48. && wood.y<72.) {
                vec2 shade=vec2((side<0.?0.:.5)+r/120.,(wood.y+48.)/120.);
                vec3 sampleA=texture2D(imprint,shade,.76).rgb;
                float tight=texture2D(imprint,shade,1.42+sampleA.b*3.).r;
                float soft=texture2D(imprint,shade,4.61).g;
                float smoothEdge=smoothstep(0.,6.,min(r,60.-r));
                float fade=smoothstep(-.647,-.325,cue)*(1.-smoothstep(.69,.913,cue));
                color*=1.-(.42*tight+.28*soft)*smoothEdge*fade;
            }
            vec2 mount=vec2(r,wood.y+54.8);
            float edgeDistance=length(mount);
            float contact=smoothstep(16.83,18.4,edgeDistance);
            float keyShade=smoothstep(16.5,20.45,length(mount-vec2(1.07,1.6)));
            color*=mix(1.,(.28+.72*contact)*(.48+.52*keyShade),sealOpacity);
            color+=(noise(wood.xy*vec2(19.,5.))-.5)*.016;
            gl_FragColor=vec4(airPath(color,pos),1.);
        }
    `;
    // One solid disc, 54.8 cm above the catch, clear of the gloved
    // fingers. Fade the casting and its shadow before the first swing.
    const mount=`
        uniform float sealOpacity;
        uniform sampler2D die;
        varying vec2 point;
        varying vec3 pos;
        varying float rim;
        const float radius=17.2;
        const float axis=-54.8;
    `;
    const sealVertex=mount+`
        attribute vec3 disk;
        void main(){
            point=disk.xy;
            rim=disk.z;
            float h=texture2D(die,.5+.5*point).r;
            float cut=1.-smoothstep(.978,1.,length(point));
            float front=-2.81-.54*cut-1.42*h;
            float depth=mix(front,-.011,abs(rim));
            pos=vec3(point.x*radius,axis+point.y*radius,jamb+depth);
            gl_Position=project(pos);
        }`;
    const sealFragment=mount+`
        float reflection(vec3 N,vec3 V,vec3 L,float w) {
            float cosine=max(0.,dot(N,normalize(L+V)));
            float d=1.-cosine*cosine*(1.-w);
            return w*w/(d*d);
        }
        void main() {
            vec3 V=normalize(eye-pos);
            vec3 moon=normalize(vec3(-.49,-.61,-.74));
            vec3 L=normalize(vec3(147.,106.,824.)-pos);
            vec2 uv=.5+.5*point;
            vec2 d=vec2(1.44/512.,0.);
            vec2 dx=vec2(texture2D(die,uv+d).r,texture2D(die,uv-d).r);
            vec2 dy=vec2(texture2D(die,uv+d.yx).r,texture2D(die,uv-d.yx).r);
            float h=texture2D(die,uv).r;
            float grain=noise(uv*vec2(423.,368.));
            float reach=1.-smoothstep(190.,1387.,length(eye-pos));
            vec2 slope=(.27+.73*reach)*vec2(dx.x-dx.y,dy.x-dy.y)*7.34;
            slope-=point*1.82*smoothstep(.976,1.,length(point));
            vec3 N=normalize(vec3(-slope+.074*(grain-.5),-1.));
            if(rim>.0001) N=vec3(normalize(point),0.);
            float wear=smoothstep(.34,.63,h);
            float light=(.19+.36*max(0.,dot(N,L))+.23*max(0.,dot(N,moon)));
            float fire=firelight(4.7);
            float relief=max(0.,dot(dx+dy,vec2(.25))-h);
            float shadow=1.-smoothstep(.03,.214,relief)*.7;
            float patina=.85+.19*grain+.12*noise(point*46.);
            float rough=mix(.11,.042,wear);
            vec3 metal=mix(vec3(.182,.109,.053),vec3(.651,.403,.174),wear);
            vec3 shine=silver*(reflection(N,V,moon,rough)*.55+.086*max(0.,-N.y));
            shine+=amber*reflection(N,V,L,rough)*fire;
            shine+=vec3(.828,.527,.284)*reflection(N,V,normalize(vec3(.34,-.41,-.71)),.031)*.42;
            vec3 color=(metal*light+shine*(.31+.61*wear)*(.11+.89*reach))*shadow*patina;
            if(abs(rim)>.0001)color*=.55;
            gl_FragColor=vec4(airPath(color,pos),sealOpacity);
        }`;
    function casting(gl,projection,air,image,textures,signal) {
        const {object,u}=window.PolarisGL.program(gl,projection+sealVertex,air+sealFragment,'Bronze owl');
        const points=[],tris=[];
        function ring(count,row) {
            const first=points.length/3;
            for(let j=0;j<=count;j++) {
                const step=j/count;
                for (const p of row(step)) points.push(...p);
            }
            return first;
        }
        function sheet(first,m,n) {
            for(let j=0;j<m;j++) for(let i=0;i<n;i++){
                const k=first+j*(n+1)+i;
                tris.push(k,k+1,k+n+1,k+1,k+n+2,k+n+1);
            }
        }
        // A continuous raised face shares the outer edge of the rolled lip.
        const n=108,m=352;
        const at=ring(m,v=>{
            const a=v*2*Math.PI;
            const x=Math.cos(a),y=Math.sin(a);
            return Array.from({length:n+1},(_,k)=>[x*k/n,y*k/n,0]);
        });
        sheet(at,m,n);
        sheet(ring(m,v=>{
            const a=v*2*Math.PI;
            return [0,1].map(h=>[Math.cos(a),Math.sin(a),h]);
        }),m,1);
        const buffer=gl.createBuffer(),index=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
        gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(points),gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,new Uint16Array(tris),gl.STATIC_DRAW);
        const disk=gl.getAttribLocation(object,'disk');
        gl.useProgram(object);
        const die=window.PolarisGL.texture(gl,image,0);
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.uniform1i(u.die,0);
        gl.uniform1i(u.noiseMap,7);
        gl.bindTexture(gl.TEXTURE_2D,textures[0]);
        signal.addEventListener('abort',()=>{
            gl.deleteTexture(die);
            gl.deleteBuffer(index);
            gl.deleteBuffer(buffer);
            gl.deleteProgram(object);
        },{once:true});
        return {object,u,draw(opacity){
            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D,die);
            gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            gl.vertexAttribPointer(disk,3,gl.FLOAT,false,0,0);
            gl.enableVertexAttribArray(disk);
            if(opacity<1){
                gl.colorMask(false,false,false,false);
                gl.drawElements(gl.TRIANGLES,tris.length,gl.UNSIGNED_SHORT,0);
                gl.colorMask(true,true,true,true);
                gl.enable(gl.BLEND);
            }
            gl.drawElements(gl.TRIANGLES,tris.length,gl.UNSIGNED_SHORT,0);
            gl.disable(gl.BLEND);
            gl.bindTexture(gl.TEXTURE_2D,textures[0]);
        }};
    }
    window.polarisEscutcheon=casting;
    // Render a small depth atlas directly from the joinery. Each program
    // shares this shadow over both openings, in unrotated leaf coordinates.
    function shadows(gl,model,total) {
        const {object}=window.PolarisGL.program(gl,depthVertex,depthFragment,'Ironwork shadows');
        const map=gl.createTexture();
        const size=gl.getParameter(gl.MAX_TEXTURE_SIZE)>=2048?1024:512;
        gl.activeTexture(gl.TEXTURE2);
        gl.bindTexture(gl.TEXTURE_2D,map);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,size,size*2,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);
        const depth=gl.createRenderbuffer(),target=gl.createFramebuffer();
        gl.bindFramebuffer(gl.FRAMEBUFFER,target);
        gl.bindRenderbuffer(gl.RENDERBUFFER,depth);
        gl.renderbufferStorage(gl.RENDERBUFFER,gl.DEPTH_COMPONENT16,size,size*2);
        gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,map,0);
        gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.DEPTH_ATTACHMENT,gl.RENDERBUFFER,depth);
        gl.viewport(0,0,size,size*2);
        gl.enable(gl.DEPTH_TEST);
        gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
        gl.bindBuffer(gl.ARRAY_BUFFER,model.buffer);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,model.index);
        const at=gl.getAttribLocation(object,'vertex');
        gl.vertexAttribPointer(at,3,gl.SHORT,false,10,0);
        gl.enableVertexAttribArray(at);
        gl.drawElements(gl.TRIANGLES,total,gl.UNSIGNED_SHORT,0);
        gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        gl.bindRenderbuffer(gl.RENDERBUFFER,null);
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.deleteRenderbuffer(depth);
        gl.deleteFramebuffer(target);
        gl.deleteProgram(object);
        return map;
    }
    window.polarisGate=(gl,projection,air,imprint,load,images,textures,signal,data)=>{
        const {texture,program}=window.PolarisGL;
        const door=program(gl,projection+vertex,air+fragment,'Iron and oak');
        const model=load(gl,door.object,data);
        const total=new Uint32Array(data,0,2)[1];
        const shadow=shadows(gl,model,total);
        const maps=[texture(gl,images[15],0,true),textures[1],shadow,texture(gl,images[16],3,true),
            textures[4],imprint,texture(gl,images[17],6,true),textures[7]];
        const slots=[0,1,2,3,4,5,6];
        const {object,u}=door;
        gl.useProgram(object);
        ['bark','oak','reliefMap','finish','oxide','imprint','ironMap','noiseMap'].forEach((name,i)=>gl.uniform1i(u[name],i));
        function bind(source) {
            for(const slot of slots) {
                gl.activeTexture(gl.TEXTURE0+slot);
                gl.bindTexture(gl.TEXTURE_2D,source[slot]);
            }
        }
        bind(textures);
        signal.addEventListener('abort',()=>{
            for(const slot of [0,2,3,6]) gl.deleteTexture(maps[slot]);
            gl.deleteBuffer(model.index);
            gl.deleteBuffer(model.buffer);
            gl.deleteProgram(object);
        },{once:true});
        return {object,u,draw(angles){
            bind(maps);
            for(const side of [-1,1]) {
                gl.uniform1f(u.side,side);
                gl.uniform1f(u.hinge,angles[side<0?2:3]);
                model.draw();
            }
            bind(textures);
        }};
    };
})();
