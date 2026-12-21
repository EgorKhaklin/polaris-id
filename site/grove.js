// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A stand of conifers grown around the westward approach. Position and
// radius are in centimetres in the same survey as the church.
(() => {
    'use strict';
    const {sin,cos,abs,hypot,PI,min,max}=Math;
    const vertex=`
        attribute vec3 stock;
        attribute vec3 shoot;
        attribute vec4 exposure;
        varying vec3 world,needle;
        varying vec3 light;
        void main(){
            world=stock;
            float tip=exposure.w;
            // The trunk and branch sockets carry zero compliance. Each
            // lateral responds at its own frequency and phase lag.
            float softness=tip*tip*exposure.z;
            if(softness>.0001) {
                float torque=windAt(stock,time-.11*tip);
                float flap=sin(.009*stock.x+.041*stock.y+2.7*time+.006*stock.z);
                world+=vec3(1.81*torque,.412*torque+.283*flap,.573*torque)*softness;
            }
            needle=shoot;
            light=vec3(exposure.xy,softness);
            gl_Position=project(world);
        }
    `;
    const fragment=`
        uniform sampler2D crown;
        varying vec3 world,needle;
        varying vec3 light;
        void main(){
            float opening=light.x;
            float incidence=light.y;
            float height=1.-smoothstep(-219.,137.,world.y);
            float scattered=noise(world.xz*.0024+time*vec2(.026,-.01));
            vec3 sky=vec3(.334,.426,.612)*(.513+.45*moonLux.x)*(.757+.383*scattered);
            vec3 ambient=vec3(.017,.027,.041);
            vec3 colour;
            if(needle.z<-.5){
                float groove=noise(world.xy*vec2(1.7,.077));
                float frost=noise(world.zy*vec2(.194,.017))*.7+.3*groove;
                colour=mix(vec3(.041,.031,.028),vec3(.199,.213,.253),
                    smoothstep(.63,.983,frost))*(.71+.57*groove);
                colour=colour*(.17+.96*opening)*(.46+.58*incidence)+ambient*.377;
            } else {
                vec4 sampleTree=texture2D(crown,needle.xy,-.45);
                if(sampleTree.a<.422)discard;
                float cap=smoothstep(.327,.731,sampleTree.b);
                float incidenceLux=incidence*(.82+.31*noise(world.xy*.023+world.z*.046));
                vec3 base=vec3(.012,.026,.034)+vec3(.077,.106,.133)*sampleTree.g;
                vec3 white=sampleTree.rgb*(sky*(.257+.643*incidenceLux)+ambient*.87);
                colour=mix(base,white,cap)*(.237+.846*opening);
                float lamp=exp(-.0036*length(world-vec3(sign(world.x)*454.,-107.,827.)));
                colour+=amber*lamp*(.057+.253*cap)*(.31+.736*incidenceLux);
            }
            colour*=.436+.637*height;
            colour+=height*ambient*.49;
            gl_FragColor=vec4(airPath(colour,world),1.);
        }
    `;
    function line(seed) {
        return ()=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed/4294967296;};
    }
    // Avoid both the flight path and the two sightlines to the portal.
    function woodland() {
        const rng=line(923316),trees=[];
        const mark=window.polarisFlight.position;
        const rail=Array.from({length:161},(_,j)=>mark(5.1+j*.1195));
        function tree(x,z,h,form=0,force=false) {
            const radius=h*(.174+.105*rng())*(form===1?.884:1);
            let distance=1e5;
            for(const [a,,b] of rail)distance=min(distance,hypot(x-a,z-b));
            if(distance<radius*1.26+138||abs(x)<499||z>564&&abs(x)<3671)return;
            if(!force&&trees.some(t=>hypot(x-t.x,z-t.z)<.683*(radius+t.radius)))return;
            const seed=Math.floor(rng()*16568423)+1;
            trees.push({x,z,h,radius,form,distance,seed});
        }
        // Stagger trees behind the edge of the western path. From the
        // bend a clear diagonal remains between the near and far woods.
        tree(-866,310,1146,2,true);
        tree(-1147,118,734,0,true);
        tree(-1316,371,1017,1,true);
        tree(891,121,1193,1,true);
        tree(1171,391,789,0,true);
        tree(691,-296,573,2,true);
        tree(1146,-673,976,0,true);
        tree(969,-1034,1428,1,true);
        tree(-1896,-1132,802,0,true);
        tree(-2318,-1211,526,2,true);
        tree(-1603,-902,879,1,true);
        tree(-1607,-232,378,0,true);
        tree(-917,-558,339,2,true);
        tree(-776,-682,236,1,true);
        tree(684,-892,278,1,true);
        tree(970,-1418,519,2,true);
        tree(-6544,-3831,2278,0,true);
        tree(-5351,-2897,1538,2,true);
        tree(-5101,-3172,720,0,true);
        tree(-4574,-2743,863,2,true);
        tree(-4288,-2297,491,1,true);
        tree(-3387,-2117,1097,0,true);
        tree(-3171,-2041,671,2,true);
        // Many small, unequal groups replace the straight rows.
        for(let i=0;i<113;i++){
            const west=i%2===0;
            const z=-5309+8928*rng();
            const a=west?-1:1;
            const offset=west?max(1181,1562-1.23*z):min(1981,861-.254*z);
            const x=a*(offset+4473*rng());
            const height=672.+1663.*rng();
            if(west&&z> -1601&&x> -3928)continue;
            const n=2+Math.round(4*rng());
            for(let j=0;j<n;j++){
                const px=x+(rng()-.5)*1127,pz=z+(rng()-.5)*989;
                const form=Math.floor(rng()*3);
                if(px<0&&pz<25&&pz>-3344&&px> -4100) continue;
                tree(px,pz,height*(j===0?1:.263+.581*rng()),form);
            }
        }
        // Ridge beyond the choir. No cutouts of complete trees.
        for(let i=0;i<137;i++){
            const s=i%2?1:-1;
            tree(s*(4365+3631*rng()),1074+4167*rng(),1223+1624*rng(),i%3);
        }
        // Reserve the north and south transepts, the original porch,
        // and the track of the coat, including its trailing folds.
        return trees.filter(({x,z,radius})=>{
            const wing=Math.hypot(max(0,abs(x)-6165),max(0,abs(z-3550)-945));
            const aisle=Math.hypot(max(0,abs(x)-3710),max(0,abs(z-3844)-2136));
            const path=Math.abs((z-182.38)*.847-(x+462.25)*.532);
            return wing>radius+54 && aisle>radius+36 &&
                (x< -2500 || x> -348 || path>radius+61);
        });
    }
    function grow({x,z,h,radius,form,distance,seed},film) {
        const rng=line(seed);
        const near=distance<1532,mid=distance<3396;
        const detail=near||mid&&film;
        const count=near?31+Math.floor(7*rng()):mid?23:16;
        const span=h*(.807+.171*rng())*(form===1?.937:1);
        const base=204;
        const bottom=base-h+span;
        const mass=.382+.586*rng();
        const whorls=6+Math.floor(4*rng());
        const lean=.0016*(rng()-.5);
        const period=2.1+rng()*1.64;
        const width=h*(.0065+.0051*rng());
        const level=(g)=>bottom-span*g;
        const root=(g)=>[x+g*h*lean,level(g),z];
        const a=[],b=[];
        // Keep the trunk on a plumb line. Its living leader narrows as
        // the crown divides. Branches emerge in irregular annual whorls.
        const n=near?9:mid?6:4;
        for(let j=0;j<=10;j++){
            const t=j/10;
            const r=width*(1.034-.971*t)**.739;
            for(let k=0;k<n;k++){
                const q=k*2*PI/n;
                const id=a.length/10;
                a.push(x+h*lean*t+cos(q)*r,base-h*t,z+sin(q)*r,0,0,-1,.38+.53*t,
                       .52-.46*cos(q+.072),0,0);
                if(j){
                    const other=id+(k===n-1?1-n:1);
                    b.push(id-n,id,other,id-n,other,other-n);
                }
            }
        }
        // A bough is a bent strip with its own normal, stem, root,
        // live tip and snow load. A second fork occupies another plane.
        function bough(origin,angle,size,dip,flex,specimen,sky,twist,segments){
            const ax=cos(angle),az=sin(angle);
            const dx=-az*sin(twist),dz=ax*sin(twist),dy=cos(twist);
            const reach=size*(near?.517:.634)*(.891+.278*rng());
            const curve=(.083+.088*rng())*size;
            const lateral=size*(rng()-.5)*.263;
            const weight=.247+min(1.33,h/1083)*(.523+.739*rng());
            const facing=.415-.362*ax+.166*az;
            const row=specimen>>1;
            const c=specimen&1;
            const center=(f)=>{
                const e=f*f;
                const y=dip*f+curve*f*(1.-f)-.111*size*e*f;
                return [origin[0]+ax*f*size-az*e*lateral,origin[1]+y,origin[2]+az*f*size+ax*e*lateral];
            };
            for(let j=0;j<=segments;j++){
                const f=j/segments;
                const [X,Y,Z]=center(f);
                for(let k=0;k<2;k++){
                    const spread=(k-.5)*reach;
                    const u=(c+.019+.969*f)*.5;
                    const v=(row+.023+.953*k)*.25;
                    const tip=flex+(1.-flex)*f;
                    a.push(X+dx*spread,Y+dy*spread,Z+dz*spread,u,v,specimen,
                        sky*(.601+.547*f+.17*(1-k)),facing+.25*(1-k),weight,tip);
                }
                const id=a.length/10-2;
                if(j)b.push(id-2,id-1,id,id-1,id+1,id);
            }
            return center;
        }
        const randomAngle=2.*PI*rng();
        const bend=2.23+.542*rng();
        const load=(t,s)=>min(3,max(0,Math.floor(3.76-3.01*(mass+(.31-.72*t)*s)+(.54-rng())*2.56)));
        for(let j=0;j<count;j++){
            const r=j/count;
            const outline=Math.pow(1.-r,.539+.038*form)*(.921+.117*sin(period*j+randomAngle));
            const m=max(3,whorls-(j%3===2?1:0)-(mid?0:2));
            for(let k=0;k<m;k++){
                const angle=randomAngle+j*bend+k*2*PI/m+.483*(rng()-.5);
                const g=r+(rng()-.5)*.664/count;
                const len=radius*outline*(.756+.39*rng());
                const lift= min(1.,r**3);
                const dip=len*(.059+.253*mass+.202*(rng()-.43)-lift*.964+(form===2?.166:0));
                const shoot=load(r,cos(angle));
                const sky=.473+.356*r+.223*rng();
                const id=2*shoot+Number(rng()>.5);
                const axis=bough(root(g),angle,len,dip,0,id,sky,(rng()-.5)*1.74,detail?3:1);
                if(mid){
                    const first=rng()>.5?1:-1;
                    for(let fork=0;fork<(near?3:1);fork++){
                        const f=.217+rng()*.247+.114*fork;
                        const sign=first*(fork%2?-1:1);
                        const w=(.57+.312*rng())*(1.-f)*len;
                        const d=(.233*rng()+.164)*w-.184*lift*w;
                        const tile=2*load(r,cos(angle))+(rng()>.5?1:0);
                        bough(axis(f),angle+sign*(.37+.66*rng()),w,d,f,tile,sky*.921,sign*(.46+1.11*rng()),detail?2:1);
                    }
                }
            }
        }
        return {points:new Float32Array(a),indices:new Uint16Array(b)};
    }
    window.polarisGrove=async(gl,projection,air,photo,signal,breathe)=>{
        const {program,texture,mesh}=window.PolarisGL;
        const p=program(gl,projection+vertex,air+fragment,'Winter pines');
        const tex=texture(gl,photo,0,true);
        gl.uniform1i(p.u.crown,0);
        gl.uniform1i(p.u.noiseMap,7);
        const trees=woodland(),groups=[];
        let vertices=[],elements=[];
        function store(){
            if(!vertices.length)return;
            const geom=mesh(gl,p.object,new Float32Array(vertices),{stock:3,shoot:3,exposure:4});
            const index=gl.createBuffer();
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,new Uint16Array(elements),gl.STATIC_DRAW);
            groups.push({geom,index,count:elements.length});
            vertices=[];elements=[];
        }
        signal.addEventListener('abort',()=>{
            gl.deleteTexture(tex);
            for(const group of groups) {
                gl.deleteBuffer(group.geom.buffer);
                gl.deleteBuffer(group.index);
            }
            gl.deleteProgram(p.object);
        },{once:true});
        let turn=0;
        for(const tree of trees) {
            const {points,indices}=grow(tree,window.polarisStock);
            if(points.length+vertices.length>650000)store();
            const start=vertices.length/10;
            for(let i=0;i<indices.length;i++)elements.push(start+indices[i]);
            for(let i=0;i<points.length;i++)vertices.push(points[i]);
            if(++turn%83===0)await breathe();
        }
        store();
        // Project the real branch geometry onto the court twice. Red is
        // sky obstruction looking straight up, green is the lunar umbra.
        // The moving lower trees also cast into the high resolution pass.
        const shade=program(gl,`
            attribute vec3 stock,shoot;
            uniform vec2 plan;
            varying vec3 tip;
            void main(){
                tip=shoot;
                vec2 q=stock.xz-(165.-stock.y)*plan;
                gl_Position=vec4((q+vec2(0.,2211.))/7226.,0.,1.);
            }`,`
            precision highp float;
            uniform sampler2D atlas;
            varying vec3 tip;
            void main(){
                if(tip.z>-.5 && texture2D(atlas,tip.xy).a<.334)discard;
                gl_FragColor=vec4(1.);
            }`,'Bough shadows');
        const beneath=gl.createTexture(),target=gl.createFramebuffer();
        const size=Math.min(window.polarisStock?2048:1024,gl.getParameter(gl.MAX_TEXTURE_SIZE));
        gl.activeTexture(gl.TEXTURE1);
        gl.bindTexture(gl.TEXTURE_2D,beneath);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,size,size,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.bindFramebuffer(gl.FRAMEBUFFER,target);
        gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,beneath,0);
        gl.viewport(0,0,size,size);
        gl.clearColor(0,0,0,0);
        gl.clear(gl.COLOR_BUFFER_BIT);
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D,tex);
        gl.uniform1i(shade.u.atlas,0);
        const [dx,,dz]=window.polarisMoonlight.ray;
        const at=gl.getAttribLocation(shade.object,'stock'),t=gl.getAttribLocation(shade.object,'shoot');
        gl.enableVertexAttribArray(at);gl.enableVertexAttribArray(t);
        for(const pass of [0,1]){
            gl.colorMask(!pass,!!pass,false,false);
            gl.uniform2f(shade.u.plan,pass*dx,pass*dz);
            for(const group of groups){
                gl.bindBuffer(gl.ARRAY_BUFFER,group.geom.buffer);
                gl.vertexAttribPointer(at,3,gl.FLOAT,false,40,0);
                gl.vertexAttribPointer(t,3,gl.FLOAT,false,40,12);
                gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,group.index);
                gl.drawElements(gl.TRIANGLES,group.count,gl.UNSIGNED_SHORT,0);
            }
        }
        gl.colorMask(true,true,true,true);
        gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        gl.deleteFramebuffer(target);
        gl.deleteProgram(shade.object);
        gl.activeTexture(gl.TEXTURE1);
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.viewport(0,0,gl.drawingBufferWidth,gl.drawingBufferHeight);
        signal.addEventListener('abort',()=>gl.deleteTexture(beneath),{once:true});
        return {...p,beneath,draw(use,restore){
            use(p);
            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D,tex);
            for(const group of groups){
                group.geom.bind();
                gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,group.index);
                gl.drawElements(gl.TRIANGLES,group.count,gl.UNSIGNED_SHORT,0);
            }
            gl.bindTexture(gl.TEXTURE_2D,restore);
        }};
    };
})();
