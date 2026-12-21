// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The first seconds of the walk are an impression of the scene in silver.
// Read back the actual relief of the set on the GPU, from the steps to the spire,
// and let points, fine lines and finally the lit materials take their places.
(() => {
    'use strict';
    const space=`
        precision highp float;
        uniform sampler2D relief, image;
        uniform vec3 eye, lens;
        uniform vec4 offset;
        uniform vec2 frame;
        uniform float yaw, age;
        float noise1(vec3 p) {
            p=fract(p*vec3(.1031,.1030,.0973));
            p+=dot(p,p.yzx+33.33);
            return fract((p.x+p.y)*p.z);
        }
        float depthAt(vec2 q) {
            // Reverse the homogeneous transform in courtyard.js.
            return (.7+14.*smoothstep(0.,1918.,-eye.z))/max(.000031,1.-texture2D(relief,q).r);
        }
        vec3 pointAt(vec2 q,float z) {
            vec2 c=cos(vec2(yaw,offset.z)),s=sin(vec2(yaw,offset.z));
            vec2 raw=((q-.5)*vec2(1.,-1.)*lens.xy-offset.xy)/lens.z;
            vec3 p=vec3(mat2(1.,-offset.w,offset.w,1.)*raw/(1.+offset.w*offset.w),1.)*z;
            p.yz=mat2(c.y,s.y,-s.y,c.y)*p.yz;
            p.xz=mat2(c.x,s.x,-s.x,c.x)*p.xz;
            return p+eye;
        }
        vec3 rayTo(vec3 p) {
            vec2 c=cos(vec2(yaw,offset.z)),s=sin(vec2(yaw,offset.z));
            p-=eye;
            p.xz=mat2(c.x,-s.x,s.x,c.x)*p.xz;
            p.yz=mat2(c.y,-s.y,s.y,c.y)*p.yz;
            vec2 f=mat2(1.,offset.w,-offset.w,1.)*p.xy*lens.z;
            return vec3((f/p.z+offset.xy)*vec2(2.,-2.)/lens.xy,p.z);
        }
        float distanceToBolt(vec3 p) {
            return length((p-vec3(0.,4.,929.))*vec3(1.,.73,.79));
        }
        ${window.polarisFlight.course}
    `;
    const vertex=`
        attribute vec2 corner;
        varying vec2 uv;
        void main() { uv=corner; gl_Position=vec4(uv*2.-1.,0.,1.); }
    `;
    const silver=`
        varying vec2 uv;
        uniform sampler2D background;
        float light(vec2 q) {
            return dot(texture2D(image,q).rgb,vec3(.299,.587,.114));
        }
        float ridge(float a,float size) {
            return 1.-smoothstep(0.,size,abs(a));
        }
        float pulse(float d,float scale){ return exp(-abs(d)*scale); }
        // A trace travels along mouldings and the leadwork itself. Find
        // the intersection in centimetres, at the depth of each course.
        // Occlude it with the nearer stones, branches and moving snow.
        float thread(float d,float pixel){
            d=abs(d);
            float core=ridge(d,1.55+.64*pixel);
            return core*min(1.,3.6/pixel)+.16*exp(-d*.168);
        }
        vec3 windowLight(vec3 p,float px){
            if(age<.746 || age>3.63 || p.z<359.)return vec3(0.);
            vec3 ray=(p-eye)/max(1.,p.z-eye.z);
            vec2 screen=(eye+(939.8-eye.z)*ray).xy*vec2(1.,-1.);
            vec2 q=(screen-vec2(0.,2368.4))*.3125;
            float z=length(q);
            float pixel=.3125*px*max(.3,(939.8-eye.z)/max(1.,p.z-eye.z));
            float branch=0.,flame=0.;
            if (z<204. && age<2.938){
                // Three orders of six curved panels share the compass
                // and springing points in the sculpted rose.
                float angle=atan(q.y,q.x+.0001);
                float spoke=abs(sin(9.*angle)*.11111111*z);
                float petal=mod(angle,.34906585)-.17453293;
                vec2 sector=vec2(z*cos(petal),z*sin(petal));
                vec2 centre=vec2(sector.x-115.83,abs(sector.y)-9.27);
                float arc=length(centre);
                float leaves=thread(arc-9.36,pixel)*smoothstep(-2.,2.,centre.x);
                vec2 lens=vec2(sector.x-130.,abs(sector.y)+5.03);
                leaves+=thread(length(lens)-10.06,pixel)*smoothstep(118.,122.,sector.x);
                leaves+=thread(length(sector-vec2(147.,0.))-5.07,pixel);
                float metal=thread(spoke,pixel)*smoothstep(28.,31.,z)*(1.-smoothstep(110.,117.,z));
                metal+=.86*thread(z-31.1,pixel)+.43*thread(z-26.,pixel);
                metal+=.79*thread(z-139.,pixel)+.78*thread(z-152.,pixel);
                float ray8=abs(sin(angle*4.)*.25*z);
                float tip=21.8+4.18*cos(angle*4.);
                metal+=.87*thread(ray8,pixel)*(1.-smoothstep(tip-2.,tip+1.,z));
                vec2 hood=((eye+(824.6-eye.z)*ray).xy+vec2(0.,2368.4))*.3125;
                float ring=length(hood);
                float band=thread(ring-180.,pixel)+.38*thread(ring-166.,pixel);
                float crown=.351*(1.+sin(angle));
                float t=age-1.378-.46*crown-.1*sin(angle*3.);
                float open=age-1.604-.00169*z-.114*sin(angle*2.);
                float heat=age-2.068-crown*.56;
                float covered=smoothstep(518.,896.,p.z);
                float pour=smoothstep(-.12,.12,open);
                float fill=(metal+.77*leaves)*pour;
                float ivory=(band*smoothstep(-.1,.19,t)*(.36+.72*pulse(t-.027,11.))
                      +fill*(.43+.51*pulse(open-.13,6.)))*covered;
                branch+=ivory*(1.-smoothstep(-.34,.31,heat));
                flame+=(.62*fill+.41*band+.13*exp(-.023*abs(z-122.)))*
                    pulse(heat,6.3)*covered;
            }
            // Paired lancets. A separate reflection rises along each of
            // the two buttresses before the triforium takes the light.
            // Convert the inclined beam to the three-bay master drawing.
            screen=((eye+(975.-eye.z)*ray).xy*vec2(1.,-1.)-vec2(0.,365.2))*.3125;
            if(abs(screen.x)>294. && abs(screen.x)<657.){
                float hand=sign(screen.x);
                vec2 seam=((eye+(523.8-eye.z)*ray).xy*vec2(hand,-1.)-vec2(0.,365.2))*.3125;
                float bay=abs(seam.x-459.);
                float h=seam.y;
                float t=age-1.246-smoothstep(-160.,1187.,h)*1.31-.064*hand;
                float bevel=thread(bay-83.,pixel)+.689*thread(bay-139.,pixel);
                float low=smoothstep(-159.,-133.,h)*(1.-smoothstep(144.,190.,h));
                float edge=bevel*low*smoothstep(375.,519.,p.z);
                vec2 lead=vec2(abs(screen.x)-459.,screen.y);
                float stem=abs(lead.x)-71.;
                float arch=length(vec2(abs(lead.x)+22.8,(lead.y-286.)*1.247))-93.8;
                float d=mix(stem,arch,smoothstep(283.,289.,lead.y));
                float frameLight=(thread(d,pixel)+.42*thread(d-6.1,pixel))*
                    smoothstep(45.,67.,lead.y)*(1.-smoothstep(354.,361.,lead.y));
                edge+=frameLight*smoothstep(855.,927.,p.z);
                float sweep=smoothstep(-.16,.041,t)*(1.-smoothstep(.26,.798,t));
                branch+=edge*sweep*(.302+.64*pulse(t-.05,8.));
                flame+=edge*pulse(t-.363,9.)*.64;
            }
            return vec3(.438,.687,.938)*branch*.528+vec3(1.,.674,.293)*flame*.673;
        }

        void main(){
            vec4 film=texture2D(image,uv);
            vec3 lit=film.rgb;
            vec3 sky=texture2D(background,uv).rgb;
            float z=depthAt(uv);
            vec3 p=pointAt(uv,z);
            float r=distanceToBolt(p);
            float t=age-arrival(p,r);
            float px=z*lens.x/(frame.x*lens.z);
            vec2 dx=vec2(1./frame.x,0.),dy=vec2(0.,1./frame.y);
            float l=light(uv);
            float laplace=abs(4.*l-light(uv-dx)-light(uv+dx)-light(uv+dy)-light(uv-dy));
            vec2 gradient=vec2(light(uv+1.8*dx)-light(uv-1.8*dx),light(uv+1.8*dy)-light(uv-1.8*dy));
            float reliefEdge=abs(depthAt(uv+dx)+depthAt(uv-dx)-2.*z)
                +abs(depthAt(uv+dy)+depthAt(uv-dy)-2.*z);
            float contour=smoothstep(1.7,9.27,reliefEdge/max(.17,px));
            float rake=smoothstep(.065,.35,laplace+.64*length(gradient));
            float floorPlane=smoothstep(102.,156.,p.y);
            vec2 chart=vec2(p.x,mix(p.y,929.-p.z,floorPlane));
            float course=floor(chart.y/24.);
            float joint=.5*mod(course,2.);
            vec2 cell=floor(vec2(chart.x/45.+joint,course));
            float seed=noise1(vec3(cell,3.2));
            float mass=noise1(floor(p/vec3(64.,79.,69.)));
            float fine=noise1(floor(p/vec3(9.,14.,14.)));
            float pass=t+.167*(seed-.5)+.126*(mass-.5)+.064*(fine-.5);
            float finish=smoothstep(-.171,.263,pass);
            float glow=pulse(pass,10.1);
            float charred=smoothstep(.032,.35,lit.r-lit.b);
            float torch=charred*smoothstep(.19,.429,lit.r);
            float wire=smoothstep(.54,.947,age)*smoothstep(-1.52,-.85,t);
            float print=1.-smoothstep(-.11,.39,pass);
            float valley=smoothstep(249.,848.,p.z)*(1.-smoothstep(3978.,5827.,abs(p.x)));
            float chapel=(1.-smoothstep(1849.,2602.,abs(p.x)))*smoothstep(303.,689.,p.z);
            float altitude=1.-smoothstep(3171.,4357.,p.z);
            float feature=max(chapel,.236*altitude*smoothstep(326.,1149.,p.z));
            float relief=clamp(.151*contour+.419*rake+.346*max(.0,l-.04),0.,1.);
            // Offsets come from the height of the blocks. A capillary
            // of light runs up a pillar then breaks at the stone joints.
            float shaft=chart.x/23.4;
            float key=noise1(vec3(floor(shaft),.43,.643));
            float spark=fract(.00084*chart.y-age*.431+key);
            float line=ridge((fract(shaft)-.5)*23.4,.62*px);
            float dust=line*pow(spark,8.)*smoothstep(.32,.83,key);
            float streak=dust*(.43+.57*fine);
            float across=pulse(pass+.594-.118*key,8.);
            float grain=pulse(fract(chart.y/24.)-.5,83./max(1.,px));
            float border=ridge((fract(chart.x/45.+joint)-.5)*45.,.45*px);
            float facing=(.42*grain+.46*border)*(.5+seed)*valley;
            vec3 silver=vec3(.558,.719,.868);
            vec3 ice=vec3(.734,.865,.939);
            vec3 gold=vec3(1.,.632,.29);
            float initial=smoothstep(.473,.967,age);
            float dev=smoothstep(-.854,-.213,pass);
            float sun=clamp(charred+.61*glow,0.,1.);
            vec3 rim=mix(silver,gold,sun);
            // Once a course is laid it occludes the sky. The first
            // exposure draws the silhouette, a second traces joints and
            // glass, and only then does the warm interior come through.
            float lay=smoothstep(-1.47,-1.09,pass+.19*mass);
            vec3 stone=vec3(.017,.028,.048)+.169*lit.b*vec3(.76,.92,1.17);
            vec3 latent=mix(sky,stone,lay);
            latent+=silver*wire*min(1.,2.33*relief)*(.118+.222*across)*(.094+.91*feature);
            latent+=wire*ice*(.486*streak+.047*facing)*(.37+.69*across)*feature;
            latent+=mix(lit,lit.b*silver,.71*torch)*wire*(.29+.14*across)*(.72+.28*dev);
            vec3 formed=mix(latent,lit,finish);
            formed+=rim*glow*print*(.049+.474*relief+.071*facing+.23*streak)*(.193+.87*feature);
            formed+=gold*torch*.244*pulse(pass-.215,5.61);
            // The snow, the moving traveller and the firs already exist
            // in the valley before the first stones catch the light.
            float land=1.-smoothstep(254.,527.,p.z);
            land=max(land,smoothstep(123.,162.,p.y));
            vec3 developed=mix(sky,mix(formed,lit,land),film.a*initial);
            // Avoid accumulating a second glow in moving powder as the
            // invisible depth exposure is released.
            developed=mix(developed,lit,smoothstep(3.683,4.281,age));
            developed+=windowLight(p,px);
            gl_FragColor=vec4(developed,1.);
        }
    `;
    const grains=`
        attribute vec3 dust;
        uniform sampler2D origin;
        uniform vec3 plate;
        varying vec4 light;
        void main() {
            // Hold the first depth exposure. As the lens turns, each
            // point stays anchored to its original surface in space.
            float z=14.7/max(.00021,1.-texture2D(origin,dust.xy).r);
            vec3 p=vec3((dust.xy-.5)*vec2(1.,-1.)*plate.xy-vec2(0.,plate.z),1.)*z-vec3(0.,0.,6250.);
            float r=distanceToBolt(p);
            float speed=dust.z;
            float q=noise1(dust*23.7);
            float t=age-arrival(p,r)+.18*(speed-.5);
            float loose=(1.-smoothstep(-1.28,.06,t))*(1.-smoothstep(-.61,.18,t));
            float burst=age-.617-min(.46,.00058*r)-.37*q;
            float rise=smoothstep(.0,.48,burst)*smoothstep(.395,.827,age);
            float settled=smoothstep(-.12,.46,t);
            float weight=max(0.,rise-settled)*(.25+.9*speed);
            float swirl=age*.992+speed*35.;
            p.x+=loose*(49.*sin(swirl)+26.*cos(swirl*1.72));
            p.y-=loose*(78.+204.*q);
            p.z-=loose*(22.+192.*speed);
            vec3 aim=rayTo(p);
            vec2 target=aim.xy*.5+.5;
            float behind=depthAt(target)-aim.z;
            weight*=smoothstep(-13.,3.,behind)*(1.-smoothstep(11781.,14987.,z));
            float diameter=(.3+1.8*pow(q,6.)+.41*speed)*(min(frame.y,frame.x*1.42)/1060.)*clamp(5101./max(1.,aim.z),.531,2.63);
            float flare=exp(-abs(t)*8.)*pow(speed,5.);
            float inverse=min(1.,frame.x/frame.y);
            float alpha=(.42+.41*q+.293*cos(age*5.67+speed*32.))*weight*(.23+.74*inverse);
            alpha*=.65+.35*smoothstep(.85,1.96,age);
            vec3 hue=mix(vec3(.59,.804,1.),vec3(1.,.711,.365),smoothstep(.33,.65,t+.52)*q);
            light=vec4(hue,max(0.,alpha*min(1.,diameter))*(.246+.83*smoothstep(675.,841.,z)));
            gl_Position=vec4(aim.xy,0.,1.);
            gl_PointSize=max(1.,2.06*diameter+2.77*flare);
        }
    `;
    const splinter=`
        precision mediump float;
        varying vec4 light;
        void main(){
            vec2 q=gl_PointCoord-.5;
            float focus=exp(-13.*dot(q,q));
            gl_FragColor=vec4(light.rgb,light.a*focus);
        }
    `;
    // A point in the initial exposure becomes a splinter of silvered
    // glass. Tilt it out of the façade, rotate in flight and return it
    // to the exact stone from which it came.
    const fragmentVertex=`
        attribute vec4 flake;
        uniform sampler2D origin;
        uniform vec3 plate;
        varying vec4 shard;
        varying vec3 sides;
        void main(){
            float z=14.7/max(.00021,1.-texture2D(origin,flake.xy).r);
            vec3 anchor=vec3((flake.xy-.5)*vec2(1.,-1.)*plate.xy-vec2(0.,plate.z),1.)*z-vec3(0.,0.,6250.);
            float radius=distanceToBolt(anchor);
            float seed=flake.z;
            float key=noise1(flake.xyz*87.);
            float duration=.39+.37*key;
            float reach=age-arrival(anchor,radius)+.291*seed;
            float u=smoothstep(-duration-.49,-.063,reach);
            float flight=smoothstep(1.15+.22*key,1.84,age)*(1.-smoothstep(-.35,.026,reach));
            float spiral=key*23.+u*1.45;
            vec3 p=anchor+(1.-u)*vec3(133.*sin(spiral),-112.*(key+.5),-224.*(.37+seed));
            float turn=seed*8.+u*2.47;
            float lean=2.*key+u*3.;
            vec3 side=vec3(cos(turn),sin(turn),.0);
            vec3 vertical=vec3(-sin(turn)*cos(lean),cos(turn)*cos(lean),sin(lean));
            vec3 nr=cross(side,vertical);
            sides=vec3(1.-step(.5,flake.w),1.-step(.5,abs(flake.w-1.)),step(1.5,flake.w));
            vec2 local=vec2(-.53,.37)*sides.x+vec2(-.04,-.59)*sides.y+vec2(.63,.24)*sides.z;
            float extent=(1.32+7.43*key*seed)*(1.15-smoothstep(-.35,.26,reach));
            vec3 ray=rayTo(p+extent*(side*local.x+vertical*local.y));
            float cover=smoothstep(-21.,27.,depthAt(ray.xy*.5+.5)-ray.z);
            float glint=pow(abs(dot(nr,normalize(vec3(.4,-.7,1.)))),23.);
            float solar=pow(abs(dot(nr,normalize(vec3(-.2,.27,.72)))),26.);
            vec3 reflection=vec3(.149,.255,.367)*(.37+.63*seed);
            reflection+=vec3(.75,.89,1.)*glint+vec3(.81,.481,.214)*solar;
            shard=vec4(reflection,flight*cover*smoothstep(97.,281.,ray.z));
            gl_Position=vec4(ray.xy,0.,1.);
        }
    `;
    const fragmentPixel=`
        precision mediump float;
        varying vec4 shard;
        varying vec3 sides;
        void main() {
            float rim=1.-smoothstep(.0,.064,min(min(sides.x,sides.y),sides.z));
            gl_FragColor=vec4(shard.rgb+.219*rim,shard.a*(.337+.139*rim));
        }
    `;
    window.polarisConstellation=(gl,signal)=>{
        if (!gl.getExtension('WEBGL_depth_texture')) return null;
        const {mesh,program,quad}=window.PolarisGL;
        const world=program(gl,vertex,space+silver,'Silver relief');
        const lights=gl.getParameter(gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS)>=2 ?
            program(gl,space+grains,splinter,'Silver grains'):null;
        const fragments=lights && program(gl,space+fragmentVertex,fragmentPixel,'Glass fragments');
        const sheet=mesh(gl,world.object,new Float32Array(quad.flat()),{corner:2});
        const values=new Float32Array(45440*3);
        let seed=916;
        const random=()=>(seed=(Math.imul(seed,1664525)+1013904223)>>>0)/4294967296;
        for(let i=0;i<values.length;i++) values[i]=random();
        const points=lights && mesh(gl,lights.object,values,{dust:3});
        const chips=new Float32Array(2816*12);
        for(let i=0,j=0;i<chips.length;i+=12,j+=3) {
            for(let k=0;k<3;k++) chips.set([values[j],values[j+1],values[j+2],k],i+4*k);
        }
        const fragmentsMesh=lights && mesh(gl,fragments.object,chips,{flake:4});
        const target=gl.createFramebuffer();
        const sky=gl.createTexture();
        const color=gl.createTexture(),relief=gl.createTexture(),origin=gl.createTexture();
        let w=0,h=0,fresh=true,dead=false;
        function discard() {
            if(dead)return;
            dead=true;
            for(const tex of [color,relief,origin])gl.deleteTexture(tex);
            gl.deleteTexture(sky);
            gl.deleteFramebuffer(target);
            gl.deleteProgram(world.object);
            gl.deleteBuffer(sheet.buffer);
            if(lights) {
                gl.deleteProgram(lights.object);
                gl.deleteProgram(fragments.object);
                gl.deleteBuffer(fragmentsMesh.buffer);
                gl.deleteBuffer(points.buffer);
            }
        }
        signal.addEventListener('abort',discard,{once:true});
        function allocate(tex,depth) {
            const format=depth?gl.DEPTH_COMPONENT:gl.RGBA;
            gl.bindTexture(gl.TEXTURE_2D,tex);
            for (const axis of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])
                gl.texParameteri(gl.TEXTURE_2D,axis,gl.CLAMP_TO_EDGE);
            for (const filter of [gl.TEXTURE_MIN_FILTER,gl.TEXTURE_MAG_FILTER])
                gl.texParameteri(gl.TEXTURE_2D,filter,depth?gl.NEAREST:gl.LINEAR);
            gl.texImage2D(gl.TEXTURE_2D,0,format,w,h,0,format,depth?gl.UNSIGNED_INT:gl.UNSIGNED_BYTE,null);
        }
        function begin(age) {
            if(dead||!Number.isFinite(age)||(age<-.276&&age!==-1))return false;
            if(age>4.68) {discard();return false;}
            gl.bindFramebuffer(gl.FRAMEBUFFER,target);
            if (w!==gl.drawingBufferWidth||h!==gl.drawingBufferHeight) {
                w=gl.drawingBufferWidth;
                h=gl.drawingBufferHeight;
                fresh=true;
                gl.activeTexture(gl.TEXTURE4);
                allocate(sky,false);
                allocate(color,false);
                allocate(relief,true);
                if(lights)allocate(origin,true);
                gl.bindTexture(gl.TEXTURE_2D,null);
                gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,color,0);
            }
            gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.DEPTH_ATTACHMENT,gl.TEXTURE_2D,fresh&&lights?origin:relief,0);
            if(fresh&&gl.checkFramebufferStatus(gl.FRAMEBUFFER)!==gl.FRAMEBUFFER_COMPLETE) {
                gl.bindFramebuffer(gl.FRAMEBUFFER,null);
                discard();
                return false;
            }
            return true;
        }
        function captureSky(){
            gl.activeTexture(gl.TEXTURE4);
            gl.bindTexture(gl.TEXTURE_2D,sky);
            gl.copyTexSubImage2D(gl.TEXTURE_2D,0,0,0,0,0,w,h);
            gl.bindTexture(gl.TEXTURE_2D,null);
        }
        let reference;
        function print(v) {
            const {width,height,x,y,pan,tilt,roll,focal,eye}=v;
            if(fresh){
                reference=[width/focal,height/focal,y/focal];
            }
            gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            gl.disable(gl.BLEND);
            gl.disable(gl.DEPTH_TEST);
            gl.activeTexture(gl.TEXTURE4);
            gl.bindTexture(gl.TEXTURE_2D,color);
            gl.activeTexture(gl.TEXTURE5);
            gl.bindTexture(gl.TEXTURE_2D,fresh&&lights?origin:relief);
            function use(p,shape) {
                gl.useProgram(p.object);
                shape.bind();
                const u=p.u;
                gl.uniform3fv(u.eye,eye);

                gl.uniform3f(u.lens,width,height,focal);
                gl.uniform2f(u.frame,w,h);
                gl.uniform4f(u.offset,x,y,tilt,roll);
                gl.uniform1f(u.yaw,pan);
                gl.uniform1f(u.age,v.imprint);
                gl.uniform1i(u.relief,5);
            }
            use(world,sheet);
            gl.activeTexture(gl.TEXTURE3);
            gl.bindTexture(gl.TEXTURE_2D,sky);
            gl.uniform1i(world.u.background,3);
            gl.uniform1i(world.u.image,4);
            gl.drawArrays(gl.TRIANGLES,0,6);
            if(lights && v.imprint>0.) {
                use(lights,points);
                gl.activeTexture(gl.TEXTURE4);
                gl.bindTexture(gl.TEXTURE_2D,origin);
                gl.uniform1i(lights.u.origin,4);
                gl.uniform3fv(lights.u.plate,reference);
                gl.enable(gl.BLEND);
                gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE,gl.ZERO,gl.ONE);
                gl.drawArrays(gl.POINTS,0,Math.min(points.count,Math.ceil(w*h*.039)));
                if(v.imprint>1.15&&v.imprint<3.68) {
                    use(fragments,fragmentsMesh);
                    gl.uniform1i(fragments.u.origin,4);
                    gl.uniform3fv(fragments.u.plate,reference);
                    gl.drawArrays(gl.TRIANGLES,0,fragmentsMesh.count);
                }
                gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            }
            for (const slot of [4,5]) {
                gl.activeTexture(gl.TEXTURE0+slot);
                gl.bindTexture(gl.TEXTURE_2D,null);
            }
            gl.enable(gl.DEPTH_TEST);
            fresh=false;
        }
        return {begin,print,captureSky};
    };
})();
