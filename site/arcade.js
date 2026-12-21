// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// One side of the carved west front. Bake only visibility in the model.
// Keep all actual lighting, material response and snow in the camera pass.
(() => {
    'use strict';
    const vertex=`
        attribute vec3 vertex,normal;
        attribute vec4 visibility;
        attribute float material;
        varying vec3 w,n;
        varying vec4 irradiance;
        varying float kind;
        uniform float side;
        void main() {
            w=vertex*vec3(side,1.,1.)/16.;
            n=normal*vec3(side,1.,1.);
            float halves=floor(visibility.a*255.+.5);
            float sky=side>0.?mod(halves,16.):floor(halves/16.);
            irradiance=vec4(visibility.xyz,sky/15.);
            kind=material;
            gl_Position=project(w);
        }
    `;
    const fragment=`
        varying vec3 w,n;
        varying vec4 irradiance;
        varying float kind;
        uniform sampler2D ashlar,cut,weather,limestone,powder;
        uniform vec4 traveller;
        uniform float moving;
        vec3 light(vec3 source,vec3 N,vec3 V,float seed,float access,float moist) {
            vec3 d=source-w;
            vec3 L=normalize(d);
            float r=length(d);
            float projection=max(0.,dot(N,L));
            float gloss=pow(max(0.,dot(N,normalize(L+V))),29.);
            float transmission=.124+.92*access;
            if(moving>.1) {
                float s=clamp(dot(traveller.xz-w.xz,d.xz)/dot(d.xz,d.xz),0.,1.);
                float along=length(w.xz+d.xz*s-traveller.xz);
                transmission*=.22+.78*smoothstep(7.,42.,along);
            }
            float strength=firelight(seed)/(1.+r*r*.00022);
            return vec3(1.,.566,.277)*strength*(.26+1.27*projection+.21*gloss*moist)*transmission;
        }
        void main() {
            // The returns outside the carved porch are now part of the
            // bell towers. The old one-sided window strips stop here.
            if(abs(w.x)>310.)discard;

            vec3 N=normalize(n);
            vec3 V=normalize(eye-w);
            vec3 o=vec3(-.47,-.78,-.51);
            float side=sign(w.x);
            if(dot(N,V)<0.) N=-N;
            float crust=smoothstep(.47,.93,-N.y);
            // The return, soffit and front of a stone have independent
            // grain directions. Blend them in the curved part of a roll
            // so the tool marks keep their scale at grazing incidence.
            vec3 weight=N*N;
            weight*=weight;
            weight/=max(.001,weight.x+weight.y+weight.z);
            vec2 uv=w.xy/vec2(170.,149.)+vec2(.21,.74);
            vec2 yz=w.zy/vec2(170.,149.)+vec2(.516,.116);
            vec2 roof=vec2(w.x,w.z)/163.;
            vec3 basis=texture2D(ashlar,uv).rgb*weight.z+
                texture2D(ashlar,yz).rgb*weight.x+texture2D(ashlar,roof).rgb*weight.y;
            vec3 raw=texture2D(cut,uv,-.37).xyz*2.-1.;
            vec2 properties=texture2D(weather,uv).rg*weight.z+texture2D(weather,yz).rg*weight.x+
                texture2D(weather,roof).rg*weight.y;
            vec3 detail=texture2D(cut,uv*3.37+.237).rgb*2.-1.;
            vec3 color=texture2D(limestone,abs(fract(vec2(w.x+w.z*.43,w.y)/153.))).rgb;
            float scrape=texture2D(limestone,abs(fract(vec2(w.x+w.z*.43,w.y)/153.+vec2(.0012,.0014)))).r;
            float chip=color.r-scrape;
            float grain=noise(w.xy*2.92+w.z*2.2)-.5;
            vec2 sideFace=texture2D(cut,yz,-.39).xy*2.-1.;
            vec2 top=texture2D(cut,roof,-.39).xy*2.-1.;
            vec3 map=vec3(raw.x,-raw.y,0.)*weight.z+vec3(0.,-sideFace.y,sideFace.x)*weight.x
                    +vec3(top.x,0.,-top.y)*weight.y+.37*vec3(detail.x,-detail.y,detail.x*.43);
            N=normalize(N+map*.64+vec3(chip*.56,-chip*.58,.021*grain));
            vec3 stone=basis*vec3(.855,.938,1.29);
            stone=mix(stone,color*vec3(.768,.757,.762),.54)*(.71+.32*properties.r);
            stone+=grain*.063+chip*.31;
            float age=smoothstep(-80.,107.,w.y);
            float patina=texture2D(ashlar,uv*.57+.35).g;
            float worn=smoothstep(.16,.47,patina);
            stone*=.73+.32*worn-.072*age;
            vec3 L=normalize(o);
            // Soften the transition at the meridian, where the two
            // halves of the moulding meet beneath the keystone.
            float sky=max(0.,dot(L,N));
            sky=mix(.44+.22*abs(N.y),sky,smoothstep(0.,2.8,abs(w.x)));
            // The sky is a soft source. The hood mould, ribs and returns
            // obstruct different fractions of it on the two sides.
            float veil=mix(.19,1.,irradiance.a);
            float moon=.31+.52*sky*veil+.13*max(0.,-N.y);
            float openness=.20+.80*irradiance.x;
            vec3 cold=vec3(.298,.391,.512)*moon*openness*moonLux.x;
            // The rose is above and behind the archivolts. Light reaches
            // the edge of each successive course by a different path.
            vec3 highSource=vec3(-222.,-491.,617.)-w;
            vec3 fall=highSource*vec3(.00261,.00247,.00238);
            float grazing=max(.0,dot(N,normalize(highSource)));
            float shade=openness*(.117+.883*grazing)*veil;
            cold+=vec3(.73,.569,.345)*shade*.927/(1.+dot(fall,fall));
            vec3 joinery=vec3(273.,-331.,627.)-w;
            float rim=max(0.,dot(N,normalize(joinery)));
            cold+=vec3(.183,.267,.349)*openness*(.119+.947*rim)/(1.+dot(joinery,joinery)*.000017);
            vec3 l=light(vec3(side*158.,88.,861.),N,V,side*4.7,irradiance.y,1.-properties.g);
            l+=light(vec3(side*196.,105.,831.),N,V,side*9.3,irradiance.z,1.-properties.g);
            l+=.33*light(vec3(side*246.,130.,794.),N,V,side*1.15,1.,1.);
            float rise=side<0.?turn.x:turn.y;
            vec3 bounce=amber*smoothstep(.04,1.48,rise)*exp(-abs(abs(w.x)-126.)*.014)*.225;
            float nearFloor=1.-smoothstep(66.,131.,w.y);
            vec3 lit=stone*(cold+.083*openness+.77*l+bounce)*(.84+.16*nearFloor);
            float arch=1.-smoothstep(-152.,-82.,w.y);
            // Let the material follow the carved blocks, including the
            // top of the arch that used to borrow the relief behind it.
            vec2 local=vec2(abs(w.x),-w.y-146.);
            float activeRoll=1.-smoothstep(245.,287.,length(local));
            float lip=pow(max(0.,1.-abs(dot(N,V))),3.);
            float high=clamp(local.y*.024,0.,1.);
            float ivory=noise(vec2(floor(atan(local.x,max(.01,local.y))*10.),floor(w.z*.071))+.5);
            float recess=.51+.49*smoothstep(.043,.62,irradiance.x);
            float bounced=max(0.,dot(N,normalize(vec3(.42,.07,-.86))));
            float polish=pow(max(0.,dot(N,normalize(V+L))),24.);
            vec3 finish=lit*(.96+.13*ivory)+vec3(.013,.019,.029)*high;
            // A toothed chisel leaves short parallel striations behind
            // the arris. Let rain erode them on the exposed upper arcs.
            float tooling=sin(w.z*3.6+2.46*w.x-3.83*w.y+1.32*raw.g);
            float scratch=noise(w.xy*vec2(.73,.205)+w.z*.33);
            finish+=silver*high*(1.-.61*crust)*(.013*tooling*smoothstep(.39,.87,scratch)+.041*chip);
            finish*=.84+.16*recess;
            finish+=stone*(.68*sky*veil+.49*bounced)*recess*vec3(.093,.126,.221)*(.81+.19*ivory);
            finish+=.058*lip*sky*veil*silver;
            if (kind>22.5) {
                finish+=recess*silver*(.042+.045*sky+.091*polish);
                finish+=amber*.013*bounced;
            }
            lit=mix(lit,finish*(.9+.11*activeRoll),arch);
            float wear=smoothstep(215.,252.,abs(w.x))*(1.-arch);
            float ageMark=smoothstep(.168,.363,patina*.61+color.r*.23);
            lit*=1.+wear*(ageMark-.46)*.46;
            float bay=smoothstep(217.,241.,abs(w.x))*(1.-smoothstep(825.,853.,w.z))*smoothstep(24.,52.,-w.y);
            float deep=smoothstep(783.,815.,w.z)*bay;
            float interior=smoothstep(773.,792.,w.z)*(1.-smoothstep(15.,25.,abs(abs(w.x)-263.)));
            interior*=smoothstep(-237.,-193.,w.y)*(1.-smoothstep(-90.,-45.,w.y));
            lit*=1.-.65*interior;
            lit*=1.-.67*deep;
            // Catch the light at the arris of the crown. Its value follows
            // the individual stones all the way across the centre line.
            float crown=arch*(1.-smoothstep(.024,.061,local.x/max(1.,local.y)));
            lit+=.025*crown*silver*openness*(.38+.62*sky);
            float base=(1.-smoothstep(-57.,-41.,w.y))*smoothstep(-77.,-51.,w.y);
            lit*=1.-.28*bay*base;
            if(abs(kind-21.)<.5) {
                // Lime leached out below the sill leaves pale vertical
                // streaks interrupted by the joints. The thaw darkens
                // stone nearest the snow bank.
                float wash=noise(w.xy*vec2(.12,.008)+.31*raw.xy);
                float salt=smoothstep(.58,.92,wash+.11*grain)*smoothstep(-44.,13.,w.y);
                float highWater=smoothstep(36.,180.,w.y+29.*(wash-.5));
                lit*=(.39+.47*smoothstep(-51.,-8.,w.y))*(1.-.62*highWater);
                lit+=silver*(.034*salt+.044*sky*polish)*openness;
                lit+=amber*.017*exp(-abs(w.y+52.)*.027);
            }
            if(abs(kind-22.)<.5) {
                float back=max(0.,dot(N,normalize(vec3(-side*.33,-.1,.93))));
                lit*=.752;
                lit+=amber*(.022+.129*back+.067*lip)*firelight(2.76*side);
            }
            if(abs(kind-5.)<.5) lit=lit*.37+amber*.017;
            lit*=mix(vec3(.778,.844,.905),vec3(.934,.91,.871),smoothstep(-73.,127.,w.y));
            lit+=silver*polish*.061*openness*veil;
            vec3 ice=texture2D(powder,fract(roof*.67)).rgb;
            float dust=crust*clamp(2.67*noise(w.xz*.058)-1.29,0.,1.);
            if(abs(kind-3.)<.5) dust=.86+.13*grain;
            lit=mix(lit,(ice+grain*.133)*(.23*silver+.42*cold+.23*l),dust);
            float threshold=abs(abs(w.x)-126.);
            lit*=1.-.54*(1.-arch)*(1.-smoothstep(0.,10.,threshold));
            float portal=1.-smoothstep(-37.,114.,w.y);
            vec3 stoneReturn=(.796*stone+.034)*cold;
            lit+=stoneReturn*portal*(.258+.105*grain);
            float seal=(1.-smoothstep(-233.,-57.,w.y))*smoothstep(12.,137.,abs(w.x));
            lit+=seal*.023*vec3(.963,.749,.578)*openness;
            // Reproject the same rake and bounce as the adjacent
            // masonry. Retain surface grain, snow and moving practicals.
            vec4 course=incident(w);
            float sway=.5*(firelight(side*4.7)+firelight(side*9.3))-1.;
            float warm=smoothstep(.06,.25,course.r-course.b);
            vec3 hue=course.rgb*(1.+.48*sway*warm);
            hue*=.94+.15*color.g+.06*grain+.19*chip;
            hue+=.28*bounce*stone+silver*polish*.017*openness*veil;
            float amountOfSnow=1.-.87*dust;
            lit=mix(lit,hue,course.a*(.667+.14*arch)*amountOfSnow);
            gl_FragColor=vec4(airPath(lit,w),1.);
        }
    `;
    window.polarisArcade=(gl,projection,air,data,images,textures,stone,signal)=>{
        const {program,texture}=window.PolarisGL;
        const {object,u}=program(gl,projection+vertex, air+fragment,'The porch');
        const [points,total]=new Uint32Array(data,0,2);
        const buffer=gl.createBuffer(),index=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
        gl.bufferData(gl.ARRAY_BUFFER,new Uint8Array(data,8,points*14),gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,new Uint16Array(data,8+points*14,total),gl.STATIC_DRAW);
        const draws=[];
        // Each draw begins on a solid boundary. Rebase the vertex
        // attributes so the same model works with WebGL 1 indices.
        const starts=8+points*14+total*2;
        const table=new DataView(data,starts);
        if(!table.byteLength && points<=65535)draws.push([0,total,0]);
        else {
            if(table.byteLength<16 || table.byteLength%8)throw Error('Truncated porch table');
            const get=i=>table.getUint32(i,true);
            if(get(0)||get(4)||get(table.byteLength-8)!==points||get(table.byteLength-4)!==total)
                throw Error('Invalid porch bounds');
            for(let j=0;j<table.byteLength-8;j+=8){
                const base=get(j),a=get(j+4),n=get(j+8)-base,m=get(j+12)-a;
                if(n<1 || n>65535 || m<=0 || m%3)throw Error('Invalid porch draw');
                draws.push([14*base,m,2*a]);
            }
        }
        const locations=['vertex','normal','material','visibility'].map(key=>gl.getAttribLocation(object,key));
        const maps=images.slice(18,21).map((image,i)=>texture(gl,image,i+3,true));
        gl.uniform1i(u.ashlar,3);
        gl.uniform1i(u.cut,4);
        gl.uniform1i(u.weather,5);
        gl.uniform1i(u.limestone,1);
        gl.uniform1i(u.powder,2);
        gl.uniform1i(u.noiseMap,7);
        signal.addEventListener('abort',()=>{
            gl.deleteProgram(object);
            gl.deleteBuffer(index);
            gl.deleteBuffer(buffer);
            maps.forEach(m=>gl.deleteTexture(m));
        },{once:true});
        function bind(previous) {
            for(let i=0;i<3;i++) {
                gl.activeTexture(gl.TEXTURE3+i);
                gl.bindTexture(gl.TEXTURE_2D,previous?textures[i+3]:maps[i]);
            }
        }
        bind(true);
        return {object,u,chisel:maps[1],draw(moving){
            bind(false);
            gl.activeTexture(gl.TEXTURE1);
            gl.bindTexture(gl.TEXTURE_2D,stone);
            gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            locations.forEach(at=>gl.enableVertexAttribArray(at));
            gl.uniform1f(u.moving,moving);
            for(const [start,count,offset] of draws){
                gl.vertexAttribPointer(locations[0],3,gl.SHORT,false,14,start);
                gl.vertexAttribPointer(locations[1],3,gl.BYTE,true,14,start+6);
                gl.vertexAttribPointer(locations[2],1,gl.UNSIGNED_BYTE,false,14,start+9);
                gl.vertexAttribPointer(locations[3],4,gl.UNSIGNED_BYTE,true,14,start+10);
                for(const s of [-1,1]) {
                    gl.uniform1f(u.side,s);
                    gl.drawElements(gl.TRIANGLES,count,gl.UNSIGNED_SHORT,offset);
                }
            }
            bind(true);
        }};
    };
})();
