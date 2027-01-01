// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The seven letters are spun out of the two pages' common vector outlines
// by DEVNOTES/courtyard/letters.py. Keep the original SVG as the unlit impression.
(() => {
    'use strict';
    // The gold flecks that rise from the brass. False leaves the letters plain.
    const sparks=true;
    const word=document.getElementById('foot-word');
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    if(!word || !window.PolarisGL)return;
    const {prepare,mesh,quad}=window.PolarisGL;
    const {min,max,exp,sin,cos,hypot,PI}=Math;
    const clamp=x=>min(1,max(0,x));
    const smooth=x=>clamp(x)**2*(3-2*clamp(x));
    const w=616.2,h=106,padX=.024,padY=.32;
    const span=w*(1+padX*2),height=h*(1+padY*2);
    const axes=`
        uniform vec4 pose[7];
        uniform vec2 gate;
        const vec2 center=vec2(307.1,50.);
        mat3 tilt(vec4 state) {
            float c=cos(state.y),s=sin(state.y),a=cos(state.z),b=sin(state.z);
            return mat3(c,-s*b,s*a,0.,a,b,-s,-b*c,a*c);
        }
        vec3 move(vec3 p,vec4 state,mat3 frame) {
            vec3 hinge=vec3(state.x,50.,-2.);
            return hinge+frame*(p-hinge)+vec3(0.,-.24*state.w,state.w);
        }
        vec4 project(vec3 p) {
            return vec4((p.xy-center)*vec2(2.,-2.)/gate,-p.z/51.,1.-p.z/1366.);
        }
    `;
    const vs=axes+`
        attribute vec3 point,normal;
        attribute float letter;
        varying vec3 world,face;
        varying vec2 mark;
        varying float inlay;
        void main() {
            vec4 state=pose[int(letter)];
            mat3 frame=tilt(state);
            mark=point.xy/48.;
            inlay=1.-step(.5,abs(letter-3.));
            world=move(point/48.,state,frame);
            face=frame*normal;
            gl_Position=project(world);
        }
    `;
    const metal=`
        precision highp float;float sq(float x){return x*x;}
        ${window.PolarisGL?.film||'#define filmLight(c) (c)'}
        varying vec3 world,face;
        varying vec2 mark;
        varying float inlay;
        uniform vec4 lamp;
        uniform vec2 light;
        uniform float time;
        uniform vec2 star;
        uniform sampler2D leaf;
        // Reflections from cool paired high windows, a band of warm
        // candles, and the much larger clerestory opposite the letters.
        vec3 gallery(vec3 r,vec2 p,float polish){
            vec2 wall=r.xy/max(.41,abs(r.z))+.00093*(p-vec2(307.,50.));
            float bay=abs(fract((wall.x+.43)*3.23)-.5);
            float clerestory=exp(-abs(wall.y+.19)*9.1)*(.75+.25*cos(wall.x*14.));
            float panes=1.-smoothstep(.175,.42,bay);
            float mullion=smoothstep(.004,.112,bay);
            float lead=panes*(.45+.55*mullion)*exp(-abs(wall.y+.116)*8.9);
            float high=exp(-abs(wall.y+.69)*3.)*(.38+.62*panes);
            float row=exp(-abs(wall.y-.227)*16.)*(.46+.54*sq(sq(max(0.,cos(43.*wall.x)))));
            float rim=exp(-abs(r.y+.591)*7.11);
            return vec3(.109,.124,.189)*(lead+high*.79)+vec3(.168,.164,.159)*clerestory
                +vec3(.68,.406,.138)*row*polish+vec3(.33,.24,.12)*rim;
        }
        void main(){
            vec4 tooth=texture2D(leaf,mark/419.);
            vec4 hammered=texture2D(leaf,mark/42.);
            vec4 fine=texture2D(leaf,mark*vec2(.0061,.041));
            vec4 brushed=texture2D(leaf,(mark.yx+vec2(mark.x*.078,0.))*vec2(.014,.00039));
            vec3 V=normalize(vec3(307.1,50.,1366.)-world);
            // Under the pole star the light comes from where it hangs, and
            // reaches the letters far from it, and their feet, less.
            vec3 sky=normalize(mix(vec3(-.51,-.69,.83),vec3((star.x-mark.x)*.0042,-.86,.6),star.y));
            float reach=mix(1.,(.68+.34*exp(-sq((mark.x-star.x)/215.)))*(1.-.35*smoothstep(-2.,104.,mark.y)),star.y);
            float upper=mix(1.,1.-smoothstep(44.,72.,mark.y),star.y);
            vec3 fire=normalize(vec3(.67,1.,.14));
            vec2 delta=lamp.xy-world.xy;
            float spot=lamp.z*exp(-dot(delta,delta)*.00031);
            vec3 key=normalize(vec3(delta,86.-world.z));
            // Scribed circles follow the metal as it rocks. Their
            // burnished sides run in opposite directions under the light.
            vec2 polar=mark-vec2(334.8,60.);
            float radius=length(polar);
            float theta=atan(polar.x,polar.y+.0001);
            float minute=sin(60.*theta);
            float ticks=smoothstep(.85,.99,minute)*(1.-smoothstep(1.19,2.1,abs(mod(radius,36.)-5.)));
            float path=mod(radius+3.,18.)-9.;
            float line=exp(-abs(path)*3.31)+.46*exp(-abs(path-1.42)*3.16);
            float etch=(.36+spot)*(line+ticks*.73);
            vec2 nap=(fine.xy-.5)*.031+(brushed.zw-.5)*vec2(.011,.067)
                    +(hammered.yz-.5)*.024+(tooth.xy-.5)*.024;
            nap+=.085*etch*sign(path)*polar/max(1.,radius);
            vec3 N=normalize(face+vec3(nap,0.));
            float front=smoothstep(.09,.99,N.z);
            vec3 R=reflect(-V,N);
            float raised=pow(1.-clamp(dot(N,V),.0,1.),3.);
            float hot=pow(max(0.,dot(N,normalize(V+key))),31.);
            float glint=pow(max(0.,dot(N,normalize(V+key))),135.);
            float bevel=max(0.,dot(N,sky))+.37*max(0.,dot(N,fire));
            float tarnish=.49*tooth.z+.26*hammered.z+.25*brushed.r;
            float shimmer=.031*(fine.r-.5)+.047*(hammered.a-.5)+.079*(brushed.b-.5);
            float scratch=smoothstep(.69,.97,brushed.a)*smoothstep(.61,.97,tooth.g);
            vec3 brass=vec3(.793,.589,.335)*(.827+.161*tarnish+shimmer);
            // The lambda has a copper underlayer, warmer at grazing
            // angles and visible through the gold under a fingertip.
            float warm=inlay*(.117+.47*spot+.19*lamp.w);
            brass=mix(brass,vec3(.69,.217,.087),warm);
            float arc=sin(mark.y*.034-.562+mark.x*.005+light.y*.37);
            float strip=.76*R.y-.48*R.x+(mark.y-50.)*.00465+.00161*(mark.x-307.);
            float glancing=exp(-abs(strip+.084)*15.)+.52*exp(-abs(strip-.41)*31.);
            float dark=exp(-abs(strip-.088)*8.)+.41*exp(-abs(strip+.34)*11.);
            vec3 base=brass*(.142+.424*front+.334*bevel+.113*arc-.231*dark);
            base+=glancing*vec3(.293,.237,.163)*front*upper;
            vec3 environment=gallery(R,mark,.61+.59*tarnish);
            vec3 color=base+environment*(.68+.21*raised);
            color*=(.918+.131*front)*reach;
            color+=vec3(1.,.788,.443)*(.061*scratch-.14*etch);
            float edge=sin(3.14159*front);
            color+=vec3(.465,.457,.397)*edge*smoothstep(.32,.89,bevel);
            color+=vec3(1.,.822,.536)*(.146+.14*front)*spot;
            color+=vec3(1.,.829,.611)*spot*(hot*.24+glint*.36)*(.78+.47*fine.x);
            color+=vec3(.542,.619,.807)*raised*.32;
            float beam=mark.x+.34*mark.y-light.x;
            color+=vec3(1.,.841,.561)*exp(-abs(beam)*.028)*(.267+.092*tooth.r)*reach*upper;
            float under=star.y*exp(-sq((mark.x-star.x)/150.));
            color+=vec3(1.,.87,.64)*under*(.2*(1.-smoothstep(-6.,58.,mark.y))+.5*max(0.,-N.y));
            float flicker=.54*sin(time*1.97+mark.x*.039)+.42*sin(time*2.96+mark.x*.074);
            color+=vec3(.045,.026,.009)*flicker*(.2+.8*smoothstep(55.,112.,mark.y));
            color=clamp(color,0.,1.6);
            color=mix(color,.815+.185*(1.-exp(-(color-.815)*5.405)),step(.815,color));
            gl_FragColor=vec4(filmLight(color),1.);
        }
    `;
    const penumbra=`
precision highp float;float sq(float x){return x*x;}
        uniform sampler2D mask;
        uniform vec2 gate;
        uniform vec4 lamp;
        uniform vec2 star;
uniform vec4 robe;
uniform float cloth;
varying vec2 st;
float blur(vec2 at,vec2 d) {
            vec2 e=vec2(-d.y,d.x);
            return .24*texture2D(mask,at).a+.114*(texture2D(mask,at+d).a+texture2D(mask,at-d).a+
                texture2D(mask,at+e).a+texture2D(mask,at-e).a)+.076*(texture2D(mask,at+e+d).a+
                texture2D(mask,at+e-d).a+texture2D(mask,at-e+d).a+texture2D(mask,at-e-d).a);
        }
        vec2 seat(vec2 p) { return (p-vec2(307.1,50.))*vec2(1.,-1.)/gate+.5; }
float pool(vec2 q) { float r=length(q); return r<.5?mix(1.,.45,2.*r):mix(.45,0.,min(1.,2.*r-1.)); }
void main(){
vec2 point=(st-.5)*gate*vec2(1.,-1.)+vec2(307.1,50.);
vec2 delta=point-lamp.xy;
            float heat=lamp.z*exp(-dot(delta,delta)*.00022);
            vec2 direction=(vec2(1.16,-2.75)+heat*.109*delta*vec2(1.,-1.))/gate;
            float close=blur(st-direction,vec2(1.16,.42)/gate);
            float far=blur(st-2.57*direction,vec2(4.12,1.84)/gate);
            float edge=smoothstep(0.,.038,min(st.x,1.-st.x))*smoothstep(0.,.09,min(st.y,1.-st.y));
            float alpha=edge*(.39*close+.27*far);
            vec3 light=vec3(.364,.181,.043)*edge*heat*(.148+.23*far);
            gl_FragColor=vec4(light,alpha+.16*heat*edge);
            if(star.y>.0) {
float down=point.y-100.4;
// Whoever stands behind the letters has their shadows on the robe. The moon is high on the right.
float low=clamp(point.y*.01,0.,1.);
float worn=cloth*smoothstep(-1.4,1.4,point.x-mix(robe.x,robe.y,low))*smoothstep(-1.4,1.4,mix(robe.z,robe.w,low)-point.x)*smoothstep(2.,7.,point.y);
if(worn>.003&&down<1.) {
float near=blur(seat(point-vec2(-2.3,1.9)),vec2(1.3)/gate);
float wide=blur(seat(point-vec2(-6.,5.1)),vec2(3.6)/gate);
gl_FragColor.a=max(gl_FragColor.a,worn*(1.-(1.-.62*near)*(1.-.8*wide)));
}
if(down>-19.) {
// Polished stone: a warm pool of the brass on it, a cool one of the sky, and no edge anywhere.
float lay=(.12*smoothstep(-19.,-9.,down)+.68*smoothstep(-9.,1.,down)+.2*smoothstep(1.,7.,down))*(1.-.5*smoothstep(7.,28.,down))*edge;
float warm=.34*pool((point-vec2(307.,101.))/vec2(322.,33.)),cool=.3*pool((point-vec2(397.,97.6))/vec2(195.,27.));
vec3 stone=warm*vec3(.59,.384,.18)+cool*vec3(.43,.557,.80);
float cover=min(.62,warm+cool)*lay;
stone*=lay;
// Where the robe meets it, it is dark.
float mid=.5*(robe.y+robe.w),half_=.5*(robe.w-robe.y);
float hem=cloth*exp(-sq(sq((point.x-mid)/max(1.,half_)))-sq((down+2.)/4.2));
stone*=1.-.85*hem;
cover=max(cover,.8*hem*lay);
if(down>-.6) {
float deep=max(0.,down);
// The shadows of the letters come forward over the floor, to the left.
float thrown=blur(seat(vec2(point.x+1.615*deep,100.-deep*3.85)),vec2(1.1+.16*deep)/gate)*(1.-smoothstep(15.,26.,deep));
stone*=1.-.88*thrown;
cover=max(cover,.72*thrown*lay);
// And in the polish it stands once more, upside down, softer with every step away.
float ripple=.17*sin(deep*4.1+2.*sin(point.x*.021))+.36*sin(deep*1.33+1.);
vec2 twin=vec2(point.x+ripple*min(1.,deep*.14),100.6-deep);
float fades=.64*pow(1.-clamp(deep/33.,0.,1.),1.25);
float brass=blur(seat(twin),vec2(.5+.1*deep,.5+.13*deep)/gate)*fades*edge;
float gown=cloth*smoothstep(0.,3.,twin.x-robe.y)*smoothstep(0.,3.,robe.w-twin.x)*(.62+.38*sin(twin.x*1.33+1.7*sin(twin.x*.31)))*fades*(1.-exp(-deep*.35));
stone=mix(stone,vec3(.105,.112,.15),.55*gown*(1.-brass));
cover=max(cover,.45*gown);
stone=mix(stone,mix(vec3(.50,.332,.17),vec3(.62,.44,.25),deep*.03),brass);
cover=max(cover,brass);
// The dark line on which everything stands.
float line=blur(seat(vec2(point.x,98.6)),vec2(.7)/gate)*exp(-deep*1.25);
stone*=1.-.9*line;
cover=max(cover,.9*line);
}
gl_FragColor.rgb=stone+gl_FragColor.rgb*(1.-cover);
gl_FragColor.a=max(gl_FragColor.a*(1.-smoothstep(-2.,3.,down)),cover);
}
}
        }
    `;
    // The letters are cast through: behind the face the same outline goes back towards one point in the depth.
const flankVs=axes+`
attribute vec3 point,normal;
attribute float letter;
uniform float back;
varying vec2 mark,way;
void main(){
vec4 state=pose[int(letter)];
vec3 p=move(point/48.,state,tilt(state));
mark=point.xy/48.;
way=normal.xy;
p.xy=mix(p.xy,vec2(307.,30.5),.021*back);
p.z=min(p.z,0.)-2.-9.*back;
gl_Position=project(p);
}
`;
// Each side faces its own way: what looks up takes the light of the star, what looks down only what the floor gives back.
// The file that dressed them ran along the edge, and the metal ends in the dark with an edge of its own.
const flankFs=`precision highp float;
${window.PolarisGL?.film||'#define filmLight(c) (c)'}
uniform float back;uniform vec2 star;uniform sampler2D leaf;
varying vec2 mark,way;
void main(){
vec2 n=way/max(length(way),.02);
float run=dot(mark,vec2(-n.y,n.x)),deep=1.-back;
vec3 sky=normalize(vec3((star.x-mark.x)*.0055,-.86,.3));
float lit=max(0.,dot(n,sky.xy)),floor_=max(0.,n.y);
float file=texture2D(leaf,vec2(run*.0021,back*.31+.13)).r-.5,age=texture2D(leaf,vec2(run*.011,back*.035)).g-.5;
vec3 c=vec3(.40,.258,.132)*(.40+1.15*lit*lit+.34*floor_*smoothstep(40.,100.,mark.y));
c*=1.+.34*file+.42*age;
c*=mix(.3,1.,pow(deep,.75))*mix(1.,.62,smoothstep(.12,.0,back));
c+=vec3(.36,.27,.16)*lit*exp(-abs(back-.2)*13.)*(.6+.8*file);
gl_FragColor=vec4(filmLight(c),1.);}`;
const particle=axes+`
        attribute vec4 origin;
        attribute vec4 shift;
        uniform float scale,time;
        varying vec4 sparkle;
        varying vec2 rotation;
        void main(){
            vec4 state=pose[int(origin.z)];
            float f=origin.w;
            vec3 p=move(vec3(origin.xy,.18),state,tilt(state));
            vec3 flake=p+shift.xyz;
            float angle=f*86.3+time*(3.8+f*3.12)+shift.z*.26;
            gl_Position=project(flake);
            float hot=pow(abs(sin(angle)),12.);
            gl_PointSize=clamp(scale*(.72+1.53*f+.72*hot)*max(.47,shift.w),1.5,26.);
            rotation=vec2(sin(angle*.51),cos(angle*.51));
            float brightness=.67+.19*cos(angle)+.39*hot;
            vec3 foil=mix(vec3(.966,.664,.262),vec3(1.,.971,.804),hot);
            if(abs(origin.z-3.)<.5) foil*=vec3(1.,.67,.53);
            float fade=1.-smoothstep(.427,.496,max(abs((flake.x-307.1)/gate.x),abs((flake.y-50.)/gate.y)));
            sparkle=vec4(foil*brightness,fade*shift.w*(.36+.64*hot));
        }
    `;
    const sparkle=`
        precision mediump float;
        varying vec4 sparkle;
        varying vec2 rotation;
        void main(){
            vec2 q=mat2(rotation.x,-rotation.y,rotation.y,rotation.x)*(gl_PointCoord-.5);
            float own=fract(rotation.x*17.31+rotation.y*9.73+sparkle.r*31.);
            float flake=1.-smoothstep(.08,.48,abs(q.x+q.y*(own-.5)*.7)*mix(1.15,3.1,own*own)+abs(q.y)*mix(.8,1.25,fract(own*7.)));
            float halo=exp(-dot(q,q)*11.76);
            float a=sparkle.a*(.89*flake+.21*halo);
            gl_FragColor=vec4(sparkle.rgb*a,a);
        }
    `;

    function decode(data){
        if(data.byteLength<36)throw Error('Incomplete lettering');
        const [points,length]=new Uint32Array(data,0,2);
        if(!points||points>65535||length%3||36+10*points+2*length!==data.byteLength)
            throw Error('Invalid lettering');
        const pivot=new Float32Array(data,8,7);
        const vertices=new Uint8Array(data,36,points*10);
        const faces=new Uint16Array(data,36+points*10,length);
        return {vertices,faces,pivot};
    }
    // Choose points on the actual castings, in proportion to the area
    // of each face. The same fleck always settles into the same stroke.
    function dust({vertices,faces},n,random){
        const data=new DataView(vertices.buffer,vertices.byteOffset);
        let sum=0;
        const triangles=[];
        const read=i=>data.getInt16(i,true)/48;
        for(let j=0;j<faces.length;j+=3) {
            const a=faces[j]*10,b=faces[j+1]*10,c=faces[j+2]*10;
            if(data.getInt16(a+4,true)||data.getInt16(b+4,true)||data.getInt16(c+4,true))continue;
            const x=read(a),y=read(a+2),u=read(b)-x,v=read(b+2)-y,i=read(c)-x,k=read(c+2)-y;
            sum+=Math.abs(u*k-v*i);
            triangles.push({x,y,u,v,i,k,sum,index:vertices[a+9]});
        }
        const source=new Float32Array(4*n);
        let j=0;
        for(let t=0;t<n;t++) {
            const at=(t+random())*sum/n;
            while(j+1<triangles.length&&triangles[j].sum<at)j++;
            const f=triangles[j];
            const r=Math.sqrt(random()),s=r*random();
            source.set([f.x+f.u*s+f.i*(r-s),f.y+f.v*s+f.k*(r-s),f.index,random()],4*t);
        }
        return source;
    }
    function flow(origin){
        const state=new Float32Array(origin.length);
        const velocity=new Float32Array(origin.length);
        let active=false;
        function advance(t,dt,beam,cursor){
            if(!active && cursor.lux<.002 && beam>772)return false;
            let moving=false;
            const steps=max(1,Math.ceil(dt*105)),h=dt/steps;
            for(let j=0;j<state.length;j+=4) {
                const seed=origin[j+3],x=origin[j],y=origin[j+1];
                const dx=x-cursor.x,dy=y-cursor.y,d=dx*dx+dy*dy;
                const local=d<7900&&seed>.66?cursor.lux*exp(-d/1615):0;
                const dist=beam-x-.34*y;
                const wave=Math.abs(dist)<86 && seed>.723?.39*exp(-.001*dist*dist):0;
                const lift=(local*(.56+.85*cursor.push)+wave);
                if(lift<.005 && !velocity[j+3])continue;
                const drag=9.6+4.7*seed,stiff=88.+87.*seed;
                const curl=seed*41.+t*(.85+1.7*seed);
                const wind=cos(curl+.08*dy);
                const ax=lift*(.68*dx-.39*dy+wind*8.1+cursor.vx*.018);
                const ay=lift*(.53*dy+.44*dx-13.-10.*seed+cursor.vy*.018);
                const az=lift*(3.8+18.*seed+5.4*sin(curl));
                let u=state[j],v=state[j+1],z=state[j+2];
                let a=velocity[j],b=velocity[j+1],c=velocity[j+2];
                for(let i=0;i<steps;i++){
                    a+=((ax-u)*stiff-a*drag-.005*a*Math.abs(a))*h;
                    b+=((ay-v)*stiff-b*drag-.005*b*Math.abs(b)+6.7*z)*h;
                    c+=((az-z)*stiff-c*drag-.003*c*Math.abs(c))*h;
                    u+=a*h;v+=b*h;z+=c*h;
                    if(z<0){z=0;c=Math.abs(c)*.17;}
                }
                const dist2=u*u+v*v+z*z;
                if(lift<.005 && dist2<.011 && a*a+b*b+c*c<3.1){
                    velocity.fill(0,j,j+4);state.fill(0,j,j+4);continue;
                }
                moving=true;
                state[j]=u;state[j+1]=v;state[j+2]=z;
                state[j+3]=smooth((dist2-.041)*.096);
                velocity[j]=a;velocity[j+1]=b;velocity[j+2]=c;velocity[j+3]=1;
            }
            active=moving;
            return moving;
        }
        return {advance,state};
    }

    async function sculpt(gl,casting){
        const {vertices,faces,pivot}=casting;
        const [gold,shade,blur,dots,flank]=await Promise.all([
            prepare(gl,vs,metal,'Polished brass'),
            prepare(gl,vs,'precision mediump float;void main(){gl_FragColor=vec4(1.);}','Cast shadow'),
            prepare(gl,`attribute vec2 pt;varying vec2 st;
                void main(){st=pt;gl_Position=vec4(2.*pt-1.,0.,1.);}`,penumbra,'Soft edge'),
            prepare(gl,particle,sparkle,'Gold leaf'),
pole?prepare(gl,flankVs,flankFs,'Sides of the letters'):null
]);
        const screen=mesh(gl,blur.object,new Float32Array(quad.flat()),{pt:2});
        const solid=gl.createBuffer(),index=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,solid);
        gl.bufferData(gl.ARRAY_BUFFER,vertices,gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,faces,gl.STATIC_DRAW);
        for(const p of [gold,shade,flank]){
if(!p)continue;
            p.surface=['point','normal','letter'].map(name=>gl.getAttribLocation(p.object,name));
        }
        let seed=571;
        function random(){seed=(Math.imul(1664525,seed)+1013904223)>>>0;return seed/4294967296;}
        const n=innerWidth<690?1428:3540;
        const origin=dust(casting,n,random);
        const motes=mesh(gl,dots.object,origin,{origin:4});
        const field=flow(origin);
        const shift=gl.getAttribLocation(dots.object,'shift');
        const velocity=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,velocity);
        gl.bufferData(gl.ARRAY_BUFFER,field.state.byteLength,gl.DYNAMIC_DRAW);
        const grit=new Uint8Array(256*256*4);
        for(let i=0;i<grit.length;i++)grit[i]=random()*256;
        gl.activeTexture(gl.TEXTURE0);
        gl.bindTexture(gl.TEXTURE_2D,gl.createTexture());
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,256,256,0,gl.RGBA,gl.UNSIGNED_BYTE,grit);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.generateMipmap(gl.TEXTURE_2D);
        // A smaller shadow camera gives the light a soft penumbra. It
        // follows the same geometry and never needs CPU pixel readback.
        const sw=pole?1708:854,sh=pole?460:230;
        gl.activeTexture(gl.TEXTURE1);
        const mask=gl.createTexture(),frame=gl.createFramebuffer();
        gl.bindTexture(gl.TEXTURE_2D,mask);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,sw,sh,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
        for(const side of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,side,gl.CLAMP_TO_EDGE);
        gl.bindFramebuffer(gl.FRAMEBUFFER,frame);
        gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,mask,0);
        // Whether this sheet can be drawn on is not asked: a plain picture of bytes always can, and the question alone holds the page up until the chip has done all its work.
        gl.useProgram(blur.object);
        gl.uniform1i(blur.u.mask,1);
        gl.uniform2f(blur.u.gate,span,height);
        gl.useProgram(gold.object);
        gl.uniform1i(gold.u.leaf,0);
        const pose=new Float32Array(28),momentum=new Float32Array(28);
        for(let i=0;i<7;i++)pose[4*i]=pivot[i];
        const bind=(object,u)=>{
            gl.useProgram(object);
            gl.uniform4fv(u.pose,pose);
            gl.uniform2f(u.gate,span,height);
        };
        function draw(p) {
            const [v,m,k]=p.surface;
            gl.bindBuffer(gl.ARRAY_BUFFER,solid);
            gl.vertexAttribPointer(v,3,gl.SHORT,false,10,0);gl.enableVertexAttribArray(v);
            if(m>=0){gl.vertexAttribPointer(m,3,gl.BYTE,true,10,6);gl.enableVertexAttribArray(m);}
            gl.vertexAttribPointer(k,1,gl.UNSIGNED_BYTE,false,10,9);gl.enableVertexAttribArray(k);
            gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
        }
        gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
        return (dt,t,cursor,beam)=>{
            let moving=false;
            function spring(k,target,rate){
                const x=pose[k]-target,v=momentum[k]+rate*x;
                const fade=exp(-rate*dt);
                pose[k]=target+(x+dt*v)*fade;
                momentum[k]=(momentum[k]-dt*v*rate)*fade;
                if(Math.abs(x)+Math.abs(momentum[k])>.00017)moving=true;
            }
            for(let i=0;i<7;i++){
                const j=i*4,dx=cursor.x-pivot[i],dy=cursor.y-50;
                const spot=cursor.lux*exp(-(dx*dx+.57*dy*dy)/5660.);
                const dist=beam-pivot[i]-17.;
                const wave=exp(-dist*dist/6440);
                const rate=10.6+.66*cos(i*1.25);
                spring(j+1,spot*dx*.0027+.034*wave,rate);
                spring(j+2,spot*dy*.0024-.021*wave,rate+.96);
                spring(j+3,spot*(5.38-2.18*cursor.push)+wave*1.59,rate-.37);
            }
            const lamp=u=>gl.uniform4f(u.lamp,cursor.x,cursor.y,cursor.lux,cursor.push);
            const width=gl.drawingBufferWidth,rows=gl.drawingBufferHeight;
            gl.disable(gl.BLEND);gl.disable(gl.DEPTH_TEST);
            gl.bindFramebuffer(gl.FRAMEBUFFER,frame);
            gl.viewport(0,0,sw,sh);
            gl.clear(gl.COLOR_BUFFER_BIT);
            bind(shade.object,shade.u);draw(shade);
            gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            gl.viewport(0,0,width,rows);
            gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
            gl.useProgram(blur.object);
            lamp(blur.u);gl.uniform2fv(blur.u.star,star);gl.uniform4fv(blur.u.robe,word.robe||[0,0,0,0]);gl.uniform1f(blur.u.cloth,word.robe?word.cloth||0:0);screen.bind();gl.drawArrays(gl.TRIANGLES,0,screen.count);
            gl.enable(gl.DEPTH_TEST);
            bind(gold.object,gold.u);
            lamp(gold.u);
            gl.uniform2f(gold.u.light,beam,sin(t*.62));
            gl.uniform1f(gold.u.time,t);
            gl.uniform1f(gold.u.filmReel,window.PolarisGL.reel());
            gl.uniform2fv(gold.u.star,star);
            draw(gold);
if(flank&&star[1]) {
bind(flank.object,flank.u);gl.uniform2fv(flank.u.star,star);gl.uniform1f(flank.u.filmReel,window.PolarisGL.reel());
for(let i=1;i<=18;i++){gl.uniform1f(flank.u.back,i/18);draw(flank);}
}
if(sparks&&field.advance(t,dt,beam,cursor)){
                moving=true;
                gl.enable(gl.BLEND);
                gl.depthMask(false);
                bind(dots.object,dots.u);
                gl.uniform1f(dots.u.time,t);
                gl.uniform1f(dots.u.scale,width/span);
                motes.bind();
                gl.bindBuffer(gl.ARRAY_BUFFER,velocity);
                gl.bufferSubData(gl.ARRAY_BUFFER,0,field.state);
                gl.vertexAttribPointer(shift,4,gl.FLOAT,false,16,0);gl.enableVertexAttribArray(shift);
                gl.drawArrays(gl.POINTS,0,n);
                gl.depthMask(true);
            }
            return moving;
        };
    }

    const cursor={x:307,y:50,lux:0,push:0,vx:0,vy:0};
    const lamp={x:307,y:50};
    // Where the pole star stands over the word, and whether there is one.
    const pole=document.querySelector('.night #close .polestar'),star=[307,0];
    let pointer=null,down=false,engaged=false,lastSeen=0;
    let tappedUntil=0;
    let active=false,near=false,pending=false,renderer=null,canvas,geometry;
    let retry=0,attempts=0,glints=[];
    // The vector follows the same path of light even while the mesh is in
    // flight or the device has no 3D context. Keep its original gold at rest.
    function glint() {
        glints.forEach(a=>a.cancel());
        glints=[];
        if(!active||renderer||quiet.matches||document.hidden)return;
        for(const beam of word.querySelectorAll('.foot-beam')) {
            if(!beam.animate)break;
            glints.push(beam.animate([{transform:'translateX(0px)'},{transform:'translateX(835px)'}],
                {duration:3700,easing:'ease-in-out'}));
        }
    }
    let dirty=true,portion=1,prior=0,age=0,frame=0,requested=0,ambient=0;
    const schedule=()=>{
        if(!frame && active && renderer && !document.hidden && !quiet.matches){
            clearTimeout(ambient);
            frame=requestAnimationFrame(animate);
        }
    };
    function target(now) {
        const box=word.getBoundingClientRect();
        if(!box.width)return;
        const p=pointer;
        const x=p?(p.x-box.left)*w/box.width-1:cursor.x;
        const y=p?(p.y-box.top)*h/box.height-3:cursor.y;
        engaged=!!p && x>-14 && x<w+14 && y>-9 && y<h+9;
        if(!engaged)return;
        if(cursor.lux<.015||now-lastSeen>820&&cursor.lux<.12) {
            cursor.x=x;cursor.y=y;
            cursor.vx=cursor.vy=0;
        }
        lamp.x=x;lamp.y=y;lastSeen=now;
    }
    function animate(now){
        frame=0;
        if(!active||quiet.matches||document.hidden||!renderer)return;
        const share=window.PolarisGL.share();
        if(dirty||share!==portion){
            portion=share;
            const bounds=canvas.getBoundingClientRect();
            // The letters are the last thing on the page. They stay sharp.
            const full=min(2.5,devicePixelRatio,3600/max(1,bounds.width));
            const density=max(share*full,min(1.6,full));
            const x=max(1,Math.round(bounds.width*density)),y=max(1,Math.round(bounds.height*density));
            if(canvas.width!==x||canvas.height!==y){canvas.width=x;canvas.height=y;}
            if(pole) {
                const over=pole.getBoundingClientRect();
                star[0]=(over.left+over.width/2-bounds.left)*span/max(1,bounds.width)-w*padX;
                star[1]=over.width?1:0;
            }
            dirty=false;
        }
        const dt=prior?min(.077,max(.001,(now-prior)*.001)):.016;
        prior=now;
        if(tappedUntil&&now>=tappedUntil&&!down)release();
        if(requested){target(now);requested=0;}
        // Keep the reflected pool of light travelling through the strokes
        // between pointer samples, even when crossing the whole word fast.
        const follow=1-exp(-24*dt);
        const dx=(lamp.x-cursor.x)*follow,dy=(lamp.y-cursor.y)*follow;
        cursor.x+=dx;cursor.y+=dy;
        const decay=1-exp(-18*dt);
        cursor.vx+=(max(-915,min(915,dx/dt))-cursor.vx)*decay;
        cursor.vy+=(max(-525,min(525,dy/dt))-cursor.vy)*decay;
        const focus=Number(engaged);
        cursor.lux+=(focus-cursor.lux)*(1-exp(-dt*(engaged?10.6:4.72)));
        cursor.push+=(Number((down||now<tappedUntil-110)&&engaged)-cursor.push)*(1-exp(-dt*12.));
        age+=dt;
        const sweep=-145+1043*smooth(age/3.73);
        const moving=renderer(dt,now*.001,cursor,sweep);
        if(!word.classList.contains('dusty')) {
            word.classList.add('dusty');
            glint();
        }
        if(moving||age<3.84||engaged||cursor.lux>.003)schedule();
        else ambient=setTimeout(schedule,94);
    }
    async function initialize(){
        if(pending||renderer||!near||quiet.matches||document.hidden||location.protocol==='file:')return;
        pending=true;
        try {
            if(!geometry){
                const res=await fetch('/cathedral/letters.bin',{priority:active?'high':'auto'});
                if(!res.ok)throw Error('Letter shapes unavailable');
                geometry=decode(await res.arrayBuffer());
            }
            if(!canvas){
                canvas=document.createElement('canvas');
                canvas.className='foot-dust';
                canvas.setAttribute('aria-hidden','true');
                canvas.addEventListener('webglcontextlost',event=>{
                    event.preventDefault();
                    renderer=null;
                    word.classList.remove('dusty');
                    glint();
                });
                canvas.addEventListener('webglcontextrestored',initialize);
                canvas.width=canvas.height=1;
                word.appendChild(canvas);
            }
            await window.PolarisGL.lull?.();
            const gl=window.PolarisGL.context(canvas,{antialias:true,alpha:true,depth:true});
            if(!gl)throw Error('Waiting for a drawing context');
            if(gl.isContextLost())return;
            const made=await sculpt(gl,geometry);
            if(gl.isContextLost())return;
            renderer=made;
            attempts=0;
            dirty=true;
            schedule();
        }catch(error){
            console.warn('Using the vector lettering.',error);
            if(active&&!document.hidden&&!quiet.matches&&attempts<2) {
                retry=setTimeout(initialize,450*2**attempts++);
            }
        }finally{pending=false;}
    }
    function refresh(){
        clearTimeout(retry);
        if(!near || !active || quiet.matches || document.hidden){
            if(frame)cancelAnimationFrame(frame);
            frame=prior=0;
            clearTimeout(ambient);
            pointer=null;down=engaged=false;tappedUntil=0;
            if(quiet.matches)word.classList.remove('dusty');
        }
        glint();
        if(!renderer)initialize();
        else schedule();
    }
    // Fetch ahead of the closing shot. A direct jump to the credits must
    // also work while the shared background work queue is waiting for idle.
    if('IntersectionObserver' in window) {
        const ahead=new IntersectionObserver(entries=>{
            if(!entries.some(e=>e.isIntersecting))return;
            ahead.disconnect();
            near=true;
            initialize();
        },{rootMargin:Math.round(innerHeight*2.6)+'px 0px'});
        ahead.observe(word);
    }
    // The home page asks for them in its own order (passage.js).
    window.polarisWord={prime(){near=true;return initialize();}};
    window.PolarisGL.observe(word,on=>{
        active=on;
        if(on)near=true;
        refresh();
    });
    window.PolarisGL.leave([word],()=>{
        if(!renderer) return;
        word.classList.remove('dusty');
        canvas.width=canvas.height=1;
        dirty=true;
        age=0;
    });
    function reflow(){dirty=true;requested=1;schedule();}
    if(window.ResizeObserver)new ResizeObserver(reflow).observe(word);
    window.addEventListener('resize',reflow);
    quiet.addEventListener('change',refresh);
    function move(e){
        if(!e.isPrimary||quiet.matches)return;
        if(!renderer&&active&&(e.type==='pointerenter'||e.type==='pointerdown'))glint();
        pointer={x:e.clientX,y:e.clientY};
        requested=1;
        schedule();
    }
    function release(){pointer=null;down=engaged=false;tappedUntil=0;schedule();}
    word.addEventListener('pointermove',move,{passive:true});
    word.addEventListener('pointerenter',move,{passive:true});
    word.addEventListener('pointerdown',e=>{
        if(!e.isPrimary||quiet.matches)return;
        down=true;
        tappedUntil=e.pointerType==='touch'?performance.now()+290:0;
        move(e);
    },{passive:true});
    word.addEventListener('pointerup',e=>{
        down=false;
        if(!e.isPrimary)return;
        if(e.pointerType==='touch'&&performance.now()>=tappedUntil)release();
        else move(e);
    },{passive:true});
    word.addEventListener('pointerleave',e=>{
        if(e.isPrimary&&(e.pointerType!=='touch'||performance.now()>=tappedUntil))release();
    });
    word.addEventListener('pointercancel',release);
    window.addEventListener('blur',release);
    document.addEventListener('scroll',()=>{if(engaged){requested=1;schedule();}},{passive:true});
})();
