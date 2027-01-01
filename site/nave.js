// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const room=document.querySelector('.hero .shot');
    const print=room?.querySelector('.print');
    const motion=matchMedia('(prefers-reduced-motion: reduce)');
    if (!print || !window.PolarisGL || location.protocol==='file:') return;
    const {prepare:link,texture,mesh}=window.PolarisGL;
    const clamp=v=>Math.min(1,Math.max(0,v));
    const smooth=u=>clamp(u)**2*(3-2*clamp(u));
    // Pier centers and half-widths in the photograph. Each arcade is one
    // plane running down the hall, with a shallow swell for every pier. The
    // swell depends on the distance from the aisle only. A step in height
    // here would shear a flame from its candle as the camera comes in.
    // Work in inverse depth to keep the straight joints of the flagstones
    // on one perspective plane.
    const piers=[[671,139],[395,57],[289,38],[222,28],[181,19],[140,15]];
    function depth(u,v) {
        const x=Math.abs(u-836);
        const floor=(v-610)/331;
        const vault=(610-v)/2150;
        let side=x/945;
        for(const [center,radius] of piers) {
            const d=(x-center)/(radius*1.5);
            if(Math.abs(d)<1)side+=(1-d*d)**2*radius*.3/945;
        }
        return 530/Math.max(.114,side,vault,floor);
    }
    function vault() {
        const cols=228,rows=138;
        const list=new Float32Array(3*(rows+1)*(cols+1));
        const faces=new Uint16Array(6*cols*rows);
        let k=0;
        for (let j=0;j<=rows;j++) {
            const v=j<=96?j*10:960+(j-96)*15;
            for (let i=0;i<=cols;i++) {
                const u=1672*i/cols;
                const p=j*(cols+1)+i;
                list[p*3]=u; list[p*3+1]=v; list[p*3+2]=depth(u,v);
                if(i===cols||j===rows)continue;
                faces[k++]=p;faces[k++]=p+1;faces[k++]=p+cols+1;
                faces[k++]=p+cols+1;faces[k++]=p+1;faces[k++]=p+cols+2;
            }
        }
        return {list,faces};
    }
    // Each hot patch is addressed in the source photograph, before the
    // perspective divide. Its base and its reflection stay in register at
    // every camera position. No second flame is superimposed on a candle.
    // Every flame is rooted at its wick and sways in proportion to its size,
    // so the wax under it stands still.
    function wickMap(gl) {
        const w=1672,h=941;
        const lamps=[
            [199,615,18],[222,647,14],[246,670,12],[434,637,8],[441,622,9],
            [447,634,8],[456,645,7],[488,453,8],[500,459,6],[516,447,9],[523,460,6],[535,461,6],[543,456,8],
            [617,629,7],[621,621,8],[625,627,6],[629,633,7],
            [681,540,5],[686,542,5],[690,544,5],[694,535,6],[698,544,5],[702,542,5],[707,540,5],
            [713,623,5],[716,620,5],[720,627,5],[1498,614,18],[1521,656,13],[1476,647,14],
            [1132,456,8],[1140,461,6],[1152,460,6],[1160,447,9],[1176,458,6],[1187,454,8],
            [1223,644,7],[1233,636,8],[1240,622,9],[1248,638,8],
            [1046,633,7],[1050,627,6],[1054,621,8],[1058,629,7],
            [967,540,5],[972,542,5],[976,544,5],[981,535,6],[986,544,5],[990,542,5],[995,540,5],
            [955,627,5],[959,620,5],[963,623,5],
            [793,580,5],[805,584,5],[812,583,5],[819,582,5],[825,580,5],
            [853,580,5],[859,582,5],[866,583,5],[873,584,5],[885,580,5]
        ];
        const data=new Uint8Array(w*h*3);
        for (const [x,y,size] of lamps) {
            for (let v=y-size*2;v<y+size;v++) {
                for (let u=x-size;u<=x+size;u++) {
                    const a=(y-v)/size;
                    const r=Math.hypot((x-u)/size*1.86,a-.48);
                    const gain=Math.max(0,1-r*r);
                    const idx=3*(v*w+u);
                    if (data[idx]>=255*gain) continue;
                    data[idx]=255*gain;
                    data[idx+1]=(x*47)%255;
                    data[idx+2]=255*size/18*smooth(a/.6);
                }
            }
        }
        gl.activeTexture(gl.TEXTURE1);
        const layer=gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D,layer);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGB,w,h,0,gl.RGB,gl.UNSIGNED_BYTE,data);
        return layer;
    }
    const optics=`
        uniform vec3 eye, sensor;
        uniform vec3 pitch;
        vec4 project(vec3 position) {
            vec3 ray=position-eye;
            float c=cos(pitch.x),s=sin(pitch.x);
            ray.yz=mat2(c,-s,s,c)*ray.yz;
            vec2 screen=mat2(1.,pitch.z,-pitch.z,1.)*ray.xy*sensor.z+vec2(0.,pitch.y)*ray.z;
            return vec4(screen*vec2(2.,-2.)/sensor.xy,0.,ray.z);
        }
    `;
    const vs=optics+`
        attribute vec3 vertex;
        varying vec2 point;
        varying vec3 place;
        void main(){
            point=vertex.xy;
            place=vec3((point-vec2(836.,610.))*vertex.z/1060.,vertex.z);
            gl_Position=project(place);
        }
    `;
    // A travelling gust reaches the two ranks of candles at different
    // times. Use the same wave on the dust, flame and its reflected light.
    const draft=`
        uniform vec4 breeze;
        float draught(vec3 p) {
            float delay=(p.z+abs(p.x)*.28)/581.+max(0.,142.-p.y)*.0016;
            float t=breeze.x-delay-.094*step(0.,p.x);
            float front=smoothstep(.24,.82,t)*(1.-smoothstep(.82,2.3,t));
            float tail=smoothstep(1.12,1.89,t)*(1.-smoothstep(1.89,3.46,t));
            return (front-.32*tail)*exp(-.00057*p.z);
        }
        float beamAt(vec2 p){
            return exp(-abs(p.x-.66*p.y-284.)*.005)*(1.-smoothstep(245.,718.,p.y));
        }
    `;
    const fs=`
        precision highp float;
        ${window.PolarisGL.lightResponse}
        ${draft}
        uniform sampler2D church, flameMask, stamping, grit, altar;
        uniform float detailed;
        uniform vec4 card;
        uniform mat3 basis;
        uniform vec3 plate;
        uniform float presence;
        uniform vec3 reach;
        uniform float time, arrival, exposure;
        // What the light that travels does here. torch is the spark, w its strength. blaze: how far out from
        // its middle the window burns, how strongly, and how dark the hall is without them.
        uniform sampler2D rosette,petals;
        uniform vec4 torch;
        uniform vec3 blaze;
// How far the glass has melted into light.
uniform float melt;
        varying vec2 point;
        varying vec3 place;
        const vec3 PANE=vec3(9.,-1075.,3830.);
        const float SPAN=390.;
        // Pane after pane, from the middle outwards, each a little before or after its neighbors.
        float kindled(vec2 q) {
            float r=length(q),ring=floor(r*4.6),leaf=floor(atan(q.y,q.x)*1.90986*(ring<2.?1.:2.)+.5);
            float own=fract(sin(dot(vec2(ring,leaf),vec2(12.9898,78.233)))*43758.5453);
            float since=blaze.x-r-.2*own;
            return smoothstep(0.,.13,since)*(1.+1.1*exp(-9.*max(0.,since)));
        }
        // The window thrown down the nave, as the sun would throw it.
        vec3 thrown(vec3 at) {
            float run=PANE.z-at.z;
            vec2 q=(at.xy-PANE.xy-vec2(0.,.47*run))/(SPAN*(1.+run*.00016));
            float r=length(q);
            if(r>1.) return vec3(0.);
            return texture2D(petals,q*.5+.5).rgb*(1.-smoothstep(.84,1.,r))*smoothstep(0.,.35,blaze.x-r);
        }
        const vec3 amber=vec3(1.,.537,.225);
        float pulse(float seed) {
            return .49*sin(7.26*time+seed)+.28*sin(11.64*time+seed*.79)+.19*sin(17.2*time+.37*seed);
        }
        // Hollows in the wet stone, laid out on the floor itself. They
        // soften with distance, so no pattern can form between the joints.
        float hollows() {
            vec2 slab=place.xz/512.;
            float broad=texture2D(grit,slab/vec2(17.,41.)).r;
            float fine=texture2D(grit,slab/vec2(6.7,14.3)).g;
            float grain=texture2D(grit,slab/vec2(2.3,4.9)).b;
            return 1.55*(broad-.5)+1.15*(fine-.5)+.62*(grain-.5);
        }
        // Reflection of each bank in the aisle. Trace backwards from a
        // virtual light below the flags to the eye. Broaden the image in
        // the direction of the joints where the wet stone is less even.
        uniform vec3 eye;
        float gilding(vec3 lamp,vec2 waviness,float rough) {
            float t=(165.5-eye.y)/(331.-lamp.y-eye.y);
            vec2 q=mix(eye.xz,lamp.xz,t);
            vec2 rad=vec2(10.+rough*28.,87.+rough*191.);
            vec2 offset=(place.xz-q+waviness)/rad;
            return 1./(1.+dot(offset,offset)*1.53);
        }
        vec3 flagstones(vec3 color,vec3 stone,float cut,float wet,float lamp,float draft) {
            if(wet<.001)return color;
            float side=sign(point.x-836.);
            float rough=1.-smoothstep(.025,.29,stone.g);
            vec2 warp=vec2(cut*4.8,(cut+2.3*stone.g)*27.);
            float fleck=gilding(vec3(side*445.,5.8,734.),warp,rough)
                +.7*gilding(vec3(side*453.,30.,1198.),warp,rough)
                +.5*gilding(vec3(side*457.,35.,2307.),warp,rough);
            float clear=clamp(.67+.21*cut-.35*rough,.19,1.);
            float sparkle=fleck*clear*(.118+.055*lamp-.04*draft);
            // Light from the snow beyond the two doors spills into the
            // aisle in proportion to the actual projected gap of each
            // leaf. Deep in the room it falls below the candlelight.
            float x=place.x-.196*(place.z-113.);
            float spread=51.+.134*place.z;
            float left=-61.*(1.-cos(breeze.y)),right=61.*(1.-cos(breeze.z));
            float through=smoothstep(left-spread,left+spread,x)-
                          smoothstep(right-spread,right+spread,x);
            float sky=through*exp(-place.z*.0027)*(.73+.38*clear);
            return color+wet*(amber*sparkle+vec3(.062,.123,.22)*sky);
        }
        // Continue the measured joints out to the threshold. Across the
        // join the camera sees a single horizontal plane, y=165.5 cm.
        // Grain, wear, snow from the porch and broken reflections all
        // have independent coordinates on the surface of the slabs.
        vec3 paving(vec2 p){
            vec2 uv=p/512.;
            vec4 fleck=texture2D(grit,uv*2.51);
            vec4 scratch=texture2D(grit,uv*vec2(.34,1.03));
            vec4 salt=texture2D(grit,uv*.46+scratch.xy*.0017);
            vec4 frost=texture2D(grit,uv*.138);
            float z=614.7-p.y;
            float course=floor(z/95.);
            float since=mod(z,95.);
            float stride=mod(course,2.)>.5?201.:162.;
            float u=mod(p.x+(stride>190.?126.:54.),stride);
            float wideJoint=min(u,stride-u);
            float gap=min(min(wideJoint,abs(p.x-5.23)),min(since,95.-since));
            gap+=.41*(fleck.g-.5)+.53*(scratch.r-.5)+.29*(salt.b-.5);
            float wear=exp(-max(0.,gap)*.59);
            float opening=smoothstep(.06,.89,gap);
            float surface=.32*frost.y+.24*scratch.y+.31*salt.x+.13*fleck.y;
            float flint=.32*(fleck.w-.5)+.39*(scratch.z-.5)+.29*(salt.w-.5);
            vec3 stone=vec3(.115,.118,.132)*(.63+.91*surface)+.089*flint;
            float ice=.36*frost.x+.31*frost.z+.212*scratch.r+.11*salt.b+.067*fleck.x;
            ice+=.081*wear+.094*smoothstep(36.,223.,abs(p.x))+.082*smoothstep(55.,329.,z);
            vec3 snow=vec3(.235,.284,.386)*(.42+.53*frost.w+.54*salt.y+.29*fleck.r);
            float cover=smoothstep(.714,.808,ice);
            float side=abs(p.x+2.5*flint);
            float reflection=exp(-.0017*pow(abs(side-131.+5.*frost.w),2.))
                           +.71*exp(-.0028*pow(abs(side-229.+5.*frost.w),2.))
                           +.43*exp(-.002*side*side);
            float ripple=clamp(.25+.6*scratch.b+flint-.36*salt.z,.04,.91);
            stone+=amber*reflection*ripple*.48;
            stone*=.49+.51*opening;
            stone+=vec3(.087,.092,.107)*wear*opening*scratch.y;
            return mix(stone,snow,cover);
        }
        // The card over the wet flags. It keeps the candles off the stone right
        // under it, and below that lies its mirror image, sharp at the card
        // and looser with every step away, drawn out toward the eye as on any
        // stone that is wet and not quite flat. All samples come from the
        // shared die, including the reverse face.
        vec3 reflected(vec3 color,vec3 stone,float cut,float wet) {
            if(presence<.001 || wet<.01) return color;
            vec2 screen=vec2(gl_FragCoord.x,plate.y-gl_FragCoord.y)/plate.x;
            vec2 offset=(screen-card.xy)/card.z;
            if(abs(offset.x)>96. || offset.y<0.) return color;
            float rise=-.5*card.w;
            vec2 under=(offset-vec2(0.,rise+reach.z))/vec2(47.,8.4);
            color*=1.-(reach.x>2.?.8:.66)*wet*presence*exp(-dot(under,under));
            float away=max(0.,offset.y-rise);
            // The near edge lies just under the card. Below it the image is drawn
            // together, so all of it stands on the open floor.
            offset.y=rise+away*reach.x;
            away*=reach.x;
            float haze=2.2+.1*away;
            // Broad, slow hollows bend it. Grain here would only shred it.
            float swell=texture2D(grit,place.xz/512./vec2(15.,37.)).r-.5;
            float ripple=1.7*swell+.24*sin(time*.97+5.*swell);
            offset+=vec2(.34,.8)*ripple*(.6+.03*away);
            vec3 eye=vec3(0.,card.w,246.);
            vec3 ray=vec3(offset,-246.);
            float slope=dot(ray,basis[2]);
            if(abs(slope)<4.) return color;
            float dir=slope<0.?1.:-1.;
            float k=(dir*.38-dot(eye,basis[2]))/slope;
            if(k<.67 || k>1.39) return color;
            vec3 p=(eye+k*ray)*basis;
            vec2 d=abs(p.xy)-vec2(39.6,23.79);
            float sdf=length(max(d,0.))+min(max(d.x,d.y),0.)-3.2;
            if(sdf>haze) return color;
            vec2 text=vec2(.5+dir*p.x/85.6,.5-p.y/53.98);
            float foil=0.,draw=.0048*haze,blur=2.6+.052*away;
            for(int i=-2;i<3;i++) {
                float row=clamp(text.y+float(i)*draw,.004,.996);
                foil+=texture2D(stamping,vec2(text.x,.5*row+(dir>0.?0.:.5)),blur).a*(i==0?.3:abs(float(i))<1.5?.22:.13);
            }
            // Its near edge carries the candles, most of them on the right, and is
            // broken only by the joints between the flags.
            float near=smoothstep(-3.,3.,d.y-d.x)*step(p.y,0.);
            float rim=exp(-abs(sdf+.8)/(.9+.09*away))*mix(.38,mix(.4,1.05,smoothstep(-40.,40.,offset.x)),near);
            vec2 chip=abs(p.xy-vec2(-27.8,2.98))-vec2(6.3,5.);
            float contact=dir>0.?1.-smoothstep(-.6*haze,.6*haze,max(chip.x,chip.y)):0.;
            float light=clamp(.24+4.6*stone.g+.1*cut,.26,1.);
            float edge=1.-smoothstep(-haze,haze,sdf);
            float strength=wet*presence*exp(-.011*away)*smoothstep(4.,19.,abs(slope))*
                smoothstep(.67,.8,k)*(1.-smoothstep(1.17,1.39,k));
            float gold=max(0.,foil-.035)*5.+reach.y*rim*2.1*edge+contact*.42;
            return mix(color,color*.36+vec3(.011,.013,.018),edge*strength)+vec3(1.,.62,.27)*(1.-exp(-strength*light*gold));
        }
        void main(){
            vec2 uv=point/vec2(1672.,941.);
            float extra=max(0.,point.y-940.);
            vec3 hot=texture2D(flameMask,uv).rgb;
            float pulseLight=pulse(6.28*hot.g);
            float draft=0.;
            if(breeze.x<10.) draft=draught(place);
            float wind=sin(time*2.36+point.x*.009)+.45*pulseLight;
            float deflection=draft*sign(place.x)*(.00158+.00067*pulseLight);
            uv+=vec2(.00052*wind-deflection,.00108*pulseLight-.00131*abs(draft))*hot.r*hot.b;
            vec3 source=texture2D(church,uv).rgb;
            // The far altar is smaller than the photograph can hold. Lay a
            // closer print of it over the same place, feathered at the edge.
            vec2 close=(uv*vec2(1672.,941.)-vec2(770.,548.))/vec2(140.,96.);
            vec2 margin=smoothstep(0.,.07,close)*(1.-smoothstep(.93,1.,close));
            float nearer=detailed*margin.x*margin.y;
            if(nearer>0.) source=mix(source,texture2D(altar,close).rgb,nearer);
            vec2 d=vec2(.7/1672.,.42/941.);
            vec3 low=.25*(texture2D(church,uv+d).rgb+texture2D(church,uv-d).rgb+
                     texture2D(church,uv+vec2(-d.x,d.y)).rgb+texture2D(church,uv+vec2(d.x,-d.y)).rgb);
            vec3 stone=source+(source-low)*.42*(1.-nearer);
            if(point.y>903.) {
                vec3 nearStone=paving(place.xz);
                float blend=smoothstep(903.,940.,point.y);
                stone=mix(stone,nearStone,blend);
                source=mix(source,nearStone,blend);
                hot*=1.-blend;
            }
            float side=abs(point.x-836.);
            float bank=sign(point.x-836.);
            float heat=smoothstep(.029,.58,stone.r-stone.b);
            float lamp=pulse(bank*mix(7.,12.,smoothstep(190.,286.,side))+21.*bank*smoothstep(446.,572.,side));
            float floorReflection=smoothstep(630.,815.,point.y);
            float flicker=.144*lamp+.034*sin(time*3.44+point.y*.024+side*.012)-.16*draft;
            float shimmer = heat*flicker*(.76+.38*floorReflection);
            vec3 color=stone*vec3(.93,.92,.918)+amber*shimmer*.53;
            float burnt=smoothstep(.31,.94,source.r)*heat;
            color*=1.-.16*burnt;
            color+=amber*hot.r*(.081+.144*pulseLight-.14*draft);
            color*=1.-.054*floorReflection;
            // Only the floor is wet. The benches and piers stand clear of it.
            float flags=smoothstep(642.,717.,point.y)*
                smoothstep(-.015,.075,(point.y-610.)/331.-side/945.);
            // The card is wide enough to reach the feet of the piers, so its
            // image follows their line, and that of the two near benches.
            float aisle=min(470.,230.+4.4*max(0.,point.y-650.))+2.7*max(0.,point.y-782.);
            float clear=smoothstep(646.,690.,point.y)*smoothstep(-4.,42.,aisle-side);
            float cut=max(flags,clear)>0.?hollows():0.;
            color=flagstones(color,stone,cut,flags,lamp,draft);
            color=reflected(color,low,cut,clear);
            vec2 delta=point-vec2(837.,316.);
            float crown=exp(-dot(delta,delta)/43600.);
            color+=amber*crown*(.012+.008*sin(time*1.17));
            // Haze from the high left clerestory, interrupted by the ribs.
            float beam=point.x-.66*point.y;
            float g=sin(.046*beam+sin(time*.23))+cos(.0134*beam+time*.19);
            float shaft=beamAt(point);
            color+=vec3(.069,.123,.197)*shaft*(.405+.136*g);
            float hall=smoothstep(.0,1.,arrival);
            float shadow=(1.-smoothstep(hall*1027.,hall*1027.+214.,side))*.49+.51;
            color*=shadow*exposure*(1.-.69*smoothstep(0.,312.,extra));
            if(blaze.z>.001) {
                color*=mix(1.,.2,blaze.z);
                vec3 stuff=.012+1.25*low*vec3(1.,.93,.84);
                if(torch.w>.001) {
                    vec3 away=place-torch.xyz;
                    float wide=190.+.13*torch.z;
                    color+=stuff*vec3(1.,.69,.4)*torch.w/(1.+dot(away,away)/(wide*wide));
                }
                if(blaze.y>.001) {
                    vec2 q=(point-vec2(838.5,312.5))/108.;
                    float r=length(q);
                    vec3 mean=vec3(1.,.55,.24);
                    float full=smoothstep(0.,1.15,blaze.x);
                    // The glass itself, and the air in front of it.
                    if(r<1.) color+=texture2D(rosette,q*.5+.5).rgb*kindled(q)*blaze.y*1.5*(1.-melt);
                    color+=mean*blaze.y*full*(.15*exp(-2.6*max(0.,r-.55))+.05*exp(-.75*r));
                    // The stone around it takes its light, less with every pier.
                    vec3 gap=PANE-place;
                    color+=stuff*mean*blaze.y*full*1.5/(1.+dot(gap,gap)/2.6e6);
                    // Its image lies on the wet floor and on the feet of the piers.
                    vec3 image=thrown(place);
                    color+=image*blaze.y*mix(.4+4.*dot(low,vec3(.4)),1.+.6*clamp(cut,-1.,1.)+3.6*dot(low,vec3(.33)),flags);
                    vec3 ray=place-eye;
                    if(flags>.001) {
                        // Wet stone gives the window back as long streaks.
                        vec2 back=(place.xy+vec2(ray.x,-ray.y)*(PANE.z-place.z)/ray.z-PANE.xy)/SPAN;
                        back.x+=.05*cut;
                        vec3 streak=vec3(0.);
                        for(int i=0;i<6;i++) {
                            float at=-.75+.3*float(i),off=(back.y-at)*.36;
                            streak+=texture2D(petals,clamp(vec2(back.x,at)*.5+.5,0.,1.)).rgb*exp(-off*off);
                        }
                        color+=streak*full*blaze.y*flags*(.12+.07*clamp(cut,-1.,1.))*(1.-smoothstep(.8,1.05,abs(back.x)));
                    }
                    // And in between it stands in the dust.
                    vec3 air=vec3(0.);
                    float grain=fract(52.9829189*fract(dot(gl_FragCoord.xy,vec2(.06711056,.00583715))));
                    for(int i=0;i<14;i++) air+=thrown(eye+ray*(float(i)+grain)/14.);
                    float drift=.8+.2*sin(.011*point.x-.007*point.y+.35*time);
                    color+=air/14.*blaze.y*2.1*drift*smoothstep(250.,1500.,place.z);
                }
            }
            // At last the glass is only light. Its drawing goes first, then its edge, and what is left has neither.
  if(melt>.001) {
    vec2 q=(point-vec2(838.5,312.5))/108.;
    float r=length(q),open=melt*melt*(3.-2.*melt);
    vec3 light=vec3(1.,.56,.27)*(.72*exp(-1.15*r*r)+.42*exp(-.36*r*r)+.14*exp(-.07*r*r));
    float over=open*exp(-.8*r*r);
    color=mix(color,light*blaze.y,over)+light*blaze.y*open*(1.-over)*.75;
  }
  gl_FragColor=vec4(finishLight(color),1.);
}
    `;
    const dustVS=optics+draft+`
        attribute vec4 mote;
        uniform float time, size, presence;
        uniform vec4 card;
        uniform mat3 basis;
        varying vec4 light;
        void main(){
            // Distribute particles between the lens and the first four
            // arches. The floor, not the viewport, ends the fall.
            float z=211.+1780.*mote.z*mote.z,seed=mote.w*63.;
            float height=min(z*.83,752.)+151.;
            float f=fract(mote.y+(1.91+3.81*mote.w)*time/height);
            vec3 p=vec3((mote.x-.5)*min(797.,1.73*z),151.-height*(1.-f),z);
            float wave=time*.392+p.z*.009+seed;
            float gust=draught(p);
            float vortex=.013*p.x+.019*p.y+wave;
            p+=vec3(14.*sin(wave)+7.*cos(vortex),5.*cos(wave*.6),14.*sin(vortex*.67));
            p+=gust*vec3(51.*sin(vortex),-21.-19.*cos(vortex),87.+29.*cos(wave));
            vec4 ray=project(p);
            // The turning card entrains the nearest flecks only. Use
            // its projected axes and angular position in this camera.
            if (presence>.001 && ray.w<510.) {
                vec2 screen=vec2(.5*sensor.x,.5*sensor.y)/sensor.x+ray.xy/ray.w*vec2(.5,-.5*sensor.y/sensor.x);
                vec2 q=(screen-card.xy)/max(.001,card.z*51.);
                float zone=presence*(1.-smoothstep(185.,510.,ray.w))*exp(-dot(q,q)*.54);
                vec2 slip=vec2(-q.y,q.x)*(.7+basis[2].x)+vec2(basis[0].z,-basis[1].z);
                p.xy+=zone*slip*34.;
            }
            gl_Position=project(p);
            vec2 photo=vec2(836.,610.)+1060.*p.xy/p.z;
            float beam=beamAt(photo);
            float aperture=sin(breeze.y)+sin(breeze.z);
            float cold=aperture*exp(-abs(p.x-.12*p.z)*.008-p.z*.0021);
            float turn=.64+.36*sin(time*(1.19+mote.z)+17.*mote.x+gust*2.);
            float fade=smoothstep(0.,.09,f)*(1.-smoothstep(.93,1.,f))*smoothstep(38.,96.,gl_Position.w);
            float airy=1.-smoothstep(145.,863.,gl_Position.w);
            float flux=(.051+.375*beam+.28*cold)*turn*fade;
            vec3 tint=mix(vec3(1.,.769,.501),vec3(.693,.817,1.),clamp(beam+.56*cold,0.,1.));
            light=vec4(tint,flux*(.51+.61*mote.w)/(1.+airy*1.49));
            gl_PointSize=size*(1.48+3.*mote.w+airy*(1.7+3.94*mote.w));
        }
    `;
    const dustFS=`
        precision mediump float;
        varying vec4 light;
        void main() {
            float r=length(gl_PointCoord-.5);
            gl_FragColor=vec4(light.rgb,light.a*exp(-20.*r*r));
        }
    `;
    // The rose window as a light of its own: only its glass, in the colors it has against the day. Its middle
    // and its radius are measured on the photograph.
    const ROSE=[838.5,312.5,108];
    const glow=window.polarisHall={rose:null,front:0,burn:0,dusk:0,melt:0,torch:null,push:0,at:null,live:false};
    function glaze(image) {
        const size=256,sheet=document.createElement('canvas'),[x,y,r]=ROSE;
        sheet.width=sheet.height=size;
        const pen=sheet.getContext('2d',{willReadFrequently:true});
        pen.imageSmoothingQuality='high';
        pen.drawImage(image,x-r,y-r,2*r,2*r,0,0,size,size);
        const patch=pen.getImageData(0,0,size,size),d=patch.data;
        const step=(a,b,v)=>{v=Math.min(1,Math.max(0,(v-a)/(b-a)));return v*v*(3-2*v);};
        for(let i=0;i<d.length;i+=4) {
            const n=i/4,px=(n%size-127.5)/128,py=((n/size|0)-127.5)/128,far=Math.hypot(px,py);
            const hi=Math.max(d[i],d[i+1],d[i+2],1),lo=Math.min(d[i],d[i+1],d[i+2]),sat=(hi-lo)/hi;
            const glass=step(.13,.42,hi/255)*step(.3,.62,sat)*(1-step(.9,.96,far));
            const body=glass*(.42+.58*Math.min(1,hi/175));
            // Gold in the petals. Further out ruby and sapphire take turns, as such windows are glazed.
            const leaf=Math.round(Math.atan2(py,px)*12/Math.PI),outer=step(.5,.62,far),blue=outer*(leaf&1?step(.6,.72,far):0),red=outer*(1-blue);
            const tint=[1-.62*blue,1-.34*blue-.5*red,1+2.6*blue-.35*red];
            for(let k=0;k<3;k++) d[i+k]=Math.min(255,255*body*Math.pow(d[i+k]/hi,1.35)*tint[k]+(k===2?95*blue*body:0));
            d[i+3]=255;
            }
        pen.putImageData(patch,0,0);
        return sheet;
    }
    async function create() {
        const canvas=document.createElement('canvas');
        canvas.className='candle-air';
        const gl=window.PolarisGL.context(canvas,{alpha:false,antialias:false,depth:false},()=>{
            canvas.remove();
            glow.live=false;
            room.classList.remove('drawn');
            room.classList.add('undrawn');
            cancelAnimationFrame(frame);
            frame=drawn=0;
            const now=performance.now();
            if(now-rebuilt>60000) rebuilds=0;
            rebuilt=now;
            // Three quick losses in a row: the photograph stays.
            if(rebuilds++>2) return;
            renderer=null;
            setTimeout(()=>{renderer=undefined;refresh();},rebuilds>1?3000:0);
        });
        if (!gl) return null;
        const [view,dust,photograph]=await Promise.all([link(gl,vs,fs,'The nave'),
            link(gl,dustVS,dustFS,'Dust in the clerestory'),window.PolarisGL.pixels(print)]);
        glow.rose||=glaze(photograph.data?await createImageBitmap(photograph):photograph);
        const mild=document.createElement('canvas');
        mild.width=mild.height=40;
        mild.getContext('2d').drawImage(glow.rose,0,0,40,40);
        const {list,faces}=vault();
        const surface=mesh(gl,view.object,list,{vertex:3});
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,gl.createBuffer());
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,faces,gl.STATIC_DRAW);
        wickMap(gl);
        gl.useProgram(view.object);
        gl.uniform1i(view.u.flameMask,1);
        texture(gl,glow.rose,5);
        texture(gl,mild,6);
        gl.useProgram(view.object);
        gl.uniform1i(view.u.rosette,5);
        gl.uniform1i(view.u.petals,6);
        // Packed, periodic noise. Keep the entrance independent of a
        // second download or the timing of a network texture upload.
        let grain=20421;
        const pattern=new Uint8Array(512*512*4);
        for(let i=0;i<pattern.length;i++){
            grain=(Math.imul(1664525,grain)+1013904223)>>>0;
            pattern[i]=grain>>>24;
        }
        gl.activeTexture(gl.TEXTURE3);
        gl.bindTexture(gl.TEXTURE_2D,gl.createTexture());
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,512,512,0,gl.RGBA,gl.UNSIGNED_BYTE,pattern);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.uniform1i(view.u.grit,3);
        // The room does not wait for the closer print of the altar.
        let close=0;
        window.PolarisGL.photograph('cathedral/altar.webp').then(image=>{
            if(gl.isContextLost()) return;
            texture(gl,image,4,true);
            gl.useProgram(view.object);
            gl.uniform1i(view.u.altar,4);
            close=1;
        }).catch(()=>{ /* The photograph has the same altar, softer. */ });
        let polished=false;
        const prepare=()=>{
            if(!window.polarisArtwork || motion.matches) return;
            window.polarisArtwork().then(sheet=>{
                if(gl.isContextLost()) return;
                texture(gl,sheet.small(512),2,true);
                gl.useProgram(view.object);
                gl.uniform1i(view.u.stamping,2);
                polished=true;
            }).catch(()=>{ /* The nave can play without the reflection. */ });
        };
        prepare();
        let seed=314159;
        const seeds=Float32Array.from({length:4*1320},()=>{
            seed=(Math.imul(1664525,seed)+1013904223)>>>0;
            return seed/4294967296;
        });
        const motes=mesh(gl,dust.object,seeds,{mote:4});
        texture(gl,photograph,0);
        gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);
        print.parentNode.appendChild(canvas);
        canvas.addEventListener('animationend',()=>{if(!gl.isContextLost()&&!canvas.hidden)room.classList.add('drawn');});
        let width,height,density,dirty=true,portion=1,taken,sill=.65;
        const mix=(a,b,k)=>a+(b-a)*k;
        const resize=()=>{dirty=true;};
        window.addEventListener('resize',resize);
        window.visualViewport?.addEventListener('resize',resize);
        canvas.addEventListener('webglcontextlost',()=>{ canvas.hidden=true; });
        // The photograph stays. The light in it comes up again on return.
        const yieldRoom=()=>{
            canvas.hidden=true;
            canvas.width=canvas.height=1;
            dirty=true;
        };
        window.PolarisGL.leave([room],yieldRoom);
        let yielding=0;
        document.addEventListener('plr-unseen',()=>{
            clearTimeout(yielding);
            if(room.closest('.unseen')) yielding=setTimeout(()=>{if(room.closest('.unseen')) yieldRoom();},1300);
        });
        let airSince;
        return (now,ms) => {
            const share=window.PolarisGL.share();
            if (dirty || share!==portion) {
                portion=share;
                width=room.clientWidth;
                height=room.clientHeight;
                // How the photograph is laid into the room.
                sill=(parseFloat(getComputedStyle(print).objectPosition.split(' ')[1])||0)/100;
                // Zoomed in, a visitor sees a part of the room. Spend more on it.
                const zoom=window.visualViewport?.scale || 1;
                const budget=Math.max(1,Math.sqrt(2800000*Math.min(2.6,zoom)/(width*height)));
                density=share*Math.min(4096/Math.max(width,height),budget,Math.min(width,height)<600?2*Math.max(1,zoom*.8):2.25,
                    devicePixelRatio*zoom);
                canvas.width=Math.round(width*density);
                canvas.height=Math.round(height*density);
                gl.viewport(0,0,canvas.width,canvas.height);
                dirty=false;
            }
            const time=now*.001;
            const done=smooth((ms-620)/2290);
            const drift=smooth((ms-1590)/2950);
            const progress=smooth((ms-87)/1760);
            const entry=window.polarisDoors?.camera;
            const advance=109.73-43*(1-(entry?.draw??1));
            const handoff=advance+34*smooth((ms-1420)/2350);
            const travel=handoff+drift*(5.2*Math.sin(time*.32)+.16*mouse.x)+150*glow.push;
            // The nave and doorway share the same physical camera until
            // the last hinge has cleared the lens. Match the world units.
            const side=206*(entry?.x||0)+drift*(Math.sin(time*.221)*2.4+mouse.x*3.9);
            const lift=206*(entry?.y||0)+drift*(Math.sin(time*.29)*.76+.91*mouse.y);
            // Whoever has seen the photograph first finds the drawn hall in exactly its place, and is
            // then led in slowly. Behind shut doors it needs no such start.
            const angles=window.polarisDoors?.camera?.angles;
            if(taken===undefined) taken=angles&&!angles[0]&&!angles[1]?0:now;
            const led=taken?smooth((now-taken)/4200):1;
            const flat=Math.max(width/1672,height/941);
            const focal=mix(1060*flat,Math.max((1-done)*.69*width+done*width*.63,height*1.14,width*.643),led);
            const rise=mix(sill*(height-941*flat)+610*flat-.5*height,height*(.116*done),led);
            const mirror=polished && window.polarisCard?.camera?.reflection;
            // Where the window is in the room, for the light that flies into it, and where that light is in the hall.
            const sight=z=>focal/(z-travel*led),pane=sight(3830);
            glow.at=[width/2+(9-side*led)*pane,height/2+rise+(-1075-lift*led)*pane,361*pane];
            glow.live=true;
            const torch=glow.torch&&[side*led+(glow.torch[0]-width/2)/sight(glow.torch[2]),lift*led+(glow.torch[1]-height/2-rise)/sight(glow.torch[2]),glow.torch[2],glow.torch[3]];
            // The short entrance uses its own hinges. Keep the small
            // pressure wave moving down the aisle after the doors are gone.
            if (entry) airSince=now-entry.time*1000;
            const airTime=airSince===undefined ? ms*.001 : (now-airSince)*.001;
            const hinge=entry?.angles || [1.511,1.502];
            function project({object,u}){
                gl.useProgram(object);
                gl.uniform1f(u.presence,mirror?mirror.strength:0);
                if(mirror) {
                    gl.uniform4fv(u.card,mirror.pose);
                    gl.uniformMatrix3fv(u.basis,false,mirror.basis);
                }
                gl.uniform3f(u.eye,side*led,lift*led,travel*led);
                gl.uniform3f(u.sensor,width,height,focal);
                gl.uniform3f(u.pitch,0,rise,0);
                gl.uniform1f(u.time,time);
                gl.uniform4f(u.breeze,airTime,hinge[0],hinge[1],0);
            }
            project(view);
            gl.uniform3f(view.u.plate,canvas.width,canvas.height,density);
            gl.uniform1f(view.u.arrival,progress);
            gl.uniform4fv(view.u.torch,torch||[0,0,0,0]);
            gl.uniform3f(view.u.blaze,glow.front,glow.burn,glow.dusk);
      gl.uniform1f(view.u.melt,glow.melt);
            gl.uniform1f(view.u.detailed,close);
            // Upright, the image has only the strip above the headline.
            if(width>height) gl.uniform3f(view.u.reach,1.5,1.2,2.);
            else gl.uniform3f(view.u.reach,2.4,4.6,12.);
            gl.uniform1f(view.u.exposure,.598+.161*progress-.094*drift);
            gl.disable(gl.BLEND);
            surface.bind();
            gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
            gl.enable(gl.BLEND);
            project(dust);
            gl.uniform1f(dust.u.size,density);
            motes.bind();
            gl.drawArrays(gl.POINTS,0,motes.count);
            canvas.hidden=gl.isContextLost();
        };
    }
    let release=null, ready=false, renderer, frame=0, previous=0, rebuilds=0, rebuilt=0;
    const mouse={x:0,y:0,u:0,v:0};
    // Shut doors hide the room. At rest on a phone it only breathes, so
    // every second frame is enough and the battery stays cool.
    const pocket=matchMedia('(pointer: coarse)');
    let drawn=0;
    function idle(now,ms) {
        const doors=window.polarisDoors?.camera?.angles;
        if(!drawn) return false;
        if(doors&&!doors[0]&&!doors[1]) return true;
        return pocket.matches&&ms>7600&&now-drawn<24;
    }
    function animate(now) {
        frame=0;
        if (!renderer || document.hidden || motion.matches || !room.classList.contains('running') ||
            room.parentElement.classList.contains('covered')) return;
        const dt=Math.min(.18,(now-previous)*.001);
        previous=now;
        mouse.x+=(mouse.u-mouse.x)*(1-Math.exp(-dt*2.6));
        mouse.y+=(mouse.v-mouse.y)*(1-Math.exp(-dt*2.6));
        const ms=release===null?9000:now-release;
        if(!idle(now,ms)) {
            renderer(now,ms);
            if(!drawn) room.querySelector('.candle-air')?.classList.add('lit');
            drawn=now;
        }
        frame=requestAnimationFrame(animate);
    }
    function refresh() {
        if (!ready) return;
        if (motion.matches) {
            const layer=room.querySelector('.candle-air');
            if (layer) layer.hidden=true;
            return;
        }
        if (renderer===undefined) {
            renderer=null;
            create().then(draw=>{renderer=draw||null;refresh();}).catch(e=>{
                console.warn('Using the still nave.',e);
            });
            return;
        }
        if (renderer && !frame && room.classList.contains('running')) frame=requestAnimationFrame(animate);
    }
    document.addEventListener('plr-open',()=>{
        release=document.timeline.currentTime || performance.now();
        refresh();
    },{once:true});
    window.addEventListener('pointermove',e=>{
        if (e.pointerType!=='mouse' || motion.matches) return;
        mouse.u=e.clientX/innerWidth-.5;
        mouse.v=e.clientY/innerHeight-.5;
    },{passive:true});
    const watch=new MutationObserver(refresh);
    for(const node of [room,room.parentElement])
        watch.observe(node,{attributes:true,attributeFilter:['class']});
    motion.addEventListener('change',refresh);
    document.addEventListener('visibilitychange',refresh);
    print.decode().then(()=>{
        // Keep the first photo upload and the portrait off the same frame.
        ready=true;
        refresh();
    }).catch(()=>{});
})();
