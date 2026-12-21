// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Glacial air over the tower and the courtyard. Distances in the
// sky are relative to the apparent radius of the same full moon.
(() => {
    'use strict';
    // Condensing parcels move through three wind profiles. The mass
    // budget is closed between water vapour, condensate and precipitation.
    // Coordinates are relative to the moon. Heights and speeds are metric.
    window.polarisCirculation=()=>{
        const {sin,cos,hypot,exp}=Math;
        const parcels=[
            // centre, half span, altitude, near-saturation, liquid water
            [-5.29,-2.44,3.41,1.74,2139,.963,.83],
            [-1.44,-3.82,2.27,2.04,1973,1.04,.87],
            [ 1.53,-2.74,2.39,1.13,1638,.902,.67],
            [ 4.62,-4.41,3.32,2.42,2389,.987,.8],
            [ 8.93,-2.59,3.54,2.26,2714,1.10,.94],
            [ 4.92,-.94,1.29,.62,1461,.831,.43],
            [-5.17, 1.87,3.76,1.29,2461,1.03,.93],
            [-1.18, 3.12,3.74,1.79,1548,1.09,.98],
            [ 1.37, 2.21,1.98,.94,1217,1.03,.65],
            [ 3.66, 3.23,2.69,1.16,1924,1.07,.81],
            [ 7.36, 3.33,3.46,2.04,1919,.86,.71],
            [ 9.71, 1.28,3.37,1.31,2323,1.13,.96],
            [ 3.81, 1.02,1.41,.37,961,.832,.43],
            [-.96, 1.07,1.73,.286,1141,.804,.32],
            [ 7.81,-.32,2.91,.476,1089,.97,.51],
            [-3.36,-.563,2.64,.427,1077,1.02,.49]
        ];
        const n=parcels.length;
        const shape=new Float32Array(n*4),flow=new Float32Array(n*4);
        const dt=1/24,steps=37*24;
        // A deterministic 24 Hz solve, interpolated for every instant of
        // the shutter. Rewinding and changing aspect never restart the wind.
        const samples=new Float32Array((steps+1)*8*n);
        parcels.forEach(([px,py,a,b,height,v,q],i)=>{
            const h0=height;
            const phase=i*2.39996323;
            const wind=12.+6.7*sin(phase*1.283)+2.33*cos(phase)+.0037*height;
            let vx=wind,vy=2.6*cos(phase),lift=0;
            let x=px+3.76*16.33*vx/height,y=py+3.76*16.33*vy/height;
            let angle=.27*sin(phase*1.61),swirl=.012*cos(phase);
            const energy=q;
            for(let j=0;j<=steps;j++){
                const t=j*dt;
                const gust=sin(.541*t+phase)+.36*sin(.193*t+.883*y);
                const supersaturation=v-.96+.0017*(height-h0)+.087*gust;
                const incoming=Math.max(0,supersaturation)*.47;
                const drying=Math.max(0,-supersaturation)*.576*q;
                const precipitation=.061*Math.max(0,q-.89);
                const amount=incoming-drying;
                q+=dt*(amount-precipitation);
                v-=dt*(amount-.009*sin(.497*t+phase));
                lift+=dt*(.976*gust+1.87*amount-.48*lift-.073*(height-h0));
                height+=lift*dt;
                vx+=dt*(wind+2.6*gust+.0089*(height-h0)-vx)*.63;
                vy+=dt*(2.71*cos(.356*t+phase)+1.63*sin(.631*t+phase*.45)-vy)*.46;
                swirl+=dt*(.0087*gust-.037*angle-.61*swirl);
                angle+=dt*swirl;
                x-=dt*16.33*vx/height;
                y-=dt*16.33*(vy+.65*lift)/height;
                const radius=Math.pow(q/energy,.327);
                const expansion=1.+.093*sin(.391*t+phase);
                const offset=8*(j*n+i);
                samples.set([x,y,1/(a*radius*expansion),expansion/(b*radius),
                    angle,q,(height-901)/2000,swirl*13.],offset);
            }
        });
        return function expose(gl,u,time) {
            const t=Math.max(0,Math.min(steps-.0001,time/dt));
            const j=Math.floor(t),alpha=t-j;
            for(let i=0;i<shape.length;i++){
                const k=8*j*n+(i>>2)*8+(i&3);
                shape[i]=samples[k]*(1-alpha)+samples[k+n*8]*alpha;
                flow[i]=samples[k+4]*(1-alpha)+samples[k+4+n*8]*alpha;
            }
            gl.uniform4fv(u.cloudShape,shape);
            gl.uniform4fv(u.cloudFlow,flow);
        };
    };

    window.polarisAtmosphere=`
        // Adjacent z-slices sit a fixed distance apart in a seamless
        // noise atlas. A column of air can evolve and advect at once.
        float column(vec3 p) {
            float layer=floor(p.z);
            float f=fract(p.z);
            vec2 uv=p.xy+vec2(29.,47.)*layer;
            return mix(noise(uv),noise(uv+vec2(29.,47.)),f*f*(3.-2.*f));
        }
        float moisture(vec3 p) {
            float sum=0.,h=.536;
            const mat2 shift=mat2(1.779,.985,-.985,1.779);
            for(int i=0;i<5;i++){
                sum+=h*column(p);
                p=vec3(shift*p.xy,p.z*1.57+1.8);
                h*=.484;
            }
            return sum;
        }
        vec3 clouds(vec3 background,vec2 place,float seconds) {
            vec2 ray=place/max(.001,length(place));
            float delta=max(0.,length(place)-.97);
            float forward=exp(-delta*.424);
            // Two air masses at different heights. All detail including
            // the crests and scalloped edges moves in cloud coordinates.
            vec2 p=vec2(.769*place.x+.317*place.y,1.34*place.y-.393*place.x);
            vec3 high=vec3(p*.676+vec2(.072,-.012)*seconds,35.43+.009*seconds);
            vec3 low=vec3(p*1.39+vec2(.219,-.051)*seconds,112.75+.017*seconds);
            float cirrus=moisture(high+vec3(89.6,85.2,.0));
            float wave=column(low*vec3(.64,.773,.693)+vec3(21.,34.5,28.1));
            low.xy+=vec2(.609,-.21)*(wave-.5)+vec2(-.772,.533)*(cirrus-.5);
            float cover=moisture(low);
            // Ice is optically thin on its bright side. Use a short ray
            // toward the moon to find how much of the edge is lit.
            vec3 lightDir=vec3(.113*ray.x,.224*ray.y,.31);
            float upwind=moisture(low-lightDir);
            float beyond=column((low-lightDir*2.31)*.726);
            float shadow=clamp(.44*upwind+.19*beyond+.37*cirrus,0.,1.);
            float edge=smoothstep(.016,.251,cover-upwind+.041);
            float plate=smoothstep(.394,.765,(cover+wave)*.5);
            float line=smoothstep(.44,.77,cirrus*.614+wave*.386);
            float columnDepth=.44*cirrus+.451*cover+.109*wave;
            float fog=smoothstep(.398,.79,columnDepth);
            // Integrate the silver lining, a wind-sheared interior and
            // the near face in optical depth, not display opacity.
            float optical=.018+.316*line+.352*plate+fog*.91;
            float inScatter=.35*plate+line*.196+.41*fog;
            float thin=.16+.19*wave;
            vec3 light=vec3(.071,.104,.167)+vec3(.076,.108,.152)*cirrus;
            vec3 rim=vec3(.591,.744,1.)*(.21+.52*forward);
            vec3 fill=rim*exp(-1.19*shadow)*(thin+inScatter+edge*1.483);
            float trans=exp(-optical*(1.-.52*forward));
            vec3 result=background*trans+(light+fill)*(1.-trans);
            result+=vec3(.356,.548,.782)*edge*inScatter*(.17+.267*forward);
            return result;
        }
    `;
    // Integrate the same moving vapour over the lunar disc. Sampling the
    // original noise bytes avoids a synchronous GPU readback each frame.
    // Four radii capture the bright rim as well as the darker centre.
    window.polarisIrradiance=map=>{
        const {floor,exp,min,max,sqrt,sin,cos}=Math;
        const rays=Array.from({length:21},(_,k)=>{
            const theta=2.39996323*k,r=sqrt((k+.5)/21);
            const x=r*cos(theta),y=r*sin(theta);
            return [.769*x+.317*y,1.34*y-.393*x];
        });
        const smooth=x=>x*x*(3-2*x);
        const step=(a,b,x)=>smooth(min(1,max(0,(x-a)/(b-a))));
        function noise(u,v) {
            // WebGL linear filtering, texel centres at half integers.
            const x=floor(u-.5),y=floor(v-.5);
            const fx=u-.5-x,fy=v-.5-y;
            const l=x&255,r=(x+1)&255,top=(y&255)<<8,bottom=((y+1)&255)<<8;
            const a=map[top+l]*(1-fx)+map[top+r]*fx;
            const b=map[bottom+l]*(1-fx)+map[bottom+r]*fx;
            return (a*(1-fy)+b*fy)/255;
        }
        function column(x,y,z){
            const l=floor(z),f=smooth(z-l);
            x+=29*l;
            y+=47*l;
            return noise(x,y)*(1-f)+noise(x+29,y+47)*f;
        }
        function moisture(x,y,z) {
            let sum=0,weight=.536;
            for(let k=0;k<5;k++){
                sum+=weight*column(x,y,z);
                const a=1.779*x-.985*y;
                y=.985*x+1.779*y;
                x=a;
                z=z*1.57+1.8;
                weight*=.484;
            }
            return sum;
        }
        return seconds=>{
            let beam=0,amount=0;
            for(const [x,y] of rays) {
                const cirrus=moisture(x*.676+.072*seconds+89.6,y*.676-.012*seconds+85.2,35.43+.009*seconds);
                const u=x*1.39+.219*seconds,v=y*1.39-.051*seconds,w=112.75+.017*seconds;
                const wave=column(u*.64+21,v*.773+34.5,w*.693+28.1);
                const cover=moisture(u+.609*(wave-.5)-.772*(cirrus-.5),v-.21*(wave-.5)+.533*(cirrus-.5),w);
                const plate=step(.394,.765,(cover+wave)*.5);
                const line=step(.44,.77,cirrus*.614+wave*.386);
                const fog=step(.398,.79,.44*cirrus+.451*cover+.109*wave);
                const tau=.018+.316*line+.352*plate+fog*.91;
                beam+=exp(-tau*.86);
                amount+=tau;
            }
            return [beam/rays.length,amount/rays.length];
        };
    };
})();
