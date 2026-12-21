// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// North is up in the moon texture. Set coordinates are centimetres, positive
// down and towards the nave. The eye starts 9.29 metres from the door pins.
(() => {
    'use strict';
    const D = 929;
    const clamp = v => Math.max(0, Math.min(1,v));
    const ease = v => clamp(v)**2 * (3 - 2*clamp(v));
    const {program, texture, mesh, quad} = window.PolarisGL;
    // World-space planes of the same off-axis camera as project(). Clip
    // branches as whole groups, including their full wind excursions.
    function frustum({width,height,x,y,pan,tilt,roll,eye,focal}) {
        const a=Math.sin(pan),b=Math.cos(pan),c=Math.sin(tilt),d=Math.cos(tilt);
        const side=[b,0,a],down=[-a*c,d,b*c],ahead=[-a*d,-c,b*d];
        const right=side.map((q,i)=>focal*(q-roll*down[i]));
        const lower=down.map((q,i)=>focal*(q+roll*side[i]));
        const edge=(p,x,s)=>ahead.map((v,i)=>v*x+s*p[i]);
        const plane=[ahead,edge(right,width/2+x,1),edge(right,width/2-x,-1),
            edge(lower,height/2+y,1),edge(lower,height/2-y,-1)];
        return (cx,cy,cz,rx,ry,rz)=>{
            const X=cx-eye[0],Y=cy-eye[1],Z=cz-eye[2];
            for(const n of plane){
                const radius=Math.abs(n[0])*rx+Math.abs(n[1])*ry+Math.abs(n[2])*rz;
                if(n[0]*X+n[1]*Y+n[2]*Z < -radius) return false;
            }
            return true;
        };
    }
    const breeze = `
        // Gusts cross the exposed ground before reaching the porch.
        float windAt(vec3 p,float t) {
            float phi=t+.0035*p.x-.0027*p.z+.0014*p.y;
            return .59*sin(1.64*phi+.31)+.31*sin(2.567*phi+1.8)
                +.23*cos(.74*phi-1.86)+.12*sin(4.13*phi+.007*p.y);
        }
    `;
    const projection = breeze + `
        uniform vec3 eye, sensor;
        uniform vec4 view;
        uniform float yaw, time;
        uniform vec2 turn;
        const float jamb = ${window.polarisFlight.door.face.toFixed(4)};
        const float pin = ${window.polarisFlight.door.pin.toFixed(4)};
        const float backset = ${window.polarisFlight.door.back.toFixed(4)};
        const vec2 centre = vec2(626.5,994.);
        vec4 project(vec3 point) {
            vec3 ray = point-eye;
            vec2 c = cos(vec2(yaw,view.z)), s = sin(vec2(yaw,view.z));
            ray.xz = mat2(c.x,-s.x,s.x,c.x)*ray.xz;
            ray.yz = mat2(c.y,-s.y,s.y,c.y)*ray.yz;
            vec2 film = mat2(1.,view.w,-view.w,1.) * ray.xy * sensor.z;
            // Keep useful depth precision over the 160 m opening shot.
            // Bring the near plane back to the fingertips at the door.
            float clip=.7+14.*smoothstep(0.,1918.,-eye.z);
            return vec4((film + view.xy * ray.z) * vec2(2.,-2.) / sensor.xy, ray.z - 2.*clip, ray.z);
        }
        // A point on the surface turns around the outside hinge. The same
        // transform is used for the brass, the end grain and the hands.
        vec3 leaf(vec3 local) {
            float side = sign(local.x);
            float a = side < 0. ? turn.x : turn.y;
            float d=local.z-backset;
            float edge=pin-${window.polarisFlight.door.clear.toFixed(4)};
            float radius=min(pin-abs(local.x)*${window.polarisFlight.door.width.toFixed(4)},
                sqrt(max(0.,edge*edge-d*d)));
            return vec3(side*(pin-radius*cos(a)+d*sin(a)),
                min(local.y,${window.polarisFlight.door.sill.toFixed(4)}),
                jamb+backset+radius*sin(a)+d*cos(a));
        }
    `;
    const air = 'precision highp float;\n'+breeze+`
        uniform vec3 eye;
        uniform float time;
        uniform vec2 turn;
        uniform sampler2D noiseMap;
        uniform vec2 moonLux;
        const vec3 amber = vec3(1.,.545,.21);
        const vec3 silver = vec3(.55,.75,1.);
        float noise(vec2 q) { return texture2D(noiseMap,q/256.).r; }
        float firelight(float seed) {
            return .91+.078*sin(time*7.83+seed)+.046*sin(time*13.5+seed*6.9)
                +.032*sin(time*23.44+4.*seed) + .093*sin(time*3.35+seed*.1);
        }
        // One luminous centre per flame. The glass, the hand and the snow
        // sample the same rising column, including the sheltered lanterns.
        uniform vec4 lanterns[6];
        float wickID(vec3 p) {return abs(p.x*3.17+p.z*.17);}
        float flameHeight(float seed) {
            return .94+.092*sin(time*9.+seed)+.047*sin(time*19.+3.*seed);
        }
        float tiltAt(vec3 p,float seed,float y) {
            float shelter=1.-.51*(1.-smoothstep(748.,783.,p.z));
            return (-.088-.164*windAt(p,time-.095*y))*shelter+.039*sin(time*9.63+seed);
        }
        vec3 fireCentre(vec4 src) {
            float key=wickID(src.xyz);
            float y=.51;
            float x=tiltAt(src.xyz,key,y)*y*y+.037*sin(11.*time-4.*y+key)*y;
            return src.xyz+vec3(x,-y*flameHeight(key),.027*sin(time*5.31+key))*src.w;
        }
        vec4 nearestLamp(vec3 p) {
            return p.x<0.? (p.z<451.?lanterns[1]:(p.z<640.?lanterns[0]:lanterns[2]))
                        : (p.z<451.?lanterns[4]:(p.z<640.?lanterns[3]:lanterns[5]));
        }
        // One pool per step, set at the centroids of the wax groups.
        vec3 lamplight(vec3 p) {
            float seed = sign(p.x);
            vec3 d = (vec3(abs(p.x),p.yz)-vec3(144.,94.,863.))/vec3(54.,97.,53.);
            vec3 e = (vec3(abs(p.x),p.yz)-vec3(170.,108.,828.))/vec3(57.,72.,49.);
            vec3 f = (vec3(abs(p.x),p.yz)-vec3(206.,130.,795.))/vec3(52.,65.,48.);
            float a = firelight(4.7*seed)/(1.+dot(d,d));
            float b = firelight(9.3*seed)/(1.+dot(e,e));
            float c = firelight(12.75*seed)/(1.+dot(f,f));
            return amber*(.69*a+.54*b+.38*c);
        }
        // Integrate suspended ice along the segment from the actual
        // surface to the entrance pupil. Scale to a unit ellipsoid and
        // approximate the two ends of the Gaussian integral. A foreground
        // shoulder or fir therefore cuts off the light behind it.
        float scatter(vec3 from,vec3 ray,vec3 radius) {
            vec3 start=from/radius;
            vec3 line=ray/radius;
            float distance=max(.001,length(line));
            float a=dot(start,line)/distance;
            float b=a+distance;
            float d=max(0.,dot(start,start)-a*a);
            return .5*exp(-d)*(b*inversesqrt(.72+b*b)-a*inversesqrt(.72+a*a));
        }
        vec3 airPath(vec3 color,vec3 p) {
            vec3 ray=p-eye;
            float r=length(ray);
            // A cold inversion settles between the pines, below a more
            // transparent layer over the doorway. Integrate height fog
            // along the view segment with the zero-slope limit included.
            float direction=ray.y*.00314;
            float ground=exp(.00314*(eye.y-143.));
            float density=ground*(abs(direction)<.003?1.+.5*direction:(exp(direction)-1.)/direction);
            float far=1.-exp(-r*(.0000123+.000023*density));
            vec3 directionToSky=ray/max(r,.01);
            float coldBreach=max(0.,dot(directionToSky,vec3(.076,-.406,.910)));
            float glow=pow(coldBreach,11.);
            vec3 fog=(.67+.33*moonLux.x)*mix(vec3(.127,.175,.253),vec3(.285,.381,.504),glow);
            color=mix(color,fog,far);
            // Diffusion in a bank of ice behind the first tree line
            // lifts the edges of the exterior against the night.
            float shelf=smoothstep(856.,3127.,abs(p.x));
            float layer=shelf*(1.-exp(-.000085*r))*min(1.52,density);
            color+=layer*vec3(.061,.083,.104);
            // Three banks of ground mist at different depths. Integrate
            // each only to the surface hit by this ray. The firs break
            // the silver light into overlapping pools as the eye moves.
            if (r>734.) {
                vec2 curl=vec2(time*11.4,-time*3.8);
                float flow=noise((p.xz+curl)*.0028);
                float eddy=noise((p.xz-curl*.61)*.0097);
                float plume=scatter(eye-vec3(-2011.+time*12.,91.,-767.),ray,vec3(1862.,111.,463.));
                float veil=scatter(eye-vec3(1608.-time*9.,-66.,-1053.),ray,vec3(1847.,244.,494.));
                float ridge=scatter(eye-vec3(-4061.+time*5.,-338.,1297.),ray,vec3(2110.,619.,836.));
                float fogbank=(.083*plume+.149*veil+.148*ridge)*(.517+.812*flow+.231*eddy);
                color=mix(color,vec3(.213,.303,.403),fogbank*smoothstep(734.,2629.,r));
            }
            float s=sign(p.x);
            vec3 mid=eye+ray*.72;
            float cloud=noise(vec2(mid.x+.71*mid.z,mid.y+.17*mid.z)*.017+time*vec2(.43,-.041));
            float ice=.62+.57*cloud+.14*windAt(mid,time);
            // One broad column through the rose. The limit at the
            // first visible surface keeps the foreground in silhouette.
            vec3 wheel=eye-vec3(0.,-2368.4,914.2);
            vec3 through=ray;
            wheel.xy-=vec2(-.14,-.53)*wheel.z;
            through.xy-=vec2(-.14,-.53)*through.z;
            float heart=scatter(wheel,through,vec3(579.,594.,1194.));
            float holy=heart*ice*(.82+.14*firelight(1.13));
            color+=vec3(.121,.071,.037)*holy;
            if (abs(p.x)>92. && p.z>366.) {
                vec3 window=vec3(s*552.,-155.,838.);
                // A sloping volume below each of the two tall windows.
                vec3 r0=eye-window;
                r0.xy+=vec2(-s*.19,.53)*r0.z;
                vec3 lane=ray;
                lane.xy+=vec2(-s*.19,.53)*ray.z;
                float shaft=scatter(r0,lane,vec3(92.,151.,231.));
                color+=shaft*ice*mix(vec3(.123,.052,.019),vec3(.082,.07,.058),step(0.,s))*(.89+.11*firelight(2.17*s));
            }
            if (p.z>548. && p.y>-83.) {
                float candle=scatter(eye-vec3(s*159.,84.,844.),ray,vec3(62.,63.,87.));
                color+=ice*candle*amber*.089*firelight(4.7*s);
            }
            return color;
        }
    `;
    // A single celestial sphere surrounds the set. The eye can turn
    // away from the moon at any height without finding an edge or seam.
    const domeVertex=projection+`
        attribute vec2 corner;
        varying vec3 direction;
        void main(){
            vec2 xy=(corner-.5)*vec2(1.,-1.);
            vec2 q=(xy*sensor.xy-view.xy)/sensor.z;
            vec3 p=vec3(mat2(1.,-view.w,view.w,1.)*q/(1.+view.w*view.w),1.);
            vec2 c=cos(vec2(yaw,view.z)),s=sin(vec2(yaw,view.z));
            p.yz=mat2(c.y,s.y,-s.y,c.y)*p.yz;
            p.xz=mat2(c.x,s.x,-s.x,c.x)*p.xz;
            direction=p;
            gl_Position=vec4(corner*2.-1.,.999999,1.);
        }
    `;
    const domeFragment=air+`
        uniform sampler2D moon;
        uniform vec2 celestial;
        uniform float latent;
        varying vec3 direction;
        ${window.polarisAtmosphere}
        // Trace a stratocumulus shelf below the cirrus. The two decks
        // share prevailing wind but the base of this one is sheared. A
        // short secondary march towards the disc softens cloud shadows.
        float ceiling(vec3 p,vec3 wind){
            vec3 n=p*vec3(4.31,3.16,4.31);
            float a=column(n);
            float b=column(n*2.137+wind*2.98);
            float c=column(n*5.33+wind*7.16+.462*b);
            float cut=column(n*11.87+wind*10.37+.782*c);
            return .381*a+.179*b+.072*c+.033*cut;
        }
        vec3 stratus(vec3 light,vec3 ray,vec3 toMoon,float secs,float arc) {
            float height=max(.0,-ray.y);
            float slant=inversesqrt(height*height+.138);
            const float steps=float(STRATA);
            float lengthStep=slant*(279./steps);
            float forward=pow(max(.0,dot(toMoon,ray)),5.);
            float stir=.00124*secs;
            // Broad wind in the cloud base, then finer sheared billows.
            // Preserve the direction through the pan to the spire.
            float pulse=.63*sin(.177*secs)+.32*sin(.36*secs);
            vec3 wind=vec3(.0246,-.0027,.0061)*(secs+pulse);
            vec3 field=ray*slant*2.3868+vec3(16.7,78.24,43.3)+wind;
            float sheet=column(field*1.63+31.7);
            float depression=column(.81*field-17.);
            vec3 shift=vec3(.26*sheet,0.,.16*depression);
            float humidity= .221*depression+.147*sheet-.023;
            float clear=smoothstep(1.17,2.27,arc);
            vec3 ink=vec3(.021,.034,.058);
            vec3 moonbeam=vec3(.376,.487,.68)*(.457+.967*forward);
            vec3 energy=vec3(0.);
            float visibility=1.;
            for(int i=0;i<STRATA;i++) {
                float k=float(i)+.5;
                vec3 t=field+ray*(k*lengthStep*.0027)+shift;
                t.xz+=stir*(8.*k/steps)*vec2(.43,-.54);
                float edge=abs(k*2./steps-1.);
                float mask=humidity-.151*edge*edge;
                float cloud=ceiling(t,wind)+mask;
                // The lower deck tears into banks, leaving long stretches
                // of dark sky behind its brighter, curling lip.
                float vapour=smoothstep(.479,.638,cloud);
                if(vapour<.002) continue;
                float depth=lengthStep*.0141*vapour;
                float penumbra=ceiling(t+toMoon*.071,wind)+mask;
                float shadow=3.96*smoothstep(.4,.76,penumbra);
                #ifdef CINEMATOGRAPHY
                    float high=ceiling(t+toMoon*.156,wind)+mask;
                    float tail=column(t*vec3(4.31,3.16,4.31)+toMoon*1.419);
                    shadow+=1.48*smoothstep(.405,.734,high)+.81*smoothstep(.4,.81,tail);
                #endif
                float rim=smoothstep(.021,.181,cloud-penumbra);
                float self=exp(-shadow);
                float powder=1.-exp(-7.65*vapour);
                vec3 scatter=ink+moonbeam*((.089+1.54*self)*powder+.362*rim+.061*k/steps);
                float trans=exp(-depth);
                energy+=visibility*scatter*(1.-trans);
                visibility*=trans;
                if(visibility<.008)break;
            }
            float influence=(.234+.748*smoothstep(.081,.514,arc))*(1.-.57*clear);
            return mix(light,light*visibility+energy,influence);
        }
        // Track a lower band of cumulus over the zenith. p is in
        // angular units (the diameter of the moon is about 1.6). The
        // common drift transports the silhouette and internal shadows,
        // while shear curls the lower edge into wisps.
        float cloudFront(vec3 p,float gust) {
            float broad=column(p*vec3(.426,.496,.727));
            float ripple=column(p*vec3(.914,1.07,1.64)+4.163*broad);
            float billow=column(p*2.283+vec3(ripple,0.,.053*gust));
            float fray=column(p*5.07+vec3(1.32*billow,.12*gust,.63*ripple));
            float rough=column(p*12.933+2.1*fray);
            return (broad-.47)*.551+(ripple-.5)*.227+(billow-.5)*.174
                   +(fray-.5)*.079+(rough-.5)*.032;
        }
        // Each parcel is ray-marched in its own rotating, sheared frame.
        // Its velocity transports the entire noise field, including the
        // smallest ice crystals. The high and low decks attenuate in order.
        uniform vec4 cloudShape[16],cloudFlow[16];
        vec3 cloudbank(vec3 sky,vec2 q,float arc,float seconds,float disc){
            if(arc>1.024)return sky;
            float t=seconds;
            vec3 L=normalize(vec3(-q,3.26));
            float forward=exp(-.32*length(q));
            vec3 radianceA=vec3(0.),radianceB=vec3(0.);
            float totalA=.0,totalB=.0;
            for(int j=0;j<16;j++){
                vec4 shape=cloudShape[j];
                vec4 flow=cloudFlow[j];
                vec2 d=q-shape.xy;
                float a=flow.x;
                vec2 m=mat2(cos(a),-sin(a),sin(a),cos(a))*d;
                vec2 oval=m*shape.zw;
                float bound=dot(oval,oval);
                if(bound>2.16)continue;
                float turn=flow.w;
                float h=flow.z;
                float thin=1.-smoothstep(.27,.73,h);
                float seed=float(j)+.38;
                vec3 id=vec3(17.54+seed*4.471,3.1+seed*3.57,19.72+seed*7.92);
                vec3 p=id+vec3(m*vec2(.987,1.61)*(1.12+.214*h),.033*t*(1.+.27*h));
                float crest=column(p*.675);
                float vertical=(.28+1.66*h)*(.728+.524*crest);
                // Wisps are at the decaying end of their life. Advect an
                // irregular dry core and open holes between smaller eddies.
                float broken=thin*(1.-smoothstep(.59,.934,flow.y));
                vec3 local=p*vec3(1.67,2.48,1.43)+.73*crest;
                float ragged=moisture(local+vec3(13.7,57.1,.076*t))-.53;
                float sheet=.243-.222*bound+(.197+.219*broken)*(crest-.54)
                            +(.312+.338*broken)*ragged-.139*broken;
                float layer=clamp(sheet,-.451,.119)+.137*(flow.y-.57);
                float tau=.0;
                float scatter=.0;
                float rim=.0;
                #ifdef CINEMATOGRAPHY
                    const int CLOUD=10;
                #else
                    const int CLOUD=5;
                #endif
                for(int i=0;i<CLOUD;i++){
                    float u=(float(i)+.5)/float(CLOUD);
                    float f=2.*u-1.;
                    vec3 r=p+vec3((.256+turn)*f,.093*f*cos(seed+t*.171),vertical*u);
                    float density=layer-.262*f*f;
                    float value=density+cloudFront(r+.116*ragged,t+seed*.592);
                    if(value<-.054)continue;
                    float extent=(8.113*flow.y+.631)*(1.-.492*broken)*smoothstep(-.054,.164,value)/float(CLOUD);
                    float slope=dot(L.xy,-oval*shape.zw);
                    float A=cloudFront(r+.27*L,t+seed*.592)+density-.084*u+.097*slope;
                    float B=cloudFront(r+.68*L,t+seed*.592)+density-.168*u+.234*slope;
                    float shadow=4.03*smoothstep(-.042,.116,A)+2.04*smoothstep(-.028,.126,B);
                    float silver=exp(-shadow);
                    float gain=extent*exp(-1.09*tau);
                    scatter+=gain*(.344+.682*u);
                    rim+=gain*(.18*exp(-12.67*abs(value))+.841*silver);
                    tau+=extent;
                    if(tau>5.)break;
                }
                float depth=tau*(1.-smoothstep(.681,2.16,bound));
                if(depth<.0001)continue;
                float coverage=1.-exp(-tau);
                vec3 indirect=vec3(.038,.064,.109)*(.633+.36*h)*scatter;
                vec3 beam=vec3(.697,.834,1.)*(.168+1.048*forward)*rim;
                vec3 lit=(indirect+beam)/max(.037,coverage);
                // Weight each ray by optical depth. Overlap is darkened
                // first, so two parcels never cut one another in half.
                float k=smoothstep(.227,.513,h);
                totalA+=depth*k;
                totalB+=depth*(1.-k);
                radianceA+=lit*depth*k;
                radianceB+=lit*depth*(1.-k);
            }
            vec3 upper=mix(sky,radianceA/max(.001,totalA),1.-exp(-totalA));
            vec3 lower=mix(upper,radianceB/max(.001,totalB),1.-exp(-totalB));
            return mix(sky,lower,(1.-smoothstep(.536,1.02,arc))*(1.-.27*disc));
        }
        vec3 firmament(vec3 ray){
            // Compute angular distance and position against the lunar north,
            // including the change of orientation as the head rolls.
            vec2 c=cos(celestial),s=sin(celestial);
            vec3 q=ray;
            q.xz=mat2(c.x,-s.x,s.x,c.x)*q.xz;
            q.yz=mat2(c.y,-s.y,s.y,c.y)*q.yz;
            float off=length(q.xy);
            float arc=atan(off,q.z);
            vec2 bearing=q.xy/max(.00001,off);
            vec2 h=bearing*(arc*21.226);
            float r=length(h);
            float fade=max(0.,r-1.);
            float disc=1.-smoothstep(.984,1.009,r);
            vec3 blue=vec3(.612,.733,.958);
            vec3 base=vec3(.011,.023,.047)+vec3(.019,.037,.054)*smoothstep(-.83,-.03,ray.y);
            base+=blue*(.213*exp(-fade*.659)+.242*exp(-fade*2.55)+.067*exp(-fade*.117));
            base+=vec3(.226,.213,.196)*exp(-abs(r-1.)*12.6);
            if(r<1.012){
                // NASA, Scientific Visualization Studio, north at top.
                vec3 rock=texture2D(moon,.5+h*.4403).rgb;
                vec3 source=rock*vec3(.874,.872,.874)+vec3(.132,.145,.164);
                source*=.968+.052*sqrt(max(0.,1.-r*r));
                source+=vec3(.165,.143,.114)*exp(-abs(r-1.)*12.);
                base=mix(base,source,disc);
            }
            vec2 pixel=h*2.51;
            vec2 cell=floor(pixel);
            float seed=noise(cell+.5);
            vec2 star=fract(pixel)-.227-.55*fract(seed*vec2(138.7,47.3));
            float scintillation=.68+.226*sin(time*1.91+seed*326.);
            float point=exp(-dot(star,star)*1132.)*smoothstep(.87,.994,seed);
            float gleam=exp(-dot(star,star)*197.)*smoothstep(.957,.998,seed);
            vec3 starTint=mix(silver,vec3(1.,.927,.762),smoothstep(.935,.993,seed));
            base+=starTint*(.79*point+.108*gleam)*scintillation*smoothstep(1.84,4.1,r);
            // A faint radius of dispersed light is most visible well
            // outside the moon. Never put stars on the moon itself.
            float corona=exp(-abs(r-3.21)*3.4);
            base+=vec3(.017,.021,.034)*corona*corona;
            // A broad, slowly drifting ceiling and a lower bank of vapour.
            // Use angular coordinates so their speed stays independent of
            // the camera dolly, the crop and the frame rate.
            float distance=smoothstep(.25,1.12,arc);
            vec2 plane=bearing*(17.16*arc/(1.+.331*arc));
            vec3 sky=clouds(base,plane,time+15.497);
            float bankMix=1.-smoothstep(.25,1.046,arc);
            sky=mix(sky,base,.51*bankMix);
            vec3 source=vec3(-s.x*c.y,-s.y,c.x*c.y);
            sky=mix(stratus(sky,ray,source,time+24.73,arc),sky,.417*bankMix);
            sky+=vec3(.041,.074,.151)*exp(-arc*2.13);
            sky=cloudbank(sky,plane,arc,time,disc);
            // A wind-torn veil passes in front of the disc, breaking
            // its edge. Observe it in the moon's tangent plane, so it
            // never follows the camera or stops during a focus pull.
            vec2 bank=vec2(plane.x+.103*time,1.87*plane.y-.51*plane.x-.034*time);
            vec3 fleck=vec3(bank*vec2(.42,.73),30.81+.0081*time);
            float broad=column(fleck+vec3(3.6,.42,2.4));
            float curl=moisture(fleck+vec3(37.1,45.22,1.29)+.417*broad);
            float veil=smoothstep(.431,.769,.81*curl+.19*broad);
            float scattering=exp(-3.72*arc);
            float transmit=exp(-veil*(.43+.467*(1.-disc))*scattering);
            sky=sky*transmit+vec3(.407,.519,.691)*(1.-transmit)*(.581+.47*scattering);
            float light=exp(-1.49*length(ray-vec3(.064,-.517,.851)));
            float horizon=1.-smoothstep(-.11,.78,-ray.y);
            float clearing=smoothstep(.18,.56,arc)*(1.-smoothstep(.59,.99,-ray.y));
            // Expose the smooth, luminous shelf underneath the rough
            // cirrus. Leave an open direction for the cold key.
            float rays=exp(-3.23*length(ray-vec3(.061,-.453,.889)));
            vec3 shelf=vec3(.205,.264,.352)*(.48+.59*horizon+.45*rays);
            sky=mix(sky,shelf,.349*clearing);
            sky*=mix(vec3(1.),vec3(.673,.773,.849),distance);
            // Silver lining in the break above the north chapel. Preserve
            // the density fluctuations in the cloud bank as it opens.
            float wisp=smoothstep(.053,.23,dot(sky,vec3(.26,.59,.15)));
            float patch=column(ray*5.71+vec3(2.68+time*.009,9.48,11.7));
            float narrow=column(ray*18.53+vec3(6.76+time*.039,7.23,4.31));
            float beamSize=.354+.549*wisp+.47*patch+.264*narrow;
            sky+=vec3(.249,.283,.349)*rays*clearing*beamSize;
            float east=exp(-3.3*length(ray-vec3(.862,-.176,.443)));
            sky+=vec3(.152,.094,.068)*clearing*east*beamSize;
            float belt=exp(-abs(ray.y+.163)*4.38)*clearing;
            sky+=vec3(.101,.096,.109)*belt*(.244+.626*wisp+.76*patch);
            sky*=1.+.25*(narrow-.43)*clearing;
            sky+=vec3(.053,.067,.093)*light*smoothstep(.15,.73,distance);
            // A hole in the upper deck frames the winter sky over the
            // crossing. Work in directions, so the edge stays anchored
            // in the valley while the camera turns away from the moon.
            float openAir=smoothstep(.281,.751,arc);
            float warped=patch+.22*(narrow-.5);
            float cloudCover=.16+.44*smoothstep(.401,.836,warped);
            float band=smoothstep(.17,.61,-ray.y+.246*(warped-.5));
            cloudCover*=1.-.29*band;
            vec3 night=base+vec3(.035,.048,.068)+horizon*vec3(.048,.068,.091);
            night+=vec3(.092,.136,.221)*rays*(.54+.81*patch);
            night+=vec3(.098,.079,.071)*belt*(.61+.41*east);
            night+=vec3(.038,.055,.074)*light+.061*east*vec3(.94,.63,.48);
            return mix(sky,mix(night,sky,cloudCover)*vec3(.675,.719,.787),openAir);
        }
        void main(){
            vec3 ray=normalize(direction);
            vec3 sky=firmament(ray);
            float az=atan(ray.x,ray.z);
            float elev=-ray.y;
            // A pair of crags at the edge of the valley. Their aerial
            // perspective is continuous across the entire sky exposure.
            float mass=noise(vec2(az*3.67,86.));
            float shoulder=.049+.146*mass+.046*noise(vec2(az*19.,22.1));
            shoulder+=.021*noise(vec2(az*51.,33.8))+.009*noise(vec2(az*136.,.5));
            float haze=column(vec3(az*6.1-.038*time,elev*27.,89.1+.019*time));
            float far=1.-smoothstep(shoulder-.016,shoulder+.03,elev);
            float near=1.-smoothstep(shoulder*.41-.023,shoulder*.44+.012,elev);
            float veil=smoothstep(-.32,.247,elev)*(.41+.59*haze);
            vec3 hill=mix(vec3(.024,.036,.065),vec3(.081,.113,.157),veil);
            sky=mix(sky,hill,.78*far);
            sky=mix(sky,vec3(.015,.026,.046)+haze*vec3(.028,.044,.066),near);
            sky+=vec3(.021,.033,.051)*haze*exp(-abs(elev-.203)*6.71);
            gl_FragColor=vec4(sky,latent);
        }
    `;
    const skin = `
        attribute vec3 vertex, normal;
        attribute float material;
        uniform vec4 traveller;
        uniform vec3 step;
        uniform vec4 boots[4];
        varying vec3 pos, n, local;
        varying float id;
        void main() {
            vec3 v = vertex/16.;
            if (material>16.5 && material<18.5) { gl_Position=vec4(2.,2.,2.,1.);return; }
            local = v;
            id = material;
            n = normal;
            if (id>=6. && id<12.5) {
                float phase = step.x;
                float walking = step.y;
                float weight = sin(phase)*walking;
                float height = clamp(-v.y/180.,0.,1.);
                if (id<8.5) {
                    // Shoulder, collar and hood follow the rib cage. The
                    // mantle under the collar is solved against the body.
                    float neck=smoothstep(146.,174.,-v.y);
                    float upper=smoothstep(80.,155.,-v.y);
                    v.y+=upper*.035*v.x*weight-.41*neck*sin(time*2.1);
                    v.x+=upper*weight;
                    v.z+=upper*(3.7+1.02*sin(2.*phase+.35)*walking);
                    v.z+=neck*(.51*sin(time*1.8)-2.*cos(phase-.18));
                } else {
                    bool left = abs(id-9.)<.5||abs(id-11.)<.5;
                    float s = left ? -1. : 1.;
                    vec4 ankle = left ? boots[0] : boots[2];
                    vec4 knee = left ? boots[1] : boots[3];
                    float theta=ankle.w;
                    mat2 rot=mat2(cos(theta),-sin(theta),sin(theta),cos(theta));
                    v.x -= 9.*s;
                    if (id<10.5) {
                        v.y += 8.;
                        float c=cos(knee.w),q=sin(knee.w);
                        v.yz=mat2(c,-q,q,c)*v.yz;
                        n.yz=mat2(c,-q,q,c)*n.yz;
                        n.xz=rot*n.xz;
                        v.xz=rot*v.xz;
                        pos=ankle.xyz+v;
                    } else {
                        vec3 hip=traveller.xyz+vec3(9.*s*cos(traveller.w),-93.,-9.*s*sin(traveller.w));
                        vec3 shin=mix(ankle.xyz,knee.xyz,clamp((-v.y-8.)/38.,0.,1.));
                        vec3 leg=mix(shin,hip,clamp((-v.y-46.)/47.,0.,1.));
                        vec2 offset=rot*v.xz;
                        n.xz=rot*n.xz;
                        pos=leg+vec3(offset.x,0.,offset.y);
                    }
                    gl_Position=project(pos);
                    if (step.z<.5) gl_Position=vec4(2.,2.,2.,1.);
                    return;
                }
                float theta = traveller.w + .109*cos(phase-.2)*walking*(smoothstep(80.,155.,-v.y)*1.45-.45)-.127*smoothstep(148.,174.,-v.y);
                mat2 turnBody = mat2(cos(theta),-sin(theta),sin(theta),cos(theta));
                v.xz = turnBody*v.xz;
                n.xz = turnBody*n.xz;
                pos = v + traveller.xyz;
                if (step.z<=0.) { gl_Position=vec4(2.,2.,2.,1.); return; }
            } else if (id>13.5 && id<15.5) {
                pos = leaf(v);
                float a = v.x<0.?turn.x:-turn.y;
                n.xz = mat2(cos(a),sin(a),-sin(a),cos(a))*n.xz;
            } else {
                pos = v;
            }
            gl_Position = project(pos);
        }
    `;
    const setFragment = window.polarisMoonlight.receive + window.polarisMantle.fabric + `
        varying vec3 pos,n,local;
        varying float id;
        uniform vec4 traveller;
        uniform vec3 step;
        uniform sampler2D west,powder,limestone,wax,grainMap;
        uniform vec3 paths;
        uniform vec4 wicks[24];
        vec3 calfskin(vec3 N, vec3 V) {
            // The leather reflects strips of sky, the bank of votives
            // and the small lantern behind the pilgrim. Fine creasing
            // changes the spread of these highlights at the instep.
            vec3 p=vec3(local.x-sign(local.x)*9.,local.yz);
            float u=atan(p.x,6.7-p.z);
            float instep=exp(-abs(p.y+11.)*.28);
            float grain=noise(vec2(u*34.+p.z*2.,p.y*7.))-.5;
            float wrinkles=sin(p.y*3.48+.44*p.z+sin(u*7.2))*instep;
            float seam=1.-smoothstep(.056,.15,abs(p.x));
            float arch=smoothstep(.0,8.6,p.z);
            float sole=1.-smoothstep(2.9,3.54,-p.y+1.56*arch);
            float edge=exp(-abs(p.y+3.39-arch*1.55)*6.2);
            float stitch=smoothstep(-.05,.36,sin(u*65.+p.z*4.9));
            vec3 hide=texture2D(grainMap,vec2(u*.35,p.y*.029)).xyz-.5;
            vec3 b=normalize(N+vec3(.036*grain,.069*wrinkles+grain*.061,.024*grain)+
                vec3(hide.xy,hide.x)*.21);
            vec3 R=reflect(-V,b);
            float fresnel=pow(1.-clamp(dot(b,V),0.,1.),3.);
            float sky=smoothstep(.13,.24,-R.y)*(1.-smoothstep(.46,.71,-R.y));
            float glimmer=pow(max(0.,dot(R,normalize(vec3(-.41,-.64,-.51)))),14.);
            float sheen=(.65+.34*smoothstep(-7.,14.,p.z))*(1.-sole*.82);
            vec3 col=vec3(.032,.028,.029)*(.86+grain*.18+.28*wrinkles);
            col+=silver*moonLux.x*(.069*max(.0,-b.y)+sheen*(.176*sky+.36*glimmer+.117*fresnel))*
                (.46+.54*skyVisibility(pos+.43*N,1.1));
            vec3 light=normalize(vec3(-paths.x,131.,542.)-pos);
            // Candle reflections travel across the curved toe cap.
            // Weight the three real sources by distance to the shoe.
            vec3 toward=vec3(-paths.x,131.,542.)-pos;
            vec3 ahead=vec3(-176.,140.,738.)-pos;
            vec3 behind=vec3(-paths.y,136.,364.)-pos;
            float lantern=pow(max(0.,dot(R,light)),38.)/(1.+dot(toward,toward)*.000108);
            lantern+=pow(max(0.,dot(R,normalize(ahead))),34.)/(1.+dot(ahead,ahead)*.000091);
            lantern+=pow(max(0.,dot(R,normalize(behind))),31.)/(1.+dot(behind,behind)*.000091);
            float cap=exp(-abs(p.z-13.94-.031*p.x*p.x)*4.4);
            col+=amber*(.031*max(0.,dot(light,b))+.37*sheen*lantern)*firelight(4.61);
            col=(col+silver*cap*(.011+.019*stitch))*(1.-.24*cap);
            col+=edge*vec3(.144,.091,.049)*(.73+.64*stitch);
            col+=(sole*.024+.016*seam)*(.76+.24*sin(p.y*19.));
            float fleck=noise(p.xz*4.9+p.y*vec2(3.,8.));
            col=mix(col,silver*.46,smoothstep(.56,.89,fleck)*smoothstep(-4.,-.9,p.y)*.68);
            return col*(.32+.68*smoothstep(.08,4.6,166.8-pos.y));
        }
        vec3 cloth(vec3 N,vec3 V) {
            if (id>8.5 && id<10.5) return calfskin(N,V);
            vec2 uv=vec2(atan(local.x,-local.z)*19.6,local.y);
            float neck=smoothstep(146.,174.,-local.y);
            float facing=smoothstep(-2.,6.,local.z)*neck;
            float ao=(1.-.68*facing)*(.52+.48*smoothstep(124.,147.,-local.y));
            if (id>10.5) ao=.48;
            float thread=float(abs(id-8.)<.45);
            return fabric(pos,N,uv,vec2(ao),thread,.92);
        }
        float lampPool(vec2 g,float x,float z) {
            vec2 q=(g-vec2(x,z))/vec2(83.,99.);
            return exp(-dot(q,q));
        }
        vec3 floorLight(vec3 p,vec3 albedo) {
            vec2 g = vec2(abs(p.x),p.z);
            float a = lampPool(g,paths.x,542.);
            float b = lampPool(g,paths.y,364.);
            float c = lampPool(g,176.,738.);
            float light = max(max(a,b),c);
            float candle = firelight(.05*p.x);
            vec3 color = albedo*vec3(.24,.273,.347)*(.55+.45*skyVisibility(p,2.1));
            color += (albedo+.11)*amber*light*.18*candle;
            color += lamplight(p)*(.039+.204*albedo);
            float base=smoothstep(.845,.989,light);
            color *= 1.-.67*base;
            float foot=min(min(length(g-vec2(paths.x,542.)),length(g-vec2(paths.y,364.))),
                length(g-vec2(176.,738.)));
            color *= .2+.8*smoothstep(6.,20.,foot);
            color += amber*.11*candle*exp(-abs(foot-25.)*.043)*(1.-base);
            float opening = p.x<0.?turn.x:turn.y;
            float gap=max(.0,${window.polarisFlight.door.pin.toFixed(4)}*(1.-cos(opening))-
                ${window.polarisFlight.door.back.toFixed(4)}*sin(opening));
            float spill = (1.-smoothstep(gap,gap+4.+(929.-p.z)*.38,g.x))*exp((p.z-929.)*.018);
            color += amber*spill*smoothstep(.01,.89,opening)*(.08+.51*albedo.r);
            if (step.z>.0) {
                vec2 d = (p.xz-traveller.xz);
                float shadow = dot(d/vec2(34.,54.),d/vec2(34.,54.));
                color *= 1.-.5*exp(-shadow);
            }
            return color;
        }
        void main() {
            vec3 N = normalize(n);
            vec3 V = normalize(eye-pos);
            float grain = noise(pos.xy*1.84+pos.z*.94)-.5;
            vec3 result;
            if (id<1.5) {
                vec2 uv = (.925*pos.xy*929./pos.z+vec2(626.5,994.))/1254.;
                vec3 granite = texture2D(west,uv).rgb;
                float e = .51+.49*max(0.,dot(N,normalize(vec3(-.61,-.55,-.46))));
                vec3 candles = lamplight(pos)*(.29+.71*max(0.,dot(N,normalize(vec3(161.*sign(pos.x),90.,854.)-pos))));
                vec2 material=fract(vec2(pos.x+pos.z*.37,pos.y)/vec2(163.,185.));
                vec3 cutting=texture2D(limestone,material).rgb;
                float relief=cutting.g-texture2D(limestone,material+vec2(.0016,.0012)).g;
                vec3 rock=mix(granite,vec3(dot(granite,vec3(.25,.6,.15))),.53);
                rock=rock*(.451+.82*cutting+.65*relief)+grain*.043;
                result = rock*vec3(.337,.376,.444)*e+(.066+rock*.56)*candles;
            } else if (id>18.5) {
                float side=sign(pos.x);
                vec4 lamp=nearestLamp(pos);
                vec3 key=lamp.xyz;
                vec3 light=fireCentre(lamp)-pos;
                vec3 L=normalize(light);
                float dist=length(light);
                vec3 sky=normalize(vec3(-.42,-.69,-.53));
                vec3 reflected=reflect(-V,N);
                float sheen=pow(max(0.,dot(sky,reflected)),13.);
                float gloss=pow(max(0.,dot(L,reflected)),12.);
                float up=max(0.,-N.y);
                float satin=max(0.,dot(sky,N));
                float shadow=smoothstep(.6,8.2,165.-pos.y);
                float fresnel=pow(clamp(1.-abs(dot(V,N)),0.,1.),3.);
                float intensity=firelight(wickID(key))*(.22+.78*max(0.,dot(L,N)))/(1.+dist*dist*.0037);
                vec3 iron=vec3(.057,.045,.041)*(.82+grain*.27);
                vec3 high=silver*(.23*sheen+.12*fresnel+.032*up+.077*satin);
                vec3 glint=amber*intensity*(.26+.97*gloss+.18*fresnel);
                result=(iron+high*moonLux.x+glint)*(1.+grain*.39)*(.18+.82*shadow);
                if(id>19.5) {
                    vec2 g=(pos.xz-key.xz)*.112+pos.y*.23;
                    vec3 ice=texture2D(powder,fract(g*.09)).rgb;
                    result=ice*silver*moonLux.x*(.27+.35*satin+.105*up)+amber*.034*intensity+grain*.048;
                }
            } else if (id<2.5 || (id>13.5 && id<15.5)) {
                vec3 d=normalize(vec3(sign(pos.x),-.31,-.73));
                float spec=pow(max(0.,dot(reflect(-V,N),d)),19.);
                float rim = max(0.,1.-abs(dot(N,V)));
                result = (vec3(.17,.10,.042)+amber*(.16*rim+.69*spec))*(.94+.23*grain);
                result += silver*.11*max(0.,-N.y);
            } else if (id<5.5) {
                vec4 source=wicks[0]; vec3 closest=source.xyz;
                float radius=60.;
                for (int i=0; i<24; ++i) {
                    vec2 d=pos.xz-wicks[i].xz;
                    float q=dot(d,d);
                    if (q<radius) { source=wicks[i]; closest=source.xyz; radius=q; }
                }
                float bottom=closest.z>849.?120.:closest.z>814.?135.:closest.z>765.?150.:157.;
                float t=smoothstep(-2.,bottom-closest.y,pos.y-closest.y);
                float pulse=firelight(wickID(closest));
                float axis=(pos.x-closest.x)/max(.67,sqrt(radius));
                vec2 pores=vec2(.491+.107*axis,.138+.46*t);
                vec3 skin=texture2D(wax,pores).rgb;
                vec3 light=fireCentre(source)-pos;
                float r=length(light);
                float wall=max(0.,dot(N,normalize(vec3(sign(closest.x),-.58,-.58))));
                float polish=pow(max(0.,dot(N,V)),16.);
                float sss=exp(-abs(pos.y-closest.y)*.159);
                vec3 pigment=mix(vec3(.68,.51,.34),skin,.51);
                float moisture=pow(max(0.,dot(normalize(V+normalize(light)),N)),10.);
                float folds=.55+.45*sin(axis*23.+sin(13.3*t+.3*closest.z)+.43*cos(axis*66.));
                float wrap=.33+.23*wall+.22*max(0.,-N.y)+.15*folds;
                vec3 scatter=vec3(1.,.52,.15)*pulse*(.89*sss+.79/(1.+.043*r*r));
                result=pigment*vec3(.69,.743,.86)*wrap;
                result+=scatter*(.36+.57*skin.r+.6*moisture);
                result+=vec3(1.,.58,.29)*(.09+.14*sss)*folds*moisture;
                result+=.081*lamplight(pos)*skin;
                result+=silver*(.03*polish+.012*grain);
                result*=.41+.59*smoothstep(.0,5.,bottom-pos.y);
            } else if (id<12.5) {
                result = cloth(N,V);
            } else if (id<13.5) {
                result=vec3(.043,.015,.012);
            } else if (id<16.5) {
                float z = pos.z, y = pos.y;
                // Lock the projected snow cap to its nosing, even at an
                // oblique view of the riser. The side return stays stone.
                float course = y<134.9 ? 0. : y<149.9 ? 1. : 2.;
                float top = 120.+course*15.;
                float z0 = 848.-34.*course;
                float f = clamp((z-z0)/(course<.5?81.:34.),0.,1.);
                vec2 uv = vec2(626.5+pos.x*.925*929./max(z,750.),
                    1109.+course*16.6-4.*f+.79*clamp(y-top,0.,15.))/1254.;
                vec3 rock=texture2D(west,uv).rgb;
                vec3 cut=texture2D(limestone,fract(vec2(pos.x*.0061,(pos.y-.43*pos.z)*.00742))).rgb;
                rock=mix(rock,cut*.74,.44);
                rock *= .62+.47*texture2D(powder,abs(fract(pos.xy/370.))).rgb;
                float face = abs(N.y);

                float snow = smoothstep(.72,.97,face)*(.76+.18*noise(pos.xz*.19));
                vec3 fine = texture2D(powder,vec2(.5,0.)+vec2(pos.x/635.,(pos.z-723.)/267.)).rgb;
                float melt = smoothstep(.56,.95,noise(pos.xz*.079)+noise(pos.xz*.33)*.17);
                vec3 mixin = mix(rock*.85,fine*(cut*.26+.71),snow*(1.-melt*.53));
                float nose = exp(-abs(z-z0)*.36);
                mixin += mixin*nose*(.11+.15*noise(pos.xz*.39));
                mixin *= .89+.11*noise(.68*pos.xz);

                result = floorLight(pos,mixin+grain*.12);
                vec4 shade=incident(pos);
                float thaw=1.-.62*snow;
                vec3 retained=shade.rgb*(.894+.26*cut)+grain*.036;
                result=mix(result,retained,shade.a*thaw*.63);
                if (abs(pos.x)>125.) {
                    float ao = 1000.;
                    for (int i=0;i<24;i++) {
                        vec2 q = pos.xz-wicks[i].xz;
                        ao = min(ao,dot(q,q));
                    }
                    result *= .26+.74*smoothstep(13.,101.,ao);
                    result += amber*.072*exp(-ao*.003)*firelight(pos.x*.13);
                }
                result *= .45+.55*smoothstep(0.,10.,abs(pos.z-((course<.5)?929.:z0+34.)));
            }
            if (id>18.5 || (id>2.5 && id<5.5)) {
                vec4 flux=incident(pos);
                result=mix(result,flux.rgb,flux.a*(id>18.5?.38:.18));
            }
            gl_FragColor=vec4(airPath(result,pos),1.);
        }
    `;
    const lightVertex = projection + `
        attribute vec3 pt, uv;
        varying vec3 here, data;
        void main() {
            here=pt;
            data=uv;
            gl_Position=project(pt);
        }
    `;
    const lightFragment = air + `
        varying vec3 here, data;
        void main() {
            if (data.z<0.) {
                // Faceted antique glass. At glancing angles it reflects
                // the moving sky. The inside surface carries warm light.
                vec4 source=nearestLamp(here);
                vec3 offset=here-source.xyz;
                vec3 toward=normalize(eye-here);
                float theta=atan(offset.x,-offset.z)+(.5-data.x)*.785398163;
                vec3 normal=vec3(sin(theta),0.,-cos(theta));
                vec2 q=vec2(here.x+here.z*.61,here.y);
                float bubbles=noise(q*2.2);
                float ripple=noise(q*vec2(.76,.084))-.5;
                normal.xz+=.063*vec2(cos(theta),sin(theta))*ripple;
                normal.y=.032*ripple+.007*(bubbles-.5);
                vec3 ref=reflect(-toward,normalize(normal));
                float fresnel=pow(1.-min(1.,abs(dot(toward,normal))),4.);
                float edge=abs(.5-data.x)*2.;
                vec3 hot=fireCentre(source)-here;
                float height=hot.y;
                float strip=exp(-abs(ref.y+.21)*11.)*(.81+.19*bubbles);
                float spark=exp(-abs(data.x-.18-.052*ripple)*39.);
                float kindle=firelight(wickID(source.xyz));
                float halo=exp(-abs(height)*.153)*kindle;
                float frost=smoothstep(.67,1.64,bubbles+edge*.51+abs(data.y-.5)*.594);
                frost*=1.-.86*halo;
                vec3 sky=silver*(.271+.32*fresnel+.104*ripple+.43*strip+.28*frost)*moonLux.x;
                vec3 hue=mix(sky,amber,.12+.46*halo);
                float reflectance=.044+.138*pow(edge,5.)+.027*bubbles+.045*frost;
                gl_FragColor=vec4(hue,reflectance+.071*spark+.117*fresnel);
                return;
            }
            // Stationary wick, moving gas. Integration is along the
            // projected height of the flame, with a blue inner cone.
            vec2 flame=data.xy;
            float pulse=firelight(data.z);
            float height=flameHeight(data.z);
            float y=clamp(flame.y/height,0.,1.);
            float draft=tiltAt(here,data.z,y);
            float x=flame.x-draft*y*y-.037*sin(11.*time-4.*y+data.z)*y;
            float width=.225*pow(max(0.,1.-y),.72)*(1.-exp(-14.*y));
            float edge=(width-abs(x));
            float tip=smoothstep(-.033,.084,flame.y)*(1.-smoothstep(.87,1.,y));
            float body=smoothstep(-.044,.032,edge)*tip;
            float core=smoothstep(.018,.079,edge)*tip;
            float blue=smoothstep(.0,.106,flame.y)*(1.-smoothstep(.062,.253,flame.y));
            float collar=blue*exp(-abs(x)*19.);
            float corona=exp(-1.41*length(flame-vec2(.01,.32)))*pulse;
            vec3 color=mix(vec3(1.,.436,.096),vec3(1.,.871,.49),body);
            color=mix(color,vec3(1.,.995,.881),core);
            color=mix(color,vec3(.259,.32,.58),collar*.81);
            gl_FragColor=vec4(color,min(1.,body+.54*corona));
        }
    `;
    function accents(gl,object,flames) {
        const vertices=[];
        const paths=[181,372];
        for (const [x,y,z,h] of flames) {
            for (const [u,v] of quad) {
                const a=5*u-2.5, b=2.43-4.45*v;
                vertices.push(x+a*h,y-b*h,z-.095,a,b,Math.abs(x*3.17+z*.17));
            }
        }
        for (const s of [-1,1]) {
            for (const [x,z,h,angle] of [[181,542,72+s*2,.31*s+.01],[372,364,81,.41*s],[176,738,60-s*2,-.13*s]]) {
                const scale=h/76;
                for(let k=0;k<8;k++) for(const [u,v] of quad) {
                    const a=angle+(k+u)*Math.PI/4;
                    vertices.push(x*s+12.12*scale*Math.sin(a),165-(42.2-33*v)*scale,
                        z-12.12*scale*Math.cos(a),u,v,-1);
                }
            }
        }
        return {mesh:mesh(gl,object,new Float32Array(vertices),{pt:3,uv:3}),paths};
    }
    function loadSet(gl,object,data) {
        const [count,total,lights]=new Uint32Array(data,0,3);
        const flames=[];
        for (let j=0;j<lights;j++) flames.push(Array.from(new Float32Array(data,12+j*16,4)));
        const first = 12+lights*16;
        const buffer=gl.createBuffer();
        const index=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
        gl.bufferData(gl.ARRAY_BUFFER,new Uint8Array(data,first,count*10),gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,new Uint16Array(data,first+count*10,total),gl.STATIC_DRAW);
        const layout=['vertex','normal','material'].map(a=>gl.getAttribLocation(object,a));
        return {buffer, index, flames, draw(attrib=layout) {
            gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            gl.vertexAttribPointer(attrib[0],3,gl.SHORT,false,10,0);
            if(attrib[1]>=0) gl.vertexAttribPointer(attrib[1],3,gl.BYTE,true,10,6);
            gl.vertexAttribPointer(attrib[2],1,gl.UNSIGNED_BYTE,false,10,9);
            for (const a of attrib) if(a>=0) gl.enableVertexAttribArray(a);
            gl.drawElements(gl.TRIANGLES,total,gl.UNSIGNED_SHORT,0);
        }};
    }
    window.polarisCourtyard = async (canvas,images,data,signal,fabricData,gateData,arcadeData,reliefData) => {
        const gl = canvas.getContext('webgl',{alpha:true,antialias:true,depth:true});
        if (!gl) return;
        // Never wait for a shader immediately after uploading a material.
        // Give the driver's transfer queue time to drain while the portrait
        // animates. The user can still activate Enter during preparation.
        const breathe=()=>new Promise(resolve=>{
            requestAnimationFrame(()=>setTimeout(resolve,0));
        }).then(()=>signal.throwIfAborted());
        const definition=window.polarisStock?'#define CINEMATOGRAPHY\n#define STRATA 19\n':'#define STRATA 8\n';
        const skyFlow=window.polarisCirculation();
        const wall=program(gl,domeVertex,definition+domeFragment,'The lunar sky');
        await breathe();
        const reflected=air+window.polarisWest.surface(gl);
        const stage = program(gl,projection+skin,reflected+setFragment,'The cloak and cloister');
        await breathe();
        const hands = window.polarisHands(gl,projection,air,signal);
        const votive = program(gl,lightVertex,lightFragment,'Candles');
        await breathe();
        const positions=mesh(gl,wall.object,new Float32Array(quad.flat()),{corner:2});
        const west=await window.polarisWest(gl,projection,air,signal);
        const distant=await window.polarisGrove(gl,projection,air,images[24],signal,breathe);
        await breathe();
        const set = loadSet(gl,stage.object,data);
        const lamps=accents(gl,votive.object,set.flames);
        const textures=[];
        for(let i=0;i<7;i++) {
            textures.push(texture(gl,images[i],i,i===1||i===4));
            if(i===0||i===1||i===3) await breathe();
        }
        await breathe();
        const mantle=texture(gl,images[7],3,true);
        const leatherGrain=texture(gl,images[14],6,true);
        const dress=[];
        for (const [index,data] of fabricData.entries()) {
            await breathe();
            dress.push(window.polarisMantle.create(gl,projection,air,data,signal,index));
        }
        const stone=texture(gl,images[8],1);
        const wax=texture(gl,images[9],4);
        const noise=gl.createTexture();
        gl.activeTexture(gl.TEXTURE7);
        gl.bindTexture(gl.TEXTURE_2D,noise);
        let seed=957;
        const values=Uint8Array.from({length:65536},()=>{
            seed=(Math.imul(seed,1664525)+1013904223)>>>0;
            return seed>>>24;
        });
        gl.texImage2D(gl.TEXTURE_2D,0,gl.LUMINANCE,256,256,0,gl.LUMINANCE,gl.UNSIGNED_BYTE,values);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
        textures.push(noise);
        await breathe();
        const meter=window.polarisIrradiance(values);
        const activeLights=new Float32Array(set.flames.slice(18).flat());
        const gate=window.polarisGate(gl,projection,reflected,hands.shadows,loadSet,images,textures,signal,gateData);
        await breathe();
        const owl=window.polarisEscutcheon(gl,projection,air,images[25],textures,signal);
        const arcade=window.polarisArcade(gl,projection,reflected,arcadeData,images,textures,stone,signal);
        await breathe();
        const sculpture=window.polarisTracery.create(gl,projection,reflected,reliefData,images,signal);
        await breathe();
        const weather=window.polarisWeather(gl,projection,air,signal);
        const current=window.polarisDraught(gl,projection,signal);
        const wake=await window.polarisWake(gl,projection,air,dress,signal,breathe);
        const moonlight=window.polarisMoonlight.create(gl,projection,skin,signal);
        const woodland=await window.polarisWoodland(gl,projection,air,signal,breathe);
        await breathe();
        const programs=[wall,stage,votive];
        for (const effect of programs) {
            gl.useProgram(effect.object);
            ['west','oak','powder','saints','oxide','leather','moon','noiseMap'].forEach((name,slot)=>{
                if (effect.u[name]) gl.uniform1i(effect.u[name],slot);
            });
        }
        gl.useProgram(stage.object);
        gl.uniform1i(stage.u.wax,4);
        gl.uniform1i(stage.u.limestone,1);
        gl.uniform4fv(stage.u.wicks,new Float32Array(set.flames.flat()));

        gl.uniform1i(stage.u.wool,3);
        gl.uniform1i(stage.u.grainMap,6);
        let constellation;
        try{
            constellation=window.polarisConstellation?.(gl,signal);
        }catch(err){
            console.warn('Using the direct moon exposure.',err);
        }
        const snow=window.polarisSnow(gl,projection,reflected,images.slice(10,14),signal,distant.beneath);
        await breathe();
        for (const slot of [0,2,5,6]) {
            gl.activeTexture(gl.TEXTURE0+slot);
            gl.bindTexture(gl.TEXTURE_2D,textures[slot]);
        }
        gl.enable(gl.DEPTH_TEST);
        gl.depthFunc(gl.LEQUAL);
        gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
        signal.addEventListener('abort',()=>{
            for (const tex of textures) gl.deleteTexture(tex);
            gl.deleteTexture(mantle);
            gl.deleteTexture(leatherGrain);
            gl.deleteTexture(stone);
            gl.deleteTexture(wax);
            for (const b of [positions,set,lamps.mesh]) gl.deleteBuffer(b.buffer);
            gl.deleteBuffer(set.index);
            for (const p of programs) gl.deleteProgram(p.object);
        },{once:true});
        return v => {
            const {width,height,focal,eye,tilt,pan,roll,x,y,t,age,cue,body,gait} = v;
            const inside=frustum(v);
            const angles=window.polarisHinges(cue);
            const sealOpacity=window.polarisFlight.sealOpacity(cue);
            const [beam,overcast]=meter(t+15.497);
            const moon=Math.max(.66,Math.min(1.21,.624+1.89*(beam-.5)));
            function use(p,shape) {
                gl.useProgram(p.object);
                const u=p.u;
                gl.uniform3fv(u.eye,eye);
                gl.uniform3f(u.sensor,width,height,focal);
                gl.uniform4f(u.view,x,y,tilt,roll);
                gl.uniform1f(u.yaw,pan);
                if (u.time) gl.uniform1f(u.time,t);
                if (u.moonLux) gl.uniform2f(u.moonLux,moon,.54+1.32*overcast);
                if (u.lanterns) gl.uniform4fv(u.lanterns,activeLights);
                if (u.wind) gl.uniform1f(u.wind,t);
                if (u.turn) gl.uniform2f(u.turn,angles[0],angles[1]);
                if (u.cue) gl.uniform1f(u.cue,cue);
                if (u.sealOpacity) gl.uniform1f(u.sealOpacity,sealOpacity);
                if (p!==west && u.early) west.light(u);
                if (u.traveller) gl.uniform4fv(u.traveller,body);
                if (shape) shape.bind();
            }
            west.align(v.exposure??9.12);
            gl.disable(gl.BLEND);
            if (gait[2]) for (const panel of dress) panel.update(5.2+cue);
            const pathVisible=eye[2]<864 && inside(0,145,543,6900,346,6650);
            moonlight.cast(v,set,dress,use,pathVisible&&eye[2]<610?woodland:null);
            const reaching=cue>-.671 && cue<1.077;
            if (reaching) hands.draw(use,textures[5],true);
            const impression=!(v.exposure<5.08) && constellation?.begin(v.imprint);
            gl.viewport(0,0,canvas.width,canvas.height);
            gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
            gl.activeTexture(gl.TEXTURE1);
            gl.bindTexture(gl.TEXTURE_2D,stone);
            if(cue<.71){
                // Sky behind the west front. The tracking shot turns into
                // the opening on its own axis and has no sky in the nave.
                if(eye[2]<758) {
                    use(wall,positions);
                    skyFlow(gl,wall.u,t);
                    gl.uniform2fv(wall.u.celestial,v.celestial||window.polarisFlight.moon);
                    gl.uniform1f(wall.u.latent,impression?0:1);
                    gl.depthMask(false);
                    gl.drawArrays(gl.TRIANGLES,0,6);
                    gl.depthMask(true);
                    if(impression)constellation.captureSky();
                    if(v.exposure<5.08){
                        if(v.exposure>2.19){
                            gl.enable(gl.BLEND);
                            use(weather);
                            weather.draw(width,v.exposure);
                        }
                        return;
                    }
                }
                if(eye[2]<811) {
                    use(west);
                    west.draw(inside,v.exposure===undefined?5:v.imprint);
                }
                if (eye[2]<449 && (inside(1101,-711,1312,7104,1788,6197)||inside(-1101,-711,1312,7104,1788,6197))) distant.draw(use,textures[0]);
                if (eye[2]<895 && inside(0,-176,844,291,132,94)) {
                    gl.activeTexture(gl.TEXTURE4);
                    gl.bindTexture(gl.TEXTURE_2D,textures[3]);
                    use(sculpture);
                    sculpture.draw();
                }
                for(const slot of [2,3,5]) {
                    gl.activeTexture(gl.TEXTURE0+slot);
                    gl.bindTexture(gl.TEXTURE_2D,textures[slot]);
                }
            }
            if (eye[2]<893) {
                use(woodland);
                woodland.draw(t,inside);
            }
            if (eye[2]<880 && inside(0,-131,887,370,328,125)) {
                use(arcade);
                arcade.draw(gait[2]);
            }
            if (inside(0,-24,991,136,151,84)) {
                use(gate);
                gate.draw(angles);
                if(sealOpacity>0){
                    use(owl);
                    owl.draw(sealOpacity);
                }
            }
            gl.activeTexture(gl.TEXTURE1);
            gl.bindTexture(gl.TEXTURE_2D,stone);
            gl.activeTexture(gl.TEXTURE4);
            gl.bindTexture(gl.TEXTURE_2D,wax);
            use(stage);
            moonlight.bind(stage.u,5);
            gl.activeTexture(gl.TEXTURE3);
            gl.bindTexture(gl.TEXTURE_2D,mantle);
            gl.uniform4fv(stage.u.boots,v.feet);
            gl.activeTexture(gl.TEXTURE6);
            gl.bindTexture(gl.TEXTURE_2D,leatherGrain);
            gl.uniform3fv(stage.u.step,gait);
            gl.uniform3f(stage.u.paths,...lamps.paths,0);
            if(gait[2] || inside(0,29,624,416,165,326)) set.draw();
            gl.bindTexture(gl.TEXTURE_2D,textures[6]);
            if (gait[2]) for (const panel of dress) {
                use(panel);
                moonlight.bind(panel.u,5);
                panel.draw();
            }
            if (pathVisible) {
                use(snow);
                moonlight.bind(snow.u,4);
                gl.activeTexture(gl.TEXTURE3);
                gl.bindTexture(gl.TEXTURE_2D,sculpture.lancet);
                snow.draw(lamps.paths,v,textures);
            }
            gl.activeTexture(gl.TEXTURE5);
            gl.bindTexture(gl.TEXTURE_2D,textures[5]);
            gl.enable(gl.BLEND);
            if (cue<.3 && inside(0,-32,624,334,194,311)) {
                use(votive,lamps.mesh);
                gl.depthMask(false);
                gl.drawArrays(gl.TRIANGLES,0,lamps.mesh.count);
                gl.depthMask(true);
            }
            if (age>3.15 && cue<-.45) {
                if (eye[2]<550) {
                    use(woodland.mist);
                    woodland.mist.draw(t,width);
                }
                use(weather);
                weather.draw(width,v.exposure);
                if (gait[2]) {
                    use(wake);
                    wake.draw(5.2+cue,width);
                }
            }
            if (reaching) {
                gl.activeTexture(gl.TEXTURE3);
                gl.bindTexture(gl.TEXTURE_2D,mantle);
                gl.activeTexture(gl.TEXTURE6);
                gl.bindTexture(gl.TEXTURE_2D,leatherGrain);
                hands.draw(use,textures[5],false);
            }
            if (cue>.21 && cue<2.) {
                use(current);
                current.draw(cue,width);
            }
            if(impression) constellation.print(v);
        };
    };
})();
