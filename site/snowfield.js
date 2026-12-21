// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Physical relief, albedo, GL normals and roughness from Snow 02 by
// Rob Tuytel, Poly Haven. https://polyhaven.com/a/snow_02 (CC0)
(() => {
    'use strict';
    // A 3 cm press under each sole is applied to the geometry as well as
    // the micro-normal. The original heel strike owns all three marks.
    const strikes=window.polarisStride.prints.length/4;
    const surface=`
        uniform sampler2D heightMap;
        uniform vec4 prints[${strikes}];
        uniform vec3 paths;
        uniform float cue;
        vec2 uvAt(vec2 p) {
            return mat2(.974,-.226,.226,.974)*vec2(p.x,-p.y)/238.;
        }
        vec4 bootprint(vec2 p) {
            vec4 best=vec4(6.,0.,0.,0.);
            if(p.x< -352. && abs((p.y-182.38)*.847-(p.x+462.25)*.532)>93.) return best;
            if(p.x>32. || p.y>797.) return best;
            for (int i=0;i<${strikes};i++) {
                vec4 hit=prints[i];
                vec2 q=p-hit.xy;
                if (abs(q.x)>35. || abs(q.y)>35. || cue+5.32<hit.w) continue;
                float c=cos(hit.z),s=sin(hit.z);
                q=mat2(c,s,-s,c)*q;
                // A cut heel, narrow waist and turned-in toe. Roll the
                // footprint forward as weight transfers off the heel.
                float rise=cue+5.2-hit.w;
                float pressure=smoothstep(-.025,.062,rise-.0044*q.y);
                // Shear throws snow towards the outside of each foot.
                float outstep=sign(mod(float(i),2.)-.5);
                q.x+=outstep*.015*max(0.,q.y);
                float width=5.87+.68*exp(-abs(q.y-12.)*.32);
                vec2 last=(q-vec2(-.51*sign(mod(float(i),2.)-.5),11.9))/vec2(width,11.1);
                vec2 block=(q-vec2(0.,-1.34))/vec2(5.64,6.6);
                float sole=length(last);
                float heel=pow(dot(block*block,block*block),.25);
                float d=min(sole,heel)+1.7*(1.-pressure);
                if (d<best.x) {
                    vec2 grad=(sole<heel?last:block);
                    float ribs=smoothstep(.04,.53,sin(q.y*2.93+abs(q.x)*.83));
                    float fluting=(.21+.79*ribs)*(.82+.18*sign(q.x)*outstep);
                    fluting*=1.-smoothstep(.68,1.2,d);
                    best=vec4(d,fluting,mat2(c,-s,s,c)*grad);
                }
            }
            return best;
        }
        float rim(vec2 g) {
            vec2 q=vec2(abs(g.x),g.y);
            float lamp=min(length(q-vec2(paths.x,542.)),length(q-vec2(paths.y,364.)));
            return min(lamp,length(q-vec2(176.,738.)));
        }
    `;
    const vs=`
        attribute vec2 ground;
        varying vec3 world;
        varying vec2 bank;
        void main() {
            float x=abs(ground.x);
            vec2 uv=uvAt(ground);
            float frost=.0;
            float mound=smoothstep(233.,509.,x);
            float end=smoothstep(586.,843.,ground.y)*smoothstep(262.,393.,x);
            float drift=.47;
            #ifdef RELIEF
                drift=texture2D(heightMap,uv*.43+vec2(.23,.51)).r;
                frost=texture2D(heightMap,uv).r-.566;
            #endif
            float border=mound*23.+end*16.;
            border+=smoothstep(371.,791.,x)*(17.+34.*drift);
            border+=16.*smoothstep(338.,611.,x)*(1.-smoothstep(365.,528.,ground.y));
            vec2 base=ground-(ground.x<0.?vec2(-573.,489.):vec2(632.,563.));
            float tree=length(base/vec2(45.,52.));
            float plinth=length((vec2(x,ground.y)-vec2(265.,805.))/vec2(49.,46.));
            float weight=smoothstep(12.,36.,rim(ground));
            float powder=(4.7+12.*mound)*frost+(drift-.55)*5.2+border*(drift+.21);
            powder=powder*weight+(1.-weight)*1.13;
            powder=mix(powder, min(1.3,powder),smoothstep(723.,784.,ground.y)*(1.-smoothstep(252.,308.,x)));
            powder+=exp(-abs(plinth-.81)*2.9)*(6.4+7.1*frost);
            powder+=exp(-tree*tree*.78)*(15.+7.4*frost-8.*smoothstep(.14,.8,-base.x/33.));
            vec4 boot=bootprint(ground);
            float imprint=boot.x+frost*.37;
            float press=1.-smoothstep(.47,1.26,imprint);
            float ridge=1.-smoothstep(.013,.46,abs(imprint-1.15));
            ridge*=.78+frost*.86+drift*.71;
            // Compacted snow supports the heel at the same height
            // stride.js uses for a planted ankle. The pressure levels
            // bumps that would otherwise leave a gap under the tread.
            // Long dunes wind between snow-laden boughs. The camera
            // crosses the hollow from the west. Keep the carriage clear
            // without flattening the banks on either side of its track.
            float outer=smoothstep(721.,1910.,length(ground));
            vec2 ridgeDir=vec2(.866,-.5);
            float shoal=sin(dot(ground,ridgeDir)*.00331+drift*1.026);
            float swell=.43+.19*sin(ground.x*.00247-ground.y*.00164)+.527*(drift-.47);
            float hairline=sin(.016*ground.x+.0073*ground.y+1.66*shoal);
            float west=abs(ground.x-.96*ground.y+352.);
            float lane=min(west,abs(ground.x));
            float verge=smoothstep(213.,1270.,lane);
            float aisle=smoothstep(-1614.,-741.,ground.y)*smoothstep(641.,1421.,x);
            float earth=mix(5.,17.+19.*shoal+35.*swell,verge);
            powder=mix(powder,earth+6.7*hairline+11.7*frost,outer);
            powder=mix(powder,13.+drift*49.,.51*aisle*outer);
            powder*=1.-.23*smoothstep(471.,870.,ground.y)*outer;
            // A trampled path emerges between the firs. Keep its snow
            // on the plane used for the inverse kinematics, including
            // between heel strikes at the edge of the old snowbank.
            float path=abs(dot(ground-vec2(-462.25,182.38),vec2(-.532,.847)));
            float trail=(1.-smoothstep(43.,138.,path))*(1.-smoothstep(-301.,-202.,ground.x));
            powder=mix(powder,.79+2.11*frost+.68*(drift-.5),trail);
            float bed=mix(165.-powder,166.22+.26*boot.y,press);
            world=vec3(ground.x,bed-ridge*.68,ground.y);
            bank=vec2(mound,drift);
            gl_Position=project(world);
        }
    `;
    const fs=`
        varying vec3 world;
        varying vec2 bank;
        uniform sampler2D snowMap, normalMap, properties, lancet, understorey;
        uniform vec4 traveller;
        uniform vec4 boots[4];
        uniform float present;
        vec3 transmitted(vec3 p, vec3 N) {
            // Reverse the light path from the snow to a lamp inside the
            // transept. Intersect it with the leaded window, using the
            // very same elevation and glass as the visible west wall.
            float s=sign(p.x);
            vec3 source=vec3(462.*s,-262.,1103.);
            vec3 ray=source-p;
            vec2 entry=p.xy+ray.xy*((942.-p.z)/max(1.,ray.z));
            vec2 pane=entry*(.925*929./942.);
            vec2 uv=vec2(.5+(abs(pane.x)-368.5)/124.,(pane.y+337.)/295.);
            vec2 edge=abs(uv-.5);
            float cut=1.-smoothstep(.28,.5,max(edge.x,edge.y));
            if(cut<=0.)return vec3(0.);
            vec3 lead=texture2D(lancet,uv,2.2).rgb;
            float distance=dot(ray,ray);
            float flux=.31*max(0.,dot(N,normalize(ray)))/(1.+distance*.0000024);
            float shade=1.;
            if(present>.5) {
                float t=clamp(dot(traveller.xz-p.xz,ray.xz)/max(.01,dot(ray.xz,ray.xz)),0.,1.);
                float separation=length(traveller.xz-p.xz-t*ray.xz);
                shade=.12+.88*smoothstep(12.,43.,separation);
            }
            return lead*lead*vec3(1.,.74,.57)*cut*flux*shade*firelight(2.17*s);
        }
        // A lantern is lower than the traveller's knee. Trace its light
        // between the two moving legs, using the same ankle, shin and
        // heel rotation that drive the visible shoe and the wool.
        float blockFoot(vec3 p,vec3 ray,vec4 foot,vec4 knee) {
            vec3 shank=knee.xyz-foot.xyz;
            float inv=1./min(-.01,shank.y);
            vec2 o=p.xz-foot.xz-shank.xz*((p.y-foot.y)*inv);
            vec2 d=ray.xz-shank.xz*ray.y*inv;
            float t=clamp(-dot(o,d)/max(.01,dot(d,d)),0.,1.);
            float h=foot.y-p.y-t*ray.y;
            float penumbra=1.3+t*7.;
            float shin=(1.-smoothstep(6.-penumbra,7.3+penumbra,length(o+t*d)))*
                smoothstep(-5.,-.3,h)*(1.-smoothstep(36.,45.,h));
            vec3 dir=vec3(sin(foot.w),sin(knee.w),cos(foot.w));
            vec3 turn=vec3(dir.z,0.,-dir.x);
            vec3 local=p-foot.xyz-dir*6.-vec3(0.,2.,0.);
            vec3 a=vec3(dot(local,turn),local.y-knee.w*dot(local,dir),dot(local,dir))/vec3(5.9,6.,15.1);
            vec3 b=vec3(dot(ray,turn),ray.y-knee.w*dot(ray,dir),dot(ray,dir))/vec3(5.9,6.,15.1);
            float k=clamp(-dot(a,b)/max(.01,dot(b,b)),0.,1.);
            float toe=1.-smoothstep(.79-.63*k,1.21+1.04*k,length(a+b*k));
            return max(shin,toe);
        }
        vec3 candle(vec3 p,vec3 N,vec3 V,vec3 wick,float rough,float frost) {
            vec4 source=nearestLamp(wick);
            vec3 ray=fireCentre(source)-p;
            float r=length(ray);
            vec3 L=ray/r;
            float light=max(0.,dot(L,N));
            float spec=pow(max(0.,dot(normalize(L+V),N)),mix(178.,27.,rough));
            float incident=.89/(1.+.00039*r*r);
            float diffusion=.34+.69*light;
            float glint=spec*(.21+frost*.67);
            // Warm light falls through an octagonal lantern. Project the
            // mullions onto the snow, broadening them away from the glass.
            float bearing=atan(L.x,L.z)+windAt(wick,time-.17)*.013+sign(wick.x)*(.31-.44*step(670.,wick.z)+.10*(1.-step(427.,wick.z)));
            float bar=abs(sin(4.*bearing));
            float penumbra=smoothstep(.09,.29+r*.0016,bar);
            float glass=.64+.36*penumbra;
            float shadow=1.;
            if (present>.5) {
                float along=clamp(dot(traveller.xz-p.xz,ray.xz)/max(.001,dot(ray.xz,ray.xz)),0.,1.);
                float d=length(traveller.xz-p.xz-along*ray.xz);
                if(d<67.) {
                    float legs=max(blockFoot(p,ray,boots[0],boots[1]),blockFoot(p,ray,boots[2],boots[3]));
                    float height=traveller.y-(p.y+along*ray.y);
                    float hem=smoothstep(11.,29.,height)*(1.-smoothstep(27.,47.,d));
                    shadow=1.-.91*max(legs,hem);
                }
            }
            return amber*incident*(1.41*diffusion+glint)*firelight(wickID(source.xyz))*shadow*glass;
        }
        // Reflection at the pressure crust. The light has finite size,
        // so one lobe travels with the eye, a softer one catches the
        // chipped edges of the track. Forward is the real source plane.
        float specular(vec3 R,vec3 toSource,vec2 size,float width) {
            float distance=max(1.,length(toSource));
            vec3 L=toSource/distance;
            float clearness=smoothstep(.0,.226,dot(L,R));
            vec2 delta=(R.xy*L.z-L.xy*R.z)/(size/distance+vec2(width,width*1.73));
            float f=dot(delta,delta);
            return clearness*(exp(-f)+.193/(1.+.39*f));
        }
        vec3 crust(vec3 V,vec3 N,vec3 micro,vec2 g,float pressure,float luster) {
            // Compressed patches mirror the glass, including the
            // shadow of a passing leg. Dry loose snow stays diffuse.
            float ripple=.042+.218*(1.-pressure)+.126*luster;
            vec3 normal=normalize(mix(vec3(0.,-1.,0.),N,ripple*.482)+
                                  vec3(micro.x,.0,micro.y)*ripple*.201);
            vec3 R=reflect(-V,normal);
            float fresnel=.062+.938*pow(1.-clamp(dot(V,normal),.0,1.),4.74);
            float stain=0.;
            float sight=0.;
            if(R.z>.1) {
                for(int i=0;i<6;i++) {
                    vec4 source=lanterns[i];
                    vec3 path=fireCentre(source)-world;
                    float response=specular(R,path,vec2(4.2,7.),.024+.047*luster);
                    response*=1./(1.+.0000031*dot(path,path));
                    if(present>.5 && response>.003) {
                        float t=clamp(dot(traveller.xz-g,path.xz)/max(1.,dot(path.xz,path.xz)),0.,1.);
                        response*=.07+.93*smoothstep(10.,26.,length(traveller.xz-g-t*path.xz));
                    }
                    sight+=response*firelight(wickID(source.xyz));
                }
                float side=sign(g.x);
                stain=specular(R,vec3(side*550.,-167.,847.)-world,vec2(54.,109.),.073)*.138;
                stain+=specular(R,vec3(side*1459.,-1068.,972.)-world,vec2(198.,478.),.123)*.187;
                stain+=specular(R,vec3(0.,-2368.,914.)-world,vec2(376.),.15)*.22;
            }
            vec3 fire=vec3(1.,.57,.234)*(.649*sight+stain);
            vec3 light=normalize(vec3(.076,-.384,.91));
            vec3 blue=vec3(.186,.259,.348)*(.249+.81*pow(max(0.,dot(R,light)),13.))*
                      (.49+.51*moonLux.x);
            return (blue+fire)*fresnel*pressure;
        }
        float shadowFoot(vec4 foot,float tilt) {
            vec2 q=world.xz-foot.xz;
            vec2 k=mat2(cos(foot.w),sin(foot.w),-sin(foot.w),cos(foot.w))*q;
            float lift=max(0.,world.y-foot.y-7.65*cos(tilt)-sin(tilt)*clamp(k.y,-7.,21.3));
            vec2 heel=(k+vec2(0.,1.28))/vec2(5.2,6.13);
            vec2 ball=(k-vec2(0.,11.9))/vec2(6.2,11.3);
            float footprint=min(length(ball),pow(dot(heel*heel,heel*heel),.25));
            float contact=exp(-.32*lift)*(1.-smoothstep(.84,1.47+.08*lift,footprint));
            k=(k-vec2(0.,6.5))/vec2(10.2+lift*.41,19.+lift*.27);
            float shadow=exp(-dot(k,k)-.07*lift);
            return max(.05,(1.-.84*contact)*(1.-.79*shadow));
        }
        void main() {
            vec2 ground=world.xz;
            vec2 uv=uvAt(ground);
            vec3 albedo=texture2D(snowMap,uv).rgb;
            vec3 local=texture2D(normalMap,uv,-.88).rgb*2.-1.;
            vec3 micro=texture2D(normalMap,uv*3.81+.381).rgb*2.-1.;
            vec2 arm=texture2D(properties,uv).rg;
            float height=texture2D(heightMap,uv).r;
            float frost=smoothstep(.72,.931,texture2D(noiseMap,ground*.014).r);
            vec2 slope=vec2(texture2D(heightMap,uv+vec2(.012,0.)).r-height,
                texture2D(heightMap,uv+vec2(0.,.012)).r-height);
            vec3 N=normalize(vec3(local.x+.31*micro.x-2.8*slope.x,-1.05*local.z,-local.y-.31*micro.y+2.8*slope.y));
            N.x+=sign(world.x)*bank.x*.125;
            vec4 mark=bootprint(ground);
            if (mark.x<2.) {
                // The crust breaks into small chunks when the sole rolls
                // through. Softer packed snow remains visible on the bed.
                float crumble=noise(.93*ground)+.55*noise(ground*.38);
                float d=mark.x+.149*local.x+.112*micro.y+.18*(crumble-.74);
                float edge=1.-smoothstep(.69,1.22,d);
                float lift=1.-smoothstep(.02,.26,abs(1.11-d));
                float thrown=lift*smoothstep(.11,.92,crumble+.35*micro.x);
                albedo*=1.+thrown*(.34+.41*micro.x)-edge*(.249+.109*mark.y);
                albedo+=.033*thrown;
                N=mix(N,vec3(.03,-1.,.025),edge*.31);
                float slope=(1.-smoothstep(.02,.47,abs(.83-d)))*1.22-thrown*.66;
                N.xz-=slope*mark.zw;
                N=normalize(N);
            }
            vec3 V=normalize(eye-world);
            float s=sign(world.x);
            float moon=max(0.,dot(N,normalize(moonRay)));
            float visibility=skyVisibility(world,1.86);
            vec3 shade=vec3(.169,.231,.351)*(.318+moon*moonLux.x*.72*(.18+.82*visibility));
            shade+=vec3(.032,.039,.058)*height+.017*bank.y;
            vec3 warm=candle(world,N,V,vec3(s*paths.x,141.,542.),arm.y,frost);
            warm+=candle(world,N,V,vec3(s*paths.y,136.,364.),arm.y,frost);
            warm+=candle(world,N,V,vec3(s*176.,143.,738.),arm.y,frost);
            vec2 wall=vec2(abs(world.x),world.z);
            vec2 pool=(wall-vec2(347.,739.))/vec2(113.,191.);
            warm+=amber*firelight(2.11*s)*(.044*exp(-dot(pool,pool)));
            vec3 lit=(1.242*shade+.67*warm+lamplight(world)*.121)*albedo*(.53+.46*arm.x);
            // Receive the lantern cage shadows on the path. The deeper
            // snowbanks, contact shadows and fresh prints remain dynamic.
            if(world.z>81. && world.z<796. && abs(world.x)<690.) {
                vec4 capture=incident(world);
                float drift=smoothstep(81.,307.,world.z)*(1.-smoothstep(721.,796.,world.z));
                float struck=smoothstep(.7,1.3,mark.x)*(1.-smoothstep(455.,690.,abs(world.x)));
                vec3 reflection=capture.rgb*(.85+.29*albedo);
                lit=mix(lit,reflection,drift*struck*capture.a*.364);
            }
            if(abs(world.x)>86. && world.z>360.) lit+=transmitted(world,N)*albedo;
            // Ornamental lamp feet, step risers and the passing pilgrim
            // occlude a different part of the sky at every point.
            lit*=.13+.87*smoothstep(9.,25.,rim(ground));
            float base=length((vec2(abs(ground.x),ground.y)-vec2(265.,805.))/vec2(43.,41.));
            lit*=.19+.81*smoothstep(.78,1.52,base);
            float edge=length(max(vec2(abs(world.x)-224.4,780.-world.z),0.));
            lit*=.46+.54*smoothstep(.0,26.,edge);
            lit*=.89+.22*height+.46*length(slope);
            if (present>.5) {
                // Out beyond the fine contact map, cast the moving
                // silhouette onto the path along the same lunar ray.
                vec2 offset=ground-traveller.xz;
                vec2 ray=-moonRay.xz*179.;
                float foot=clamp(dot(offset,ray)/dot(ray,ray),0.,1.);
                float r=length(offset-foot*ray);
                float far=smoothstep(619.,759.,max(-ground.x,433.-ground.y));
                float shade=(1.-smoothstep(11.,37.,r+9.*foot))*far;
                lit*=1.-.41*shade;
                vec2 d=offset/vec2(42.,53.);
                lit*=(1.-.53*exp(-dot(d,d)))*shadowFoot(boots[0],boots[1].w)*shadowFoot(boots[2],boots[3].w);
            }
            lit*=.747+.329*height+.552*length(local.xy)+.104*micro.x;
            // Ice facets are anchored in the snow, appearing only when
            // a moving eye crosses the specular lobe of a crystal.
            float nearEye=1.-smoothstep(155.,596.,length(eye-world));
            float crystal=noise(ground*1.87);
            vec3 facet=normalize(N+vec3(micro.x,.03,micro.y)*1.46);
            float flash=pow(max(0.,dot(normalize(V+normalize(moonRay)),facet)),81.);
            lit+=silver*moonLux.x*visibility*flash*smoothstep(.82,.98,crystal)*nearEye*.27;
            lit+=.21*visibility*frost*pow(max(0.,dot(normalize(V+normalize(moonRay)),N)),23.);
            // Occlusion under the outer boughs gathers where the drift
            // reaches the skirts of the spruces and scatters on exposed
            // banks. Keep the outside of the grove below the path light.
            float west=length((ground-vec2(-653.,42.))/vec2(129.,138.));
            float east=length((ground-vec2(786.,125.))/vec2(147.,139.));
            float spruce=length((ground-vec2(-573.,489.))/vec2(89.,117.));
            float fir=length((ground-vec2(632.,563.))/vec2(96.,107.));
            float canopy=min(min(spruce,fir),min(west,east));
            float contact=exp(-canopy*canopy*1.7);
            float groundLight=.27+.73*smoothstep(.214,1.537,canopy);
            lit*=groundLight*(1.-.32*contact);
            float reach=length((ground-vec2(470.*sign(ground.x),794.))/vec2(174.,234.));
            lit+=amber*.033*exp(-reach*reach)*firelight(1.78*s);
            float hill=smoothstep(589.,2416.,length(ground));
            float lane=min(abs(ground.x-.96*ground.y+352.),abs(ground.x));
            float shadeLine=smoothstep(311.,976.,lane);
            float track=mix(.64*smoothstep(355.,821.,abs(world.x)),.49*shadeLine,hill);
            lit*=1.-track;
            // Broken openings in the front of the approaching squall.
            // Neighbouring drifts share the cloud shadow but reflect
            // different amounts of its cold edge.
            vec2 breeze=ground*.00093+vec2(.041,-.018)*time;
            float shadeBank=noise(breeze)+.249*noise(3.68*breeze);
            float blueIce=.5+.5*sin(.00392*ground.x-.00656*ground.y+4.11*shadeBank);
            lit*=mix(1.,.63+.49*smoothstep(.327,.899,shadeBank)+.198*blueIce,hill);
            lit+=vec3(.006,.012,.027)*hill*(.326+.64*blueIce);
            // Wind-driven ripples run across the path. The broken
            // compressions are stationary except for cloud shadows.
            vec2 stone=vec2(ground.x-.26*ground.y,.75*ground.y+.21*ground.x);
            float bed=noise(stone*.0038);
            float cut=noise(stone*vec2(.047,.13)+2.694*bed);
            float crumbs=noise(stone*vec2(.16,.346)+3.21*cut);
            float crusted=noise(stone*.0168+1.616*bed);
            float eroded=crusted*.41+bed*.43+.096*cut+.067*crumbs;
            float clearing=1.-smoothstep(221.,719.,lane);
            float wet=smoothstep(.394,.677,eroded-.15*local.z+.146);
            float polish=(.051+.949*clearing)*wet;
            polish*=1.-smoothstep(713.,754.,ground.y);
            polish*=.44+.56*smoothstep(.51,.89,mark.x);
            // A modest reduction of diffuse energy accompanies the
            // clear specular lobe of ice. Leave the sky in the shadows.
            float grit=.719+.464*cut+.21*crumbs;
            float wash=.77+.31*smoothstep(.186,.883,bed)+.155*crusted;
            lit*=mix(1.,wash*grit,.636+.364*hill);
            lit*=1.-polish*.238;
            lit+=crust(V,N,micro,ground,polish,.82*arm.y+.09*cut)*(.21+.79*visibility);
            float glimmer=pow(max(.0,1.-abs(dot(N,V))),4.);
            lit+=vec3(.019,.037,.06)*glimmer*hill*(.44+1.1*bed);
            float ripple=sin(stone.x*.0163+stone.y*.051+8.*bed+2.1*cut);
            lit*=1.+.152*ripple*hill*(1.-.43*polish);
            vec2 grove=(ground+vec2(0.,2211.))/14452.+.5;
            vec2 umbra=texture2D(understorey,grove,.82).rg;
            vec2 penumbra=texture2D(understorey,grove,2.73).rg;
            float occlusion=.47*umbra.r+.53*penumbra.r;
            float castMoon=.66*umbra.g+.34*penumbra.g;
            float fade=1.-smoothstep(6511.,7081.,max(abs(ground.x),abs(ground.y+2211.)));
            lit*=mix(1.,(.97-.37*castMoon)*(.97-.46*occlusion),fade);
            gl_FragColor=vec4(airPath(lit,world),1.);
        }
    `;
    window.polarisSnow=(gl,projection,air,images,signal,beneath)=>{
        const {program,texture}=window.PolarisGL;
        const displacement=gl.getParameter(gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS)>0;
        const {object,u}=program(gl,projection+surface+(displacement?'\n#define RELIEF\n':'')+vs,
            air+window.polarisMoonlight.receive+surface+fs,'Snowfield');
        const units=[0,2,5,6];
        const maps=images.map((im,i)=>texture(gl,im,units[i],true));
        ['snowMap','heightMap','normalMap','properties'].forEach((name,i)=>gl.uniform1i(u[name],units[i]));
        gl.uniform1i(u.noiseMap,7);
        gl.uniform1i(u.lancet,3);
        gl.uniform1i(u.understorey,1);
        gl.uniform4fv(u.prints,window.polarisStride.prints);
        const rows=242,cols=264;
        const coords=[],faces=[];
        for (let i=0;i<=rows;i++) {
            for (let j=0;j<=cols;j++) {
                const x=j/cols*2-1;
                // Concentrate the triangles within the lanterns. The outer
                // snowbanks take larger triangles beyond the camera track.
                const side=x*Math.pow(Math.abs(x),14);
                const near=Math.max(0,1-i/37);
                coords.push(x*(294+254*x*x*x*x)+13887*side,124+856*i/rows-8537*near*near*near+11781*Math.pow(Math.max(0,(i-215)/27),3));
                if (j<cols && i<rows) {
                    const a=i*(cols+1)+j,b=a+cols+1;
                    faces.push(a,b,b+1,a,b+1,a+1);
                }
            }
        }
        const position=gl.getAttribLocation(object,'ground');
        const buffer=gl.createBuffer(),index=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
        gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(coords),gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,new Uint16Array(faces),gl.STATIC_DRAW);
        const total=faces.length;
        signal.addEventListener('abort',()=>{
            maps.forEach(m=>gl.deleteTexture(m));
            gl.deleteBuffer(buffer);
            gl.deleteBuffer(index);
            gl.deleteProgram(object);
        },{once:true});
        return {
            object,u,draw(paths,view,restore) {
                maps.forEach((map,i)=>{
                    gl.activeTexture(gl.TEXTURE0+units[i]);
                    gl.bindTexture(gl.TEXTURE_2D,map);
                });
                gl.activeTexture(gl.TEXTURE1);
                gl.bindTexture(gl.TEXTURE_2D,beneath);
                gl.uniform3f(u.paths,...paths,0);
                gl.uniform1f(u.present,view.gait[2]);
                gl.uniform4fv(u.boots,view.feet);
                gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
                gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
                gl.vertexAttribPointer(position,2,gl.FLOAT,false,8,0);
                gl.enableVertexAttribArray(position);
                gl.drawElements(gl.TRIANGLES,total,gl.UNSIGNED_SHORT,0);
                units.forEach(slot=>{
                    gl.activeTexture(gl.TEXTURE0+slot);
                    gl.bindTexture(gl.TEXTURE_2D,restore[slot]);
                });
            }
        };
    };
})();
