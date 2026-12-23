// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// PC-0001, an illustration of a proposed card. All three cameras share
// the same rounded solids, inlays, contact pads, bonds and five windings.
(() => {
    'use strict';
    if (!window.PolarisGL) return;
    const {prepare,texture,mesh}=window.PolarisGL;
    const {sin,cos,PI}=Math;
    const tau=PI*2;
    // Where the five sheets hang when the card is open. The print hangs a
    // little higher, clear of the chip under it.
    const rack=window.polarisRack=[-1.9,-.95,0,1.6,2.55];
    let model;
    function machine() {
        // x,y in the card plane, +z out of the gilded face, in mm.
        // At rest the five sheets add up to 760 micrometres.
        const {thickness,outline,contacts,land}=window.polarisPattern;
        const layers=[],data=[],middle=[];
        let channel=0,core;
        function ring(x,y,w,h,r,z,angle,kind,steps=16) {
            const line=[];
            for(let k=0;k<4;k++) {
                const cx=x+(w-r)*(k===0||k===3?1:-1);
                const cy=y+(h-r)*(k<2?1:-1);
                for(let j=0;j<=steps;j++) {
                    const a=(k+j/steps)*PI/2;
                    const u=cos(a),v=sin(a);
                    line.push([cx+r*u,cy+r*v,z,u*sin(angle),v*sin(angle),cos(angle),channel,kind]);
                }
            }
            return line;
        }
        function bridge(a,b) {
            for(let i=0;i<a.length;i++) {
                const j=(i+1)%a.length;
                data.push(...a[i],...a[j],...b[i],...a[j],...b[j],...b[i]);
            }
        }
        function billet(x,y,w,h,r,z,d,kind,steps=16,bevel=.067) {
            const b=Math.min(d*.43,r*.7,bevel);
            for(const s of [-1,1]) {
                const top=ring(x,y,w-b,h-b,r-b,z+s*d/2,s<0?PI:0,kind,steps);
                for(let i=0;i<top.length;i++) {
                    const j=(i+1)%top.length;
                    data.push(x,y,z+s*d/2,0,0,s,channel,kind,
                        ...top[s<0?j:i],...top[s<0?i:j]);
                }
            }
            let prev;
            for(const a of [-PI/2,-.67,0,PI,PI+.67,PI*1.5]) {
                const side=a>=PI?1:-1,theta=a>=PI?a-PI:a;
                const cut=b*(1-cos(theta));
                const next=ring(x,y,w-cut,h-cut,r-cut,z+side*(d/2-b)+b*sin(theta),PI/2-theta,kind+16,steps);
                if(prev) bridge(prev,next);
                prev=next;
            }
        }
        // Sweep a round section along a wire, using its tangent and
        // the sheet normal. Keep the winding and its leads continuous.
        function wire(path,r,kind,sides=8) {
            let previous;
            for(let i=0;i<path.length;i++) {
                const p=path[i],a=path[i-1]||p,b=path[i+1]||p;
                const dx=b[0]-a[0],dy=b[1]-a[1],dz=b[2]-a[2];
                const len=Math.hypot(dx,dy),l=Math.hypot(len,dz);
                const rx=dy/len,ry=-dx/len;
                const next=[];
                for(let j=0;j<sides;j++) {
                    const theta=j*tau/sides;
                    const x=rx*cos(theta)+dz/l*ry*sin(theta);
                    const y=ry*cos(theta)-dz/l*rx*sin(theta);
                    const z=len/l*sin(theta);
                    next.push([p[0]+r*x,p[1]+r*y,p[2]+r*z,x,y,z,channel,kind]);
                }
                if(previous) bridge(next,previous);
                previous=next;
            }
        }
        function wind() {
            // The return from the outer turn crosses on the underside.
            const turn=[[-33.45,1.24,-.037],[-34.51,1.24,-.117],[-39.37,1.24,-.117],
                        [-39.75,1.09,-.102],[-39.88,.75,-.027]];
            for(let i=0;i<5;i++) {
                const inset=2.92+i*.536, w=42.8-inset,h=26.99-inset,r=4.24-i*.493;
                if(i) turn.push([-w-.536,-6.48,.022],[-w,-10.6,.022]);
                for(let k=0;k<4;k++) {
                    const x=(k===0||k===3?-1:1)*(w-r),y=(k<2?-1:1)*(h-r);
                    for(let j=0;j<=16;j++){
                        const a=(2+k+j/16)*PI/2;
                        turn.push([x+r*cos(a),y+r*sin(a),.022]);
                    }
                }
            }
            turn.push([-37.736,5.21,.022],[-37.62,4.871,.022],[-37.21,4.72,.022],[-33.51,4.72,.022]);
            wire(turn,.086,5,10);
        }
        let below=-.38;
        for(channel=0;channel<5;channel++) {
            const first=data.length/8;
            const d=thickness[channel];
            billet(0,0,...outline,below+d*.5,d,channel);
            middle.push(below+d*.5);
            below+=d;
            if(channel===2) {
                core=data.length/8-first;
                wind();
                billet(-27.8,2.98,6.49,5.63,.82,-.009,.176,6);
                for(const y of [1.24,4.72]) billet(-33.41,y,.751,.414,.27,.071,.119,5,5);
                for(const s of [-1,1]) {
                    for(let i=0;i<7;i++) {
                        const offset=i-3;
                        const x=-27.8+offset*1.412;
                        billet(x,2.98+s*4.18,.351,.512,.087,.059,.078,5,3);
                        const bond=[];
                        for(let j=0;j<=6;j++) {
                            const u=j/6;
                            bond.push([x-offset*.737*u,2.98+s*(4.08-1.846*u),.094+.052*sin(u*PI)]);
                        }
                        wire(bond,.052,9,6);
                    }
                }
                billet(-27.8,2.98,2.61,2.52,.22,.092,.068,7,7);
            }
            if(channel===4) {
                billet(-27.8,2.98,6.28,5.49,.72,.314,.09,6);
                // Eight isolated contacts around the central land.
                for(const [x,y,w,h,r] of contacts) billet(-27.8+x,2.98+y,w,h,r,.374,.064,8,6);
                billet(-27.8,2.98,...land.slice(2),.366,.068,8,6);
            }
            layers.push([first,data.length/8-first]);
        }
        // Optional instrument geometry uses the same millimetres and
        // camera. Only allocate its vertex buffer for the reader scene.
        const vertices=new Float32Array(data);
        data.length=0;
        return {layers,core,middle,vertices,instrument(build) {
            build(billet);
            const desk=new Float32Array(data);
            data.length=0;
            return desk;
        }};
    }
    const vertex=`
        attribute vec3 at, normal;
        attribute vec2 part;
        uniform vec3 angles,lens;
        uniform vec2 origin;
        uniform vec4 offset;
        uniform float separation,lift[5],hinge[5],middle[5];
        varying vec3 local,N0,toEye;
        varying vec2 id;
        varying float raised;
        varying vec3 sight;
        mat2 rotation(float a) {
            float c=cos(a),s=sin(a);
            return mat2(c,s,-s,c);
        }
        vec3 place(vec3 p) {
            p.xz=rotation(angles.y)*p.xz;
            p.yz=rotation(-angles.x)*p.yz;
            p.xy=rotation(angles.z)*p.xy;
            return p;
        }
        void main() {
            local=at;
            id=part;
            float open=separation;
            vec3 p=at,normal0=normal;
            raised=0.;
            if(part.x<4.5) {
                // Every sheet has its own place in the air. It comes away
                // at the chip first, like a leaf that is turned, and once
                // it is free the light finds how thick it is.
                int i=int(part.x+.5);
                raised=lift[i]*15.+hinge[i]*(.5-at.x/85.6);
                normal0.x+=hinge[i]/85.6*normal.z;
                if(mod(part.y,16.)<4.5) p.z+=(at.z-middle[i])*open*2.3;
                if(part.y==8. || part.y==24.) p.z+=open*1.1;
                p.x+=lift[i]*1.53;
                // A changed answer: no sheet lies true on the next.
                float turn=part.x-2.;
                p.z+=raised;
                p.xy=rotation(offset.w)*p.xy;
                p.xyz+=offset.xyz;
            }
            vec3 pos=place(p);
            N0=place(normal0);
            float distance=246.;
            toEye=vec3(0.,0.,distance)-pos;
            sight=vec3(dot(place(vec3(1.,0.,0.)),toEye),dot(place(vec3(0.,1.,0.)),toEye),dot(place(vec3(0.,0.,1.)),toEye));
            float w=toEye.z;
            vec2 screen=pos.xy*lens.z*distance+origin*w;
            gl_Position=vec4(screen*2./lens.xy,w-140.,w);
        }
    `;
    const fragment=`
        precision highp float;
        uniform sampler2D printing,room;
        uniform float time,separation,reverse,spent,hall,outside,thin,lamp,lift[5];
        uniform vec3 answer;
        uniform vec2 reading;
        uniform vec2 pointer,resolution;
        uniform vec4 aperture;
        uniform vec2 trace;
        varying vec3 local,N0,toEye;
        varying vec2 id;
        varying float raised;
        varying vec3 sight;
        const vec3 gold=vec3(1.,.701,.345);
        const vec3 silver=vec3(.59,.776,1.);
        const vec3 silk=vec3(1.,.894,.688);
        float hash(vec2 p) {
            vec3 q=fract(vec3(p.xyx)*vec3(.1031,.103,.0973));
            q+=dot(q,q.yzx+33.33);
            return fract((q.x+q.y)*q.z);
        }
        float box(vec2 p,vec2 d,float r) {
            vec2 q=abs(p)-d+r;
            return length(max(q,0.))+min(max(q.x,q.y),0.)-r;
        }
        float line(float x,float spread) {
            float s=x/spread;
            return 1./(1.+s*s);
        }
        // The high window throws two lancets of moonlight through the card.
        // They lie on each sheet where the shaft crosses it, a little
        // further on and a little softer with every sheet they pass.
        const vec2 slant=vec2(.46,-.42);
        float lancet(vec2 q,float soft) {
            q.x=abs(q.x);
            float d=q.y>4.?length(vec2(q.x+5.4,q.y-4.))-10.8:q.x-5.4;
            return 1.-smoothstep(-soft,soft,max(d,-34.-q.y));
        }
        float moon(vec2 p,float layer) {
            vec2 q=p+slant*raised-vec2(1.6*sin(time*.23)-3.,6.);
            q=vec2(.94*q.x-.34*q.y,.34*q.x+.94*q.y);
            float soft=.55+.24*(4.-layer);
            float pane=lancet(q-vec2(6.7,0.),soft)+lancet(q+vec2(6.7,0.),soft);
            vec2 net=abs(fract(vec2(q.x+q.y*.62,q.x-q.y*.62)*.27)-.5);
            float lead=1.-smoothstep(.47-.06*soft,.5,max(net.x,net.y));
            return pane*(.58+.42*lead);
        }
        // What the sheets above keep from this one, over the distance the
        // light has had to spread. The chip is solid, the films are clear.
        float shadow(vec2 p,float layer) {
            float open=1.;
            for(int j=1;j<5;j++) {
                float above=float(j);
                if(above>layer+.5) {
                    float gap=max(0.,lift[j]*15.-raised);
                    vec2 q=p-slant*gap-vec2((lift[j]*15.-raised)*.102,0.);
                    float soft=.9+gap*.21;
                    float sheet=1.-smoothstep(-soft,soft,box(q,vec2(42.8,26.99),3.18));
                    open*=1.-(j==4?.1:j==3?.46:.38)*sheet;
                    if(j==4) open*=1.-.62*(1.-smoothstep(-soft,soft,box(q-vec2(-27.8,2.98),vec2(6.28,5.49),.72)));
                }
            }
            return 1.-open;
        }
        // One line of the Little Bear. s: how far along it begins, front: how
        // far the light has come, in millimeters. What it has passed stays
        // lit, and each star flares as it is reached.
        float leg(vec2 p,vec2 a,vec2 b,float s,float front) {
            vec2 q=p-a,e=b-a;
            float l=length(e),h=clamp(dot(q,e)/(l*l),0.,1.);
            vec2 off=q-h*e,far=p-b;
            float past=front-s-h*l,since=front-s-l;
            float lit=smoothstep(-.7,.3,past)*(.55+.45*exp(-.05*past*past));
            float knot=smoothstep(-.4,.4,since)*(.42+.58*exp(-.16*max(0.,since)));
            float d=dot(off,off);
            return max(lit*(exp(-19.*d)+.24*exp(-1.3*d)),knot*(exp(-5.*dot(far,far))+.38*exp(-.62*dot(far,far))));
        }
        float bear(vec2 p,float front) {
            if(p.x>14.5||p.x<-26.||p.y>7.||p.y<-19.) return 0.;
            vec2 A=vec2(-22.65,-13.31),C=vec2(-11.74,-8.8),E=vec2(-4.19,-.26),F=vec2(5.05,3.17);
            float a=leg(p,A,vec2(-13.83,-15.6),0.,front);
            a=max(a,leg(p,vec2(-13.83,-15.6),C,9.2,front));
            a=max(a,leg(p,A,vec2(-19.18,-5.77),0.,front));
            a=max(a,leg(p,vec2(-19.18,-5.77),C,8.3,front));
            a=max(a,leg(p,C,E,16.3,front));
            a=max(a,leg(p,E,F,27.6,front));
            vec2 q=p-A;
            a=max(a,smoothstep(-1.,.4,front)*(.42+.58*exp(-.16*max(0.,front)))*(exp(-4.*dot(q,q))+.38*exp(-.62*dot(q,q))));
            q=p-F;
            float h=clamp(dot(q,vec2(.9955,.0946)),0.,7.2),d=dot(q-h*vec2(.9955,.0946),q-h*vec2(.9955,.0946));
            float past=front-37.5-h;
            return max(a,smoothstep(-.7,.3,past)*(.55+.45*exp(-.05*past*past))*(exp(-19.*d)+.24*exp(-1.3*d)));
        }
        // A light on its way along one stretch of the engraved line: a narrow
        // thread that fades behind its head. It has come trace.x millimeters.
        float thread(vec2 p,vec2 a,vec2 b,float behind) {
            vec2 q=b-a;
            float reach=length(q),u=clamp(dot(p-a,q)/(reach*reach),0.,1.);
            float lag=trace.x-behind-u*reach;
            float d=length(p-a-q*u);
            return smoothstep(0.,.5,lag)*(line(d,.17)+.24*line(d,.95))*(.34+.9*exp(-.21*max(0.,lag)));
        }
        // A broad north-facing window, reflected candle banks and the
        // warmer rose window behind the viewer. Keep the lights fixed as
        // the surface moves through them.
        vec3 environment(vec3 R,vec3 P,float grain,float rough) {
            vec2 uv=vec2(.5)+R.xy*.48;
            vec2 d=vec2(.017,.023)*rough;
            vec3 nave=.25*(texture2D(room,uv+d).rgb+texture2D(room,uv-d).rgb
                +texture2D(room,uv+vec2(-d.x,d.y)).rgb+texture2D(room,uv+vec2(d.x,-d.y)).rgb);
            float foil=1.-rough;
            float fall=.78-.26*R.y;
            float run=R.x+.26*R.y-.19*pointer.x-.11*sin(.673*time)+P.y*.003;
            float height=R.y+.09*pointer.y;
            float a=line(run+.21,.106+.27*rough);
            float b=line(run-.29,.052+.17*rough);
            float arch=pow(max(0.,.5+.5*sin((height-run*.18)*41.)),14.);
            float candle=.94+.045*sin(time*6.97)+.06*sin(time*4.194);
            float back=line(R.x+.46,.37)*line(height-.3,.27);
            float gloss=.39*line(run-.12,.019+.061*rough);
            vec3 light=silver*(.32*a+.241*b+.056*arch*foil);
            light+=silk*(.51*back+.54*gloss+.06*grain);
            light+=gold*line(height+.41,.05+rough*.24)*candle*.73*(.58+.41*cos(14.*R.x));
            return light+nave*fall*.57;
        }
        void main() {
            vec2 p=local.xy;
            float spread=separation;
            float layer=id.x;
            float kind=floor(mod(id.y,16.)+.5);
            // Under a hand the glass opens a part of the card, not all of it.
            float loupe=hall*(1.-smoothstep(.12,.4,aperture.z));
            bool edge=id.y>15.5;
            vec2 st=gl_FragCoord.xy/resolution;
            float radius=length((st-aperture.xy)*vec2(1.,resolution.y/resolution.x));
            float scan=aperture.w*(1.-smoothstep(aperture.z-.0012,aperture.z+.00034,radius));
            vec3 N=normalize(N0),V=normalize(toEye);
            float view=clamp(dot(N,V),0.,1.);
            float rim=pow(1.-view,4.);
            vec2 chip=p-vec2(-27.8,2.98);
            float socket=box(chip,vec2(6.32,5.56),.8);
            if(layer>2.5 && socket<.0 && kind<4.5) discard;
            // On the reverse the carrier is closer to the eye than the
            // bond wires. A transparent fragment would still write depth.
            if(reverse>.5&&scan>.45&&layer==2.&&kind==6.) discard;
            // Behind closed enamel nothing shows. Leave those sheets out,
            // except by the rim, where they are seen from the side.
            float border=box(p,vec2(42.1,26.29),2.61);
            if(spread<.0005&&scan<.0005&&border<-3.&&view>.35&&!edge&&
                (reverse>.5?layer>1.5:layer<2.5&&socket>.6)) discard;
            float face=step(3.,layer);
            float toward=mix(face,1.-face,reverse);
            float warm=.46+.54*max(0.,dot(normalize(vec3(.06,.92,.51)),N));
            float speck=hash(floor(p*19.76));
            float grain=.64*speck+.36*hash(floor(p*7.812))-.5;
            float brush=hash(floor(vec2(p.x*.289+speck*.3,p.y*29.+p.x*.18+speck*.63)))-.5;
            float sweep=.59*sin(time*.47+.83*spread)+.46*pointer.x+.24*pointer.y;
            float u=.013*p.x+.007*p.y-sweep+.026*layer;
            float sheen=line(u,.124)+.22*line(u-.23,.023);
            vec3 R=reflect(-V,N);
            vec3 sky=environment(R,local,grain,.55);
            vec3 col=vec3(.025);
            float alpha=1.,cutting=0.;
            // What the opened card shows: where the moon falls on it, and
            // how near the light of the chip is.
            float parted=smoothstep(.06,.5,spread)*(1.-scan);
            float dark=0.,beam=0.,ember=0.,gilt=0.;
            if(layer<4.5&&parted>0.) {
                dark=shadow(p,layer)*parted;
                if(!edge) beam=moon(p,layer)*(1.-.62*dark)*parted;
                ember=lamp*(.9+.1*sin(time*1.3))*parted;
            }
            if(edge) {
                float soft=.31+.41*warm+.32*rim;
                vec3 band=layer<.5||layer>3.5?vec3(.081,.074,.068):gold*.346;
                col=band*soft+sky*.35+gold*sheen*.361;
                // A clear film carries light out to its rim, the print is gilt.
                if(kind<4.5) col+=parted*(layer<.5||layer>3.5?silver*(.16+.34*warm)+silk*.05:gold*(layer==2.?.12:.3)*(.4+warm));
                if(kind>4.5) col=gold*(.36+warm*.4)+sky*.73;
                col+=silk*(.12*view+.049*grain);
                alpha=mix(1.,.95,scan);
                if(layer>3.5&&kind>4.5) alpha=1.-.92*scan;
                // Thinner than a pixel it would break into dots.
                if(kind<4.5) alpha*=mix(1.,smoothstep(.1,.32,view),parted);
            } else if(kind==1.||kind==3.) {
                // Artwork is mirrored for the reverse impression. Alpha
                // represents the height of the die above the black enamel.
                vec2 q=vec2(.5+p.x/85.6,.5-p.y/53.98);
                if(layer<2.) q.x=1.-q.x;
                q.y=q.y*.5+(layer<2.?.5:0.);
                vec2 texel=vec2(1./2048.,0.);
                float metal=texture2D(printing,q,-.57).a;
                float cut=texture2D(printing,q+texel,-.49).a-texture2D(printing,q-texel,-.49).a;
                float lift=texture2D(printing,q+texel.yx,-.49).a-texture2D(printing,q-texel.yx,-.49).a;
                // Seen through the opened glass, the print on the back would
                // read reversed. It is there again once the card is closed.
                if(layer<2.&&reverse<.5) { float keep=1.-smoothstep(.05,.45,spread); metal*=keep; cut*=keep; lift*=keep; }
                float faceLight=clamp(.46+warm*.47+sheen*.26,0.,1.3);
                float lacquer=.012+.024*warm+.027*sheen+.038*grain+.012*brush;
                vec3 coal=vec3(.021,.022,.028)+lacquer*vec3(1.,.954,.934);
                coal+=sky*(.068+.176*rim)+gold*.041*line(u+.58,.34);
                float rake=.0125*p.x+.0056*p.y+.14*R.x-.29*pointer.x;
                coal+=silver*.081*line(rake+.31+.23*sin(time*.563),.13);
                coal+=silk*(.13+.21*sheen)*line(border+.12,.083);
                vec3 pressed=normalize(N+.27*vec3(cut,-lift,grain*.051));
                vec3 burnish=environment(reflect(-V,pressed),local,brush,.105);
                float gleam=pow(clamp(dot(V,pressed),0.,1.),5.);
                vec3 alloy=mix(gold,silk,.28+.19*sheen);
                cutting=metal;
                vec3 leaf=alloy*(.67*faceLight+.24*sheen+.115*gleam+.117*grain)+burnish*.65;
                col=mix(coal,leaf,pow(metal,.86));
                col+=silk*max(.0,.23*cut+.16*lift);
                col*=1.-.82*line(socket,.327)*face;
                col+=gold*.28*line(socket-.52,.089)*face;
                // The lens progressively clears the enamel. The two foils
                // are separate surfaces with a transparent core between.
                // Opened, the print stays solid and is clear around the chip.
                float window=1.-smoothstep(7.,17.,length(chip*vec2(1.,1.2)));
                float glass=1.-(1.-scan)*(1.-spread*mix(.17,.62,window));
                col=mix(col,col+vec3(.009,.021,.045)+silver*rim*.23,glass);
                alpha=mix(1.,.034+metal*mix(.66,.5,loupe*scan),glass);
                alpha=max(alpha,metal*parted);
                gilt=metal;
                if(toward<.5) alpha*=.318+.559*spread;
                col+=silver*beam*(.17+.05*grain+.3*metal);
            } else if(kind==0.||kind==4.) {
                col=silver*(.133+.155*warm)+sky*.58+gold*(.129*sheen+line(border,.104)*.62);
                col+=vec3(.005*grain);
                alpha=.034+.05*spread+.26*rim+.061*sheen;
                float lip=line(border+.5,.36)*parted;
                col+=silver*(.42*beam+.3*lip);
                alpha+=.17*beam+.3*lip;
                if(toward<.5&&scan>.1) alpha+=.17;
            } else if(kind==2.) {
                float shadow=exp(-.3*max(0.,socket));
                // Woven glass and resin, warm black, with the window on its high side.
                float weave=1.+.2*sin(p.x*5.7)*sin(p.y*5.7)+.09*sin((p.x+p.y)*2.1);
                float high=clamp(.5+.5*dot(st-aperture.xy,vec2(-.7,.7*resolution.y/resolution.x))/max(aperture.z,.001),0.,1.);
                vec3 body=(vec3(.118,.095,.074)+vec3(.0,.045,.105)*high*high)*weave;
                col=mix(vec3(.049,.044,.035),mix(vec3(.047,.082,.124),body,.3*loupe),scan);
                col+=silver*(.064*line(border,.114)+.043*sheen+.014*grain);
                col+=vec3(.068,.043,.029)*(1.-scan);
                col*=1.-.69*shadow;
                alpha=.69+scan*.31+.17*parted*(1.-scan);
                col+=silver*beam*.27;
                col+=gold*ember*(.62*exp(-.13*length(chip))+.04);
            } else if(kind==5.) {
                // Copper follows the real five turns. Let a glint travel
                // along the winding as the module is exposed.
                float angle=atan(p.y,p.x);
                float contact=.5+.5*cos(angle-time*1.93-2.51*spread);
                float charge=pow(contact,32.)*max(scan,spread);
                vec3 copper=vec3(1.,.493,.195);
                col=copper*(.46+warm*.34+.39*sheen)+sky*.28;
                col=mix(col,vec3(1.,.76,.5),min(.86,.72*charge));
                col+=silver*beam*.12+gold*ember*.5*exp(-.13*length(chip));
                // Where it passes behind the name it holds back.
                float word=smoothstep(34.,36.,p.x)*(1.-smoothstep(5.,9.,abs(p.y+18.6)));
                col*=1.-.7*word*scan;
                vec2 over=p+sight.xy/max(sight.z,1.)*max(0.,lift[3]*15.-raised)-vec2(24.,-18.6);
                col*=1.-.94*parted*(1.-smoothstep(.5,5.,box(over,vec2(17.,3.6),1.)));
            } else if(kind==6.) {
                col=vec3(.043,.035,.029)+gold*.43*line(box(chip,vec2(6.16,5.29),.61),.079);
                if(layer>3.5) {
                    alpha=1.-scan*(1.-reverse);
                    col+=vec3(.06,.042,.024)*parted;
                }
                else {
                    col+=silver*.119*line(box(chip,vec2(5.91,5.06),.61),.052);
                }
            } else if(kind==7.) {
                vec2 grid=fract(p*vec2(1.78,.86));
                float circuit=line(min(abs(grid.x-.5),abs(grid.y-.5)),.053);
                float sub=hash(floor(p*vec2(2.74,4.5)));
                float glint=line(sin(.61*time+chip.x*.285-chip.y*.145),.186);
                col=vec3(.036,.068,.113)+sky*.24+silver*(.183*circuit+.22*sub+.374*glint);
                col+=gold*.61*line(box(chip,vec2(2.47,2.38),.2),.057);
                // This is where the key is kept. It is lit once all is open.
                col=mix(col,gold*(.62+.5*circuit+.3*sub)+silk*.5*exp(-.32*dot(chip,chip)),.92*ember);
            } else if(kind==8.) {
                float polish=.52+.197*warm+.35*sheen+.137*brush+.074*grain;
                vec3 highlight=environment(reflect(-V,normalize(N+vec3(brush*.16,grain*.03,.013))),local,grain,.16);
                col=mix(gold,silk,.539)*polish+highlight*.437+silk*.121*line(chip.x,.11);
                alpha=1.-.965*scan;
            } else {
                col=silk*(.57+warm*.293)+sky*.478;
            }
            // The nave around it. Cold light comes down from the clerestory at
            // the upper left, the banks of candles stand low at the right. Both
            // stay where they are while the card turns through them.
            // The far edge is thinner than a pixel and would break into
            // stitches. It goes dark and clears instead.
            float graze=edge&&kind<4.5?1.-hall*smoothstep(-.4,-.1,N.y)*(1.-smoothstep(.04,.24,view)):1.;
            col=mix(vec3(.022,.023,.028),col,graze);
            alpha*=graze;
            if(hall>.001&&kind<4.5&&scan<.999) {
                vec2 W=-toEye.xy;
                vec2 cold=(W-vec2(-41.,27.))/vec2(38.,27.),near=(W-vec2(37.,-27.))/vec2(46.,21.);
                float moon=exp(-dot(cold,cold)),wax=exp(-dot(near,near))*(.93+.05*sin(time*6.97)+.05*sin(time*4.194));
                float bevel=edge?1.:line(border+.3,.2)*.8;
                vec3 fall=silver*moon*(.05+bevel*(.12+.5*max(0.,dot(N,vec3(-.58,.74,.34)))))
                    +vec3(1.,.55,.22)*wax*(.04+bevel*(.16+.8*max(0.,dot(N,vec3(.34,-.9,.27)))));
                col+=fall*hall*(1.-scan)*(edge?graze:toward);
                // The answer: light from star to star, and the sun takes it.
                if(face>.5&&!edge&&kind==3.&&answer.y>.001) {
                    float along=answer.y*bear(p,answer.x)*(1.-scan);
                    float sun=length(p-vec2(18.84,4.48));
                    float metal=max(0.,max(col.r-col.b,0.)*1.6-.05);
                    float light=min(1.,metal*3.4)*.92*answer.z*exp(-sun*sun*.011);
                    col=mix(col,vec3(1.,.89,.69),light);
                    col+=(1.-light)*vec3(1.,.62,.27)*answer.z*(.17*exp(-sun*sun*.02)+.06*exp(-sun*sun*.004));
                    col=mix(col,mix(vec3(1.,.6,.24),vec3(1.,.88,.66),along),min(1.,along));
                }
            }
            // At the doors a line of light reads it from the top to the foot. The
            // gold takes most of it.
            if(reading.y>.001&&!edge&&toward>.5) {
                float at=p.y-reading.x,ray=line(at,.42)+.3*line(at,3.1);
                float metal=min(1.,max(0.,col.r-col.b)*3.6);
                col+=mix(vec3(1.,.68,.34),vec3(1.,.94,.82),min(1.,ray))*ray*reading.y*(.3+1.15*metal);
            }
            // The rim of the glass throws a shadow into the card. And while
            // the sun has the light, the chip leaves it to the sun.
            float lip=smoothstep(aperture.z-.012,aperture.z,radius)*(.3+.6*smoothstep(-.3,.8,dot(normalize(st-aperture.xy+.00001),vec2(-.7,.7))));
            if(kind<8.5) col*=1.-loupe*scan*lip;
            if(kind==8.) col*=1.-.36*answer.z;
            // On a reader the light runs from the chip through the stars.
            if(trace.y>.002&&layer>2.5&&!edge) {
                vec2 a=vec2(-19.18,-5.77),b=vec2(-11.74,-8.8),c=vec2(-4.19,-.26),d=vec2(5.05,3.17),pole=vec2(18.84,4.48);
                float glow=thread(p,vec2(-21.5,-1.),a,0.);
                glow=max(glow,thread(p,a,b,5.3));
                glow=max(glow,thread(p,b,c,13.33));
                glow=max(glow,thread(p,c,d,24.73));
                glow=max(glow,thread(p,d,pole,34.59));
                glow+=.8*smoothstep(46.,48.4,trace.x)*line(length(p-pole),3.4);
                col+=mix(gold,silk,.6)*glow*trace.y;
            }
            // Occlusion cast by the sheet above relaxes with separation.
            // On the clear sheets it is all there is to see of them.
            if(layer<3.5&&!edge) {
                float held=kind==5.||kind==7.?.45:1.-.62*gilt;
                float veil=.34*dark*(1.-alpha);
                col*=1.-dark*held*(alpha/(alpha+veil+.001));
                alpha+=veil;
            }
            col=mix(col,vec3(.44,.47,.53)*dot(col,vec3(.31,.52,.17)),(kind<4.5?.88:.94)*spent);
            // In the open the candles leave it, from the right edge on, and
            // the moon takes their place. Going into the star it loses its
            // body first, and the engraving last.
            float open=step(.001,outside)*smoothstep(-.35,.35,p.x/42.8+2.7*outside-1.35);
            col=mix(col,vec3(.61,.82,1.16)*dot(col,vec3(.31,.52,.17)),.82*open*(1.-.8*max(cutting,step(7.5,kind))));
            col=mix(col,vec3(1.,.77,.46),.88*cutting*thin);
            alpha*=mix(1.,smoothstep(.04,.4,cutting),thin);
            gl_FragColor=vec4(col,alpha);
        }
    `;
    // The soft shadow of a card that hangs in front of a photograph. It has
    // the card's own outline, turns with it and falls behind and below it.
    const veil=`
        attribute vec2 at;
        uniform vec3 angles,lens;
        uniform vec2 origin;
        varying vec2 p;
        mat2 rotation(float a) {
            float c=cos(a),s=sin(a);
            return mat2(c,s,-s,c);
        }
        void main() {
            p=at*vec2(56.,40.);
            vec3 q=vec3(p,0.);
            q.xz=rotation(angles.y)*q.xz;
            q.yz=rotation(-angles.x)*q.yz;
            q.xy=rotation(angles.z)*q.xy;
            q+=vec3(1.4,-5.4,-17.);
            float w=246.-q.z;
            gl_Position=vec4((q.xy*lens.z*246.+origin*w)*2./lens.xy,0.,w);
        }`;
    const dusk=`
        precision mediump float;
        uniform float shade;
        varying vec2 p;
        void main() {
            vec2 q=abs(p)-vec2(42.8,26.99)+3.18;
            float d=length(max(q,0.))+min(max(q.x,q.y),0.)-3.18;
            gl_FragColor=vec4(.02,.012,.027,shade*(1.-smoothstep(-11.,11.,d)));
        }`;
    function create(canvas,onLost,device) {
        let loading,draw,dirty=true;
        async function init(gl,sheet,ceiling) {
            if(!model)model=machine();
            const [{object,u},stand,under]=await Promise.all([
                prepare(gl,vertex,fragment,'Polaris reference card'),
                device?.(gl,model.instrument,vertex),
                device?null:prepare(gl,veil,dusk,'Shadow of the card')
            ]);
            const sheetBelow=under&&mesh(gl,under.object,new Float32Array([-1,-1,1,-1,-1,1,1,1]),{at:2});
            const solid=mesh(gl,object,model.vertices,{at:3,normal:3,part:2});
            gl.useProgram(object);
            solid.bind();
            texture(gl,sheet,0,true,gl.ALPHA);
            texture(gl,ceiling,1);
            gl.uniform1i(u.printing,0);
            gl.uniform1i(u.room,1);
            gl.uniform1fv(u.middle,model.middle);
            gl.enable(gl.BLEND);
            gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            gl.enable(gl.DEPTH_TEST);
            gl.depthFunc(gl.LEQUAL);
            gl.enable(gl.CULL_FACE);
            let width,height,owner,share=1,worth=0;
            const max=gl.getParameter(gl.MAX_RENDERBUFFER_SIZE);
            new ResizeObserver(()=>{dirty=true;}).observe(canvas);
            return (time,pose,aperture,light,settings)=>{
                const portion=window.PolarisGL.share(worth);
                if(dirty||share!==portion||owner!==canvas.parentNode) {
                    width=canvas.clientWidth;
                    height=canvas.clientHeight;
                    if(width<2||height<2)return false;
                    // A full-height 3x phone and a large Retina display
                    // otherwise allocate several multisampled 4K surfaces.
                    const budget=Math.max(1,Math.sqrt(3100000/(width*height)));
                    worth=Math.min(Math.min(3840,max)/Math.max(width,height),
                        budget,2.5,Math.max(1.53,devicePixelRatio));
                    share=window.PolarisGL.share(worth);
                    const dpi=share*worth;
                    canvas.width=Math.round(width*dpi);
                    canvas.height=Math.round(height*dpi);
                    gl.viewport(0,0,canvas.width,canvas.height);
                    gl.useProgram(object);
                    gl.uniform2f(u.resolution,canvas.width,canvas.height);
                    dirty=false;
                    owner=canvas.parentNode;
                }
                const [pitch,yaw,roll,x,y,size,open,shade,lift,hinge,lamp=open]=pose(width,height);
                const reverse=cos(yaw)*cos(pitch)<0;
                function setup(loc) {
                    gl.uniform1f(loc.time,time);
                    gl.uniform3f(loc.angles,pitch,yaw,roll);
                    gl.uniform2f(loc.origin,width*(x-.5),height*(.5-y));
                    gl.uniform3f(loc.lens,width,height,size/85.6);
                    gl.uniform1f(loc.separation,open);
                    gl.uniform1fv(loc.lift,lift||rack.map(z=>z*open));
                    gl.uniform1fv(loc.hinge,hinge||[0,0,0,0,0]);
                    gl.uniform4fv(loc.offset,settings?.offset||[0,0,0,0]);
                }
                gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
                if(shade&&under) {
                    gl.useProgram(under.object);
                    gl.uniform3f(under.u.angles,pitch,yaw,roll);
                    gl.uniform2f(under.u.origin,width*(x-.5),height*(.5-y));
                    gl.uniform3f(under.u.lens,width,height,size/85.6);
                    gl.uniform1f(under.u.shade,shade);
                    sheetBelow.bind();
                    gl.disable(gl.DEPTH_TEST);
                    gl.disable(gl.CULL_FACE);
                    gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
                    gl.enable(gl.CULL_FACE);
                    gl.enable(gl.DEPTH_TEST);
                    gl.useProgram(object);
                    solid.bind();
                }
                if(stand) {
                    stand(setup,settings);
                    // Someone else holds the card at the moment.
                    if(settings?.lent) return true;
                    gl.useProgram(object);
                    solid.bind();
                }
                setup(u);
                gl.uniform1f(u.reverse,+reverse);
                gl.uniform1f(u.spent,settings?.spent||0);
                gl.uniform1f(u.hall,settings?.hall||0);
                gl.uniform3fv(u.answer,settings?.answer||[0,0,0]);
                gl.uniform2fv(u.reading,settings?.beam||[0,0]);
                gl.uniform1f(u.outside,settings?.outside||0);
                gl.uniform1f(u.thin,settings?.thin||0);
                gl.uniform1f(u.lamp,lamp);
                gl.uniform2fv(u.trace,settings?.trace||[0,0]);
                gl.uniform4fv(u.aperture,typeof aperture==='function'?aperture():aperture||[0,0,0,0]);
                gl.uniform2fv(u.pointer,light||[0,0]);
                for(let j=0;j<5;j++){
                    const i=reverse?4-j:j;
                    const [at,length]=model.layers[i];
                    if(i===2) {
                        // Transparent carrier writes no depth over its
                        // embedded windings, even looking from behind.
                        const core=model.core;
                        gl.depthMask(false);
                        gl.drawArrays(gl.TRIANGLES,at,core);
                        gl.depthMask(true);
                        gl.drawArrays(gl.TRIANGLES,at+core,length-core);
                    } else gl.drawArrays(gl.TRIANGLES,at,length);
                }
                return true;
            };
        }
        function prime() {
            if (loading) return loading;
            // The size comes with the first frame, not from the markup.
            canvas.width=canvas.height=1;
            dirty=true;
            const gl=window.PolarisGL.context(canvas,{alpha:true,antialias:true,depth:true});
            if(!gl) return loading=Promise.resolve(false);
            loading=Promise.resolve().then(()=>Promise.all([window.polarisArtwork(),window.PolarisGL.vault()]))
                .then(async ([sheet,ceiling])=>{ draw=await init(gl,sheet,ceiling);return true; })
                .catch(err=>{console.warn('Using the printed card.',err);return false;});
            return loading;
        }
        canvas.addEventListener('webglcontextlost',e=>{
            e.preventDefault();
            draw=null;
            onLost();
        });
        canvas.addEventListener('webglcontextrestored',()=>{
            loading=null;
            prime().then(drawn=>{ if(drawn) canvas.dispatchEvent(new Event('drawable',{bubbles:true})); });
        });
        // The next call for a frame asks for the pixels again.
        function rest() {
            if(!draw||canvas.width<2) return;
            canvas.width=canvas.height=1;
            dirty=true;
        }
        return {prime,rest,render:(...args)=>draw?.(...args)};
    }
    window.polarisLaminator=create;
})();
