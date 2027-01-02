// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// PC-0001, an illustration of a proposed card. All three cameras share
// the same rounded solids, inlays, contact pads, bonds and five windings.
(() => {
    'use strict';
    if (!window.PolarisGL) return;
    const {prepare,texture,strips,beat,mesh}=window.PolarisGL;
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
        // Optional instrument geometry uses the same millimeters and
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
        uniform vec2 nudge;
        uniform vec4 offset;
        uniform float separation,lift[5],hinge[5],middle[5];
        varying vec3 local,N0,toEye;
        varying vec2 id;
        varying float raised;
        varying vec3 sight,side0,up0;
        #if __VERSION__>=300
        out highp vec2 even;             // the same place, read at the middle of the pixel: its differences don't jump at a seam
        #endif
        mat2 rotation(float a) {
            float c=cos(a),s=sin(a);
            return mat2(c,s,-s,c);
        }
        uniform vec2 pointer;
        varying vec3 lampOn;
        vec3 place(vec3 p) {
            p.xz=rotation(angles.y)*p.xz;
            p.yz=rotation(-angles.x)*p.yz;
            p.xy=rotation(angles.z)*p.xy;
            return p;
        }
        void main() {
            local=at;
            #if __VERSION__>=300
            even=at.xy;
            #endif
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
            // Which way the side of the sheet looks, and which way its face does.
            side0=place(vec3(normal0.xy/max(length(normal0.xy),.0001),0.));
            up0=place(vec3(0.,0.,1.));
            // The light that models the gold, told in the card's own directions.
            vec3 key=normalize(vec3(-.55+.28*pointer.x,.62+.20*pointer.y,.56));
            lampOn=vec3(dot(place(vec3(1.,0.,0.)),key),dot(place(vec3(0.,1.,0.)),key),dot(up0,key));
            float distance=246.;
            toEye=vec3(0.,0.,distance)-pos;
            sight=vec3(dot(place(vec3(1.,0.,0.)),toEye),dot(place(vec3(0.,1.,0.)),toEye),dot(place(vec3(0.,0.,1.)),toEye));
            float w=toEye.z;
            vec2 screen=pos.xy*lens.z*distance+origin*w;
            gl_Position=vec4(screen*2./lens.xy+nudge*w,w-140.,w);
        }
    `;
    const fragment=`
        precision highp float;
        ${window.PolarisGL.lightResponse}
        uniform sampler2D printing,room;
        #if __VERSION__ >= 300
        #define INK r
        #else
        #define INK a
        #endif
        uniform float time,separation,reverse,spent,hall,outside,thin,into,lamp,lift[5];
        uniform vec3 answer;
        uniform vec2 reading;
        uniform vec2 pointer,resolution;
        uniform vec4 aperture;
        uniform vec2 trace,morn,vault;       // vault: how far the card is under the star vault, and how far the moon's sheen has come over it, -1 to 1
        uniform vec3 dawn,girth;
        varying vec3 local,N0,toEye;
        varying vec2 id;
        varying float raised;
        varying vec3 sight,side0,up0,lampOn;
        #if __VERSION__>=300
        in highp vec2 even;             // the same place, read at the middle of the pixel: its differences don't jump at a seam
        #endif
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
            // It has a small bright head and no hard front: the thread kindles over the last two millimeters before it.
            float body=smoothstep(-.3,2.4,lag),head=exp(-1.6*(lag-.35)*(lag-.35));
            return (body*(.36+.86*exp(-.17*max(0.,lag)))+.75*head)*(line(d,.17)+.24*line(d,.95));
        }
        // A broad north-facing window, reflected candle banks and the
        // warmer rose window behind the viewer. Keep the lights fixed as
        // the surface moves through them.
        #if __VERSION__>=300
        #define hallAt(uv) textureGrad(room,uv,along_,down_).rgb
        #else
        #define hallAt(uv) texture2D(room,uv).rgb
        #endif
        vec3 mirror_(vec3 R,vec3 P,float grain,float rough,vec2 along_,vec2 down_) {
            vec2 uv=vec2(.5)+R.xy*.48;
            vec2 d=vec2(.017,.023)*rough;
            vec3 nave=.25*(hallAt(uv+d)+hallAt(uv-d)+hallAt(uv+vec2(-d.x,d.y))+hallAt(uv+vec2(d.x,-d.y)));
            float foil=1.-rough;
            float fall=.78-.26*R.y;
            float run=R.x+.26*R.y-(.19*pointer.x+.11*sin(.673*time))*(1.-vault.x)+P.y*.003;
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
            // Under the vault there are no candles and no rose behind the viewer, only the high windows: one broad cold light.
            light=mix(light,vec3(.50,.70,1.)*(.13+.17*line(run+.10,.62)+.02*grain),vault.x);
            return light+nave*fall*mix(.57,.80,vault.x);
        }
        vec3 environment(vec3 R,vec3 P,float grain,float rough) {
            #if __VERSION__>=300
            return mirror_(R,P,grain,rough,dFdx(R.xy)*.48,dFdy(R.xy)*.48);
            #else
            return mirror_(R,P,grain,rough,vec2(0.),vec2(0.));
            #endif
        }
        // The sun, the name and the owl are struck in relief, a few tenths of a millimeter high. All the rest lies flat.
        float standing(vec2 p,float layer) {
            if(layer>2.) {
                vec2 o=p-vec2(18.84,4.48);
                if(dot(o,o)<72.) return .30;
                return p.x>3.4&&p.y<-13.&&p.y>-23.6?.20:0.;
            }
            return abs(p.x)<23.6&&p.y>-7.4&&p.y<9.6?.17:0.;
        }
        vec2 onPrint(vec2 p,float layer) {
            vec2 q=vec2(.5+p.x/85.6,.5-p.y/53.98);
            if(layer<2.) q.x=1.-q.x;
            q.y=q.y*.5+(layer<2.?.5:0.);
            return q;
        }
        // Whether solid gold stands here. The fine lines are paler in the print and stay down.
        float solid(vec2 p,float layer,float soft_) {
            #if __VERSION__>=300
            float a=textureLod(printing,onPrint(p,layer),soft_).INK;
            #else
            float a=texture2D(printing,onPrint(p,layer)).INK;
            #endif
            return smoothstep(.79,.97,a);
        }
        // How far a place on the chip is from the edge of its contact.
        float pads(vec2 c) {
            vec2 a=vec2(abs(c.x)-3.83,abs(abs(c.y)-2.665)-1.3325);
            return min(box(a,vec2(2.29,1.263),.16),box(c,vec2(1.393,5.227),.213));
        }
        // The marks of a fine brush: long soft strands in three sizes, none of them a block.
        float strands(vec2 q) {
            float sum=0.,fine=9.,part=.5;
            for(int i=0;i<3;i++) {
                vec2 u=vec2(q.x*(.22+.13*float(i))+13.7*float(i),q.y*fine),c=floor(u),f=u-c;
                f=f*f*(3.-2.*f);
                sum+=part*(mix(mix(hash(c),hash(c+vec2(1.,0.)),f.x),mix(hash(c+vec2(0.,1.)),hash(c+vec2(1.,1.)),f.x),f.y)-.5);
                fine*=2.15;part*=.62;
            }
            return sum;
        }
        void main() {
            vec2 p=local.xy;
            float spread=separation;
            // Metal is modeled by one light from the upper left. It follows the hand a little.
            vec3 key=normalize(vec3(-.55+.28*pointer.x,.62+.20*pointer.y,.56));
            // Perspective interpolation can put the front enamel just
            // below 3 on a long triangle, making it as faint as the back.
            float layer=floor(id.x+.5);
            float kind=floor(mod(id.y,16.)+.5);
            // Under a hand the glass opens a part of the card, not all of it.
            float loupe=hall*(1.-smoothstep(.12,.4,aperture.z));
            bool edge=id.y>15.5;
            // Behind closed enamel nothing shows. Leave those sheets out, before anything is worked out for them,
            // except by the rim, where they are seen from the side.
            if(spread<.0005&&aperture.w<.0005&&!edge&&(reverse>.5?layer>1.5:layer<2.5)&&box(p,vec2(42.1,26.29),2.61)<-3.
                &&(reverse>.5||box(p-vec2(-27.8,2.98),vec2(6.32,5.56),.8)>.6)&&dot(normalize(N0),normalize(toEye))>.35) discard;
            vec2 st=gl_FragCoord.xy/resolution;
            float radius=length((st-aperture.xy)*vec2(1.,resolution.y/resolution.x));
            float scan=aperture.w*(1.-smoothstep(aperture.z-.0012,aperture.z+.00034,radius));
            vec3 N=normalize(N0),V=normalize(toEye);
            // A bevel is thinner than a pixel. There the side counts as a whole, or every pixel would catch a
            // light of its own and the outline would look stitched. And so few pixels can't tell five sheets apart.
            float wall=1.,few=0.;
            if(edge) {
                vec3 S=normalize(side0);
                float turn=1.;
                #if __VERSION__>=300
                turn=smoothstep(.2,.7,length(fwidth(N0)));
                few=smoothstep(.08,.24,fwidth(local.z));
                #endif
                float top=kind>4.5||(reverse<.5?layer>3.5:layer<.5)?1.:smoothstep(.06,.5,spread);
                N=normalize(mix(N,normalize(S+.6*top*(1.-2.*reverse)*up0),turn));
                wall=dot(S,V);
            }
            float view=clamp(dot(N,V),0.,1.);
            float rim=pow(1.-view,4.);
            vec2 chip=p-vec2(-27.8,2.98);
            float socket=box(chip,vec2(6.32,5.56),.8);
            if(layer>2.5 && socket<.0 && kind<4.5) discard;
            // On the reverse the carrier is closer to the eye than the
            // bond wires. A transparent fragment would still write depth.
            if(reverse>.5&&scan>.45&&layer==2.&&kind==6.) discard;
            float border=box(p,vec2(42.1,26.29),2.61);
            // The gold rim keeps a width that can be seen, however small the card is in the window.
            #if __VERSION__>=300
            float broad=max(0.,1.7*fwidth(box(even,vec2(42.1,26.29),2.61))-.18);
            #else
            float broad=max(0.,1.7*fwidth(border)-.18);
            #endif
            float face=step(3.,layer);
            float toward=mix(face,1.-face,reverse);
            float warm=.46+.54*max(0.,dot(normalize(vec3(.06,.92,.51)),N));
            float speck=hash(floor(p*19.76));
            float grain=.64*speck+.36*hash(floor(p*7.812))-.5;
            float brush=hash(floor(vec2(p.x*.289+speck*.3,p.y*29.+p.x*.18+speck*.63)))-.5;
            float sweep=mix(.59*sin(time*.47+.83*spread)+.46*pointer.x+.24*pointer.y,1.02*vault.y,vault.x);
            float u=.013*p.x+.007*p.y-sweep+.026*layer;
            u+=vault.x*.0035*raised;
            float sheen=mix(line(u,.124)+.22*line(u-.23,.023),.93*exp(-u*u*15.)+.07*exp(-u*u*2.2),vault.x);
            vec3 R=reflect(-V,N);
            vec3 sky=environment(R,local,grain,.55);
            vec3 col=vec3(.025);
            float alpha=1.,cutting=0.,hem=0.,gild=0.;
            // What the opened card shows: where the moon falls on it, and
            // how near the light of the chip is.
            float parted=smoothstep(.06,.5,spread)*(1.-scan);
            float dark=0.,beam=0.,ember=0.,gilt=0.;
            if(layer<4.5&&parted>0.) {
                dark=shadow(p,layer)*parted;
                if(!edge) beam=moon(p,layer)*(1.-.62*dark)*parted*(1.-vault.x);
                ember=lamp*(.9+.1*sin(time*1.3)*(1.-.8*vault.x))*parted;
            }
            if(edge) {
                float soft=.31+.41*warm+.32*rim;
                // Closed, all five cut edges are gilt as one. Opened, the outer sheets are clear glass again.
                vec3 gilding=mix(gold,silk,.05),band=mix(mix(gilding*.86,layer<.5||layer>3.5?vec3(.081,.074,.068):gold*.42,parted),gilding*.80,few*(1.-parted));
                col=band*soft+sky*.35+gold*sheen*.361;
                // A clear film carries light out to its rim, the print is gilt.
                if(kind<4.5) col+=parted*(layer<.5||layer>3.5?silver*(.16+.34*warm)+silk*.05:gold*(layer==2.?.12:.3)*(.4+warm));
                if(kind>4.5) col=kind==6.&&layer>3.5?vec3(.05,.042,.034)+sky*.08:gold*(.36+warm*.4)+sky*.73;
                col+=silk*(.12*view+.049*grain);
                alpha=mix(1.,.95,scan);
                if(layer>3.5&&kind>4.5) alpha=1.-.92*scan;
                // Thinner than a pixel it would break into dots.
                if(kind<4.5) alpha*=mix(1.,smoothstep(.1,.32,view),parted);
            } else if(kind==1.||kind==3.) {
                // Artwork is mirrored for the reverse impression. Alpha
                // represents the height of the die above the midnight-blue enamel.
                // The look goes down through the relief slice by slice, from its top to the enamel. What it meets first is what is seen:
                // the top of the gold, or the side of it. So the edges move against each other as the card turns.
                float tall=toward>.5?standing(p,layer):0.,cover=0.,side_=0.,shaded=0.,blur_=0.;
                #if __VERSION__>=300
                blur_=max(0.,log2(max(1.,length(fwidth(even))*.7072*float(textureSize(printing,0).x)/85.6))-.35);
                #endif
                vec2 at_=p;
                if(tall>0.) {
                    vec2 lean_=sight.xy/max(abs(sight.z),1.);
                    lean_*=min(1.,1.7/max(length(lean_),.001));
                    vec2 sum_=vec2(0.);
                    for(int i=0;i<14;i++) {
                        vec2 c=p+lean_*tall*(1.-float(i)/14.);
                        float w=(1.-cover)*solid(c,layer,blur_);
                        sum_+=c*w;
                        side_+=w*smoothstep(1.,7.,float(i));
                        cover+=w;
                    }
                    if(cover>.002) { at_=sum_/cover;side_/=cover; }
                    // Its shadow on the enamel: what stands between here and the light.
                    vec2 toward_=lampOn.xy/max(layer<2.?-lampOn.z:lampOn.z,.28);
                    toward_*=min(1.,1.9/max(length(toward_),.001));
                    for(int i=1;i<8;i++) {
                        float up_=float(i)/7.;
                        shaded=max(shaded,solid(p+toward_*tall*up_,layer,blur_+1.6*up_+.4)*(1.-.45*up_));
                    }
                }
                vec2 q=onPrint(at_,layer);
                vec2 texel=vec2(1./2048.,0.);
                float metal=mix(texture2D(printing,onPrint(p,layer),-.57).INK,1.,cover);
                if(tall>0.&&cover<.998) { float low_=texture2D(printing,onPrint(p,layer),-.57).INK;metal=mix(low_*(1.-smoothstep(.75,.98,low_)),1.,cover); }
                float cut=texture2D(printing,q+texel,-.49).INK-texture2D(printing,q-texel,-.49).INK;
                float lift=texture2D(printing,q+texel.yx,-.49).INK-texture2D(printing,q-texel.yx,-.49).INK;
                // Seen through the opened glass, the print on the back would
                // read reversed. It is there again once the card is closed.
                if(layer<2.&&reverse<.5) { float keep=1.-smoothstep(.05,.45,spread); metal*=keep; cut*=keep; lift*=keep; }
                float faceLight=clamp(.46+warm*.47+sheen*.26,0.,1.3);
                float lacquer=.012+.024*warm+.027*sheen+.038*grain+.012*brush;
                vec3 coal=vec3(.008,.011,.027)+lacquer*vec3(.37,.48,.92);
                coal+=sky*(.068+.176*rim)+gold*.041*line(u+.58,.34)*(1.-vault.x);
                float rake=.0125*p.x+.0056*p.y+.14*R.x-.29*pointer.x;
                coal+=silver*.081*line(rake+.31+.23*sin(time*.563),.13)*(1.-vault.x);
                hem=smoothstep(-.24-broad,-.06-.6*broad,border);
                vec2 brink_=abs(p)-vec2(39.49,23.68),out_=sign(p)*(brink_.x>0.&&brink_.y>0.?normalize(brink_):abs(p.x)-42.1>abs(p.y)-26.29?vec2(1.,0.):vec2(0.,1.));
                float facing=dot(out_,key.xy);
                coal+=mix(gold,silk,.1)*(.22+.30*warm+.55*sheen)*hem*(1.+.85*facing)+silk*.20*line(border+.27+.5*broad,.05+.4*broad)*(.55+.45*facing);
                // Everything gilt is raised: its edges fall away to all sides, so one side has the light and the other the shade.
                cutting=metal;
                vec2 step_=texel*2.4;
                vec2 slope=vec2(texture2D(printing,q-step_).INK-texture2D(printing,q+step_).INK,texture2D(printing,q+step_.yx).INK-texture2D(printing,q-step_.yx).INK)*.62+vec2(-cut,lift)*.35;
                slope*=layer<2.?.55:length(p-vec2(18.84,4.48))<8.?1.:.72;
                // The sun is cut in facets: each ray has a ridge, the disc is a low dome.
                if(layer>2.) {
                    vec2 o=at_-vec2(18.84,4.48);
                    float far=length(o);
                    if(far<7.3) {
                        float s=fract(atan(o.y,o.x)*2.54648+.5)-.5;
                        vec2 round_=vec2(-o.y,o.x)/max(far,.01);
                        slope+=(round_*sign(s)*min(1.,abs(s)*far*2.2)*.46+o/max(far,.01)*.10)*smoothstep(2.35,2.75,far);
                        slope+=o/2.2*(.16+.34*pow(min(1.,far/2.2),3.))*(1.-smoothstep(2.15,2.3,far));
                    }
                }
                vec3 pressed=normalize(N+vec3(slope,0.)+.012*vec3(brush,grain,0.)),mirrored=reflect(-V,pressed);
                vec3 lampHere=vec3(layer<2.?-lampOn.x:lampOn.x,lampOn.y,abs(lampOn.z)),leaf=vec3(0.);
                #if __VERSION__>=300
                vec2 along_=dFdx(mirrored.xy)*.48,down_=dFdy(mirrored.xy)*.48;
                #else
                vec2 along_=vec2(0.),down_=vec2(0.);
                #endif
                // What the gold mirrors is only asked where there is gold: most of the card is enamel.
                if(metal>.0015) {
                    vec3 lie=normalize(vec3(slope,1.));
                    float relief=dot(lie,lampHere)-lampHere.z,shine=pow(max(0.,dot(mirrored,key)),22.);
                    vec3 burnish=mirror_(mirrored,local,brush,.105,along_,down_);
                    float gleam=pow(clamp(dot(V,pressed),0.,1.),5.);
                    vec3 alloy=mix(gold,silk,.28+.19*sheen);
                    leaf=alloy*(.67*faceLight+.24*sheen+.115*gleam+.035*grain)*clamp(1.+1.75*relief,.34,2.1)+burnish*.65+silk*.42*shine;
                }
                // The enamel lies a little darker around what stands on it, most on the side away from the light.
                float near_=texture2D(printing,q+vec2(-.0011,-.0016)*(layer<2.?vec2(-1.,1.):vec2(1.)),2.4).INK;
                coal*=1.-.30*clamp(near_*1.5-metal,0.,1.);
                float sunk=1.-.70*shaded*(1.-cover);
                coal*=sunk;
                leaf*=mix(sunk,1.,cover);
                // The side of the gold: bright where it faces the light, deep amber where it does not.
                float faces_=dot(slope/max(length(slope),.05),lampHere.xy);
                leaf*=mix(vec3(1.),vec3(1.,.90,.74)*clamp(.66+.50*faces_,.40,1.14),clamp(side_,0.,1.)*cover);
                col=mix(coal,leaf,pow(metal,.86));
                gild=max(min(1.,1.6*metal),max(min(1.,3.*max(0.,.23*cut+.16*lift)),min(1.,1.3*line(socket-.52,.089))*face));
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
                col=silver*(.133+.155*warm)+sky*.58+mix(gold,silver*.62,vault.x)*(.129*sheen+line(border,.104)*.62);
                hem=line(border,.104+broad);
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
                float contact=.5+.5*cos(angle-mix(time*1.93,3.*vault.y,vault.x)-2.51*spread);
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
                float glint=line(sin(mix(.61*time,2.*vault.y,vault.x)+chip.x*.285-chip.y*.145),.186);
                col=vec3(.036,.068,.113)+sky*.24+silver*(.183*circuit+.22*sub+.374*glint);
                col+=gold*.61*line(box(chip,vec2(2.47,2.38),.2),.057);
                // This is where the key is kept. It is lit once all is open.
                col=mix(col,gold*(.62+.5*circuit+.3*sub)+silk*.5*exp(-.32*dot(chip,chip)),.92*ember);
            } else if(kind==8.) {
                // Hard gold on copper: brushed along, each contact with a rounded edge.
                float hair=strands(chip),off=pads(chip);
                vec2 h=vec2(.03,0.),fall_=vec2(pads(chip+h)-pads(chip-h),pads(chip+h.yx)-pads(chip-h.yx))/.06;
                vec3 pressed=normalize(N+vec3(fall_*.34*smoothstep(-.13,-.01,off),0.)+vec3(0.,hair*.10,0.));
                float relief=dot(pressed,key)-dot(N,key),shine=pow(max(0.,dot(reflect(-V,pressed),key)),16.);
                float polish=.52+.197*warm+.35*sheen+.085*hair;
                vec3 highlight=environment(reflect(-V,normalize(N+vec3(0.,hair*.09,.013))),local,hair*.4,.16);
                col=mix(gold,silk,.44)*polish*clamp(1.+1.05*relief,.55,1.5)+highlight*.437+silk*(.30*shine+.05*line(chip.x,.5));
                alpha=1.-.965*scan;
            } else {
                col=silk*(.57+warm*.293)+sky*.478;
            }
            // The nave around it. Cold light comes down from the clerestory at
            // the upper left, the banks of candles stand low at the right. Both
            // stay where they are while the card turns through them.
            // The far edge is thinner than a pixel and would break into
            // stitches. It goes dark and clears instead.
            float graze=edge&&kind<4.5?smoothstep(.02,.2,wall):1.;
            col=mix(vec3(.022,.023,.028),col,graze);
            alpha*=graze;
            if(hall>.001&&kind<4.5&&scan<.999) {
                vec2 W=-toEye.xy;
                vec2 cold=(W-vec2(-41.,27.))/vec2(38.,27.),near=(W-vec2(37.,-27.))/vec2(46.,21.);
                float moon=exp(-dot(cold,cold)),wax=exp(-dot(near,near))*(.93+.05*sin(time*6.97)+.05*sin(time*4.194));
                float bevel=edge?1.:line(border+.3,.2)*.8;
                vec3 fall=silver*moon*(.05+bevel*(.12+.5*max(0.,dot(N,vec3(-.58,.74,.34)))))
                    +vec3(1.,.55,.22)*wax*(.04+bevel*(.16+.8*max(0.,dot(N,vec3(.34,-.9,.27)))));
                fall+=dawn*(.035+bevel*(.16+1.5*max(0.,dot(N,vec3(-.84,.42,.34)))));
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
            if(vault.x>.001) {
                // It hangs in the room it is seen in, and stays what it is: midnight-blue enamel, gold print, gold cut edges, clear glass outside.
                // The moon from the high windows on its left is only light on it: one cold sheen that crosses it, and a thin line on the edges that face the window.
                vec2 W=-toEye.xy;
                float value=dot(col,vec3(.31,.52,.17)),side=clamp(.5-.0105*W.x+.004*W.y,0.,1.),plate=min(1.,max(gild,hem));
                vec3 gilded=vec3(1.17,.82,.46)*value,there=col;
                if(edge) {
                    bool clear_=layer<.5||layer>3.5;
                    there=kind==6.&&layer>3.5?col:mix(mix(col,gilded*1.12,.85),mix(col,vec3(.96,.98,1.07)*value,.7),clear_&&kind<4.5?parted:0.);
                    if(kind!=6.) there+=vec3(.42,.60,.92)*.34*side*side*max(0.,dot(N,vec3(-.86,.46,.22)))*graze;
                } else {
                    vec3 own=kind==1.||kind==3.?mix(vec3(.66,.90,1.95),vec3(1.17,.82,.46),plate):kind==8.?vec3(1.13,.86,.54):kind==0.||kind==4.?vec3(.88,.96,1.12):kind==2.?vec3(1.02,.99,.98):vec3(0.);
                    if(own.x>0.) there=mix(col,own*value,kind==8.?.52:.85);
                    // Each sheet lies a little in the shade of the one above it.
                    if(kind==1.||kind==2.||kind==3.) there*=1.-.42*dark;
                    float faces=clamp((-p.x-37.5)/5.,0.,1.)+.45*clamp((p.y-22.)/5.,0.,1.);
                    if(kind==1.||kind==3.) {
                        there+=vec3(.42,.60,.92)*sheen*.125*toward*(1.-plate)*(1.-.5*dark);
                        there+=vec3(.95,.86,.70)*sheen*.16*toward*plate;
                    }
                    if(kind==2.) there+=vec3(.42,.60,.92)*sheen*.045*(1.-.6*dark);
                    if(kind<4.5) there+=vec3(.42,.60,.92)*line(border+.35,.2)*(.03+.26*min(1.,faces)*side)*toward;
                    if(kind==8.) there*=.70/(.70+.30*max(0.,dot(there,vec3(.31,.52,.17))-.42));
                }
                there*=mix(.80,1.10,side);
                col=mix(col,there,vault.x);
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
                // At the first star it parts: the short way on, and once around the box of the Little Bear. Both meet where the handle begins.
                vec2 far_=vec2(-22.65,-13.31),low_=vec2(-13.83,-15.6);
                glow=max(glow,thread(p,a,far_,5.3));
                glow=max(glow,thread(p,far_,low_,13.6));
                glow=max(glow,thread(p,low_,b,22.7));
                glow=max(glow,thread(p,a,b,5.3));
                glow=max(glow,thread(p,b,c,13.33));
                glow=max(glow,thread(p,c,d,24.73));
                glow=max(glow,thread(p,d,pole,34.59));
                glow+=.8*smoothstep(mix(46.,24.,vault.x),mix(48.4,50.,vault.x),trace.x)*line(length(p-pole),3.4);
                col+=mix(gold,silk,.6)*glow*trace.y;
            }
            if(girth.z>.002&&layer>2.5) {
                // What passes behind the card shows along its edge.
                vec2 aside=p-girth.xy;
                float brink=edge?1.:exp(1.15*min(0.,max(abs(p.x)-42.8,abs(p.y)-27.)));
                float apart=dot(aside,aside);
                col+=girth.z*(vec3(1.,.74,.42)*exp(-apart*.02)*1.3+vec3(1.,.56,.22)*exp(-apart*.0035)*.5)*brink;
            }
            // Under the vault the light has come down into the chip, and goes from star to star to the sun.
            if(morn.x+morn.y>.002&&layer>2.5&&!edge) {
                float far=length(p-vec2(18.84,4.48)),near=length(max(abs(chip)-vec2(5.6,4.9),0.));
                float metal=min(1.,max(0.,max(col.r-col.b,0.)*1.6-.05)*3.4);
                float sun=metal*.94*morn.y*exp(-far*far*.0075);
                col=mix(col,vec3(1.,.9,.7),sun);
                col+=(1.-sun)*vec3(1.,.62,.27)*morn.y*(.2*exp(-far*far*.018)+.085*exp(-far*far*.0028));
                if(kind==8.) col=mix(col,vec3(1.,.79,.47)*(.3+.95*dot(col,vec3(.4))),.85*morn.x);
                else col+=vec3(1.,.6,.26)*morn.x*(.3*exp(-near*1.1)+.11*exp(-near*.27));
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
            // The gold rim stays gold out there, and the enamel midnight blue.
            float kept=max(max(cutting,hem),max(step(7.5,kind),edge&&kind<4.5?1.:0.));
            float own=dot(col,vec3(.31,.52,.17));
            if(kind==1.||kind==3.) { kept=max(kept,gild);own=min(own,.045+.35*own); }
            col=mix(col,(kind==1.||kind==3.?vec3(.36,.90,2.35):vec3(.61,.82,1.16))*own,(kind==1.||kind==3.?.92:.82)*open*(1.-.86*kept));
            // And so it does by lamplight, on a reader and at the doors: warm light alone would turn blue enamel gray.
            if((kind==1.||kind==3.)&&!edge) {
                float lamp_=dot(col,vec3(.31,.52,.17)),room_=(1.-vault.x)*(1.-open)*(1.-.94*kept)*(1.-.75*smoothstep(.10,.42,lamp_));
                col=mix(col,vec3(.40,.84,2.30)*(.0062+.70*min(lamp_,.22)),.74*room_);
            }
            // Moonlight makes gold paler, never pink: what is gilt answers with its own color, and the rim a little more than the print.
            float brim=max(edge&&kind<4.5?1.:0.,hem),leaf=max(max(cutting,gild),brim);
            col=mix(col,vec3(1.34,.86,.37)*(dot(col,vec3(.31,.52,.17))*(1.+.55*brim)+.035*brim),.86*open*leaf*(1.-thin));
            if(into>.5) {
                col=mix(col,vec3(.0030,.0062,.0175),smoothstep(0.,.55,thin));
                alpha*=1.-smoothstep(.35,.90,thin);
            } else {
                col=mix(col,vec3(1.,.77,.46),.88*cutting*thin);
                alpha*=mix(1.,smoothstep(.04,.4,cutting),thin);
            }
            gl_FragColor=vec4(finishLight(col),alpha);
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
    const passes=8;
    // The mean of several pictures: each is drawn beside the page with four samples to a pixel, and added up in half floats.
    function still(gl) {
        if(!(window.WebGL2RenderingContext&&gl instanceof WebGL2RenderingContext)||!gl.getExtension('EXT_color_buffer_float')) return null;
        let near,far,copy,flat,sum,total,print,at;
        const drop=()=>{ for(const one of [near,far]) if(one) gl.deleteRenderbuffer(one); for(const one of [flat,total]) if(one) gl.deleteTexture(one); for(const one of [copy,sum?.a,sum?.b]) if(one) gl.deleteFramebuffer(one); near=far=copy=flat=sum=total=null; };
        const sheet=(kind,format,type,w,h)=>{ const t=gl.createTexture();gl.activeTexture(gl.TEXTURE7);gl.bindTexture(gl.TEXTURE_2D,t);gl.texStorage2D(gl.TEXTURE_2D,1,kind,w,h);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.NEAREST);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.NEAREST);return t; };
        const lay=(from,part,add)=>{
            gl.useProgram(print);
            gl.bindBuffer(gl.ARRAY_BUFFER,at);
            for(let i=1;i<8;i++) gl.disableVertexAttribArray(i);
            gl.enableVertexAttribArray(0);
            gl.vertexAttribPointer(0,2,gl.FLOAT,false,0,0);
            gl.activeTexture(gl.TEXTURE7);
            gl.bindTexture(gl.TEXTURE_2D,from);
            gl.uniform1i(gl.getUniformLocation(print,'sheet'),7);
            gl.uniform1f(gl.getUniformLocation(print,'part'),part);
            gl.disable(gl.DEPTH_TEST);
            gl.disable(gl.CULL_FACE);
            if(add) gl.blendFunc(gl.ONE,gl.ONE); else gl.disable(gl.BLEND);
            gl.drawArrays(gl.TRIANGLES,0,3);
            gl.enable(gl.BLEND);
            gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            gl.enable(gl.DEPTH_TEST);
            gl.enable(gl.CULL_FACE);
        };
        const it={width:0,height:0,
            begin(first) {
                // The page may have saved pixels while it moved. Lying still it has them all.
                if(!first()) return false;
                const w=it.width=gl.drawingBufferWidth,h=it.height=gl.drawingBufferHeight;
                if(w!==gl.canvas.width||h!==gl.canvas.height) return false;
                if(!print) {
                    print=gl.createProgram();
                    for(const [kind,text] of [[gl.VERTEX_SHADER,'#version 300 es\nlayout(location=0) in vec2 at;void main(){gl_Position=vec4(at,0.,1.);}'],[gl.FRAGMENT_SHADER,'#version 300 es\nprecision highp float;uniform highp sampler2D sheet;uniform float part;out vec4 ink;void main(){ink=texelFetch(sheet,ivec2(gl_FragCoord.xy),0)*part;}']]) {
                        const shader=gl.createShader(kind);
                        gl.shaderSource(shader,text);gl.compileShader(shader);gl.attachShader(print,shader);gl.deleteShader(shader);
                    }
                    gl.linkProgram(print);
                    at=gl.createBuffer();
                    gl.bindBuffer(gl.ARRAY_BUFFER,at);
                    gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
                }
                const [a,b]=[gl.createFramebuffer(),gl.createFramebuffer()];
                sum={a,b};
                near=gl.createRenderbuffer();far=gl.createRenderbuffer();
                gl.bindFramebuffer(gl.FRAMEBUFFER,a);
                gl.bindRenderbuffer(gl.RENDERBUFFER,near);gl.renderbufferStorageMultisample(gl.RENDERBUFFER,4,gl.RGBA8,w,h);
                gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.RENDERBUFFER,near);
                gl.bindRenderbuffer(gl.RENDERBUFFER,far);gl.renderbufferStorageMultisample(gl.RENDERBUFFER,4,gl.DEPTH_COMPONENT24,w,h);
                gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.DEPTH_ATTACHMENT,gl.RENDERBUFFER,far);
                copy=gl.createFramebuffer();
                gl.bindFramebuffer(gl.FRAMEBUFFER,copy);
                flat=sheet(gl.RGBA8,gl.RGBA,gl.UNSIGNED_BYTE,w,h);
                gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,flat,0);
                gl.bindFramebuffer(gl.FRAMEBUFFER,b);
                total=sheet(gl.RGBA16F,gl.RGBA,gl.HALF_FLOAT,w,h);
                gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,total,0);
                gl.clearColor(0,0,0,0);
                gl.clear(gl.COLOR_BUFFER_BIT);
                gl.bindFramebuffer(gl.FRAMEBUFFER,null);
                return true;
            },
            add(draw) {
                const {width:w,height:h}=it;
                gl.bindFramebuffer(gl.FRAMEBUFFER,sum.a);
                draw();
                gl.bindFramebuffer(gl.READ_FRAMEBUFFER,sum.a);
                gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER,copy);
                gl.blitFramebuffer(0,0,w,h,0,0,w,h,gl.COLOR_BUFFER_BIT,gl.NEAREST);
                gl.bindFramebuffer(gl.FRAMEBUFFER,sum.b);
                lay(flat,1/passes,true);
                gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            },
            show() { gl.bindFramebuffer(gl.FRAMEBUFFER,null); lay(total,1,false); },
            end() { if(!gl.isContextLost()) { gl.bindFramebuffer(gl.FRAMEBUFFER,null); drop(); } }
        };
        return it;
    }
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
            await beat(gl);
            await strips(gl,sheet,0,{inner:gl.R8,format:gl.RED,fine:true});
            await beat(gl);
            if(gl.isContextLost()) throw new Error('The card lost its graphics card.');
            gl.useProgram(object);
            solid.bind();
            texture(gl,ceiling,1);
            gl.uniform1i(u.printing,0);
            gl.uniform1i(u.room,1);
            gl.uniform1fv(u.middle,model.middle);
            gl.enable(gl.BLEND);
            gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA,gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            gl.enable(gl.DEPTH_TEST);
            gl.depthFunc(gl.LEQUAL);
            gl.enable(gl.CULL_FACE);
            let width,height,owner,share=1,worth=0,nudge=[0,0],resting=false,drawnAt=1;
            const smooth=device?still(gl):null;
            const max=gl.getParameter(gl.MAX_RENDERBUFFER_SIZE);
            new ResizeObserver(()=>{dirty=true;}).observe(canvas);
            const paint=(time,pose,aperture,light,settings)=>{
                // A canvas of another size is a new canvas, and that takes a moment. In the one long shot it waits for a moment of rest.
                const kit=window.PolarisGL,wanted=kit.phone?1:kit.share(worth),portion=resting?1:window.polarisTake?.keeps&&!window.polarisTake.calm()&&canvas.width>2&&share-wanted<.25?share:wanted;
                if(dirty||share!==portion||owner!==canvas.parentNode) {
                    width=canvas.clientWidth;
                    height=canvas.clientHeight;
                    if(width<2||height<2)return false;
                    // A full-height 3x phone and a large Retina display
                    // otherwise allocate several multisampled 4K surfaces.
                    worth=worthOf(width,height,max);
                    share=resting||kit.phone?1:kit.share(worth);
                    const dpi=share*worth;
                    const across=Math.round(width*dpi),tall=Math.round(height*dpi);
                    if(canvas.width!==across) canvas.width=across;
                    if(canvas.height!==tall) canvas.height=tall;
                    gl.viewport(0,0,canvas.width,canvas.height);
                    gl.useProgram(object);
                    gl.uniform2f(u.resolution,canvas.width,canvas.height);
                    dirty=false;
                    drawnAt=1;
                    owner=canvas.parentNode;
                }
                if(kit.phone) {
                    const part=resting?1:kit.crisp(),[w,h]=kit.soften(gl,part);
                    if(part!==drawnAt) { drawnAt=part;gl.useProgram(object);gl.uniform2f(u.resolution,w,h); }
                }
                const view=pose(width,height);
                if(!view) return false;                     // only the sheet itself was asked for
                const [pitch,yaw,roll,x,y,size,open,shade,lift,hinge,lamp=open]=view;
                const reverse=cos(yaw)*cos(pitch)<0;
                function setup(loc,deviceView=view) {
                    const [rx,ry,rz,cx,cy,span]=deviceView;
                    gl.uniform1f(loc.time,time);
                    gl.uniform3f(loc.angles,rx,ry,rz);
                    gl.uniform2f(loc.origin,width*(cx-.5),height*(.5-cy));
                    gl.uniform2fv(loc.nudge,nudge);
                    gl.uniform3f(loc.lens,width,height,span/85.6);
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
                gl.uniform1f(u.into,settings?.into||0);
                gl.uniform1f(u.lamp,lamp);
                gl.uniform2fv(u.trace,settings?.trace||[0,0]);
            gl.uniform2fv(u.morn,settings?.morn||[0,0]);
            gl.uniform2fv(u.vault,settings?.vault||[0,0]);
            gl.uniform3fv(u.dawn,settings?.dawn||[0,0,0]);
            gl.uniform3fv(u.girth,settings?.rim||[0,0,0]);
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
            // While it moves it is drawn once for every frame. As soon as it lies still it is drawn eight times more, each time
            // moved by a part of a pixel, and what is shown is the mean: edges and fine lines without a step in them.
            let last=0,turn=0,sharper=0;
            async function settle(args,mine) {
                await new Promise(requestAnimationFrame);
                if(mine!==turn||gl.isContextLost()||canvas.width<2||document.hidden) return;
                // On a phone not while the page goes by, and not for a scene the visitor has left.
                const kit=window.PolarisGL;
                if(kit?.phone) { if(kit.distant(canvas)>.2) return; if(!kit.resting()) { last=setTimeout(settle,700,args,mine);return; } }
                resting=true;
                const again=()=>{ gl.useProgram(object);solid.bind();return paint(...args); };
                try {
                    if(!smooth.begin(again)) return;
                    for(let i=1;i<=passes;i++) {
                        if(i%2) await new Promise(requestAnimationFrame);
                        if(mine!==turn||gl.isContextLost()||canvas.width!==smooth.width||canvas.height!==smooth.height) return;
                        const place=(n,base)=>{ let f=1,sum=0;while(n) {f/=base;sum+=f*(n%base);n=Math.floor(n/base);}return sum-.5; };
                        nudge=[place(i,2)*2/canvas.width,place(i,3)*2/canvas.height];
                        smooth.add(again);
                    }
                    smooth.show();
                } finally {
                    nudge=[0,0];
                    smooth.end();
                    // The page's programs find their own state again with the next frame.
                    gl.useProgram(object);
                    solid.bind();
                }
            }
            return (...args)=>{
                turn++;
                resting=false;
                clearTimeout(last);
                const drawn=paint(...args);
                // Drawn with fewer points while the page went by: once more with all of them as soon as it slows down.
                clearTimeout(sharper);
                if(drawn&&drawnAt<1) { const mine=turn,again=()=>{ if(mine!==turn||gl.isContextLost()||canvas.width<2) return; if(window.PolarisGL.crisp()<1) { sharper=setTimeout(again,90);return; } gl.useProgram(object);solid.bind();paint(...args); }; sharper=setTimeout(again,200); }
                // Eight pictures take a sheet as large as the card's own room. A phone makes it once the page has really come to rest, not at every pause of the thumb.
                if(drawn&&smooth) last=setTimeout(settle,window.PolarisGL?.phone?1400:140,args,turn);
                return drawn;
            };
        }
        const worthOf=(width,height,max)=>Math.min(Math.min(3840,max)/Math.max(width,height),
            Math.max(1,Math.sqrt(3100000/(width*height))),2.5,Math.max(1.53,devicePixelRatio));
        // now: it is on screen, or will be with the next turn of the wheel. To size it before it has a context costs nothing; afterwards the page waits for the chip.
        function prime(now=false) {
            if (loading) return loading;
            // The size comes with the first frame, not from the markup. In the one long shot it is given now, while the page
            // lies still: later it would hold up the picture in the middle of the flight.
            const width=canvas.clientWidth,height=canvas.clientHeight,worth=worthOf(width||1,height||1,4096);
            const dpi=(now||window.polarisTake?.keeps)&&width>2&&height>2?worth*window.PolarisGL.share(worth):0;
            canvas.width=dpi?Math.round(width*dpi):1;
            canvas.height=dpi?Math.round(height*dpi):1;
            dirty=true;
            // Its layers are drawn from the back to the front, so the card needs nobody to remember what is nearer. On a phone that memory is a third of all it takes.
            const options={alpha:true,antialias:true,depth:!(window.PolarisGL?.phone&&!device)},kit=window.PolarisGL;
            const gl=kit.context(canvas,options,null,'webgl2')||kit.context(canvas,options);
            if(!gl) return loading=Promise.resolve(false);
            loading=Promise.resolve().then(()=>Promise.all([window.polarisArtwork(),window.PolarisGL.vault()]))
                .then(async ([sheet,ceiling])=>{ draw=await init(gl,sheet,ceiling);if(window.polarisTake?.keeps) kit.quietly(()=>{ if(draw&&canvas.width<2&&canvas.clientWidth>2) draw(0,()=>null); });return true; })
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
        // Its surface before it is needed: the next frame finds it there.
        function wake() { if(draw&&canvas.width<2&&canvas.clientWidth>2) draw(0,()=>null); }
        return {prime,rest,wake,render:(...args)=>draw?.(...args)};
    }
    window.polarisLaminator=create;
})();
