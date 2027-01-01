// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The night canal behind the guide. The photograph is taken apart into the
// loggia, the town and its light, and every part is lit again while it moves.
// All places are in the coordinates of the photograph, 1672 by 941.
(() => {
    'use strict';
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const handheld=matchMedia('(pointer: coarse)');
    const sin=Math.sin,cos=Math.cos,exp=Math.exp;
    const clamp=(x,a=0,b=1)=>Math.max(a,Math.min(b,x));
    const ease=x=>{x=clamp(x);return x*x*(3-2*x);};
    const mix=(a,b,x)=>a+(b-a)*x;
    // The rows where the eye is level, and what one row is worth on the water:
    // the balcony stands 3.6 meters over it, behind a lens of 1390 pixels.
    const LEVEL=592,HIGH=3.6;
    // The crop of each picture: left, top, width, height.
    const STONE=[760,0,912,941],TOWN=[1000,96,656,624];
    // What the canvas covers, and the part of it that looks outside.
    const LEFT=764,OPEN=[1010,78,1638,941];
    // Street lamps from the far end of the quay to the door, and how far each reaches.
    const LAMPS=[[1087,578,21],[1187,567,34],[1371,565,45],[1556,548,72]];
    // The rows where they stand on the quay.
    const FEET=[616,630,655,686];
    const LANTERN=[1082,742.5];
    // The pictures that changed since the page was first put up.
    const MARKS={stone:'0e9f0e5dcb39',relief:'819f2282f46f',grain:'cb84653f1cab'};
    const MOON=[1434,220];
    // Windows that are lit one by one while the guide is read: center and half size.
    const PANES=[[1287.5,521,3.7,8.6],[1451.5,538,7.6,23],[1451,465,6.6,12],[1412,535,3.7,19],[1529,366.5,3.8,11.5]];

    // ---------------------------------------------------------------- shaders
    const stage=`
        attribute vec2 at;
        uniform vec4 uBox,uView;
        varying vec2 p;
        void main() {
            p=mix(uBox.xy,uBox.zw,at);
            vec2 s=(p-uView.xy)*uView.zw;
            gl_Position=vec4(s.x*2.-1.,1.-s.y*2.,0.,1.);
        }`;
    const head=`
        precision highp float;
        varying vec2 p;
        uniform float uTime;
        uniform vec2 uCam;
        uniform float uDolly;
        vec3 sq(vec3 c) { return c*c; }
        // What a wall is without its lamp: the night's share of the picture.
        vec3 unlit(vec3 c) {
            return max(min(min(c,c.b*vec3(1.12,1.07,1.)+.0006),vec3(.080,.088,.105)),dot(c,vec3(.24,.44,.10))*vec3(.13,.16,.21));
        }
        float sat(float x) { return clamp(x,0.,1.); }
        // Like smoothstep, and defined for edges in either order.
        float soft(float a,float b,float x) { x=clamp((x-a)/(b-a),0.,1.);return x*x*(3.-2.*x); }
        // Five fetches that draw the picture sharper than the plain filter does.
        vec4 fine(sampler2D map,vec2 at,vec2 size) {
            vec2 c=floor(at-.5)+.5,f=at-c;
            vec2 w0=f*(-.5+f*(1.-.5*f)),w1=1.+f*f*(-2.5+1.5*f),w2=f*(.5+f*(2.-1.5*f)),w3=f*f*(-.5+.5*f);
            vec2 w=w1+w2,a=(c-1.)/size,b=(c+w2/w)/size,d=(c+2.)/size;
            vec4 sum=texture2D(map,vec2(b.x,a.y))*w.x*w0.y+texture2D(map,vec2(a.x,b.y))*w0.x*w.y
                +texture2D(map,b)*w.x*w.y+texture2D(map,vec2(d.x,b.y))*w3.x*w.y+texture2D(map,vec2(b.x,d.y))*w.x*w3.y;
            return max(sum/(w.x*w0.y+w0.x*w.y+w.x*w.y+w3.x*w.y+w.x*w3.y),0.);
        }
        // Near things follow the head, far ones hardly do.
        vec2 seen(float near) { return p-uCam*near-(p-vec2(1319.,470.))*uDolly*near; }
    `;
    // Three trains of waves on the canal, in meters. The far ones melt into
    // the smaller copies of the map, and their slope is handed on as roughness.
    const sea=`
        uniform sampler2D uNoise;
        uniform vec4 uBoat;
        uniform float uWake;
        vec4 waves(vec2 q,float d) {
            vec2 w=vec2((q.x-836.)*3.6,5004.)/d;
            vec2 a=texture2D(uNoise,w/vec2(13.,17.)+uTime*vec2(.021,.030)).rg-.5;
            vec2 b=texture2D(uNoise,w.yx/vec2(5.3,6.1)+uTime*vec2(-.047,.026)).gr-.5;
            vec2 c=texture2D(uNoise,w/vec2(1.9,2.3)+uTime*vec2(.083,-.061)).rg-.5;
            float far=1./(1.+w.y*.011);
            vec2 slow=(a*.15+b*.10*far)*vec2(.42,1.),s=slow+(b*.04*far+c*.17*far*far)*vec2(.42,1.);
            // What the boat leaves behind: two low ridges that open like a fan.
            vec2 r=w-vec2((uBoat.x-836.)*3.6,5004.)/(uBoat.y-592.);
            float back=max(r.y-1.,0.),arm=abs(r.x)-.26*back-.4;
            float ridge=exp(-arm*arm/(.1+.03*back))*exp(-back*.07)*step(.01,back)*uWake;
            s.x+=sign(r.x)*ridge*.16*sin(arm*9.-uTime*3.);
            float roll=ridge*.05*sin(back*3.1-uTime*4.);
            return vec4(s+vec2(0.,roll),.009+.040*(1.-far),slow.y+roll);
        }
    `;
    const outside=head+sea+`
        uniform sampler2D uTown;
        uniform vec4 uLamp;
        uniform vec3 uLampAt[4];
        uniform vec4 uPane[5];
        uniform float uPaneLit[5];
        uniform float uMoon,uDoor,uBoatLight;
        uniform vec2 uBoatLamp;
        const vec3 FIRE=vec3(1.,.56,.20);
        float shore(float x) {
            // The edge of the quay, in four straight pieces.
            return x<1280.?mix(607.,638.5,(x-1000.)/280.):x<1360.?mix(638.5,653.9,(x-1280.)/80.)
                :x<1470.?mix(653.9,670.,(x-1360.)/110.):mix(670.,701.,(x-1470.)/180.);
        }
        // Each part of the walls answers to the lamp that it is nearest to.
        float lampsOn(vec2 q) {
            float sum=.0006,all=.0006;
            for(int i=0;i<4;i++) {
                vec2 d=(q-uLampAt[i].xy)/uLampAt[i].z;
                float w=exp(-.5*dot(d,d));
                all+=w;
                sum+=w*(i==0?uLamp.x:i==1?uLamp.y:i==2?uLamp.z:uLamp.w);
            }
            return sum/all;
        }
        vec3 town(vec3 stored,vec2 q) {
            vec3 c=sq(sq(stored));
            vec3 cool=unlit(c),warm=max(c-cool,0.);
            return cool*(.62+.62*uMoon)+warm*lampsOn(q)*1.12;
        }
        float cloud(vec2 q,out float edge) {
            float d=670.-q.y;
            vec2 u=vec2((q.x-836.)/d,250./d);
            vec2 a=u*vec2(.34,.62)+uTime*vec2(-.0021,.0004);
            float n=texture2D(uNoise,a).b*.62+texture2D(uNoise,u*vec2(.91,1.9)+uTime*vec2(-.0043,.0011)).a*.38;
            float m=texture2D(uNoise,a+vec2(.012*clamp((1434.-q.x)/90.,-1.,1.),.016)).b;
            edge=texture2D(uNoise,a).b-m;
            return soft(.43,.73,n);
        }
        // The evening in the photograph, without its moon and clouds.
        vec3 dusk(vec2 q) {
            float x=(q.x-1319.)/280.,y=(max(q.y,96.)-290.)/190.;
            return vec3(.1716,.2796,.4145)+x*vec3(.0425,.0465,.0492)+y*vec3(.1334,.1441,.1383)-x*x*vec3(.0298,.0349,.0454)
                +x*y*vec3(.0170,.0063,-.0094)+y*y*vec3(.0038,-.0118,-.0382)-y*y*y*vec3(.0510,.0732,.0867)-x*x*y*vec3(.0109,.0162,.0158);
        }
        vec3 heaven(vec2 q) {
            vec3 c=sq(max(dusk(q),0.));
            float edge,k=cloud(q,edge);
            vec2 m=q-vec2(1434.,220.);
            float r=length(m);
            float aura=exp(-r/58.)*.8+exp(-r/170.)*.35;
            // Stars, few and faint, none in the haze over the roofs.
            vec2 cell=floor(q/23.),f=fract(q/23.)-.5;
            float h=fract(sin(dot(cell,vec2(127.1,311.7)))*43758.55);
            vec2 o=vec2(fract(h*57.3),fract(h*91.7))-.5;
            float star=step(.66,h)*exp(-dot(f-o*.7,f-o*.7)*23.*23./(.35+.5*fract(h*13.)))*(.55+.45*sin(uTime*(.7+2.*fract(h*7.))+h*40.));
            star*=(1.-k)*(1.-k)*soft(430.,210.,q.y)*(1.-sat(aura*1.6))*fract(h*31.);
            c=c*(.80+.24*uMoon)+vec3(.62,.72,.9)*star*.55;
            // The cloud is darker than the sky, and silver where the moon comes through.
            vec3 dark=c*vec3(.50,.54,.60),lit=vec3(.17,.215,.29)*(.32+.68*uMoon)*(.40+3.2*aura)+c*.55;
            c=mix(c,mix(dark,lit,sat(.42+2.6*edge+.35*aura)),k*.80);
            c+=vec3(.30,.40,.56)*(aura*aura*.12*(.4+.6*uMoon)+.42*exp(-r/9.)*uMoon*uMoon);
            // A thin moon, lit from below on the right, with the earth's light on the rest.
            vec2 n=m/11.4;
            float disc=1.-soft(.93,1.03,length(n));
            float z=sqrt(max(0.,1.-dot(n,n))),day=soft(.0,.22,dot(vec3(n,z),vec3(.74,.50,-.52)));
            float thin=1.-k*.86;
            c=mix(c,c*.85+vec3(.030,.038,.052)+vec3(1.25,1.12,.88)*day*thin,disc);
            return c;
        }
        float glint(vec2 q,float d,vec4 s,vec2 light,float foot,float size) {
            float need=(2.*foot-q.y-light.y)/2780.,side=(light.x-q.x)/(2.*d);
            float a=(s.y-need)/(s.z+size),b=(s.x-side)/(s.z*.55+size*.7+.8/d);
            return exp(-.5*(a*a+b*b))/(1.+(s.z+size)*26.);
        }
        vec3 mirrored(vec2 q) {
            vec4 t=texture2D(uTown,(q-vec2(1000.,96.))/vec2(656.,624.));
            vec3 c=sq(sq(t.rgb));
            vec3 cool=unlit(c),warm=max(c-cool,0.);
            return cool*(.62+.62*uMoon)+min(warm,.5)*lampsOn(q);
        }
        vec3 water(vec2 q) {
            float edge=shore(q.x),d=max(q.y-592.,8.);
            vec4 s=waves(q,d);
            float up=q.y-edge,lift=2780.*s.w*.40,turn=2.*s.x*d;
            float spread=11.+up*.20;
            vec3 back=vec3(0.);
            for(int i=0;i<5;i++) {
                float k=float(i)-2.;
                float y=edge-abs(up+lift+k*spread)-1.5;
                back+=mirrored(vec2(clamp(q.x+turn+k*s.x*26.,1002.,1654.),max(y,100.)))*(i==2?.30:i==1||i==3?.22:.13);
            }
            float low=d/1390.+s.w*.75+s.y*.15,F=.03+.97*pow(1.-clamp(low,.02,.9),6.);
            vec3 c=vec3(.0019,.0062,.0140)*(.7+.4*uMoon)+back*F*vec3(.58,.62,.70);
            c*=.92+1.6*s.y;
            // The lights stand on the water as long broken trails.
            float g=uLamp.x*.42*glint(q,d,s,vec2(1088.,577.),616.,.004)+uLamp.y*.85*glint(q,d,s,vec2(1187.,565.),630.,.005)
                +uLamp.z*1.05*glint(q,d,s,vec2(1371.,562.),655.,.006)+uLamp.w*1.15*glint(q,d,s,vec2(1556.,545.),686.,.008);
            c+=g*FIRE*vec3(1.,.98,.92)*1.05;
            c+=uBoatLight*glint(q,d,s,uBoatLamp,uBoat.y,.007)*vec3(1.,.64,.29)*1.1*step(uBoat.y-6.,q.y);
            c+=uDoor*glint(q,d,s,vec2(1538.,630.),690.,.018)*vec3(1.,.66,.32)*.55;
            c+=uMoon*uMoon*glint(q,d,s,vec2(1434.,250.),592.,.010)*vec3(.55,.68,.9)*.34;
            // Wet dark where the wall goes down into it.
            c*=mix(.35,1.,soft(0.,7.,up));
            return c;
        }
        // The two leaves of the great door turn inwards, and the hall behind is lit.
        float doorway(vec2 r) {
            float top=-91.-sqrt(max(0.,240.-r.x*r.x))*.98;
            return soft(15.6,14.6,abs(r.x))*soft(top-.8,top+.8,r.y)*soft(1.2+r.x*.06,.2+r.x*.06,r.y);
        }
        vec3 door(vec3 c,vec2 q,out float shine) {
            vec2 r=q-vec2(1538.6,663.);
            float in_=doorway(r),gap=uDoor*13.2,leaf=soft(gap+.9,gap-.9,abs(r.x));
            shine=in_*leaf;
            // A lamp hangs in the hall. Behind an arch, stairs lead up into its light.
            vec2 a=r-vec2(0.,-73.);
            float fall=dot(a,a),far=abs(r.x),side=soft(10.,14.6,far);
            vec3 hall=vec3(.60,.27,.08)*(.20+.95*exp(-fall/260.)+.30*exp(-fall/1500.))*(1.-.35*side);
            float inner=r.y<-66.?length(vec2(r.x,(r.y+66.)*.92))-8.4:far-8.4,open_=soft(.5,-.5,inner)*step(r.y,-13.);
            float climb=(-13.-r.y)/42.,tread=climb*(9.-2.6*climb),step_=fract(tread);
            vec3 stairs=vec3(.66,.31,.095)*(climb<1.?(.30+.42*climb)*(.58+.42*soft(.10,.45,step_)):.70+.25*soft(-55.,-74.,r.y));
            hall=mix(hall*(1.-.45*soft(1.6,.2,abs(inner))),stairs,open_);
            // The polished floor gives the light back.
            float on=soft(-13.4,-12.6,r.y);
            hall=mix(hall,vec3(.62,.28,.08)*(.34+.75*exp(-r.x*r.x/46.)*soft(4.,-14.,r.y))*(1.-.16*soft(.9,.1,abs(r.y+8.))-.2*soft(.9,.1,abs(r.y+3.6))),on);
            hall*=1.-.75*soft(.55,.2,far)*step(r.y,-76.);
            hall+=vec3(1.,.70,.34)*(1.5*soft(2.6,1.1,length(a*vec2(1.,.72)))+.55*exp(-fall/22.));
            return mix(c,hall*(.45+.95*uDoor),shine*step(.003,uDoor));
        }
        void main() {
            vec2 q=seen(.30);
            // The water comes nearer with every row.
            vec2 w=seen(mix(.30,.92,sat((p.y-612.)/300.)));
            vec2 size=vec2(656.,624.);
            vec4 t=q.y<718.?fine(uTown,q-vec2(1000.,96.),size):vec4(0.);
            float wall=sat(t.a);
            // The leaves are drawn narrower as they turn.
            if(uDoor>.003&&abs(q.x-1538.6)<17.&&q.y>555.&&q.y<668.) {
                float x=q.x-1538.6,gap=uDoor*13.2;
                if(abs(x)>gap&&abs(x)<15.6) t.rgb=mix(t.rgb,fine(uTown,vec2(1538.6+sign(x)*15.*min(1.,(abs(x)-gap)/(15.-gap)),q.y)-vec2(1000.,96.),size).rgb*.96,doorway(vec2(x,q.y-663.)));
            }
            vec3 c;
            if(q.y<560.) c=mix(heaven(seen(.16)),town(t.rgb,q),soft(.02,.98,wall));
            else c=wall<.995?mix(water(w),town(t.rgb,q),wall):town(t.rgb,q);
            float shine=0.;
            if(q.y>540.&&q.y<690.) {
                c=door(c,q,shine);
                // Its light on the step, the frame and the wall.
                vec2 r=(q-vec2(1538.,650.))/vec2(30.,34.);
                c+=uDoor*wall*(1.-shine)*exp(-dot(r,r))*vec3(.34,.19,.075);
            }
            for(int i=0;i<5;i++) {
                vec2 r=(q-uPane[i].xy)/uPane[i].zw;
                float in_=soft(1.12,.88,abs(r.x))*soft(1.05,.95,abs(r.y));
                if(in_>0.) {
                    float bars=soft(.02,.16,abs(r.x))*(.72+.28*soft(.02,.10,abs(fract(r.y*1.6)-.5)));
                    c+=uPaneLit[i]*in_*vec3(.72,.38,.12)*(.42+.5*exp(-dot(r-vec2(.1,.5),r-vec2(.1,.5))*1.4))*bars*(1.-soft(.03,.16,c.g));
                }
            }
            // The air carries light around each lamp. Mist lies on the water at the far end.
            for(int i=0;i<4;i++) {
                float on=i==0?uLamp.x:i==1?uLamp.y:i==2?uLamp.z:uLamp.w;
                float r=length(q-uLampAt[i].xy+vec2(0.,1.)),k=uLampAt[i].z;
                c+=on*FIRE*(.62*exp(-r/(k*.085))+.085*exp(-r/(k*.55))+.018*exp(-r/(k*1.9)));
            }
            float veil=texture2D(uNoise,vec2(q.x/520.+uTime*.0065,q.y/210.)).b*.7+texture2D(uNoise,vec2(q.x/230.-uTime*.009,q.y/90.)).a*.3;
            float low=(q.y-612.-(q.x-1040.)*.06)/24.,bank=exp(-low*low)*(1.-soft(1030.,1400.,q.x));
            c=mix(c,vec3(.030,.046,.075)*(.55+.5*uMoon)+FIRE*.03*uLamp.y,bank*soft(.3,.8,veil)*.62);
            gl_FragColor=vec4(finishLight(sqrt(c)),1.);
        }
    `;
    const loggia=head+`
        uniform sampler2D uStone,uRelief,uNoise,uGrain;
        uniform float uFlame,uQuay,uMoon,uDoor,uStars,uDay;
        uniform vec2 uLean;
        uniform float uSharp;
        void main() {
            vec2 q=seen(1.);
            vec2 at=q-vec2(760.,0.),size=vec2(912.,941.);
            vec4 t=fine(uStone,at,size);
            if(t.a<.004) discard;
            vec4 r=texture2D(uRelief,at/size);
            // The stone itself, from a photograph: a tile that goes round the two columns.
            vec2 g=q;
            float one=(q.x-948.)/52.,two=(q.x-1019.)/25.;
            if(q.y>388.&&q.y<889.&&abs(one)<1.)g.x=948.+52.*asin(one*.985);
            else if(q.y>419.&&q.y<736.&&abs(two)<1.)g=vec2(1100.+25.*asin(two*.985),q.y+71.);
            g/=190.;
            float grain=texture2D(uGrain,g).g,across=grain-texture2D(uGrain,g+vec2(.0034,0.)).g,down=texture2D(uGrain,g+vec2(0.,.0034)).g-grain;
            float tone=max(.35,1.+uSharp*(1.05*(grain-.5)+.75*(texture2D(uGrain,g*.23+.37).g-.5)));
            vec3 c=sq(t.rgb),lin=c*c*tone*max(.6,1.+uSharp*(.7*across-.4*down));
            float lum=dot(c,vec3(.3,.55,.15)),mean=r.b*r.b,sees=sat((r.a-.25)/.75);
            // The carving that the map is too small for comes from the picture itself.
            float hx=dot(sq(texture2D(uStone,(at+vec2(1.1,0.))/size).rgb),vec3(.3,.55,.15)),hy=dot(sq(texture2D(uStone,(at+vec2(0.,1.1))/size).rgb),vec3(.3,.55,.15));
                        vec2 n2=r.rg*2.-1.;
            // In the darkest corner there is no carving left, only the grain of the file.
            float known=soft(.012,.05,mean),mark=mix(1.,clamp((lum+.006)/(mean+.006),.35,2.1),known);
            n2-=clamp(vec2(hx-lum,lum-hy)*.38/(mean+.05),-.3,.3)*known;
            n2+=vec2(across,down)*.62*uSharp;
            vec3 n=normalize(vec3(n2,sqrt(max(.03,1.-dot(n2,n2)))));
            vec3 stone=vec3(.42,.305,.205)*pow(mark,1.45)*tone;
            // Gilt: the ring of stars on the keystone.
            vec2 k=q-vec2(1349.7,47.9);
            float ring=length(k*vec2(1.,1.04)),gilt=soft(.15,.27,c.r-c.b*1.5)*soft(8.,4.,abs(ring-25.));
            float turn=fract(atan(k.x,-k.y)/6.28318+1.0417),lit=step(floor(turn*12.)/12.,uStars-.04);
            stone=mix(stone,vec3(.95,.60,.20)*.8,gilt);

            // What the painter saw. The lamps on the quay carry its warm part.
            vec3 cool=max(min(lin,lin.b*vec3(1.75,1.32,1.)+.002),dot(lin,vec3(.24,.44,.10))*vec3(.42,.36,.31)),warm=max(lin-cool,0.);
            vec3 sum=cool*(.58+.16*uMoon+.16*uDay)+warm*mix(.22,mix(.95,uQuay,.25+.6*sees),uDay);

            // The lantern on the rail. It stands beside the second column and behind the first.
            vec2 flame=vec2(1082.,742.)+uLean;
            float deep=q.x<1000.&&q.y<940.?-16.:q.y<770.?26.:4.;
            vec3 L=vec3(flame.x-q.x,q.y-flame.y,deep);
            float len=length(L);
            L/=len;
            float under=1.-soft(766.,777.,q.y)*soft(992.,1004.,q.x);
            float face=max(0.,dot(n,L)*.92+.08);
            float bars=abs(fract(atan(L.x,L.y)*.955+uLean.x*.02)-.5);
            float shade=.74+.26*soft(.02,.11,bars);
            float foot=1.-.75*exp(-dot((q-vec2(1082.,766.))/vec2(15.,3.4),(q-vec2(1082.,766.))/vec2(15.,3.4)));
            float fall=1./(1.+len*len/2600.)+.10/(1.+len*len/26000.);
            vec3 glow=vec3(1.,.545,.205);
            sum+=stone*glow*uFlame*face*fall*under*foot*shade*3.6;
            sum+=glow*uFlame*fall*under*foot*pow(max(0.,dot(n,normalize(L+vec3(0.,0.,1.)))),22.)*mix(.10,1.1,gilt)*step(0.,dot(n,L));
            // A little of it comes back from the floor under the rail.
            sum+=stone*glow*uFlame*.030*max(0.,.55-n.y*.6)*exp(-abs(q.x-1082.)/190.)*soft(770.,860.,q.y);

            // Night comes in through the arch.
            vec3 night=vec3(.36,.52,.86);
            float spare=1.-.8*sat(warm.r*5.);
            sum+=stone*night*spare*(sees*.050+.10*uMoon*sat(dot(n,vec3(.42,.78,-.10)))*(.25+.75*sees));
            // The water throws the lamps back up: a net of light that never holds still.
            vec2 u=vec2(q.x*.8+q.y*.55,q.y-q.x*.22);
            float a=texture2D(uNoise,u/vec2(620.,430.)+uTime*vec2(.0085,.0060)).r+texture2D(uNoise,u.yx/vec2(390.,560.)+uTime*vec2(-.0075,.0100)).g-1.;
            float b=texture2D(uNoise,u/vec2(330.,250.)+uTime*vec2(-.0110,.0080)).g+texture2D(uNoise,u.yx/vec2(270.,320.)-uTime*vec2(.0080,.0120)).r-1.;
            float net=pow(sat(1.-abs(a)*2.3),4.)*.75+.45*pow(sat(1.-abs(b)*2.5),4.);
            float below=sat(.42-n.y*.75)*sees*sees*soft(790.,730.,q.y);
            sum+=stone*(glow*uQuay*1.05+night*spare*(.35+.5*uMoon))*net*below*.22*uDay;
            sum+=stone*glow*uDoor*.16*sat(dot(n,vec3(-.75,-.25,.1)))*sees;
            // Each star keeps its light once the reader has come that far.
            sum+=gilt*lit*vec3(1.,.60,.19)*(.34+.07*sin(uTime*1.3+turn*37.));
            sum+=lit*vec3(1.,.55,.17)*.034*exp(-abs(ring-25.)/4.)*soft(.5,.08,abs(fract(turn*12.)-.5));

            float o=min(t.a,1.)*soft(764.,806.,q.x);
            gl_FragColor=vec4(finishLight(sqrt(max(sum,0.)))*o,o);
        }
    `;
    // The lantern, and the soft round light of any flame.
    const lamplight=head+`
        uniform sampler2D uLantern;
        uniform float uFlame,uMoon,uKind;
        uniform vec2 uLean;
        uniform vec3 uGlow;
        void main() {
            if(uKind>.5) {
                vec2 q=p-uGlow.xy;
                float r=length(q)/uGlow.z;
                float g=.30*exp(-r*15.)+.060*exp(-r*5.2)+.007*exp(-r*1.9);
                g*=soft(1.,.55,r);
                gl_FragColor=vec4(sqrt(vec3(1.,.50,.17)*g*g/(g+.0016)*uFlame),0.);
                return;
            }
            vec2 q=seen(1.);
            vec2 at=(q-vec2(1060.,699.))/vec2(44.,68.);
            vec4 t=texture2D(uLantern,at);
            // The flame, on its wick eighteen units over the foot.
            vec2 f=vec2(q.x-1082.,765.-q.y-18.6);
            float h=f.y/9.5,bend=uLean.x*h*h*.9,x=f.x-bend;
            float w=1.9*sqrt(max(0.,sin(3.14159*pow(clamp(h,0.,1.),.62))))*(1.-.35*h);
            float body=soft(.55,-.55,abs(x)-w)*step(0.,h)*soft(1.02,.86,h);
            float heart=soft(.5,-.9,abs(x)-w*.55)*soft(.02,.20,h)*soft(.95,.5,h);
            vec3 fire=vec3(1.,.50,.13)*body*1.1+vec3(.55,.46,.26)*heart;
            fire+=vec3(.05,.10,.35)*soft(.22,.0,h)*body;
            float r=length(vec2(x,(f.y-5.)*.8));
            vec3 haze=vec3(1.,.47,.13)*(.075+.90*exp(-r/2.8)+.40*exp(-r/7.5));
            vec3 c=(fire+haze)*uFlame*t.b*(1.-t.a);
            float shine=t.r*t.r*uFlame;
            c+=(vec3(1.,.50,.17)*shine*1.5+vec3(.030,.038,.052)*t.g*t.g*(.55+.75*uMoon)+vec3(.05,.027,.012)*t.g*uFlame)*t.a;
            float o=max(t.a,t.b*.10);
            gl_FragColor=vec4(finishLight(sqrt(max(c,0.))),o);
            // Straight addition of light over glass, and plain cover over metal.
            gl_FragColor.rgb*=soft(0.,.02,t.a+t.b);
        }
    `;
    // ------------------------------------------------ the boat, a small model
    // Every point of the rower goes round its own small path once a stroke: a mean
    // place, one wave and a double wave. So there are no poses, and nothing to jump.
    const hull=`
        attribute vec4 at,turn,wa,wb,na,nb,nc,nd;
        uniform mat4 uPart[3];
        uniform vec4 uStuff[20],uFit,uStroke;
        uniform vec2 uYaw,uPitch;
        uniform float uFlip;
        varying vec4 q,c;
        varying vec3 n;
        void main() {
            float part=floor(at.w/32.+.01),stuff=at.w-32.*part;
            mat4 m=uPart[int(part+.5)];
            vec3 v=at.xyz*.00025+.28*(wa.xyz*uStroke.x+wb.xyz*uStroke.y)+.05*(vec3(wa.w,wb.w,na.w)*uStroke.z+vec3(nb.w,nc.w,nd.w)*uStroke.w);
            vec3 t=turn.xyz+1.1*(na.xyz*uStroke.x+nb.xyz*uStroke.y+nc.xyz*uStroke.z+nd.xyz*uStroke.w);
            v=(m*vec4(v,1.)).xyz;t=(m*vec4(t,0.)).xyz;
            // From the boat's own axes to ours: right, up, towards us.
            q=vec4(uYaw.x*v.x-uYaw.y*v.z,v.y,uYaw.y*v.x+uYaw.x*v.z,turn.w);
            n=vec3(uYaw.x*t.x-uYaw.y*t.z,t.y,uYaw.y*t.x+uYaw.x*t.z);
            c=uStuff[int(stuff+.5)];
            float y=q.y*uFlip;
            gl_Position=vec4(vec2(q.x,uPitch.x*y-uPitch.y*q.z)*uFit.xy+uFit.zw,-(uPitch.y*y+uPitch.x*q.z)*.08,1.);
        }`;
    const wood=`
        precision highp float;
        varying vec4 q,c;
        varying vec3 n;
        uniform vec4 uLantern[5];
        uniform vec3 uFire,uMoonAt;
        uniform vec2 uPitch;
        uniform float uGlow,uMoon,uFlip,uMist,uSea,uTime,uQuay;
        const vec3 FIRE=vec3(1.,.54,.20);
        float soft(float a,float b,float x) { x=clamp((x-a)/(b-a),0.,1.);return x*x*(3.-2.*x); }
        // The evening as the lacquer sees it: sky, the houses along the quay, the water.
        vec3 evening(vec3 r,float play) {
            vec3 sky=mix(vec3(.082,.150,.250),vec3(.020,.045,.095),soft(.0,.75,r.y))*(.62+.45*uMoon);
            sky+=vec3(.30,.40,.56)*.55*uMoon*pow(max(0.,dot(r,uMoonAt)),14.);
            // Over the quay hang the lit walls; on our side the balcony with its own lantern.
            vec3 wall=vec3(.013,.014,.020)+vec3(.200,.084,.025)*uQuay*soft(-.5,.7,r.x)*soft(.30,.02,r.y)*soft(.5,-.4,r.z)
                +vec3(.210,.096,.032)*soft(.2,.9,r.z)*soft(.02,.08,r.y)*soft(.30,.12,r.y)*soft(.75,.1,abs(r.x-.1));
            vec3 sea=vec3(.006,.013,.026)+(vec3(.060,.027,.008)*uQuay*soft(-.6,.9,r.x)+vec3(.008,.016,.030))*play;
            return mix(sea,mix(wall,sky,soft(.10,.34,r.y)),soft(-.05,.03,r.y));
        }
        void main() {
            float wet=q.y-uSea-.012*sin(q.x*5.+uTime*1.9)-.009*sin(q.z*7.-uTime*2.6);
            if(wet<0.)discard;
            float edge=soft(0.,.035,wet);
            if(c.r>1.5) {
                // The panes of its lantern.
                gl_FragColor=vec4(sqrt(vec3(1.,.56,.17)*min(1.,uGlow)),1.)*edge;
                return;
            }
            vec3 eye=vec3(0.,uPitch.y*uFlip,uPitch.x),m=normalize(n);
            float face=dot(m,eye),shade=q.w;
            if(face<0.) {m=-m;face=-face;shade*=.55;}
            bool metal=c.a>1.5;
            float rough=metal?c.a-2.:c.a,gloss=1.-rough;
            vec3 r=reflect(-eye,m),base=metal?c.rgb*.10:c.rgb;
            float graze=pow(1.-face,5.);
            vec3 F=metal?c.rgb+(1.-c.rgb)*graze:vec3(.030+.075*gloss*gloss+.80*gloss*gloss*graze);
            // The cold of the sky from above, and the moon.
            float up=.5+.5*m.y;
            vec3 sum=base*shade*((vec3(.080,.140,.225)*up*(.35+.65*up)+vec3(.010,.016,.026))*(.62+.45*uMoon)+vec3(.34,.46,.66)*.75*uMoon*max(0.,dot(m,uMoonAt)));
            // The moving light of the water plays along its black side.
            float play=.5+.5*sin(q.x*3.3+1.4*sin(q.x*6.1+uTime*1.3)+30.*r.y-uTime*1.7);
            play*=play*(.55+.45*sin(q.x*1.7-uTime*.6+q.z*3.));
            sum+=evening(normalize(mix(m,r,.35+.65*gloss)),play)*F*mix(1.,.25,rough*rough)*(.25+.75*shade);
            // The lanterns of the quay, each from its own place as the boat goes by.
            float fine=mix(260.,5.,sqrt(rough));
            for(int i=0;i<5;i++) {
                vec3 l=uLantern[i].xyz-q.xyz;
                float far=dot(l,l);
                l*=inversesqrt(far);
                vec3 e=FIRE*uLantern[i].w*92./(far+22.);
                float d=dot(m,l),behind=max(0.,-dot(l,eye)*.7+.45);
                sum+=base*e*max(0.,(d+.12)/1.12)*(.12+.88*shade)*(1.+.9*rough);
                sum+=e*F*pow(max(0.,dot(r,l)),fine)*(.25+3.2*gloss)*shade;
                // Cloth and skin hold a thin line of that light along their edge.
                sum+=e*(base*.8+vec3(.075,.043,.018)*min(1.,1.6*c.b*c.b/(c.r*c.r)))*rough*rough*pow(1.-face,1.7)*behind*soft(-.10,.55,d)*17.*(.1+.9*shade);
            }
            // Its own lamp at the bow.
            vec3 l=uFire-q.xyz;
            float near=dot(l,l);
            l*=inversesqrt(near);
            vec3 e=FIRE*uGlow*1.5/(near+.10);
            sum+=base*e*max(0.,dot(m,l)*.9+.1)*(.3+.7*shade)+e*F*pow(max(0.,dot(r,l)),fine*.5)*(.10+gloss)*shade;
            // A dark wet line where it meets the water; the air between us and it.
            sum*=.45+.55*soft(.0,.10,wet);
            sum=mix(sum,vec3(.022,.040,.066)*(.7+.4*uMoon),uMist);
            sum=min(sum,1.4);sum/=1.+.28*sum*sum;
            gl_FragColor=vec4(sqrt(sum),1.)*edge;
        }
    `;
    // Its picture on the canal, and the same picture broken by the waves under it.
    const afloat=head+sea+`
        uniform sampler2D uModel;
        uniform vec4 uCut,uDots;
        uniform vec2 uBand;
        uniform float uKind,uSize;
        void main() {
            vec2 q=p;
            float down=(p.y-uBoat.y)/uSize;
            if(uKind>.5) {
                // The boat upside down, as the water shows it, pulled apart by the waves.
                vec4 s=waves(q,max(q.y-592.,8.));
                float loose=clamp(.10+down*5.,0.,1.);
                q.y-=(s.w*150.+s.x*22.)*loose;
                q.x+=(s.x*60.+s.y*18.)*loose;
            }
            vec2 at=(q-uBoat.xy)/uSize;
            at.y=(uBand.y-at.y)/(uBand.y-uBand.x);
            if(abs(at.x)>.5||at.y<0.||at.y>1.) discard;
            vec2 uv=uCut.xy+vec2(at.x+.5,at.y)*uCut.zw;
            // Four fetches between the dots of the sheet: every edge is a mean of sixteen.
            vec4 t=.25*(texture2D(uModel,uv+uDots.xy)+texture2D(uModel,uv-uDots.xy)+texture2D(uModel,uv+uDots.zw)+texture2D(uModel,uv-uDots.zw));
            if(uKind>.5) {
                float k=soft(.42,.02,down);
                t=vec4(t.rgb*vec3(.50,.52,.58)*k,t.a*.86*k);
            }
            gl_FragColor=t;
        }
    `;

    // ------------------------------------------------------------- the model
    // Meters: x to the bow, y up, z to starboard. canal-boat.bin holds rows of
    // points, first the rower's with the waves of the stroke, then all the rest.
    // What each part is made of: its color, and how rough it is (from 2 on: metal).
    const STUFF=[[.012,.012,.014,.08],[.018,.015,.015,.10],[.026,.021,.021,.26],[.060,.036,.025,.62],[.0195,.0056,.0062,.96],[.0150,.0040,.0050,.90],[.70,.43,.17,2.30],[.37,.385,.42,2.26],[.26,.13,.058,.36],
        [.044,.044,.058,.93],[.030,.030,.038,.93],[.024,.019,.016,.30],[.25,.145,.100,.72],[.060,.034,.023,.52],[.036,.025,.019,.60],[.050,.0115,.0130,.92],[.026,.025,.031,.82],[.050,.010,.011,.55],[.16,.14,.12,2.40],[2,1.3,.6,0]];
    function unpack(file) {
        const count=new Uint16Array(file,0,1)[0],long=(1+count*5+1)>>1<<1,list=new Uint16Array(file,1*2,count*5),index=[];
        let total=0,moving=0;
        for(let i=0;i<count;i++) {
            const [rows,cols,closed,,kind]=list.subarray(i*5,i*5+5);
            for(let r=0;r+1<rows;r++)for(let k=0;k<(closed?cols:cols-1);k++) {
                const a=total+r*cols+k,b=total+r*cols+(k+1)%cols;
                index.push(a,a+cols,b,b,a+cols,b+cols);
            }
            total+=rows*cols;
            if(kind===1)moving+=rows*cols;
        }
        // One layout for all: what stands still simply has no waves.
        const points=new Uint8Array(total*36),data=new Uint8Array(file,long*2);
        if(data.length!==moving*36+(total-moving)*12)throw new Error('The boat came incomplete');
        points.set(data.subarray(0,moving*36));
        for(let i=moving,o=moving*36;i<total;i++,o+=12)points.set(data.subarray(o,o+12),i*36);
        return {points,index:new Uint16Array(index)};
    }
    // A rod from its upper end towards a point, the blade standing upright.
    function lay(from,way) {
        const l=Math.hypot(...way),y=way.map(v=>v/l),k=Math.hypot(y[0],y[2]),x=[-y[0]*y[1]/k,k,-y[2]*y[1]/k];
        return [...x,0,...y,0,x[1]*y[2]-x[2]*y[1],x[2]*y[0]-x[0]*y[2],x[0]*y[1]-x[1]*y[0],0,...from,1];
    }
    // The body leans about its feet, around the axis across the boat and the one along it.
    function lean(x,y,z,along,over,turn=0) {
        const a=cos(along),b=sin(along),c=cos(over),d=sin(over),e=cos(turn),f=sin(turn);
        const r=(u,v,w)=>{let p=u*e+w*f,q=v,s=-u*f+w*e;[p,q]=[p*a+q*b,-p*b+q*a];[q,s]=[q*c-s*d,q*d+s*c];return [p,q,s];};
        return [...r(1,0,0),0,...r(0,1,0),0,...r(0,0,1),0,x,y,z,1];
    }
    const put=(m,p)=>[0,1,2].map(i=>m[i]*p[0]+m[4+i]*p[1]+m[8+i]*p[2]+m[12+i]);
    const times=(a,b)=>{const o=[];for(let c=0;c<4;c++)for(let r=0;r<4;r++)o.push(a[r]*b[4*c]+a[4+r]*b[4*c+1]+a[8+r]*b[4*c+2]+a[12+r]*b[4*c+3]);return o;};
    // ------------------------------------------------------ one tile of noise
    // Slopes of the water in red and green, two kinds of cloud in blue and
    // alpha. Built from whole numbers of waves, so that it repeats unseen.
    function* weave(size=256) {
        let seed=20261;
        const random=()=>((seed=Math.imul(1664525,seed)+1013904223)>>>0)/4294967296;
        const X=new Float32Array(size*size),Z=new Float32Array(size*size),A=new Float32Array(size*size),B=new Float32Array(size*size);
        // Waves run mostly down the canal, with others across them.
        for(let i=0;i<46;i++) {
            const k=2+Math.pow(random(),1.5)*25,a=(random()-.5)*2.5+(i%5?Math.PI/2:0);
            const u=Math.round(k*cos(a)),v=Math.round(k*sin(a)),l=Math.hypot(u,v);
            if(!l)continue;
            const height=Math.pow(l,-.62),phase=random()*6.283,two=6.2831853/size;
            // Walk the angle on instead of asking for a sine at every point.
            const cu=cos(u*two),su=sin(u*two);
            for(let y=0;y<size;y++) {
                let c=cos(phase+v*two*y),s=sin(phase+v*two*y);
                for(let x=0,n=y*size;x<size;x++,n++) {
                    const w=height*(c+.35*(c*c-s*s));
                    X[n]+=w*u/l;Z[n]+=w*v/l;
                    const next=c*cu-s*su;s=s*cu+c*su;c=next;
                }
            }
            if(!(i%6))yield;
        }
        for(const [field,first,fade] of [[A,3,.54],[B,7,.60]]) {
            let part=1;
            for(let cells=first;cells<size/3;cells*=2,part*=fade) {
                const grid=Float32Array.from({length:cells*cells},random);
                for(let y=0,n=0;y<size;y++) {
                    const gy=y*cells/size,j=Math.floor(gy),v=ease(gy-j),r0=j*cells,r1=(j+1)%cells*cells;
                    for(let x=0;x<size;x++,n++) {
                        const gx=x*cells/size,i=Math.floor(gx),u=ease(gx-i),e=(i+1)%cells;
                        field[n]+=part*((grid[r0+i]*(1-u)+grid[r0+e]*u)*(1-v)+(grid[r1+i]*(1-u)+grid[r1+e]*u)*v-.5);
                    }
                }
                yield;
            }
        }
        const pixels=new ImageData(size,size),d=pixels.data;
        [X,Z,A,B].forEach((field,c)=>{
            let square=0;
            for(const v of field)square+=v*v;
            const gain=127.5*(c<2?.36:.40)/Math.sqrt(square/field.length);
            for(let n=0;n<field.length;n++)d[4*n+c]=127.5+gain*field[n];
        });
        return pixels;
    }

    // The menu may close the scene. It goes on where it was.
    const kept=new WeakMap();
    window.polarisCanal=(shot,print,still=false)=>{
        const GL=window.PolarisGL;
        if(!shot||!print||!GL||quiet.matches&&!still)return null;
        let canvas,gl,stop=false,ready=false,frame=0,built=0,stay;
        let programs,meshes,maps,target,noise,tally=0;
        // Where the visitor is: the step of the head and the boat.
        const before=kept.get(shot);
        let elapsed=before?.elapsed||0,previous=0,shown=0,since=0,seen=true,dirty=true,portion=1,page=before?.page??-1;
        const camera={x:0,y:0,tx:0,ty:0};
        const boat={u:before?.u??-1,speed:0,phase:before?.phase||0,row:0};
        const signals=new AbortController(),on=(target,type,run,options={})=>target.addEventListener(type,run,{signal:signals.signal,...options});
        const base=print.currentSrc||print.src;
        const later=!!before||document.documentElement.classList.contains('revisit')||scrollY>innerHeight*.5;
        const carried=!later&&!still&&window.pageDust?.lamp;
        let view={},litAt=-1;

        function open() {
            const surface=document.createElement('canvas');
            surface.className='airfield canal';
            surface.setAttribute('aria-hidden','true');
            surface.style.opacity=0;
            const context=GL.context(surface,{alpha:true,antialias:false,depth:false,stencil:false,premultipliedAlpha:true,powerPreference:'high-performance'},again);
            if(!context)return false;
            canvas=surface;gl=context;
            canvas.addEventListener('webglcontextlost',event=>{event.preventDefault();rest();});
            shot.append(canvas);
            watch?.observe(canvas);
            return true;
        }
        // The card lost the scene. The photograph stands until it is built again.
        function rest() {
            ready=false;
            cancelAnimationFrame(frame);
            frame=previous=0;
            shot.classList.remove('alive');
            if(canvas)canvas.style.opacity=0;
        }
        function again() {
            if(stop)return;
            rest();
            watch?.unobserve(canvas);
            canvas.remove();
            if(open())build(++built);
        }
        async function build(turn) {
            const gone=()=>stop||turn!==built||gl.isContextLost();
            try {
                const load=name=>GL.photograph(new URL('canal-'+name+'.webp'+(MARKS[name]?'?v='+MARKS[name]:''),base).href);
                const [form,...pictures]=await Promise.all([shape(base),...['stone','relief','city','lantern','grain'].map(load)]);
                if(gone())return;
                if(!noise) {
                    const work=weave();
                    let part;
                    while(!(part=work.next()).done) if(!still)await new Promise(r=>setTimeout(r));
                    noise=part.value;
                }
                const make=(v,f,name)=>GL.prepare(gl,v,f,name);
                const light=f=>f.replace('precision highp float;','precision highp float;\n'+GL.lightResponse);
                const list=await Promise.all([[stage,light(outside),'The canal'],[stage,light(loggia),'The loggia'],[stage,light(lamplight),'The lantern'],[hull,wood,'The boat'],[stage,afloat,'The boat on the water']].map(one=>make(...one)));
                if(gone())return;
                await new Promise(r=>GL.quietly(r,true));
                if(gone())return;
                programs=list;
                maps=pictures.map((picture,i)=>GL.texture(gl,picture,i<4?i:6,i>3));
                maps.push(GL.texture(gl,noise,4,true));
                meshes={quad:GL.mesh(gl,programs[0].object,new Float32Array(GL.quad.flat()),{at:2}),boat:null};
                if(form)meshes.boat=launch(form,programs[3].object);
                // A sheet for the boat, about three times as fine as it is shown, and
                // under it a smaller one for its image in the water.
                const wide=Math.min(handheld.matches?1024:2048,gl.getParameter(gl.MAX_TEXTURE_SIZE)),high=wide*.75;
                const sheet=gl.createTexture(),deep=gl.createRenderbuffer(),paper=gl.createFramebuffer();
                gl.activeTexture(gl.TEXTURE5);gl.bindTexture(gl.TEXTURE_2D,sheet);
                gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,wide,high,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
                for(const [k,v] of [[gl.TEXTURE_MIN_FILTER,gl.LINEAR],[gl.TEXTURE_MAG_FILTER,gl.LINEAR],[gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE],[gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE]])gl.texParameteri(gl.TEXTURE_2D,k,v);
                gl.bindRenderbuffer(gl.RENDERBUFFER,deep);gl.renderbufferStorage(gl.RENDERBUFFER,gl.DEPTH_COMPONENT16,wide,high);
                gl.bindFramebuffer(gl.FRAMEBUFFER,paper);
                gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,sheet,0);
                gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.DEPTH_ATTACHMENT,gl.RENDERBUFFER,deep);
                gl.bindFramebuffer(gl.FRAMEBUFFER,null);
                target={paper,wide,high};
                ready=dirty=true;
                // Far away it gives its memory back. A fixed picture never is.
                stay?.();
                stay=still?null:GL.leave([shot],()=>{if(ready) {canvas.width=canvas.height=1;dirty=true;}});
                start();
            } catch(error) {
                if(!gone())console.warn('The canal keeps its photograph.',error);
                if(!stop&&turn===built&&!gl.isContextLost())fail();
            }
        }
        // The points of the boat. Without them the canal lies empty, and nothing else is missing.
        async function shape(base) {
            for(let i=0;i<3&&!stop;i++) {
                try {
                    const answer=await fetch(new URL('canal-boat.bin?v=b43f98138de2',base).href);
                    if(answer.ok)return unpack(await answer.arrayBuffer());
                } catch {}
                await new Promise(r=>setTimeout(r,400*(i+1)));
            }
            return null;
        }
        function launch({points,index},program) {
            const [data,order]=[gl.createBuffer(),gl.createBuffer()];
            gl.bindBuffer(gl.ARRAY_BUFFER,data);gl.bufferData(gl.ARRAY_BUFFER,points,gl.STATIC_DRAW);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,order);gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,index,gl.STATIC_DRAW);
            const places=['at','turn','wa','wb','na','nb','nc','nd'].map(name=>gl.getAttribLocation(program,name));
            return {count:index.length,places,bind() {
                gl.bindBuffer(gl.ARRAY_BUFFER,data);gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,order);
                places.forEach((place,i)=>{
                    if(place<0)return;
                    gl.enableVertexAttribArray(place);
                    gl.vertexAttribPointer(place,4,i?gl.BYTE:gl.SHORT,!!i,36,i?4+i*4:0);
                });
            }};
        }
        let failed=false,onfail=null;
        function fail() { failed=true;rest();canvas?.remove();onfail?.(); }

        function resize() {
            const width=shot.clientWidth,height=shot.clientHeight;
            const scale=Math.max(width/1672,height/941);
            const place=getComputedStyle(print).objectPosition.split(' ');
            const x=(width-scale*1672)*parseFloat(place[0])*.01,y=(height-scale*941)*parseFloat(place[1])*.01;
            const left=Math.max(0,Math.floor(x+LEFT*scale)),wide=Math.max(1,width-left);
            const plate=getComputedStyle(shot).position==='fixed',text=document.querySelector('main');
            // A fine display gets its full sharpness up to about four million points.
            const worth=Math.min(devicePixelRatio,handheld.matches?2:2.2,Math.sqrt((handheld.matches?1.5e6:4.2e6)/(wide*height)));
            const dpi=worth*portion;
            const w=Math.max(1,Math.round(wide*dpi)),h=Math.max(1,Math.round(height*dpi));
            if(canvas.width!==w)canvas.width=w;
            if(canvas.height!==h)canvas.height=h;
            Object.assign(canvas.style,{inset:'auto',left:left+'px',top:'0',width:wide+'px',height:height+'px'});
            view={scale,left:(left-x)/scale,top:-y/scale,wide:wide/scale,high:height/scale,fine:dpi*scale,worth,width,height,x,y,plate,
                text:text?Math.max(200,text.offsetTop+text.offsetHeight-innerHeight*.92):0};
            dirty=false;
        }
        // How far the reader has come, from the first line to the last.
        function read() {
            // On a phone the picture is soon scrolled away. There the boat is already half way, and rows home by itself.
            if(!view.plate)return clamp(.30+(elapsed-1)/30);
            return view.text?clamp(scrollY/view.text):0;
        }
        function lampAt(i,t,x) {
            const gust=sin(t*.84+x*.037),low=Math.pow(.5+.5*sin(t*.31+i*2.3),24);
            const flicker=1+.10*gust+.075*sin(2.1*t+x+.68*gust)+.045*cos(4.7*t+x*.31)+.03*sin(9.4*t+x*.17)-.20*low*(.6+.4*sin(11*t));
            return flicker;
        }
        function catches(t,at,wait=.85) {
            // A wick takes, sinks for a moment and then stands.
            const k=clamp((t-at)/wait);
            return k<=0?0:ease(k)*(1+.35*sin(k*9.4)*(1-k));
        }
        function skyAt(t) {
            // The same cloud that the shader draws, at the place of the moon.
            const d=670-MOON[1],u=(MOON[0]-836)/d,v=250/d;
            const pick=(x,y,c)=>{const s=noise.width,a=((x%1)+1)%1*s-.5,b=((y%1)+1)%1*s-.5,i=Math.floor(a),j=Math.floor(b),f=a-i,g=b-j;
                const at=(m,n)=>noise.data[4*(((n+s)%s)*s+(m+s)%s)+c]/255;
                return (at(i,j)*(1-f)+at(i+1,j)*f)*(1-g)+(at(i,j+1)*(1-f)+at(i+1,j+1)*f)*g;};
            const n=pick(u*.34-t*.0021,v*.62+t*.0004,2)*.62+pick(u*.91-t*.0043,v*1.9+t*.0011,3)*.38;
            return 1-.80*ease((n-.43)/.30);
        }
        function row(dt,goal) {
            // The boat follows the reader, with the weight of a boat.
            if(boat.u<0)boat.u=later||still?goal:Math.max(0,goal-.05);
            const want=clamp((goal-boat.u)*.9,-.075,.17);
            boat.speed+=(want-boat.speed)*(1-exp(-dt*1.5));
            boat.u=clamp(boat.u+boat.speed*dt);
            const work=clamp(Math.abs(boat.speed)*9);
            boat.row+=(work-boat.row)*(1-exp(-dt*1.2));
            boat.phase+=dt*(1.0+1.15*boat.row)*(boat.speed<-.004?-1:1);
        }
        function craft(t,on) {
            // On an upright phone the door is out of the picture: there it comes to rest in full view.
            const berth=clamp(view.left+view.wide-150,1140,1452);
            const u=boat.u,down=26*Math.pow(120/26,u),x=mix(1014,berth,.30*u+.70*Math.pow(u,1.35));
            const meter=down/HIGH,home=ease((u-.86)/.14),effort=(.22+.78*boat.row)*(1-home*.92);
            const rise=.022*sin(t*1.1),y=LEVEL+down-meter*rise;
            // Seen from the balcony it turns its side to us as it comes alongside.
            const yaw=mix(.55,1.02,ease(u))+.02*sin(t*.31),pitch=.10+.10*u;
            const cy=cos(yaw),sy=sin(yaw),cp=cos(pitch),sp=sin(pitch);
            // One stroke: reach, press, turn the blade, come back.
            const p=boat.phase*1.5,push=effort*sin(p),lift=effort*cos(p);
            const hulls=lean(0,0,0,.010*sin(t*.8)+.010*lift,.020*sin(t*.93)+.016*push);
            const way=[-.17-.27*push,-.50-.035*lift,.62],l=Math.hypot(...way),grip=[-2.58-way[0],1.26-way[1],0];
            const oar=times(hulls,lay(grip.map((v,i)=>v-way[i]/l*.10),way));
            const light=times(hulls,lean(2.95,.72,0,.05*sin(t*1.3)+.03*push,.06*sin(t*1.05)));
            const ours=v=>[sy*v[0]-cy*v[2],v[1],cy*v[0]+sy*v[2]],fire=ours(put(light,[.20,.455,0]));
            // The lanterns of the quay as seen from the boat: right, up, towards us.
            const X=(x-836)*HIGH/down,Z=5004/down;
            const lanterns=LAMPS.flatMap(([lx,ly],i)=>{const d=FEET[i]-LEVEL;return [(lx-836)*HIGH/d-X,(FEET[i]-ly)*HIGH/d,Z-5004/d,on[i]];});
            // The fifth is the lamp in the hall, once the door is open.
            lanterns.push(702*HIGH/98-X,2.4,Z-5004/98,.9*ease((u-.93)/.07));
            return {x,y,meter,size:meter*9.5,u,home,rise,parts:[hulls,oar,light].flat(),fire,lanterns,
                yaw:[sy,cy],pitch:[cp,sp],stroke:[lift,push,effort*cos(2*p),effort*sin(2*p)],
                lamp:[x+fire[0]*meter,y-(cp*fire[1]-sp*fire[2])*meter]};
        }
        const FOURS=/^u(Pane|Stuff|Lantern)$/;
        const set=(program,values)=>{
            gl.useProgram(program.object);
            for(const [name,value] of Object.entries(values)) {
                const at=program.u[name];
                if(at===undefined)continue;
                if(typeof value==='number')gl.uniform1f(at,value);
                else if(name==='uPart')gl.uniformMatrix4fv(at,false,new Float32Array(value));
                else if(name==='uPaneLit')gl.uniform1fv(at,value);
                else gl['uniform'+(FOURS.test(name)?4:name==='uLampAt'?3:value.length)+'fv'](at,value);
            }
        };
        const sample=(program,units)=>{gl.useProgram(program.object);for(const [name,unit] of Object.entries(units))if(program.u[name]!==undefined)gl.uniform1i(program.u[name],unit);};
        const flat=box=>{meshes.quad.bind();return box;};
        function paint(t) {
            const share=still?1:GL.share(view.worth||0);
            if(share!==portion) {portion=share;dirty=true;}
            if(dirty)resize();
            const [canal,stones,lamps,model,float]=programs;
            const p=page<0?(page=read()):page,old=later||still;
            // A spark that comes from the page before lights the lantern on the rail, and
            // the lamps take their light from there, the nearest first.
            if(carried&&litAt<0&&(carried.lit||t>3))litAt=t;
            const s=carried?litAt<0?-1:t-litAt:t;
            const day=old?1:ease(carried?s/2.2:(t-.2)/2.6),flame=(old?1:catches(s,carried?0:2.1,carried?.7:1.1))*(1+.09*sin(7.42*t)+.06*sin(13.7*t+1.8)+.045*cos(23.4*t));
            const on=LAMPS.map(([x],i)=>lampAt(i,t,x)*(old?1:catches(s,carried?.4+.27*(3-i):.45+.42*i)));
            const moon=skyAt(t),c=craft(t,on);
            const goal=ease((c.u-.93)/.07);
            const lit=PANES.map((_,i)=>ease((p-(.12+.16*i))/.045)*(1+.03*sin(t*1.7+i*2)));
            const leanTo=[1.7*sin(t*3.0)+.9*sin(t*5.9+2.7)+.5*sin(t*11.6),.6*sin(t*4.1)];
            const common={uTime:t,uCam:[camera.x,camera.y],uDolly:.030*ease(p)*(view.plate?1:0),uView:[view.left,view.top,1/view.wide,1/view.high],
                uLamp:on,uMoon:moon,uDoor:goal,uFlame:flame,uLean:leanTo,uBoat:[c.x,c.y,0,0],uWake:clamp(Math.abs(boat.speed)*13)};
            // Everything on the canal stands at the depth of its own row.
            const near=mix(.30,.92,clamp((c.y-612)/300)),zoom=common.uDolly*near;
            const move=(x,y)=>[(x+camera.x*near-1319*zoom)/(1-zoom),(y+camera.y*near-470*zoom)/(1-zoom)];
            const here=move(c.x,c.y),there=move(...c.lamp),size=c.size/(1-zoom);
            gl.disable(gl.BLEND);gl.disable(gl.CULL_FACE);
            const visible=!!meshes.boat&&c.u>.012,sheets=[];
            if(visible) {
                // The boat first, on its own sheet, always at about three times its size here:
                // above the water, and once more as the water sees it.
                gl.bindFramebuffer(gl.FRAMEBUFFER,target.paper);
                gl.enable(gl.DEPTH_TEST);gl.depthMask(true);gl.depthFunc(gl.LEQUAL);
                gl.clearColor(0,0,0,0);gl.clearDepth(1);
                // The whole sheet is wiped, so that no edge of it keeps a line of the picture before.
                gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
                meshes.boat.bind();
                for(const [flip,band,y0,fine] of [[1,[-.37,.09],0,3.2],[-1,[-.07,.36],target.wide*.47,1.6]]) {
                    const tall=band[1]-band[0],w=Math.min(flip>0?target.wide:target.wide*.62,Math.max(48,Math.ceil(size*view.fine*fine)))|0,h=Math.ceil(w*tall),low=Math.ceil(y0);
                    gl.viewport(0,low,w,h);
                    set(model,{uPart:c.parts,uStuff:STUFF.flat(),uYaw:c.yaw,uPitch:c.pitch,uStroke:c.stroke,uFlip:flip,uFit:[2/9.5,2/(9.5*tall),0,-1+2*band[1]/tall],
                        uLantern:c.lanterns,uFire:c.fire,uMoonAt:[.52,.62,-.59],uGlow:flame,uMoon:moon,uMist:.34*Math.pow(1-c.u,2.2),uSea:-c.rise,uTime:t,uQuay:.5*on[3]+.5*on[2]});
                    gl.drawElements(gl.TRIANGLES,meshes.boat.count,gl.UNSIGNED_SHORT,0);
                    sheets.push({uBand:band,uCut:[0,low/target.high,w/target.wide,h/target.high],uDots:[.8/target.wide,.8/target.high,.8/target.wide,-.8/target.high]});
                }
                gl.disable(gl.DEPTH_TEST);
                gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            }
            for(let i=0;i<8;i++)gl.disableVertexAttribArray(i);
            gl.viewport(0,0,canvas.width,canvas.height);
            gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);
            const cover=(program,box,more={})=>{
                set(program,{...common,uBox:flat(box),...more});
                gl.drawArrays(gl.TRIANGLES,0,6);
            };
            sample(canal,{uTown:2,uNoise:4});
            cover(canal,OPEN,{uLampAt:LAMPS.flat(),uPane:PANES.flat(),uPaneLit:lit,uBoatLamp:c.lamp,uBoatLight:visible?flame:0});
            gl.enable(gl.BLEND);gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            if(visible) {
                sample(float,{uModel:5,uNoise:4});
                const own={uSize:size,uBoat:[...here,0,0]};
                cover(float,[here[0]-size*.55,here[1]-size*.06,here[0]+size*.55,here[1]+size*.42],{...own,...sheets[1],uKind:1});
                cover(float,[here[0]-size*.5,here[1]-size*.37,here[0]+size*.5,here[1]+size*.09],{...own,...sheets[0],uKind:0});
                gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_COLOR);
                const far=size*.35;
                cover(lamps,[there[0]-far,there[1]-far,there[0]+far,there[1]+far],{uKind:1,uGlow:[...there,far],uFlame:flame*.62});
                gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            }
            sample(stones,{uStone:0,uRelief:1,uNoise:4,uGrain:6});
            cover(stones,[LEFT,view.top,1690,view.top+view.high],{uQuay:.5*on[3]+.5*on[2],uStars:ease(p*1.02)*1.03,uDay:day,uSharp:clamp((view.fine-.55)/.6)});
            sample(lamps,{uLantern:3});
            const z=common.uDolly,shift=(x,y)=>[(x+camera.x-1319*z)/(1-z),(y+camera.y-470*z)/(1-z)];
            const a=shift(1060,699),b=shift(1104,767),g=shift(...LANTERN);
            gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_COLOR);
            cover(lamps,[g[0]-190,g[1]-190,g[0]+190,g[1]+190],{uKind:1,uGlow:[...g,190]});
            gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
            cover(lamps,[...a,...b],{uKind:0});
            for(let i=0;i<4;i++)gl.disableVertexAttribArray(i);
            tally++;
            if(tally===1||!canvas.dataset.on) {
                canvas.dataset.on='1';
                shot.classList.add('alive');
                canvas.style.transition=still?'none':'opacity .5s ease';
                canvas.style.opacity=1;
            }
        }
        function tick(now) {
            frame=0;
            if(stop||!ready)return;
            if(!shot.isConnected) {disconnect();return;}
            if(!running()) {previous=0;return;}
            const dt=previous?Math.min(.076,(now-previous)*.001):0;
            previous=now;
            elapsed+=dt;since+=dt;
            // Displays of twice the usual rate show every second picture.
            if(dirty||now-shown>12) {
                const k=1-exp(-since*5.5);
                camera.x+=(camera.tx+1.2*sin(elapsed*.21)-camera.x)*k*.55;camera.y+=(camera.ty+.7*sin(elapsed*.17+1)-camera.y)*k*.55;
                if(!view.wide)resize();
                const goal=read();
                page=page<0?goal:page+(goal-page)*(1-exp(-since*7));
                row(since,.25+.75*ease(clamp(goal/.90)));
                since=0;shown=now;
                paint(elapsed);
            }
            frame=requestAnimationFrame(tick);
        }
        const running=()=>!document.hidden&&seen&&!quiet.matches&&!document.documentElement.classList.contains('menu-open');
        function start() {
            if(stop||!ready)return;
            if(still) {
                dirty=true;resize();
                boat.u=-1;elapsed=12;
                row(0,.62);paint(elapsed);
                return;
            }
            if(!running()) {cancelAnimationFrame(frame);frame=previous=0;return;}
            if(!frame)frame=requestAnimationFrame(tick);
        }
        // The pointer moves the head a little.
        if(!still) {
            on(window,'pointermove',event=>{
                if(event.pointerType==='touch')return;
                camera.tx=-9*(event.clientX/innerWidth-.5);camera.ty=-5.5*(event.clientY/innerHeight-.5);
            },{passive:true});
            on(document.documentElement,'pointerleave',()=>{camera.tx=camera.ty=0;});
            on(document,'visibilitychange',start);
            on(document,'plr-menu',start);
            quiet.addEventListener('change',start,{signal:signals.signal});
        }
        const watch=still||!('IntersectionObserver' in window)?null:new IntersectionObserver(entries=>{
            seen=entries[entries.length-1].isIntersecting;
            start();
        },{rootMargin:'40px 0px'});
        const measure=new ResizeObserver(()=>{dirty=true;if(still&&ready)start();});
        if(!open()) {signals.abort();return null;}
        measure.observe(shot);
        const text=document.querySelector('main');
        if(text)measure.observe(text);
        build(++built);
        function disconnect() {
            if(ready&&!still)kept.set(shot,{elapsed,page,u:boat.u,phase:boat.phase});
            stop=true;ready=false;
            cancelAnimationFrame(frame);
            signals.abort();stay?.();
            watch?.disconnect();measure.disconnect();
            shot.classList.remove('alive');
            canvas?.remove();
            // A page keeps few contexts. Give this one back at once.
            gl?.getExtension('WEBGL_lose_context')?.loseContext();
        }
        const scene={disconnect,get failed(){return failed;},set onfail(run){onfail=run;if(failed)run?.();}};
        // For looking at one moment: canvas.canal.at(seconds, progress of the boat).
        canvas.canal={at(t,u,more={}) {
            cancelAnimationFrame(frame);frame=0;
            elapsed=t;if(u!==undefined) {boat.u=u;boat.speed=more.speed??0;boat.row=more.row??.8;boat.phase=more.phase??t;}
            Object.assign(camera,more.camera||{});
            if(more.read!==undefined)page=more.read;
            paint(t);
        },go:start};
        return scene;
    };
})();
