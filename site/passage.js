// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// One light, from the seal to the reader. It proves the wax, rises to the
// tip of the globe, burns on the candle by the mask and lands on the card.
// Every position is a function of the scroll, so it all runs backwards too.
(() => {
    'use strict';
    const WIDE = 1672, SEAL = [1087,421], BOX = [687,109,800,560], LIMB = [960.0,507.9,2190.4,754.8], SCALE_ = 3.7, HEAP = [-2122,-420,2560,1152];
    // The flame in the picture of the mask, and the star printed on the card.
    const FLAME = [1567,826], CARD = [.4265,.409];
    const root = document.documentElement;
    // Between two frames, never in the middle of one.
    const idle = () => window.PolarisGL ? window.PolarisGL.pause() : new Promise(done => setTimeout(done));
    // The few steps that cannot be cut in pieces wait until the page lies still.
    const lull = () => window.PolarisGL?.lull ? window.PolarisGL.lull() : idle();
    const rows = (count,work) => window.PolarisGL.rows(count,work);
    const clamp = x => Math.max(0,Math.min(1,x));
    const smooth = (a,b,x) => { const t = clamp((x-a)/(b-a)); return t*t*(3-2*t); };
    const mix = (a,b,t) => a+(b-a)*t;
    // A canvas forgets its picture and asks for new memory even when it is given the size it has.
    const resize = (canvas,width,height) => { if (canvas.width !== width) canvas.width = width; if (canvas.height !== height) canvas.height = height; };
    // How high a picture can get in a window that grows when a phone's bars slide away. A page that has lost its
    // style sheet has no such measure, and must not grow with its own canvas.
    const tallest = (node,height) => Math.max(height,Math.min(1.4*height,node.offsetHeight || 0));
    const chance = (i,n) => { const x = Math.sin(i*127.1+n*311.7)*43758.5453; return x-Math.floor(x); };

    /* ---- one lamp for the rose, the wax and the paper ---- */
    // The letter's picture is a mirror (FLIP), from the time when it was cut out of a painting. LEAN: how far the letter is turned about its seal. He sits at the left end of the table; it is his left hand, and the letter lies in it.
    const FLIP = -1, LEAN = .15;
    // Envelope: build/envelope.py; arm: hand/. HEAP: the box of both on the table, in dots from the seal (build/armlay.sh says all three). ELBOW: where the plain sleeve goes on behind it in a very wide window, and which way.
    const ELBOW = [2855.7,1086.8,.9551,.2962];
    const PLACE = 'attribute vec2 corner;uniform vec2 view,spot;uniform float unit;uniform vec4 box;uniform vec2 turn;uniform mat3 lay;varying vec2 uv,at;' +
        'void main(){uv=corner;vec2 q=(corner-.5)*box.zw;q=vec2(q.x*turn.x-q.y*turn.y,q.x*turn.y+q.y*turn.x)+box.xy;' +
        'at=(q-spot)/unit;vec3 k=lay*vec3(q,1.);gl_Position=vec4(k.x/view.x*2.-k.z,k.z-k.y/view.y*2.,0.,k.z);}';
    // The same for what has a body: a net, lifted by the map of heights. rise: where a point goes that stands one css px higher; tall: css px of the whole map; lift: how high all of it hangs.
    const BODY = PLACE.replace('varying vec2 uv,at;','uniform sampler2D form;uniform vec4 part;uniform vec3 rise;uniform float tall,lift;varying vec2 uv,at;')
        .replace('vec3 k=lay*vec3(q,1.);','vec3 k=lay*vec3(q,1.)+rise*(texture2D(form,part.xy+corner*part.zw).b*tall+lift);');
    const LAMP = 'precision highp float;'+(window.PolarisGL?.film || '\n#define filmOver(c) (c)\n')+'varying vec2 uv,at;uniform vec4 lamp;uniform float reach,veil;' +
        'const vec3 GOLD=vec3(1.,.83,.6),NIGHT=vec3(.0275,.0314,.0431);' +
        'float grain(vec2 p){return fract(sin(dot(floor(p),vec2(127.1,311.7)))*43758.5453);}' +
        'vec3 aim(out float fall){vec3 l=vec3(lamp.xy-at,lamp.z);float d=dot(l,l)/(reach*reach);fall=lamp.w/((1.+d)*(1.+d));return normalize(l);}';
    // summit: the highest of all that lies over a place, in dots of the letter.
    const PAPER = LAMP + 'float mottle(vec2 p){vec2 i=floor(p),f=fract(p);f*=f*(3.-2.*f);return mix(mix(grain(i),grain(i+vec2(1.,0.)),f.x),mix(grain(i+vec2(0.,1.)),grain(i+1.),f.x),f.y);}' +
        'uniform sampler2D color,relief,form,tops;uniform vec4 part,zone;uniform float own,glow,hem,flip,shell,reachOf,hide;uniform vec2 turn;const vec2 SEAL=vec2(400.,312.),SIZE=vec2(800.,560.);const vec3 L3=vec3(.3,.59,.11);float summit(vec2 p){return (texture2D(tops,p).a-.3)*228.57;}' +
        'vec3 knee(vec3 x){return mix(x,.62+.38*(1.-exp((.62-x)/.38)),step(.62,x));}float lobe(vec3 n,vec3 h,float r){float a=r*r;a*=a;float d=max(0.,dot(n,h));d=d*d*(a-1.)+1.;return a/(d*d);}' +
        'void main(){vec4 c=texture2D(color,uv);if(c.a<.004)discard;' +
        // Under the sheet that is seen lie the others, each torn a little differently: they show at the cut edge as soon as the eye looks from the side.
        'if(shell<1.){float worn=mottle(uv*vec2(230.,197.)+shell*31.);if(c.a<.35+.55*worn)discard;float f0;vec3 l0=aim(f0);vec3 leaf=vec3(.60,.47,.33)*(.30+.46*shell)*(.8+.4*worn);gl_FragColor=filmOver(vec4(max(leaf*(own*vec3(1.1,1.2,1.5)+f0*(.22+.4*l0.z)*vec3(1.55,1.38,1.16)),NIGHT*.6),1.))*veil;return;}' +
        'vec4 r=texture2D(relief,uv);float wax=r.b,own_=(r.a-.3)*45.71;vec2 e=r.rg*2.-1.;' +
        // The arm (hand/dress.py): black leather and old gold. Its picture holds only what it is made of; all light on it is from here. For the thumb, which lies over the letter, the rest is left out (relief).
        'if(hide>.5){float fur=r.a;if(fur<.01)discard;c*=fur;vec2 px=uv*zone.zw;vec4 f=texture2D(form,uv);float high=f.b*400.,open_=f.a;vec3 k=pow(max(c.rgb/max(c.a,.01),vec3(0.)),vec3(2.2)),lw=normalize(vec3(.18,-.62,.76)),cool=own*vec3(.72,.79,.98),tint=mix(vec3(1.),vec3(1.15,.40,.17),smoothstep(.2,1.,glow));' +
        'float metal=smoothstep(.10,.24,k.r-k.b),pore=mottle(px*.62+7.);e=f.rg*2.-1.;e+=(vec2(mottle(px*.62),mottle(px*.62+31.))-.5)*.085*(1.-metal);e/=max(1.,length(e)*1.02);vec3 n=normalize(vec3(e,sqrt(max(.04,1.-dot(e,e)))));float fall;vec3 l=aim(fall);float side=dot(n,l),face=max(0.,side);vec3 h=normalize(l+vec3(0.,0.,1.));' +
        'vec2 off=(lamp.xy-at)/max(.3,lamp.z);off*=min(1.,2.4/length(off));float mesh=fract(52.9829189*fract(dot(gl_FragCoord.xy,vec2(.06711056,.00583715))))-.5,thrown=0.;for(int i=0;i<8;i++){float t=2.5+(float(i)+.5+mesh)*(float(i)+1.)*1.7;vec2 q=uv+off*t/zone.zw;if(q.x<0.||q.y<0.||q.x>1.||q.y>1.)break;thrown=max(thrown,smoothstep(0.,14.+.55*t,texture2D(form,q).b*400.-high-t));}' +
        'float wrap=max(0.,(side+.20)/1.20),top=.25+.75*max(0.,dot(n,lw)),free=1.-.85*thrown,rough=mix(.42+.06*pore,.30,metal);vec3 f0=mix(vec3(.05),k*1.35,metal);' +
        'vec3 v=k*(1.-metal)*(cool*2.3*top*open_+fall*tint*(.05+.95*wrap*wrap)*free*(.3+.7*open_)*vec3(7.4,5.9,4.5))+f0*lobe(n,h,rough)*face*free*open_*fall*tint*vec3(1.35,1.08,.78)*mix(1.25,.95,metal)+f0*lobe(n,normalize(lw+vec3(0.,0.,1.)),rough+.06)*open_*open_*cool*mix(.80,.34,metal)+(.014+.24*metal)*pow(1.-max(0.,n.z),3.)*open_*(cool*.9+fall*tint*wrap*free*vec3(.5,.4,.3))+metal*k*(cool*.30*top+fall*tint*.75*wrap*free)*(.35+.65*open_);' +
        'vec3 lit=sqrt(1.-exp(-1.15*v))*c.a;float still_=hem*(1.-smoothstep(reachOf,reachOf+.10,uv.x));lit=mix(lit,c.a*NIGHT+max(vec3(0.),lit-c.a*NIGHT)*.17,still_);gl_FragColor=filmOver(vec4(max(lit,c.a*NIGHT*.8),c.a))*veil;return;}' +
        // The large forms, and how open each place lies: the map of heights.
        'vec2 fu=uv;vec4 f=texture2D(form,uv);float open_=f.a,high=f.b*160.;{float o=0.;for(int i=0;i<6;i++){float a=float(i)*1.0472+.3;o+=clamp((summit(fu+vec2(cos(a),sin(a))*17./SIZE)-high)/24.,0.,1.);}open_=1.-.6*o/6.;}e+=(f.rg*2.-1.)*(1.-wax);e/=max(1.,length(e)*1.03);' +
        'vec2 g=uv*vec2(1964.,1682.);e+=(vec2(grain(g),grain(g+17.))-.5)*mix(.022,.012,wax);e.x*=flip;' +
        'vec3 n=normalize(vec3(e,sqrt(max(.05,1.-dot(e,e)))));float fall;vec3 l=aim(fall);float side=dot(n,l),face=max(0.,side);vec3 h=normalize(l+vec3(0.,0.,1.));' +
        'float lum=dot(c.rgb,L3),shine=pow(max(0.,dot(n,h)),9.)*.012;' +
        // The wax stands on the paper and keeps the light off it, longer the lower the light.
        'vec2 px=(uv*SIZE-SEAL),off=lamp.xy-at;off=vec2((off.x*turn.x+off.y*turn.y)*flip,off.y*turn.x-off.x*turn.y)/max(.3,lamp.z);off*=min(1.,2.2/length(off));' +
        'float mesh=fract(52.9829189*fract(dot(gl_FragCoord.xy,vec2(.06711056,.00583715))))-.5,under=0.;if(dot(px,px)<48400.)for(int i=0;i<7;i++){float k=max(0.,float(i)+mesh);under+=texture2D(relief,uv+off*(1.5+3.1*k)/SIZE).b*(1.-.09*k);}under=min(1.,under/4.6)*(1.-wax);' +
        'float close=0.;if(dot(px,px)<48400.)for(int i=0;i<8;i++){float a=float(i)*.7854;vec2 v=vec2(cos(a),sin(a));close+=texture2D(relief,uv+v*7./SIZE).b*(.18+1.9*max(0.,dot(v,off)/max(.001,length(off))));}close=close/8.*(1.-wax);' +
        // Once the spark has gone into the seal, what reaches the paper has come through the wax, and is as red as it.
        'float within=smoothstep(.2,1.,glow);under*=1.-within;' +
        // What stands higher towards the light keeps it off: the thumb off the paper, the flap off the sheet below it.
        'float thrown=0.;for(int i=0;i<9;i++){float t=2.+(float(i)+.5+mesh)*(float(i)+1.)*1.55;vec2 p=fu+off*t/SIZE;if(p.x<0.||p.y<0.||p.x>1.||p.y>1.)break;thrown=max(thrown,smoothstep(0.,5.+.22*t,summit(p)-high-t));}' +
        // The same close by, for the edges of the flaps: their own small height is in the fine picture.
        'if(wax<.5)for(int i=0;i<6;i++){float t=.7+(float(i)+.5+mesh)*(float(i)+1.)*.52;vec4 o=texture2D(relief,uv+off*t/SIZE);thrown=max(thrown,.80*smoothstep(0.,1.6+.42*t,(o.a-.3)*45.71*(1.-o.b)-own_-t));}thrown*=1.-within;' +
        'vec3 lit=c.rgb*(own*vec3(.86,.80,.80)*(1.-.5*close)*(.30+.70*open_)+fall*(.13+.91*face)*(1.-.8*under)*(1.-.22*close)*(1.-.84*thrown)*(.55+.45*open_)*mix(vec3(1.55,1.38,1.16),vec3(1.62,.82,.5),within))+c.a*GOLD*shine*fall;lit=knee(lit);' +
        // Wax. The light goes in a little way and comes out red beside where it fell, and a skin like glass lies over it.
        'if(wax>.004){float rose=smoothstep(.02,.1,c.g-c.b*.55),rough=mix(.27,.5,rose);' +
        'vec3 k=c.rgb*c.rgb*1.5;' +
        // Its own shadows: the lip on the field, the petals on each other.
        'float up=own_,rise=l.z/max(.05,length(l.xy)),dark=0.;vec2 way=off/max(.001,length(off));' +
        'for(int i=0;i<9;i++){float s=1.6+float(i)*(1.4+.42*float(i));vec4 o=texture2D(relief,uv+way*s/SIZE);dark=max(dark,((o.a-.3)*45.71*o.b-up-.5-s*rise)/(1.2+.22*s));}' +
        'float open=1.-.9*clamp(dark,0.,1.);' +
        'vec3 soft=vec3(max(0.,(side+.55)/1.55),max(0.,(side+.12)/1.12),face);soft*=soft*mix(1.,.6,soft.x);' +
        'vec3 cold=own*vec3(.5,.66,1.)*(.35+.65*max(0.,dot(n,vec3(-.42,-.6,.68))));' +
        'float f=(.04+.5*pow(1.-max(0.,n.z),4.))*smoothstep(.2,.75,n.z)*smoothstep(.0,.3,max(c.r,.05));' +
        // Right under the spark the wax stays red: only its skin may go white.
        'fall*=(1.-.94*within)*(1.-.75*thrown);vec3 w=k*(cold*1.1+1.2*fall/(1.+.32*fall)*soft*mix(vec3(.55,.2,.18),vec3(1.),open)*vec3(1.95,1.55,1.2));' +
        'w+=GOLD*fall*face*open*f*(lobe(n,h,rough)*.5+lobe(n,h,rough*2.)*.35*mix(.35,1.,smoothstep(0.,.06,1.-n.z)))+vec3(.45,.6,1.)*own*f*lobe(n,normalize(vec3(-.42,-.6,1.68)),rough)*.35;' +
        // Light that has gone into the wax comes back through its raised parts.
        // It is ruby then, not fire: the green and the blue stay in the wax, and only the highest lips turn gold.
        'float deep=exp(-dot(at,at)*1.25);w+=glow*(1.-within)*deep*(k*vec3(1.5,.6,.42)*.5+vec3(.1,.004,.002)*(.25+.75*n.z*n.z));' +
        // With the spark inside, the seal is its own lantern. The farther the way through the wax, the darker and redder: the field
        // is thin, the petals and the lip are thick, and the gilding lets nothing through.
        'if(within>0.){float far=length(at),thick=.2+1.18*far+up*.05;thick*=.84+.22*mottle(px*.045+3.)+.13*mottle(px*.13+9.);' +
        'w+=glow*within*(4.8*exp(-vec3(1.85,4.7,7.5)*thick)*(.5+.5*n.z+.9*(1.-n.z)*smoothstep(1.2,.2,far))+vec3(1.,.17,.02)*.5*exp(-far*far*20.))*(1.-.5*rose);}' +
        'lit=mix(lit,sqrt(1.-exp(-w*1.05)),wax);}' +
        'gl_FragColor=filmOver(vec4(max(lit,c.a*NIGHT),c.a))*veil;}';
    // The arm as a body (hand/dress.py body): a net of its own, seen from above by one picture and from the front by another; tag says which, and whether it is part of what lies over the letter. While the eye hangs
    // straight over it all this is the same as the flat picture; as soon as it tilts, the arm has sides. up_: how high a point is, look: where the eye is.
    const FRAME = 'uniform vec4 ends;uniform vec2 rows;', BONES = 'attribute vec3 bone_;attribute vec4 face;'+FRAME+'uniform vec2 view,spot;uniform float unit,lift;uniform vec4 box;uniform vec2 turn;uniform mat3 lay;uniform vec3 rise;varying vec2 uv,uv2,at;varying vec3 shape;varying float tag,up_;' +
        'void main(){vec3 bone=bone_*.025;vec2 d=(bone.xy-vec2(ends.x+ends.y,ends.z+ends.w)*.5)*vec2(1.,-1.)*box.z,q=vec2(d.x*turn.x-d.y*turn.y,d.x*turn.y+d.y*turn.x)+box.xy;float high=(bone.z+2.*box.w)*box.z+lift;up_=high/unit;at=(q-spot)/unit;uv=vec2((bone.x-ends.x)/(ends.y-ends.x),(ends.w-bone.y)/(ends.w-ends.z));' +
        'uv2=vec2(uv.x,(rows.y-(bone.y*.61566+bone.z*.78801))/(rows.y-rows.x));tag=face.w;vec3 m=face.xyz*vec3(1.,-1.,1.);shape=vec3(m.x*turn.x-m.y*turn.y,m.x*turn.y+m.y*turn.x,m.z);' +
        'vec3 k=lay*vec3(q,1.)+rise*high;float far=(k.z-1.)/(k.z+1.);if(abs(rise.z)<1e-7)far-=high*2e-4;gl_Position=vec4(k.x/view.x*2.-k.z,k.z-k.y/view.y*2.,far*k.z,k.z);}';
    const LEATHER = PAPER.slice(0,PAPER.indexOf('uniform sampler2D color,relief')).replace('varying vec2 uv,at;','varying vec2 uv,uv2,at;varying vec3 shape;varying float tag,up_;')+'uniform sampler2D color,form,color2,form2;uniform vec4 zone;uniform float own,glow,hem,reachOf,over,dot_;uniform vec2 lean;uniform vec3 look;' +
        'float lobe(vec3 n,vec3 h,float r){float a=r*r;a*=a;float d=max(0.,dot(n,h));d=d*d*(a-1.)+1.;return a/(d*d);}void main(){' +
        'float side_=step(0.,tag);if(over>.5&&abs(tag)<.6)discard;vec4 fa=texture2D(form,uv),fb=texture2D(form2,uv2),c=vec4(mix(texture2D(color,uv).rgb,texture2D(color2,uv2).rgb,side_),1.);float plain=max(1.-step(.2,abs(tag)),step(.62,-tag)*step(-tag,.8));c.rgb=mix(c.rgb,vec3(.135,.128,.125),plain);c.a=clamp((uv.x-.009)/.072,0.,1.);c.a=c.a*c.a*(3.-2.*c.a);c.rgb*=c.a;vec2 px=mix(uv,uv2,side_)*zone.zw;float high=fa.b*400.,open_=mix(fa.a,fb.b,side_);vec3 k=pow(max(c.rgb/max(c.a,.01),vec3(0.)),vec3(2.2)),lw=normalize(vec3(.18,-.62,.76)),cool=own*vec3(.72,.79,.98),tint=mix(vec3(1.),vec3(1.15,.40,.17),smoothstep(.2,1.,glow));' +
        'float metal=smoothstep(.10,.24,k.r-k.b),pore=mottle(px*.62+7.);vec2 e=mix(fa.rg,fb.rg,side_)*2.-1.;e+=(vec2(mottle(px*.62),mottle(px*.62+31.))-.5)*.085*(1.-metal);e/=max(1.,length(e)*1.02);float r_=sqrt(max(.04,1.-dot(e,e)));vec3 n=normalize(side_>.5?vec3(e.x,r_,e.y):vec3(e,r_));n=normalize(mix(n,normalize(normalize(shape)+vec3(mottle(px*.62)-.5,mottle(px*.62+31.)-.5,0.)*.22),plain));open_=mix(open_,.80,plain);vec3 l=vec3(lamp.xy-at,lamp.z-up_);float d_=dot(l,l)/(reach*reach),fall=lamp.w/((1.+d_)*(1.+d_));l=normalize(l);float side=dot(n,l),face=max(0.,side);vec3 h=normalize(l+look);' +
        'vec2 off=(lamp.xy-at)/max(.3,lamp.z);off*=min(1.,2.4/length(off));float mesh=fract(52.9829189*fract(dot(gl_FragCoord.xy,vec2(.06711056,.00583715))))-.5,thrown=0.;if(side_<.5&&fall>.004)for(int i=0;i<8;i++){float t=2.5+(float(i)+.5+mesh)*(float(i)+1.)*1.7;vec2 q=uv+off*t/zone.zw;if(q.x<0.||q.y<0.||q.x>1.||q.y>1.)break;thrown=max(thrown,smoothstep(0.,14.+.55*t,texture2D(form,q).b*400.-high-t));}' +
        // The letter lies over the palm and keeps the light off it: where the way to the lamp goes through the sheet. The deeper the hand under it, the softer.
        'if(up_<0.&&over<.5){vec2 w=(at-(lamp.xy-at)/max(.3,lamp.z-up_)*up_)*dot_;w=vec2(w.x*lean.x+w.y*lean.y,w.y*lean.x-w.x*lean.y);w=abs(w-vec2(0.,-32.))-vec2(369.,244.);float deep_=3.-up_*dot_*.42;thrown=max(thrown,smoothstep(deep_,-deep_,max(w.x,w.y)));open_*=1.-.55*smoothstep(26.,-10.,max(w.x,w.y));}' +
        'float wrap=max(0.,(side+.20)/1.20),top=.25+.75*max(0.,dot(n,lw)),free=1.-.85*thrown,rough=mix(.42+.06*pore,.30,metal);vec3 f0=mix(vec3(.05),k*1.35,metal);' +
        'vec3 v=k*(1.-metal)*(cool*2.3*top*open_+fall*tint*(.05+.95*wrap*wrap)*free*(.3+.7*open_)*vec3(7.4,5.9,4.5))+f0*lobe(n,h,rough)*face*free*open_*fall*tint*vec3(1.35,1.08,.78)*mix(1.25,.95,metal)+f0*lobe(n,normalize(lw+look),rough+.06)*open_*open_*cool*mix(.80,.34,metal)+(.014+.24*metal)*pow(1.-max(0.,dot(n,look)),3.)*open_*(cool*.9+fall*tint*wrap*free*vec3(.5,.4,.3))+metal*k*(cool*.30*top+fall*tint*.75*wrap*free)*(.35+.65*open_);' +
        'vec3 lit=sqrt(1.-exp(-1.15*v))*c.a;float still_=hem*(1.-smoothstep(reachOf,reachOf+.10,uv.x));lit=mix(lit,c.a*NIGHT+max(vec3(0.),lit-c.a*NIGHT)*.17,still_);float edge=smoothstep(.0,.20,dot(normalize(shape),look));gl_FragColor=filmOver(vec4(max(lit,c.a*NIGHT*.8),c.a))*veil*edge;}';
    // His arm goes on where the painting ends: a sleeve of black velvet, drawn as the tube it is. It begins under the cuff, along its line; behind it the cloth is pushed together, further back it falls in long folds.
    // behind: dots of the letter from the cuff back; w: round about, -1 to 1. base, ax, ay: where the elbow lies in the window and where one dot to the right and one down go.
    const WAIST = 'float half_(float b){return 212.+.075*max(0.,b)+4.*sin(b*.0173+1.)+2.5*sin(b*.041);}';
    const TUBE = 'attribute vec2 corner;uniform vec2 view,spot,base,ax,ay;uniform float unit,lift,scale;uniform vec4 elbow;uniform mat3 lay;uniform vec3 rise;varying vec2 uv,at;'+WAIST+
        'void main(){float b=-46.+1500.*corner.x*corner.x*.55+1500.*corner.x*.45,w=corner.y*2.-1.,a=w*1.5708,h=half_(b),across=h*sin(a),along=b;vec2 d=elbow.zw,p=d*along+vec2(d.y,-d.x)*across,q=base+ax*p.x+ay*p.y;uv=vec2(b,w);at=(q-spot)/unit;' +
        'vec3 k=lay*vec3(q,1.)+rise*(h*.42*cos(a)*scale+lift);gl_Position=vec4(k.x/view.x*2.-k.z,k.z-k.y/view.y*2.,0.,k.z);}';
    const SLEEVE = LAMP + WAIST + 'uniform float own,scale;uniform vec2 ax,ay;uniform vec4 elbow;' +
        'float soft_(vec2 p){vec2 i=floor(p),f=fract(p);f*=f*(3.-2.*f);return mix(mix(grain(i),grain(i+vec2(1.,0.)),f.x),mix(grain(i+vec2(0.,1.)),grain(i+1.),f.x),f.y);}' +
        'float ridge(float x){x=.5+.5*sin(x);return x*x*(1.6-.6*x);}' +
        // Folds: short bows behind the cuff, that die away towards the edges and into each other; long ones further back. In dots of the letter.
        'float fold(vec2 q){float b=q.x,w=q.y,n=exp(-max(0.,b)*.0030),s=soft_(vec2(b*.0055+3.,w*1.6)),bow=b*.030+1.9*(w+.15)*(w+.15)+2.6*s;return n*(26.*ridge(bow)*(.35+.65*soft_(vec2(b*.012,w*2.3+5.)))+9.*ridge(bow*2.1+w*4.))+(1.-n)*30.*ridge(w*5.4+1.2*sin(b*.0060)+b*.0019+2.2*s)*(.4+.6*soft_(vec2(b*.0035+7.,w*1.3)));}' +
        'void main(){float b=uv.x,w=uv.y,a=w*1.5708,h=half_(b),fall;vec3 l=aim(fall);vec2 d=elbow.zw,away=normalize(ax*d.x+ay*d.y),over=normalize(ax*d.y-ay*d.x);' +
        'float fa=(fold(vec2(b+4.,w))-fold(vec2(b-4.,w)))/8.,fw=(fold(vec2(b,w+.02))-fold(vec2(b,w-.02)))/(.04*h*1.5708*max(.25,cos(a)));' +
        'vec3 n=normalize(vec3(over*(.62*sin(a)-fw*cos(a))-away*fa,max(.02,cos(a)))),lw=vec3(.18,-.62,.76);float side=dot(n,l),wrap=max(0.,(side+.30)/1.30),rim=pow(1.-max(0.,n.z),2.4),top=.22+.78*max(0.,dot(n,lw)),deep=clamp(.58+.024*fold(uv),.35,1.15)*(.62+.38*cos(a));' +
        'vec3 nap=vec3(.088,.086,.094)*(.80+.24*soft_(vec2(b*.05,w*9.))+.26*soft_(vec2(b*.42,w*66.)));' +
        'vec3 v=nap*(own*vec3(4.5,4.9,5.7)*top*deep+fall*(.10+.90*wrap)*deep*vec3(2.5,2.0,1.55))+rim*(own*vec3(1.4,1.6,2.0)*top+fall*vec3(.62,.49,.37)*wrap)*deep;' +
        'float on=smoothstep(-26.,16.,b);gl_FragColor=filmOver(vec4(max(v,NIGHT*(.70+.30*cos(a))),1.))*(on*veil);}';
    // The table it lies on. Boards of oak, and the shadow of the letter on them.
    // Every board is its own: the five that the letter lies on are as they were painted, each of the others comes from another place in the picture, turned round or not, darker or paler. The same sum stands in tower.js.
    const TABLE = LAMP + 'vec2 plank_(vec2 u,float b,float set_,float at_,out float own){float f=fract(u.x*5.);own=1.;if(set_<.5&&b>=0.&&b<5.)return u;float g=set_>.5?floor(b/3.)+177.:b;vec2 h=fract(sin(vec2(g*12.9898+1.,g*78.233+4.))*4375.5453);own=.78+.46*h.y;return vec2((mod(floor(h.x*5.)+at_,5.)+f)/5.,(h.y<.5?-u.y:u.y)+h.x*3.7+g*.37);}uniform sampler2D color,relief;uniform vec3 cam;uniform vec2 slip;uniform vec4 leaf;uniform float own,bare,full;const vec3 L=vec3(.3,.59,.11);vec3 knee(vec3 x){return mix(x,.55+.45*(1.-exp((.55-x)/.45)),step(.55,x));}' +
        // How high something stands over this place, in dots of the letter: letter, hand and arm in one map.
        'float heap(vec2 p){return texture2D(relief,(p-leaf.xy)/leaf.zw).r*400.;}' +
        // Where letter and arm lie in front nothing of the wood is worked out (full: both are drawn whole), and where no light falls no shadow is looked for. Once the tower's own boards are seen (bare) only the shadow is left.
        'void main(){vec2 p=at-slip;p=vec2(p.x*cam.x+p.y*cam.y,p.y*cam.x-p.x*cam.y)/cam.z;if(full>.5&&p.x>leaf.x+300.&&min(heap(p),min(min(heap(p+vec2(9.,0.)),heap(p-vec2(9.,0.))),min(heap(p+vec2(0.,9.)),heap(p-vec2(0.,9.)))))>62.){gl_FragColor=filmOver(vec4(NIGHT,1.))*veil;return;}' +
        'float fall;vec3 l=aim(fall);vec2 away=(at-lamp.xy)/max(lamp.z,.3);away=vec2(away.x*cam.x+away.y*cam.y,away.y*cam.x-away.x*cam.y)/cam.z;vec2 to=-away*cam.z;to*=min(1.,3./max(.001,length(to)));float mesh=fract(52.9829189*fract(dot(gl_FragCoord.xy,vec2(.06711056,.00583715))))-.5,dim=0.;' +
        // The letter keeps the light off the wood beside it, more the lower the light.
        'if(fall>.004||bare>0.)for(int i=0;i<11;i++){float t=1.5+(float(i)+.5+mesh)*(float(i)+1.)*1.45;dim=max(dim,smoothstep(0.,7.+.5*t,heap(p+to*t)-t)*(1.-.0024*t));}' +
        'float rim=0.;for(int i=0;i<8;i++){float a=float(i)*.7854;vec2 v=vec2(cos(a),sin(a));rim+=min(1.,heap(p+v*(15.+mesh*9.))/70.);}rim/=8.;float lit=(1.-.86*dim)*(1.-.55*rim);if(bare>=1.){gl_FragColor=vec4(0.,0.,0.,veil*(1.-lit*(1.-.30*rim)));return;}' +
        'vec2 u=vec2(p.y/1180.+.36,p.x/1770.+.2);vec2 s=vec2(.0016,.0011);float one=floor(u.x*5.),in_=fract(u.x*5.),mine,joint=(one<0.||one>=5.||one==4.&&in_>.9||one==0.&&in_<.1)?smoothstep(0.,.016,min(in_,1.-in_)):1.;u=plank_(u,one,0.,0.,mine);mine*=joint;' +
        'vec3 c=mix(texture2D(color,u,.6).rgb,texture2D(color,u,2.6).rgb,.55);float m=dot(c,L);vec2 e=vec2(dot(texture2D(color,u-vec2(0.,s.y)).rgb-texture2D(color,u+vec2(0.,s.y)).rgb,L),dot(texture2D(color,u-vec2(s.x,0.)).rgb-texture2D(color,u+vec2(s.x,0.)).rgb,L))*vec2(.6,1.);' +
        'e/=max(1.,length(e)*1.2);vec3 n=normalize(vec3(e,sqrt(max(.05,1.-dot(e,e)))));float face=max(0.,dot(n,l));vec3 h=normalize(l+vec3(0.,0.,1.));' +
        'vec3 k=c*c*mine;k=mix(k,vec3(dot(k,L)),.3)*vec3(1.04,.94,.82);' +
        'vec3 sheen=normalize(vec3(e.x*.12,e.y*.4,1.));float glint=pow(max(0.,dot(sheen,normalize(vec3(h.x*.55,h.y,h.z)))),44.);' +
        // Once the moon lies on the table, the tower's own boards are seen, and only the shadow of the letter is still laid on them from here.
        'gl_FragColor=filmOver(vec4(knee(NIGHT+k*(own*vec3(.5,.66,1.)*(1.-.75*rim)+fall*(.16+face)*lit*vec3(3.3,2.6,1.9))+GOLD*glint*.11*fall*lit*(.35+1.4*m)),1.))*veil;if(bare>0.)gl_FragColor=vec4(gl_FragColor.rgb*(1.-bare),veil*mix(1.,1.-lit*(1.-.30*rim),bare));}';
    const ROSE = LAMP + 'uniform sampler2D color;uniform float own;void main(){vec4 c=texture2D(color,uv);if(c.a<.004)discard;const vec3 L=vec3(.3,.59,.11);const float s=.0045;' +
        'vec2 e=vec2(dot(texture2D(color,uv-vec2(s,0.)).rgb-texture2D(color,uv+vec2(s,0.)).rgb,L),dot(texture2D(color,uv-vec2(0.,s)).rgb-texture2D(color,uv+vec2(0.,s)).rgb,L))*3.4;' +
        'e/=max(1.,length(e)*1.2);vec3 n=normalize(vec3(e,sqrt(max(.05,1.-dot(e,e)))));float fall;vec3 l=aim(fall);float face=max(0.,dot(n,l));vec3 h=normalize(l+vec3(0.,0.,1.));' +
        // With no light near it, only its form is left, in the cool of the hand (see asleep in offering.js), and a breath of its red.
        'float form=pow(dot(c.rgb,vec3(.56,.27,.17))/c.a/.53,1.5);gl_FragColor=filmOver(vec4(max(c.a*own*(NIGHT+form*vec3(.25,.141,.18))+c.rgb*fall*(face*vec3(1.7,1.35,1.1)+vec3(.95,.3,.2))+c.a*GOLD*pow(max(0.,dot(n,h)),16.)*.16*fall,c.a*NIGHT),c.a))*veil;}';
    // The marble hand. The lamp is warm on it, and the stem keeps its green.
    const STONE = LAMP + 'uniform sampler2D color,form;uniform float own;uniform vec2 turn;void main(){vec4 c=texture2D(color,uv);if(c.a<.004)discard;vec3 f=texture2D(form,uv).rgb;' +
        // Which way the stone faces. The sheet it is on is turned a little, and that with it.
        'vec2 e=f.rg*2.-1.;e=vec2(e.x*turn.x-e.y*turn.y,e.x*turn.y+e.y*turn.x);e/=max(1.,length(e)*1.02);vec3 n=normalize(vec3(e,sqrt(max(.03,1.-dot(e,e)))));' +
        // The light dies away down his arm, where the picture behind goes on.
        'float fall;vec3 l=aim(fall);fall*=smoothstep(-.2,.12,uv.x*.67-uv.y*.495);float side=dot(n,l),face=max(0.,side);vec3 h=normalize(l+vec3(0.,0.,1.));' +
        'float leaf=smoothstep(.3,.7,f.b),stone=dot(c.rgb,vec3(.3,.59,.11))/c.a,deep=stone*sqrt(stone);' +
        // Marble lets a little of the light in: where it turns away from the lamp it glows before it is dark.
        // As golden as the lamp is on the two figures it comes from (WARM in offering.js).
        'vec3 warm=deep*(vec3(1.42,1.06,.63)*(.05+1.14*face)+vec3(.12,.06,.026)*smoothstep(-.42,.06,side)*(1.-smoothstep(.06,.5,side)));' +
        'vec3 cold=deep*(.62+.38*max(0.,dot(n,vec3(.35,-.62,.7))))*vec3(.31,.335,.4);' +
        // In the hollow of the hand the thumb keeps the lamp off the stem, and least at its cut end.
        'float shade=mix(1.,.2+.4*smoothstep(.365,.43,uv.y),smoothstep(.3,.335,uv.y));' +
        'vec3 green=c.rgb/c.a;green=mix(vec3(dot(green,vec3(.3,.59,.11))),green,.8);warm=mix(warm,green*vec3(1.7,1.5,1.1)*(.08+1.1*face)*shade,leaf);cold=mix(cold,green*vec3(.2,.26,.36)*shade,leaf);' +
        'vec3 k=cold*own+1.-exp(-warm*fall*1.12);k+=vec3(1.,.86,.62)*(pow(max(0.,dot(n,h)),26.)*.05+pow(max(0.,dot(n,h)),90.)*.2)*fall*stone;' +
        'gl_FragColor=filmOver(vec4(max(k,NIGHT)*c.a,c.a))*veil*(1.-smoothstep(1.02,1.40,length((uv-vec2(.79,.25))*vec2(1.5,1.))));}';

    async function studio(canvas, cut, rose, palm, wood) {
        const options = {alpha:true,antialias:false,depth:true,powerPreference:'low-power'};
        await lull();
        const gl = window.PolarisGL ? window.PolarisGL.context(canvas,options) : canvas.getContext('webgl',options);
        if (!gl) return null;
        // All of them are sent off first and asked for later, so that no frame waits for one.
        const apart = gl.getExtension('KHR_parallel_shader_compile');
        const send = (vertex, fragment) => {
            const program = gl.createProgram();
            for (const [kind,text] of [[gl.VERTEX_SHADER,vertex],[gl.FRAGMENT_SHADER,fragment]]) {
                const shader = gl.createShader(kind);
                gl.shaderSource(shader,text);
                gl.compileShader(shader);
                gl.attachShader(program,shader);
            }
            gl.bindAttribLocation(program,0,'corner');
            if (vertex === BONES) { gl.bindAttribLocation(program,1,'bone_'); gl.bindAttribLocation(program,2,'face'); }
            gl.linkProgram(program);
            return program;
        };
        const build = async sent => {
            const program = await sent;
            if (!program) return program;
            // Every question is a letter to another process in Safari, and the page waits for the answer. So it is asked now and then, not without a pause.
            await idle(); while (apart && !gl.isContextLost() && !gl.getProgramParameter(program,apart.COMPLETION_STATUS_KHR)) { await new Promise(done => setTimeout(done,24)); await idle(); }
            await lull();
            if (!gl.getProgramParameter(program,gl.LINK_STATUS)) throw new Error(gl.getAttachedShaders(program).map(shader => gl.getShaderInfoLog(shader)).join(' ')+gl.getProgramInfoLog(program));
            const at = {};
            for (let i = gl.getProgramParameter(program,gl.ACTIVE_UNIFORMS)-1; i >= 0; i--) {
                const {name} = gl.getActiveUniform(program,i);
                at[name] = gl.getUniformLocation(program,name);
            }
            return {program,at};
        };
        const flat = !gl.getParameter(gl.MAX_VERTEX_TEXTURE_IMAGE_UNITS), sent = [send(flat ? BODY.replace(/texture2D\([^)]*\)\.b/,'0.') : BODY,PAPER),send(PLACE,ROSE),palm && send(PLACE,STONE),wood && send(PLACE,TABLE),send(TUBE,SLEEVE),cut.pictures.net && send(BONES,LEATHER)], ready = [];
        for (const program of sent) ready.push(await build(program));
        const [paper,flower,stone,table,sleeve,bones] = ready;
        const load = fill => {
            const texture = gl.createTexture();
            gl.bindTexture(gl.TEXTURE_2D,texture);
            fill();
            for (const side of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D,side,gl.CLAMP_TO_EDGE);
            for (const kind of [gl.TEXTURE_MIN_FILTER,gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D,kind,gl.LINEAR);
            return texture;
        };
        const raw = (data,{w,h}) => load(() => gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,w,h,0,gl.RGBA,gl.UNSIGNED_BYTE,data));
        const plush = raw(new Uint8Array([128,128,0,255]),{w:1,h:1});
        await idle();
        const sheetOf = picture => { const texture = load(() => gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,picture)); picture.close?.(); return texture; }, {letter:sheet_,relief:lines,letterForm,heap:pile,arm,armForm,over} = cut.pictures;
        const relief = sheetOf(lines);
        await lull();
        const heights = sheetOf(letterForm), heaps = sheetOf(pile);
        await idle();
        await lull();
        const limb = {form:sheetOf(armForm)};
        gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,true);
        await lull();
        const color = sheetOf(sheet_);
        await lull();
        if (!bones) { limb.color = sheetOf(arm); await lull(); }
        gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,false);
        if (!bones) limb.over = sheetOf(over);
        if (bones) {
            const {net,front,frontForm} = cut.pictures, [points,faces,over] = new Uint32Array(net,0,3), at = 40, turn = at+6*points+(points%2 ? 2 : 0), ways = turn+4*points, hold = (kind,data) => { const buffer = gl.createBuffer(); gl.bindBuffer(kind,buffer); gl.bufferData(kind,data,gl.STATIC_DRAW); return buffer; };
            await lull();
            limb.body = {points:hold(gl.ARRAY_BUFFER,new Int16Array(net,at,3*points)),turns:hold(gl.ARRAY_BUFFER,new Int8Array(net,turn,4*points)),ways:hold(gl.ELEMENT_ARRAY_BUFFER,new Uint16Array(net,ways,3*faces)),faces,over,ends:[...new Float32Array(net,16,4)],rows:[...new Float32Array(net,32,2)]};
            await lull(); limb.whole = sheetOf(arm); await lull(); limb.color2 = sheetOf(front); await lull(); limb.form2 = sheetOf(frontForm);
        }
        gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,true);
        const bloom = load(() => gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,rose));
        await lull();
        const skin = palm && load(() => gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,palm.canvas));
        await lull();
        const form = palm && load(() => gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,palm.form));
        await lull();
        const boards = wood && load(() => gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,wood));
        if (boards) {
            gl.generateMipmap(gl.TEXTURE_2D);
            gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
            for (const side of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D,side,gl.REPEAT);
            const fine = gl.getExtension('EXT_texture_filter_anisotropic');
            if (fine) gl.texParameterf(gl.TEXTURE_2D,fine.TEXTURE_MAX_ANISOTROPY_EXT,Math.min(8,gl.getParameter(fine.MAX_TEXTURE_MAX_ANISOTROPY_EXT)));
        }
        const store = data => { const buffer = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER,buffer); gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(data),gl.STATIC_DRAW); return buffer; };
        const quad = store([0,0,1,0,0,1,1,1]);
        // A net of n by m meshes, from the far side to the near one, so that what stands in front is drawn last.
        const net = (n,m) => {
            const spots = [], ways = [];
            for (let j = 0; j <= m; j++) for (let i = 0; i <= n; i++) spots.push(i/n,j/m);
            for (let j = 0; j < m; j++) for (let i = 0; i < n; i++) { const a = j*(n+1)+i; ways.push(a,a+1,a+n+1,a+1,a+n+2,a+n+1); }
            const buffer = store(spots), index = gl.createBuffer();
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,new Uint16Array(ways),gl.STATIC_DRAW);
            return () => { gl.bindBuffer(gl.ARRAY_BUFFER,buffer); gl.vertexAttribPointer(0,2,gl.FLOAT,false,0,0); gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index); gl.drawElements(gl.TRIANGLES,ways.length,gl.UNSIGNED_SHORT,0); };
        };
        const cloth = net(84,72), pipe = net(44,28);
        gl.enableVertexAttribArray(0);
        gl.enable(gl.BLEND);
        gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
        return (cue, view, spot, unit, seconds, dots) => {
            const kit = window.PolarisGL;
            if (kit?.phone) dots *= kit.soften(gl,kit.crisp())[0]/canvas.width;
            else gl.viewport(0,0,canvas.width,canvas.height);
            gl.clearColor(0,0,0,0);
            gl.clear(gl.COLOR_BUFFER_BIT);
            const sheet = ({program,at}, box, angle, veil) => {
                gl.useProgram(program);
                gl.uniform2f(at.view,view.width,view.height);
                gl.uniform2f(at.spot,spot.x,spot.y);
                gl.uniform1f(at.unit,unit);
                gl.uniform4f(at.box,...box);
                gl.uniform2f(at.turn,Math.cos(angle),Math.sin(angle));
                gl.uniformMatrix3fv(at.lay,false,cue.lay ? cue.lay.m : [1,0,0,0,1,0,0,0,1]);
                gl.uniform4f(at.lamp,...cue.lamp);
                gl.uniform1f(at.reach,cue.reach);
                gl.uniform1f(at.veil,veil);
                gl.uniform1f(at.filmReel,window.PolarisGL?.reel?.() || 0);
            };
            gl.bindBuffer(gl.ARRAY_BUFFER,quad);
            gl.vertexAttribPointer(0,2,gl.FLOAT,false,0,0);
            if (table && cue.veil > .004 && !cue.lay?.gone) {
                gl.activeTexture(gl.TEXTURE1);
                gl.bindTexture(gl.TEXTURE_2D,heaps);
                gl.activeTexture(gl.TEXTURE0);
                gl.bindTexture(gl.TEXTURE_2D,boards);
                sheet(table,cue.lay ? cue.lay.table : [view.width/2,view.height/2,view.width,view.height],0,cue.veil);
                gl.uniform1i(table.at.relief,1);
                gl.uniform3f(table.at.cam,Math.cos(cue.roll),Math.sin(cue.roll),cue.scale/unit);
                gl.uniform2f(table.at.slip,cue.shift[0]/unit,cue.shift[1]/unit);
                gl.uniform4f(table.at.leaf,...HEAP);
                gl.uniform1f(table.at.own,cue.own);
                gl.uniform1f(table.at.bare,cue.lay ? 1-cue.lay.wood : 0); gl.uniform1f(table.at.full,!cue.lay && cue.veil > .999 ? 1 : 0);
                gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
            }
            if (cue.rose && cue.rose.veil > .004) {
                const {x,y,size,ratio,angle,veil,own} = cue.rose, turn = angle*Math.PI/180, down = .24*size;
                gl.activeTexture(gl.TEXTURE0);
                gl.bindTexture(gl.TEXTURE_2D,bloom);
                sheet(flower,[x-Math.sin(turn)*down*ratio,y+Math.cos(turn)*down*ratio,size,size*ratio],turn,veil);
                gl.uniform1f(flower.at.own,own);
                gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
            }
            // His fingers close in front of the stem.
            if (stone && cue.hand && cue.hand.veil > .004) {
                const {x,y,scale,veil,own} = cue.hand, turn = -.24435, c = Math.cos(turn), s = Math.sin(turn);
                const du = (palm.left+palm.wide/2-321)*scale, dv = (palm.top+palm.high/2-527)*scale;
                gl.activeTexture(gl.TEXTURE1);
                gl.bindTexture(gl.TEXTURE_2D,form);
                gl.activeTexture(gl.TEXTURE0);
                gl.bindTexture(gl.TEXTURE_2D,skin);
                sheet(stone,[x+du*c-dv*s,y+du*s+dv*c,palm.wide*scale,palm.high*scale],turn,veil);
                gl.uniform1i(stone.at.form,1);
                gl.uniform1f(stone.at.own,own);
                gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
            }
            if (cue.veil > .004 && !cue.lay?.gone) {
                const k = cue.scale;
                gl.activeTexture(gl.TEXTURE1);
                gl.bindTexture(gl.TEXTURE_2D,relief);
                gl.activeTexture(gl.TEXTURE0);
                gl.bindTexture(gl.TEXTURE_2D,color);
                const c = Math.cos(cue.roll+LEAN), s = Math.sin(cue.roll+LEAN);
                const lift = 0, rise = cue.rise;
                // From a dot of the letter's picture to its place in the window. Hand and letter lie still: it is the eye that leaves them.
                const spotOf = (x,y) => { const X = FLIP*(x-SEAL[0]), Y = y-SEAL[1]; return [spot.x+cue.shift[0]+(X*c-Y*s)*k,spot.y+cue.shift[1]+(X*s+Y*c)*k]; };
                const leaf = ([x,y,w,h]) => [...spotOf(x+w/2,y+h/2),FLIP*w*k,h*k];
                const base = spotOf(ELBOW[0],ELBOW[1]), right = spotOf(ELBOW[0]+1,ELBOW[1]), down = spotOf(ELBOW[0],ELBOW[1]+1);
                sheet(sleeve,[0,0,1,1],0,cue.veil);
                gl.uniform2f(sleeve.at.base,...base);
                gl.uniform2f(sleeve.at.ax,right[0]-base[0],right[1]-base[1]);
                gl.uniform2f(sleeve.at.ay,down[0]-base[0],down[1]-base[1]);
                gl.uniform4f(sleeve.at.elbow,...ELBOW);
                gl.uniform3f(sleeve.at.rise,...rise);
                gl.uniform1f(sleeve.at.scale,k);
                gl.uniform1f(sleeve.at.lift,lift);
                gl.uniform1f(sleeve.at.own,cue.own);
                pipe();
                const bindTo = (place, texture) => { gl.activeTexture(gl.TEXTURE0+place); gl.bindTexture(gl.TEXTURE_2D,texture); };
                bindTo(3,heights);
                const lay = (box, color, relief, form) => {
                    bindTo(2,form);
                    bindTo(1,relief);
                    bindTo(0,color);
                    sheet(paper,leaf(box),cue.roll+LEAN,cue.veil);
                    gl.uniform1f(paper.at.flip,FLIP);
                    gl.uniform1i(paper.at.relief,1);
                    gl.uniform1i(paper.at.form,2);
                    gl.uniform1i(paper.at.tops,3);
                    gl.uniform4f(paper.at.part,0,0,1,1);
                    gl.uniform4f(paper.at.zone,(box[0]-BOX[0])/BOX[2],(box[1]-BOX[1])/BOX[3],box[2]/BOX[2],box[3]/BOX[3]);
                    gl.uniform3f(paper.at.rise,...rise);
                    gl.uniform1f(paper.at.hide,0);
                    gl.uniform1f(paper.at.own,cue.own);
                    gl.uniform1f(paper.at.glow,cue.glow);
                    gl.uniform1f(paper.at.lift,lift);
                    gl.uniform1f(paper.at.shell,1);
                    gl.uniform1f(paper.at.tall,160*k);
                };
                // The arm lies level, whichever way the letter is turned. It is drawn twice: all of it under the letter, and the thumb once more over it.
                const reach_ = mix(.80,.70,clamp((view.width/view.height-1.35)/.55)), layArm = mask => {
                    bindTo(2,limb.form); bindTo(1,mask); bindTo(0,limb.color);
                    const [x,y,w,h] = leaf(LIMB);
                    sheet(paper,[x,y,FLIP*w,h],cue.roll,cue.veil);
                    const {at} = paper;
                    gl.uniform1i(at.relief,1); gl.uniform1i(at.form,2); gl.uniform1i(at.tops,3);
                    gl.uniform4f(at.part,0,0,1,1); gl.uniform4f(at.zone,0,0,LIMB[2],LIMB[3]); gl.uniform3f(at.rise,...rise);
                    for (const [name,value] of [['flip',1],['hide',1],['own',cue.own],['glow',cue.glow],['hem',cue.hush],['reachOf',reach_],['lift',lift],['shell',1],['tall',0]]) gl.uniform1f(at[name],value);
                    cloth();
                };
                const drawArm = (over, mask) => {
                    const it = limb.body;
                    if (!it) { layArm(mask); return; }
                    const [x,y] = leaf(LIMB), {at} = bones;
                    bindTo(3,limb.form2); bindTo(2,limb.form); bindTo(1,limb.color2); bindTo(0,limb.whole);
                    sheet(bones,[x,y,SCALE_*k,1],cue.roll,cue.veil);
                    gl.uniform1i(at.color,0); gl.uniform1i(at.color2,1); gl.uniform1i(at.form,2); gl.uniform1i(at.form2,3);
                    gl.uniform4f(at.ends,...it.ends); gl.uniform2f(at.rows,...it.rows); gl.uniform4f(at.zone,0,0,LIMB[2],LIMB[3]); gl.uniform3f(at.rise,...rise); gl.uniform3f(at.look,...(cue.lay ? cue.lay.look : [0,0,1])); gl.uniform1f(at.dot_,unit/k); gl.uniform2f(at.lean,c,s);
                    for (const [name,value] of [['own',cue.own],['glow',cue.glow],['hem',cue.hush],['reachOf',reach_],['lift',lift],['over',over ? 1 : 0]]) gl.uniform1f(at[name],value);
                    gl.enable(gl.DEPTH_TEST); gl.depthFunc(gl.LEQUAL); gl.clear(gl.DEPTH_BUFFER_BIT);
                    gl.bindBuffer(gl.ARRAY_BUFFER,it.points); gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1,3,gl.SHORT,false,6,0);
                    gl.bindBuffer(gl.ARRAY_BUFFER,it.turns); gl.enableVertexAttribArray(2); gl.vertexAttribPointer(2,4,gl.BYTE,true,4,0);
                    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,it.ways);
                    if (over) gl.drawElements(gl.TRIANGLES,3*it.over,gl.UNSIGNED_SHORT,6*(it.faces-it.over)); else gl.drawElements(gl.TRIANGLES,3*it.faces,gl.UNSIGNED_SHORT,0);
                    gl.disableVertexAttribArray(1); gl.disableVertexAttribArray(2); gl.disable(gl.DEPTH_TEST); bindTo(3,heights);
                };
                drawArm(false,plush);
                // The leaves of the letter, from the lowest to the one that is seen.
                lay(BOX,color,relief,heights);
                const leaves = cue.lay ? 5 : 1;
                for (let n = 1; n <= leaves; n++) {
                    gl.uniform1f(paper.at.shell,n/leaves);
                    gl.uniform1f(paper.at.tall,160*k*n/leaves);
                    cloth();
                }
                drawArm(true,limb.over);
            }
        };
    }

    /* ---- the doorway ---- */
    // Stone, oak and floor in true perspective, one ray for every pixel. Lengths
    // are leaves of the door. The night outside shows through where nothing stands.
    const CORNER = `#version 300 es
in vec2 corner;void main(){gl_Position=vec4(corner*2.-1.,0.,1.);}`;
    const PORCH = `#version 300 es
precision highp float;float sq(float x){return x*x;}
${window.PolarisGL?.film || '#define filmLight(c) (c)\n#define filmEdge(uv,wide) 1.'}
uniform vec2 view;uniform float dots,time,shade;
// The painting outside: where the painter stood, where it hangs in the window at
// the end of the walk, and the three walls of the walk that are painted in it.
uniform vec3 stand;uniform vec4 frame,laid;uniform vec3 wall1,wall2,wall3;
uniform sampler2D plate,flags,bays,air;
uniform vec4 eye,door,spark,night,dawn;uniform vec3 hue;
uniform sampler2D oak,course,slabs,hewn,cloud,leafy,gatey;uniform float crest; // crest: how high the hall is
out vec4 ink;
const float HS=1.5,Z1=.52,PI=3.14159265;
const vec3 COLD=vec3(.37,.66,1.),L3=vec3(.3,.59,.11);
const vec3 MOON=vec3(-.2,.52,.83);
float C,S,roof=1.;
float hash(vec2 p){p=fract(p*vec2(123.34,456.21));p+=dot(p,p+45.32);return fract(p.x*p.y);}
// Two kinds of cloud, worked out once: a soft one, and one with detail in it.
float noise(vec2 p){return textureLod(cloud,p/16.,0.).g;}
float fbm(vec2 p){return textureLod(cloud,p/16.,0.).r;}
float arch(vec2 q){float x=abs(q.x);return q.y<HS?x-1.:length(vec2(x+1.,q.y-HS))-2.;}
vec2 around(vec2 q){float s=q.x<0.?-1.:1.;return q.y<HS?vec2(s,0.):normalize(vec2(abs(q.x)+1.,q.y-HS))*vec2(s,1.);}
// Where a ray meets one leaf: how far along it, and how far away.
vec2 leaf(vec3 o,vec3 d,float side){
  float r=d.x*side/d.z,x=o.x*side+r*(Z1-o.z),k=C-r*S;
  if(k<.004) return vec2(-1.);
  float s=(x+1.)/k,t=(Z1+S*s-o.z)/d.z;
  return s<-.03||s>1.||t<0.?vec2(-1.):vec2(max(s,0.),t);}
// The share of the moon that comes in between the leaves.
float gate(vec3 p){
  float far=max(0.,Z1-p.z),w=.016+.035*far,k=MOON.x/MOON.z*S;
  vec3 q=p+MOON*(far/MOON.z),q0=p+MOON*(max(0.,-p.z)/MOON.z);
  float a=(1.-smoothstep(-w,w,arch(q.xy)))*(1.-smoothstep(-w,w,arch(q0.xy)));
  a*=smoothstep(1.-w,1.+w,(q.x+1.)/max(C-k,.03))*smoothstep(1.-w,1.+w,(1.-q.x)/max(C+k,.03));
  return mix(a,1.,smoothstep(Z1,Z1+.4,p.z))*smoothstep(0.,.1,S);}
vec3 light(vec3 p,vec3 n,vec3 d,vec3 tone,float gloss){
  vec3 to=spark.xyz-p;float far=dot(to,to);vec3 l=to/sqrt(far);
  float fall=spark.w/(.22+far),face=max(0.,dot(n,l)),near=max(0.,dot(n,l)*.5+.5);
  vec3 h=normalize(l-d);
  vec3 c=tone*hue*fall*(face+.12*near)+hue*gloss*fall*pow(max(0.,dot(n,h)),28.);
  // Moonlight takes the color out of what it falls on.
  vec3 pale=mix(tone,vec3(dot(tone,L3)),.35);pale*=.3+1.1*pale;
  float in_=gate(p+n*.01);
  vec3 h2=normalize(MOON-d);
  c+=roof*COLD*in_*(pale*max(0.,dot(n,MOON))*1.5+gloss*.8*pow(max(0.,dot(n,h2)),20.));
  // What the snow outside throws back through the opening.
  vec3 q=vec3(clamp(p.x,-.6*(1.-C),.6*(1.-C)),clamp(p.y,.2,2.2),Z1)-p;float g=dot(q,q);
  c+=roof*COLD*pale*(1.-C)*(.25+.75*max(0.,dot(n,q/sqrt(g))))*.62/(.5+g);
  return c+tone*vec3(.035,.045,.075);}
// A photographed surface: its color, and which way it leans at that spot.
vec3 skin(sampler2D s,vec2 u,vec2 dx,vec2 dy,float deep,out vec2 tilt){
  vec2 e=vec2(textureSize(s,0));
  deep*=mix(.35,1.,clamp(length(dx*e)*1.3,0.,1.)); // up close the grain would turn to sandpaper
  e=max(1.2/e,vec2(length(dx),length(dy))*.8);
  vec3 c=textureGrad(s,u,dx,dy).rgb;
  tilt=vec2(dot(textureGrad(s,u-vec2(e.x,0.),dx,dy).rgb-textureGrad(s,u+vec2(e.x,0.),dx,dy).rgb,L3),
            dot(textureGrad(s,u+vec2(0.,e.y),dx,dy).rgb-textureGrad(s,u-vec2(0.,e.y),dx,dy).rgb,L3))*deep;
  tilt/=max(1.,length(tilt)*1.1);
  return c*c;}
float drift(vec2 p,float far){return fbm(p*vec2(5.,7.)+4.)+.3*mix(.5,fbm(p*23.),exp(-far*9.))+.045*noise(p*120.)*exp(-far*60.);}
// Damp, soot and lichen, as on the pillars across the walk.
float weather(vec2 q){return mix(.42,1.12,smoothstep(.3,.72,fbm(q*1.7+21.)))*(1.+.75*smoothstep(.64,.78,fbm(q*7.+3.))*smoothstep(.45,.6,noise(q*31.)));}

vec3 dice(vec2 p){vec3 q=fract(vec3(p.xyx)*vec3(.1031,.1030,.0973));q+=dot(q,q.yxz+33.33);return fract((q.xxy+q.yzz)*q.zyx);}
vec3 masonry(sampler2D skin_,vec2 u,vec2 dx,vec2 dy,vec2 size,out vec2 askew,out vec3 wear){
  float v=u.y/size.y,y=v+.16*sin(v*1.71+.6)+.12*sin(v*.93+2.1),row=floor(y),fy=y-row,high=size.y/(1.+.2736*cos(v*1.71+.6)+.1116*cos(v*.93+2.1));
  vec3 r=dice(vec2(row,3.7));float k=(.76+.52*r.x)/size.x,w=u.x*k,x=w+r.y*9.+.20*sin(w*2.3+r.z*6.3),col=floor(x),fx=x-col,wide=1./(k*(1.+.46*cos(w*2.3+r.z*6.3)));
  vec3 a=dice(vec2(col,row)+.5),b=dice(vec2(col,row)+71.3),c;
  vec2 e=vec2(min(fx,1.-fx)*wide,min(fy,1.-fy)*high),to=vec2(fx<.5?-1.:1.,fy<.5?-1.:1.);
  float dot_=max(length(dx),length(dy)),rag=noise(u*23.)-.5,lump=noise(u*4.7+a.xy*9.)-.5;
  // The corners are worn round, some more than others, and here and there one has broken away.
  float round_=.007+.042*b.x*b.x*b.x,d=(max(e.x,e.y)<round_?round_-length(round_-e):min(e.x,e.y))+rag*(.004+.009*b.y)+min(0.,lump+.06)*.10*step(.72,b.z);
  float gap=(.0030+.0022*r.z),joint=(1.-smoothstep(gap-.7*dot_,gap+.0016+.7*dot_,d))*min(1.,1.6*gap/max(dot_,1e-5)+.12);
  // The face: another piece of the quarry for every block, turned over or upside down.
  vec2 turn_=vec2(a.x<.5?-1.:1.,b.x<.5?-1.:1.),tile=turn_*(.62+.42*a.y),t=u*tile+a.yz*vec2(7.31,3.17)+b.xy*2.3;c=skin(skin_,vec2(t.x,-t.y),vec2(dx.x,-dx.y)*tile.x*vec2(1.,tile.y/tile.x),vec2(dy.x,-dy.y)*tile.x*vec2(1.,tile.y/tile.x),4.2,askew);askew*=turn_;
  float gray=dot(c,vec3(.3,.59,.11)),bed=noise(vec2(t.x*1.3+a.z*30.,t.y*(9.+16.*a.x)+noise(t*2.)*1.4))-.5;
  c=mix(vec3(gray),c,.55+.55*b.y)*mix(vec3(.86,.93,1.02),vec3(1.14,1.03,.89),a.z)*(.52+.42*b.y+.16*a.y)*(1.+.42*bed*a.x)*(1.+.55*lump);
  float fresh=step(.955,b.z);c=mix(c,vec3(gray)*vec3(1.05,1.01,.93),fresh*.75);                                          // one that was put in later: paler, its edges still sharp
  // One in eight has a crack, from edge to edge.
  float split=abs(fx-.28-.44*a.y+(fy-.5)*(b.y-.5)*.8+(noise(vec2(u.y*7.,a.x*20.))-.5)*.16+rag*.03)*wide,crack=step(.875,a.x)*(1.-smoothstep(.0006,.0022+dot_,split))*min(1.,.0026/max(dot_,1e-5)+.1);
  c*=mix(1.,.30,crack);
  // Dust and soot stay beside the joints; the edge itself is rubbed paler. The mortar lies deeper, and was not mixed all at once.
  c*=mix(.66,1.,smoothstep(-.002,.05+.05*b.x,d+.05*lump));c*=1.+.26*(1.-fresh)*smoothstep(.0,.006,d-gap)*(1.-smoothstep(.007,.020,d))*(.4+b.x)*smoothstep(.012,.002,dot_);
  vec3 lime=vec3(.205,.196,.180)*(.55+.75*r.z)*(.75+.7*noise(u*61.));lime=mix(lime,lime*vec3(1.7,1.66,1.55),step(.82,dice(vec2(col*.5,row+40.)).x));c=mix(c,lime*.62,joint);
  float slope_=(1.-smoothstep(.0,.020+.016*b.x,d))*(1.-smoothstep(.010,.05,dot_));vec2 lean=e.x<e.y?vec2(to.x,0.):vec2(0.,to.y);if(e.x<round_&&e.y<round_)lean=normalize(to*(round_-e)+1e-5);
  askew=askew*(1.-.6*joint)+lean*slope_*.95*(1.-joint)+(vec2(a.y,b.z)-.5)*.20*(1.-slope_)+vec2(sign(fx-.5),0.)*crack*.5;
  wear=vec3(d,clamp(.5*a.z+.5*lump,0.,1.),b.y);return c;}
// The wall of the hall. Damp climbs out of the floor, and what is damp is darker and shines a little.
float wet_=0.;
vec3 stone(vec2 q,float at,out vec2 tilt){
  vec3 wear,c=masonry(hewn,q+vec2(37.,11.),vec2(at,0.),vec2(0.,at),vec2(.84,.335),tilt,wear);
  wet_=smoothstep(.62,.0,q.y+.55*(fbm(q*vec2(1.3,.5)+3.)-.4))*step(0.,q.y)*(.55+.45*wear.y);
  return c*mix(.70,1.16,fbm(q*.9+4.))*(1.-.42*wet_)*1.12;}
// The floor of the hall: broad slabs, trodden smooth and a little hollow where everyone has gone, with the dirt of the years along the walls.
vec3 paved(vec2 q,vec2 dx,vec2 dy,float trod,out vec2 tilt,out float seam){
  vec3 wear,c=masonry(hewn,q+vec2(19.,5.),dx,dy,vec2(.98,.66),tilt,wear);tilt*=mix(.72,.34,trod);
  seam=smoothstep(.002,.014,wear.x);return c*mix(vec3(.86,.84,.80),vec3(1.16),trod)*(.80+.34*fbm(q*1.9+7.));}
vec3 block(vec2 q,float id,float at,float slant,out vec2 tilt){
  vec2 u=(q+vec2(hash(vec2(id,1.7)),hash(vec2(id,9.1))))*.95;
  float near_=smoothstep(.0030,.0005,at*slant);vec3 c=skin(hewn,vec2(u.x,-u.y),vec2(at*slant,0.),vec2(0.,at),3.6,tilt);
  if(near_>0.){float g1=noise(u*88.)-.5,g2=noise(u*197.+5.)-.5,pit=smoothstep(.74,.88,noise(u*53.+9.));c*=1.+near_*(.34*g1+.36*g2)-near_*.20*pit;tilt+=near_*(vec2(noise(u*88.+vec2(.35,0.)),noise(u*88.+vec2(0.,.35)))-.5-g1)*.9;}
  return c*mix(.6,1.12,hash(vec2(id,4.4)))*weather(q+id*.37);}
// A carved thing, in three panes side by side: how far a spot leans to the side, how far up, and how much of the room it sees.
vec3 form(sampler2D s,vec2 u,float lod){
  vec2 e=vec2(textureSize(s,0));lod=clamp(lod,0.,4.);float w=e.x/3.,m=.5*exp2(ceil(lod)),x=clamp(u.x*w,m,w-m);u.y=clamp(u.y,m/e.y,1.-m/e.y);
  vec3 f=vec3(textureLod(s,vec2(x/e.x,u.y),lod).r,textureLod(s,vec2((x+w)/e.x,u.y),lod).r,textureLod(s,vec2((x+2.*w)/e.x,u.y),lod).r);
  f.xy=f.xy*2.-1.;f.xy/=max(1.,length(f.xy)*1.02);return f;}
// One leaf of oak and forged iron, 640 dots to a length and three lengths and a quarter high; the other one is the same in a mirror.
// Closer than that, the fiber of the wood takes over. metal: where there is iron.
vec3 oaken(float s,float y,float side,float lod,out vec3 lean,out float metal){
  vec2 u=vec2(clamp(s,.001,.999),1.-clamp(y/3.25,.002,.998));
  vec3 a=textureLod(oak,u,lod).rgb;a=pow(a,vec3(2.2));lean=form(leafy,u,lod);
  metal=smoothstep(.34,.10,(a.r-a.b)/max(.003,a.r));a=mix(mix(a,vec3(dot(a,L3)),.38)*vec3(.94,1.,1.04),a*1.9+.010,metal);
  float fiber=(noise(vec2(s*side*330.,y*17.+3.))*.6+noise(vec2(s*side*790.+9.,y*46.))*.4-.5)*exp2(-lod*2.2)*(1.-metal);
  a*=1.+.34*fiber;lean.x+=.16*fiber;
  // Where hands and rain have been the wood is darker, and no two boards of the two leaves are the same.
  return a*mix(.62,1.14,fbm(vec2(s*side*2.6+5.,y*.9)))*mix(.5,1.,smoothstep(-.05,.6,y+.25*fbm(vec2(s*9.*side,2.))));}
// Every point outside has its place in the painting, and is lit as it is there.
vec3 seen(vec3 p){float far=p.z-stand.y;return vec3(vec2(frame.x+(p.x-stand.x)/far*eye.z-frame.z,frame.y+(door.z-p.y)/far*eye.z-frame.w)/stand.z,far);}
vec4 dusk(vec2 u){if(view.x<view.y){float near=eye.w/(stand.y+eye.z/door.x);u.y=min(u.y,mix(.945,1.02,smoothstep(.90,1.,near)));}return texture(air,(vec2(frame.z,frame.w)+u*stand.z)/view/3.+1./3.);}
// The gallery goes round three sides of the court: along the left, across in front
// of the doors, and back along the right, which is the left one seen in a mirror.
const float AXIS=.572368;
vec2 turned(vec2 f){return vec2(f.x>1.?2.*AXIS-f.x:f.x,f.y);}
vec3 toward(vec2 v){return vec3(dot(wall1.xy,v),dot(wall2.xy,v),dot(wall3.xy,v));}
vec3 clear(vec2 p){return vec3(wall1.z,wall2.z,wall3.z)-toward(p);}
float last(vec3 v){return max(v.x,max(v.y,v.z));}
vec3 photo(vec2 u,vec2 dx,vec2 dy){
  vec3 c=textureGrad(plate,min(u,.999),dx,dy).rgb;
  if(u.y>.86)c=mix(c,textureGrad(flags,vec2(min(u.x,.999),1.-abs(1.-clamp((u.y*1672.-1412.)/991.,.001,1.9))),dx,dy*1.687).rgb,smoothstep(.862,.9,u.y));
  return c;}
vec3 dimmed(vec3 c,vec3 f,vec3 p){
  vec4 a=dusk(f.xy);c=c*(1.-a.a)+a.rgb;
  // The light on the card reaches the old stones too, as it is carried by.
  vec3 to=spark.xyz-p;return c*(1.+hue*min(5.,5.*spark.w/(.5+dot(to,to))));}
vec3 painted(vec3 f,vec3 p,vec2 dx,vec2 dy){
  vec2 g=turned(f.xy);vec3 c=dimmed(photo(clamp(abs(g),.001,1.4371),dx,dy),f,p);
  return mix(c,vec3(.0235,.0275,.043),max(smoothstep(-.02,-.3,g.x),smoothstep(0.,-.3,f.y)));}
// What a wet stone sees when it looks out: the painting, as far off as it is.
vec3 beyond(vec3 p,vec3 u,float soft){
  vec3 n=toward(u.xz),k=clear(p.xz)/max(n,vec3(1e-4));
  float far=min(40.,last(mix(vec3(40.),k,step(vec3(1e-5),n))));
  vec3 f=seen(p+u*far);if(f.z<.05)return vec3(0.);
  // The farther off, the softer it lies in the wet.
  soft+=.9*log2(1.+far);
  vec2 g=turned(f.xy);vec3 c=textureLod(plate,clamp(abs(g),.001,.999),soft).rgb;
  vec4 a=dusk(clamp(f.xy,-.3,1.3));
  return (c*(1.-a.a)+a.rgb)*smoothstep(-.4,-.05,g.x)*smoothstep(-.4,-.05,f.y);}
void main(){
  vec2 at=vec2(gl_FragCoord.x,view.y*dots-gl_FragCoord.y)/dots;
  C=cos(door.w);S=sin(door.w);
  float lens=eye.z,unit=door.x,L=lens/unit;
  vec3 o=vec3(door.y,door.z,eye.w-L),d=vec3((at.x-eye.x)/lens,(eye.y-at.y)/lens,1.);
  vec3 dn=normalize(d);
  float px=1./lens,fine=px/dots; // one pixel at distance 1
  vec3 c=vec3(0.),plain=vec3(0.);float a=1.,hit=0.,raw=0.;
  float tf=d.y<0.?-o.y/d.y:1e4;
  float z0=max(o.z+.001,0.),t0=z0-o.z;vec2 q=(o+d*t0).xy;
  float t1=Z1-o.z;vec2 q1=(o+d*t1).xy;float d0=arch(q),d1=arch(q1);
  vec2 l=leaf(o,d,1.),r=leaf(o,d,-1.);
  if(l.x>=0.&&(arch(vec2(l.x-1.,o.y+d.y*l.y))>0.))l.x=-1.;
  if(r.x>=0.&&(arch(vec2(1.-r.x,o.y+d.y*r.y))>0.))r.x=-1.;
  float zone;vec3 n1=vec3(0.),k1=vec3(0.);
  if(tf<t0&&o.z<0.){hit=tf;zone=0.;}
  else if(o.z<0.&&d0>0.){hit=t0;zone=1.;}
  else if(o.z<Z1&&d1>0.){hit=mix(t0,t1,clamp(d0/(d0-d1),0.,1.));zone=2.;if(tf<hit){hit=tf;zone=0.;}}
  else{float tl=l.x>=0.?l.y:1e4,tr=r.x>=0.?r.y:1e4,m=min(tl,tr);
    n1=toward(d.xz);k1=mix(vec3(1e4),clear(o.xz)/max(n1,vec3(1e-5)),step(vec3(1e-5),n1));
    float tw=last(k1);
    hit=min(min(m,tf),tw);zone=tf<min(m,tw)?0.:m<tw?tl<tr?3.:4.:6.;}
  vec3 p=o+d*hit;float lod=log2(max(1.,hit*px*710./1.));
  if(zone==0.){
    a=1.;
    // One floor, from the hall out to the wall of the walk: wet flagstones,
    // and one long stone under the leaves.
    vec2 on=(p.xz-laid.zw)*laid.xy+vec2(0.,2.4),size=vec2(2.7,1.8),dx=vec2(hit*fine,0.)*laid.x/size,dy=d.xz*laid.xy*(hit*fine/max(.004,-d.y))/size,tl;dy.y=-dy.y;
    float sill=step(Z1-.2,p.z)*step(p.z,Z1+.34)*step(abs(p.x),1.6),w=hit*px*1.5;
    vec3 tone;float seam_=1.;
    if(p.z<Z1+.07)tone=paved(on,vec2(hit*fine,0.)*laid.x,d.xz*laid.xy*(hit*fine/max(.004,-d.y)),exp(-p.x*p.x*1.1),tl,seam_)*.62;
    else tone=skin(slabs,vec2(on.x,-on.y)/size+vec2(.31,.07),dx,dy,3.2,tl)*.56*mix(.5,1.1,fbm(on*.8));
    if(sill>0.){
      vec2 s1=size/1.5;tone=skin(hewn,vec2(p.x,-p.z)/1.5,dx*s1,dy*s1,3.4,tl)*.36;
      // Trodden hollow in the middle, by everyone who ever came in.
      tone*=mix(.7,1.1,exp(-p.x*p.x*2.4))*mix(.6,1.1,fbm(p.xz*2.3+9.));}
    tone*=mix(.25,1.,smoothstep(0.,.012+w,min(abs(p.z-Z1+.2),abs(p.z-Z1-.34))+step(1.6,abs(p.x))));
    vec3 n=normalize(vec3(tl.x*.8,1.,-tl.y*.8));float n1=clamp(dot(tone,L3)*3.8,.2,1.1),joint=p.z<Z1-.2?seam_:smoothstep(.015,.08,dot(tone,L3));
    // Out in the walk the painted flags take over, well beyond the long stone.
    float outer=smoothstep(Z1-.35,Z1+.34,p.z),given=0.;vec3 f0=seen(p);
    if(p.z>Z1&&f0.z>.05){
      // The stones are the same all the way to the wall. Only the drift at its foot is painted, until the visitor stands where the painter stood.
      float foot=last(clear(p.xz)),torn=fbm(on*1.7+3.);
      given=max(max(smoothstep(.42,.1,foot+(torn-.5)*.3),smoothstep(.94,.9,f0.y)),smoothstep(0.,1.,2.*smoothstep(.62,.97,eye.w/(stand.y+eye.z/door.x))-torn));if(given>0.){float k=hit/f0.z/(stand.z*dots);plain=painted(f0,p,vec2(k,0.),vec2(0.,k*hit/f0.z));}}
    roof=mix(1.,.5,outer);
    // Where the wall and the leaves meet the floor it gets dark.
    vec2 e1=vec2(C,S),f1=vec2(p.x+1.,p.z-Z1),f2=vec2(1.-p.x,p.z-Z1);
    float near1=min(length(f1-e1*clamp(dot(f1,e1),0.,1.)),length(f2-e1*clamp(dot(f2,e1),0.,1.)));
    float under=1.-.72*exp(-near1*11.);
    if(p.z<Z1)under*=1.-.55*exp(-max(0.,p.z<0.?length(vec2(max(0.,1.-abs(p.x)),p.z)):1.-abs(p.x))*5.);
    // Out there the flags are wet through: darker, and blue from the sky.
    float soaked=smoothstep(Z1-.6,Z1+1.1,p.z);
    tone*=mix(vec3(1.),vec3(.34,.42,.5),soaked);
    c=light(p,n,dn,tone,.05)*under;
    // What comes through the seam and under the leaves lies on the first slabs.
    if(p.z<Z1){float far=Z1-p.z;c+=tone*mix(COLD,vec3(1.,.93,.8),.55)*(night.y+night.x)*(1.-smoothstep(0.,.2,S))*(exp(-sq(p.x/(.05+.42*far)))*5./(1.+5.*far*far)+2.4*exp(-far*7.)*smoothstep(1.,.7,abs(p.x)))*exp(-far*.8);}
    // Wet stone gives back what stands over it.
    vec3 u=reflect(dn,normalize(n+vec3(0.,2.7,0.)));
    float fres=.14+.8*pow(1.-max(0.,-dn.y),5.);
    if(u.z>.02){
      float inside=smoothstep(.12,-.12,p.z);
      if(inside>0.){
        vec3 v=p+u*(max(0.,-p.z)/u.z);float in_=arch(v.xy);
        vec3 give=vec3(.012,.013,.016);
        float blur=.09+.2*length(v-p)*(.6+.8*n1),in2=smoothstep(blur,-blur,in_);
        float gap=smoothstep(blur,-blur,abs(v.x)-(1.-C))*smoothstep(.0,.12,S);
        vec3 wood=light(vec3(v.xy,Z1),vec3(0.,0.,-1.),u,vec3(.1,.055,.03),0.);
        give=mix(give,mix(wood,beyond(p,u,2.5+blur*6.)*1.5,gap),in2);
        give+=in2*(night.y+night.x)*mix(vec3(1.,.93,.8),COLD,.5)*.035/(abs(v.x)+.05+blur*.5)*(1.-smoothstep(0.,.2,S));
        vec3 to=spark.xyz-p;float al=max(0.,dot(normalize(to),u));give+=hue*spark.w*(.9*pow(al,60.)+.12*pow(al,9.))/(.6+dot(to,to));
        c+=give*fres*mix(.45,1.15,n1)*joint*inside;
      }
      if(inside<1.){
        // The arch, the pillars and the sky, upside down in the wet.
        vec3 u2=reflect(dn,normalize(mix(n,vec3(0.,1.,0.),.8*smoothstep(.8,4.5,hit))+vec3((fbm(on*vec2(2.6,1.1)+17.)-.5)*.9,mix(2.7,5.,soaked),(fbm(on*3.1+31.)-.5)*.5)));
        float pool=mix(.55,1.25,smoothstep(.32,.7,fbm(on*1.15+7.)));
        c+=beyond(p,u2,2.4)*(fres*1.9+.1)*pool*mix(.5,1.15,n1)*mix(.55,1.,joint)*(1.-inside)*smoothstep(0.,.6,S)*under;
      }
    }
    // A little snow has blown in. It lies along the sill and in the corners.
    float lie=smoothstep(Z1-1.3,Z1-.2,p.z)*1.;
    if(lie>0.){
      float deepw=w*max(1.,d.z/max(.02,-d.y)*.6),dust=drift(p.xz,deepw),e=max(.004,deepw),side=smoothstep(.35,1.05,abs(p.x));
      float low=.93-.3*side*smoothstep(Z1-.7,Z1,p.z)-.15*exp(-sq((p.z-Z1-.22)/.24))+.08*n1,lies=smoothstep(low,low+.13+min(.2,deepw*2.),dust)*lie*(1.-.75*smoothstep(Z1+.5,Z1+2.2,p.z));
      vec2 up=vec2(dust-drift(p.xz+vec2(e,0.),deepw),dust-drift(p.xz+vec2(0.,e),deepw))/e;
      vec3 sn=normalize(vec3(up.x*.085,1.,up.y*.085));
      roof=max(roof,.45)*1.25;
      c=mix(c,light(p,sn,dn,vec3(.66,.62,.56)*mix(1.,mix(.75,1.15,noise(p.xz*210.)),exp(-deepw*70.)),.0)*mix(1.,under,.9),lies*.92);
    }
    roof=1.;
    // Both floors lie in the same dusk.
    vec4 a0=dusk(clamp(seen(vec3(p.xy,max(p.z,stand.y+1.4))).xy,-.3,1.3))*smoothstep(Z1-.2,stand.y+2.,p.z);
    c*=(1.-a0.a)*(1.-given);plain=mix(a0.rgb,plain,given);raw=1.;
  }else if(zone==1.){
    // Two shafts at either side, their capitals, the rolls of the arch, the hood that keeps the rain off it: carved once, and lit here.
    vec2 g=around(q),tl;vec3 n,tone;vec3 f=form(gatey,vec2(abs(q.x)/2.2,1.-q.y/4.6),log2(max(1.,hit*fine*400.)));
    float here=step(abs(q.x),2.19)*smoothstep(4.6,4.5,q.y);f=mix(vec3(0.,0.,1.),f,here);f.x*=q.x<0.?-1.:1.;
    float tip=length(vec2(q.x*1.35,q.y-4.13)),rim=q.y<HS?.492:.700,cut_=max(smoothstep(rim,rim-.012,d0),here*smoothstep(.185,.165,tip)*smoothstep(.05,.24,length(f.xy)+1.3*(1.-f.z)));
    if(cut_>0.){
      float i=d0<.066?0.:d0<.280?1.:d0<.488?2.:3.,along=q.y<HS?q.y:HS+2.*atan(q.y-HS,abs(q.x)+1.),at_=along/mix(.62,.46,step(2.5,i))+.13*i,v=fract(at_),near_=min(v,1.-v)*.62;
      // The shafts are of one piece; everything else is built of blocks.
      float seam=mix(1.,smoothstep(.0015,.005+hit*fine,near_)*mix(.7,1.,smoothstep(0.,.03,near_)),q.y<HS&&i>0.?step(1.6,i)*0.+smoothstep(.0,.02,abs(q.y-1.22))*.0+0.:1.);
      vec2 t2;tone=block(vec2(along,d0*1.4),floor(at_)+i*17.+(q.x<0.?50.:0.),hit*fine,1.,t2)*1.42;tone*=seam;
      n=vec3(f.xy+vec2(-g.y,g.x)*t2.x*.30+g*t2.y*.30,0.);n=normalize(vec3(n.xy,-sqrt(max(.05,1.-dot(f.xy,f.xy)))));
    }
    if(cut_<1.){vec3 w=stone(q,hit*fine,tl),nw=normalize(vec3(tl+f.xy,-1.));tone=cut_>0.?mix(w,tone,cut_):w;n=cut_>0.?normalize(mix(nw,n,cut_)):nw;}
    float skirt=smoothstep(.0,.5,q.y);tone*=mix(.55,1.,skirt);float open_=mix(.07,1.,f.z*mix(1.,smoothstep(-.15,1.,f.z),.35));
    // Under the ceiling a row of small round arches carries the edge of the vault.
    float up=crest-q.y;
    if(up<.56){
      float wide=.40,x=(fract(q.x/wide)-.5)*wide,b=up-.215,o_=b<0.?length(vec2(x,b))-.140:abs(x)-.140,w_=max(.004,hit*fine),mold=0.,shade_=1.;
      if(up<.060){float k=up/.060*2.-1.;mold=-k*.9;shade_=mix(1.,.6,abs(k));}
      else if(up<.085)shade_=.42;
      else if(up<.390){float in_=smoothstep(w_,-w_,o_);shade_=mix(mix(.80,1.,smoothstep(0.,.03,o_)),mix(.26,.70,smoothstep(.10,.40,up)),in_)*mix(1.,.72,smoothstep(.350,.390,up));vec2 e_=b<0.?normalize(vec2(x,-b)+1e-4):vec2(sign(x),0.);n=normalize(n+vec3(-e_.x,-e_.y,0.)*.9*smoothstep(.022,.0,abs(o_)));}
      else if(up<.424){float k=(up-.390)/.034*2.-1.;mold=-k*.95;shade_=mix(1.12,.55,smoothstep(-.2,1.,k));}
      else shade_=mix(.38,1.,smoothstep(.424,.56,up));
      n=normalize(n+vec3(0.,mold,0.));tone*=shade_*1.05;
    }
    tone*=mix(.55,1.,smoothstep(.3,1.3,up));
    c=light(p,n,dn,tone,(.02+.10*wet_*(1.-cut_))*open_)*open_;
  }else if(zone==2.){
    // The deep side of the opening: courses of cut stone, a bead at either edge.
    vec2 g=around(p.xy),t2;float along=p.y<HS?p.y:HS+2.*atan(p.y-HS,abs(p.x)+1.),row=floor(along/.62+.31),y=fract(along/.62+.31);
    vec3 tone=block(vec2(p.z,along),row+(p.x<0.?90.:120.),hit*fine,1./max(.12,abs(dot(dn,vec3(g,0.)))),t2)*1.05;t2*=mix(.30,.8,smoothstep(.15,.7,abs(dot(dn,vec3(g,0.)))));
    float seam=smoothstep(.002,.006,min(y,1.-y)*.62)*mix(.6,1.,smoothstep(0.,.03,min(y,1.-y)*.62)),bead=smoothstep(.0,.05,p.z)*smoothstep(.0,.035,abs(p.z-.09));
    vec3 n=normalize(vec3(-g,(p.z<.09?-.8*(1.-p.z/.09):0.)+t2.x*.8)+vec3(g.y,-g.x,0.)*t2.y*.8);
    c=light(p,n,dn,tone*mix(.4,1.,seam)*mix(.35,1.,bead),.03)*mix(.45,1.,smoothstep(0.,.5,p.y))*mix(.16,1.,smoothstep(.002,.060,Z1-p.z));
    // Close beside the eye the cut stone is out of the light and goes soft and dark.
    c*=mix(.12,1.,smoothstep(.7,2.1,hit));
  }else if(zone<5.){
    bool left=zone==3.;float side=left?1.:-1.;vec2 k=left?l:r;vec3 lean;float metal;
    vec3 along=vec3(C*side,0.,S),out_=vec3(S*side,0.,-C);float faces=abs(dot(dn,out_));
    vec3 tone=oaken(k.x,p.y,side,max(0.,log2(max(1.,hit*fine*640.))+.5*log2(1./max(.12,faces))),lean,metal);
    vec3 n=normalize(out_*sqrt(max(.04,1.-dot(lean.xy,lean.xy)))+along*lean.x+vec3(0.,1.,0.)*lean.y);
    float frame=smoothstep(0.,.02,-arch(vec2(k.x-1.,p.y)))*smoothstep(-.012,.030,p.y),open_=mix(1.,pow(lean.z,.72),.94);
    // Oil and wear give the oak a dull shine; the iron is beaten, and catches every light that goes by.
    c=light(p,n,dn,tone*2.10*mix(.22,1.,frame),mix(.020,.42,metal)*open_)*open_;
    // The cold from outside runs along the edge that has come away.
    c+=COLD*(.12*smoothstep(.93,1.,k.x)+.05*smoothstep(.985,1.,k.x))*smoothstep(0.,.2,S)*mix(.4,1.,fbm(vec2(p.y*9.,1.)))*smoothstep(.3,1.7,hit);
    // Light presses through the seam and under the leaves while they are shut.
    float gap=mix(1.,smoothstep(.34,.66,fbm(vec2(p.y*1.9+3.,.7)))*(.45+.75*noise(vec2(p.y*21.,4.))),1.-smoothstep(0.,.5,night.x)),slit=(exp(-(1.-k.x)*230.)+.10*exp(-(1.-k.x)*40.))*gap+.34*exp(-p.y*90.)*smoothstep(1.02,.5,1.-k.x)*mix(1.,.35+.9*fbm(vec2(k.x*3.*side,9.)),1.-smoothstep(0.,.5,night.x));
    float up=mix(1.,smoothstep(night.w,night.w-.25,p.y/3.2),step(.001,night.w));
    // x: what the signs add, y: what is always there, w: how high it has climbed.
    vec3 seam=mix(COLD,vec3(1.,.93,.8),.55)*(night.y+night.x*up);
    // It ends below the masthead.
    c+=seam*(slit*1.5+(.022+.078*smoothstep(0.,.5,night.x))*exp(-(1.-k.x)*7.))*(1.-smoothstep(.0,.2,S))*smoothstep(3.3,1.6,p.y)*smoothstep(.1,.3,at.y/view.y);
  }else if(zone==6.){
    // The wall of the walk, with its arch open to the court.
    vec3 f=seen(p),W=k1.x>=hit?wall1:k1.z>=hit?wall3:wall2,d2=d+vec3(fine,0.,0.),d3=d-vec3(0.,fine,0.);
    vec2 dx=seen(o+d2*((W.z-dot(W.xy,o.xz))/dot(W.xy,d2.xz))).xy-f.xy,dy=seen(o+d3*hit).xy-f.xy;
    plain=painted(f,p,dx,dy);raw=1.;c=vec3(0.);
    // Through the great arch the court itself is seen, far behind the stones.
    {vec2 b=textureGrad(bays,turned(f.xy),dx,dy).rg;a=1.-step(0.,f.y)*(b.r+b.g*smoothstep(.998,1.,eye.w/(stand.y+eye.z/door.x)));}hit=min(hit,6.);
  }else{a=0.;hit=6.;}
  // The air in the hall holds the moonlight.
  if(S>.02&&o.z<Z1){
    float end=min(hit,Z1-o.z),jit=fract(52.9829189*fract(dot(gl_FragCoord.xy,vec2(.06711056,.00583715)))),sum=0.;
    float begin=min(.3,end);
    for(int i=0;i<9;i++){float t=mix(begin,end,(float(i)+jit)/9.);vec3 v=o+d*t;sum+=gate(v)*(.55+.9*noise(v.xy*1.7+vec2(time*.05,v.z+time*.03)));}
    c+=COLD*sum/9.*(end-begin)*.017*mix(1.,.0,smoothstep(Z1-.6,Z1,o.z));
  }
  // Words stand on this side.
  float veil=1.-shade*(1.-smoothstep(.12,.52,at.x/view.x));
  // On the way in there is light only around the spark, and from there the room comes out of the dark.
  vec2 off=(at-dawn.xy)/dawn.z;float day=mix(exp(-dot(off,off)),1.,dawn.w);veil*=day;
  c*=veil;plain*=veil*raw;
  c=1.-exp(-c*1.7)+vec3(.0275,.0314,.0431)*(1.-day);
  float grain=(hash(gl_FragCoord.xy+fract(time))-.5)/255.;c+=grain;plain+=(grain+.0036)*step(1e-4,plain);
  c=max(filmLight(c*filmEdge(at/view,view.x/view.y)),0.);ink=vec4(plain*a+c*(zone>4.5?1.:a),a);
}`;
// Two kinds of cloud for damp, soot and air. The doorway and the vault share them.
let mist = null;
function clouds() {
    return mist ||= (async () => {
        const wide = 512, cells = 16, field = new Float32Array(2*wide*wide), dice = [];
        for (let i = 0; i < 4*cells*cells*64; i++) dice.push(chance(i%251,Math.floor(i/251)));
        // Each octave repeats at the edge of the tile, so the tile has no edge.
        const cloudy = (x,y,times) => {
            const n = cells*times, u0 = x*times, v0 = y*times, i = Math.floor(u0), j = Math.floor(v0), f = smooth(0,1,u0-i), g = smooth(0,1,v0-j);
            const at = (a,b) => dice[(a%n)+(b%n)*n+times*977];
            return mix(mix(at(i,j),at(i+1,j),f),mix(at(i,j+1),at(i+1,j+1),f),g);
        };
        await rows(wide,y => { for (let x = 0, k = 2*y*wide; x < wide; x++) {
            const a = x*cells/wide, b = y*cells/wide, first = cloudy(a,b,1);
            field[k++] = .5*first+.27*cloudy(a,b,2)+.15*cloudy(a,b,4)+.08*cloudy(a,b,8);
            field[k++] = first;
        } });
        return field;
    })();
}
function damp(gl, slot, field) {
    gl.activeTexture(gl.TEXTURE0+slot);
    gl.bindTexture(gl.TEXTURE_2D,gl.createTexture());
    gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,false);
    gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,false);
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RG16F,512,512,0,gl.RG,gl.FLOAT,field);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
    for (const side of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D,side,gl.REPEAT);
}
    async function porch(canvas) {
        const kit = window.PolarisGL, gl = kit?.context(canvas,{alpha:true,antialias:false,depth:false,powerPreference:'low-power'},null,'webgl2');
        if (!gl) return null;
        // What hangs in which place. It is given back far from here (shed) and hung again on the way (refill).
        const small = kit.phone ? 's/' : '', thin = kit.slim(), hung = new Map(), put = async (slot,picture,how) => { const t = await kit.strips(gl,picture,slot,how); hung.set(slot,{t,how}); };
        // The night outside is as high as the window there and not half as high again.
        const night_ = async () => { if (small) return kit.photograph('cathedral/s/cloister-court.webp'); const image = await kit.photograph('cathedral/cloister-court.webp?5'); if (!thin || typeof createImageBitmap !== 'function') return image; try { const less = await createImageBitmap(image,{resizeWidth:1672,resizeHeight:Math.round(1672*image.height/image.width),resizeQuality:'high',premultiplyAlpha:'none',colorSpaceConversion:'none'}); image.close?.(); return less; } catch { return image; } };
        const pictures = await Promise.all(['door-oak.webp?1',small+'course.webp',small+'slabs.webp',small+'hewn.webp','door-form.webp?1',small+'gate-form.webp?1'].map(name => kit.photograph('cathedral/'+name))), forms = pictures.splice(4);
        const {u} = await kit.prepare(gl,CORNER,PORCH,'The doorway');
        for (const [slot,picture] of pictures.entries()) { await lull(); await put(slot,picture,{fine:true}); }
        damp(gl,4,await clouds());
        // The carved shapes are gray pictures and take one byte a dot. The tower keeps stacks of pictures on the same two places: those are of another kind, and both stay bound.
        for (const [n,picture] of forms.entries()) {
            await lull();
            gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,false);
            await put(9+n,picture,{inner:gl.R8,format:gl.RED,wrap:gl.CLAMP_TO_EDGE});
        }
        // The painting outside, the floor below it, and where its arch is open.
        gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,false);
        const [night,walkway] = await Promise.all([night_(),kit.photograph('cathedral/'+small+'floor-court.webp')]);
        const cutout = document.createElement('canvas'), knife = cutout.getContext('2d');
        const edge = small ? 627 : 1254;
        cutout.width = cutout.height = edge;
        knife.fillRect(0,0,edge,edge);
        knife.scale(.75*edge/1254,.75*edge/1254);
        knife.translate(0,731);
        knife.fillStyle = knife.strokeStyle = '#fff';
        // Red is the great opening, green the narrow bays and the foils: those are opened only at the very end.
        const first = window.polarisArcade.indexOf('Z')+1;
        knife.fillStyle = '#f00';
        knife.fill(new Path2D(window.polarisArcade.slice(0,first)));
        knife.fillStyle = '#0f0';
        knife.fill(new Path2D(window.polarisArcade.slice(first)));
        for (const [slot,picture] of [night,walkway].entries()) { await lull(); await put(5+slot,picture,{fine:true}); }
        await lull(); await kit.strips(gl,cutout,7,{fine:true});
        cutout.width = 0;
        let dusk = null;
        const hazes = new Map();
        ['oak','course','slabs','hewn','cloud','plate','flags','bays','air'].forEach((name,slot) => gl.uniform1i(u[name],slot));
        gl.uniform1i(u.leafy,9); gl.uniform1i(u.gatey,10);
        gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());
        gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([0,0,1,0,0,1,1,1]),gl.STATIC_DRAW);
        const hall = gl.getParameter(gl.CURRENT_PROGRAM);
        const feed = program => { const corner = gl.getAttribLocation(program,'corner'); gl.enableVertexAttribArray(corner); gl.vertexAttribPointer(corner,2,gl.FLOAT,false,0,0); };
        feed(hall);
        // The air of the court, as a picture for the chip. Smoothed in fine steps: a canvas has too few of them for a dark this soft.
        // It is made in four parts, so that it can be made ahead of time without holding anything up.
        function* haze_(air) {
            const wide = air.width, dots = air.getContext('2d').getImageData(0,0,wide,wide).data;
            let from = new Float32Array(dots.length), to = new Float32Array(dots.length);
            for (let i = 0; i < dots.length; i += 4) {
                const alpha = dots[i+3]/255;
                for (let n = 0; n < 3; n++) from[i+n] = dots[i+n]/255*alpha;
                from[i+3] = alpha;
            }
            for (const step of [4,4*wide,4,4*wide]) {
                yield;
                // A running sum of seven: one dot comes in and one goes out.
                for (let line = 0; line < wide; line++) for (let n = 0; n < 4; n++) {
                    const first = line*(step === 4 ? 4*wide : 4)+n, end = first+(wide-1)*step;
                    let sum = 4*from[first]+from[first+step]+from[first+2*step]+from[first+3*step];
                    for (let x = 0, i = first; x < wide; x++, i += step) {
                        to[i] = sum/7;
                        sum += from[x+4 < wide ? i+4*step : end]-from[x > 2 ? i-3*step : first];
                    }
                }
                [from,to] = [to,from];
            }
            yield;
            if (hazes.has(air) || gl.isContextLost()) return;
            if (hazes.size > 3) { for (const old of hazes.values()) gl.deleteTexture(old); hazes.clear(); dusk = null; }
            const haze = gl.createTexture();
            hazes.set(air,haze);
            gl.activeTexture(gl.TEXTURE8);
            gl.bindTexture(gl.TEXTURE_2D,haze);
            gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA16F,wide,wide,0,gl.RGBA,gl.FLOAT,from);
            for (const name of [gl.TEXTURE_MIN_FILTER,gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D,name,gl.LINEAR);
            for (const side of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D,side,gl.CLAMP_TO_EDGE);
            // What the drawing had in this place is put back with its next picture.
            dusk = null;
        }
        const paint = ({view,dots,seconds,shade,place,laid,eye,door,spark,night,dawn,hue,crest,soft = 1}) => {
            // Softer: only a part of the canvas is drawn, from its lower left corner, and the page shows that part over the whole window. The canvas itself keeps its size, so nothing waits.
            const wide_ = Math.round(canvas.width*soft), high_ = Math.round(canvas.height*soft), over = soft < 1 ? 'scale('+canvas.width/wide_+','+canvas.height/high_+')' : '';
            if (canvas.style.transform !== over) { canvas.style.transformOrigin = '0 100%'; canvas.style.transform = over; }
            dots *= high_/canvas.height;
            gl.viewport(0,0,wide_,high_);
            gl.useProgram(hall);
            gl.uniform1f(u.crest,crest);
            if (place && dusk !== place.air) {
                if (!hazes.has(place.air)) for (const part of haze_(place.air)) void part;
                dusk = place.air;
                gl.activeTexture(gl.TEXTURE8);
                gl.bindTexture(gl.TEXTURE_2D,hazes.get(dusk) || null);
            }
            const {stand,hang,walls} = place || {stand:[0,0,1],hang:[0,0,0,0],walls:[[0,1,1e4],[0,1,1e4],[0,1,1e4]]};
            gl.uniform3f(u.stand,...stand);
            gl.uniform4f(u.frame,...hang);
            gl.uniform3f(u.wall1,...walls[0]);
            gl.uniform3f(u.wall2,...walls[1]);
            gl.uniform3f(u.wall3,...walls[2]);
            gl.uniform4f(u.laid,...laid);
            gl.uniform2f(u.view,view.width,view.height);
            gl.uniform1f(u.dots,dots);
            gl.uniform1f(u.time,seconds%600);
            gl.uniform1f(u.filmReel,window.PolarisGL.reel());
            gl.uniform1f(u.shade,shade);
            gl.uniform4f(u.eye,...eye);
            gl.uniform4f(u.door,...door);
            gl.uniform4f(u.spark,...spark);
            gl.uniform4f(u.night,...night);
            gl.uniform4f(u.dawn,...dawn);
            gl.uniform3f(u.hue,...hue);
            gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
            gl.disable(gl.SCISSOR_TEST);
        };
        let bare = false, filling = null; const FILES = {0:'door-oak.webp?1',1:small+'course.webp',2:small+'slabs.webp',3:small+'hewn.webp',5:'',6:small+'floor-court.webp',9:'door-form.webp?1',10:small+'gate-form.webp?1'};
        Object.defineProperty(paint,'stock',{get:() => gl.isContextLost() || filling ? undefined : !bare});
        paint.foresee = async air => { if (!hazes.has(air)) for (const part of haze_(air)) { void part; await lull(); } };
        paint.shed = () => { if (bare || filling || gl.isContextLost()) return false; bare = true; for (const [slot,o] of hung) { gl.activeTexture(gl.TEXTURE0+slot); gl.bindTexture(gl.TEXTURE_2D,null); gl.deleteTexture(o.t); } gl.flush(); return true; };
        paint.refill = () => filling || (!bare ? Promise.resolve(true) : filling = (async () => {
            for (const [slot,{how}] of [...hung]) { const image = await (FILES[slot] ? kit.photograph('cathedral/'+FILES[slot]) : night_()); if (gl.isContextLost()) return false; gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,false); await put(slot,image,how); gl.flush(); await kit.pause(); }
            bare = false; return true;
        })().catch(() => false).finally(() => { filling = null; }));
        // How much of the last drawing is there: sixteen dots of it, asked for without holding up the page. -1: no answer.
        paint.sound = async () => {
            const many = 16, got = new Uint8Array(4*many), sheet = gl.createBuffer(), held = on => gl.bindBuffer(gl.PIXEL_PACK_BUFFER,on);
            const was = gl.getParameter(gl.READ_FRAMEBUFFER_BINDING);
            gl.bindFramebuffer(gl.READ_FRAMEBUFFER,null);
            held(sheet); gl.bufferData(gl.PIXEL_PACK_BUFFER,got.fill(7),gl.STREAM_READ);
            for (let i = 0; i < many; i++) gl.readPixels(Math.floor(canvas.width*(i%4+.5)/4),Math.floor(canvas.height*((i >> 2)+.5)/4),1,1,gl.RGBA,gl.UNSIGNED_BYTE,4*i);
            held(null); gl.bindFramebuffer(gl.READ_FRAMEBUFFER,was);
            const mark = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE,0); gl.flush();
            let state = gl.TIMEOUT_EXPIRED;
            for (let n = 0; mark && n < 240 && !gl.isContextLost() && (state = gl.clientWaitSync(mark,0,0)) === gl.TIMEOUT_EXPIRED; n++) await new Promise(requestAnimationFrame);
            if (gl.isContextLost()) return -1;
            gl.deleteSync(mark);
            held(sheet); gl.getBufferSubData(gl.PIXEL_PACK_BUFFER,0,got); held(null); gl.deleteBuffer(sheet);
            if (state === gl.TIMEOUT_EXPIRED || state === gl.WAIT_FAILED) return -1;
            let full = 0;
            for (let i = 0; i < many; i++) { if (got.subarray(4*i,4*i+4).every(v => v === 7)) return -1; full += +(got[4*i+3] > 0); }
            return full;
        };
        // Begin again from nothing: the chip lets go of everything and gets it all once more. False where it cannot.
        paint.anew = () => {
            const lever = gl.getExtension('WEBGL_lose_context');
            if (!lever || gl.isContextLost()) return false;
            lever.loseContext();
            setTimeout(() => lever.restoreContext(),80);
            return true;
        };
        return paint;
    }

    /* ---- the wall between the vault and the court ---- */
// The card hangs under the ceiling, and the court lies behind a wall with one arch in it. The visitor
// tilts down from the ceiling and sinks along that wall until the arch goes by overhead. One ray for every
// pixel. Lengths are half the width of the arch. The ceiling and the court show through where no wall stands.
const BEAM = `#version 300 es
precision highp float;
uniform vec2 view;uniform float dots,time;
// Where the eye is and how long its lens, which way it looks, the light, and the wall:
// the springing of the arch, the top, the height of the star over it, and the moon behind it.
uniform vec4 eye,aim,spark,wall;uniform vec3 hue;
uniform sampler2D course,hewn,cloud;
out vec4 ink;
const float PI=3.14159265;
const vec3 COLD=vec3(.37,.66,1.),L3=vec3(.3,.59,.11),NIGHT=vec3(.0275,.0314,.0431);
float HS;
float hash(vec2 p){p=fract(p*vec2(123.34,456.21));p+=dot(p,p+45.32);return fract(p.x*p.y);}
float noise(vec2 p){return textureLod(cloud,p/16.,0.).g;}
float fbm(vec2 p){return textureLod(cloud,p/16.,0.).r;}
float arch(vec2 q){float x=abs(q.x);return q.y<HS?x-1.:length(vec2(x+1.,q.y-HS))-2.;}
vec2 around(vec2 q){float s=q.x<0.?-1.:1.;return q.y<HS?vec2(s,0.):normalize(vec2(abs(q.x)+1.,q.y-HS))*vec2(s,1.);}
// How far along the arch, from the springing.
float along(vec2 q){return q.y<HS?q.y-HS:2.*atan(q.y-HS,abs(q.x)+1.);}
vec3 skin(sampler2D s,vec2 u,vec2 dx,vec2 dy,float deep,out vec2 tilt){
 vec2 e=vec2(textureSize(s,0));deep*=mix(.35,1.,clamp(length(dx*e)*1.3,0.,1.));
 e=max(1.2/e,vec2(length(dx),length(dy))*.8);
 vec3 c=textureGrad(s,u,dx,dy).rgb;
 tilt=vec2(dot(textureGrad(s,u-vec2(e.x,0.),dx,dy).rgb-textureGrad(s,u+vec2(e.x,0.),dx,dy).rgb,L3),
 dot(textureGrad(s,u+vec2(0.,e.y),dx,dy).rgb-textureGrad(s,u-vec2(0.,e.y),dx,dy).rgb,L3))*deep;
 tilt/=max(1.,length(tilt)*1.1);
 return c*c;}
float weather(vec2 q){return mix(.42,1.12,smoothstep(.3,.72,fbm(q*1.7+21.)))*(1.+.75*smoothstep(.64,.78,fbm(q*7.+3.))*smoothstep(.45,.6,noise(q*31.)));}
vec3 ashlar(vec2 q,float at,float slant,out vec2 tilt){
 vec2 size=vec2(2.3,1.533);
 return skin(course,vec2(q.x,-q.y)/size,vec2(at,0.)/size,vec2(0.,at/slant)/size,5.,tilt)*mix(.55,1.1,fbm(q*.9+4.))*weather(q);}
vec3 block(vec2 q,float id,float at,out vec2 tilt){
 vec2 u=(q+vec2(hash(vec2(id,1.7)),hash(vec2(id,9.1))))*.95;
 return skin(hewn,vec2(u.x,-u.y),vec2(at,0.),vec2(0.,at),3.6,tilt)*mix(.6,1.12,hash(vec2(id,4.4)))*weather(q+id*.37);}
// One roll or hollow of a molding: how it leans, how much light gets in, how dark it is.
vec3 member(float a,float from,float to,bool hollow){float x=(a-from)/(to-from)*2.-1.;return vec3(hollow?-x*.8:x*.94,smoothstep(0.,.2,1.-abs(x)),hollow?.4:1.);}
// A rose as on the seal, row over row. Every petal is a bowl with a lip that turns over, and lies with one
// side on the next. The height of the carving over its ground.
float row(float r,float turn,float count,float wide,float low,float high,float lean){
float f=fract(turn*count/(2.*PI))-.5,g=4.*f*f,rim=wide*(1.-.24*g*g*g+.05*(1.-g)*(1.-g)),q=r/rim;
return (low+(high-low)*(.3+.7*smoothstep(.25,.86,q)-.34*smoothstep(.86,1.,q)+lean*f))*(1.-smoothstep(rim-.0065,rim,r));}
float rose(vec2 k){float r=length(k);if(r>.18)return 0.;float t=atan(k.x,k.y)+2.*PI;
return max(max(row(r,t,5.,.17,.008,.046,.3),row(r,t+PI/5.,5.,.122,.028,.068,.3)),max(row(r,t+.25,4.,.076,.05,.086,.4),
max(row(r,t+1.1,3.,.04,.07,.1,.6),.1*smoothstep(.016,.009,r))));}
// The face of the keystone: a worn edge, a flat border, and a panel sunk into it.
float slab(float k){return .024*(smoothstep(0.,.026,k)-.8*smoothstep(.04,.058,k));}
vec3 lit(vec3 p,vec3 n,vec3 d,vec3 tone,float gloss,float moon){
 vec3 to=spark.xyz-p;float far=dot(to,to);vec3 l=to/sqrt(far);
 float fall=spark.w/(.2+far),face=max(0.,dot(n,l)),near=max(0.,dot(n,l)*.5+.5);
 vec3 c=tone*hue*fall*(face+.1*near)+hue*gloss*fall*pow(max(0.,dot(n,normalize(l-d))),24.);
 // The night in the court, from beyond the arch.
 vec3 pale=mix(tone,vec3(dot(tone,L3)),.4);
 c+=COLD*wall.w*moon*(pale*(.16+max(0.,dot(n,vec3(-.36,.22,.906))))*1.5+.35*gloss*pow(max(0.,dot(n,normalize(vec3(-.36,.22,.906)-d))),18.));
 return c+tone*vec3(.026,.034,.058);}
void main(){
 HS=wall.x;
 vec2 at=vec2(gl_FragCoord.x,view.y*dots-gl_FragCoord.y)/dots,v=vec2(at.x-aim.z,aim.w-at.y)/eye.w;
 vec3 o=eye.xyz,d=vec3(v.x,v.y*aim.x+aim.y,aim.x-v.y*aim.y);
 float px=1./(eye.w*dots);ink=vec4(0.);
 if(d.z<=1e-4)return;
 // The ceiling comes first where the ray reaches it before the wall.
 if(o.z<0.&&d.y>0.&&(wall.y-o.y)/d.y<-o.z/d.z)return;
 vec3 dn=normalize(d),c=vec3(0.);
 float hit=-1.,edge=1e3;int zone=0;
 // Two orders of stone, the inner one set back.
 float off[2]=float[2](.3,0.),z[3]=float[3](0.,.34,.74);
 for(int i=0;i<2;i++){
  if(o.z>=z[i+1])continue;
  float ta=max(0.,(z[i]-o.z)/d.z),tb=(z[i+1]-o.z)/d.z;
  float a=arch((o+d*ta).xy)-off[i],b=arch((o+d*tb).xy)-off[i];
  if(a>0.&&o.z<z[i]){hit=ta;zone=i;break;}
  if(b>0.){hit=mix(ta,tb,clamp(a/(a-b),0.,1.));zone=2+i;break;}
  edge=min(edge,min(-b,o.z<z[i]?-a:1e3)/max(tb*px,1e-5));
 }
 // Through the arch the court is the page itself.
 if(hit<0.){float cover=1.-smoothstep(0.,1.4,edge);ink=vec4(NIGHT*cover,cover);return;}
 vec3 p=o+d*hit,n=vec3(0.,0.,-1.),tone;vec2 q=p.xy,g=around(q),tl=vec2(0.),tn=vec2(-g.y,g.x);
 float fine=hit*px,a=arch(q),run=along(q)*(q.x<0.?-1.:1.);
// The two sides of the arch lean against one stone at its point. Its fold is worn, not a knife's edge.
if(q.y>HS){g=normalize(vec2(g.x*smoothstep(0.,.035,abs(q.x)),g.y));tn=vec2(-g.y,g.x);}
float ky=q.y-HS-2.0712,kw=.17+.13*clamp(ky/.655,0.,1.),ked=min((kw-abs(q.x))*.98,.655-ky);
 if(zone<2){
  float s=a-off[zone];vec3 m=vec3(0.,1.,1.);bool carved=true,one=zone==1&&q.y>HS&&abs(q.x)<.13+.12*s/.31;
  if(zone==1)m=s<.02?vec3(-.5,.8,.8):s<.13?member(s,.02,.13,false):s<.19?member(s,.13,.19,true):member(s,.19,.31,false);
  else if(s<.02)m=vec3(-.5,.8,.8);
  else if(s<.11)m=member(s,.02,.11,false);
  else if(s<.17)m=member(s,.11,.17,true);
  else if(s<.34)m=member(s,.17,.34,false);
  else if(s<.4)m=member(s,.34,.4,true);
  else if(s<.52)m=member(s,.4,.52,false);
  else carved=false;
  if(zone==0&&ky>-.1&&ked>0.){
// The keystone stands a little proud of the wall.
vec2 k=vec2(q.x,ky-.375)*1.09,to=spark.xy-p.xy;float e=max(.0024,fine*.95),h=rose(k),sun=1.,shut=0.;
vec2 dh=vec2(rose(k+vec2(e,0.))-rose(k-vec2(e,0.)),rose(k+vec2(0.,e))-rose(k-vec2(0.,e)))/(2.*e);
vec2 out2=(kw-abs(q.x))*.98<.655-ky?vec2(sign(q.x),-.13):vec2(0.,1.);float e2=max(.004,fine);
dh-=out2*(slab(ked+e2)-slab(ked-e2))/(2.*e2);dh*=min(1.,2.4/max(length(dh),1e-4));
if(length(k)<.2){
// Between the petals little light gets in, and each throws a short shadow away from the lamp.
for(int i=0;i<5;i++){vec2 w=vec2(cos(float(i)*1.2566),sin(float(i)*1.2566));shut+=.6*clamp((rose(k+w*.012)-h)/.0108,0.,1.)+.4*clamp((rose(k+w*.028)-h)/.0252,0.,1.);}
vec2 way=to/max(.35,p.z-spark.z);way*=min(1.,1.6/max(length(way),1e-3));
for(int i=0;i<3;i++){float t=.007+.011*float(i);sun=min(sun,1.-.8*smoothstep(0.,.022,rose(k+way*t)-h-t*1.25));}}
tone=block(q,700.,fine,tl)*1.75*mix(.4,1.,smoothstep(0.,.012+fine,ked))*(1.-.3*smoothstep(.07,.056,ked)*smoothstep(.044,.056,ked))*(1.-.74*clamp(shut*.32,0.,1.));
n=normalize(vec3(-dh*1.15+tl*mix(.35,.16,step(.002,h)),-1.));
c=lit(p,n,dn,tone,.07,0.)*sun;
}else if(carved){
        float size=zone==1?.56:.66,u=abs(run)/size+.5*float(zone),v1=fract(u),seam=min(v1,1.-v1)*size,id=floor(u)+float(zone)*31.+(q.x<0.?50.:0.);vec2 face=vec2(run,a*1.3);
if(one){id=640.;face=vec2(q.x,q.y);seam=(.13+.12*s/.31-abs(q.x));}else if(zone==1&&q.y>HS)seam=min(seam,abs(q.x)-.13-.12*s/.31);
   tone=block(face,id,fine,tl)*(zone==0&&ky>-.1?1.-.62*smoothstep(-.07,0.,ked):1.)*1.15*m.z*mix(.3,1.,m.y)*mix(.5,1.,smoothstep(.002,.006+fine*1.5,seam)*mix(.6,1.,smoothstep(0.,.03,seam)));
   n=normalize(vec3(g*(m.x+tl.y*.5),-sqrt(max(.06,1.-m.x*m.x)))+vec3(tn,0.)*tl.x*.6);
   c=lit(p,n,dn,tone,.05,zone==1?smoothstep(.2,-.1,s)*.5:0.);
  }else{
   // The bare wall. Over the arch a star is cut into it, in a ring.
   tone=ashlar(q,fine,max(.1,abs(dn.z)),tl);
// Seen along the wall a joint is less than a pixel high and must not glow like a wire.
float up=smoothstep(.2,.85,abs(dn.z)),lip=mix(.07,.75,up*up);tl.y=clamp(tl.y,-lip,lip);tl.x*=mix(.5,1.,up);tone=min(tone,mix(.62,1.4,up)*mix(textureLod(course,vec2(q.x,-q.y)/vec2(2.3,1.533),6.).rgb,vec3(dot(tone,L3)),.35));n=normalize(vec3(tl,-1.));tone*=1.-.55*exp(-max(0.,s-.52)*7.);if(ky>-.1)tone*=1.-.6*smoothstep(-.07,0.,ked);
   vec2 w=q-vec2(0.,wall.z);float r=length(w),gloss=.02;
   if(r<.62){
    vec2 e=w/max(r,1e-3);
    if(r>.44){vec3 k=r>.56?member(r,.56,.62,true):r>.47?member(r,.47,.56,false):member(r,.44,.47,true);
     // Twelve stones, one of them at the very bottom, so that no seam falls where the count begins.
float t12=atan(w.x,w.y)*6./PI,i12=floor(t12+.5),j12=(.5-abs(t12-i12))*PI/6.*r;i12=mod(i12+12.,12.);
tone=block(vec2((t12-floor(t12+.5))*.26,r),77.+i12,fine,tl)/mix(.6,1.12,hash(vec2(77.+i12,4.4)))*mix(.84,1.,hash(vec2(i12,2.2)))*k.z*mix(.35,1.,k.y)*mix(.55,1.,smoothstep(.001,.004+fine*1.4,j12));n=normalize(vec3(e*(k.x+tl.y*.4),-sqrt(max(.06,1.-k.x*k.x))));}
    else{
     float turn=PI/4.,u=atan(w.x,w.y),i=floor(u/turn+.5),f=u-i*turn,tip=mod(i,2.)<.5?.42:.25;
     vec2 k=vec2(r*cos(f),abs(r*sin(f))),valley=.105*vec2(cos(turn*.5),sin(turn*.5)),h=valley-vec2(tip,0.);
     float inside=(h.y*(k.x-tip)-h.x*k.y)/length(h); // to the edge of the ray, less than nothing within
     vec2 dir=vec2(sin(i*turn),cos(i*turn)),aside=vec2(dir.y,-dir.x)*clamp(r*sin(f)/max(.0012,fine*.8),-1.,1.);
     tone=block(w,91.,fine,tl);
                // Gilded once. The gold has gone from the edges, and the ground lies deep in the ring.
                float gold=1.-smoothstep(-.8*fine,.8*fine,inside),worn=smoothstep(.3,.7,fbm(w*9.+5.)+.35*smoothstep(-.012,0.,inside));
                vec3 leaf=mix(vec3(.46,.29,.11)*1.35,tone*1.2,.25+.55*worn),deepest=tone*.34*mix(.25,1.,smoothstep(0.,.05,inside))*mix(.45,1.,smoothstep(.44,.37,r));
                vec3 up=normalize(vec3(aside*.62+dir*.2+tl*.25,-.8)),flat1=normalize(vec3(tl-e*.25,-1.));
                n=normalize(mix(flat1,up,gold));tone=mix(deepest,leaf,gold);gloss=mix(.02,.5*(1.-.6*worn),gold);
    }
   }else tone*=mix(.55,1.,smoothstep(.62,.72,r));
   // A roll runs along the foot of the ceiling, and the wall is lost in the dark up there.
   float top=wall.y-q.y;
   if(top<.42&&top>.16){vec3 k=member(top,.16,.42,false);n=normalize(vec3(tl.x*.4,-k.x,-sqrt(max(.06,1.-k.x*k.x))));tone*=1.2*mix(.35,1.,k.y);}
   else if(top<=.16)tone*=.4;else tone*=mix(.4,1.,smoothstep(.42,.75,top));
   c=lit(p,n,dn,tone,gloss,0.);
  }
 }else{
  // The deep side of the arch, order by order.
  float id=float(zone),deep=(p.z-z[zone-2])/(z[zone-1]-z[zone-2]),u=abs(run)/.62+.31*id,y=fract(u),seam=min(y,1.-y)*.62;
  bool apex=q.y>HS&&abs(q.x)<.15;if(apex)seam=.15-abs(q.x);else if(q.y>HS)seam=min(seam,abs(q.x)-.15);
        tone=block(apex?vec2(p.z,q.x):vec2(p.z,run),apex?660.+id:floor(u)+(q.x<0.?90.:120.)+id*7.,fine/max(.25,abs(dot(dn,vec3(g,0.)))),tl)*1.05;
  float bead=smoothstep(.0,.05,deep)*smoothstep(1.,.93,deep);
  n=normalize(vec3(-g,(deep<.2?-.8*(1.-deep/.2):deep>.86?.7*(deep-.86)/.14:0.)+tl.x*.8)+vec3(g.y,-g.x,0.)*tl.y*.8);
  c=lit(p,n,dn,tone*mix(.4,1.,smoothstep(.002,.006+fine*1.5,seam)*mix(.6,1.,smoothstep(0.,.03,seam)))*mix(.4,1.,bead),.03,mix(.35,1.,deep)*(zone==3?1.:.45));
 }
 // Close beside the eye the stone is out of the light and goes soft and dark.
 c*=smoothstep(.12,.8,hit);
 c=1.-exp(-c*1.7);
 c+=(hash(gl_FragCoord.xy+fract(time))-.5)/255.;
 ink=vec4(max(c,NIGHT),1.);
}`;
async function beam(canvas) {
    const kit = window.PolarisGL, gl = kit?.context(canvas,{alpha:true,antialias:false,depth:false,powerPreference:'low-power'},null,'webgl2');
    if (!gl) return null;
    const pictures = await Promise.all(['course','hewn'].map(name => kit.photograph('cathedral/'+name+'.webp')));
    const {u} = await kit.prepare(gl,CORNER,BEAM,'The wall over the court');
    for (const [slot,picture] of pictures.entries()) { await lull(); kit.texture(gl,picture,slot,true); }
    damp(gl,2,await clouds());
    ['course','hewn','cloud'].forEach((name,slot) => gl.uniform1i(u[name],slot));
    gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([0,0,1,0,0,1,1,1]),gl.STATIC_DRAW);
    const corner = gl.getAttribLocation(gl.getParameter(gl.CURRENT_PROGRAM),'corner');
    gl.enableVertexAttribArray(corner);
    gl.vertexAttribPointer(corner,2,gl.FLOAT,false,0,0);
    const paint = ({width,height,dots,seconds,eye,aim,spark,wall,hue}) => {
        gl.viewport(0,0,canvas.width,canvas.height);
        gl.uniform2f(u.view,width,height);
        gl.uniform1f(u.dots,dots);
        gl.uniform1f(u.time,seconds%600);
        gl.uniform4f(u.eye,...eye);
        gl.uniform4f(u.aim,...aim);
        gl.uniform4f(u.spark,...spark);
        gl.uniform4f(u.wall,...wall);
        gl.uniform3f(u.hue,...hue);
        gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
    };
 return paint;
}

/* ---- the shot ---- */
    // Everything below is timed in screens of scroll from the moment the
    // envelope has landed. Before that, the scroll through the statues is
    // turned into the same unit.
    const GLOBE = {top:.95,hold:1.75}, MASK = {top:2.2,hold:3.1}, READER = 4.2;
    // The globe stands in a tower window (tower.js), and from there the eye goes up into the sky and comes back.
    // That takes this many windows of scroll, and the rest of the film stands still for as long, at REST. Where the
    // tower cannot be drawn it is none, and the sphere is shown as before.
    const REST = 1.8, SKY = window.skyMap?.WAY, {place:far,time:moment,LONG = 0,CUT = [0,0]} = window.skyMap || {}, ALOFT = SKY ? SKY.back-1.04+LONG : 0;
    // The tower has a time of its own, which runs slower where much light passes the eye: moment(windows of scroll), and back again far(time).
    let aloft = 0, wish = -9, flown = -9, tower = null;
    const brief = t => t <= REST ? t : t <= REST+aloft ? REST : t-aloft, long = q => q <= REST ? q : q+aloft;
    // Where a link to the globe stops: the words are there, and the star is over the axis.
    const held = () => aloft ? 1.26+far(SKY.words) : GLOBE.hold;
    const pulse = (q,a,b,c,d) => smooth(a,b,q)*(1-smooth(c,d,q));
    // From the mask to the reader it is one cut: the room goes dark, the light goes over alone, and the reader wakes where it comes to rest.
    // Between from and to the film runs slower: it takes more windows of the page (--pass in passage.css says the same).
    // Between the scenes lie two pages of paper (calm.css). They slide over the film, and under them it goes from one scene to the next.
    // papers: those two; sheets: where each begins and ends on the page; gate_: where the hall with the doors begins.
    const papers = ['#invitation','#people'].map(id => document.querySelector(id)), candle = document.querySelector('.candle');
    let leaves_ = null, inks = [], quill = [[1e9,2e9],[1e9,2e9]], slide = [1e9,2e9], parted = 1e9, heads = [1e9,1e9], sheets = [[0,0],[0,0]], ball_ = 0, gate_ = 0;
    // The film's time at which the globe is uncovered, and the one at which the next page begins to cover it. BLOOM: how far the rose may go; DARK: the hall before the light is in it.
    // WRITE: how many windows longer the globe's film waits for the light, which first writes the letter of its title.
    const WRITE = .62, BLOOM = -1.12, DARK = 3.6, uncovers = () => aloft ? 1+far(.45) : 1.5, covers_ = () => aloft ? 1+far(4.5) : 1.9;
    const PASS = {from:3.46,to:4,more:.35}, broad = PASS.to-PASS.from+PASS.more;
    const slowed = r => r <= PASS.from ? r : r <= PASS.from+broad ? PASS.from+(r-PASS.from)*(PASS.to-PASS.from)/broad : r-PASS.more;
    const spread = q => q <= PASS.from ? q : q <= PASS.to ? PASS.from+(q-PASS.from)*broad/(PASS.to-PASS.from) : q+PASS.more;
    // When, then where from the seal in seal radii, height and size.
    // From the end of his arm it goes straight over to the letter, and winds down on to the seal in one turn.
    const TRAIL = [[-1.36,-3.4,.7,.7,1],[-1.04,-2.5,-.25,.5,1],[-.76,-1.15,-1.1,.46,1],[-.42,.9,-1.8,1,1],[-.04,1.95,-1.5,1.6,1],
        [.12,1.98,-1.36,1.6,1],[.3,.7,-.75,.6,.9],[.42,-.42,-.12,.46,.8],[.52,-.26,.3,.42,.7],[.59,.06,.18,.36,.45],[.64,0,0,.34,.34],[.8,0,0,.34,.3]];
    // The spark's way along his arm, in units of his photograph.
    const ARM = [[332,495],[350,556],[440,612],[560,622],[668,582],[748,520],[812,470]];
    function along(q) {
        let i = 0;
        while (i < TRAIL.length-2 && q > TRAIL[i+1][0]) i++;
        const a = TRAIL[Math.max(0,i-1)], b = TRAIL[i], c = TRAIL[i+1], d = TRAIL[Math.min(TRAIL.length-1,i+2)];
        const span = c[0]-b[0], t = clamp((q-b[0])/span), t2 = t*t, t3 = t2*t;
        return [1,2,3,4].map(n => {
            const go = (c[n]-a[n])/(c[0]-a[0])*span, stop = (d[n]-b[n])/(d[0]-b[0])*span;
            return (2*t3-3*t2+1)*b[n]+(t3-2*t2+t)*go+(3*t2-2*t3)*c[n]+(t3-t2)*stop;
        });
    }
    const bend = (a,b,c,t) => [0,1].map(n => (1-t)*(1-t)*a[n]+2*t*(1-t)*b[n]+t*t*c[n]);

    const $ = (query,from = document) => from.querySelector(query);
    const letter = $('#how-it-works'), globe = $('#who-acts'), mask = $('#built-for'), reader = $('#reader');
    const ball = letter && $('.ball',letter), lines = letter ? [...letter.querySelectorAll('.verse > *')] : [];
    if (!ball || !globe || !mask || !reader || !ball.append) return;
    const atlas = $('.atlas',globe), told = $('.what-intro > div',globe), record = $('#testing');
    const shot = $('.shot',mask), list = $('.built-l',mask), dish = $('.berth',reader);
    const rooms = [globe,mask,reader].map(section => $('.room-view',section));
    const make = (name,parent,tag = 'div') => { const node = document.createElement(tag); node.className = name; parent.append(node); return node; };

    let on = false, begun = null, ready = false, lost = false, draw = null, view = {width:1,height:1,upright:false}, spot = {x:0,y:0}, scale = 1, unit = 1;
    // Where the vault and the court begin, measured with the rest. They are asked for in every picture.
    let tops = {band:0,court:0}, calmly = [0,0];
    let start = 0, stay = 0, holds = [0,0,0], extra = [0,0], flame = {x:0,y:0,size:1}, card = {x:0,y:0,size:1};
    let wisp = null, aim = -9, now = -9, scroll = 0, rose = null, him = null, beat = 0, frame = 0, clock = 0, seconds = 0, rush = 0, canvas, guide, sparks = [];
    let live = false, seat = null, alive = 1, stir = 0, haste = 0, gate = null, panels = [], walls, puff;
    // The doorway: its canvas, its painter, its plan, and the leaves as they swing.
    let doorway = null, paintDoor = null, doorAsked = false, plan = null, doorDrawn = '';
    // Upright, the signs stand under the card and the cases one under the other. reader.css has the same.
    const low = matchMedia('(max-width:539px), (max-width:860px) and (min-height:541px), (max-aspect-ratio:27/25) and (min-height:541px)');
    const wings = {climb:0,glow:0};
    let lapse = 0, beamed = {x:0,y:0,glow:0};
    const wake = [];
    const trip = {leg:0,star:null,fold:null,age:0,span:1,from:[0,0],at:[0,0],glow:0,nest:70,lent:0,since:0,puff:9};
    const stage = {open:0,noon:1,star:0,tip:null,wick:0,lift:0,came:0,cast:null};

    // The record opens over the globe. The page under it stays where it is, so
    // the shot goes on from the same moment when it is closed.
    const label = record && $('summary',record), leaves = record ? [...record.children].slice(1) : [];
    let hall, read = 0, reading = false, leaving = 0;

    // The light goes along into the record. It leaves the pole of the sphere, keeps to a thread
    // at the side, and goes from there to whatever is still dark: the certificate, the five
    // windows and the sixteen keys. What it has lit stays lit, and it flies home again.
    const lamp = {group:null,rail:null,pool:null,nodes:[],stops:[],wants:[],ride:null,on:false,due:false,met:false,hush:0,pole:1,x:0,y:0,vx:0,vy:0,size:60,stir:0,glow:0,at:0,frame:0,moved:0,wake:[],home:false};
    const middle = (node,fx = .5,fy = .5) => { const box = node.getBoundingClientRect(); return [box.left+fx*box.width,box.top+fy*box.height,box.width]; };
    const swinging = (node,turn,time) => node.animate?.([0,1,-.62,.36,-.18,.07,0].map(v => ({rotate:(v*turn).toFixed(2)+'deg'})),{duration:time,easing:'ease-in-out'});
    function equip() {
        const frame = $('.framed',hall), oath = $('.oath',hall), row = $('.admitted ul',hall), keys = [...hall.querySelectorAll('.keys i')];
        lamp.group = guide.cloneNode(true);
        lamp.group.removeAttribute('style');
        lamp.pool = make('record-pool',hall,'i');
        lamp.rail = make('record-rail',hall,'nav');
        lamp.rail.setAttribute('aria-label','In this record');
        lamp.stops = [['Certified',oath],['Countries',$('.admitted',hall)],['Projects',$('.tested',hall)],['Protection',$('.caps',hall)]].filter(stop => stop[1]);
        lamp.nodes = lamp.stops.map(([name,part]) => {
            const node = make('',lamp.rail,'button');
            node.type = 'button';
            make('',node,'span').textContent = name;
            node.addEventListener('click',() => hall.scrollTo({top:rung(part),behavior:'smooth'}));
            return node;
        });
        hall.append(lamp.group);
                // First it writes the letter that the title begins with.
                const pen = lamp.pen = window.polarisInk?.hand($('.oath h2 .ini',hall));
                if (pen) lamp.wants.push({at:() => pen.spot().map((share,i) => share*(i ? innerHeight : innerWidth)),size:66,pace:6.8,near:16,lit:() => pen.begun,light() {
                    const from = performance.now();
                    pen.begun = true;
                    lamp.ride = {close:true,size:() => 44,spot() {
                        const t = (performance.now()-from)/pen.time;
                        if (t >= 1) { pen.dry(); pen.dried = true; return null; }
                        pen.write(t);
                        return this.at();
                    },at:() => lamp.wants[0].at(),rest() { if (!pen.dried) pen.done(); }};
                }});
                if (frame) lamp.wants.push({at:() => middle(frame,.5,-.13),size:118,pace:4.6,near:26,lit:() => oath.classList.contains('lit'),light() { oath.classList.add('lit'); swinging(frame,1.5,2600); }});
        const lamps = window.polarisLamps;
        if (row && lamps) [...row.children].forEach((bay,i) => lamp.wants.push({at() {
            const [x] = middle(bay), box = row.getBoundingClientRect();
            const drop = bay.getBoundingClientRect().top-box.top;
            return [x,box.top+(drop > 4 ? .9*drop : .68*box.height)];
        },size:96,pace:6.4,near:30,ready:() => lamps.ready,lit:() => lamps.lit(i),light() {
            // Whoever hurries along the wall leaves no window dark behind.
            for (let n = i; n >= 0; n--) if (!lamps.lit(n)) lamps.kindle(n);
        }}));
        keys.forEach((key,i) => lamp.wants.push({at:() => middle(keys[i < 8 ? i : 23-i],.5,.2),size:62,pace:13,near:46,run:true,lit:() => keys[i < 8 ? i : 23-i].classList.contains('struck'),
            ready:() => !!key.offsetParent,light() { const one = keys[i < 8 ? i : 23-i]; one.classList.add('struck'); swinging(one,i%2 ? 4 : -4,1900); }}));
        // It goes through the three drawings itself, one after the other (engravings.js).
        const drawn = window.polarisDrawings;
        drawn?.guide();
        for (const one of drawn?.list || []) lamp.wants.push({at:one.start,get size() { return one.size(); },pace:5.4,near:12,ready:one.ready,lit:() => !one.wanted(),light() { one.begin(); lamp.ride = one; }});
        hall.addEventListener('scroll',() => { lamp.moved = performance.now(); carry(); },{passive:true});
        addEventListener('resize',() => { if (hall.open) carry(); });
        document.addEventListener('plr-lamps',() => { if (hall.open) carry(); });
    }
    // The keys hang above the number of them where the wall is wide enough for them.
    const first = part => { const keys = part.matches('.tested') && $('.keys',hall); return keys && keys.offsetParent && keys.getBoundingClientRect().top < part.getBoundingClientRect().top ? keys : part; };
    // The heading of the wall comes to rest below the way back, on a low screen too.
    const clear = part => part.matches('.admitted') && getComputedStyle($('.five',part)).position !== 'sticky' ? Math.max(0,96-($('h2',part).getBoundingClientRect().top-part.getBoundingClientRect().top)) : 0;
    const rung = part => Math.max(0,Math.min(hall.scrollHeight-hall.clientHeight,first(part).getBoundingClientRect().top+hall.scrollTop-(part.matches('.oath,.admitted') ? 0 : .16*hall.clientHeight)-clear(part)));
    function perched() {
        const tops = lamp.stops.map(([,part]) => rung(part)), y = hall.scrollTop, last = tops.length-1;
        let i = 0;
        while (i < last-1 && y > tops[i+1]) i++;
        const part = clamp((y-tops[i])/Math.max(1,tops[i+1]-tops[i])), near = Math.round(i+part);
        lamp.nodes.forEach((node,n) => { if (n === near) node.setAttribute('aria-current','true'); else node.removeAttribute('aria-current'); });
        // At the end of the record it goes to the thread that leads on, and shows the way.
        const onward = $('.onward a',hall);
        if (onward && y > hall.scrollHeight-hall.clientHeight-.3*innerHeight) {
            const box = onward.getBoundingClientRect(), tip = getComputedStyle(onward,'::after');
            if (box.bottom < .97*innerHeight) return [box.right-parseFloat(tip.right)-.5*parseFloat(tip.width),box.bottom-parseFloat(tip.bottom)-.5*parseFloat(tip.height)];
        }
        const from = middle(lamp.nodes[i]), to = middle(lamp.nodes[i+1]);
        return [mix(from[0],to[0],part),mix(from[1],to[1],part)];
    }
    function carry() { if (!lamp.frame && lamp.group) lamp.frame = requestAnimationFrame(glide); }
    function glide(time) {
        lamp.frame = 0;
        if (!hall.open || document.hidden) { lamp.at = 0; return; }
        const step = lamp.at ? Math.min(.05,Math.max(.001,(time-lamp.at)/1000)) : .016, wide = innerWidth, high = innerHeight;
        lamp.at = time;
        let goal, size = 58, pace = 7, want = null;
        // On its way through a drawing it is where the drawing says, for as long as that can be seen.
        const way = lamp.ride && !lamp.home && lamp.ride.spot();
        if (lamp.ride && !(way && way[0] > 0 && way[0] < wide && way[1] > .03*high && way[1] < .97*high)) { lamp.ride.rest(); lamp.ride = null; }
        if (lamp.ride) { goal = way; size = lamp.ride.size(); pace = 21; }
        else if (lamp.home) { goal = [beamed.x,beamed.y]; size = beamed.size || 70; pace = lamp.on ? 6.2 : 8.5; }
        else {
            // A light that is on its way through the page is not sent off to the side of it.
            want = !lamp.on && hall.classList.contains('risen') && lamp.wants.find(one => {
                if (one.lit() || one.ready && !one.ready()) return false;
                const [x,y] = one.at();
                return x > .04*wide && x < .96*wide && y > .07*high && y < .88*high;
            });
            if (want) { goal = want.at(); size = want.size; pace = want.pace; }
            else goal = perched();
        }
        for (let n = 0; n < 2; n++) {
            const h = step/2;
            lamp.vx += (pace*pace*(goal[0]-lamp.x)-2*pace*lamp.vx)*h;
            lamp.vy += (pace*pace*(goal[1]-lamp.y)-2*pace*lamp.vy)*h;
            lamp.x += lamp.vx*h;
                    lamp.y += lamp.vy*h;
                }
                // A pen is where the ink is.
                if (lamp.ride?.close) {
                    const part = 1-Math.exp(-step*46);
                    lamp.x = mix(lamp.x,goal[0],part);
                    lamp.y = mix(lamp.y,goal[1],part);
                }
        const left = Math.hypot(goal[0]-lamp.x,goal[1]-lamp.y), speed = Math.hypot(lamp.vx,lamp.vy);
        lamp.size += (size-lamp.size)*(1-Math.exp(-step*(lamp.home ? 9 : 5)));
        lamp.glow += ((lamp.met ? 0 : 1)-lamp.glow)*(1-Math.exp(-step*(lamp.met ? 7 : 9)));
        lamp.stir += (clamp(speed/(6*lamp.size))-lamp.stir)*(1-Math.exp(-step*14));
        lamp.wake.unshift([lamp.x,lamp.y]);
        lamp.wake.length = Math.min(lamp.wake.length,9);
        if (want && left < want.near) want.light();
        // The candle takes it over: the flame comes up while the light goes into it.
        if (lamp.due && lamp.home && left < 16) { lamp.due = false; lamp.met = true; trip.puff = 0; }
        const put = (node,x,y,s,turn = 0) => { node.style.transform = 'translate('+x.toFixed(2)+'px,'+y.toFixed(2)+'px) scale('+s.toFixed(4)+') rotate('+turn.toFixed(2)+'deg)'; };
        const parts = lamp.group.children, beat = time/1000, flicker = 1+.035*Math.sin(beat*7.1)+.025*Math.sin(beat*12.7+1);
        lamp.group.style.opacity = lamp.glow.toFixed(3);
        put(parts[8],lamp.x,lamp.y,lamp.size/320*flicker,Math.sin(beat*.6)*3);
        put(parts[7],lamp.x,lamp.y,lamp.size*2.1/320);
        parts[8].style.opacity = parts[7].style.opacity = 1;
        for (let i = 0; i < 7; i++) {
            let rest = (i+1)*(.07+.004*i)*lamp.size, x = lamp.x, y = lamp.y;
            for (let n = 1; n < lamp.wake.length && rest > 0; n++) {
                const run = Math.hypot(lamp.wake[n][0]-x,lamp.wake[n][1]-y), part = Math.min(1,rest/(run || 1));
                x = mix(x,lamp.wake[n][0],part);
                y = mix(y,lamp.wake[n][1],part);
                rest -= run;
            }
            put(parts[i],x,y,lamp.size*(.165-.016*i)/320*8);
            parts[i].style.opacity = (lamp.stir*(.56-.065*i)).toFixed(3);
        }
        lamp.pool.style.transform = 'translate('+lamp.x.toFixed(1)+'px,'+lamp.y.toFixed(1)+'px)';
        if (lamp.on) { if (lamp.met && lamp.glow < .06) { land(); return; } }
        else if (lamp.home && left < 5 && speed < 160) { shut(); label.focus({preventScroll:true}); return; }
        if (window.polarisDrawings) window.polarisDrawings.lamp = window.polarisRoom?.alive ? lamp : null;
        window.polarisRoom?.draw(time,lamp);
        // Something may come into reach later, without the page moving: a picture, a layer that has risen.
        lamp.frame = requestAnimationFrame(glide);
    }
    function shut() {
        clearTimeout(leaving);
        reading = false;
        lamp.home = lamp.due = lamp.met = false;
        lamp.ride?.rest();
        lamp.ride = null;
        hall.classList.remove('risen','onwards');
        root.classList.remove('record-open');
        document.dispatchEvent(new Event('plr-menu'));
        if (hall.open) hall.close();
        lamp.on = false;
    }
    // The record has an address of its own: the browser's way back closes it, like any page.
    const named = hash => /^#(testing|certified|sandboxes|evidence)$/.test(hash);
    const address = hash => { try { history[hash ? 'pushState' : 'replaceState'](history.state,'',hash || location.pathname+location.search); } catch(error) { /* An address is not needed to read it. */ } };
    function leave() {
        if (!reading) return;
        if (named(location.hash)) address('');
        reading = false;
        hall.classList.remove('risen');
        clearTimeout(leaving);
        lamp.home = true;
        carry();
        // It closes when the light is back on the pole. This is for a light that cannot get there.
        leaving = setTimeout(() => { shut(); label.focus({preventScroll:true}); },1500);
    }
    // The last thread of the record leads to the next scene. The page goes there while the record
    // still covers it, and the light flies from the end of the thread to the candle and lights it.
    function pass() {
        if (!reading || !holds[1]) return;
        reading = false;
        lamp.ride?.rest();
        Object.assign(lamp,{ride:null,on:true,due:true,met:false,hush:1});
        try { history.pushState(null,'','#built-for'); } catch(error) { /* An address is not needed to go there. */ }
        const goal = window.pageDust?.place?.(mask) ?? holds[1], asked = performance.now();
        if (window.pageDust?.move) window.pageDust.move(goal);
        else scrollTo({top:goal,behavior:'instant'});
        (function look() {
            if (!lamp.on || !hall.open) return;
            // It waits until the scene has been drawn, but not for long.
            const there = Math.abs(now-when(holds[1])) < .05 && shot.matches('.running,.printed');
            if (!there && performance.now()-asked < 1200) { leaving = setTimeout(look,50); return; }
            const dx = beamed.x-lamp.x, dy = beamed.y-lamp.y, side = dx < 0 ? 1 : -1;
            // It never flies straight: up and over, and down on the wick.
            lamp.vx -= 2.2*side*dy;
            lamp.vy += 2.2*side*dx;
            lamp.home = true;
            hall.classList.add('onwards');
            hall.classList.remove('risen');
            carry();
            leaving = setTimeout(land,2600);
        })();
    }
    function land() {
        shut();
        mask.tabIndex = -1;
        mask.addEventListener('blur',() => mask.removeAttribute('tabindex'),{once:true});
        mask.focus({preventScroll:true});
    }
    function open(part) {
        if (!on || !hall) return false;
        clearTimeout(leaving);
        reading = true;
        lamp.home = lamp.on = lamp.due = lamp.met = false;
        hall.classList.remove('onwards');
        if (!hall.open) {
            window.polarisRoom?.open(hall);
            hall.showModal();
            hall.focus({preventScroll:true});
            hall.scrollTop = 0;
            const seen = guide && +guide.style.opacity > .05 && beamed.x > 0 && beamed.x < innerWidth && beamed.y > 0 && beamed.y < innerHeight;
            Object.assign(lamp,{home:false,at:0,vx:0,vy:0,stir:0,wake:[],x:seen ? beamed.x : .5*innerWidth,y:seen ? beamed.y : -30,size:seen ? beamed.size : 70,glow:seen ? 1 : 0});
            carry();
            // Whoever comes from another scene finds the sphere behind it when the record is closed.
            if (wish < held()-.3 || aim > 2.12) setTimeout(() => {
                if (!hall.open || !holds[0] || lamp.on) return;
                if (window.pageDust?.move) window.pageDust.move(holds[0]);
                else scrollTo({top:holds[0],behavior:'instant'});
            },560);
            root.classList.add('record-open');
            document.dispatchEvent(new Event('plr-menu'));
        }
        // The words come up with the wall, not before it. A slow chip gets a second for that.
        const asked = performance.now(), rise = () => { if (!reading) return; if (window.polarisRoom?.there !== false || performance.now()-asked > 1000) hall.classList.add('risen'); else requestAnimationFrame(rise); };
        requestAnimationFrame(() => requestAnimationFrame(rise));
        const goal = part && document.getElementById(part);
        if (goal && hall.contains(goal) && goal !== leaves[0]) hall.scrollTop = goal.offsetTop-90;
        return true;
    }
    function bind() {
        if (!record || !window.HTMLDialogElement) return;
        if (!on) {
            if (hall) { shut(); if (lamp.pen) { lamp.pen.begun = lamp.pen.dried = true; lamp.pen.done(); } record.append(...leaves); rooms[0].append(record); }
            return;
        }
        // The way into the record stands with the words it belongs to.
        // Painted once and moved as a whole. A line that is painted anew at every place snaps from dot to dot, and that looks like trembling.
        for (const node of [told,list,...lines]) node.style.willChange = 'translate';
        if (record.parentElement !== told) told.append(record);
        if (!hall) {
            hall = make('record-hall carving',globe,'dialog');
            hall.setAttribute('aria-label',label.textContent.trim());
            hall.setAttribute('data-lenis-prevent','');
            // The page itself is what is opened, not its first button.
            hall.tabIndex = -1;
            const back = make('record-back wick',hall,'button');
            back.type = 'button';
            back.textContent = 'Back';
            back.addEventListener('click',leave);
            hall.addEventListener('cancel',event => { event.preventDefault(); leave(); });
            // The browser tells of the closing a little later: by then the record may be open again.
            hall.addEventListener('close',() => { if (reading && !hall.open) shut(); });
            // A link to another scene leaves the record before it travels.
            hall.addEventListener('click',event => {
                const link = event.target.closest?.('a[href^="#"]');
                if (!link || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                shut();
            },true);
            // The wall is begun with the touch, before the tap is over.
            for (const sign of ['pointerenter','pointerdown','focusin']) label.addEventListener(sign,() => { if (on) window.polarisRoom?.open(hall); },{passive:true});
            record.addEventListener('click',event => {
                if (!on || !event.target.closest('summary')) return;
                event.preventDefault();
                event.stopPropagation();
                if (!named(location.hash)) address('#testing');
                open();
            },true);
            // A link to it, from the menu or from the page, goes the same way.
            document.addEventListener('click',event => {
                const link = event.target.closest?.('a[href^="#"]');
                if (!on || !link || !named(link.hash) || event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                event.preventDefault();
                if (location.hash !== link.hash) address(link.hash);
                const go = () => open(link.hash.slice(1));
                // From the menu it goes dark first, as on every other way.
                if (link.closest('#menu') && window.pageDust?.enter) window.pageDust.enter(link,go);
                else setTimeout(go);
            },true);
            addEventListener('popstate',() => { if (hall.open && !named(location.hash)) shut(); });
        }
        record.open = false;
        label.setAttribute('aria-haspopup','dialog');
        hall.append(...leaves);
        if (!lamp.group && guide) equip();
    }

    // A scene that is still being drawn stays dark. Its old photograph takes over
    // only if nothing has come after it was in the window for a while.
    let vouched = false;
    function vouch() {
        if (vouched || !window.IntersectionObserver) return;
        vouched = true;
        const waits = new Map();
        const watch = new IntersectionObserver(seen => seen.forEach(({target,isIntersecting}) => {
            clearTimeout(waits.get(target));
            if (isIntersecting) waits.set(target,setTimeout(() => target.classList.add('printed'),7200));
        }));
        for (const node of [$('#what-we-do'),atlas]) if (node) watch.observe(node);
    }

    function compose(reduce) {
        on = !reduce && root.classList.contains('js') && root.classList.contains('night');
        root.classList.toggle('through',on);
        root.classList.toggle('plain',!on);
        window.polarisStage = on ? stage : undefined;
        bind();
        if (on) { mount(); soar(tower ? ALOFT : 0); vouch(); }
        if (on && !guide) {
            canvas = make('lamp-room',ball,'canvas');
            motes.sheet = make('spark-air',$('main'),'canvas');
            motes.sheet.setAttribute('aria-hidden','true');
            guide = make('guide',$('main'));
            guide.setAttribute('aria-hidden','true');
            for (let i = 0; i < 7; i++) sparks.push(make('spark',guide,'i'));
            make('halo',guide,'i');
            make('north',guide,'i');
            if (hall && !lamp.group) equip();
            gloom.sheet = make('gloom',$('main'));
            gloom.sheet.setAttribute('aria-hidden','true');
            gloom.star = star($('main'),'patient-star');
            // The doors the night began at. The reader decides whether they open.
            gate = make('gate',reader);
            gate.setAttribute('aria-hidden','true');
            reader.prepend(gate);
            walls = make('walls',gate);
            make('beyond',gate);
            panels = [0,1].map(() => { const panel = make('panel',gate); make('oak',panel); return panel; });
            make('seam',gate);
            make('spill',gate);
            doorway = make('porch',gate,'canvas');
            doorway.addEventListener('webglcontextlost',event => { event.preventDefault(); paintDoor = null; gate.classList.remove('built'); gate.plain = false; });
            doorway.addEventListener('webglcontextrestored',() => { doorAsked = null; hang(); });
            puff = make('puff',shot);
            canvas.addEventListener('webglcontextlost',event => { event.preventDefault(); draw = begun = null; ready = false; letter.classList.remove('sealed'); });
            canvas.addEventListener('webglcontextrestored',() => prepare());
        }
        if (on) return;
        soar(0);
        if (aerie.place) { aerie.shown = false; aerie.place.style.visibility = 'hidden'; }
        for (const node of [ceiling,court]) node?.removeAttribute('style');
        for (const name of ['transform','transform-origin','opacity','--risen']) stand?.style.removeProperty(name);
        court?.classList.remove('falling','aloft');
        fall.state = '';
        if (fall.canvas) fall.canvas.style.visibility = 'hidden';
        if (fall.star) fall.star.style.opacity = 0;
        cancelAnimationFrame(frame);
        frame = 0;
        delete stage.landed;
        window.polarisReader?.kindle(false);
        for (const name of ['plain','people','north','door']) window.polarisPen?.(name,null);
        for (const node of [ball,...lines,told,atlas,record,shot,list,...rooms,reader,globe,mask]) for (const name of ['will-change','opacity','translate','transform','scale','transform-origin','--tall','--kept'])
            node.style.removeProperty(name);
        for (const section of [letter,globe,mask,reader]) section.classList.remove('live','coming','away');
        papers[0]?.style.removeProperty('transform');
        leaves_?.forEach(leaf => { leaf.style.visibility = 'hidden'; });
        if (guide) guide.style.opacity = 0;
        calm();
        if (gloom.sheet) { gloom.sheet.style.visibility = 'hidden'; gloom.star.style.opacity = gloom.amount = gloom.glow = 0; }
        unwalk();
        step1 = 0;
    }

    const spread_ = () => { if (canvas.view) resize(canvas,Math.round(view.width*canvas.dots),Math.round(canvas.view.height*canvas.dots)); };
    function prepare() { return begun ||= on ? seal() : null; }
    async function seal() {
        const flower = new Image();
        flower.src = 'cathedral/rose-bloom.webp?v=0f3272b1845f';
        try {
            await window.PolarisGL.arrive(flower);
            await idle();
            // The envelope (build/envelope.py) and the arm in black leather (hand/sim.py, hand/dress.py), laid together by build/armlay.py.
            // They are unpacked beside the page: the chip gets them ready made, one in a picture.
            const fetched = async list => Object.fromEntries(await Promise.all(list.map(async ([name,file,alpha]) => [name,await window.PolarisGL.photograph('cathedral/'+(window.PolarisGL.phone && /^(letter|hand-arm|hand-side)$/.test(file) ? 's/' : '')+file+'.webp?18',undefined,alpha)])));
            const [pictures,body] = await Promise.all([
                fetched([['letter','letter','premultiply'],['relief','letter-relief'],['letterForm','letter-form'],['heap','letter-heap'],['armForm','hand-arm-form']]),
                Promise.all([fetch('cathedral/hand-arm.bin?18').then(answer => answer.ok ? answer.arrayBuffer() : null),fetched([['arm','hand-arm'],['front','hand-side'],['frontForm','hand-side-form']])]).catch(() => [])
            ]);
            // Without its body the arm is drawn as the flat picture that it is made from.
            Object.assign(pictures,body[0] ? {net:body[0],...body[1]} : await fetched([['arm','hand-arm','premultiply'],['over','hand-over']]));
            const cut = {pictures};
            await idle();
            const held = $('.suitor img');
            let palm = null;
            try {
                if (held && window.polarisOffering?.palm) palm = await window.polarisOffering.palm(view.upright ? 3.4 : 4.267);
            } catch (error) { palm = null; }
            await idle();
            const wood = new Image();
            const phone = window.PolarisGL.phone, side = phone ? 512 : 1024;
            wood.src = phone ? 'cathedral/tower/s/boards.webp?23' : 'cathedral/boards.webp';
            await window.PolarisGL.arrive(wood).catch(() => {});
            // Repeating boards have to be a power of two for this kind of canvas.
            const deal = wood.naturalWidth ? document.createElement('canvas') : null;
            if (deal) { deal.width = side; deal.height = 2*side; deal.getContext('2d').drawImage(wood,0,0,side,2*side); }
            await idle();
            draw = await studio(canvas,cut,flower,palm,deal);
            if (deal) deal.width = 0;
            lost = !draw;
            if (palm) palm.canvas.width = 0;
            ready = !!draw;
            if (ready && !canvas.resides) { canvas.resides = true; window.PolarisGL.reside(canvas,{give:() => { if (ready) canvas.width = canvas.height = 1; },take:spread_}); }
            letter.classList.toggle('sealed',ready);
            rouse();
        } catch (error) {
            // Taken away while it was being made: it is made again once the canvas is back.
            if (!begun) return;
            console.warn('Using the still invitation.',error);
            draw = null;
            lost = true;
        }
        // The photograph itself is only for a visitor whose browser cannot draw.
        letter.classList.toggle('printed',lost);
        // A browser that cannot draw the letter will not draw the sphere or the reader either. Their pictures need not wait to be asked for.
        if (lost) for (const node of [atlas,$('.terminal',reader)]) node?.classList.add('printed');
    }

    // Offsets are read without the pins, so a refresh halfway is no different.
    function measure(width, height) {
        if (!on) return;
        view = {width,height,upright:width < height};
        // The masthead is as tall as the camera of the phone makes it.
        const bar = $('header.top');
        if (bar) reader.style.setProperty('--bar',bar.offsetHeight+'px');
        stretch();
        unwalk();
        const {upright} = view;
        const print = upright ? Math.min(2*width,1.06*height) : Math.max(.84*width,Math.min(.94*width,1.62*height));
        scale = print/WIDE;
        spot = upright ? {x:.5*width-.012*print,y:Math.max(.315*height,92+300*scale)} : {x:width-(WIDE-SEAL[0])*scale,y:.5*height-10};
        unit = 124*scale;
        const dots = Math.min(upright ? 2 : 1.6,window.devicePixelRatio || 1);
        // The table goes on under a phone's bars, for the moment when they slide away.
        canvas.view = {width,height:tallest(canvas,height)};
        resize(canvas,Math.round(width*dots),Math.round(canvas.view.height*dots));
        canvas.dots = dots;
        start = letter.offsetTop;
        // A page that the browser holds does not tell where it lies: the strip it glides in does.
        sheets = papers.map(leaf => { const strip = leaf.closest('.glide'), one = strip || leaf; return [one.offsetTop+(strip ? height : 0),one.offsetTop+one.offsetHeight]; });
        ball_ = globe.offsetTop;
        heads = papers.map((paper,i) => { const title = $('h2',paper); let top = 0; for (let node = title; node && node !== paper; node = node.offsetParent) top += node.offsetTop; return sheets[i][0]+top; });
        // Places on a page are measured from the page itself, wherever it is at the moment.
        const on_ = (i,node) => { const own = papers[i].getBoundingClientRect(), box = node?.getBoundingClientRect(); return box?.width ? {x:box.left-own.left,y:box.top-own.top+sheets[i][0],w:box.width,h:box.height} : null; };
        {
            // The light comes along his arm to the rose and does not stop there (parted). A moment later the camera goes after it, to the right, and the letter is begun before the page stands.
            const home = sheets[0][0], run = start-court.offsetTop;
            parted = start-run*(1-.943/1.476);
            slide = [parted+.17*height,home-.08*height];
            const write = Math.max(mix(...slide,.735),heads[0]-.92*height);
            quill = [[write,Math.max(slide[1]+.10*height,write+.25*height)],[heads[1]-.80*height,heads[1]-.44*height]];
        }
        const film = globe.offsetTop+(uncovers()-GLOBE.top)*height;
        inks = papers.map((paper,i) => { const ini = $('h2 .ini',paper), box = on_(i,ini?.querySelector('svg')); paper.classList.toggle('led',!!box && !!aloft && !!chartOf); return box && {ini,...box}; });
        {
            // The title by the globe stands still in the window. Its letter is begun as soon as the paper has left the place, and is done before the light goes on.
            const ini = $('.statement .ini',told), box = ini?.querySelector('svg')?.getBoundingClientRect(), own = rooms[0].getBoundingClientRect(), last = $('.record-book > summary',told)?.getBoundingClientRect();
            inks[2] = aloft && box?.width ? {ini,x:box.left-own.left,y:box.top-own.top,w:box.width,h:box.height,right:(last?.right || box.right)-own.left} : null;
            const from = inks[2] && Math.max(film-.60*height,sheets[0][1]-inks[2].y+.10*height);
            quill[2] = inks[2] ? [from,from+.26*height,film] : null;
        }
        courier.pad = parseFloat(getComputedStyle(papers[0]).paddingRight) || .06*width;
        gate_ = reader.offsetTop;
        tops = {band:pin ? pin.parentElement.offsetTop : 0,court:court.offsetTop};
        extra = rooms.slice(0,2).map(room => Math.max(0,Math.round(room.offsetHeight-height)));
        [globe,mask].forEach((section,i) => section.style.setProperty('--tall',extra[i]+'px'));
        holds = [globe.offsetTop+(held()-GLOBE.top)*height,mask.offsetTop+(MASK.hold-MASK.top)*height,reader.offsetTop+reader.clientTop];
        stay = reader.clientTop;
        // From its place on the browser itself holds a room for a good while. The page gives it over to the browser well inside that stretch and takes it back there:
        // right at its edge a quick hand is ahead of every script, and the words would jump for a picture or two.
        calmly = [globe,mask].map((section,i) => extra[i] ? 0 : Math.max(0,Math.min(.6*height,.5*(section.offsetTop+section.offsetHeight-height-holds[i]))));
        const plate = getComputedStyle(shot), wide = parseFloat(plate.backgroundSize) || width;
        const melt = parseFloat(plate.scrollMarginTop) || 0;
        const k = wide/WIDE, high = melt-731*k;
        flame = {x:width-(WIDE-FLAME[0])*k,y:high+FLAME[1]*k,size:100*k};
        shot.style.transformOrigin = flame.x.toFixed(1)+'px '+flame.y.toFixed(1)+'px';
        survey();
        berthTower(k,high);
        plumb(width,height);
        return {spot,size:247*scale*1.45};
    }
    // Where the doorway stands in the window: the axis of the eye, the middle of
    // the doors, the width of a leaf, the foot of the wall, and the pillar.
    const inside = (node,room) => { let x = 0, y = 0; while (node && node !== room && node !== room.parentElement) { x += node.offsetLeft; y += node.offsetTop; node = node.offsetParent; } return [x,y]; };
    function survey() {
        const [cx,cy] = inside(dish,reader), sun = window.polarisReader?.sun || [.72*dish.offsetWidth,.45*dish.offsetHeight];
        card = {left:cx,top:cy,x:cx+sun[0],y:cy+sun[1],size:dish.offsetWidth};
        // The doors stand in the middle of the window, straight ahead. Upright they are as wide as it allows, and the words lie on the dark floor before them.
        const {width,height} = view, upright = low.matches, side = !upright && height <= 540;
        const lens = .78*Math.max(width,1.2*height), half = upright ? Math.min(.46*width,.24*height) : Math.min(.2*width,.46*height);
        const ox = .5*width, mid = ox, oy = (upright ? .3 : .5)*height, foot = (upright ? .56 : side ? .86 : .82)*height;
        plan = {lens,half,ox,oy,mid,foot,wall:lens/half,near:.45*lens/half};
        const dots = Math.min(1.5,window.devicePixelRatio || 1);
        plan.dots = dots*(window.PolarisGL?.share(dots) || 1);
        // A phone's window grows when its bars slide away. The painting is as high as it can get, and hangs from the top.
        plan.high = tallest(gate,height);
        resize(doorway,Math.round(width*plan.dots),Math.round(plan.high*plan.dots));
        doorDrawn = '';
    }
    // The rows of that scene are told in hundredths of the window. When a phone's bars have come or gone
    // it takes the room there is: this is no resize, and nothing else on the page moves.
    let roomy = 0, settling = 0;
    function stretch() {
        const high = low.matches ? window.polarisView?.h ?? innerHeight : 0;
        if (high === roomy) return;
        roomy = high;
        if (high) reader.style.setProperty('--u',(high/100).toFixed(3)+'px');
        else reader.style.removeProperty('--u');
        if (plan) survey();
    }
    addEventListener('resize',() => { clearTimeout(settling); settling = setTimeout(stretch,140); });
    const spreadDoor = () => { if (plan) { resize(doorway,Math.round(view.width*plan.dots),Math.round(plan.high*plan.dots)); doorDrawn = ''; } };
    function hang() {
        if (!doorway) return Promise.resolve();
        return doorAsked ||= porch(doorway).then(painter => {
            paintDoor = painter;
            doorDrawn = '';
            if (painter) { painter.ready = () => { doorDrawn = ''; rouse(); }; painter.seen = () => gate.classList.contains('near'); }
            gate.classList.toggle('built',!!painter);
            gate.plain = !painter;
            if (painter && plan) survey();
            if (painter && !doorway.resides) { doorway.resides = true; window.PolarisGL.reside(doorway,{give:() => { doorway.width = doorway.height = 1; doorDrawn = ''; },take:() => { spreadDoor(); rouse(); }});
                // The pictures on the doors and behind them, on a phone. While they are away the still doors hang there.
                if (!window.PolarisGL.phone) window.PolarisGL.reside(doorway,{...(window.PolarisGL.slim() ? {near:1.7,far:2.4,ahead:3} : {near:3.6,far:5.4,ahead:4}),there:() => paintDoor?.stock,
                    give:() => { if (paintDoor?.shed()) gate.classList.remove('built'); },
                    take:() => { const painter = paintDoor; painter?.refill().then(whole => { if (!whole || painter !== paintDoor) return; gate.classList.add('built'); doorDrawn = ''; rouse(); }); }}); }
            rouse();
        }).catch(error => { console.warn('Using the still doors.',error); gate.plain = true; });
    }
    // The leaves are heavy. They open with the steps of the visitor. Until then there is only the light in the seam between
    // them, and it climbs with every sign that is lit.
    function heave(step, w) {
        const told = window.polarisReader?.told || 0, to = (name,value,time) => { wings[name] = step ? value+(wings[name]-value)*Math.exp(-step/time) : value; };
        to('climb',told,.3);
        to('glow',told ? .24+.3*told : 0,.26);
        return 1.52*smooth(.03,.35,w);
    }
    // How high the ceiling of the hall is over the eye: higher than the tip of the arch over its doors.
    const roof_ = () => Math.max(plan.oy/plan.lens*plan.wall*1.04,4.72-(plan.foot-plan.oy)/plan.half);
    function whenStill(then) {
        let at = window.scrollY, since = performance.now();
        const look = () => {
            const y = window.scrollY, time = performance.now();
            if (Math.abs(y-at) > .5) { at = y; since = time; }
            if (!document.hidden && time-since > 420) then(); else setTimeout(look,140);
        };
        look();
    }
    function dress(w, turn) {
        const {lens,half,ox,oy,mid,foot,wall,near:left,dots} = plan, m = path ? path.m/half : 0;
        // The light in the room, in towards the wall first and then to the card, and out through the door with the card.
        // The stone gets brighter and darker only as it comes and goes.
        const out = smooth(.08,.44,w)*(left+3.4), berthed = mix(1.4-wall,-left-.14,smooth(.1,.9,berth.t))+Math.sin(Math.PI*Math.min(1,berth.t/.94))**2+out, deep = berthed, far = Math.max(.2,wall+deep-m);
        const {x:side,ox:axis,dy} = path?.real ? path.eye : {x:(ox-mid)/half,ox,dy:0}, high = (foot-oy)/half, tall = high;
        const lamp = [((beamed.x-axis)/lens)*far+side,tall-((beamed.y-oy-dy)/lens)*far,deep,mix(2.5,1.3,stage.dawn)*beamed.glow*(1-smooth(.4,.7,w))];
        const cue = {soft:Math.min(window.PolarisGL.strain(),window.PolarisGL.crisp()),view:{width:view.width,height:plan.high},dots,place:path?.real ? path.place : null,seconds:turn > .02 ? Math.round(seconds*30)/30 : 0,shade:0,
            eye:[axis,oy+dy,lens,m],door:[half,side,tall,turn],laid:[.714/high,.714/high*1304.3*(path?.real ? path.place.stand[2] : Math.max(view.width,1.7768*view.height))/(WIDE*lens),0,2.4],spark:lamp,
            night:[wings.glow,(.3+.35*wings.climb*(1-smooth(.05,.3,w)))*stage.dawn*stage.dawn,0,wings.climb],dawn:[beamed.x,beamed.y,.26*Math.max(view.width,view.height),stage.dawn],hue:[1,.7,.4],crest:roof_()+high};
        const key = JSON.stringify(cue,(name,value) => name === 'air' ? 0 : typeof value === 'number' ? Math.round(value*2000)/2000 : value);
        if (key === doorDrawn) return;
        if (doorway.width < 2) spreadDoor();
        doorDrawn = key;
        paintDoor(cue);
        // As soon as the page rests it is drawn once more, with every dot.
        clearTimeout(dress.sharp);
        if (cue.soft < 1) dress.sharp = setTimeout(() => { doorDrawn = ''; rouse(); },240);
        // When the window is full of it and the doors are shut, somebody makes sure that there is something to see.
        // One dot is proof enough. Only three drawings with nothing at all in them bring the still doors.
        const painter = paintDoor;
        if (painter.sure || painter.asking || w || now < 4.08 || turn > .02) return;
        painter.asking = true;
        // To read a drawing back holds the chip up for a moment. It is asked when the page has lain still for a while, never under way.
        if (!painter.due) { whenStill(() => { painter.asking = false; painter.due = true; doorDrawn = ''; rouse(); }); return; }
        painter.due = false;
        painter.sound().then(full => {
            painter.asking = false;
            if (full) { painter.sure = full > 0 || (painter.dumb = (painter.dumb || 0)+1) > 5; return; }
            painter.empty = (painter.empty || 0)+1;
            if (painter !== paintDoor) return;
            if (painter.empty > 2) {
                painter.sure = true;
                // A chip that had a bad moment gets one more chance, with everything new. Only if that shows nothing either, the still doors come.
                if (!doorway.again && (doorway.again = painter.anew())) return;
                console.warn('Using the still doors: nothing came of the drawing.');
                paintDoor = null; gate.classList.remove('built'); gate.plain = true;
            } else doorDrawn = '';
            rouse();
        });
    }
    // Out through the doors. The page is one long step forward. The leaves swing
    // away and go by on either side. The cloister behind them is the last scene
    // itself, not a copy of it, and comes from the far end of that step to its place.
    const yard = ['.shot','.heaven'].map(name => $('#close > '+name));
    const FAR = .6;
    // The painting has a depth of its own. Its horizon and the feet of its walls say
    // how far everything in it is from the painter, so that the walk outside the
    // doors is built where it is painted: one floor, one horizon, one step.
    // In pixels of the photograph: the horizon, the foot of the lit door, the middle
    // of the great arch, and the foot of the walls: along the gallery on the left,
    // across in front of the doors, and back along the one on the right.
    const LEVEL = 1385, STEP = 1416, AXIS = 957, FEET = [[167,1465],[542,1630],[1372,1630],[1747,1465]];
    // The dusk that lies over the last scene, drawn from its own style sheet. The
    // window is the middle ninth of it. It is drawn once for each size of the window.
    const evenings = new Map();
    function dusk(top) {
        const {width,height} = view, {high} = plan, look = getComputedStyle(yard[0],'::before');
        const key = [width,height,high,top,yard[0].offsetWidth,yard[0].offsetHeight,look.scale,look.backgroundImage].join();
        if (evenings.has(key)) return evenings.get(key);
        const canvas = document.createElement('canvas'), ink = canvas.getContext('2d',{willReadFrequently:true});
        // It has two states, before the doors and behind them. Both are kept, or it would be painted anew with every step across.
        if (evenings.size > 3) evenings.clear();
        evenings.set(key,canvas);
        canvas.width = canvas.height = 384;
        ink.setTransform(128/width,0,0,128/high,128,128);
        const apart = text => { const parts = []; let depth = 0, from = 0; [...text].forEach((c,i) => { depth += c === '(' ? 1 : c === ')' ? -1 : 0; if (c === ',' && !depth) { parts.push(text.slice(from,i).trim()); from = i+1; } }); return [...parts,text.slice(from).trim()]; };
        const size = (text,whole) => [...text.matchAll(/([+-]?)\s*([\d.]+)(%|vw|[sld]?vh|px)/g)].reduce((sum,[,sign,n,unit]) => sum+(sign === '-' ? -n : +n)*(unit === '%' ? whole : unit === 'vw' ? width : unit === 'px' ? 100 : height)/100,0);
        const box = [yard[0].offsetWidth,yard[0].offsetHeight];
        const air = getComputedStyle(yard[0],'::before'), drawn = parseFloat(air.scale) || 1;
        for (const layer of apart(air.backgroundImage).reverse()) {
            const [,kind,inner] = /^(linear|radial)-gradient\((.*)\)$/s.exec(layer) || [];
            if (!kind) continue;
            const stops = apart(inner), way = /rgb|#|transparent/.test(stops[0]) ? '' : stops.shift();
            const across = kind === 'linear' && way === '90deg', whole = kind === 'radial' ? 1 : box[across ? 0 : 1];
            const at = stops.map(stop => { const [color] = /^(rgba?\([^)]*\)|#\w+|transparent)/.exec(stop), rest = stop.slice(color.length).trim(); return [color,rest ? size(rest,whole)/whole : NaN]; });
            at.forEach((stop,i) => {
                if (!isNaN(stop[1])) return;
                if (!i || i === at.length-1) { stop[1] = i ? 1 : 0; return; }
                let j = i; while (j < at.length-1 && isNaN(at[j][1])) j++;
                stop[1] = at[i-1][1]+((isNaN(at[j][1]) ? 1 : at[j][1])-at[i-1][1])/(j-i+1);
            });
            ink.save();
            let paint;
            if (kind === 'radial') {
                const [,a,b,x,y] = /^(\S+)\s+(\S+)\s+at\s+(\S+)\s+(\S+)$/.exec(way) || [,'50%','50%','50%','50%'];
                ink.translate(size(x,box[0]),top+size(y,box[1]));
                ink.scale(size(a,box[0])*drawn,size(b,box[1]));
                paint = ink.createRadialGradient(0,0,0,0,0,1);
            } else paint = across ? ink.createLinearGradient(0,0,box[0],0) : ink.createLinearGradient(0,top,0,top+box[1]);
            for (const [color,where] of at) paint.addColorStop(clamp(where),color === 'transparent' ? 'rgba(0,0,0,0)' : color);
            ink.fillStyle = paint;
            ink.fillRect(...(kind === 'radial' ? [-1,-1,2,2] : [-width,-high,3*width,3*high]));
            ink.restore();
        }
        return canvas;
    }
    // Where all of that stands in front of the doors. The painter stood a little
    // over two leaves beyond them, and as tall as the visitor.
    function settled(door) {
        const {lens,half,ox,mid,foot,oy} = plan, {left,wide} = door, top = door.foot-door.high, k = wide/WIDE;
        const tall = (foot-oy)/half, away = 2.4, all = lens/half+away, level = top+LEVEL*k, court = lens*tall/((STEP-LEVEL)*k);
        // The doors, the great arch and the court lie on one line, and the way leads along it.
        const from = (ox-mid)/half, axis = left+AXIS*k;
        const feet = FEET.map(([u,v]) => [(u-AXIS)*tall/(v-LEVEL),away+lens*tall/((v-LEVEL)*k)]);
        const walls = [0,1,2].map(i => { const [[a,b],[c,d]] = [feet[i],feet[i+1]], n = [b-d,c-a], size = Math.hypot(...n); return [n[0]/size,n[1]/size,(n[0]*a+n[1]*b)/size]; });
        // The open arch, as the card finds it on its way out.
        const t = walls[1][2]-away, bay = {y:(level-top-1205*k)/lens*t,z:walls[1][2],high:650*k/lens*t,wide:500*k/lens*t};
        return {all,level,court,from,axis,bay,stand:[0,away,wide],hang:[axis,level,left,top],walls,air:dusk(door.top)};
    }
    let path = null, step1 = 0;
    // What the way out needs only once is made before anybody stands at the doors: the air of the court and the sky over it.
    async function foresee() {
        window.polarisSky?.prime?.();
        const door = window.polarisGoal?.(), painter = paintDoor;
        if (!door || !painter?.foresee) return;
        await lull();
        if (!on || !plan || path || painter !== paintDoor) return;
        // The air looks as it does once the court stands behind the doors. Nothing of this is ever shown.
        const was = ending.classList.contains('outdoors');
        ending.classList.add('outdoors');
        const {air} = settled(door);
        if (!was) ending.classList.remove('outdoors');
        await painter.foresee(air);
    }
    // How far the page has gone on since the walk began. Counted from there, it is never a picture late.
    function unwalk() {
        path = null;
        yard[0]?.parentElement.classList.remove('beyond');
        for (const node of yard) if (node) node.style.transform = node.style.opacity = '';
    }
    // w: how much of the step is made. door: the lit door over there and the top of
    // that picture, in the window, when it has come to its place.
    function walk(w, door) {
        if (!on || !gate || !yard[0]) return null;
        if (path && path.real !== !!paintDoor) unwalk();
        if (!path) {
            const {left,wide,high,foot} = door, top = foot-high;
            if (paintDoor) {
                const at = settled(door);
                path = {real:true,place:at,all:at.all*plan.half,m:0,s:0,eye:{x:at.from,from:at.from,ox:plan.ox,dy:0}};
                for (const node of yard) node.style.transformOrigin = at.axis.toFixed(1)+'px '+(at.level-door.top).toFixed(1)+'px';
            } else {
                const c = getComputedStyle(gate), mid = parseFloat(c.getPropertyValue('--mid'))/100*view.width;
                const lens = parseFloat(c.perspective) || view.width, half = panels[0].offsetWidth, all = 1.34*(lens+half);
                // From the hall the lit door is seen straight through the gap.
                const ox = (mid-FAR*door.x)/(1-FAR), oy = Math.max(.5*view.height,Math.min(.8*view.height,(view.height+4-FAR*foot)/(1-FAR)));
                path = {real:false,mid,lens,half,all,deep:all/(1-FAR),ox,oy,m:0,s:FAR};
                for (const node of yard) node.style.transformOrigin = ox.toFixed(1)+'px '+(oy-door.top).toFixed(1)+'px';
                Object.assign(walls.style,{left:left+'px',top:top+'px',width:wide+'px',height:high+'px',
                    transformOrigin:(ox-left).toFixed(1)+'px '+(oy-top).toFixed(1)+'px'});
            }
        }
        step1 = w;
        path.m = path.all*smooth(.04,1,w);
        if (path.real) {
            // The visitor steps in front of the doors and then walks straight ahead to where
            // the painter stood, looking up to the sky on the way, and a little to the left,
            // where the words are. The court is far off, so it hardly grows.
            const {place:at,eye} = path, {lens,half,ox,oy} = plan, left = at.court+(path.all-path.m)/half, s = at.court/left;
            eye.x = at.from*(1-smooth(0,.5,w));
            eye.ox = mix(ox,at.axis,smooth(.1,1,w));
            eye.dy = (at.level-oy)*smooth(.28,1,w);
            const tx = eye.ox-at.axis-eye.x*lens/left, ty = eye.dy-(at.level-oy), still = w >= 1;
            // The card goes out through the middle of the arch, no larger than that allows,
            // and only then up to its star. From there on the stones are in front of it.
            path.guide = star => {
                const {bay} = at, zoom = lens/(bay.z+(lens-path.m)/half), long = Math.min(.6*bay.high,.95*bay.wide)*zoom, up = smooth(.76,.965,w), k = long/218;
                return {x:mix(eye.ox-eye.x*zoom-.055*long,star.x,up),y:mix(oy+eye.dy-bay.y*zoom-.23*long,star.y,up),k:k*(star.k/k)**up,at:smooth(.16,.47,w)};
            };
            yard[0].parentElement.classList.toggle('beyond',w >= .5 && w < 1);
            path.s = still ? 1 : s;
            path.ox = still ? at.axis : at.axis+tx/(1-s);
            path.oy = still ? at.level : at.level+ty/(1-s);
            for (const node of yard) set(node,'transform',still ? '' : 'translate('+tx.toFixed(2)+'px,'+ty.toFixed(2)+'px) scale('+s.toFixed(5)+')');
            return path;
        }
        path.s = w < 1 ? (path.deep-path.all)/(path.deep-path.m) : 1;
        // The leaves are passed by the same step, to the side it leads to.
        path.dx = (path.mid-path.ox)*path.m/path.lens;
        path.dy = (.5*view.height-path.oy)*path.m/path.lens;
        for (const node of yard) set(node,'transform',path.s < .9998 ? 'scale('+path.s.toFixed(5)+')' : '');
        return path;
    }
    // Where a link to a scene should stop.
    function place(section) {
        if (!on) return;
        return section === papers[0] ? quill[0][1]+.02*view.height : section === papers[1] ? sheets[1][0] : section === globe ? holds[0] : section === reader ? holds[2]-Math.round(.6*stay) : undefined;
    }
    const when = y => brief(whence(y));
    function whence(y) {
        const {height} = view, [a,b] = sheets, early = 1.35*height;
        if (y < b[0]) {
            // Covered by the first page. A third of a window before its lower edge comes up the globe is drawn again.
            if (y < a[1]-early) return -9;
            const t = GLOBE.top+(y-ball_)/height;
            return Math.max(uncovers(),y <= holds[0] ? t : y <= holds[0]+extra[0] ? held() : Math.min(covers_(),t-extra[0]/height));
        }
        if (y < b[1]-early) return -9;
        // At the doors the time stands still for a while.
        return long(Math.max(DARK,slowed(READER+PASS.more+(y-gate_-clamp(y-gate_,0,stay))/height)));
    }
    // On the pages of paper the light goes along with the reader: out of the scene before, to the first letter of the title,
    // which it writes, down the margin, where no word stands, and into the next scene. Where it changes hands both are at
    // the same place, and there is never a second one.
    const courier = {node:null,goal:null,x:0,y:0,size:0,glow:0,wake:[],time:0,frame:0,pad:0};
    // Where the scenes have it: beside the rose, on the pole, and at the foot of the globe's axis. The hall takes it over at the margin.
    const stops_ = {
        rose:() => trail(Math.min(BLOOM,(beat-1.476)*2.1)),
        star:() => { const p = window.towerCore.light(4.5,chartOf); return {x:p.x,y:p.y,size:1.1*chartOf.unit}; },
        axis:s => { const p = window.towerCore.light(s,chartOf); return {x:p.x,y:p.y,size:1.1*chartOf.unit}; }
    };
    const margin = (at,high = .44) => ({x:.46*courier.pad,y:mix(high,LOW_,at)*view.height,size:view.width < 700 ? 30 : .05*Math.min(view.width,view.height)+14}), LOW_ = .62;
    // From where to where on the page a title is written: while it comes up from the lower edge to the middle of the window.
    const inked = (i,y) => (y-quill[i][0])/(quill[i][1]-quill[i][0]);
    // The seam in the dark before the doors: where the light is on it, from 0 near the floor to 1, where the hall takes it over.
    const seam_ = at => ({x:.5*view.width,y:mix(.80,.30,at)*view.height,size:1.25*margin(0).size});
    // How far the camera has gone to the right, from the courtyard to the first page, and how far that page still has to come. Courtyard and page lie side by side, and nothing between them moves.
    const pan_ = y => view.width*1.16*smooth(...slide,y), aside_ = y => view.width*1.16-pan_(y), stood = (i,at,y) => ({x:at.x+(i ? 0 : aside_(y)),y:at.y-(i ? y : Math.max(y,sheets[0][0]))});
    const cubic = (t,a,b,c,d) => (1-t)**3*a+3*(1-t)**2*t*b+3*(1-t)*t*t*c+t**3*d;
    // The tip of the pen in the window.
    const nib = (i,y) => { const box = inks[i], tip = box && window.polarisInk?.tip?.(box.ini); return tip ? {...(i > 1 ? {x:box.x+tip[0]*box.w,y:box.y+tip[1]*box.h} : stood(i,{x:box.x+tip[0]*box.w,y:box.y+tip[1]*box.h},y)),size:.5*margin(0).size+8,wet:tip[2]} : null; };
    // The light that has flown ahead still shines on the rose and on the hand, from the side where it is, and less the farther it is.
    function shone(at) {
        const dx = courier.x-at.x, dy = courier.y-at.y, far_ = Math.hypot(dx,dy) || 1, k = Math.min(1,.95*at.size/far_);
        return {x:at.x+dx*k,y:at.y+dy*k,left:mix(1,.7,smooth(1,3.4,far_/at.size))};
    }
    function escort(y) {
        const {width,height} = view;
        for (let i = 0; i < 2; i++) {
            const [top,bottom] = sheets[i], first = i ? top-height : parted, film = i ? gate_-.86*height : ball_+(uncovers()-GLOBE.top)*height, last = film+(i ? 0 : .05*height);
            if (y < first || y > last || !aloft || !chartOf) continue;
            const [write,dry] = quill[i], wrote = dry-.1*(dry-write), aside = wrote+.26*height, tee = i ? null : quill[2], home = tee ? tee[0]-.40*height : film-(i ? .72 : .62)*height, pen = nib(i,y),
                // While the first page stands still it goes on from where the letter ends, never back up.
                foot = i || !inks[0] ? .44 : clamp((inks[0].y+1.06*inks[0].h-top)/height,.44,.8), edge = at => margin(smooth(aside,home,at),foot);
            let p, firm = 0;
            if (y < write || !pen) {
                const b = pen || edge(aside);
                if (!i && pen) {
                    // Past the rose and on to the right, ahead of the camera, into the first stroke of the letter: one way, in which it never turns back and never stops. It is told on the wall along which the camera goes.
                    const a = stops_.rose(), u = clamp((y-first)/(write-first)), t = .3*(u-2*u*u+u**3)+3*u*u-2*u**3+.5*(u**3-u*u), x3 = b.x+pan_(y), box = inks[0], run = [.083*box.w,-.072*box.h], k = (width > 700 ? .13 : .2)*width/Math.hypot(...run);
                    p = {x:cubic(t,a.x,a.x+.3*width,x3-run[0]*k,x3)-pan_(y),y:cubic(t,a.y,Math.max(.05*height,a.y-.26*height),b.y-run[1]*k,b.y),size:mix(a.size,b.size,t)};
                    firm = Math.max(1-smooth(0,.12,u),smooth(.8,1,u));
                }
                else {
                    // It lets go slowly and comes down to the title in one bow, below the words of the scene.
                    const a = i ? stops_.star() : stops_.rose(), t = smooth(first,write,y), [x,z] = bend([a.x,a.y],[mix(a.x,b.x,i ? .12 : .5),mix(a.y,b.y,i ? .98 : .7)],[b.x,b.y],t);
                    p = {x,y:z,size:mix(a.size,b.size,smooth(0,.8,t))};
                    firm = Math.max(1-smooth(0,.12,t),smooth(.9,1,t));
                }
            }
            else if (y < wrote) { p = pen; firm = 1; }
            else if (y < aside) {
                const b = edge(aside), t = smooth(wrote,aside,y), [x,z] = bend([pen.x,pen.y],[b.x,pen.y+.06*height],[b.x,b.y],t);
                p = {x,y:z,size:mix(pen.size,b.size,t)};
                firm = 1-smooth(0,.2,t);
            }
            else if (y <= home) p = edge(y);
            else if (i) {
                // Under the last line it goes to the middle of the window and up there, and behind it stands the seam along which the dark will part.
                const a = edge(home), b = seam_(0), turn = film-.36*height, t = smooth(home,turn,y), [x,z] = bend([a.x,a.y],[mix(a.x,b.x,.5),.88*height],[b.x,b.y],t);
                p = y < turn ? {x,y:z,size:mix(a.size,b.size,t)} : seam_(smooth(turn,film,y));
                firm = smooth(.8,1,t);
            }
            else if (tee && y < tee[0]) {
                // Up the margin behind the last lines of the page, and round to where the letter by the globe begins.
                const a = edge(home), b = nib(2,y), box = inks[2], k = .10*width/Math.hypot(.14*box.w,.07*box.h), u = clamp((y-home)/(tee[0]-home)), t = u*u*(1.6-.6*u);
                p = {x:cubic(t,a.x,a.x,b.x+.14*box.w*k,b.x),y:cubic(t,a.y,b.y+.06*height,b.y-.07*box.h*k,b.y),size:mix(a.size,b.size,t)};
                firm = smooth(.8,1,u);
            }
            else if (tee && y < tee[0]+.82*(tee[1]-tee[0])) { p = nib(2,y); firm = 1; }
            else if (tee) {
                // And from its end to the globe: over the title where the globe stands beside it, and round its left side where it stands below.
                const from = tee[0]+.82*(tee[1]-tee[0]), a = nib(2,y), b = stops_.axis(moment(Math.max(uncovers(),GLOBE.top+(y-ball_)/height)-1)), u = clamp((y-from)/(film-from)), t = .6*(u-2*u*u+u**3)+3*u*u-2*u**3+u**3-u*u;
                const [c,d] = inks[2].right < b.x-.1*width ? [[mix(a.x,b.x,.24),.09*height],[mix(a.x,b.x,.80),.09*height]] : [[-.16*width,a.y-.15*height],[0,b.y+.075*height]];
                p = {x:cubic(t,a.x,c[0],d[0],b.x),y:cubic(t,a.y,c[1],d[1],b.y),size:mix(a.size,b.size,smooth(.3,1,t))};
                firm = Math.max(1-smooth(0,.12,u),smooth(.86,1,u));
            }
            else {
                // Under the last line of the page it goes over to the globe.
                const a = edge(home), b = stops_.axis(moment(Math.max(uncovers(),GLOBE.top+(y-ball_)/height)-1)), t = smooth(home,film,y), [x,z] = bend([a.x,a.y],[mix(a.x,b.x,.6),.84*height],[b.x,b.y],t);
                p = {x,y:z,size:mix(a.size,b.size,smooth(.3,1,t))};
                firm = smooth(.86,1,t);
            }
            // The star itself sets out, and goes out up there as it does: there is one light. At the globe it is taken over while it moves.
            return {...p,firm,pen:y >= write && y < wrote ? i+1 : tee && y >= tee[0] && y < tee[0]+.82*(tee[1]-tee[0]) ? 3 : 0,glow:(i ? smooth(first,first+.1*height,y) : 1)*(i ? 1 : 1-smooth(film,last,y))};
        }
        return null;
    }
    function fly(time) {
        courier.frame = 0;
        const {goal} = courier;
        if (!goal || !on) { if (courier.node && courier.glow) { courier.glow = courier.time = 0; courier.wake.length = 0; courier.node.style.opacity = 0; } return; }
        if (!courier.node) { courier.node = guide.cloneNode(true); courier.node.className = 'guide courier'; $('main').append(courier.node); }
        const step = courier.time ? clamp((time-courier.time)/1000,.001,.05) : 0, k = step && courier.glow > .01 ? mix(1-Math.exp(-step*13),1,goal.firm) : 1;
        courier.time = time;
        // Where the page rests in the middle of a letter the pen goes on alone to its end, and the light with it.
        const pen = goal.pen && nib(goal.pen-1,scroll);
        if (pen) Object.assign(goal,pen);
        for (const n of ['x','y','size']) courier[n] += (goal[n]-courier[n])*k;
        courier.glow = goal.glow;
        const {x,y,size,node,wake} = courier, parts = node.children, put = (part,a,b,s) => { part.style.transform = 'translate('+a.toFixed(2)+'px,'+b.toFixed(2)+'px) scale('+s.toFixed(4)+')'; };
        wake.unshift([x,y]);
        wake.length = Math.min(wake.length,9);
        const [ox,oy] = wake[1] || wake[0], stir = step ? clamp(Math.hypot(x-ox,y-oy)/step/(6*size)) : 0;
        node.style.opacity = courier.glow.toFixed(3);
        put(parts[8],x,y,size/320);
        put(parts[7],x,y,size*2.1/320);
        parts[7].style.opacity = parts[8].style.opacity = 1;
        for (let i = 0; i < 7; i++) {
            let left = (i+1)*(.07+.004*i)*size, a = x, b = y;
            for (let n = 1; n < wake.length && left > 0; n++) { const run = Math.hypot(wake[n][0]-a,wake[n][1]-b), part = Math.min(1,left/(run || 1)); a = mix(a,wake[n][0],part); b = mix(b,wake[n][1],part); left -= run; }
            put(parts[i],a,b,size*(.165-.016*i)/320*8);
            parts[i].style.opacity = (stir*(.56-.065*i)).toFixed(3);
        }
        // Where the reader rests it rests, too.
        if (Math.hypot(goal.x-x,goal.y-y) > .25 || stir > .01 || pen && pen.wet > 0 && pen.wet < .9) courier.frame = requestAnimationFrame(fly);
        else courier.time = 0;
    }
    function pose(at, flower, statue, spark) {
        beat = at;
        // Both are told as if the camera had not gone to the side. paint() takes them along.
        rose = flower;
        him = statue;
        wisp = spark || null;
        fall.hand = swap;
        fall.rest = wisp && {x:wisp.x,y:wisp.y,size:.66*unit*(1-.5*wisp.into)};
    }
    function show(y) {
        if (!on) return;
        scroll = y;
        const {height} = view;
        // The first letter of a page is written while its title comes up, by the light itself. The candle burns as long as it can be seen.
        ['plain','people'].forEach((name,i) => window.polarisPen?.(name,0,1,inked(i,y)));
        // The first page: while it is on its way it lies beside the window.
        set(papers[0],'transform',y < slide[1] ? 'translate3d('+aside_(y).toFixed(1)+'px,0,0)' : '');
        candle?.classList.toggle('burning',y > sheets[1][0]-height && y < sheets[1][1]);
        courier.goal = escort(y);
        // In the hall it is there before the page above it has gone up: until then it stays over the paper.
        const film = gate_-.86*height;
        guide?.classList.toggle('over',y > film-.1*height && y < film+.6*height);
        if (aloft && chartOf) {
            if (!leaves_) leaves_ = ['left','right'].map(side => { const leaf = make('parting '+side,$('main')); leaf.setAttribute('aria-hidden','true'); make('',leaf,'i'); return leaf; });
            const open = smooth(film,film+.56*height,y)**1.25, drawn = smooth(film-.36*height,film,y), there = y > sheets[1][1]-1.1*height && open < 1;
            leaves_.forEach((leaf,i) => {
                set(leaf,'visibility',there ? 'visible' : 'hidden');
                if (!there) return;
                set(leaf,'transform','translate3d('+((i ? 104 : -104)*open).toFixed(2)+'%,0,0)');
                // The line is as high as the light has come, and goes out as the leaves go apart.
                set(leaf.firstChild,'transform','scaleY('+(.02+.98*drawn).toFixed(3)+')');
                set(leaf.firstChild,'opacity',(smooth(0,.2,drawn)*(1-smooth(.25,.95,open))).toFixed(3));
            });
        }
        if ((courier.goal || courier.glow) && !courier.frame) fly(document.timeline?.currentTime ?? performance.now());
        wish = y >= start ? whence(y) : beat && y > start-2.4*height ? Math.min(BLOOM,(beat-1.476)*2.1) : -9;
        aim = brief(wish);
        if (fall.u >= 1 && fall.state.startsWith('take')) court.classList.toggle('falling',gripped());
        letter.classList.toggle('live',aim > -1.9 && aim < 0);
        globe.classList.toggle('live',wish > 0 && y < sheets[1][0]);
        globe.classList.toggle('coming',y > sheets[0][0] && y < holds[0]+calmly[0]);
        reader.classList.toggle('coming',y > holds[2]-(.98+PASS.more)*height && y < holds[2]+.6*height);
        // On the way out the step is made first, and then what it leads past is drawn.
        if (path) due = true;
        else draft();
    }
    let due = false, owed = false;
    const swap = there => { if (!on || !guide) return; if (there) { if (wisp) draft(); } else set(guide,'opacity','0'); };
    // Beside the statues the light is there as soon as it has come through the arch.
    const beside = q => !!wisp && q < -2.02 && (!fall.plan || fall.u >= (window.polarisTake?.on ? 1 : .9));
    const awake = () => (aim > -2.2 || beside(aim)) && (aim < 4.8 || stage.lift > 0 && stage.came < 1 || !!path && step1 > 0 && step1 < 1);
    function caught() {
        if (due) { due = false; draft(); }
        else if (owed) paint(document.timeline?.currentTime ?? performance.now());
    }
    function draft() {
        if (awake()) {
            // In the same frame as the statues, never one behind them.
            if (!frame) clock = 0;
            live = true;
            paint(document.timeline?.currentTime ?? performance.now());
        }
        else if (now !== aim) { now = aim; flown = wish; settle(now); }
    }
    const set = (node,name,value) => { if (node.style[name] !== value) node.style[name] = value; };
    const fade = (node,alpha) => { set(node,'opacity',alpha > .999 ? '' : alpha.toFixed(3)); };

    /* ---- every room is ready before anyone can stand in it ---- */
    // While the doors open the rooms are built one after the other, in the order of the page and in small steps, so
    // that nothing on the screen waits for them. Whoever comes to one sooner has it built next.
    const thrift = !!navigator.connection?.saveData, ending = $('#close'), rest = time => new Promise(done => setTimeout(done,time));
    const plates = section => Promise.all([...(section?.querySelectorAll('.shot') || [])].map(plate => window.polarisPlates?.load(plate)));
    const printed = section => [...(section?.querySelectorAll('.shot') || [])].every(plate => plate.matches('.print-failed') || $('.print.exposed',plate));
    const works = [
        // From where on the page the room can be seen, and what it takes.
        {from:() => pin ? tops.band-view.height : 0,run:() => aboard() ? null : plates($('#band'))},
        {from:() => tops.court-1.6*view.height,run:async () => {
            await plates(court);
            await idle();
            const wall = raise(), until = performance.now()+6000;
            let stone;
            // It is not waited for without end, or one lost photograph would keep every later room in the dark.
            while (on && performance.now() < until && !(stone = window.polarisOffering?.early?.() ?? true)) await rest(80);
            await Promise.all([wall,stone]);
            return !!stone;
        }},
        {from:() => start-1.15*view.height,run:() => prepare()},
        {from:() => sheets[0][0]-.5*view.height,run:async () => aloft && await tower.prime() || ground()},
        {from:() => sheets[1][0]-.5*view.height,run:async () => {
            window.polarisCard?.summon();
            await Promise.all([hang(),plates(ending)]);
            await foresee();
        }},
        {from:() => holds[2]+.3*view.height,run:() => window.polarisWord?.prime()}
    ];
    // The tower stands behind the globe's words and in front of the letter's room, and the mask's picture comes up over it.
    // Where it cannot run (no WebGL 2, saved data, files that do not come) a still picture of the same window takes its place.
    const aerie = {shot:false,eased:false,room:0,place:null,glass:null,still:null,stand:null,held:false,clear:0,drift:0,glide:1,face:-1,up:1,ready:false,wide:null,rest:0,at:-1,went:0};
    function mount() {
        if (aerie.place) return;
        aerie.place = make('aerie',globe);
        aerie.place.setAttribute('aria-hidden','true');
        if (!SKY || !window.polarisTower || !window.WebGL2RenderingContext || thrift) return;
        // sizes: how far the heights and the light in its pictures reach (written by the builder of the pictures).
        aerie.glass = make('',aerie.place,'canvas');
        tower = window.polarisTower(aerie.glass,{path:'cathedral/tower/',mark:'?23',sizes:{sillRange:0.15541,airRange:5.91167},given:() => lie});
        window.PolarisGL.reside(aerie.glass,{near:1.5,far:window.PolarisGL.slim() ? 1.3 : 1.8,there:() => tower?.ready ? aerie.glass.width > 1 : undefined,give:() => { if (!aerie.shown) tower?.leave(); },take:() => tower?.wake()});
        if (!window.PolarisGL.phone) window.PolarisGL.reside(aerie.glass,{...(window.PolarisGL.slim() ? {near:1.7,far:2.4,ahead:3} : {near:3.6,far:5.4,ahead:4}),there:() => tower?.stock,give:() => { if (!tower.shown) tower.shed(); },take:() => { fill(); tower.refill(); }});
    }
    // How many windows of scroll the flight has. The styles make the section as much longer.
    function soar(far) {
        aloft = far;
        for (const [name,value] of [['--enter',.77+(aloft ? WRITE : 0)-uncovers()],['--hover',held()-GLOBE.hold],['--reel',covers_()+.05]]) globe.style.setProperty(name,(100*value).toFixed(2));
    }
    // The still picture. Whoever has already come past the flight stays where he is.
    async function ground() {
        if (aloft) {
            const far = aloft*view.height, at = window.scrollY, beyond = at > holds[0]-far ? Math.min(far,at-holds[0]+far) : 0;
            soar(0);
            tower = null;
            aerie.place.textContent = '';
            aerie.stand = null;
            aerie.held = false;
            measure(view.width,view.height);
            if (beyond) window.scrollTo({top:at-beyond,behavior:'instant'});
        }
        if (!aerie.still) {
            const frame = make('',aerie.place,'picture'), tall = make('',frame,'source'), image = make('',frame,'img');
            tall.media = '(max-aspect-ratio: 1/1)';
            tall.srcset = 'cathedral/tower/home-tall.webp?5';
            image.alt = '';
            image.src = 'cathedral/tower/home-wide.webp?5';
            aerie.still = image;
        }
        for (let n = 0; n < 4; n++) try { await aerie.still.decode(); aerie.ready = true; berthStill(); return true; } catch (error) { await rest(600*(n+1)); aerie.still.src = aerie.still.src; }
        return false;
    }
    // Where the tip of the axis is in the still picture, as it fills the window.
    function berthStill() {
        const image = aerie.still;
        if (!image?.naturalWidth) return;
        const wide = image.naturalWidth > image.naturalHeight, [u,v,,x,y] = wide ? [.8447,.2644,.1981,1,.2] : [.7165,.4559,.1453,.5,.3], {width} = view, height = aerie.place.clientHeight || view.height;
        const k = Math.max(width/image.naturalWidth,height/image.naturalHeight), w = k*image.naturalWidth, h = k*image.naturalHeight;
        image.style.objectPosition = 100*x+'% '+100*y+'%';
        aerie.tip = [(width-w)*x+u*w,(height-h)*y+v*h,.086*h*(wide ? 1 : .5)];
    }
    // Until the tower is ready (on a first visit the graphics card needs its time) pictures of it stand in its place: the globe
    // on its sill, the map of the sky, and the globe under the star at home. In each one point has to be where the tower will
    // have it: the tip of the axis, or the pole of the map. [name, moment, then across, down and measure of that point in
    // parts of the picture, for a wide and for an upright window]
    const TIP = [[.8447,.2644,.1981],[.7165,.4559,.1453]], STAND = [['come',.62,...TIP],['map',SKY.whole,[.5,.5,.0063],[.5,.5,.004254]],['home',4.2,...TIP]];
    function fill() {
        if (aerie.stand || !aloft || !tower || tower.ready || view.height < 2) return;
        const upright = +(view.width < view.height);
        aerie.face = -1;
        aerie.stand = STAND.map(([name,s,...at]) => {
            const image = new Image(), one = {image,s,at:at[upright],whole:false,clear:-1};
            image.alt = '';
            image.style.visibility = 'hidden';
            image.src = 'cathedral/tower/'+name+(upright ? '-tall' : '-wide')+'.webp?5';
            aerie.place.insertBefore(image,aerie.glass);
            arrives(one);
            return one;
        });
    }
    // A picture that a busy line drops is asked for again.
    async function arrives(one) {
        for (let n = 1; n < 6 && !one.gone; n++) try { await one.image.decode(); one.whole = true; berthStand(); return; } catch (error) { await rest(350*n); if (!one.gone) one.image.src = one.image.src; }
    }
    function berthStand() {
        if (!aerie.stand || !chartOf) return;
        const W = view.width, H = aerie.place.clientHeight || view.height, {eye,map} = window.skyMap, {project,LAMP} = window.globeWay;
        for (const {image,s,at:[u,v,m],whole} of aerie.stand) {
            if (!whole) continue;
            const w = image.naturalWidth, h = image.naturalHeight; let x, y, unit;
            if (s === SKY.whole) ({x,y,k:unit} = map(s,chartOf,0));
            else { const cam = eye(s,chartOf), at = project(cam,LAMP); [x,y] = at; unit = cam.f/at[2]; }
            const k = Math.max(unit/(m*h),x/(u*w),(W-x)/((1-u)*w),y/(v*h),(H-y)/((1-v)*h));
            image.style.inset = 'auto';
            image.style.left = (x-u*w*k).toFixed(1)+'px';
            image.style.top = (y-v*h*k).toFixed(1)+'px';
            image.style.width = (w*k).toFixed(1)+'px';
            image.style.height = (h*k).toFixed(1)+'px';
        }
    }
    // Only one of them is to be seen at a time. Where the next one belongs, the one that stands goes down into the night,
    // and then the other comes up, by the clock and not by the scroll. True as soon as there is one to show.
    function poseStand(s, step) {
        const all = aerie.stand, want = s < 1.25 ? 0 : s < 3.2 ? 1 : 2;
        if (!all[aerie.face]?.whole) { aerie.face = all[want].whole ? want : all.findIndex(one => one.whole); aerie.up = 1; }
        if (aerie.face < 0) return false;
        if (want !== aerie.face && all[want].whole) { aerie.up -= step/.25; if (aerie.up <= 0) { aerie.up = 0; aerie.face = want; } }
        else aerie.up = Math.min(1,aerie.up+step/.35);
        all.forEach((one,i) => {
            const own = i === aerie.face ? smooth(0,1,aerie.up) : 0;
            if (own !== one.clear) { one.clear = own; one.image.style.visibility = own ? 'inherit' : 'hidden'; one.image.style.opacity = own.toFixed(3); }
        });
        return true;
    }
    function strike() {
        aerie.stand?.forEach(one => { one.gone = true; one.image.remove(); });
        aerie.stand = null;
    }
    // The tower takes over in the very pose of the picture that stood there, and then flies on to where the visitor is.
    const drift = () => aerie.drift*(1-smooth(0,1,aerie.glide));
    // Between these two moments the film has no pictures.
    const sure = s => s > CUT[0] && s < CUT[1] ? CUT[s < 2.4 ? 0 : 1] : s;
    // The window in the mask's picture: the middle of it, the height where its high arch begins, and its width, in the picture's own points.
    let lie = {}, chartOf = null;
    // Until when something of the letter's table can be in the picture, in the tower's own time: a tall window sees it longest. bed() says when hand and letter have really left it (gone).
    const LAID = .86;
    // From the letter's flat picture into the tower's room: the matrix for a moment, the box of the whole table in the letter's measure, how much of
    // the wood is still drawn there (the tower's own has the same boards), and where the light is above the paper.
    function bed(s, lamp, breath) {
        const {eye,DESK} = {...window.skyMap,...window.globeWay}, cam = eye(s,chartOf), {h,z} = chartOf.desk, k = h/cam.f, c = Math.cos(cam.pitch), n = Math.sin(cam.pitch);
        const at = (x,y) => { const X = (x-cam.cx0)*k-cam.eye[0], Y = DESK-cam.eye[1], Z = z+(y-cam.cy0)*k-cam.eye[2], far = Y*n-Z*c; return [cam.cx*far+cam.f*X,cam.cy*far-cam.f*(Y*c+Z*n),far]; };
        const o = at(0,0), a = at(1000,0), b = at(0,1000), scale = 1/h, m = [...a.map((v,i) => (v-o[i])/1000*scale),...b.map((v,i) => (v-o[i])/1000*scale),...o.map(v => v*scale)];
        const px = X => cam.cx0+X/k, py = Z => cam.cy0+(Z-z)/k, [x0,x1,y0,y1] = [px(-3.95),px(2.65),py(1.85),py(7)];
        const {x,y,depth} = window.towerCore.light(s,chartOf,null,null), p = window.globeWay.unproject(cam,x,y,depth);
        lamp.x = (px(p[0])-spot.x)/unit; lamp.y = (py(p[2])-spot.y)/unit; lamp.z = Math.max(.34,(p[1]-DESK)/k/unit); lamp.power = breath;
        const gone = [[-380,-330],[430,-330],[HEAP[0],-20],[-380,40]].every(([u,v]) => { const X = spot.x+u*scale, Y = spot.y+v*scale, far = m[2]*X+m[5]*Y+m[8]; return far < .02 || (m[1]*X+m[4]*Y+m[7])/far > view.height+.1*view.height; });
        return {m,gone,rise:[cam.cx*n/cam.f,(cam.cy*n-cam.f*c)/cam.f,n/cam.f],table:[(x0+x1)/2,(y0+y1)/2,x1-x0,y1-y0],wood:1-smooth(.02,.26,s),moon:smooth(.02,.32,s),look:[0,c,-n]};
    }
    // The same while the eye still hangs straight over the table.
    function over() {
        const cam = chartOf && window.skyMap ? window.skyMap.eye(0,chartOf) : {f:1.3*view.height,cx:view.width/2,cy:view.height/2};
        return [-cam.cx/cam.f,-cam.cy/cam.f,-1/cam.f];
    }
    // Where the words, the seal, the candle and that window are, for the tower.
    function berthTower(k, high) {
        if (!aloft) return berthStill();
        const {width} = view, [tx,ty] = inside(told,rooms[0]);
        lie = {grain:scale,calm:[tx-8,ty-10,tx+told.offsetWidth,ty+told.offsetHeight+10],seal:[spot.x,spot.y],wick:[flame.x,flame.y],
            mask:{k,left:width-WIDE*k,high}};
        chartOf = window.towerLayout(width,aerie.place.clientHeight || view.height,lie);
        berthStand();
        tower.again();
    }
    // The light's way: from the seal to the tip of the axis, up into the sky, home as the star at the pole, and on to the candle.
    // On the axis and in the sky the tower draws it itself.
    function sail(q) {
        const s = sure(moment((q < REST ? q : q > REST ? q+aloft : Math.min(REST+aloft,Math.max(REST,flown)))-1)+drift()), r = window.towerCore.old(s), girth = 1.1*chartOf.unit;
        if (s > 1 && s < SKY.home[1]-.3 && !tower.heaven) return {x:.5*view.width,y:.4*view.height,size:girth,glow:0};
        const at = window.towerCore.light(s,chartOf,tower.heaven,window.skyMap.map(s,chartOf,0)), near = smooth(1,1.36,r), gone = smooth(2.3,2.74,r);
        return {x:at.x,y:at.y,size:mix(mix(.5*unit+1.5*unit*smooth(.8,.98,r),girth,near),2.3*flame.size,gone),
            glow:smooth(.79,.88,r)*(s > 1 && s < SKY.back ? 0 : at.bare ?? 1-Math.max(at.inside || 0,at.star)*lamp.pole)*(1-smooth(2.72,2.9,q))};
    }
    // How much of the photograph of the mask is there: it takes over from the tower's own when both lie in the same place and the focus has come to it.
    const homeward = s => window.globeWay.glide(clamp((s-SKY.back)/.66)), stands = s => smooth(.86,.965,homeward(s));
    function unveil(q) {
        const s = sure(moment(flown-1)+drift()), t = homeward(s);
        mask.classList.toggle('staged',!!aerie.eased);
        set(shot,'transformOrigin',t < 1 ? '0 0' : flame.x.toFixed(1)+'px '+flame.y.toFixed(1)+'px');
        shot.waits = t < .975 && aerie.room < .01;
        shot.style.setProperty('--room',smooth(0,1,aerie.room).toFixed(3));
        fade(shot,Math.max(stands(s),smooth(0,1,aerie.room)*chapel(q))*(1-below(q)));
        if (t > 0 && t < 1) { const [a,b,c,d,e,f,g,h,i] = window.towerCore.carry(s,chartOf).map(v => +v.toPrecision(9)); set(shot,'transform','matrix3d('+[a,b,0,c,d,e,0,f,0,0,1,0,g,h,0,i].join()+')'); }
        else set(shot,'transform','scale('+(1+.05*smooth(3.5,4,q)).toFixed(4)+')');

    }
    function watch(q, step) {
        const {place,glass} = aerie, live = aloft && tower.ready, s = moment(flown-1);
        // One shot with the letter when both canvases are ready before the look lifts. It is settled while the eye still hangs over the letter, or has left the room.
        if (aloft && !live && q > .2) fill();
        // The mask stands in the tower's own room when the tower is there before the eye turns back to it. Whoever came too early for that sees its
        // photograph, and the room comes in behind it as soon as it can.
        if (!live) aerie.eased = false;
        else if (!aerie.eased) { aerie.eased = true; aerie.room = s > SKY.back && chapel(q) > 0 && q < 3.66 ? 1 : 0; }
        else if (aerie.room && step) aerie.room = Math.max(0,aerie.room-step/1.4);
        const posed = !live && !!aerie.stand && poseStand(s,step), there = aloft ? live || posed : aerie.ready;
        const seen = there ? (aloft ? (aerie.shot ? +(q > .985) : smooth(1.4,1.8,q))*(aerie.eased ? 1-below(q) : 1-smooth(2.72,2.90,q)) : smooth(1.06,1.5,q)*(1-smooth(2.24,2.6,q)))*(1-read) : 0;
        if (seen < .004) {
            aerie.held = false;
            aerie.drift = 0;
            if (live && aerie.stand) strike();
            if (aerie.shown) {
                aerie.shown = false;
                place.style.visibility = 'hidden';
                if (tower) { tower.shown = false; clearTimeout(aerie.rest); aerie.rest = setTimeout(function gone() { if (aerie.shown) return; if (window.PolarisGL.settled()) tower?.leave(); else aerie.rest = setTimeout(gone,1500); },matchMedia('(any-hover:hover) and (any-pointer:fine)').matches ? 45000 : 1600); }
            }
            return;
        }
        if (!aerie.shown) { aerie.shown = true; place.style.visibility = 'visible'; clearTimeout(aerie.rest); if (tower) tower.shown = true; }
        set(place,'opacity',seen > .999 ? '' : seen.toFixed(3));
        const gone = below(q) > .999;      // once it is dark, nothing of the room is drawn
        set(place,'visibility',gone ? 'hidden' : 'visible');
        aerie.held = posed;
        if (!aloft) return;
        // The tower comes up over the picture that stood there.
        if (live && aerie.stand && !aerie.clear) { aerie.drift = aerie.room ? 0 : (aerie.stand[aerie.face]?.s ?? s)-s; aerie.glide = 0; aerie.until = aerie.drift > 0 ? s+aerie.drift : 0; }
        // A picture that was ahead of the page waits there until the page has come as far. The camera never goes back for it.
        if (aerie.until) { aerie.drift = Math.max(0,aerie.until-s); aerie.glide = 0; if (!aerie.drift) aerie.until = 0; }
        aerie.clear = !live ? 0 : aerie.stand ? Math.min(1,aerie.clear+step/.7) : 1;
        if (aerie.drift && !aerie.until && !aerie.stand && (aerie.glide += step/Math.min(1.8,.6+1.4*Math.abs(aerie.drift))) >= 1) aerie.drift = 0;
        set(glass,'opacity',aerie.clear === 1 ? '' : smooth(0,1,aerie.clear).toFixed(3));
        if (live && aerie.stand && aerie.clear === 1) strike();
        // What the two pages of paper leave to be seen, and a good piece more: the browser scrolls them ahead of this picture.
        const high = view.height, spare = .28, bare = [clamp((sheets[0][1]-scroll)/high-spare),clamp((sheets[1][0]-scroll)/high+spare)];
        if (scroll !== aerie.at) { aerie.at = scroll; aerie.went = clock; }
        if (!gone && bare[1] > bare[0]) tower.draw(Math.min(sure(s+drift()),SKY.end),step,{going:clock-aerie.went < 260,bare,words:aloft && quill[2] ? Math.round(32*smooth(.1,1,inked(2,scroll)))/32 : 0,pole:lamp.pole*(courier.goal ? 1-courier.goal.glow : 1),finish:window.polarisFinish || 0,candle:Math.round(64*clamp(shot.glimmer ?? 0)*stands(sure(s+drift())))/64});
    }
    // How far the visitor is from the room that a canvas belongs to, in windows. scene.js asks when the browser has none left.
    function away(node) {
        if (!on || view.height < 2) return;
        const gap = (from,to) => Math.max(0,from-scroll,scroll-to)/view.height;
        if (node === fall.canvas) return gap(tops.band,tops.court+.5*view.height);
        if (letter.contains(node)) return gap(start-1.6*view.height,start);
        if (globe.contains(node)) return gap(sheets[0][1]-view.height,sheets[1][0]);
        if (node === doorway || reader.contains(node)) return gap(sheets[1][1]-view.height,holds[2]+view.height);
    }
    let lanes = 0, begin = false, here = -1, pausing = 0;
    // Where the visitor is, or is on the way to.
    function standing() {
        const to = window.pageDust?.destination, y = to ? place(to) ?? to.offsetTop : scroll || window.scrollY;
        here = -1;
        works.forEach((work,i) => { if (y >= work.from()) here = i; });
        return here;
    }
    // Ahead it is two windows, five on a computer. Behind it is more: a room is still in sight long after the place where it began.
    // A phone holds all of them: there they are made one after the other while the visitor still looks at the card, and nothing has to be made on the way.
    const close = way => { const thin = window.PolarisGL?.slim(); if (window.PolarisGL?.phone) return true; return way < (thin ? 2.2 : 5)*view.height && way > -(thin ? 4.6 : 7)*view.height; };
    const unbuilt = work => !!work && !work.state && !(work.later > performance.now());
    function next() {
        standing();
        // While somebody races past nothing is built. It is asked again until the page is calm, or the room they stop in would stay dark.
        const kit = window.PolarisGL;
        if (kit?.hasty()) { clearTimeout(pausing); pausing = setTimeout(conduct,150); return null; }
        // Somebody waits in the dark for this one room. Until it is there the next ones do not take turns with it.
        if (works[here]?.state === 1 && (root.classList.contains('waking') || gloom.since > 0 || aerie.held)) return null;
        const near = [works[here],works[here+1]].find(unbuilt);
        // They do not all lie in the memory at once: a room is built when the visitor comes near it.
        if (!near && kit?.phone && !kit.resting()) { clearTimeout(pausing); pausing = setTimeout(conduct,400); return null; }
        return near || (thrift ? null : works.find(work => unbuilt(work) && close(work.from()-(scroll || window.scrollY))));
    }
    async function lane() {
        lanes++;
        for (let work; on && (work = next());) {
            work.state = 1;
            let done = true;
            try { done = await work.run() !== false; } catch (error) { console.warn('A room keeps its picture.',error); }
            work.state = done ? 2 : 0;
            if (!done) work.later = performance.now()+3000;
        }
        lanes--;
    }
    // One at a time. Only for a visitor who already stands in the dark is a second one begun beside it.
    function conduct() {
        if (!on || !begin || view.height < 2) return;
        if (lanes > 1 || !works.some(unbuilt)) return;
        if (!lanes || standing() >= 0 && unbuilt(works[here])) lane();
    }
    async function fetchAhead() {
        if (thrift || !on) return;
        for (const section of aboard() ? [court,mask,ending] : [$('#band'),court,mask,ending]) await plates(section);
        fill();
        // Then what the rooms are built from, one at a time and behind everything else, so that no room waits for the road.
        for (const file of ['cathedral/door-oak.webp?1','cathedral/door-form.webp?1','cathedral/gate-form.webp?1','cathedral/course.webp','cathedral/slabs.webp','cathedral/hewn.webp','cathedral/cloister-court.webp?5','cathedral/floor-court.webp','cathedral/athena-arm.webp',
            'cathedral/letter.webp?18','cathedral/letter-relief.webp?18','cathedral/hand-arm.webp?18','cathedral/hand-arm-form.webp?18','cathedral/rose-bloom.webp?v=0f3272b1845f','cathedral/hand.webp?v=bf46a51d12ab','cathedral/hand-form.webp?v=dc37b25de731','cathedral/boards.webp']) {
            if (!on) return;
            const picture = new Image();
            picture.fetchPriority = 'low';
            await new Promise(done => { picture.onload = picture.onerror = done; picture.src = file; });
        }
        if (on && aloft && !tower.ready) await tower.ahead();
    }
    document.addEventListener('plr-open',fetchAhead,{once:true});
    document.addEventListener('plr-settled',() => { begin = true; conduct(); },{once:true});
    { let later = 0; addEventListener('scroll',() => { if (!later && !lanes && works.some(unbuilt)) later = setTimeout(() => { later = 0; conduct(); },180); },{passive:true}); }
    // A place typed into the address bar: the browser would go by the page's own measure and end up beside the scene.
    window.addEventListener('hashchange',() => {
        const to = on && document.getElementById(location.hash.slice(1)), y = to ? place(to) : undefined;
        if (y !== undefined && Math.abs(window.scrollY-y) > 2) window.scrollTo({top:y,behavior:'instant'});
    });

    // Until a room is whole there is only the dark in it, and the light that waits. Its words wait too. seen is how
    // much of the room the film shows at this moment, so the dark comes up with it and never before it.
    const gloom = {sheet:null,star:null,amount:0,glow:0,time:0,since:0,at:null};
    const dims = {
        flight:{seen:() => aboard() ? window.polarisTake.seen() : 0,whole:() => window.polarisTake.on},
        court:{seen:() => fall.u === null ? 0 : (aboard() ? smooth(.655,.70,fall.u) : smooth(.02,.16,fall.u))*(1-smooth(-1.2,-1,now)),
            whole:() => court.matches('.printed') || court.matches('.cut') && !!(fall.paint || fall.bare)},
        letter:{seen:() => smooth(-1.1,-.92,now)*(1-smooth(1,1.14,now)),whole:() => ready || lost},
        sphere:{seen:() => pulse(now,1.12,1.3,2.2,2.42),whole:() => aloft ? tower.ready || aerie.held : aerie.ready},
        mask:{seen:() => pulse(now,2.4,2.66,3.44,3.6),whole:() => printed(mask)},
        reader:{seen:() => smooth(3.83,4,now)*(1-smooth(.3,.5,step1)),
            whole:() => (!window.polarisCard || ending.classList.contains('ready')) && (!!paintDoor || !!gate.plain) && printed(ending)},
        yard:{seen:() => smooth(.3,.5,step1),whole:() => printed(ending)}
    };
    const dimmed = name => !!dims[name].dark;
    function veil(time) {
        if (!gloom.sheet || !on) return;
        const step = gloom.time ? Math.min(.1,Math.max(.001,(time-gloom.time)/1000)) : .016, {width,height} = view;
        gloom.time = time;
        let amount = 0, waits = false;
        for (const name in dims) {
            const room = dims[name], seen = clamp(room.seen());
            if (seen < .002 || room.lift === undefined) { room.lift = 1; room.spent = 0; room.dark = false; }
            if (seen < .002) continue;
            // It is not waited for without end: then the photographs stand in (vouch).
            room.dark = !room.whole() && room.spent < 7.3;
            if (room.dark) { room.lift = 0; room.spent += step; waits = true; }
            else if (room.lift < 1) room.lift = Math.min(1,room.lift+step/(room.spent < .3 ? .26 : .85));
            amount = Math.max(amount,seen*(1-smooth(0,1,room.lift)));
        }
        const press = waits || aerie.held;
        if (press) conduct();
        window.PolarisGL?.hurry(press);
        if (amount !== gloom.amount) {
            gloom.amount = amount;
            set(gloom.sheet,'visibility',amount ? 'visible' : 'hidden');
            set(gloom.sheet,'opacity',amount.toFixed(3));
        }
        gloom.since = waits ? gloom.since+step : 0;
        // The light that leads the way is above the dark. Where the film has it inside a room, another one waits here.
        const led = beamed && awake() ? beamed : null, own = led ? clamp(led.glow*alive) : 0;
        const goal = waits && gloom.since > .22 ? amount*(1-own) : 0;
        gloom.glow += (goal-gloom.glow)*(1-Math.exp(-step*(goal > gloom.glow ? 5 : 7)));
        if (gloom.glow < .004 && !goal) { gloom.glow = 0; gloom.at = null; }
        set(gloom.star,'opacity',gloom.glow.toFixed(3));
        if (!gloom.glow) return;
        const to = led ? [led.x,led.y] : [.5*width,.46*height], beat = time/1000, size = .1*Math.min(width,height);
        gloom.at = gloom.at ? gloom.at.map((v,i) => v+(to[i]-v)*(1-Math.exp(-step*3))) : to;
        const [x,y] = [gloom.at[0]+.004*width*Math.sin(beat*.8),gloom.at[1]+.009*height*Math.sin(beat*1.2)];
        const turn = 1+.035*Math.sin(beat*7.1)+.025*Math.sin(beat*12.7+1), parts = gloom.star.children;
        parts[7].style.transform = 'translate('+x.toFixed(2)+'px,'+y.toFixed(2)+'px) scale('+(size/320*turn).toFixed(4)+') rotate('+(3*Math.sin(beat*.6)).toFixed(2)+'deg)';
        parts[6].style.transform = 'translate('+x.toFixed(2)+'px,'+y.toFixed(2)+'px) scale('+(size*2.1/320).toFixed(4)+')';
    }

    // How far the light has come from the candle to the card: a matter of the scroll alone, so that going back shows the
    // same pictures as going on, each with the light where it was. Only a reader that was not ready yet is reached on a clock.
    const berth = {t:0,at:null,own:1,due:false};
    const arrival = () => berth.t;
    // How much of the room with the candle and the mask is there.
    const below = q => smooth(3.42,3.6,q);
    const chapel = q => smooth(aloft ? 2.3 : 2.4,aloft ? 2.8 : 2.74,q)*(1-below(q));
    function steer(q, before, step) {
        const from = berth.t;
        // A light already on its way goes on and waits in the dark where the card will be. It never goes back to the candle for it.
        if (dimmed('reader') && from < .02) berth.own = 0;
        else berth.own = !step || Math.abs(q-before) > .9 ? 1 : Math.min(1,berth.own+step/.7);
        berth.t = q < 1 ? 0 : smooth(DARK,3.98,q)*smooth(0,1,berth.own);
        // The candle catches as the light comes down on the wick, or as soon as the candle can be seen.
        if (from > .05 && berth.t <= .05 && q < before) berth.due = true;
        if (berth.t > .05 || q < 3.3) berth.due = false;
        else if (berth.due && chapel(q) > .35) { berth.due = false; trip.puff = 0; }
    }
    // Where the light is on the screen, how large, and how bright.
    // The middle of the way just before and just after: the scene, the hand and the light move at once, and together they would shake it.
    function trail(q) {
        const wide = q < .56 && !beside(q) ? .085*smooth(-1.99,-1.66,q)*(1-smooth(.34,.55,q)) : 0, one = track(q);
        if (!(wide > .002)) return one;
        let x = 0, y = 0, sum = 0;
        for (let i = 0; i < 9; i++) { const u = (i-4)/4.5, g = (1-u*u)**2, p = i === 4 ? one : track(q+wide*u); x += g*p.x; y += g*p.y; sum += g; }
        return {...one,x:x/sum,y:y/sum};
    }
    function track(q) {
        if (beside(q)) return {x:wisp.x,y:wisp.y,size:.66*unit*(1-.5*wisp.into),glow:(fall.plan ? window.polarisTake?.on ? 1 : smooth(.92,1,fall.u) : smooth(-3.1,-3.08,q))*(1-smooth(.55,1,wisp.into))};
        if (q < .8) {
            const [x,y,,size] = along(q), at = {x:spot.x+x*unit,y:spot.y+y*unit,size:size*1.9*unit,glow:1-smooth(.56,.64,q)};
            if (q > -.84 || !him) return q < -1.02 ? {...at,glow:0} : at;
            // Out of the crack, down to his shoulder and along the arm.
            const t = smooth(-1.86,-1.06,q)*(ARM.length-1), i = Math.min(ARM.length-2,Math.floor(t)), k = t-i;
            const p = n => ARM[Math.max(0,Math.min(ARM.length-1,n))];
            const [u,v] = [0,1].map(n => .5*(2*p(i)[n]+(p(i+1)[n]-p(i-1)[n])*k+(2*p(i-1)[n]-5*p(i)[n]+4*p(i+1)[n]-p(i+2)[n])*k*k+(3*p(i)[n]-p(i-1)[n]-3*p(i+1)[n]+p(i+2)[n])*k*k*k));
            const du = (u-321)*him.scale, dv = (v-527)*him.scale, c = Math.cos(-.2443), s = Math.sin(-.2443);
            const near = smooth(-1.38,-.84,q);
            return {x:mix(him.x+du*c-dv*s,at.x,near),y:mix(him.y+du*s+dv*c,at.y,near),
                size:mix(.5+.45*smooth(-1.9,-1.5,q),size*1.9,near)*unit,glow:smooth(-2.02,-1.8,q)};
        }
        if (aloft && q < 3.4 && chartOf) return sail(q);
        const off = scroll > holds[0] ? Math.max(holds[0]-scroll,-extra[0]) : 0;
        const at = aerie.tip || [.8*view.width,.25*view.height,.05*view.height], pole = [at[0],at[1]], girth = at[2];
        const seal = [spot.x,spot.y], wick = [flame.x,flame.y], {width,height} = view;
        if (q < 2.3) {
            const t = smooth(.8,1.36,q);
            const over = [mix(seal[0],pole[0],.2),Math.min(seal[1],pole[1])-.24*height];
            const [x,y] = bend(seal,over,pole,t);
            const size = mix(.5*unit+1.5*unit*smooth(.8,.98,q),girth,smooth(1,1.36,q))*(1+.9*smooth(2.02,2.3,q));
            return {x,y,size,glow:smooth(.79,.88,q)*(1-stage.star)};
        }
        if (q < 3.2) {
            const t = smooth(2.3,2.74,q);
            const [x,y] = bend(pole,[mix(pole[0],wick[0],.6),Math.min(pole[1],wick[1])-.1*height],wick,t);
            return {x,y,size:mix(1.9*girth,2.3*flame.size,t),glow:1-smooth(2.72,2.9,q)};
        }
        // In the dark before the doors it has come up the seam.
        if (q >= DARK) return {...seam_(1),glow:1};
        // It gathers over the wick before it leaves, and comes to rest there on the way back. The dark is never empty.
        return {x:wick[0],y:wick[1],size:2.3*flame.size,glow:smooth(3.28,3.46,q)};
    }
    function light(q) {
        const base = trail(q), {t} = berth, {width,height} = view;
        if (!t || q < .8) return base;
        const guest = seat;
        if (guest) berth.at = [card.left+guest.x,card.top+guest.y,.44*guest.span];
        const [gx,gy,wide] = berth.at || [card.x,card.y,.17*card.size];
        const [x,y] = bend([base.x,base.y],[mix(base.x,gx,.42),Math.min(base.y,gy)-.05*height],[gx,gy],t);
        const land = mix(base.size,wide,t)*(1+.7*pulse(q,4,4.1,4.11,4.2)), shine = Math.max(base.glow,smooth(0,.05,t));
        // The card is lifted into the night, and the light goes with its sun.
        // There it becomes the star over the door.
        if (stage.cast && stage.lift > 0) {
            const up = smooth(0,.12,stage.lift);
            return {x:mix(x,stage.cast[0],up),y:mix(y,stage.cast[1],up),size:mix(mix(land,.2*Math.min(width,height),smooth(.1,.9,stage.lift)),.1*Math.min(width,height),smooth(0,1,stage.came)),
                glow:1-smooth(.9,1,stage.came),guest:null};
        }
        return {x,y,size:land,glow:shine*(stage.cast ? 1 : 1-smooth(4.5,4.8,q)),guest:t > .98 ? guest : null};
    }

    // The camera between the card and the court. It hangs under the ceiling, tilts down and sinks along a wall,
// until the one arch in that wall goes by overhead and the court stands in the window. The ceiling and the
// court are the two scenes themselves, each turned about the eye as its photograph was taken. Only the wall
// between them is drawn. The light leaves the card and goes ahead, and becomes the lamp at her face.
const pin = $('#band > .band-pin'), ceiling = pin && $('.shot',pin), court = $('#what-we-do');
const fall = {canvas:null,paint:null,asked:null,bare:false,u:null,plan:null,star:null,wake:[],drawn:'',state:'',time:0,seconds:0};
let stand = null;
function plumb(width, height) {
    stand ||= document.querySelector('#what-we-do .offering-view');
  if (!pin || !stand) return;
    if (!fall.canvas) {
        fall.canvas = make('fall',pin,'canvas');
        ceiling.after(fall.canvas);
        fall.canvas.setAttribute('aria-hidden','true');
        fall.canvas.addEventListener('webglcontextlost',event => { event.preventDefault(); fall.paint = null; fall.bare = false; fall.state = ''; });
        fall.canvas.addEventListener('webglcontextrestored',() => { fall.asked = null; raise(); });
        fall.star = make('guide falling-star',pin);
        fall.star.setAttribute('aria-hidden','true');
        for (let i = 0; i < 6; i++) make('spark',fall.star,'i');
        make('halo',fall.star,'i');
        make('north',fall.star,'i');
    }
    rig();
        const high = tallest(fall.canvas,height), side = width > height;
    const lens = .78*Math.max(width,1.2*height), z = lens/(side ? .39*width : .6*width);
    // The ceiling ends where its photograph does, at the lower edge of the window. From there down it is wall.
    const beta = Math.atan((high-.5*height)/lens), up = z/Math.tan(beta), spring = -.1, crown = spring+2.637;
    const bare = Math.min(2.1*Math.atan(.5*height/lens),.84), y = Math.max(.3,crown-z*Math.tan(Math.PI/2-beta-bare));
    const dots = Math.min(1.5,window.devicePixelRatio || 1)*(window.PolarisGL?.share(Math.min(1.5,window.devicePixelRatio || 1)) || 1);
    const pair = $('.cloister-pair',stand), k = pair.offsetWidth/WIDE;
    fall.plan = {width,height,high,lens,z,y,up,top:y+up,spring,star:crown+.92,axis:(side ? .7 : .5)*width,dots,
        face:[pair.offsetLeft+1187*k,pair.offsetTop+304*k]};
    resize(fall.canvas,Math.round(width*dots),Math.round(high*dots));
    fall.drawn = '';
    fall.state = '';
    for (const node of [ceiling,stand]) node.style.transformOrigin = fall.plan.axis.toFixed(1)+'px '+(.5*height).toFixed(1)+'px';
}
// With the flight there is neither a wall to go past nor a photograph of the vault.
const aboard = () => !!window.polarisTake?.wanted && !window.polarisTake.failed;
document.addEventListener('plr-take',() => { if (window.polarisTake?.failed) { fall.bare = false; fall.state = ''; raise(); plates($('#band')); } });
function raise() {
    if (!fall.canvas) { fall.bare = true; return Promise.resolve(); }
    // The court is seen long before the page reaches it, so its pictures are fetched now.
    if (!fall.asked) $('.offering',court)?.classList.add('ready');
    if (aboard()) { fall.bare = true; return Promise.resolve(); }
    return fall.asked ||= beam(fall.canvas).then(painter => { fall.paint = painter; fall.bare = !painter; fall.state = fall.drawn = ''; })
        .catch(error => { console.warn('Going down in the dark.',error); fall.bare = true; });
}
// u is 0 under the ceiling and 1 in the court. sun is where the star of the card is in the window.
// The flight goes under the arch. Behind it hangs the court, as the page has it: seen from below at first, then straight on.
// She has arrived, and the browser holds her there for more than two windows. It gets her well inside that stretch (show) and not at its edge,
// where a quick hand is ahead of every script and she would drop for a picture.
const gripped = () => scroll < tops.court+.5*view.height;
function broughtBy(u, sun, time) {
    fall.u = u;
    if (u > -2.5) conduct();
    const answer = window.polarisTake.descend(u,sun,time,fall.plan,fall.rest), {there,hidden,look,zoom} = answer, state = 'take'+there+hidden, {lens} = fall.plan;
    if (state !== fall.state) {
        const under = fall.state;
        fall.state = state;
        court.classList.toggle('falling',!there || gripped());
        court.classList.toggle('aloft',hidden && !there);
        fall.canvas.style.visibility = 'hidden';
        fall.star.style.opacity = 0;
        ceiling.style.transform = '';
        if (there || hidden) { stand.style.transform = stand.style.opacity = ''; for (const lamp of fall.lamps || []) lamp.style.removeProperty('--kindle'); }
        if (!there && !hidden) fall.lamps = [...court.querySelectorAll('.shot .lamp')];
        pin.parentElement.style.setProperty('--away',there ? 1 : 0);
        fall.hand?.(there);
    }
    if (!there && !hidden) {
        stand.style.transform = 'perspective('+lens.toFixed(1)+'px) translateZ('+lens.toFixed(1)+'px) rotateX('+look.toFixed(5)+'rad) translateZ('+(-lens/zoom).toFixed(2)+'px)';
        // Each value goes to the one thing it is for. Given to the whole court it would have everything in it styled anew for every picture.
        stand.style.opacity = answer.risen > .999 ? '' : answer.risen.toFixed(3);
        for (const lamp of fall.lamps) lamp.style.setProperty('--kindle',answer.kindle.toFixed(2));
    }
    return answer;
}
function descend(u, sun, time) {
    if (!on || !fall.plan) return null;
    if (window.polarisTake?.on) return broughtBy(u,sun,time);
    if (fall.lamps) { stand.style.opacity = ''; for (const lamp of fall.lamps) lamp.style.removeProperty('--kindle'); fall.lamps = null; }
    const {lens,z,y,up,top,spring,star,axis,width,height,high,dots,face} = fall.plan;
    fall.u = u;
    if (u > -2.5) conduct();
    const phase = u >= 1 ? 'there' : u <= 0 ? u > -.12 ? 'lit' : 'above' : 'way';
    const tilt = .5*Math.PI*smooth(0,.82,u), look = .5*Math.PI-tilt, hidden = u <= 0 || look > .98 || !fall.paint && u < .4;
    const answer = {tilt,lens:lens/height,hidden,there:u >= 1};
    const state = phase+hidden;
    if (state !== fall.state) {
        const under = fall.state;
        fall.state = state;
        court.classList.toggle('falling',u < 1);
        court.classList.toggle('aloft',hidden && u < 1);
        fall.canvas.style.visibility = phase === 'way' && fall.paint ? 'visible' : 'hidden';
        if (phase !== 'way') {
            ceiling.style.transform = stand.style.transform = '';
            stand.style.removeProperty('--risen');
            court.style.removeProperty('--kindle');
        }
        // Whoever leaves the way down in one jump finds the ceiling lit, or gone.
        if (phase === 'there' || phase === 'above') pin.parentElement.style.setProperty('--away',phase === 'there' ? 1 : 0);
        if (phase === 'there' || phase === 'above') { fall.star.style.opacity = 0; fall.wake.length = 0; fall.time = 0; }
    }
    if (phase === 'there' || phase === 'above') return answer;
    const step = fall.time ? Math.min(.06,Math.max(.001,(time-fall.time)/1000)) : .016;
    fall.time = time;
    fall.seconds += step;
    const zoom = .93+.07*smooth(.2,.8,u), eye = {y:y*(1-smooth(.1,.88,u)),z:-z+(z+.95)*smooth(.14,1,u)};
    if (phase === 'way') {
        ceiling.style.transform = 'perspective('+lens.toFixed(1)+'px) translateZ('+lens.toFixed(1)+'px) rotateX('+(-tilt).toFixed(5)+'rad) translate3d(0,'+(-(eye.z+z)*lens/up).toFixed(2)+'px,'+(-lens*(top-eye.y)/up).toFixed(2)+'px)';
        
        if (!hidden) stand.style.transform = 'perspective('+lens.toFixed(1)+'px) translateZ('+lens.toFixed(1)+'px) rotateX('+look.toFixed(5)+'rad) translateZ('+(-lens/zoom).toFixed(2)+'px)';
        stand.style.setProperty('--risen',fall.paint ? 1 : smooth(.42,.62,u).toFixed(3));
        court.style.setProperty('--kindle',smooth(.68,.97,u).toFixed(3));
    }
    pin.parentElement.style.setProperty('--away',smooth(.05,.34,u).toFixed(3));
    // The light: on the star of the card, down in front of the wall, through the arch, to her face.
    const from = (typeof sun === 'function' ? sun(answer) : sun) || [.76*width,.5*height], beat = fall.seconds, sway = smooth(.06,.2,u)*(1-smooth(.7,.9,u));
    const spot = [0,1].map(n => mix(mix(mix(from[n],[axis+.015*width,.57*height][n],smooth(.02,.27,u)),[axis-.035*width,.46*height][n],smooth(.27,.56,u)),face[n],smooth(.5,.92,u)));
    spot[0] += sway*.009*width*Math.sin(beat*.9);
    spot[1] += sway*.012*height*Math.sin(beat*1.3+1);
    const v = [(spot[0]-axis)/lens,(.5*height-spot[1])/lens], c = Math.cos(look), s = Math.sin(look), d = [v[0],v[1]*c+s,c-v[1]*s];
    const wall = Math.min(d[2] > .02 ? -eye.z/d[2] : 9,d[1] > .02 ? (top-eye.y)/d[1] : 9,3.4);
    const deep = mix(Math.max(.3,.66*wall),5,smooth(.44,.8,u)), flicker = 1+.035*Math.sin(beat*7.1)+.025*Math.sin(beat*12.7+1);
    const glow = smooth(-.12,.02,u)*(1-smooth(.92,1,u)), size = Math.min(.3*Math.min(width,height),.155*lens/deep)*mix(.7,1,smooth(-.05,.15,u));
    if (phase === 'way' && fall.paint) {
        const cue = {width,height:high,dots,seconds:beat,eye:[0,eye.y,eye.z,lens],aim:[c,s,axis,.5*height],
            spark:[d[0]*deep,eye.y+d[1]*deep,eye.z+d[2]*deep,1.15*glow*flicker*(1+.9*smooth(.04,.18,u)*(1-smooth(.26,.42,u)))],wall:[spring,top,star,smooth(.12,.42,u)],hue:[1,.7,.4]};
        fall.paint(cue);
    }
    const parts = fall.star.children, put = (node,x,y,k,turn = 0) => { node.style.transform = 'translate('+x.toFixed(2)+'px,'+y.toFixed(2)+'px) scale('+k.toFixed(4)+') rotate('+turn.toFixed(2)+'deg)'; };
    fall.star.style.opacity = glow.toFixed(3);
    put(parts[7],spot[0],spot[1],size/320*flicker,Math.sin(beat*.6)*3);
    put(parts[6],spot[0],spot[1],size*2.1/320);
    fall.wake.unshift(spot);
    fall.wake.length = Math.min(fall.wake.length,9);
    const [px,py] = fall.wake[1] || spot, stir = clamp(Math.hypot(spot[0]-px,spot[1]-py)/step/(6*size));
    for (let i = 0; i < 6; i++) {
        let left = (i+1)*(.07+.004*i)*size, [a,b] = spot;
        for (let n = 1; n < fall.wake.length && left > 0; n++) {
            const run = Math.hypot(fall.wake[n][0]-a,fall.wake[n][1]-b), part = Math.min(1,left/(run || 1));
            a = mix(a,fall.wake[n][0],part);
            b = mix(b,fall.wake[n][1],part);
            left -= run;
        }
        put(parts[i],a,b,size*(.165-.016*i)/320*8);
        parts[i].style.opacity = (stir*(.56-.065*i)).toFixed(3);
    }
    return answer;
}

// From the hall to its ceiling, and into the card. The light leaves the card and flies into the rose window. The window
    // takes it, pane after pane, and lights the hall. As the hall goes, the glass melts: first its drawing, then its edge,
    // until it is only light, and that light alone reaches the vault. There it lies on the stone, brighter where the stone
    // is turned to it, washes along the ribs and gathers in the keystone, and is the spark again. Then it comes over the
    // edge of the card and falls into its chip, goes from star to star, and the last star opens the card. It never goes back
    // the way it came. way is how far the page has gone, from the card (0) to the vault (1).
    const hall0 = $('.hero > .shot'), nave = hall0 && $('picture',hall0);
    const ascent = {star:null,low:null,night:null,fire:null,dome:null,haze:null,gild:null,flood:null,ribs:null,wake:[],from:null,warm:0,lift:0,time:0,seconds:0,shown:false,fit:'',done:null};
    // On the photograph of the vault: the rib from the boss above the left window over a small one to the keystone, and
    // from where the light of the window falls on it.
    const RIB = [[554,896],[724,1061],[836.5,1182.5]], FALLS = [640,905], TALL = 1672, HEAD = 731;
    function star(parent, name) {
        const node = make('guide '+name,parent);
        node.setAttribute('aria-hidden','true');
        for (let i = 0; i < 6; i++) make('spark',node,'i').style.opacity = 0;
        make('halo',node,'i');
        make('north',node,'i');
        return node;
    }
    function rig() {
        if (ascent.star || !hall0 || !nave || !pin) return;
        ascent.star = star($('main'),'rising-star');
        // The small picture stands in only until the sharp one is there.
        $('.print',nave)?.decode().then(() => hall0.classList.add('whole'),() => {});
        ascent.fire = make('ascent-fire',hall0);
        ascent.night = make('ascent-night',hall0);
        ascent.dome = make('ascent-night',pin);
        ascent.haze = make('ascent-haze',pin);
        ascent.low = star(pin,'low-star');
        ceiling.after(ascent.dome,ascent.haze,ascent.low);
        ascent.gild = document.createElement('canvas');
        ascent.flood = document.createElement('canvas');
        ascent.gild.className = ascent.flood.className = 'ascent-gild';
    }
    // What of the vault takes a warm light from its keystone: the edges of the ribs and the bosses, not the dark between them.
    function gilded(print) {
        if (ascent.ribs || !print?.complete || !print.naturalWidth) return;
        ascent.ribs = 'asked';
        idle().then(async () => {
            // Unpacked away from the page. All of this is done in small steps, since the visitor may already be on the way.
            const copy = new Image();
            copy.src = print.currentSrc || print.src;
            const photo = await window.PolarisGL.arrive(copy).catch(() => print);
            const w = 1254, h = Math.round(w*(TALL-HEAD)/TALL), sheet = ascent.gild, pen = sheet.getContext('2d',{willReadFrequently:true}), soft = document.createElement('canvas');
            sheet.width = w;
            sheet.height = h;
            pen.imageSmoothingQuality = 'high';
            const whole = photo.naturalWidth/TALL;
            pen.drawImage(photo,0,HEAD*whole,TALL*whole,(TALL-HEAD)*whole,0,0,w,h);
            await idle();
            const near = pen.getImageData(0,0,w,h), d = near.data;
            soft.width = Math.round(w/14);
            soft.height = Math.round(h/14);
            const blur = soft.getContext('2d');
            blur.imageSmoothingQuality = 'high';
            blur.drawImage(sheet,0,0,soft.width,soft.height);
            await idle();
            pen.drawImage(soft,0,0,w,h);
            await idle();
            const far = pen.getImageData(0,0,w,h).data;
            const raw = new Float32Array(w*h);
            await rows(h,y => { for (let i = 4*y*w, to = i+4*w; i < to; i += 4) {
                const own = (d[i]*.4+d[i+1]*.45+d[i+2]*.15)/255, round = (far[i]*.4+far[i+1]*.45+far[i+2]*.15)/255;
                raw[i>>2] = own;
                const lit = clamp((own-round)*7.6+own*.8-.045)*smooth(.055,.17,own);
                d[i] = 255*Math.min(1,lit*1.12);
                d[i+1] = 255*lit*.68;
                d[i+2] = 255*lit*.34;
                d[i+3] = 255;
            } });
            // The same stone in the light that falls on it from the window: the ribs, and fainter the fields between them.
            // What is turned to it is bright, what is turned away stays dark. The relief is read from the photograph.
            const flood = ascent.flood, ink = flood.getContext('2d'), relief = document.createElement('canvas'), low = relief.getContext('2d',{willReadFrequently:true});
            flood.width = relief.width = w;
            flood.height = relief.height = h;
            // Made small and large again, it keeps the shape of the ribs and loses the grain of the stone.
            const less = document.createElement('canvas'), few = less.getContext('2d');
            less.width = Math.round(w/3.5);
            less.height = Math.round(h/3.5);
            few.imageSmoothingQuality = low.imageSmoothingQuality = 'high';
            await idle();
            few.drawImage(photo,0,HEAD*whole,TALL*whole,(TALL-HEAD)*whole,0,0,less.width,less.height);
            await idle();
            low.drawImage(less,0,0,w,h);
            await idle();
            const form = low.getImageData(0,0,w,h).data, lit = ink.createImageData(w,h), o = lit.data, sx = FALLS[0]/TALL*w, sy = (FALLS[1]-HEAD)/TALL*w;
            const high = i => (form[i]*.4+form[i+1]*.45+form[i+2]*.15)/255;
            await rows(h-2,row => { for (let x = 1, y = row+1; x < w-1; x++) {
                const i = 4*(y*w+x), own = raw[i>>2], round = (far[i]*.4+far[i+1]*.45+far[i+2]*.15)/255;
                const dx = sx-x, dy = sy-y, away = Math.hypot(dx,dy,.09*w), gx = high(i+4)-high(i-4), gy = high(i+4*w)-high(i-4*w);
                const turned = clamp(.52-(gx*dx+gy*dy)/away*17,0,1.5);
                const rib = clamp((own-round)*7.6+own*.8-.045)*smooth(.055,.17,own), field = Math.pow(own,.8)*.62;
                const v = rib*(.2+1.25*turned)+field*(.16+.6*turned), hot = 1-smooth(.02*w,.42*w,Math.hypot(dx,dy));
                o[i] = 255*(1-Math.exp(-2.3*v));
                o[i+1] = 255*(1-Math.exp(-v*mix(1.12,1.5,hot)));
                o[i+2] = 255*(1-Math.exp(-v*mix(.46,.78,hot)));
                o[i+3] = 255;
            } });
            ink.putImageData(lit,0,0);
            await idle();
            pen.putImageData(near,0,0);
            ceiling.append(flood,sheet);
            ascent.ribs = 'here';
        });
    }
    function rise(way, marks, time) {
        if (window.polarisTake?.wanted && window.polarisTake.rise(way,marks,time)) return;
        if (!on || !ascent.star) return;
        const hall = window.polarisHall, card = window.polarisCard, {width,height} = view, small = Math.min(width,height), upright = width < height;
        const show = (node,yes) => { const v = yes ? 'visible' : 'hidden'; if (node.style.visibility !== v) node.style.visibility = v; };
        const parts = [ascent.night,ascent.fire,ascent.dome,ascent.haze,ascent.flood];
        // From here on the light belongs to the side it leaves.
        if (card) card.leaving = way > .012 && way < .6;
        // What it takes for the vault is made ready while nothing moves yet.
        if (!ascent.ready && hall?.rose) { ascent.ready = true; idle().then(() => gilded($('.print.exposed',ceiling))); }
        if (!(way > .012 && marks)) {
            if (!ascent.shown) return;
            ascent.shown = false;
            ascent.done = null;
            ascent.wake.length = ascent.time = ascent.warm = ascent.lift = 0;
            ascent.star.style.opacity = ascent.low.style.opacity = 0;
            for (const node of [...parts,ascent.gild]) show(node,false);
            if (hall) Object.assign(hall,{front:0,burn:0,dusk:0,melt:0,torch:null,push:0});
            if (card) card.thread[1] = card.morn[0] = card.morn[1] = card.dawn[0] = card.dawn[1] = card.dawn[2] = card.rim[2] = 0;
            return;
        }
        const step = ascent.time ? Math.min(.06,Math.max(.001,(time-ascent.time)/1000)) : .016;
        ascent.time = time;
        ascent.seconds += step;
        ascent.shown = true;
        const beat = ascent.seconds, print = $('.print.exposed',ceiling);
        if (way > .05) gilded(print);
        // The vault as it hangs in the window at this moment: it breathes a little.
        const own = print && way > .4 ? getComputedStyle(print).transform : 'none', turn = own === 'none' ? [1,0,0,1,0,0] : own.slice(7,-1).split(',').map(Number);
        const wide = print?.offsetWidth || 1, left = print?.offsetLeft || 0, top = print?.offsetTop || 0, swell = 1.08-.08*smooth(.44,.59,way);
        const hinge = [left+.5*wide,top+(print ? parseFloat(getComputedStyle(print).transformOrigin.split(' ')[1]) : .5*wide)];
        const boss = parseFloat(getComputedStyle(ceiling).transformOrigin.split(' ')[0]) || .635*width;
        const onVault = ([x,y]) => {
            const dx = left+x/TALL*wide-hinge[0], dy = top+y/TALL*wide-hinge[1];
            const px = hinge[0]+turn[0]*dx+turn[2]*dy+turn[4], py = hinge[1]+turn[1]*dx+turn[3]*dy+turn[5];
            return [boss+(px-boss)*swell,.6*height+(py-.6*height)*swell];
        };
        // Chip and stars.
        if (card) {
            const run = clamp((way-.9)/.085);
            card.thread[0] = 50*run*(.55+.45*run);
            card.thread[1] = smooth(.892,.906,way)*(1-smooth(1.05,1.2,way));
            card.morn[0] = smooth(.876,.892,way)*(1-.62*smooth(.93,1.01,way))*(1-smooth(1.1,1.28,way));
            card.morn[1] = smooth(.972,1,way)*(1-.5*smooth(1.04,1.16,way))*(1-smooth(1.3,1.6,way));
        }
        const mixed = (a,b,k) => [mix(a[0],b[0],k),mix(a[1],b[1],k)];
        // The light on the ribs. Around the keystone it stays when the way is done.
        const lay = (gild,center,reach,k) => {
            const seen = k > .003 && ascent.ribs === 'here';
            show(gild,seen);
            if (!seen) return;
            const fit = [wide,left,top].join();
            if (fit !== gild.fit) {
                gild.fit = fit;
                gild.style.left = left+'px';
                gild.style.top = top+HEAD/TALL*wide+'px';
                gild.style.width = wide+'px';
                gild.style.transformOrigin = '50% '+(hinge[1]-top-HEAD/TALL*wide).toFixed(1)+'px';
            }
            gild.style.transform = own === 'none' ? '' : own;
            const mask = 'radial-gradient(circle '+(reach*wide).toFixed(1)+'px at '+(center[0]/TALL*wide).toFixed(1)+'px '+((center[1]-HEAD)/TALL*wide).toFixed(1)+'px,#000,#000000c8 20%,#0000006b 48%,#00000024 76%,#0000)';
            if (gild.mask !== mask) { gild.mask = mask; gild.style.maskImage = gild.style.webkitMaskImage = mask; }
            gild.style.opacity = k.toFixed(3);
        };
        if (way > 1.12) {
            lay(ascent.gild,RIB[2],.62,.36);
            for (const node of parts) show(node,false);
            ascent.star.style.opacity = ascent.low.style.opacity = 0;
            ascent.wake.length = 0;
            if (hall) Object.assign(hall,{front:0,burn:0,dusk:0,melt:0,torch:null,push:0});
            return;
        }
        const bay = !!hall?.live && !!hall.at, pane = hall?.at || [.5*width,.25*height,.15*height];
        const flicker = 1+.035*Math.sin(beat*7.1)+.025*Math.sin(beat*12.7+1);
        // Up from the card and away into the depth of the hall, to the middle of the window.
        // It is born from what is printed on the side that is up: the great sun, or the small star on the back. There it
        // warms and grows first, and only then does it lift off. Once it is on its way, a card that is turned
        // no longer moves it. Of a mark that has turned away nothing shines through the card.
        const live = marks.start || marks.sun, [,,seen = 1,great = 1] = live;
        // The first notch of a wheel leaves it there, glowing. It has a little time of its own for that, so that it leaves from its mark even where the page jumps: a key, a flick.
        const nearly = (now,to,rate) => Math.abs(to-now) < .002 || way >= .3 ? to : now+(to-now)*(1-Math.exp(-step*rate));
        ascent.warm = nearly(ascent.warm,smooth(.012,.045,way),13);
        ascent.lift = nearly(ascent.lift,smooth(.1,.2,way)*smooth(.35,.8,ascent.warm),10);
        const out = ascent.lift;
        if (!(out > 0)) ascent.from = null;
        else ascent.from ||= [live[0],live[1]];
        const from = ascent.from ? mixed(live,ascent.from,smooth(0,.3,out)) : [live[0],live[1]];
        // Where the light of the window falls on the vault. From there it goes to the keystone.
        const key = onVault(RIB[2]), falls = onVault(FALLS), near = [mix(pane[0],falls[0],.6),mix(pane[1],Math.max(falls[1],.08*height),.6)];
        const gather = smooth(.585,.74,way), center = way < .52 ? mixed(pane,near,smooth(.44,.52,way)) : mixed(near,key,gather);
        // Behind the card up to its edge, and over it down into the chip.
        const brim = marks.brim || marks.sun, chip = marks.chip || marks.sun, over = smooth(.765,.838,way), down = clamp((way-.838)/.046);
        let spot, size, glow, behind = 0;
        if (way < .3) {
            const deep = out*out*(3-2*out);
            spot = bend(from,[mix(from[0],pane[0],.38),Math.min(from[1],pane[1])-.13*height],pane,out);
            size = small*mix(mix(great ? .13 : .04,.21,.4*ascent.warm+.6*smooth(0,.12,out)),.075,deep);
            size *= 1+1.6*pulse(way,.185,.2,.205,.235);
            glow = ascent.warm*(1-smooth(.205,.24,way))*mix(seen,1,smooth(.12,.4,out));
        } else if (way < .6) { spot = pane; size = glow = 0; }
        else if (way < .765) {
            // In the keystone all of it comes together.
            spot = key;
            size = small*mix(.05,.2,smooth(.67,.735,way))*(1+.75*pulse(way,.72,.745,.75,.79));
            glow = smooth(.675,.735,way);
            behind = 1;
        } else if (way < .838) {
            spot = bend(key,[mix(key[0],brim[0],.75),mix(key[1],brim[1],.35)],brim,over);
            size = small*mix(.2,.17,over)*(1+.75*pulse(way,.72,.745,.75,.79));
            glow = 1;
            behind = 1-smooth(.822,.838,way);
        } else if (way < .93) {
            spot = [mix(brim[0],chip[0],down*down),mix(brim[1],chip[1],down*down)];
            size = small*mix(.17,.1,down);
            glow = 1-smooth(.878,.9,way);
        } else {
            spot = marks.sun;
            size = small*.2;
            glow = pulse(way,.975,1.003,1.01,1.07);
        }
        const calm = way > .3 && way < .6 || way > .9 ? 0 : air(way)*(way < .3 ? smooth(0,.25,out) : 1);
        spot = [spot[0]+calm*.004*width*Math.sin(beat*.9),spot[1]+calm*.006*height*Math.sin(beat*1.3+1)];
        const [x,y] = spot;
        // The hall. Its own drawing takes the light where it can. Without it a plain dark with a hole in it has to do.
        const inside = way < .58, dusk = smooth(.03,.17,way), full = smooth(.24,.37,way)*(1-smooth(.46,.6,way)), melt = smooth(.385,.475,way);
        if (card) [1.25,.52,.2].forEach((v,i) => { card.dawn[i] = v*full*flicker; });
        // While it passes behind the card, its glow runs round the edge: from below, up the left side, to where it comes over.
        if (card) {
            const [first,seen_] = window.polarisTake?.on ? [.692,.705] : [.754,.764], run = 101*smooth(first,.84,way);
            card.rim[0] = run < 31 ? -12-run : run < 85 ? -42.8 : run-127.8;
            card.rim[1] = run < 31 ? -27 : Math.min(27,run-58);
            card.rim[2] = pulse(way,first-.004,seen_,.828,.846)*flicker;
        }
        if (hall) Object.assign(hall,inside ? {dusk,front:1.4*clamp((way-.2)/.17),burn:smooth(.2,.225,way)*(.94+.06*flicker),melt,push:smooth(.02,.5,way),
            torch:glow > 0 && way < .3 ? [x,y,mix(620,3720,Math.pow(out,1.7)),1.5*glow*flicker] : null} : {front:0,burn:0,dusk:0,melt:0,torch:null,push:0});
        show(ascent.night,inside && !bay);
        show(ascent.fire,inside && !bay);
        if (inside && !bay) {
            const reach = small*1.1, lit = way < .3 ? glow : 0, warm = smooth(.2,.36,way);
            ascent.night.style.opacity = dusk.toFixed(3);
            ascent.night.style.background = 'radial-gradient(circle '+(reach*(1+warm)).toFixed(1)+'px at '+(warm ? pane : spot).slice(0,2).map(v => v.toFixed(1)+'px').join(' ')+',#06070b00,#06070b2e 20%,#06070b8c 44%,#06070bdb 70%,#06070b)';
            ascent.fire.style.opacity = (Math.max(lit,warm)*dusk*flicker).toFixed(3);
            ascent.fire.style.background = 'radial-gradient(circle '+(.7*reach).toFixed(1)+'px at '+(warm ? pane : spot).slice(0,2).map(v => v.toFixed(1)+'px').join(' ')+',#d9b48a66,#c4976a4d 18%,#8a623f2b 46%,#0000)';
        }
        // What is left of the window in the air: a glow with no edge, that goes as the stone takes it up.
        const haze = smooth(.44,.49,way)*(1-smooth(.5,.62,way)), wide2 = pane[2]*mix(5.2,9,smooth(.46,.62,way));
        show(ascent.haze,haze > .003);
        if (haze > .003) {
            ascent.haze.style.opacity = (haze*flicker).toFixed(3);
            ascent.haze.style.transform = 'translate('+center[0].toFixed(1)+'px,'+center[1].toFixed(1)+'px) scale('+(wide2/256).toFixed(4)+')';
        }
        // The same place on the photograph as in the window.
        const offVault = ([x,y]) => {
            const px = boss+(x-boss)/swell-hinge[0]-turn[4], py = .6*height+(y-.6*height)/swell-hinge[1]-turn[5], det = turn[0]*turn[3]-turn[1]*turn[2];
            return [((turn[3]*px-turn[2]*py)/det+hinge[0]-left)/wide*TALL,((turn[0]*py-turn[1]*px)/det+hinge[1]-top)/wide*TALL];
        };
        // On the stone it spreads from where it falls, along every rib, draws together towards the keystone, and goes out
        // again from there.
        const fallen = offVault(center);
        lay(ascent.flood,fallen,mix(mix(.12,.5,smooth(.46,.585,way)),.13,smooth(.6,.745,way)),smooth(.45,.53,way)*(1-smooth(.715,.775,way)));
        const spread = smooth(.735,.95,way);
        lay(ascent.gild,RIB[2],mix(.1,.62,spread),smooth(.69,.75,way)*mix(.95,.36,smooth(.86,1.1,way)));
        const found = smooth(.46,.82,way), hidden = way < .4 || found >= 1;
        show(ascent.dome,!hidden);
        if (!hidden) {
            const reach = Math.hypot(width,height)*mix(.8,2.6,found*found), [cx,cy] = center;
            ascent.dome.style.opacity = (1-smooth(.68,.82,way)).toFixed(3);
            ascent.dome.style.background = 'radial-gradient(circle '+reach.toFixed(1)+'px at '+cx.toFixed(1)+'px '+cy.toFixed(1)+'px,#06070b00,#06070b3b 26%,#06070ba8 52%,#06070be8 76%,#06070b)';
        }
        // The light itself, in front of the card or behind it.
        ascent.star.style.opacity = (glow*(1-behind)).toFixed(3);
        ascent.low.style.opacity = (glow*behind).toFixed(3);
        if (!(glow > 0)) { ascent.wake.length = 0; return; }
        ascent.wake.unshift(spot);
        ascent.wake.length = Math.min(ascent.wake.length,9);
        const [px,py] = ascent.wake[1] || spot, stir = clamp(Math.hypot(x-px,y-py)/step/(6*size));
        const put = (node,x,y,k,turn = 0) => { node.style.transform = 'translate('+x.toFixed(2)+'px,'+y.toFixed(2)+'px) scale('+k.toFixed(4)+') rotate('+turn.toFixed(2)+'deg)'; };
        for (const [node,seen] of [[ascent.star,behind < 1],[ascent.low,behind > 0]]) {
            if (!seen) continue;
            const parts = node.children;
            put(parts[7],x,y,size/320*flicker,Math.sin(beat*.6)*3);
            put(parts[6],x,y,size*2.1/320);
            for (let i = 0; i < 6; i++) {
                let left = (i+1)*(.07+.004*i)*size, [a,b] = spot;
                for (let n = 1; n < ascent.wake.length && left > 0; n++) {
                    const run = Math.hypot(ascent.wake[n][0]-a,ascent.wake[n][1]-b), part = Math.min(1,left/(run || 1));
                    a = mix(a,ascent.wake[n][0],part);
                    b = mix(b,ascent.wake[n][1],part);
                    left -= run;
                }
                put(parts[i],a,b,size*(.165-.016*i)/320*8);
                parts[i].style.opacity = (stir*(.56-.065*i)).toFixed(3);
            }
        }
    }
    // How freely it hangs in the air: not at all where it starts, arrives, or goes along the stone.
    function air(way) { return pulse(way,.04,.09,.14,.19)+pulse(way,.78,.8,.82,.838); }

    function settle(q) {
        lines.forEach((line,i) => {
            const [a,b,c,d] = [[-.42,-.14,.13,.27],[.27,.42,.65,.77],aloft ? [.74,.83,.94,1.03] : view.upright ? [.75,.85,1.01,1.11] : [.75,.85,1.02,1.12]][i] || [9,9,9,9];
            // The first two begin with a letter that is written: they stand from its first stroke on.
            const inked = i < 2 && !!window.polarisPen?.(['invited','proof'][i],a-.02,b+.02,dimmed('letter') ? -9 : q);
            fade(line,inked ? (q > a-.02 ? 1-smooth(c,d,q) : 0) : pulse(q,a,b,c,d));
            set(line,'translate','0 '+((inked ? 0 : (1-smooth(a,b,q))*22)-smooth(c,d,q)*22).toFixed(3)+'px');
        });
        // One room at a time: the letter is out before the first ring takes the light.
        stage.open = clamp((q-1.1)/.48);
        stage.noon = 1-smooth(2.05,2.42,q);
        // While the light is in the record there is none on the pole.
        stage.star = pulse(q,1.6,1.74,1.96,2.04)*lamp.pole;
        // Over the tower the words come when the star is home, and go before the eye steps back into the room.
        const [w0,w1,w2,w3] = aloft ? [far(SKY.words)+.86,far(SKY.words)+1.12,far(SKY.back)+.8,far(SKY.back)+1.04] : [1.4,1.62,1.98,2.18], t = aloft ? flown : q;
        // The light has written their first letter before it went into the globe. Without that they come when the star is home.
        const tee = aloft && quill[2] ? inked(2,scroll) : null, said = tee === null ? pulse(t,w0,w1,w2,w3) : smooth(.5,1,tee)*(1-smooth(w2,w3,t));
        const north = tee === null ? !!window.polarisPen?.('north',w0-.04,w1+.04,dimmed('sphere') ? -9 : t) : !!window.polarisPen?.('north',0,1,dimmed('sphere') ? -9 : tee);
        fade(told,(north ? ((tee === null ? t > w0-.04 : tee > 0) ? 1-smooth(w2,w3,t) : 0) : said)*(1-read));
        // Upright the globe stands right behind the lines under the title until the eye goes back from it. They wait for that.
        const back = tee === null || !view.upright ? 1 : smooth(quill[2][2]+.05*view.height,quill[2][2]+.20*view.height,scroll), gloss = $('.gloss',told);
        fade(record,tee === null ? smooth(w0+.1,w0+.26,t) : view.upright ? back : smooth(.9,1.5,tee));
        if (gloss) fade(gloss,back);
        set(told,'translate','0 '+((north ? 0 : (1-smooth(w0,w1,t))*26)-smooth(w2,w3,t)*26).toFixed(3)+'px');
        globe.classList.toggle('away',said < .5);
        // Whoever rests at these words may go into the record next: its wall is built in that quiet moment.
        if (said > .99 && !hall?.begun && hall && window.PolarisGL?.resting?.()) { hall.begun = true; window.PolarisGL.quietly(() => { if (on) window.polarisRoom?.open(hall); }); }
        const den = chapel(q);
        if (aloft && aerie.eased) unveil(q);
        else {
            fade(shot,den);
            if (aloft) { mask.classList.remove('staged'); shot.waits = false; set(shot,'transformOrigin',flame.x.toFixed(1)+'px '+flame.y.toFixed(1)+'px'); }
        }
        // Once the light is home the candle burns, wherever the page has stopped.
        // The flame sinks while the light gathers over it. Both ways it is a matter of the scroll alone.
        stage.wick = pulse(q,2.7,2.94,3.26,3.52);
        if (!(aloft && aerie.eased)) set(shot,'transform','scale('+(1+.12*(1-smooth(2.3,3,q))+.05*smooth(3.5,4,q)).toFixed(4)+')');
        const choice = pulse(q,2.8,3.02,3.36,3.52)*(1-lamp.hush);
        const bare = !!window.polarisPen?.('mask',2.76,3.06,dimmed('mask') ? -9 : q);
        fade(list,bare ? (q > 2.76 ? 1-smooth(3.36,3.52,q) : 0)*(1-lamp.hush) : choice);
        set(list,'translate','0 '+((bare ? 0 : (1-smooth(2.8,3.02,q))*26)-smooth(3.36,3.52,q)*26+26*lamp.hush).toFixed(3)+'px');
        mask.classList.toggle('away',choice < .5);
        const door = smooth(3.83,4.08,q);
        // The room with the mask is gone before anything of this one shows. The spark crosses the dark between them alone,
        // then it comes along the wall and shows the stone it goes by.
        // The room follows out of the dark. The card hangs there from the start, a dark shape until the light is on it, and the words come last.
        const ahead = !!paintDoor && !!plan, wall = ahead ? smooth(3.61,3.85,q) : door;
        stage.dawn = ahead ? smooth(3.84,4.12,q) : 1;
        reader.style.opacity = wall > .999 ? '' : wall.toFixed(3);
        // How much of the words is there. bp.js fades them, in one layer, and takes them away again with the first steps.
        stage.words = ahead && door < .999 ? door : 1;
        window.polarisPen?.('door',3.86,4.07,dimmed('reader') ? -9 : q);
        reader.classList.toggle('away',door < .5);
        // They stand in the dark behind the card, and it goes out through them.
        const w = step1, m = path ? path.m : 0, gone = !!path && m > path.lens+path.half, close = q > DARK && !(path && (path.real ? w >= 1 : path.s > .985));
        // The card is drawn a little before anything can be seen of the room. The court behind the doors stays away until they open.
        stage.hung = stage.shut = q > DARK;
        if (q > 1.4 && !gate.classList.contains('hung')) { gate.classList.add('hung'); conduct(); }
        gate.classList.toggle('near',close);
        if (paintDoor) {
            gate.style.setProperty('--light',(1-smooth(.02,.22,w)).toFixed(3));
            const turn = heave(lapse,w), over = !!path && w >= 1;
            set(doorway,'visibility',over ? 'hidden' : '');
            if (close && !over) dress(w,turn);
            set(walls,'visibility','hidden');
            return;
        }
        set(walls,'clipPath','');
        set(walls,'visibility','');
        if (!close) return;
        const swing = smooth(.02,.46,w);
        panels.forEach(panel => set(panel,'visibility',gone ? 'hidden' : ''));
        if (!gone) panels.forEach((panel,i) => set(panel,'transform',w && path ? 'translate3d('+path.dx.toFixed(1)+'px,'+path.dy.toFixed(1)+'px,'+m.toFixed(1)+'px) rotateY('+((i ? -86 : 86)*swing).toFixed(2)+'deg)' : ''));
        gate.classList.toggle('wide',swing > .004);
        gate.style.setProperty('--light',(1-smooth(.02,.26,w)).toFixed(3));
        if (path) {
            set(walls,'transform','scale('+path.s.toFixed(5)+')');
            fade(walls,1-smooth(.8,.98,path.s));
        }
    }

    // There is only one light. A row that opens calls it over from the candle and
    // the next one calls it on. When the page moves on, the row folds shut and the
    // light goes home on its own clock, wherever the page stops. If the page is
    // already further, it puts the candle out and catches up with its own path.
    function perch(q, step) {
        const base = light(q), wick = [flame.x,flame.y-.12*flame.size], {width,height} = view;
        let star = q > 2.9 && q < 3.5 && berth.t < .04 && $('details[open]:not([data-closing]) > summary > .kindle',list) || null;
        // Where the open row makes the room taller than the screen, folding it would
        // push the words back down. There it folds once they are out of sight.
        const fold = node => { const row = node.closest('details'); if (row.open && !row.hasAttribute('data-closing')) node.parentElement.click(); };
        if (trip.fold && (q > 3.6 || q < 2.7 || !trip.leg && Math.abs(q-trip.since) < .03)) { fold(trip.fold); trip.fold = null; }
        if (star && star !== trip.fold) trip.fold = null;
        if (trip.fold || trip.leg === 1 && trip.age > .8 && Math.abs(q-trip.since) > .05) star = null;
        const go = (leg,span,from) => { trip.leg = leg; trip.span = span; trip.from = from; trip.age = 0; };
        if (star && star !== trip.star) {
            if (!trip.leg) trip.puff = trip.glow = 0;
            go(1,trip.leg === 1 ? .46 : .62,trip.leg ? trip.at : wick);
            trip.star = star;
        }
        else if (!star && trip.leg === 1) {
            if (extra[1]) trip.fold = trip.star; else fold(trip.star);
            trip.star = null;
            go(2,.56,trip.at);
        }
        const done = trip.age >= trip.span;
        if (trip.leg === 2 && (done || q > 3.8 || q < 2.6)) {
            if (done) trip.puff = 0;
            if (base.glow > .02) go(3,.5,trip.at); else trip.leg = 0;
        }
        else if (trip.leg === 3 && done) trip.leg = 0;
        trip.lent += ((trip.leg === 1 || trip.leg === 2 ? 1 : 0)-trip.lent)*(1-Math.exp(-step*6));
        if (!trip.leg) return null;
        trip.age += step;
        if (trip.leg === 1 && trip.age < .8) trip.since = q;
        // It never flies straight: over the top, or round the side of a climb.
        const over = (a,b) => {
            const leap = Math.hypot(b[0]-a[0],b[1]-a[1]), edge = Math.max(a[0],b[0]);
            if (Math.abs(b[0]-a[0]) > .3*leap) return [mix(a[0],b[0],.5),Math.min(a[1],b[1])-.12*height];
            // A narrow window has little room beside the stars. It takes what there is and never cuts across the words.
            return [edge+Math.min(.55*leap,1.5*Math.max(0,width-10-edge)),mix(a[1],b[1],.5)];
        };
        const k = clamp(trip.age/trip.span), t = k*k*(3-2*k), rise = Math.sin(Math.PI*t);
        if (trip.leg === 3) {
            trip.at = [mix(trip.from[0],base.x,t),mix(trip.from[1],base.y,t)];
            return {x:trip.at[0],y:trip.at[1],size:mix(.8*flame.size,base.size,t),glow:mix(1,base.glow,t),guest:null};
        }
        const box = star?.getBoundingClientRect(), goal = box ? [box.left+.5*box.width,box.top+.5*box.height] : wick;
        if (box) trip.nest = 1.75*box.width;
        trip.at = bend(trip.from,over(trip.from,goal),goal,t);
        trip.glow = star ? Math.max(trip.glow,smooth(0,.14,k)) : base.glow > .02 ? 1 : 1-smooth(.9,1,t);
        return {x:trip.at[0],y:trip.at[1],glow:trip.glow,guest:null,
            size:star ? trip.nest*(1+.8*rise) : mix(trip.nest,.8*flame.size,t)*(1+.7*rise)};
    }

    // The air in the light: the finest dust over the desk, embers over the burning seal. Beside the statues the dark is clear. All of it
    // hangs in the room by itself and is seen only where the light is, so a flight leaves a trail that goes out again.
    const motes = {sheet:null,ink:null,reach:0,fall:0,side:0,pull:[0,0],last:null,shown:false,stamps:null,luck:Float32Array.from({length:4100},(_,i) => chance(i,7))};
    // One canvas is enough: a square round the light.
    const LAYERS = [{cell:15,many:.40,pace:.5,along:.1,size:[.42,.34],power:1.25},{cell:29,many:.34,pace:.85,along:.26,size:[.62,.50],power:1.1}];
    function calm() { if (motes.shown) { motes.shown = false; motes.sheet.style.visibility = 'hidden'; } motes.last = null; }
    function stamps() {
        return [['255,226,178','255,178,96'],['236,243,255','176,202,246']].flatMap(([core,rim]) => [0,1].map(soft => {
            const small = document.createElement('canvas'), pen = small.getContext('2d'), n = small.width = small.height = 32, glow = pen.createRadialGradient(16,16,0,16,16,16);
            for (const [at,alpha,tone] of soft ? [[0,.62,core],[.6,.5,core],[.84,.2,rim],[1,0,rim]] : [[0,1,core],[.2,.86,core],[.48,.2,rim],[1,0,rim]]) glow.addColorStop(at,'rgba('+tone+','+alpha+')');
            pen.fillStyle = glow;
            pen.fillRect(0,0,n,n);
            return small;
        }));
    }
    function breathe(q, x, y, step, glow) {
        const cold = 1-smooth(-1.12,-.88,q), heat = pulse(q,.52,.66,.84,1.02), here = q < 2 ? heat*(1-smooth(1.1,1.4,q)) :
            q < 3.6 ? pulse(q,2.62,2.92,3.34,3.46)*Math.max(glow,stage.wick || 0) : .75*pulse(q,3.98,4.12,4.3,4.6)*glow;
        if (!(here > .01) || hall?.open || path || !motes.sheet) { calm(); return; }
        const {width,height} = view, reach = Math.round(Math.min(390,.31*Math.sqrt(width*height))), dots = Math.min(devicePixelRatio || 1,width < 700 ? 2 : 1.5), {luck,sheet,pull} = motes;
        if (motes.reach !== reach || sheet.width !== Math.round(2*reach*dots)) {
            motes.reach = reach;
            sheet.width = sheet.height = Math.round(2*reach*dots);
            sheet.style.width = sheet.style.height = 2*reach+'px';
            motes.ink = sheet.getContext('2d');
        }
        const ink = motes.ink, [warm,warmSoft,cool,coolSoft] = motes.stamps ||= stamps();
        motes.fall += step*(30*cold-4.5*(1-cold)-44*heat);
        motes.side += step*(3+7*cold);
        // What flies by takes the air along a little, and the air comes to rest behind it.
        const last = motes.last, ran = last && step && Math.hypot(x-last[0],y-last[1]) < .3*width ? [(x-last[0])/step,(y-last[1])/step] : [0,0], ease = 1-Math.exp(-step*6), most = .13*reach;
        for (const i of [0,1]) pull[i] += (Math.max(-most,Math.min(most,ran[i]*.055))-pull[i])*ease;
        motes.last = [x,y];
        ink.setTransform(dots,0,0,dots,(reach-x)*dots,(reach-y)*dots);
        ink.globalCompositeOperation = 'source-over';
        ink.clearRect(x-reach,y-reach,2*reach,2*reach);
        ink.globalCompositeOperation = 'lighter';
        const scale = width < 700 ? .84 : 1;
        LAYERS.forEach(({cell,many,pace,along,size,power,soft},n) => {
            const wide = cell*scale, ox = motes.side*pace, oy = motes.fall*pace-scroll*along, i1 = Math.floor((x+reach-ox)/wide), j1 = Math.floor((y+reach-oy)/wide)+1;
            for (let j = Math.floor((y-reach-oy)/wide)-1; j <= j1; j++) for (let i = Math.floor((x-reach-ox)/wide)-1; i <= i1; i++) {
                const at = (Math.imul(i,374761393)^Math.imul(j,668265263)^Math.imul(n+1,1274126177)), key = ((at^at>>>13)>>>3)&4095, a = luck[key];
                if (a > many) continue;
                const b = luck[key+1], c = luck[key+2], d = luck[key+3], turn = seconds*(.4+.8*c)+40*b;
                let px = (i+b)*wide+ox+.12*wide*Math.sin(turn), py = (j+c)*wide+oy+.07*wide*Math.cos(turn*.8);
                const far = Math.hypot(px-x,py-y)/reach;
                if (far >= .62) continue;
                const near = 1-far, took = Math.exp(-6*far*far), gleam = Math.abs(Math.sin(seconds*(.5+1.3*d)+60*c));
                px += pull[0]*took; py += pull[1]*took;
                // Dust shows itself when it turns. A flake is seen all the time.
                const lit = here*power*(1-smooth(.12,.62,far))*1.4/(1+22*far*far)*mix(.22+.78*gleam*gleam*gleam,.72+.28*gleam,cold), r = (size[0]+size[1]*d)*scale;
                if (lit < .012) continue;
                const pale = cold*smooth(.1,.7,far);
                if (pale < .98) { ink.globalAlpha = Math.min(1,lit*(1-pale)); ink.drawImage(soft ? warmSoft : warm,px-r,py-r,2*r,2*r); }
                if (pale > .02) { ink.globalAlpha = Math.min(1,lit*pale); ink.drawImage(soft ? coolSoft : cool,px-r,py-r,2*r,2*r); }
            }
        });
        sheet.style.transform = 'translate('+(x-reach).toFixed(2)+'px,'+(y-reach).toFixed(2)+'px)';
        if (!motes.shown) { motes.shown = true; sheet.style.visibility = 'visible'; }
    }

    // While the page moves, show() paints. This keeps the flame alive between.
    function tick(time) {
        frame = 0;
        if (!live) { paint(time); return; }
        // The page has moved until now. Should it have stopped, caught() still paints this frame.
        live = false;
        owed = true;
        frame = requestAnimationFrame(tick);
    }
    function paint(time) {
        cancelAnimationFrame(frame);
        frame = 0;
        if (!on || document.hidden) { clock = 0; return; }
        // Nothing has passed only at the very first frame. There everything is set to its place at once.
        const step = lapse = clock ? Math.max(1e-4,Math.min(.06,(time-clock)/1000)) : 0;
        owed = false;
        clock = time;
        seconds += step;
        const before = now;
        flown = Math.abs(wish-flown) > .9 || !step || wish < 0 ? wish : wish+(flown-wish)*Math.exp(-step/.05);
        if (Math.abs(wish-flown) < .0004) flown = wish;
        const q = now = brief(flown);
        rush += (clamp(Math.abs(q-before)/Math.max(step,.008)*.9)-rush)*(1-Math.exp(-step/.14));
        read += ((reading ? 1 : 0)-read)*(1-Math.exp(-step*5.2));
        if (read < .002 && !reading) read = 0;
        lamp.pole += ((hall?.open ? 0 : 1)-lamp.pole)*(1-Math.exp(-step*(hall?.open ? 24 : 8)));
        steer(q,before,step);
        const errand = perch(q,step);
        settle(q);
        watch(q,step);
        // Nothing answers before the light is on the card.
        const landed = q > 4.04 && arrival(q) > .985 && !dimmed('reader');
        if (landed !== stage.landed) { stage.landed = landed; window.polarisReader?.kindle(landed); }
        if (trip.leg === 2) stage.wick = 1;
        stage.wick *= 1-.52*trip.lent;
        // It stays dark until the light from the record is there, and the words come with the flame.
        if (lamp.due) stage.wick = 0;
        else if (lamp.hush) lamp.hush = lamp.hush < .004 ? 0 : lamp.hush*Math.exp(-step*3.4);
        // Once it has landed the light goes from sign to sign, on a clock of its own.
        // It moves as one with what carries it. Only where it changes hands it glides across.
        const told = q > 3.4 && aim < 5.4 ? window.polarisReader?.spark(time) : null, keep = Math.exp(-step*(seat?.far ? 9 : 20));
        if (told) {
            const leap = seat && Math.hypot(...told.on.map((v,i) => v-seat.on[i])) > 12;
            const [dx,dy] = !seat ? [0,0] : leap ? [seat.x-told.x,seat.y-told.y] : [seat.off[0]*keep,seat.off[1]*keep];
            seat = {...told,off:[dx,dy],x:told.x+dx,y:told.y+dy,far:(leap || !!seat?.far) && Math.hypot(dx,dy) > 3};
        } else seat = null;
        set(guide,'translate','');
        const beam = beamed = errand || light(q), {x,y,guest} = beam, led = guest || errand || beside(q) || berth.t > .002 && berth.t < .985;
        const life = guest ? guest.glow : 1;
        alive = guest ? alive+(life-alive)*(1-Math.exp(-step*(life < alive ? 16 : 4.5))) : 1;
        const run = guest && guest.ran > 0 && !guest.flare ? 1 : 0;
        haste += (run-haste)*(1-Math.exp(-step*9));
        const size = beam.size*(1-.42*haste)*(1+1.35*(guest?.flare || 0)), glow = beam.glow*alive*(courier.goal ? 0 : 1);
        wake.unshift([x,y]);
        wake.length = Math.min(wake.length,8);
        const [ox,oy] = wake[1] || wake[0];
        stir += ((led ? clamp(Math.hypot(x-ox,y-oy)/Math.max(step,.008)/(5*size)) : 0)-stir)*(1-Math.exp(-step*16));
        const flicker = 1+.035*Math.sin(seconds*7.1)+.025*Math.sin(seconds*12.7+1), breath = 1+.4*(flicker-1);
        const lit = glow > .004;
        set(guide,'opacity',lit && !hall?.open ? glow.toFixed(3) : '0');
        breathe(q,x,y,step,glow);
        if (lit) {
            const halo = guide.children[7], north = guide.children[8];
            const put = (node,px,py,s,turn) => { node.style.transform = 'translate('+px.toFixed(2)+'px,'+py.toFixed(2)+'px) scale('+s.toFixed(4)+')'+(turn ? ' rotate('+turn.toFixed(2)+'deg)' : ''); };
            put(north,x,y,size/320*flicker,Math.sin(seconds*.6)*3);
            put(halo,x,y,size*2.1/320*(1+.05*Math.sin(seconds*2.3)));
            sparks.forEach((spark,i) => {
                const swing = Math.sin(seconds*3+i*2.1)*size*.02*(i+1);
                if (stir > .02) {
                    // Set close behind each other along the way it came, so the
                    // tail is one stroke at any speed.
                    let left = (i+1)*(.07+.004*i)*size, px = x, py = y;
                    for (let n = 1; n < wake.length && left > 0; n++) {
                        const run = Math.hypot(wake[n][0]-px,wake[n][1]-py), part = Math.min(1,left/(run || 1));
                        px = mix(px,wake[n][0],part);
                        py = mix(py,wake[n][1],part);
                        left -= run;
                    }
                    put(spark,px+swing*.12,py+swing*.1,size*(.165-.016*i)/320*8);
                    spark.style.opacity = (stir*(.56-.065*i)).toFixed(3);
                    return;
                }
                if (errand) { spark.style.opacity = 0; return; }
                const past = light(q-Math.sign(q-before || 1)*(.008+.0125*i));
                put(spark,past.x+swing,past.y+swing*.6+i*i*size*.004,size*(.15-.015*i)/320*8);
                spark.style.opacity = (past.glow*rush*(.8-.1*i)).toFixed(3);
            });
        }
        if (trip.puff < 1) {
            trip.puff += step;
            const burst = smooth(0,.09,trip.puff)*(1-smooth(.14,.95,trip.puff));
            set(puff,'transform','translate('+flame.x.toFixed(1)+'px,'+flame.y.toFixed(1)+'px) scale('+(flame.size/100*(1+.5*burst)).toFixed(3)+')');
            set(puff,'opacity',burst.toFixed(3));
        }
        const ahead = aloft ? moment(flown-1) : 0, shot = aloft && aerie.shot;
        if (ready && q > -1.9 && (shot ? ahead < LAID : q < 1.46)) {
            const [,,height] = along(Math.max(-1.36,q)), dusk = 1;
            const sink = shot || aloft ? 0 : smooth(.76,1.36,q), front = 1+.45*(1-smooth(-.98,-.44,q));      // the eye has come to rest before the spark lights the boards: a table does not move
            const gone_ = pan_(scroll), held_ = rose && {...rose,x:rose.x-gone_}, from = held_ && courier.goal ? shone(held_) : {x,y}, lamp = {x:(from.x-spot.x)/unit,y:(from.y-spot.y)/unit,z:q < .8 ? height : .34+1.6*(q-.8),power:(from.left || 1)*(q < .8 ? 1 : 1-(aloft ? smooth(1.02,1.4,q) : smooth(.84,1.08,q)))*breath};
            const lay = shot && q > .8 ? bed(ahead,lamp,breath) : null;
            const power = lamp.power*smooth(-1.8,-1.4,q)*mix(1.75,1.5,smooth(-.6,0,q))*(1-.35*smooth(.55,.66,q));
            const flower = held_ && dusk > .004 ? {...held_,own:1-smooth(-1.12,-.88,q),veil:held_.alpha*dusk} : null;
            const hand = him && {...him,x:him.x-gone_,own:1-.36*smooth(.74,1,beat),veil:smooth(.6,.655,beat)};
            if (canvas.width < 2) spread_();
            draw({
                rose:flower,
                hand,
                lamp:[lamp.x,lamp.y,lamp.z,power],
                reach:mix(mix(2.7,1.9,smooth(-1.2,-.85,q)),4.4,smooth(-.8,-.08,q))*(1-.45*pulse(q,.14,.32,.52,.7))*(lay ? mix(1,2.4,smooth(.20,.46,ahead)) : 1),
                lay,
                hush:view.upright ? 0 : .66*(1-smooth(.98,1.16,q)),
                rise:lay ? lay.rise : over(),
                own:.075*smooth(-.7,0,q)*(shot ? 1 : 1-(aloft ? smooth(1.1,1.42,q) : smooth(.9,1.1,q)))+(lay ? .12*lay.moon : 0),
                glow:(.16*pulse(q,.24,.4,.5,.6)+1.05*smooth(.55,.68,q)*mix(1,breath,1.4))*(1-smooth(.82,1.04,q)),
                veil:smooth(-1.1,-.8,q)*(shot ? 1 : 1-(aloft ? smooth(1.16,1.42,q) : smooth(.98,1.12,q))),
                scale:scale*front*(1-.08*sink),
                shift:[-.03*view.width*sink,.95*view.height*sink*sink],
                roll:5*sink*Math.PI/180*.35
            },canvas.view,spot,unit,seconds,canvas.dots);
        }
        if (awake()) frame = requestAnimationFrame(tick);
        else { set(guide,'opacity','0'); calm(); }
    }
    // What has come back while the page lies still is drawn once.
    function rouse() { if (!document.hidden && on && !frame) { clock = 0; frame = requestAnimationFrame(tick); } }
    document.addEventListener('visibilitychange',rouse);
    // The keyboard brings a scene with it.
    rooms.slice(0,2).forEach((room,i) => room.addEventListener('focusin',event => {
        if (!on || hall?.open || lamp.on) return;
        if (room.parentElement.classList.contains('away')) window.scrollTo({top:holds[i],behavior:'instant'});
        // The sphere's one control also waits for its scene to stand still: the browser stops as soon as it is in the window.
        else if (!i && event.target.matches(':focus-visible')) requestAnimationFrame(() => {
            if (room.contains(document.activeElement) && Math.abs(scrollY-holds[0]) > innerHeight*.12) window.scrollTo({top:holds[0],behavior:'instant'});
        });
    }));
    compose(matchMedia('(prefers-reduced-motion: reduce)').matches);
    window.polarisPassage = {busy:() => lanes > 0,caught,open,compose,prepare:conduct,veil,away,measure,pose,swerve:y => on && view.width ? pan_(y) : 0,show,place,walk,unwalk,descend,rise,
        // Whether every room that can be seen from here has been drawn.
        ready:() => !on || !Object.values(dims).some(room => room.seen() > .01 && !room.whole()),
        settled:() => holds[0]};
})();
