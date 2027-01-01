// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A card on a reader, illustrated locally: active, revoked, stolen and under duress,
// with a PIN alone or with a fingerprint, a face or an iris as well.
// This scene never talks to a reader or handles a credential.
(() => {
    'use strict';
    const section=document.getElementById('reader');
    if(!section) return;
    const canvas=section.querySelector('canvas'),home=canvas.parentElement;
    const {min,max,sin}=Math;
    const clip=x=>min(1,max(0,x));
    const ease=x=>clip(x)**2*(3-2*clip(x));
    const rise=(t,a,b)=>ease((t-a)/(b-a));
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    const stacked=matchMedia('(max-width: 860px), (max-aspect-ratio: 27/25)');
    // On an upright screen the keypad hangs under the reader and not beside it. The same as in passage.css.
    const upright=matchMedia('screen and (max-width:539px), screen and (max-width:860px) and (min-height:541px), screen and (max-aspect-ratio:27/25) and (min-height:541px)');
    let tall=false;

    // Millimeters, front of the glass at z = 0. A steel case in two halves with a
    // brass course between them, a round brass bezel, an engraved plate, three windows and four screws.
    function casework(part) {
        part(0,0,54.6,40.6,9.6,-14.6,3.2,0,24,1.3);
        part(0,0,56.2,42.2,10.6,-11.2,5.2,1,32,1.9);
        part(0,0,56.5,42.5,10.7,-8.15,1.5,2,32,.72);
        part(0,0,57,43,11,-4.75,5.5,1,32,2.1);
        part(0,0,55.5,41.5,9.6,-1.62,2.7,2,32,1.05);
        part(0,0,53.6,39.6,7.7,-.7,1.4,4,32,.3);
        for(const x of [-1,1]) for(const y of [-1,1]) {
            part(x*47.6,y*33.6,2.05,2.05,2.05,.03,.16,3,20);
            part(x*47.6,y*33.6,1.62,1.62,1.62,.16,.42,5,20,.16);
        }
        for(let j=0;j<3;j++) {
            const x=(j-1)*14.68;
            part(x,-33.8,6.47,1.386,1.386,.048,.185,2,14,.08);
            part(x,-33.8,6.05,.95,.95,.191,.245,6+j,14,.118);
        }
    }
    // The hinge: a steel leaf on either side, and five knuckles that turn on one pin.
    function joint(part) {
        part(59.5,0,7.4,21.5,1.2,-9.6,3.2,1,8,.5);
    }
    const knuckles=[];
    joint.more=()=>{
        if(knuckles.length) return knuckles;
        const X=59.5,Z=-5.6,turns=28;
        // A turned piece along y: rings of radius r at y, with the slope of its outline.
        const lathe=(kind,outline)=>{
            const rings=outline.map(([y,r,ny])=>{
                const line=[],flat=Math.sqrt(1-ny*ny);
                for(let k=0;k<=turns;k++) { const a=k/turns*Math.PI*2,c=Math.cos(a),s=Math.sin(a); line.push([X+r*c,y,Z+r*s,flat*c,ny,flat*s,5,kind+16]); }
                return line;
            });
            for(let i=1;i<rings.length;i++) for(let k=0;k<turns;k++) {
                const a=rings[i-1],b=rings[i];
                knuckles.push(...a[k],...b[k],...a[k+1],...a[k+1],...b[k],...b[k+1]);
            }
        };
        for(let i=0;i<5;i++) {
            const y=(i-2)*8.3,h=3.95,r=4.15,e=.55;
            lathe(i%2?1:2,[[y-h,0,-1],[y-h,r-e,-1],[y-h+e*.3,r-e*.3,-.7],[y-h+e,r,0],[y+h-e,r,0],[y+h-e*.3,r-e*.3,.7],[y+h,r-e,1],[y+h,0,1]]);
        }
        for(const s of [-1,1]) {
            const cap=[[20.4,2.5,0],[21.6,2.5,0],[22.3,2.2,.5],[22.8,1.4,.86],[23,0,1]].map(([y,r,n])=>[s*y,r,s*n]);
            lathe(2,s>0?cap:cap.reverse());
        }
        return knuckles;
    };
    // Companion, joined below the two glass faces. The seams, chamfers
    // and brass courses meet at the same depths on both instruments.
    function companion(part) {
        const cx=91;
        part(cx,0,26.6,40.6,9.6,-14.6,3.2,0,24,1.3);
        part(cx,0,28.2,42.2,10.6,-11.2,5.2,1,32,1.9);
        part(cx,0,28.5,42.5,10.7,-8.15,1.5,2,32,.72);
        part(cx,0,29,43,11,-4.75,5.5,1,32,2.1);
        part(cx,0,27.5,41.5,9.6,-1.62,2.7,2,32,1.05);
        part(cx,0,25.6,39.6,7.7,-.7,1.4,9,32,.3);
        part(cx,27,21.7,7.8,3.6,.05,.54,2,14,.24);
        part(cx,27,20.9,7,2.8,.3,.44,0,14,.06);
        for(let i=0;i<4;i++) part(cx+(i-1.5)*8.4,27,1.98,1.98,1.98,.49,.43,11,16,.2);
    }
    // The keys are a part of their own. They go down into the case when the reader
    // asks for more than a PIN, and a pane of dark glass comes up in their place.
    function keypad(part) {
        const cx=91;
        // Enamel caps in recessed wells. The legends are cut into them by the shader.
        // attached to the mesh, so no screen text moves over the object.
        for(let i=0;i<12;i++) {
            const x=cx+(i%3-1)*14.8,y=11.2-Math.floor(i/3)*13.15;
            part(x,y,6.94,6.03,2.88,.07,.6,0,10,.22);
            part(x,y,6.5,5.6,2.6,.8,1.5,2,10,.3);
            part(x,y,6.2,5.3,2.3,1.6,1.3,10,10,.55);
        }
    }
    function pane(part) {
        part(91,-8.5,22.9,26.9,3.7,.02,.62,2,14,.24);
        part(91,-8.5,22.1,26.1,2.9,.14,.6,14,14,.17);
    }

    // A second instrument on the same camera. The wallet copy uses the
    // card's own print, aligned to the glass, with no personal fields.
    function handset(part) {
        part(0,0,49.6,91.6,13.6,-5.9,8.7,1,16,2.2);
        part(0,0,49.48,91.48,13.48,-2.48,1.18,2,16,.39);
        part(0,0,49.21,91.21,13.21,-1.4,2.7,0,16,1.2);
        part(0,0,47.45,89.45,11.45,-.19,.66,13,16,.29);
        part(0,79,11,3,3,.19,.16,0,12);
        part(6.9,79,1.8,1.8,1.8,.32,.18,1,10);
        part(0,-83,15,.83,.83,.21,.21,12,8);
        for(const y of [36,17]) part(-49.58,y,.85,7,.79,-6,3.45,1,6,.44);
        part(49.58,21,.85,12,.79,-6,3.45,1,6,.44);
        for(let i=0;i<4;i++) part((i-1.5)*9,-28,1.87,1.87,1.87,.23,.24,11,10,.1);
        for(let i=0;i<3;i++) part((i-1)*13,-54,5,.9,.9,.25,.22,i+6,6,.1);
    }

    const shade=`
    precision highp float;
        ${window.PolarisGL?.lightResponse}
        ${window.PolarisGL?.film}
    uniform vec4 offset;
    uniform vec3 lamps;
    uniform float time,signalAge,refused,marks,wallet,contact;
    uniform sampler2D room,engraved,legends;
    uniform vec3 shown,scan;
    varying vec3 local,N0,toEye,side0,up0,sight,own,spot,across,along;
    varying vec2 id;
    uniform vec4 spark;
    vec3 sight1;
    float glow;
    const vec3 brass=vec3(1.,.697,.328);
    const vec3 silver=vec3(.637,.792,1.);
    const vec3 pearl=vec3(1.,.849,.589);
    float noise(vec2 p) {
        vec3 q=fract(vec3(p.xyx)*vec3(.1031,.103,.0973));
        q+=dot(q,q.yzx+33.33);
        return fract((q.x+q.y)*q.z);
    }
    float lobe(float d,float w) {float u=d/w;return 1./(1.+u*u);}
    float satinOf(vec2 p) {
        vec2 i=floor(p),f=fract(p);
        f*=f*(3.-2.*f);
        return mix(mix(noise(i),noise(i+vec2(1.,0.)),f.x),mix(noise(i+vec2(0.,1.)),noise(i+1.),f.x),f.y);
    }
    float cloud(vec2 p) {return .5*satinOf(p)+.28*satinOf(p*2.1+7.3)+.15*satinOf(p*4.3+1.9)+.07*satinOf(p*9.1);}
    float box(vec2 p,vec2 d,float r) {
        vec2 q=abs(p)-d+r;
        return length(max(q,0.))+min(max(q.x,q.y),0.)-r;
    }
    // What stands around the reader in the dark, as light: strips seen from here (right, up, towards the visitor),
    // each as blurred as the metal is rough. A strip that is blurred is dimmer by as much.
    float strip(vec3 r,vec3 to,vec3 side,vec2 wide,float rough) {
        vec3 up=cross(to,side);
        float k=1.4*rough*rough,ahead=dot(r,to);
        vec2 d=vec2(dot(r,side),dot(r,up)),s=wide*wide+k*k;
        return smoothstep(-.1,.35,ahead)*exp(-d.x*d.x/s.x-d.y*d.y/s.y)*wide.x*wide.y/sqrt(s.x*s.y);
    }
    vec3 around(vec3 r,float rough) {
        vec3 c=mix(vec3(.010,.010,.012),vec3(.014,.020,.034),smoothstep(-.4,.9,r.y));
        // the high windows of the hall on the left and behind the visitor, the seam of the door, candles far down the nave
        c+=vec3(.46,.50,.78)*(2.6*strip(r,vec3(-.60,.72,.35),vec3(.77,.64,0.),vec2(.13,.5),rough)+1.5*strip(r,vec3(.52,.80,.30),vec3(.84,-.55,0.),vec2(.08,.42),rough)+2.4*strip(r,vec3(-.42,.05,-.906),vec3(.907,0.,-.42),vec2(.05,.8),rough)+.20*strip(r,vec3(0.,.45,-.893),vec3(1.,0.,0.),vec2(.9,.55),rough));
        c+=vec3(1.,.58,.25)*(1.9*strip(r,vec3(.30,-.22,.928),vec3(.952,0.,-.308),vec2(.12,.16),rough)+1.3*strip(r,vec3(-.38,-.30,.875),vec3(.917,0.,.398),vec2(.09,.12),rough)+.10*strip(r,vec3(0.,-.55,.835),vec3(1.,0.,0.),vec2(.8,.4),rough));
        return c;
    }
    float spread(float nh,float a) {float q=nh*nh*(a*a-1.)+1.;return a*a/(3.14159*q*q);}
    float bend(float nl,float nv,float a) {float k=a*a;return .5/(nl*sqrt(nv*nv*(1.-k)+k)+nv*sqrt(nl*nl*(1.-k)+k)+1e-4);}
    // One surface under all of it: base color, how much of it is metal, how rough, how open to the air.
    vec3 surface(vec3 n,vec3 v,vec3 m,vec3 to,float far,vec3 base,float metal,float rough,float open) {
        float nv=max(.03,dot(n,v)),a=max(.05,rough*rough);
        vec3 f0=mix(vec3(.045),base,metal),flat_=base*(1.-metal);
        vec3 f=f0+(max(vec3(1.-rough),f0)-f0)*pow(1.-nv,5.);
        vec3 c=(around(reflect(-v,n),rough)*f+flat_*around(n,1.)*1.2)*open;
        float nl=dot(m,to);
        if(nl>0.) {
            vec3 h=normalize(to+sight1);
            float vh=max(0.,dot(sight1,h)),nh=max(0.,dot(m,h)),nv1=max(.03,dot(m,sight1));
            vec3 g=f0+(1.-f0)*pow(1.-vh,5.);
            c+=glow*mix(vec3(1.,.62,.30),vec3(1.,.30,.12),refused)*far*nl*(flat_/3.14159+g*spread(nh,min(1.,a+.03))*bend(nl,nv1,a))*mix(1.,open,.5);
        }
        return c;
    }
    void main() {
        vec2 p=local.xy;
        float kind=floor(mod(id.y,16.)+.5);
        bool edge=id.y>15.5;
        vec3 N=normalize(N0),V=normalize(toEye);
        // Where a bevel is thinner than a pixel it has one light, and the brushing is left out where it is finer than one.
        float fine=1.,held=1.;
        #if __VERSION__>=300
        if(edge) {
            float turn=smoothstep(.2,.7,length(fwidth(N0)));
            held=mix(1.,smoothstep(.02,.34,dot(N,V)),turn);
            N=normalize(mix(N,normalize(normalize(side0)+.6*up0),turn));
        }
        fine=1.-smoothstep(.03,.15,max(length(fwidth(local.xy)),fwidth(local.z)));
        #endif
        float facing=max(0.,dot(N,V));
        float rim=pow(1.-facing,3.);
        float grain=(noise(floor((p+vec2(0.,local.z))*12.8))-.5)*(.25+.75*fine);
        // The spark sits in the sun of the card, and goes where the card goes.
        vec3 to=spark.xyz-spot,m=normalize(own);
        float r2=dot(to,to);
        to/=sqrt(r2);
        sight1=normalize(sight);
        glow=spark.w;
        float far=2600./(r2+90.);
        // The skin of the metal: clouds of brown, rubbed bright where hands go, with the fine lines of the file.
        // On a side the clouds run round the case and not up it.
        vec2 lie=edge?vec2(p.x+p.y,local.z*1.6):p;
        float big=cloud(lie*.085+id.y),mid=cloud(lie*.34+3.7),file=(satinOf(lie*vec2(.5,7.))+.5*satinOf(lie*vec2(1.1,15.)+7.)-.75)*fine;
        // No light gets down into the seams between the courses, nor under the edge.
        float open=edge?mix(.25,1.,smoothstep(0.,.7,min(abs(local.z+7.35),abs(local.z+8.95))))*mix(.35,1.,smoothstep(-15.5,-9.,local.z)):1.;
        vec3 pearl1=pearl;
        vec3 amber=vec3(1.,.314,.144);
        vec3 tell=mix(pearl,amber,refused);
        float worn=smoothstep(.25,.85,big*.7+mid*.6+(edge?-.14:0.));
        vec3 aged=mix(vec3(.80,.53,.23),vec3(.24,.135,.060),worn*.8);
        vec3 steel=mix(vec3(.17,.185,.215),vec3(.085,.083,.085),smoothstep(.3,.7,big));
        vec3 N2=normalize(N+(side0*file*.05+up0*(mid-.5)*.05));
        vec3 metal=vec3(0.),color=vec3(0.);
        bool drawn=true;
        vec3 rays=vec3(0.),glint=vec3(0.);
        if(kind<.5) metal=surface(N,V,m,to,far,vec3(.012,.012,.014),0.,.62,open);
        else if(kind<1.5) metal=surface(N2,V,m,to,far,steel*(1.+.5*file),.85,.40+.16*(mid-.5)+.10*worn,open);
        else if(kind<2.5||kind>11.5&&kind<12.5) metal=surface(N2,V,m,to,far,aged*(1.+.35*file),1.,.27+.20*worn+.10*(mid-.5),open);
        else if(kind<3.5) metal=surface(N,V,m,to,far,vec3(.030,.021,.013),.6,.5,.5);
        else if(kind>4.5&&kind<5.5) {
            // A slotted screw, turned true.
            vec2 pos=abs(p)-vec2(47.6,33.6);
            float slot=smoothstep(.30,.20,abs(pos.y-.49*pos.x)/1.11)*(edge?0.:1.);
            metal=surface(N2,V,m,to,far,mix(aged,vec3(.01),slot),1.-.6*slot,.30+.3*slot,1.-.75*slot);
        }
        else if(kind>3.5&&kind<4.5||kind>8.5&&kind<9.5) {
            // The plate: old brass, darker than the bezel. The rings of the antenna's field are cut into it, and a line round it.
            bool first=kind<4.5;
            vec2 q=first?p-vec2(0.,2.8):p-vec2(91.,0.);
            float d=length(q),b=box(first?p:q,first?vec2(50.9,36.9):vec2(22.9,36.9),6.2),w=max(.17,.8*length(fwidth(p)));
            vec2 out1=q/max(d,.001),away=sign(q)*step(vec2(first?46.:18.,32.),abs(q));
            vec4 at=vec4(6.4,12.6,18.8,25.),k=clamp((vec4(d)-at)/w,-1.,1.)*step(abs(vec4(d)-at),vec4(w));
            float slope=first?dot(k,vec4(1.)):0.,cut=first?dot(1.-smoothstep(vec4(0.),vec4(w),abs(vec4(d)-at)),vec4(1.)):0.,line=1.-smoothstep(0.,w,abs(b)),k1=abs(b)<w?b/w:0.;
            slope*=.17/w;k1*=.17/w;
            N2=normalize(N2+.9*(across*(out1.x*slope+away.x*k1)+along*(out1.y*slope+away.y*k1)));
            m=normalize(m+.9*vec3(out1*slope+away*k1,0.));
            metal=surface(N2,V,m,to,far*.5,aged*mix(.62,.40,big)*(1.+.3*file),1.,.36+.16*worn+.12*(mid-.5),1.-.72*min(1.,cut+line)*(.17/w));
        }
        else drawn=false;
        if(drawn) color=pow(max(metal,vec3(0.)),vec3(1./2.2));
        else {
            // Glass and enamel: black below, and the hall in it.
            vec3 pane=surface(N,V,m,to,far*.30,kind>9.5&&kind<10.5?vec3(.020,.023,.030)*(.8+.4*mid):vec3(.0085,.0095,.0125),0.,kind>9.5&&kind<10.5?.30:.13,1.);
            color=pow(pane,vec3(1./2.2));
            rays=vec3(0.);
            glint=pow(surface(N2,V,m,to,far,aged,1.,.3,1.),vec3(1./2.2));
        }
        vec3 brass1=glint;
        if(kind<3.5) {
        } else if(kind<4.5) {
            vec2 a=p-vec2(0.,2.8);
            float dist=length(a);
            float bezel=box(p,vec2(52.45,38.45),6.45);
            // Only the rings of the antenna's field are cut into the glass.
            // An emblem or a frame here would pass for a card left behind.
            float die=.62*lobe(dist-6.4,.075)+.5*lobe(dist-12.6,.07)+.38*lobe(dist-18.8,.065)+.27*lobe(dist-25.,.06);
            float contour=.46*lobe(bezel,.116);
            float c=cos(offset.w),s=sin(offset.w);
            vec2 shift=offset.xy+vec2(.24,-.238)*offset.z;
            float signedDist=box(mat2(c,-s,s,c)*(p-shift),vec2(42.8,26.99),3.18);
            float softness=.82+offset.z*.332;
            float ao=1.-smoothstep(-softness,softness,signedDist);
            float shade=1.-smoothstep(-6.,15.,box(p-vec2(mix(-43.,-9.,contact),-16.),vec2(26.,47.),9.));
            color*=1.-mix(ao*(.76-.01*offset.z),shade*(.28+.36*contact),wallet);
            color+=brass*contact*(.62*die+.31*contour+.067);
            float wave=signalAge*24.;
            float pulse=lobe(dist-wave,2.3)+.55*lobe(dist-wave+8.3,1.4);
            color+=brass*(.49*die+.48*contour+.16)*pulse*smoothstep(0.,.24,signalAge);
            for(int i=0;i<3;i++) {
                vec2 pLed=p-vec2((float(i)-1.)*14.68,-33.8);
                float glow=lobe(max(0.,abs(pLed.x)-4.2),2.84)*lobe(pLed.y,2.31);
                color+=glow*(lamps[i]<0.?amber:i<2?pearl:tell)*abs(lamps[i])*.55;
            }
        } else if(kind<5.5) {
        } else if(kind<8.5) {
            float brightness=kind<6.5?lamps.x:kind<7.5?lamps.y:lamps.z;
            float sheen=lobe(p.y+33.8,.84);
            color=color*.8+vec3(.045)*(edge?.45:1.)+(brightness<0.?amber:kind<7.5?pearl:tell)*abs(brightness)*(.94+.56*sheen+.2*grain);
        } else if(kind<9.5) {
            float line=box(p-vec2(91.,0.),vec2(24.45,38.45),6.45);
            color*=1.;
        } else if(kind<10.5) {
            color+=.012*grain;
        // Cut into the cap and laid with brass: the wall toward the light is dark, the one across from it shines.
        vec2 cell=vec2((p.x-91.)/44.4+.5,.5-(p.y+8.525)/52.6),off=vec2(.0030,.0026);
        vec3 cut=edge?vec3(0.):texture2D(legends,cell).rgb;
        float lee=max(0.,cut.r-texture2D(legends,cell-off).r),lit=max(0.,cut.r-texture2D(legends,cell+off).r);
        vec3 inlay=mix(mix(brass,amber,.72*cut.g),pearl,.5*cut.b)*.30+mix(brass1,brass1*amber*1.3,.72*cut.g)*.72;
        color=mix(color,inlay*(1.-.72*lee)+pearl*.3*lit,cut.r);
        color*=1.-.3*max(0.,texture2D(legends,cell+off).r-cut.r);
        } else if(kind<11.5) {
            float n=p.x<40.?floor((p.x+18.)/9.):floor((p.x-74.2)/8.4);
            float on=smoothstep(.57,1.,marks-n);
            color=color*.7+pearl*(.075+on*(1.42+.72*lobe(marks-n-1.,.19)));
        } else if(kind<12.5) {
        } else if(kind<13.5) {
            float line=box(p-vec2(0.,27.),vec2(44.,28.),4.);
            float arc=lobe(length(p-vec2(-42.,62.))-132.,.23);
            color=color+vec3(.024,.040,.070)+pearl*(.12*arc+.28*lobe(line,.24));
            color+=vec3(.035,.067,.11)*lobe(p.y-37.,42.);
            color+=tell*.19*lamps.z*lobe(p.y+54.,6.);
            color+=pearl*contact*(.48*lobe(line,.38)+.19*lobe(p.y-67.,12.));
        } else {
            // The pane: a print, a face or an iris engraved in gold under dark glass. A line of
            // light reads it from the top, and it answers bright or like an ember.
            vec2 q=p-vec2(91.,-8.5),at=clamp(vec2(.5+q.x/52.5,.5-q.y/52.5),.004,.996);
            vec3 art=shown.x*texture2D(engraved,vec2(at.x/3.,at.y)).rgb+shown.y*texture2D(engraved,vec2((1.+at.x)/3.,at.y)).rgb+shown.z*texture2D(engraved,vec2((2.+at.x)/3.,at.y)).rgb;
            art*=art*1.5;
            float edgeOf=box(q,vec2(20.9,24.9),2.2),beam=mix(27.5,-27.5,scan.x),read=smoothstep(-1.5,4.,q.y-beam)*scan.y;
            float yes=max(0.,scan.z),no=max(0.,-scan.z);
            color+=vec3(.010*grain);
            color+=art*mix(vec3(1.),vec3(1.25,.36,.16),no)*(.62+.75*read+1.05*yes+.1*no);
            color+=pearl*scan.y*(lobe(q.y-beam,.55)*(.55+2.2*art.r)+.16*lobe(q.y-beam,3.4));
            color+=mix(brass,amber,no)*(.17+.5*yes+.55*no)*lobe(edgeOf,.13);
        }
        gl_FragColor=vec4(filmLight(finishLight(color)),1.);
    }`;
    const joined=(a,b)=>{ const all=new Float32Array(a.length+b.length);all.set(a);all.set(b,a.length);return all; };
    async function mount(gl,make,vertex) {
        const {prepare,mesh}=window.PolarisGL;
        const deep=vertex.replace('uniform vec2 origin;','uniform vec2 origin;\n        uniform float sink;\n        uniform vec3 fold;').replace('vec3 p=at,normal0=normal;',
            'vec3 p=at-vec3(0.,0.,sink),normal0=normal;if(fold.z>.5){p=vec3(p.y,60.-p.x,p.z);normal0=vec3(normal0.y,-normal0.x,normal0.z);}p.xy+=fold.xy;own=normal0;spot=p;across=place(fold.z>.5?vec3(0.,-1.,0.):vec3(1.,0.,0.));along=place(fold.z>.5?vec3(1.,0.,0.):vec3(0.,1.,0.));').replace('void main() {','varying vec3 own,spot,across,along;\n        void main() {');
        const {object,u}=await prepare(gl,deep,shade,'Contactless reader');
        // One shape at a time: between two of them the page may draw.
        const build=async values=>{ await window.PolarisGL.pause();const shape=values();await window.PolarisGL.pause();const made=mesh(gl,object,shape,{at:3,normal:3,part:2});await window.PolarisGL.beat(gl);return made; };
        const body=await build(()=>make(casework)),beside=await build(()=>make(companion)),bridge=await build(()=>joined(make(joint),joint.more()));
        const phone=await build(()=>make(handset)),keys=await build(()=>make(keypad)),glazed=await build(()=>make(pane));
        gl.useProgram(object);
        gl.uniform1i(u.room,1);
        gl.uniform1i(u.engraved,2);
    // The legends of the keys, in the letters of the site. A cross clears, a tick confirms.
    gl.uniform1i(u.legends,3);
    const keysheet=document.createElement('canvas');
    keysheet.width=keysheet.height=1;
    window.PolarisGL.texture(gl,keysheet,3);
    (document.fonts?.load('600 80px Cinzel','0123456789')||Promise.resolve()).catch(()=>{}).then(()=>{
        const n=keysheet.width=keysheet.height=window.PolarisGL.phone?512:1024,ink=keysheet.getContext('2d');
        ink.fillStyle='#000';
        ink.fillRect(0,0,n,n);
        ink.setTransform(n/444,0,0,n/526,0,0);
        ink.textAlign='center';
        ink.lineCap='butt';
        ink.font='600 82px Cinzel, Georgia, serif';
        for(let i=0;i<12;i++) {
            const x=(i%3+.5)*148,y=(Math.floor(i/3)+.5)*131.5,key=i<9?i+1:i===10?0:null;
            if(key!==null) {
                const box=ink.measureText(key);
                ink.fillStyle='#f00';
                ink.fillText(key,x+(box.actualBoundingBoxLeft-box.actualBoundingBoxRight)/2,y+(box.actualBoundingBoxAscent-box.actualBoundingBoxDescent)/2);
                continue;
            }
            // Two strokes of a broad pen, one thick and one thin, like the letters.
            ink.strokeStyle=i===9?'#ff0':'#f0f';
            const pen=(wide,...way)=>{ink.lineWidth=wide;ink.beginPath();way.forEach(([a,b])=>ink.lineTo(x+a,y+b));ink.stroke();};
            if(i===9) {pen(9.5,[-21,-24],[21,24]);pen(4.6,[21,-24],[-21,24]);}
            else {pen(9.5,[-25,-1],[-7,23]);pen(4.6,[-9.5,22],[27,-25]);}
        }
        window.PolarisGL.texture(gl,keysheet,3,true,gl.RGB);
        keysheet.width=1;
        schedule();
    });
        // The three engravings, in a size the pane can use at any distance. Until they are in, it is dark.
        const blank=document.createElement('canvas');
        blank.width=blank.height=1;
        window.PolarisGL.texture(gl,blank,2);
        window.PolarisGL.photograph('cathedral/studies.webp').then(image=>{
            const high=window.PolarisGL.phone?256:512;
            blank.width=4*high;
            blank.height=high;
            blank.getContext('2d').drawImage(image,0,0,4*high,high);
            image.close?.();
            window.PolarisGL.texture(gl,blank,2,true,gl.RGB);
            schedule();
        }).catch(()=>{});
        return (setup,state)=>{
            gl.useProgram(object);
            setup(u,state.base);
            // The shadow stays on the glass and fades there when the card is taken away.
            if(state.shadow) gl.uniform4fv(u.offset,state.shadow);
            gl.uniform1f(u.refused,+state.refused);
            const lit=state.offset,turn=lit[3];
            gl.uniform4f(u.spark,lit[0]+19.6*Math.cos(turn)-1.6*sin(turn),lit[1]+19.6*sin(turn)+1.6*Math.cos(turn),max(lit[2],0)+9,state.lent?0:1);
            gl.uniform3fv(u.lamps,state.lamps);
            gl.uniform1f(u.signalAge,state.age);
            gl.uniform1f(u.marks,state.marks);
            gl.uniform1f(u.wallet,state.wallet);
            gl.uniform1f(u.contact,state.contact);
            gl.uniform1f(u.filmReel,window.PolarisGL.reel());
            const part=(mesh,sink,place)=>{ gl.uniform1f(u.sink,sink); gl.uniform3fv(u.fold,tall&&place||[0,0,0]); mesh.bind(); gl.drawArrays(gl.TRIANGLES,0,mesh.count); };
            const under=[-91,-91,0];
            part(body,0);
            part(bridge,0,[0,-45.5,1]);
            part(beside,0,under);
            if(state.glass<.62) part(keys,3.5*ease(state.glass/.6),under);
            if(state.glass>.4) {
                gl.uniform3fv(u.shown,state.shown);
                gl.uniform3fv(u.scan,state.scan);
                part(glazed,1.2*(1-ease((state.glass-.45)/.5)),under);
            }
            gl.uniform1f(u.sink,0);
            gl.uniform3f(u.fold,0,0,0);
            // The card and the handset share a depth buffer in front of the reader.
            if(state.wallet>0) {
                gl.clear(gl.DEPTH_BUFFER_BIT);
                setup(u,state.phone);
                gl.uniform4f(u.spark,-30,70,60,.5);
                phone.bind();
                gl.drawArrays(gl.TRIANGLES,0,phone.count);
            }
        };
    }
    const model=window.polarisLaminator?.(canvas,()=>{
        home.classList.remove('lit');
        ready=false;
        still=true;
        photograph();
        schedule();
    },mount);
    const prime=()=>model?.prime()||Promise.resolve(false);
    const lerp=(a,b,k)=>a+(b-a)*k;
    // One clock carries the card, its four concealed marks and the lamps.
    // Negative time is the descent to the glass.
    function approvalFrame(time,waiting) {
        return {
            marks: waiting?0:Math.min(4,Math.floor(Math.max(0,time)/.2)),
            check: time<0?time:waiting?0:Math.max(0,time-1)
        };
    }
    // The two answers share their first two beats. Then a yes comes on the next
    // one, and a no holds its breath.
    // Quick enough that a visitor who swipes on has read the yes before the card is gone.
    const passes=[.15,.3,.45],fails=[.15,.3,1.05],misses=[.36,.36,.36];
    const fall=.45,rested=4;
    // Millimeters and radians: held over the glass, on it, and thrown off.
    const above=[3.279,-9.67,32.945,.2068],down=[0,3.11,1.18,.019];
    // Upright there are words above the reader: there the card slides off sideways and down.
    const over=[10.279,7.33,39.945,.2538],beside=[23,-11,27,-.17];
    let off=over;
    // The engraved line from the chip through the stars to the sun, in
    // millimeters, and how much of it there is before the sun.
    const journey=48.44,laststar=34.59;
    // The glass and the metal case keep the same angle as the still render.
    const flat=[.8846,.1946,-.2495],raised=[.56,.1,-.045];
    let stand=flat;
    // Where the middle of the reader is in its box, and how large it is: pixels for the width of a card.
    // Whether the words and the reader stand as on a phone. Without the live reader its photograph stays as it was taken.
    let narrow=false;
    function fold() {
        const now=upright.matches&&document.documentElement.classList.contains('through');
        tall=now&&!still;
        stand=tall?raised:flat;
        off=tall?beside:over;
        home.classList.toggle('tall',tall);
        if(now===narrow) return;
        narrow=now;
        say();
    }
    // The box is 16 to 9, and what is wider or higher than that stays free. Upright it fills the box to its foot.
    function seat(w,h) {
        fold();
        if(tall) {
            const size=min(.436*h,.62*w);
            return {x:.5*w-.012*size,y:h-1.9*size,size};
        }
        const wide=min(w,h*16/9),high=wide*9/16;
        return {x:(w-wide)/2+.345*wide,y:(h-high)/2+.44*high,size:min(.386*wide,.66*high)};
    }
    // How far the canvas reaches out past the instrument, on the left and above it, in
    // shares of its width and height: room for the phone to turn in. reader.css has the same.
    const wing=.16,crown=.3;
    const walletView=section.querySelector('.wallet-view');
    const note=section.querySelector('.reader-note span');
    const returning=window.polarisLift?.resume;
    let wallet=!!window.polarisLift?.wallet,blend=Number(wallet),preview=2;
    // As the fourth mark lights the phone tips over the antenna. Hold it
    // briefly against the glass and lift it as the answer comes back.
    function walletMotion(seconds,arrival=2) {
        // Approve can arrive while the first tap is still in progress.
        const phase=t=>Math.min((t-.06)/.82,(1.93-t)/.78);
        const k=Math.min(1,Math.max(0,phase(seconds),phase(arrival)));
        const depth=k*k*(3-2*k);
        return {
            x:.171+.149*depth, y:.327+.118*depth,
            pitch:.38+.51*depth, yaw:-.22+.34*depth, roll:-.27-.09*depth,
            size:.376-.045*depth, contact:depth**5, away:1-depth
        };
    }
    const controls=section.querySelector('.ask .scenarios'),asks=section.querySelector('.proofs');
    const choices=[...controls.querySelectorAll('input')];
    const list=section.querySelector('.findings'),rows=[...list.children];
    const panel=section.querySelector('.reader-panel');
    const word=section.querySelector('.decision strong');
    const reason=section.querySelector('.reason');
    const aside=section.querySelector('.aside'),premise=section.querySelector('.premise');
    // What the reader asks for on top of the card, and what it says when that is right.
    const proofs={pin:['PIN','Correct'],fingerprint:['Fingerprint','Matched'],face:['Face','Matched'],iris:['Iris','Matched']};
    const engravings=['fingerprint','face','iris'];
    let proof='pin';
    // One card, and four things that can have happened to it. The answers here are
    // illustrations, with no sensor and no credential.
    function verdict(name) {
        const [title,good]=proofs[proof],more=proof!=='pin';
        const yes={name,title,beats:passes,refused:false,miss:false,secret:false,word:'It opens.',values:[good,'Verified','Verified','Active'],wrong:[],
            premise:'This card is valid.',short:more?'The '+proof+' matches. Its encrypted template stays on the card.':'The issuer confirms this card is active.',
            reason:'The issuer confirms this card is active.',aside:more?'One post-quantum signature confirms the match too. The encrypted template stays on the card.':''};
        if(name==='revoked') return {...yes,beats:fails,refused:true,values:[good,'Verified','Verified','Revoked'],wrong:[3],word:'It stays shut.',
            premise:'The issuer has cancelled this card.',short:'The card is genuine, but no longer active.',
            reason:'The issuer has cancelled this card.',aside:''};
        // Whoever stole the card has seen the PIN as well. A fingerprint cannot be looked at over a shoulder.
        const premise=name==='stolen'?'A thief has the card and has seen the PIN.':'The holder is threatened and types the second PIN.';
        if(name==='stolen') return more?{...yes,premise,short:'The PIN was right. The '+proof+' was not.',beats:misses,refused:true,miss:true,values:['No match','No proof','',''],wrong:[0],word:'It stays shut.',
            reason:'The PIN was right. The '+proof+' was not.',aside:'Knowing the PIN is not enough. Without a match, the card issues no proof.'}:
            {...yes,premise,short:'Whoever has the card and the PIN gets in. Now ask for a finger as well.',reason:'Whoever holds it and knows the PIN gets in.',aside:'Now let the reader ask for a fingerprint, a face or an iris as well.'};
        // The same decision for anyone to see. Which PIN was used is known to the holder, and to the
        // issuer once it opens the mark that every answer carries.
        if(name==='duress') return {...yes,premise,short:'To anyone watching, nothing is different. The answer carries a sealed mark for the issuer.',secret:true,aside:'To anyone watching, nothing is different. With either PIN, the answer carries a sealed mark for the issuer.'};
        return yes;
    }
    let target=0,pan=0;
    // The optics of the last frame, and how far the card is off the reader.
    let stance=null,parted=null,lent=returning?.amount||0;
    const origin=()=>!lent||!wallet?stance:lent<.3&&parted||printed();
    // Where the card was let go, and how long it takes to come down from there.
    let last=null,from=null,drop=fall,calm=false;
    // The card on the page at one moment of the clock.
    function trial(T,refused) {
        const said3=example.beats[2];
        const u=clip(1+T/drop),w=T<0?u**2.2:1,start=from?.offset||above;
        const offset=down.map((v,i)=>lerp(start[i],v,w)+(from?from.speed[i]*drop*u*(1-u)**2:0));
        const touch=max(0,T),said=touch-said3;
        offset[2]=max(down[2],offset[2])+1.9*clip((start[2]-down[2])/20)*Math.exp(-touch*10.5)*Math.abs(sin(touch*19.5));
        if(refused&&said>0) {
            const k=1-(1-clip(said/.6))**3;
            offset.forEach((v,i)=>{offset[i]=lerp(v,off[i],k);});
        }
        const no=refused&&said>=0;
        // The light sets out from the chip and is at the sun with the yes. A card
        // that is refused keeps it waiting at the last star.
        const run=example.miss?0:refused?laststar*ease(touch/.5):journey*ease(touch/said3);
        const data={
            offset,
            age:T<0?0:T*1.5+.35,
            // A lamp strikes brighter than it burns. The ember does not, or it would be yellow.
            lamps:example.beats.map((v,i)=>touch<v||example.miss&&i?0:example.miss?-1:1+(refused&&i===2?0:.8)*Math.exp(-7*(touch-v))),
            refused:+no,
            // Gold means valid. It goes out of a card that is refused, all at once.
            spent:+no,
            trace:[run,T<0||no?0:said<0?1:Math.exp(-3.2*said)],
            expose:0
        };
        data.marks=waiting?0:calm?4:min(4,max(0,time)*5);
        // Whatever was lit goes out on the way back, or comes up on the way there. Nothing jumps.
        if(from&&T<0) {
            data.refused=from.refused*(1-w);
            data.spent=from.spent*(1-w);
            data.lamps=from.lamps.map(v=>v*(1-w));
            data.trace=[from.trace[0],from.trace[1]*(1-w)];
            data.marks=lerp(from.marks,data.marks,w);
        }
        // Given back for the last scene it is simply a good card again.
        if(calm) {
            data.lamps=(from?.lamps||[1,1,1]).map(v=>lerp(v,1,w));
            data.trace=[0,0];
        }
        return data;
    }
    let roomFor=null;
    function pose(t,progress,refused) {
        if(quiet.matches) { progress=8;t=2; }
        const data=trial(progress-fall,refused);
        const dt=last?t-last.time:0;
        data.speed=data.offset.map((x,i)=>dt>.001&&dt<.1?(x-last.offset[i])/dt:0);
        data.time=t;
        last=data;
        // Its shadow on the glass gets softer and goes as the card is lifted,
        // and the lamps go out behind it.
        const state=lent?{...data,lent:true,
            offset:data.offset.map((x,i)=>i===2?min(76,x+150*lent):x),
            lamps:data.lamps.map((v,i)=>v*(1-rise(lent,.1+.05*i,.34+.05*i)))}:data;
        // The reader stays where it stands. A hand takes the card off the glass and down out
        // of the window, and comes back up from there with the phone.
        const tap=walletMotion(waiting||calm?2:time,preview);
        if(from?.tap&&time<0) for(const key in tap) tap[key]=lerp(from.tap[key],tap[key],ease(1+time/drop));
        data.tap=tap;
        const up=1-(1-clip((blend-.46)/.54))**3,held=blend>.46;
        const lift=ease(blend/.2),down=clip((blend-.07)/.39)**2;
        const offset=held?[0,27,1.18,0]:data.offset.map((v,i)=>[v-3*lift,v-9*lift,v+30*lift,v*(1-lift)][i]);
        // Whoever walks out leaves the phone behind.
        const put=wallet&&lent?ease(lent/.4):0,phone=up*(1-put);
        const scene={...state,glass,shown,scan:[clip((time-.06)/.88),waiting?0:sweep,tone],wallet:phone,contact:tap.contact*phone,offset:lent?state.offset:offset};
        if(!lent) scene.shadow=held?[0,0,76,0]:data.offset.map((v,i)=>[v,v-40*down,lerp(v+30*lift,76,down),v][i]);
        if(waiting) scene.age=0;
        return model?.render(t,(w,h)=>{
            // The canvas reaches from above the instrument to the foot of the window.
            // The browser tells the size of the place when it changes. To ask for it here would have the page laid out in every picture.
            if(!roomFor) { roomFor=[home.clientWidth,home.clientHeight]; if(window.ResizeObserver) new ResizeObserver(()=>{roomFor=[home.clientWidth,home.clientHeight];}).observe(home); }
            else if(!window.ResizeObserver) roomFor=[home.clientWidth,home.clientHeight];
            const wide=roomFor[0]||w/(1+wing),high=roomFor[1]||h/(1+crown),left=wing*wide,top=crown*high;
            const at=seat(wide,high),size=at.size,held0=lift0(tap,at),span=held0.size,x=v=>(left+v)/w,y=v=>(top+v)/h;
            scene.base=[...stand,x(at.x),y(at.y),size];
            scene.phone=[tap.pitch+.5*(1-phone),tap.yaw+.08*pan,tap.roll-.3*(1-phone),x(held0.x),
                lerp((h+1.35*span)/h,y(held0.y),phone),span];
            const view=held?scene.phone:blend===0?scene.base:[stand[0]-.42*down,stand[1]*(1-.5*down),stand[2]*(1-.4*down),
                x(at.x-.054*size*down),lerp(y(at.y),(h+.8*size)/h,down),size];
            stance={held,angles:view.slice(0,3),x:view[3]*w-left,y:view[4]*h-top,span:view[5],offset,spent:data.spent};
            return [...view,0];
        },[.5,.5,2,data.expose],[pan,0],scene);
    }
    // The phone keeps its distance from the reader, in widths of a card. Upright it is held up beside the reader,
    // under the words and above the signs.
    const lift0=(phone,at)=>{ const low=tall?phone.away:0;
        return {x:at.x+((phone.x-.345)*2.694+.03*low)*at.size,y:at.y+((phone.y-.44)*1.515+.235*low)*at.size,size:phone.size*(1.515-.17*low)*at.size}; };
    let ready=false,still=false,late=false,visible=false,inFrame=false,begun=!!returning;
    // At least 60% of the reader is in the window, and all of it.
    let fair=!('IntersectionObserver' in window),whole=false;
    let time=-fall,sceneTime=2,frameId=0,old=0,patience=0;
    let example=verdict('active'),step=-1;
    // The pane: how far it has taken the place of the keys, how much of each engraving is on it,
    // the line that reads it, and its answer.
    let glass=0,sweep=0,tone=0;
    const shown=[1,0,0];
    let waiting=true;
    const print=home.querySelector('img');
    // The same photograph without its card, for a visitor who goes on to the
    // last scene before the live reader has taken the photograph's place.
    const bare=home.querySelector('img.bare')||new Image();
    bare.alt='';
    bare.className='bare';
    function unload() {
        if(bare.src||quiet.matches) return;
        bare.src='card/reader-bare.webp?5';
        bare.decode().then(()=>{
            print.after(bare);
            home.classList.toggle('lent',lent>0);
        },()=>{});
    }
    // The photograph shows what the live reader shows once it is at rest.
    function photograph() {
        const suffix=wallet?'-bare':step<4?'':example.refused?'-refused':'-rest';
        const src='card/reader'+suffix+'.webp?5';
        if(print.getAttribute('src')!==src) print.src=src;
    }
    function write(node,text) {
        if(node.textContent!==text) node.textContent=text;
    }
    // A phone has room for one thing to read. Before the answer that is what has happened to the card.
    function say() {
        const finished=step===4;
        write(aside,finished&&!narrow&&example.aside||'');
        aside.classList.toggle('told',!!aside.textContent);
        write(premise,example.premise);
        if(finished) write(reason,narrow?example.short:example.reason);
    }
    // The rows change in the frame in which their lamp does, and so does the word.
    function update(next) {
        if(next===step) return;
        step=next;
        const finished=next===4;
        rows.forEach((row,i)=>{
            const told=next>i&&example.values[i];
            write(row.lastElementChild,told||'');
            row.className=!told?'':example.wrong.includes(i)?'no-match':example.miss?'':'confirmed';
        });
        list.dataset.step=example.miss?min(next,2):next;
        say();
        if(!finished) return;
        section.classList.remove('checking');
        approve.disabled=false;
        write(approve,'Try again');
        home.dataset.marks='4';
        word.textContent=example.word;
        section.classList.add('read');
        section.classList.toggle('refused',example.refused);
        if(!ready||quiet.matches) photograph();
        // The word is driven home like a seal and stops dead.
        if(!calm&&visible&&!quiet.matches) word.animate?.([{scale:1.05},{scale:1}],{duration:130,easing:'cubic-bezier(.7,0,1,1)'});
    }
    function schedule() {
        if(!frameId&&visible&&!document.hidden&&canvas.parentElement===home) frameId=requestAnimationFrame(play);
    }
    function play(now) {
        frameId=0;
        if(!visible||document.hidden||canvas.parentElement!==home) { old=0; return; }
        const dt=old?min(.07,max(0,(now-old)*.001)):0;
        old=now;
        const live=ready&&inFrame&&!quiet.matches;
        const to=Number(wallet);
        if(blend!==to) {
            blend=live?blend+max(-dt*.72,min(dt*.72,to-blend)):to;
        }
        if(wallet&&blend===1) preview=live?min(2,preview+dt):2;
        // The card hovers until the reader is in the window. For a photograph
        // there is no fall to wait for.
        if(!begun&&fair&&!panel.inert&&!lent&&(live||still||late)) begun=true;
        const stop=waiting?0:rested;
        if(begun&&time<stop&&blend===to) {
            // Someone who has all of the reader in view already is kept waiting
            // less. After the touch nothing is ever hurried.
            time=min(stop,time+dt*(time<0&&whole?2.2:1));
            if(!live&&time<0) time=0;
        }
        sceneTime+=dt;
        pan+=(target-pan)*(1-Math.exp(-5*dt));
        const more=proof!=='pin',near=(value,goal,rate)=>!live||Math.abs(goal-value)<.004?goal:value+(goal-value)*(1-Math.exp(-rate*dt));
        glass=live?clip(glass+max(-dt/.62,min(dt/.62,+more-glass))):+more;
        if(more) engravings.forEach((name,i)=>{ shown[i]=near(shown[i],+(name===proof),glass<.5?60:9); });
        sweep=near(sweep,+(more&&!waiting&&time>.02&&time<1.05),14);
        tone=near(tone,!more||waiting||time<1?0:example.miss?-1:1,11);
        const frame=approvalFrame(time,waiting);
        if(!live&&home.dataset.marks!==String(frame.marks)) home.dataset.marks=String(frame.marks);
        if(live&&pose(sceneTime,frame.check+fall,example.refused)) {
            home.classList.add('lit');
            window.polarisPassage?.ride?.();
        }
        if(begun&&!calm&&!waiting) update(time<1?0:1+example.beats.filter(v=>frame.check>=v).length);
        // At rest nothing is drawn.
        if(begun&&time<stop||live&&(Math.abs(target-pan)>.002||blend!==to||wallet&&waiting&&preview<2||moving())) schedule();
        else old=0;
    }
    function moving() {
        const more=proof!=='pin';
        return glass!==+more||more&&(engravings.some((name,i)=>shown[i]!==+(name===proof))||sweep||tone!==(waiting||time<1?0:example.miss?-1:1));
    }
    // Out of sight a check does not go on. Its verdict stands.
    function finish() {
        if(waiting||quiet.matches||!begun||step===4) return;
        time=rested;
        update(4);
    }
    function select(name) {
        for(const choice of choices) choice.checked=choice.value===name;
        controls.dataset.case=name;
        example=verdict(name);
        calm=false;
        if(quiet.matches) {
            time=rested;
            step=-1;
            update(4);
            return;
        }
        if(begun&&time<0) {step=-1;update(0);schedule();return;}
        // What lies on the glass is read again from there. What was thrown off
        // comes down. Neither has a verdict until the new check has given one.
        const height=begun&&last?last.offset[2]-down[2]:begun?0:above[2];
        from=begun&&last?{...last,offset:[...last.offset]}:null;
        if(begun) {
            drop=.2+.3*clip(height/38);
            time=-drop;
            section.classList.remove('read','refused');
        }
        begun=true;
        step=-1;
        update(0);
        schedule();
    }
    // The card that goes up to the star is one that passed. Once the words have
    // gone, the reader is as it was for a good card, and it stays so.
    function settle() {
        if(waiting) return;
        if(quiet.matches||example.name==='active'&&step===4) return;
        // On its way already, straight from the air. The rest waits until it is gone.
        if(!begun&&lent>0&&lent<1) return;
        reason.setAttribute('aria-live','off');
        const fell=last&&last.offset[2]-down[2]>.5;
        from=last&&{...last,speed:[0,0,0,0],offset:[...last.offset]};
        for(const choice of choices) choice.checked=choice.value==='active';
        controls.dataset.case='active';
        example=verdict('active');
        begun=calm=true;
        drop=fell||last?.refused?.2:.5;
        // A check that was still running comes to its yes on its own way there.
        time=last&&(fell||last.refused||time<rested)?-drop:rested;
        step=-1;
        update(4);
        photograph();
        schedule();
    }
    // The reader performs a demonstration. There are no operable keys.
    const approve=section.querySelector('.approve');
    function choose(name) {
        waiting=true;
        for(const choice of choices) choice.checked=choice.value===name;
        controls.dataset.case=name;
        example=verdict(name);
        write(rows[0].firstElementChild,example.title);
        calm=false;
        if(begun) {
            from=last&&ready&&!quiet.matches?{...last,speed:[0,0,0,0],offset:[...last.offset]}:null;
            drop=.42;
            time=from?-drop:0;
        }
        step=-1;
        section.classList.remove('read','refused','checking');
        approve.disabled=false;
        write(approve,'Try the door');
        reason.removeAttribute('aria-live');
        update(0);
        write(reason,'');
        say();
        home.dataset.marks='0';
        photograph();
        schedule();
    }
    controls.addEventListener('change',event=>choose(event.target.value));
    asks.addEventListener('change',event=>{
        proof=asks.dataset.case=event.target.value;
        home.dataset.proof=proof;
        choose(controls.dataset.case);
    });
    // The light in passage.js has to be on the card before anything answers. Whoever
    // asks sooner is brought to the reader, and answered when the light has landed.
    let hasty=-1e4;
    function kindle(on) {
        section.classList.toggle('dim',on===false);
        section.classList.toggle('kindled',on===true);
        if(on!==false&&performance.now()-hasty<2600) approve.click();
        hasty=-1e4;
    }
    approve.addEventListener('click',()=>{
        if(approve.disabled) return;
        window.polarisStage?.glide?.(section);
        if(section.classList.contains('dim')) { hasty=performance.now(); return; }
        const name=controls.dataset.case;
        if(!waiting) choose(name);
        waiting=false;
        approve.disabled=true;
        section.classList.add('checking');
        write(approve,'Checking');
        select(name);
    });
    function showDevice() {
        home.classList.toggle('wallet',wallet);
        walletView.setAttribute('aria-pressed',String(wallet));
        write(walletView,wallet?'Use the card':'Use a phone');
        write(note,wallet?'Wallet simulation':'Reader simulation');
    }
    approve.hidden=false;
    choose('active');
    walletView.hidden=false;
    if(wallet)showDevice();
    walletView.addEventListener('click',()=>{
        wallet=!wallet;
        preview=wallet?0:2;
        showDevice();
        choose(controls.dataset.case);
    });
    addEventListener('pointermove',e=>{
        if(!inFrame||quiet.matches||e.pointerType!=='mouse') return;
        target=e.clientX/innerWidth-.5;
        if(ready&&!frameId) schedule();
    },{passive:true});
    document.documentElement.addEventListener('pointerleave',()=>{ target=0; schedule(); });
    // passage.js has it built before anybody can stand here.
    let built=null;
    function early() {
        if(quiet.matches||ready) return Promise.resolve(ready);
        return built||=prime().then(loaded=>{
            built=null;
            ready=loaded;
            still=!loaded;
            if(still) photograph();
            schedule();
            return loaded;
        });
    }
    function wake() {
        schedule();
        if(quiet.matches||ready||still||!visible||!inFrame||lent)return;
        early();
    }
    // A quick scroll does not wait for pictures: they are in before it starts.
    function ahead() {
        for(const image of home.querySelectorAll('img')) image.loading='eager';
        unload();
    }
    const soon=()=>setTimeout(ahead,900);
    if(document.querySelector('.hero.shown')) soon();
    else document.addEventListener('plr-settled',soon,{once:true});
    function expose(on) {
        visible=on;
        if(on) {
            unload();
            wake();
        } else {
            cancelAnimationFrame(frameId);
            frameId=old=0;
            finish();
        }
    }
    if(window.PolarisGL) {
        window.PolarisGL.observe(home,on=>{inFrame=on;if(on)wake();});
        window.PolarisGL.observe(section,expose);
        const withdraw=()=>{
            if(!ready||canvas.parentElement!==home) return;
            // Coming back, the live reader takes over at once.
            photograph();
            home.classList.remove('lit');
            home.classList.add('returned');
            model.rest();
        };
        window.PolarisGL.leave([section],withdraw);
        window.PolarisGL.reside(canvas,{give:withdraw,take:()=>model.wake()});
    }
    else { inFrame=true; expose(true); }
    if('IntersectionObserver' in window) {
        new IntersectionObserver(entries=>{
            const seen=entries[entries.length-1].intersectionRatio;
            fair=seen>=.6;
            whole=seen>.97;
            if(seen<.2) finish();
            // A slow machine is not waited for: the photograph answers first.
            clearTimeout(patience);
            if(fair&&!begun&&!ready) patience=setTimeout(()=>{late=true;schedule();},1500);
            schedule();
        },{threshold:[0,.2,.6,.98]}).observe(home);
    }
    quiet.addEventListener('change',()=>{
        target=pan=0;
        begun=true;
        time=waiting?0:rested;
        from=null;
        if(quiet.matches) home.classList.remove('lit');
        if(!waiting) {step=-1;update(4);}
        if(visible)wake();
    });
    new ResizeObserver(schedule).observe(home);
    canvas.addEventListener('webglcontextrestored',()=>{ready=still=false;wake();});
    // Where the card is in the photograph of the reader.
    let screen={width:0,height:0};
    new ResizeObserver(()=>{
        screen={width:home.clientWidth,height:home.clientHeight};
        let top=0;
        for(let node=home;node&&node!==section;node=node.offsetParent) top+=node.offsetTop;
        // As far as the window can reach once a phone's bars have slid away.
        home.style.setProperty('--below','max(0px,100lvh - '+(top+screen.height-8).toFixed(0)+'px)');
    }).observe(home);
    function printed() {
        if(!screen.width||!screen.height) return null;
        const at=seat(screen.width,screen.height);
        if(wallet) {
            const phone=walletMotion(2),up=lift0(phone,at);
            return {held:true,angles:[phone.pitch,phone.yaw,phone.roll],x:up.x,y:up.y,span:up.size,offset:[0,27,1.18,0],spent:0};
        }
        return {angles:stand,x:at.x,y:at.y,span:at.size,
            offset:step===4&&example.refused?off:down,spent:+(step===4&&example.refused)};
    }
    // The closing scene takes the card from the reader and gives it back.
    // What a visitor has chosen stands for as long as its words can be read.
    function lend(amount) {
        // One that has not come down yet leaves from where it hovers. A check that is
        // running goes on: its words are changed only once nobody can see them.
        if(amount===lent) return;
        const handover=!!amount!==!!lent;
        if(handover) home.classList.toggle('lent',amount>0&&bare.isConnected);
        const dimmed=lent>=.51&&amount>=.51;
        // The card leaves the phone where it was held up, not where the phone goes after that.
        if(handover) parted=amount&&wallet?stance||printed():null;
        lent=amount;
        if(handover&&!lent&&!ready) wake();
        // Both canvases must change ownership in the same browser frame.
        if(handover&&ready&&inFrame&&!quiet.matches) {
            pose(sceneTime,approvalFrame(time,waiting).check+fall,example.refused);
        } else if(!dimmed) schedule();
    }
    // The light that passage.js carries here. It rests on the sun of the card,
    // wherever the card or the phone is held, and gives the answer: from the
    // chip through the stars to the sun for a yes. For a no it stops at the
    // last star and goes out. Under duress a second one leaves unseen.
    const engraved=[[-21.5,-1],[-19.18,-5.77],[-11.74,-8.8],[-4.19,-.26],[5.05,3.17],[18.84,4.48]];
    function onCard([a,b],{angles:[pitch,yaw,roll],x,y,span,offset}) {
        const {cos}=Math,[dx,dy,dz,turn]=offset;
        const p=a*cos(turn)-b*sin(turn)+dx,q=a*sin(turn)+b*cos(turn)+dy,r=.38+dz;
        const u=p*cos(yaw)-r*sin(yaw),d=p*sin(yaw)+r*cos(yaw),v=q*cos(pitch)+d*sin(pitch);
        const k=span/85.6*246/(246-d*cos(pitch)+q*sin(pitch));
        return [x+k*(u*cos(roll)-v*sin(roll)),y-k*(u*sin(roll)+v*cos(roll))];
    }
    function along(run) {
        for(let i=1;i<engraved.length;i++) {
            const [a,b]=engraved[i-1],[c,d]=engraved[i],far=Math.hypot(c-a,d-b);
            if(run<=far||i===engraved.length-1) return [lerp(a,c,min(1,run/far)),lerp(b,d,min(1,run/far))];
            run-=far;
        }
    }
    function spark() {
        const place=home.classList.contains('lit')&&origin()||printed();
        if(!place) return null;
        const at=waiting||calm||time<0?-1:time,said=at<0?-1:at-1-example.beats[2];
        const out={span:place.span,glow:1,flare:0,ember:0,ran:0,secret:example.secret&&said>0?said:0};
        let point=engraved[5],lift=0;
        if(at>=0&&at<1) {
            const k=ease(at/.8);
            point=[0,1].map(i=>lerp(engraved[5][i],engraved[0][i],k));
            lift=.11*sin(Math.PI*k);
            out.ran=at/1;
        } else if(at>=1) {
            const t=at-1;
            point=along(example.miss?0:example.refused?laststar*ease(t/.5):journey*ease(t/example.beats[2]));
            if(said>=0) {
                if(example.refused) {out.ember=ease(said/.18);out.glow=1-ease((said-.25)/.9);}
                else out.flare=Math.exp(-2.6*said);
            }
            out.ran=1;
        }
        // What it rests on, and where on it.
        out.on=[...point,place.held?99:0];
        [out.x,out.y]=onCard(point,place);
        out.y-=lift*place.span;
        return out;
    }
    // Whoever turns back finds the doors shut and may ask again.
    function leave() { if(!waiting||section.classList.contains('checking')) choose(controls.dataset.case); }
    window.polarisReader={lend,settle,leave,kindle,prime:early,
        get spark(){return quiet.matches?null:spark();},
        get wallet(){return wallet;},
        // Upright: where the sun of the card is in the box of the reader, and where its pillar begins.
        get seat(){
            const w=home.clientWidth,h=home.clientHeight;
            if(!w||!h) return null;
            const at=seat(w,h),place={angles:stand,x:at.x,y:at.y,span:at.size,offset:[0,0,-15,0]};
            return tall?{sun:onCard(engraved[5],{...place,offset:down}),foot:onCard([0,-96],place),r:.17*at.size,rim:onCard([0,43],place)[1]}:null;
        },
        get bare(){return bare.isConnected;},
        get stance(){return home.classList.contains('lit')?origin():bare.isConnected?printed():null;}};
})();
