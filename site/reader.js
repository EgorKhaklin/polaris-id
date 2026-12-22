// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Three cases from polaris_card/test_verifier_device.py, illustrated
// locally. This scene never talks to a reader or handles a credential.
(() => {
    'use strict';
    const section=document.getElementById('reader');
    if(!section) return;
    const canvas=section.querySelector('canvas'),home=canvas.parentElement;
    const {min,max,sin,cos}=Math;
    const clip=x=>min(1,max(0,x));
    const ease=x=>clip(x)**2*(3-2*clip(x));
    const rise=(t,a,b)=>ease((t-a)/(b-a));
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');

    // Millimetres, front of the glass at z = 0. Five concentric parts in
    // the case, a bezel, three isolated windows and four recessed screws.
    function casework(part) {
        part(0,0,54,40,9,-15,4,0,20,1.3);
        part(0,0,57,43,11,-10.8,6.2,1,24,2.38);
        part(0,0,56.82,42.82,10.82,-7.52,1.26,2,24,.43);
        part(0,0,56.45,42.45,10.45,-6.73,.61,0,24,.225);
        part(0,0,56.89,42.89,10.89,-4.25,4.57,1,24,1.42);
        part(0,0,55.86,41.86,9.86,-1.92,.77,2,24,.306);
        part(0,0,55.37,41.37,9.37,-1.26,1.075,3,24,.41);
        part(0,0,53.78,39.78,7.78,-.826,.82,2,24,.308);
        part(0,0,53.27,39.27,7.27,-.44,.88,4,24,.415);
        for(const x of [-1,1]) for(const y of [-1,1]) {
            part(x*48,y*34,1.79,1.79,1.79,.056,.16,0,12);
            part(x*48,y*34,1.325,1.325,1.325,.139,.21,5,12);
        }
        for(let j=0;j<3;j++) {
            const x=(j-1)*14.68;
            part(x,-33.8,6.47,1.386,1.386,.048,.185,0,10);
            part(x,-33.8,6.16,.979,.979,.191,.245,6+j,10,.118);
        }
    }

    const shade=`
    precision highp float;
    uniform vec4 offset;
    uniform vec3 lamps;
    uniform float time,signalAge,refused;
    uniform sampler2D room,printing;
    varying vec3 local,N0,toEye;
    varying vec2 id;
    const vec3 brass=vec3(1.,.697,.328);
    const vec3 silver=vec3(.637,.792,1.);
    const vec3 pearl=vec3(1.,.849,.589);
    float noise(vec2 p) {
        vec3 q=fract(vec3(p.xyx)*vec3(.1031,.103,.0973));
        q+=dot(q,q.yzx+33.33);
        return fract((q.x+q.y)*q.z);
    }
    float lobe(float d,float w) {float u=d/w;return 1./(1.+u*u);}
    float box(vec2 p,vec2 d,float r) {
        vec2 q=abs(p)-d+r;
        return length(max(q,0.))+min(max(q.x,q.y),0.)-r;
    }
    vec3 light(vec3 r,float rough,float grain) {
        vec2 uv=.5+.48*r.xy;
        float a=.46+.33*rough;
        float beam=r.x-.19*r.y+.16*sin(time*.72);
        float north=lobe(beam-.29,.03+.077*rough);
        float vault=lobe(beam+.14,.11+.09*rough);
        float wick=lobe(r.y+.184,.042+rough*.117)*(.59+.39*cos(r.x*28.))*(.95+.07*sin(time*4.26));
        float gild=lobe(beam+.64,.079+.21*rough);
        return a*texture2D(room,uv).rgb+silver*(.48*north+.247*vault)+brass*(.71*wick+.53*gild)+pearl*(.048+.03*grain);
    }
    void main() {
        vec2 p=local.xy;
        float kind=floor(mod(id.y,16.)+.5);
        bool edge=id.y>15.5;
        vec3 N=normalize(N0),V=normalize(toEye);
        float facing=max(0.,dot(N,V));
        float rim=pow(1.-facing,3.);
        vec2 uv=p+vec2(0.,local.z);
        float grain=noise(floor(uv*12.8))-.5;
        float brush=noise(floor(vec2(uv.x*.72+grain,uv.y*31.)))-.5;
        float satin=brush*.24+grain*.048;
        vec3 rays=light(reflect(-V,N),.58,grain);
        vec3 glint=light(reflect(-V,normalize(N+vec3(satin*.21,satin*.07,0.))),.19,grain);
        float top=.51+.49*max(dot(N,normalize(vec3(-.3,.8,.64))),0.);
        vec3 amber=vec3(1.,.314,.144);
        vec3 tell=mix(pearl,amber,refused);
        vec3 color=vec3(.0);
        if(kind<.5){
            color=vec3(.027+.011*grain)+rays*.092;
        } else if(kind<1.5) {
            float cut=lobe(local.z+10.5,.12);
            color=vec3(.071,.068,.069)*top+.36*rays+glint*(.122+.27*rim)+vec3(.038*grain+.021*brush);
            color*=1.-.46*cut;
        } else if(kind<2.5) {
            color=brass*(.18+.293*top+satin)+glint*.76;
        } else if(kind<3.5) {
            color=vec3(.073,.068,.066)+brass*(.14*top+.064*brush)+rays*.41;
        } else if(kind<4.5) {
            vec2 a=p-vec2(0.,2.8);
            float dist=length(a);
            float ang=atan(a.y,a.x);
            float bezel=box(p,vec2(52.45,38.45),6.45);
            float field=box(a,vec2(45.,29.57),5.);
            float tick=pow(abs(cos(ang*56.)),16.)*lobe(dist-23.7,.9);
            float die=lobe(dist-22.42,.065)+.41*lobe(dist-24.8,.149)+.52*tick;
            float incise=texture2D(printing,vec2(.5,.25)+vec2(18.84+.674*a.x,-4.48-.674*a.y)/vec2(85.6,107.96)).a;
            float logo=incise*(1.-smoothstep(10.02,10.7,dist));
            float contour=.46*lobe(bezel,.116)+.53*lobe(field,.096);
            color=vec3(.041,.043,.052)+vec3(.024*grain)+(.186+.25*rim)*rays;
            color+=brass*(.21+.213*top+.086*brush)*(logo+die+contour);
            float c=cos(offset.w),s=sin(offset.w);
            vec2 shift=offset.xy+vec2(.24,-.238)*offset.z;
            float signedDist=box(mat2(c,-s,s,c)*(p-shift),vec2(42.8,26.99),3.18);
            float softness=.82+offset.z*.332;
            float ao=1.-smoothstep(-softness,softness,signedDist);
            color*=1.-ao*(.76-.01*offset.z);
            float wave=signalAge*24.;
            float pulse=lobe(dist-wave,2.3)+.55*lobe(dist-wave+8.3,1.4);
            color+=brass*(.49*die+.48*contour+.16)*pulse*smoothstep(0.,.24,signalAge);
            for(int i=0;i<3;i++) {
                vec2 pLed=p-vec2((float(i)-1.)*14.68,-33.8);
                float glow=lobe(max(0.,abs(pLed.x)-4.2),2.84)*lobe(pLed.y,2.31);
                color+=glow*(i<2?pearl:tell)*lamps[i]*.55;
            }
        } else if(kind<5.5) {
            vec2 pos=abs(p)-vec2(48.,34.);
            float screw=lobe(pos.y-.49*pos.x,.121)+lobe(pos.x+.49*pos.y,.121);
            color=(pearl*.275+glint*.374)*(1.-clamp(screw,0.,1.)*.86);
        } else {
            float brightness=kind<6.5?lamps.x:kind<7.5?lamps.y:lamps.z;
            float sheen=lobe(p.y+33.8,.84);
            color=glint*.18+vec3(.093)*(edge?.45:1.)+(kind<7.5?pearl:tell)*brightness*(.94+.56*sheen+.2*grain);
        }
        if(edge) color+=pearl*rim*.11;
        gl_FragColor=vec4(color,1.);
    }`;
    async function mount(gl,make,vertex) {
        const {prepare,mesh}=window.PolarisGL;
        const {object,u}=await prepare(gl,vertex,shade,'Contactless reader');
        const body=mesh(gl,object,make(casework),{at:3,normal:3,part:2});
        gl.uniform1i(u.printing,0);
        gl.uniform1i(u.room,1);
        return (setup,state)=>{
            gl.useProgram(object);
            setup(u);
            gl.uniform1f(u.refused,+state.refused);
            gl.uniform3fv(u.lamps,state.lamps);
            gl.uniform1f(u.signalAge,state.age);
            body.bind();
            gl.drawArrays(gl.TRIANGLES,0,body.count);
        };
    }
    const model=window.polarisLaminator?.(canvas,()=>home.classList.remove('lit'),mount);
    const prime=()=>model?.prime()||Promise.resolve(false);
    const beats=[1.29,1.96,2.67];
    const controls=section.querySelector('.scenarios');
    const rows=[...section.querySelectorAll('dd')];
    const output=section.querySelector('.decision');
    const buttons=[...controls.querySelectorAll('button')];
    const examples={
        active:{label:'Active',refused:false,reason:'The card is active and the signed report is current.'},
        revoked:{label:'Revoked',refused:true,reason:'The card responds, but its issuer has revoked it.'},
        stale:{label:'Too old',refused:true,reason:'The report is too old to confirm the card is active.'}
    };
    let target=0,pan=0,previous=null,returning=null;
    function pose(t,progress,refused,interactive=false) {
        const stopped=quiet.matches;
        if(stopped) { progress=8;t=2; }
        const onset=rise(progress,0,1.42);
        const lift=rise(progress,3.49,5.34);
        const up=1-onset+lift;
        const touch=max(0,progress-1.33);
        const water=stopped?0:.78*sin(t*.884);
        const distance=1.18+((interactive?31:41)+water)*up+1.11*Math.exp(-touch*7)*Math.abs(sin(touch*13));
        const x=up*((interactive?2.71:4.71)+.744*water);
        const y=3.11-.78*up;
        const angle=.019+up*((interactive?.107:.173)+.03*sin(t*.594));
        const data={
            offset:[x,y,distance,angle],
            age:progress-1.07,
            lamps:beats.map(v=>rise(progress,v-.13,v+.14)),
            refused:+refused,
            expose:rise(progress,1.31,1.99)*(1-rise(progress,2.93,3.95))
        };
        // The reader on the page and the one in the film share the same
        // optics. Only the interactive one can be interrupted mid-approach.
        if(interactive) {
            if(returning&&progress<reportBeat&&!stopped) {
                const {from,duration}=returning;
                const u=clip(1+(progress-reportBeat)/duration),weight=ease(u);
                const decay=1-rise(u,0,.73);
                for(let i=0;i<data.offset.length;i++) {
                    const tangent=from.velocity[i]*duration*u*(1-u)**2;
                    data.offset[i]=from.offset[i]*(1-weight)+data.offset[i]*weight+tangent;
                }
                data.offset[2]=max(1.18,data.offset[2]);
                data.lamps=from.lamps.map((v,i)=>i===2?decay*v:v+(1-v)*weight);
                data.refused=from.refused;
                data.expose=from.expose+(data.expose-from.expose)*weight;
                data.age=from.age*(1-weight)+data.age*weight;
            } else returning=null;
            const dt=previous?t-previous.time:0;
            data.velocity=data.offset.map((x,i)=>dt>.001&&dt<.1?(x-previous.offset[i])/dt:0);
            data.time=t;
            previous=data;
        }
        return model?.render(t,(w,h)=>{
            const pitch=.847+.039*cos(t*.459);
            const yaw=-.213+.043*sin(t*.611)+pan*.185;
            const roll=.038+.03*cos(t*.413);
            const span=min(.575*w,(interactive?.658:.687)*h);
            return [pitch,yaw,roll,.489,interactive?.505:.481,span,0];
        },[.5,.5,2,data.expose],[pan,0],data);
    }
    let ready=false,visible=false,inFrame=false,cued=!('IntersectionObserver' in window),started=null,frameId=0,old=0,paused=null,sceneTime=2;
    const reportBeat=2.12;
    let example=examples.active,step=-1,reportOnly=false;
    const captions=new WeakMap();
    // Write the new text at once and let it come up to full strength. There
    // is never an old verdict, or an empty line, beside a new choice.
    function inscribe(node,text,tone='',complete) {
        const changed=node.textContent!==text;
        captions.get(node)?.cancel();
        captions.delete(node);
        node.textContent=text;
        node.className=tone;
        complete?.();
        if(quiet.matches||!node.animate||!visible||!changed)return;
        const reveal=node.animate([{opacity:.24,translate:'0 .17em'},{opacity:1,translate:'none'}],
            {duration:310,easing:'cubic-bezier(.15,.61,.23,1)'});
        captions.set(node,reveal);
        reveal.onfinish=()=>{if(captions.get(node)===reveal)captions.delete(node);};
    }
    function update(next) {
        if(next===step) return;
        step=next;
        const finished=next===3;
        const values=['Verified','Verified',example.label];
        rows.forEach((value,i)=>{
            inscribe(value,next>i?values[i]:next===i?'Checking':'—',
                next>i?(i===2&&example.refused?'no-match':'confirmed'):'');
        });
        if(!finished)output.setAttribute('aria-busy','true');
        const title=finished?(example.refused?'Declined':'Accepted'):'Reading';
        if(next===0||finished||(reportOnly&&next===2)) {
            inscribe(output.firstElementChild,title,'',()=>output.classList.toggle('declined',finished&&example.refused));
            const pending=reportOnly?'Checking the new signed status report.':'Checking the card, the issuer’s signature and the status report.';
            inscribe(output.lastElementChild,finished?example.reason:pending,
                '',()=>{if(finished)output.setAttribute('aria-busy','false');});
        }
    }
    function schedule() {
        if(!frameId&&visible&&!document.hidden&&canvas.parentElement===home) frameId=requestAnimationFrame(play);
    }
    function play(now) {
        frameId=0;
        if(!visible||document.hidden||canvas.parentElement!==home) return;
        // The card hovers until half of the instrument is on screen, so
        // that its approach is seen. A deliberate choice starts it early
        // and still finishes if someone scrolls down to the verdict.
        if(started===null) {
            if(!inFrame) return;
            if(cued||quiet.matches) started=now+180;
        }
        const dt=old?min(.11,max(0,(now-old)*.001)):0;
        sceneTime+=dt;
        const elapsed=started===null?0:(now-started)*.001;
        const progress=quiet.matches?8:reportOnly?reportBeat+elapsed:max(0,elapsed*1.18);
        pan+=(target-pan)*(1-Math.exp(-5*dt));
        old=now;
        if(!quiet.matches && ready && inFrame && pose(sceneTime,progress,example.refused,true)) home.classList.add('lit');
        update(max(reportOnly?2:0,beats.filter(v=>progress>=v).length));
        if(!quiet.matches && ((ready&&inFrame)||progress<3)) schedule();
    }
    function select(button) {
        if(step>=0&&step<3&&example===examples[button.dataset.case])return;
        buttons.forEach(b=>b.setAttribute('aria-pressed',String(button===b)));
        example=examples[button.dataset.case];
        // It is still the same card. A new report leaves both completed
        // checks intact. If the first read is in flight, finish that read.
        if(step<2 && started!==null && !quiet.matches)return;
        reportOnly=step>=2;
        returning=reportOnly&&previous&&!quiet.matches?
            {from:previous,duration:.23+.39*clip(previous.offset[2]/32)}:null;
        started=performance.now()+(returning?returning.duration*1000:0);
        step=-1;
        update(quiet.matches?3:reportOnly?2:0);
        schedule();
    }
    for(const button of buttons) button.addEventListener('click',()=>select(button));
    update(quiet.matches?3:0);
    controls.hidden=false;
    section.addEventListener('pointermove',e=>{
        if(!quiet.matches&&e.pointerType==='mouse') target=e.clientX/innerWidth-.5;
    });
    section.addEventListener('pointerleave',()=>{ target=0; });
    const soon=window.PolarisGL?.quietly||(work=>work());
    let asked=false;
    function wake() {
        schedule();
        if(quiet.matches||ready||asked)return;
        asked=true;
        soon(()=>{
            asked=false;
            prime().then(loaded=>{ready=loaded;schedule();});
        },true);
    }
    function expose(on) {
        visible=on;
        if(on) {
            if(started!==null&&paused!==null)started+=performance.now()-paused;
            paused=null;
            wake();
        } else {
            paused=performance.now();
            cancelAnimationFrame(frameId);
            frameId=old=0;
        }
    }
    if(window.PolarisGL) {
        window.PolarisGL.observe(home,on=>{inFrame=on;if(on)schedule();},()=>{if(!quiet.matches)prime();});
        window.PolarisGL.observe(section,expose);
        if(!cued) {
            const cue=new IntersectionObserver(entries=>{
                if(!entries.some(entry=>entry.isIntersecting))return;
                cue.disconnect();
                cued=true;
                schedule();
            },{threshold:.55});
            cue.observe(home);
        }
    }
    else { inFrame=cued=true; expose(true); }
    quiet.addEventListener('change',()=>{
        started=performance.now()-8000;
        target=pan=0;
        returning=previous=null;
        if(quiet.matches){
            home.classList.remove('lit');
            update(3);
        }
        if(visible)wake();
    });
    new ResizeObserver(schedule).observe(home);
    canvas.addEventListener('webglcontextrestored',()=>{ready=false;wake();});
    function relocate(container) {
        if(canvas.parentElement===(container||home)) return;
        (container||home).append(canvas);
        if(!container) schedule();
    }
    window.polarisReader={prime,relocate,draw:pose};
})();
