// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A card on a reader, illustrated locally: active, revoked and under duress.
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
    const stacked=matchMedia('(max-width: 860px), (max-aspect-ratio: 1.08)');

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
    uniform sampler2D room;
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
            float bezel=box(p,vec2(52.45,38.45),6.45);
            // Only the rings of the antenna's field are cut into the glass.
            // An emblem or a frame here would pass for a card left behind.
            float die=.62*lobe(dist-6.4,.075)+.5*lobe(dist-12.6,.07)+.38*lobe(dist-18.8,.065)+.27*lobe(dist-25.,.06);
            float contour=.46*lobe(bezel,.116);
            color=vec3(.041,.043,.052)+vec3(.024*grain)+(.186+.25*rim)*rays;
            color+=brass*(.21+.213*top+.086*brush)*(die+contour);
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
    const model=window.polarisLaminator?.(canvas,()=>{
        home.classList.remove('lit');
        ready=false;
        still=true;
        photograph();
        schedule();
    },mount);
    const prime=()=>model?.prime()||Promise.resolve(false);
    const lerp=(a,b,k)=>a+(b-a)*k;
    // One clock carries the card, its light, the lamps, the rows, the word and
    // the candles. It counts seconds from the touch and is negative in the air.
    // The two answers share their first two beats. Then a yes comes on the next
    // one, and a no holds its breath.
    // Quick enough that a visitor who swipes on has read the yes before the card is gone.
    const passes=[.15,.3,.45],fails=[.15,.3,1.05];
    const fall=.45,rested=3;
    // Millimeters and radians: held over the glass, on it, and thrown off.
    const above=[3.279,-9.67,32.945,.2068],down=[0,3.11,1.18,.019],off=[10.279,7.33,39.945,.2538];
    // The engraved line from the chip through the stars to the sun, in
    // millimeters, and how much of it there is before the sun.
    const journey=48.44,laststar=34.59;
    // It stands on the stone of ledge.py, turned nine degrees, and does not sway.
    const stand=[.8846,.1946,-.2495];
    const controls=section.querySelector('.scenarios');
    const choices=[...controls.querySelectorAll('input')];
    const rows=[...section.querySelectorAll('.findings > div')];
    const panel=section.querySelector('.reader-panel');
    const word=section.querySelector('.decision strong');
    const reason=section.querySelector('.reason');
    const aside=section.querySelector('.aside');
    const active={beats:passes,refused:false,label:'Active',word:'Yes.',
        reason:'Accepted. The issuer confirms that the card is active.'};
    const examples={
        active,
        // The very same answer. The second PIN is known to the visitor and to the
        // issuer, which holds the other key and is asked in every one of these cases.
        duress:{...active,aside:'A second PIN recorded a duress signal. The reader saw the same response.'},
        revoked:{beats:fails,refused:true,label:'Revoked',word:'No longer.',
            reason:'Declined. The card responds, but its issuer has revoked it.'}
    };
    let target=0,pan=0;
    // The optics of the last frame, and how far the card is off the reader.
    let stance=null,lent=0;
    // Where the card was let go, and how long it takes to come down from there.
    let last=null,from=null,drop=fall,calm=false;
    // The card on the page at one moment of the clock.
    function trial(T,refused) {
        const [,,verdict]=refused?fails:passes;
        const u=clip(1+T/drop),w=T<0?u**2.2:1,start=from?.offset||above;
        const offset=down.map((v,i)=>lerp(start[i],v,w)+(from?from.speed[i]*drop*u*(1-u)**2:0));
        const touch=max(0,T),said=touch-verdict;
        offset[2]=max(down[2],offset[2])+1.9*clip((start[2]-down[2])/20)*Math.exp(-touch*10.5)*Math.abs(sin(touch*19.5));
        if(refused&&said>0) {
            const k=1-(1-clip(said/.6))**3;
            offset.forEach((v,i)=>{offset[i]=lerp(v,off[i],k);});
        }
        const no=refused&&said>=0;
        // The light sets out from the chip and is at the sun with the yes. A card
        // that is refused keeps it waiting at the last star.
        const run=refused?laststar*ease(touch/.5):journey*ease(touch/verdict);
        const data={
            offset,
            age:T<0?0:T*1.5+.35,
            // A lamp strikes brighter than it burns. The ember does not, or it would be yellow.
            lamps:(refused?fails:passes).map((v,i)=>touch>=v?1+(refused&&i===2?0:.8)*Math.exp(-7*(touch-v)):0),
            refused:+no,
            // Gold means valid. It goes out of a card that is refused, all at once.
            spent:+no,
            trace:[run,T<0||no?0:said<0?1:Math.exp(-3.2*said)],
            expose:0
        };
        if(from&&T<0) {
            data.refused=from.refused*(1-w);
            data.spent=from.spent*(1-w);
        }
        // Given back for the last scene it is simply a good card again.
        if(calm) {
            data.lamps=(from?.lamps||[1,1,1]).map(v=>lerp(v,1,w));
            data.trace=[0,0];
        }
        return data;
    }
    // The same reader in the film, which takes its time.
    function scene(t,progress,refused) {
        const beats=[1.29,1.96,2.67];
        const up=1-rise(progress,0,1.42)+(refused?rise(progress,3.49,5.34):0);
        const touch=max(0,progress-1.33),water=.78*sin(t*.884);
        return {
            offset:[up*(4.71+.744*water),3.11-.78*up,
                1.18+(41+water)*up+1.11*Math.exp(-touch*7)*Math.abs(sin(touch*13)),
                .019+up*(.173+.03*sin(t*.594))],
            age:progress-1.07,
            lamps:beats.map(v=>rise(progress,v-.13,v+.14)),
            refused:+refused,
            spent:refused?rise(progress,2.67,3.7):0,
            expose:rise(progress,1.31,1.99)*(1-rise(progress,2.93,3.95))
        };
    }
    function pose(t,progress,refused,interactive=false) {
        if(quiet.matches) { progress=8;t=2; }
        const data=interactive?trial(progress-fall,refused):scene(t,progress,refused);
        if(interactive) {
            const dt=last?t-last.time:0;
            data.speed=data.offset.map((x,i)=>dt>.001&&dt<.1?(x-last.offset[i])/dt:0);
            data.time=t;
            last=data;
        }
        // Its shadow on the glass gets softer and goes as the card is lifted,
        // and the lamps go out behind it.
        const state=interactive&&lent?{...data,lent:true,
            offset:data.offset.map((x,i)=>i===2?min(76,x+150*lent):x),
            lamps:data.lamps.map((v,i)=>v*(1-rise(lent,.1+.05*i,.34+.05*i)))}:data;
        return model?.render(t,(w,h)=>{
            const [pitch,yaw,roll]=stand;
            const span=min(.575*w,(interactive?.658:.687)*h);
            if(interactive) stance={angles:[pitch,yaw,roll],x:.489*w,y:.505*h,span,offset:data.offset,spent:data.spent};
            return [pitch,yaw,roll,.489,interactive?.505:.481,span,0];
        },[.5,.5,2,data.expose],[pan,0],state);
    }
    let ready=false,still=false,late=false,visible=false,inFrame=false,begun=false,toured=false;
    // At least 60% of the reader is in the window, and all of it.
    let fair=!('IntersectionObserver' in window),whole=false;
    let time=-fall,sceneTime=2,frameId=0,old=0,turn=0,patience=0;
    let example=active,step=-1;
    const print=home.querySelector('img');
    // The same photograph without its card, for a visitor who goes on to the
    // last scene before the live reader has taken the photograph's place.
    const bare=new Image();
    bare.alt='';
    bare.className='bare';
    function unload() {
        if(bare.src||ready||quiet.matches) return;
        bare.src='card/reader-bare.webp';
        bare.decode().then(()=>print.after(bare),()=>{});
    }
    // The photograph shows what the live reader shows once it is at rest.
    function photograph() {
        const src='card/reader'+(step<3?'.webp?2':(example.refused?'-refused':'-rest')+'.webp');
        if(print.getAttribute('src')!==src) print.src=src;
    }
    function write(node,text) {
        if(node.textContent!==text) node.textContent=text;
    }
    // The rows change in the frame in which their lamp does, and so does the word.
    function update(next) {
        if(next===step) return;
        step=next;
        const finished=next===3,values=['Verified','Verified',example.label];
        rows.forEach((row,i)=>{
            write(row.lastElementChild,next>i?values[i]:'Checking');
            row.className=next>i?(i===2&&example.refused?'no-match':'confirmed'):'';
        });
        write(aside,finished&&example.aside||'');
        aside.classList.toggle('told',!!aside.textContent);
        if(!finished) return;
        word.textContent=example.word;
        reason.textContent=example.reason;
        section.classList.add('read');
        section.classList.toggle('refused',example.refused);
        if(!ready||quiet.matches) photograph();
        // The word is driven home like a seal and stops dead.
        if(!calm&&visible&&!quiet.matches) word.animate?.([{scale:1.05},{scale:1}],{duration:130,easing:'cubic-bezier(.7,0,1,1)'});
        arm();
    }
    // A visitor who only watches is shown the other answer too, once: when the
    // yes has stood for two seconds in a page that is not moving.
    function arm() {
        clearTimeout(turn);
        turn=0;
        if(toured||step!==3||example!==active||!fair||!visible||document.hidden||quiet.matches) return;
        turn=setTimeout(()=>{
            turn=0;
            if(toured||!fair||!visible||panel.inert||lent>0||panel.contains(document.activeElement)) return;
            toured=true;
            // Nobody asked for this one, so it is shown and not announced.
            reason.setAttribute('aria-live','off');
            select('revoked');
        },2000);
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
        // The card hovers until the reader is in the window. For a photograph
        // there is no fall to wait for.
        if(!begun&&fair&&!panel.inert&&(live||still||late)) begun=true;
        if(begun&&time<rested) {
            // Someone who has all of the reader in view already is kept waiting
            // less. After the touch nothing is ever hurried.
            time=min(rested,time+dt*(time<0&&whole?2.2:1));
            if(!live&&time<0) time=0;
        }
        sceneTime+=dt;
        pan+=(target-pan)*(1-Math.exp(-5*dt));
        if(live&&pose(sceneTime,time+fall,example.refused,true)) home.classList.add('lit');
        if(begun&&!calm) update(example.beats.filter(v=>time>=v).length);
        // At rest nothing is drawn.
        if(begun&&time<rested||live&&Math.abs(target-pan)>.002) schedule();
        else old=0;
    }
    // The verdict stands at once. Nobody leaves on a row that is still waiting.
    function finish() {
        if(quiet.matches||!begun||step===3) return;
        time=rested;
        update(3);
        schedule();
    }
    function select(name) {
        for(const choice of choices) choice.checked=choice.value===name;
        example=examples[name];
        clearTimeout(turn);
        turn=0;
        calm=false;
        if(quiet.matches) {
            step=-1;
            update(3);
            return;
        }
        // Still on its way down, it lands as the card that was chosen last.
        if(begun&&time<0) return;
        // What lies on the glass is read again from there. What was thrown off
        // comes down. Neither has a verdict until the new check has given one.
        const height=begun&&last?last.offset[2]-down[2]:begun?0:above[2];
        from=begun&&last?{...last,offset:[...last.offset]}:null;
        if(begun) {
            drop=.2+.3*clip(height/38);
            time=height>.5?-drop:0;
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
        if(quiet.matches||example===active&&step===3) return;
        reason.setAttribute('aria-live','off');
        const fell=last&&last.offset[2]-down[2]>.5;
        from=last&&{...last,speed:[0,0,0,0],offset:[...last.offset]};
        for(const choice of choices) choice.checked=choice.value==='active';
        example=active;
        toured=begun=calm=true;
        drop=.2;
        time=fell||last?.refused?-drop:rested;
        step=-1;
        update(3);
        photograph();
        schedule();
    }
    controls.addEventListener('click',event=>{
        if(event.target.name!=='case') return;
        toured=true;
        reason.removeAttribute('aria-live');
        select(event.target.value);
    });
    controls.addEventListener('change',event=>{
        if(examples[event.target.value]===example) return;
        toured=true;
        reason.removeAttribute('aria-live');
        select(event.target.value);
    });
    panel.addEventListener('focusout',arm);
    addEventListener('scroll',()=>{if(turn)arm();},{passive:true});
    choices[0].checked=true;
    if(quiet.matches) { begun=true; time=rested; }
    update(quiet.matches?3:0);
    addEventListener('pointermove',e=>{
        if(!inFrame||quiet.matches||e.pointerType!=='mouse') return;
        target=e.clientX/innerWidth-.5;
        if(ready&&!frameId) schedule();
    },{passive:true});
    document.documentElement.addEventListener('pointerleave',()=>{ target=0; schedule(); });
    const soon=window.PolarisGL?.quietly||(work=>work());
    let asked=false;
    function wake() {
        schedule();
        if(quiet.matches||ready||asked)return;
        asked=true;
        soon(()=>{
            asked=false;
            prime().then(loaded=>{
                ready=loaded;
                still=!loaded;
                if(still) photograph();
                schedule();
            });
        },true);
    }
    function expose(on) {
        visible=on;
        if(on) {
            unload();
            wake();
            arm();
        } else {
            cancelAnimationFrame(frameId);
            frameId=old=0;
            finish();
            arm();
        }
    }
    if(window.PolarisGL) {
        window.PolarisGL.observe(home,on=>{inFrame=on;if(on)schedule();},()=>{if(!quiet.matches)prime();});
        window.PolarisGL.observe(section,expose);
        window.PolarisGL.leave([section],()=>{
            if(!ready||canvas.parentElement!==home) return;
            // Coming back, the live reader takes over at once.
            photograph();
            home.classList.remove('lit');
            home.classList.add('returned');
            model.rest();
        });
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
            arm();
            schedule();
        },{threshold:[0,.2,.6,.98]}).observe(home);
    }
    quiet.addEventListener('change',()=>{
        target=pan=0;
        begun=true;
        time=rested;
        from=null;
        if(quiet.matches) home.classList.remove('lit');
        step=-1;
        update(3);
        if(visible)wake();
    });
    new ResizeObserver(schedule).observe(home);
    canvas.addEventListener('webglcontextrestored',()=>{ready=false;wake();});
    // Where the card is in the photograph of the reader.
    let screen={width:0,height:0};
    new ResizeObserver(()=>{screen={width:canvas.clientWidth,height:canvas.clientHeight};}).observe(canvas);
    const printed=()=>({angles:stand,x:.489*screen.width,y:.505*screen.height,span:min(.575*screen.width,.658*screen.height),
        offset:step<3?above:example.refused?off:down,spent:+(step===3&&example.refused)});
    function relocate(container) {
        if(canvas.parentElement===(container||home)) return;
        (container||home).append(canvas);
        if(!container) schedule();
    }
    // The closing scene takes the card from the reader and gives it back.
    // What a visitor has chosen stands for as long as its words can be read.
    function lend(amount) {
        if(amount>0) {
            if(panel.inert||example===active) settle();
            else finish();
        }
        home.classList.toggle('lent',amount>0&&bare.isConnected);
        if(amount===lent) return;
        lent=amount;
        schedule();
    }
    window.polarisReader={prime,relocate,lend,settle,draw:pose,
        get bare(){return bare.isConnected;},
        get stance(){return canvas.parentElement!==home?null:home.classList.contains('lit')?stance:bare.isConnected?printed():null;}};
})();
