// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// What follows the doors: five shots, each with one thing in the middle and
// one line under it. Something stays from most of them to the next: the card
// from the nave to the vault, the stone behind the dial, the gold of the
// windows in the candles. Twice it is dark. The film ends on the star, and
// the page returns out of the dark.
(() => {
    'use strict';
    const root=document.documentElement;
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    if(!root.classList.contains('lock')||quiet.matches) return;
    const audio=document.getElementById('soundtrack');
    const hero=document.getElementById('hero');
    const skip=document.querySelector('.skip');
    const card=window.polarisCard,dial=window.polarisDial,reader=window.polarisReader;
    if(!hero||!audio||!card||!dial||!reader) return;
    const life=new AbortController();
    const signal=life.signal;
    // From the invitation to the last picture there is no page: no header,
    // no controls and no captions but those of the film.
    root.classList.add('playing');
    const section=document.createElement('div');
    section.className='recital';
    section.setAttribute('aria-hidden','true');
    function make(node,tag,style,words) {
        const element=document.createElement(tag);
        element.className=style;
        if(words) element.textContent=words;
        node.append(element);
        return element;
    }
    function picture(entry,node,file,style='place') {
        const frame=document.createElement('picture');
        const light=document.createElement('source');
        light.type='image/avif';
        light.srcset='cathedral/'+file+'.avif';
        const print=document.createElement('img');
        print.className=style;
        print.alt='';
        frame.append(light,print);
        node.append(frame);
        print.src='cathedral/'+file+'.webp';
        entry.needs.push(print.decode());
        return print;
    }
    const clamp=v=>Math.max(0,Math.min(1,v));
    const smooth=x=>clamp(x)**2*(3-2*clamp(x));
    const rise=(t,start,duration)=>smooth((t-start)/duration);
    const interval=(t,start,end,a=1,b=1)=>rise(t,start,a)*(1-rise(t,end-b,b));
    function light(el,value) {
        const next=value.toFixed(3);
        if(el.style.opacity!==next) el.style.opacity=next;
    }
    const say=(el,t,on,off)=>light(el,interval(t,on,off,.36,.3));

    // All times are seconds of the score, which starts with the walk. The
    // doors give way at 32.5.
    const upright=matchMedia('(max-aspect-ratio: 1.08)');
    const shots=[],measures=[];
    const ground=make(section,'div','recital-ground');
    function shot(from,to,name,play,up=.5,down=.4) {
        const scene=make(section,'div','movement '+name);
        const place=make(scene,'div','room');
        const entry={from,to,name,scene,place,play,up,down,needs:[],instrument:null,plate:null,atmosphere:null};
        shots.push(entry);
        return entry;
    }
    const caption=(entry,words,style='')=>make(entry.scene,'p','recital-line '+style,words);
    const note=(entry,words)=>make(entry.scene,'p','recital-note',words);
    let dark;
    function compose() {
        // It is the card of the nave. The nave goes dark around it, and it
        // comes to the middle, opens on what it holds, and closes. Open, it
        // stays clear of the line in every window.
        let zoom=.9,shift=-.107;
        measures.push(()=>{
            const low=innerHeight<=500;
            zoom=upright.matches?.945:Math.min(.9,Math.max(low?.79:.82,1.427*innerHeight/innerWidth));
            shift=upright.matches?-.148:low?-.127:-.107;
        });
        const opening=shot(37.75,44.7,'vault',t=>{
            light(opening.place,rise(t,38.2,.8));
            opening.place.style.transform='scale('+(1.04+.1*rise(t,38,7)).toFixed(5)+') rotate('+(-1.2+2.6*rise(t,38,7)).toFixed(4)+'deg)';
            const amount=rise(t,38.6,1.7)*(1-rise(t,42.1,1.6));
            say(held,t,38.8,41.9);
            say(kept,t,42.1,44.7);
            light(reference,rise(t,38.8,.36));
            return card.pass({time:t,way:rise(t,37.75,1.4),amount,spin:.1+.72*rise(t,38.3,6.4),
                shift,zoom,aside:upright.matches?0:-.182});
        },1e-6,.35);
        opening.plate='ribs';
        picture(opening,opening.place,'ribs');
        opening.instrument=[card,make(opening.scene,'div','construction')];
        const held=caption(opening,'A key and a signed reference.');
        const kept=caption(opening,'Your identity record stays with the issuer.');
        const reference=note(opening,'Reference design');

        // The shutter closes over the name and the birth date while the
        // second line says so.
        const answer=shot(44.7,50.9,'answer',t=>{
            answer.place.style.transform='scale('+(1.08-.05*rise(t,44.5,6)).toFixed(5)+')';
            say(shared,t,45,47.4);
            say(covered,t,47.5,50.15);
            // The dial goes, and its wall is still there when the next one comes.
            light(face,1-rise(t,49.95,.35));
            return dial.draw(t,rise(t,47.6,1.7));
        },.45,.7);
        picture(answer,answer.place,'stone');
        const face=make(answer.scene,'div','escapement');
        answer.instrument=[dial,face];
        const shared=caption(answer,'Your wallet shares a signed yes.');
        const covered=caption(answer,'Your birth date stays private.');

        // One window lights for each admission, and with the fifth comes the
        // number. On a window too narrow for the wall we stand close to it
        // and look along it, so that all five are in the picture there too.
        const lit=[],along=matchMedia('(max-aspect-ratio: 1.7)');
        const nations=shot(50.2,56.1,'nations',t=>{
            nations.place.style.transform=along.matches
                ?'rotateY('+(angle-6+6*rise(t,50.2,3.2)).toFixed(3)+'deg)'
                :'translate3d(-50%,0,0) scale('+(1+.03*rise(t,50.1,5.9)).toFixed(5)+')';
            lit.forEach((pane,i)=>light(pane,rise(t,50.7+.38*i,.34)));
            say(admitted,t,52.3,55.65);
            return true;
        },.7,.45);
        let angle=0;
        measures.push(()=>{
            // The far end of the wall is this much smaller than the near one,
            // and it stands at the right edge of the window.
            const far=Math.min(.9,.34+.46*innerWidth/innerHeight),wall=1.778*innerHeight;
            const across=Math.min(.97,innerWidth*.965/(far*wall)),deep=Math.sqrt(1-across*across);
            angle=Math.acos(across)*180/Math.PI;
            nations.scene.style.perspective=along.matches?(far*deep*wall/(1-far)).toFixed(0)+'px':'';
        });
        picture(nations,nations.place,'wall-dark');
        for(let i=0;i<5;i++) {
            const pane=make(nations.place,'div','pane pane-'+(i+1));
            picture(nations,pane,'wall-lit');
            lit.push(pane);
        }
        const admitted=caption(nations,'Admitted to 5 national wallet sandboxes');

        // The gold of the windows is still there when the candles come up. Three
        // lamps, and the third one burns red. The candles sink with it.
        const verdict=shot(55.8,63.7,'verdict',t=>{
            verdict.place.style.transform='scale('+(1.045-.045*rise(t,55.6,8.2)).toFixed(5)+')';
            say(responds,t,57,58.75);
            light(real,rise(t,58.92,.2));
            light(revoked,rise(t,60.06,.2));
            ruling.style.transform='translate3d('+(beside*(1-rise(t,59.86,.4))).toFixed(1)+'px,0,0)';
            light(reason,rise(t,60.8,.4));
            light(flames,1-rise(t,60.06,.7));
            // It stands on the stone, so it is always drawn at one moment.
            return reader.draw(1.2,(t-55.62)*.62,true);
        },.6,.5);
        const ledge=make(verdict.place,'div','ledge');
        picture(verdict,ledge,'ledge-low');
        const flames=picture(verdict,ledge,'ledge');
        verdict.instrument=[reader,make(verdict.place,'div','demonstration')];
        const responds=caption(verdict,'The card answers.');
        const ruling=caption(verdict,'','ruling');
        const real=make(ruling,'span','','Genuine.');
        ruling.append(' ');
        const revoked=make(ruling,'span','refused','Revoked.');
        // The first word stands in the middle until the second one comes.
        let beside=0;
        measures.push(()=>{beside=ruling.offsetWidth/2-real.offsetLeft-real.offsetWidth/2;});
        const reason=make(verdict.scene,'p','recital-body','The card responds, but its issuer has revoked it.');
        note(verdict,'Reader simulation');

        // The snow. The star comes up where the page has it, the line is
        // said and goes, and we look up until nothing is left but the star.
        const ending=shot(63.7,75,'cloister',t=>{
            const up=rise(t,70,2.5);
            const spark=rise(t,65.2,1.5);
            above.style.transform='translate3d(0,'+(20*up).toFixed(3)+'svh,0)';
            light(night,Math.max(rise(t,69.8,1.9),1-rise(t,63.7,1.2)));
            light(star,spark*(1-rise(t,74.4,.55)));
            star.style.transform='translate(-50%,-50%) scale('+(spark*(.3+.25*spark+.45*up)).toFixed(4)+')';
            light(bear,.8*rise(t,66,1.3)*(1-rise(t,69.9,1)));
            say(peace,t,67,70);
            light(name,interval(t,71.9,74.4,.7,.45));
            return true;
        },.5,.001);
        ending.plate='cloister';
        const above=make(ending.scene,'div','firmament');
        ending.place.remove();
        ending.place=make(above,'div','room');
        picture(ending,ending.place,'cloister');
        const night=make(above,'div','night-fall');
        function draw(style,box,shapes) {
            const node=new DOMParser().parseFromString('<svg xmlns="http://www.w3.org/2000/svg" class="'+style+'" viewBox="'+box+'">'+shapes+'</svg>','image/svg+xml').documentElement;
            above.append(document.importNode(node,true));
            return above.lastElementChild;
        }
        const bear=draw('film-bear','964 90 180 150',`<path d="M1014.6 141.4 1028.1 162.7 1049.1 183.6 1080.1 190.7 1081.4 208.5 1116.6 204.4 1110.4 185 1080.1 190.7"/>
            <circle cx="1110.4" cy="185" r="2.1"/><circle cx="1116.6" cy="204.4" r="1.8"/><circle cx="1049.1" cy="183.6" r="1.4"/>
            <circle cx="1080.1" cy="190.7" r="1.4"/><circle cx="1028.1" cy="162.7" r="1.3"/><circle cx="1081.4" cy="208.5" r="1.1"/>`);
        const star=draw('film-pole','-62 -62 124 124',`<defs><radialGradient id="film-light"><stop stop-color="#fff1cd"/><stop offset=".03" stop-color="#ffe6b4" stop-opacity=".62"/>
            <stop offset=".11" stop-color="#ffcf82" stop-opacity=".34"/><stop offset=".3" stop-color="#f0ad55" stop-opacity=".16"/>
            <stop offset=".62" stop-color="#e9a24a" stop-opacity=".05"/><stop offset="1" stop-color="#e9a24a" stop-opacity="0"/></radialGradient></defs>
            <circle r="62" fill="url(#film-light)"/>
            <path fill="#fff1cd" d="M0-34 .9-.9 24 0 .9.9 0 34-.9.9-24 0-.9-.9Z"/><circle r="2.4" fill="#fff6e0"/>`);
        const peace=caption(ending,'Peace of mind, without surveillance.','peace');
        const name=caption(ending,'Polaris ID','signed');

        make(section,'div','recital-grain');
        dark=make(section,'div','recital-dark');
    }

    const page=[...document.querySelectorAll('#top,main,footer')];
    let raf=0,built=false,moved=false,settled=false,ended=false;
    let time=0,prior=0,detached=false,waiting=0,ahead=0,begun=0;
    // Keep the pictures in time with the score. If the browser pauses audio
    // independently, or the score is over, go on without it.
    function clock(now) {
        const dt=prior?Math.max(0,(now-prior)*.001):0;
        prior=now;
        const media=audio.currentTime;
        waiting=media>time?0:waiting+dt;
        if(audio.paused||audio.error||audio.ended||waiting>.35||Math.abs(media-time-dt)>.55) detached=true;
        time=detached?time+dt:Math.max(time,media);
        return time;
    }
    // The pictures arrive during the walk, the graphics after the swing.
    function build(){
        if(!shots.length) compose();
        hero.append(section);
        const measure=()=>{for(const work of measures) work();};
        measure();
        window.addEventListener('resize',measure,{passive:true,signal});
        document.fonts?.ready.then(()=>{if(!signal.aborted)measure();});
        built=true;
        for(const entry of shots) {
            if(entry.plate) entry.atmosphere=window.polarisAir?.(entry.place,entry.plate,true);
            if(entry.instrument) entry.needs.push(entry.instrument[0].prime().then(ok=>{
                if(!ok) throw new Error('no graphics');
            }));
            Promise.all(entry.needs).then(()=>{entry.ready=true;},error=>omit(entry,error));
        }
    }
    // A shot whose picture or instrument is not there is left out, and the
    // rest closes up behind it.
    function omit(entry,error) {
        if(entry.missing) return;
        entry.missing=true;
        console.warn('The film goes on without its '+entry.name+'.',error);
    }
    function restore(){
        if(moved) for(const {instrument} of shots) instrument?.[0].relocate();
        for(const entry of shots) entry.atmosphere?.disconnect();
        section.remove();
    }
    // The picture goes out first. Only then does the page come up, so two
    // scenes are never on the screen together.
    function stop(event){
        if(ended) return;
        ended=true;
        const last=!event,chosen=document.activeElement===skip;
        life.abort();
        cancelAnimationFrame(raf);
        skip?.remove();
        hero.classList.remove('performing','covered');
        document.dispatchEvent(new CustomEvent('plr-fin',{detail:last?3:.9}));
        const ease='cubic-bezier(.32,0,.24,1)';
        const shown=Number(section.style.opacity)>.001;
        const animate=!quiet.matches&&!document.hidden&&event?.type!=='pagehide';
        root.classList.remove('playing');
        // The tap that ends the film must not press what comes up under it.
        const release=()=>{
            for(const part of page) part.inert=root.classList.contains('menu-open')&&part.inert;
            // A keyboard goes on from the head of the page.
            if(chosen) document.querySelector('.brand')?.focus({preventScroll:true});
        };
        if(event?.type==='touchstart'||event?.pointerType==='touch') setTimeout(release,450);
        else release();
        if(animate) for(const part of ['#top','.hero .callout','.hero .seg','.hero .pager','.hero .vouch']) {
            document.querySelector(part)?.animate([{opacity:0},{opacity:1}],
                {duration:last?900:420,delay:last?1100:shown?240:0,easing:ease,fill:'backwards'});
        }
        if(!animate||!shown) return restore();
        dark.animate([{opacity:Number(dark.style.opacity)||0},{opacity:1}],{duration:last?1:200,easing:'ease-out',fill:'forwards'})
            .finished.then(()=>section.animate([{opacity:section.style.opacity},{opacity:0}],
                {duration:last?1150:460,delay:last?160:0,easing:ease,fill:'both'}).finished).then(restore,restore);
    }
    function play(now) {
        raf=0;
        if(signal.aborted||document.hidden) return;
        if(scrollY>3||quiet.matches) return stop({});
        const real=clock(now);
        let t=real+ahead;
        shots.forEach((entry,i)=>{
            if(entry.passed||t<entry.from) return;
            if(!entry.ready) omit(entry,'It was not ready in time.');
            entry.passed=true;
            if(entry.missing) {
                // Without the card the nave needs a moment to go out.
                ahead+=(shots[i+1]?.from??entry.to)-t-(i?0:.55);
                t=real+ahead;
            }
        });
        if(t>=75.1) return stop();
        raf=requestAnimationFrame(play);
        if(!built||real<36.6) return;
        if(!moved) {
            moved=true;
            for(const {instrument,missing} of shots) if(instrument&&!missing) instrument[0].relocate(instrument[1]);
        }
        // The first picture an instrument draws is its slowest. It is drawn
        // unseen, while the scene before it stands still.
        for(const entry of shots) {
            if(entry.drawn||!entry.instrument||!entry.ready||entry.missing||t<entry.from-1.1) continue;
            entry.drawn=true;
            entry.play(entry.from);
        }
        if(!settled||real<37.7) return;
        // When the doors are late the first scene still begins with the card in
        // the nave. It goes a little faster, and ends in time with the score.
        begun||=Math.max(37.75,real);
        if(!shots[0].missing&&t<44.7) t=44.7-(44.7-t)*6.95/(44.7-begun);
        const cover=shots[0].missing?rise(real,begun,.55):rise(t,37.75,.55);
        light(section,cover&&1);
        light(ground,cover);
        // The nave stops drawing once it is dark, or once the card has left it.
        hero.classList.toggle('covered',cover>=.999||(cover>0&&!shots[0].missing));
        shots.forEach((entry,i)=>{
            const value=entry.missing?0:interval(t,entry.from,entry.to,entry.up,entry.down);
            const on=value>0;
            if(entry.on!==on) {
                entry.on=on;
                entry.scene.style.visibility=on?'visible':'hidden';
                entry.scene.classList.toggle('on',on);
            }
            if(!on) return;
            light(entry.scene,value);
            entry.atmosphere?.draw(t);
            if(!entry.play(t)) {
                omit(entry,'It stopped.');
                ahead+=Math.max(0,(shots[i+1]?.from??entry.to)-t);
                entry.scene.style.visibility='hidden';
            }
        });
    }
    function start(){
        if(signal.aborted) return;
        if(quiet.matches||scrollY>3||document.querySelector('.pre.leaving')) return stop({});
        time=(audio.paused||audio.error)?32.5:audio.currentTime||32.5;
        prior=performance.now();
        // The way out leaves the walk and stays over the rest of the film. It
        // is all there is to press.
        for(const part of page) part.inert=true;
        if(skip) {
            const chosen=document.activeElement===skip;
            document.body.append(skip);
            if(chosen) skip.focus({preventScroll:true});
            skip.addEventListener('click',()=>stop({}),{signal});
        }
        // The door handoff is the busiest paint in the opening. Wait until
        // the swing is complete before asking for the room exposures.
        setTimeout(()=>{
            if(signal.aborted) return;
            if('requestIdleCallback' in window) {
                requestIdleCallback(()=>{if(!signal.aborted)build();},{timeout:360});
            } else build();
        },2400);
        for(const type of ['pointerdown','wheel','keydown','touchstart','pagehide','hashchange']) {
            window.addEventListener(type,event=>{
                // Skip answers to its own press. A key for the sound, the light
                // or a picture of the screen is not a wish to leave.
                if(skip?.contains(event.target)&&event.key!=='Escape'&&event.type!=='wheel') return;
                if(event.metaKey||event.ctrlKey||event.altKey) return;
                if(!/^(Tab|Shift|Alt|Control|Meta|Fn|CapsLock|Unidentified|Print|F\d|Audio|Media|Brightness|Launch)/.test(event.key)) stop(event);
            },{capture:true,passive:true,signal});
        }
        quiet.addEventListener('change',stop,{signal});
        document.addEventListener('visibilitychange',()=>{
            prior=performance.now();
            // The sound may need a moment to come back. The pictures wait two seconds for it.
            if(!document.hidden) waiting=-2;
            if(!document.hidden&&!raf) raf=requestAnimationFrame(play);
        },{signal});
        raf=requestAnimationFrame(play);
    }
    // The camera is still on the invitation when the two additional
    // instruments need a graphics context. Stagger the uploads so they
    // don't contend with the first draw through the door.
    const warm=(instrument,delay)=>setTimeout(()=>{
        if (!signal.aborted && !quiet.matches && !document.hidden &&
            !document.querySelector('.walking')) instrument.prime();
    },delay);
    warm(card,7980);
    warm(dial,8440);
    // Keyboard Enter can precede the moon shot. Spread preparation over
    // the walk so neither instrument has to be built on the hinge cue.
    document.addEventListener('plr-walk',()=>{
        for(const [instrument,delay] of [[card,1530],[dial,2970]]) {
            setTimeout(()=>{
                if(!signal.aborted && !quiet.matches && !document.hidden) instrument.prime();
            },delay);
        }
        // By now the walk itself has arrived.
        setTimeout(()=>{if(!signal.aborted&&!shots.length)compose();},13500);
    },{once:true,signal});
    document.addEventListener('plr-open',start,{once:true});
    document.addEventListener('plr-leave',()=>{
        life.abort();
        root.classList.remove('playing');
    },{once:true});
    document.addEventListener('plr-settled',()=>{
        settled=true;
        if(!signal.aborted) hero.classList.add('performing');
        else root.classList.remove('playing');
    },{once:true});
})();
