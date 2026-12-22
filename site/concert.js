// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// One performance per entry. Keep the document still. Return the header
// and instruments together when the last shot ends or the viewer takes over.
(() => {
    'use strict';
    const root=document.documentElement;
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    if(!root.classList.contains('lock')||quiet.matches) return;
    const audio=document.getElementById('soundtrack');
    const hero=document.getElementById('hero');
    const header=document.getElementById('top');
    const sphere=window.polarisSphere,card=window.polarisCard,reader=window.polarisReader;
    const alternate=new URLSearchParams(location.search).has('swan');
    if(!hero||!header||!audio||!sphere||!card) return;
    const life=new AbortController();
    const signal=life.signal;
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
    const rooms=[],decodes=[];
    function exposure(plate) {
        const scene=make(section,'div','movement '+plate);
        const print=make(scene,'img','place');
        print.alt='';
        print.src='cathedral/'+plate+'.webp';
        decodes.push(print.decode());
        const atmosphere=window.polarisAir?.(scene,plate,true);
        rooms.push(atmosphere);
        return {scene,atmosphere};
    }
    const clamp=v=>Math.max(0,Math.min(1,v));
    const smooth=x=>clamp(x)**2*(3-2*clamp(x));
    const rise=(t,start,duration)=>smooth((t-start)/duration);
    const interval=(t,start,end,a=1,b=1)=>rise(t,start,a)*(1-rise(t,end-b,b));
    function light(el,value) {el.style.opacity=value.toFixed(4);}
    function cue(el,t,on,off,length=.84) {
        const show=rise(t,on,length),fade=rise(t,off-.66,.66);
        const value=show*(1-fade);
        light(el,value);
        if(value>0) el.style.transform='translate3d(0,'+((1-show)*17-fade*9).toFixed(2)+'px,0)';
    }
    function shot(room,t,value,zoom,angle=0){
        light(room.scene,value);
        if(value<.001) return;
        room.scene.style.transform='scale('+zoom.toFixed(5)+') rotate('+angle.toFixed(5)+'deg)';
        room.atmosphere?.draw(t);
    }
    let raf=0,moved=false,prepared=false,settled=false;
    let time=0,prior=0,detached=false,waiting=0;
    // Keep the score in time with playback. If the browser pauses audio
    // independently, finish the scene silently without restarting audio.
    function clock(now) {
        const dt=prior?Math.max(0,(now-prior)*.001):0;
        prior=now;
        const media=audio.currentTime-window.polarisStride.lead;
        waiting=media>time?0:waiting+dt;
        if(audio.paused||audio.error||audio.ended||waiting>.35||Math.abs(media-time-dt)>.55) detached=true;
        time=detached?time+dt:Math.max(time,media);
        return time;
    }
    const controls=hero.querySelectorAll('.seg,.pager');
    function setPlaying(on,hideHeader) {
        // The two fades start at different times. Until a control has
        // actually faded away a first tap should still activate it.
        if(header.inert!==hideHeader) header.inert=hideHeader;
        if(hero.classList.contains('performing')!==on) {
            hero.classList.toggle('performing',on);
            for(const control of controls) control.inert=on;
        }
    }
    let dome,lectern,gallery,garden,axle,glass,claims,words,layerInfo,closing,checks;
    let instrument,reading,answer,real,revoked,reason,readingReady=false;
    function build(){
        dome=exposure('ribs');
        lectern=exposure('masque');
        gallery=exposure('gallery');
        garden=exposure(alternate?'swan':'cloister');
        make(section,'div','recital-shade');
        axle=make(section,'div','axis');
        glass=make(section,'div','construction');
        instrument=make(section,'div','demonstration');
        const opening=make(section,'div','recital-verse opening-verse');
        claims=make(opening,'p','recital-kicker','Polaris ID');
        const text=document.querySelector('.what-intro .statement').textContent;
        words=text.match(/[^.]+\./g).map((line,i)=>make(opening,'p','recital-line line-'+i,line.trim()));
        layerInfo=make(section,'div','recital-verse dissection');
        const info=hero.querySelector('[data-for="inside"]');
        make(layerInfo,'p','recital-kicker',info.querySelector('.code').textContent);
        make(layerInfo,'p','recital-line',info.querySelector('.name').textContent);
        make(layerInfo,'p','recital-body',info.querySelector('.line').textContent);
        const phrases=['Are you 18 or older?', 'Your age is confirmed. Your birth date stays private.',
            'The venue checks the issuer’s signature.', 'Has the credential expired or been revoked?'];
        checks=[...document.querySelectorAll('.disclosures li')].map((step,i)=>{
            const test=make(section,'div','recital-verse verification');
            make(test,'p','recital-kicker','0'+(i+1)+'  /  04');
            make(test,'p','recital-line',step.querySelector('h3').textContent);
            make(test,'p','recital-body',phrases[i]);
            return test;
        });
        const verdict=make(section,'div','recital-verse verdict');
        reading=make(verdict,'p','recital-kicker','Reader simulation');
        answer=make(verdict,'p','recital-line prompt','The card answers.');
        real=make(verdict,'p','recital-line','Genuine.');
        revoked=make(verdict,'p','recital-line refused','Revoked.');
        reason=make(verdict,'p','recital-body','The issuer withdrew permission this morning. The reader declines the card.');
        closing=make(section,'div','recital-verse finale');
        make(closing,'div','recital-sun');
        make(closing,'p','recital-line',document.querySelector('.close-line').textContent);
        make(section,'div','recital-grain');
        hero.append(section);
        Promise.all([...decodes,card.prime(),sphere.prime()]).then(values=>{
            if(!values.includes(false)) prepared=true;
            else stop();
        }).catch(stop);
    }
    function restore(){
        if(moved) {
            card.relocate();
            sphere.relocate();
            reader?.relocate();

        }
        rooms.forEach(room=>room?.disconnect());
        section.remove();
    }
    function stop(event){
        if(signal.aborted) return;
        life.abort();
        cancelAnimationFrame(raf);
        if(moved) setPlaying(false,false);
        hero.classList.remove('covered');
        // When the viewer takes over, dissolve from the actual exposure,
        // even halfway through a transition. Keep the instruments in the
        // outgoing frame until it is clear of the returning card.
        const opacity=Number(section.style.opacity);
        const top=Number(header.style.opacity);
        const ease='cubic-bezier(.32,0,.24,1)';
        const animate=moved && !quiet.matches && !document.hidden && event?.type!=='pagehide';
        if(animate && top<.999) header.animate([{opacity:top},{opacity:1}],{duration:690,easing:ease});
        if(moved) header.style.removeProperty('opacity');
        if(animate && opacity>.001) {
            const dissolve=section.animate([{opacity},{opacity:0}],{duration:650,easing:ease,fill:'forwards'});
            dissolve.finished.then(restore,restore);
        } else restore();
    }
    function play(now) {
        raf=0;
        if(signal.aborted) return;
        if(document.hidden) return;
        if(scrollY>3 || quiet.matches) return stop();
        const t=clock(now);
        if(t>=67.96) return stop();
        if(t>15.21 && !prepared) return stop();
        raf=requestAnimationFrame(play);
        if(!prepared||!settled||t<12.94) return;
        if(!moved) {
            moved=true;
            sphere.relocate(axle);
            card.relocate(glass);
            reader?.relocate(instrument);
            reader?.prime().then(ok=>{readingReady=ok;});
        }
        const nav=1-interval(t,12.94,67.78,.89,1.13);
        const cover=interval(t,13.28,67.92,1.97,3.11);
        setPlaying(cover>.82,nav<.18);
        light(header,nav);
        light(section,cover);
        // Only suspend the hidden drawing once the frame is opaque.
        hero.classList.toggle('covered',cover>=.9999);
        shot(dome,t,1-rise(t,31.02,2.11),1.07+.12*rise(t,12.94,19.68),-1.39+3.96*rise(t,13.1,19.54));
        shot(lectern,t,interval(t,30.54,46.1,2.36,2.04),1.063-.059*rise(t,30.5,15.6));
        shot(gallery,t,interval(t,43.59,58.84,2.63,2.55),1.04+.14*rise(t,43.59,15.25));
        shot(garden,t,rise(t,56.09,2.75),1.09-.079*rise(t,56.09,12.04));
        const gear=interval(t,13.67,23.41,2.26,1.66);
        light(axle,gear);
        if (gear>0&&!sphere.draw(t-14.7,.78+.218*rise(t,13.56,8.3),.28*(1-gear))) return stop();
        cue(claims,t,14.11,22.36);
        words.forEach((el,i)=>cue(el,t,[14.8,16.68,19.14][i],22.44+.1*i,1.07));
        const display=interval(t,22.12,32.11,1.54,1.55);
        light(glass,display);
        if(display>0) {
            const amount=interval(t,23.51,32.23,4.97,2.18);
            const spin=rise(t,22.3,9.34);
            if(!card.draw({time:t,amount,spin,shift:.022*(1-display),zoom:.89+.112*display})) return stop();
        }
        cue(layerInfo,t,22.97,31.23,1.33);
        const beats=[32.1,35.08,38.53,41.56,45.25];
        checks.forEach((test,i)=>cue(test,t,beats[i],beats[i+1],.62));
        // The first two checks establish possession and authenticity.
        // The third arrives on the cello's swell at 52 seconds.
        const present=interval(t,44.36,57.91,2.26,2.18);
        light(instrument,readingReady?present:0);
        if(present>0&&readingReady) reader.draw(t,(t-46.21)*.46,true);
        cue(reading,t,45.51,57.04);
        cue(answer,t,46.18,49.87,1.1);
        cue(real,t,49.87,57.04);
        cue(revoked,t,51.9,57.04);
        cue(reason,t,52.69,57.04);
        cue(closing,t,57.94,66.36,1.37);
    }
    function start(){
        if(signal.aborted||quiet.matches||scrollY>3||document.querySelector('.pre.leaving')) return;
        time=audio.currentTime?audio.currentTime-window.polarisStride.lead:5.2;
        prior=performance.now();
        // The door handoff is the busiest paint in the opening. Wait until
        // the swing is complete before asking for four more room exposures.
        // This also skips the downloads if the visitor takes over early.
        setTimeout(()=>{
            if(signal.aborted)return;
            if('requestIdleCallback' in window) {
                requestIdleCallback(()=>{if(!signal.aborted)build();},{timeout:360});
            } else build();
        },2400);
        for(const type of ['pointerdown','wheel','keydown','touchstart','pagehide','hashchange']) {
            window.addEventListener(type,stop,{capture:true,passive:true,signal});
        }
        quiet.addEventListener('change',stop,{signal});
        document.addEventListener('visibilitychange',()=>{
            prior=performance.now();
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
    warm(sphere,8440);
    // Keyboard Enter can precede the moon shot. Spread preparation over
    // the walk so neither instrument has to be built on the hinge cue.
    document.addEventListener('plr-walk',()=>{
        for(const [instrument,delay] of [[card,1530],[sphere,2970]]) {
            setTimeout(()=>{
                if(!signal.aborted && !quiet.matches && !document.hidden) instrument.prime();
            },delay);
        }
    },{once:true,signal});
    document.addEventListener('plr-open',start,{once:true});
    document.addEventListener('plr-leave',()=>life.abort(),{once:true});
    document.addEventListener('plr-settled',()=>{settled=true;},{once:true});
})();
