// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Play the entrance score once. The media clock can stop while the
// visual performance continues on its own clock.
(() => {
    'use strict';
    const track=document.getElementById('soundtrack');
    if(!track)return;
    const lifetime=new AbortController();
    const {signal}=lifetime;
    let gauge,samples,context,volume,air,level=0,previous=0,active=false,fading=false;
    function meter(){
        if(!gauge||track.paused||document.hidden)return 0;
        const now=performance.now();
        if(now-previous<15)return level;
        gauge.getFloatTimeDomainData(samples);
        let energy=0;
        for(const v of samples)energy+=v*v;
        const response=Math.min(1,Math.sqrt(energy/samples.length)*4.9);
        level+=(response-level)*(1-Math.exp((previous-now)/(response>level?162:657)));
        previous=now;
        return level;
    }
    function wire(ctx,initial) {
        const filter=ctx.createBiquadFilter();
        filter.type='highpass';
        filter.frequency.value=25;
        filter.Q.value=.707;
        const fader=ctx.createGain();
        fader.gain.value=initial;
        const sensor=ctx.createAnalyser();
        sensor.fftSize=1024;
        const stream=ctx.createMediaElementSource(track);
        stream.connect(filter).connect(fader).connect(sensor).connect(ctx.destination);
        volume=fader.gain;
        gauge=sensor;
        samples=new Float32Array(sensor.fftSize);
        context=ctx;
    }
    // The field recording already carries the level and spacing of each
    // footfall. Add only two soft reflections from the stone on each side.
    // Path lengths are in metres, distances to the portal decrease with
    // the film camera. Snow absorbs most of the high-frequency return.
    function court(steps,lead) {
        const dry=context.createGain();
        context.createMediaElementSource(steps).connect(dry);
        air=dry.gain;
        dry.connect(context.destination);
        if(!context.createStereoPanner)return;
        const now=context.currentTime;
        for(const [side,length,gain] of [[-.63,6.37,.071],[.48,7.14,.048],[-.28,13.9,.034],[.21,17.4,.024]]){
            const delay=context.createDelay(.09);
            const filter=context.createBiquadFilter();
            const echo=context.createGain(),ear=context.createStereoPanner();
            filter.frequency.value=length>10?1400:2190;
            filter.Q.value=.61;
            delay.delayTime.value=length/331;
            delay.delayTime.setValueAtTime(length/331,now);
            const walk=now+lead;
            delay.delayTime.setValueAtTime(length/331,walk);
            delay.delayTime.linearRampToValueAtTime((length-1.32)/331,walk+4.94);
            ear.pan.value=side;
            echo.gain.value=gain;
            dry.connect(delay).connect(filter).connect(echo).connect(ear).connect(context.destination);
        }
    }
    // The film enters the score further on, so there it comes up from silence.
    function prepare(steps,lead,enter){
        if(active||signal.aborted)return;
        active=true;
        track.loop=false;
        if(window.AudioContext&&location.protocol!=='file:'){
            try{
                const ctx=new AudioContext();
                ctx.resume().catch(()=>{});
                wire(ctx,enter?0:.82);
                if(enter)volume.linearRampToValueAtTime(.82,ctx.currentTime+2.4);
                court(steps,lead);
            }catch{/* The native tracks remain available without Web Audio. */}
        }
        if(!volume)track.volume=.82;
    }
    // The field recording has been moved on. Let the wind rise out of nothing.
    function wind(duration){
        if(!air)return;
        air.setValueAtTime(0,context.currentTime);
        air.linearRampToValueAtTime(1,context.currentTime+duration);
    }
    function finish(){
        if(signal.aborted)return;
        lifetime.abort();
        track.pause();
        track.muted=true;
        track.volume=0;
        level=0;
        if(context&&context.state!=='closed')context.close().catch(()=>{});
    }
    function settle(duration){
        if(!active||fading||signal.aborted)return;
        fading=true;
        // Begin with the end of the film, or when it is left.
        // Schedule against the suspended audio clock in background tabs.
        const clock=()=>volume?context.currentTime:track.currentTime;
        const begin=clock();
        const curve=x=>(1-x)**3*(1+3*x);
        if(volume) {
            const from=volume.value;
            const gains=Float32Array.from({length:129},(_,i)=>from*curve(i/128));
            volume.cancelScheduledValues(begin);
            volume.setValueCurveAtTime(gains,begin,duration);
        }
        function fade(){
            if(signal.aborted)return;
            const u=Math.max(0,(clock()-begin)/duration);
            if(u>=1||track.ended||track.error)return finish();
            if(!volume)track.volume=.82*curve(u);
            requestAnimationFrame(fade);
        }
        requestAnimationFrame(fade);
    }
    document.addEventListener('visibilitychange',()=>{
        if(!context||context.state==='closed')return;
        const transition=document.hidden?context.suspend():context.resume();
        transition.catch(()=>{});
    },{signal});
    // The film goes on past the doors, and so does the music. Without the
    // rest of the film it ends as soon as the page has settled.
    document.addEventListener('plr-settled',()=>{
        if(!document.documentElement.classList.contains('playing'))settle(3.28);
    },{once:true,signal});
    document.addEventListener('plr-leave',()=>settle(.9),{once:true,signal});
    document.addEventListener('plr-fin',event=>settle(event.detail),{once:true,signal});
    matchMedia('(prefers-reduced-motion: reduce)').addEventListener('change',event=>{
        if(event.matches)finish();
    },{signal});
    track.addEventListener('ended',finish,{once:true,signal});
    window.addEventListener('pagehide',finish,{once:true,signal});
    window.polarisScore={prepare,wind,meter};
})();
