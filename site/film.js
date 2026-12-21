// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// One exposure from the moon to the threshold. The candle, the type,
// Enter, the music and the whole performance past the threshold stay live.
(() => {
    'use strict';
    const root=document.documentElement;
    if (!root.classList.contains('lock') || location.protocol==='file:') return;
    const query=new URLSearchParams(location.search);
    if (query.get('render')==='live') return;
    const ratio=innerWidth/Math.max(1,innerHeight);
    const format=ratio<1?'tall':'wide';
    const aspect=format==='tall'?598/1064:1332/748;
    const video=document.createElement('video');
    if (!video.canPlayType('video/mp4; codecs="avc1.640020"')) return;
    if (!query.has('film') && (ratio>3.01 || ratio<.37)) return;
    root.classList.add('screening');
    window.polarisFilm=(pre,court,signal,recover)=>{
        const events=new AbortController();
        const active=events.signal;
        const observe=(node,type,fn)=>node.addEventListener(type,fn,{signal:active});
        const directory='film/compact/';
        const clip=video;
        let stalled=0,started=false,ready,average=0,measured=0,previous=-1,lastFrame=-1;
        const prepared=new Promise(resolve=>{ready=resolve;});
        function close() {
            if (active.aborted) return;
            events.abort();
            root.classList.remove('screening');
            ready();
            clip.pause();
            clip.removeAttribute('src');
            clip.load();
            clip.remove();
        }
        function fail() {
            if (active.aborted) return;
            close();
            pre.classList.remove('projected','film');
            recover();
        }
        function play(){
            if(document.hidden || !started || active.aborted)return;
            clip.play().catch(()=>{if(!document.hidden)fail();});
        }
        clip.muted=true;
        clip.defaultMuted=true;
        clip.playsInline=true;
        clip.disablePictureInPicture=true;
        clip.disableRemotePlayback=true;
        clip.tabIndex=-1;
        clip.preload='auto';
        clip.className='reel';
        clip.setAttribute('aria-hidden','true');
        observe(clip,'error',fail);
        // A stale edit can decode successfully and end before the cue at
        // the door. Decline it before Enter, while a live shot can load.
        observe(clip,'loadedmetadata',()=>{
            if (Number.isFinite(clip.duration) && Math.abs(clip.duration-31.6)>.1) fail();
        });
        observe(clip,'canplay',ready);
        observe(document,'plr-resume',({detail:{since,until}})=>{
            if(stalled)stalled+=until-since;
            measured=0;
            average=0;
        });
        observe(document,'visibilitychange',()=>{
            if(document.hidden)clip.pause();
            else play();
        });
        signal.addEventListener('abort',close,{once:true});
        pre.classList.add('film','projected');
        court.append(clip);
        clip.src=directory+'passage-'+format+'.mp4';
        return {
            aspect,
            prime(){ return clip.readyState>=2?null:prepared; },
            start(){
                if(clip.readyState<2){fail();return;}
                started=true;
                play();
            },
            elapsed(now,audioMs) {
                const picture=clip.currentTime*1000;
                // Decode continuously. Dropping into a seek on a busy
                // frame used to jump over as much as a whole footfall.
                // Ignore the audio device's block size and correct only
                // a sustained offset, at most once every quarter second.
                const dt=Math.min(87,now-(previous<0?now:previous));
                previous=now;
                const drift=audioMs-picture;
                if (clip.readyState>=2 && !clip.paused) {
                    const u=1-Math.exp(-dt/345);
                    average+=(drift-average)*u;
                    if (now-measured>=260) {
                        const target=Math.abs(average)<28?1:1+Math.max(-.042,Math.min(.042,average*.00047));
                        if(Math.abs(clip.playbackRate-target)>.004)clip.playbackRate=target;
                        measured=now;
                    }
                }
                // An interrupted decoder can keep reporting future data.
                // Measure actual picture movement, excluding background tabs.
                if (picture!==lastFrame || Math.abs(drift)<370 || document.hidden) stalled=0;
                else if (!stalled) stalled=now;
                lastFrame=picture;
                if (clip.ended || (stalled && now-stalled>4800)) {
                    fail();
                    return audioMs;
                }
                return picture;
            },
            passage(view,ms,blend) {
                // Match object-fit:cover in the live projection. Only the
                // very last part of the walk is shared by the two lenses.
                view.film=aspect;
                clip.style.opacity=1-blend;
                if(ms>1950) close();
            }
        };
    };
})();
