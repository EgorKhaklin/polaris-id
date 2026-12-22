// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// One exposure from the moon to the threshold. The candle, the type,
// Enter, the music and the whole performance past the threshold stay live.
// The picture either plays or gives way to the page. It is never replaced
// by a still.
(() => {
    'use strict';
    const root=document.documentElement;
    if (!root.classList.contains('lock') || location.protocol==='file:') return;
    if (new URLSearchParams(location.search).get('render')==='live') return;
    const format=innerWidth<innerHeight?'tall':'wide';
    const aspect=format==='tall'?598/1064:1332/748;
    const clip=document.createElement('video');
    if (!clip.canPlayType('video/mp4; codecs="avc1.640028"')) return;
    root.classList.add('screening');
    window.polarisFilm=(pre,court,signal,{leave,hold,progress})=>{
        const events=new AbortController();
        const active=events.signal;
        const observe=(node,type,fn)=>node.addEventListener(type,fn,{signal:active});
        const asked=performance.now();
        let started=false,warming=false,waiting=null,held=false,opened=0;
        let stalled=0,average=0,measured=0,previous=-1,lastFrame=-1;
        function close() {
            if (active.aborted) return;
            events.abort();
            root.classList.remove('screening');
            clearInterval(waiting?.timer);
            waiting?.done();
            clip.pause();
        }
        // Keep the last exposure under the dissolve, then let it go.
        signal.addEventListener('abort',()=>{
            close();
            clip.remove();
            clip.removeAttribute('src');
            clip.load();
        },{once:true});
        function fail() {
            if (active.aborted) return;
            close();
            leave();
        }
        function ahead() {
            const at=clip.currentTime;
            for (let i=0;i<clip.buffered.length;i++) {
                if (clip.buffered.start(i)<=at+.1 && clip.buffered.end(i)>=at) return clip.buffered.end(i)-at;
            }
            return 0;
        }
        // Start only when the rest will arrive before it is needed. A
        // browser that stops loading by itself has all that it wants.
        function needed() {
            const length=clip.duration || 31.6;
            const pace=ahead()/Math.max(.2,(performance.now()-asked)*.001);
            return Math.min(length-.3,Math.max(3,length*(1-.8*pace)));
        }
        function enough() {
            if (clip.readyState<3 || clip.seeking || warming) return false;
            return ahead()>=needed() || (clip.readyState===4 && clip.networkState===1 && ahead()>3);
        }
        // Safari on a phone reads the header and then waits to be told to
        // play. Run it for a moment, muted, and return to the first frame.
        // Paused before a picture has been shown, its clock runs on unseen:
        // it reads 0, and the film then starts seconds into the walk. So
        // let the picture move first, and always ask for the rewind.
        function warm() {
            if (warming || started || active.aborted || clip.readyState>2) return;
            warming=true;
            clip.play().then(async ()=>{
                for (let i=0;i<40 && !clip.currentTime && !active.aborted;i++) await new Promise(next=>setTimeout(next,25));
            }).catch(()=>{}).then(()=>{
                warming=false;
                if (active.aborted) return;
                clip.pause();
                clip.currentTime=0;
            });
        }
        function play(){
            if(document.hidden || !started || active.aborted)return;
            clip.play().catch(()=>{if(!document.hidden && !active.aborted && clip.paused)fail();});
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
        // the door. Decline it before Enter, while the page is still near.
        observe(clip,'loadedmetadata',()=>{
            if (Number.isFinite(clip.duration) && Math.abs(clip.duration-31.6)>.1) fail();
        });
        observe(clip,'suspend',warm);
        observe(document,'plr-resume',({detail:{since,until}})=>{
            if(stalled)stalled+=until-since;
            measured=0;
            average=0;
        });
        observe(document,'visibilitychange',()=>{
            if(document.hidden)clip.pause();
            else play();
        });
        pre.classList.add('film','projected');
        court.append(clip);
        clip.src='film/compact/passage-'+format+'.mp4';
        return {
            aspect,
            // Called inside the gesture on Enter. Resolves once the film can
            // run to the end, or once it has given way to the page.
            prime(){
                warm();
                if (enough()) return null;
                return new Promise(done=>{
                    // Only time spent in front of the page counts. A hidden
                    // tab's timer may not run again for a minute.
                    let best=0,last=performance.now(),waited=0,idle=0;
                    waiting={done,timer:setInterval(()=>{
                        const now=performance.now(),spent=Math.min(480,now-last);
                        last=now;
                        if (document.hidden) return;
                        waited+=spent;
                        idle+=spent;
                        const secured=ahead();
                        if (secured>best+.05) {best=secured;idle=0;}
                        progress(Math.min(1,best/needed()));
                        if (enough()) {
                            clearInterval(waiting.timer);
                            waiting=null;
                            done();
                        } else if (idle>8000 || waited>30000) fail();
                        else if (clip.readyState<2) warm();
                    },120)};
                });
            },
            start(){
                started=true;
                if (clip.currentTime) clip.currentTime=0;
                play();
                opened=performance.now();
            },
            elapsed(now,audioMs) {
                const picture=clip.currentTime*1000;
                if (active.aborted) return picture;
                // The walk begins at its beginning, whatever the clock says.
                if (opened && now-opened<900 && picture>now-opened+600) {
                    opened=0;
                    clip.currentTime=0;
                    return 0;
                }
                // Decode continuously. Dropping into a seek on a busy
                // frame used to jump over as much as a whole footfall.
                // Ignore the audio device's block size and correct only
                // a sustained offset, at most once every quarter second.
                const dt=Math.min(87,now-(previous<0?now:previous));
                previous=now;
                const drift=audioMs-picture;
                if (clip.readyState>=2 && !clip.paused && !held) {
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
                if (picture!==lastFrame || document.hidden) {
                    stalled=0;
                    if (held && !document.hidden) {
                        held=false;
                        average=0;
                        measured=now;
                        hold(false);
                    }
                } else if (!stalled) stalled=now;
                lastFrame=picture;
                // The sound waits with the picture, and they go on together.
                if (stalled && !held && now-stalled>260) {
                    held=true;
                    hold(true);
                }
                if (clip.ended || (stalled && now-stalled>3200)) fail();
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
