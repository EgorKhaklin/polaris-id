// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Five windows in one wall. Marks down the length of the scene stand for the
// lamps: as the page carries a mark up to the line, the window it stands for is
// lit, and it stays lit.
(() => {
    'use strict';
    const wall=document.querySelector('.admitted');
    const bays=wall?[...wall.querySelectorAll('li')]:[];
    if (!bays.length || !('IntersectionObserver' in window)) return;
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    // How far the page has moved, in windows, when each lamp is lit: at 0 the wall
    // fills the window. On a phone the wall also passes by, and a lamp is lit while
    // its window is still coming in, so that it burns when it stands in the middle.
    const cues=[-.36,-.27,-.18,-.09,0];
    const marks=new Map(bays.map((bay,i)=>{
        const mark=document.createElement('i');
        mark.setAttribute('aria-hidden','true');
        mark.style.setProperty('--cue',cues[i]);
        mark.style.setProperty('--pass',i/(bays.length-1)-.12);
        wall.append(mark);
        return [mark,bay];
    }));
    wall.classList.add('vigil');
    bays.forEach((bay,i)=>bay.style.setProperty('--n',i));
    // The stone under this scene goes on from the course where the scene ends.
    const row=wall.querySelector('ul'), below=wall.parentElement.querySelector('.wall');
    const level=()=>below?.style.setProperty('--under',`${wall.firstElementChild.offsetHeight-row.offsetTop}px`);
    const sizes=new ResizeObserver(level);
    sizes.observe(row);
    sizes.observe(wall.firstElementChild);
    // On a phone, under the names: how many there are, and how many burn.
    const lamps=document.createElement('p');
    lamps.className='lamps';
    lamps.setAttribute('aria-hidden','true');
    lamps.append(...bays.map(()=>document.createElement('i')));
    wall.firstElementChild.append(lamps);
    // Behind every window burns a candle of its own. Two more prints of the wall
    // hold the light of its flame leaning left and leaning right, and how much of
    // each is seen follows one flame: it trembles, sways slowly, and now and then a
    // draft bends it and takes its light down before it stands up again. The whole
    // of it is written once, as a loop of opacities that the browser plays without
    // this script, and it rests while the wall is out of the window.
    const lights=[], flames=bays.map(bay=>['flame','flame bent'].map(name=>{
        const light=document.createElement('i');
        light.className=name;
        light.setAttribute('aria-hidden','true');
        bay.append(light);
        return light;
    }));
    let near=false;
    const chance=seed=>()=>{ seed=seed*16807%2147483647; return seed/2147483647; };
    function flame(i) {
        const roll=chance(4099+i*7717), STEP=1/12, life=13+i*1.7, n=Math.round(life/STEP);
        // Waves that close with the loop, so its end meets its beginning.
        const waves=(count,from,to)=>Array.from({length:count},()=>[Math.round(life*(from+(to-from)*roll())),roll()*6.283]);
        const sum=(set,u)=>set.reduce((s,[turns,at])=>s+Math.sin(6.283*turns*u+at),0)/Math.sqrt(set.length);
        const slow=waves(3,.1,.45), sway=waves(3,.18,.7), quick=waves(4,1.1,2.6), fine=waves(4,3,5.4);
        const drafts=[.2+.12*roll(),.62+.2*roll()].map(at=>[at*life,.55+.45*roll(),roll()<.5?-1:1]);
        const points=Array.from({length:n},(_,k)=>{
            const u=k/n;
            let force=.74+.15*sum(slow,u)+.14*sum(quick,u)+.08*sum(fine,u), lean=.85*sum(sway,u)+.25*sum(quick,u+.03);
            for(const [at,strength,side] of drafts) {
                const t=(u*life-at+life)%life;
                if(t>2.6) continue;
                const blow=Math.min(1,t/.16)*Math.exp(-t/.52), swing=Math.exp(-t/.8)*Math.cos(t*8.2);
                force-=strength*.72*blow;
                lean+=side*strength*1.1*Math.min(1,t/.12)*swing;
            }
            return [Math.min(1,Math.max(.04,force)),Math.min(1,Math.max(-1,lean))];
        });
        // It opens at its fullest, where the lamp that was just lit has come to.
        const top=points.reduce((best,[f],k)=>f>points[best][0]?k:best,0);
        const turned=[...points.slice(top),...points.slice(0,top)];
        return {life:life*1e3,points:[...turned,turned[0]]};
    }
    function burn(bay,i,delay) {
        if(!bay.animate) return;
        const {life,points}=flame(i), loop={duration:life,delay,iterations:Infinity};
        const room=bay.animate(points.map(([force])=>({opacity:.64+.36*force})),{...loop,pseudoElement:'::after'});
        lights.push(room);
        for(const side of [-1,1]) {
            const light=flames[i][side<0?0:1];
            // One print lies over the other: the upper takes its share, the lower
            // what is left of the flame's light.
            const share=([force,lean])=>side>0?force*(.5+.5*lean):force*(.5-.5*lean)/Math.max(.05,1-force*(.5+.5*lean));
            const frames=points.map(p=>({opacity:Math.min(1,share(p)).toFixed(3)}));
            light.animate([{opacity:0},frames[0]],{duration:900,delay:Math.max(0,delay-700),fill:'both',easing:'ease-out'});
            lights.push(light.animate(frames,loop));
        }
        if(!near) lights.slice(-3).forEach(light=>light.pause());
    }
    new IntersectionObserver(entries=>{
        near=entries[entries.length-1].isIntersecting;
        for(const light of lights) if(near) light.play(); else light.pause();
    }).observe(wall);
    // One clock for the whole wall: two lamps are never lit closer together than
    // this, however fast the page goes by, and always in their order.
    // In the record the light itself goes from window to window and lights them (passage.js).
    const led=()=>!!wall.closest('.record-hall');
    const beat=260;
    let free=0;
    // The line is the middle of the window. Everything above it counts, so a
    // visitor who arrives by a link or from below finds no lamp left out.
    const watch=new IntersectionObserver(entries=>{
        const now=performance.now();
        for(const {target,isIntersecting} of entries) {
            if(!isIntersecting || led()) continue;
            const bay=marks.get(target);
            free=Math.max(now,free+beat);
            const wait=(free-now)/1000;
            bay.style.setProperty('--wait',`${wait.toFixed(2)}s`);
            // The wall answers the last of them.
            if(bay===bays[bays.length-1]) wall.style.setProperty('--answer',`${wait.toFixed(2)}s`);
            bay.classList.add('lit');
            lamps.children[bays.indexOf(bay)].classList.add('lit');
            burn(bay,bays.indexOf(bay),wait*1e3+1100);
            watch.unobserve(target);
            target.remove();
        }
    },{rootMargin:'100000px 0px -50% 0px'});
    const lamp=window.polarisLamps={ready:false,lit:i=>bays[i].classList.contains('lit'),kindle(i) {
        const bay=bays[i];
        if(!lamp.ready || bay.classList.contains('lit')) return;
        bay.classList.add('lit');
        lamps.children[i].classList.add('lit');
        burn(bay,i,1100);
        for(const [mark,of] of marks) if(of===bay) { watch.unobserve(mark); mark.remove(); }
    }};
    // No lamp is lit on a wall that is not there yet: the pictures come first.
    // They are asked for two windows ahead.
    const print=name=>{
        const picture=document.createElement('picture'), source=document.createElement('source'), image=new Image();
        source.type='image/avif';
        source.srcset=`cathedral/${name}.avif`;
        picture.append(source,image);
        image.src=`cathedral/${name}.webp`;
        return image.decode();
    };
    const names=matchMedia('(max-width: 600px) and (max-aspect-ratio: 4/5)').matches
        ?['lancet-dark','lancet-lit']:['lancets-dark','lancets-lit','lancets-glow'];
    const ahead=new IntersectionObserver(entries=>{
        if(!entries.some(entry=>entry.isIntersecting)) return;
        ahead.disconnect();
        Promise.allSettled(names.map(print)).then(()=>{
            lamp.ready=true;
            for(const mark of marks.keys()) if(mark.isConnected) watch.observe(mark);
            document.dispatchEvent(new Event('plr-lamps'));
        });
    },{rootMargin:'200% 0px'});
    ahead.observe(wall);
    // The way along the wall is a scroll animation in the stylesheet. A browser
    // that has none gets the same way from here.
    if(CSS.supports('animation-timeline: view()')) return;
    let asked=false;
    function walk() {
        asked=false;
        const run=wall.offsetHeight-wall.firstElementChild.offsetHeight;
        const p=run>0?Math.min(1,Math.max(0,-wall.getBoundingClientRect().top/run)):0;
        row.style.setProperty('--along',(4*p).toFixed(4));
    }
    addEventListener('scroll',()=>{ if(!asked&&near) { asked=true; requestAnimationFrame(walk); } },{passive:true});
    addEventListener('resize',walk);
    walk();
})();
