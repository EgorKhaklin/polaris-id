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
            watch.unobserve(target);
            target.remove();
        }
    },{rootMargin:'100000px 0px -50% 0px'});
    const lamp=window.polarisLamps={ready:false,lit:i=>bays[i].classList.contains('lit'),kindle(i) {
        const bay=bays[i];
        if(!lamp.ready || bay.classList.contains('lit')) return;
        bay.classList.add('lit');
        lamps.children[i].classList.add('lit');
        for(const [mark,of] of marks) if(of===bay) { watch.unobserve(mark); mark.remove(); }
    }};
    // The wall itself is built by room.js. Where it cannot be, the five names stand on plain dark, and their lamps are lit all the same.
    let near=false;
    new IntersectionObserver(entries=>{ near=entries[entries.length-1].isIntersecting; }).observe(wall);
    lamp.ready=true;
    for(const mark of marks.keys()) watch.observe(mark);
    document.dispatchEvent(new Event('plr-lamps'));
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
