// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const silent=matchMedia('(prefers-reduced-motion: reduce)');
    for(const picture of document.querySelectorAll('.setting[data-plate]')) {
        const print=picture.querySelector('img');
        let scene=null,active=false,reading=true,glass;
        // The canal is a scene of its own. It rests by itself behind the menu
        // and out of sight, so the boat is never sent back to the start.
        let canal=picture.dataset.plate==='portico'?window.polarisCanal:null;
        function wake(){
            const live=active&&reading&&!document.hidden&&!document.documentElement.classList.contains('menu-open')
                &&!silent.matches&&print.complete&&print.naturalWidth>0;
            if(canal) {
                if(live&&!scene) {
                    scene=canal(picture,print);
                    const still=()=>{canal=null;scene?.disconnect();scene=null;picture.classList.add('plain');};
                    if(scene)scene.onfail=()=>{still();wake();};
                    else still();
                }
                if(scene&&silent.matches){scene.disconnect();scene=null;}
                if(canal){picture.classList.toggle('running',live);return;}
            }
            if(live&&picture.dataset.plate==='hourglass') {
                if(!glass) {
                    glass=new Image();
                    glass.addEventListener('load',wake,{once:true});
                    glass.src=new URL('empty-glass.webp',print.currentSrc||print.src);
                }
                if(!glass.complete||!glass.naturalWidth)return;
            }
            if(live&&!scene)scene=window.polarisAir?.(picture,picture.dataset.plate,false,null,glass);
            if(!live&&scene){scene.disconnect();scene=null;}
            picture.classList.toggle('running',live);
        }
        print.addEventListener('load',wake);
        silent.addEventListener('change',wake);
        document.addEventListener('plr-menu',wake);
        document.addEventListener('visibilitychange',wake);
        if('IntersectionObserver' in window) {
            const article=document.querySelector('main');
            if(article) {
                reading=false;
                new IntersectionObserver(entries=>{reading=entries.at(-1).isIntersecting;wake();}).observe(article);
            }
            new IntersectionObserver(entries=>{active=entries.at(-1).isIntersecting;wake();}).observe(picture);
        }else {active=true;wake();}
    }
})();
