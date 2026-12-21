// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const silent=matchMedia('(prefers-reduced-motion: reduce)');
    for(const picture of document.querySelectorAll('.setting[data-plate]')) {
        const print=picture.querySelector('img');
        let scene=null,active=false;
        function wake(){
            const live=active&&!silent.matches&&print.complete&&print.naturalWidth>0;
            if(live&&!scene)scene=window.polarisAir?.(picture,picture.dataset.plate);
            if(!live&&scene){scene.disconnect();scene=null;}
            picture.classList.toggle('running',live);
        }
        print.addEventListener('load',wake);
        silent.addEventListener('change',wake);
        if('IntersectionObserver' in window) {
            new IntersectionObserver(([entry])=>{active=entry.isIntersecting;wake();}).observe(picture);
        }else {active=true;wake();}
    }
})();
