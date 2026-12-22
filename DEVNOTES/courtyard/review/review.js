// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const frame=document.querySelector('iframe');
    const display=document.querySelector('#display');
    const turn=document.querySelector('#turn');
    const sizes=document.querySelector('#sizes');
    const scene=document.querySelector('#scene');
    const visit=document.querySelector('#visit');
    const scenes=[
        ['/?doors','The doors'], ['/?intro','Full film'], ['/#hero','The card'],
        ['/#what-we-do','What we do'], ['/#evidence','Test results'],
        ['/#built-for','Built for'], ['/#how-it-works','How it works'],
        ['/#reader','Reader'], ['/#close','Cloister'], ['/#credits','End credits'],
        ['/contact','Contact'], ['/privacy','Privacy'], ['/rights','Rights'], ['/404.html','Missing page']
    ];
    for(const [url,label] of scenes) scene.add(new Option(label,url));
    const params=new URLSearchParams(location.search);
    let horizontal=params.has('landscape');
    for(const [key,select] of [['size',sizes],['scene',scene]]) {
        if(params.has(key) && [...select.options].some(o=>o.value===params.get(key))) select.value=params.get(key);
    }
    function fit(){
        const sides=sizes.value.split('x').map(Number);
        if(horizontal)sides.reverse();
        const [width,height]=sides;
        turn.setAttribute('aria-pressed',String(horizontal));
        if(frame.width!==String(width))frame.width=width;
        if(frame.height!==String(height))frame.height=height;
        const box=Math.min(display.clientHeight,window.visualViewport?.height||window.innerHeight);
        const scale=Math.min(1,(display.clientWidth-30)/(width+18),(box-48)/(height+18));
        frame.parentElement.style.transform='translate(-50%,-50%) scale('+scale+')';
    }
    function visitScene(){
        // Both destinations come from the choices above. The URL and the
        // form can only select a scene, never supply a new destination.
        const [url]=scenes[scene.selectedIndex] || scenes[0];
        visit.href=url;
        frame.src=url;
    }
    sizes.addEventListener('change',fit);
    scene.addEventListener('change',visitScene);
    turn.addEventListener('click',()=>{ horizontal=!horizontal;fit(); });
    document.querySelector('#replay').addEventListener('click',visitScene);
    new ResizeObserver(fit).observe(display);
    window.visualViewport?.addEventListener('resize',fit);
    fit();
    visitScene();
})();
