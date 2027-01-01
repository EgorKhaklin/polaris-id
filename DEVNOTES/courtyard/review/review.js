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
    const burst=document.querySelector('#burst');
    const dimensions=document.querySelector('#dimensions');
    const scenes=[
        ['/?doors','Entrance'], ['/#hero','Card'], ['/#band','Constellation'],
        ['/#what-we-do','Statue'], ['/#rose','Man with the rose'], ['/#how-it-works','Masquerade'], ['/#who-acts','Globe'],
        ['/#evidence','Testing and certification'], ['/#built-for','No mask needed'],
        ['/#reader','Reader'], ['/#close','Closing'], ['/#credits','End credits'],
        ['/contact','Contact'], ['/privacy','Privacy'], ['/rights','Rights'],
        ['/over-18-without-name','Prove age privately'], ['/eu-wallet-python','Check an EU wallet'],
        ['/post-quantum-signature','Verify an ID offline'], ['/404.html','Missing page']
    ];
    for(const [url,label] of scenes) scene.add(new Option(label,url));
    const params=new URLSearchParams(location.search);
    const key=option=>option.text.split(' · ')[0].toLowerCase().replace(/[()]/g,'').replaceAll(' ','-');
    const model=[...sizes.options].find(o=>key(o)===params.get('model'));
    if(model) model.selected=true;
    else if([...sizes.options].some(o=>o.value===params.get('size'))) sizes.value=params.get('size');
    const start=params.get('scene') || (location.hash && '/'+location.hash);
    if(scenes.some(([url])=>url===start))scene.value=start;
    let horizontal=params.has('landscape');
    const toggle=document.querySelector('#cutout');
    const phone=frame.parentElement;
    let hardwareOn=!params.has('plain');
    // The viewport alone cannot identify the housing. A 12 and a 14
    // have the same layout size but different sensor housings.
    function cutout(model) {
        if(!model.startsWith('iphone-'))return 'none';
        const name=model.slice(7);
        if(name.startsWith('18-'))return 'compact';
        if(/^(13|14|14-plus|16e|17e)$/.test(name)||name.startsWith('13-'))return 'narrow';
        if(/^(air|14-pro|15|16|17)/.test(name))return 'island';
        if(/^(x|11|12)/.test(name))return 'notch';
        return 'none';
    }
    function hardware(){
        const model=key(sizes.selectedOptions[0]);
        const type=cutout(model);
        toggle.disabled=type==='none';
        const active=hardwareOn&&!toggle.disabled;
        toggle.setAttribute('aria-pressed',String(active));
        phone.dataset.cutout=active?type:'none';
        phone.classList.toggle('sideways',horizontal);
        phone.classList.toggle('square',type==='none');
        // Preserve the full layout viewport. Only the local viewer moves
        // the masthead clear of the simulated camera.
        const doc=frame.contentDocument;
        if(!doc)return;
        const inset=type==='narrow'||type==='notch'?40:53;
        for(const e of doc.querySelectorAll('#top[data-masthead],#menu')){
            e.style.paddingTop=active&&!horizontal?inset+'px':'';
            e.style.paddingLeft=active&&horizontal?(inset+6)+'px':'';
            e.style.paddingRight=active&&horizontal?(inset+6)+'px':'';
        }
    }
    toggle.addEventListener('click',()=>{hardwareOn=!hardwareOn;hardware();remember();});
    frame.addEventListener('load',hardware);
    function showRose() {
        const doc=frame.contentDocument, win=frame.contentWindow;
        if(scene.value!=='/#rose'||!doc?.querySelector('.offering'))return;
        const align=()=>win.requestAnimationFrame(()=>win.requestAnimationFrame(()=>{
            if(doc!==frame.contentDocument||scene.value!=='/#rose')return;
            const intro=doc.querySelector('#what-we-do');
            const start=intro.offsetTop-parseFloat(win.getComputedStyle(doc.querySelector('.why-row')).scrollMarginTop);
            const end=doc.querySelector('#how-it-works').offsetTop;
            win.scrollTo({top:intro.classList.contains('tracking')?start+.61*(end-start):doc.querySelector('.offering').offsetTop,behavior:'instant'});
        }));
        if(doc.documentElement.classList.contains('doors-gone'))align();
        else doc.addEventListener('plr-settled',align,{once:true});
    }
    frame.addEventListener('load',showRose);
    function fit(){
        const sides=sizes.value.split('x').map(Number);
        if(horizontal)sides.reverse();
        const [width,height]=sides;
        turn.setAttribute('aria-pressed',String(horizontal));
        if(frame.width!==String(width))frame.width=width;
        if(frame.height!==String(height))frame.height=height;
        const box=Math.min(display.clientHeight,window.visualViewport?.height||window.innerHeight);
        const scale=Math.max(.05,Math.min(1,(display.clientWidth-30)/(width+18),(box-48)/(height+18)));
        frame.parentElement.style.transform='translate(-50%,-50%) scale('+scale+')';
        hardware();
        dimensions.textContent=width+' × '+height+' px · '+Math.round(scale*100)+'% preview';
    }
    function remember(){
        const url=new URL(location.href);
        url.searchParams.set('model',key(sizes.selectedOptions[0]));
        url.searchParams.set('size',sizes.value);
        if(horizontal)url.searchParams.set('landscape','1');
        else url.searchParams.delete('landscape');
        if(hardwareOn)url.searchParams.delete('plain');
        else url.searchParams.set('plain','1');
        url.searchParams.delete('scene');
        url.hash='';
        if(scene.value.startsWith('/#')) url.hash=scene.value.slice(1);
        else if(scene.selectedIndex)url.searchParams.set('scene',scene.value);
        history.replaceState(null,'',url);
    }
    let timer;
    function visitScene(){
        clearTimeout(timer);
        burst.disabled=false;
        // Only local destinations from the scene list can enter the viewer.
        const [url]=scenes[scene.selectedIndex] || scenes[0];
        // The rose is a position in the Promise, not another site route.
        const target=url==='/#rose'?'/?phone='+Date.now()+'#what-we-do':url;
        visit.href=target;
        frame.src=target;
    }
    function reload(){
        let left=3;
        burst.disabled=true;
        function next(){
            frame.contentWindow.location.reload();
            if(--left)timer=setTimeout(next,80);
            else timer=setTimeout(()=>{burst.disabled=false;},650);
        }
        next();
    }
    sizes.addEventListener('change',()=>{fit();remember();showRose();});
    scene.addEventListener('change',()=>{remember();visitScene();});
    turn.addEventListener('click',()=>{ horizontal=!horizontal;fit();remember();showRose(); });
    document.querySelector('#replay').addEventListener('click',visitScene);
    burst.addEventListener('click',reload);
    new ResizeObserver(fit).observe(display);
    window.visualViewport?.addEventListener('resize',fit);
    fit();
    visitScene();
})();
