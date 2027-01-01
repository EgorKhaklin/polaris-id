// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The vault of the flight as a still picture, from the scene itself.   node vault.cjs BASE OUT      BASE: where the site is served. OUT/vault.png is scaled to 1672x941 (take/vault), to 720x406
// (take/vault-small), and set into the lower part of a dark square of 1672 (take/vault-tall).
const {open} = require('./press/eye.cjs'), fs = require('fs'), path = require('path');
(async () => { const [,,base,out] = process.argv; fs.mkdirSync(out,{recursive:true}); const e = await open({w:1672,h:941,dpr:2}); try { await e.go(base+'/'); await e.wait(6500);
    await e.run(`const T=window.polarisTake,end=document.querySelector('#band').offsetTop+innerHeight*.45,y=scrollY;for(let k=1;k<=120;k++){scrollTo({top:y+(end-y)*k/120,behavior:'instant'});await new Promise(r=>requestAnimationFrame(r));}T.plain=true;const s=new CSSStyleSheet();s.replaceSync('body *:not(main):not(.take-film){visibility:hidden!important} .take-film{visibility:visible!important;opacity:1!important;z-index:99999!important;position:fixed!important;inset:0!important;width:100vw!important;height:100vh!important} .guide *{opacity:0!important}');document.adoptedStyleSheets=[...document.adoptedStyleSheets,s];await new Promise(r=>setTimeout(r,2500));`);
    console.log(await e.run(`const T=window.polarisTake;return 't '+T.t.toFixed(3)+' on '+T.on+' film '+T.cv.width+'x'+T.cv.height`)); await e.shot(path.join(out,'vault.png')); } finally { await e.close(); } process.exit(0); })();
