// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A signed answer that the visitor may try to change. The browser checks the
// signature over the words exactly as they stand on the page. The key was made
// for this page, signed these words once and was not kept.
(() => {
    'use strict';
    const box=document.getElementById('forge'),subtle=window.crypto?.subtle;
    if(!box||!subtle) return;
    const answer=box.querySelector('.forge-answer'),word=answer.querySelector('b');
    const finding=box.querySelector('.forge-finding'),button=box.querySelector('button');
    const label=button.querySelector('span');
    const curve={name:'ECDSA',namedCurve:'P-256'},rule={name:'ECDSA',hash:'SHA-256'};
    const signed={
        x:'wi_Dhu_SjAPU7J1aCjyeb5XQgwQOZw6-6CwMaCIU8r8',
        y:'FDbI4JfcA4pGThkimRcKFeFMZHpjTu34FLQ7lk1zdg0',
        by:'ananPQpTNoTjNxyh7Qnza_fPxGUjvohcI55zc25Yp1JUiqEXdmsT7JTkWOZ2I_WA4z7GzNQgMs5pI1O6ig1sVA'
    };
    const signature=Uint8Array.from(atob(signed.by.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
    const wait=ms=>new Promise(go=>setTimeout(go,ms));
    let key,turn=0,broken=false;
    const holds=()=>subtle.verify(rule,key,signature,new TextEncoder().encode(answer.textContent));
    function show(match) {
        broken=!match;
        box.classList.toggle('broken',broken);
        finding.textContent=match?'The signature matches this test answer.\nNow try to change it to yes.':
            'Rejected. The signature does not match.\nThe answer was changed after signing.';
    }
    // Every result comes from the check. The changed answer stands for a moment
    // first, so that it is seen to look perfect.
    async function change(to) {
        const mine=++turn;
        word.textContent=to;
        label.textContent=to==='No.'?'Forge a yes':'Put it back';
        box.classList.toggle('changed',to!=='No.');
        const [match]=await Promise.all([holds(),wait(to==='No.'?0:380)]);
        if(mine===turn) show(match);
    }
    button.addEventListener('click',()=>change(word.textContent==='No.'?'Yes.':'No.'));
    window.polarisForge={
        get broken(){return broken;},
        // The page has moved on. The answer is as it was signed.
        leave(){if(word.textContent!=='No.'||broken) change('No.');}
    };
    (async ()=>{
        key=await subtle.importKey('jwk',{kty:'EC',crv:'P-256',x:signed.x,y:signed.y},curve,false,['verify']);
        if(!await holds()) return;
        show(true);
        box.hidden=false;
        document.getElementById('band').classList.add('answered');
    })().catch(()=>{});
})();
