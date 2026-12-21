// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Re-expose the courtyard at deterministic times, independent of display
// refresh and GPU speed. The camera, wardrobe, wind and set come from the
// same source as the live alternative. No recording of a browser window.
'use strict';
const fs=require('node:fs');
const path=require('node:path');
const site=path.resolve(process.env.POLARIS_SITE||path.join(__dirname,'../../site'));
const scripts=['scene','flight','stride','moonlight','mantle','snowfield','hand','gate',
    'arcade','woodland','grove','winter','wake','atmosphere','tracery','constellation','west','courtyard','overture','nave'];
const stage=`<!doctype html><html class="lock"><head><meta charset="utf-8">
<style>body{margin:0}.courtyard,.shot{position:absolute;inset:0;overflow:hidden}
canvas, img {position:absolute;inset:0}</style></head>
<body><div id="pre"><div class="approach"><div class="presenter">
<div class="taper"></div></div><div class="courtyard">
<canvas class="exterior"></canvas><canvas class="motes"></canvas></div>
<button id="enter"></button></div></div><audio id="soundtrack"></audio>
<div class="hero"><div class="shot"><picture>
<img class="print" src="cathedral/basilica.webp" alt=""></picture></div></div>
${scripts.map(s=>'<script src="'+s+'.js"></script>').join('')}
<script src="lens.js"></script></body></html>`;
function hook(code,at,change) {
    if (!code.includes(at)) throw Error('Capture hook unavailable at '+at);
    return code.replace(at,change);
}
function source(name) {
    if(name==='lens.js') return fs.readFileSync(path.join(__dirname,name),'utf8');
    let code=fs.readFileSync(path.join(site,name),'utf8');
    if(name==='overture.js') {
        code=hook(code,'window.polarisOverture = frame;',`
            window.negative = (ms,t,age,elapsed,expose)=>{
                if(resized) resize();
                const view=cameraAt(ms,t,age===null?skyAt(elapsed):age);
                expose(view,register);
                renderer(view);
                return view;
            };`);
    } else if (name==='nave.js') {
        code=hook(code,'setTimeout(begin,2140)','begin()');
        code=hook(code,'window.polarisPassage=',`
            window.inside=(time,ms,v)=>renderer(time,ms,v);
            window.polarisPassage=`);
    }
    return code;
}
const sizes={wide:[2560,1440],tall:[1152,2048],square:[1728,1728],scope:[2592,1080]};
async function record({chromium,dir,format='wide',shot='walk',samples=7,frames,scale=1,quality='png',
    stock=process.env.POLARIS_SET?path.resolve(process.env.POLARIS_SET,'prints/Plate'):null}) {
    const [width,height]=sizes[format].map(n=>Math.round(n*scale));
    const fps=60;
    const target=path.join(dir,format+'-'+shot);
    fs.mkdirSync(target,{recursive:true});
    const browser=await chromium.launch({channel:process.env.CHROME_CHANNEL||'chrome',
        headless:true,args:['--mute-audio','--disable-background-networking']});
    try {
        const page=await browser.newPage({viewport:{width,height},deviceScaleFactor:1});
        page.on('console',msg=>{
            if(/error|warning/.test(msg.type())) console.warn(msg.text().slice(0,360));
        });
        page.on('pageerror',e=>console.error(e));
        await page.addInitScript(dense=>{
            window.polarisStock=dense;
            let seed=1869;
            Math.random=()=>((seed=Math.imul(1664525,seed)+1013904223>>>0)/4294967296);
        },Boolean(stock));
        const errors=[];
        // Everything, including the capture sink, stays local. A unique
        // virtual origin avoids changing any deployed scripts or headers.
        await page.route('**/*',async route=>{
            const request=route.request(), url=new URL(request.url());
            const name=url.pathname.slice(1);
            if(url.host!=='polaris.invalid') return route.abort();
            if(!name) return route.fulfill({contentType:'text/html',body:stage});
            if(name==='frame') {
                const dest=path.join(target,String(Number(url.searchParams.get('i'))).padStart(4,'0')+'.'+quality);
                const bytes=request.postDataBuffer();
                if(!bytes || !bytes.length) return route.fulfill({status:503,body:'retry'});
                fs.writeFileSync(dest,bytes);
                return route.fulfill({body:'ok'});
            }
            if(name.endsWith('.js') && [...scripts,'lens'].includes(name.slice(0,-3)))
                return route.fulfill({contentType:'text/javascript',body:source(name)});
            if(stock && (name==='cathedral/west.bin' && fs.existsSync(path.join(stock,'west.bin')) ||
                /^cathedral\/(?:plates\.json|cut-\d+\.webp|\d{4}\.png)$/.test(name)))
                return route.fulfill({path:path.join(stock,path.basename(name))});
            if(!/^(?:(?:cathedral|materials)\/)?[a-z0-9_-]+\.(?:bin|webp|jpg|mp3|json)$/.test(name)) return route.abort();
            if(!fs.existsSync(path.join(site,name))) {
                errors.push(name);
                return route.abort();
            }
            return route.fulfill({path:path.join(site,name)});
        });
        await page.goto('http://polaris.invalid/');
        if (errors.length) throw Error('Missing '+errors.join(' '));
        await page.waitForFunction(()=>window.negative && window.inside &&
            document.querySelector('.projected') && document.querySelector('.candle-air'));
        const list=frames||Array.from({length:shot==='walk'?1896:192},(_,i)=>i);
        const start=Date.now();
        console.log(`${format} ${shot} ${width}×${height}, ${samples} samples, ${list.length} frames`);
        for(const [k,i] of list.entries()) {
            // At fast cuts across the frame the shutter sweeps up to
            // twenty pixels. Sample more densely during those beats.
            const count=samples<=7?samples:shot==='moon'
                ?(i>=98 && i<303?Math.max(11,samples):Math.min(7,samples))
                :i>=1687 && i<1836?Math.max(23,samples):Math.max(11,samples);
            const ok=await page.evaluate(options=>window.expose(options),{i,shot,fps,samples:count,quality});
            if(!ok || errors.length) throw Error('Failed exposure '+i+' '+errors.join(' '));
            if(k===0||(k+1)%60===0||k+1===list.length)
                console.log(`${format} ${shot} ${k+1}/${list.length} ${((Date.now()-start)/1000).toFixed(2)}s`);
        }
    } finally { await browser.close(); }
}
module.exports=record;
if(require.main===module) {
    const [dir,format,shot,samples='7']=process.argv.slice(2);
    if(!dir || !sizes[format] || !['moon','walk'].includes(shot) || !(+samples>=1))
        throw Error('node record.cjs OUTPUT {wide|tall|square|scope} {moon|walk} [samples]');
    record({chromium:require('playwright').chromium,dir,format,shot,samples:Number(samples)})
        .catch(e=>{console.error(e);process.exitCode=1;});
}
