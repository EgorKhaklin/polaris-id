// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Make the no-WebGL and reduced-motion print from the same shader and die.
'use strict';
const fs=require('node:fs');
const path=require('node:path');
const site=path.resolve(process.env.POLARIS_SITE||path.join(__dirname,'../../site'));

async function render(chromium,output) {
    const browser=await chromium.launch({channel:process.env.CHROME_CHANNEL||'chrome',
        headless:true,args:['--mute-audio','--disable-background-networking']});
    try {
        const page=await browser.newPage({viewport:{width:768,height:768},deviceScaleFactor:2});
        page.on('pageerror',e=>console.error(e));
        await page.route('**/*',async route=>{
            const {host,pathname}=new URL(route.request().url());
            if(host!=='polaris.invalid')return route.abort();
            if(pathname==='/')return route.fulfill({contentType:'text/html',body:`
                <!DOCTYPE html><style>body{margin:0}canvas{display:block;width:384px;height:384px}</style>
                <div class="impression"><span class="matrix"><canvas></canvas></span></div>
                <script src="scene.js"></script><script src="seal.js"></script>`});
            if(!['/cathedral/intaglio.webp','/scene.js','/seal.js'].includes(pathname))return route.abort();
            return route.fulfill({path:path.join(site,pathname)});
        });
        await page.goto('http://polaris.invalid/');
        const data=await page.evaluate(()=>new Promise(resolve=>{
            const node=document.querySelector('.impression');
            // Read the WebGL drawing buffer on the paint that first reveals it.
            const save=()=>resolve(node.querySelector('canvas').toDataURL('image/webp',.974));
            const watch=new MutationObserver(()=>{if(node.classList.contains('struck'))save();});
            watch.observe(node,{attributes:true,attributeFilter:['class']});
            setTimeout(()=>resolve(null),12000);
        }));
        if(!data||data.length<10000)throw Error('The sealing wax did not render');
        fs.writeFileSync(output,Buffer.from(data.split(',')[1],'base64'));
    } finally {await browser.close();}
}
if(require.main===module)render(require('playwright').chromium,process.argv[2]||path.join(site,'cathedral/seal.webp'))
    .catch(e=>{console.error(e);process.exitCode=1;});
module.exports=render;
