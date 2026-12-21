// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Expose the real joinery for the CSS hinges on devices without WebGL.
// Include 25 percent above and below so no gap opens over a turning door.
'use strict';
const fs=require('node:fs');
const path=require('node:path');
const site=path.resolve(process.env.POLARIS_SITE||path.join(__dirname,'../../site'));
const sizes=[
    ['phone',900,1950],['tablet',1120,1600],['square',1420,1420],
    ['classic',1800,1350],['wide',2112,1188],['scope',2400,1000],['owl',640,640]
];
async function bake(chromium,out=path.join(site,'cathedral')){
    fs.mkdirSync(out,{recursive:true});
    const browser=await chromium.launch({channel:process.env.CHROME_CHANNEL||'chrome',
        headless:true,args:['--disable-background-networking','--mute-audio']});
    try {
        for(const [name,width,h] of sizes){
            const emblem=name==='owl';
            const height=emblem?h:h*1.5;
            const page=await browser.newPage({viewport:{width,height}});
            page.on('pageerror',e=>console.error(e));
            page.on('console',m=>{if (m.type()==='warning') console.warn(m.text());});
            await page.route('**/*',route=>{
                const {host,pathname}=new URL(route.request().url());
                if(host!=='polaris.invalid')return route.abort();
                if(pathname==='/')return route.fulfill({contentType:'text/html',body:
                    '<!doctype html><html class="arriving"><div class="portal"><canvas style="width:100vw;height:100vh"></canvas></div>'});
                const file=path.resolve(site,'.'+pathname);
                if(!file.startsWith(site+path.sep)||!fs.existsSync(file))return route.abort();
                return route.fulfill({path:file});
            });
            await page.goto('http://polaris.invalid/');
            await page.evaluate(emblem=>{
                const assets=['quarter-sawn','escutcheon'].map(name=>{
                    const img=new Image();
                    img.src='cathedral/'+name+'.webp';
                    return img;
                });
                window.polarisDoors={assets,proofSeal:emblem,proofHeight:emblem?1:2/3,
                    signal:new AbortController().signal,end(){}};
            },emblem);
            for(const js of ['scene','joinery','portal'])await page.addScriptTag({url:'/'+js+'.js'});
            const pixels=await page.evaluate(async()=>{
                const gate=window.polarisDoors;
                const draw=await gate.ready;
                const canvas=document.querySelector('canvas');
                draw(gate.proofSeal?-.3:0,gate.exposure(0));
                if(canvas.width!==innerWidth||canvas.height!==innerHeight)throw Error('Incorrect framing');
                return canvas.toDataURL('image/webp',.84).split(',')[1];
            });
            const data=Buffer.from(pixels,'base64');
            if(data.length<16000||data.toString('ascii',8,12)!=='WEBP')throw Error('Empty exposure');
            fs.writeFileSync(path.join(out,'portico-'+name+'.webp'),data);
            console.log(name,width,height,data.length);
            await page.close();
        }
    }finally{await browser.close();}
}
module.exports=bake;
if(require.main===module)bake(require('playwright').chromium,process.argv[2])
    .catch(error=>{console.error(error);process.exitCode=1;});
