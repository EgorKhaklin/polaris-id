// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Compose the public link artwork and a separate, offline press kit.
'use strict';
const fs=require('node:fs');
const path=require('node:path');
const site=path.resolve(process.env.POLARIS_SITE||path.join(__dirname,'../../site'));
const sizes=require('./editions.json');
const icons=require('./icons.cjs');
const publicSizes={wide:[1200,630],banner:[1200,600],square:[1200,1200]};
function dimensions() {
    const entries=new Map();
    for(const [family,listing] of Object.entries(sizes)){
        if(family==='Icons'||family==='Maskable') continue;
        for(const [label,choice] of Object.entries(listing)){
            const [w,h]=Array.isArray(choice)?choice:[choice,choice];
            const key=w+'x'+h;
            if(!entries.has(key))entries.set(key,{w,h,uses:[]});
            entries.get(key).uses.push(family+(Array.isArray(choice)?' / '+label:''));
        }
    }
    return entries;
}
function save(file,data){
    fs.mkdirSync(path.dirname(file),{recursive:true});
    fs.writeFileSync(file,Buffer.from(data,'base64'));
}
function embedded(filename){
    const mime={'.svg':'image/svg+xml','.woff2':'font/woff2','.webp':'image/webp'}[path.extname(filename)];
    if(!mime)throw Error('Unsupported source '+filename);
    return 'data:'+mime+';base64,'+fs.readFileSync(path.join(site,filename)).toString('base64');
}
function studio(out,card,sources){
    const local=name=>fs.readFileSync(path.join(__dirname,name),'utf8');
    const photos={card};
    for(const [key,src] of Object.entries(sources))photos[key]=embedded(src);
    const html=local('studio.html')
        .replaceAll('@@TITLE@@',embedded('fonts/cinzel.6eb9f004.woff2'))
        .replaceAll('@@BODY@@',embedded('fonts/inter.ce552fd9.woff2'))
        .replace('@@ART@@',()=>local('artwork.js'))
        .replace('@@ICONS@@',()=>icons.die.toString())
        .replace('@@SIZES@@',()=>JSON.stringify(sizes))
        .replace('@@PLATES@@',()=>JSON.stringify(photos));
    fs.writeFileSync(path.join(out,'studio.html'),html);
    const licenses=path.join(out,'licenses');
    fs.mkdirSync(licenses,{recursive:true});
    fs.copyFileSync(path.join(__dirname,'press-kit.md'),path.join(out,'README.md'));
    for (const id of ['Card','Site-Art']) {
        const name='LicenseRef-Polaris-'+id+'-All-Rights-Reserved.txt';
        fs.copyFileSync(path.join(site,'../LICENSES',name),path.join(licenses,name));
    }
    for (const file of fs.readdirSync(path.join(site,'fonts'))) {
        if (/\.txt$/i.test(file)) fs.copyFileSync(path.join(site,'fonts',file),path.join(licenses,file));
    }
}
async function print(chromium,output=site,extended=false) {
    output=path.resolve(output);
    if(extended && (output===site||output.startsWith(site+path.sep)))
        throw Error('Choose an output directory outside site/ for the offline press kit.');
    const browser=await chromium.launch({channel:process.env.CHROME_CHANNEL||'chrome',
        headless:true,args:['--disable-background-networking','--mute-audio']});
    try {
        const page=await browser.newPage({deviceScaleFactor:2,viewport:{width:1920,height:1296}});
        page.on('pageerror',error=>console.error(error));
        await page.route('**/*',route=>{
            const {host,pathname}=new URL(route.request().url());
            if(host!=='polaris.invalid')return route.abort();
            if(pathname==='/')return route.fulfill({path:path.join(__dirname,'press.html')});
            if(pathname==='/art/artwork.js')return route.fulfill({path:path.join(__dirname,'artwork.js')});
            const file=path.resolve(site,'.'+pathname);
            if(!file.startsWith(site+path.sep)||!fs.existsSync(file))return route.abort();
            return route.fulfill({path:file});
        });
        await page.goto('http://polaris.invalid/');
        const card=await page.evaluate(()=>window.printMaster());
        if (!card.startsWith('data:image/webp;base64,')||card.length<50000)throw Error('Empty card master');
        const {ids,sources}=await page.evaluate(async card=>{
            const {load,sources,scenes}=window.PolarisPress;
            window.plates=await load({...sources,card});
            window.pressCanvas=document.createElement('canvas');
            return {ids:Object.keys(scenes),sources};
        },card);
        async function render(id,w,h,file,caption=true){
            const format=file.endsWith('.png')?'image/png':'image/jpeg';
            const data=await page.evaluate(({id,w,h,format,caption})=>{
                const surface=window.PolarisPress.paint(window.pressCanvas,window.plates,id,w,h,caption);
                return surface.toDataURL(format,.931).split(',')[1];
            },{id,w,h,format,caption});
            if(!data)throw Error('Failed to render '+file);
            save(file,data);
        }
        for(const [name,[width,height]] of Object.entries(publicSizes)){
            for(const id of ids){
                await render(id,width,height,path.join(output,'share',id+'-'+name+'.jpg'));
            }
        }
        await render('polaris',1200,630,path.join(output,'og.png'));
        const github=output===site?path.join(site,'../.github'):path.join(output,'GitHub');
        await render('polaris',1280,640,path.join(github,'social-preview.jpg'));
        if(extended){
            const formats=dimensions();
            studio(output,card,sources);
            fs.writeFileSync(path.join(output,'formats.json'),JSON.stringify(sizes,null,2)+'\n');
            fs.writeFileSync(path.join(output,'sizes.csv'),'pixels,uses\n'+
                [...formats].map(([key,{uses}])=>[key,uses.join(' | ')].join(',')).join('\n')+'\n');
            save(path.join(output,'art','PC-0001.webp'),card.split(',')[1]);
            for(const [label,[w,h]] of Object.entries(sizes.GitHub)){
                await render('polaris',w,h,path.join(github,label.replaceAll(' ','-')+'.jpg'));
            }
            for(const id of ids){
                for(const [size,{w,h}] of formats){
                    await render(id,w,h,path.join(output,'previews',id,id+'-'+size+'.jpg'));
                }
                console.log(id,formats.size,'compositions');
            }
        }
    } finally {await browser.close();}
    if(extended)await icons(chromium,path.join(output,'icons'),true);
}
module.exports=print;
module.exports.dimensions=dimensions;
if(require.main===module) print(require('playwright').chromium,
    process.argv.slice(2).find(arg=>!arg.startsWith('--')),process.argv.includes('--all'))
    .catch(error=>{console.error(error);process.exitCode=1;});
