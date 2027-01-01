// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Sets banners from art.json.   node compose.cjs OUT WHAT SHAPE [clean] [W H]     WHAT: a page or scene, "pages", "scenes" or "all"; SHAPE: one of the shapes, a list, or "all"
// As a module: const {studio} = require('./compose.cjs'); const s = await studio(); const info = await s.make({id,shape,w,h,clean},'file.png'); await s.close();
const {open} = require('./eye.cjs'), fs = require('fs'), path = require('path'), {pathToFileURL} = require('url');
const SITE = path.resolve(process.env.POLARIS_SITE || path.join(__dirname,'../../../site'))+'/', PLATES = path.resolve(process.env.PLATES || path.join(__dirname,'../../../build/courtyard/plates'))+'/';
const art = () => JSON.parse(fs.readFileSync(path.join(__dirname,'art.json'),'utf8'));
function word() {       // the name as it stands in the head of every page
    const html = fs.readFileSync(SITE+'index.html','utf8'), from = html.indexOf('<svg class="brand-word"'); return html.slice(from,html.indexOf('</svg>',from)+6);
}
// What one banner is made of: the shape's own framing, and for the clean one what is said for it.
function spec(A, {id,shape,w,h,clean}) {
    const one = A.pages[id] || A.scenes[id], S = one?.shapes?.[shape]; if (!S) return null; const use = clean ? {...S,...(S.clean || {})} : S, pic = use.pic || one.pic;
    const src = /\//.test(pic) ? SITE+pic : PLATES+pic+'.png', say = clean || !use.say ? null : {...use.say,lines:use.say.lines || one.lines};
    if (!fs.existsSync(src)) throw new Error('no picture '+src+' for '+id+' '+shape);
    return {w,h,src:pathToFileURL(src).href,at:use.at || [0,0,1],fade:use.fade,light:use.light || one.light,warm:use.warm || one.warm,veil:use.veil,say,also:clean || !use.also ? null : use.also,star:use.star === undefined ? one.star : use.star,name:clean ? null : use.name};
}
async function studio() {
    const e = await open({w:1200,h:630,dpr:1,args:['--allow-file-access-from-files']}); await e.go(pathToFileURL(path.join(__dirname,'compose.html')).href);
    const pen = JSON.parse(fs.readFileSync(path.join(__dirname,'pen.json'),'utf8')); await e.run(`return prepare(${JSON.stringify(pen)},${JSON.stringify(word())},${JSON.stringify(pathToFileURL(SITE).href)})`);
    return {log:e.log,close:() => Promise.race([e.close(),new Promise(r => setTimeout(r,5000))]),
        pole:dir => { const at = path.join(dir,'pole.png'); require('child_process').execFileSync('dwebp',['-quiet',SITE+'cathedral/polestar.webp','-o',at]); return at; },
        async lay(s, file, dots) { await e.size(s.w,s.h,dots*1.5,false); await e.run('return JSON.stringify(await compose('+JSON.stringify(s)+'))'); const r = await e.send('Page.captureScreenshot',{format:'png',clip:{x:0,y:0,width:s.w,height:s.h,scale:1}}); fs.writeFileSync(file,Buffer.from(r.data,'base64')); },
        async make(job, file) {
            const s = spec(art(),job); if (!s) throw new Error('nothing said for '+job.id+' '+job.shape); const fine = job.w*job.h <= 3.3e6 ? 2 : 1;      // twice as many dots, brought down by jpeg() in build.cjs: finer edges on letters and stone
            await e.size(job.w,job.h,fine,false); const info = await e.run('return JSON.stringify(await compose('+JSON.stringify(s)+'))');
            const r = await e.send('Page.captureScreenshot',{format:'png',clip:{x:0,y:0,width:job.w,height:job.h,scale:1}}); fs.mkdirSync(path.dirname(file),{recursive:true}); fs.writeFileSync(file,Buffer.from(r.data,'base64')); return JSON.parse(info);
        }};
}
module.exports = {studio,spec,art,SITE,PLATES};
if (require.main === module) (async () => {
    const [,,out,what,shape,...more] = process.argv, clean = more[0] === 'clean', A = art(), ids = what === 'pages' ? Object.keys(A.pages) : what === 'scenes' ? Object.keys(A.scenes) : what === 'all' ? [...Object.keys(A.pages),...Object.keys(A.scenes)] : what.split(',');
    const s = await studio(); try { for (const id of ids) for (const sh of shape === 'all' ? Object.keys(A.shapes) : shape.split(',')) { const [W,H] = A.shapes[sh].proof; if (!(A.pages[id] || A.scenes[id])?.shapes?.[sh]) { console.log('-',id,sh); continue; } try { const info = await s.make({id,shape:sh,w:W,h:H,clean},path.join(out,id+'-'+sh+(clean ? '-clean' : '')+'.png')); console.log(id,sh,JSON.stringify(info)); } catch (e) { console.log('FAILED',id,sh,e.message.slice(0,200)); process.exitCode = 1; } } }
    finally { if (s.log.length) console.log(s.log.slice(0,3).join('\n').slice(0,400)); await s.close(); } process.exit();
})().catch(e => { console.log(e.stack); process.exit(1); });
