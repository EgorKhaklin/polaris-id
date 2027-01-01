// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Stills for the banners, taken from the site itself: each scene is drawn anew in the shape that is asked for, without words, menu and footer.
//   node plates.cjs OUT SHAPE,SHAPE… [SCENE,SCENE…]        SMALL=1: quick proofs, one dot for one
// The shapes and where each scene stands in them: shapes.json. The site is not changed: what has to be different for a still is told to this one window only.
const {open} = require('./eye.cjs'), fs = require('fs'), path = require('path');
const SHAPES = JSON.parse(fs.readFileSync(path.join(__dirname,'shapes.json'),'utf8'));
// Full sharpness: a still has all the time in the world. Where the site holds back for the sake of speed, this one window gets the same scripts without that limit.
const ROOT = path.resolve(process.env.POLARIS_SITE || path.join(__dirname,'../../../site')), FREE = {
    'scene.js':[['const grades=[1,.84,.7,.58,.48];','const grades=[1];']],
    'cathedral.js':[['(lean ? 2.1e6 : 5.3e6)','9e7'],['W.density > 1.7 ? 2 : 4','4'],['W.scale = share;','W.scale = 1;'],['{ W.scale = 64/W.X; return; }','{ W.scale = 64/W.X; return; } W.scale = 1; return;']],
    'laminate.js':[['Math.sqrt(3100000/(width*height))','9']],
    'passage.js':[['Math.min(upright ? 2 : 1.6,window.devicePixelRatio || 1)','Math.min(3,window.devicePixelRatio || 1)'],['const dots = Math.min(1.5,window.devicePixelRatio || 1);','const dots = Math.min(3,window.devicePixelRatio || 1);']],
    'tower.js':[['most = 4.2e6','most = 9e7'],['if (late[kind] > 7)','if (false)'],['devicePixelRatio > 1.4 ? .70 :','devicePixelRatio > 1.4 ? 1 :']]};
function freed(name) { let text = fs.readFileSync(path.join(ROOT,name),'utf8'); for (const [a,b] of FREE[name]) { if (!text.includes(a)) throw new Error(name+' no longer has "'+a+'": look where the sharpness is limited now, and change plates.cjs'); text = text.replace(a,b); } return Buffer.from(text).toString('base64'); }
const WRAP = `try{sessionStorage.setItem('polaris-doors','1');}catch{}`;
const HIDE = `header.top,#callout,.explore,#pager,.hero-shade,.band-label,.why-row,.film-title,.asks,.tells,#how-it-works .room-view,#who-acts .room-view,#built-for .room-view,.foot-cols,.foot-legal,.skip{opacity:0!important;visibility:hidden!important}
#how-it-works .room-view *,#who-acts .room-view *,#built-for .room-view *,.foot-cols *,.foot-legal *,header.top *{visibility:hidden!important}.press-off{opacity:0!important;visibility:hidden!important}`;
// In the last two rooms the card and the reader stand among the words: there everything goes that holds no picture.
const CLEAR = `for(const root of document.querySelectorAll('#reader .room-view,#close .close-frame'))for(const n of root.querySelectorAll('*'))if(!n.matches('canvas,img,picture,source')&&!n.querySelector('canvas,img'))n.classList.add('press-off');`;
// The site is given out on this computer only, and only while the stills are taken.
const TYPE = {'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.webp':'image/webp','.avif':'image/avif','.png':'image/png','.jpg':'image/jpeg','.woff2':'font/woff2','.bin':'application/octet-stream'}; let site = null;
const serve = () => site ||= new Promise(ok => { const s = require('http').createServer((q,a) => { const f = path.join(ROOT,decodeURIComponent(new URL(q.url,'http://x').pathname)); if (!f.startsWith(ROOT+path.sep) || !fs.existsSync(f) || !fs.statSync(f).isFile()) { a.writeHead(404).end(); return; } a.writeHead(200,{'Content-Type':TYPE[path.extname(f)] || 'application/octet-stream'}); fs.createReadStream(f).pipe(a); }).listen(0,'127.0.0.1',() => { s.unref(); ok('http://127.0.0.1:'+s.address().port); }); });
async function room({window:[w,h],dots,phone,hide = ''}) {
    const e = await open({w,h,dpr:dots,mobile:!!phone}); await e.send('Page.addScriptToEvaluateOnNewDocument',{source:WRAP});
    const met = new Set(); await e.send('Fetch.enable',{patterns:Object.keys(FREE).map(k => ({urlPattern:'*/'+k+'*'}))});
    e.on(d => { if (d.method !== 'Fetch.requestPaused') return; const name = new URL(d.params.request.url).pathname.split('/').pop(); met.add(name); e.send('Fetch.fulfillRequest',{requestId:d.params.requestId,responseCode:200,responseHeaders:[{name:'Content-Type',value:'text/javascript'}],body:freed(name)}).catch(() => {}); });
    await e.go(await serve()+'/index.html');
    await e.run(`for(let i=0;i<200&&window.polarisTake&&!(polarisTake.whole||polarisTake.failed);i++)await new Promise(r=>setTimeout(r,100));const s=document.createElement('style');s.id='press';s.textContent=${JSON.stringify(HIDE+hide)};document.head.append(s);${CLEAR}await new Promise(r=>setTimeout(r,800));return 1`);
    for (const k of Object.keys(FREE)) if (!met.has(k)) throw new Error(k+' was not asked for: the page is built another way now');
    return e;
}
async function stand(e, place, [w,h], file) {
    await e.run(`const to=${place.end !== undefined ? `document.documentElement.scrollHeight-innerHeight-${place.end}*innerHeight` : `${place.y}*innerHeight`};const y=scrollY,n=Math.min(70,Math.ceil(Math.abs(to-y)/(innerHeight*.12)));for(let i=1;i<=n;i++){scrollTo({top:y+(to-y)*i/n,behavior:'instant'});await new Promise(r=>requestAnimationFrame(r));}await new Promise(r=>setTimeout(r,${place.wait || 2600}));return 1`);
    const clip = place.clip && {x:place.clip[0]*w,y:place.clip[1]*h,width:place.clip[2]*w,height:place.clip[3]*h,scale:1}, r = clip ? await e.send('Page.captureScreenshot',{format:'png',clip:{...clip,y:clip.y+ +(await e.run('return scrollY'))}}) : await e.send('Page.captureScreenshot',{format:'png'});
    fs.writeFileSync(file,Buffer.from(r.data,'base64'));
}
const shut = e => Promise.race([e.close(),new Promise(r => setTimeout(r,5000))]);
// One still for others (readme.cjs): what to hide, which part of the window, and a question to the page while it stands there.
async function still(o) { const e = await room(o); try { await stand(e,{end:o.end,y:o.y,clip:o.clip,wait:o.wait},o.window,o.file); return o.ask ? await e.run(o.ask) : null; } finally { await shut(e); } }
module.exports = {still};
if (require.main === module) (async () => {
    const [,,out,shapes,scenes] = process.argv; fs.mkdirSync(out,{recursive:true});
    for (const shape of shapes.split(',')) {
        const S = SHAPES[shape], list = Object.entries(S.scenes).filter(([k]) => !scenes || scenes.split(',').includes(k)), t0 = Date.now(), e = await room({...S,dots:process.env.SMALL ? 1 : S.dots});
        try { for (const [name,at] of list) await stand(e,typeof at === 'object' ? at : {y:at},S.window,path.join(out,name+'-'+shape+'.png')); console.log(shape,list.length+' stills',((Date.now()-t0)/1000).toFixed(0)+' s',e.log.length ? e.log[0].slice(0,160) : ''); } finally { await shut(e); }
    }
    process.exit(0);
})().catch(e => { console.log(e.stack); process.exit(1); });
