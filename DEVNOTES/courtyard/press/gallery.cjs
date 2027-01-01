// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The gallery: every public page as a shared link, in the manner of eleven apps, and every size there is.   node gallery.cjs KIT        writes KIT/index.html
// The links are read from the finished pages, as an app reads them. How an app frames them is drawn after its looks here, so these are simulations, and the page says so.
'use strict';
const fs = require('fs'), path = require('path'), {pages,artOf,A,SITE,ORIGIN,size} = require('./build.cjs'), OUT = path.resolve(process.argv[2]);
const un = s => s.replace(/&quot;/g,'"').replace(/&lt;/g,'<').replace(/&amp;/g,'&'), esc = s => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;'), kb = f => Math.round(fs.statSync(f).size/1000)+' kB';
const order = ['index','contact','eu-wallet-python','over-18-without-name','post-quantum-signature','privacy','rights','404'], list = pages().sort((a,b) => (order.indexOf(a)+99)%99-(order.indexOf(b)+99)%99);
fs.mkdirSync(path.join(OUT,'share'),{recursive:true}); for (const f of fs.readdirSync(SITE+'share')) fs.copyFileSync(SITE+'share/'+f,path.join(OUT,'share',f));
const read = page => { const head = fs.readFileSync(SITE+page+'.html','utf8').split('</head>')[0], m = (k,n) => un((head.match(new RegExp('<meta '+k+'="'+n+'" content="([^"]*)"')) || [])[1] || ''), local = u => 'share/'+path.basename(new URL(u).pathname);
    return {page,id:artOf(page),title:m('property','og:title'),text:m('property','og:description'),url:page === '404' ? 'polaris-id.org' : m('property','og:url').replace('https://','').replace(/\/$/,''),img:local(m('property','og:image')),ximg:local(m('name','twitter:image')),alt:m('property','og:image:alt'),xtitle:m('name','twitter:title')}; };
const im = (p,src = p.img,c = '') => '<img loading="lazy" class="'+c+'" src="'+src+'" alt="'+esc(p.alt)+'">';
const apps = [
 ['Discord',p => '<div class="dc"><small>Polaris ID</small><b>'+esc(p.title)+'</b><p>'+esc(p.text)+'</p>'+im(p)+'</div>'],
 ['iMessage',p => '<div class="ms">'+im(p)+'<div><b>'+esc(p.title)+'</b><small>polaris-id.org</small></div></div>'],
 ['WhatsApp',p => '<div class="wa">'+im(p)+'<div><b>'+esc(p.title)+'</b><p>'+esc(p.text)+'</p><small>polaris-id.org</small></div><a>https://'+esc(p.url)+'</a></div>'],
 ['Telegram',p => '<div class="tg"><a>https://'+esc(p.url)+'</a><div><small>Polaris ID</small><b>'+esc(p.title)+'</b><p>'+esc(p.text)+'</p>'+im(p)+'</div></div>'],
 ['Signal',p => '<div class="sg">'+im(p)+'<div><b>'+esc(p.title)+'</b><p>'+esc(p.text)+'</p><small>polaris-id.org</small></div></div>'],
 ['Slack',p => '<div class="sl"><div><small>Polaris ID</small><a>'+esc(p.title)+'</a><p>'+esc(p.text)+'</p>'+im(p)+'</div></div>'],
 ['X',p => '<div class="xx">'+im(p,p.ximg)+'<span>'+esc(p.xtitle)+'</span></div><small class="from">From polaris-id.org</small>'],
 ['LinkedIn',p => '<div class="li">'+im(p)+'<div><b>'+esc(p.title)+'</b><small>polaris-id.org</small></div></div>'],
 ['Facebook, Messenger',p => '<div class="fb">'+im(p)+'<div><small>POLARIS-ID.ORG</small><b>'+esc(p.title)+'</b><p>'+esc(p.text)+'</p></div></div>'],
 ['Reddit',p => '<div class="rd"><div><b>'+esc(p.title)+'</b><small>polaris-id.org</small></div>'+im(p)+'</div>'],
 ['Microsoft Teams',p => '<div class="tm">'+im(p)+'<div><b>'+esc(p.title)+'</b><p>'+esc(p.text)+'</p><small>polaris-id.org</small></div></div>'],
 ['Smallest: 128, 80 and 48 px, cut square',p => '<div class="tiny">'+im(p,p.img,'a')+im(p,p.img,'b')+im(p,p.img,'c')+im(p,'share/'+p.id+'-square.jpg','b')+'</div><small class="from">Three cut from the wide picture, the last from the square one</small>']];
const tile = (kind,id,name,[shape,w,h,,use],clean) => { const f = kind+'/'+id+'/'+(clean ? 'clean/' : '')+id+'-'+name+(clean ? '-clean' : '')+'.jpg', at = path.join(OUT,f); if (!fs.existsSync(at)) return ''; const k = Math.sqrt(52000/(w*h)); return '<a class="tile" href="'+f+'" style="width:'+Math.round(w*k)+'px"><img loading="lazy" src="'+f+'" style="aspect-ratio:'+w+'/'+h+'" alt=""><span>'+w+' × '+h+'</span><small>'+esc(use)+(clean ? ', clean' : '')+', '+kb(at)+'</small></a>'; };
const sizes = (kind,id) => '<div class="tiles">'+Object.entries(A.kit).map(([n,r]) => tile(kind,id,n,r)).join('')+'</div><details><summary>Without words</summary><div class="tiles">'+Object.entries(A.kit).map(([n,r]) => tile(kind,id,n,r,true)).join('')+'</div></details>';
const P = list.map(read), html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Polaris ID: every link and banner</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#07080b;color:#e9dfcd;font:15px/1.5 -apple-system,"Segoe UI",Inter,sans-serif}main{max-width:1560px;margin:auto;padding:3rem 2rem 6rem}
h1,h2,h3{font-family:Baskerville,Georgia,serif;font-weight:400;letter-spacing:-.02em;margin:0}h1{font-size:3rem;color:#fff2dd}h2{font-size:2rem;color:#fff2dd}h3{font-size:1.25rem;font-style:italic;color:#f3d7ab;margin:2.2rem 0 1rem}
header p{max-width:60rem;color:#b9ad99}nav{display:flex;flex-wrap:wrap;gap:.4rem 1.4rem;margin:1.4rem 0 0}nav a{color:#f3d7ab;text-decoration:none}nav a:hover{text-decoration:underline}
section{border-top:1px solid #2a2620;margin-top:3.5rem;padding-top:2.2rem}.what{color:#b9ad99;margin:.4rem 0 0}.what a{color:#f3d7ab}
.apps{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:1.6rem;align-items:start}.app>h4{margin:0 0 .5rem;font-weight:500;font-size:.82rem;color:#9a8f7d}.app img{display:block;width:100%;object-fit:cover}.app b{font-weight:600;display:block}.app p{margin:0;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}.app small{display:block}.from{color:#8b8f94;margin-top:.3rem;font-size:12px}
.dc{background:#2b2d31;border-left:4px solid #1e1f22;border-radius:4px;padding:10px 14px 14px;font-size:14px;color:#dbdee1}.dc b{color:#00a8fc;margin:2px 0}.dc small{font-size:12px}.dc img{border-radius:4px;margin-top:10px}
.ms{width:270px;border-radius:18px;overflow:hidden;background:#26252a;color:#fff}.ms div{padding:9px 13px 11px;font-size:13px}.ms small{color:#9b9ba1}
.wa{width:310px;background:#005c4b;border-radius:9px;padding:4px;color:#e9edef;font-size:13.5px}.wa img{border-radius:7px 7px 0 0;aspect-ratio:1.91}.wa div{background:#025144;padding:8px 10px;border-radius:0 0 7px 7px}.wa small{color:#9fc4bb}.wa a{display:block;color:#53bdeb;padding:6px 8px;word-break:break-all}
.tg{width:330px;background:#182533;border-radius:12px;padding:8px 11px;color:#fff;font-size:14px}.tg a{color:#62bcf9;word-break:break-all}.tg div{border-left:3px solid #62bcf9;padding-left:9px;margin-top:6px}.tg small{color:#62bcf9;font-weight:600}.tg img{border-radius:6px;margin-top:7px}
.sg{width:300px;background:#2c6bed;border-radius:16px;overflow:hidden;color:#fff;font-size:13.5px}.sg div{padding:9px 12px;background:#1f58cc}.sg small{opacity:.75}
.sl{background:#1a1d21;border-radius:6px;padding:12px;color:#d1d2d3;font-size:14px}.sl>div{border-left:4px solid #4a4d52;padding-left:12px}.sl a{color:#1d9bd1;font-weight:700;display:block}.sl img{max-width:360px;border-radius:8px;margin-top:8px}
.xx{position:relative;border-radius:16px;overflow:hidden;border:1px solid #2f3336}.xx span{position:absolute;left:12px;bottom:12px;background:#000000c4;color:#fff;border-radius:4px;padding:0 5px;font-size:13px;max-width:85%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.li{display:flex;gap:12px;background:#1b1f23;border:1px solid #38434f;border-radius:8px;padding:12px;font-size:14px;color:#fff}.li img{width:128px;height:72px;border-radius:6px;flex:none}.li small{color:#a8b0b8;margin-top:4px}
.fb{background:#242526;border:1px solid #3a3b3c;color:#e4e6eb;font-size:15px}.fb div{padding:9px 14px;background:#3a3b3c55}.fb small{color:#b0b3b8;font-size:12px}.fb p{color:#b0b3b8;font-size:13.5px;-webkit-line-clamp:1}
.rd{display:flex;justify-content:space-between;gap:14px;background:#0e1113;border-radius:10px;padding:12px;font-size:15px;color:#f2f2f2}.rd img{width:112px;height:84px;border-radius:10px;flex:none}.rd small{color:#8ba2ad;margin-top:4px}
.tm{width:320px;background:#2d2c2c;border-radius:6px;overflow:hidden;color:#fff;font-size:13.5px}.tm div{padding:10px 12px}.tm small{color:#adadad}
.tiny{display:flex;gap:14px;align-items:end}.tiny img{border-radius:8px}.tiny .a{width:128px;height:128px}.tiny .b{width:80px;height:80px}.tiny .c{width:48px;height:48px}
.tiles{display:flex;flex-wrap:wrap;gap:1.3rem;align-items:end}.tile{color:#b9ad99;text-decoration:none;font-size:12.5px}.tile img{display:block;width:100%;background:#111;border-radius:3px}.tile span{display:block;color:#fff2dd;margin-top:.4rem}.tile:hover span{color:#f3d7ab;text-decoration:underline}.tile small{display:block;line-height:1.35}
details{margin-top:1.4rem}summary{cursor:pointer;color:#f3d7ab}details .tiles{margin-top:1rem}
</style></head><body><main><header><h1>Every link and banner</h1><p>Each public page as it looks when its address is shared. Title, text and picture are read from the finished pages. The frames around them are drawn after each app, so they are simulations: no link has been sent through a real app yet.</p>
<nav>${P.map(p => '<a href="#'+p.page+'">'+esc(p.title)+'</a>').join('')}<a href="#walk">Scenes from the cathedral</a></nav></header>
${P.map(p => '<section id="'+p.page+'"><h2>'+esc(p.title)+'</h2><p class="what">'+esc(p.url)+'<br>'+esc(p.text)+'<br>Picture: '+esc(p.alt)+'</p><h3>As a shared link</h3><div class="apps">'+apps.map(([n,f]) => '<div class="app"><h4>'+n+'</h4>'+f(p)+'</div>').join('')+'</div><h3>Every size</h3>'+sizes('pages',p.id)+'</section>').join('\n')}
<section id="walk"><h2>Scenes from the cathedral</h2><p class="what">Stills from the walk through the home page, for posts, covers and press. No page names them.</p>${Object.entries(A.scenes).map(([id,s]) => '<h3>'+esc(s.title)+'</h3>'+sizes('scenes',id)).join('\n')}</section></main></body></html>`;
fs.writeFileSync(path.join(OUT,'index.html'),html); console.log('gallery: '+P.length+' pages, '+Object.keys(A.scenes).length+' scenes, '+Math.round(html.length/1000)+' kB');
