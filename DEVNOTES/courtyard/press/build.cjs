// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Every banner and what every page tells when its address is shared, from one file (art.json).
//   node build.cjs site            the pictures the site itself carries (share/, og.png) and the preview tags in the head of every page
//   node build.cjs kit OUT [PART/OF]   all sizes of all pages and scenes, branded and clean (PART/OF: the first of three thirds is 1/3; they may run side by side; ONLY=story makes only the files with that in their name)
//   node build.cjs github         the repository's own preview picture, .github/social-preview.jpg (readme.cjs makes the head of the README)
//   node build.cjs check [OUT]     pages, tags, pictures, sizes, weights, and the kit if OUT is named. Ends with an error if anything is wrong.
// Pages are found by themselves. A new page without artwork of its own gets the fallback, and `check` says so.
'use strict';
const fs = require('fs'), path = require('path'), {createHash} = require('crypto'), {execFileSync} = require('child_process'), {studio,spec,art,SITE} = require('./compose.cjs');
const A = art(), ORIGIN = 'https://polaris-id.org/', esc = s => s.replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;'), un = s => s.replace(/&quot;/g,'"').replace(/&lt;/g,'<').replace(/&amp;/g,'&');
const pages = () => fs.readdirSync(SITE).filter(f => f.endsWith('.html')).map(f => f.slice(0,-5)).sort();
const artOf = page => A.routes[page] || A.fallback;
const hash = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex').slice(0,10);
// Progressive, with full color beside the red and the gold, and as good as its limit allows.
function jpeg(png, file, limit, w, h) {
    const ppm = execFileSync('ffmpeg',['-v','error','-i',png,...(w ? ['-vf','scale='+w+':'+h+':flags=lanczos+accurate_rnd+full_chroma_int'] : []),'-f','image2pipe','-vcodec','ppm','-'],{maxBuffer:2**28}); let out;
    for (const q of [92,90,88,86,84,81,78,74,70,65,60]) { out = execFileSync('cjpeg',['-quality',String(q),'-optimize','-progressive','-sample',q > 80 ? '1x1' : '2x2'],{input:ppm,maxBuffer:2**28}); if (out.length <= limit*1000) break; }
    fs.mkdirSync(path.dirname(file),{recursive:true}); fs.writeFileSync(file,out); return out.length;
}
function size(file) {                                       // width and height of a JPEG or PNG, read from the file itself
    const b = fs.readFileSync(file); if (b.readUInt32BE(0) === 0x89504e47) return [b.readUInt32BE(16),b.readUInt32BE(20),'image/png'];
    if (b.readUInt16BE(0) !== 0xffd8) return [0,0,'?']; for (let i = 2; i < b.length;) { const m = b[i+1], n = b.readUInt16BE(i+2); if (m >= 0xc0 && m <= 0xcf && ![0xc4,0xc8,0xcc].includes(m)) return [b.readUInt16BE(i+7),b.readUInt16BE(i+5),'image/jpeg']; i += 2+n; } return [0,0,'?'];
}
const tmp = name => path.join(require('os').tmpdir(),'polaris-press-'+process.pid+'-'+name+'.png');
async function site() {
    const s = await studio(), ids = [...new Set(pages().map(artOf))], t = tmp('site'); let n = 0;
    try {
        for (const id of ids) for (const [name,[shape,w,h,limit]] of Object.entries(A.site)) { await s.make({id,shape,w,h},t); const bytes = jpeg(t,SITE+'share/'+id+'-'+name+'.jpg',limit,w,h); n++; console.log(id+'-'+name,Math.round(bytes/1000)+' kB'); }
        // For the picture beside a search result: no words, no name.
        for (const id of A.plain.for) { await s.make({id,shape:'w16',w:A.plain.w,h:A.plain.h,clean:true},t); jpeg(t,SITE+'share/'+id+'-plain.jpg',A.plain.limit,A.plain.w,A.plain.h); n++; }
        await s.make({id:'polaris',shape:'og',w:1200,h:630},t); execFileSync('ffmpeg',['-v','error','-y','-i',t,'-vf','scale=1200:630:flags=lanczos','-frames:v','1',SITE+'og.png']); n++;      // no page names it; old links do
    } finally { fs.rmSync(t,{force:true}); await s.close(); }
    console.log(n+' pictures'); tags();
}
// The tags of one page. Title and description stay as they are; what belongs to the picture is written anew, in one fixed order, once.
function tags() {
    for (const page of pages()) {
        const file = SITE+page+'.html', before = fs.readFileSync(file,'utf8'), id = artOf(page), one = A.pages[id], at = name => ORIGIN+'share/'+id+'-'+name+'.jpg?v='+hash(SITE+'share/'+id+'-'+name+'.jpg');
        const tag = (k,n,v) => '<meta '+k+'="'+n+'" content="'+esc(v)+'">', wide = at('wide'), [, w, h] = A.site.wide;
        let text = before.replace(/<meta property="og:image(?::[a-z_]+)?" content="[^"]*">\n/g,'').replace(/<meta name="twitter:image(?::[a-z]+)?" content="[^"]*">\n/g,'');
        const og = [['og:image',wide],['og:image:secure_url',wide],['og:image:type','image/jpeg'],['og:image:width',String(w)],['og:image:height',String(h)],['og:image:alt',one.alt]].map(([n,v]) => tag('property',n,v)).join('\n')+'\n';
        const url = text.match(/<meta property="og:url"[^>]*>\n/), tw = text.match(/<meta name="twitter:description"[^>]*>\n/); if (!url || !tw) { console.log('!!',page,'has no og:url or twitter:description to stand beside'); process.exitCode = 1; continue; }
        text = text.replace(url[0],() => url[0]+og).replace(tw[0],() => tw[0]+tag('name','twitter:image',at('banner'))+'\n'+tag('name','twitter:image:alt',one.alt)+'\n');
        text = text.replace(/https:\/\/polaris-id\.org\/share\/([a-z0-9-]+)\.jpg\?(?:v=)?[0-9a-f]+/g,(all,n) => fs.existsSync(SITE+'share/'+n+'.jpg') ? ORIGIN+'share/'+n+'.jpg?v='+hash(SITE+'share/'+n+'.jpg') : all);
        // For a search result: a large picture is welcome, and the one without words is named in the page's own data.
        if (!/<meta name="robots"/.test(text) && page !== '404') text = text.replace(/(<meta name="description" content="[^"]*">\n)/,(all) => all+'<meta name="robots" content="max-image-preview:large">\n');
        if (A.plain.for.includes(id)) { const src = at('plain'), pic = {'@type':'ImageObject',url:src,width:A.plain.w,height:A.plain.h};
            text = text.replace(/(<script type="application\/ld\+json">\n)([\s\S]*?)(\n<\/script>)/,(all,a,data,z) => { const d = JSON.parse(data); if (d['@graph']) { const line = JSON.stringify({'@type':'WebPage','@id':ORIGIN+'#page',url:ORIGIN,name:'Polaris ID',isPartOf:{'@id':ORIGIN+'#site'},inLanguage:'en',primaryImageOfPage:pic}); data = data.replace(/\{"@type":"WebPage"[^\n]*\n/,''); return a+data.replace('"@graph":[\n',() => '"@graph":[\n'+line+',\n')+z; } return a+data.replace(/, "image": \{[^}]*\}/,'').replace(/\}$/,() => ', "image": '+JSON.stringify(pic)+'}')+z; }); }
        if (text !== before) { fs.writeFileSync(file,text); console.log('tags written in',page); }
    }
}
const jobs = () => { const list = [];
    for (const [kind,set] of [['pages',A.pages],['scenes',A.scenes]]) for (const id of Object.keys(set)) for (const [name,[shape,w,h,limit]] of Object.entries(A.kit)) { if (!set[id].shapes[shape]) continue;
        list.push({id,shape,w,h,limit,file:kind+'/'+id+'/'+id+'-'+name+'.jpg'}); if (/^(master|ultrawide|profile-header-3000|og-2400|square-1200|portrait|story)/.test(name)) list.push({id,shape,w,h,limit,clean:true,file:kind+'/'+id+'/clean/'+id+'-'+name+'-clean.jpg'}); }
    for (const [name,[shape,w,h,limit]] of Object.entries(A.covers)) list.push({id:'polaris',shape,w,h,limit,file:'covers/polaris-'+name+'.jpg'});
    return list; };
async function kit(out, part = '1/1') {
    const [k,of] = part.split('/').map(Number), s = await studio(), t = tmp('kit'+k), only = process.env.ONLY, list = jobs().filter(j => !only || j.file.includes(only)).filter((_,i) => i%of === k-1), notes = []; let n = 0; const from = Date.now();
    try { for (const j of list) { const info = await s.make(j,t), bytes = jpeg(t,path.join(out,j.file),j.limit,j.w,j.h); n++; notes.push({...j,bytes,scale:info.scale,say:info.say,name:info.name}); } }
    finally { fs.rmSync(t,{force:true}); await s.close(); }
    if (k === 1) { fs.mkdirSync(path.join(out,'icons'),{recursive:true}); for (const f of fs.readdirSync(SITE).filter(f => /^(icon-.*\.png|favicon\.ico)$/.test(f))) fs.copyFileSync(SITE+f,path.join(out,'icons',f)); execFileSync('ffmpeg',['-v','error','-y','-i',path.join(__dirname,'icon-1024.png'),path.join(out,'icons/icon-1024.png')]); }
    if (only) for (const f of fs.readdirSync(out).filter(f => /^notes-.*json$/.test(f))) { const at = path.join(out,f), fresh = new Map(notes.map(n => [n.file,n])); fs.writeFileSync(at,JSON.stringify(JSON.parse(fs.readFileSync(at,'utf8')).map(n => fresh.get(n.file) || n))); }
    else fs.writeFileSync(path.join(out,'notes-'+k+'-'+of+'.json'),JSON.stringify(notes)); console.log('part '+part+': '+n+' pictures in '+Math.round((Date.now()-from)/1000)+' s');
}
function check(out) {
    const wrong = [], ok = [], bad = (...x) => wrong.push(x.join(' ')), map = fs.readFileSync(SITE+'sitemap.xml','utf8'), seen = new Map(), titles = new Map();
    for (const page of pages()) {
        const text = fs.readFileSync(SITE+page+'.html','utf8'), head = text.split('</head>')[0], all = (k,n) => [...head.matchAll(new RegExp('<meta '+k+'="'+n+'" content="([^"]*)"','g'))].map(m => un(m[1])), one = (k,n) => { const v = all(k,n); if (v.length !== 1) bad(page,n,v.length ? 'stands there '+v.length+' times' : 'is missing'); return v[0] || ''; };
        if (!A.routes[page]) bad(page,'has no artwork of its own in art.json (routes); it borrows',A.fallback);
        const url = page === 'index' ? ORIGIN : ORIGIN+page, title = (head.match(/<title>(.*?)<\/title>/) || [])[1]; if (!title) bad(page,'has no title'); if (titles.has(title)) bad(page,'has the title of',titles.get(title)); titles.set(title,page);
        if (!all('name','description')[0]) bad(page,'has no description');
        if (page !== '404') { if (!head.includes('<link rel="canonical" href="'+url+'">')) bad(page,'has no canonical address, or another one'); if (!map.includes('<loc>'+url+'</loc>')) bad(page,'is not in the sitemap'); if (one('property','og:url') !== url) bad(page,'og:url is not its address'); }
        for (const n of ['og:title','og:description','og:type','og:site_name']) if (!one('property',n)) bad(page,n,'is empty'); for (const n of ['twitter:title','twitter:description']) if (!one('name',n)) bad(page,n,'is empty');
        if (one('name','twitter:card') !== 'summary_large_image') bad(page,'twitter:card'); if (one('property','og:image:secure_url') !== one('property','og:image')) bad(page,'secure_url is another picture');
        const alt = one('property','og:image:alt'); if (alt.length < 30 || alt !== one('name','twitter:image:alt') || alt !== A.pages[artOf(page)].alt) bad(page,'the words for the picture do not fit it');
        for (const [n,k,rule] of [['og:image','property',A.site.wide],['twitter:image','name',A.site.banner]]) {
            const v = one(k,n), u = v && new URL(v), file = u && SITE+u.pathname.slice(1); if (!v) continue; if (u.origin+'/' !== ORIGIN) bad(page,n,'points elsewhere:',v); if (!fs.existsSync(file)) { bad(page,n,'names a picture that is not there:',u.pathname); continue; }
            const [w,h,type] = size(file), bytes = fs.statSync(file).size; if (w !== rule[1] || h !== rule[2]) bad(page,n,w+'x'+h,'instead of',rule[1]+'x'+rule[2]); if (type !== 'image/jpeg') bad(page,n,'is no JPEG'); if (bytes > rule[3]*1000) bad(page,n,'weighs',Math.round(bytes/1000)+' kB'); if (u.searchParams.get('v') !== hash(file)) bad(page,n,'carries an old version mark');
            if (n === 'og:image') { if (one('property','og:image:width') !== String(w) || one('property','og:image:height') !== String(h) || one('property','og:image:type') !== type) bad(page,'size or type of og:image is told wrong'); if (seen.has(file)) bad(page,'shows the same picture as',seen.get(file)); seen.set(file,page); }
        }
        for (const m of text.matchAll(/share\/([a-z0-9-]+\.(?:jpg|png))/g)) if (!fs.existsSync(SITE+'share/'+m[1])) bad(page,'names share/'+m[1]+', which is gone');
        for (const m of text.matchAll(/<script type="application\/ld\+json">\n([\s\S]*?)\n<\/script>/g)) try { JSON.parse(m[1]); } catch { bad(page,'its structured data cannot be read'); }
        for (const m of text.matchAll(/polaris-id\.org\/share\/([a-z0-9-]+\.jpg)\?v=([0-9a-f]+)/g)) if (fs.existsSync(SITE+'share/'+m[1]) && hash(SITE+'share/'+m[1]) !== m[2]) bad(page,'names share/'+m[1]+' with an old version mark');
        if (text.indexOf('og:image') > 200000) bad(page,'its tags come too late for some apps'); ok.push(page);
    }
    for (const m of map.matchAll(/<loc>(.*?)<\/loc>/g)) { const p = m[1].slice(ORIGIN.length) || 'index'; if (!pages().includes(p)) bad('the sitemap names',m[1],'and there is no such page'); }
    const used = new Set(pages().flatMap(p => Object.keys(A.site).map(n => artOf(p)+'-'+n+'.jpg')).concat(A.plain.for.map(i => i+'-plain.jpg'))); for (const f of fs.readdirSync(SITE+'share')) if (!used.has(f)) bad('share/'+f,'belongs to nothing any more');
    for (const f of used) if (!fs.existsSync(SITE+'share/'+f)) bad('share/'+f,'is missing');
    let many = 0; if (out) for (const j of jobs()) { const f = path.join(out,j.file); if (!fs.existsSync(f)) { bad('kit:',j.file,'is missing'); continue; } const [w,h] = size(f), kb = fs.statSync(f).size/1000; many++; if (w !== j.w || h !== j.h) bad('kit:',j.file,w+'x'+h); if (kb > j.limit) bad('kit:',j.file,Math.round(kb)+' kB'); }
    // Words and name keep clear of the edges, and in a story of what the apps lay over it.
    if (out) for (const f of fs.readdirSync(out).filter(f => /^notes-.*json$/.test(f))) for (const n of JSON.parse(fs.readFileSync(path.join(out,f),'utf8'))) for (const b of [n.say,n.name]) { if (!b) continue; const [l,t,r,d] = b; if (l < .008 || r > .99 || t < .008 || d > .992) bad('kit:',n.file,'words or name touch the edge:',b.join(' ')); if (n.shape === 'x2' && l < .3 && d > .895) bad('kit:',n.file,'stands where X lays the title:',b.join(' ')); if (n.shape === 'p916' && (t < .135 || d > .875)) bad('kit:',n.file,'stands where the apps put their own things:',b.join(' ')); }
    console.log(ok.length+' pages looked at: '+ok.join(', ')+(out ? '; '+many+' pictures of the kit' : '')); console.log(wrong.length ? wrong.map(w => '!! '+w).join('\n') : 'all good'); if (wrong.length) process.exitCode = 1;
}
async function github() { const s = await studio(), t = tmp('github'), [shape,w,h,limit] = A.covers['github-1280x640'], to = path.join(__dirname,'../../../.github/social-preview.jpg'); try { await s.make({id:'polaris',shape,w,h},t); console.log(path.basename(to),Math.round(jpeg(t,to,limit,w,h)/1000)+' kB'); } finally { fs.rmSync(t,{force:true}); await s.close(); } }
module.exports = {size,jobs,pages,artOf,A,SITE,ORIGIN};
if (require.main === module) { const [,,what,...more] = process.argv; Promise.resolve(what === 'site' ? site() : what === 'kit' ? kit(path.resolve(more[0]),more[1]) : what === 'check' ? check(more[0] && path.resolve(more[0])) : what === 'tags' ? tags() : what === 'github' ? github() : Promise.reject(new Error('site, kit OUT, github, tags or check?'))).then(() => process.exit(),e => { console.log(e.stack); process.exit(1); }); }
