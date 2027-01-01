// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The head of the README, wide and for phones: the ending of the site, your line, and above it a star that breathes, the constellation that comes star by star, snow behind the arch, gold dust.
//   node readme.cjs OUT        writes OUT/door-HASH.svg and OUT/door-tall-HASH.svg. An SVG in a README runs no script, so everything moves by its own styles, and stands still for whoever wants no motion.
'use strict';
const fs = require('fs'), path = require('path'), {createHash} = require('crypto'), {execFileSync} = require('child_process'), {pathToFileURL} = require('url'), {studio} = require('./compose.cjs'), {still} = require('./plates.cjs');
const OUT = path.resolve(process.argv[2]), LABEL = 'Polaris ID. Your ID is stuck in the past. This one isn’t.';
// window, phone, what is cut out of it, the size in the README, how wide the picture is saved, the line
const KINDS = {
    door:{window:[1600,900],clip:[0,.052,1,.8209],size:[1672,772],dots:2000/1672,say:{x:.5,y:.852,size:.0385,align:'center',lines:['^Your ID is stuck in the past. |*This one isn’t.']}},
    'door-tall':{window:[600,1000],phone:true,clip:[0,.035,1,.76923],size:[702,900],dots:1404/702,say:{x:.5,y:.845,size:.069,align:'center',lines:['^Your ID is stuck in the past.','2.9>*This one isn’t.']}}};
const BEAR = [[1014.6,123.4],[1035.1,143.9],[1052.9,154.3],[1076.7,155.1],[1081.7,171.1],[1098.5,166.7],[1090.5,149.4]], LINES = [[0,1],[1,2],[2,3],[3,4],[4,5],[5,6],[6,3]];
const f = v => (+v).toFixed(1), seeded = s => () => (s = Math.imul(1664525,s)+1013904223 >>> 0)/4294967296;
(async () => {
    fs.mkdirSync(OUT,{recursive:true}); const tmp = fs.mkdtempSync(path.join(require('os').tmpdir(),'polaris-readme-')), s = await studio();
    try { for (const [name,K] of Object.entries(KINDS)) {
        const [w,h] = K.size, plate = path.join(tmp,name+'.png'), set = path.join(tmp,name+'-set.png'), web = path.join(tmp,name+'.webp');
        // The picture without the pole star and its stars; where they stand is asked of the page.
        const at = JSON.parse(await still({window:K.window,phone:K.phone,dots:w*K.dots/(K.window[0]*K.clip[2]),clip:K.clip,hide:'.heaven .polestar{visibility:hidden!important}.heaven .polestar *{visibility:hidden!important}',end:0,file:plate,ask:`const p=document.querySelector('.heaven .bear path').getBoundingClientRect(),c=document.querySelector('.heaven .firmament').getBoundingClientRect();return JSON.stringify({star:[p.left,p.top],unit:p.width/83.9,sky:[c.left,c.top,c.width,c.height]})`}));
        const k = w/(K.window[0]*K.clip[2]), X = x => (x-K.clip[0]*K.window[0])*k, Y = y => (y-K.clip[1]*K.window[1])*k, star = [X(at.star[0]),Y(at.star[1])], u = at.unit*k, P = BEAR.map(([x,y]) => [star[0]+(x-BEAR[0][0])*u,star[1]+(y-BEAR[0][1])*u]);
        await s.lay({w,h,src:pathToFileURL(plate).href,at:[0,0,1],light:1.16,say:K.say},set,K.dots); execFileSync('cwebp',['-quiet','-q','84','-m','6','-sharp_yuv','-resize',String(Math.round(w*K.dots)),'0',set,'-o',web]);
        const pole = path.join(tmp,'pole.webp'); execFileSync('cwebp',['-quiet','-q','88','-alpha_q','90','-resize','256','256',s.pole(tmp),'-o',pole]);
        const data = p => 'data:image/webp;base64,'+fs.readFileSync(p).toString('base64'), rnd = seeded(name.length*977), [sx,sy,sw,sh] = [X(at.sky[0]),Y(at.sky[1]),at.sky[2]*k,at.sky[3]*k], z = K.phone ? w*.36 : w*.118, line = K.phone ? 1.15 : 1.35;
        const V = (a,b) => f(sx+a*sw)+' '+f(sy+b*sh), sky = K.phone ? 'M'+V(.03,.58)+'C'+V(.04,.32)+' '+V(.24,.14)+' '+V(.5,.08)+'C'+V(.76,.14)+' '+V(.96,.32)+' '+V(.97,.58)+'L'+V(.97,.80)+'L'+V(.74,.80)+'L'+V(.56,.64)+'L'+V(.50,.50)+'L'+V(.36,.46)+'L'+V(.2,.56)+'L'+V(.03,.64)+'Z' : 'M'+V(.10,.42)+'C'+V(.14,.26)+' '+V(.3,.12)+' '+V(.5,.07)+'C'+V(.72,.12)+' '+V(.92,.3)+' '+V(.94,.5)+'L'+V(.94,.66)+'L'+V(.50,.66)+'L'+V(.34,.56)+'L'+V(.16,.46)+'Z';
        const snow = Array.from({length:K.phone ? 34 : 30},() => { const far = rnd(), t = 11+13*(1-far); return '<circle class="f" style="animation-duration:'+f(t)+'s;animation-delay:-'+f(t*rnd())+'s" cx="'+f(sx+sw*(.02+.96*rnd()))+'" cy="'+f(sy)+'" r="'+f((.55+1.25*far*far)*(K.phone ? 1.05 : 1))+'" opacity="'+(.35+.5*far).toFixed(2)+'"/>'; }).join('');
        const dust = Array.from({length:14},() => '<circle class="m" style="animation-duration:'+f(9+7*rnd())+'s;animation-delay:-'+f(16*rnd())+'s" cx="'+Math.round(w*(.06+.88*rnd()))+'" cy="'+Math.round(h*(K.phone ? .62+.2*rnd() : .5+.32*rnd()))+'" r="'+f((.7+1.3*rnd()**2)*(K.phone ? .9 : 1))+'"/>').join('');
        const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+w+' '+h+'" width="'+w+'" height="'+h+'" role="img" aria-label="'+LABEL+'"><title>'+LABEL+'</title><style>'
            +'.s{transform-origin:'+f(star[0])+'px '+f(star[1])+'px;animation:s 7s ease-in-out infinite}.l{fill:none;stroke:#e9c48c;stroke-width:'+line+';stroke-opacity:.5;stroke-dasharray:1;animation:l .5s ease-out backwards}.d{fill:#ffe9c0;animation:a .7s ease-out backwards}.f{fill:#e6eeff;animation:f 16s linear infinite}.m{fill:#ffd59a;opacity:0;animation:m 12s linear infinite}'
            +'@keyframes s{0%,100%{transform:scale(.86);opacity:.86}50%{transform:scale(1.12);opacity:1}}@keyframes a{from{opacity:0}}@keyframes l{from{stroke-dashoffset:1}}@keyframes f{from{transform:translate(0,0)}50%{transform:translate('+f(.014*w)+'px,'+f(sh*.44)+'px)}to{transform:translate(0,'+f(sh*.88)+'px)}}@keyframes m{0%{opacity:0;transform:translateY(0)}20%{opacity:.7}70%{opacity:.35}100%{opacity:0;transform:translate('+f(.012*w)+'px,-'+f(.1*h)+'px)}}'
            +'@media(prefers-reduced-motion:reduce){.s,.l,.d{animation:none}.f,.m{display:none}}</style><clipPath id="sky"><path d="'+sky+'"/></clipPath><clipPath id="frame"><rect width="'+w+'" height="'+h+'" rx="'+(K.phone ? 14 : 18)+'"/></clipPath><g clip-path="url(#frame)"><image width="'+w+'" height="'+h+'" href="'+data(web)+'"/><g clip-path="url(#sky)">'+snow+'</g>'
            +LINES.map(([a,b],i) => '<path class="l" pathLength="1" style="animation-delay:'+(.6+i*.32).toFixed(2)+'s" d="M'+P[a].map(f).join(' ')+'L'+P[b].map(f).join(' ')+'"/>').join('')+P.slice(1).map((p,i) => '<circle class="d" style="animation-delay:'+(.85+i*.32).toFixed(2)+'s" cx="'+f(p[0])+'" cy="'+f(p[1])+'" r="'+f((i === 4 || i === 5 ? 2.3 : 1.7)*(K.phone ? 1 : 1.1))+'"/>').join('')
            +'<image class="s" x="'+f(star[0]-z/2)+'" y="'+f(star[1]-z/2)+'" width="'+f(z)+'" height="'+f(z)+'" href="'+data(pole)+'"/>'+dust+'</g></svg>\n';
        const file = name+'-'+createHash('sha256').update(svg).digest('hex').slice(0,8)+'.svg'; for (const old of fs.readdirSync(OUT)) if (new RegExp('^'+name+'-[0-9a-f]{8}\\.svg$').test(old)) fs.rmSync(path.join(OUT,old)); fs.writeFileSync(path.join(OUT,file),svg); console.log(file,Math.round(svg.length/1000)+' kB, star at',star.map(f).join(' '));
    } } finally { await s.close(); fs.rmSync(tmp,{recursive:true,force:true}); }
    process.exit(0);
})().catch(e => { console.log(e.stack); process.exit(1); });
