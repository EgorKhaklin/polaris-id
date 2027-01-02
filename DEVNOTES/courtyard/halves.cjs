// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Pictures for phones at half the width and height: every point is the average of four, which is
// the level a phone's chip would look at anyway. Run it from the repository root with dwebp and
// cwebp on the path, after a change to one of the pictures it names:
//   node DEVNOTES/courtyard/halves.cjs site
// Pictures that hold numbers (cuts, form) are not among them: the chip makes those smaller itself.
const fs = require('fs'), path = require('path'), os = require('os'), {execFileSync} = require('child_process');
const site = path.join(process.argv[2],'cathedral'), tmp = fs.mkdtempSync(path.join(os.tmpdir(),'halves-'));
const LIST = {
    'night/s':['night/course.webp','night/hewn.webp'],
    'tower/s':[...['land','roofs','color','milky','own','clouds','study-pages'].map(n => 'tower/'+n+'.webp'),'boards.webp'],
    's':['course.webp','slabs.webp','hewn.webp','gate-form.webp','floor-court.webp','letter.webp','hand-arm.webp','hand-side.webp']
};
const read = file => { const b = execFileSync('dwebp',['-quiet','-pam',file,'-o','-'],{maxBuffer:1e9}), end = b.indexOf('ENDHDR\n')+7, head = b.subarray(0,end).toString(), n = k => +head.match(new RegExp(k+' (\\d+)'))[1]; return {w:n('WIDTH'),h:n('HEIGHT'),n:n('DEPTH'),d:b.subarray(end)}; };
const write = (file,{w,h,n,d}) => fs.writeFileSync(file,Buffer.concat([Buffer.from(`P7\nWIDTH ${w}\nHEIGHT ${h}\nDEPTH ${n}\nMAXVAL 255\nTUPLTYPE ${n === 4 ? 'RGB_ALPHA' : 'RGB'}\nENDHDR\n`),d]));
let all = 0;
for (const [to,names] of Object.entries(LIST)) {
    fs.mkdirSync(path.join(site,to),{recursive:true});
    for (const name of names) {
        const from = path.join(site,name), a = read(from), w = a.w>>1, h = a.h>>1, out = Buffer.alloc(w*h*a.n), raw = fs.readFileSync(from), whole = raw.includes('VP8L'), file = path.join(site,to,path.basename(name));
        for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) for (let c = 0; c < a.n; c++) { const i = (2*y*a.w+2*x)*a.n+c, j = i+a.w*a.n; out[(y*w+x)*a.n+c] = (a.d[i]+a.d[i+a.n]+a.d[j]+a.d[j+a.n]+2)>>2; }
        write(path.join(tmp,'x.pam'),{w,h,n:a.n,d:out});
        execFileSync('cwebp',['-quiet','-metadata','none','-exact',...(whole ? ['-near_lossless','60','-m','6'] : ['-q','92','-m','6','-sharp_yuv','-alpha_q','100']),path.join(tmp,'x.pam'),'-o',file]);
        const back = read(file); let sum = 0, most = 0; for (let i = 0, k = 0; i < w*h; i++) for (let c = 0; c < 3; c++) { const v = Math.abs(back.d[i*back.n+c]-out[i*a.n+c]); sum += v; k++; if (v > most) most = v; }
        all += fs.statSync(file).size; console.log(`${name.padEnd(30)} ${a.w}x${a.h} -> ${w}x${h} ${a.n === 4 ? 'rgba' : 'rgb'} ${whole ? 'lossless' : 'lossy'}  ${raw.length>>10} -> ${fs.statSync(file).size>>10} KB, off by ${(sum/w/h/3).toFixed(2)} on average, ${most} at most`);
    }
}
fs.rmSync(tmp,{recursive:true,force:true}); console.log('together '+(all>>10)+' KB');
