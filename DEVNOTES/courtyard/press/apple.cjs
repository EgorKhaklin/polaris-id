// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Gives the site out under a local address, with that address in place of the public one, and lets Apple's link preview read every page.   node apple.cjs OUT
// Nothing leaves this computer. Pages are found under their public names, without .html.
'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), {spawnSync,spawn} = require('child_process'), {pages,SITE} = require('./build.cjs'), OUT = path.resolve(process.argv[2]), PORT = 8981, BASE = 'http://127.0.0.1:'+PORT, TYPE = {'.html':'text/html; charset=utf-8','.jpg':'image/jpeg','.png':'image/png','.ico':'image/x-icon'}; fs.mkdirSync(OUT,{recursive:true});
const asked = [], server = http.createServer((q,a) => { let f = decodeURIComponent(new URL(q.url,BASE).pathname); if (f === '/' || f === '/index') f = '/index.html'; if (!path.extname(f)) f += '.html'; const at = path.join(SITE,f); asked.push(((q.headers['user-agent'] || '').slice(0,60)+' '+q.url).replace(/[\r\n]/g,'')); if (!at.startsWith(SITE) || !fs.existsSync(at)) { a.writeHead(404); a.end(); return; }
    const type = TYPE[path.extname(at)] || 'application/octet-stream'; a.writeHead(200,{'Content-Type':type}); a.end(type.startsWith('text/html') ? fs.readFileSync(at,'utf8').replaceAll('https://polaris-id.org/',BASE+'/') : fs.readFileSync(at)); });
const bin = path.join(OUT,'apple'), built = spawnSync('swiftc',['-O','-o',bin,path.join(__dirname,'apple.swift')],{encoding:'utf8'}); if (built.status) { console.log(built.stderr.slice(0,1500)); process.exit(1); }
server.listen(PORT,'127.0.0.1',() => { const kid = spawn(bin,[BASE,OUT,...pages()],{stdio:'inherit'}); const late = setTimeout(() => kid.kill(),70000); kid.on('exit',() => { clearTimeout(late); console.log('asked for: '+asked.filter(x => /share|icon/.test(x)).length+' pictures, as "'+(asked[0] || '').split(' /')[0]+'"'); server.close(); process.exit(0); }); });
