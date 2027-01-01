// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// An unseen window of Chrome with the Mac's own graphics chip, for looking and measuring. Nothing is installed; the profile is thrown away afterwards.
// The two speak through a pipe (Chrome reads from 3 and writes to 4, a zero byte ends a message): no port is open and nothing goes over a network.
//   const {open} = require('./eye.cjs'); const e = await open({w:1470,h:712,dpr:2}); await e.go(url); await e.run('code'); await e.shot('file.png'); await e.close();
const {spawn} = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const CHROME = process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const wait = ms => new Promise(r => setTimeout(r,ms));
async function open({w = 1470,h = 712,dpr = 2,mobile = false,agent = null,slow = 0,reduced = false,args = []} = {}) {
    const home = fs.mkdtempSync(path.join(os.tmpdir(),'polaris-eye-')); if (!process.env.SAVER) fs.writeFileSync(path.join(home,'Local State'),JSON.stringify({performance_tuning:{battery_saver_mode:{state:0}}})); // on a low battery Chrome holds every page at thirty pictures a second: not while measuring
    const kid = spawn(CHROME,['--headless=new','--remote-debugging-pipe','--user-data-dir='+home,'--no-first-run','--no-default-browser-check','--disable-extensions','--disable-background-networking','--disable-sync','--mute-audio','--hide-scrollbars','--window-size='+w+','+h,'--disable-backgrounding-occluded-windows','--disable-renderer-backgrounding',...args,'about:blank'],{stdio:['ignore','ignore','pipe','pipe','pipe']});
    const shut = () => { try { kid.kill(); } catch {} }; process.on('exit',shut);
    let id = 0, said = '', over = ''; const due = new Map(), ears = [], [,,,to,from] = kid.stdio; kid.stderr.on('data',d => { said = (said+d).slice(-400); }); to.on('error',() => {});
    const hear = text => { const d = JSON.parse(text); if (d.id) { const p = due.get(d.id); due.delete(d.id); if (p) d.error ? p[1](new Error(p[2]+': '+d.error.message)) : p[0](d.result); } else for (const f of ears) f(d); };
    let parts = []; from.on('data',d => { for (let end; (end = d.indexOf(0)) >= 0; d = d.subarray(end+1)) { parts.push(d.subarray(0,end)); const text = Buffer.concat(parts).toString('utf8'); parts = []; hear(text); } if (d.length) parts.push(d); });
    const gone = why => { for (const [,no] of due.values()) no(new Error(why)); due.clear(); }; const ended = why => { over = why; gone(why); }; kid.on('error',e => ended('chrome does not start: '+e.message)); kid.on('exit',c => ended('chrome ended '+c+' '+said));
    const raw = (method,params = {},sessionId) => new Promise((ok,no) => { if (over) return no(new Error(over)); due.set(++id,[ok,no,method]); to.write(JSON.stringify({id,method,params,sessionId})+'\0'); });
    const patience = setTimeout(() => gone('chrome does not answer'),40000); const {targetId} = await raw('Target.createTarget',{url:'about:blank'}); clearTimeout(patience); const {sessionId} = await raw('Target.attachToTarget',{targetId,flatten:true}), send = (m,p) => raw(m,p,sessionId), log = [];
    ears.push(d => { if (d.sessionId !== sessionId) return; if (d.method === 'Runtime.exceptionThrown') log.push('ERROR '+(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text).slice(0,500)); if (d.method === 'Runtime.consoleAPICalled' && /error|warn/.test(d.params.type)) log.push(d.params.type+' '+d.params.args.map(a => a.value ?? a.description).join(' ').slice(0,400)); if (d.method === 'Log.entryAdded' && d.params.entry.level === 'error') log.push('log '+d.params.entry.text.slice(0,300)+' '+(d.params.entry.url || '')); });
    await Promise.all([send('Page.enable'),send('Runtime.enable'),send('Log.enable'),send('Network.enable')]);
    const size = (W,H,D = dpr,M = mobile) => send('Emulation.setDeviceMetricsOverride',{width:W,height:H,deviceScaleFactor:D,mobile:M,screenWidth:W,screenHeight:H}); await size(w,h);
    if (mobile) { await send('Emulation.setTouchEmulationEnabled',{enabled:true,maxTouchPoints:5}); await send('Emulation.setUserAgentOverride',{userAgent:agent || 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1'}); }
    if (slow) await send('Emulation.setCPUThrottlingRate',{rate:slow}); if (reduced) await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
    const run = async code => { const r = await send('Runtime.evaluate',{expression:'(async()=>{'+code+'})()',awaitPromise:true,returnByValue:true}); if (r.exceptionDetails) throw new Error((r.exceptionDetails.exception?.description || r.exceptionDetails.text).slice(0,900)); return r.result.value; };
    const shot = async (file,opt = {}) => { const r = await send('Page.captureScreenshot',{format:/jpg$/.test(file) ? 'jpeg' : 'png',...(/jpg$/.test(file) ? {quality:88} : {}),...opt}); fs.writeFileSync(file,Buffer.from(r.data,'base64')); return file; };
    return {send,run,shot,size,log,wait,on:f => ears.push(d => d.sessionId === sessionId && f(d)),
        go:async url => { const up = new Promise(r => { const f = d => { if (d.sessionId === sessionId && d.method === 'Page.loadEventFired') { ears.splice(ears.indexOf(f),1); r(); } }; ears.push(f); }); await send('Page.navigate',{url}); let late; await Promise.race([up,new Promise(r => { late = setTimeout(r,60000); })]); clearTimeout(late); },
        // A turn of the wheel or a finger, as the browser itself sends it.
        wheel:(dy,x = w/2,y = h/2) => send('Input.dispatchMouseEvent',{type:'mouseWheel',x,y,deltaX:0,deltaY:dy}),
        swipe:(dy,speed = 1200) => send('Input.synthesizeScrollGesture',{x:w/2,y:h/2,yDistance:-dy,speed,gestureSourceType:'touch'}),
        close:async () => { kid.removeAllListeners('exit'); try { await Promise.race([raw('Browser.close'),wait(3000)]); } catch {} shut(); await wait(300); try { fs.rmSync(home,{recursive:true,force:true,maxRetries:5,retryDelay:200}); } catch {} }};
}
module.exports = {open,wait};
