// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const page=fs.readFileSync(path.join(__dirname,'review/phone.html'),'utf8');
const list=Array.from(page.matchAll(/<option value="(\d+)x(\d+)"[^>]*>(iPhone [^<·]+) · (\d+) × (\d+)<\/option>/g));

test('the local viewer exposes each iPhone by name and shows its default logical viewport',()=>{
    const models=new Map();
    for(const [,w,h,label,x,y] of list){
        assert.equal(x,w,label);
        assert.equal(y,h,label);
        assert.ok(!models.has(label));
        models.set(label,w+'x'+h);
    }
    for(const [size,names] of [
        ['320x568',['SE (1st gen)']],['375x667',['SE (2nd gen)','SE (3rd gen)','8']],
        ['414x736',['8 Plus']],['375x812',['X','XS','11 Pro','12 mini','13 mini']],
        ['414x896',['XR','XS Max','11','11 Pro Max']],
        ['390x844',['12','12 Pro','13','13 Pro','14','16e','17e']],
        ['428x926',['12 Pro Max','13 Pro Max','14 Plus']],
        ['393x852',['14 Pro','15','15 Pro','16']],['430x932',['14 Pro Max','15 Plus','15 Pro Max','16 Plus']],
        ['402x874',['16 Pro','17','17 Pro','18 Pro']],['420x912',['Air']],
        ['440x956',['16 Pro Max','17 Pro Max','18 Pro Max']]
    ]) for(const model of names)assert.equal(models.get('iPhone '+model),size,model);
});

test('model cutouts distinguish phones with identical viewport sizes',()=>{
    const js=fs.readFileSync(path.join(__dirname,'review/review.js'),'utf8');
    const definition=js.match(/    function cutout\(model\) \{[\s\S]*?\n    }/);
    assert.ok(definition);
    const cutout=require('node:vm').runInNewContext('('+definition[0]+')');
    for(const [style,names]of [
        ['none',['8-plus','se-3rd-gen','5s']],
        ['notch',['x','11','12','12-mini','12-pro-max']],
        ['narrow',['13','13-mini','14','14-plus','16e','17e']],
        ['island',['14-pro','15','15-plus','16','16-pro-max','17','17-pro','air']],
        ['compact',['18-pro','18-pro-max']]
    ]) for(const name of names)assert.equal(cutout('iphone-'+name),style,name);
    assert.equal(cutout('tablet'),'none');
    assert.match(page,/aria-pressed="true"[^>]*>Cutout/);
    assert.match(js,/frame.addEventListener\('load',hardware\)/);
});

test('the phone preview can land on the man in the current homepage',()=>{
    const js=fs.readFileSync(path.join(__dirname,'review/review.js'),'utf8');
    assert.match(js,/\['\/#rose','Man with the rose'\]/);
    assert.doesNotMatch(js,/build\/live\/index/);
    const jump=js.match(/    function showRose\(\) \{[\s\S]*?\n    }/)[0];
    const positions=[];
    let motion=true;
    const doc={
        documentElement:{classList:{contains:c=>c==='doors-gone'}},
        querySelector:selector=>({
            '.offering':{offsetTop:3500},
            '.why-row':{},
            '#what-we-do':{offsetTop:1600,classList:{contains:()=>motion}},
            '#how-it-works':{offsetTop:4200}
        })[selector]
    };
    const win={requestAnimationFrame:f=>f(),getComputedStyle:()=>({scrollMarginTop:'-100px'}),
        scrollTo:pose=>positions.push(pose.top)};
    const scene={value:'/#rose'};
    const run=require('node:vm').runInNewContext('('+jump+')',{scene,frame:{contentWindow:win,contentDocument:doc}});
    run();
    motion=false;
    run();
    scene.value='/#what-we-do';
    run();
    assert.deepEqual(positions,[3225,3500]);
});
