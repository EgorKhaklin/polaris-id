// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Reflected light has a little inertia. Only the engraving and the
// highlight move, leaving each interactive hit area where it was.
(() => {
    'use strict';
    const still=matchMedia('(prefers-reduced-motion: reduce)');
    // The link is absent from keyboard navigation until playback is available.
    const invitation=document.querySelector('.watch-film');
    if(invitation) {
        const offer=()=>{invitation.hidden=still.matches;};
        offer();
        still.addEventListener('change',offer);
        window.addEventListener('pageshow',offer);
    }
    const cast=new Map();
    let frame=0,last=0;
    const clamp=x=>Math.max(0,Math.min(1,x));
    const coord=value=>({value,speed:0});
    function advance(body,target,rate,dt){
        const x=body.value-target;
        const v=body.speed+x*rate;
        const fade=Math.exp(-rate*dt);
        body.value=target+(x+dt*v)*fade;
        body.speed=(body.speed-dt*rate*v)*fade;
        if(Math.abs(x)+Math.abs(body.speed)<.001) {
            body.value=target;body.speed=0;
        }
        return body.value;
    }
    function reset(){
        cancelAnimationFrame(frame);
        frame=last=0;
        for(const [node] of cast){
            for(const name of ['--spark-x','--spark-y','--spark','--press'])node.style.removeProperty(name);
        }
        cast.clear();
    }
    function tick(now){
        frame=0;
        const dt=last?Math.max(0,Math.min(.051,(now-last)*.001)):.017;
        last=now;
        let moving=false;
        for(const [node,s] of cast) {
            const hot=s.hot||now<s.afterglow;
            const held=s.held||now<s.contact;
            const light=advance(s.glow,hot?1:0,hot?13.2:7.64,dt);
            const push=advance(s.depth,held?1:0,held?42:17,dt);
            const x=advance(s.x,s.left,10.8,dt);
            const y=advance(s.y,s.top,11.6,dt);
            node.style.setProperty('--spark-x',(100*x).toFixed(2)+'%');
            node.style.setProperty('--spark-y',(100*y).toFixed(2)+'%');
            node.style.setProperty('--spark',light.toFixed(4));
            node.style.setProperty('--press',push.toFixed(4));
            if(!hot&&!light&&!push)cast.delete(node);
            else if(now<s.afterglow||s.x.speed||s.y.speed||s.glow.speed||s.depth.speed)moving=true;
        }
        if(moving)frame=requestAnimationFrame(tick);
        else last=0;
    }
    function update(node,e,hot,held){
        if(still.matches||node.disabled&&hot)return;
        let s=cast.get(node);
        const bounds=node.getBoundingClientRect();
        const left=e&&bounds.width?clamp((e.clientX-bounds.left)/bounds.width):.59;
        const top=e&&bounds.height?clamp((e.clientY-bounds.top)/bounds.height):.42;
        if(!s){
            s={x:coord(held?left:left<.5?-.16:1.16),y:coord(.34),glow:coord(0),depth:coord(0),afterglow:0,contact:0};
            cast.set(node,s);
        }
        if(held) {
            const now=performance.now();
            s.contact=now+74;
            s.afterglow=now+150;
        }
        s.hot=hot;s.held=held;
        s.left=hot?left:e?.pointerType==='touch'?s.left:left<.5?-.08:1.08;
        s.top=top;
        if(!frame)frame=requestAnimationFrame(tick);
    }
    const buttons=document.querySelectorAll('.btn,.copy,.seg button,.menu-btn,.menu-close,.pager-btn,#enter');
    for(const node of buttons) {
        let hovering=false;
        const move=e=>{
            if(e.pointerType==='touch')return;
            hovering=true;update(node,e,true,!!e.buttons);
        };
        const leave=e=>{hovering=false;update(node,e,false,false);};
        node.addEventListener('pointerenter',move);
        node.addEventListener('pointermove',move);
        node.addEventListener('pointerdown',e=>update(node,e,true,true));
        node.addEventListener('pointerup',e=>update(node,e,hovering,false));
        node.addEventListener('pointerleave',leave);
        node.addEventListener('pointercancel',leave);
        node.addEventListener('focus',()=>{if(node.matches(':focus-visible'))update(node,null,true,false);});
        node.addEventListener('blur',()=>{if(!hovering)update(node,null,false,false);});
        node.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' ')update(node,null,true,true);});
        node.addEventListener('keyup',e=>{if(e.key==='Enter'||e.key===' ')update(node,null,true,false);});
    }
    still.addEventListener('change',reset);
    window.addEventListener('pagehide',reset);
    document.addEventListener('visibilitychange',reset);

    // One north star for the whole chart. Measurements change with the
    // type and viewport, never with the reflection or during the glide.
    const chart=document.querySelector('#top .nav');
    if(chart&&window.ResizeObserver&&window.MutationObserver) {
        const links=Array.from(chart.querySelectorAll('a'));
        const marker=document.createElement('i');
        marker.className='north';
        marker.setAttribute('aria-hidden','true');
        chart.append(marker);
        let pointed=null,focused=null;
        const centres=new Map();
        function trace() {
            const link=focused||pointed||links.find(el=>el.hasAttribute('aria-current'));
            if(link&&centres.has(link))marker.style.setProperty('--north',centres.get(link)+'px');
            // A dark star takes its place first. Only a lit one glides.
            if(link&&!marker.classList.contains('guiding'))void marker.offsetWidth;
            marker.classList.toggle('guiding',!!link);
        }
        const measure=new ResizeObserver(()=>{
            if(!chart.offsetWidth)return;
            for(const link of links)centres.set(link,link.offsetLeft+.5*link.offsetWidth);
            trace();
        });
        measure.observe(chart);
        new MutationObserver(trace).observe(chart,{subtree:true,attributes:true,attributeFilter:['aria-current']});
        for(const link of links) {
            measure.observe(link);
            link.addEventListener('pointerenter',e=>{
                if(e.pointerType!=='touch'){pointed=link;trace();}
            });
            link.addEventListener('focus',()=>{
                focused=link.matches(':focus-visible')?link:null;
                trace();
            });
            link.addEventListener('blur',()=>{focused=null;trace();});
        }
        chart.addEventListener('pointerleave',()=>{pointed=null;trace();});
        chart.classList.add('mapped');
    }

    // One piece of brass travels under all the engravings. Reveal only the
    // portion of the dark ink directly over it, including during reversals.
    // Read sizes only when the group changes size, never inside the spring.
    function selector(group) {
        const choices=[...group.querySelectorAll('button')];
        const edge=coord(0),width=coord(0);
        let previous=0,frame=0,bounds=[],destination;
        for(const button of choices) {
            const cover=document.createElement('span');
            cover.setAttribute('aria-hidden','true');
            cover.className='inlay';
            cover.dataset.ink=button.textContent;
            button.append(cover);
        }
        function draw() {
            group.style.setProperty('--edge-x',edge.value.toFixed(3)+'px');
            group.style.setProperty('--band',width.value.toFixed(3)+'px');
        }
        function finish() {
            cancelAnimationFrame(frame);
            frame=previous=0;
            if(!destination)return;
            edge.value=destination.x;
            width.value=destination.width;
            edge.speed=width.speed=0;
            draw();
        }
        function move(now) {
            const dt=previous?Math.min(.08,Math.max(0,(now-previous)*.001)):.012;
            previous=now;
            advance(edge,destination.x,13.5,dt);
            advance(width,destination.width,13.5,dt);
            draw();
            if(edge.speed||width.speed) frame=requestAnimationFrame(move);
            else finish();
        }
        function choose() {
            const i=choices.findIndex(button=>button.getAttribute('aria-pressed')==='true');
            if(!bounds[i]||destination===bounds[i])return;
            destination=bounds[i];
            if(still.matches||document.hidden||!group.classList.contains('sliding'))finish();
            else if(!frame)frame=requestAnimationFrame(move);
        }
        function measure() {
            const rects=choices.map(button=>button.getBoundingClientRect());
            if(!rects[0].width)return;
            bounds=rects.map(r=>({x:r.left-rects[0].left,width:r.width}));
            choices.forEach((button,i)=>button.style.setProperty('--origin',bounds[i].x+'px'));
            choose();
            finish();
            group.classList.add('sliding');
        }
        const observer=new MutationObserver(choose);
        observer.observe(group,{subtree:true,attributes:true,attributeFilter:['aria-pressed']});
        const sizes=new ResizeObserver(measure);
        for(const button of choices)sizes.observe(button);
        still.addEventListener('change',finish);
        document.addEventListener('visibilitychange',finish);
        measure();
    }
    if(window.ResizeObserver&&window.MutationObserver&&CSS.supports('clip-path','inset(0)')) {
        document.querySelectorAll('.seg').forEach(selector);
    }

    // Where the browser can interpolate ::details-content, let the
    // native named group do the work. Other engines need both rows
    // paintable while one opens and the previous one folds away.
    const group=document.querySelector('.acc');
    if(!group || !Element.prototype.animate ||
        CSS.supports('selector(details::details-content) and (interpolate-size: allow-keywords) and (transition-behavior: allow-discrete)')) return;
    const rows=[...group.querySelectorAll('details')];
    const moving=new Map();
    function settle(row,show){
        const active=moving.get(row);
        if(active) {
            active.size.cancel();
            active.text.cancel();
            moving.delete(row);
        }
        row.open=show;
        row.firstElementChild.removeAttribute('aria-expanded');
        row.lastElementChild.inert=false;
        row.removeAttribute('data-closing');
        row.removeAttribute('data-moving');
    }
    function change(row,show){
        const active=moving.get(row);
        if((active?.show??row.open)===show)return;
        if(still.matches)return settle(row,show);
        const label=row.firstElementChild,copy=row.lastElementChild;
        const current=row.getBoundingClientRect().height;
        const alpha=row.open?Number(getComputedStyle(copy).opacity):0;
        const y=row.open?getComputedStyle(copy).transform:'translateY(-7px)';
        settle(row,true);
        row.toggleAttribute('data-closing',!show);
        row.setAttribute('data-moving','');
        copy.inert=!show;
        label.setAttribute('aria-expanded',String(show));
        const style=getComputedStyle(row);
        const low=label.getBoundingClientRect().height+parseFloat(style.borderTopWidth)+parseFloat(style.borderBottomWidth);
        const high=low+copy.getBoundingClientRect().height+parseFloat(getComputedStyle(copy).marginBottom);
        const target=show?high:low;
        const amount=clamp(Math.abs(target-current)/Math.max(1,high-low));
        const duration=260+600*Math.sqrt(amount);
        const size=row.animate([{height:current+'px'},{height:target+'px'}],{
            duration,easing:'cubic-bezier(.28,.015,.19,1)',fill:'both'
        });
        const text=copy.animate([{opacity:alpha,transform:y},
            {opacity:show?1:0,transform:show?'none':'translateY(-7px)'}],{
            duration:duration*(show?.74:.46),delay:show&&alpha<.01?duration*.12:0,
            easing:show?'ease-out':'ease-in',fill:'both'
        });
        moving.set(row,{size,text,show});
        size.onfinish=()=>{if(moving.get(row)?.size===size)settle(row,show);};
    }
    for(const row of rows){
        row.removeAttribute('name');
        row.firstElementChild.addEventListener('click',e=>{
            if(e.defaultPrevented)return;
            e.preventDefault();
            const show=!(moving.get(row)?.show??row.open);
            for(const other of rows)change(other,other===row&&show);
        });
    }
    still.addEventListener('change',()=>{
        if(still.matches)for(const [row,{show}] of moving)settle(row,show);
    });
})();
