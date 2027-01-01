// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Reflected light has a little inertia. Only the engraving and the
// highlight move, leaving each interactive hit area where it was.
(() => {
    'use strict';
    /* ---- menu ----------------------------------------------------------- */
    const root = document.documentElement;
    const top = document.querySelector('#top');
    const $ = (selector, parent=document) => parent.querySelector(selector);
    const menu = $('#menu');
    const menuBtn = $('#menu-btn');
    if (!menu || !menuBtn) return;
    menu.inert = true;
    menu.hidden = false;
    root.classList.add('menu-ready');
    // Beside the chapters stands the room that each of them leads to. The pictures are sent for when the menu is
    // first wanted, and none comes up before it is whole.
    const nav = $('nav', menu), chapters = [...nav.querySelectorAll('a')].slice(0,5), view = document.createElement('div');
    const marks = ['40e246e73320','2ed164d33530','de92d8c6931d','0f3a68d412c5','b0a79c95d056'];
    view.className = 'menu-view';
    view.setAttribute('aria-hidden','true');
    const rooms = chapters.map(() => {
        const room = new Image();
        room.alt = '';
        room.addEventListener('load', () => room.classList.add('whole'));
        view.append(room);
        return room;
    });
    nav.before(view);
    let called = false;
    function call() {
        if (called || navigator.connection?.saveData) return;
        called = true;
        rooms.forEach((room,i) => { room.src = '/cathedral/chapter-'+(i+1)+'.webp?v='+marks[i]; });
    }
    function show(link) {
        const at = chapters.indexOf(link);
        if (at >= 0) rooms.forEach((room,i) => room.classList.toggle('shown',i === at));
    }
    for (const type of ['pointerenter','focus','touchstart']) menuBtn.addEventListener(type, call, {passive:true});
    for (const type of ['pointerover','focusin']) nav.addEventListener(type, ev => show(ev.target.closest('a')));
    function menuFocus(open) {
        [top, $('main'), $('footer')].forEach(function (node) { node.inert = open; });
        menu.inert = !open;
        menu.toggleAttribute('data-lenis-prevent', open);
        if (open) {
            menu.scrollTop = 0;
            call();
            $('a', menu).focus({ preventScroll: true });
            // After the focus, which would show the first room: the visitor sees the one they come from.
            show(chapters.find(link => link.classList.contains('on')) || chapters[0]);
        }
        else { menuBtn.focus({ preventScroll: true }); }
        document.dispatchEvent(new Event('plr-menu'));
    }
    function closeMenu(animate = true) {
        if (!root.classList.contains('menu-open')) { return; }
        root.classList.remove('menu-open');
        menuFocus(false);
        menuBtn.setAttribute('aria-expanded', 'false');
        if (animate) window.pageDust?.menu?.(false);
    }
    menuBtn.addEventListener('click', function () {
        root.classList.add('menu-open');
        menuBtn.setAttribute('aria-expanded', 'true');
        menuFocus(true);
        window.pageDust?.menu?.(true);
    });
    if ($('#menu-close')) { $('#menu-close').addEventListener('click', closeMenu); }
    menu.addEventListener('click', function (ev) { if (!ev.target.closest('nav')) closeMenu(); });
    const leaveMenu = () => closeMenu(false);
    window.addEventListener('popstate', leaveMenu);
    window.addEventListener('pagehide', leaveMenu);
    menu.querySelectorAll('a').forEach(function (a) { a.addEventListener('click', leaveMenu); });
    document.addEventListener('keydown', function (ev) {
        if (!root.classList.contains('menu-open')) { return; }
        if (ev.key === 'Escape') { closeMenu(); }
        if (ev.key !== 'Tab') { return; }
        var first = $('a', menu), last = $('#menu-close');
        if (document.activeElement === (ev.shiftKey ? first : last)) {
            ev.preventDefault();
            (ev.shiftKey ? last : first).focus();
        }
    });
})();

(() => {
    'use strict';
    const still=matchMedia('(prefers-reduced-motion: reduce)');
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
    const buttons=document.querySelectorAll('.btn,.copy,#enter');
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

    // One star travels along the thread under all the cases, and is drawn
    // out a little while it is on its way.
    // Read sizes only when the group changes size, never inside the spring.
    function selector(group) {
        const choices=[...group.querySelectorAll('label')];
        if(!choices.length)return;
        const edge=coord(0),width=coord(0);
        let previous=0,frame=0,bounds=[],destination;
        function draw() {
            group.style.setProperty('--at',(edge.value+.5*width.value).toFixed(2)+'px');
            group.style.setProperty('--rush',Math.min(1,Math.abs(edge.speed)/2600).toFixed(3));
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
            advance(edge,destination.x,13,dt);
            advance(width,destination.width,13,dt);
            draw();
            if(edge.speed||width.speed) frame=requestAnimationFrame(move);
            else finish();
        }
        function choose() {
            const i=choices.findIndex(label=>label.querySelector('input').checked);
            if(!bounds[i]||destination===bounds[i])return;
            destination=bounds[i];
            if(still.matches||document.hidden||!group.classList.contains('sliding'))finish();
            else if(!frame)frame=requestAnimationFrame(move);
        }
        function measure() {
            const rects=choices.map(button=>button.getBoundingClientRect());
            if(!rects[0].width)return;
            bounds=rects.map(r=>({x:r.left-rects[0].left,width:r.width}));
            choose();
            finish();
            group.classList.add('sliding');
        }
        const observer=new MutationObserver(choose);
        observer.observe(group,{attributes:true,attributeFilter:['data-case']});
        group.addEventListener('change',choose);
        const sizes=new ResizeObserver(measure);
        for(const button of choices)sizes.observe(button);
        still.addEventListener('change',finish);
        document.addEventListener('visibilitychange',finish);
        measure();
    }
    if(window.ResizeObserver&&window.MutationObserver) {
        document.querySelectorAll('.scenarios').forEach(selector);
    }
})();

// Folding panels share one clock for the outgoing and incoming answers.
// Native summaries still handle keyboard activation and work without JS.
(() => {
    'use strict';
    const still = matchMedia('(prefers-reduced-motion: reduce)');
    const moving = new Map();
    const rows = [...document.querySelectorAll('.acc details')];
    const ledger = document.querySelector('.ledger');
    if (!rows.length && !ledger && !document.querySelector('.record-book, .guide-links')) return;

    function expanded(row) {
        return moving.get(row)?.show ?? (row === ledger ? !row.classList.contains('folded') : row.open);
    }
    function display(row, show) {
        if (row === ledger) row.classList.toggle('folded', !show);
        else row.open = show;
    }
    function cancel(row) {
        const active = moving.get(row);
        if (!active) return;
        moving.delete(row);
        active.size.cancel();
        active.fades.forEach(fade => fade.cancel());
    }
    function settle(row) {
        const {show, label, parts} = moving.get(row);
        display(row, show);
        cancel(row);
        if (row !== ledger) label.removeAttribute('aria-expanded');
        parts.forEach(part => { part.inert = false; });
        row.removeAttribute('data-closing');
        row.removeAttribute('data-moving');
    }
    function change(row, show) {
        if (expanded(row) === show) return;
        const list = row === ledger;
        const label = list ? row.nextElementSibling : row.firstElementChild;
        const parts = [...row.children].slice(list ? 5 : 1);
        if (list) {
            label.firstElementChild.textContent = show ? 'Show fewer' : 'Show all 16';
            label.setAttribute('aria-expanded', String(show));
        }
        if (!row.animate || still.matches || document.hidden) {
            if (moving.has(row)) settle(row);
            display(row, show);
            return;
        }
        // Read the painted frame before cancelling. Even a mid-fold reversal
        // starts exactly where the last animation left the edge and text.
        const before = row.getBoundingClientRect().height;
        const fade = !list && !row.classList.contains('record-book');
        const opacity = fade && row.open ? Number(getComputedStyle(parts[0]).opacity) : 0;
        cancel(row);
        display(row, true);
        row.setAttribute('data-moving', '');
        row.toggleAttribute('data-closing', !show);
        label.setAttribute('aria-expanded', String(show));
        parts.forEach(part => { part.inert = !show; });
        const box = row.getBoundingClientRect();
        const edge = list ? row.children[4] : label;
        const low = edge.getBoundingClientRect().bottom - box.top + parseFloat(getComputedStyle(row).borderBottomWidth);
        // The record spans several screens. Release the rest below the fold
        // after the first screen opens, without scaling its sticky scenes.
        const high = list ? box.height : Math.min(box.height, low + 1.5 * window.innerHeight);
        const from = Math.min(before, high);
        const to = show ? high : low;
        const fraction = Math.min(1, Math.abs(to - from) / Math.max(1, high - low));
        const duration = (box.height > high || list ? 570 : 420) * Math.sqrt(fraction);
        const size = row.animate([{height: from + 'px'}, {height: to + 'px'}], {
            duration, easing: 'cubic-bezier(.22,.65,.21,1)', fill: 'both'
        });
        const fades = fade ? parts.map(part => part.animate([{opacity}, {opacity: show ? 1 : 0}], {
            duration: duration * (show ? .76 : .46), delay: show && opacity < .01 ? duration * .1 : 0,
            easing: show ? 'ease-out' : 'ease-in', fill: 'both'
        })) : [];
        moving.set(row, {size, fades, show, label, parts});
        size.onfinish = () => { if (moving.get(row)?.size === size) settle(row); };
    }
    const guides = [...document.querySelectorAll('.guide-links')];
    const compactReader = matchMedia('(max-width: 860px), (max-width: 960px) and (max-height: 540px), (max-aspect-ratio: 27/25)');
    let lastGuide;
    function closeOtherGuides(keep) {
        if (!compactReader.matches) return;
        for (const guide of guides) if (guide !== keep) change(guide, false);
    }
    if (guides.length) {
        const reconcile = () => {
            const focused = document.activeElement?.closest('.guide-links');
            closeOtherGuides(focused || (lastGuide && expanded(lastGuide) ? lastGuide : guides.find(expanded)));
        };
        compactReader.addEventListener('change', reconcile);
        reconcile();
    }
    for (const row of [...rows, ...document.querySelectorAll('.record-book'), ...guides]) {
        // Keep both answers visible until the old one has rolled shut.
        row.removeAttribute('name');
        row.firstElementChild.addEventListener('click', event => {
            if (event.defaultPrevented) return;
            event.preventDefault();
            const show = !expanded(row);
            if (show && rows.includes(row)) {
                for (const other of rows) if (other !== row) change(other, false);
            } else if (show && guides.includes(row)) {
                lastGuide = row;
                closeOtherGuides(row);
            }
            change(row, show);
            // On a small screen a row opens under the window's foot. The page comes along with it, and goes back.
            if (guides.includes(row) && compactReader.matches) {
                const box = row.getBoundingClientRect(), full = show ? [...row.children].reduce((low, part) => Math.max(low, part.getBoundingClientRect().bottom), 0) : 0;
                window.polarisStage?.lean?.(row.closest('section'), show ? Math.min(full+22-window.innerHeight, box.top-84) : -Infinity);
            }
        });
    }
    // The button travels with the lower edge. Keep it out of the ordered
    // list so it never interrupts the names or becomes a seventeenth project.
    if (ledger?.children[5]) {
        const more = document.createElement('button');
        more.type = 'button';
        more.className = 'more';
        more.setAttribute('aria-expanded', 'false');
        more.innerHTML = '<span>Show all 16</span><i class="vw kindle" aria-hidden="true"></i>';
        ledger.after(more);
        ledger.classList.add('folded');
        more.addEventListener('click', () => {
            const show = !expanded(ledger);
            // A long fold can otherwise carry the button behind the fixed header.
            const returnToList = !show && ledger.getBoundingClientRect().top < 0;
            change(ledger, show);
            if (returnToList) {
                ledger.scrollIntoView({block: 'start', behavior: still.matches ? 'instant' : 'smooth'});
            }
            if (show && more.matches(':focus-visible')) {
                ledger.children[5].firstElementChild.focus({preventScroll: true});
            }
        });
    }
    function finish() {
        for (const row of moving.keys()) settle(row);
    }
    still.addEventListener('change', finish);
    document.addEventListener('visibilitychange', finish);
    let width = window.innerWidth;
    window.addEventListener('resize', () => {
        if (width !== window.innerWidth) finish();
        width = window.innerWidth;
    });
})();

(() => {
    'use strict';
    /* ---- the header beside the story ------------------------------------ */
    // On the other pages it travels as it does in the story: out of the way going down, back on the way up.
    const top = document.querySelector('#top');
    if (!top || !document.body.matches('.correspondence,.lost,.notice')) return;
    let turn = 0, away = false, near = false, frame = 0;
    function hold(next, y) {
        if (next === away) return;
        away = next;
        turn = y;
        top.classList.toggle('tucked',away);
    }
    function travel() {
        frame = 0;
        const y = Math.max(0,Math.min(scrollY,document.documentElement.scrollHeight-innerHeight));
        const tall = top.offsetHeight;
        if (away ? y > turn : y < turn) turn = y;
        if (y <= tall*.5 || near || top.matches(':focus-within')) hold(false,y);
        else if (!away && y-turn > 24) hold(true,y);
        else if (away && turn-y > 12) hold(false,y);
        top.classList.toggle('afloat',y > 8);
    }
    const ask = () => { frame ||= requestAnimationFrame(travel); };
    // A page that opens further down begins without it.
    if (scrollY > top.offsetHeight) hold(true,scrollY);
    ask();
    window.addEventListener('scroll',ask,{passive:true});
    window.addEventListener('resize',ask);
    window.addEventListener('pageshow',ask);
    top.addEventListener('focusin',ask);
    // A mouse at the top edge asks for the header, and keeps it.
    window.addEventListener('pointermove',event => {
        if (event.pointerType !== 'mouse') return;
        const was = near;
        near = event.clientY < (away ? 26 : top.offsetHeight+12) && scrollY > 0;
        if (near !== was) ask();
    },{passive:true});
})();
