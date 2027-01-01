// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    // It stands in the head twice. The second one only counts when the first got lost on the way.
    if (window.polarisFirst) return;
    const root = document.documentElement.classList;
    const home = !document.currentScript.hasAttribute('data-contact');
    const motion = matchMedia('(prefers-reduced-motion: reduce)');
    window.polarisFirst = true;
    // Where the page is and how large the window, as the browser last told. To ask it in the middle of a picture, after something was moved,
    // would have the whole page laid out again for the answer. These listeners are the first of all, so the answer costs nothing.
    const told = window.polarisView = {y:window.scrollY || 0,w:window.innerWidth,h:window.innerHeight};
    window.addEventListener('scroll',() => { told.y = window.scrollY || 0; },{passive:true,capture:true});
    window.addEventListener('resize',() => { told.w = window.innerWidth; told.h = window.innerHeight; told.y = window.scrollY || 0; },{capture:true});
    // While the page is being left, what is dropped is not lost.
    let left = false;
    const leave = () => { left = true; };
    window.addEventListener('beforeunload', leave);
    window.addEventListener('load', () => window.removeEventListener('beforeunload', leave), {once:true});
    // page-dust.js asks again for whatever is lost on the way. For that file itself nobody else can.
    let asks = 0;
    document.addEventListener('error', event => {
        if (asks || left || !event.target.matches?.('script[src*="page-dust.js"]')) return;
        try {
            const last = JSON.parse(sessionStorage.getItem('plr-lost') || 'null'), turn = last?.path === location.pathname ? last.turn : 0;
            if (turn > 3) return;
            const visit = performance.getEntriesByType?.('navigation')[0]?.type;
            // Counted when it happens: whoever refreshes before that has not used it up.
            asks = setTimeout(() => {
                asks = 0;
                if (left || window.polarisAsks) return;
                try { sessionStorage.setItem('plr-lost', JSON.stringify({path:location.pathname, visit:turn ? last.visit : visit, turn:turn+1})); } catch { return; }
                location.reload();
            }, 200*(turn+1)**2);
        } catch { /* The page goes on without the way between pages. */ }
    }, true);
    let seen = false;

    // The visit marker: the opening plays once per visit. Contact can precede the first opening.
    try {
        seen = (sessionStorage.getItem('plr-pre') || '').startsWith('1');
    } catch {
        seen = true;
    }
    function remember() {
        try {
            sessionStorage.setItem('plr-pre', seen ? '1' : '0');
        } catch { /* The opening can still play on this page. */ }
    }
    window.addEventListener('pageshow', event => {
        if (!event.persisted) return;
        try {
            seen = (sessionStorage.getItem('plr-pre') || '').startsWith('1');
        } catch { /* Keep the in-memory marker. */ }
    });
    if (!home) return;
    // A refresh or a step back returns to a page that has been read. What
    // was on the screen is there at once, without making its entrance again.
    const visit = performance.getEntriesByType?.('navigation')[0]?.type;
    if (visit === 'reload' || visit === 'back_forward') root.add('again');
    // The URL can still name the last menu destination after a long scroll.
    // Only warm the courtyard when this history entry actually returns there.
    const saved = root.contains('again') && window.history?.state;
    const returning = saved?.wide === innerWidth && Number.isFinite(saved.place) && saved.place > 0;
    // Below the first screen the page is one long shot, and half of it is drawn
    // by scripts. After a refresh it stays dark until the scene that was on is
    // whole again, then comes up out of the night. bp.js gives the word.
    const asleep = returning && !motion.matches && root.contains('night') && saved.place > innerHeight*.9;
    if (!motion.matches && root.contains('night') && window.WebGL2RenderingContext && window.Worker) {
        root.add('take-long');
        const near = () => { const k = Math.pow(Math.max(1,Math.min(2.6,1.5*innerHeight/innerWidth)),.8); document.documentElement.style.setProperty('--near',k.toFixed(4)); };
        near();
        addEventListener('resize',near);
    }
    window.polarisWake = () => {
        if (!root.contains('waking')) return;
        root.remove('waking');
        root.add('woken');
        document.dispatchEvent(new Event('plr-woken'));
        document.body?.addEventListener('animationend', event => {
            if (event.target === document.body) root.remove('woken');
        }, {once:true});
    };
    // A link on another page can name a scene. That one is waited for in the same way.
    // So does a refresh before the page had a place of its own to note.
    const sent = !Number.isFinite(saved?.place) && !motion.matches && root.contains('night') && /^#(?!hero$)[\w-]+$/.test(location.hash);
    if (asleep || sent) {
        root.add('waking');
        // Not before the walk stands: the page below it is still laid out in another way, and the place would show another scene.
        setTimeout(function late() {
            if (root.contains('take-long') && !root.contains('through') && !root.contains('plain')) setTimeout(late,250);
            else window.polarisWake();
        },5000);
    }
    // Until the walk stands there is only the hall (take.css), and nobody gets into rooms that are not ready. All scripts have
    // run when the page is loaded. If the walk is not there by then it will not come, and the page is shown as it was written.
    const plain = () => { if (!root.contains('through')) { root.add('plain'); window.polarisWake(); } };
    window.addEventListener('load',plain,{once:true});
    // Store only scene geometry and display choices, never answers, form data,
    // arbitrary URLs or HTML. Each history entry owns its own view.
    const heroKeys = ['--leave','--hush'];
    const bandKeys = ['--enter','--greet','--told','--rise','--quit','--lid','--gone','--away'];
    function values(node,keys) {
        return keys.map(key => node.style.getPropertyValue(key));
    }
    window.polarisExposure = (hero,band) => [values(hero,heroKeys),values(band,bandKeys)];
    // While WebGL starts, project the existing front print onto the exact
    // plane of the departing card. No canvas readback or saved screenshots.
    function plane([pitch,yaw,roll,x,y,span],[a,b,c,turn],w,h) {
        const {cos,sin}=Math;
        function column(u,v,z,k) {
            const dx=u*cos(yaw)-z*sin(yaw),depth=u*sin(yaw)+z*cos(yaw);
            const dy=v*cos(pitch)+depth*sin(pitch);
            const q=k+(v*sin(pitch)-depth*cos(pitch))/246;
            return [w*x*q+(dx*cos(roll)-dy*sin(roll))*span/85.6,
                h*y*q-(dx*sin(roll)+dy*cos(roll))*span/85.6,q];
        }
        return [column(cos(turn),sin(turn),0,0),column(-sin(turn),cos(turn),0,0),column(a,b,c+.38,1)];
    }
    let inverse;
    function matrix(pose,offset,w,h) {
        if (!inverse) {
            const [a,b,c]=plane([.69,.081,-.065,.628,.454,1600*.493],[0,0,0,0],1600,900);
            const cross=(u,v)=>u.map((_,i)=>u[(i+1)%3]*v[(i+2)%3]-u[(i+2)%3]*v[(i+1)%3]);
            inverse=[cross(b,c),cross(c,a),cross(a,b)];
        }
        const [a,b,c]=plane(pose,offset,w,h);
        const m=(i,j)=>a[i]*inverse[0][j]+b[i]*inverse[1][j]+c[i]*inverse[2][j];
        // Normalize at the card's center. Software paint paths can flatten
        // perspective and otherwise scale about the corner of the texture.
        const scale=m(2,0)*1600*.628+m(2,1)*900*.454+m(2,2);
        return [m(0,0),m(1,0),0,m(2,0),m(0,1),m(1,1),0,m(2,1),
            0,0,scale,0,m(0,2),m(1,2),0,m(2,2)].map(v=>v/scale);
    }
    function validFlight(f) {
        const unit=v=>Number.isFinite(v)&&v>=0&&v<=1;
        const number=v=>Number.isFinite(v)&&Math.abs(v)<1e5;
        const list=(v,n)=>Array.isArray(v)&&v.length===n&&v.every(number);
        const o=f?.from;
        return o && f.height===innerHeight && list(f.pose,6) && f.pose[5]>0 && list(f.offset,4) &&
            list(o.angles,3) && list(o.offset,4) && number(o.x) && number(o.y) && number(o.span) && o.span>0 &&
            unit(f.amount) && f.amount>0 && unit(f.opacity) && unit(f.part) && typeof f.wallet==='boolean' &&
            [f.time,f.dx,f.dy].every(Number.isFinite);
    }
    const resume=returning && !motion.matches && validFlight(saved.flight) ? saved.flight : null;
    const wallet=resume?resume.wallet:!!(returning && saved.wallet===true &&
        Array.isArray(saved.rooms) && saved.rooms.includes('reader'));
    // Start decoding in the head. A preload alone can leave the very first
    // frame empty even when these files have already reached the cache.
    function warm(file) {
        const image=new Image();
        image.loading='eager';
        image.fetchPriority='high';
        image.decoding='sync';
        if (file==='hero-still-1600.webp?2') {
            image.sizes='(max-width: 600px) min(164vw, 620px), (min-width: 601px) and (max-width: 959px) and (max-height: 499px) and (orientation: landscape) and (pointer: coarse) min(87vw, 620px), (max-aspect-ratio: 1/1) 190vw, 110vw';
            image.srcset=[1600,2560,3840].map(w=>'card/hero-still-'+w+'.webp?2 '+w+'w').join(', ');
        }
        image.src='card/'+file;
        image.decode?.().catch(()=>{});
        return image;
    }
    let firstCard=resume?warm('hero-still-1600.webp?2'):null;
    let firstReader=resume||wallet?warm('reader-bare.webp?5'):null;
    if (wallet) warm('wallet.webp');
    const sky=returning && !motion.matches && saved.sky?.height===innerHeight &&
        Array.isArray(saved.sky.points) && saved.sky.points.length===7 &&
        saved.sky.points.every(p=>Array.isArray(p)&&p.length===2&&p.every(Number.isFinite)) &&
        ['veil','light','drawn','opacity'].every(k=>Number.isFinite(saved.sky[k])&&saved.sky[k]>=0&&saved.sky[k]<=1)
        ? saved.sky : null;
    function land(section,orbit) {
        const arrived=Number.isFinite(orbit)&&orbit>=0&&orbit<=1;
        section.classList.toggle('landed',arrived);
        // The still engraving covers the interval before the moving canvas
        // is mounted. Rotate it around the pole to match that exact instant.
        if (arrived && !section.classList.contains?.('turning')) {
            section.querySelector('.polestar .bear')?.setAttribute('transform','rotate('+17*(1-orbit)+' 1014.6 123.4)');
        }
    }
    let shade,stars;
    function clearSky() {
        if (!shade) return;
        shade.remove();
        stars.remove();
        shade=stars=null;
    }
    // The first restored frame and the live sky share their light and trails.
    // Build the star field once, only when either canvas needs a first draw.
    let ink;
    function starPainter() {
        if (ink) return ink;
        const {sin,cos,min,max,sqrt,atan2,hypot}=Math,tau=2*Math.PI;
        const clip=x=>min(1,max(0,x));
        const ease=x=>clip(x)**2*(3-2*clip(x));
        const mix=(a,b,t)=>a+(b-a)*t;
        const large=[0,1.3,1.4,1.4,1.1,1.8,2.1];
        // The same stars on every visit, evenly spread over the sky they cross. The
        // cloister has room for the first fifty. The rest are seen only on the way.
        let seed=1187;
        const random=()=>(seed=(seed*16807)%2147483647)/2147483647;
        const field=Array.from({length:50},()=>[sqrt(900+random()*56000),random()*tau,random()]);
        const deep=Array.from({length:110},()=>[sqrt(300+random()*56000),random()*tau,random()]);
        // Down to the mountains the sky has fewer and fainter ones. Only the cloister shows them.
        const down=Array.from({length:46},()=>[sqrt(56900+random()*150000),(.08+.84*random())*tau/2,random()]);
        // Group similar exposures once. A single path paints all trails of
        // one brightness instead of submitting three strokes for every star.
        const groups=set=>Array.from({length:5},(_,i)=>set.filter(star=>Math.floor(star[2]*5)===i));
        const front=groups(field),back=groups(deep),last=groups(down);
        const fades=[[1,.4],[.6,.3],[.28,.3]];
        // Reuse the same radial glow across all the stars.
        function print(core,halo) {
            const sheet=document.createElement('canvas'),n=128;
            sheet.width=sheet.height=n;
            const c=sheet.getContext('2d'),fall=c.createRadialGradient(n/2,n/2,0,n/2,n/2,n/2);
            for(const [at,part] of [[0,1],[.05,.72],[.12,.4],[.26,.17],[.5,.05],[1,0]])
                fall.addColorStop(at,`rgba(${part>.7?core:halo},${part})`);
            c.fillStyle=fall;
            c.fillRect(0,0,n,n);
            return sheet;
        }
        const warm=print('255,241,205','255,206,128');
        function north(c,light,near,k,came=1) {
            const glow=mix(7,74/k,near);
            c.globalAlpha=light*mix(.72,.6,near);
            c.drawImage(warm,-glow,-glow,2*glow,2*glow);
            c.globalAlpha=light*(1-.7*near*(1-ease((came-.7)/.3)));
            c.fillStyle='#ffe9bf';
            c.beginPath();
            c.arc(0,0,mix(1.7,4.4/k,near),0,tau);
            c.fill();
        }

        // All of the night about the pole star, which is at the origin. Places are in
        // pixels of the photograph, `fine` is one pixel of the window in them.
        //   seven   where the stars of the Bear are
        //   drawn   how much of it the light has run through
        //   turn    how far the sky still has to go, `swept` how far it has just come
        //   zoom    how much larger everything is than over the cloister
        function paint(c,fine,{places,drawn,turn,zoom,swept,trail,stars,more,near,low=0}) {
            function trails(set,light,color) {
                if(trail<=0||swept<.004||!set.length)return;
                c.strokeStyle=color;
                c.lineWidth=fine;
                for(const [part,share] of fades) {
                    c.globalAlpha=light*share*trail;
                    c.beginPath();
                    for(const [r,a] of set) {
                        const radius=r*zoom,angle=a+turn;
                        c.moveTo(radius*cos(angle),radius*sin(angle));
                        c.arc(0,0,radius,angle,angle+swept*part);
                    }
                    c.stroke();
                }
            }
            function dot(x,y,r,light) {
                c.globalAlpha=light;
                c.beginPath();
                c.arc(x,y,r,0,tau);
                c.fill();
            }
            c.fillStyle='#d3e3ff';
            for(const [bands,light] of [[front,stars],[back,stars*more],[last,.55*stars*low]]) {
                if(light<.01)continue;
                for(let i=0;i<bands.length;i++) {
                    const power=(i+.5)/bands.length;
                    trails(bands[i],(.12+.23*power)*light*(1+.9*more),'#d3e3ff');
                    c.globalAlpha=min(1,(.22+.5*power*power)*(1+.7*more))*light;
                    c.beginPath();
                    for(const [r,a,m] of bands[i]) {
                        const x=r*zoom*cos(a+turn),y=r*zoom*sin(a+turn);
                        const radius=fine*(.5+.45*m)*(1+.35*near+.3*more);
                        c.moveTo(x+radius,y);
                        c.arc(x,y,radius,0,tau);
                    }
                    c.fill();
                }
            }
            if(drawn<=0)return;
            if (trail && swept>=.004) {
                const gold=places.slice(1).map(([x,y])=>[hypot(x,y)/zoom,atan2(y,x)-turn]);
                trails(gold,.35,'#ffe9c4');
            }
            // The line leaves the star and lights each of the six as it gets there.
            const path=[...places,places[3]];
            const steps=path.slice(1).map(([x,y],i)=>hypot(x-path[i][0],y-path[i][1]));
            const all=steps.reduce((a,b)=>a+b);
            let way=drawn*all,been=0;
            c.beginPath();
            c.moveTo(...path[0]);
            for(let i=0;i<steps.length&&way>0;i++) {
                const part=min(1,way/steps[i]),[x,y]=path[i],[u,v]=path[i+1];
                c.lineTo(x+(u-x)*part,y+(v-y)*part);
                way-=steps[i];
            }
            c.lineJoin=c.lineCap='round';
            if(near>.02) {
                c.strokeStyle='#ffc877';
                c.globalAlpha=.13*near;
                c.lineWidth=fine*9;
                c.stroke();
            }
            c.strokeStyle='#efc889';
            c.lineWidth=mix(max(1,fine),1.7*fine,near);
            c.globalAlpha=mix(.42,.8,near);
            c.stroke();
            c.fillStyle='#fff1d6';
            for(let i=1;i<places.length;i++) {
                been+=steps[i-1];
                const [x,y]=places[i],lit=ease((drawn*all-been)/(.036*all)+.5);
                if(!lit)continue;
                const r=mix(max(large[i],.8*fine),(1.5+.75*large[i])*fine,near);
                if(near>.02) {
                    const glow=fine*(9+9*large[i]);
                    c.globalAlpha=.85*near*lit;
                    c.drawImage(warm,x-glow,y-glow,2*glow,2*glow);
                }
                dot(x,y,r*2.6,.13*lit);
                dot(x,y,r*(.5+.5*lit),lit);
            }
        }
        return ink={paint,north};
    }
    function paintSky(c,sky,dpr) {
        const [x,y]=sky.points[0];
        const optics=sky.optics;
        const valid=optics && [optics.k,optics.zoom].every(v=>Number.isFinite(v)&&v>0) &&
            [optics.turn,optics.swept].every(Number.isFinite) &&
            ['trail','stars','more','near','came'].every(name=>Number.isFinite(optics[name])&&optics[name]>=0&&optics[name]<=1);
        // Older entries have just the seven points and exposure.
        const lens=valid?optics:{k:1,turn:0,zoom:1,swept:0,trail:0,stars:0,more:0,near:0,came:1};
        const k=lens.k,q=k*dpr;
        const places=sky.points.map(([u,v])=>[(u-x)/k,(v-y)/k]);
        c.setTransform(q,0,0,q,x*dpr,y*dpr);
        const {paint,north}=starPainter();
        paint(c,1/k,{...lens,places,drawn:sky.drawn});
        north(c,sky.light,lens.near,k,lens.came);
    }
    // One still canvas holds the crossing until the two live layers take over.
    function restoreSky() {
        const frame=document.querySelector('#close .close-frame');
        if (!frame) return;
        shade=document.createElement('i');
        shade.className='between';
        shade.style.visibility='visible';
        shade.style.opacity=sky.veil;
        stars=document.createElement('canvas');
        stars.className='crossing';
        stars.setAttribute('aria-hidden','true');
        const dpr=Math.min(innerWidth*(frame.clientHeight||innerHeight)>1.2e6?1.5:2,window.devicePixelRatio||1);
        stars.width=Math.round(innerWidth*dpr);
        stars.height=Math.round((frame.clientHeight||innerHeight)*dpr);
        const c=stars.getContext('2d');
        if (!c) return;
        paintSky(c,sky,dpr);
        stars.style.visibility='visible';
        // The crossing has no second canvas under it until the live sky draws.
        stars.style.opacity='1';
        frame.prepend(shade);
        frame.append(stars);
    }
    let print,latest=resume;
    function hide() {
        if (print) { print.remove(); print=null; }
    }
    function show(holder,pose,offset,w,h) {
        if (!print) {
            print=firstCard||document.getElementById('still').cloneNode(false);
            firstCard=null;
            print.removeAttribute('id');
            print.removeAttribute('data-v');
            print.className='lift-print';
            print.alt='';
            print.loading='eager';
            print.fetchPriority='high';
            print.decoding='sync';
            holder.append(print);
        }
        const m=matrix(pose,offset,w,h);
        if (m.every(Number.isFinite)) print.style.transform='matrix3d('+m.join(',')+')';
    }
    window.polarisLift={resume,wallet,matrix,show,hide,sky,clearSky,land,starPainter,paintSky,
        record(pose,offset,from,amount,opacity,time,dx,dy) {
            latest={pose,offset,from,amount,opacity,time,dx,dy};
        },
        save(part,wallet) {
            if (!latest || motion.matches) return null;
            const {pose,offset,from,amount,opacity,time,dx,dy}=latest;
            const {angles,x,y,span}=from;
            // No signed answer, simulated input, transaction or image data.
            return {pose:pose.slice(0,6),offset,from:{angles,x,y,span,offset:from.offset},
                amount,opacity,time,dx,dy,part,wallet:!!wallet,height:innerHeight};
        },
        clear() { latest=null; hide(); }
    };
    const prints = new Map([
        ['band','take/vault-tall'],['what-we-do',motion.matches?'athena':'athena-dusk'],
        ['how-it-works','act-invitation'],['built-for','masque-tall'],['close','cloister-court']
    ]);
    // Behind the curtain of a refresh the walk draws the one room that is wanted. Prints of the others would only hold it up.
    const drawn = asleep && root.contains('take-long');
    const rooms = new Set(returning && Array.isArray(saved.rooms) ? saved.rooms.filter(id=>prints.has(id)) : []);
    if (returning && saved.cloister) rooms.add('close');
    const posterSource='card/exploded-still-1600.webp?3';
    function posterSet() {
        return [1600,2560,3840].map(w=>'card/exploded-still-'+w+'.webp?3 '+w+'w').join(', ');
    }
    function restorePrints() {
        if (!document.getElementById) return;
        const hero = document.getElementById('hero'),band = document.getElementById('band');
        if (!hero || !band) return;
        const close=document.getElementById('close');
        if (close && !motion.matches) land(close,sky?null:saved.orbit);
        if (sky) {
            document.querySelector('#reader .reader-panel')?.style.setProperty('--part','1');
            restoreSky();
        }
        if (wallet) {
            const unit=document.querySelector('#reader .terminal');
            if (unit) {
                unit.classList.add('wallet');
                const device=unit.querySelector('img');
                device.loading='eager';
                device.src='card/reader-bare.webp?5';
                document.querySelector('#reader .reader-note span').textContent='Wallet simulation';
            }
        }
        if (resume) {
            const holder=document.querySelector('#close .assembly');
            const unit=document.querySelector('#reader .terminal');
            const panel=document.querySelector('#reader .reader-panel');
            if (holder && unit && panel) {
                panel.style.setProperty('--part',resume.part);
                holder.style.opacity=resume.opacity;
                show(holder,resume.pose,resume.offset,innerWidth,holder.clientHeight||innerHeight);
                unit.classList.add('lent','returned');
                unit.classList.toggle('wallet',resume.wallet);
                const bare=firstReader;
                firstReader=null;
                bare.className='bare';
                bare.alt='';
                unit.querySelector('img').after(bare);
            }
        }
        if (!motion.matches) {
            for (const [index,node,keys] of [[0,hero,heroKeys],[1,band,bandKeys]]) {
                keys.forEach((name,i)=>{
                    const v=saved.exposure?.[index]?.[i];
                    if (typeof v==='string' && v && Number.isFinite(Number(v))) node.style.setProperty(name,v);
                });
            }
            if (saved.place>innerHeight*.004) hero.classList.add('away');
            if (saved.place>=innerHeight) hero.style.setProperty('--leave','1');
        }
        for (const [id,file] of drawn ? [] : prints) {
            const room=document.getElementById(id);
            // Their first frame is drawn, never the photograph itself.
            if (!room || asleep && (id==='how-it-works' || id==='built-for')) continue;
            const rect=room.getBoundingClientRect();
            if (!rooms.has(id) && (rect.bottom<=0 || rect.top>=innerHeight)) continue;
            if (id==='how-it-works') { room.classList.add('develop'); continue; }
            const shot=room.querySelector('.shot');
            if (!shot || shot.querySelector('picture')) continue;
            shot.classList.add('develop');
            if (id==='band') {
                root.add('returning-vault');
                const poster=document.getElementById('band-poster');
                if (poster && saved.flat && !poster.hasAttribute('src')) {
                    poster.loading='eager';
                    poster.fetchPriority='high';
                    poster.srcset=posterSet();
                    poster.src=posterSource;
                }
            }
            // Keep the mobile wick dark until its timed exposure is ready.
            if (id==='built-for' && !motion.matches && matchMedia('(pointer: coarse), (max-aspect-ratio: 1/1)').matches) {
                shot.classList.add('returning-mask');
                continue;
            }
            const picture=document.createElement('picture'),source=document.createElement('source');
            source.type='image/avif';
            const edition=file==='cloister-court'?'?5':['athena','athena-dusk'].includes(file)?'?2':'';
            const single=file.endsWith('-court')||file.startsWith('take/');
            if (!single) source.srcset='cathedral/'+file+'.avif'+edition;
            const image=new Image();
            image.className='print exposed';
            image.alt='';
            image.fetchPriority='high';
            if (!single) picture.append(source);
            picture.append(image);
            image.src='cathedral/'+file+'.webp'+edition;
            shot.append(picture);
        }
    }
    if (returning) {
        // An interrupted reload can leave the browser's own bookmark at zero.
        // The browser can apply that position after pageshow, in the same
        // task. Keep the saved place in control until the next frame.
        // A second reload may inherit 'manual' before the first pageshow.
        if (visit === 'reload' && 'scrollRestoration' in window.history) {
            window.history.scrollRestoration = 'manual';
            window.addEventListener('pageshow', () => {
                requestAnimationFrame(() => { window.history.scrollRestoration = 'auto'; });
            }, {once:true});
        }
        if (saved.flat) root.add('flat');
        if (saved.flat && rooms.has('band') && !motion.matches) {
            // Match the poster sizes so the preload and the restored image
            // share the same request on both a phone and a wide display.
            const link=document.createElement('link');
            link.rel='preload';
            link.as='image';
            link.type='image/webp';
            link.fetchPriority='high';
            link.imageSizes='(max-width: 600px) min(164vw, 620px), (min-width: 601px) and (max-width: 959px) and (max-height: 499px) and (orientation: landscape) and (pointer: coarse) min(87vw, 620px), (max-aspect-ratio: 9/7) 138vw, 110vw';
            link.imageSrcset=posterSet();
            link.href=posterSource;
            document.head.append(link);
        }
        if (rooms.has('close')) root.add('returning-end');
        for (const id of drawn ? [] : rooms) {
            if (id==='how-it-works') continue;      // the letter is drawn; its print is only for a browser that cannot
            const file=prints.get(id),type=file.endsWith('-court')||file.startsWith('take/')?'webp':'avif';
            const link=document.createElement('link');
            link.rel='preload';
            link.as='image';
            link.type='image/'+type;
            link.fetchPriority='high';
            link.href='cathedral/'+file+'.'+type+(file==='cloister-court'?'?5':['athena','athena-dusk','masque-tall'].includes(file)?'?2':'');
            document.head.append(link);
        }
        // Restore as soon as the markup has a height. The deferred scripts
        // and the final font metrics can arrive several frames later.
        const watch = new AbortController();
        // WebKit can anchor to a pinned scene as the artwork appears, adding
        // the distance into that scene to the position we already restored.
        root.add('restoring-place');
        window.addEventListener('load', () => {
            requestAnimationFrame(() => root.remove('restoring-place'));
        }, {once:true});
        const cancel = () => {
            // Nobody steers a page that is still dark.
            if (root.contains('waking')) return;
            watch.abort();
            root.add('moved-early');
            root.remove('restoring-head','restoring-place');
        };
        for (const type of ['wheel','touchstart','pointerdown','keydown']) {
            window.addEventListener(type, cancel, {passive:true,capture:true,signal:watch.signal});
        }
        if (!motion.matches && saved.place > 60 && (resume || saved.tucked !== false)) root.add('restoring-head');
        document.addEventListener('readystatechange', () => {
            if (document.readyState !== 'interactive') return;
            window.scrollTo({top:saved.place,behavior:'instant'});
            restorePrints();
        }, {once:true,signal:watch.signal});
        document.addEventListener('DOMContentLoaded', () => watch.abort(), {once:true});
    }
    const query = new URLSearchParams(location.search);
    const automatic = (!seen || query.has('doors')) &&
        !motion.matches && !location.hash && !navigator.connection?.saveData;
    // With the bar at the top as it stays, from the first picture on.
    root.add('js','menu-ready');
    // Without its main script the page is the plain one, with every word in sight. page-dust.js fetches it again first
    // and decides. Only without that file it is decided here.
    document.addEventListener('error', event => {
        if (!left && !asks && !window.polarisAsks && event.target.matches?.('script[src$="bp.js"],script[src*="bp.js?v="]')) root.remove('js','restoring-head','waking','menu-ready');
    }, true);

    // The short opening cues the room and card when the latch releases.
    if (automatic) {
        const controller = new AbortController();
        const { signal } = controller;
        const assets = ['quarter-sawn', 'escutcheon'].map((file, i) => {
            const image = new Image();
            image.fetchPriority = i ? 'auto' : 'high';
            image.src = 'cathedral/' + file + '.webp';
            return image;
        });
        root.add('arriving');
        const hold = 1180, swing = 2400;
        let frame, limit, budget, ended = false;
        const gate = window.polarisDoors = { signal, assets, swing, end: clear };
        function clear(event) {
            if (ended) return;
            ended = true;
            cancelAnimationFrame(frame);
            clearTimeout(limit);
            clearTimeout(budget);
            delete window.polarisDoors;
            // On a slow line, give the bandwidth of doors that will not be
            // seen back to the page behind them.
            // The card's own picture stands in for it until it can be drawn.
            if (!root.contains('posed')) { root.add('unopened'); for (const image of assets) image.removeAttribute('src'); }
            function dispose() {
                controller.abort();
                root.remove('arriving', 'posed', 'opening', 'forged');
            }
            // An early scroll or tap keeps its native effect. Return the
            // controls now and let the last visible wood dissolve over them.
            const portal = document.querySelector('.portal');
            if (event && /^(pointerdown|wheel|touchstart|keydown)$/.test(event.type) &&
                portal && root.contains('posed') && !motion.matches && portal.animate) {
                root.add('opening');
                const dissolve = portal.animate([{ opacity: 1 }, { opacity: 0 }], {
                    duration: 185, easing: 'ease-out', fill: 'both'
                });
                dissolve.finished.then(dispose, dispose);
            } else dispose();
            if (event?.type !== 'pagehide' || event.persisted) gate.finish?.();
        }
        // Missing materials or scripts must never hold up the real page.
        limit = setTimeout(clear, 1550);
        for (const name of ['pointerdown', 'wheel', 'keydown', 'touchstart', 'pagehide', 'hashchange']) {
            window.addEventListener(name, clear, { passive: true, capture: true, signal });
        }
        motion.addEventListener('change', clear, { signal });
        const ready = new Promise(resolve => {
            document.addEventListener('DOMContentLoaded', resolve, { once: true });
        });
        ready.then(async () => {
            if (ended || scrollY > 1) return clear();
            const portal = document.querySelector('.portal');
            if (!portal || !gate.exposure) return clear();
            const draw = await Promise.race([
                gate.ready, new Promise(resolve => { budget = setTimeout(resolve, 730); })
            ]);
            if (ended) return;
            const render = draw || await gate.print(portal);
            if (ended) return;
            clearTimeout(limit);
            clearTimeout(budget);
            limit = setTimeout(clear, hold + swing + 920);
            frame = requestAnimationFrame(() => {
                if (ended) return;
                root.toggle('forged', !!draw);
                root.add('posed');
                seen = true;
                remember();
                // Count the hold only after the first closed view has
                // had a frame to reach the screen, even on a cold GPU.
                let start;
                render(-hold/swing, gate.exposure(0));
                function expose(now) {
                    if (ended) return;
                    if (start === undefined) { start = now; document.dispatchEvent(new Event('plr-stand')); }
                    if (gate.start === undefined && now - start >= hold) {
                        gate.start = now;
                        root.add('opening');
                        gate.release?.(now);
                    }
                    const elapsed = gate.start === undefined ? now - start - hold : now - gate.start;
                    if (elapsed >= swing) return clear();
                    const t = elapsed/swing;
                    gate.camera = gate.exposure(Math.max(0, t));
                    render(t, gate.camera);
                    frame = requestAnimationFrame(expose);
                }
                frame = requestAnimationFrame(expose);
            });
        }).catch(clear);
    }
    document.addEventListener('plr-court', () => {
        seen = true;
        remember();
    }, { once: true });
})();
