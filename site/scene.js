// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Small WebGL helpers shared by the nave, the card and the rooms. Each scene
// owns its context and keeps its static alternative until the first draw.
(() => {
    'use strict';
    // page-dust.js asks again for what is lost on the way, and pre.js for page-dust.js. When both are lost it falls to this file.
    if(!window.polarisFirst&&!window.pageDust) try {
        const last=JSON.parse(sessionStorage.getItem('plr-lost')||'null'),turn=last?.path===location.pathname?last.turn:0;
        if(turn<4) {
            document.documentElement.classList.add('menu-ready');
            setTimeout(()=>{
                sessionStorage.setItem('plr-lost',JSON.stringify({path:location.pathname,visit:last?.visit||performance.getEntriesByType?.('navigation')[0]?.type,turn:turn+1}));
                location.reload();
            },200*(turn+1)**2);
            return;
        }
    } catch { /* Then the page stays as it is. */ }
    // Decoding large maps on a worker thread keeps the burning wick and
    // the door swing moving while the next set is being prepared.
    // A file can get lost on the way. It is asked for three times more before anything goes on without it.
    async function again(ask, gone) {
        for(let turn=0;;turn++) {
            try { return await ask(turn); }
            catch(error) {
                if(turn>2||gone?.()) throw error;
                await new Promise(done=>setTimeout(done,[350,1500,3000][turn]));
            }
        }
    }
    // A picture that has arrived and is ready to be drawn.
    const arrive=image=>again(async turn=>{
        if(turn&&!image.naturalWidth) image.src=image.src;
        await image.decode();
        return image;
    });
    // alpha: 'premultiply' for a picture whose colors are to be multiplied by what is clear in it. The chip takes a bitmap as it is.
    const photograph=(src,signal,alpha='none')=>again(turn=>develop(src,signal,alpha,turn),()=>signal?.aborted);
    // turn: a second try goes past what the browser has kept, or a file that was missing once would stay missing for a day.
    async function develop(src,signal,alpha,turn=0) {
        if (typeof createImageBitmap==='function' && location.protocol!=='file:') {
            const response=await fetch(src,turn?{signal,cache:'reload'}:{signal});
            if(!response.ok) throw new Error('Cannot load '+src);
            const blob=await response.blob();
            try {
                return await createImageBitmap(blob,{premultiplyAlpha:alpha});
            } catch(e) {
                if(signal?.aborted) throw e;
            }
        }
        const img=new Image();
        img.src=src;
        await img.decode();
        return img;
    }
    // Reuse a picture the page already requested. Resolving the bitmap
    // before texImage2D keeps image decompression out of the draw call.
    async function pixels(image) {
        await image.decode();
        if(typeof createImageBitmap==='function') {
            try { return await createImageBitmap(image,{premultiplyAlpha:'none'}); }
            catch { /* Use the decoded element on older WebKit. */ }
        }
        return image;
    }
    // The three optical instruments look up into the same ceiling.
    // Decode it once. Each GL context still owns a separate GPU texture.
    // It is only seen as a reflection in brushed metal, so it has its own
    // small print. The full photograph would be fetched a second time.
    let ceiling,reflection;
    function vault() {
        if (!ceiling) {
            ceiling=photograph('cathedral/ribs-map.webp').then(image=>{
                reflection=image;
                return image;
            }).catch(error=>{
                ceiling=null;
                throw error;
            });
        }
        return ceiling;
    }
    // Whatever a triangle hands to its pixels is read inside the triangle. On strips thinner than a pixel, like the
    // edges of the card, the older way reads past them, and they come out as a row of bright dots.
    const within = (text, seen) => /^\s*#version/.test(text) ? text : '#version 300 es\n'+(seen ? 'out highp vec4 inkOut;\n' : '')+text
        .replace(/\bvarying\b/g,'centroid '+(seen ? 'in' : 'out')).replace(/\battribute\b/g,'in')
        .replace(/\btexture2D\b/g,'texture').replace(/\bgl_FragColor\b/g,'inkOut');
    function link(gl, vertex, fragment) {
        if (window.WebGL2RenderingContext && gl instanceof WebGL2RenderingContext) { vertex = within(vertex,false); fragment = within(fragment,true); }
        const object = gl.createProgram();
        for (const [kind, text] of [[gl.VERTEX_SHADER, vertex], [gl.FRAGMENT_SHADER, fragment]]) {
            const shader = gl.createShader(kind);
            gl.shaderSource(shader, text);
            gl.compileShader(shader);
            gl.attachShader(object, shader);
            gl.deleteShader(shader);
        }
        gl.linkProgram(object);
        return object;
    }
    function program(gl, vertex, fragment, name) {
        return inspect(gl,link(gl,vertex,fragment),name);
    }
    // The first question about a program is answered when the card has done all it was sent. Until then the page goes on.
    async function caughtUp(gl) {
        if (!gl.fenceSync || gl.isContextLost()) return;
        const mark=gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE,0);
        if (!mark) return;
        gl.flush();
        for (let turn=0;turn<15&&!gl.isContextLost()&&gl.clientWaitSync(mark,0,0)===gl.TIMEOUT_EXPIRED;turn++) await new Promise(requestAnimationFrame);
        gl.deleteSync(mark);
    }
    // The instruments are prepared while another WebGL context is on
    // screen. Do not block that shot waiting for a new shader to compile.
    // How many programs of a scene are on their way, and when the last one came: a scene that is still being made is left alone.
    const making=new WeakMap();
    async function prepare(...of) {
        const gl=of[0],mine=making.get(gl)||{n:0,at:0};
        making.set(gl,mine);
        mine.n++;
        try { return await compile(...of); } finally { mine.n--;mine.at=performance.now(); }
    }
    async function compile(gl, vertex, fragment, name) {
        const compiler=gl.getExtension('KHR_parallel_shader_compile');
        const object=link(gl,vertex,fragment);
        do {
            await new Promise(requestAnimationFrame);
        } while(compiler && !gl.isContextLost() &&
            !gl.getProgramParameter(object, compiler.COMPLETION_STATUS_KHR));
        await caughtUp(gl);
        if (covered()) await lull();
        return inspect(gl,object,name);
    }
    function inspect(gl, object, name) {
        if (gl.isContextLost()) throw new Error(name + ' lost its graphics card.');
        if (!gl.getProgramParameter(object, gl.LINK_STATUS)) {
            const message = gl.getAttachedShaders(object).map(s => gl.getShaderInfoLog(s)).join('\n');
            gl.deleteProgram(object);
            throw new Error(name + ' shader failed. ' + message);
        }
        const location = {};
        for (let i = gl.getProgramParameter(object, gl.ACTIVE_UNIFORMS) - 1; i >= 0; i--) {
            const key = gl.getActiveUniform(object, i).name;
            location[key.split('[')[0]] = gl.getUniformLocation(object, key);
        }
        gl.useProgram(object);
        return { object, u: location };
    }

    // Asking the graphics card a question holds up the page until all that was sent before it is done. So it is asked
    // while nothing is on its way yet, and the answer is kept for as long as the canvas has the card.
    const slants=new WeakMap();
    function slant(gl) {
        let known=slants.get(gl);
        if(!known) {
            gl.getExtension('KHR_parallel_shader_compile');
            const more=gl.getExtension('EXT_texture_filter_anisotropic');
            known=more?[more.TEXTURE_MAX_ANISOTROPY_EXT,Math.min(8,gl.getParameter(more.MAX_TEXTURE_MAX_ANISOTROPY_EXT))]:[0,0];
            if(!gl.isContextLost()) slants.set(gl,known);
        }
        return known;
    }
    function texture(gl, image, slot, repeat = false, format = gl.RGBA) {
        const tex = gl.createTexture();
        gl.activeTexture(gl.TEXTURE0 + slot);
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, repeat ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR);
        for (const edge of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) {
            gl.texParameteri(gl.TEXTURE_2D, edge, repeat ? gl.REPEAT : gl.CLAMP_TO_EDGE);
        }
        gl.texImage2D(gl.TEXTURE_2D,0,format,format,gl.UNSIGNED_BYTE,image);
        if (image!==reflection) image.close?.();
        if (repeat) {
            gl.generateMipmap(gl.TEXTURE_2D);
            // Fine lines hold together on a surface that is seen at a slant.
            const [name,most]=slant(gl);
            if(most>1) gl.texParameterf(gl.TEXTURE_2D,name,most);
        }
        return tex;
    }

    function mesh(gl, program, values, fields) {
        const buffer = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
        gl.bufferData(gl.ARRAY_BUFFER, values, gl.STATIC_DRAW);
        const stride = Object.values(fields).reduce((n,k) => n+k);
        const layout = Object.entries(fields).map(([name,n]) => [gl.getAttribLocation(program, name),n]);
        return {
            count: values.length/stride, buffer,
            bind() {
                gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
                let offset = 0;
                for (const [at, size] of layout) {
                    if (at >= 0) {
                        gl.vertexAttribPointer(at, size, gl.FLOAT, false, stride*4, offset*4);
                        gl.enableVertexAttribArray(at);
                    }
                    offset += size;
                }
            }
        };
    }

    // The same for a large picture (WebGL 2): it goes to the chip in strips, a little in each moment, so that no frame waits for it.
    // `data`: one byte for each dot, and no picture (foil.js). That goes in any WebGL.
    async function strips(gl,image,slot,{inner=gl.RGBA8,format=gl.RGBA,wrap=gl.REPEAT,fine=false}={}) {
        const {width:w,height:h,data}=image,tex=gl.createTexture(),high=data?Math.floor(2097152/w):Math.max(64,Math.floor(524288/w)),bind=()=>{gl.activeTexture(gl.TEXTURE0+slot);gl.bindTexture(gl.TEXTURE_2D,tex);};
        const flip=gl.getParameter(gl.UNPACK_FLIP_Y_WEBGL),alpha=gl.getParameter(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL);
        bind();
        // A sheet of alpha alone the chip cannot fill or make smaller by itself: the processor does it, and the page waits. A sheet of red it can.
        const own=!data||typeof gl.texStorage2D==='function';
        if(!own) {format=gl.ALPHA;gl.texImage2D(gl.TEXTURE_2D,0,format,w,h,0,format,gl.UNSIGNED_BYTE,null);}
        else gl.texStorage2D(gl.TEXTURE_2D,Math.floor(Math.log2(Math.max(w,h)))+1,inner,w,h);
        for(let y=0;y<h&&!gl.isContextLost();y+=high) {
            if(y) await (data?beat(gl):pause());
            bind();
            if(data) {
                gl.texSubImage2D(gl.TEXTURE_2D,0,0,y,w,Math.min(high,h-y),format,gl.UNSIGNED_BYTE,data.subarray(y*w,Math.min(h,y+high)*w));
                continue;
            }
            gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,flip);
            gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,alpha);
            gl.pixelStorei(gl.UNPACK_SKIP_ROWS,y);
            gl.texSubImage2D(gl.TEXTURE_2D,0,0,y,w,Math.min(high,h-y),format,gl.UNSIGNED_BYTE,image);
            gl.pixelStorei(gl.UNPACK_SKIP_ROWS,0);
        }
        if(data) await beat(gl);
        bind();
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
        for(const side of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D,side,wrap);
        if(fine) {const [name,most]=slant(gl);if(most>1) gl.texParameterf(gl.TEXTURE_2D,name,most);}
        image.close?.();
        return tex;
    }

    const quad = [[0,0],[1,0],[0,1],[0,1],[1,0],[1,1]];

    // Every scene draws at full resolution until the display starts to
    // miss frames. Then they all give up the same share of their pixels.
    // A lone hitch does not count: most frames of two samples in a row
    // have to be late. At the bottom, the best of several samples is held
    // against the best at full size. If nothing was bought (a busy
    // processor, or a browser holding the page at 30 frames a second to
    // save power), the pixels are returned and the question rests.
    const grades=[1,.84,.7,.58,.48];
    let grade=0,held=false,since0=0,patience=20000;
    const steps=[];
    let ticking=0,asked=0,at=0,time=0,count=0,slow=0,late=0,calm=0,skip=0;
    let best=Infinity,full=0,from=0,limit=0,rising=false,proved=false,trial=false;
    function settle(next) {
        grade=next;
        skip=6;
        late=calm=0;
        best=Infinity;
    }
    function judge(mean,behind,even) {
        calm=mean<18.4?calm+1:0;
        late=behind?late+1:0;
        best=Math.min(best,mean);
        if(held) {
            // The answer stands as long as the beat does. Back at full speed, or slower than ever, the question is open again.
            if(mean<18.4||late>1&&mean>full*1.4) {held=proved=false;full=0;late=0;}
        } else if(trial) {
            // One look is enough: a third of the pixels, and still the same beat.
            trial=false;
            proved=best<full*.9;
            if(!proved) {held=true;settle(from);}
        } else if(late>1&&grade<grades.length-1) {
            if(!full) {full=best;from=grade;}
            // A step back up that costs frames is not tried again at once.
            // After a while it is, once: what was busy then may be done. Each time it costs frames the next one waits six times as long.
            if(rising) {limit=grade+1;patience=Math.min(600000,patience*6);}
            // Late by the same time in every frame looks like a phone or a laptop that saves power. Ask that at once, not grade by grade.
            trial=even&&!rising&&!proved&&grade<2;
            const down=rising?1:trial||mean>90?3:mean>42?2:1;
            rising=false;
            since0=performance.now();
            settle(Math.min(grades.length-1,grade+down));
        } else if(late>4&&!proved) {
            proved=best<full*.9;
            if(!proved) {held=true;settle(from);}
        } else if(calm>3&&(grade>limit||grade&&performance.now()-since0>patience)) {
            // Something else may have been busy. Ask for one step back, and after a while once more for one that failed.
            rising=true;
            limit=Math.min(limit,grade-1);
            settle(grade-1);
        }
    }
    // The clock counts every frame of the display while a scene is awake.
    // The scenes cannot time themselves: some draw at a lower rate on
    // purpose, and a long frame would look the same as a rest.
    function tick(now) {
        const step=at<0?0:now-at;
        at=now;
        if(document.hidden||performance.now()-asked>700+step) {
            ticking=0;
            return;
        }
        ticking=requestAnimationFrame(tick);
        // While the page still builds its scenes a late frame says nothing about how many pixels it can bear.
        // Work that only waits for the visitor to stop does not count: under a steady hand there is always some, and the question was never asked.
        if(step<=0||step>4000||performance.now()-worked<160||document.documentElement.classList.contains('waking')) time=count=slow=late=steps.length=0;
        else if(skip)skip--;
        else {
            time+=step;
            count++;
            steps.push(step);
            if(step>20.5)slow++;
            if(time>=420&&count>5||time>=900&&count>2) {
                // The frame in the middle counts and not the mean, which one long wait would spoil.
                const middle=steps.sort((a,b)=>a-b)[steps.length>>1];
                judge(middle,slow>count*.5,steps.filter(step=>Math.abs(step-middle)<middle*.12).length>count*.75);
                time=count=slow=steps.length=0;
            }
        }
    }
    // Every scene asks before it draws, and they all use the same answer. A scene
    // that says how many pixels it has to a point at its best is never sent under
    // what the lines of the card can bear: 1.4 on a fine display, 1 on a plain one.
    function share(worth=0) {
        asked=performance.now();
        if(!ticking&&!document.hidden) {
            at=-1;
            time=count=slow=late=steps.length=0;
            ticking=requestAnimationFrame(tick);
        }
        // On a phone a canvas of another size is paid for with as much memory again. There it only ever becomes smaller, and the speed of the hand does the rest (crisp).
        if(phone) low=Math.max(low,grade);
        const least=Math.max(1,Math.min(1.4,.7*devicePixelRatio)),grade_=phone?low:grade;
        return worth?Math.max(grades[grade_],Math.min(1,least/worth)):grades[grade_];
    }
    // A scene that fills the window may be drawn a little softer while the page moves, just as much as this chip needs to keep the
    // beat, and is sharp again as soon as the page rests. What the cathedral has learned about the chip is where it begins.
    // A browser that holds the page at thirty pictures a second is found out: softer pictures come no faster, so they stay sharp.
    let ease=0,seenAt=0,easedAt=0,plainly=0,tied=0;
    const gaps=[];
    let softly=1,low=0;
    function strain() {
        const now=performance.now(),gap=now-seenAt;
        // Several scenes ask in the same picture: they all get the one answer.
        if(gap<5&&gap>=0) return softly;
        return softly=strained(now,gap);
    }
    // How many points a large scene is drawn with on a phone, as a share of its width: fewer the faster the page goes by, all of them as soon as it slows down.
    // The canvas keeps its size. Only a part of it is drawn and laid over the whole, so nothing is made anew for it (`soften`).
    let fine=1,fineAt=0,askedAt=0;
    function crisp() {
        if(!phone) return 1;
        const now=performance.now();
        if(now-askedAt<5) return fine;
        askedAt=now;
        const pace=now-rushed<130?rush:0,want=Math.min(strain(),pace>1.3?.56:pace>.4?.74:1);
        if(want<fine||now-fineAt>180) { if(want!==fine) fineAt=now; fine=want; }
        else if(want===fine) fineAt=now;
        return fine;
    }
    // Draws into the lower left part of the canvas and shows that part over all of it. Says how many points there are.
    function soften(gl,part) {
        const canvas=gl.canvas,w=Math.round(canvas.width*part),h=Math.round(canvas.height*part),over=part<1?canvas.width/w+' '+canvas.height/h:'';
        if(canvas.style.scale!==over) { canvas.style.transformOrigin='0 100%'; canvas.style.scale=over; }
        gl.viewport(0,0,w,h);
        return [w,h];
    }
    function strained(now,gap) {
        seenAt=now;
        if(!ease) {ease=Math.max(.6,window.polarisTake?.held?.()??1);easedAt=now;}
        if(now-stirred>200) {gaps.length=0;return 1;}
        if(gap>=250) gaps.length=0;
        else if(gaps.push(gap)===10) {
            const list=gaps.sort((a,b)=>a-b),middle=list[5],late=list.filter(v=>v>1.4*Math.min(list[4],16.9)).length;
            gaps.length=0;
            if(tied&&(middle<18.4||middle>1.4*tied)) tied=0;
            if(tied) ease=1;
            else if(late>3) {
                if(ease>.98) plainly=middle;
                if(ease<.7&&plainly&&middle>.93*plainly) {tied=middle;ease=1;plainly=0;}
                else ease=Math.max(.55,ease*.84);
                easedAt=now;
            } else if(!late&&ease<1&&now-easedAt>2500) {ease=Math.min(1,ease*1.12);easedAt=now;}
        }
        return ease>.93?1:ease>.78?.86:ease>.65?.72:.6;
    }
    // Building a scene (its context, shaders and textures) holds up the
    // page for a moment. Do it while the page lies still, one at a time,
    // never under a finger or in the middle of a scroll. The printed
    // version keeps the place until then.
    const queue=[];
    let stirred=0,touching=false,turn=0,worked=0;
    for(const type of ['scroll','touchstart','touchend','touchcancel']) {
        addEventListener(type,event=>{
            stirred=performance.now();
            if(event.touches) touching=event.touches.length>0;
        },{passive:true,capture:true});
    }
    // What can be seen already waits for that only so long.
    const due=new WeakMap(),overdue=()=>!touching&&queue.length&&performance.now()>due.get(queue[0]);
    const press=work=>{if(!due.has(work)) due.set(work,performance.now()+600);};
    function quietly(work,first=false) {
        if(first) {queue.unshift(work);press(work);}
        else queue.push(work);
        if(!turn) turn=setTimeout(next,40);
    }
    // What has come on screen while it waited is built before the rest.
    function hasten(work) {
        const at=queue.indexOf(work);
        if(at>=0) press(work);
        if(at>0) queue.unshift(...queue.splice(at,1));
    }
    function next() {
        const page=document.documentElement.classList;
        const since=performance.now()-stirred,asked=stirred;
        if(since<150&&!overdue()||touching&&since<3000||page.contains('opening')) {
            turn=setTimeout(next,Math.max(50,150-since));
            return;
        }
        const run=()=>{
            // The page may have moved while the browser found a moment.
            if(asked!==stirred&&!overdue()) return next();
            // A scene that cannot be built keeps its print. The rest go on.
            worked=performance.now();
            try { queue.shift()(); }
            catch(err) { console.warn('A scene keeps its print.',err); }
            worked=performance.now();
            turn=queue.length?setTimeout(next,180):0;
        };
        if(window.requestIdleCallback) requestIdleCallback(run,{timeout:250});
        else run();
    }
    // Long work is done in small pieces, one after the other. Between any two of them the page may draw or answer
    // the visitor, so it can go on under a quick hand on the wheel. They are longer once somebody waits for them.
    const turns=[],relay=typeof MessageChannel==='function'?new MessageChannel():null;
    let since=0,hurried=false;
    const resume=()=>{since=performance.now();if(turns.length)worked=since;turns.shift()?.();};
    if(relay) relay.port1.onmessage=resume;
    // Nothing moves on a page that is dark or out of sight.
    const still=()=>document.hidden||document.documentElement.classList.contains('waking');
    // What was asked of the chip so far is sent to it, and the next part waits for the next picture. Sent together, it would be one long block there.
    async function beat(gl) {
        gl.flush();
        if(document.hidden) return pause();
        await new Promise(done=>{const late=setTimeout(done,80);requestAnimationFrame(()=>{clearTimeout(late);done();});});
        await pause();
    }
    function pause() {
        return new Promise(done=>{
            turns.push(done);
            if(relay) relay.port2.postMessage(0);
            else setTimeout(resume);
        });
    }
    // For the few steps that cannot be cut in pieces, a new context or a large picture for the chip:
    // they wait until the page lies still, unless somebody waits for them already.
    // Behind the open room of the record nobody waits for a scene of the page: there they wait longer.
    const covered=()=>!!document.querySelector('dialog.record-hall[open]');
    async function lull() {
        const from=performance.now();
        for(;;) {
            const behind=covered();
            // While the great doors turn, nothing that can wait is done behind them. As long as they are shut it is the best time for it.
            if(document.documentElement.classList.contains('opening')&&performance.now()-from<8000) {await new Promise(done=>setTimeout(done,60));continue;}
            if(hurried&&!behind||still()||!touching&&performance.now()-stirred>=220||performance.now()-from>=(behind?60000:8000)) break;
            await new Promise(done=>setTimeout(done,40));
        }
        await pause();
    }
    const spent=()=>performance.now()-since>(still()?40:hurried?11:4);
    async function rows(count,work) {
        for(let i=0;i<count;i++) {
            if(spent()) await pause();
            work(i);
        }
    }
    const hurry=on=>{hurried=on;};
    // Keep setup separate from play. Warm the next chapter once, without
    // advancing its clock. Only exposed pixels can start the frame loop.
    function observe(element,show,warm,margin=530) {
        let hot=false,warmed=!warm,near=false,visible=false,playing=false;
        margin=Math.min(innerHeight,Math.max(margin,innerHeight*.65));
        if(window.polarisTake?.wanted&&element.closest?.('#band')) margin=3.4*innerHeight;
        const job=()=>{
            // The visitor can pass a whole chapter while this job is queued.
            if((!visible&&!near)||document.hidden||document.documentElement.classList.contains('menu-open')) {
                hot=false;
                return;
            }
            warmed=true;
            warm();
            sync();
        };
        const begin=first=>{hot=true;quietly(job,first);};
        function sync() {
            const obscured=document.documentElement.classList.contains('menu-open');
            const canPlay=visible&&!document.hidden&&!obscured&&!element.closest?.('.unseen');
            if((canPlay||near)&&!hot&&!document.hidden&&!obscured&&warm) begin(canPlay);
            else if(canPlay&&hot&&!warmed) hasten(job);
            const play=canPlay&&warmed;
            if(playing!==play)show(playing=play);
        }
        if('IntersectionObserver' in window) {
            if(warm) {
                const next=new IntersectionObserver(entries=>{
                    near=entries[entries.length-1].isIntersecting;
                    if(warmed)next.disconnect();
                    sync();
                },{rootMargin:margin+'px 0px'});
                next.observe(element);
            }
            new IntersectionObserver(entries=>{
                const last=entries[entries.length-1];
                visible=last.isIntersecting&&last.intersectionRatio>0;
                sync();
            },{threshold:[0,.000001]}).observe(element);
        } else {
            const measure=()=>{
                const box=element.getBoundingClientRect();
                visible=box.bottom>0&&box.top<innerHeight;
                near=box.bottom>-margin&&box.top<innerHeight+margin;
                sync();
            };
            addEventListener('scroll',measure,{passive:true});
            addEventListener('resize',measure);
            measure();
        }
        document.addEventListener('visibilitychange',sync);
        document.addEventListener('plr-menu',sync);
        document.addEventListener('plr-unseen',sync);
    }
    // A canvas and its samples take several times the memory of the picture
    // they show. A scene that is more than a window away gives them back.
    // It keeps its shaders and shapes, and draws again when it is called on.
    // To make them anew costs a stall on the way back, so a computer keeps them a good while. A phone has no room for that.
    const roomy=matchMedia('(any-hover:hover) and (any-pointer:fine)');
    function leave(places,rest) {
        if(!('IntersectionObserver' in window)) return ()=>{};
        const close=new Set();
        let wait=0;
        const watch=new IntersectionObserver(entries=>{
            for(const {target,isIntersecting} of entries) {
                if(isIntersecting) close.add(target);
                else close.delete(target);
            }
            clearTimeout(wait);
            const go=()=>{ if(settled()) rest(); else wait=setTimeout(go,1500); };
            if(!close.size) wait=setTimeout(go,roomy.matches?45000:1300);
        },{rootMargin:'70% 0px'});
        for(const place of places) watch.observe(place);
        return ()=>{ clearTimeout(wait);watch.disconnect(); };
    }
    // Where the visitor is decides what lies in the chip's memory. The surface a scene is drawn on takes many times the room of
    // its pictures, and only one or two scenes are ever in sight. Programs and pictures stay; the surfaces are given back two
    // and a half windows away, and only while the page lies still: whoever turns round at once finds everything as it was.
    // On the way towards a scene its surface is there again before it is seen, the sooner the faster the visitor comes.
    // distance: how many windows away the scene is; give, take: what gives its surface back and what makes it anew. One at a time.
    const kept=[],FAR=2.4,NEAR=1.5,AHEAD=1.3;
    let strolling=0,strolled=0;
    // there: whether it lies in the memory now, undefined while that is not for us to say. A phone has less room: there both lines are
    // closer, and `leave` above still lets go of a scene a moment after it was passed. ahead: how many seconds before the visitor it has to be back.
    // A phone is known by its screen: small, and touched or short even the long way. Somebody may have joined a mouse to it, and then it still has a phone's
    // memory. A laptop whose screen is low is none: it has neither a thumb nor a phone's shape.
    const glass=window.screen,phone=!!glass&&Math.min(glass.width,glass.height)<700&&(Math.max(glass.width,glass.height)<1000||matchMedia('(pointer: coarse)').matches),slim=()=>phone||!roomy.matches;
    // A phone's pictures are small enough to lie in its memory all at once. So nothing is taken away there while the visitor moves, and hardly anything after:
    // what is thrown away at every turn is made again at the next one, and a phone frees memory later than a page asks for it.
    const STILL=5000,settled=()=>!phone||performance.now()-stirred>STILL&&!touching,resting=()=>performance.now()-stirred>420&&!touching;
    // How fast the visitor goes, in windows a second. Whoever swipes through several rooms at once sees none of them: nothing
    // is built then, and what lies behind is put away on the way and not only when the page rests.
    let rush=0,rushed=0,was=0;
    addEventListener('scroll',()=>{
        const now=performance.now(),past=now-rushed;
        if(past<12) return;
        const at=window.polarisView,y=at?at.y:window.scrollY||0,speed=past<200?Math.abs(y-was)/((at?at.h:window.innerHeight)||1)/past*1000:0;
        rush=past<200?rush+(speed-rush)*.4:speed;
        was=y;
        rushed=now;
    },{passive:true});
    const pace=()=>performance.now()-rushed<130?rush:0;
    const hasty=()=>performance.now()-rushed<130&&rush>(slim()?2.6:5);
    function reside(canvas,{distance,give,take,near,far,there,ahead=AHEAD}) {
        kept.push({canvas,distance:distance||(()=>away({canvas})),give,take,ahead,there:there||(()=>canvas.width>1),
            near:far?near:slim()?.65:near||NEAR,far:far||(slim()?1.3:FAR),before:NaN,since:performance.now()});
        if(!strolling) strolling=setTimeout(stroll,900);
    }
    function stroll() {
        strolling=0;
        if(document.hidden) return;
        const now=performance.now(),dt=Math.max(.03,(now-strolled)/1000),calm=now-stirred>420&&!touching;
        strolled=now;
        const thin=slim(),wild=hasty();
        let more=!calm,done=false;
        for(const one of kept) {
            const d=one.distance(),there=one.there(),coming=dt<1?(one.before-d)/dt:0;
            if(!(d>=0)||there===undefined) continue;
            one.before=d;
            if(done) { more=true; continue; }
            if(!there&&(d<one.near||coming>.25&&d/coming<one.ahead)) {if(wild) {more=true;continue;} one.since=now;one.take();done=true;}
            else if(there&&d>one.far) {
                if(phone?settled()||d>one.far+4&&now-one.since>2500:calm&&now-one.since>(thin?500:1200)||d>one.far+(thin?.6:2.6)&&now-one.since>300) {one.since=now;one.give();done=true;}
                else more=true;
            }
        }
        if(!done&&!phone&&lend(now,thin||calm?0:2.5)) done=true;
        if(more||done) strolling=setTimeout(stroll,done?70:calm?400:110);
    }
    addEventListener('scroll',()=>{if(kept.length&&!strolling) strolling=setTimeout(stroll,60);},{passive:true});
    document.addEventListener('visibilitychange',()=>{if(kept.length&&!document.hidden&&!strolling) strolling=setTimeout(stroll,300);});
    // A browser keeps sixteen contexts for all pages of a site together, and eight on Android. When one more
    // is wanted it takes away the one that has rested the longest, which can be the very next scene, and does
    // not bring it back by itself. So the scene that is furthest from the visitor gives its own up before that,
    // and a scene that is near again asks for one.
    const stages=[],most=/Android/.test(navigator.userAgent)?8:16;
    let missing=false,looking=0;
    // How many windows away the visitor is. Of the scenes that are fixed to the window passage.js knows it.
    function away({canvas}) {
        const known=window.polarisPassage?.away?.(canvas);
        if(known!==undefined) return known;
        const box=(canvas.parentElement||canvas).getBoundingClientRect();
        return Math.max(0,box.top-innerHeight,-box.bottom)/innerHeight;
    }
    // A phone keeps the scene the visitor is in, the one before and the one after; a computer a few more on either side, and it lets go
    // only while the page rests. Everything else gives up all it has on the chip,
    // pictures, shapes and programs, the way the browser would take it, and is made anew two windows before it is seen again (four on a computer).
    const gone=()=>slim()?3:6.2,back=()=>slim()?2.1:4.4,far_=one=>{const own=kept.filter(k=>k.canvas===one.canvas).map(k=>k.distance()).filter(d=>d>=0);return own.length?Math.min(...own):away(one);};
    // The same for a scene that only says where its surface belongs. 0: nobody knows, or it is here.
    const distant=canvas=>{const own=kept.filter(k=>k.canvas===canvas).map(k=>k.distance()).filter(d=>d>=0);return own.length?Math.min(...own):0;};
    // more: how much farther a scene has to be while a computer's page is moving.
    function lend(now,more=0) {
        if(window.polarisPassage?.busy?.()) return false;
        for(const one of stages) {
            const work=making.get(one.gl);
            // The cards and the dust on the name hold next to nothing while they rest. To make them anew would cost more than it saves.
            if(/specimen|laminate|foot-dust/.test(one.canvas.id+one.canvas.className)) continue;
            if(one.lent||!one.lever||one.gl.isContextLost()||now-one.made<2500||!work||work.n||now-work.at<1500||!(far_(one)>gone()+more)) continue;
            one.lent=true;
            one.lever.loseContext();
            return true;
        }
        return false;
    }
    function giveWay(canvas) {
        const live=stages.filter(one=>one.canvas!==canvas&&!one.gl.isContextLost());
        if(live.length<most) return;
        const [far,last]=live.map(one=>[away(one),one]).sort((a,b)=>b[0]-a[0])[0];
        if(far>away({canvas})+.5) last.lever?.loseContext();
    }
    function context(canvas,options,again,kind='webgl') {
        if(!stages.some(one=>one.canvas===canvas)) giveWay(canvas);
        const gl=canvas.getContext(kind,options);
        if(!gl||stages.some(one=>one.canvas===canvas)) return gl;
        const lever=gl.getExtension('WEBGL_lose_context');
        const one={canvas,gl,again,lever,since:-1e4,tries:0,made:performance.now(),lent:false};
        stages.push(one);
        // Asked now, before there is anything to wait for. The answer is kept by the browser.
        const early=()=>{ if(gl.texStorage2D) gl.getExtension('EXT_color_buffer_float');slant(gl); };
        early();
        canvas.addEventListener('webglcontextlost',event=>{event.preventDefault();slants.delete(gl);missing=true;look();});
        canvas.addEventListener('webglcontextrestored',()=>{one.tries=0;one.lent=false;one.made=performance.now();early();});
        return gl;
    }
    function look() { if(!looking) looking=setTimeout(recall,160); }
    function recall() {
        looking=0;
        if(document.hidden) return;
        missing=false;
        const now=performance.now();
        for(const one of stages) {
            if(!one.gl.isContextLost()) continue;
            missing=true;
            const far=one.lent?far_(one):away(one);
            if(one.lent) { if(far>back()||now-one.since<400) continue; if(hasty()) { look(); continue; } }
            else if(far>1.2||now-one.since<3000||one.tries>3) continue;
            one.since=now;
            one.tries++;
            quietly(()=>{
                if(!one.gl.isContextLost()) return;
                giveWay(one.canvas);
                if(!one.again) return one.lever?.restoreContext();
                stages.splice(stages.indexOf(one),1);
                one.again();
            },far===0);
        }
    }
    addEventListener('scroll',()=>{if(missing)look();},{passive:true});
    document.addEventListener('visibilitychange',()=>{if(missing)look();});
    // For the final visible pass only. Preserve the midtones and let
    // polished details approach white gently. The grain stays fixed to
    // the display, below one code value, even when the light moves.
    const lightResponse=`
        vec3 finishLight(vec3 value) {
            vec3 c=max(value,vec3(0.));
            c+=.072*c*max(vec3(0.),1.-4.*c);
            vec3 top=max(vec3(0.),5.*(c-.8));
            c=min(c,vec3(.8))+.2*top*inversesqrt(1.+top*top);
            float grain=fract(52.982*fract(dot(gl_FragCoord.xy,vec2(.06711,.00584))))-.5;
            return c+(.88/255.)*grain*min(1.,32.*max(c.r,max(c.g,c.b)));
        }
    `;
    // The finish of the film: one last step for every picture that is drawn on this page, with the numbers of the walk
    // through the cathedral. At 0 it leaves no trace in a shader and touches no picture.
    const FILM={color:0,grain:0};
    const tenth=n=>n.toFixed(3), wide=()=>Math.max(1,innerWidth*Math.min(2,devicePixelRatio||1));
    const film=!FILM.color&&!FILM.grain?`
        #define filmLight(c) (c)
        #define filmOver(c) (c)
        #define filmEdge(uv,wide) 1.
    `:`
        uniform float filmReel;
        float filmStep(float a,float b,float x) { x=clamp((x-a)/(b-a),0.,1.); return x*x*(3.-2.*x); }
        float filmDust(vec2 p) { vec3 q=fract(p.xyx*.1031); q+=dot(q,q.yzx+33.33); return fract((q.x+q.y)*q.z); }
        float filmSilver(vec2 p) {
            vec2 i=floor(p)+filmReel*vec2(17.,59.),f=fract(p);
            f=f*f*(3.-2.*f);
            return mix(mix(filmDust(i),filmDust(i+vec2(1.,0.)),f.x),mix(filmDust(i+vec2(0.,1.)),filmDust(i+1.),f.x),f.y)*2.-1.;
        }
        vec3 filmLight(vec3 c) {
            float l=dot(c,vec3(.30,.55,.15));
            vec3 more=(c-.24)*c*(1.-c)*.42+vec3(-.0045,.0010,.0065)*(1.-filmStep(.03,.34,l))+vec3(.014,.003,-.013)*filmStep(.30,.85,l);
            float dust=filmSilver(gl_FragCoord.xy*${tenth(Math.min(1,1100/wide()))})*(.0070+.0110*filmStep(.02,.22,l)*(1.-filmStep(.45,.95,l)));
            // The night of the page itself stays as it is, or the edge of every picture would show against it.
            return c+filmStep(.032,.075,l)*(${tenth(FILM.color)}*more+${tenth(FILM.grain)}*dust);
        }
        // The lens loses a tenth of the light in the very corners. A wide window counts as 1.6 times its height.
        float filmEdge(vec2 uv,float wide) { vec2 way=(uv-.5)*vec2(min(1.6,wide),1.); float far=dot(way,way)/(.25*(min(1.6,wide)*min(1.6,wide)+1.)); return 1.-.10*${tenth(FILM.color)}*far*far; }
        vec4 filmOver(vec4 c) { return c.a>.004?vec4(filmLight(c.rgb/c.a)*c.a,c.a):c; }
    `;
    // Twenty-four times a second there is new grain, as long as the scene is being drawn.
    const reel=()=>Math.floor(performance.now()*.024)%4096;
    // The same light for a picture that is put together once and then only moved. The grain would move along, so it gets none.
    async function tint(canvas) {
        if(!FILM.color||!canvas?.width) return canvas;
        const ink=canvas.getContext('2d'),step=(a,b,x)=>{x=Math.max(0,Math.min(1,(x-a)/(b-a)));return x*x*(3-2*x);};
        const curve=Float32Array.from({length:256},(_,i)=>(i/255-.24)*(i/255)*(1-i/255)*.42*255), cold=curve.map((_,i)=>255*(1-step(.03,.34,i/255))), warm=curve.map((_,i)=>255*step(.30,.85,i/255)), own=curve.map((_,i)=>FILM.color*step(.032,.075,i/255));
        for(let top=0;top<canvas.height;top+=128) {
            await pause();
            const strip=ink.getImageData(0,top,canvas.width,Math.min(128,canvas.height-top)),d=strip.data;
            for(let i=0;i<d.length;i+=4) {
                if(!d[i+3]) continue;
                const r=d[i],g=d[i+1],b=d[i+2],l=Math.round(.30*r+.55*g+.15*b);
                d[i]=r+own[l]*(curve[r]-.0045*cold[l]+.014*warm[l]);
                d[i+1]=g+own[l]*(curve[g]+.0010*cold[l]+.003*warm[l]);
                d[i+2]=b+own[l]*(curve[b]+.0065*cold[l]-.013*warm[l]);
            }
            ink.putImageData(strip,0,top);
        }
        return canvas;
    }
    if(FILM.color) document.documentElement.classList.add('film');
    window.PolarisGL = { film, reel, tint, lightResponse, context, program, prepare, mesh, texture, strips, strain, crisp, soften, quad, photograph, arrive, pixels, vault, observe, leave, reside, slim, phone, settled, resting, distant, pace, hasty, quietly, share, pause, beat, lull, spent, rows, hurry };
})();
