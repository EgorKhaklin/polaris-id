// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Small WebGL 1 helpers shared by the nave, the card and the rooms. Each scene
// owns its context and keeps its static alternative until the first draw.
(() => {
    'use strict';
    // Decoding large maps on a worker thread keeps the burning wick and
    // the door swing moving while the next set is being prepared.
    async function photograph(src,signal) {
        if (typeof createImageBitmap==='function' && location.protocol!=='file:') {
            const response=await fetch(src,{signal});
            if(!response.ok) throw new Error('Cannot load '+src);
            const blob=await response.blob();
            try {
                return await createImageBitmap(blob,{premultiplyAlpha:'none'});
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
    function link(gl, vertex, fragment) {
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
    // The instruments are prepared while another WebGL context is on
    // screen. Do not block that shot waiting for a new shader to compile.
    async function prepare(gl, vertex, fragment, name) {
        const compiler=gl.getExtension('KHR_parallel_shader_compile');
        const object=link(gl,vertex,fragment);
        do {
            await new Promise(requestAnimationFrame);
        } while(compiler && !gl.isContextLost() &&
            !gl.getProgramParameter(object, compiler.COMPLETION_STATUS_KHR));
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
            const slant=gl.getExtension('EXT_texture_filter_anisotropic');
            if(slant) gl.texParameterf(gl.TEXTURE_2D,slant.TEXTURE_MAX_ANISOTROPY_EXT,Math.min(8,gl.getParameter(slant.MAX_TEXTURE_MAX_ANISOTROPY_EXT)));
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

    const quad = [[0,0],[1,0],[0,1],[0,1],[1,0],[1,1]];

    // Every scene draws at full resolution until the display starts to
    // miss frames. Then they all give up the same share of their pixels.
    // A lone hitch does not count: most frames of two samples in a row
    // have to be late. At the bottom, the best of several samples is held
    // against the best at full size. If nothing was bought (a busy
    // processor, or a browser holding the page at 30 frames a second to
    // save power), the pixels are returned and the question is closed.
    const grades=[1,.84,.7,.58,.48];
    let grade=0,held=false;
    let ticking=0,asked=0,at=0,time=0,count=0,slow=0,late=0,calm=0,skip=0;
    let best=Infinity,full=0,from=0,limit=0,rising=false,proved=false;
    function settle(next) {
        grade=next;
        skip=6;
        late=calm=0;
        best=Infinity;
    }
    function judge(mean,behind) {
        calm=mean<18.4?calm+1:0;
        late=behind?late+1:0;
        best=Math.min(best,mean);
        if(late>1&&grade<grades.length-1) {
            if(!full) {full=best;from=grade;}
            // A step back up that costs frames is not tried again.
            if(rising)limit=grade+1;
            const down=rising?1:mean>90?4:mean>42?2:1;
            rising=false;
            settle(Math.min(grades.length-1,grade+down));
        } else if(late>4&&!proved) {
            proved=best<full*.9;
            if(!proved) {held=true;settle(from);}
        } else if(calm>9&&grade>limit) {
            // Something else may have been busy. Ask for one step back.
            rising=true;
            settle(grade-1);
        }
    }
    // The clock counts every frame of the display while a scene is awake.
    // The scenes cannot time themselves: some draw at a lower rate on
    // purpose, and a long frame would look the same as a rest.
    function tick(now) {
        const step=at<0?0:now-at;
        at=now;
        if(held||document.hidden||performance.now()-asked>700+step) {
            ticking=0;
            return;
        }
        ticking=requestAnimationFrame(tick);
        if(step<=0||step>4000)time=count=slow=late=0;
        else if(skip)skip--;
        else {
            time+=step;
            count++;
            if(step>20.5)slow++;
            if(time>=420&&count>5||time>=900&&count>2) {
                judge(time/count,slow>count*.5);
                time=count=slow=0;
            }
        }
    }
    // Every scene asks before it draws, and they all use the same answer. A scene
    // that says how many pixels it has to a point at its best is never sent under
    // what the lines of the card can bear: 1.4 on a fine display, 1 on a plain one.
    function share(worth=0) {
        if(!held) {
            asked=performance.now();
            if(!ticking&&!document.hidden) {
                at=-1;
                time=count=slow=late=0;
                ticking=requestAnimationFrame(tick);
            }
        }
        const least=Math.max(1,Math.min(1.4,.7*devicePixelRatio));
        return worth?Math.max(grades[grade],Math.min(1,least/worth)):grades[grade];
    }
    // Building a scene (its context, shaders and textures) holds up the
    // page for a moment. Do it while the page lies still, one at a time,
    // never under a finger or in the middle of a scroll. The printed
    // version keeps the place until then.
    const queue=[];
    let stirred=0,touching=false,turn=0;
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
        if(since<150&&!overdue()||touching&&since<3000||page.contains('arriving')) {
            turn=setTimeout(next,Math.max(50,150-since));
            return;
        }
        const run=()=>{
            // The page may have moved while the browser found a moment.
            if(asked!==stirred&&!overdue()) return next();
            // A scene that cannot be built keeps its print. The rest go on.
            try { queue.shift()(); }
            catch(err) { console.warn('A scene keeps its print.',err); }
            turn=queue.length?setTimeout(next,180):0;
            if(!turn) plan(320);
        };
        if(window.requestIdleCallback) requestIdleCallback(run,{timeout:250});
        else run();
    }
    // What is further down is built while the visitor still looks at the first
    // picture, the nearest first. A quick scroll then finds everything ready.
    const ahead=[];
    let planned=0;
    function plan(ms) {
        clearTimeout(planned);
        planned=setTimeout(()=>{
            if(turn||document.hidden||!document.querySelector('.hero.shown')) return;
            let best=null,least=Infinity;
            for(const one of ahead) {
                if(one.begun()) continue;
                const way=Math.abs(one.element.getBoundingClientRect().top);
                if(way<least) {least=way;best=one;}
            }
            best?.begin();
        },ms);
    }
    document.addEventListener('plr-settled',()=>plan(1100));
    document.addEventListener('visibilitychange',()=>plan(1100));
    // Keep setup separate from play. Warm the next chapter once, without
    // advancing its clock. Only exposed pixels can start the frame loop.
    function observe(element,show,warm,margin=530) {
        let hot=false,warmed=!warm,near=false,visible=false,playing=false;
        margin=Math.max(margin,innerHeight*1.5);
        const job=()=>{warmed=true;warm();sync();};
        const begin=first=>{hot=true;quietly(job,first);};
        if(warm) ahead.push({element,begin,begun:()=>hot});
        function sync() {
            const obscured=document.documentElement.classList.contains('menu-open');
            const canPlay=visible&&!document.hidden&&!obscured;
            if((canPlay||near)&&!hot&&!document.hidden&&warm) begin(canPlay);
            else if(canPlay&&hot&&!warmed) hasten(job);
            const play=canPlay&&warmed;
            if(playing!==play)show(playing=play);
        }
        if('IntersectionObserver' in window) {
            if(warm) {
                const next=new IntersectionObserver(entries=>{
                    near=entries[entries.length-1].isIntersecting;
                    if(near)next.disconnect();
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
    }
    // A canvas and its samples take several times the memory of the picture
    // they show. A scene that is more than a window away gives them back.
    // It keeps its shaders and shapes, and draws again when it is called on.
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
            if(!close.size) wait=setTimeout(rest,1300);
        },{rootMargin:'70% 0px'});
        for(const place of places) watch.observe(place);
        return ()=>{ clearTimeout(wait);watch.disconnect(); };
    }
    // All pages of a site share sixteen contexts. When one more is wanted, the
    // browser takes away the one that has rested the longest, and it does not
    // bring it back by itself. A scene that is near again asks for its own.
    const stages=[];
    let missing=false,looking=0;
    function context(canvas,options,again) {
        const gl=canvas.getContext('webgl',options);
        if(!gl||stages.some(one=>one.canvas===canvas)) return gl;
        const lever=gl.getExtension('WEBGL_lose_context');
        const one={canvas,gl,again,lever,since:-1e4,tries:0};
        stages.push(one);
        canvas.addEventListener('webglcontextlost',()=>{missing=true;look();});
        canvas.addEventListener('webglcontextrestored',()=>{one.tries=0;});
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
            const box=(one.canvas.parentElement||one.canvas).getBoundingClientRect();
            if(box.top>innerHeight*2||box.bottom<-innerHeight||now-one.since<3000||one.tries>3) continue;
            one.since=now;
            one.tries++;
            quietly(()=>{
                if(!one.gl.isContextLost()) return;
                if(!one.again) return one.lever?.restoreContext();
                stages.splice(stages.indexOf(one),1);
                one.again();
            },box.top<innerHeight&&box.bottom>0);
        }
    }
    addEventListener('scroll',()=>{if(missing)look();},{passive:true});
    document.addEventListener('visibilitychange',()=>{if(missing)look();});
    window.PolarisGL = { context, program, prepare, mesh, texture, quad, photograph, pixels, vault, observe, leave, quietly, share };
})();
