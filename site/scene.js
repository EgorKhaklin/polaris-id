// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Small WebGL 1 helpers shared by the courtyard, nave and card. Each scene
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
    // The three optical instruments look up into the same ceiling.
    // Decode it once. Each GL context still owns a separate GPU texture.
    let ceiling;
    function vault() {
        if (!ceiling) {
            const roof=new Image();
            roof.decoding='async';
            roof.src='cathedral/ribs.webp';
            ceiling=roof.decode().then(()=>roof).catch(error=>{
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

    function texture(gl, image, slot, repeat = false) {
        const tex = gl.createTexture();
        gl.activeTexture(gl.TEXTURE0 + slot);
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, repeat ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR);
        for (const edge of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) {
            gl.texParameteri(gl.TEXTURE_2D, edge, repeat ? gl.REPEAT : gl.CLAMP_TO_EDGE);
        }
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,image);
        image.close?.();
        if (repeat) gl.generateMipmap(gl.TEXTURE_2D);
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
    // Keep setup separate from play. Warm the next chapter once, without
    // advancing its clock. Only exposed pixels can start the frame loop.
    function observe(element,show,warm,margin=530) {
        let hot=false,near=false,visible=false,playing=false;
        function sync() {
            const obscured=document.documentElement.classList.contains('menu-open');
            const canPlay=visible&&!document.hidden&&!obscured;
            if((canPlay||near)&&!hot&&!document.hidden&&warm) {
                hot=true;
                warm();
            }
            if(playing!==canPlay)show(playing=canPlay);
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
    window.PolarisGL = { program, prepare, mesh, texture, quad, photograph, vault, observe };
})();
