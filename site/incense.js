// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Incense behind the pointer. A small fluid on the graphics processor: the
// nib stirs the air and leaves warm smoke, which curls, rises and thins as
// it cools. The air is solved on a coarse grid and only the smoke is fine.
// It runs while there is smoke to see, for a mouse or a pen, and never
// during a shot or in reduced motion.
(() => {
    'use strict';
    const fine=matchMedia('(any-pointer: fine) and (prefers-reduced-motion: no-preference)');
    const root=document.documentElement;
    const cover=document.querySelector('.approach');
    const hero=document.querySelector('.hero');
    const footer=document.querySelector('.foot');
    const LIFE=3.7;
    let screen,kit,building=false,frame=0,last=0,lit=0,phase=0;
    let width,height,nib=null;
    const path=[];
    function allowed() {
        return fine.matches&&!document.hidden&&!hero?.classList.contains('performing')&&
            !root.classList.contains('dusting')&&
            (!hero||root.classList.contains('doors-gone')||root.classList.contains('pre-skip')||
             (cover?.classList.contains('invited')&&!cover.classList.contains('walking')));
    }
    const vertex=`#version 300 es
        out vec2 uv;
        void main() {
            uv=vec2(gl_VertexID&1,gl_VertexID>>1)*2.;
            gl_Position=vec4(uv*2.-1.,0.,1.);
        }
    `;
    const fragment=`#version 300 es
        precision highp float;
        uniform int step;
        uniform sampler2D field, wind, smoke;
        uniform vec2 size, cell;       // the window, and one cell of the air, in pixels
        uniform vec2 fade;
        uniform vec4 stroke, ink;
        uniform float dt, time;
        in vec2 uv;
        out vec4 o;
        vec2 air(float x,float y) { return texture(wind,uv+vec2(x,y)*cell/size).xy; }
        float at(float x,float y) { return texture(field,uv+vec2(x,y)*cell/size).x; }
        void main() {
            if(step==0) {
                // Carry a field along with the air.
                vec2 from=uv-dt*texture(wind,uv).xy/size;
                o=texture(field,from)*vec4(exp(-dt*fade),1.,1.);
            } else if(step==1) {
                // One stroke of the nib.
                vec2 p=uv*size-stroke.xy,line=stroke.zw-stroke.xy;
                p-=line*clamp(dot(p,line)/max(dot(line,line),.001),0.,1.);
                o=vec4(ink.xy*exp(-dot(p,p)/(ink.z*ink.z)),0.,0.);
            } else if(step==2) {
                o=vec4(.5*((air(1.,0.).y-air(-1.,0.).y)/cell.x-(air(0.,1.).x-air(0.,-1.).x)/cell.y));
            } else if(step==3) {
                // Keep the small eddies turning, and let warm smoke rise.
                float spin=at(0.,0.);
                vec2 slope=vec2(abs(at(1.,0.))-abs(at(-1.,0.)),abs(at(0.,1.))-abs(at(0.,-1.)));
                slope/=length(slope)+.0001;
                vec2 s=texture(smoke,uv).xy;
                vec2 p=uv*size;
                vec2 drift=vec2(sin(p.y*.019+time*.83)+.6*sin(p.y*.047-time*1.31),.5*cos(p.x*.023-time*.71));
                vec2 v=air(0.,0.)+dt*(cell.x*5.2*spin*vec2(slope.y,-slope.x)+vec2(0.,64.*s.x+88.*s.y)+38.*drift*min(1.,s.x*1.6));
                o=vec4(clamp(v*exp(-dt*1.15),-1500.,1500.),0.,0.);
            } else if(step==4) {
                o=vec4(.5*((air(1.,0.).x-air(-1.,0.).x)/cell.x+(air(0.,1.).y-air(0.,-1.).y)/cell.y));
            } else if(step==5) {
                o=vec4(.25*(at(1.,0.)+at(-1.,0.)+at(0.,1.)+at(0.,-1.)-cell.x*cell.y*texture(smoke,uv).x));
            } else if(step==6) {
                o=vec4(air(0.,0.)-.5*vec2(at(1.,0.)-at(-1.,0.),at(0.,1.)-at(0.,-1.))/cell,0.,0.);
            } else {
                vec2 s=texture(smoke,uv).xy,d=1.6/size;
                vec2 slope=vec2(texture(smoke,uv+vec2(d.x,0.)).x-texture(smoke,uv-vec2(d.x,0.)).x,
                    texture(smoke,uv+vec2(0.,d.y)).x-texture(smoke,uv-vec2(0.,d.y)).x);
                float body=1.-exp(-1.35*s.x);
                float ember=clamp(1.5*s.y/(s.x+.03),0.,1.);
                float side=1.+.42*clamp(dot(slope,vec2(.7,-1.))*5.,-1.,1.);
                vec3 tint=mix(vec3(.47,.56,.7),vec3(1.,.69,.38),ember);
                float dither=fract(52.98*fract(dot(gl_FragCoord.xy,vec2(.0671,.00584))))-.5;
                vec3 color=tint*body*side*(.29+.13*ember);
                o=vec4(max(vec3(0.),color+dither*.0045*step_(body)),body*.13);
            }
        }
    `.replace('step_(body)','min(1.,body*30.)');
    async function build() {
        screen=document.createElement('canvas');
        screen.className='incense';
        screen.setAttribute('aria-hidden','true');
        screen.hidden=true;
        const gl=screen.getContext('webgl2',{alpha:true,antialias:false,depth:false,stencil:false,powerPreference:'low-power'});
        if(!gl||!gl.getExtension('EXT_color_buffer_float')&&!gl.getExtension('EXT_color_buffer_half_float')) return null;
        const compiler=gl.getExtension('KHR_parallel_shader_compile');
        const program=gl.createProgram();
        for(const [kind,text] of [[gl.VERTEX_SHADER,vertex],[gl.FRAGMENT_SHADER,fragment]]) {
            const shader=gl.createShader(kind);
            gl.shaderSource(shader,text);
            gl.compileShader(shader);
            gl.attachShader(program,shader);
        }
        gl.linkProgram(program);
        do await new Promise(requestAnimationFrame);
        while(compiler&&!gl.isContextLost()&&!gl.getProgramParameter(program,compiler.COMPLETION_STATUS_KHR));
        if(!gl.getProgramParameter(program,gl.LINK_STATUS)) return null;
        gl.useProgram(program);
        const u={};
        for(const name of ['step','field','wind','smoke','size','cell','fade','stroke','ink','dt','time']) u[name]=gl.getUniformLocation(program,name);
        gl.uniform1i(u.field,0);
        gl.uniform1i(u.wind,1);
        gl.uniform1i(u.smoke,2);
        gl.blendFunc(gl.ONE,gl.ONE);
        gl.bindVertexArray(gl.createVertexArray());
        screen.addEventListener('webglcontextlost',()=>{reset();kit=null;screen.remove();building=false;});
        document.body.append(screen);
        let sheets=[];
        function sheet(w,h,pair) {
            const make=()=>{
                const texture=gl.createTexture(),target=gl.createFramebuffer();
                gl.bindTexture(gl.TEXTURE_2D,texture);
                for(const [key,value] of [[gl.TEXTURE_MIN_FILTER,gl.LINEAR],[gl.TEXTURE_MAG_FILTER,gl.LINEAR],
                    [gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE],[gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D,key,value);
                gl.texImage2D(gl.TEXTURE_2D,0,gl.RG16F,w,h,0,gl.RG,gl.HALF_FLOAT,null);
                gl.bindFramebuffer(gl.FRAMEBUFFER,target);
                gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,texture,0);
                return {texture,target};
            };
            const one={w,h,front:make(),back:pair&&make()};
            sheets.push(one);
            return one;
        }
        let wind,smoke,press,notes;
        const self={
            size() {
                for(const one of sheets) for(const side of [one.front,one.back]) if(side) {
                    gl.deleteTexture(side.texture);
                    gl.deleteFramebuffer(side.target);
                }
                sheets=[];
                const grid=Math.max(8,Math.max(width,height)/176),soft=Math.max(1.5,Math.max(width,height)/1100);
                screen.width=Math.round(width/soft);
                screen.height=Math.round(height/soft);
                gl.activeTexture(gl.TEXTURE0);
                wind=sheet(Math.round(width/grid),Math.round(height/grid),true);
                press=sheet(wind.w,wind.h,true);
                notes=sheet(wind.w,wind.h);
                smoke=sheet(screen.width,screen.height,true);
                gl.uniform2f(u.size,width,height);
                gl.uniform2f(u.cell,width/wind.w,height/wind.h);
                self.clear();
            },
            clear() {
                gl.clearColor(0,0,0,0);
                for(const one of sheets) for(const side of [one.front,one.back]) if(side) {
                    gl.bindFramebuffer(gl.FRAMEBUFFER,side.target);
                    gl.clear(gl.COLOR_BUFFER_BIT);
                }
                gl.bindFramebuffer(gl.FRAMEBUFFER,null);
                gl.clear(gl.COLOR_BUFFER_BIT);
            },
            advance(dt,time,strokes) {
                function run(step,to,field,third) {
                    gl.uniform1i(u.step,step);
                    for(const [slot,one] of [[0,field],[1,wind],[2,third]]) {
                        gl.activeTexture(gl.TEXTURE0+slot);
                        gl.bindTexture(gl.TEXTURE_2D,one?one.front.texture:null);
                    }
                    const aim=to&&(to.back||to.front);
                    gl.bindFramebuffer(gl.FRAMEBUFFER,aim?aim.target:null);
                    gl.viewport(0,0,to?to.w:screen.width,to?to.h:screen.height);
                    gl.drawArrays(gl.TRIANGLES,0,3);
                    if(to?.back) [to.front,to.back]=[to.back,to.front];
                }
                function add(to,x,y,r) {
                    // Straight onto the current sheet.
                    gl.uniform4f(u.ink,x,y,r,0);
                    gl.uniform1i(u.step,1);
                    gl.bindFramebuffer(gl.FRAMEBUFFER,to.front.target);
                    gl.viewport(0,0,to.w,to.h);
                    gl.drawArrays(gl.TRIANGLES,0,3);
                }
                gl.uniform1f(u.dt,dt);
                gl.uniform1f(u.time,time);
                gl.uniform2f(u.fade,0,0);
                run(0,wind,wind);
                if(strokes.length) {
                    for(let slot=0;slot<3;slot++) {
                        gl.activeTexture(gl.TEXTURE0+slot);
                        gl.bindTexture(gl.TEXTURE_2D,null);
                    }
                    gl.enable(gl.BLEND);
                    for(const s of strokes) {
                        gl.uniform4f(u.stroke,s.x0,s.y0,s.x1,s.y1);
                        add(wind,s.vx,s.vy,17);
                        add(smoke,s.density,s.heat,s.radius);
                    }
                    gl.disable(gl.BLEND);
                }
                run(2,notes,null);
                run(3,wind,notes,smoke);
                run(4,notes,null);
                for(let i=0;i<12;i++) run(5,press,press,notes);
                run(6,wind,press);
                gl.uniform2f(u.fade,1.18,2.35);
                run(0,smoke,smoke);
                run(7,null,null,smoke);
            }
        };
        return self;
    }
    function reset() {
        cancelAnimationFrame(frame);
        frame=last=0;
        path.length=0;
        nib=null;
        if(screen&&!screen.hidden) {
            kit?.clear();
            screen.hidden=true;
        }
    }
    function measure() {
        if(width===innerWidth&&height===innerHeight) return;
        width=innerWidth;
        height=innerHeight;
        reset();
        kit?.size();
    }
    function trace(e) {
        if(e.pointerType==='touch') return;
        // Nothing new rises here, but smoke already in the air drifts out.
        if(!allowed()||footer?.contains(e.target)||e.target.closest?.('input,textarea')) {
            nib=null;
            return;
        }
        if(!kit) {
            if(!building) {
                building=true;
                build().then(made=>{
                    kit=made;
                    if(!kit) return;
                    width=0;
                    measure();
                }).catch(()=>{ /* The page does without smoke. */ });
            }
            return;
        }
        const moves=e.getCoalescedEvents?.() || [];
        for(const m of moves.length?moves:[e]) path.push([m.clientX,m.clientY,m.timeStamp]);
        if(!frame) frame=requestAnimationFrame(flow);
    }
    function strokes() {
        const list=[];
        // At most five strokes a frame, however many moves arrived.
        const every=Math.max(1,Math.ceil(path.length/5));
        for(let i=every-1;i<path.length+every-1;i+=every) {
            const [x,y,t]=path[Math.min(i,path.length-1)];
            const old=nib;
            nib={x,y,t};
            if(!old||t-old.t>160) continue;
            const dx=x-old.x,dy=old.y-y,length=Math.hypot(dx,dy);
            if(length<.8||length>420) continue;
            const pace=length/Math.max(4,t-old.t)*1000,speed=Math.min(1,pace/1500);
            phase+=length;
            // The wake sheds an eddy to one side, then to the other.
            const shed=Math.sin(phase*.043)*(26+130*speed)/length;
            const push=Math.min(720,pace*.3)/length;
            const amount=Math.min(1,length/7)*(.1+.3*speed);
            list.push({
                x0:old.x,y0:height-old.y,x1:x,y1:height-y,
                vx:dx*push-dy*shed,vy:dy*push+dx*shed,
                density:amount,heat:amount*(.55+.35*speed),radius:3.1+3.4*speed
            });
        }
        path.length=0;
        return list;
    }
    function flow(now) {
        frame=0;
        if(!kit||document.hidden) return reset();
        const fresh=strokes();
        if(fresh.length) {
            lit=now;
            screen.hidden=false;
        }
        if(screen.hidden||now-lit>LIFE*1000) {
            if(!screen.hidden) reset();
            return;
        }
        const dt=last?Math.min(.034,(now-last)*.001):1/60;
        last=now;
        kit.advance(dt,now*.001,fresh);
        frame=requestAnimationFrame(flow);
    }
    fine.addEventListener('change',reset);
    window.addEventListener('resize',measure);
    window.addEventListener('pointermove',trace,{passive:true});
    document.addEventListener('visibilitychange',reset);
})();
