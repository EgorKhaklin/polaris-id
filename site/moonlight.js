// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The depth pass uses the same skinned joints and cloth buffers as the
// camera. World units are centimetres. Fix the projection to the paving
// stones to prevent the shadow crawling as the camera climbs the steps.
(() => {
    'use strict';
    // Recover the ray from the same yaw and elevation as the
    // disc on the sky dome. Screen coordinates increase downwards.
    const [azimuth,altitude]=window.polarisFlight.moon;
    const ray=[-Math.sin(azimuth)/Math.tan(altitude),-1,Math.cos(azimuth)/Math.tan(altitude)];
    const coordinates=`
        const vec3 moonRay=vec3(${ray.map(n=>n.toFixed(9)).join(',')});
        vec2 lightPlane(vec3 p) {
            return (p.xz-(165.-p.y)*moonRay.xz+vec2(768.,328.))/1536.;
        }
    `;
    const caster=coordinates+`
        vec4 moonView(vec3 p) {
            return vec4(lightPlane(p)*2.-1.,(p.y-80.)/120.,1.);
        }
    `;
    // 8-bit colour is available even without the depth-texture extension.
    // Store the two parts separately for submillimetre comparisons.
    const depth=`
        precision highp float;
        void main() {
            float h=(1.-gl_FragCoord.z)*255.;
            gl_FragColor=vec4(floor(h)/255.,fract(h),0.,1.);
        }
    `;
    const receive=coordinates+`
        uniform sampler2D moonDepth;
        float heightAt(vec2 uv) {
            return dot(texture2D(moonDepth,uv).rg,vec2(240.,240./255.));
        }
        float skyVisibility(vec3 p,float bias) {
            vec2 uv=lightPlane(p);
            float edge=min(min(uv.x,uv.y),1.-max(uv.x,uv.y));
            if(edge<.008) return 1.;
            float floorZ=200.-p.y+bias;
            // Search around the receiver for a blocker. Broaden the
            // penumbra with its distance above the receiving surface.
            vec2 d=vec2(.00136,.00052);
            vec2 e=vec2(-d.y,d.x);
            float gap=max(max(heightAt(uv+d),heightAt(uv-d)),max(heightAt(uv+e),heightAt(uv-e)))-floorZ;
            float radius=.00091+.000028*moonLux.y*clamp(gap,0.,155.);
            vec2 tap=vec2(.37,-.23);
            float cover=0.;
            for(int i=0;i<12;i++) {
                float h=heightAt(uv+radius*tap);
                cover+=smoothstep(-.51,.91,h-floorZ);
                tap=mat2(-.8094,.7419,-.7419,-.8094)*tap;
            }
            return 1.-cover*smoothstep(.008,.104,edge)/12.;
        }
    `;
    function create(gl,projection,skin,signal) {
        const {program}=window.PolarisGL;
        const set=program(gl,projection+caster+'\n#define project moonView\n'+skin,depth,'Moonlit courtyard');
        const cloth=program(gl,caster+`
            attribute vec3 position;
            uniform vec4 traveller;
            void main() { gl_Position=moonView(traveller.xyz+position); }
        `,depth,'Moonlit fabric');
        const position=gl.getAttribLocation(cloth.object,'position');
        const fields=['vertex','normal','material'].map(a=>gl.getAttribLocation(set.object,a));
        const size=Math.min(gl.getParameter(gl.MAX_RENDERBUFFER_SIZE),gl.drawingBufferWidth>1700?1536:1024);
        const map=gl.createTexture(),target=gl.createFramebuffer(),buffer=gl.createRenderbuffer();
        gl.activeTexture(gl.TEXTURE5);
        gl.bindTexture(gl.TEXTURE_2D,map);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,size,size,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
        for(const key of [gl.TEXTURE_MIN_FILTER,gl.TEXTURE_MAG_FILTER]) {
            gl.texParameteri(gl.TEXTURE_2D,key,gl.NEAREST);
        }
        for(const edge of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) {
            gl.texParameteri(gl.TEXTURE_2D,edge,gl.CLAMP_TO_EDGE);
        }
        gl.bindFramebuffer(gl.FRAMEBUFFER,target);
        gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,map,0);
        gl.bindRenderbuffer(gl.RENDERBUFFER,buffer);
        gl.renderbufferStorage(gl.RENDERBUFFER,gl.DEPTH_COMPONENT16,size,size);
        gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.DEPTH_ATTACHMENT,gl.RENDERBUFFER,buffer);
        const complete=gl.checkFramebufferStatus(gl.FRAMEBUFFER)===gl.FRAMEBUFFER_COMPLETE;
        gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        gl.bindRenderbuffer(gl.RENDERBUFFER,null);
        signal.addEventListener('abort',()=>{
            gl.deleteFramebuffer(target);
            gl.deleteRenderbuffer(buffer);
            gl.deleteTexture(map);
            gl.deleteProgram(cloth.object);
            gl.deleteProgram(set.object);
        },{once:true});
        let fixed=false,lastTrees=-1;
        // The dark needle clusters mostly fall outside the usable ground.
        // Keep only the boughs whose projections reach the snowfield.
        const shadowBox=(x,y,z,rx,ry,rz)=>{
            const cx=x-ray[0]*(165-y),cz=z-ray[2]*(165-y);
            return Math.abs(cx)<768+rx-ray[0]*ry && cz+rz+ray[2]*ry> -328 && cz-rz-ray[2]*ry<1208;
        };
        return {
            cast(view,geometry,dress,use,trees) {
                const moving=view.gait[2]>.5;
                if(!complete || (fixed&&!moving&&(!trees||view.t-lastTrees<.048))) return;
                gl.bindFramebuffer(gl.FRAMEBUFFER,target);
                gl.viewport(0,0,size,size);
                gl.disable(gl.DITHER);
                gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
                use(set);
                gl.uniform4fv(set.u.boots,view.feet);
                gl.uniform3fv(set.u.step,view.gait);
                geometry.draw(fields);
                fixed=!view.gait[2];
                if(!fixed) {
                    gl.useProgram(cloth.object);
                    gl.uniform4fv(cloth.u.traveller,view.body);
                    for(const panel of dress) panel.cast(position);
                }
                if(trees) {
                    use(trees);
                    trees.draw(view.t,shadowBox,true);
                    lastTrees=view.t;
                }
                gl.enable(gl.DITHER);
                gl.bindFramebuffer(gl.FRAMEBUFFER,null);
            },
            bind(u,unit) {
                gl.activeTexture(gl.TEXTURE0+unit);
                gl.bindTexture(gl.TEXTURE_2D,map);
                gl.uniform1i(u.moonDepth,unit);
            }
        };
    }
    window.polarisMoonlight={create,receive,caster,ray};
})();
