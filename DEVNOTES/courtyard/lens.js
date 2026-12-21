// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Offline optical pass. Integrate rays through a finite pupil in linear
// light, including movement during the shutter interval. The foreground
// can uncover the background within a single exposure.
(() => {
    'use strict';
    const camera=document.createElement('canvas');
    const w=camera.width=innerWidth,h=camera.height=innerHeight;
    const gl=camera.getContext('webgl2',{alpha:false,depth:false,antialias:false,preserveDrawingBuffer:true});
    if (!gl || !gl.getExtension('EXT_color_buffer_float')) throw Error('The film needs a half-float render target');
    const exterior=document.querySelector('.exterior');
    const vs=`#version 300 es
    out vec2 uv;
    void main() {
        uv=vec2(float(gl_VertexID & 1),float(gl_VertexID >> 1))*2.;
        gl_Position=vec4(uv*2.-1.,0.,1.);
    }`;
    const fs=`#version 300 es
    precision highp float;
    in vec2 uv;
    out vec4 rgb;
    uniform sampler2D plate,church;
    uniform float weight,opening,entry;
    `;
    const {program}=window.PolarisGL;
    const stack=program(gl,vs,fs+`
    void main(){
        vec4 raw=texture(plate,uv);
        vec3 sum=raw.rgb;
        if(raw.a<.9999 && entry>.5) {
            vec3 hall=texture(church,uv).rgb;
            float shade=.026+.11*smoothstep(.61,1.,1.-uv.y)+.088*smoothstep(.71,1.,uv.y);
            hall=mix(hall,vec3(.02,.021,.028),shade);
            vec2 q=(uv-vec2(.5,.42))/vec2(.09+.66*opening,.65);
            float d=length(q);
            vec4 smoke=mix(vec4(1.,.718,.392,.46),vec4(.282,.137,.035,.333),smoothstep(0.,.38,d));
            smoke=mix(smoke,vec4(.024,.012,.004,.957),smoothstep(.38,.90,d));
            hall=mix(hall,smoke.rgb,smoke.a*(1.-opening));
            sum+=(1.-raw.a)*hall;
        }
        // The individual cameras draw into display-referred UNORM
        // buffers. Collect the shutter interval in scene-linear light.
        vec3 linear=mix(sum/12.92,pow((sum+.055)/1.055,vec3(2.4)),step(.04045,sum));
        rgb=vec4(linear*weight,weight);
    }`,'Exposure');
    const print=program(gl,vs,fs+`
    vec3 scatter(float lod){
        vec3 c=textureLod(plate,uv,lod).rgb;
        return c*smoothstep(.013,.21,c.r+.31*c.b);
    }
    vec3 displayLight(vec3 c) {
        c=max(vec3(0.),c);
        return mix(12.92*c,1.055*pow(c,vec3(1./2.4))-.055,step(.0031308,c));
    }
    void main(){
        vec2 scale=vec2(textureSize(plate,0));
        vec2 field=2.*(uv-.5)*scale/length(scale);
        float r2=dot(field,field);
        // At the edge of the image a sagittal ray diverges slightly
        // from the chief ray. Integrate across less than one photosite.
        vec2 ray=(uv-.5)*r2*.00061;
        vec3 energy=textureLod(plate,uv,0.).rgb;
        vec3 side=textureLod(plate,uv+ray,0.).rgb+textureLod(plate,uv-ray,0.).rgb;
        energy+=weight*.111*(side-2.*energy);
        // A wide, weak veiling flare and a shorter red-gold halo in the
        // brightest glass and candle cores. Keep the shadow floor clean.
        vec3 air=scatter(3.)*.053+scatter(4.4)*.078+scatter(6.)*.127;
        vec3 red=scatter(2.1)*vec3(.052,.016,.005);
        float falloff=1./(1.+.103*r2);
        energy+=weight*(red+air*vec3(1.,.894,.79));
        energy*=mix(1.,falloff*falloff*opening,weight);
        // Compress the brightest two thirds of a stop, retaining colour
        // in the flame, definition in the snow and separation in the coat.
        float peak=max(energy.r,max(energy.g,energy.b));
        float high=max(0.,peak-.666);
        float limit=.666+.334*(1.-exp(-high/.334));
        if(peak>.666) energy*=mix(1.,limit/peak,weight);
        // A small lens MTF roll-off at the edge of frame. Transfer a
        // fraction of mid-grey into the shadows and keep the toe deep.
        energy=mix(energy,textureLod(plate,uv,1.07).rgb,weight*(.018+.128*r2));
        float grey=dot(energy,vec3(.2126,.7152,.0722));
        energy*=1.+weight*(.086*smoothstep(.005,.042,grey)-.073*(1.-smoothstep(.001,.012,grey)));
        vec3 c=displayLight(energy);
        vec3 detail=textureLod(plate,uv,0.).rgb-textureLod(plate,uv,1.).rgb;
        c+=clamp(detail/(.18+1.9*c),-.032,.032)*.172*weight;
        // Fine stationary dither avoids contouring in long sky gradients
        // without making interframe compression chase evolving grain.
        float dither=fract(52.982*fract(dot(gl_FragCoord.xy,vec2(.06711056,.00583715))));
        rgb=vec4(c+weight*(dither-.5)/255.,1.);
    }`,'Print');
    function surface(slot,float=false){
        gl.activeTexture(gl.TEXTURE0+slot);
        const tex=gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D,tex);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,float?gl.LINEAR_MIPMAP_LINEAR:gl.LINEAR);
        gl.texStorage2D(gl.TEXTURE_2D,float?Math.floor(Math.log2(Math.max(w,h)))+1:1,float?gl.RGBA16F:gl.RGBA8,w,h);
        return tex;
    }
    surface(0);surface(1);
    const negative=surface(2,true);
    const target=gl.createFramebuffer();
    gl.bindFramebuffer(gl.FRAMEBUFFER,target);
    gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,negative,0);
    if(gl.checkFramebufferStatus(gl.FRAMEBUFFER)!==gl.FRAMEBUFFER_COMPLETE) throw Error('Exposure target unavailable');
    gl.viewport(0,0,w,h);
    gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,true);
    gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,true);
    gl.blendFunc(gl.ONE,gl.ONE);
    gl.useProgram(stack.object);
    gl.uniform1i(stack.u.church,1);
    gl.uniform1i(stack.u.plate,0);
    gl.useProgram(print.object);
    gl.uniform1i(print.u.plate,2);
    const ease=x=>(x<=0?0:x>=1?1:x*x*(3-2*x));
    function ray(v,j,n,s) {
        if(n===1) return;
        const c=Math.cos(v.pan),d=Math.cos(v.tilt);
        const p=Math.sin(v.pan),q=Math.sin(v.tilt);
        // Distance normal to the film, including the pan around the
        // right shoulder and the pitch down to the hands. Pull focus
        // continuously in reciprocal centimetres through the door gap.
        const plane=(x,y,z)=>(z-v.eye[2])*c*d-(x-v.eye[0])*p*d-(y-v.eye[1])*q;
        const shoulder=ease((s-.094)/.96)*(1-ease((s-3.17)/.99));
        const press=ease((s-4.44)/.53)*(1-ease((s-5.56)/.39));
        const figure=Math.max(119,plane(v.body[0],v.body[1]-151,v.body[2]-11));
        const turn=window.polarisHinges(v.cue);
        const hand=108*Math.sin(.5*(turn[0]+turn[1]));
        const oak=Math.max(57,plane(0,-18,929+hand-3*press));
        const pull=ease((s-5.57)/.72);
        const focus=((1-shoulder)/oak+shoulder/figure)*(1-pull)+pull/2400;
        // Nine curved iris blades. Scramble pupil radius independently
        // of shutter time so moving silhouettes do not acquire a tail.
        const iris=(.205+.591*shoulder+.115*press)*(1-ease((s-5.74)/.68));
        const a=j*2.39996323;
        const rim=.56+.44*Math.cos(Math.PI/9)/Math.cos((a+Math.PI/9)%(2*Math.PI/9)-Math.PI/9);
        // Scramble dimensions without using a fixed integer stride.
        // Composite sample counts such as four must visit the full iris.
        const z=j-(n-1)*.5;
        const sample=k=>(.5+z*k)-Math.floor(.5+z*k);
        const radius=iris*rim*Math.sqrt(sample(.4384471872));
        const x=radius*Math.cos(a),y=radius*Math.sin(a);
        v.eye[0]+=x*c-y*p*q; v.eye[1]+=y*d; v.eye[2]+=x*p+y*c*q;
        const k=v.focal*focus;
        v.x+=k*(x-v.roll*y)+sample(.7548776662)-.5;
        v.y+=k*(y+v.roll*x)+sample(.569840291)-.5;
    }
    // The invitation cut follows the moon into the rose window.
    // Locate the rose in each camera gate, then move the actual sky
    // camera so the two centres and angular radii agree at the dissolve.
    function lunarMatch(v,register,t) {
        const f=window.polarisFlight;
        const sight={...v,eye:v.eye.slice(),roll:0};
        register(sight,t+10.34);
        const [ex,ey,ez]=sight.eye;
        const {sin,cos,tan}=Math;
        const x=-ex,y=-2368.4-ey,z=939.8-ez;
        const forward=z*cos(sight.pan)-x*sin(sight.pan);
        const right=x*cos(sight.pan)+z*sin(sight.pan);
        const down=cos(sight.tilt)*y+sin(sight.tilt)*forward;
        const distance=cos(sight.tilt)*forward-sin(sight.tilt)*y;
        const scale=sight.focal/distance;
        const drift=1-ease((t-.37)/2.39);
        v.focal=477.8*scale/tan(1/21.226)*(1+.111*drift);
        v.pan=f.moon[0];
        v.tilt=f.moon[1];
        v.x=sight.x+scale*(right-down*sight.roll)-.047*v.width*drift;
        v.y=sight.y+scale*(down+right*sight.roll)+.021*v.height*drift;
        v.exposure=t;
        v.roll=sight.roll;
        v.eye=sight.eye;
    }
    window.expose=async({i,shot,fps,samples,quality})=>{
        if(window.primeWest && shot==='walk' && i/fps>=5.05 && i/fps<=window.polarisStride.lead+6.48)
            await window.primeWest(i/fps);
        gl.useProgram(stack.object);
        gl.bindFramebuffer(gl.FRAMEBUFFER,target);
        gl.clear(gl.COLOR_BUFFER_BIT);
        gl.enable(gl.BLEND);
        gl.uniform1f(stack.u.weight,1/samples);
        for(let j=0;j<samples;j++){
            const elapsed=Math.max(0,(i+((j+.5)/samples-.5)*.51)/fps);
            const walk=shot==='walk';
            const s=walk?Math.max(0,elapsed-window.polarisStride.lead):0;
            const age=walk?null:3.12+elapsed;
            const t=walk?2.21+elapsed:age+.69;
            const ms=s*1000;
            const v=window.negative(ms,t,age,elapsed,(v,register)=>{
                if(walk) register(v,elapsed);
                else lunarMatch(v,register,elapsed);
                ray(v,j,samples,s);
            });
            const inside=s>=5.2;
            if(inside){
                window.inside(t*1000,ms-5200,v);
                gl.activeTexture(gl.TEXTURE1);
                gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,gl.RGBA,gl.UNSIGNED_BYTE,document.querySelector('.candle-air'));
            }
            gl.activeTexture(gl.TEXTURE0);
            gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,gl.RGBA,gl.UNSIGNED_BYTE,exterior);
            gl.uniform1f(stack.u.opening,ease((s-5.375)/1.55));
            gl.uniform1f(stack.u.entry,inside?1:0);
            gl.drawArrays(gl.TRIANGLES,0,3);
        }
        gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        gl.disable(gl.BLEND);
        gl.activeTexture(gl.TEXTURE2);
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.useProgram(print.object);
        const s=shot==='walk'?Math.max(0,i/fps-window.polarisStride.lead):0;
        gl.uniform1f(print.u.weight,1.-ease((s-5.96)/1.01));
        // Briefly open up under the arch before warm light reaches the
        // lens. The last frames return to the exact live nave transfer.
        gl.uniform1f(print.u.opening,1.037+.078*ease((s-2.91)/1.76)-.151*ease((s-5.46)/.89));
        gl.drawArrays(gl.TRIANGLES,0,3);
        if(gl.getError()!==gl.NO_ERROR || gl.isContextLost()) return false;
        const type=quality==='png'?'image/png':'image/jpeg';
        const body=await new Promise(resolve=>camera.toBlob(resolve,type,.989));
        if (!body) return false;
        // A Blob may be moved to a temporary file by the browser. Send
        // its bytes explicitly so the interception always sees the data.
        const bytes=await body.arrayBuffer();
        for(let retry=0;retry<3;retry++) {
            if((await fetch('/frame?i='+i,{method:'POST',body:bytes})).ok) return true;
        }
        return false;
    };
})();
