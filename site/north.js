// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The view above the west tower reuses the same world-space snow and
// lunar exposure as the approach, this time pointing up the spire.
(() => {
    'use strict';
    const canvas=document.getElementById('winter-sky');
    const print=document.querySelector('.setting img');
    const quiet=matchMedia('(prefers-reduced-motion: reduce)');
    if(!canvas||!window.PolarisGL||!window.polarisWeather||location.protocol==='file:') return;
    const {quad,program,mesh,texture,photograph}=window.PolarisGL;
    // Survey of the west elevation. The crop is measured in the 1672 by
    // 941 reference lens, local x=0 on the masonry at the lower left.
    // No cloud from the still exposure reaches the colour buffer.
    function skyline() {
        const a=document.createElement('canvas');
        a.width=1672;a.height=941;
        const c=a.getContext('2d');
        c.translate(660,0);
        c.fillStyle='#fff';
        c.fill(new Path2D(`
            M 10 941 L 39 868 32 864 34 856 64 835 102 798 110 788
            116 788 122 771 115 771 115 764 124 759 129 745 133 745 132 757
            138 764 132 772 142 772 171 691 167 684 176 675 184 661 190 644
            198 629 192 621 192 606 181 589 166 591 161 585 167 581 151 572
            146 566 146 557 156 553 161 548 175 544 184 540 190 542 189 548
            Q 208 545 227 563 Q 238 562 253 573 L 289 495 284 493 292 486
            298 466 287 465 286 457 293 453 297 445 308 438 316 416 322 409
            318 407 323 402 327 394 331 396 328 406 339 413 375 354
            371 351 379 343 386 329 392 319 396 322 392 335 397 346 407 341
            433 297 422 293 427 285 435 283 447 263 454 261 462 247 465 248
            461 261 467 271 461 279 459 311 469 303 480 287 486 271 490 269
            493 275 490 284 502 278 516 243 524 226 530 225 527 237 535 228
            548 213 544 211 552 205 559 190 565 193 583 161 583 153 590 148
            603 125 606 132 615 111 623 104 639 85 635 76 640 68 647 65
            646 60 654 58 653 48 642 52 639 46 641 40 653 36 661 33 660 26
            664 23 667 15 671 16 672 25 679 27 675 33 687 38 692 43 685 51
            672 46 673 59 681 75 678 94 685 99 681 107 686 124 681 128
            689 146 685 152 691 160 688 164 696 181 691 185 701 208 696 210
            704 229 700 232 709 250 704 253 712 273 708 278 717 301 726 307
            734 299 730 293 735 282 740 275 746 291 742 297 750 338 753 348
            746 354 743 368 753 368 758 393 778 357 785 347 778 340 777 334
            784 332 783 322 788 318 793 330 800 339 793 343 799 368 808 398
            805 405 805 452 819 457 824 433 829 424 834 442 835 463 842 493
            845 506 841 529 849 526 855 539 875 519 879 505 874 500 882 487
            892 495 915 470 909 465 916 450 922 457 939 439 937 432 947 428
            951 434 963 411 955 407 962 394 965 382 954 383 944 394 932 393
            929 381 938 372 946 375 961 366 960 357 946 354 947 345 960 337
            960 331 974 333 984 343 991 342 1000 346 1007 355 995 367 988 361
            978 374 979 393 990 397 998 403 1009 401 1012 409 1012 941 Z
        `));
        return a;
    }
    // Distant treetops. The thinner crown moves more than the trunk,
    // and adjacent trees see the gust at a slightly different time.
    function ridge(gl) {
        const v=`
            attribute vec3 node;
            attribute vec2 dark;
            varying vec3 dye;
            uniform float time;
            uniform vec4 crop;
            void main(){
                vec2 pos=node.xy;
                float phase=.91*time-.018*pos.x+.007*pos.y;
                float breeze=sin(phase)+.33*sin(2.46*phase+1.1);
                pos.x+=node.z*(3.52*breeze+.45*sin(time*3.7+pos.y*.17));
                pos.y+=node.z*breeze*.78;
                gl_Position=vec4((pos-crop.zw)/crop.xy*vec2(2.,-2.)+vec2(-1.,1.),0.,1.);
                dye=vec3(.043,.069,.094)*(.54+.79*dark.x+.29*dark.y+.15*node.z);
            }`;
        const f=`precision mediump float; varying vec3 dye;
            void main(){ gl_FragColor=vec4(dye,1.); }`;
        const {object,u}=program(gl,v,f,'Distant spruce');
        let seed=8413;
        const random=()=>((seed=Math.imul(seed,1664525)+1013904223|0)>>>0)/4294967296;
        const data=[];
        function shoot(x,y,h,k){
            const make=(x0,y0,x1,y1,r,light)=>{
                const z=Math.max(0,1-(y1-y)/h);
                const b=z*z;
                data.push(x0,y0+r,b,k,light,x0,y0-r,b,k,light,x1,y1,b,k,light);
            };
            const dx=(random()-.71)*.16;
            data.push(x+dx*h-h*.023,1056,0,k,0,x+dx*h+h*.023,1056,0,k,0,x,y,1,k,1);
            for(let j=0;j<78;j++) {
                const t=(j+.47*random())/78;
                const a=x+t*dx*h,b=y+t*h;
                const dir=j%2===0?1:-1;
                const length=h*(.01+t*.23)*(.47+.58*random());
                const drift=length*dir;
                const bow=.31+random()*.35;
                const r=length*.27;
                make(a,b,a+drift,b+length*bow,r,.08);
                for(let i=0;i<9;i++) {
                    const f=i/10+.01;
                    const X=a+drift*f,Y=b+f*length*bow;
                    const fall=length*(1.09-f)*(.29*random()-.099);
                    make(X,Y,X+drift*(.17+.21*random()),Y+fall,r*.44,.63*random());
                }
            }
        }
        for(let k=0;k<3;k++){
            for(let i=0;i<13;i++) {
                const x=i*48+33*random(),y=662+random()*149+x*.33+k*31;
                if(y<941) shoot(x,y,1055-y,1-.37*k);
            }
        }
        const tree=mesh(gl,object,new Float32Array(data),{node:3,dark:2});
        return (t,crop)=>{
            gl.useProgram(object);
            gl.uniform4fv(u.crop,crop);
            gl.uniform1f(u.time,t);
            tree.bind();
            gl.drawArrays(gl.TRIANGLES,0,tree.count);
        };
    }
    const projection=`
        uniform vec3 sensor;
        uniform float time;
        // This camera looks up from the origin of the snow's own space.
        const vec3 eye=vec3(0.);
        float windAt(vec3 p,float t) {
            float phi=t+.0035*p.x-.0027*p.z+.0014*p.y;
            return .59*sin(1.64*phi+.31)+.31*sin(2.567*phi+1.8)
                +.23*cos(.74*phi-1.86)+.12*sin(4.13*phi+.007*p.y);
        }
        vec4 project(vec3 p) {
            p.yz=mat2(.760,-.65,.65,.760)*p.yz;
            return vec4(p.xy*vec2(2.,-2.)*sensor.z/sensor.xy,p.z-1.4,p.z);
        }
    `;
    const vs=`
        attribute vec2 a;
        uniform vec4 crop;
        varying vec2 at;
        void main(){
            at=(a*crop.xy+crop.zw);
            gl_Position=vec4(a*vec2(2.,-2.)+vec2(-1.,1.),0.,1.);
        }`;
    const fragment=`
        precision highp float;
        varying vec2 at;
        uniform float t;
        uniform sampler2D tower,moon,wind,masonry;
        float noise(vec2 p){return texture2D(wind,p/256.).r;}
        ${window.polarisAtmosphere}
        float scatter(vec2 uv){
            vec2 seed=floor(uv/25.);
            vec2 r=texture2D(wind,seed/256.).rr;
            vec2 p=fract(uv/25.)-.5-.54*(fract(r*vec2(141.19,721.48))-.5);
            float point=exp(-1116.*dot(p,p));
            return point*smoothstep(.818,.997,r.x)*(.53+.32*cos(t*2.16+128.*r.x));
        }
        void main(){
            vec2 q=at-vec2(526.,380.);
            vec3 col=texture2D(tower,at/vec2(1672.,941.)).rgb;
            float d=length(q);
            float sky=1.-texture2D(masonry,at/vec2(1672.,941.)).a;
            if(sky>0.){
                float disk=1.-smoothstep(116.1,118.2,d);
                vec3 core=pow(texture2D(moon,.5+q*.003725).rgb,vec3(1.25))*vec3(1.05,1.12,1.19)+vec3(.06,.08,.11);
                // The bright rays keep their lines.
                core-=.4*max(core-.58,0.);
                vec3 blue=vec3(.476,.655,.961);
                float rim=max(0.,d-117.);
                vec3 clear=vec3(.018,.041,.066)+vec3(.048,.064,.084)*smoothstep(-50.,710.,at.y);
                clear+=vec3(.139,.18,.24)*exp(-rim*.0079);
                clear+=vec3(.169,.198,.247)*exp(-rim*.024);
                clear+=vec3(.098,.115,.144)*exp(-rim*.142);
                clear+=blue*scatter(at)*(1.-exp(-rim*.009));
                core+=vec3(.159,.189,.207)*exp(-abs(117.-d)*.114);
                vec3 light=mix(clear,core,disk);
                vec3 over=clouds(light,q/117.,t+23.);
                // Before the bright disc a cloud is darker than what it covers.
                float thick=min(1.,dot(abs(over-light),vec3(.8)));
                light=mix(over,core*(1.-.62*thick),disk);
                float grain=texture2D(wind,at*.0047).r-.5;
                col=mix(col,light+grain*.023,sky);
            }
            // An upper gallery with two banks of fluctuating lights.
            float warmth=smoothstep(.025,.31,col.r-col.b);
            float w=2.4*t+at.x*.021;
            col+=warmth*vec3(1.,.59,.27)*(.09+.061*sin(w)+.019*sin(5.1*w));
            gl_FragColor=vec4(col,1.);
        }`;
    let paint,frame,loading=false;
    // The still picture is this sky at its first moment, so the clock starts there.
    const dusk=75;
    let since,seen=true;
    async function prime(){
        loading=true;
        const gl=canvas.getContext('webgl',{antialias:true,depth:true,alpha:true});
        if(!gl)return;
        const [stone,luna,surface]=await Promise.all([
            window.PolarisGL.pixels(print),photograph('/luna.jpg'),
            window.PolarisGL.prepare(gl,vs,fragment,'North sky')
        ]);
        const plane=mesh(gl,surface.object,new Float32Array(quad.flat()),{a:2});
        texture(gl,stone,0);
        texture(gl,luna,1);
        texture(gl,skyline(),3);
        gl.uniform1i(surface.u.masonry,3);
        const grid=gl.createTexture();
        gl.activeTexture(gl.TEXTURE2);
        gl.bindTexture(gl.TEXTURE_2D,grid);
        let random=539132;
        const seed=Uint8Array.from({length:65536},()=>((random=Math.imul(1664525,random)+1013904223|0)>>>24));
        gl.texImage2D(gl.TEXTURE_2D,0,gl.LUMINANCE,256,256,0,gl.LUMINANCE,gl.UNSIGNED_BYTE,seed);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);
        gl.uniform1i(surface.u.tower,0);
        gl.uniform1i(surface.u.moon,1);
        gl.uniform1i(surface.u.wind,2);
        const life=new AbortController();
        const snow=window.polarisWeather(gl,projection,'precision highp float;\n',life.signal);
        gl.blendFuncSeparate(gl.SRC_ALPHA,gl.ONE,gl.ZERO,gl.ONE);
        const treeline=ridge(gl);
        const boughs=window.polarisBoughs(gl);
        let w=0,h=0,scale=1,crop,portion=1;
        paint=t=>{
            gl.useProgram(surface.object);
            const share=window.PolarisGL.share();
            if(share!==portion||w!==canvas.clientWidth||h!==canvas.clientHeight){
                portion=share;
                w=canvas.clientWidth;h=canvas.clientHeight;
                const ratio=share*Math.min(2,devicePixelRatio,2496/Math.max(w,h));
                canvas.width=Math.round(w*ratio);
                canvas.height=Math.round(h*ratio);
                gl.viewport(0,0,canvas.width,canvas.height);
                scale=Math.max(w/1672,h/941);
                // The place of the picture is a share of what the window leaves out, or pixels.
                const at=(place,rest)=>parseFloat(place)*(place.endsWith('px')?-1/scale:rest/100);
                const [x,y]=getComputedStyle(print).objectPosition.split(' ');
                crop=[w/scale,h/scale,at(x,1672-w/scale),at(y,941-h/scale)];
                gl.uniform4fv(surface.u.crop,crop);
            }
            gl.uniform1f(surface.u.t,t);
            plane.bind();
            gl.drawArrays(gl.TRIANGLES,0,6);
            treeline(t,crop);
            boughs(t,crop);
            gl.enable(gl.BLEND);
            gl.useProgram(snow.object);
            gl.uniform1f(snow.u.time,t*.69);
            gl.uniform1f(snow.u.cue,-4);
            gl.uniform3f(snow.u.sensor,w,h,967*scale);
            snow.draw(w);
            gl.disable(gl.BLEND);
        };
        canvas.addEventListener('webglcontextlost',e=>{
            e.preventDefault();
            // A lost drawing shows as a white sheet in some browsers. The picture stands in for it.
            canvas.classList.remove('awake');
            life.abort();
            paint=null;
        },{once:true});
        canvas.addEventListener('webglcontextrestored',()=>{loading=false;wake();},{once:true});
        wake();
    }
    function frameAt(now){
        frame=0;
        if(!paint||quiet.matches||document.hidden||!seen)return;
        since??=now;
        paint(dusk+(now-since)*.001);
        canvas.classList.add('awake');
        frame=requestAnimationFrame(frameAt);
    }
    function wake(){
        canvas.hidden=quiet.matches;
        if(quiet.matches||document.hidden||!seen)return;
        if(!loading)prime().catch(err=>{console.warn('Using still winter sky.',err);canvas.hidden=true;});
        else if(paint&&!frame)frame=requestAnimationFrame(frameAt);
    }
    // It rests while the credits fill the window.
    if('IntersectionObserver' in window) {
        new IntersectionObserver(([entry])=>{seen=entry.isIntersecting;wake();}).observe(canvas.parentNode);
    }
    document.addEventListener('visibilitychange',wake);
    quiet.addEventListener('change',wake);
    wake();
})();
