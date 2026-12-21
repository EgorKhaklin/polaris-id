// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The garment is solved offline against the same skeleton as stride.js.
// Store changes as signed bytes, with full coordinates for the first
// frame and for the larger swings. Older bakes use four fractional bits.
(() => {
    'use strict';
    function decode(data) {
        const view=new DataView(data);
        const [cols,rows,frames,rate]=new Uint16Array(data,0,4);
        const fps=rate&255, bits=(rate>>8)||4;
        if (cols<3 || rows<3 || frames<2 || fps<1 || bits>7 ||
            (cols+1)*rows>65535 || frames*cols*rows>2.8e6) throw new Error('Invalid mantle');
        const size=3*cols*rows;
        const verts=new Int16Array(size*frames);
        let offset=8;
        for(let i=0;i<verts.length;i++) {
            const d=i<size?-128:view.getInt8(offset++);
            if(d===-128) {
                verts[i]=view.getInt16(offset,true);
                offset+=2;
            } else verts[i]=verts[i-size]+d;
        }
        // An optional byte per vertex on alternate frames holds two
        // four-bit light samples. Keep unlit solver outputs previewable.
        const shade=new Uint8Array(data,offset);
        if (shade.length && shade.length!==cols*rows*Math.ceil(frames/2))
            throw new Error('Invalid mantle lighting');
        const preRoll=Math.max(0,(frames-140)/fps);
        return {cols,rows,frames,fps,verts,size,shade,preRoll,unit:1/(1<<bits)};
    }
    function interpolate({frames,fps,verts,size,unit,preRoll},shape,t) {
        const sample=Math.min(frames-1,Math.max(0,(t+preRoll)*fps));
        const k=Math.min(frames-2,Math.floor(sample)),u=sample-k;
        // Reconstruct velocity as well as position so the folded
        // hems carry momentum between the cached cloth samples.
        const before=Math.max(0,k-1)*size, after=Math.min(frames-1,k+2)*size;
        const a=k*size, b=(k+1)*size;
        const left=.5*u*(1-u)*(1-u), right=.5*u*u*(1-u);
        const blend=u*u*(3-2*u);
        for(let i=0;i<size;i++) {
            const x=verts[a+i], y=verts[b+i];
            shape[i]=(x+(y-x)*blend+left*(y-verts[before+i])-right*(verts[after+i]-x))*unit;
        }
        return sample;
    }
    if(typeof module==='object'&&module.exports){
        module.exports={decode,interpolate};
        return;
    }
    // Centimetres down the warp and across the weft. Thread follows the
    // pattern pieces, while the sky and fire stay fixed to the courtyard.
    const fabric=`
        uniform sampler2D wool;
        // Warm reflected light is strongest at grazing angles on wool.
        // Measure against the actual three lanterns that pass the hem.
        vec3 lamplightOnWool(vec3 w,vec3 N,vec3 V,vec3 lamp) {
            vec3 delta=fireCentre(nearestLamp(lamp))-w;
            float d2=dot(delta,delta);
            vec3 L=normalize(delta);
            float reflected=clamp(.23+.77*dot(L,N),0.,1.);
            float velvet=pow(max(0.,1.-dot(V,N)),3.3);
            float scatter=clamp(.28+dot(L,-V),0.,1.);
            float strength=1./(1.+.000113*d2);
            float pulse=firelight(abs(lamp.x*3.17+lamp.z*.17));
            return vec3(1.,.558,.248)*pulse*strength*
                (.154*reflected+.131*velvet+.102*velvet*scatter);
        }
        vec3 fabric(vec3 w,vec3 normal,vec2 pattern,vec2 openAir,float seam,float damp) {
            vec3 V=normalize(eye-w);
            vec3 N=faceforward(normal,-V,normal);
            vec2 uv=pattern/28.;
            vec3 weave=texture2D(wool,uv,-.63).rgb;
            float fibre=max(0.,weave.g-.235);
            float yarn=.49+1.73*fibre+.17*noise(pattern*.86);
            float thread=sin(5.6*pattern.x-2.36*pattern.y)*sin(5.*pattern.y);
            float rim=pow(1.-max(dot(N,V),0.),3.71);
            vec3 moon=normalize(moonRay);
            float visible=skyVisibility(w+N*.86,1.17);
            float cold=max(0.,dot(N,moon));
            vec3 fire=vec3(155.,83.,854.)-w;
            float dl=length(fire);
            float warm=max(0.,dot(N,fire/dl));
            vec3 lantern=lamplightOnWool(w,N,V,vec3(-181.,141.,542.));
            lantern+=lamplightOnWool(w,N,V,vec3(-372.,136.,364.));
            lantern+=lamplightOnWool(w,N,V,vec3(-176.,143.,738.));
            vec3 dark=vec3(.022,.023,.028)+vec3(.028,.028,.033)*weave.g;
            float loose=noise(pattern*vec2(4.,.36)+vec2(.22,.39))-.5;
            float hairs=texture2D(wool,uv*3.41,-.38).g-.35;
            float soft=.018+.028*rim+.022*loose;
            float skyLight=.68+.32*dot(N,normalize(vec3(-1.,-.69,-.84)));
            dark+=silver*skyLight*(soft+.038*hairs);
            float nap=pow(max(0.,dot(reflect(-V,N),moon)),6.);
            float back=clamp(.5-.5*N.y,0.,1.);
            vec3 frost=vec3(.63,.728,.857)*(.091*cold+.071*nap+.043*back+.237*rim*(.4+.6*back));
            float bronze=(.41*warm+.24*rim)/(1.+dl*.0046)*firelight(-6.);
            vec3 bounce=amber*bronze+lantern*(.88+.22*weave.g);
            // On the back of the traveller, the lower slopes pick up
            // lanterns through a gap where the hood shields the sky.
            float openness=mix(openAir.x,openAir.y,.43);
            float twill=texture2D(wool,uv*1.86+vec2(.31,.47),-.6).g;
            float fuzz=pow(clamp(1.-dot(N,V),0.,1.),1.41);
            dark+=silver*(.056+.041*fuzz)*(twill-.279);
            frost+=silver*fuzz*(.042+.031*thread)*(.51+.49*back);
            vec3 cloth=(dark*openness+frost*moonLux.x*(.55+.45*visible)*openAir.x+bounce*openAir.y)*yarn;
            float fleck=.7*noise(pattern*2.1+4.*noise(pattern*.19))+.3*noise(pattern*5.5);
            float settled=smoothstep(.62,.87,fleck)*damp*smoothstep(.29,.93,-N.y);
            cloth+=settled*vec3(.41,.50,.61)*openAir.x;
            float caked=smoothstep(.58,.85,fleck)*(1.-smoothstep(.66,4.54,pattern.y));
            cloth+=vec3(.151,.183,.23)*caked*(1.-smoothstep(.21,.41,damp))*openness;
            float glitter=pow(max(0.,dot(reflect(-V,N),fire/dl)),7.);
            cloth+=seam*vec3(.335,.22,.089)*(.63+.43*thread+1.3*glitter+.46*cold)*openness;
            return cloth;
        }
    `;
    const vertex=`
        attribute vec3 position, normal, tailoring;
        attribute vec2 hemispheres;
        uniform vec4 traveller;
        varying vec3 world,n,cut;
        varying vec2 access;
        void main() {
            world=position+traveller.xyz;
            n=normal;
            cut=tailoring;
            access=hemispheres;
            gl_Position=project(world);
        }
    `;
    const fragment=`
        varying vec3 world,n,cut;
        varying vec2 access;
        uniform float panel;
        // An eight-point compass worked into the border, stitched in
        // centimetres of cloth so every fold carries the threads with it.
        float compass(vec2 p) {
            vec2 a=abs(p),b=abs(mat2(.7071,-.7071,.7071,.7071)*p);
            float cardinal=max(a.x,a.y)+4.6*min(a.x,a.y);
            float ordinal=max(b.x,b.y)+4.9*min(b.x,b.y);
            float rim=min(cardinal-3.93,ordinal-2.86);
            float thread=.43+.57*smoothstep(-.6,.48,sin(21.*p.x+11.*p.y));
            float disk=exp(-abs(length(p)-1.93)*12.);
            return ((1.-smoothstep(-.29,.39,rim))*.77+.46*disk)*thread;
        }
        void main() {
            float y=cut.y;
            float edge=(1.-smoothstep(.07,.24,abs(y-.82)));
            edge+=.9*(1.-smoothstep(.08,.22,abs(y-2.07)));
            float braid=.66+.49*sin(cut.x*2.68);
            edge+=.6*(1.-smoothstep(.07,.31,abs(y-1.35-.39*sin(cut.x*2.68))))*braid;
            float folds=clamp(cut.z,.57,1.);
            float occlusion=.38+.62*(1.-smoothstep(102.,121.,y));
            float tucked=1.-.31*smoothstep(86.,121.,y);
            float damp=.15;
            vec2 woven=cut.xy;
            if (panel>.5) {
                float cowl=1.-step(1.5,panel);
                damp=mix(.43,.53,cowl);
                occlusion=.44+.56*(1.-smoothstep(19.,29.,y));
                float crease=abs(cut.x-56.);
                float line=exp(-crease*4.);
                if (cowl>.5) {
                    // Raised centre join and twin rows of pin stitching.
                    occlusion=.74+.26*smoothstep(.25,5.,y);
                    float stitches=exp(-abs(crease-.27)*16.)*(.6+.4*cos(y*12.));
                    edge=.19*edge+.11*line+.26*stitches;
                    damp*=1.-smoothstep(47.5,51.,y);
                    woven.x=(woven.x-56.)*(1.-.89*smoothstep(37.,51.,y));
                } else {
                    edge+=.375*exp(-abs(y-4.67)*7.);
                    edge+=compass(cut.xy-vec2(84.,9.57));
                }
            }
            vec2 openAir=(.31+.69*access)*(.84+.16*folds)*(.73+.27*occlusion*tucked);
            vec3 rgb=fabric(world,normalize(n),woven,openAir,edge,damp);
            gl_FragColor=vec4(airPath(rgb,world),1.);
        }
    `;
    function create(gl,projection,air,data,signal,panel) {
        const panelData=decode(data);
        const {cols,rows,frames,fps,verts,size,shade,unit}=panelData;
        const {object,u}=window.PolarisGL.program(gl,projection+vertex,air+window.polarisMoonlight.receive+fabric+fragment,'The mantle');
        const shape=new Float32Array(size);
        const stride=11, width=cols+1;
        const surface=new Float32Array(width*rows*stride);
        const indices=new Uint16Array(cols*(rows-1)*6);
        for(let j=0;j<rows;j++) for(let i=0;i<=cols;i++) {
            const at=j*width+i;
            if(i<cols&&j<rows-1) indices.set([at,at+width,at+1,at+1,at+width,at+1+width],(j*cols+i)*6);
            surface[at*stride+6]=[196,112,168][panel]*i/cols;
            surface[at*stride+7]=[132,51,34][panel]*(1-j/(rows-1));
        }
        gl.uniform1f(u.panel,panel);
        gl.uniform1i(u.wool,3);
        gl.uniform1i(u.noiseMap,7);
        const index=gl.createBuffer(),buffer=gl.createBuffer();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,indices,gl.STATIC_DRAW);
        gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
        gl.bufferData(gl.ARRAY_BUFFER,surface.byteLength,gl.DYNAMIC_DRAW);
        const attrib=['position','normal','tailoring','hemispheres'].map(a=>gl.getAttribLocation(object,a));
        signal.addEventListener('abort',()=>{
            gl.deleteBuffer(index);
            gl.deleteBuffer(buffer);
            gl.deleteProgram(object);
        },{once:true});

        function update(t) {
            // Interpolate the simulation at display refresh rate, then take
            // derivatives of this exact surface including the wrapped seam.
            const sample=interpolate(panelData,shape,t);
            const first=Math.floor(sample*.5),next=Math.min(first+1,Math.ceil(frames/2)-1);
            const weight=sample*.5-first;
            for(let j=0;j<rows;j++) for(let i=0;i<=cols;i++) {
                const at=3*(j*cols+i%cols), base=stride*(j*width+i);
                const l=3*(j*cols+(i+cols-1)%cols),r=3*(j*cols+(i+1)%cols);
                const a=j?at-3*cols:at,b=j<rows-1?at+3*cols:at;
                const dx=shape[r]-shape[l],dy=shape[r+1]-shape[l+1],dz=shape[r+2]-shape[l+2];
                const ex=shape[b]-shape[a],ey=shape[b+1]-shape[a+1],ez=shape[b+2]-shape[a+2];
                let nx=ey*dz-ez*dy, ny=ez*dx-ex*dz,nz=ex*dy-ey*dx;
                const inverse=1/Math.sqrt(.0001+nx*nx+ny*ny+nz*nz);
                nx*=inverse; ny*=inverse; nz*=inverse;
                surface[base]=shape[at];
                surface[base+1]=shape[at+1];
                surface[base+2]=shape[at+2];
                surface[base+3]=nx;
                surface[base+4]=ny;
                surface[base+5]=nz;
                const crease=(shape[l]+shape[r]-2*shape[at])*nx+(shape[l+1]+shape[r+1]-2*shape[at+1])*ny
                    +(shape[l+2]+shape[r+2]-2*shape[at+2])*nz;
                surface[base+8]=.883-.168*crease;
                const left=shade[first*cols*rows+at/3]??255;
                const right=shade[next*cols*rows+at/3]??255;
                surface[base+9]=((left>>4)*(1-weight)+(right>>4)*weight)/15;
                surface[base+10]=((left&15)*(1-weight)+(right&15)*weight)/15;
            }
            gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
            gl.bufferSubData(gl.ARRAY_BUFFER,0,surface);
        }
        function cast(position) {
            gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            gl.vertexAttribPointer(position,3,gl.FLOAT,false,stride*4,0);
            gl.enableVertexAttribArray(position);
            gl.drawElements(gl.TRIANGLES,indices.length,gl.UNSIGNED_SHORT,0);
        }
        function draw() {
            gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            for(let i=0;i<4;i++) {
                gl.vertexAttribPointer(attrib[i],i===3?2:3,gl.FLOAT,false,stride*4,12*i);
                gl.enableVertexAttribArray(attrib[i]);
            }
            gl.drawElements(gl.TRIANGLES,indices.length,gl.UNSIGNED_SHORT,0);
        }
        // Follow a point on an actual triangle in the simulated cloth.
        // The barycentric weights stay fixed after a crystal sticks.
        function anchor(u,v) {
            const x=u*cols,y=Math.min(rows-1.001,v*(rows-1));
            const i=Math.floor(x),j=Math.floor(y),right=(i+1)%cols;
            const a=x-i,b=y-j;
            const p=3*(j*cols+i),q=3*(j*cols+right);
            const lower=a+b>1;
            const corner=lower?q+3*cols:p;
            const r=lower?q:p+3*cols;
            const s=lower?p+3*cols:q;
            const w0=Math.abs(1-a-b),w1=lower?1-b:b,w2=lower?1-a:a;
            return (frame,target)=>{
                const m=size*Math.max(0,Math.min(frames-1,frame));
                for(let k=0;k<3;k++) {
                    target[k]=(w0*verts[m+corner+k]+w1*verts[m+r+k]+w2*verts[m+s+k])*unit;
                }
                const dx=verts[m+r]-verts[m+corner],dy=verts[m+r+1]-verts[m+corner+1],dz=verts[m+r+2]-verts[m+corner+2];
                const ex=verts[m+s]-verts[m+corner],ey=verts[m+s+1]-verts[m+corner+1],ez=verts[m+s+2]-verts[m+corner+2];
                const nx=dy*ez-dz*ey,ny=dz*ex-dx*ez,nz=dx*ey-dy*ex;
                const d=Math.sqrt(nx*nx+ny*ny+nz*nz+.01);
                target[3]=nx/d;target[4]=ny/d;target[5]=nz/d;
            };
        }
        return {object,u,update,cast,draw,anchor,frames,fps,preRoll:panelData.preRoll};
    }
    window.polarisMantle={create,fabric};
})();
