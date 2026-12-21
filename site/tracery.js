// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The high rose, two lancets and the relief at the head of the door.
(() => {
    'use strict';
    const glass=`
        uniform sampler2D rose, lancet, chisel;
        // Transmission is strongest in gold and blue glass. The stone
        // tracery around each light receives the same sky as the piers.
        vec3 lightThrough(vec3 shard,vec2 uv,vec3 rock,float source,float bay) {
            float warm=smoothstep(.1,.44,shard.r-shard.b);
            float blue=smoothstep(.084,.198,shard.b-shard.r);
            float pane=max(warm,blue);
            float amberLight=firelight(4.6*source);
            float flicker=firelight(7.9*bay+floor(uv.x*8.));
            float behind=sin(uv.x*10.+time*.43+source)*cos(uv.y*5.71+.21*time);
            float lead=sin(uv.x*179.+uv.y*113.)*sin(uv.x*68.-uv.y*59.);
            float flux=.54+.27*amberLight+.27*flicker+.137*behind+.064*lead;
            float aisle=1.-smoothstep(.0,.58,length((uv-vec2(.5,.71))*vec2(.75,1.)));
            float glow=mix(.5+.41*aisle,.98,step(bay,.5));
            vec3 color=pow(shard,vec3(1.25))*vec3(.81,.73,.672)*glow;
            color+=vec3(.041,.016,.009)*aisle*warm;
            color+=vec3(.007,.026,.083)*blue*(.87+.36*moonLux.x);
            // Moving reflection of passing cloud on rippled glass.
            float glint=noise(uv*9.+vec2(.36,-.24)*time+2.*source);
            color+=silver*.047*smoothstep(.42,.86,glint)*pane;
            return mix(rock,color*flux,pane);
        }
        float course(vec2 q) {
            // Vary the length of the vertical perpends between courses.
            float row=floor(q.y);
            float id=noise(vec2(107.,row)+.5);
            q.x=q.x*(.938+.146*id)+id;
            vec2 joint=abs(fract(q)-.5);
            float edge=max(.5+(joint.x-.5)*1.64,joint.y);
            float seam=smoothstep(.42,.505,edge);
            return 1.-.379*seam+.28*(noise(floor(q)+.5)-.5);
        }
        vec3 mason(vec3 base,vec2 local,vec3 p,float gap) {
            if(local.y<280.||local.y>1137.||abs(local.x)>491.) return base;
            vec2 surface=vec2(p.x+.27*p.z,p.y+.14*p.z);
            vec2 uv=surface/163.;
            vec3 chiselled=texture2D(chisel,uv,-.39).xyz*2.-1.;
            vec3 cut=texture2D(limestone,fract(uv*1.38)).rgb;
            float salt=noise(surface*1.07)-.5;
            float face=course((surface+.57*chiselled.xy)/vec2(38.,21.));
            float height=1.04+.25*chiselled.x-.34*chiselled.y+.21*salt+.42*(cut.g-.49);
            float wall=smoothstep(242.,331.,abs(local.x))*smoothstep(411.,634.,local.y);
            float strength=.43+.45*wall;
            vec3 lit=base*(height*mix(1.,face,.33+.54*wall));
            float wet=max(0.,-.41*chiselled.x+chiselled.y);
            lit+=silver*(.026*wet*wet+.009*salt);
            float exposed=smoothstep(204.,338.,abs(local.x));
            float dirt=noise(surface*.041);
            vec3 frost=vec3(.417,.523,.74)*(.63+.38*dirt)*moonLux.x;
            float ice=smoothstep(.35,.71,-chiselled.y)*smoothstep(.41,.79,dirt);
            lit=mix(lit,frost,.3*ice*exposed);
            return mix(base,lit,strength*(1.-.72*gap));
        }
        vec3 windows(vec3 surface,vec2 at) {
            float x=at.x-626.5;
            vec2 disk=(at-vec2(626.,496.))/137.;
            // The gable lies in front of the bottom of the circular frame.
            float rim=length(disk);
            float foot=581.+abs(x)*.392+.00134*x*x;
            if (rim<1.018 && at.y<foot) {
                vec2 uv=clamp(.5+.498*disk,vec2(.001),vec2(.999));
                vec3 shard=texture2D(rose,uv,-.39).rgb;
                vec3 rock=shard*vec3(.351,.412,.532)*moonLux.x;
                vec3 c=lightThrough(shard,uv,rock,floor(atan(disk.x,disk.y)*2.38),0.);
                float centre=1.-smoothstep(.0,.22,rim);
                c+=amber*centre*(.089+.021*sin(time*.86));
                float weight=(1.-smoothstep(.946,1.014,rim))*smoothstep(0.,6.,foot-at.y);
                return mix(surface,c,weight);
            }
            vec2 bay=vec2(abs(x)-368.5,at.y-657.);
            if(abs(bay.x)<62. && bay.y>0. && bay.y<295.) {
                vec2 uv=vec2(.5+bay.x/124.,bay.y/295.);
                float jamb=61.-abs(bay.x);
                float apex=bay.y-.68*abs(bay.x)-.0081*bay.x*bay.x;
                float edge=min(min(jamb,apex),295.-bay.y);
                vec3 shard=texture2D(lancet,uv,-.34).rgb;
                vec3 rock=shard*vec3(.31,.35,.475)*moonLux.x;
                float bevel=1.-.48*(1.-smoothstep(.012,.088,min(uv.x,1.-uv.x)));
                vec3 c=lightThrough(shard,uv,rock*bevel,sign(x)*2.932,2.+sign(x));
                float haze=.031*exp(-3.2*length(uv-vec2(.5,.8)));
                return mix(surface,c+amber*haze,smoothstep(0.,13.,edge));
            }
            return surface;
        }
    `;
    const vertex=`
        attribute vec3 locus,volume;
        attribute vec4 carving;
        varying vec2 uv;
        varying float openSky,side,turning;
        varying vec3 p,cutNormal;
        void main() {
            uv=locus.xy;
            openSky=carving.y;
            vec2 n=carving.zw*2.-1.;
            cutNormal=vec3(n,-sqrt(max(.001,1.-dot(n,n))));
            side=0.;
            turning=carving.x;
            if (locus.z>.25) {
                side=locus.z>.75?1.:-1.;
                p=volume/16.;
                if(turning<.5)cutNormal.z*=-1.;
            } else {
                float depth=920.-19.*carving.x;
                p=vec3((uv-vec2(.5,0.))*vec2(257.,139.)-vec2(0.,302.),depth);
            }
            gl_Position=project(p);
        }
    `;
    const relief=`
        uniform sampler2D figures,cut,saints;
        varying vec2 uv;
        varying float openSky,side,turning;
        varying vec3 p,cutNormal;
        void main(){
            vec3 V=normalize(eye-p);
            vec3 L=normalize(vec3(-.54,-.62,-.69));
            vec3 chips=texture2D(cut,p.xy/57.).xyz*2.-1.;
            if (abs(side)>.5) {
                vec2 face=vec2((uv.x+step(0.,side))*.5,uv.y);
                vec4 rock=texture2D(saints,face);
                float edge=smoothstep(.39,.94,rock.a)*turning;
                rock.rgb=mix(vec3(.366,.334,.304)+.036*chips,rock.rgb,edge);
                vec3 N=normalize(cutNormal+.16*vec3(chips.xy,0.));
                float bevel=texture2D(saints,face+vec2(.001,.00093)).g
                    -texture2D(saints,face-vec2(.001,.00093)).g;
                float crown=1.-smoothstep(.04,.29,abs(uv.y-.124));
                float niche=.79+.21*openSky;
                float key=.795+.34*max(.0,dot(N,L))+.085*max(.0,-N.y);
                float sheen=pow(max(.0,dot(N,normalize(L+V))),28.);
                vec3 sky=moonLux.x*(vec3(.261,.307,.389)+crown*vec3(.087,.099,.131));
                vec3 votive=lamplight(p)*(.35+.64*uv.y);
                float flame=max(.0,dot(N,normalize(vec3(sign(p.x)*166.,89.,842.)-p)));
                float pane=max(.0,N.x*side)*(.35+.65*openSky);
                vec3 light=sky*key+votive*(.86+.69*flame)+amber*pane*.124;
                float base=1.-smoothstep(-59.,-55.,p.y);
                vec3 c=(rock.rgb+clamp(bevel,-.146,.146)*.27*edge)*light*niche;
                c+=silver*sheen*.028*openSky;
                vec4 flux=incident(p);
                c=mix(c*(.62+.5*base),flux.rgb,flux.a*.416);
                gl_FragColor=vec4(airPath(c,p),1.);
                return;
            }
            // Cut the rebate inside the innermost roll. Leave a little
            // clearance behind the moulding so daylight never leaks in.
            float a=abs(uv.x-.5)*257.;
            float h=139.*(1.-uv.y)+8.;
            float lip=152.-length(vec2(a+17.,h));
            if(lip<-.42) discard;
            vec3 slab=texture2D(figures,uv).rgb;
            vec2 px=vec2(.00094,.00167);
            float x=texture2D(figures,uv+vec2(px.x,0.)).g;
            float y=texture2D(figures,uv+vec2(0.,px.y)).g;
            vec3 N=normalize(mix(vec3(2.9*(x-slab.g),2.9*(y-slab.g),-1.),cutNormal,.46)
                +.172*vec3(chips.xy,0.));
            float rake=max(0.,dot(L,N));
            float wet=pow(max(0.,dot(N,normalize(L+V))),22.);
            float surface=noise(p.xy*3.12)-.5;
            float exposure=.46+.54*openSky;
            vec3 ambient=vec3(.338,.389,.485)*(.441+.719*rake)*moonLux.x;
            float e=1.-smoothstep(.78,1.,uv.y);
            vec3 source=vec3(sign(p.x)*168.,90.,843.)-p;
            float wavering=.52*firelight(1.)+.48*firelight(7.38);
            vec3 votive=amber*(.043+.124*max(0.,dot(normalize(source),N)))*wavering*(1.14-.27*e);
            float mottled=.91+.14*noise(.29*p.xy);
            vec3 light=(slab+surface*.047)*(ambient+votive)*exposure*mottled;
            light+=silver*.021*wet*exposure;
            light*=.32+.68*smoothstep(-2.,19.,lip);
            vec4 stone=incident(p);
            light=mix(light,stone.rgb,stone.a*.556);
            gl_FragColor=vec4(airPath(light,p),1.);
        }
    `;
    function create(gl,projection,air,data,pictures,signal) {
        const {program,texture}=window.PolarisGL;
        const {object,u}=program(gl,projection+vertex,air+relief,'Tympanum');
        const [cols,rows,xs,ys]=new Uint16Array(data,0,4);
        const count=cols*rows+2*xs*ys;
        const offset=8+cols*rows*4;
        if(count>65536 || data.byteLength!==offset+2*xs*ys*16) throw Error('Invalid carved stone dimensions');
        const grid=new Uint16Array(count*3);
        const field=new Int16Array(count*3);
        const stone=new Uint8Array(count*4);
        stone.set(new Uint8Array(data,8,cols*rows*4));
        const carving=new DataView(data,offset);
        const triangles=new Uint16Array(6*((cols-1)*(rows-1)+2*(xs-1)*(ys-1)));
        let n=0,i=0;
        for(const [w,h,id] of [[cols,rows,0],[xs,ys,32768],[xs,ys,65535]]) {
            for(let y=0;y<h;y++)for(let x=0;x<w;x++,n++) {
                if(!id) {
                    grid[3*n]=Math.round(65535*x/(w-1));
                    grid[3*n+1]=Math.round(65535*y/(h-1));
                } else {
                    // Closed sections give the figures a true silhouette
                    // over the bend. Store each UV and normal on the same
                    // vertices that received the traced illumination.
                    const k=16*(n-cols*rows);
                    grid[3*n]=carving.getUint16(k,true);
                    grid[3*n+1]=carving.getUint16(k+2,true);
                    for(let j=0;j<3;++j)field[3*n+j]=carving.getInt16(k+4+2*j,true);
                    stone[4*n]=carving.getUint8(k+14);
                    stone[4*n+1]=carving.getUint8(k+13);
                    stone[4*n+2]=128+carving.getInt8(k+10);
                    stone[4*n+3]=128+carving.getInt8(k+11);
                }
                grid[3*n+2]=id;
                if(x===w-1||y===h-1) continue;
                triangles[i++]=n;triangles[i++]=n+1;triangles[i++]=n+w;
                triangles[i++]=n+w;triangles[i++]=n+1;triangles[i++]=n+w+1;
            }
        }
        const surface=gl.createBuffer(),shape=gl.createBuffer(),turn=gl.createBuffer(),faces=gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER,surface);
        gl.bufferData(gl.ARRAY_BUFFER,grid,gl.STATIC_DRAW);
        gl.bindBuffer(gl.ARRAY_BUFFER,shape);
        gl.bufferData(gl.ARRAY_BUFFER,stone,gl.STATIC_DRAW);
        gl.bindBuffer(gl.ARRAY_BUFFER,turn);
        gl.bufferData(gl.ARRAY_BUFFER,field,gl.STATIC_DRAW);
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,faces);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,triangles,gl.STATIC_DRAW);
        const a=gl.getAttribLocation(object,'locus');
        const b=gl.getAttribLocation(object,'carving');
        const c=gl.getAttribLocation(object,'volume');
        const figures=texture(gl,pictures[21],3);
        const rose=texture(gl,pictures[22],2,true);
        const lancet=texture(gl,pictures[23],3,true);
        gl.useProgram(object);
        gl.uniform1i(u.figures,3);
        gl.uniform1i(u.saints,4);
        gl.uniform1i(u.cut,5);
        gl.uniform1i(u.noiseMap,7);
        signal.addEventListener('abort',()=>{
            for(const image of [figures,rose,lancet])gl.deleteTexture(image);
            for(const buffer of [surface,shape,turn,faces]) gl.deleteBuffer(buffer);
            gl.deleteProgram(object);
        },{once:true});
        return {object,u,rose,lancet,draw(){
            gl.activeTexture(gl.TEXTURE3);
            gl.bindTexture(gl.TEXTURE_2D,figures);
            gl.bindBuffer(gl.ARRAY_BUFFER,surface);
            gl.vertexAttribPointer(a,3,gl.UNSIGNED_SHORT,true,0,0);
            gl.bindBuffer(gl.ARRAY_BUFFER,shape);
            gl.vertexAttribPointer(b,4,gl.UNSIGNED_BYTE,true,0,0);
            gl.enableVertexAttribArray(a);
            gl.enableVertexAttribArray(b);
            gl.bindBuffer(gl.ARRAY_BUFFER,turn);
            gl.vertexAttribPointer(c,3,gl.SHORT,false,0,0);
            gl.enableVertexAttribArray(c);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,faces);
            gl.drawElements(gl.TRIANGLES,triangles.length,gl.UNSIGNED_SHORT,0);
        }};
    }
    window.polarisTracery={glass,create};
})();
