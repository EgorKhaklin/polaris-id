// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The first reach is with the left hand. The fingers touch before the
// heel of the palm, compress under load, and peel away last. Render this
// same pose into the door's coordinates to cast a shadow on each plank.
(() => {
    'use strict';
    const {mesh,program}=window.PolarisGL;
    const clamp=x=>Math.min(1,Math.max(0,x));
    const ease=x=>clamp(x)**2*(3-2*clamp(x));
    // Build the two hands from the joints and a dorsal leather texture.
    // Relative finger lengths, flexion and the thumb saddle differ. The
    // fingers flatten progressively. The forearm recedes towards the elbow.
    function gloves() {
        const nx=114,ny=205,width=nx+1,count=width*(ny+1);
        const verts=new Float32Array(count*12*2);
        const faces=new Uint16Array(nx*ny*6*2);
        // Tip and base coordinates, radius, first and last joint. Work
        // along the axis of each finger, particularly the oblique thumb.
        const fingers = [[103,137,157,36,356],[200,211,49,40,373],
            [297,285,8,41,363],[399,370,49,44,373],[567,434,322,52,528]];
        function point(x,y,s) {
            let skin=0,digit=0,nearest=Infinity;
            for (let i=0;i<fingers.length;i++) {
                const [tip,base,top,r,end] = fingers[i];
                const dy=end-top-r,dx=base-tip;
                const line=clamp(((x-tip)*dx+(y-top-r)*dy)/(dx*dx+dy*dy));
                const k=(x-tip-dx*line)/r,j=(y-top-r-dy*line)/r;
                const d=k*k+j*j;
                if (d<nearest) {nearest=d;digit=i;}
            }
            skin=Math.sqrt(Math.max(0,1-nearest));
            const [,,begin] = fingers[digit];
            const length = digit===4 ? 224 : 366-begin;
            const hinge = clamp(1-(y-begin)/length);
            const bend = hinge*hinge*(.58+.06*digit);
            const palm=ease((y-295-116*ease((x-402)/76))/143);
            const radius=.94+skin*(1.23+.11*Math.cos((y-begin)*.060));
            const back = Math.sqrt(Math.max(0,1-((x-277)/187)**2));
            const bulk = 1.63+2.19*back+1.2*ease((y-504)/126);
            const tendon=.118*Math.sin(.067*(x-.083*y))*ease((y-270)/82)*(1-ease((y-455)/108));
            const thickness=radius+(bulk-radius)*palm+tendon;
            const sleeve = Math.max(0,(y-603)/651);
            // Cut the sleeve around the wrist rather than stretching a
            // rectangular strip towards the lens. Develop a cylindrical
            // coordinate on the cloth from the measured cuff widths.
            const arm=Math.max(0,(y-750)/500);
            const mid=261.-49.*arm;
            const radiusAtY=152+112*arm;
            const along=clamp(.5+.5*(x-mid)/radiusAtY)*2-1;
            const theta=Math.asin(along);
            const fabric=ease((y-721)/90);
            return [x,y,s,thickness,bend,sleeve,digit,hinge,theta,fabric];
        }
        for(let j=0;j<=ny;j++)for(let i=0;i<=nx;i++){
            const offset=12*(i+j*width);
            verts.set(point(i*627/nx,j*1254/ny,-1),offset);
        }
        let k=0;
        for(let j=0;j<=ny;j++)for(let i=0;i<=nx;i++){
            const a=i+j*width,offset=a*12;
            // Tangents of the curved leather in centimetres. Reuse the
            // cut for the second glove and reverse the transverse axis.
            if(i&&i<nx) verts[offset+10]=(verts[offset+15]-verts[offset-9])*nx/(2*627*.031);
            if(j&&j<ny) verts[offset+11]=(verts[offset+3+width*12]-verts[offset+3-width*12])*ny/(2*1254*.031);
            const other=offset+count*12;
            for(let n=0;n<12;n++) verts[other+n]=verts[offset+n];
            verts[other+2]=1;
            if(i<nx&&j<ny) {
                const b=a+width;
                faces[k++]=a; faces[k++]=a+1; faces[k++]=b;
                faces[k++]=a+1; faces[k++]=b+1; faces[k++]=b;
            }
        }
        for(let i=0;i<k;i++)faces[k+i]=faces[i]+count;
        return {verts,faces};
    }
    const vertex=`
        attribute vec3 pixel, joints;
        attribute vec2 knuckle, cloth, gradient;
        uniform float cue, casting;
        varying vec2 uv;
        varying vec4 shape;
        varying vec3 loc,normal;
        varying vec4 weave;
        void main() {
            float s=pixel.z;
            float lead=s<0.?0.:.092;
            float t=cue-lead;
            float digit=knuckle.x;
            float finger=knuckle.y;
            float sleeve=joints.z;
            // The wrist starts to lift before the fingertips lose contact.
            float reach=smoothstep(-.667,-.117,t);
            float plant=smoothstep(-.205,-.074,t);
            float peel=smoothstep(.41,.68,t);
            float lift=smoothstep(.48,.953,t);
            float hit=(1.-smoothstep(-.088,-.016,t))*plant;
            float load=plant*(1.-peel);
            float retract=1.-reach+lift;
            float spread=sin(3.14159*reach);
            float key=abs(digit-1.85)*.017;
            float touch=smoothstep(-.234+key,-.119+key,t);
            float free=smoothstep(.47-.008*digit,.641+key,t);
            float curled=1.-touch+free;
            float arc=.9+.14*digit;
            vec2 p=(pixel.xy-vec2(273.,469.))*.031;
            // Rotate the wrist as the elbow extends. A little differential
            // flexion avoids moving the five fingers as a rigid fan.
            float curl=joints.y*arc*curled;
            p.y+=curl*(3.57+.36*s)+sleeve*15.3;
            p.x-=2.71*sleeve*sleeve+.22*sleeve*s;
            float phi=cloth.x;
            float loop=cloth.y;
            float clothY=(pixel.y-721.)*.095;
            float pace=clothY*(.98-.12*load);
            // Compression gathers the wool behind the cuff. Each fold
            // wraps the forearm diagonally and opens again on release.
            float pinch=pace+1.36*sin(phi+.38*pace)+.53*s;
            float roll=.39*cos(pinch*1.32+2.13)+.56*cos(.83*pinch)+.18*sin(3.11*pinch);
            float wind=windAt(vec3(s*21.,-11.+clothY,901.),time);
            float radius=(.86+.66*load+.79*roll+.23*wind)*loop;
            p.x+=sin(phi)*radius-.95*loop*load;
            p.y-=loop*(1.13*roll+1.86*sleeve);
            weave=vec4(phi,pace,loop,roll);
            p.x*=1.+finger*(.083*load-.118*curled);
            p.x+=finger*(.14*cos(4.*digit+s)*spread-.22*free);
            float yaw=.077-.063*s+retract*(.295-.045*s)+.07*spread;
            p=mat2(cos(yaw),sin(yaw),-sin(yaw),cos(yaw))*p;
            // Momentum is arrested at contact. Compress the glove over
            // the palm, leave the thumb arched and the cuff loose.
            float tension=load*(.66+.31*smoothstep(-.02,.24,t));
            float pad=(1.-finger)*(1.-sleeve);
            float depth=-joints.x*(1.-(.142*tension+.079*hit)*pad)-.12;
            depth-=54.*pow(sleeve,1.22)+17.*(1.-reach)+34.*lift;
            depth-=loop*(cos(phi)*(radius+2.38)-1.62);
            depth-=2.3*curl+(1.-finger)*(1.-plant+peel)*1.76;
            float x=17.1+1.34*s+8.*(1.-reach)+10.2*lift+1.42*spread;
            float y=-17.9+1.93*s+73.*(1.-reach)+45.*lift+.44*hit;
            // Keep the fingers on the leaf as the hinge turns. The cuff
            // and elbow remain attached to the shoulder, following the eye.
            vec3 hand=vec3(s*(x-p.x),y+p.y,depth);
            vec2 slope=mat2(cos(yaw),sin(yaw),-sin(yaw),cos(yaw))*gradient;
            normal=normalize(vec3(s*slope.x,-slope.y-.26*curl,-1.));
            float phiDoor=s*(s<0.?turn.x:turn.y);
            normal.xz=mat2(cos(phiDoor),-sin(phiDoor),sin(phiDoor),cos(phiDoor))*normal.xz;
            // Start at the sides, below the field of view. The elbow
            // swings forward before the wrist and the two forearms stay
            // within reach of the shoulders throughout the dolly.
            vec3 shoulder=vec3(eye.x+s*(28.-p.x*.93),hand.y+6.,eye.z+43.+depth);
            float turnWeight=smoothstep(.15,.98,sleeve);
            float extent=smoothstep(-.68,-.176,t);
            vec3 target=leaf(hand);
            float elbow=sin(extent*3.141593);
            vec3 carry=vec3(eye.x+s*(x-p.x+4.82*elbow),hand.y+5.2*(1.-extent),
                eye.z+22.+53.*extent+depth+14.*(1.-reach));
            float available=length(target-eye);
            float touchPoint=extent*(1.-smoothstep(85.,154.,available));
            loc=mix(carry,target,max(touchPoint,plant));
            loc=mix(loc,shoulder,max(smoothstep(.016,.91,lift),turnWeight*.49));
            gl_Position=project(loc);
            uv=vec2(s<0.?pixel.x:1254.-pixel.x,pixel.y)/1254.;
            shape=vec4(s,joints.x,lift,tension);
            if(casting>.5) {
                // Project the soft source above the portico onto the oak.
                // Each half has its own 512 x 1024 texels, 1.17 mm each.
                vec2 q=vec2(abs(hand.x),hand.y+48.);
                float distance=max(-depth,target.z-depth-loc.z);
                if(casting>1.5) q+=vec2(.22-.13*s,.59)*distance;
                gl_Position=vec4(q/60.+vec2(s<0.?-1.:0.,-1.),0.,1.);
                shape.w=-distance;
            }
        }
    `;
    const fragment=`
        varying vec2 uv;
        varying vec4 shape;
        varying vec3 loc,normal;
        varying vec4 weave;
        uniform float casting;
        uniform sampler2D leather, wool, grain;
        void main(){
            vec4 skin=texture2D(leather,uv);
            float mask=smoothstep(.29,.91,skin.a);
            if(mask<.02 || shape.z>.999) discard;
            if(casting>.5) {
                float d=max(0.,-shape.w);
                float distance=max(0.,d-shape.y);
                gl_FragColor=vec4(vec3(exp(-distance*.38),exp(-d*.052),distance/30.)*mask,1.);
                return;
            }
            float side=shape.x;
            float a=side<0.?turn.x:turn.y;
            float rise=sin(a);
            float rim=max(0.,skin.a-texture2D(leather,uv-vec2(.0022*side,.001)).a);
            float flicker=firelight(side);
            float lining=max(0.,skin.r-skin.b);
            float crest=max(.0,skin.b-.071);
            vec3 color=skin.rgb*(vec3(.56,.61,.68)+vec3(.12,.086,.042)*flicker);
            color+=amber*(lining*.82+rim*(.092+.41*rise));
            color+=silver*crest*crest*(.71+.22*cos(time*2.1+shape.y));
            // Leather grain catches a narrow reflection when stretched.
            // Warm edge light moves from the thumbs towards the knuckles.
            float d=noise(uv*vec2(3180.,1882.))-.5;
            float fold=smoothstep(.035,.29,skin.r);
            float edge=1.-smoothstep(.28,2.31,shape.y);
            color+=silver*fold*(.066*shape.w+.066*d);
            // A broad sky reflection and a narrow return from the
            // nearest flame follow the curved knuckles under tension.
            vec3 V=normalize(eye-loc);
            vec3 pores=texture2D(grain,uv*vec2(2.18,2.65)).xyz*2.-1.;
            vec3 N=normalize(normal+vec3(pores.xy,.0)*(.18+.16*shape.w));
            vec3 reflected=reflect(-V,N);
            vec3 lamp=normalize(vec3(142.*side,88.,862.)-loc);
            float gleam=pow(max(0.,dot(reflected,lamp)),23.);
            float sky=pow(max(0.,dot(reflected,normalize(vec3(-.43,-.58,-.71)))),12.);
            float coating=.4+.52*fold+.08*shape.w;
            color*=.954+.068*max(0.,dot(V,N))+.043*pores.y;
            color+=(amber*gleam*.209*flicker+silver*sky*.093)*coating;
            float leakage=smoothstep(.018,.46,turn.x+turn.y);
            float fresnel=.24+.76*pow(1.-min(1.,abs(shape.y*.246)),2.);
            float distanceToSlit=abs(loc.x)*.064;
            vec3 spill=vec3(1.,.62,.29)*leakage*exp(-distanceToSlit);
            color+=spill*(.094*fresnel+.243*fold+.076*edge+rim*.21);
            color+=amber*rise*(.036+.65*skin.r);
            float sleeve=weave.z;
            if(sleeve>.0) {
                float phi=weave.x;
                vec2 pattern=vec2(phi*6.5, weave.y);
                vec3 yarn=texture2D(wool,pattern/23.,-.6).rgb;
                float thread=.3*noise(pattern*5.)+1.62*yarn.r;
                float fold=.92+.26*weave.w;
                float key=cos(phi+1.12);
                vec3 diffuse=mix(vec3(.031,.033,.044),color,.34);
                vec3 edgeLight=amber*(.032+.042*rise)*pow(max(0.,-sin(phi)),4.);
                vec3 ribbon=silver*(.017+.036*shape.w)*max(0.,key)*fold;
                vec3 woolen=(diffuse+edgeLight+ribbon)*fold*(.77+.61*thread);
                color=mix(color,woolen,sleeve*.94);
            }
            gl_FragColor=vec4(airPath(color,loc),mask);
        }
    `;
    window.polarisHands=(gl,projection,air,signal)=>{
        const hands=program(gl,projection+vertex,air+fragment,'The gloves');
        const {verts,faces}=gloves();
        const palms=mesh(gl,hands.object,verts,{pixel:3,joints:3,knuckle:2,cloth:2,gradient:2});
        const index=gl.createBuffer();
        gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
        gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,faces,gl.STATIC_DRAW);
        const shadows=gl.createTexture(),frame=gl.createFramebuffer();
        gl.activeTexture(gl.TEXTURE5);
        gl.bindTexture(gl.TEXTURE_2D,shadows);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,1024,1024,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
        for(const axis of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T]) {
            gl.texParameteri(gl.TEXTURE_2D,axis,gl.CLAMP_TO_EDGE);
        }
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.bindFramebuffer(gl.FRAMEBUFFER,frame);
        gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,shadows,0);
        gl.bindFramebuffer(gl.FRAMEBUFFER,null);
        signal.addEventListener('abort',()=>{
            gl.deleteBuffer(palms.buffer);
            gl.deleteBuffer(index);
            gl.deleteTexture(shadows);
            gl.deleteFramebuffer(frame);
            gl.deleteProgram(hands.object);
        },{once:true});
        gl.uniform1i(hands.u.leather,5);
        gl.uniform1i(hands.u.wool,3);
        gl.uniform1i(hands.u.grain,6);
        gl.uniform1i(hands.u.noiseMap,7);
        return {shadows,draw(use,texture,cast){
            gl.activeTexture(gl.TEXTURE5);
            gl.bindTexture(gl.TEXTURE_2D,texture);
            if(cast) {
                gl.bindFramebuffer(gl.FRAMEBUFFER,frame);
                gl.viewport(0,0,1024,1024);
                gl.clear(gl.COLOR_BUFFER_BIT);
                gl.disable(gl.DEPTH_TEST);
            }
            use(hands,palms);
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,index);
            gl.uniform1f(hands.u.casting,cast?1:0);
            if(cast) gl.colorMask(true,false,true,false);
            gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
            if(cast){
                gl.colorMask(false,true,false,false);
                gl.uniform1f(hands.u.casting,2);
                gl.drawElements(gl.TRIANGLES,faces.length,gl.UNSIGNED_SHORT,0);
                gl.colorMask(true,true,true,true);
                gl.bindFramebuffer(gl.FRAMEBUFFER,null);
                gl.bindTexture(gl.TEXTURE_2D,shadows);
                gl.generateMipmap(gl.TEXTURE_2D);
                gl.enable(gl.DEPTH_TEST);
            }
        }};
    };
})();
