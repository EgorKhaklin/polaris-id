// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Join two Gothic leaves on the centre line of the camera. The joiner
// works in panel widths, with the front of the planking at z = 0. The
// renderer mirrors the carving, never the wood or the owl.
(() => {
    'use strict';
    const gate=window.polarisDoors;
    if (!gate) return;
    const {hypot,cos,sin,acos,sqrt,min,max,PI}=Math;
    const tau=2*PI;

    gate.joinery=function joinery(aspect) {
        const count=aspect>3.38?Math.ceil(aspect/1.69):aspect>=1.19?2:1;
        const unit=.499/count;
        const high=1/(aspect*unit);
        const slit=.00038/unit;
        const bottom=high*.41, top=-high*.446;
        const radius=min(.104*high,.155/unit,.295);
        const vertices=[],indices=[];
        const vertex=(x,y,z,a,b,c,metal,tone)=>{
            vertices.push(x*unit,y*unit,z*unit,a,b,c,metal,tone);
        };
        function grid(n,m,sample) {
            for(let j=0;j<=m;j++)for(let i=0;i<=n;i++){
                const p=vertices.length/8;
                sample(i/n,j/m,i,j);
                if(i&&j)indices.push(p-n-2,p-1,p,p,p-n-1,p-n-2);
            }
        }
        // Sweep a moulding along a rail. Each sample in the section is
        // [offset, projection, fraction in brass, value in the recess].
        function sweep(section,steps,path) {
            const axes=section.map((point,i)=>{
                const a=section[max(0,i-1)],b=section[min(section.length-1,i+1)];
                const dx=b[0]-a[0],dy=b[1]-a[1],length=hypot(dx,dy);
                return [-dy/length,dx/length];
            });
            grid(steps,section.length-1,(t,v,i,j)=>{
                const [o,z,m=0,c=1]=section[j];
                const [x,y,a,b]=path(t,o);
                const [p,q]=axes[j];
                vertex(x,y,z,p*a,p*b,q,m,c);
            });
        }
        function line(section,x,y,end,horizontal=false){
            sweep(section,1,(t,o)=>horizontal
                ? [x+t*(end-x),y+o,0,1]
                : [x+o,y+t*(end-y),1,0]);
        }
        function wheel(section,x,y,n=24,start=0,arc=tau) {
            sweep(section,n,(t,r)=>{
                const a=cos(start+t*arc),b=sin(start+t*arc);
                return [x+r*a,y+r*b,a,b];
            });
        }
        // Two centres and a common spring line give each arch a true
        // point. Solve the mitre again at every radius, including the
        // narrow inlaid fillet. No cap or gap at the crown.
        function lancet(section,x,crown,half,rise,y,steps){
            const r=(rise*rise+half*half)/(2*half);
            const b=r-half, spring=crown+rise;
            for(const hand of [-1,1]){
                sweep(section,steps+1,(t,o)=>{
                    if(!t) return [x+hand*(half+o),y,hand,0];
                    const angle=acos(b/(r+o))*((steps+1)*t-1)/steps;
                    const u=hand*cos(angle),v=-sin(angle);
                    return [x+u*(r+o)-hand*b,spring+v*(r+o),u,v];
                });
            }
        }
        const boss=(x,y,r,h,steps,shade=1)=>{
            wheel([
                [0,h+r*.63,1,shade],[.44*r,h+r*.57,1,shade],
                [.83*r,h+r*.35,1,.81*shade],[r,h+.08*r,.82,.73*shade],
                [r*1.02,h-.001,.35,.26]
            ],x,y,steps);
        };
        const pointed=[
            [-.064,-.002,0,.39],[-.06,.013,0,.52],[-.056,.015,.14,.86],
            [-.055,.017,1,1.15],[-.05,.017,1,1.24],[-.048,.012,.14,.78],
            [-.042,.01,0,.45],[-.032,.015,0,.72],[-.028,.028,0,.72],
            [-.023,.033,0,.83],[-.019,.033,.1,.91],[-.015,.027,0,.73],
            [-.008,.026,0,.68],[-.007,.033,.89,1],[-.004,.034,1,1.19],
            [.001,.035,1,1.21],[.004,.036,.22,.89],[.008,.046,0,.96],
            [.017,.052,0,1.12],[.026,.049,0,1],[.032,.04,0,.93],
            [.036,.023,0,.65],[.041,.022,.08,.67],[.046,.027,.31,.86],
            [.049,.027,.26,.88],[.054,.022,0,.69],[.057,-.003,0,.37]
        ];
        const mullion=[
            [-.02,-.001,0,.38],[-.017,.012,0,.58],[-.012,.015,0,.82],
            [-.009,.019,.45,.9],[-.006,.02,.82,.96],[0,.026,0,1],
            [.006,.023,0,1.12],[.013,.015,0,.84],[.016,.006,0,.54],[.017,-.001,0,.27]
        ];
        const lip=[
            [-.005,.006,0,.37],[-.003,.013,.53,.86],[0,.016,.88,1],
            [.002,.016,.86,1],[.005,.005,.16,.53]
        ];
        // Twelve petals surround an eight-point compass. The inner
        // openings go all the way back to the darker planks.
        function rose(x,y,r){
            const k=r/.104;
            wheel([
                [r*.68,-.001,0,.38],[r*.71,.011,0,.47],[r*.734,.018,.87,.92],
                [r*.768,.019,1,1],[r*.78,.016,.69,.91],[r*.811,.013,0,.47],
                [r*.9,.014,.05,.64],[r*.938,.027,.89,.99],[r*.97,.028,1,1],
                [r,.025,.93,.83],[r*1.04,.016,0,.84],[r*1.09,.008,0,.35],
                [r*1.10,-.002,0,.27]
            ],x,y,56);
            const loops=[[-.0034*k,.009,.58,.93],[0,.017,1,1.28],[.0034*k,.01,.76,1.13]];
            for(let i=0;i<12;i++){
                const a=i*tau/12;
                wheel(loops.map(([o,...values])=>[o+r*.135,...values]),
                    x+r*.534*cos(a),y+r*.534*sin(a),11);
            }
            wheel(lip.map(([o,...values])=>[o+r*.318,...values]),x,y,28);
            wheel([[0,.012,.56,.32],[r*.32,.011,.51,.41]],x,y);
            for(let i=0;i<8;i++){
                const a=i*tau/8,u=cos(a),v=sin(a);
                const q=i%2?.189:.288;
                grid(2,1,(t,j)=>{
                    const d=j?q:0,b=(t-.5)*.118*(1-j);
                    vertex(x+r*(d*u-b*v),y+r*(d*v+b*u),.016+(t===.5?.003:0),v*(t-.5),-u*(t-.5),1,1,1);
                });
            }
            boss(x,y,.008*k,.017,12);
            for(let i=0;i<20;i++){
                const a=(i+.5)*tau/20;
                boss(x+r*.854*cos(a),y+r*.854*sin(a),.0028*k,.014,6,.85);
            }
        }

        // Continue the stiles and studs behind the dissolving seal.
        const margin=max(high*.92,high*.5+.65);
        const face=[
            [-.047,-.002,0,.38],[-.045,.023,0,.64],[-.042,.025,.68,.87],
            [-.04,.026,.96,.98],[-.038,.025,.45,.93],[-.035,.026,0,.71],
            [-.031,.033,0,.94],[-.027,.034,.14,.94],
            [.027,.034,.14,.99],[.031,.033,0,.94],[.035,.026,0,.7],
            [.038,.025,.43,.87],[.04,.026,.99,1],[.042,.025,.64,.96],
            [.045,.023,0,.62],[.047,-.002,0,.34]
        ];
        const course=min(.189,max(.14,high*.071));
        for(let n=0;n<count;n++){
            const start=n+(n?.047:.102),end=n+(n===count-1?.906:.953);
            const x=(start+end)*.5;
            const half=(end-start)*.5-.055;
            const inner=half-.077,foot=bottom+.023;
            // Seven individual oak boards. Each edge is planed twice.
            for(let i=0;i<7;i++){
                const a=max(slit,n+i/7),b=n+(i+1)/7;
                const tone=.964+.057*cos(43*n+7.286*i);
                line([[a,-.004,0,.36],[a+.001,-.001,0,.67],[a+.0026,0,0,tone],
                    [b-.002,0,0,tone],[b-.0009,-.001,0,.52],[b,-.004,0,.33]],0,-margin,margin);
            }
            lancet(pointed,x,top,half,.693,foot,33);
            for(const hand of [-1,1]){
                const middle=x+hand*inner*.5;
                lancet(mullion,middle,top+.509,inner*.5-.012,.327,foot,22);
                // Studs finish just short of the moulding and foot rail.
                const channel=middle+hand*(inner*.5-.054);
                const start=top+.955;
                for(let at=start;at<bottom-.055;at+=.063){
                    boss(channel,at,.0065,0,8,.82);
                }
            }
            line([[-.016,.002,0,.4],[-.007,.018,0,.76],[0,.021,.51,.84],
                [.007,.018,0,.88],[.016,.002,0,.4]],x,top+.739,foot);
            // Turned collars shield the mitre at the spring of each
            // mullion. The bud rises only as high as the space between.
            const collar=[
                [-.028,.001,0,.52],[-.022,.019,.19,.65],[-.02,.032,.47,.8],
                [-.016,.035,.85,1.06],[-.012,.034,.71,.86],[-.01,.029,.11,.54],
                [.003,.029,.18,.77],[.006,.034,.97,1],[.009,.034,.92,1],
                [.012,.027,.18,.51],[.022,.001,0,.33]
            ];
            const at=top+.768;
            line(collar,x-.027,at,x+.027,true);
            boss(x,at-.008,.007,.03,10);
            // A carved drop ends the lower fillet above the bronze rail.
            if (foot-at>.156) {
                line(collar,x-.027,foot-.074,x+.027,true);
                boss(x,foot-.081,.007,.03,10);
            }
            rose(x,top+.449,.096);
            // Brace and flanking stile. The mitred bead runs over the
            // brace, which hides the ends of all three lancets.
            const sill=[
                [-.053,-.001,0,.25],[-.046,.037,0,.67],[-.043,.052,.75,.92],
                [-.038,.056,.8,.98],[-.029,.046,0,.69],[-.024,.045,0,.85],
                [-.017,.053,0,.98],[.009,.053,0,.93],[.015,.047,0,.76],
                [.026,.046,0,.7],[.031,.054,.73,.89],[.034,.055,.89,.99],
                [.039,.051,.06,.81],[.042,.023,0,.51],[.047,-.002,0,.35]
            ];
            line(sill,start,foot,end,true);
            for(let dx=-2;dx<=2;dx++)boss(x+dx*.136,foot-.003,.005,.053,8,.93);
            line(face,n+1-(n===count-1?.047:0),-margin,margin);
        }
        const stile=.054;
        line(face,stile,-margin,margin);
        for(let n=0;n<=count;n++){
            const x=n? n-(n===count?.047:0):stile;
            const shift=n===0?0:.5;
            for(let i=-Math.ceil(margin/course);i<=margin/course;i++){
                const y=(i+shift)*course;
                wheel([[.009,.034,.32,.28],[.0127,.037,.68,.81],
                    [.015,.037,.93,.95],[.017,.034,.28,.29]],x,y,16);
                boss(x,y,.0112,.034,12);
            }
        }
        // A thick stile closes the leaf, including the two meeting edges.
        // The outermost hinge is off camera as we cross the threshold.
        grid(1,1,(t,v)=>vertex(slit,(t*2-1)*margin,v*.161-.127,-1,0,0,.16,.42));
        line([[slit,-.002,.22,.26],[slit+.002,.022,.62,.7],[slit+.005,.028,.72,.86],
              [slit+.008,.026,.45,.9],[slit+.012,.016,0,.64]],0,-margin,margin);
        // The seal is one solid casting. Keep it on its own draw range
        // so the entire disc can fade off before either leaf moves.
        const frame=indices.length,seat=.066;
        const disk=[
            [radius*.991,.043,.14,.21],[radius,.044,.24,.32],[radius*1.014,.055,.7,.83],
            [radius*1.029,.058,.94,1],[radius*1.041,.055,.75,.89],
            [radius*1.064,.034,.36,.54],[radius*1.092,.029,.17,.43],
            [radius*1.117,.018,0,.37],[radius*1.13,-.003,0,.21]
        ];
        wheel(disk,0,0,200);
        grid(1,196,(v,t)=>{
            const a=t*tau;
            vertex(radius*cos(a),radius*sin(a),.041+v*(seat-.041),cos(a),sin(a),0,.87,.62);
        });
        // The original die displaces the continuous face on the GPU.
        grid(172,166,(s,t)=>{
            const y=(2*t-1)*radius;
            const x=(2*s-1)*sqrt(max(0,radius*radius-y*y));
            vertex(x,y,seat,0,0,1,-1,1);
        });
        return {vertices:new Float32Array(vertices),indices:new Uint32Array(indices),
            frame, unit, radius:radius*unit};
    };
})();
