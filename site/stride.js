// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Each footprint is a heel strike on the sound-effects track. The spacing
// shortens at the steps. Feet remain in world space through the stance.
(() => {
    'use strict';
    const clamp = x => Math.min(1,Math.max(0,x));
    const smooth = x => clamp(x)**2*(3-2*clamp(x));
    const lerp = (a,b,u) => a+(b-a)*u;
    // Follow the diagonal path out of the firs. The left/right stagger is
    // measured across the path and each boot follows its own heading.
    // An even number of steps preserves the leading foot at the porch.
    const runIn=20;
    const approach=Array.from({length:30},(_,i)=>{
        const j=i-30,side=i%2?1:-1;
        const a=1.009+.047*Math.sin(j*.473);
        const arc=7.22*Math.sin(j*.302);
        const d=j*76.14+1.6*Math.sin(j*.88);
        const x=-462.25+.8468318*d+(arc+side*9)*Math.cos(a);
        const z=182.38+.5318627*d-(arc+side*9)*Math.sin(a);
        return [-2.56+j*.692+.018*Math.sin(j*1.77),x,z,a,165];
    });
    const plants = [
        ...approach,
        // Seconds, boot centre X and Z, heading, floor height, extra
        // compression at double support (cm) for the three long steps.
        // Give the travelling hem room to enter even the widest gate.
        // Keep the two lead-in steps clear of the outer lantern.
        [-2.56,-467,190,1.02,165],[-1.88,-397,213,1.,165],
        [-1.20,-350,283,.95,165],[-.52,-280,313,.87,165],
        [.17,-228,382,.86,165,1.27],[.87,-145,421,.71,165,2.08],
        [1.55,-122,500,.48,165],[2.25,-64,566,.34,165,1.18],
        [2.85,-62,637,.16,165],[3.35,-32,699,.18,165],
        [4.07,-39,758,.12,165],[4.79,-16,790,.09,150],
        [5.34,-20,824,.095,135],[5.89,2,862,.02,120]
    ];
    // Centred Catmull-Rom tangents, scaled in seconds, preserve the
    // transfer of momentum as the traveller shortens stride.
    function centre(k,axis) { return .5*(plants[k-1][axis]+plants[k][axis]); }
    function interpolate(k,axis,u) {
        const a = centre(k,axis), b = centre(k+1,axis);
        const v = (b-centre(Math.max(1,k-1),axis))/(plants[k+1][0]-plants[k-1][0]);
        const w = (centre(Math.min(plants.length-1,k+2),axis)-a)/(plants[k+2][0]-plants[k][0]);
        return lerp(a,b,smooth(u))+(plants[k+1][0]-plants[k][0])*u*(1-u)*(v*(1-u)-w*u);
    }
    function beat(t) {
        let k=1;
        while (k<plants.length-2 && plants[k+1][0]<=t) k++;
        const dt=plants[k+1][0]-plants[k][0];
        const u=clamp((t-plants[k][0])/dt);
        // Carry cadence across heel strikes. The two quintic slopes
        // meet with equal velocity and zero acceleration on either side.
        const a=2*dt/(plants[k+1][0]-plants[k-1][0])-1;
        const b=k+2<plants.length?2*dt/(plants[k+2][0]-plants[k][0])-1:0;
        const v=1-u;
        const phase=u+a*u*v*v*v*(1+3*u)-b*v*u*u*u*(1+3*v);
        return [k,u,phase];
    }
    function pose(t) {
        const [k,u,progress]=beat(t);
        const phase=(k-approach.length-4+progress)*Math.PI;
        const side=k%2?1:-1;
        const support=Math.sin(phase);
        const theta=interpolate(k,3,u);
        const x=interpolate(k,1,u)+support*3.12*Math.cos(theta);
        const z=interpolate(k,2,u)-support*3.12*Math.sin(theta);
        const ground=interpolate(k,4,u);
        // Start lowering the pelvis before a long reach. Transfer the
        // load through both feet over a broad arc, clear of the sharp
        // extension limit of either knee. The upper spine counters the
        // compression and reaches the bottom of its arc a little later.
        const load=lerp(plants[k][5]||0,plants[k+1][5]||0,smooth(progress));
        const transfer=.5+.5*Math.cos(phase*2+.27);
        let y=ground-.86+(4.54+load)*transfer;
        const legs=[];
        for (const s of [-1,1]) {
            const anchor=plants[s===side?k:k-1];
            const goal=plants[s===side?k:k+1];
            const cycle=s===side?progress:progress+1;
            const lift=clamp((cycle-1.088)/.912);
            const flight=smooth(lift);
            const heading=lerp(anchor[3],goal[3],flight);
            const roll=.438*smooth((cycle-.73)/.57)*(1-smooth((cycle-1.30)/.37));
            const land=-.167*(1-smooth(cycle/.192)+smooth((cycle-1.58)/.355));
            const angle=roll+land;
            // Rotate around the actual forepart or the heel of the Oxford.
            // Counter-translate the ankle by the arc of the pivot so a
            // boot cannot skate forward across a planted impression.
            const pivot=angle>0?21.32:-6.91;
            const a=Math.cos(angle),b=Math.sin(angle);
            const advance=pivot*(1-a)+8*b;
            const elevation=pivot*b-8*(1-a);
            const swing=Math.sin(Math.PI*lift)**2;
            const out=s*2.25*swing;
            const px=lerp(anchor[1],goal[1],flight)+out*Math.cos(heading)+advance*Math.sin(heading);
            const pz=lerp(anchor[2],goal[2],flight)-out*Math.sin(heading)+advance*Math.cos(heading);
            const press=anchor[4]>=165 ? 1.81*smooth(cycle/.102)*(1-smooth(lift/.19)) : 0;
            const py=lerp(anchor[4],goal[4],smooth(lift*1.54))-elevation-8.67*swing+press;
            const ankle=[px,py-8,pz];
            const hx=x+s*9*Math.cos(theta),hz=z-s*9*Math.sin(theta);
            const span=(hx-px)**2+(hz-pz)**2;
            const limit=ankle[1]+93-Math.sqrt(Math.max(.01,90.64**2-span));
            y=Math.max(y,limit);
            legs.push({s,hx,hz,ankle,heading,angle});
        }
        const feet=[];
        for (const {s,hx,hz,ankle,heading,angle} of legs) {
            const hip=[hx,y-93,hz];
            const delta=hip.map((v,i)=>ankle[i]-v);
            const d=Math.max(.001,Math.hypot(...delta));
            const axis=delta.map(v=>v/d);
            // Two bone inverse kinematics, femur 47 cm, shin 44 cm.
            const along=Math.min(47,(d*d+47*47-44*44)/(2*d));
            const reach=Math.sqrt(Math.max(0,47*47-along*along));
            const front=[Math.sin(theta+s*.046),0,Math.cos(theta+s*.046)];
            const dot=front[0]*axis[0]+front[2]*axis[2];
            const perpendicular=front.map((v,i)=>v-dot*axis[i]);
            const norm=Math.hypot(...perpendicular);
            const knee=hip.map((v,i)=>v+axis[i]*along+perpendicular[i]*reach/norm);
            feet.push(...ankle,heading,...knee,angle);
        }
        const spine=ground+1.51+1.29*Math.cos(2*phase-.19)-y;
        return {body:[x,y,z,theta],phase,spine,feet};
    }
    function sample(t) { return pose(Math.min(5.32,Math.max(-runIn-1,t))); }
    const prints=new Float32Array(plants.slice(2,approach.length+11).flatMap(([time,x,z,dir])=>[x,z,dir,time]));
    window.polarisStride={lead:window.polarisFlight.lead,runIn,sample,prints};

    // Both the photographed walk and the live interior need the hinge
    // motion. Keep this independent of the exterior GPU resources.
    // Integrate a short push and hinge drag, then settle against a stop.
    // The iron ring is a damped pendulum in the accelerating door frame.
    const rate=240;
    function hinge(side) {
        let angle=0,velocity=0,ring=0,omega=0;
        const samples=[];
        for (let i=0;i<rate*2.6;i++) {
            const t=i/rate;
            const push=Math.sin(Math.PI*Math.min(1,t/(side<0?.81:.88)));
            const torque=3.03*push-(.48+.26*velocity)*velocity-.2;
            const stop=angle>1.14 ? (angle-1.14)*3.37+velocity*1.13 : 0;
            const a=torque-stop;
            velocity=Math.max(0,velocity+a/rate);
            angle+=velocity/rate;
            // Effective hinge radius 90 cm, length 10 cm. The rosette
            // limits the inward half of the knocker's swing.
            omega+=(-98*Math.sin(ring)-4.9*omega+9*a*Math.cos(ring))/rate;
            ring+=omega/rate;
            if (ring<-.012) {ring=-.012;omega=Math.abs(omega)*.18;}
            samples.push([angle,ring]);
        }
        const stop=samples[samples.length-1][0];
        return time=>{
            const at=Math.max(0,Math.min(samples.length-1,time*rate));
            const k=Math.min(samples.length-2,Math.floor(at));
            const u=at-k;
            return [(samples[k][0]*(1-u)+samples[k+1][0]*u)*(side<0?1.563:1.552)/stop,
                samples[k][1]*(1-u)+samples[k+1][1]*u];
        };
    }
    const a=hinge(-1),b=hinge(1);
    window.polarisHinges=cue=>{
        const left=a(cue-.025), right=b(cue-.119);
        return [left[0],right[0],left[1],right[1]];
    };
})();
