// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// All four camera gates travel through the same set. A separate projection
// for each screen size keeps the full silhouette, including the crossing.
(() => {
    'use strict';
    const lead=24.2;
    const moon=[.273,1.053];
    const mix=(a,b,r)=>a+(b-a)*r;
    function ease(t) {
        t=Math.max(0,Math.min(1,t));
        return t*t*t*(10+t*(-15+6*t));
    }
    const clamp=v=>Math.max(0,Math.min(1,v));
    const smooth=v=>clamp(v)**2*(3-2*clamp(v));
    // Match position, velocity and acceleration at each dolly mark.
    // The fourth coordinate is acceleration in cm/s².
    function path(time,keys) {
        let j = 1;
        while (j < keys.length-1 && time>keys[j][0]) j++;
        const [a,x,v,p=0] = keys[j-1], [b,y,z,q=0] = keys[j];
        const span=b-a,u=clamp((time-a)/span),r=1-u;
        const velocity=v*r*r*(1+3*u)-z*u*u*(1+3*r);
        return x+(y-x)*u*u*u*(10+u*(6*u-15))
            +span*u*r*(velocity+.5*span*u*r*(p*r+q*u));
    }
    const dolly = [[0,0,87,-43],[1,76,86,53],[2,187,143,74],[3,371,221,62],[4,615,285,46],
        [4.72,805,188,-280],[5.2,859,0],[5.88,871,38,128],[6.63,963,166,60],[7.43,1090,107]];
    const track = [[0,-244,83,6],[1.72,-99,81,-8],[2.56,-33,69,-27],[3.57,31,48,-42],
        [4.09,45,0,-169],[4.68,20,-60,32],[5.2,0,0]];
    // Ease the camera head into a move with no acceleration at either
    // end, spreading the turn across the middle of the interval.
    function follow(value) {
        const u=clamp(value),r=1-u;
        return u*u*u*(10+u*(6*u-15)+10*r*r*r*(1-2*u));
    }
    // The offline and live cameras ride the same shoulders. Only the
    // offset at the beginning has a narrower profile in portrait.
    function rig(seconds,phase,narrow=false) {
        const cue=seconds-5.2;
        const stride = follow(seconds/.54)*(1-follow((seconds-4.23)/.90));
        // The two wrists meet resistance a fraction of a beat apart.
        // Filter the reaction through the shoulders. Over the threshold
        // the next pair of footfalls takes over from that forward lean.
        const press = t => smooth((t+.19)/.53)*(1-smooth((t-.36)/.56));
        const recoil = t => t>0 ? Math.sin(21*t)*Math.exp(-11*t) : 0;
        const left = press(cue), right = press(cue-.092);
        const impact = recoil(cue+.122)+.68*recoil(cue+.03);
        const brace = .5*(left+right);
        const crossing = smooth((cue-.51)/.59)*(1-smooth((cue-1.59)/.61));
        const beat = (cue-.79)*Math.PI/.637;
        const z = path(seconds,dolly)-2.53*Math.sin(2*phase-.12)*stride
            +4.17*brace-.57*impact-1.5*crossing*Math.sin(2*beat);
        const step = 15*(follow((z-716)/86)+follow((z-773)/53)+follow((z-818)/36));
        // Follow the whole silhouette at walking height until the camera
        // draws alongside the right shoulder.
        const lookDown = follow(seconds/1.44)*(1-follow((seconds-2.69)/1.08));
        const hands = follow((seconds-3.96)/1.21)*(1-follow((cue+.02)/1.32));
        const lens = (1 - (narrow ? .19 : .156)*lookDown
            - (narrow ? .38 : .096)*follow((seconds-3.19)/1.92));
        const pace = 1.36*Math.cos(2*phase-.41)*stride+.36*Math.sin(phase)*stride;
        const over=1-follow(seconds/1.68);
        const x = path(seconds,track) - 1.86*Math.sin(phase-.31)*stride
            -2.25*(left-right)-1.86*crossing*Math.sin(beat-.24);
        const y = -step + 9.6*lookDown + pace+1.25*brace-.24*impact
            +1.12*crossing*Math.cos(2*beat-.43);
        return {stride,lookDown,hands,over,left,right,brace,impact,crossing,beat,eye:[x,y,z],lens};
    }
    // In centimetres, looking north. Carry a gradual forward drift
    // through the hold before the longer descent to the first footfall.
    // Use independent quintics. The nave travels behind the nearer
    // belfry as the camera rounds the bend. The slowing dolly arrives
    // at precisely the position and speed of the first tracking frame.
    const rail=[
        [0,-6661,0],[4.8,-6353,136,34],[9.9,-5351,302,61],
        [14.8,-3004,622,16],[17.75,-1381,427,-137],
        [20.37,-632,143,-48],[22.32,-401,93,-19],[lead,-244,83,6]
    ];
    const carriage=[[0,-5176,0],[5,-4904,96,12],[10.7,-4353,81,-8],
        [15,-3859,237,80],[18.7,-2287,589,57],
        [21.5,-650,452,-195],[23.1,-132,178,-142],[lead,0,87,-43]];
    const crane=[[0,-463,0],[5.7,-417,24,5],[11.7,-96,59,-12],
        [15.8,21,2,-7],[19.4,-2,-6,3],[lead,0,0]];
    function position(time) {
        return [path(time,rail),path(time,crane),path(time,carriage)];
    }
    // The towers share a paving datum. The crossing is almost 50 m
    // behind them, so its projected height varies independently.
    function aim(eye,time) {
        const [x,y,z]=eye;
        const centre=mix(2634,929,ease((time-8.1)/10.7));
        const pan=Math.atan2(x,centre-z);
        const a=Math.cos(pan),b=Math.sin(pan);
        const pick=(u,v,h)=>Math.atan2(y+h,(v-z)*a-(u-x)*b);
        const points=[pick(0,5618,8139),pick(-1469,1212,5267),pick(1469,1212,5267)];
        const high=points.reduce((p,q)=>.5*(p+q+Math.hypot(p-q,.016)));
        const floor=pick(0,33,-185);
        return {pan,high,floor};
    }
    // Expose the depth reference from the sill, on axis. This camera
    // never goes on screen. Its samples stay anchored in world space.
    function survey(view,w,h) {
        view.eye=[0,0,-6250];
        view.pan=view.tilt=view.roll=view.x=0;
        view.focal=Math.min(h*.983,w*.817);
        view.y=.369*view.focal;
    }
    function register(v,time) {
        if(time===undefined)return;
        const w=v.width,h=v.height;
        v.exposure=time;
        v.imprint=(time-3.59)*.331;
        const [lunarPan,lunarTilt]=moon;
        v.celestial=[lunarPan,lunarTilt];
        if(time>=lead)return;
        // The descent has its own camera transform while the performance
        // continues on a single clock, all the way back into the trees.
        if(typeof window!=='undefined' && window.polarisStride && v.gait) {
            const seconds=time-lead;
            const walker=window.polarisStride.sample(seconds);
            v.cue=seconds-5.2;
            v.body=walker.body;
            v.feet=walker.feet;
            v.gait=[walker.phase,1,seconds>=-window.polarisStride.runIn?1:0];
        }
        const descent=ease((time-16.39)/(lead-16.39));
        const pitch=ease((time-3.54)/5.061);
        const open=ease((time-2.83)/5.29);
        const westerly=ease((time-2.71)/5.91);
        const orbit=ease((time-6.18)/16.61);
        const body=position(time,v.eye[0]);
        const {pan:rig,high:horizon,floor}=aim(body,time);
        const sweep=horizon-floor;
        // Gradually walk the focal plane down the towers before the
        // arch fills the frame. Do not zoom out as the camera advances.
        const lensStop=Math.min(time,13.527);
        const anchor=aim(position(lensStop),lensStop);
        const pivot=anchor.floor+.214*(anchor.high-anchor.floor);
        const angle=mix(pivot,-.086,ease((time-13.527)/8.35));
        const top=Math.tan(anchor.high-pivot);
        const below=Math.tan(anchor.floor-pivot);
        const safety=w/h<1.33?.798:w/h>2.1?.814:.822;
        const focal=Math.min(h*safety/(top-below),w*1.077);
        const sway=Math.sin(Math.PI*orbit)**2;
        const line=(top+below)*.5*focal-.013*h;
        // The moon starts at the wick's position. Ease the lens up and
        // away from the ember as we pass through the moving clouds.
        const nudge=ease((time-1.29)/4.36);
        const original=Math.max(w/815,h/493)*.925;
        const width=w*.925/original,height=h*.925/original;
        const srcX=Math.max(width/2+5,313+width*(h>=w?-.105:.155));
        const srcY=Math.max(height/2+6,183+height*(h>=w?.18:.079));
        const frameX=(313-srcX)*original/.925;
        const frameY=(183-srcY)*original/.925;
        v.eye=body;
        v.focal=mix(mix(original*929*(1-.069*nudge),focal,open),v.focal,descent);
        // Ease from a view of the whole front to a composition shared
        // by the traveller and the doorway. Keep the horizontal field
        // slightly wider for the approach, especially in scope.
        const enter=ease((time-16.811)/5.64);
        const accompany=path(time,[[16.811,-.294,0],[19,-.251,.016],
            [21,-.167,.052],[22.95,-.102,-.003],[lead,-.102,0]]);
        v.pan=mix(mix(lunarPan-.019*nudge,rig,westerly),accompany,enter);
        v.tilt=mix(mix(lunarTilt-.024*nudge,angle,pitch),v.tilt,descent);
        v.x=frameX*(1-open);
        v.y=mix(mix(frameY,line,pitch),v.y,descent);
        v.roll+=.0041*sway-.0052*Math.sin(pitch*Math.PI)**2;
    }
    const course=`
        // The first step establishes the floor. Warmth rises through
        // the portal, divides into the aisles, then reaches the copper.
        float arrival(vec3 p,float r) {
            // Express the lighting wave in bays while retaining a true
            // centimetre scale at the step and around the traveller.
            p.xy=vec2(p.x*.3125,(p.y-166.)*.3125+166.);
            float court=1.-smoothstep(110.,930.,p.z);
            float buttress=1.-smoothstep(65.,365.,abs(abs(p.x)-462.));
            float aisle=smoothstep(437.,1230.,abs(p.x));
            float variation=.048*sin(.014*p.x+.001*p.z)+.027*sin(.027*p.y+.0035*p.x);
            float tower=.42*smoothstep(514.,2032.,-p.y);
            float trunk=.89*smoothstep(-311.,1137.,-p.y);
            return min(3.39,1.989+trunk+tower+.176*aisle-.087*buttress-.446*court+variation);
        }
    `;
    // Measured door rebates. Put the pin at the rear arris and plane
    // a small meeting bevel. Each edge stays inside its own swing circle.
    const door=Object.freeze({pin:124.32,back:11.19,face:929.,width:.982,clear:.032,sill:119.27});
    function leaf(x,y,z,angle) {
        const {pin,back,face,width,clear,sill}=door;
        const d=z-back;
        const radius=Math.min(pin-Math.abs(x)*width,Math.sqrt(Math.max(0,(pin-clear)**2-d*d)));
        return [(x<0?-1:1)*(pin-radius*Math.cos(angle)+d*Math.sin(angle)),
            Math.min(sill,y),face+back+radius*Math.sin(angle)+d*Math.cos(angle)];
    }
    // Leave the meeting stiles clear a fraction before the first push.
    const sealOpacity=cue=>1-ease((cue+.633)/.595);
    const flight={lead,moon,follow,rig,survey,position,register,course,aim,leaf,door,sealOpacity};
    if(typeof module==='object' && module.exports)module.exports=flight;
    else window.polarisFlight=flight;
})();
