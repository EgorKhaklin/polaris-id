// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    // This file also runs in a worker of its own (see cut): there is no page there, and nobody who waits.
    const BESIDE = typeof document === 'undefined', SRC = BESIDE ? '' : document.currentScript?.src;
    // Beside the page nothing is drawn with the graphics chip: the page needs it for itself.
    const PEN = BESIDE ? {willReadFrequently:true} : undefined;
    const blank = (w, h) => {
        if (BESIDE) return new OffscreenCanvas(w,h);
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        return canvas;
    };

    // No timeouts or second scroll loop. A reversal can start at any point.
    // The statues and both lines take the first 1/1.476 of the scroll. The
    // rest follows the rose out of his hand, all the way to the seal.
    const SPAN = 1.476;
    function journey(t) {
        const at = t*SPAN;
        function ease(start, end) {
            const x = Math.max(0, Math.min(1, (at-start)/(end-start)));
            return x*x*(3-2*x);
        }
        return {
            at,
            glide: ease(.022,.33),
            reveal: ease(.02,.14),
            // Her three lines stay a moment longer than the first light on him.
            spoken: ease(.042,.148),
            hand: ease(.018,.17),
            petals: ease(.129,.201),
            torch: ease(.208,.368),
            neck: ease(.328,.418),
            crack: ease(.385,.56),
            // The light gathers, and most of it leaves with the spark.
            ember: ease(.45,.58)*(1-.62*ease(.6,.74)),
            // Arrive at the outstretched hand. Hold the two figures in
            // that frame for both lines, then move in on the flower.
            pan: ease(.28,.38),
            title: ease(.39,.501)*(1-ease(.66,.76)),
            parting: 1-ease(.66,.76),
            token: ease(.435,.545)*(1-ease(.675,.775)),
            // Near enough to see how he holds it. His arm stays in the moonlight until the camera has left it behind.
            push: .8*ease(.6,1.06),
            dusk: .36*ease(.74,1),
            fade: ease(.7,.86),
            // In a narrow window there is no room for her beside the words. She steps back into the dark once the light has left her.
            aside: ease(.3,.42)
        };
    }
    // His face is 13% of the width of the stone beyond the left edge of
    // her photograph. Leave the space ahead of him, towards the two hands.
    function frame(cue, width, height, stone, brow) {
        const reach = Math.max(0, 1.13*stone - (width < height ? .83 : .80)*width);
        const portrait = width < height;
        const run = Math.min(width*(portrait ? .032 : .036),stone*.052);
        const fall = .175*(height*.36 + stone*.16);
        const x = reach*cue.glide - run*cue.pan;
        const y = (height*.5-brow-stone*.642)*cue.glide - fall*cue.pan;
        return {
            x, y,
            titleX: stone - width*.06 - x,
            titleY: height*(portrait ? .75 : .63) - brow - y
        };
    }

    // The first part of the desktop print is vaulted ceiling. The section
    // scrolls normally up to its top, then the camera crosses that ceiling.
    function arrival(top, start, sy) {
        return Math.max(0,start-Math.max(top,sy));
    }

    // Center in the original 1672px courtyard. One lamp passes over
    // both hands. Follow the folds down to his chest and round the
    // collar before climbing the neck. The two arcs overlap at the turn.
    function lampPosition({hand,petals,torch,neck}) {
        const sleeve = Math.sin(torch*Math.PI);
        return {
            x: 1280-540*hand+64*Math.sin(hand*Math.PI)-163*petals-768*torch+115*sleeve+136*neck,
            y: 275+460*hand+218*petals+450*torch+204*sleeve-328*neck
        };
    }

    // The light has a body: a spark that floats beside whatever it lights. It comes to her cheek from the arch, goes down
    // before her arm, drops from her fingers to the rose, and climbs before him until it stands at his eye.
    const LEAD = [[-93,29],[-150,70],[45,165],[105,-62],[190,-190],[205,-70]];
    function sparkPosition(cue) {
        const lamp = lampPosition(cue), {hand,petals,torch,neck} = cue;
        const way = [Math.sin(Math.PI*hand),hand*(1-petals),petals*(1-torch),torch*(1-neck),neck], rest = 1-hand;
        const lead = n => rest*LEAD[0][n]+way[0]*(1-rest)*rest*4*(LEAD[1][n]-.5*(LEAD[0][n]+LEAD[2][n]))+way.slice(1).reduce((sum,k,i) => sum+k*LEAD[i+2][n],0);
        return {x:lamp.x+lead(0),y:lamp.y+lead(1)};
    }

    // Smooth small trackpad steps on the existing frame clock. No lag
    // on a jump, at either boundary, or when restoring a saved position.
    function follow(target, previous, elapsed, start, end) {
        const span = end-start;
        if (!(previous > start && previous < end && target > start && target < end) ||
            !(elapsed > 0 && elapsed < 90) || Math.abs(target-previous) > .09*span) return target;
        const gap = previous-target;
        const trail = Math.min(Math.abs(gap)*Math.exp(-elapsed/35),
            span*.021, (end-target)*.6, (target-start)*.6);
        return trail < .08 ? target : target + Math.sign(gap)*trail;
    }

    // Where the head of the flower is on the stone, and how large.
    function flower(stone) {
        const wide = 72*1.39/PRINT*stone, tall = 82*1.39/PRINT*stone, lean = Math.PI/5;
        const across = .016*wide, down = -.74*tall;
        return {
            x: .3348*stone + across*Math.cos(lean) - down*Math.sin(lean),
            y: .6127*stone + across*Math.sin(lean) + down*Math.cos(lean),
            wide, ratio: tall/wide
        };
    }

    // Both statues used to be masked and graded again on every frame. Cut
    // each print once, in its own 1672px units, and only move the result.
    // The live masks stay in the stylesheet until these plates are ready.
    // From his face the spark flies along his collar, elbow and forearm to the rose (ARM in passage.js), and the warm light on the marble goes with it.
    const SLEEVE = [[-55,1075],[-55,1075],[-40,1130],[73,1194],[238,1167],[370,1076],[457,966],[527,877],[527,877]];
    function downArm(at) {
        const s = Math.max(0,Math.min(1,(at-.59)/.381)), way = s*s*(3-2*s)*(SLEEVE.length-3), i = Math.min(SLEEVE.length-4,Math.floor(way)), t = way-i, [a,b,c,d] = SLEEVE.slice(i,i+4);
        const [x,y] = [0,1].map(n => b[n]+.5*t*(c[n]-a[n]+t*(2*a[n]-5*b[n]+4*c[n]-d[n]+t*(3*(b[n]-c[n])+d[n]-a[n]))));
        return {x,y};
    }
    const COLD = [.08,.3682,.0443,.0298,.1281,.3631,.0458,.0325,.1417,.4476,.0152,.0365];
    const WARM = [.3331,1.0531,.1199,0,.2608,.8246,.094,0,.172,.5431,.0619,0];
    const PRINT = 1672, TALL = 1.44*PRINT, ROSE = 941, REACH = 874;
    const LEFT = 585, FOOT = 2360, LAMP = [590,716,1082,1244];
    // All of it is worked out between two frames, a few rows at a time, so nothing waits for the page to lie still.
    const idle = () => BESIDE ? null : window.PolarisGL.pause(), lull = () => BESIDE ? null : window.PolarisGL.lull ? window.PolarisGL.lull() : idle();
    const spent = () => !BESIDE && window.PolarisGL.spent();
    const rows = (count, work) => { if (!BESIDE) return window.PolarisGL.rows(count,work); for (let i = 0; i < count; i++) work(i); };
    function plate(x, y, width, height, scale) {
        const canvas = blank(Math.round(width*scale),Math.round(height*scale));
        const ink = canvas.getContext('2d',PEN);
        ink.setTransform(scale,0,0,scale,-x*scale,-y*scale);
        ink.imageSmoothingQuality = 'high';
        return ink;
    }
    function disc(ink, x, y, rx, ry, solid) {
        ink.save();
        ink.translate(x,y);
        ink.scale(rx,ry);
        const light = ink.createRadialGradient(0,0,0,0,0,1);
        light.addColorStop(0,'#000');
        light.addColorStop(solid,'#000');
        light.addColorStop(1,'#0000');
        ink.fillStyle = light;
        ink.fillRect(-1,-1,2,2);
        ink.restore();
    }
    function cool(ink, x, y, rx, ry) {
        ink.save();
        ink.translate(x,y);
        ink.scale(rx,ry);
        // First without color, then with the little that the moon gives.
        for (const [mode,color] of [['saturation','128,128,128'],['multiply','196,212,238']]) {
            const moon = ink.createRadialGradient(0,0,0,0,0,1);
            for (const [at,alpha] of [[0,1],[.62,1],[1,0]]) moon.addColorStop(at,'rgba('+color+','+alpha+')');
            ink.globalCompositeOperation = mode;
            ink.fillStyle = moon;
            ink.fillRect(-1,-1,2,2);
        }
        ink.restore();
    }
    function fade(ink, stops, across, down) {
        const light = ink.createLinearGradient(0,0,across,down);
        for (const [at,alpha] of stops) light.addColorStop(Math.max(0,Math.min(1,at)),'rgba(0,0,0,'+alpha+')');
        ink.fillStyle = light;
        ink.fillRect(0,0,PRINT,TALL);
    }
    // The photographs show their nails as if inked. In marble they are a change of plane, no more.
    const NAILS = {her:[[664,1569,14,15]],him:[[795,582,17,12]]};
    function quiet(ink, x, y, rx, ry) {
        const {a:k,e,f} = ink.getTransform(), w = Math.round(2*rx*k), h = Math.round(2*ry*k), left = Math.round(k*(x-rx)+e), top = Math.round(k*(y-ry)+f);
        const small = blank(Math.max(2,Math.round(2*rx/3.2)),Math.max(2,Math.round(2*ry/3.2))), soft = blank(w,h);
        const pen = small.getContext('2d',PEN), wash = soft.getContext('2d',PEN);
        pen.imageSmoothingQuality = wash.imageSmoothingQuality = 'high';
        pen.drawImage(ink.canvas,left,top,w,h,0,0,small.width,small.height);
        wash.drawImage(small,0,0,w,h);
        wash.globalCompositeOperation = 'destination-in';
        disc(wash,w/2,h/2,w/2,h/2,.5);
        ink.save();
        ink.setTransform(1,0,0,1,0,0);
        ink.globalAlpha = .74;
        ink.drawImage(soft,left,top);
        ink.restore();
        small.width = soft.width = 0;
    }
    // The same grade as the stylesheet, on the side of the print he fills.
    let cold = null;
    function grade(image, tone) {
        return tone === COLD ? cold ||= etch(image,tone) : etch(image,tone);
    }
    // The cold stone is wanted twice, for the shape of him and for what the moon shows of him.
    function done() {
        cold?.then(canvas => { canvas.width = 0; },() => {});
        cold = null;
    }
    async function etch(image, tone) {
        const canvas = blank(REACH,ROSE), ink = canvas.getContext('2d',{willReadFrequently:true});
        await idle();
        ink.drawImage(image,0,0,PRINT,ROSE);
        await idle();
        const print = ink.getImageData(0,0,REACH,ROSE), data = print.data;
        unstem(data);
        const [a,b,c,d,e,f,g,h,i,j,k,l] = tone;
        await rows(ROSE,y => { for (let n = 4*y*REACH, to = n+4*REACH; n < to; n += 4) {
            const red = data[n], green = data[n+1], blue = data[n+2];
            data[n] = a*red+b*green+c*blue+d*255;
            data[n+1] = e*red+f*green+g*blue+h*255;
            data[n+2] = i*red+j*green+k*blue+l*255;
            // By the lamp the shadows of the stone are browner and its lights paler, on him as on her.
            if (tone === WARM) {
                const lit = Math.min(1,data[n+1]/175);
                data[n+1] *= .96+.055*lit;
                data[n+2] *= .76+.33*lit;
            }
        } });
        await idle();
        ink.putImageData(print,0,0);
        for (const nail of NAILS.him) { await idle(); quiet(ink,...nail); }
        return canvas;
    }
    // The photograph has a stem of its own between his fingers. The rose
    // brings another, so below his thumb the marble closes over the first.
    const STEM = [[800,600],[795,610],[791,621],[788,634]];
    function unstem(data) {
        const from = 4*596*REACH, part = new Uint8ClampedArray(data.subarray(from,4*640*REACH));
        const read = n => part[n-from];
        for (let i = 1; i < STEM.length; i++) {
            const [x0,y0] = STEM[i-1], [x1,y1] = STEM[i];
            for (let y = y0; y < y1; y++) {
                const middle = x0+(x1-x0)*(y-y0)/(y1-y0), ends = 1-Math.max(0,(y-626)/8);
                for (let x = Math.round(middle-10); x <= middle+10; x++) {
                    const off = Math.abs(x-middle), cover = ends*Math.max(0,Math.min(1,(8.5-off)/3.5));
                    if (!cover) continue;
                    const n = 4*(y*REACH+x), side = (x-middle+11)/22;
                    const a = 4*(y*REACH+Math.round(middle-11)), b = 4*(y*REACH+Math.round(middle+11));
                    // The grain comes from the marble next to it.
                    const like = 4*(y*REACH+x-24), base = 4*(y*REACH+x-27);
                    for (let c = 0; c < 3; c++) {
                        const tone = read(a+c)*(1-side)+read(b+c)*side+(read(like+c)-read(base+c))*.6;
                        data[n+c] = read(n+c)*(1-cover)+tone*cover;
                    }
                }
            }
        }
    }
    // The flower is held between his thumb and finger. The end of its stem
    // comes out under the thumb and crosses the palm.
    const TAIL = [[797,589.5],[787.4,597.6],[777.2,606.2],[766.4,616.4],[760.6,622.6]];
    function tail(ink, dark) {
        const way = (dx, dy) => {
            ink.beginPath();
            ink.moveTo(TAIL[0][0]+dx,TAIL[0][1]+dy);
            for (let n = 1; n < TAIL.length-1; n++) ink.quadraticCurveTo(TAIL[n][0]+dx,TAIL[n][1]+dy,...(n === TAIL.length-2 ? [TAIL[n+1][0]+dx,TAIL[n+1][1]+dy] : [(TAIL[n][0]+TAIL[n+1][0])/2+dx,(TAIL[n][1]+TAIL[n+1][1])/2+dy]));
            ink.stroke();
        };
        ink.save();
        // Only from under the thumb.
        ink.beginPath();
        for (const [x,y] of [[700,601.5],[770,600.8],[779,598.6],[788,597],[798,597.2],[806,599],[840,640],[700,680]]) ink.lineTo(x,y);
        ink.clip();
        ink.lineCap = 'butt';
        ink.save();
        ink.translate(803.5,598.8);
        ink.scale(9,4.4);
        const shade = ink.createRadialGradient(0,0,0,0,0,1);
        shade.addColorStop(0,dark ? 'rgba(12,14,19,.62)' : 'rgba(5,6,9,.94)');
        shade.addColorStop(.55,dark ? 'rgba(12,14,19,.46)' : 'rgba(5,6,9,.8)');
        shade.addColorStop(1,'rgba(5,6,9,0)');
        ink.fillStyle = shade;
        ink.fillRect(-1,-1,2,2);
        ink.restore();
        for (const [wide,alpha] of [[6.4,.09],[4.6,.16],[3.2,.28]]) { ink.lineWidth = wide; ink.strokeStyle = 'rgba(4,5,8,'+alpha+')'; way(1.2,1.6); }
        for (const [wide,shade,dx,dy] of dark ? [[2.5,'#0d0f13',0,0],[2,'#151920',-.1,-.16],[1.2,'#1f252e',-.3,-.38],[.45,'#333b47',-.55,-.7]] :
            [[2.5,'#100907',0,0],[2,'#20120c',-.1,-.16],[1.2,'#351d13',-.3,-.38],[.45,'#573522',-.55,-.7]]) { ink.lineWidth = wide; ink.strokeStyle = shade; way(dx,dy); }
        // The cut end.
        ink.fillStyle = dark ? '#262c35' : '#46291b';
        ink.beginPath();
        ink.ellipse(...TAIL[TAIL.length-1],1.22,.62,.8,0,7);
        ink.fill();
        ink.restore();
    }
    // The hand up close, for which the photograph is too small: the marble without a light of its own,
    // and which way it faces at every point. passage.js lights it together with the rose.
    const PALM = [520,520,360,240];
    async function palm(dots) {
        const [left,top,wide,high] = PALM, [marble,form] = [['hand','bf46a51d12ab'],['hand-form','dc37b25de731']].map(([name,mark]) => {
            const picture = new Image();
            picture.src = 'cathedral/'+name+'.webp?v='+mark;
            return picture;
        });
        await Promise.all([marble,form].map(window.PolarisGL.arrive));
        const canvas = document.createElement('canvas');
        canvas.width = Math.min(marble.naturalWidth,Math.round(wide*dots));
        canvas.height = Math.round(canvas.width*high/wide);
        const ink = canvas.getContext('2d');
        ink.imageSmoothingQuality = 'high';
        ink.drawImage(marble,0,0,canvas.width,canvas.height);
        // Between his thumb and his finger it is dark. Without this the small hand of the photograph behind shows through.
        ink.globalCompositeOperation = 'destination-over';
        ink.setTransform(canvas.width/1536,0,0,canvas.height/1024,0,0);
        ink.beginPath();
        for (const [x,y] of [[1008,358],[1060,335],[1110,335],[1160,330],[1225,296],[1235,318],[1180,352],[1130,370],[1080,376],[1020,378]]) ink.lineTo(x,y);
        ink.fill();
        return {canvas,form,left,top,wide,high};
    }
    // The marble is a shell, and there is gold under it. A fracture runs from
    // his lower lid to the jaw, with two flakes gone. Everything that stays the
    // same is worked out once from his photograph: how far each point is from
    // the opening, the cut side of the stone, and the gold at the bottom.
    // Units are those of the print.
    const CRACK = [292,482,58,90], FINE = 4, SHELL = 1.15;
    const SEAMS = [
        {line:[[333,491],[332.2,497],[329.4,503.5],[328.4,511],[324.6,518.6],[323.6,527],[319.6,535],[317.8,544],[312.6,552.4],[309.4,561]],from:0,to:.84,wide:1.02},
        {line:[[328.4,511],[322,513.4],[316.4,518],[309.2,519.6],[303.4,524.4]],from:.3,to:.78,wide:.62},
        {line:[[323.6,527],[327.2,531.4],[328.6,537.4],[332.4,541.6]],from:.5,to:.86,wide:.5},
        {line:[[317.8,544],[312.2,544.8],[306.4,548.6]],from:.66,to:.96,wide:.44},
        {line:[[329.4,503.5],[333.4,506.4],[336.6,506.2]],from:.2,to:.46,wide:.46}
    ];
    const FLAKES = [
        {line:[[328.7,510.6],[324.8,518.6],[320.6,519.4],[319,516.4],[322.2,513]],from:.42},
        {line:[[323.8,526.4],[326,530],[323.6,534],[319.8,534.8]],from:.62}
    ];
    const step = (from, to, x) => { x = Math.max(0,Math.min(1,(x-from)/(to-from))); return x*x*(3-2*x); };
    const chance = (i, n) => { const x = Math.sin(i*127.1+n*311.7)*43758.5453; return x-Math.floor(x); };
    const cloud = (x, y, n) => {
        const i = Math.floor(x), j = Math.floor(y), u = x-i, v = y-j, a = u*u*(3-2*u), b = v*v*(3-2*v);
        const at = (p, q) => chance(p+q*57,n);
        return (at(i,j)*(1-a)+at(i+1,j)*a)*(1-b)+(at(i,j+1)*(1-a)+at(i+1,j+1)*a)*b;
    };
    let shell;
    function sliver(marble) {
        const w = CRACK[2]*FINE, h = CRACK[3]*FINE, ink = blank(w,h).getContext('2d',{willReadFrequently:true});
        ink.imageSmoothingQuality = 'high';
        ink.drawImage(marble,...CRACK,0,0,w,h);
        return ink.getImageData(0,0,w,h).data;
    }
    async function survey(stone) {
        const w = CRACK[2]*FINE, h = CRACK[3]*FINE, size = w*h, gap = new Float32Array(size), born = new Float32Array(size);
        const runs = SEAMS.map((seam,n) => ({...seam,line:[0,1].reduce((line,pass) => line.flatMap((p,i) => {
            const q = line[i+1];
            if (!q) return [p];
            const k = [.13,.17][pass]*(chance(i*3+pass*50,n+7)*2-1);
            return [p,[(p[0]+q[0])/2+(q[1]-p[1])*k,(p[1]+q[1])/2-(q[0]-p[0])*k]];
        }),seam.line)}));
        const part = (a, b, i, count) => { const ex = b[0]-a[0], ey = b[1]-a[1]; return {ax:a[0],ay:a[1],ex,ey,whole:ex*ex+ey*ey,i,count}; };
        for (const run of runs) run.parts = run.line.slice(1).map((q,i,all) => part(run.line[i],q,i,all.length));
        const flakes = FLAKES.map(({line,from}) => ({from,parts:line.map((p,i) => part(p,line[(i+1)%line.length],i,1)),
            box:[Math.min,Math.max].flatMap(end => [0,1].map(n => end(...line.map(p => p[n]))))}));
        for (let p = 0; p < size; p++) {
            if (p%w === 0 && spent()) await idle();
            const x = CRACK[0]+(p%w+.5)/FINE, y = CRACK[1]+((p/w|0)+.5)/FINE;
            let near = 30, when = 1;
            for (const {from,to,wide,parts} of runs) for (const {ax,ay,ex,ey,whole,i,count} of parts) {
                const t = Math.max(0,Math.min(1,((x-ax)*ex+(y-ay)*ey)/whole)), dx = x-ax-ex*t, dy = y-ay-ey*t, away = Math.sqrt(dx*dx+dy*dy);
                // No seam is wider than this, so what lies further off can't be the nearest one.
                if (away-1.25*wide >= near) continue;
                const run = (i+t)/count, far = away-wide*(.45+.8*cloud(run*9,1,wide*50))*(1-run**1.6);
                if (far < near) { near = far; when = from+(to-from)*run; }
            }
            for (const {from,parts,box} of flakes) {
                if (x < box[0]-near || x > box[2]+near || y < box[1]-near || y > box[3]+near) continue;
                let far = 900, inside = false;
                for (const {ax,ay,ex,ey,whole} of parts) {
                    const t = Math.max(0,Math.min(1,((x-ax)*ex+(y-ay)*ey)/whole)), dx = x-ax-ex*t, dy = y-ay-ey*t;
                    far = Math.min(far,dx*dx+dy*dy);
                    if (ay > y !== ay+ey > y && x < ex*(y-ay)/ey+ax) inside = !inside;
                }
                far = inside ? -Math.sqrt(far) : Math.sqrt(far);
                if (far < near) { near = far; when = from; }
            }
            // Stone breaks along its grains. Further out nobody asks.
            gap[p] = near > 11 ? near : near+(cloud(x*.7,y*.7,3)-.5)*.62+(cloud(x*2.1,y*2.1,4)-.5)*.2;
            born[p] = when;
        }
        // rim, how deep the side is cut, and the gold with its own light
        const list = [], look = new Float32Array(size*8);
        for (let p = 0; p < size; p++) {
            if (p%w === 0 && spent()) await idle();
            const i = p%w, j = p/w|0;
            const frame = Math.min(1,Math.min(i,w-1-i,j,h-1-j)/14);
            if (gap[p] > 9 || !frame) continue;
            list.push(p);
            const x = i/FINE, y = j/FINE, o = 8*p;
            const pick = (dx, dy) => gap[Math.max(0,Math.min(h-1,j+dy))*w+Math.max(0,Math.min(w-1,i+dx))];
            const gx = pick(2,0)-pick(-2,0), gy = pick(0,2)-pick(0,-2), long = Math.hypot(gx,gy) || 1;
            // The lamp is ahead of his face and a little below.
            look[o] = (gx*.72+gy*.69)/long;
            let depth = 1;
            for (let s = 1; s <= 10; s++) if (pick(Math.round(-.62*SHELL*FINE*s/10),Math.round(-.78*SHELL*FINE*s/10)) > 0) { depth = s/10; break; }
            look[o+1] = depth;
            const bend = cloud(x*.35,y*.35,11)*5, leaf = cloud(x*.62+bend,y*.62-bend,12)*.6+cloud(x*1.7-bend,y*1.7,13)*.4;
            look[o+2] = step(.22,.82,leaf);
            look[o+3] = step(0,1.1,-gap[p]);
            look[o+4] = frame;
            look[o+5] = cloud(x*3.1,y*3.1,14);
            look[o+6] = born[p];
            look[o+7] = Math.max(.25,(.3*stone[4*p]+.59*stone[4*p+1]+.11*stone[4*p+2])/110);
        }
        return {list,look,gap,stone};
    }
    function fracture(ink, open, ember) {
        if (!shell) return;
        const {list,look,gap,stone} = shell, image = shell.image ||= new ImageData(CRACK[2]*FINE,CRACK[3]*FINE), data = image.data;
        for (const p of list) {
            const o = 8*p, n = 4*p, when = look[o+6], grown = step(when,when+.2,open*1.2);
            if (!grown) { data[n+3] = 0; continue; }
            const far = gap[p]+(1-grown)*2.4, heat = step(0,1,ember*1.7-when*.7)*look[o+4], grit = look[o+5], luma = look[o+7];
            let r = 0, g = 0, b = 0, a = 0;
            const over = (cr, cg, cb, ca) => { r = cr*ca+r*(1-ca); g = cg*ca+g*(1-ca); b = cb*ca+b*(1-ca); a = ca+a*(1-ca); };
            const out = Math.max(0,far);
            // Light comes up through the stone itself, and keeps its texture.
            const through = heat*(.5*Math.exp(-out/1.5)+.34*Math.exp(-out/4.2));
            over(Math.min(255,206*luma+46),Math.min(255,118*luma+14),44*luma,through);
            // The edge is chipped: a worn bevel, then a shadow on the far side.
            const facing = look[o], edge = Math.exp(-(((out-.42)/.46)**2))*grown;
            if (facing > 0) over(Math.min(255,stone[n]*1.42+30),Math.min(255,stone[n+1]*1.38+24),stone[n+2]*1.3+16,edge*facing*(.28+.5*grit));
            else over(stone[n]*.3,stone[n+1]*.26,stone[n+2]*.24,-edge*facing*(.4+.3*grit));
            const inside = 1-step(-.34,.2,far);
            if (inside) {
                const depth = look[o+1], leaf = look[o+2], middle = look[o+3];
                if (depth < 1) {
                    // The cut side of the shell, lit from below.
                    const cold = .5*(1-.72*depth)*(.75+.5*grit), warm = heat*(.22+.78*depth)*(.72+.5*grit);
                    over(Math.min(255,stone[n]*cold+250*warm),Math.min(255,stone[n+1]*cold+146*warm),stone[n+2]*cold+44*warm,inside);
                } else {
                    const shine = .11+heat*(.24+.56*leaf+.3*middle);
                    const pale = heat*step(.62,1.1,leaf*.62+middle*.6);
                    over(Math.min(255,246*shine+20*pale),Math.min(255,164*shine+70*pale),52*shine+96*pale,inside);
                }
            }
            if (!a) { data[n+3] = 0; continue; }
            data[n] = r/a; data[n+1] = g/a; data[n+2] = b/a; data[n+3] = 255*a;
        }
        ink.putImageData(image,0,0);
    }
    // The rose with no light near it. The same sums as in passage.js, where it goes on.
    async function asleep(flower, wide) {
        const [full,tall] = sizeOf(flower), w = Math.min(full,Math.ceil(wide)), h = Math.round(w*tall/full);
        const canvas = blank(w,h), lit = blank(w,h), ink = canvas.getContext('2d',{willReadFrequently:true});
        ink.drawImage(flower,0,0,w,h);
        await idle();
        {   // When the light comes, it comes from beside her hand: from the upper right. The photograph alone would be bright on the wrong side.
            const pen = lit.getContext('2d',PEN), from = pen.createLinearGradient(.95*w,.10*h,.22*w,.78*h);
            pen.drawImage(flower,0,0,w,h);
            for (const [at,shade] of [[0,'#fff'],[.42,'#d8c4c4'],[1,'#5c3a3f']]) from.addColorStop(at,shade);
            pen.globalCompositeOperation = 'multiply';
            pen.fillStyle = from;
            pen.fillRect(0,0,w,h);
            pen.globalCompositeOperation = 'destination-in';
            pen.drawImage(flower,0,0,w,h);
        }
        const print = ink.getImageData(0,0,w,h), data = print.data;
        await idle();
        await rows(h,y => { for (let n = 4*y*w, to = n+4*w; n < to; n += 4) {
            if (!data[n+3]) continue;
            // Its form stays in the cool light that is on the hand: the lips of the petals catch the moon, the folds are black, and a breath of its red is left.
            const form = Math.pow((.56*data[n]+.27*data[n+1]+.17*data[n+2])/135,1.5);
            data[n] = 8+64*form;
            data[n+1] = 8+36*form;
            data[n+2] = 11+46*form;
        } });
        ink.putImageData(print,0,0);
        return [lit,canvas];
    }
    // He stands in the dark of this room, not in that of his photograph. What is dim and
    // reaches the edge of the print is not him.
    // The curls at the back of his head are as dark as the room, so they are drawn round by hand.
    const CURLS = [[333,434],[327,407],[308,394],[280,390],[256,390],[227,401],[199,413],[172,430],[148,452],[135,474],[128,494],[120,513],[123,535],[122,551],[129,564],[145,576],[140,597],[147,609],[161,624],[186,617],[212,600],[242,545],[290,505]];
    async function figure(marble) {
        const data = marble.getContext('2d',PEN).getImageData(0,0,REACH,ROSE).data, size = REACH*ROSE;
        await idle();
        const luma = new Float32Array(size), outside = new Uint8Array(size), queue = [];
        await rows(ROSE,y => { for (let n = y*REACH, to = n+REACH; n < to; n++) luma[n] = .3*data[4*n]+.59*data[4*n+1]+.11*data[4*n+2]; });
        const mark = blank(360,640), chalk = mark.getContext('2d',{willReadFrequently:true});
        chalk.beginPath();
        for (const point of CURLS) chalk.lineTo(...point);
        chalk.fill();
        const curls = chalk.getImageData(0,0,360,640).data;
        mark.width = 0;
        const dark = n => {
            const x = n%REACH, y = n/REACH|0;
            if (x < 360 && y < 640 && curls[4*(y*360+x)+3] > 127) return false;
            let sum = 0, count = 0;
            for (let v = Math.max(0,y-1); v <= Math.min(ROSE-1,y+1); v++) for (let u = Math.max(0,x-1); u <= Math.min(REACH-1,x+1); u++) { sum += luma[v*REACH+u]; count++; }
            return sum/count < 22;
        };
        const visit = n => { if (!outside[n] && dark(n)) { outside[n] = 1; queue.push(n); } };
        for (let x = 0; x < REACH; x++) visit(x);
        for (let y = 0; y < ROSE*.7; y++) visit(y*REACH+REACH-1);
        // A little at a time, so that the page goes on moving.
        let turns = 0;
        while (queue.length) {
            if ((++turns&2047) === 0 && spent()) await idle();
            const n = queue.pop(), x = n%REACH, y = n/REACH|0;
            if (x) visit(n-1);
            if (x < REACH-1) visit(n+1);
            if (y) visit(n-REACH);
            if (y < ROSE-1) visit(n+REACH);
        }
        // Of the rest, only the piece that is him. The room behind has bright spots too.
        await idle();
        const him = new Uint8Array(size), todo = [640*REACH+230];
        while (todo.length) {
            if ((++turns&8191) === 0 && spent()) await idle();
            const n = todo.pop();
            if (n < 0 || n >= size || him[n] || outside[n]) continue;
            him[n] = 1;
            const x = n%REACH;
            if (x) todo.push(n-1);
            if (x < REACH-1) todo.push(n+1);
            todo.push(n-REACH,n+REACH);
        }
        await idle();
        // The lit hem of a cloth that is itself too dark to be seen would hang behind his elbow like a thread.
        const hem = [[566,866],[598,842],[613,828],[616,941],[540,941]];
        for (let y = 828; y < ROSE; y++) for (let x = 540; x < 617; x++) {
            let within = false;
            for (let i = 0, j = hem.length-1; i < hem.length; j = i++) if (hem[i][1] > y !== hem[j][1] > y && x < (hem[j][0]-hem[i][0])*(y-hem[i][1])/(hem[j][1]-hem[i][1])+hem[i][0]) within = !within;
            if (within) him[y*REACH+x] = 0;
        }
        const sheet = blank(REACH,ROSE), half = blank(Math.round(.7*REACH),Math.round(.7*ROSE));
        const ink = sheet.getContext('2d',PEN), pen = half.getContext('2d',PEN), cover = ink.createImageData(REACH,ROSE);
        await rows(ROSE,y => { for (let n = y*REACH, to = n+REACH; n < to; n++) cover.data[4*n+3] = him[n] ? 255 : 0; });
        ink.putImageData(cover,0,0);
        await idle();
        // A soft edge: smaller and back again.
        pen.imageSmoothingQuality = ink.imageSmoothingQuality = 'high';
        pen.drawImage(sheet,0,0,half.width,half.height);
        ink.clearRect(0,0,REACH,ROSE);
        ink.drawImage(half,0,0,REACH,ROSE);
        half.width = 0;
        return sheet;
    }
    const sizeOf = picture => [picture.naturalWidth || picture.width,picture.naturalHeight || picture.height];
    // The whole of it is worked out beside the page, and only the finished plates come back. The page never waits for it.
    let bench = null;
    function beside(order, close, broken) {
        return new Promise((yes,no) => {
            let plates = null;
            const hand = bench = new Worker(SRC), end = why => { hand.terminate(); if (bench === hand) bench = null; if (why) no(why); };
            hand.onerror = event => { event.preventDefault?.(); end(new Error('no worker')); };
            hand.onmessage = ({data}) => {
                if (data.why) return end(new Error(data.why));
                if (data.plates) { plates = data.plates; if (!close) yes(plates); return; }
                shell = data.shell;
                end();
                if (close) yes(plates); else broken();
            };
            hand.postMessage({order,known:!!shell});
        });
    }
    if (BESIDE) {
        self.onmessage = async event => {
            // Only the page that made this worker can speak to it, and such a message names no origin.
            if (event.origin && event.origin !== self.location.origin) return;
            const {order,known} = event.data;
            try {
                const open = async ([name,source]) => { let answer = await fetch(source); if (!answer.ok) answer = await fetch(source,{cache:'reload'}); if (!answer.ok) throw new Error(name); return [name,await createImageBitmap(await answer.blob())]; };
                const pictures = Object.fromEntries(await Promise.all(Object.entries(order.sources).map(open)));
                let stone = null;
                const plates = (await carve(order,pictures,marble => { if (!known) stone = sliver(marble); })).map(one => one.transferToImageBitmap());
                self.postMessage({plates},plates);
                const shell = stone && await survey(stone);
                self.postMessage({shell},shell ? [shell.look.buffer,shell.gap.buffer,shell.stone.buffer] : []);
            } catch (error) { self.postMessage({why:String(error?.message || error)}); }
        };
        return;
    }
    const NAMES = ['cut-stone','cut-lamp','','','cut-cold','cut-warm'];
    async function cut(shot, rose, stone, small, close, broken) {
        rose.loading = 'eager';
        const marble = shot.querySelector('.print'), lamp = shot.querySelector('.lamp img');
        await Promise.all([rose,marble,lamp].map(window.PolarisGL.arrive));
        // The top edge differs between the two layouts. Read it as laid out.
        // Once they have been cut the photograph has no mask any more. For a new width it is read as if they had not.
        const once = shot.closest('.cut');
        once?.classList.remove('cut');
        const edge = getComputedStyle(shot).maskImage.split(/\),\s*linear-gradient/)[0], arch = [], tall = shot.offsetHeight;
        once?.classList.add('cut');
        edge.replace(/rgba?\(([^)]*)\)(?:\s+(-?[\d.]+)(px|%))?/g,(whole,color,at = 0,unit = '%') => {
            const part = color.split(',');
            arch.push([unit === 'px' ? at/tall : at/100,part.length > 3 ? +part[3] : 1]);
        });
        if (arch.length < 4) throw new Error('arch');
        const full = name => new URL(name,document.baseURI).href;
        const order = {stone,small,arch,dense:window.devicePixelRatio || 1,sources:{arm:full('cathedral/athena-arm.webp'),grain:full('grain.png'),
            flower:full('cathedral/rose-bloom.webp?v=0f3272b1845f'),rose:rose.currentSrc,marble:marble.currentSrc,lamp:lamp.currentSrc}};
        let plates = null;
        if (SRC && window.Worker && window.OffscreenCanvas?.prototype.transferToImageBitmap && window.ImageBitmapRenderingContext) {
            bench?.terminate();
            try {
                plates = (await beside(order,close,broken)).map(sheet => {
                    const canvas = blank(sheet.width,sheet.height);
                    canvas.getContext('bitmaprenderer').transferFromImageBitmap(sheet);
                    return canvas;
                });
            } catch { plates = null; }
        }
        if (!plates) {
            const pictures = {rose,marble,lamp};
            for (const name of ['arm','grain','flower']) { pictures[name] = new Image(); pictures[name].src = order.sources[name]; }
            await Promise.all(['arm','grain','flower'].map(name => window.PolarisGL.arrive(pictures[name])));
            await idle();
            // How he breaks takes as long as everything else together. Whoever does not stand before him yet need not wait for it.
            plates = await carve(order,pictures,async marble => {
                if (shell) return;
                await lull();
                const work = survey(sliver(marble)).then(done => { shell = done; });
                if (close) await work;
                else work.then(broken,error => console.warn('He stays whole.',error));
            });
        }
        plates.forEach((canvas,i) => { if (NAMES[i]) canvas.className = 'cut-plate '+NAMES[i]; });
        const [her,glow,lit,dark,cold,warm] = plates, night = document.createElement('span');
        night.className = 'asleep';
        night.append(lit,dark);
        return [her,glow,night,cold,warm];
    }
    async function carve({stone,small,arch,dense}, {arm,grain,flower,rose,marble,lamp}, breaks) {
        const dots = stone*Math.min(3,dense)/PRINT;
        const fine = Math.min(small ? 1 : 1.4,Math.max(.75,dots));
        const outline = plate(LEFT,0,PRINT-LEFT,FOOT,fine);
        disc(outline,.46*PRINT,.21*TALL,.1*PRINT,.17*TALL,.76);
        fade(outline,[[.4048,0],[.4072,1],[.94,1],[1,0]],PRINT,0);
        // Below the sill there is no wall left for the edge of her photograph to stand against.
        const gone = plate(0,0,PRINT,FOOT,.25);
        fade(gone,[[0,1],[.408,1],[.425,.93],[.445,.7],[.47,.3],[.495,.06],[.51,0]],PRINT,0);
        gone.globalCompositeOperation = 'destination-in';
        fade(gone,[[0,0],[.56,0],[.6,.2],[.65,.8],[.69,1],[1,1]],0,TALL);
        outline.globalCompositeOperation = 'destination-out';
        outline.drawImage(gone.canvas,0,0,PRINT,FOOT);
        outline.globalCompositeOperation = 'source-over';
        gone.canvas.width = 0;
        await idle();
        outline.drawImage(arm,590,1110,500,540);
        outline.globalCompositeOperation = 'destination-in';
        fade(outline,arch,0,TALL);
        // Under the sill the pillar runs out. Let that edge go dark softly.
        outline.globalCompositeOperation = 'destination-out';
        disc(outline,.4*PRINT,.95*TALL,.12*PRINT,.27*TALL,.5);
        await idle();
        const her = plate(LEFT,0,PRINT-LEFT,FOOT,fine);
        her.drawImage(marble,0,0,PRINT,sizeOf(marble)[1]*PRINT/sizeOf(marble)[0]);
        for (const nail of NAILS.her) { await idle(); quiet(her,...nail); }
        await idle();
        // She was painted beside a fire. Here only the moon is near, until the lamp comes: her edges keep their
        // brightness and take its color.
        for (const [x,y,rx,ry] of [[690,1520,118,150],[868,1665,64,200],[704,1330,46,96],[1186,1004,50,120],[1268,1106,40,26],[1257,1068,26,24],[891,1214,20,24],[834,1530,36,100]]) cool(her,x,y,rx,ry);
        // The fire lit her arm from below. The moon cannot reach that side.
        her.save();
        her.globalCompositeOperation = 'multiply';
        her.lineWidth = 9;
        her.lineCap = 'round';
        her.shadowColor = her.strokeStyle = 'rgba(26,29,36,.8)';
        her.shadowBlur = 5*fine;
        her.beginPath();
        for (const point of [[755,1481],[825,1494],[920,1503],[990,1502],[1040,1486]]) her.lineTo(...point);
        her.stroke();
        her.restore();
        await idle();
        her.globalAlpha = .057;
        her.save();
        her.scale(PRINT/stone,PRINT/stone);
        her.fillStyle = her.createPattern(grain,'repeat');
        her.fillRect(0,0,stone,1.44*stone);
        her.restore();
        await idle();
        her.globalAlpha = 1;
        her.globalCompositeOperation = 'destination-in';
        her.drawImage(outline.canvas,LEFT,0,PRINT-LEFT,FOOT);
        await idle();
        const glow = plate(...LAMP,small ? .8 : fine);
        glow.drawImage(lamp,...LAMP);
        for (const nail of NAILS.her) { await idle(); quiet(glow,...nail); }
        await idle();
        glow.globalCompositeOperation = 'destination-in';
        glow.drawImage(outline.canvas,LEFT,0,PRINT-LEFT,FOOT);
        outline.canvas.width = 0;
        await idle();
        const near = Math.min(small ? 1.15 : 1.7,Math.max(1,1.39*dots));
        const him = plate(0,0,REACH,ROSE,near);
        for (const [x,y,rx,ry,solid] of [[.14,.64,.12,.27,.78],[.14,.91,.23,.28,.67],[.36,.81,.12,.11,.65],
            [.42,.73,.09,.1,.69],[.46,.68,.07,.1,.74],[.49,.6,.045,.11,.69]]) disc(him,x*PRINT,y*ROSE,rx*PRINT,ry*ROSE,solid);
        him.globalCompositeOperation = 'destination-in';
        fade(him,[[0,0],[.04,1],[.5165,1],[.5212,0],[1,0]],PRINT,0);
        fade(him,[[0,0],[.08,0],[.33,1],[.87,1],[1,0]],0,ROSE);
        await idle();
        // Reading a whole photograph back is one long step. It waits until the page lies still.
        const cold = await grade(rose,COLD);
        await lull();
        const body = await figure(cold);
        await idle();
        him.drawImage(body,0,0,REACH,ROSE);
        body.width = 0;
        await idle();
        const pools = plate(0,0,REACH,ROSE,near);
        for (const [x,y,rx,ry,solid] of [[.22,.53,.11,.17,.3],[.18,.75,.18,.29,.55],[.31,.83,.17,.21,.44],
            [.44,.66,.23,.29,.5]]) disc(pools,x*PRINT,y*ROSE,rx*PRINT,ry*ROSE,solid);
        const plates = [her.canvas,glow.canvas,...await asleep(flower,1.39*72/PRINT*stone*Math.min(2.5,dense))];
        for (const tone of [COLD,WARM]) {
            await idle();
            const ink = plate(0,0,REACH,ROSE,near);
            const marble = await grade(rose,tone);
            await idle();
            ink.drawImage(marble,0,0,REACH,ROSE);
            tail(ink,tone === COLD);
            await idle();
            if (tone === WARM) await breaks(marble);
            ink.globalCompositeOperation = 'destination-in';
            ink.drawImage(him.canvas,0,0,REACH,ROSE);
            if (tone === WARM) ink.drawImage(pools.canvas,0,0,REACH,ROSE);
            plates.push(ink.canvas);
            if (tone === WARM) marble.width = 0;
        }
        done();
        him.canvas.width = pools.canvas.width = 0;
        await idle();
        return plates;
    }
    function offering(root, next, reduced) {
        if (!root || !next) return;
        const el = name => root.querySelector('.'+name);
        const view = root.firstElementChild, caption = el('film-title'), title = caption.firstElementChild;
        const [identity,token] = title.children, bloom = el('bloom');
        const promise = root.previousElementSibling;
        const shot = promise.querySelector('.shot'), words = promise.querySelector('.why-row');
        const pair = el('cloister-pair'), man = el('suitor');
        const stillSource = man.querySelector('source'), crack = el('crack'), seam = crack.getContext('2d');
        crack.width = CRACK[2]*FINE;
        crack.height = CRACK[3]*FINE;
        let split = -1;
        const scene = window.polarisPassage;
        let top, start, end, height, width, stone, brow, phone, last, clock, still, seal, parked = false;
        let plates = [], cutting = 0, failed = false, here = 0;

        // Keep the very same statue, decoded lamp and snow throughout the move.
        // Without motion the pictures and both captions stay in reading order.
        function compose(reduce) {
            still = reduce;
            if (reduce) {
                if (!promise.contains(root)) return;
                uncut();
                cutting = 0;
                root.style.opacity = '';
                pair.classList.remove('unseen');
                view.classList.remove('empty');
                shot.classList.remove('past-brow');
                parked = false;
                promise.prepend(shot,words);
                promise.after(root);
                view.append(caption);
                man.prepend(stillSource);
                for (const node of [view,pair,words,man,caption,identity,token,bloom]) node.removeAttribute('style');
                next.style.transform = '';
                window.polarisPen?.('token',null);
                next.classList.remove('carrying');
            } else {
                stillSource.remove();
                pair.prepend(shot);
                pair.append(caption);
                view.prepend(words);
                promise.prepend(root);
            }
            promise.classList.toggle('tracking',!reduce);
        }
        compose(reduced);

        // They are cut while the visitor is still at the doors: passage.js asks for them, and waits for
        // the promise it gets. False means that the photographs are not there yet.
        let made = null;
        offering.early = () => {
            if (still || failed) return true;
            if (!(end > start) || prepare()) return false;
            return made;
        };
        // A new width needs new plates. The old ones scale until then.
        function prepare() {
            if (cutting && Math.abs(stone/cutting-1) < .02) return;
            // Asked again on the next frame until both photographs are there.
            if (!shot.querySelector('.print.exposed') || !shot.querySelector('.lamp.lit img')) return true;
            const width = cutting = stone;
            const again = () => { split = -1; last = undefined; show(here); };
            made = cut(shot,man.querySelector('img'),stone,phone,here > start+.8*height,again).then(fresh => {
                if (still || cutting !== width) return;
                uncut();
                plates = fresh;
                const [her,glow,night,cold,warm] = plates;
                bloom.append(night);
                shot.querySelector('.lamp').before(her);
                shot.querySelector('.lamp picture').append(glow);
                man.append(cold);
                crack.before(warm);
                promise.classList.add('cut');
                again();
            }).catch(error => { console.warn('Using the statues as they were taken.',error); failed = true; promise.classList.add('printed'); });
        }
        function uncut() {
            promise.classList.remove('cut');
            for (const canvas of plates) canvas.remove();
            plates = [];
        }
        function measure(reduce, portraitLayout) {
            last = undefined;
            if (reduce) return;
            phone = portraitLayout;
            height = view.offsetHeight;
            width = view.offsetWidth;
            stone = pair.offsetWidth;
            brow = pair.offsetTop;
            // Anchor the lettering once, in the same coordinates as the stone.
            const anchor = frame(journey(.5/SPAN),width,height,stone,brow);
            // As far from the edge as every other line: a phone on its side can have its camera there.
            caption.style.left = anchor.titleX-Math.max(0,(parseFloat(getComputedStyle(words).paddingRight) || 0)-.06*width)+'px';
            caption.style.top = anchor.titleY+'px';
            start = promise.offsetTop - parseFloat(getComputedStyle(words).scrollMarginTop);
            top = phone ? start : promise.offsetTop;
            end = next.offsetTop;
            seal = scene?.measure(width,height);
        }
        function enter(pose) {
            if (still) return;
            root.style.opacity = pose && pose.alpha < 1 ? pose.alpha : '';
            // Use the original mobile camera until the arches settle.
            // The upper windows, snowfall and light belong to one plane.
            const scale = pose && pose.alpha && pose.zoom > 1 ? String(+pose.zoom.toFixed(4)) : '';
            if (pair.style.scale !== scale) pair.style.scale = scale;
        }
        // The walk beside her lies in the dark at first. Then the moon finds it: first the bay behind the column, then one after the other out to the
        // left, slowly, over more than a height of the window. It is a matter of the page alone, so on the way up the dark comes back the same way.
        let veil = '';
        function hush(y) {
            const rise = (from, to) => { const t = Math.max(0,Math.min(1,((y-start)/height-from)/(to-from))); return t*t*t*(t*(6*t-15)+10); };
            const lit = .40*rise(-.86,.16)+.60*rise(-.04,.70), moon = rise(-.74,.58), now = (1-lit).toFixed(3)+' '+moon.toFixed(3);
            if (now === veil) return;
            veil = now;
            view.style.setProperty('--curtain',(1-lit).toFixed(3));
            view.style.setProperty('--moon',moon.toFixed(3));
        }
        function show(sy) {
            if (still || !(end > start)) return;
            here = sy;
            let pending = false;
            if (sy > start-3*height) {
                scene?.prepare();
                pending = !!prepare();
            }
            const target = Math.min(end,Math.max(top,sy));
            const now = window.performance?.now();
            const position = follow(target,last,now-clock,start,end);
            clock = now;
            const t = Math.max(0,(position-start)/(end-start));
            // Warm the adjoining bay as the foreground card clears the room.
            if (sy > start-height*.75 && sy < end && !root.classList.contains('ready')) root.classList.add('ready');
            hush(sy);
            if (position === last) return pending;
            // The rose is on its way. The next chapter is already in the room.
            const carry = t*SPAN > .6 && t < 1;
            next.classList.toggle('carrying',carry);
            // Reversing from the letter resumes the same light. Only a
            // new approach from the vault needs the first fade from dark.
            shot.classList.toggle('past-brow',t>0);
            // Where the camera comes down by itself (passage.js) the picture is at its place from the first.
      const ceiling = scene?.descend ? 0 : arrival(top,start,position);
            // In the window: the picture stands at the right edge, and is drawn in 1672 dots.
            // The camera and the light move at once, and in the window the two together would shake it. It takes the middle of
            // the way just before and just after, which depends on the page alone.
            const wisp = (t, x, y, eye) => {
                const at = t*SPAN, step = (a, b) => { const s = Math.max(0,Math.min(1,(at-a)/(b-a))); return s*s*(3-2*s); }, wide = .105*step(0,.13)*(1-step(.37,.51)), many = wide > .001 ? 11 : 1;
                let px = 0, py = 0, sum = 0, into = 0;
                for (let i = 0; i < many; i++) {
                    const u = many > 1 ? (i-5)/5.5 : 0, g = (1-u*u)**2, cue = journey(Math.max(0,t+wide*u/SPAN)), go = many > 1 ? frame(cue,width,height,stone,brow) : {x,y};
                    const spot = sparkPosition(cue), k = stone/1672, near = eye ? Math.min(1,cue.crack*2.6) : 0, soft = near*near*(3-2*near), ax = width-stone+go.x+spot.x*k, ay = brow+go.y+ceiling+spot.y*k;
                    px += g*(ax+(eye ? (eye[0]+go.x-x-ax)*soft : 0)); py += g*(ay+(eye ? (eye[1]+go.y-y-ay)*soft : 0)); sum += g;
                    if (many === 1 || i === 5) into = soft;
                }
                return {x:px/sum,y:py/sum,into};
            };
            if (position <= start && last <= start) {
                if (sy > start-1.6*height) scene?.pose(1e-4,null,null,wisp(0,0,0));
                pair.style.transform = 'translate3d(0,'+ceiling+'px,0)';
                last = position;
                return pending;
            }
            last = position;
            const cue = journey(t);
            const {petals,torch,push,dusk,reveal,spoken} = cue;
            const travel = frame(cue,width,height,stone,brow);
            let {x,y} = travel, zoom = 1, rose = null, kept = 1;
            if (carry && push && seal) {
                // Move in on the flower, not on the middle of the picture.
                const head = flower(stone), left = width-stone, pivot = phone ? stone-.31*width : 0;
                const from = [left+head.x+x,brow+head.y+y];
                const to = [from[0]+(seal.spot.x-from[0])*push,from[1]+(seal.spot.y-from[1])*push];
                zoom = Math.pow(1.2*seal.size/head.wide,push);
                x = to[0]-left-pivot-(head.x-pivot)*zoom;
                y = to[1]-brow-head.y*zoom;
                rose = {x:to[0],y:to[1],size:head.wide*zoom,ratio:head.ratio,angle:36,alpha:1};
                // The words go before the edge of the window can cut them.
                const room = (width-left-pivot-x-(parseFloat(caption.style.left)-pivot)*zoom)/(.06*width);
                kept = Math.max(0,Math.min(1,(room-.12)/.7));
                kept *= kept*(3-2*kept);
            }
            view.style.opacity = dusk ? 1-dusk : '';
            // She goes first. The light is on his hand now.
            shot.style.opacity = phone ? 1-cue.aside : cue.at > .7 ? 1-cue.fade : '';
            // At the end the camera goes over to the page on the right, and he stays behind with the rose in his hand.
            const swerve = scene?.swerve?.(position) || 0;
            pair.style.transform = 'translate3d('+(x-swerve).toFixed(2)+'px,'+(y+ceiling).toFixed(2)+'px,0)'+(zoom > 1 ? ' scale('+zoom.toFixed(5)+')' : '');
            pair.style.setProperty('--near',(-.085*stone*(1-cue.glide)).toFixed(2)+'px');
            // Read where he is only now, or the light and the flower would
            // trail one frame behind the hand.
            let him = null, eye = null;
            if (cue.at > .3) {
                // Told from the corner of the window that the browser pins for this scene. Safari says where a pinned thing was before the last piece of
                // the scroll; both are late by the same, and what is between them is right.
                const here_ = crack.getBoundingClientRect(), pinned = view.getBoundingClientRect(), box = {x:here_.x-pinned.x,y:here_.y-pinned.y,width:here_.width,height:here_.height};
                eye = [box.x+swerve+.5*box.width,box.y+.2*box.height];
                if (cue.at > .46) him = {x:box.x+swerve+box.width/2,y:box.y+box.height/2,scale:man.offsetWidth/PRINT*zoom};
            }
            scene?.pose(cue.at,rose,him,cue.at < .52 ? wisp(t,x,y,eye) : null,swerve);
            const left = swerve >= 1.159*width;
            if (parked !== left) {
                parked = left;
                pair.classList.toggle('unseen',parked);
                view.classList.toggle('empty',parked);
                document.dispatchEvent(new Event('plr-unseen'));
            }
            words.style.opacity = 1-spoken;
            words.style.transform = 'translateY('+(-spoken*5)+'svh)';

            const lamp = lampPosition(cue), pool = cue.at > .59 ? downArm(cue.at) : lamp;
            pair.style.setProperty('--torch-x',(pool.x-1030).toFixed(1));
            pair.style.setProperty('--torch-y',(pool.y-425).toFixed(1));
            man.style.opacity = reveal;
            // The lamp wakes the red as it goes by. Without it the rose is asleep.
            bloom.style.opacity = rose && next.classList.contains('sealed') ? 0 : reveal;
            const off = Math.max(0,1-Math.hypot(lamp.x-610,lamp.y-930)/430);
            if (plates[2]) {
                const wake = off*off*(3-2*off), [lit,dark] = plates[2].children;
                lit.style.opacity = Math.min(1,wake*8).toFixed(3);
                dark.style.opacity = (1-wake).toFixed(3);
            }
            if (split !== cue.crack+2*cue.ember) {
                split = cue.crack+2*cue.ember;
                fracture(seam,cue.crack,cue.ember);
            }
            // Its first letter is written, and the rest of the line follows.
            identity.style.opacity = window.polarisPen?.('token',.37,.505,cue.at) ? (cue.at > .37 ? cue.parting*kept : 0) : cue.title*kept;
            token.style.opacity = cue.token*kept;
            return position !== target || pending;
        }
        // On the statues, whether their plates have been cut.
        const whole = () => still || failed || plates.length > 0 || here < start-height || here >= end;
        return { measure, show, enter, compose, ready: whole };
    }
    offering.palm = palm;
    window.polarisOffering = offering;
})();
