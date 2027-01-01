// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Print the first pose of each drawn scene: the reader, its three lamps
// unlit, without its card and with both of its answers, the age dial, its iris shut and open, the
// armillary sphere, and the card
// from its three sides, whole, under the x-ray and taken apart. Each scene
// takes over from its own print, and the print stays where there is no WebGL.
// Needs cwebp, playwright and the preview: node stills.cjs http://127.0.0.1:4733/ [name ...]
// The card also reports the geometry of its sides, for VIEWS in bp.js.
'use strict';
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const site = path.resolve(process.env.POLARIS_SITE || path.join(__dirname, '../../site'));

// Only the offline print page needs to freeze a pose. Leave the page's
// public controls alone. The wallet print goes over the bare reader.
function readerSource(code) {
    const end=code.lastIndexOf('})();');
    if(end<0 || !code.includes('body.bind();')) throw Error('Reader print hooks changed');
    return code.slice(0,end).replace('body.bind();','if (!state.wallet) { body.bind();')
        .replace('gl.drawArrays(gl.TRIANGLES,0,body.count);','gl.drawArrays(gl.TRIANGLES,0,body.count); }') +  `
    window.polarisReader.prime=prime;
    window.polarisReader.print=name=>{
        from=null;
        pan=0;
        preview=2;
        blend=+(name==='wallet');
        lent=+(name==='reader-bare');
        waiting=name!=='reader-rest'&&name!=='reader-refused';
        time=waiting?0:8;
        return pose(2,waiting?fall:8,name==='reader-refused');
    };
})();`;
}
const reader = async name => {
    const canvas = document.getElementById('receiver');
    Object.assign(canvas.style, {width: '800px', height: '450px'});
    window.PolarisGL.share = () => 1;
    if (!await window.polarisReader.prime()) throw Error('Reader unavailable');
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    if (!window.polarisReader.print(name)) throw Error('No exposure');
    return [canvas.width, canvas.height, canvas.toDataURL('image/png').split(',')[1]];
};
// The hand is sent to a step and drawn once it has come to rest there. The
// picture is read right after a drawing, before the browser shows it.
const dial = step => new Promise(resolve => {
    document.querySelector('.inspect').click();
    const face = document.querySelector('.iris'), canvas = face.querySelector('canvas');
    Object.assign(face.style, {width: '448px', height: '448px'});
    // A busy machine is given fewer pixels. The print always gets them all.
    window.PolarisGL.share = () => 1;
    new MutationObserver((_, watch) => {
        if (!face.classList.contains('polished')) return;
        watch.disconnect();
        document.querySelector('.request input[value="ballroom"]').click();
        if (step === 3) document.querySelector('.request .share').click();
        const until = performance.now() + 2600;
        requestAnimationFrame(function wait(now) {
            if (now < until) return void requestAnimationFrame(wait);
            resolve([canvas.width, canvas.height, canvas.toDataURL('image/png').split(',')[1]]);
        });
    }).observe(face, {attributeFilter: ['class']});
    face.scrollIntoView({block: 'center'});
});
const sphere = async () => {
    const canvas = document.getElementById('armillary');
    Object.assign(canvas.style, {width: '756px', height: '713px'});
    if (!await window.polarisSphere.prime()) throw Error('Sphere unavailable');
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    if (!window.polarisSphere.draw(0)) throw Error('No exposure');
    // The light on the floor adds to what is under it. Seen over black and over
    // white, it gives a print with enough body to keep its color.
    const w = canvas.width, h = canvas.height;
    const [dark, light] = ['#000', '#fff'].map(ground => {
        const board = document.createElement('canvas');
        board.width = w; board.height = h;
        const pen = board.getContext('2d');
        pen.fillStyle = ground;
        pen.fillRect(0, 0, w, h);
        window.polarisSphere.draw(0);
        pen.drawImage(canvas, 0, 0);
        return pen.getImageData(0, 0, w, h);
    });
    const board = document.createElement('canvas');
    board.width = w; board.height = h;
    for (let i = 0; i < dark.data.length; i += 4) {
        const [r, g, b] = dark.data.subarray(i, i + 3);
        const body = Math.max(255 - light.data[i + 2] + b, Math.min(255, 1.6 * Math.max(r, g, b)));
        for (let c = 0; c < 3; c++) dark.data[i + c] = body ? Math.min(255, dark.data[i + c] * 255 / body) : 0;
        dark.data[i + 3] = body;
    }
    board.getContext('2d').putImageData(dark, 0, 0);
    return [w, h, board.toDataURL('image/png').split(',')[1]];
};
// The room on the home page: one side of the card at rest, without the
// drift, plain or with the glass opened over all of it.
const side = async ([view, inside]) => {
    const canvas = document.querySelector('.specimen'), stage = canvas.parentElement;
    if (!await window.polarisCard.available) throw Error('Card unavailable');
    Object.assign(stage.style, {width: '1536px', height: '864px', aspectRatio: 'auto', transform: 'none'});
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    let now = performance.now(), drawn = false;
    for (let i = 0; i < 120; i++) {
        drawn = window.polarisCard.hero({now: now += 40, view, x: 0, y: 0, scale: 0, arrival: 1,
            lens: inside ? [.5, .5, 9, 1] : [0, 0, 0, 0]});
    }
    if (!drawn) throw Error('No exposure');
    const image = canvas.toDataURL('image/png').split(',')[1], eye = window.polarisCard.camera;
    const corners = [[-42.8, 26.99], [42.8, 26.99], [42.8, -26.99], [-42.8, -26.99]].map(at => eye.project(...at));
    const [u, v] = [0, 1].map(i => corners.map(at => at[i]));
    // Eight samples of the plane map, exact because the camera is a pinhole.
    const samples = [[.42, .4], [.8, .4], [.8, .5], [.45, .52]].map(([x, y]) => {
        const [a, b] = eye.trace(x, y);
        return [x, y, 42.8 + eye.side * a, 26.99 - b];
    });
    return [canvas.width, canvas.height, image, {
        stops: eye.station.map(at => eye.project(...at)),
        box: [Math.min(...u), Math.max(...u), Math.min(...v), Math.max(...v)], samples
    }];
};
// The three drawings as they are when they come into view, before the first light moves.
const drawing = number => new Promise(resolve => {
    const figure = document.querySelectorAll('.caps figure')[number];
    document.fonts.ready.then(() => {
        Object.assign(figure.style, {width: '640px', height: '418px'});
        new MutationObserver((_, watch) => {
            if (!figure.classList.contains('engraved')) return;
            watch.disconnect();
            requestAnimationFrame(() => requestAnimationFrame(() => {
                const canvas = figure.querySelector('canvas');
                resolve([canvas.width, canvas.height, canvas.toDataURL('image/png').split(',')[1]]);
            }));
        }).observe(figure, {attributeFilter: ['class']});
        figure.scrollIntoView({block: 'center', behavior: 'instant'});
    });
});
const apart = async () => {
    const canvas = document.getElementById('laminate'), holder = canvas.parentElement;
    Object.assign(holder.style, {position: 'fixed', inset: '0 auto auto 0', width: '1536px', height: '864px',
        translate: 'none', transform: 'none', aspectRatio: 'auto'});
    if (!await window.polarisCard.prime()) throw Error('Card unavailable');
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    if (!window.polarisCard.draw({time: 0, amount: 1, spin: 1, zoom: 1.12, tilt: .11})) throw Error('No exposure');
    // Its place on the page is beside the words. The print is centered.
    const board = document.createElement('canvas'), w = board.width = canvas.width, h = board.height = canvas.height;
    const pen = board.getContext('2d');
    pen.drawImage(canvas, 0, 0);
    const {data} = pen.getImageData(0, 0, w, h);
    let left = w, right = 0, top = h, bottom = 0;
    for (let i = 3, n = 0; i < data.length; i += 4, n++) {
        if (data[i] < 3) continue;
        const x = n % w, y = (n - x) / w;
        left = Math.min(left, x); right = Math.max(right, x); top = Math.min(top, y); bottom = Math.max(bottom, y);
    }
    pen.clearRect(0, 0, w, h);
    pen.drawImage(canvas, Math.round((w - left - right) / 2), Math.round((h - top - bottom) / 2));
    return [w, h, board.toDataURL('image/png').split(',')[1]];
};
// Homography from the frame to millimeters, solved from four points.
function plane(samples) {
    const rows = samples.flatMap(([x, y, a, b]) => [
        [x, y, 1, 0, 0, 0, -a * x, -a * y, a], [0, 0, 0, x, y, 1, -b * x, -b * y, b]]);
    for (let i = 0; i < 8; i++) {
        const best = rows.slice(i).reduce((at, row, n) => Math.abs(row[i]) > Math.abs(rows[at][i]) ? n + i : at, i);
        [rows[i], rows[best]] = [rows[best], rows[i]];
        for (let j = 0; j < 8; j++) {
            if (j === i) continue;
            const k = rows[j][i] / rows[i][i];
            rows[j] = rows[j].map((value, n) => value - k * rows[i][n]);
        }
    }
    return rows.map((row, i) => +(row[8] / row[i]).toPrecision(6));
}

const three = [1600, 2560, 3840], card = (view, inside, name) => ({name, expose: side, with: [view, inside],
    out: three.map(w => [`card/${name}-${w}.webp`, w, inside ? 58 : 66]), room: true});
const work = [
    ...['reader','reader-bare','reader-rest','reader-refused','wallet'].map(name=>({
        name, anchor: '#reader', expose: reader, with: name, size: [1600,900], out: [['card/'+name+'.webp',1600,86]]
    })),
    {name: 'dial', expose: dial, with: 3, size: [896, 896], out: [['card/dial.webp', 720, 72]]},
    {name: 'dial-open', expose: dial, with: 0, size: [896, 896], out: [['card/dial-open.webp', 720, 72]]},
    {name: 'sphere', anchor: '#what-we-do', expose: sphere, out: [['card/sphere.webp', 1008, 78]]},
    ...['duress', 'proof', 'sheets'].map((name, i) => ({name: `drawing-${name}`, expose: drawing, with: i, out: [[`card/drawing-${name}.webp`, 960, 74]]})),
    card(0, false, 'hero-still'), card(0, true, 'xray-still'),
    card(1, false, 'view-back-hero'), card(1, true, 'view-back-xray'),
    card(2, false, 'view-macro-hero'), card(2, true, 'view-macro-xray'),
    {name: 'exploded-still', expose: apart, out: three.map(w => [`card/exploded-still-${w}.webp`, w, 62]), room: true}
];

async function bake(chromium, url = 'http://127.0.0.1:4733/', names = []) {
    const browser = await chromium.launch({channel: process.env.CHROME_CHANNEL || 'chrome',
        headless: true, args: ['--disable-background-networking', '--mute-audio']});
    const desk = fs.mkdtempSync(path.join(os.tmpdir(), 'stills-'));
    try {
        for (const {name, anchor = '', expose, with: given, size, out, room} of work) {
            if (names.length && !names.includes(name)) continue;
            const page = await browser.newPage({
                viewport: room ? {width: 1536, height: 864} : {width: 1360, height: 1000},
                deviceScaleFactor: 2, reducedMotion: 'no-preference'
            });
            await page.addInitScript(() => sessionStorage.setItem('plr-pre', '1'));
            if (expose === reader) {
                const body = readerSource(fs.readFileSync(path.join(site,'reader.js'),'utf8'));
                await page.route('**/reader.js*', route => route.fulfill({contentType: 'application/javascript', body}));
            }
            await page.goto(new URL(anchor, url).href);
            if (expose === reader) await page.waitForFunction(() => window.polarisReader?.print);
            else await page.waitForFunction(() => window.polarisReader && window.polarisCard && window.polarisSphere);
            const [w, h, image, geometry] = await page.evaluate(expose, given);
            if (size && (w !== size[0] || h !== size[1])) throw Error(`${name}: wrong exposure, ${w} by ${h}`);
            const plate = path.join(desk, `${name}.png`);
            fs.writeFileSync(plate, Buffer.from(image, 'base64'));
            if (fs.statSync(plate).size < 90000) throw Error(`${name}: empty exposure`);
            for (const [file, width, quality] of out) {
                execFileSync('cwebp', ['-quiet', '-q', quality, '-alpha_q', '92', '-m', '6', '-sharp_yuv',
                    '-resize', width, 0, plate, '-o', path.join(site, file)]);
                console.log(file, width, fs.statSync(path.join(site, file)).size, `from ${w}x${h}`);
            }
            if (geometry && !given[1]) {
                const round = list => list.map(value => Array.isArray(value) ? round(value) : +value.toFixed(4));
                console.log(`  stops: ${JSON.stringify(round(geometry.stops))}, box: ${JSON.stringify(round(geometry.box))}, mm: ${JSON.stringify(plane(geometry.samples))}`);
            }
            await page.close();
        }
    } finally {
        await browser.close();
        fs.rmSync(desk, {recursive: true});
    }
}
module.exports = bake;
module.exports.readerSource = readerSource;
if (require.main === module) bake(require('playwright').chromium, process.argv[2], process.argv.slice(3))
    .catch(error => { console.error(error); process.exitCode = 1; });
