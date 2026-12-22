// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
/* The vault the card opens under, from the photograph of the ribs.

   node DEVNOTES/courtyard/vault.cjs RIBS.webp OUT.png

   There is one moon, so one window is lit: the high one on the left, on the
   side the beam of the nave comes from. The others go down two stops. Its
   shaft falls to where the card opens. The 731 rows above the photograph are
   the dark over the lamps, for upright windows and the menu. Then, for the site:

   cwebp -q 80 -m 6 -sharp_yuv OUT.png -o ribs-tall.webp
   and the AVIF copy with the settings in prints.sh, CRF 29. */
const { chromium } = require('playwright');
const fs = require('fs');
const [plate, out] = process.argv.slice(2);

async function paint(src) {
    const image = new Image();
    image.src = src;
    await image.decode();
    const W = 1672, H = 941, rise = 731;
    const canvas = document.createElement('canvas');
    canvas.width = W;
    canvas.height = H;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(image, 0, 0);
    const from = ctx.getImageData(0, 0, W, H).data;
    canvas.height = H + rise;
    const sheet = ctx.createImageData(W, H + rise), to = sheet.data;
    const light = Float32Array.from({ length: 256 }, (_, i) => i < 11 ? i / 255 / 12.92 : ((i / 255 + .055) / 1.055) ** 2.4);
    const ink = x => 255 * (x <= .0031308 ? x * 12.92 : 1.055 * x ** (1 / 2.4) - .055);
    const step = (a, b, x) => { x = Math.min(1, Math.max(0, (x - a) / (b - a))); return x * x * (3 - 2 * x); };
    const mix = (a, b, t) => a + (b - a) * t;
    const night = [light[7], light[8], light[11]];
    let seed = 7;
    const random = () => { seed = Math.imul(seed ^ seed >>> 15, 0x2c1b3c6d) + 0x9e3779b9 | 0; return ((seed ^ seed >>> 14) >>> 0) / 4294967296; };
    const grid = Float32Array.from({ length: 4096 }, random);
    function haze(x, y) {
        const i = Math.floor(x), j = Math.floor(y), u = step(0, 1, x - i), v = step(0, 1, y - j);
        const at = (a, b) => grid[(a & 63) + 64 * (b & 63)];
        return mix(mix(at(i, j), at(i + 1, j), u), mix(at(i, j + 1), at(i + 1, j + 1), u), v);
    }
    // From the middle of the lit window to the card.
    const ax = 338, ay = 58, dx = .809, dy = .588;
    for (let Y = 0; Y < H + rise; Y++) {
        const y = Y - rise, row = Math.max(0, y);
        for (let x = 0; x < W; x++) {
            const p = 4 * (row * W + x), q = 4 * (Y * W + x);
            const c = [light[from[p]], light[from[p + 1]], light[from[p + 2]]];
            // Only moonlight goes down. The candlelight on the capitals stays.
            const cool = Math.min(1, Math.max(0, (c[2] - c[0]) / (c[2] + .0004) * 1.9));
            const lit = step(236, 270, x) * (1 - step(440, 520, x)) * (1 - step(150, 215, row));
            const out = Math.max(step(1090, 1330, x), step(560, 760, row), 1 - step(250, 340, x));
            const keep = mix(mix(1, .27, out), 1.18, lit);
            // The ceiling comes out of the dark. The lit window does so sooner.
            const dawn = y < 0 ? 0 : step(0, mix(110, 34, lit), y);
            for (let k = 0; k < 3; k++) c[k] = mix(night[k], c[k] * mix(1, keep, cool), dawn);
            const s = (x - ax) * dx + (y - ay) * dy, across = -(x - ax) * dy + (y - ay) * dx;
            const wide = 58 + .085 * Math.max(0, s), u = across / wide;
            if (y >= 0 && s > -70 && Math.abs(u) < 1.6) {
                // The mullions divide the shaft, and the panes make it uneven.
                const bars = .74 + .17 * Math.cos(u * 7.4 + .6) + .09 * Math.cos(u * 17.3 - 1.1);
                const air = .72 + .56 * haze(s / 118 + 9, u * 2.6 + 20) * haze(s / 41, u * 5 + 3);
                const a = .105 * (1 - step(.55, 1.5, Math.abs(u))) * bars * air * step(-70, 90, s) * Math.exp(-Math.max(0, s) / 760) * (1 - step(640, 1040, s)) * step(0, 60, y);
                c[0] += a * .27;
                c[1] += a * .5;
                c[2] += a;
            }
            for (let k = 0; k < 3; k++) to[q + k] = ink(c[k]) + random() + random() - .5;
            to[q + 3] = 255;
        }
    }
    ctx.putImageData(sheet, 0, 0);
    return canvas.toDataURL('image/png');
}

(async () => {
    const browser = await chromium.launch({ channel: 'chrome' });
    const page = await browser.newPage();
    const print = await page.evaluate(paint, 'data:image/webp;base64,' + fs.readFileSync(plate).toString('base64'));
    fs.writeFileSync(out, Buffer.from(print.split(',')[1], 'base64'));
    await browser.close();
})();
