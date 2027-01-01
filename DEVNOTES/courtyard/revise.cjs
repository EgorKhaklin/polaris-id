// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Refresh first-party asset URLs after editing the site. No build server
// is needed. The HTML files also work directly from the static directory.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const site = path.join(__dirname, '../../site');
const files = new Map();
// A lightweight first exposure using the same outline as the 3D casting.
// Only the highlights travel. Keep the brushed grain in the metal.
const finish = `<linearGradient id="foot-metal" x1=".1" y1="-.08" x2=".06" y2="1.18">
<stop stop-color="#ffedc2"/><stop offset=".1" stop-color="#956c40"/><stop offset=".32" stop-color="#ad864e"/>
<stop offset=".55" stop-color="#876337"/><stop offset=".85" stop-color="#533622"/><stop offset="1" stop-color="#714220"/>
</linearGradient>
<radialGradient id="foot-sky" cx=".68" cy="0" r=".69">
<stop stop-color="#ffe0a3" stop-opacity=".63"/><stop offset=".34" stop-color="#deb475" stop-opacity=".2"/>
<stop offset=".74" stop-color="#23180f" stop-opacity=".06"/><stop offset="1" stop-color="#16100e" stop-opacity=".35"/>
</radialGradient>
<pattern id="foot-brush" width="24" height="11" patternUnits="userSpaceOnUse" patternTransform="rotate(-4)">
<path stroke="#ffebbe" stroke-opacity=".085" stroke-width=".22" d="M0 1H24M2 1.6H20M0 3H24M0 5.9H13M7 8H24M0 10H24"/>
<path stroke="#170d06" stroke-opacity=".105" stroke-width=".3" d="M2 2.3H24M0 3.5H21M0 5H24M0 6.4H24M0 9H21"/>
</pattern>
<clipPath id="foot-cut"><use href="#foot-face"/></clipPath>
<linearGradient id="foot-shine" x1="0" y1="0" x2=".9" y2=".28">
<stop stop-color="#ffebc1" stop-opacity="0"/><stop offset=".47" stop-color="#fff0ca" stop-opacity=".19"/><stop offset="1" stop-color="#ffeabc" stop-opacity="0"/>
</linearGradient>`.replace(/\n/g, '');
const reflection = `<g clip-path="url(#foot-cut)"><rect x="-1" y="-3" width="617" height="106" fill="url(#foot-sky)"/><rect x="-1" y="-3" width="617" height="106" fill="url(#foot-brush)"/><rect class="foot-beam" x="-166" y="-3" width="145" height="106" fill="url(#foot-shine)"/></g>`;
function brass(mark) {
    return mark.replace(/(<path fill="url\(#foot-metal\)" d="[^"]+")(?: id="foot-face")?/, '$1 id="foot-face"')
        .replace(/<linearGradient id="foot-metal".*?(?=<path class="foot-a")/, finish)
        .replace(/<\/defs>.*?<\/svg>/, '</defs>' + reflection + '</svg>');
}
// The same hand is seen in the unlit photograph and the moving lamp.
// Revise both URLs before hashing the stylesheet that holds the lamp.
for (const page of ['offering.css', 'index.html']) {
    const location = path.join(site, page);
    const original = fs.readFileSync(location, 'utf8');
    const revised = original.replace(/(cathedral\/(?:rose|rose-tall|rose-bloom|athena-west)\.webp)(?:\?v=[a-f0-9]+)?/g,
        (_, asset) => {
            const digest = createHash('sha256').update(fs.readFileSync(path.join(site, asset))).digest('hex');
            return asset + '?v=' + digest.slice(0, 12);
        });
    if (original !== revised) fs.writeFileSync(location, revised);
}
for (const page of fs.readdirSync(site).filter(file => file.endsWith('.html'))) {
    const location = path.join(site, page);
    const original = fs.readFileSync(location, 'utf8');
    const revised = original.replace(/<svg class="foot-svg".*?<\/svg>/g, brass)
        .replace(/((?:href|src)="\/?)([\w.-]+\.(?:js|css)|(?:wordmark|khaklin)\.svg)(?:\?v=[a-f0-9]+)?"/g,
        (_, prefix, asset) => {
            if (!files.has(asset)) {
                const digest = createHash('sha256').update(fs.readFileSync(path.join(site, asset))).digest('hex');
                files.set(asset, digest.slice(0, asset === 'wordmark.svg' ? 8 : 12));
            }
            return prefix + asset + '?v=' + files.get(asset) + '"';
        });
    if (original !== revised) fs.writeFileSync(location, revised);
}
