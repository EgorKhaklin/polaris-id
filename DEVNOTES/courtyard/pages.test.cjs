// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// What a shared link shows, and what the cache may keep.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const site = path.join(__dirname, '../../site');
const pages = fs.readdirSync(site).filter(name => name.endsWith('.html'));

test('a shared link has one picture', () => {
    // Some apps show every og:image a page offers, side by side.
    let shown = 0;
    for (const name of pages) {
        const html = fs.readFileSync(path.join(site, name), 'utf8');
        const pictures = [...html.matchAll(/<meta property="og:image" content="([^"]+)"/g)].map(m => m[1]);
        if (!/<meta property="og:title"/.test(html)) continue;
        shown++;
        assert.equal(pictures.length, 1, name);
        assert.ok(fs.existsSync(path.join(site, new URL(pictures[0]).pathname)), pictures[0]);
        for (const field of ['width', 'height', 'alt'])
            assert.equal(html.split(`<meta property="og:image:${field}"`).length, 2, `${name}: ${field}`);
    }
    assert.ok(shown >= 3);
});

test('only pictures and fonts are kept without asking', () => {
    // A mesh or a table that a script reads has to match that script.
    const rules = fs.readFileSync(path.join(site, '_headers'), 'utf8').split('\n');
    let route = '', found = 0;
    for (const line of rules) {
        if (/^\//.test(line)) route = line.trim();
        if (!/max-age=[1-9]/.test(line) || /Strict-Transport/.test(line)) continue;
        found++;
        assert.match(route, /\.(webp|avif|woff2)$/);
    }
    assert.ok(found > 2);
});
