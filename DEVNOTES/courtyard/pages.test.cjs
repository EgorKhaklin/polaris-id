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

test('the home page does not queue a hidden closing card or a guide-only font', () => {
    const home = fs.readFileSync(path.join(site, 'index.html'), 'utf8');
    assert.doesNotMatch(home, /id="close-bg"/);
    assert.doesNotMatch(home, /rel="preload"[^>]*jetbrains-mono/);
    assert.match(home, /rel="preload"[^>]*fonts\/inter\.[\da-f]+\.woff2" as="font"[^>]*crossorigin/);
});

test('the scene at the doors asks for no picture of its own', () => {
    const home = fs.readFileSync(path.join(site, 'index.html'), 'utf8').split('<section id="reader"')[1].split('</section>')[0];
    assert.doesNotMatch(fs.readFileSync(path.join(site, 'reader.css'), 'utf8'), /url\(/);
    assert.doesNotMatch(fs.readFileSync(path.join(site, 'reader.js'), 'utf8'), /\.webp|new Image/);
    // Only without motion or a live card the still of the opening hangs there, and it waits until it is near.
    assert.deepEqual([...home.matchAll(/<img src="([^"?]+)[^>]*loading="(\w+)"/g)].map(found => found.slice(1)), [['card/hero-still-1600.webp','lazy']]);
});

test('the contact POST keeps its origin in WebKit without sharing the page path or query', () => {
    const source = fs.readFileSync(path.join(site, 'contact.js'), 'utf8');
    const post = source.match(/window\.fetch\('\/api\/contact',\s*\{([\s\S]*?)\}\)\.then/);
    assert.ok(post, 'expected a request to the contact worker');
    assert.match(post[1], /method:\s*'POST'/);
    assert.match(post[1], /mode:\s*'same-origin'/);
    // An empty referrer also suppresses Origin in WebKit. The worker rejects null.
    assert.doesNotMatch(post[1], /\breferrer\s*:/);
    assert.match(post[1], /referrerPolicy:\s*'strict-origin'/);
});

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
