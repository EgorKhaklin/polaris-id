// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Every page has a picture of its own for a shared link, in the right size and weight, and says so in its tags.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const {spawnSync} = require('node:child_process');

const site = path.join(__dirname, '../../site'), build = path.join(__dirname, 'press/build.cjs');
const check = at => spawnSync(process.execPath, [build, 'check'], {encoding: 'utf8', env: {...process.env, POLARIS_SITE: at}});

test('the previews of all pages are whole', () => {
    const {status, stdout, stderr} = check(site);
    assert.equal(status, 0, stdout + stderr);
});

test('the check sees a picture that changed, one that is gone, a tag that is missing and a page without artwork', () => {
    const copy = fs.mkdtempSync(path.join(os.tmpdir(), 'polaris-press-'));
    try {
        fs.mkdirSync(path.join(copy, 'share'));
        for (const name of fs.readdirSync(site)) if (/\.html$|^sitemap\.xml$/.test(name)) fs.copyFileSync(path.join(site, name), path.join(copy, name));
        for (const name of fs.readdirSync(path.join(site, 'share'))) fs.copyFileSync(path.join(site, 'share', name), path.join(copy, 'share', name));
        assert.equal(check(copy).status, 0);
        // What stood there before, or nothing when the file is new.
        const before = at => { try { return fs.readFileSync(at); } catch (why) { if (why.code === 'ENOENT') return null; throw why; } };
        const spoil = (file, change, words) => {
            const at = path.join(copy, file), was = before(at);
            change(at);
            const {status, stdout} = check(copy);
            assert.equal(status, 1, words);
            assert.match(stdout, words);
            if (was) fs.writeFileSync(at, was); else fs.rmSync(at);
        };
        spoil('share/contact-wide.jpg', at => fs.copyFileSync(path.join(copy, 'share/rights-wide.jpg'), at), /contact og:image carries an old version mark/);
        spoil('share/privacy-banner.jpg', at => fs.rmSync(at), /privacy twitter:image names a picture that is not there/);
        spoil('rights.html', at => fs.writeFileSync(at, fs.readFileSync(at, 'utf8').replace(/<meta property="og:image:alt"[^>]*>\n/, '')), /rights og:image:alt is missing/);
        spoil('another.html', at => fs.copyFileSync(path.join(copy, 'rights.html'), at), /another has no artwork of its own/);
        assert.equal(check(copy).status, 0);
    } finally { fs.rmSync(copy, {recursive: true, force: true}); }
});
