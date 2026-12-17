// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const root = document.documentElement.classList;
    const home = !document.currentScript.hasAttribute('data-contact');
    const motion = matchMedia('(prefers-reduced-motion: reduce)');
    let seen = false;

    // The visit marker: the opening plays once per visit. Contact can precede the first opening.
    try {
        seen = (sessionStorage.getItem('plr-pre') || '').startsWith('1');
    } catch {
        seen = true;
    }
    function remember() {
        try {
            sessionStorage.setItem('plr-pre', seen ? '1' : '0');
        } catch { /* The opening can still play on this page. */ }
    }
    window.addEventListener('pageshow', event => {
        if (!event.persisted) return;
        try {
            seen = (sessionStorage.getItem('plr-pre') || '').startsWith('1');
        } catch { /* Keep the in-memory marker. */ }
    });
    if (!home) return;
    root.add('js', seen || motion.matches ? 'pre-skip' : 'lock');
    document.addEventListener('plr-open', () => {
        seen = true;
        remember();
    }, { once: true });
})();
