// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(root => {
    'use strict';
    const {min,max} = Math, clamp = (v,a = 0,b = 1) => min(b,max(a,v)), ease = v => { v = clamp(v); return v*v*(3-2*v); }, ramp = (a,b,t) => ease((t-a)/(b-a));
    // What lights the card, from the place on the page alone: y, where the card's room begins, where the way down begins and where it ends. thread, morn and rim are the spark's own light:
    // it comes round the card's edge, goes into the chip and from star to star to the sun, and nothing of it is shorter than two turns of the wheel. moon is the light of the room:
    // how far the card is under the vault, and how far the one cold sheen has come over it, from -1 to 1 while the card makes its turn.
    const card = (y, top, from, to) => {
        const w = y/top, warm = .32*ramp(.12,.2,w)*(1-ramp(.3,.46,w)), run = clamp((w-.850)/.190), round = 101*ramp(.745,.855,w), a = .62*top, b = from+.18*(to-from);
        return {thread:[50*ease(run),ramp(.848,.915,w)*(1-ramp(1.05,1.22,w))],morn:[ramp(.838,.918,w)*(1-.62*ramp(.93,1.05,w))*(1-ramp(1.1,1.30,w)),ramp(.93,1.07,w)*(1-.5*ramp(1.08,1.24,w))*(1-ramp(1.3,1.6,w))],
            rim:[round < 31 ? -12-round : round < 85 ? -42.8 : round-127.8,round < 31 ? -27 : min(27,round-58),ramp(.725,.79,w)*(1-ramp(.81,.88,w))],dawn:[1.25*warm,.52*warm,.2*warm],moon:[ramp(.35,.75,w),clamp(2*(y-a)/(b-a)-1,-1,1)]};
    };
    root.polarisCardLight = card;
})(typeof globalThis === 'undefined' ? this : globalThis);
