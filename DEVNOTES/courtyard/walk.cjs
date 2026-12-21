// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Give the garment a second to settle before the descent from the moon.
'use strict';
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const window = {polarisFlight:require(path.join(path.dirname(path.resolve(process.argv[2])), 'flight.js'))};
vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), {window});
const {sample,runIn} = window.polarisStride;
const frames=[];
for (let i=-180*(runIn+1);i<=864;i++) {
    const {body,feet,phase,spine}=sample(i/180);
    frames.push([...body,phase,...feet,spine].join(' '));
}
process.stdout.write(frames.join('\n'));
