// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
(() => {
    'use strict';
    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    const active = new Map();
    const EMPTY = 0, PLUS = 1, SOLID = 2;
    const letters = window.Highlight && window.CSS?.highlights ? new Highlight() : null;
    if (letters) CSS.highlights.set('control-fill', letters);
    let frame = null;

    function finish(button, filled) {
        const state = active.get(button);
        if (state) {
            state.canvas.remove();
            for (const { range } of state.label) letters.delete(range);
            active.delete(button);
        }
        button.classList.toggle('filled', filled);
        button.classList.toggle('turned', filled);
    }

    function create(button, filled) {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        if (!ctx) return null;
        canvas.className = 'control-dust';
        canvas.setAttribute('aria-hidden', 'true');
        button.append(canvas);

        const rect = canvas.getBoundingClientRect();
        const scale = window.devicePixelRatio || 1;
        canvas.width = Math.round(rect.width * scale);
        canvas.height = Math.round(rect.height * scale);
        const size = Math.max(4, Math.round(6 * scale));
        const cells = [];
        for (let y = 0; y < canvas.height; y += size) {
            for (let x = 0; x < canvas.width; x += size) {
                cells.push({ x, y, noise: Math.random(), phase: filled ? SOLID : EMPTY });
            }
        }
        function cellAt(box) {
            const col = Math.floor((box.left + box.width / 2 - rect.left) * scale / size);
            const row = Math.floor((box.top + box.height / 2 - rect.top) * scale / size);
            return cells[row * Math.ceil(canvas.width / size) + col];
        }
        const arrow = button.querySelector('.btn-arrow, .turn');
        const pivot = arrow && cellAt(arrow.getBoundingClientRect());
        // Measure actual typeset letters, including wrapped rows. Highlighting the
        // existing text keeps kerning, accessible names and line breaks intact.
        const label = [];
        if (letters) {
            const walker = document.createTreeWalker(button, NodeFilter.SHOW_TEXT);
            for (let node = walker.nextNode(); node; node = walker.nextNode()) {
                if (arrow?.contains(node)) continue;
                for (let i = 0; i < node.length; i++) {
                    if (!node.data[i].trim()) continue;
                    const range = new Range();
                    range.setStart(node, i);
                    range.setEnd(node, i + 1);
                    const cell = cellAt(range.getBoundingClientRect());
                    if (cell) label.push({ range, cell });
                }
            }
        }
        return { canvas, ctx, label, scale, size, cells, pivot };
    }

    // Only schedule unfinished cells. Reversals keep the exact visible pattern.
    function animate(button, fill, event) {
        if (button.matches(':focus-visible')) return finish(button, false);
        if (reduced.matches) return finish(button, fill);
        const filled = button.classList.contains('filled');
        if (!active.has(button) && filled === fill) return;
        const state = active.get(button) || create(button, filled);
        if (!state) return finish(button, fill);
        const { canvas, size, scale, cells } = state;
        const rect = canvas.getBoundingClientRect();
        const cx = (event.clientX - rect.left) * scale;
        const cy = (event.clientY - rect.top) * scale;
        const target = fill ? SOLID : EMPTY;
        let near = Infinity, far = 0, count = 0;
        for (const cell of cells) {
            if (cell.phase === target) continue;
            cell.distance = Math.hypot(cell.x + size / 2 - cx, cell.y + size / 2 - cy)
                + cell.noise * size * 1.35;
            near = Math.min(near, cell.distance);
            far = Math.max(far, cell.distance);
            count++;
        }
        active.set(button, state);
        if (!count) return finish(button, fill);
        const duration = 450 * Math.sqrt(count / cells.length);
        const band = Math.min(72, duration * .3, 450 * size * 5 / Math.max(size, far));
        for (const cell of cells) {
            cell.from = cell.phase;
            if (cell.from === target) continue;
            const offset = fill ? cell.distance - near : far - cell.distance;
            cell.start = offset / (far - near || 1) * (duration - band);
            cell.end = cell.start + band;
            if (fill && offset < size * 1.6) cell.start = 0;
            if (cell.from === PLUS) cell.end = Math.min(cell.end, band * (.4 + .6 * cell.noise));
        }
        state.target = target;
        state.start = performance.now();
        button.classList.remove('filled');
        paint(button, state, 0);
        if (active.size && frame === null) frame = requestAnimationFrame(draw);
    }

    function paint(button, state, time) {
        const { ctx, canvas, label, cells, size, scale, pivot, target } = state;
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        const stroke = Math.max(1, Math.round(scale));
        const mid = Math.round((size - stroke) / 2);
        ctx.fillStyle = getComputedStyle(canvas).color;
        let pending = false;
        for (const cell of cells) {
            const { x, y, from, start, end } = cell;
            if (from === target || time >= end) cell.phase = target;
            else {
                pending = true;
                cell.phase = time >= start && (time > 0 || target === SOLID) ? PLUS : from;
            }
            if (cell.phase === SOLID) {
                ctx.fillRect(x, y, size, size);
            } else if (cell.phase === PLUS) {
                const arm = Math.max(1, Math.round(scale * (1 + cell.noise)));
                ctx.fillRect(x + mid - arm, y + mid, stroke + 2 * arm, stroke);
                ctx.fillRect(x + mid, y + mid - arm, stroke, stroke + 2 * arm);
            }
        }
        if (!pending || !canvas.isConnected) return finish(button, target === SOLID);

        for (const { range, cell } of label) {
            if (cell.phase === SOLID) {
                if (!letters.has(range)) letters.add(range);
            } else if (letters.has(range)) letters.delete(range);
        }
        if (pivot) button.classList.toggle('turned', pivot.phase === SOLID);
    }

    function draw(now) {
        frame = null;
        for (const [button, state] of active) paint(button, state, Math.max(0, now - state.start));
        if (active.size) frame = requestAnimationFrame(draw);
    }

    document.querySelectorAll('.btn, .copy, .seg button').forEach(button => {
        if (button.matches('.pager-btn')) {
            const arrow = document.createElement('span');
            arrow.className = 'turn';
            arrow.textContent = button.textContent;
            button.replaceChildren(arrow);
        }
        let hovering = false;
        button.addEventListener('pointerdown', event => {
            if (event.pointerType !== 'touch') return;
            hovering = false;
            finish(button, false);
            button.classList.add('pressed');
        });
        button.addEventListener('pointerup', () => button.classList.remove('pressed'));
        button.addEventListener('pointerenter', event => {
            if (event.pointerType === 'touch') return;
            hovering = true;
            animate(button, true, event);
        });
        button.addEventListener('pointerleave', event => {
            button.classList.remove('pressed');
            if (event.pointerType === 'touch') return;
            hovering = false;
            animate(button, false, event);
        });
        button.addEventListener('pointercancel', () => {
            button.classList.remove('pressed');
            hovering = false;
            finish(button, false);
        });
        button.addEventListener('focus', () => {
            if (button.matches(':focus-visible')) finish(button, false);
        });
        button.addEventListener('blur', () => {
            if (!active.has(button)) finish(button, hovering);
        });
        reduced.addEventListener('change', () => finish(button, hovering));
    });
})();
