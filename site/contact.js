// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// Keep the mail draft link until the form can send through the Worker.
(function () {
    'use strict';
    var TO = 'egor@polaris-id.org';
    var form = document.getElementById('compose');
    var send = document.getElementById('send');
    var draft = document.getElementById('draft');
    var name = document.getElementById('f-name');
    var email = document.getElementById('f-email');
    var website = document.getElementById('f-website');
    var msg = document.getElementById('f-msg');
    var count = document.getElementById('f-count');
    var note = document.getElementById('note');
    var sent = document.getElementById('sent');
    var failed = document.getElementById('failed');
    var copy = document.getElementById('copy');
    var reduce = matchMedia('(prefers-reduced-motion: reduce)');
    var copyResult = document.getElementById('copy-result');
    var copyTimer;
    var study = document.querySelector('.study');
    var byMail = document.getElementById('by-mail');
    var why = document.getElementById('why');
    var again = document.getElementById('again');
    var letter = document.querySelector('.letter');
    var closing;

    if (copy && navigator.clipboard && navigator.clipboard.writeText) {
        copy.hidden = false;
        copy.addEventListener('click', function () {
            navigator.clipboard.writeText(TO).then(function () {
                clearTimeout(copyTimer);
                copy.classList.add('copied');
                copyResult.textContent = 'Email address copied.';
                copyTimer = setTimeout(function () {
                    copy.classList.remove('copied');
                    copyResult.textContent = '';
                }, 2100);
            }, function () {
                var selection = window.getSelection();
                if (selection) {
                    selection.removeAllRanges();
                    var address = document.createRange();
                    address.selectNodeContents(document.getElementById('addr'));
                    selection.addRange(address);
                }
                copyResult.textContent = 'The address is selected. Copy it to your clipboard.';
            });
        });
    }

    if (!window.fetch || !form || !send || !draft || !name || !email || !website ||
            !msg || !count || !note || !sent || !failed || !again || !byMail ||
            !why || !letter || !window.AbortController) { return; }

    var busy = false;
    var lines = [
        [name, document.getElementById('w-name')],
        [email, document.getElementById('w-email')],
        [msg, document.getElementById('w-msg')]
    ];
    // Say what is missing in our own words, beside the line it belongs to.
    function check(line) {
        var field = line[0], wrong = line[1];
        var empty = !field.value.trim();
        var bad = empty || !field.validity.valid;
        if (field === email) {
            // Without a dot and letters behind the @ no answer would ever arrive.
            bad = bad || !/@.+\.[^\s.\d][^\s.]+$/.test(field.value);
            wrong.textContent = empty ? 'Write your email address' : 'Check this address';
        } else if (field === msg) { wrong.textContent = 'Write a message'; }
        wrong.hidden = !bad;
        if (bad) { field.setAttribute('aria-invalid', 'true'); } else { field.removeAttribute('aria-invalid'); }
        return !bad;
    }
    lines.forEach(function (line) {
        // A line that was wrong is looked at again with every letter.
        line[0].addEventListener('input', function () { if (!line[1].hidden) { check(line); } });
    });
    email.addEventListener('change', function () { if (email.value.trim()) { check(lines[1]); } });

    // The browser cuts a letter that is put in whole and is too long. It says so.
    msg.addEventListener('paste', function (event) {
        var put = event.clipboardData ? event.clipboardData.getData('text').replace(/\r\n/g, '\n') : '';
        if (msg.value.length - (msg.selectionEnd - msg.selectionStart) + put.length <= msg.maxLength) { return; }
        setTimeout(function () {
            lines[2][1].textContent = 'Cut at 5000 characters';
            lines[2][1].hidden = false;
        });
    });

    var message = null, feedback = null;
    function response(next) {
        if (message === next) { return; }
        var last = message;
        message = next;
        if (feedback) { feedback.cancel(); }
        function change() {
            failed.hidden = next !== failed;
            if (next && !reduce.matches && note.animate) {
                feedback = note.animate([{ opacity: 0, translate: '0 .32em' }, { opacity: 1, translate: 'none' }],
                    { duration: 560, easing: 'cubic-bezier(.2,.65,.18,1)' });
            }
        }
        if (last && !reduce.matches && note.animate) {
            feedback = note.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 195, easing: 'ease-out' });
            feedback.onfinish = function () { if (message === next) { change(); } };
        } else { change(); }
    }
    function tally() {
        count.textContent = String(msg.value.length);
        count.parentNode.classList.toggle('near', msg.value.length > 4500);
        spare = msg.scrollHeight - msg.clientHeight;
        deep();
    }
    // How much of a long letter lies above its field, and how much below.
    var spare = 0;
    function deep() {
        msg.classList.toggle('under', msg.scrollTop > 2);
        msg.classList.toggle('over', spare - msg.scrollTop > 2);
    }
    function update() {
        tally();
        response(null);
    }

    function sending(active) {
        busy = active;
        form.classList.toggle('busy', active);
        send.setAttribute('aria-busy', String(active));
        send.setAttribute('aria-disabled', String(active));
        send.setAttribute('aria-label', active ? 'Sending message' : 'Send message');
        name.readOnly = active;
        email.readOnly = active;
        msg.readOnly = active;
    }

    // What was written is still in the form. A short letter goes along to the
    // mail app, and a long one waits on the clipboard for it.
    function failure(silent) {
        var body = '';
        try { body = encodeURIComponent(msg.value); } catch (e) { /* Half a character cannot travel in a link. */ }
        var fits = body && body.length < 1800;
        sending(false);
        byMail.href = 'mailto:' + TO + (fits ? '?body=' + body : '');
        byMail.textContent = fits ? 'send it from your mail app' : 'copy it into your mail app';
        why.textContent = silent ? 'We did not hear back, so your message may not have been sent.' : 'Your message was not sent.';
        response(failed);
        note.scrollIntoView({ block: 'nearest', behavior: reduce.matches ? 'auto' : 'smooth' });
    }

    byMail.addEventListener('click', function () {
        if (byMail.href.indexOf('?') < 0 && navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(msg.value).catch(function () { /* It is still in the form. */ });
        }
    });

    // On a phone the page closes up behind the letter. What lies below it
    // glides from its old place to the new one, measured once. For a visitor
    // who has read on, it stays where it is and the page moves instead.
    function shut(closed, reading) {
        var below = Array.prototype.slice.call(document.querySelectorAll('.directory,footer.foot'));
        var top = function (part) { return part.getBoundingClientRect().top; };
        var from = below.map(top);
        letter.classList.toggle('shut', closed);
        if (reading) {
            window.scrollBy({ top: top(below[0]) - from[0], behavior: 'instant' });
            return;
        }
        if (reduce.matches || !letter.animate) { return; }
        below.map(top).forEach(function (to, i) {
            if (Math.abs(from[i] - to) < 1) { return; }
            below[i].animate([{ transform: 'translateY(' + (from[i] - to) + 'px)' }, { transform: 'none' }],
                { duration: 600, easing: 'cubic-bezier(.23,.69,.19,1)' });
        });
    }
    // The form goes out as it was sent, and is emptied out of sight.
    function clear() {
        form.reset();
        update();
        sending(false);
    }
    function gone(away) {
        clearTimeout(closing);
        if (!away) { clear(); shut(false); }
        letter.classList.toggle('gone', away);
        sent.hidden = !away;
        if (study) { study.classList.toggle('lit', away); }
        if (!away) { name.focus(); return; }
        sent.focus({ preventScroll: true });
        // The answer and the seal are at the top of the page. A visitor who has
        // left the form behind is not taken back there.
        closing = setTimeout(function () {
            var reading = letter.getBoundingClientRect().bottom <= 0;
            clear();
            shut(true, reading);
            if (reading) { return; }
            window.scrollTo({ top: 0, behavior: reduce.matches ? 'auto' : 'smooth' });
        }, reduce.matches ? 0 : 220);
    }
    again.addEventListener('click', function () { gone(false); });

    form.addEventListener('input', update);
    msg.addEventListener('scroll', deep, { passive: true });
    // After Back the browser puts the words in again, later than this script runs.
    window.addEventListener('pageshow', tally);
    form.addEventListener('submit', function (event) {
        event.preventDefault();
        if (busy) { return; }
        update();
        var wrong = lines.filter(function (line) { return !check(line); });
        if (wrong.length) { wrong[0][0].focus(); return; }
        sending(true);
        // No letter waits for an answer for ever.
        var call = new AbortController();
        var patience = setTimeout(function () { call.abort(); }, 15000);
        window.fetch('/api/contact', {
            method: 'POST',
            signal: call.signal,
            mode: 'same-origin',
            // WebKit sends a null Origin with an empty referrer. Send only
            // the site origin, never the contact page path or query string.
            referrerPolicy: 'strict-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                name: name.value,
                email: email.value,
                message: msg.value,
                website: website.value
            })
        }).then(function (reply) {
            return reply.ok ? reply.json() : null;
        }).then(function (result) {
            clearTimeout(patience);
            if (!result || result.ok !== true) { failure(); return; }
            gone(true);
        }, function () {
            clearTimeout(patience);
            failure(call.signal.aborted);
        });
    });
    update();
    form.noValidate = true;
    draft.hidden = true;
    form.hidden = false;
    send.hidden = false;
    note.hidden = false;
})();
