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
            !msg || !count || !note || !sent || !failed) { return; }

    var message = null, feedback = null;
    function response(next) {
        if (message === next) { return; }
        var last = message;
        message = next;
        if (feedback) { feedback.cancel(); }
        function change() {
            sent.hidden = next !== sent;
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
    function update() {
        count.textContent = String(msg.value.length);
        response(null);
    }

    function sending(active) {
        send.disabled = active;
        send.setAttribute('aria-busy', String(active));
        send.setAttribute('aria-label', active ? 'Sending message' : 'Send message');
        name.readOnly = active;
        email.readOnly = active;
        msg.readOnly = active;
    }

    function failure() {
        sending(false);
        response(failed);
    }

    form.addEventListener('input', update);
    form.addEventListener('submit', function (event) {
        event.preventDefault();
        if (send.disabled) { return; }
        update();
        sending(true);
        window.fetch('/api/contact', {
            method: 'POST',
            mode: 'same-origin',
            // Keep Origin on the POST without sending the page URL as Referer.
            referrerPolicy: 'same-origin',
            referrer: '',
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
            if (!result || result.ok !== true) { failure(); return; }
            form.reset();
            update();
            sending(false);
            response(sent);
        }, failure);
    });
    update();
    draft.hidden = true;
    form.hidden = false;
    send.hidden = false;
    note.hidden = false;
})();
