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

    if (copy && navigator.clipboard && navigator.clipboard.writeText) {
        copy.hidden = false;
        copy.addEventListener('click', function () {
            navigator.clipboard.writeText(TO).then(function () {
                copy.firstChild.data = 'Copied';
                setTimeout(function () { copy.firstChild.data = 'Copy'; }, 1600);
            }, function () { /* the address stays on the page to select by hand */ });
        });
    }

    if (!window.fetch || !form || !send || !draft || !name || !email || !website ||
            !msg || !count || !note || !sent || !failed) { return; }

    function update() {
        count.textContent = String(msg.value.length);
        sent.hidden = true;
        failed.hidden = true;
    }

    function sending(active) {
        send.disabled = active;
        name.readOnly = active;
        email.readOnly = active;
        msg.readOnly = active;
    }

    function failure() {
        sending(false);
        sent.hidden = true;
        failed.hidden = false;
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
        }).then(function (response) {
            return response.ok ? response.json() : null;
        }).then(function (result) {
            if (!result || result.ok !== true) { failure(); return; }
            form.reset();
            update();
            sending(false);
            sent.hidden = false;
        }, failure);
    });
    update();
    draft.hidden = true;
    form.hidden = false;
    send.hidden = false;
    note.hidden = false;
})();
