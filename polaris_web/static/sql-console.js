// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
/* polaris_web/static/sql-console.js
 *
 * Example queries for /sql: each one gets a button that copies it into the
 * #sql field, ready to edit and run. A click on the query itself does the same.
 *
 * Attached with addEventListener, since an inline `onclick=` is blocked under
 * `script-src 'self'`. Without this script the examples are plain text to copy.
 *
 * No external dependencies.
 */
(function () {
    var target = document.getElementById('sql');
    if (!target) {
        return; // page does not have the SQL console
    }
    document.querySelectorAll('.example-list .example-item').forEach(function (item) {
        var pre = item.querySelector('pre');
        var label = item.querySelector('.ex-label');
        function use() {
            target.value = pre.textContent;
            target.focus();
        }
        var button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm';
        button.textContent = 'Use this query';
        if (label) button.setAttribute('aria-label', 'Use this query: ' + label.textContent);
        button.addEventListener('click', use);
        pre.addEventListener('click', use);
        item.appendChild(button);
    });
})();
