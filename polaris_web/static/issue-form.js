// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
/* issue-form.js: a list that takes several choices, drawn as tick boxes (Issue a credential).

   The page carries a <select multiple required>, so the browser asks for at least one choice with
   or without this script. A list that needs a held key to take a second choice is easy to get wrong,
   so it is replaced by one tick box to a choice, under the same name and the same values. HTML can
   require one box, not one of several: the words in data-one-of are said when none is ticked.
   External file, loaded with defer (CSP C5: no inline script). */
(function () {
    'use strict';

    function make(tag, attributes, text) {
        var node = document.createElement(tag);
        Object.keys(attributes || {}).forEach(function (key) { node.setAttribute(key, attributes[key]); });
        if (text) node.textContent = text;
        return node;
    }

    document.querySelectorAll('select[multiple][data-one-of]').forEach(function (select) {
        var words = select.getAttribute('data-one-of');
        var label = document.querySelector('label[for="' + select.id + '"]');
        var group = make('fieldset', { id: select.id });
        var list = make('ul', { 'class': 'choice-list choice-pairs' });
        var help = select.getAttribute('aria-describedby');
        if (help) group.setAttribute('aria-describedby', help);
        group.appendChild(make('legend', {}, label ? label.textContent : words));
        group.appendChild(list);

        var boxes = Array.prototype.map.call(select.options, function (option) {
            var id = 'context-' + option.value;
            var box = make('input', { type: 'checkbox', id: id, name: select.name, value: option.value });
            box.checked = option.selected;
            var name = make('label', { 'for': id, title: option.title });
            name.appendChild(make('span', {}, option.textContent));
            if (option.dataset.note) {
                name.appendChild(document.createTextNode(' '));
                name.appendChild(make('span', { 'class': 'muted' }, option.dataset.note));
            }
            var item = make('li');
            item.appendChild(box);
            item.appendChild(name);
            list.appendChild(item);
            return box;
        });
        if (!boxes.length) return;

        function check() {
            var one = boxes.some(function (box) { return box.checked; });
            boxes[0].setCustomValidity(one ? '' : words);
        }
        group.addEventListener('change', check);
        check();
        if (label) label.remove();
        select.replaceWith(group);
    });
})();
