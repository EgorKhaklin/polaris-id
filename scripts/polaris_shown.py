# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""A value from the database or the application, as an operator's terminal may print it.

A name, a note or an error text is data someone else wrote. Printed as it came, a control character
in it can move the cursor, clear a line or set a color, and a bidirectional mark can reorder what is
read. shown() writes each of them as text: the C0 controls (a line break and a tab included), DEL, the
C1 controls, the bidirectional marks, and half a surrogate pair, which cannot be printed at all. All
other text, any language's, is left alone, and text already shown is not changed again.

The operator scripts print through this, in bash by polaris_shown() of polaris-env.sh. polaris_cli
installs on its own and carries the same function; scripts/test_operator_data.py holds the two equal.
Machine-readable output (JSON) is not passed through it: JSON has its own escapes.

    python3 polaris_shown.py < VALUE           the value on stdin, shown, on one line of stdout
    python3 polaris_shown.py --lines < TEXT    a program's output: each of its lines, shown
"""
import re
import sys

HIDDEN = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\u061c\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069\\ud800-\\udfff]")
NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape(match):
    c = match.group(0)
    return NAMED.get(c) or ("\\x%02x" if ord(c) < 0x100 else "\\u%04x") % ord(c)


def shown(value):
    """VALUE as text with nothing in it that a terminal acts on."""
    return HIDDEN.sub(_escape, str(value))


if __name__ == "__main__":
    # Bytes that are not UTF-8 are shown as \xNN too, and the output does not depend on the locale.
    text = sys.stdin.buffer.read().decode("utf-8", "backslashreplace")
    if sys.argv[1:] == ["--lines"]:
        out = "".join(shown(line) + "\n" for line in text.split("\n")[:-1 if text.endswith("\n") or not text else None])
    else:
        out = shown(text) + "\n"
    sys.stdout.buffer.write(out.encode("utf-8"))
