# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/strategy/030/draw.py -- the drawing rule for a picture another issuer signed.

`picture(value, read)` takes the value a verified answer disclosed and returns (a new JPEG, None),
or (None, the words to show). `read` is `from_sd_jwt` or `from_mdoc`.

The new file holds one baseline frame and one scan of each component, and before each scan the tables
and the restart interval it uses. Every application segment and comment of the file received stays
behind, with its fill bytes and whatever follows its end marker. Two things are read from them first:
- the colors: three components are drawn when they are numbered 1, 2 and 3 and no Adobe segment says they
  are anything but YCbCr. djpeg and macOS's decoder read those numbers so when no segment is there;
- the orientation: when it is 2 to 8, the new file starts with an Exif segment written here, which holds
  that number and is otherwise the same each time.
A value is read as a data URL or as bytes; no address is followed.

The structure is checked and every scan is read to its end. The tables a scan uses and the scan itself, which
has to hold the frame's blocks and nothing else, are copied as they are.
"""
import base64
import re
import struct

NO_PICTURE = "no picture given"
NOT_DRAWN = "picture not drawn"

MAX_BYTES = 512 * 1024
MAX_SIDE = 4096
DATA_URL = "data:image/jpeg;base64,"

SOF0, DHT, SOI, EOI, SOS, DQT, DRI, COM = 0xC0, 0xC4, 0xD8, 0xD9, 0xDA, 0xDB, 0xDD, 0xFE
APPLICATION = range(0xE0, 0xF0)
APP1, APP14 = 0xE1, 0xEE
#: How the components of a gray picture and of a YCbCr one are numbered.
NUMBERS = b"\x01", b"\x01\x02\x03"
#: The one segment written here: a big-endian Exif directory of one field, the orientation.
TURNED = b"Exif\0\0" b"MM\0*\0\0\0\x08" b"\0\x01" b"\x01\x12\0\x03\0\0\0\x01\0%c\0\0" b"\0\0\0\0"
#: The symbols of a DC table, a size in bits, and of an AC one, a run of zeros and a size.
SYMBOLS = set(range(12)), {0x00, 0xF0} | {run << 4 | size for run in range(16) for size in range(1, 11)}
#: What ends a scan's data: a marker that is neither a stuffed 0xFF nor a restart.
_AFTER_SCAN = re.compile(rb"\xff[^\x00\xd0-\xd7]")
_RESTART = re.compile(rb"\xff([\xd0-\xd7])")
#: What the squares of a block's 64 values sum to at most. ITU-T T.81 makes the values from samples of -128 to
#: 127 (A.3.1), by a transform that keeps the sum of squares (A.3.3): 64 * 128 ** 2. The standard names a range
#: for each value (11 bits, F.1.1.4) and not this sum, which is worked out here. Within that range alone, djpeg
#: and macOS's decoder can still show two different pictures.
SQUARES = 1024 ** 2


class NotDrawn(ValueError):
    """The value is not a picture this rule draws. The message names the rule, never the value."""


def picture(value, read):
    if value is None or value == "":
        return None, NO_PICTURE
    try:
        raw = read(value)
        if not raw:
            return None, NO_PICTURE
        return redraw(raw), None
    except NotDrawn:
        return None, NOT_DRAWN


def from_sd_jwt(value):
    """An SD-JWT VC's `picture`: a JPEG data URL (EU PID Rulebook, section 4.1.1)."""
    if not isinstance(value, str) or not value.startswith(DATA_URL):
        raise NotDrawn("not a JPEG data URL")
    return _base64(value[len(DATA_URL):])


def from_mdoc(value):
    """An mdoc's `portrait`: bytes, which polaris-oid4vp hands on as base64url text."""
    if not isinstance(value, str):
        raise NotDrawn("not bytes")
    return _base64(value + "=" * (-len(value) % 4), b"-_")


def _base64(text, altchars=None):
    try:
        return base64.b64decode(text, altchars, validate=True)
    except ValueError:
        raise NotDrawn("not base64") from None


def redraw(raw):
    """A new JPEG made from the parts of `raw` that an image needs, or NotDrawn."""
    if len(raw) > MAX_BYTES:
        raise NotDrawn("over %d bytes" % MAX_BYTES)
    if raw[:2] != bytes((0xFF, SOI)):
        raise NotDrawn("not a JPEG")
    front, scans, at = bytearray(raw[:2]), bytearray(), 2  # the new file before its frame and after it
    tables = {(DRI, 0): b"\0\0"}  # each table as last defined, the restart interval among them
    written = dict(tables)  # the same, as last written
    frame, head, left = {}, b"", set()  # the frame, its segment, its components not yet scanned
    other_colors = exif = False  # whether a segment says "not YCbCr", whether an Exif segment was read
    while True:
        kind, at = _marker(raw, at)
        if kind == EOI:
            if left or not frame:
                raise NotDrawn("not a whole image")
            if other_colors and len(frame) == 3:
                raise NotDrawn("colors other than YCbCr")
            return bytes(front + head + scans) + bytes((0xFF, EOI))
        end = at + int.from_bytes(raw[at:at + 2], "big")
        if end < at + 2:
            raise NotDrawn("cut short")
        body = raw[at + 2:end]
        if kind in APPLICATION or kind == COM:
            if kind == APP14 and body[:5] == b"Adobe" and len(body) >= 12 and body[11] != 1:
                other_colors = True
            elif kind == APP1 and body[:6] == b"Exif\0\0" and not exif and not frame:
                exif, turn = True, _orientation(body[6:])
                if turn > 1:
                    front += _segment(APP1, TURNED % turn)
        elif kind == SOF0:
            if frame:
                raise NotDrawn("more than one frame")
            frame = _frame(body)
            left, head = set(frame), _segment(SOF0, body)
        elif kind == SOS:
            blocks, units = _scan(body, frame, left)
            for key in [key for block in blocks for key in block[1:]] + [(DRI, 0)]:
                table = tables.get(key, b"")  # one that is not there has no codes and no steps: see _read
                if key == (DRI, 0) and int.from_bytes(table, "big") >= units:
                    table = b"\0\0"  # an interval the scan never reaches
                if written.get(key) != table:
                    if key[0] == DQT and key in written:
                        raise NotDrawn("a quantization table that changes between scans")
                    # A quantization table stands before the first scan: macOS's decoder needs it there.
                    if key[0] == DQT or not scans:
                        front += _segment(key[0], table)
                    else:
                        scans += _segment(key[0], table)
                    written[key] = table
            data, following = end, _AFTER_SCAN.search(raw, end)
            end = following.start() if following else len(raw)
            _read(raw[data:end], [(block[0], *map(written.get, block[1:])) for block in blocks], units,
                  int.from_bytes(written[DRI, 0], "big") or units)
            scans += bytes((0xFF, SOS)) + raw[at:end]
        elif kind in _TABLES:
            found = _TABLES[kind](body)
            if not found:
                raise NotDrawn("not a table this rule copies")
            tables.update(((kind, number), table) for number, table in found.items())
        else:
            raise NotDrawn("not baseline")
        at = end


def _segment(kind, body):
    return bytes((0xFF, kind)) + (len(body) + 2).to_bytes(2, "big") + body


def _marker(raw, at):
    """(the marker at `at`, where its segment starts). Any number of 0xFF may stand before one.
    A file cut short is found here: it runs out where a marker should be."""
    start = at
    while at < len(raw) and raw[at] == 0xFF:
        at += 1
    if at == start or at == len(raw):
        raise NotDrawn("cut short")
    return raw[at], at + 1


def _orientation(tiff):
    """The orientation that the first directory of an Exif segment gives, or 1 when none can be read.
    Of two fields the last counts, as it does for macOS's sips."""
    try:
        order = {b"MM\0*": ">", b"II*\0": "<"}[tiff[:4]]
        first, = struct.unpack_from(order + "I", tiff, 4)
        number, = struct.unpack_from(order + "H", tiff, first)
        fields = [struct.unpack_from(order + "HHIH2x", tiff, first + 2 + 12 * n) for n in range(number)]
    except (KeyError, struct.error):
        return 1
    turn = {field[:3]: field[3] for field in fields}.get((0x0112, 3, 1), 1)  # one number of two bytes
    return turn if 1 <= turn <= 8 else 1


def _frame(body):
    """{component: (its quantization table, its blocks in a unit of a scan of several, the units of a scan
    of it alone, the units of a scan of several)}. Eight bits a sample."""
    sampling = body[7::3]
    if (len(body) < 6 or body[0] != 8 or len(body) != 6 + 3 * body[5] or body[6::3] not in NUMBERS
            or not all(1 <= s >> 4 <= 4 and 1 <= s & 15 <= 4 for s in sampling)):
        raise NotDrawn("not a frame this rule draws")
    height, width = int.from_bytes(body[1:3], "big"), int.from_bytes(body[3:5], "big")
    if not 0 < height <= MAX_SIDE or not 0 < width <= MAX_SIDE:
        raise NotDrawn("%d x %d pixels" % (width, height))
    most_across, most_down = max(s >> 4 for s in sampling), max(s & 15 for s in sampling)
    if any(most_across % (s >> 4) or most_down % (s & 15) for s in sampling):
        raise NotDrawn("not a frame djpeg reads")

    def units(s):
        return -(-width * (s >> 4) // (8 * most_across)) * -(-height * (s & 15) // (8 * most_down))
    return {component: (table, (s >> 4) * (s & 15), units(s), units(0x11))
            for component, s, table in zip(body[6::3], sampling, body[8::3])}


def _scan(body, frame, left):
    """([(component, its three tables) for each block in a unit of the scan], how many units it has). Takes
    its components out of `left`."""
    if len(body) < 6 or len(body) != 4 + 2 * body[0] or body[-3:] != b"\x00\x3f\x00":
        raise NotDrawn("not a baseline scan")
    blocks, units = [], 1
    for component, coding in zip(body[1:-3:2], body[2:-3:2]):
        if component not in left:
            raise NotDrawn("a component scanned twice, or not in the frame")
        left.discard(component)
        table, together, alone, several = frame[component]
        block = component, (DQT, table), (DHT, coding >> 4), (DHT, 0x10 | coding & 15)
        blocks += [block] * (1 if body[0] == 1 else together)
        units = alone if body[0] == 1 else several
    if len(blocks) > 10:
        raise NotDrawn("more than ten blocks in a unit")
    return blocks, units


def _read(data, blocks, units, every):
    """Read a scan of so many units, with a restart after every `every` of them. Raises NotDrawn when it holds
    anything else, or a block out of range. `blocks` is what a unit holds: for each block its component, its
    steps and its two Huffman tables."""
    parts = _RESTART.split(data)  # the data before each restart and after the last, and the restarts' numbers
    if b"".join(parts[1::2]) != bytes(0xD0 + n % 8 for n in range((units - 1) // every)):
        raise NotDrawn("other restarts than the interval asks for")
    blocks = [(component, steps[1:], _codes(dc), _codes(ac)) for component, steps, dc, ac in blocks]
    for n, part in enumerate(parts[::2]):
        # Eight bytes of ones follow the data here: no code begins with sixteen, so a scan cut short ends there.
        part, at, before = part.replace(b"\xff\0", b"\xff") + b"\xff" * 8, 0, {}
        for component, steps, codes, ac in blocks * min(every, units - n * every):
            place = squares = 0
            while place < 64:
                word = int.from_bytes(part[at >> 3:(at >> 3) + 5], "big") << (at & 7)  # the next 33 bits or more
                try:
                    length, run, size = codes[word >> 24 & 0xFFFF]
                    value = word >> 40 - length - size & (1 << size) - 1
                    if value < 1 << size >> 1:
                        value -= (1 << size) - 1
                    at += length + size
                    if place == 0:
                        value = before[component] = before.get(component, 0) + value
                    elif not run and not size:
                        break
                    place += run
                    # Rounding (A.3.4) moved the value by half a step at most.
                    squares += (max(abs(value) - 0.5, 0) * steps[place]) ** 2
                except IndexError:  # no such code, no such table, or a place past the block's 64
                    raise NotDrawn("not the frame's blocks") from None
                place += 1
                codes = ac
            if squares > SQUARES:
                raise NotDrawn("a block out of the range of eight bits")
        # What is left is less than a byte, and ones (F.1.2.3).
        if -(-at // 8) != len(part) - 8 or ~part[at >> 3] & 0xFF >> (at & 7):
            raise NotDrawn("not the frame's blocks alone")


def _codes(table):
    """For each value of the next sixteen bits, the code they begin with: its length, and the run of zeros and
    the size it stands for. Codes count up from 0, so the values past the end of the list begin with none."""
    lengths = [length for length, number in enumerate(table[1:17], 1) for _ in range(number)]
    codes = []
    for length, symbol in zip(lengths, table[17:]):
        codes += [(length, symbol >> 4, symbol & 15)] * (1 << 16 - length)
    return codes


def _quantization(body):
    """{head: table} for one or more tables of 64 eight-bit steps, or {} when there is anything else."""
    tables = [body[at:at + 65] for at in range(0, len(body), 65)]
    return {table[0]: table for table in tables} if all(len(t) == 65 and t[0] < 4 for t in tables) else {}


def _huffman(body):
    """{head: table} for one or more tables, or {} when there is anything else. A table is its head, how
    many codes it has of each length from 1 to 16 bits, and a symbol for each code."""
    at, tables = 0, {}
    while at < len(body):
        lengths = body[at + 1:at + 17]
        end = at + 17 + sum(lengths)
        # Each symbol is one of its class and has one code; and there are fewer codes than their lengths
        # allow, because the code of all ones is not used.
        if (body[at] not in (0x00, 0x01, 0x10, 0x11)
                or len(SYMBOLS[body[at] >> 4].intersection(body[at + 17:end])) != sum(lengths)
                or sum(number << 15 - i for i, number in enumerate(lengths)) >= 1 << 16):
            return {}
        tables[body[at]] = body[at:end]
        at = end
    return tables if at == len(body) else {}


_TABLES = {DQT: _quantization, DHT: _huffman, DRI: lambda body: {0: body} if len(body) == 2 else {}}
