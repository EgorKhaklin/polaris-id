# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/strategy/030/draw.py -- the drawing rule for a picture another issuer signed.

`picture(value, read)` takes the value a verified answer disclosed and returns (a new PNG, None),
or (None, the words to show). `read` is `from_sd_jwt` or `from_mdoc`. A value is read as a data URL or as
bytes; no address is followed.

The JPEG received is read here to its samples, and the PNG is written from them. No byte received is passed on.
A file is refused for one of three reasons, and the comment beside each rule names it:
- bounds: what this rule reads, and how much of it;
- standard: ITU-T T.81 does not have it in a baseline file;
- decoders: they show it in different ways, or some do not show it.
"""
import base64
import math
import re
import struct
import zlib

NO_PICTURE = "no picture given"
NOT_DRAWN = "picture not drawn"

MAX_BYTES = 512 * 1024
#: Samples to write, with those that fill the last units: 800 x 800 pixels in color.
MAX_SAMPLES = 3 * 800 * 800
DATA_URL = "data:image/jpeg;base64,"

SOF0, DHT, SOI, EOI, SOS, DQT, DRI, COM = 0xC0, 0xC4, 0xD8, 0xD9, 0xDA, 0xDB, 0xDD, 0xFE
APPLICATION = range(0xE0, 0xF0)
APP1, APP2, APP14 = 0xE1, 0xE2, 0xEE
#: How the components of a gray picture and of a YCbCr one are numbered.
NUMBERS = b"\x01", b"\x01\x02\x03"
#: The symbols of a DC table, a size in bits, and of an AC one, a run of zeros and a size (F.1.2).
SYMBOLS = set(range(12)), {0x00, 0xF0} | {run << 4 | size for run in range(16) for size in range(1, 11)}
#: A marker: any number of 0xFF may stand before one (B.1.1.2).
_MARKER = re.compile(rb"\xff+([^\xff])", re.DOTALL)
#: What ends a scan's data: a marker that is neither a stuffed 0xFF nor a restart.
_AFTER_SCAN = re.compile(rb"\xff[^\x00\xd0-\xd7]")
_RESTART = re.compile(rb"\xff([\xd0-\xd7])")
#: Where a block's 64 values belong, by row and column, in the order a scan has them (figure A.6).
ZIGZAG = sorted(range(64), key=lambda n: (n // 8 + n % 8, n // 8 * (-1) ** (n // 8 + n % 8 + 1)))
C1, C2, C3, C4, C5, C6, C7 = (math.cos(n * math.pi / 16) / 2 for n in range(1, 8))
#: How far from 0 a computed sample may lie, before it is held to -128 to 127.
FARTHEST = 256
#: What a number from -256 to 511 is held to.
HELD = bytes(256) + bytes(range(256)) + b"\xff" * 256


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
    """A PNG of the picture in the JPEG `raw`, or NotDrawn."""
    if len(raw) > MAX_BYTES:
        raise NotDrawn("over %d bytes" % MAX_BYTES)  # bounds
    if raw[:2] != bytes((0xFF, SOI)):
        raise NotDrawn("not a JPEG")
    at, tables, planes = 2, {(DRI, 0): b"\0\0"}, {}  # each table as last defined; each component's rows of samples
    frame, turn, other_colors = None, None, False  # the orientation once read; whether a segment says "not YCbCr"
    while True:
        marker = _MARKER.match(raw, at)
        if not marker:
            raise NotDrawn("cut short")
        kind, at = marker[1][0], marker.end()
        if kind == EOI:
            break
        end = at + int.from_bytes(raw[at:at + 2], "big")
        body = raw[at + 2:end]
        if kind == APP2:  # decoders: some go by the color profile or the further pictures it can hold
            raise NotDrawn("an APP2 segment")
        if kind in APPLICATION or kind == COM:
            if kind == APP14 and body[:5] == b"Adobe" and len(body) >= 12 and body[11] != 1:
                other_colors = True
            elif kind == APP1 and body[:6] == b"Exif\0\0" and not turn and not frame:
                turn = _orientation(body[6:])
        elif kind == SOF0:
            if frame:
                raise NotDrawn("more than one frame")  # standard: B.2.1
            frame = _frame(body)
        elif kind == SOS:
            data, following = end, _AFTER_SCAN.search(raw, end)
            end = following.start() if following else len(raw)
            _read(raw[data:end], *_scan(body, frame, tables, planes), int.from_bytes(tables[DRI, 0], "big"))
        elif kind in _TABLES:
            found = _TABLES[kind](body)
            if not found:
                raise NotDrawn("not a baseline table")  # standard: B.2.4
            found = {(kind, number): table for number, table in found.items()}
            if kind == DQT and planes and any(tables.get(head) != table for head, table in found.items()):
                raise NotDrawn("other steps after a scan")  # decoders: macOS keeps to those before the first scan
            tables.update(found)
        else:
            raise NotDrawn("not baseline")  # bounds
        at = end
    if not frame or len(planes) != len(frame[4]):
        raise NotDrawn("not a whole image")  # standard: B.2.1
    if other_colors and len(planes) == 3:
        raise NotDrawn("colors other than YCbCr")  # decoders: some go by the segment, others by the numbers
    width, height, _, _, components = frame
    whole = []  # the planes with a sample for each pixel: one sample stands for all the pixels it covers
    for component, (_, _, across, down, _) in components.items():
        rows = [bytes([row[x // across] for x in range(width)]) for row in planes[component]]
        whole.append(_turned([rows[y // down] for y in range(height)], turn))
    return _png(whole)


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
    """(width, height, its units across and down, {component: (its blocks across and down in a unit, the pixels
    across and down that one sample stands for, the number of its quantization table)})."""
    sampling = [(s >> 4, s & 15) for s in body[7::3]]
    if (len(body) < 6 or body[0] != 8 or len(body) != 6 + 3 * body[5] or body[6::3] not in NUMBERS
            or not all(1 <= n <= 4 for s in sampling for n in s)):
        raise NotDrawn("not a frame this rule draws")  # standard: B.2.2; bounds: gray or YCbCr; decoders: other NUMBERS
    height, width = struct.unpack(">HH", body[1:5])
    most_across, most_down = map(max, zip(*sampling))
    if any(most_across % across or most_down % down for across, down in sampling):
        raise NotDrawn("not a frame djpeg reads")  # decoders
    wide, high = -(-width // (8 * most_across)), -(-height // (8 * most_down))
    if not 0 < wide * high * 64 * most_across * most_down * len(sampling) <= MAX_SAMPLES:
        raise NotDrawn("%d x %d pixels" % (width, height))  # bounds
    return width, height, wide, high, {
        component: (across, down, most_across // across, most_down // down, table)
        for component, (across, down), table in zip(body[6::3], sampling, body[8::3])}


def _scan(body, frame, tables, planes):
    """([for each block in a unit: its component, steps and codes, the rows for its samples, its place in them, how
    far on the next unit is], the units in a row, all units). Adds the rows of its components to `planes`."""
    if not frame or len(body) < 6 or len(body) != 4 + 2 * body[0] or body[-3:] != b"\x00\x3f\x00":
        raise NotDrawn("not a baseline scan")  # standard: B.2.3
    width, height, wide, high, components = frame
    numbers, blocks = list(body[1:-3:2]), []
    if numbers != [n for n in components if n in numbers and n not in planes]:
        raise NotDrawn("components not as in the frame, or scanned twice")  # standard: B.2.3; decoders
    for component, coding in zip(numbers, body[2:-3:2]):
        across, down, pixels_across, pixels_down, steps = components[component]
        rows = planes[component] = [bytearray(wide * across * 8) for _ in range(high * down * 8)]
        if body[0] == 1:  # alone, a component has one block in a unit, and none beyond the picture (A.2.2)
            across, down, wide, high = 1, 1, -(-width // (8 * pixels_across)), -(-height // (8 * pixels_down))
        heads = (DQT, steps), (DHT, coding >> 4), (DHT, 0x10 | coding & 15)
        steps, dc, ac = (tables.get(head, b"") for head in heads)
        blocks += [(component, steps[1:], _codes(dc), _codes(ac), rows, 8 * x, 8 * y, 8 * across, 8 * down)
                   for y in range(down) for x in range(across)]
    if len(blocks) > 10:
        raise NotDrawn("more than ten blocks in a unit")  # standard: B.2.3
    return blocks, wide, wide * high


def _read(data, blocks, wide, units, every):
    """Read the samples of a scan, with a restart after every `every` units, or none. It holds nothing else."""
    parts = _RESTART.split(data)  # the data before each restart and after the last, and the restarts' numbers
    every = every or units
    if b"".join(parts[1::2]) != bytes(0xD0 + n % 8 for n in range((units - 1) // every)):
        raise NotDrawn("other restarts than the interval asks for")  # standard: E.1.4; decoders
    for n, part in enumerate(parts[::2]):
        # Sixteen bytes of ones follow the data here: no code is all ones, so a scan cut short ends there.
        part, at, bits, have, before = part.replace(b"\xff\0", b"\xff") + b"\xff" * 16, 0, 0, 0, {}
        for unit in range(n * every, min(units, (n + 1) * every)):
            for component, steps, codes, ac, rows, x, y, across, down in blocks:
                values, place = [0] * 64, 0
                while place < 64:
                    if have < 32:  # a code and what follows it are 27 bits at most
                        bits = (bits & (1 << have) - 1) << 64 | int.from_bytes(part[at:at + 8], "big")
                        have, at = have + 64, at + 8
                    try:
                        length, run, ones = codes[bits >> have - 16 & 0xFFFF]
                        have -= length
                        value = bits >> have & ones
                        if value <= ones >> 1:
                            value -= ones
                        if place == 0:
                            value = before[component] = before.get(component, 0) + value
                        elif not run and not ones:
                            break
                        place += run
                        values[ZIGZAG[place]] = value * steps[place]
                    except IndexError:  # no such code, no such table, or a place past the block's 64
                        raise NotDrawn("not the frame's blocks") from None  # standard: F.2.2; decoders
                    place += 1
                    codes = ac
                samples = _samples(values)
                left, top = x + unit % wide * across, y + unit // wide * down
                for row in range(8):
                    rows[top + row][left:left + 8] = samples[8 * row:8 * row + 8]
        # What is left is less than a byte, and ones.
        used = 8 * at - have
        if -(-used // 8) != len(part) - 16 or ~part[used >> 3] & 0xFF >> (used & 7):
            raise NotDrawn("not the frame's blocks alone")  # standard: F.1.2.3


def _codes(table):
    """For each value of the next sixteen bits, what the code they begin with stands for: how many bits it and the
    value after it take, the zeros before that value, and as many ones as the value has bits. Codes count up
    from 0, so the values past the end of the list begin with none."""
    lengths = [length for length, number in enumerate(table[1:17], 1) for _ in range(number)]
    codes = []
    for length, symbol in zip(lengths, table[17:]):
        size = symbol & 15
        codes += [(length + size, symbol >> 4, (1 << size) - 1)] * (1 << 16 - length)
    return codes


def _samples(values):
    """The samples of a block, 0 to 255, by rows: A.3.3 over its columns, then over its rows."""
    columns = map(_transformed, *(values[n:n + 8] for n in range(0, 64, 8)))
    samples = [sample for row in map(_transformed, *columns) for sample in row]
    if max(samples) > FARTHEST or min(samples) < -FARTHEST:
        raise NotDrawn("a sample out of range")  # decoders: past 511 some wrap round, from white to black
    return bytes([HELD[int(sample + 384.5)] for sample in samples])  # rounded, + 128 (A.3.1), + 256 for HELD


def _transformed(a, b, c, d, e, f, g, h):
    """Eight samples from eight values. Sample x is the sum over u of value u * cos((2x + 1) * u * pi / 16) / 2, and
    value 0 counts for the root of a half. Samples x and 7 - x differ in the sign of the odd values alone."""
    p, q, r, s = (a + e) * C4, (a - e) * C4, c * C2 + g * C6, c * C6 - g * C2
    t, u, v, w = p + r, q + s, q - s, p - r
    i, j = b * C1 + d * C3 + f * C5 + h * C7, b * C3 - d * C7 - f * C1 - h * C5
    k, l = b * C5 - d * C1 + f * C7 + h * C3, b * C7 - d * C5 + f * C3 - h * C1
    return t + i, u + j, v + k, w + l, w - l, v - k, u - j, t - i


def _turned(rows, turn):
    """The rows as an orientation has them stand: 5 to 8 are 1 to 4 with rows and columns exchanged."""
    if turn in (5, 6, 7, 8):
        rows = [bytes(column) for column in zip(*rows)]
    if turn in (2, 3, 6, 7):
        rows = [row[::-1] for row in rows]
    return rows[::-1] if turn in (3, 4, 7, 8) else rows


def _png(planes):
    """A PNG of one plane, gray, or of three, YCbCr as JFIF has it."""
    lines, width = planes[0], len(planes[0][0])
    if len(planes) == 3:
        red, blue = ([round(factor * (n - 128)) + 256 for n in range(256)] for factor in (1.402, 1.772))
        green = [[factor * (n - 128) for n in range(256)] for factor in (-0.344136, -0.714136)]
        lines = [bytearray(3 * width) for _ in lines]
        for line, luma, cb, cr in zip(lines, *planes):
            line[0::3] = bytes([HELD[y + red[r]] for y, r in zip(luma, cr)])
            line[1::3] = bytes([HELD[int(y + green[0][b] + green[1][r] + 256.5)] for y, b, r in zip(luma, cb, cr)])
            line[2::3] = bytes([HELD[y + blue[b]] for y, b in zip(luma, cb)])
    header = struct.pack(">IIBBBBB", width, len(lines), 8, 2 if len(planes) == 3 else 0, 0, 0, 0)
    chunks = (b"IHDR" + header, b"IDAT" + zlib.compress(b"".join(b"\0" + line for line in lines), 1), b"IEND")
    return b"\x89PNG\r\n\x1a\n" + b"".join(
        struct.pack(">I", len(chunk) - 4) + chunk + struct.pack(">I", zlib.crc32(chunk)) for chunk in chunks)


def _quantization(body):
    """{head: table} for one or more tables of 64 steps from 1 to 255, or {} when there is anything else."""
    tables = [body[at:at + 65] for at in range(0, len(body), 65)]
    return {table[0]: table for table in tables} if all(
        len(t) == 65 and t[0] < 4 and all(t[1:]) for t in tables) else {}


def _huffman(body):
    """{head: table} for one or more tables, or {} when there is anything else. A table is its head, how
    many codes it has of each length from 1 to 16 bits, and a symbol for each code (F.1.2, annex C)."""
    at, tables = 0, {}
    while at < len(body):
        lengths = body[at + 1:at + 17]
        end = at + 17 + sum(lengths)
        if (body[at] not in (0x00, 0x01, 0x10, 0x11) or not SYMBOLS[body[at] >> 4].issuperset(body[at + 17:end])
                or sum(number << 15 - i for i, number in enumerate(lengths)) >= 1 << 16):  # no code of all ones
            return {}
        tables[body[at]] = body[at:end]
        at = end
    return tables if at == len(body) else {}


_TABLES = {DQT: _quantization, DHT: _huffman, DRI: lambda body: {0: body} if len(body) == 2 else {}}
