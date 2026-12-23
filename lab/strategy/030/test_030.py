# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/strategy/030/test_030.py -- a photo asked for separately, and drawn under a rule.

    python -m unittest lab/strategy/030/test_030.py
    python -B lab/strategy/030/test_030.py --mutants              every rule removed, its test red
    python -B lab/strategy/030/test_030.py --outside FILE...      a JPEG this file did not make

Each credential is issued here once, under a test key, as an SD-JWT VC and as an mdoc: an age and a
picture, signed, each hidden on its own. A test wallet reads each signed request and answers it, or
does not. polaris-oid4vp judges every answer, and nothing between the wallet and the result is
mocked. The pictures are made here by a small baseline JPEG encoder and read by a decoder written beside
it, and by djpeg and macOS's sips where they are installed. No photograph is used.

MUTANTS, near the end, lists for each rule the edit that removes it and the test that must then
fail. EveryRuleIsTested makes each edit in a copy of this directory and runs that test there.
"""
import base64
import functools
import hashlib
import http.server
import itertools
import json
import math
import os
import pathlib
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import zlib
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
PACKAGE = HERE.parents[2] / "packages" / "polaris-oid4vp"
sys.path[:0] = [str(HERE), str(PACKAGE)]

import cbor2  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

import ask  # noqa: E402
import draw  # noqa: E402
import test_mdoc as md  # noqa: E402
import test_verifier as tv  # noqa: E402
from polaris_oid4vp.jwe import b64u_encode, encrypt_compact  # noqa: E402
from polaris_oid4vp.mdoc import IacaRoot  # noqa: E402
from polaris_oid4vp.verifier import MDOC_FORMAT, Verifier  # noqa: E402

VCT = "urn:eudi:pid:1"
MARK = b"serial=000123;operator=7"

# ------------------------------------------------------------------ small pictures, drawn and read

WIDTH, HEIGHT = 40, 24
ZIGZAG = sorted(range(64), key=lambda n: (n // 8 + n % 8, n // 8 if (n // 8 + n % 8) % 2 else n % 8))
COSINE = [[(math.sqrt(0.125) if u == 0 else 0.5) * math.cos((2 * x + 1) * u * math.pi / 16) for x in range(8)]
          for u in range(8)]
DC_SYMBOLS = list(range(12))
AC_SYMBOLS = [0x00, 0xF0] + [run << 4 | size for run in range(16) for size in range(1, 11)]


def segment(kind, body):
    return bytes((0xFF, kind)) + (len(body) + 2).to_bytes(2, "big") + body


def counts(length, number):
    return bytes(number if n == length else 0 for n in range(1, 17))


TABLES = (segment(0xDB, b"\x00" + bytes([4] * 64))
          + segment(0xC4, b"\x00" + counts(4, 12) + bytes(DC_SYMBOLS))
          + segment(0xC4, b"\x10" + counts(8, 162) + bytes(AC_SYMBOLS)))


def frame(width=WIDTH, height=HEIGHT, kind=0xC0, bits=8, parts=b"\x01\x11\x00\x02\x11\x00\x03\x11\x00"):
    """`parts` is three bytes a component: its id, its sampling, its quantization table."""
    return segment(kind, bytes((bits,)) + height.to_bytes(2, "big") + width.to_bytes(2, "big")
                   + bytes((len(parts) // 3,)) + parts)


def scan_head(parts):
    """`parts` is two bytes a component: its id and its Huffman tables."""
    return segment(0xDA, bytes((len(parts) // 2,)) + parts + b"\x00\x3f\x00")


SCAN_HEAD = scan_head(b"\x01\x00\x02\x00\x03\x00")


def packed(bits):
    """Bits as the bytes of a scan: ones up to a whole byte, and a zero byte after each 0xFF."""
    bits += "1" * (-len(bits) % 8)
    return bytes(int(bits[n:n + 8], 2) for n in range(0, len(bits), 8)).replace(b"\xff", b"\xff\x00")


def flat(blocks, every=0, bits="0" * 12):
    """The data of a scan of so many blocks, each `bits`: no difference and no more. `every` is how many of
    them stand between two restarts."""
    every = every or blocks
    parts = [packed(bits * min(every, blocks - n)) for n in range(0, blocks, every)]
    return parts[0] + b"".join(bytes((0xFF, 0xD0 + n % 8)) + part for n, part in enumerate(parts[1:]))


def coded(values, previous=0):
    """The bits of a block of 64 values in zigzag order, the first as its difference from `previous`."""
    def value(v):
        size = abs(v).bit_length()
        return size, format(v if v > 0 else v + (1 << size) - 1, "0%db" % size) if size else ""

    size, extra = value(values[0] - previous)
    bits, run = format(DC_SYMBOLS.index(size), "04b") + extra, 0
    last = max((n for n in range(1, 64) if values[n]), default=0)
    for v in values[1:last + 1]:
        if v == 0:
            run += 1
            continue
        while run > 15:
            bits += format(AC_SYMBOLS.index(0xF0), "08b")
            run -= 16
        size, extra = value(v)
        bits += format(AC_SYMBOLS.index(run << 4 | size), "08b") + extra
        run = 0
    return bits + (format(AC_SYMBOLS.index(0), "08b") if last < 63 else "")


def valued(*blocks):
    """The data of a scan of one component. A block is {place: value}."""
    given = [[block.get(n, 0) for n in range(64)] for block in blocks]
    return packed("".join(coded(values, before[0]) for before, values in zip([[0]] + given, given)))


def gray(data, width=16, height=8, tables=TABLES):
    """A baseline JPEG of one component."""
    return (b"\xff\xd8" + tables + frame(width, height, parts=b"\x01\x11\x00") + scan_head(b"\x01\x00") + data
            + b"\xff\xd9")


def painted(seed):
    """[(luma, blue, red)] for each pixel: a disc on a slope, moved by `seed`, above a checkered edge."""
    out = []
    for y in range(HEIGHT):
        for x in range(WIDTH):
            inside = (x - 12 - seed % 16) ** 2 + (y - 12) ** 2 < 64
            edge = 201 if (x + y) % 2 else 5
            out.append((edge if y > 20 else 200 if inside else 40 + 3 * x, 90 if inside else 100 + 2 * y, 170 if inside else 120))
    return out


def scan_data(pixels, restart, components=range(3)):
    """The pixels as entropy-coded data, a restart marker after every `restart` blocks."""
    out, bits, previous = b"", "", [0, 0, 0]
    blocks = [(x, y) for y in range(0, HEIGHT, 8) for x in range(0, WIDTH, 8)]
    for number, (bx, by) in enumerate(blocks):
        if number and number % restart == 0:
            out += packed(bits) + bytes((0xFF, 0xD0 + (number // restart - 1) % 8))
            bits, previous = "", [0, 0, 0]
        for c in components:
            block = [[pixels[(by + y) * WIDTH + bx + x][c] - 128 for x in range(8)] for y in range(8)]
            rows = [[sum(row[x] * COSINE[u][x] for x in range(8)) for u in range(8)] for row in block]
            values = [round(sum(rows[y][n % 8] * COSINE[n // 8][y] for y in range(8)) / 4) for n in ZIGZAG]
            bits += coded(values, previous[c])
            previous[c] = values[0]
    return out + packed(bits)


def jpeg(seed=0, before=b"", between=b"", after=b"", head=None):
    """A baseline JPEG of `painted(seed)`. `before` and `between` are segments before and after its
    frame, `after` is bytes after its end, `head` replaces the frame."""
    return (b"\xff\xd8" + before + TABLES + segment(0xDD, b"\x00\x04") + (head or frame()) + between + SCAN_HEAD
            + scan_data(painted(seed), 4) + b"\xff\xd9" + after)


JFIF = segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")


def adobe(transform):
    return segment(0xEE, b"Adobe\x00\x64\x00\x00\x00\x00" + bytes((transform,)))


def numbered(ids, **segments):
    """`jpeg()` with its three components numbered `ids`."""
    raw = jpeg(head=frame(parts=b"".join(bytes((n, 0x11, 0)) for n in ids)), **segments)
    return raw.replace(SCAN_HEAD, scan_head(b"".join(bytes((n, 0)) for n in ids)))


def samples(raw):
    """(width, height, for each component the rows of its samples, one for each pixel) of a JPEG, read by other
    code than draw.py's: bits as text, codes in a dictionary, the sum of A.3.3 as it stands. For files that are
    whole and baseline."""
    quant, codes, planes, every, at = {}, {}, {}, 0, 2
    while raw[at + 1] != 0xD9:
        if raw[at + 1] == 0xFF:
            at += 1
            continue
        kind, body = raw[at + 1], raw[at + 4:at + 2 + int.from_bytes(raw[at + 2:at + 4], "big")]
        at += 4 + len(body)
        if kind == 0xDB:
            quant.update((body[n], body[n + 1:n + 65]) for n in range(0, len(body), 65))
        elif kind == 0xDD:
            every = int.from_bytes(body, "big")
        elif kind == 0xC0:
            height, width = struct.unpack(">HH", body[1:5])
            parts = {body[n]: (body[n + 1] >> 4, body[n + 1] & 15, body[n + 2]) for n in range(6, len(body), 3)}
            most_across, most_down = (max(part[n] for part in parts.values()) for n in (0, 1))
        while kind == 0xC4 and body:
            code, symbols, codes[body[0]] = 0, iter(body[17:]), {}
            for length in range(1, 17):
                for _ in range(body[length]):
                    codes[body[0]][format(code, "0%db" % length)] = next(symbols)
                    code += 1
                code <<= 1
            body = body[17 + sum(body[1:17]):]
        if kind != 0xDA:
            continue
        data = raw[at:at + re.search(rb"\xff[^\x00\xd0-\xd7]", raw[at:]).start()]
        at += len(data)
        if body[0] == 1:
            across, down, _ = parts[body[1]]
            wide, high = (math.ceil(math.ceil(size * factor / most) / 8) for size, factor, most in (
                (width, across, most_across), (height, down, most_down)))
            units = [[(body[1], body[2], x, y)] for y in range(high) for x in range(wide)]
        else:
            wide, high = math.ceil(width / 8 / most_across), math.ceil(height / 8 / most_down)
            units = [[(n, coding, x * parts[n][0] + i, y * parts[n][1] + j)
                      for n, coding in zip(body[1:-3:2], body[2:-3:2])
                      for j in range(parts[n][1]) for i in range(parts[n][0])]
                     for y in range(high) for x in range(wide)]
        for part in re.split(rb"\xff[\xd0-\xd7]", data):
            bits, before = iter("".join(format(b, "08b") for b in part.replace(b"\xff\x00", b"\xff"))), {}

            def symbol(table):
                code = next(bits)
                while code not in table:
                    code += next(bits)
                return table[code]

            def number(size):
                text = "".join(itertools.islice(bits, size))
                return int(text or "0", 2) - (0 if text[:1] in ("", "1") else (1 << size) - 1)

            for n, coding, bx, by in (block for unit in units[:every or None] for block in unit):
                steps = quant[parts[n][2]]
                before[n] = before.get(n, 0) + number(symbol(codes[coding >> 4]))
                values, place = [before[n] * steps[0]] + [0] * 63, 1
                while place < 64:
                    found = symbol(codes[0x10 | coding & 15])
                    if found == 0:
                        break
                    place += found >> 4
                    values[ZIGZAG[place]] = number(found & 15) * steps[place]
                    place += 1
                rows = [[sum(values[8 * v + u] * COSINE[u][x] for u in range(8)) for x in range(8)] for v in range(8)]
                for y, x in itertools.product(range(8), range(8)):
                    level = math.floor(sum(rows[v][x] * COSINE[v][y] for v in range(8)) + 128.5)
                    planes.setdefault(n, {})[8 * bx + x, 8 * by + y] = min(255, max(0, level))
            units = units[every:] if every else []
    return width, height, [[[planes[n][x * across // most_across, y * down // most_down] for x in range(width)]
                            for y in range(height)] for n, (across, down, _) in parts.items()]


def decoded(raw, turn=1):
    """(width, height, RGB bytes) of a JPEG as `samples` reads it, standing as the orientation `turn` says."""
    width, height, planes = samples(raw)

    def color(x, y):
        luma, blue, red = (plane[y][x] for plane in planes) if len(planes) == 3 else (planes[0][y][x], 128, 128)
        for value in (luma + 1.402 * (red - 128), luma - 0.344136 * (blue - 128) - 0.714136 * (red - 128),
                      luma + 1.772 * (blue - 128)):
            yield min(255, max(0, math.floor(value + 0.5)))
    right, low = width - 1, height - 1
    source = {1: lambda x, y: (x, y), 2: lambda x, y: (right - x, y), 3: lambda x, y: (right - x, low - y),
              4: lambda x, y: (x, low - y), 5: lambda x, y: (y, x), 6: lambda x, y: (y, low - x),
              7: lambda x, y: (right - y, low - x), 8: lambda x, y: (right - y, x)}[turn]
    if turn > 4:
        width, height = height, width
    return width, height, bytes(v for y in range(height) for x in range(width) for v in color(*source(x, y)))


def opened(png):
    """(width, height, RGB bytes) of a PNG that is one IHDR, one IDAT and an empty IEND, and nothing else."""
    chunks, at = [], 8
    while at < len(png):
        end = at + 8 + int.from_bytes(png[at:at + 4], "big")
        if png[end:end + 4] != struct.pack(">I", zlib.crc32(png[at + 4:end])):
            raise AssertionError("a chunk's check does not match it")
        chunks.append((png[at + 4:at + 8], png[at + 8:end]))
        at = end + 4
    if png[:8] != b"\x89PNG\r\n\x1a\n" or [kind for kind, _ in chunks] != [b"IHDR", b"IDAT", b"IEND"] or chunks[2][1]:
        raise AssertionError("not a PNG of three chunks")
    width, height, *form = struct.unpack(">IIBBBBB", chunks[0][1])
    each = {(8, 0, 0, 0, 0): 1, (8, 2, 0, 0, 0): 3}.get(tuple(form))
    unpacked = zlib.decompressobj()
    data = unpacked.decompress(chunks[1][1])
    if not each or len(data) != height * (1 + each * width) or any(data[::1 + each * width]) or unpacked.unused_data:
        raise AssertionError("not rows of gray or RGB, each unfiltered")
    data = b"".join(data[n + 1:n + 1 + each * width] for n in range(0, len(data), 1 + each * width))
    return width, height, data if each == 3 else bytes(v for v in data for _ in range(3))


def djpeg(raw):
    """(width, height, RGB bytes) of a JPEG by djpeg, with its transform in floating point and each sample of a
    color standing for all the pixels it covers."""
    out = subprocess.run(["djpeg", "-dct", "float", "-nosmooth", "-pnm"], input=raw, capture_output=True, check=True)
    kind, size, _, data = out.stdout.split(b"\n", 3)
    return *map(int, size.split()), data if kind == b"P6" else bytes(v for v in data for _ in range(3))


def sips(raw, name):
    """(width, height, RGB bytes) of a picture by macOS's decoder, which turns a JPEG as its Exif says."""
    with tempfile.TemporaryDirectory() as folder:
        source, result = pathlib.Path(folder) / name, pathlib.Path(folder) / "out.bmp"
        source.write_bytes(raw)
        subprocess.run(["sips", "-s", "format", "bmp", str(source), "--out", str(result)],
                       capture_output=True, check=True)
        data = result.read_bytes()
    (start,), (width, height) = struct.unpack_from("<I", data, 10), struct.unpack_from("<ii", data, 18)
    bits, = struct.unpack_from("<H", data, 28)
    each, row = bits // 8, (width * bits + 31) // 32 * 4
    rows = [data[start + n * row:][:width * each] for n in range(abs(height))][::1 if height < 0 else -1]
    return width, abs(height), b"".join(line[x:x + 3][::-1] if each > 1 else line[x:x + 1] * 3
                                        for line in rows for x in range(0, width * each, each))


def apart(one, other):
    """The largest difference of a value between two pictures, or 256 when they differ in size."""
    return max(abs(a - b) for a, b in zip(one[2], other[2])) if one[:2] == other[:2] else 256


def sampled(seed, width, height, parts, restart=0, alone=False, step=4):
    """A JPEG of random blocks. `parts` is the sampling of each component, `alone` gives each a scan of its own."""
    rng, most = random.Random(seed), (max(p >> 4 for p in parts), max(p & 15 for p in parts))
    heads = [[n] for n in range(len(parts))] if alone or len(parts) == 1 else [list(range(len(parts)))]
    made = b""
    for head in heads:
        if len(head) == 1:
            wide, high = (math.ceil(size * factor / most_ / 8) for size, factor, most_ in (
                (width, parts[head[0]] >> 4, most[0]), (height, parts[head[0]] & 15, most[1])))
        else:
            wide, high = math.ceil(width / 8 / most[0]), math.ceil(height / 8 / most[1])
        units, data = [], b""
        for unit in range(wide * high):
            if unit % (restart or wide * high) == 0:
                before = dict.fromkeys(head, 0)
                units.append("")
            for n in head:
                for _ in range(1 if len(head) == 1 else (parts[n] >> 4) * (parts[n] & 15)):
                    values = [rng.randint(-150, 150)] + [0] * 63
                    for place in rng.sample(range(1, 64), 5):
                        values[place] = rng.randint(-20, 20)
                    units[-1] += coded(values, before[n])
                    before[n] = values[0]
        for n, bits in enumerate(units):
            data += (bytes((0xFF, 0xD0 + (n - 1) % 8)) if n else b"") + packed(bits)
        made += scan_head(b"".join(bytes((n + 1, 0)) for n in head)) + data
    steps = segment(0xDB, b"\x00" + bytes([step] * 64))
    head = frame(width, height, parts=b"".join(bytes((n, p, 0)) for n, p in enumerate(parts, 1)))
    return (b"\xff\xd8" + steps + TABLES[69:] + (segment(0xDD, restart.to_bytes(2, "big")) if restart else b"")
            + head + made + b"\xff\xd9")


#: Pictures of each kind the rule draws: (width, height, sampling, restart interval, a scan for each component).
KINDS = ((33, 17, (0x11,), 0, False), (33, 17, (0x22,), 4, False), (33, 17, (0x11, 0x11, 0x11), 0, False),
         (33, 17, (0x22, 0x11, 0x11), 2, False), (33, 17, (0x22, 0x11, 0x11), 3, True),
         (40, 24, (0x21, 0x11, 0x11), 0, True), (19, 41, (0x12, 0x11, 0x12), 0, False),
         (50, 9, (0x41, 0x11, 0x21), 0, False), (9, 50, (0x14, 0x12, 0x11), 1, True),
         (1, 1, (0x22, 0x21, 0x12), 0, False), (35, 35, (0x31, 0x13, 0x11), 0, False),
         (70, 34, (0x44, 0x22, 0x41), 5, True))


def fixed(*numbers):
    """Numbers as a color profile has them, 16 bits before the point and 16 after."""
    return struct.pack(">%di" % len(numbers), *(round(n * 65536) for n in numbers))


def profile(space, *tags):
    """A color profile from RGB to `space`, of these tags and the three that each profile has (ICC.1:2001-04)."""
    white = fixed(0.9642, 1, 0.8249)
    tags = ((b"desc", b"desc\0\0\0\0\0\0\0\x05test\0" + bytes(78)), (b"cprt", b"text\0\0\0\0none\0"),
            (b"wtpt", b"XYZ \0\0\0\0" + white), *tags)
    table, data, start = struct.pack(">I", len(tags)), b"", 132 + 12 * len(tags)
    for name, body in tags:
        table += name + struct.pack(">II", start + len(data), len(body))
        data += body + bytes(-len(body) % 4)
    return (struct.pack(">I4xI", start + len(data), 0x02100000) + b"mntrRGB " + space
            + struct.pack(">6H", 2026, 1, 1, 0, 0, 0) + b"acsp" + bytes(28) + white + bytes(48) + table + data)


def exif(text=MARK):
    return segment(0xE1, b"Exif\x00\x00" + text)


def tiff(fields, order=">", gap=b"", after=bytes(4), number=None):
    """An Exif segment. `fields` is (tag, type, count, four bytes of value) for each field of its first
    directory, `gap` stands before that directory and `after` follows its fields."""
    head = {">": b"MM\x00*", "<": b"II*\x00"}[order] + struct.pack(order + "I", 8 + len(gap)) + gap
    return exif(head + struct.pack(order + "H", len(fields) if number is None else number)
                + b"".join(struct.pack(order + "HHI", *field[:3]) + field[3] for field in fields) + after)


def turned(value, order=">", spare=bytes(2)):
    """The orientation field: a number of two bytes, then two that mean nothing."""
    return 0x0112, 3, 1, struct.pack(order + "H", value) + spare


def data_url(raw):
    return "data:image/jpeg;base64," + base64.b64encode(raw).decode()


# ------------------------------------------------------------------ credentials and their holders

ABSENT = object()


class Holder:
    """A wallet with one credential, issued once. It reads each signed request it is given."""

    def __init__(self, *, over_18=True, picture=ABSENT):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.held = {self.AGE: over_18}
        if picture is not ABSENT:
            self.held[self.PICTURE] = picture
        self.issue()

    @staticmethod
    def asked(request):
        query = tv.Wallet.read_request(request)[1]["dcql_query"]["credentials"][0]
        return [tuple(claim["path"]) for claim in query["claims"]]

    def show(self, request, leave_out=()):
        """The form a wallet posts, with every claim the request names that the credential has."""
        claims = tv.Wallet.read_request(request)[1]
        paths = [p for p in self.asked(request) if p in self.held and p not in leave_out]
        value = self.present(claims, paths)
        body = {"state": claims["state"], "vp_token": {claims["dcql_query"]["credentials"][0]["id"]: [value]}}
        return {"response": [encrypt_compact(json.dumps(body).encode(), tv._enc_public(request))]}

    @staticmethod
    def say_no(request, encrypted=True):
        return tv.Wallet().respond_error(request, "access_denied", encrypted=encrypted)

    def keep_picture_back(self, request):
        """What a person who says no to the picture sends: whatever was asked, unless it was asked
        for. OpenID4VP 1.0 section 6.4.1 has a wallet that cannot give every claim return none."""
        return self.say_no(request) if self.PICTURE in self.asked(request) else self.show(request)


class SdJwtHolder(Holder):
    """An SD-JWT VC shaped as an EU PID: each age statement hidden inside `age_equal_or_over`."""

    AGE, PICTURE = ("age_equal_or_over", "18"), ("picture",)
    ISSUER = ec.generate_private_key(ec.SECP256R1())
    as_signed = staticmethod(lambda raw: data_url(raw) if isinstance(raw, bytes) else raw)
    EMPTY = ("", None, "data:image/jpeg;base64,")

    def issue(self):
        def hidden(name, value):
            text = b64u_encode(json.dumps([b64u_encode(os.urandom(16)), name, value]).encode())
            return text, b64u_encode(hashlib.sha256(text.encode()).digest())
        age, age_digest = hidden("18", self.held[self.AGE])
        group, group_digest = hidden("age_equal_or_over", {"_sd": [age_digest]})
        self.disclosures, digests = {self.AGE: [group, age]}, [group_digest]
        if self.PICTURE in self.held:
            text, digest = hidden("picture", self.as_signed(self.held[self.PICTURE]))
            self.disclosures[self.PICTURE] = [text]
            digests.append(digest)
        self.signed = tv._jws(self.ISSUER, {"alg": "ES256", "typ": "dc+sd-jwt", "kid": "issuer-030"},
                              {"iss": "https://issuer.example", "vct": VCT, "iat": int(time.time()),
                               "_sd": sorted(digests), "cnf": {"jwk": tv._public_jwk(self.key)}})

    def present(self, request, paths):
        shown = "~".join([self.signed] + [d for path in paths for d in self.disclosures[path]]) + "~"
        return shown + tv._jws(self.key, {"alg": "ES256", "typ": "kb+jwt"}, {
            "iat": int(time.time()), "aud": request["client_id"], "nonce": request["nonce"],
            "sd_hash": b64u_encode(hashlib.sha256(shown.encode()).digest())})

    @classmethod
    def verifier(cls, chain, claims=(("age_equal_or_over", "18"),), redirect=False):
        return Verifier(client_cert_pem=chain[0], client_key_pem=chain[1], redirect=redirect,
                        request_uri="https://verifier.test/request.jwt",
                        response_uri="https://verifier.test/response", vct_values=[VCT], claims=claims,
                        issuer_jwks=[dict(tv._public_jwk(cls.ISSUER), kid="issuer-030")])

    @classmethod
    def check(cls, chain, facts=None, **options):
        return ask.sd_jwt_check(cls.verifier(chain, **options), facts or [cls.AGE], cls.PICTURE)


class MdocHolder(Holder):
    """An mdoc PID: the MSO signs a digest for each element, and each element is shown on its own."""

    AGE, PICTURE = (md.PID, "age_over_18"), (md.PID, "portrait")
    as_signed = staticmethod(lambda raw: raw)
    EMPTY = (b"", None)

    def issue(self):
        response = cbor2.loads(md.mint(doctype=md.PID, device_key=self.key, items=[
            md.el(element, value, ns=ns) for (ns, element), value in self.held.items()]))
        self.signed = response["documents"][0]["issuerSigned"]
        self.items = {(md.PID, cbor2.loads(item.value)["elementIdentifier"]): item
                      for item in self.signed["nameSpaces"][md.PID]}

    def present(self, request, paths):
        jwk = request["client_metadata"]["jwks"]["keys"][0]
        transcript = md.witness_transcript(request["client_id"], request["nonce"], md.witness_thumbprint(jwk),
                                           request["response_uri"])
        nothing = cbor2.CBORTag(24, b"\xa0")
        signature = md.sign1(self.key, {1: -7}, {}, cbor2.dumps(cbor2.CBORTag(24, cbor2.dumps(
            ["DeviceAuthentication", transcript, md.PID, nothing]))), detached=True)
        return b64u_encode(cbor2.dumps({"version": "1.0", "status": 0, "documents": [{
            "docType": md.PID,
            "issuerSigned": {"nameSpaces": {md.PID: [self.items[path] for path in paths]},
                             "issuerAuth": self.signed["issuerAuth"]},
            "deviceSigned": {"nameSpaces": nothing, "deviceAuth": {"deviceSignature": signature}}}]}))

    @classmethod
    def verifier(cls, chain, claims, redirect=False):
        return Verifier(client_cert_pem=chain[0], client_key_pem=chain[1], redirect=redirect,
                        request_uri="https://verifier.test/request.jwt",
                        response_uri="https://verifier.test/response", credential_format=MDOC_FORMAT,
                        doctype_value=md.PID, iaca_roots=[IacaRoot(md.IACA, [md.PID])], claims=claims)

    @classmethod
    def check(cls, chain, facts=None, **options):
        return ask.mdoc_check(lambda claims: cls.verifier(chain, claims, **options), facts or [cls.AGE], cls.PICTURE)


FORMATS = (SdJwtHolder, MdocHolder)


def in_each_format(test):
    """Run `test(self, kind)` for the SD-JWT VC and for the mdoc."""
    @functools.wraps(test)
    def run(self):
        for kind in FORMATS:
            with self.subTest(format=kind.__name__):
                test(self, kind)
    return run


def answered(check, form):
    """Hand `form` to the check. Returns the status it answers with, and the verifier's verdict, which
    `receive` keeps to itself."""
    judge, verdicts = check._verifier.handle_direct_post, []

    def heard(form):
        judged = judge(form)
        verdicts.append(judged[2])
        return judged
    with mock.patch.object(check._verifier, "handle_direct_post", heard):
        status = check.receive(form)[0]
    return status, verdicts[0]


class Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.chain = tv._client_chain()

    def after_facts(self, holder):
        """A check whose first request `holder` answered."""
        check = holder.check(self.chain)
        _, request = check.ask_facts()
        status, verdict = answered(check, holder.keep_picture_back(request))
        self.assertEqual(status, 200, verdict.reason)
        self.assertIsNotNone(check.result(), "the facts were not answered")
        return check

    def shown(self, holder):
        """The result once `holder` has answered both requests."""
        check = self.after_facts(holder)
        _, request = check.ask_picture()
        status, verdict = answered(check, holder.show(request))
        self.assertEqual(status, 200, verdict.reason)
        return check.result()


# ------------------------------------------------------------------ asking

class AskingTests(Case):

    @in_each_format
    def test_from_issue_to_decline_to_show(self, kind):
        """One credential, issued once: shown without its picture, declined, then shown with it."""
        holder = kind(picture=jpeg(before=exif()))
        check = holder.check(self.chain)
        self.assertIsNone(check.result())
        _, request = check.ask_facts()
        self.assertEqual(holder.asked(request), [holder.AGE])
        answer = holder.present(tv.Wallet.read_request(request)[1], [holder.AGE])
        check.receive(holder.show(request))
        self.assertEqual(check.result(), ({holder.AGE: True}, None, None))
        _, request = check.ask_picture()
        self.assertEqual(holder.asked(request), [holder.AGE, holder.PICTURE])
        self.assertEqual(check.result(), ({holder.AGE: True}, None, ask.WAITING))
        check.receive(holder.say_no(request))
        self.assertEqual(check.result(), ({holder.AGE: True}, None, "no picture given"))
        _, request = check.ask_picture()
        full = holder.present(tv.Wallet.read_request(request)[1], [holder.AGE, holder.PICTURE])
        self.assertGreater(len(full), len(answer) + len(jpeg()), "the first answer held the picture")
        check.receive(holder.show(request))
        facts, picture, words = check.result()
        self.assertEqual((facts, words), ({holder.AGE: True}, None))
        self.assertEqual(picture, draw.redraw(jpeg()))

    @in_each_format
    def test_a_holder_who_declines_the_picture_keeps_the_first_answer(self, kind):
        holder = kind(picture=jpeg())
        check = holder.check(self.chain)
        _, request = check.ask_facts()
        check.receive(holder.keep_picture_back(request))
        self.assertIsNotNone(check.result(), "refused for keeping the picture back")
        _, request = check.ask_picture()
        check.receive(holder.keep_picture_back(request))
        self.assertEqual(check.result(), ({holder.AGE: True}, None, draw.NO_PICTURE))

    @in_each_format
    def test_a_second_request_nobody_answers_leaves_the_first_answer(self, kind):
        for ended in ("by the checker", "by its lifetime"):
            holder = kind(picture=jpeg())
            check = self.after_facts(holder)
            _, request = check.ask_picture()
            self.assertEqual(check.result().words, ask.WAITING)
            later = time.time()
            if ended == "by the checker":
                check.end()
            else:
                later += check._verifier.request_ttl_seconds + 1
            with mock.patch("time.time", return_value=later):
                self.assertEqual(check.result(), ({holder.AGE: True}, None, draw.NO_PICTURE), ended)
                # An answer that comes after the end changes nothing.
                status, _ = answered(check, holder.show(request))
                self.assertEqual(status, 400, ended)
                self.assertEqual(check.result(), ({holder.AGE: True}, None, draw.NO_PICTURE), ended)

    @in_each_format
    def test_facts_and_picture_come_from_one_answer(self, kind):
        """The owner answers first. A minor answers the second request with a copy of their own."""
        owner, minor = kind(over_18=True, picture=jpeg(1)), kind(over_18=False, picture=jpeg(9))
        check = self.after_facts(owner)
        self.assertIs(check.result().facts[owner.AGE], True)
        _, request = check.ask_picture()
        status, verdict = answered(check, minor.show(request))
        self.assertEqual(status, 200, verdict.reason)
        facts, picture, _ = check.result()
        self.assertEqual(picture, draw.redraw(jpeg(9)))
        self.assertIs(facts[owner.AGE], False, "the owner's age beside the minor's picture")
        # The owner's answer does not come back when a further request is declined.
        _, request = check.ask_picture()
        check.receive(minor.say_no(request))
        self.assertIs(check.result().facts[owner.AGE], False)

    @in_each_format
    def test_every_kind_of_absence_reads_the_same(self, kind):
        with_picture, without = kind(picture=jpeg()), kind()
        results = {}

        def second(name, holder, act):
            check = self.after_facts(holder)
            _, request = check.ask_picture()
            act(check, request)
            results[name] = check.result()

        second("declined", with_picture, lambda c, r: c.receive(with_picture.say_no(r)))
        second("declined in the clear", with_picture,
               lambda c, r: c.receive(with_picture.say_no(r, encrypted=False)))
        second("left out", with_picture, lambda c, r: c.receive(with_picture.show(r, [with_picture.PICTURE])))
        second("shown without the facts", with_picture, lambda c, r: c.receive(with_picture.show(r, [with_picture.AGE])))
        second("unanswered", with_picture, lambda c, r: c.end())
        second("not in the document, refused", without, lambda c, r: c.receive(without.say_no(r)))
        second("not in the document, left out", without, lambda c, r: c.receive(without.show(r)))
        for value in kind.EMPTY:
            empty = kind(picture=value)
            second("empty: %r" % (value,), empty, lambda c, r: c.receive(empty.show(r)))
        for name, result in results.items():
            self.assertEqual(result, ({kind.AGE: True}, None, "no picture given"), name)

    @in_each_format
    def test_an_answer_that_does_not_verify_changes_nothing(self, kind):
        holder, stranger = kind(picture=jpeg()), kind(picture=jpeg(3))
        check = self.after_facts(holder)
        _, request = check.ask_picture()
        stranger.key = ec.generate_private_key(ec.SECP256R1())
        status, verdict = answered(check, stranger.show(request))
        self.assertEqual(status, 400)
        self.assertIn(verdict.code, ("kb_signature", "device_signature"))
        self.assertEqual(check.result(), ({holder.AGE: True}, None, ask.WAITING))
        check.receive(holder.show(request))
        self.assertEqual(check.result().picture, draw.redraw(jpeg()))

    @in_each_format
    def test_the_picture_is_not_asked_for_first(self, kind):
        with self.assertRaises(ValueError):
            kind.check(self.chain).ask_picture()

    @in_each_format
    def test_a_new_request_puts_the_one_before_away(self, kind):
        owner, minor = kind(picture=jpeg(1)), kind(over_18=False, picture=jpeg(9))
        kept = {owner.AGE: True}
        check = self.after_facts(owner)
        check.receive(owner.show(check.ask_picture()[1]))
        self.assertIsNotNone(check.result().picture)
        _, earlier = check.ask_picture()
        self.assertEqual(check.result(), (kept, None, ask.WAITING), "the picture stayed when asked for again")
        check.receive(owner.say_no(earlier))
        self.assertEqual(check.result(), (kept, None, draw.NO_PICTURE), "the picture stayed after a no")
        check.ask_picture()
        self.assertEqual(check.result(), (kept, None, ask.WAITING), "the no stayed after a new request")
        self.assertEqual(answered(check, minor.show(earlier))[0], 400, "the earlier request was still open")
        self.assertEqual(check.result(), (kept, None, ask.WAITING))
        check.ask_facts()
        self.assertIsNone(check.result(), "the facts stayed when asked for again")

    @in_each_format
    def test_a_refusal_does_not_end_the_request(self, kind):
        """Anyone who saw the request can send a refusal, so the holder's own answer still counts."""
        holder = kind(picture=jpeg())
        check = self.after_facts(holder)
        _, request = check.ask_picture()
        check.receive(holder.say_no(request, encrypted=False))
        self.assertEqual(check.result().words, draw.NO_PICTURE)
        self.assertEqual(answered(check, holder.show(request))[0], 200)
        self.assertEqual(check.result().picture, draw.redraw(jpeg()))

    @in_each_format
    def test_a_fact_is_asked_for_without_the_values_it_must_have(self, kind):
        """With them, the verifier refuses a minor's own copy, and the owner's fact would stand
        beside 'no picture given' although a picture was shown."""
        owner, minor = kind(picture=jpeg(1)), kind(over_18=False, picture=jpeg(9))
        try:
            check = kind.check(self.chain, facts=[{"path": list(kind.AGE), "values": [True]}])
        except ValueError:
            return
        check.receive(owner.show(check.ask_facts()[1]))
        check.receive(minor.show(check.ask_picture()[1]))
        self.assertIs(check.result().facts[kind.AGE], False, "the owner's fact stands after a minor's answer")

    @in_each_format
    def test_no_accepted_answer_stays_in_the_verifier(self, kind):
        with self.assertRaises(ValueError):
            kind.check(self.chain, redirect=True)
        holder = kind(picture=jpeg())
        check = holder.check(self.chain)
        used = []
        for asked in (check.ask_facts, check.ask_picture):
            check.receive(holder.show(asked()[1]))
            used.append(check._verifier)
        self.assertIsNotNone(check.result().picture)
        self.assertEqual([verifier._results for verifier in used], [{}, {}])

    @in_each_format
    def test_receive_does_not_say_why_there_is_no_picture(self, kind):
        holder = kind(picture=jpeg())
        for form in (holder.say_no, lambda r: holder.show(r, [holder.PICTURE])):
            check = self.after_facts(holder)
            handed_on = check.receive(form(check.ask_picture()[1]))
            self.assertEqual(len(handed_on), 2)
            for told in ("wallet_error", "access_denied", "claims", "picture", "portrait"):
                self.assertNotIn(told, repr(handed_on))

    @in_each_format
    def test_an_answer_to_another_request_is_not_this_person_s(self, kind):
        """Two checks wrongly given one verifier: an answer to one, handed to the other."""
        owner, minor = kind(), kind(over_18=False)
        shared = kind.verifier(self.chain, [kind.AGE])
        if kind is SdJwtHolder:
            one, two = (ask.sd_jwt_check(shared, [kind.AGE], kind.PICTURE) for _ in range(2))
        else:
            one, two = (ask.mdoc_check(lambda claims: shared, [kind.AGE], kind.PICTURE) for _ in range(2))
        _, first = one.ask_facts()
        _, second = two.ask_facts()
        self.assertEqual(answered(one, minor.show(second))[0], 200)
        self.assertIsNone(one.result(), "another person's answer")
        one.receive(owner.show(first))
        self.assertIs(one.result().facts[kind.AGE], True)

    @in_each_format
    def test_a_request_that_was_not_made_was_not_declined(self, kind):
        check = self.after_facts(kind())
        with mock.patch.object(Verifier, "new_request", side_effect=ValueError("not made")):
            with self.assertRaises(ValueError):
                check.ask_picture()
        self.assertEqual(check.result(), ({kind.AGE: True}, None, None))

    def test_a_picture_the_verifier_refuses_for_its_size_reads_as_not_given(self):
        """What happens today, not a rule: the drawing rule never sees such a picture."""
        for kind, most, over in ((SdJwtHolder, 49104, 49105), (MdocHolder, 500000, draw.MAX_BYTES)):
            for size in (most, over):
                holder = kind(picture=jpeg(after=bytes(size - len(jpeg()))))
                check = self.after_facts(holder)
                status, _ = answered(check, holder.show(check.ask_picture()[1]))
                waiting = check.result()
                check.end()
                if size == most:
                    self.assertEqual((status, waiting.picture, waiting.words), (200, draw.redraw(jpeg()), None))
                else:
                    self.assertEqual((status, waiting.words), (400, ask.WAITING))
                    self.assertEqual(check.result(), ({kind.AGE: True}, None, draw.NO_PICTURE))


# ------------------------------------------------------------------ drawing

class DrawingTests(Case):

    def refused(self, reason, raw):
        try:
            draw.redraw(raw)
        except draw.NotDrawn as why:
            return self.assertIn(reason, str(why))
        except Exception as crash:
            self.fail("the rule stopped on it: %r" % crash)
        self.fail("drawn")

    def redrawn(self, raw):
        try:
            return draw.redraw(raw)
        except Exception as why:
            self.fail("not drawn: %r" % why)

    def drawn(self, raw, turn=1):
        """`raw` is drawn as the decoder of this file reads it: no value of a pixel is off by more than 1."""
        png = self.redrawn(raw)
        self.assertLessEqual(apart(opened(png), decoded(raw, turn)), 1)
        return png

    def test_the_decoder_reads_what_was_painted(self):
        """The control for every comparison of pixels below."""
        for seed in (0, 9):
            width, height, planes = samples(jpeg(seed))
            self.assertEqual((width, height), (WIDTH, HEIGHT))
            read = zip(*(itertools.chain(*plane) for plane in planes))
            self.assertLessEqual(max(abs(a - b) for p, q in zip(read, painted(seed)) for a, b in zip(p, q)), 8)
            # Both kinds of 0xFF a scan's data may hold are in it: a stuffed one and a restart.
            self.assertRegex(jpeg(seed), rb"\xff\x00")
            self.assertRegex(jpeg(seed), rb"\xff[\xd0-\xd7]")
        self.assertEqual(apart(decoded(jpeg(0)), decoded(jpeg(0))), 0)
        self.assertGreater(apart(decoded(jpeg(0)), decoded(jpeg(9))), 100)

    def test_a_picture_is_drawn_as_it_is_decoded(self):
        """Gray and color, each sampling, one scan and several, with restarts and without, sizes that end inside
        a unit."""
        self.drawn(jpeg())
        for seed, (width, height, parts, restart, alone) in enumerate(KINDS):
            self.drawn(sampled(seed, width, height, parts, restart, alone))

    @unittest.skipUnless(shutil.which("djpeg"), "needs djpeg")
    def test_djpeg_reads_the_same_pixels(self):
        """A sample that lies halfway may be rounded either way, and one of blue counts 1.772 times."""
        for raw in (jpeg(), *(sampled(seed, *kind) for seed, kind in enumerate(KINDS))):
            self.assertLessEqual(apart(opened(self.redrawn(raw)), djpeg(raw)), 2)

    def test_a_sample_is_rounded_and_held_to_eight_bits(self):
        """A block's first value is eight times its mean, less 128."""
        steps = segment(0xDB, b"\x00" + bytes([1] * 64)) + TABLES[69:]
        for value, sample in ((0, 128), (3, 128), (5, 129), (-3, 128), (-5, 127), (1019, 255), (1021, 255), (2040, 255),
                              (-1021, 0), (-1027, 0), (-2040, 0)):
            self.assertEqual(opened(self.redrawn(gray(valued({0: value}), 8, 8, steps))), (8, 8, bytes([sample] * 192)))

    @unittest.skipUnless(shutil.which("sips"), "needs macOS's sips")
    def test_another_decoder_reads_the_new_file(self):
        for raw in (jpeg(), *(sampled(seed, *kind) for seed, kind in enumerate(KINDS))):
            png = self.redrawn(raw)
            self.assertEqual(sips(png, "new.png"), opened(png))

    def test_a_mark_is_left_behind_and_the_picture_is_the_same(self):
        marked = {"in a comment": jpeg(before=segment(0xFE, MARK)), "before the frame": jpeg(before=exif()),
                  "after the frame": jpeg(between=exif()), "after the end": jpeg(after=MARK)}
        for kind in FORMATS:
            for where, raw in marked.items():
                self.assertIn(MARK, raw)
                _, picture, words = self.shown(kind(picture=raw))
                self.assertIsNone(words, where)
                self.assertNotIn(MARK, picture, where)
                self.assertEqual(picture, self.drawn(jpeg()), where)

    def test_a_mark_in_what_the_picture_is_made_of_is_left_behind(self):
        """In a table that is used, in the codes of one that is not, and in the data of a scan, where each of its
        bytes is a code of one bit and a value of seven."""
        steps, text = segment(0xDB, b"\x00" + bytes([1] * 64)), (MARK * 3)[:64]
        symbols = b"badge1234"  # each byte is a symbol an AC table may hold
        sevens = segment(0xC4, b"\x00" + counts(1, 1) + b"\x07" + b"\x10\x01\x01" + bytes(14) + b"\x07\x00")
        spread = b"".join(segment(0xDD, MARK[n:n + 2]) for n in range(0, len(MARK), 2)) + segment(0xDD, b"\x00\x00")
        for mark, raw in ((MARK, gray(valued({0: 9}, {3: 1}), tables=segment(0xDB, b"\x00" + text) + TABLES[69:])),
                          (symbols, gray(flat(2), tables=TABLES + segment(0xC4, b"\x11" + counts(8, 9) + symbols))),
                          (MARK[4:6], gray(flat(2), tables=TABLES + spread)),
                          (MARK, gray(MARK + b"\xbf", 8, 8, steps + sevens))):
            self.assertIn(mark, raw)
            png = self.drawn(raw)
            for part in (png, zlib.decompress(png[41:-16])):
                self.assertNotIn(mark, part)

    def test_a_picture_with_metadata_is_drawn(self):
        """JFIF and EXIF segments, as the reference issuer's test picture carries."""
        for kind in FORMATS:
            _, picture, words = self.shown(kind(picture=jpeg(before=JFIF + exif())))
            self.assertIsNone(words)
            self.assertEqual(picture, self.drawn(jpeg()))

    def test_fill_bytes_before_a_marker_are_left_behind(self):
        raw = jpeg()
        for marker in (b"\xff\xdb", b"\xff\xc0", b"\xff\xda", b"\xff\xd9"):
            filled = raw.replace(marker, b"\xff\xff\xff" + marker)
            self.assertNotEqual(filled, raw)
            self.assertEqual(self.redrawn(filled), self.redrawn(raw))

    def test_a_web_address_is_not_followed_and_no_connection_is_opened(self):
        hits = []

        class Host(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(jpeg())

            def log_message(self, *args):
                pass

        host = http.server.HTTPServer(("127.0.0.1", 0), Host)
        threading.Thread(target=host.serve_forever, daemon=True).start()
        self.addCleanup(host.server_close)
        self.addCleanup(host.shutdown)
        address = "http://127.0.0.1:%d/7.jpg" % host.server_port
        with Connections() as control:
            urllib.request.urlopen(address).read()
        self.assertEqual(hits, ["/7.jpg"])
        self.assertIn("socket.connect", control)
        hits.clear()
        for kind in FORMATS:
            for value in (address, "file:///etc/hosts", "//127.0.0.1/7.jpg", jpeg()):
                holder = kind(picture=value)
                with Connections() as opened:
                    _, picture, words = self.shown(holder)
                self.assertEqual((opened, hits), ([], []), value)
                if value == jpeg():
                    self.assertEqual(picture, self.redrawn(jpeg()))
                else:
                    self.assertEqual((picture, words), (None, "picture not drawn"), value)

    def test_an_svg_is_not_drawn(self):
        svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>1</script></svg>"
        as_svg = "data:image/svg+xml;base64," + base64.b64encode(svg).decode()
        for holder in (SdJwtHolder(picture=as_svg), SdJwtHolder(picture=svg), MdocHolder(picture=svg)):
            self.assertEqual(self.shown(holder)[1:], (None, draw.NOT_DRAWN))
        with self.assertRaises(draw.NotDrawn) as caught:
            draw.from_sd_jwt(as_svg.replace("svg+xml", "png"))
        self.assertIn("data URL", str(caught.exception))
        self.refused("not a JPEG", svg)

    def test_a_value_of_another_type_is_not_drawn(self):
        for holder in (SdJwtHolder(picture=7), SdJwtHolder(picture=[data_url(jpeg())]), MdocHolder(picture=7),
                       SdJwtHolder(picture="data:image/jpeg;base64,%%%")):
            try:
                result = self.shown(holder)
            except (AttributeError, TypeError) as crash:
                self.fail("the check stopped on it: %r" % crash)
            self.assertEqual(result[1:], (None, draw.NOT_DRAWN))

    def test_a_frame_that_is_not_baseline_is_not_drawn(self):
        for kind in FORMATS:
            self.assertEqual(self.shown(kind(picture=jpeg(head=frame(kind=0xC2))))[1:], (None, draw.NOT_DRAWN))
        for marker in (0xC1, 0xC2, 0xC3, 0xC5, 0xC9, 0xCA, 0xCC, 0xDC):
            self.refused("not baseline", jpeg(head=frame(kind=marker)))
    def test_an_oversized_picture_is_not_drawn(self):
        def file(width, height, parts=(0x11, 0x11, 0x11)):
            return jpeg(head=frame(width, height, parts=b"".join(bytes((n, p, 0)) for n, p in enumerate(parts, 1))))
        # One pixel more is one more unit. `restarts` is the next rule that a picture of the right size meets here.
        for width, height, parts in ((800, 800, (0x11, 0x11, 0x11)), (800, 800, (0x22, 0x11, 0x11)),
                                     (384, 1664, (0x42, 0x11, 0x11)), (65535, 8, (0x11, 0x11, 0x11))):
            self.refused("restarts", file(width, height, parts))
        for width, height, parts in ((801, 800, (0x11, 0x11, 0x11)), (800, 801, (0x22, 0x11, 0x11)),
                                     (385, 1664, (0x42, 0x11, 0x11)), (65535, 1, (0x44, 0x11, 0x11)),
                                     (0, 24, (0x11,) * 3), (40, 0, (0x11,) * 3), (60000, 60000, (0x11,) * 3)):
            self.refused("%d x %d pixels" % (width, height), file(width, height, parts))
        gray_one = b"\xff\xd8" + TABLES + frame(1384, 1384, parts=b"\x01\x11\x00") + scan_head(b"\x01\x00")
        self.refused("blocks", gray_one + b"\xff\xd9")
        self.refused("1385 x 1385 pixels", gray_one.replace(b"\x05\x68\x05\x68", b"\x05\x69\x05\x69") + b"\xff\xd9")
        for kind in FORMATS:
            self.assertEqual(self.shown(kind(picture=file(60000, 60000)))[1:], (None, draw.NOT_DRAWN))
        room = 512 * 1024 - len(jpeg())
        self.assertEqual(self.redrawn(jpeg(after=bytes(room))), self.redrawn(jpeg()))
        self.refused("over 524288 bytes", jpeg(after=bytes(room + 1)))

    def test_a_file_cut_short_is_not_drawn(self):
        whole = jpeg()
        for kind in FORMATS:
            self.assertEqual(self.shown(kind(picture=whole[:-2]))[1:], (None, draw.NOT_DRAWN))
        self.drawn(whole)
        for length in range(2, len(whole)):
            self.refused("", whole[:length])
        self.refused("not a whole image", b"\xff\xd8\xff\xd9")
        for length in (0, 1):  # a segment's length counts its own two bytes
            self.refused("cut short", b"\xff\xd8\xff\xfe\x00" + bytes((length,)) + whole[2:])

    def test_each_component_is_scanned_once(self):
        """djpeg and macOS's decoder make two different pictures of a file that has one twice."""
        one_each = [scan_head(bytes((n, 0))) + flat(15) for n in (1, 2, 3)]
        start = b"\xff\xd8" + TABLES + frame()
        self.drawn(start + b"".join(one_each) + b"\xff\xd9")
        for again in (1, 1000):
            raw = start + b"".join(one_each) + one_each[0] * again + b"\xff\xd9"
            for kind in FORMATS:
                self.assertEqual(self.shown(kind(picture=raw))[1:], (None, draw.NOT_DRAWN), again)
        self.refused("scanned twice", start + scan_head(b"\x01\x00\x01\x00\x02\x00") + flat(45) + one_each[2])
        self.refused("not as in the frame", jpeg()[:-2] + scan_head(b"\x09\x00") + b"\xff\xd9")
        self.refused("not a baseline scan", b"\xff\xd8" + TABLES + SCAN_HEAD + b"\x00" + jpeg()[2:])
        self.refused("not a whole image", start + one_each[0] + one_each[1] + b"\xff\xd9")

    def test_the_components_of_a_scan_stand_as_in_the_frame(self):
        """The standard asks for it (ITU-T T.81, section B.2.3). In another order djpeg shows nothing, and macOS's
        decoder takes each component for another. Scans of one component may come in any order."""
        start = b"\xff\xd8" + TABLES + frame()
        for order in itertools.permutations((1, 2, 3)):
            together = (scan_head(b"".join(bytes((n, 0)) for n in order))
                        + scan_data(painted(0), 99, [n - 1 for n in order]))
            alone = b"".join(scan_head(bytes((n, 0))) + scan_data(painted(0), 99, (n - 1,)) for n in order)
            self.assertEqual(self.redrawn(start + alone + b"\xff\xd9"), self.redrawn(jpeg()))
            if order == (1, 2, 3):
                self.assertEqual(self.redrawn(start + together + b"\xff\xd9"), self.redrawn(jpeg()))
            else:
                self.refused("not as in the frame", start + together + b"\xff\xd9")

    def test_a_frame_no_decoder_reads_is_not_drawn(self):
        for sampling in (0x51, 0x15, 0xFF, 0x00, 0x01, 0x10):
            self.refused("not a frame", jpeg(head=frame(parts=b"\x01" + bytes((sampling,)) + b"\x00\x02\x11\x00\x03\x11\x00")))
        self.refused("not a frame", jpeg(head=frame(bits=12)))
        four = b"\x01\x11\x00\x02\x11\x00\x03\x11\x00\x04\x11\x00"
        self.refused("not a frame", jpeg(head=frame(parts=four)).replace(SCAN_HEAD, scan_head(b"\x01\x00\x02\x00\x03\x00\x04\x00")))
        twice = b"\x01\x11\x00\x01\x11\x00\x03\x11\x00"
        self.refused("not a frame", jpeg(head=frame(parts=twice)).replace(SCAN_HEAD, scan_head(b"\x01\x00\x03\x00")))

    def test_every_table_a_scan_names_is_there(self):
        whole = jpeg()
        self.refused("not the frame's blocks", whole.replace(TABLES, b""))
        for table in (segment(0xDB, b"\x00" + bytes([4] * 64)), segment(0xC4, b"\x00" + counts(4, 12) + bytes(DC_SYMBOLS)),
                      segment(0xC4, b"\x10" + counts(8, 162) + bytes(AC_SYMBOLS))):
            self.assertIn(table, whole)
            self.refused("not the frame's blocks", whole.replace(table, b""))
        self.refused("not the frame's blocks", jpeg(head=frame(parts=b"\x01\x11\xee\x02\x11\x00\x03\x11\x00")))
        for coding in (0x10, 0x01, 0x20, 0x02, 0xFF):
            other = scan_head(b"\x01" + bytes((coding,)) + b"\x02\x00\x03\x00")
            self.refused("not the frame's blocks", whole.replace(SCAN_HEAD, other))
    def test_a_malformed_table_is_not_drawn(self):
        def huffman(lengths, head=0x10):
            return segment(0xC4, bytes((head,)) + bytes(lengths) + bytes(AC_SYMBOLS)[:sum(lengths)])
        self.assertEqual(self.redrawn(jpeg(before=huffman([1, 1] + [0] * 14))), self.redrawn(jpeg()))
        for table in (huffman([3] + [0] * 15), huffman([2, 1] + [0] * 14), huffman([1] * 15 + [0], 0x12),
                      huffman([1] * 15 + [0], 0x7A), huffman([255] * 16), segment(0xDB, b"\x1f" + bytes([4] * 64))):
            self.refused("not a baseline table", jpeg(before=table))

    def test_a_huffman_table_does_not_use_the_code_of_all_ones(self):
        """The standard keeps it (ITU-T T.81, annex C), and neither djpeg nor macOS's decoder reads it."""
        for head, symbols, longest in ((0x01, DC_SYMBOLS, 3), (0x11, AC_SYMBOLS, 7)):
            for length in range(1, longest + 1):
                most = 1 << length
                fewer, whole = (segment(0xC4, bytes((head,)) + counts(length, n) + bytes(symbols[:n]))
                                for n in (most - 1, most))
                self.assertEqual(self.redrawn(jpeg(before=fewer)), self.redrawn(jpeg()))
                self.refused("not a baseline table", jpeg(before=whole))

    def test_a_huffman_table_holds_the_symbols_of_its_class(self):
        """The standard has no others in a baseline file (ITU-T T.81, section F.1.2)."""
        plain = self.redrawn(gray(flat(2)))
        for head, symbol in itertools.product((0x00, 0x01, 0x10, 0x11), range(256)):
            raw = gray(flat(2), tables=segment(0xC4, bytes((head,)) + counts(2, 1) + bytes((symbol,))) + TABLES)
            if symbol in (AC_SYMBOLS if head >> 4 else DC_SYMBOLS):
                self.assertEqual(self.redrawn(raw), plain)
            else:
                self.refused("not a baseline table", raw)

    def test_a_scan_has_the_restarts_its_interval_asks_for(self):
        """djpeg and macOS's decoder go on in two ways after one that is missing, added or out of order."""
        raw, interval, first, second = jpeg(), segment(0xDD, b"\x00\x04"), b"\xff\xd0", b"\xff\xd1"
        self.assertEqual([raw.count(part) for part in (interval, first, second)], [1, 1, 1])
        for other in (raw.replace(first, second), raw[:-2] + b"\xff\xd3" + raw[-2:], raw.replace(interval, b""),
                      raw.replace(interval, segment(0xDD, b"\x00\x05")), raw.replace(first, b""),
                      raw.replace(first, first + first)):
            self.assertNotEqual(other, raw)
            self.refused("restarts", other)
        start = raw[:raw.index(SCAN_HEAD)]
        for every in (1, 14, 15, 0xABCD):  # fourteen restarts, numbered 0 to 7 and again; one; none
            made = start.replace(interval, segment(0xDD, every.to_bytes(2, "big"))) + SCAN_HEAD + flat(45, 3 * every)
            self.drawn(made + b"\xff\xd9")

    def test_a_table_a_frame_and_a_scan_s_head_hold_nothing_else(self):
        for table in (segment(0xDB, b"\x00" + bytes([4] * 64) + b"\x00" + MARK),
                      segment(0xC4, b"\x00" + counts(4, 12) + bytes(DC_SYMBOLS) + b"\x00" + MARK),
                      segment(0xDD, b"\x00\x04" + MARK), segment(0xDB, b""), segment(0xC4, b""),
                      segment(0xC4, b"\x00" + bytes(5))):
            self.refused("not a baseline table", jpeg(before=table))
        self.refused("not a baseline table", jpeg(before=segment(0xC4, b"\x00" + counts(4, 12) + bytes(11))))
        for body in (frame()[4:] + MARK, frame()[4:] + MARK[:1], frame()[4:-1], frame()[4:9] + b"\x07" + frame()[10:]):
            self.refused("not a frame", jpeg(head=segment(0xC0, body)))
        for end in (MARK + SCAN_HEAD[-3:], b"\x01\x3f\x00"):
            self.refused("not a baseline scan", jpeg().replace(SCAN_HEAD, segment(0xDA, SCAN_HEAD[4:-3] + end)))
        self.refused("more than one frame", jpeg(between=frame()))
        self.refused("not a baseline scan", jpeg()[:-2] + scan_head(b"") + b"\xff\xd9")

    def test_a_scan_holds_the_frames_blocks_and_nothing_else(self):
        """A decoder goes its own way after a block that is missing or cannot be read, and shows nothing of
        what follows the last one. The frame here is two blocks."""
        dc, end, value = "0000", "00000000", "00011"  # no difference, the end of a block, a difference of 1
        sixteen, last, past = (format(AC_SYMBOLS.index(symbol), "08b") for symbol in (0xF0, 0xE1, 0xF1))
        block, interval = dc + end, segment(0xDD, b"\x00\x01")
        for bits in (block + block, value + end + block, block + dc + 3 * sixteen + last + "1"):
            self.drawn(gray(packed(bits)))
        for bits in (block + dc + 4 * sixteen, block + dc + 3 * sixteen + past + "1", block, "", block + dc,
                     block + "1011", block + dc + "11111110" + end):
            self.refused("not the frame's blocks", gray(packed(bits)))
        whole = packed(value + end + block)
        self.assertEqual(whole[-1:], b"\x7f")  # seven ones fill up the last byte
        for data in (whole + b"\xff\x00", whole + b"\x00", whole + MARK, whole[:-1] + b"\x7e", whole[:-1] + b"\x3f",
                     packed(3 * block)):
            self.refused("alone", gray(data))
        one, two, none = packed(block), packed(block + block), b""
        self.drawn(gray(one + b"\xff\xd0" + one, tables=TABLES + interval))
        for first, second in ((two, none), (none, two), (one + MARK, one)):
            self.refused("the frame's blocks", gray(first + b"\xff\xd0" + second, tables=TABLES + interval))

    def test_a_sample_lies_at_most_256_from_the_middle(self):
        """A block's first value counts for an eighth in each sample, and the others for at most 0.2405."""
        def file(step, *blocks):
            steps = bytes(step) if isinstance(step, list) else bytes([step] * 64)
            return gray(valued(*blocks), 8 * len(blocks), tables=segment(0xDB, b"\x00" + steps) + TABLES[69:])
        fifth = [1] * 5 + [100] + [1] * 58
        for step, *blocks in ((2, {0: 1023}), (2, {0: -1023}), (2, {1: 738}), (2, {1: -738}), (fifth, {5: 15}),
                              (1, {0: 1000}, {0: -1000}), (2, {0: 1000, 1: -10})):
            self.drawn(file(step, *blocks))
        for step, *blocks in ((2, {0: 1025}), (2, {0: -1025}), (2, {1: 739}), (2, {1: -739}), (fifth, {5: 16}),
                              (2, {0: 600}, {0: 1200}), (2, {0: 1000, 1: 70}), (2, {0: -1000, 1: 70})):
            self.refused("out of range", file(step, *blocks))
        # Each component has a sum of its own, and starts again from 0 after a restart.
        far, near = coded([600] + [0] * 63), coded([600] + [0] * 63, 600)
        steps = segment(0xDB, b"\x00" + bytes([2] * 64)) + TABLES[69:]
        start = b"\xff\xd8" + steps + segment(0xDD, b"\x00\x01") + frame(16, 8) + SCAN_HEAD
        self.drawn(start + packed(3 * far) + b"\xff\xd0" + packed(3 * far) + b"\xff\xd9")
        start = start.replace(segment(0xDD, b"\x00\x01"), b"")
        self.drawn(start + packed(3 * far + 3 * near) + b"\xff\xd9")
        for component in range(3):
            second = [near] * 3
            second[component] = far
            self.refused("out of range", start + packed(3 * far + "".join(second)) + b"\xff\xd9")

    # Past 512 from the middle, some decoders hold a sample to white or black and others wrap it round.

    def test_a_file_of_two_pictures_is_not_drawn(self):
        """djpeg shows this file bright at # and d, a round face on a dark ground. macOS's decoder shows it bright
        at # and m, a long one on a bright ground."""
        picture = """mmmmmmmmmmmmmmmm
                     mmmmmmmmmmmmmmmm
                     mmmmmmmmmmmmmmmm
                     mmmmm......mmmmm
                     mmmmm.dddd.mmmmm
                     mmm##..dd..##mmm
                     mmm#md#dd#dm#mmm
                     mmm##dddddd##mmm
                     mmm##dddddd##mmm
                     mmm##dddddd##mmm
                     mmmm##m##m##mmmm
                     mmmmm######mmmmm
                     ##mmmm####mmmm##
                     ######mmmm######
                     dddddddddddddddd
                     dddddddddddddddd""".split()
        blocks = {"#": {0: 63}, ".": {0: -64}, "d": {0: 446, 1: -268, 5: -194}, "m": {0: -301, 1: 532, 6: -133}}
        self.refused("out of range", gray(valued(*(blocks[cell] for row in picture for cell in row)), 128, 128,
                                          segment(0xDB, b"\x00" + bytes([16] * 64)) + TABLES[69:]))

    def test_a_file_of_a_picture_and_its_negative_is_not_drawn(self):
        """Every value but the first is one step of 255. `djpeg` shows a dark face on a bright ground, and
        `djpeg -dct float` a bright one on a dark ground."""
        picture = """++++++++++++
                     +++------+++
                     ++--------++
                     ++-++--++-++
                     ++--------++
                     ++---++---++
                     ++--------++
                     ++--++++--++
                     +++------+++
                     ++++----++++""".split()
        values = {"+": "+-+00+-+0--+-0+++--0+0-++-++0+00--++--+--0+0-0+-----0-+0+--00++",
                  "-": "+-0+-+0----++0+-+00-0-0--+++00++-+0+-+--++0+++++--+-+++-000+--0"}
        blocks = {cell: {0: {"+": 67, "-": -65}[cell], **{n: "-0+".index(v) - 1 for n, v in enumerate(text, 1)}}
                  for cell, text in values.items()}
        self.refused("out of range", gray(valued(*(blocks[cell] for row in picture for cell in row)), 96, 80,
                                          segment(0xDB, b"\x00\x08" + bytes([255] * 63)) + TABLES[69:]))

    def test_a_file_with_a_color_profile_is_not_drawn(self):
        """djpeg shows this file bright at # and o, a round face. Chrome goes by the profile, of curves or of a table,
        and shows it bright at # and s, a square one."""
        picture = """.ssssssssss.
                     .sss####sss.
                     .s########s.
                     .#ooo##ooo#.
                     .##s####s##.
                     .##########.
                     .##########.
                     .#s######s#.
                     .##s....s##.
                     .s########s.
                     .sss####sss.
                     .ssssssssss.""".split()
        cells = [{"#": 224, ".": -224, "o": 144, "s": -144}[cell] for row in picture for cell in row]
        whole = (b"\xff\xd8" + TABLES + frame(96, 96) + SCAN_HEAD + packed("".join(
            coded([luma] + [0] * 63, before) + 2 * coded([0] * 64) for before, luma in zip([0] + cells, cells)))
            + b"\xff\xd9")
        self.drawn(whole)
        swap = struct.pack(">256H", *(0xFFFF * (36 <= level < 128 or level >= 220) for level in range(256)))
        primaries = {b"r": (0.4360, 0.2225, 0.0139), b"g": (0.3851, 0.7169, 0.0971), b"b": (0.1431, 0.0606, 0.7141)}
        curves = [(color + b"XYZ", b"XYZ \0\0\0\0" + fixed(*place)) for color, place in primaries.items()]
        curves += [(color + b"TRC", b"curv\0\0\0\0\0\0\x01\0" + swap) for color in primaries]
        grays = b"".join(struct.pack(">3H", 0x5500 * sum(corner), 0x8000, 0x8000)
                         for corner in itertools.product((0, 1), repeat=3))
        table = (b"mft2\0\0\0\0\x03\x03\x02\0" + fixed(1, 0, 0, 0, 1, 0, 0, 0, 1) + struct.pack(">HH", 256, 2)
                 + 3 * swap + grays + 3 * b"\0\0\xff\xff")
        for made in (profile(b"XYZ ", *curves), profile(b"Lab ", (b"A2B0", table))):
            self.refused("an APP2 segment", whole[:2] + segment(0xE2, b"ICC_PROFILE\0\x01\x01" + made) + whole[2:])

    def test_a_file_with_an_app2_segment_is_not_drawn(self):
        """Wherever it stands before the end marker, and whatever it holds."""
        one, two, three = (scan_head(bytes((n, 0))) + scan_data(painted(0), 99, (n - 1,)) for n in (1, 2, 3))
        start = b"\xff\xd8" + TABLES + frame() + one
        for body in (b"ICC_PROFILE\0\x01\x01", b"MPF\0", b"FPXR\0", MARK, b""):
            extra = segment(0xE2, body)
            for raw in (jpeg(before=extra), jpeg(between=extra), start + extra + two + three + b"\xff\xd9",
                        start + two + three + extra + b"\xff\xd9"):
                self.refused("an APP2 segment", raw)
            self.drawn(jpeg(after=extra))

    def test_a_unit_of_a_scan_holds_ten_blocks_at_most(self):
        """A baseline scan of several components may hold no more (ITU-T T.81, section B.2.3)."""
        def scans(sampling, *heads):
            parts = b"".join(bytes((n, s, 0)) for n, s in zip((1, 2, 3), sampling))
            return (b"\xff\xd8" + TABLES + frame(8, 8, parts=parts)
                    + b"".join(scan_head(h) + flat(10 if len(heads) == 1 else 1) for h in heads) + b"\xff\xd9")
        together, alone = b"\x01\x00\x02\x00\x03\x00", (b"\x01\x00", b"\x02\x00", b"\x03\x00")
        for sampling in ((0x44, 0x11, 0x11), (0x24, 0x12, 0x11), (0x33, 0x11, 0x11), (0x22, 0x22, 0x22)):
            self.refused("ten blocks", scans(sampling, together))
            self.drawn(scans(sampling, *alone))
        self.drawn(scans((0x42, 0x11, 0x11), together))

    # A decoder reads the colors of three components from the JFIF segment, the Adobe segment and the
    # components' numbers. djpeg and macOS's decoder both read 1, 2 and 3 as YCbCr when no Adobe segment says
    # otherwise; components R, G and B are RGB to the first and YCbCr to the second.

    def test_colors_that_agree_are_drawn(self):
        """The control for the refusals below."""
        for before in (b"", JFIF, adobe(1), JFIF + adobe(1) + adobe(1)):
            self.assertEqual(self.redrawn(jpeg(before=before)), self.drawn(jpeg()))
        # One component has one reading, whatever a segment says.
        for before in (b"", JFIF, adobe(0), adobe(2)):
            self.assertEqual(self.redrawn(gray(flat(2), tables=before + TABLES)), self.drawn(gray(flat(2))))

    def test_an_adobe_segment_that_says_rgb_over_components_1_2_3_is_not_drawn(self):
        self.refused("colors", jpeg(before=adobe(0)))
        self.refused("colors", jpeg(before=JFIF + adobe(0)))

    def test_a_jfif_segment_over_components_r_g_b_is_not_drawn(self):
        self.refused("not a frame", numbered(b"RGB", before=JFIF))
        self.refused("not a frame", numbered(b"RGB", between=JFIF))
        self.refused("not a frame", numbered(b"RGB", before=JFIF + adobe(0)))

    def test_an_adobe_segment_that_says_ycbcr_over_components_r_g_b_is_not_drawn(self):
        self.refused("not a frame", numbered(b"RGB", before=adobe(1)))

    def test_components_r_g_b_that_an_adobe_segment_agrees_with_are_not_drawn(self):
        """Without the segment, macOS's decoder reads them as YCbCr."""
        self.refused("not a frame", numbered(b"RGB", before=adobe(0)))
        self.refused("not a frame", numbered(b"RGB"))

    def test_an_adobe_segment_with_another_transform_is_not_drawn(self):
        for transform in (2, 3, 255):
            self.refused("colors", jpeg(before=adobe(transform)))

    def test_two_adobe_segments_that_disagree_are_not_drawn(self):
        for first in (0, 1):
            self.refused("colors", jpeg(before=adobe(first) + adobe(1 - first)))

    def test_an_adobe_segment_after_the_frame_counts(self):
        self.refused("colors", jpeg(between=adobe(0)))

    def test_an_adobe_segment_too_short_to_count_is_left_behind(self):
        self.refused("colors", jpeg(before=adobe(0)))
        self.assertEqual(self.redrawn(jpeg(before=segment(0xEE, adobe(0)[4:-1]))), self.redrawn(jpeg()))

    def test_components_with_other_numbers_are_not_drawn(self):
        """A decoder guesses at their colors, and a number is a byte that could hold anything."""
        for ids in (b"\x00\x01\x02", b"\x01\x02\x04", b"\x03\x02\x01", b"rgb", b"\x01\x22\x23"):
            for before in (b"", JFIF):
                self.refused("not a frame", numbered(ids, before=before))
        one = TABLES + frame(parts=b"\x07\x11\x00") + scan_head(b"\x07\x00") + b"\x00\xff\xd9"
        self.refused("not a frame", b"\xff\xd8" + one)
    def test_a_picture_stands_as_its_exif_says_and_nothing_else_of_it_is_kept(self):
        """A mark in every other place of the segment, in both byte orders."""
        for order, value in itertools.product("><", range(1, 9)):
            thumbnail = jpeg(before=segment(0xFE, b"mark-thumbnail"))
            second = tiff([turned(value % 8 + 1, order), (0x0201, 4, 1, b"mk-2")], order)[18:] + thumbnail
            marked = tiff([(0x010F, 2, 14, b"mk-1"), turned(value, order, b"\xc3\xa5"), (0x4D4B, 7, 4, b"mk-3")],
                          order, gap=b"mark-before", after=b"mk-4" + b"mark-value" + second + b"mark-after")
            for mark in (b"mk-1", b"\xc3\xa5", b"mk-2", b"mk-3", b"mk-4", b"mark-before", b"mark-value",
                         b"mark-thumbnail", b"mark-after"):
                self.assertIn(mark, marked)
            alone = self.redrawn(jpeg(before=tiff([turned(value)])))
            self.assertEqual(self.drawn(jpeg(before=JFIF + marked), value), alone)

    def test_an_orientation_that_cannot_be_read_is_left_out(self):
        """The picture is drawn all the same."""
        self.drawn(jpeg(before=tiff([turned(6)])), 6)
        self.drawn(jpeg(before=tiff([turned(6)], after=b"")), 6)
        whole, upright = tiff([turned(6)])[4:], self.drawn(jpeg())
        unread = {"0": tiff([turned(0)]), "9": tiff([turned(9)]), "1536": tiff([turned(1536)]),
                  "a long number": tiff([(0x0112, 4, 1, b"\x00\x06\x00\x06")]),
                  "two numbers": tiff([(0x0112, 3, 2, b"\x00\x06\x00\x06")]),
                  "another field": tiff([(0x0113,) + turned(6)[1:]]), "no field": tiff([]),
                  "more fields named than held": tiff([turned(6)], number=2),
                  "a directory past the end": exif(b"MM\x00*\xff\xff\xff\xff" + whole[14:]),
                  "another header": exif(b"MM\x00+" + whole[10:]), "mixed byte orders": exif(b"II*\x00" + whole[10:]),
                  "another name": segment(0xE1, b"exif" + whole[4:]), "another segment": segment(0xE3, whole)}
        unread.update(("cut to %d" % n, segment(0xE1, whole[:n])) for n in range(len(whole) - 4))
        for why, before in unread.items():
            self.assertEqual(self.redrawn(jpeg(before=before)), upright, why)

    def test_the_first_exif_segment_before_the_frame_is_the_one_read(self):
        six, three = tiff([turned(6)]), tiff([turned(3)])
        other = segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + MARK)
        for before, value in ((six + three, 6), (other + three + six, 3)):
            self.drawn(jpeg(before=before), value)
        for values, last in (((6, 3), 3), ((9, 6), 6), ((6, 9), 1)):
            self.drawn(jpeg(before=tiff([turned(v) for v in values])), last)
        self.drawn(jpeg(before=exif() + six))
        self.drawn(jpeg(between=six))

    @unittest.skipUnless(shutil.which("sips"), "needs macOS's sips, which turns a picture as its Exif says")
    def test_a_picture_stands_as_the_one_received_does(self):
        for order in "><":
            received = [jpeg(before=tiff([turned(v, order) for v in values], order))
                        for values in (*zip(range(1, 9)), (6, 3), (9, 6), (6, 9))]
            views = [sips(raw, "in.jpg") for raw in received]
            for two in itertools.combinations(views[:8], 2):
                self.assertGreater(apart(*two), 100, "sips does not tell the eight apart")
            for raw, view in zip(received, views):
                self.assertLess(apart(opened(self.redrawn(raw)), view), 10)

    def test_a_table_is_read_as_it_was_when_its_scan_began(self):
        """As the standard says (ITU-T T.81, section B.2.4)."""
        def steps(n):
            return segment(0xDB, b"\x00" + bytes([n] * 64))

        def codes(length):
            return segment(0xC4, b"\x00" + counts(length, 12) + bytes(DC_SYMBOLS))
        scans = [scan_head(bytes((n, 0))) + scan_data(painted(0), 99, (n - 1,)) for n in (1, 2, 3)]
        start = b"\xff\xd8" + frame() + steps(9) + codes(5) + TABLES
        plain = self.redrawn(jpeg())
        self.assertEqual(self.redrawn(start + b"".join(scans) + codes(5) + b"\xff\xd9"), plain)
        one, two, three = (scan_head(bytes((n, 0))) + flat(15, bits="0" * (length + 8))
                           for n, length in ((1, 5), (2, 7), (3, 7)))
        self.drawn(start + codes(5) + one + codes(6) + codes(7) + two + three + codes(8) + b"\xff\xd9")
        # One segment may hold several tables, and one of them twice.
        several = (segment(0xDB, b"\x00" + bytes([9] * 64) + b"\x02" + bytes([9] * 64) + TABLES[4:69])
                   + segment(0xC4, TABLES[106:] + b"\x01" + TABLES[74:102] + TABLES[73:102]))
        self.assertEqual(self.redrawn(jpeg().replace(TABLES, several)), plain)

    def test_the_steps_of_every_scan_stand_before_the_first(self):
        """djpeg reads a scan with the steps before it. macOS's decoder keeps to those before the first scan, and
        shows nothing when a component has none there."""
        def steps(n, table=0):
            return segment(0xDB, bytes([table] + [n] * 64))

        def file(second, third, head=frame()):
            one, two, three = (scan_head(bytes((n, 0))) + scan_data(painted(0), 99, (n - 1,)) for n in (1, 2, 3))
            return b"\xff\xd8" + head + TABLES + one + second + two + third + three + b"\xff\xd9"
        plain = self.redrawn(jpeg())
        for second, third in ((steps(9), b""), (steps(9), steps(4)), (b"", steps(9)), (steps(4), steps(4) + steps(9))):
            self.refused("other steps after a scan", file(second, third))
        self.assertEqual(self.redrawn(file(steps(4), steps(4))), plain)
        two = frame(parts=b"\x01\x11\x00\x02\x11\x01\x03\x11\x01")
        self.refused("other steps after a scan", file(steps(4, 1), b"", two))

    def test_a_quantization_step_is_1_to_255(self):
        """ITU-T T.81, section B.2.4.1. A table no component uses is held to it too."""
        for table, place in itertools.product((0, 3), (0, 1, 63)):
            steps = [1] * 64
            self.drawn(jpeg(before=segment(0xDB, bytes([table] + steps))))
            steps[place] = 255
            self.drawn(jpeg(before=segment(0xDB, bytes([table] + steps))))
            steps[place] = 0
            self.refused("not a baseline table", jpeg(before=segment(0xDB, bytes([table] + steps))))

    def test_sampling_factors_divide_the_largest_one(self):
        """djpeg reads no others."""
        for a, b, c, d in itertools.product(range(1, 5), repeat=4):
            parts = bytes((1, a << 4 | b, 0, 2, c << 4 | d, 0, 3, c << 4 | d, 0))
            raw = b"\xff\xd8" + TABLES + frame(8, 8, parts=parts) + b"".join(
                scan_head(bytes((n, 0))) + flat(1) for n in (1, 2, 3)) + b"\xff\xd9"
            if {a, c} in ({2, 3}, {3, 4}) or {b, d} in ({2, 3}, {3, 4}):
                self.refused("not a frame", raw)
            else:
                self.assertEqual(opened(self.redrawn(raw))[:2], (8, 8))


class Connections(list):
    """The sockets this thread opens or connects, and the names it looks up, while it is entered.
    Python raises an audit event for each; a hook cannot be removed, so there is one."""

    entered = None

    def __enter__(self):
        self.thread = threading.get_ident()
        Connections.entered = self
        return self

    def __exit__(self, *exc):
        Connections.entered = None


def _heard(event, args):
    watch = Connections.entered
    if watch is not None and event.startswith("socket.") and threading.get_ident() == watch.thread:
        watch.append(event)


sys.addaudithook(_heard)

# ------------------------------------------------------------------ each rule removed

ASKING, DRAWING = "AskingTests.test_", "DrawingTests.test_"
#: (the rule removed, the file, its text, what replaces it, the test that must fail)
MUTANTS = (
    ("a second request: everything is asked for in one", "ask.py",
     "return Check((verifier, {\"claims\": list(facts)}),", "return Check((verifier, {\"claims\": [*facts, picture]}),",
     ASKING + "a_holder_who_declines_the_picture_keeps_the_first_answer"),
    ("a second request, for an mdoc", "ask.py",
     "Check((make_verifier(list(facts)), {}),", "Check((make_verifier([*facts, picture]), {}),",
     ASKING + "a_holder_who_declines_the_picture_keeps_the_first_answer"),
    ("silence counts as declining", "ask.py",
     "not self._said_no and self._verifier.is_outstanding(self._state)", "not self._said_no",
     ASKING + "a_second_request_nobody_answers_leaves_the_first_answer"),
    ("the end closes the request", "ask.py",
     "self._verifier.close_request(self._state)", "pass",
     ASKING + "a_second_request_nobody_answers_leaves_the_first_answer"),
    ("facts read from the second answer", "ask.py",
     "            self._facts = {path:", "            self._facts = self._facts or {path:",
     ASKING + "facts_and_picture_come_from_one_answer"),
    ("one wording: a refusal is named", "ask.py",
     "WAITING if self._waiting() else draw.NO_PICTURE",
     "WAITING if self._waiting() else 'declined' if self._said_no else draw.NO_PICTURE",
     ASKING + "every_kind_of_absence_reads_the_same"),
    ("one wording: silence is named", "ask.py",
     "WAITING if self._waiting() else draw.NO_PICTURE",
     "WAITING if self._waiting() else draw.NO_PICTURE if self._said_no else 'not answered'",
     ASKING + "every_kind_of_absence_reads_the_same"),
    ("one wording: a claim left out is still waited for", "ask.py",
     '("wallet_error", "claims")', '("wallet_error",)', ASKING + "every_kind_of_absence_reads_the_same"),
    ("one wording: an empty value is a bad picture", "draw.py",
     'if value is None or value == "":', "if value is None:", ASKING + "every_kind_of_absence_reads_the_same"),
    ("one wording: a null value is a bad picture", "draw.py",
     'if value is None or value == "":', 'if value == "":', ASKING + "every_kind_of_absence_reads_the_same"),
    ("one wording: a data URL of no bytes is a bad picture", "draw.py",
     "if not raw:", "if raw is None:", ASKING + "every_kind_of_absence_reads_the_same"),
    ("an answer that does not verify is not a refusal", "ask.py",
     'elif verdict.code in ("wallet_error", "claims"):', "else:",
     ASKING + "an_answer_that_does_not_verify_changes_nothing"),
    ("the facts come first", "ask.py",
     "        if self._facts is None:\n            raise", "        if False:\n            raise",
     ASKING + "the_picture_is_not_asked_for_first"),
    ("a new request drops the picture shown", "ask.py",
     "self._shown, self._said_no, self._picture_asked = None, False, picture_asked",
     "self._said_no, self._picture_asked = False, picture_asked", ASKING + "a_new_request_puts_the_one_before_away"),
    ("a new request drops the no before it", "ask.py",
     "self._shown, self._said_no, self._picture_asked = None, False, picture_asked",
     "self._shown, self._picture_asked = None, picture_asked", ASKING + "a_new_request_puts_the_one_before_away"),
    ("a new request closes the one before", "ask.py",
     "        self.end()\n        verifier, claims", "        verifier, claims", ASKING + "a_new_request_puts_the_one_before_away"),
    ("asking for the facts again drops the old ones", "ask.py",
     "        self._facts = None\n        return self._ask", "        return self._ask",
     ASKING + "a_new_request_puts_the_one_before_away"),
    ("a refusal does not end the request", "ask.py",
     "self._said_no = True", "self._said_no = True; self.end()", ASKING + "a_refusal_does_not_end_the_request"),
    ("a fact is asked for without values", "ask.py", "if any(values is not None for _, values in asked):", "if False:",
     ASKING + "a_fact_is_asked_for_without_the_values_it_must_have"),
    ("a verifier keeps no accepted answer", "ask.py",
     "if facts_request[0].redirect or picture_request[0].redirect:", "if False:",
     ASKING + "no_accepted_answer_stays_in_the_verifier"),
    ("the verdict is not handed on", "ask.py",
     "            self._said_no = True\n        return status, body\n",
     "            self._said_no = True\n        return status, body, verdict\n",
     ASKING + "receive_does_not_say_why_there_is_no_picture"),
    ("an answer to another request is ignored", "ask.py",
     "if self._verifier.attributed_request() != self._state:", "if False:",
     ASKING + "an_answer_to_another_request_is_not_this_person_s"),
    ("a picture counts as asked for once the request is made", "ask.py",
     "        verifier, claims = request\n", "        self._picture_asked = picture_asked\n        verifier, claims = request\n",
     ASKING + "a_request_that_was_not_made_was_not_declined"),
    ("a new file: the one received is not handed on", "draw.py", "return _png(whole)", "return raw",
     DRAWING + "a_mark_is_left_behind_and_the_picture_is_the_same"),
    ("nothing stands after the new file", "draw.py", "return _png(whole)", "return _png(whole) + raw[at:]",
     DRAWING + "a_mark_is_left_behind_and_the_picture_is_the_same"),
    ("metadata is left behind, not refused", "draw.py",
     "            if kind == APP14 and", "            raise NotDrawn('metadata')\n            if kind == APP14 and",
     DRAWING + "a_picture_with_metadata_is_drawn"),
    ("a stuffed 0xFF is image data", "draw.py", r"[^\x00\xd0-\xd7]", r"[^\xd0-\xd7]",
     DRAWING + "a_picture_with_metadata_is_drawn"),
    ("a restart is image data", "draw.py", r"[^\x00\xd0-\xd7]", r"[^\x00]",
     DRAWING + "a_picture_with_metadata_is_drawn"),
    ("fill bytes are skipped", "draw.py", r'rb"\xff+([^\xff])"', r'rb"\xff([^\xff])"',
     DRAWING + "fill_bytes_before_a_marker_are_left_behind"),
    ("no address is followed", "draw.py",
     'raise NotDrawn("not a JPEG data URL")', "return __import__('urllib.request').request.urlopen(value).read()",
     DRAWING + "a_web_address_is_not_followed_and_no_connection_is_opened"),
    ("only a JPEG data URL", "draw.py",
     "not value.startswith(DATA_URL)", "not value.startswith('data:image/')", DRAWING + "an_svg_is_not_drawn"),
    ("the file starts as a JPEG", "draw.py",
     "if raw[:2] != bytes((0xFF, SOI)):", "if False:", DRAWING + "an_svg_is_not_drawn"),
    ("a picture is text or bytes", "draw.py",
     "    if not isinstance(value, str) or not value.startswith(DATA_URL):", "    if not value.startswith(DATA_URL):",
     DRAWING + "a_value_of_another_type_is_not_drawn"),
    ("an mdoc's picture is bytes", "draw.py",
     "    if not isinstance(value, str):\n", "    if False:\n", DRAWING + "a_value_of_another_type_is_not_drawn"),
    ("base64 is held to", "draw.py",
     'raise NotDrawn("not base64") from None', "return base64.b64decode(b'')",
     DRAWING + "a_value_of_another_type_is_not_drawn"),
    ("baseline only", "draw.py", "elif kind == SOF0:", "elif kind in (SOF0, 0xC2):",
     DRAWING + "a_frame_that_is_not_baseline_is_not_drawn"),
    ("a segment not named is refused", "draw.py", 'raise NotDrawn("not baseline")', "pass",
     DRAWING + "a_frame_that_is_not_baseline_is_not_drawn"),
    ("a limit on the samples", "draw.py", " <= MAX_SAMPLES:", ":", DRAWING + "an_oversized_picture_is_not_drawn"),
    ("a picture has a pixel", "draw.py", "if not 0 < wide", "if not 0 <= wide",
     DRAWING + "an_oversized_picture_is_not_drawn"),
    ("the samples that fill the last units count", "draw.py",
     "wide * high * 64 * most_across * most_down", "width * height",
     DRAWING + "an_oversized_picture_is_not_drawn"),
    ("the samples of each component count", "draw.py", " * len(sampling) <= MAX_SAMPLES", " <= MAX_SAMPLES",
     DRAWING + "an_oversized_picture_is_not_drawn"),
    ("a limit on the bytes", "draw.py", "if len(raw) > MAX_BYTES:", "if False:",
     DRAWING + "an_oversized_picture_is_not_drawn"),
    ("the file ends at its end marker", "draw.py", 'raise NotDrawn("cut short")', "break",
     DRAWING + "a_file_cut_short_is_not_drawn"),
    ("an image has a frame", "draw.py", "if not frame or len(planes)", "if len(planes)",
     DRAWING + "a_file_cut_short_is_not_drawn"),
    ("every component is scanned", "draw.py", "if not frame or len(planes) != len(frame[4]):", "if not frame:",
     DRAWING + "each_component_is_scanned_once"),
    ("a component is scanned once", "draw.py", " and n not in planes]", "]",
     DRAWING + "each_component_is_scanned_once"),
    ("a scan is of the frame's components", "draw.py",
     "for n in components if n in numbers", "for n in sorted(set(numbers)) if True",
     DRAWING + "each_component_is_scanned_once"),
    ("a scan's components stand as in the frame", "draw.py", "if numbers != [n", "if sorted(numbers) != [n",
     DRAWING + "the_components_of_a_scan_stand_as_in_the_frame"),
    ("eight bits a sample", "draw.py", " or body[0] != 8", "", DRAWING + "a_frame_no_decoder_reads_is_not_drawn"),
    ("components are numbered 1, or 1, 2 and 3", "draw.py", " or body[6::3] not in NUMBERS", "",
     DRAWING + "components_with_other_numbers_are_not_drawn"),
    ("a sampling factor is 1 or more", "draw.py", "all(1 <= n <= 4 for", "all(n <= 4 for",
     DRAWING + "a_frame_no_decoder_reads_is_not_drawn"),
    ("a sampling factor is 4 or less", "draw.py", "all(1 <= n <= 4 for", "all(1 <= n for",
     DRAWING + "a_frame_no_decoder_reads_is_not_drawn"),
    ("sampling across divides the largest", "draw.py", "most_across % across or ", "",
     DRAWING + "sampling_factors_divide_the_largest_one"),
    ("sampling down divides the largest", "draw.py", " or most_down % down for", " for",
     DRAWING + "sampling_factors_divide_the_largest_one"),
    ("a quantization table has a head of its own kind", "draw.py", " and t[0] < 4", "",
     DRAWING + "a_malformed_table_is_not_drawn"),
    ("a Huffman table has a head of its own kind", "draw.py", "body[at] not in (0x00, 0x01, 0x10, 0x11) or ", "",
     DRAWING + "a_malformed_table_is_not_drawn"),
    ("a Huffman table has codes that can exist", "draw.py",
     "\n                or sum(number << 15 - i for i, number in enumerate(lengths)) >= 1 << 16", "",
     DRAWING + "a_malformed_table_is_not_drawn"),
    ("the code of all ones is not used", "draw.py", ">= 1 << 16", "> 1 << 16",
     DRAWING + "a_huffman_table_does_not_use_the_code_of_all_ones"),
    ("a Huffman table holds symbols baseline has", "draw.py",
     "not SYMBOLS[body[at] >> 4].issuperset(body[at + 17:end])", "False",
     DRAWING + "a_huffman_table_holds_the_symbols_of_its_class"),
    ("a DC table has symbols of its own", "draw.py", "SYMBOLS[body[at] >> 4]", "SYMBOLS[1]",
     DRAWING + "a_huffman_table_holds_the_symbols_of_its_class"),
    ("a scan has the restarts its interval asks for", "draw.py",
     'b"".join(parts[1::2]) != bytes(0xD0 + n % 8 for n in range((units - 1) // every))', "False",
     DRAWING + "a_scan_has_the_restarts_its_interval_asks_for"),
    ("restarts stand in their order", "draw.py",
     'b"".join(parts[1::2]) != bytes(0xD0 + n % 8 for n in range((units - 1) // every))',
     "len(parts[1::2]) != (units - 1) // every", DRAWING + "a_scan_has_the_restarts_its_interval_asks_for"),
    ("a scan holds blocks that can be read", "draw.py", 'raise NotDrawn("not the frame\'s blocks") from None', "break",
     DRAWING + "a_scan_holds_the_frames_blocks_and_nothing_else"),
    ("nothing follows a scan's last block", "draw.py", "-(-used // 8) != len(part) - 16 or ", "",
     DRAWING + "a_scan_holds_the_frames_blocks_and_nothing_else"),
    ("a scan's last byte is filled up with ones", "draw.py", " or ~part[used >> 3] & 0xFF >> (used & 7)", "",
     DRAWING + "a_scan_holds_the_frames_blocks_and_nothing_else"),
    ("a sample out of range is refused: two pictures", "draw.py", 'raise NotDrawn("a sample out of range")',
     "samples = [max(-128, min(127, sample)) for sample in samples]", DRAWING + "a_file_of_two_pictures_is_not_drawn"),
    ("a sample out of range is refused: a negative", "draw.py", 'raise NotDrawn("a sample out of range")',
     "samples = [max(-128, min(127, sample)) for sample in samples]",
     DRAWING + "a_file_of_a_picture_and_its_negative_is_not_drawn"),
    ("a sample lies at most 256 above the middle", "draw.py", "max(samples) > FARTHEST", "max(samples) > 257",
     DRAWING + "a_sample_lies_at_most_256_from_the_middle"),
    ("a sample lies at most 256 below the middle", "draw.py", "min(samples) < -FARTHEST", "min(samples) < -257",
     DRAWING + "a_sample_lies_at_most_256_from_the_middle"),
    ("a value counts by its own step", "draw.py", "value * steps[place]", "value * steps[0]",
     DRAWING + "a_sample_lies_at_most_256_from_the_middle"),
    ("a first value is a sum of differences", "draw.py", "before.get(component, 0) + value", "value",
     DRAWING + "a_sample_lies_at_most_256_from_the_middle"),
    ("each component has a sum of its own", "draw.py", "before[component] = before.get(component, 0)",
     "before[0] = before.get(0, 0)", DRAWING + "a_sample_lies_at_most_256_from_the_middle"),
    ("a sum starts again after a restart", "draw.py", "* 16, 0, 0, 0, {}", '* 16, 0, 0, 0, locals().get("before", {})',
     DRAWING + "a_sample_lies_at_most_256_from_the_middle"),
    ("a sample is rounded to the nearest", "draw.py", "int(sample + 384.5)", "int(sample + 384)",
     DRAWING + "a_sample_is_rounded_and_held_to_eight_bits"),
    ("a sample above the range is white", "draw.py", 'HELD = bytes(256) + bytes(range(256)) + b"\\xff" * 256',
     "HELD = bytes(range(256)) * 3", DRAWING + "a_sample_is_rounded_and_held_to_eight_bits"),
    ("a block's values stand in zigzag order", "draw.py", "values[ZIGZAG[place]]", "values[place]",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("the transform is that of the standard", "draw.py", "b * C5 - d * C1 + f * C7", "b * C5 - d * C1 - f * C7",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a unit's blocks stand side by side", "draw.py", "x + unit % wide * across", "x + unit % wide * 8",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a scan of one component has units of its own", "draw.py", "if body[0] == 1:  #", "if False:  #",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a scan of several components has the frame's units", "draw.py", "if body[0] == 1:  #", "if True:  #",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a unit at the right edge counts whole", "draw.py",
     "-(-width // (8 * most_across))", "(width // (8 * most_across) or 1)",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a unit at the lower edge counts whole", "draw.py",
     "-(-height // (8 * most_down))", "(height // (8 * most_down) or 1)",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a sample stands for the pixels it covers across", "draw.py", "row[x // across]", "row[min(x, len(row) - 1)]",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a sample stands for the pixels it covers down", "draw.py", "rows[y // down]", "rows[min(y, len(rows) - 1)]",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("three components are YCbCr", "draw.py", "for factor in (1.402, 1.772)", "for factor in (1.772, 1.402)",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("green is made of both colors", "draw.py", "(-0.344136, -0.714136)", "(-0.714136, -0.344136)",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a PNG of one component is gray", "draw.py", "2 if len(planes) == 3 else 0, 0, 0, 0)", "2, 0, 0, 0)",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a PNG's chunks have their check", "draw.py", "zlib.crc32(chunk)", "zlib.adler32(chunk)",
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a PNG has three chunks", "draw.py", 'b"IEND")\n', 'b"tEXtComment\\0drawn", b"IEND")\n',
     DRAWING + "a_picture_is_drawn_as_it_is_decoded"),
    ("a quantization table holds steps", "draw.py", "len(t) == 65 and ", "",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("a Huffman table holds its symbols", "draw.py", "return tables if at == len(body) else {}", "return tables",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("a segment of tables holds one", "draw.py", "if not found:", "if not found and body:",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("a restart interval is two bytes", "draw.py", "if len(body) == 2 else", "if len(body) >= 2 else",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("a frame holds its components", "draw.py", " or len(body) != 6 + 3 * body[5]", "",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("a scan's head holds its components", "draw.py", " or len(body) != 4 + 2 * body[0]", "",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("a scan is of one component or more", "draw.py",
     "len(body) < 6 or len(body) != 4", "len(body) < 4 or len(body) != 4",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("a scan is baseline", "draw.py", ' or body[-3:] != b"\\x00\\x3f\\x00"', "",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("a scan follows a frame", "draw.py", "if not frame or len(body) < 6", "if len(body) < 6",
     DRAWING + "each_component_is_scanned_once"),
    ("one frame", "draw.py", 'raise NotDrawn("more than one frame")', "pass",
     DRAWING + "a_table_a_frame_and_a_scan_s_head_hold_nothing_else"),
    ("ten blocks in a unit", "draw.py", "if len(blocks) > 10:", "if False:",
     DRAWING + "a_unit_of_a_scan_holds_ten_blocks_at_most"),
    ("R, G and B are not drawn, with a JFIF segment", "draw.py",
     "b\"\\x01\\x02\\x03\"\n", "b\"\\x01\\x02\\x03\", b\"RGB\"\n",
     DRAWING + "a_jfif_segment_over_components_r_g_b_is_not_drawn"),
    ("R, G and B are not drawn, with an Adobe segment", "draw.py",
     "b\"\\x01\\x02\\x03\"\n", "b\"\\x01\\x02\\x03\", b\"RGB\"\n",
     DRAWING + "an_adobe_segment_that_says_ycbcr_over_components_r_g_b_is_not_drawn"),
    ("R, G and B are not drawn, whatever says so", "draw.py",
     "b\"\\x01\\x02\\x03\"\n", "b\"\\x01\\x02\\x03\", b\"RGB\"\n",
     DRAWING + "components_r_g_b_that_an_adobe_segment_agrees_with_are_not_drawn"),
    ("an Adobe segment can say RGB", "draw.py", "body[11] != 1:", "body[11] > 1:",
     DRAWING + "an_adobe_segment_that_says_rgb_over_components_1_2_3_is_not_drawn"),
    ("another transform is not guessed at", "draw.py", "body[11] != 1:", "body[11] == 0:",
     DRAWING + "an_adobe_segment_with_another_transform_is_not_drawn"),
    ("every Adobe segment counts, not the last alone", "draw.py",
     " and body[11] != 1:\n                other_colors = True", ":\n                other_colors = body[11] != 1",
     DRAWING + "two_adobe_segments_that_disagree_are_not_drawn"),
    ("an Adobe segment counts after the frame too", "draw.py",
     "if kind == APP14 and", "if not frame and kind == APP14 and",
     DRAWING + "an_adobe_segment_after_the_frame_counts"),
    ("an Adobe segment has twelve bytes to count", "draw.py", "len(body) >= 12 and body[11] != 1:", "body[-1] != 1:",
     DRAWING + "an_adobe_segment_too_short_to_count_is_left_behind"),
    ("one component has one reading", "draw.py", "if other_colors and len(planes) == 3:", "if other_colors:",
     DRAWING + "colors_that_agree_are_drawn"),
    ("a picture is turned as its Exif says", "draw.py",
     "for y in range(height)], turn))", "for y in range(height)], 1))",
     DRAWING + "a_picture_stands_as_its_exif_says_and_nothing_else_of_it_is_kept"),
    ("rows become columns", "draw.py", "if turn in (5, 6, 7, 8):", "if turn in (6, 7, 8):",
     DRAWING + "a_picture_stands_as_its_exif_says_and_nothing_else_of_it_is_kept"),
    ("left becomes right", "draw.py", "if turn in (2, 3, 6, 7):", "if turn in (2, 3, 6, 8):",
     DRAWING + "a_picture_stands_as_its_exif_says_and_nothing_else_of_it_is_kept"),
    ("top becomes bottom", "draw.py", "if turn in (3, 4, 7, 8) else", "if turn in (3, 4, 6, 7) else",
     DRAWING + "a_picture_stands_as_its_exif_says_and_nothing_else_of_it_is_kept"),
    ("both byte orders are read", "draw.py", "b\"II*\\0\": \"<\"", "b\"II*\\0\": \">\"",
     DRAWING + "a_picture_stands_as_its_exif_says_and_nothing_else_of_it_is_kept"),
    ("an Exif segment has a header", "draw.py", "\"<\"}[tiff[:4]]", "\"<\"}.get(tiff[:4], \">\")",
     DRAWING + "an_orientation_that_cannot_be_read_is_left_out"),
    ("an Exif segment is of its own kind", "draw.py", "elif kind == APP1 and ", "elif ",
     DRAWING + "an_orientation_that_cannot_be_read_is_left_out"),
    ("an orientation is a number of two bytes", "draw.py",
     "{field[:3]: field[3] for field in fields}.get((0x0112, 3, 1), 1)",
     "{field[::2]: field[3] for field in fields}.get((0x0112, 1), 1)",
     DRAWING + "an_orientation_that_cannot_be_read_is_left_out"),
    ("an orientation is one number", "draw.py",
     "{field[:3]: field[3] for field in fields}.get((0x0112, 3, 1), 1)",
     "{field[:2]: field[3] for field in fields}.get((0x0112, 3), 1)",
     DRAWING + "an_orientation_that_cannot_be_read_is_left_out"),
    ("a directory is read whole or not at all", "draw.py",
     "for n in range(number)]", "for n in range(min(number, (len(tiff) - first - 2) // 12))]",
     DRAWING + "an_orientation_that_cannot_be_read_is_left_out"),
    ("the last of two fields counts", "draw.py", "for field in fields}", "for field in reversed(fields)}",
     DRAWING + "the_first_exif_segment_before_the_frame_is_the_one_read"),
    ("an Exif segment is known by its name", "draw.py", " and body[:6] == b\"Exif\\0\\0\"", "",
     DRAWING + "the_first_exif_segment_before_the_frame_is_the_one_read"),
    ("the first Exif segment is read", "draw.py", " and not turn and not frame:", " and not frame:",
     DRAWING + "the_first_exif_segment_before_the_frame_is_the_one_read"),
    ("an Exif segment stands before the frame", "draw.py", " and not turn and not frame:", " and not turn:",
     DRAWING + "the_first_exif_segment_before_the_frame_is_the_one_read"),
    ("a table defined again replaces the one before", "draw.py", "tables.update(found)",
     "tables.update({**found, **tables})", DRAWING + "a_table_is_read_as_it_was_when_its_scan_began"),
    ("a color profile is refused", "draw.py", "if kind == APP2:", "if False:",
     DRAWING + "a_file_with_a_color_profile_is_not_drawn"),
    ("an APP2 segment is refused after a scan too", "draw.py", "if kind == APP2:", "if kind == APP2 and not planes:",
     DRAWING + "a_file_with_an_app2_segment_is_not_drawn"),
    ("an APP2 segment is refused whatever it holds", "draw.py", "if kind == APP2:",
     'if kind == APP2 and body[:4] in (b"ICC_", b"MPF\\0"):', DRAWING + "a_file_with_an_app2_segment_is_not_drawn"),
    ("steps do not change after a scan", "draw.py", "if kind == DQT and planes and any(", "if False and any(",
     DRAWING + "the_steps_of_every_scan_stand_before_the_first"),
    ("no table of steps is new after a scan", "draw.py", "tables.get(head) != table",
     "tables.get(head, table) != table", DRAWING + "the_steps_of_every_scan_stand_before_the_first"),
    ("a quantization step is not 0", "draw.py", " and all(t[1:])", "", DRAWING + "a_quantization_step_is_1_to_255"),
)


def run_copy(names, edit=None):
    """Run the tests `names` in a copy of this directory, `edit` made. Returns the process."""
    with tempfile.TemporaryDirectory() as root:
        copy = pathlib.Path(root) / "lab" / "strategy" / "030"
        copy.mkdir(parents=True)
        (pathlib.Path(root) / "packages").symlink_to(PACKAGE.parent)
        for name in ("ask.py", "draw.py", "test_030.py"):
            shutil.copy(HERE / name, copy)
        if edit:
            name, old, new = edit
            text = (copy / name).read_text()
            if text.count(old) != 1:
                raise ValueError("%s holds %d times: %s" % (name, text.count(old), old))
            (copy / name).write_text(text.replace(old, new))
        return subprocess.run([sys.executable, "-B", "test_030.py", *names], cwd=copy, capture_output=True, text=True)


def red(mutant):
    """None when the mutant's test fails by assertion; else what happened."""
    _, name, old, new, test = mutant
    run = run_copy([test], (name, old, new))
    last = run.stderr.strip().splitlines()[-1:] or [""]
    if run.returncode == 1 and re.fullmatch(r"FAILED \(failures=\d+\)", last[0]):
        return None
    return "%s (exit %d)" % (last[0], run.returncode)


class EveryRuleIsTested(unittest.TestCase):

    def test_each_rule_removed_turns_its_test_red(self):
        whole = run_copy(sorted({mutant[4] for mutant in MUTANTS}))
        self.assertEqual(whole.returncode, 0, "the copy fails unedited: " + whole.stderr[-2000:])
        for mutant in MUTANTS:
            with self.subTest(rule=mutant[0]):
                self.assertIsNone(red(mutant))


# ------------------------------------------------------------------ a picture made elsewhere

def outside(path):
    """What the rule does with a JPEG this file did not make. Prints numbers, never the picture.
    The pixels are compared with those of djpeg, which must be installed. It does not turn a picture."""
    raw = pathlib.Path(path).read_bytes()
    print("%s: %d bytes, SHA-256 %s" % (pathlib.Path(path).name, len(raw), hashlib.sha256(raw).hexdigest()))
    try:
        made = draw.redraw(raw)
        print("  drawn, %d x %d pixels; a PNG of %d bytes; largest difference from `djpeg -dct float -nosmooth`: %d"
              % (*opened(made)[:2], len(made), apart(opened(made), djpeg(raw))))
    except draw.NotDrawn as why:
        made = None
        print("  not drawn: %s" % why)
    chain = tv._client_chain()
    for kind in FORMATS:
        check, holder = kind.check(chain), kind(picture=raw)
        for asked in (check.ask_facts, check.ask_picture):
            status, verdict = answered(check, holder.show(asked()[1]))
            if status != 200:
                print("  %s: %d %s %s" % (kind.__name__, status, verdict.code, verdict.reason))
        facts, picture, words = check.result()
        print("  %s, two requests: over 18 %s; %s" % (kind.__name__, facts[kind.AGE],
              words or "drawn, the same PNG: %s" % (picture == made)))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--mutants"]:
        survived = 0
        for each in MUTANTS:
            why = red(each)
            survived += why is not None
            print("%-9s %-58s %s" % ("red" if why is None else "SURVIVED", each[0], why or each[4]), flush=True)
        print("%d of %d red" % (len(MUTANTS) - survived, len(MUTANTS)))
        sys.exit(1 if survived else 0)
    if sys.argv[1:2] == ["--outside"]:
        for each in sys.argv[2:]:
            outside(each)
        sys.exit(0)
    unittest.main()
