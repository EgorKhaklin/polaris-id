# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""p256_witness.py - P-256 from arithmetic alone: the second witness for test_card_answer.py.

It shares no code with card_profile.py or emulator.py, so an answer that both agree on was
computed twice. Test use only: nothing here is constant time."""
import hashlib
import hmac

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % P == 0:
            return None
        lam = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return x, (lam * (p[0] - x) - p[1]) % P


def mul(k, p):
    out = None
    while k:
        if k & 1:
            out = add(out, p)
        p = add(p, p)
        k >>= 1
    return out


def root(x):
    y2 = (x * x * x + A * x + B) % P
    y = pow(y2, (P + 1) // 4, P)
    return y if y * y % P == y2 else None


def enc65(p):
    return b"\x04" + p[0].to_bytes(32, "big") + p[1].to_bytes(32, "big")


def enc33(p):
    return bytes([2 + (p[1] & 1)]) + p[0].to_bytes(32, "big")


def dec33(b):
    x = int.from_bytes(b[1:], "big")
    y = root(x) if x < P else None
    if y is None or b[0] not in (2, 3):
        return None
    return x, y if (y & 1) == (b[0] & 1) else P - y


def verify(pub65, body, sig):
    e = int.from_bytes(hashlib.sha256(body).digest(), "big")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < N and 0 < s < N):
        return False
    q = (int.from_bytes(pub65[1:33], "big"), int.from_bytes(pub65[33:], "big"))
    w = pow(s, -1, N)
    pt = add(mul(e * w % N, G), mul(r * w % N, q))
    return pt is not None and pt[0] % N == r


def recover(body, sig):
    """Every public key that could have made this signature (SEC 1 v2, 4.1.6)."""
    e = int.from_bytes(hashlib.sha256(body).digest(), "big")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    out = set()
    for x in (r, r + N):
        y = root(x) if x < P else None
        for yy in ((y, P - y) if y is not None else ()):
            ri = pow(r, -1, N)
            q = add(mul(s * ri % N, (x, yy)), mul(-e * ri % N, G))
            if q is not None:
                out.add(enc65(q))
    return out


# ---- the profile's formulas, written again from its text ------------------
def scope_scalar(secret, scope):
    s = scope.encode()
    for c in range(256):
        d = hmac.new(secret, b"polaris-card-scope-key/1" + bytes([c]) + len(s).to_bytes(2, "big")
                     + s, hashlib.sha256).digest()
        if 1 <= int.from_bytes(d, "big") < N:
            return d


def message(mode, challenge, scope, handle, scope_key, e33):
    s = scope.encode()
    return b"".join([b"polaris-card-response/2", bytes([mode]), len(challenge).to_bytes(2, "big"),
                     challenge, len(s).to_bytes(2, "big"), s, handle, scope_key, e33])


def seal_key(z, e33, a65):
    return hashlib.sha256(bytes([0, 0, 0, 1]) + z + b"polaris-card-seal-key/1" + e33 + a65).digest()


def tag(k, cls, m):
    return hmac.new(k, b"polaris-card-seal/1" + bytes([cls]) + m, hashlib.sha256).digest()
