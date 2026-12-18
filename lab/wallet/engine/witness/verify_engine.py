#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""verify_engine.py -- what the engine's dispatcher signed, verified by code that shares none with Multipaz.

    OQS_INSTALL_PATH=/abs/path/to/liboqs python verify_engine.py emit.json

`engine emit` writes, for each row of the engine's table (ES256, ML-DSA-65), the public key as a
JWK, a JWS and a COSE_Sign1 over one payload. For each, this verifier reads the key's algorithm
from the key, requires the header's algorithm to equal it, and verifies the signature: ES256 with
`cryptography`, ML-DSA-65 (pure, empty context) with liboqs and with `cryptography` (OpenSSL),
which must agree. JOSE base64url and CBOR come from the tree's polaris_oid4vp (standard library
only). The algorithm comes from the key, never from a header.

Checks run in one order, and the first that fails is the case's reason: parse, header_alg,
signature. Each output is also changed five ways (a signature byte, a payload byte, a byte of the
header's algorithm, the header relabeled to the other row, a header member added), and each
change must be refused for its stated reason by every witness.

Every case carries a twin, judged in the same step. A changed output is one change from the
genuine one; its twin undoes that change on the changed bytes, must give back the genuine bytes
byte for byte, and must be accepted by every witness, so each refusal is that change's and no
other's. The genuine output's twin is a negative: its signature's first byte flipped, refused.

It prints one line per case and witness, then the totals, and exits 0 only when every listed case
is present, every twin identity holds, and the numbers of verdicts and identities are
EXPECTED_VERDICTS and EXPECTED_IDENTITIES, written by hand, so a witness dropped from WITNESSES or
a twin skipped fails the run.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# The tree's CBOR codec and base64url (standard library only), from the tree this file sits in.
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "packages", "polaris-oid4vp"))
from polaris_oid4vp import cbor  # noqa: E402
from polaris_oid4vp.sdjwt import b64u_decode, b64u_encode  # noqa: E402

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, mldsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature  # noqa: E402

ALGS = ("ES256", "ML-DSA-65")
JOSE_ALG = {"ES256": "ES256", "ML-DSA-65": "ML-DSA-65"}
COSE_ALG = {"ES256": -7, "ML-DSA-65": -49}
OTHER = {"ES256": "ML-DSA-65", "ML-DSA-65": "ES256"}
MLDSA65_PUBLIC_KEY_BYTES = 1952
WITNESSES = {"ES256": ("cryptography",), "ML-DSA-65": ("liboqs", "openssl")}
FORMATS = ("jws", "cose")
CASES = (  # (case, expected verdict, its twin's expected verdict), for each algorithm and format
    ("genuine", "accept", "refuse:signature"),
    ("signature_byte_flipped", "refuse:signature", "accept"),
    ("payload_byte_flipped", "refuse:signature", "accept"),
    ("header_alg_byte_flipped", "refuse:header_alg", "accept"),
    ("relabeled_to_the_other_row", "refuse:header_alg", "accept"),
    ("header_member_added", "refuse:signature", "accept"),
)
# Written by hand, not computed from CASES or WITNESSES: 6 cases x 2 formats x 2 algorithms = 24
# cases. Verdicts, a case and its twin each: ES256's 12 cases x 2 x 1 witness (cryptography) plus
# ML-DSA-65's 12 x 2 x 2 witnesses (liboqs, openssl) = 24 + 48 = 72. Twin identities (an undone
# change gives back the genuine bytes): 5 changed cases x 2 formats x 2 algorithms = 20.
EXPECTED_CASES = 24
EXPECTED_VERDICTS = 72
EXPECTED_IDENTITIES = 20


class Refused(Exception):
    """A case refused at one check: `reason` is the check's name."""

    def __init__(self, reason, detail=""):
        super().__init__("%s: %s" % (reason, detail))
        self.reason = reason
        self.detail = detail


class WitnessError(Exception):
    """A witness could not give a verdict (unavailable, or asked about an algorithm it lacks)."""


def key_from_jwk(jwk):
    """(algorithm, public bytes) a JWK names: EC P-256 (x, y), or AKP with alg ML-DSA-65 (pub)."""
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        x, y = b64u_decode(jwk["x"]), b64u_decode(jwk["y"])
        if len(x) != 32 or len(y) != 32:
            raise ValueError("a P-256 coordinate is not 32 bytes")
        point = b"\x04" + x + y
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)  # on the curve
        return "ES256", point
    if jwk.get("kty") == "AKP" and jwk.get("alg") == "ML-DSA-65":
        pub = b64u_decode(jwk["pub"])
        if len(pub) != MLDSA65_PUBLIC_KEY_BYTES:
            raise ValueError("an ML-DSA-65 public key of %d bytes" % len(pub))
        return "ML-DSA-65", pub
    raise ValueError("a JWK this verifier does not read: kty=%r" % (jwk.get("kty"),))


# ------------------------------------------------------------------------------------- witnesses

def witness_cryptography(alg, public, message, signature):
    """ES256 with `cryptography`."""
    if alg != "ES256":
        raise WitnessError("cryptography is the ES256 witness, asked about %s" % alg)
    if len(signature) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public).verify(
            der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def require_liboqs():
    """liboqs-python, against an installed liboqs named by absolute path; it is never built here."""
    path = os.environ.get("OQS_INSTALL_PATH", "")
    if not os.path.isabs(path) or not os.path.isdir(path):
        # liboqs-python builds liboqs from the network when it finds none; refuse instead.
        raise WitnessError("OQS_INSTALL_PATH is not an absolute path to an installed liboqs")
    import oqs  # noqa: PLC0415
    return oqs


def witness_liboqs(alg, public, message, signature):
    """ML-DSA-65 with liboqs: pure ML-DSA, empty context."""
    if alg != "ML-DSA-65":
        raise WitnessError("liboqs is an ML-DSA-65 witness, asked about %s" % alg)
    with require_liboqs().Signature("ML-DSA-65") as verifier:
        return bool(verifier.verify(message, signature, public))


def witness_openssl(alg, public, message, signature):
    """ML-DSA-65 with `cryptography` (OpenSSL): pure ML-DSA, empty context."""
    if alg != "ML-DSA-65":
        raise WitnessError("openssl is an ML-DSA-65 witness, asked about %s" % alg)
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except InvalidSignature:
        return False


WITNESS_FUNCTIONS = {"cryptography": witness_cryptography, "liboqs": witness_liboqs, "openssl": witness_openssl}


# ------------------------------------------------------------------------------------- the checks

def sig_structure(protected, payload):
    """RFC 9052 Sig_structure for a COSE_Sign1, external_aad empty."""
    return cbor.encode(["Signature1", protected, b"", payload])


def check_jws(compact, alg, public, witness):
    """The header's alg against the key's, then the signature over ASCII(header.payload). Returns the payload."""
    try:
        header_b64, payload_b64, signature_b64 = compact.split(".")
        header = json.loads(b64u_decode(header_b64))
        signature = b64u_decode(signature_b64)
        payload = b64u_decode(payload_b64)
    except (ValueError, UnicodeError, AttributeError) as e:
        raise Refused("parse", "the JWS: %s" % e) from None
    if not isinstance(header, dict) or header.get("alg") != JOSE_ALG[alg]:
        raise Refused("header_alg", "the header says %r, the key is %s" % (
            header.get("alg") if isinstance(header, dict) else header, alg))
    if not witness(alg, public, (header_b64 + "." + payload_b64).encode("ascii"), signature):
        raise Refused("signature", "the JWS signature fails under the key")
    return payload


def check_cose(raw, alg, public, witness):
    """The protected alg against the key's, then the signature over the Sig_structure. Returns the payload."""
    try:
        item = cbor.decode(raw)
        if isinstance(item, cbor.Tagged):
            if item.tag != 18:
                raise ValueError("tag %d, not 18" % item.tag)
            item = item.value
        protected, unprotected, payload, signature = item
        headers = cbor.decode(protected)
        if not (isinstance(headers, dict) and isinstance(unprotected, dict)
                and isinstance(payload, bytes) and isinstance(signature, bytes)):
            raise ValueError("a COSE_Sign1 member of the wrong type")
    except (ValueError, TypeError) as e:  # CborError is a ValueError
        raise Refused("parse", "the COSE_Sign1: %s" % e) from None
    if headers.get(1) != COSE_ALG[alg] or 1 in unprotected:
        raise Refused("header_alg", "the protected alg is %r, the key is %s" % (headers.get(1), alg))
    if not witness(alg, public, sig_structure(protected, payload), signature):
        raise Refused("signature", "the COSE_Sign1 signature fails under the key")
    return payload


# ------------------------------------------------------------------------------------- the changes

def _flip(data, index):
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def _replace_once(data, old, new):
    if data.count(old) != 1:
        raise ValueError("%r occurs %d times, not once" % (old, data.count(old)))
    return data.replace(old, new)


def _jws_edit(compact, part, edit):
    """The compact JWS with one base64url part's bytes edited, the other parts untouched."""
    parts = compact.split(".")
    parts[part] = b64u_encode(edit(b64u_decode(parts[part])))
    return ".".join(parts)


def jws_case(compact, alg, case):
    """(the case's JWS, its twin's JWS). A changed case's twin undoes the change on the changed JWS."""
    header = b64u_decode(compact.split(".")[0])
    own, other = b'"%s"' % JOSE_ALG[alg].encode(), b'"%s"' % JOSE_ALG[OTHER[alg]].encode()
    member = b',"kid":"x"}'
    at = header.index(JOSE_ALG[alg].encode()) + len(JOSE_ALG[alg]) - 1
    edits = {  # case: (part, the change, its undoing)
        "signature_byte_flipped": (2, lambda b: _flip(b, 0), lambda b: _flip(b, 0)),
        "payload_byte_flipped": (1, lambda b: _flip(b, 0), lambda b: _flip(b, 0)),
        "header_alg_byte_flipped": (0, lambda b: _flip(b, at), lambda b: _flip(b, at)),
        "relabeled_to_the_other_row": (0, lambda b: _replace_once(b, own, other), lambda b: _replace_once(b, other, own)),
        "header_member_added": (0, lambda b: b[:-1] + member if b.endswith(b"}") else b,
                                lambda b: b[:-len(member)] + b"}" if b.endswith(member) else b),
    }
    if case == "genuine":
        return compact, _jws_edit(compact, *edits["signature_byte_flipped"][:2])
    part, change, undo = edits[case]
    changed = _jws_edit(compact, part, change)
    return changed, _jws_edit(changed, part, undo)


def cose_case(raw, alg, case):
    """(the case's COSE_Sign1, its twin's). A changed case's twin undoes the change on the changed bytes."""
    def members(data):
        item = cbor.decode(data)
        return list(item.value if isinstance(item, cbor.Tagged) else item)

    def edit(data, index, fn):
        items = members(data)
        items[index] = fn(items[index])
        return cbor.encode(cbor.Tagged(18, items))

    def drop_member(pr):
        header = cbor.decode(pr)
        header.pop(4)
        return cbor.encode(header)

    edits = {  # case: (member index, the change, its undoing)
        "signature_byte_flipped": (3, lambda b: _flip(b, 0), lambda b: _flip(b, 0)),
        "payload_byte_flipped": (2, lambda b: _flip(b, 0), lambda b: _flip(b, 0)),
        "header_alg_byte_flipped": (0, lambda b: _flip(b, len(b) - 1), lambda b: _flip(b, len(b) - 1)),
        "relabeled_to_the_other_row": (0, lambda b: cbor.encode({**cbor.decode(b), 1: COSE_ALG[OTHER[alg]]}),
                                        lambda b: cbor.encode({**cbor.decode(b), 1: COSE_ALG[alg]})),
        "header_member_added": (0, lambda b: cbor.encode({**cbor.decode(b), 4: b"x"}), drop_member),
    }
    if case == "genuine":
        return raw, edit(raw, *edits["signature_byte_flipped"][:2])
    index, change, undo = edits[case]
    changed = edit(raw, index, change)
    return changed, edit(changed, index, undo)


def make_case(row, fmt, case):
    """(the genuine output, the case's output, its twin's), as the witness reads each."""
    alg = row["alg"]
    if fmt == "jws":
        return (row["jws"],) + jws_case(row["jws"], alg, case)
    raw = b64u_decode(row["cose_sign1"])
    return (raw,) + cose_case(raw, alg, case)


def run_case(row, fmt, data, witness_name):
    """'accept', 'refuse:<reason>' or 'error:<what>', with a detail, for one output under one witness."""
    witness = WITNESS_FUNCTIONS[witness_name]
    try:
        alg, public = key_from_jwk(row["public_jwk"])
        if alg != row["alg"]:
            return "error:unreadable", "the row says %s and its key is %s" % (row["alg"], alg)
        expected_payload = b64u_decode(row["payload"])
        if fmt == "jws":
            payload = check_jws(data, alg, public, witness)
        else:
            payload = check_cose(data, alg, public, witness)
        if payload != expected_payload:
            return "error:payload", "the verified payload is not the emitted one"
        return "accept", ""
    except Refused as r:
        return "refuse:" + r.reason, r.detail
    except WitnessError as e:
        return "error:witness", str(e)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as e:
        return "error:unreadable", "%s: %s" % (type(e).__name__, e)


def main(argv):
    if len(argv) != 2:
        print("usage: verify_engine.py <emit.json>", file=sys.stderr)
        return 2
    rows = {}
    unreadable = ""
    doc = {}
    try:
        with open(argv[1], "rb") as f:
            doc = json.loads(f.read())
        for row in doc["rows"]:
            if row["alg"] in rows:
                raise ValueError("row %s appears twice" % row["alg"])
            rows[row["alg"]] = row
    except (OSError, ValueError, KeyError, TypeError) as e:
        unreadable = "%s: %s" % (type(e).__name__, e)
        rows = {}
    if unreadable:
        print("UNREADABLE %s (%s): every case below is missing" % (argv[1], unreadable))
    print("multipaz   %s" % (doc.get("multipaz") if isinstance(doc, dict) else "-"))
    ok = fail = present = identities = 0
    for alg in ALGS:
        row = rows.get(alg)
        for fmt in FORMATS:
            for case, expected, twin_expected in CASES:
                if row is None:
                    for w in WITNESSES[alg]:
                        print("FAIL  %-9s %-4s %-28s witness=%-12s MISSING (no %s row)" % (alg, fmt, case, w, alg))
                        fail += 1
                    continue
                try:
                    genuine, changed, twin = make_case(row, fmt, case)
                except (ValueError, KeyError, TypeError, IndexError, AttributeError) as e:
                    print("FAIL  %-9s %-4s %-28s the case could not be made: %s: %s" % (alg, fmt, case, type(e).__name__, e))
                    fail += 1
                    continue
                present += 1
                if case != "genuine":
                    # One change, and only one: undone, it gives back the genuine output byte for byte.
                    same = twin == genuine
                    print("%s  %-9s %-4s %-28s twin is the genuine output: %s" % (
                        "ok  " if same else "FAIL", alg, fmt, case, "yes" if same else "NO"))
                    identities += same
                    fail += not same
                for label, data, want in (("case", changed, expected), ("twin", twin, twin_expected)):
                    verdicts = {}
                    for w in WITNESSES[alg]:
                        verdict, detail = run_case(row, fmt, data, w)
                        verdicts[w] = verdict
                        good = verdict == want
                        print("%s  %-9s %-4s %-28s %s witness=%-12s verdict=%-20s expected=%s%s" % (
                            "ok  " if good else "FAIL", alg, fmt, case, label, w, verdict, want,
                            ("  (%s)" % detail) if (detail and not good) else ""))
                        ok += good
                        fail += not good
                    if len(set(verdicts.values())) > 1:
                        print("FAIL  %-9s %-4s %-28s %s the witnesses disagree: %s" % (
                            alg, fmt, case, label, ", ".join("%s=%s" % kv for kv in sorted(verdicts.items()))))
                        fail += 1
    print("totals     cases present %d of %d; verdicts ok %d of %d; twin identities %d of %d; fail %d" % (
        present, EXPECTED_CASES, ok, EXPECTED_VERDICTS, identities, EXPECTED_IDENTITIES, fail))
    passed = (fail == 0 and present == EXPECTED_CASES and ok == EXPECTED_VERDICTS
              and identities == EXPECTED_IDENTITIES)
    print("RESULT: %s" % ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
