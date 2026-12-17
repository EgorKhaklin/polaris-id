#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""verify_probe.py -- the holder signatures Probe.kt wrote, verified by code that shares none with Multipaz.

    OQS_INSTALL_PATH=/abs/path/to/liboqs python verify_probe.py probe.json

For each algorithm row (ES256, ML-DSA-65) it takes the holder key out of the credential (cnf.jwk
from the issuer-signed JWT, after that JWT's ES256 signature verifies; deviceKeyInfo.deviceKey
from the issuer-signed MSO, after the IssuerAuth signature verifies), requires the signature
header's algorithm to equal that key's algorithm, and verifies the holder signature under it:
ES256 with `cryptography`, ML-DSA-65 (pure, empty context) with liboqs and with `cryptography`
(OpenSSL), which must agree. The algorithm comes from the key, never from a header.

Checks run in one order, and the first that fails is the case's reason: parse, issuer_signature,
credential_key, header_alg, holder_signature, key_equality. The two cases with the issuer's
signature flipped must be refused for issuer_signature, and every other negative case for
holder_signature, by every witness; a refusal for any other reason is red.

It prints one line per case and witness, then the totals, and exits 0 only when every listed case
is present and the number of expected verdicts is EXPECTED_VERDICTS, written by hand, so a
witness dropped from WITNESSES fails the run.
"""

import base64
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# The tree's CBOR codec (standard library only), from the tree this file sits in.
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "packages", "polaris-oid4vp"))
from polaris_oid4vp import cbor  # noqa: E402

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, mldsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature  # noqa: E402

ALGS = ("ES256", "ML-DSA-65")
JOSE_ALG = {"ES256": "ES256", "ML-DSA-65": "ML-DSA-65"}
COSE_ALG = {"ES256": -7, "ML-DSA-65": -49}
MLDSA65_PUBLIC_KEY_BYTES = 1952
MLDSA65_SIGNATURE_BYTES = 3309
WITNESSES = {"ES256": ("cryptography",), "ML-DSA-65": ("liboqs", "openssl")}
HOLDER = "holder_signature"
CASES = (  # (format, case, the row it comes from, expected verdict)
    ("sd_jwt", "genuine", "genuine", "accept"),
    ("mdoc", "genuine", "genuine", "accept"),
    ("sd_jwt", "signature_byte_flipped", "genuine", "refuse:" + HOLDER),
    ("sd_jwt", "payload_byte_flipped", "genuine", "refuse:" + HOLDER),
    ("mdoc", "signature_byte_flipped", "genuine", "refuse:" + HOLDER),
    ("mdoc", "session_transcript_byte_flipped", "genuine", "refuse:" + HOLDER),
    ("sd_jwt", "mismatch", "mismatch", "refuse:" + HOLDER),
    ("mdoc", "mismatch", "mismatch", "refuse:" + HOLDER),
    ("sd_jwt", "issuer_signature_byte_flipped", "genuine", "refuse:issuer_signature"),
    ("mdoc", "issuer_signature_byte_flipped", "genuine", "refuse:issuer_signature"),
)
# Written by hand, not computed from CASES or WITNESSES: 2 algorithms x 10 cases; ES256's 10 cases
# x 1 witness plus ML-DSA-65's 10 cases x 2 witnesses.
EXPECTED_CASES = 20
EXPECTED_VERDICTS = 30


class Refused(Exception):
    """A case refused at one check: `reason` is the check's name."""

    def __init__(self, reason, detail=""):
        super().__init__("%s: %s" % (reason, detail))
        self.reason = reason
        self.detail = detail


class WitnessError(Exception):
    """A witness could not give a verdict (unavailable, or asked about an algorithm it lacks)."""


# ------------------------------------------------------------------------------------- encodings

def b64u_decode(s):
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_encode(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


class Key:
    """A public key and the algorithm it is for; `form` says how the credential wrote it."""

    def __init__(self, alg, public, form):
        self.alg = alg
        self.public = public  # ES256: the uncompressed point; ML-DSA-65: the FIPS 204 encoding
        self.form = form

    def __eq__(self, other):
        return isinstance(other, Key) and (self.alg, self.public) == (other.alg, other.public)

    def __hash__(self):
        return hash((self.alg, self.public))


def _p256(x, y, form):
    if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == 32 and len(y) == 32):
        raise ValueError("a P-256 coordinate is not 32 bytes")
    point = b"\x04" + x + y
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)  # on the curve
    return Key("ES256", point, form)


def key_from_jwk(jwk):
    """The key a JWK names: EC P-256 (x, y), or AKP with alg ML-DSA-65 (pub)."""
    if not isinstance(jwk, dict):
        raise ValueError("the JWK is not an object")
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        return _p256(b64u_decode(jwk.get("x")), b64u_decode(jwk.get("y")),
                     "JWK kty=EC crv=P-256, x and y 32 bytes each")
    if jwk.get("kty") == "AKP" and jwk.get("alg") == "ML-DSA-65":
        pub = b64u_decode(jwk.get("pub"))
        if len(pub) != MLDSA65_PUBLIC_KEY_BYTES:
            raise ValueError("an ML-DSA-65 public key of %d bytes" % len(pub))
        return Key("ML-DSA-65", pub, "JWK kty=AKP alg=ML-DSA-65, pub %d bytes" % len(pub))
    raise ValueError("a JWK this verifier does not read: kty=%r" % (jwk.get("kty"),))


def key_from_cose(ck):
    """The key a COSE_Key names: EC2 P-256 (-2, -3), or AKP (kty 7) with alg -49 (-1)."""
    if not isinstance(ck, dict):
        raise ValueError("the COSE_Key is not a map")
    if ck.get(1) == 2 and ck.get(-1) == 1:
        return _p256(ck.get(-2), ck.get(-3), "COSE_Key kty=2 (EC2) crv=1 (P-256), -2 and -3 32 bytes each")
    if ck.get(1) == 7 and ck.get(3) == -49:
        pub = ck.get(-1)
        if not isinstance(pub, bytes) or len(pub) != MLDSA65_PUBLIC_KEY_BYTES:
            raise ValueError("an ML-DSA-65 COSE_Key whose -1 is not %d bytes" % MLDSA65_PUBLIC_KEY_BYTES)
        return Key("ML-DSA-65", pub, "COSE_Key kty=7 (AKP) alg=-49, -1 %d bytes" % len(pub))
    raise ValueError("a COSE_Key this verifier does not read: kty=%r" % (ck.get(1),))


# ------------------------------------------------------------------------------------- witnesses

def _es256(public, message, signature):
    if len(signature) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public).verify(
            der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def witness_cryptography(alg, public, message, signature):
    """ES256 with `cryptography`."""
    if alg != "ES256":
        raise WitnessError("cryptography is the ES256 witness, asked about %s" % alg)
    return _es256(public, message, signature)


def witness_liboqs(alg, public, message, signature):
    """ML-DSA-65 with liboqs: pure ML-DSA, empty context."""
    if alg != "ML-DSA-65":
        raise WitnessError("liboqs is an ML-DSA-65 witness, asked about %s" % alg)
    path = os.environ.get("OQS_INSTALL_PATH", "")
    if not os.path.isabs(path) or not os.path.isdir(path):
        # liboqs-python builds liboqs from the network when it finds none; refuse instead.
        raise WitnessError("OQS_INSTALL_PATH is not an absolute path to an installed liboqs")
    try:
        import oqs  # noqa: PLC0415
    except Exception as e:  # noqa: BLE001
        raise WitnessError("liboqs-python does not import: %s" % e) from None
    with oqs.Signature("ML-DSA-65") as verifier:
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


# ------------------------------------------------------------------------------------- the holder step

def check_kb_jwt(kb_jwt, key, witness):
    """The KB-JWT's header algorithm against `key`, then its signature over ASCII(header.payload)
    under `key`, before its payload is read. Raises Refused; returns None when both hold."""
    try:
        header_b64, payload_b64, signature_b64 = kb_jwt.split(".")
        header = json.loads(b64u_decode(header_b64))
        signature = b64u_decode(signature_b64)
        signed = (header_b64 + "." + payload_b64).encode("ascii")
    except (ValueError, UnicodeError, AttributeError) as e:
        raise Refused("parse", "the KB-JWT: %s" % e) from None
    if not isinstance(header, dict) or header.get("alg") != JOSE_ALG[key.alg]:
        raise Refused("header_alg", "the KB-JWT says %r, the key is %s" % (
            header.get("alg") if isinstance(header, dict) else header, key.alg))
    if not witness(key.alg, key.public, signed, signature):
        raise Refused(HOLDER, "the KB-JWT signature fails under the credential's key")


def sig_structure(protected, payload):
    """RFC 9052 Sig_structure for a COSE_Sign1, external_aad empty."""
    return cbor.encode(["Signature1", protected, b"", payload])


def verify_device_signature(protected, signature, key, payload, witness):
    """A COSE_Sign1's protected alg against `key`, then its signature over the Sig_structure with
    the detached `payload`. Raises Refused; returns None when both hold."""
    try:
        headers = cbor.decode(protected)
        if not isinstance(headers, dict) or not isinstance(signature, bytes):
            raise ValueError("protected headers that are not a map, or a signature that is not bytes")
        tbs = sig_structure(protected, payload)
    except ValueError as e:
        raise Refused("parse", "the DeviceSignature: %s" % e) from None
    if headers.get(1) != COSE_ALG[key.alg]:
        raise Refused("header_alg", "the COSE alg is %r, the key is %s (%d)" % (
            headers.get(1), key.alg, COSE_ALG[key.alg]))
    if not witness(key.alg, key.public, tbs, signature):
        raise Refused(HOLDER, "the DeviceSignature fails under the credential's key")


def device_authentication_bytes(transcript, doc_type, device_namespaces_raw):
    """#6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript, DocType, DeviceNameSpacesBytes]),
    with the SessionTranscript's and DeviceNameSpacesBytes' bytes embedded as given."""
    inner = b"\x84" + cbor.encode("DeviceAuthentication") + transcript + cbor.encode(doc_type) + device_namespaces_raw
    return cbor.tag24(inner).raw


# ------------------------------------------------------------------------------------- the cases

def _sign1(item):
    if isinstance(item, cbor.Tagged) and item.tag == cbor.TAG_COSE_SIGN1:
        item = item.value
    if not (isinstance(item, list) and len(item) == 4 and isinstance(item[0], bytes) and isinstance(item[3], bytes)):
        raise ValueError("not a COSE_Sign1")
    return item


def sd_jwt_case(compact, issuer_jwk, holder_jwk, witness):
    """The SD-JWT+KB under one witness. Returns the credential's key; raises Refused."""
    try:
        parts = compact.split("~")
        if len(parts) < 2 or not parts[-1]:
            raise ValueError("no KB-JWT")
        issuer_header_b64, issuer_payload_b64, issuer_sig_b64 = parts[0].split(".")
        issuer_header = json.loads(b64u_decode(issuer_header_b64))
        issuer_sig = b64u_decode(issuer_sig_b64)
        issuer_key = key_from_jwk(issuer_jwk)
        holder_key = key_from_jwk(holder_jwk)
    except (ValueError, UnicodeError, AttributeError) as e:
        raise Refused("parse", str(e)) from None
    if not (issuer_key.alg == "ES256" and isinstance(issuer_header, dict) and issuer_header.get("alg") == "ES256"
            and _es256(issuer_key.public, (issuer_header_b64 + "." + issuer_payload_b64).encode("ascii"), issuer_sig)):
        raise Refused("issuer_signature", "the issuer-signed JWT does not verify under the issuer key")
    try:
        credential_key = key_from_jwk(json.loads(b64u_decode(issuer_payload_b64))["cnf"]["jwk"])
    except (ValueError, KeyError, TypeError) as e:
        raise Refused("credential_key", "cnf.jwk: %s" % e) from None
    key = credential_key
    check_kb_jwt(parts[-1], key, witness)
    if credential_key != holder_key:
        raise Refused("key_equality", "cnf.jwk is not holder_public_jwk")
    return credential_key


def mdoc_case(response, transcript, doc_type, issuer_jwk, holder_jwk, witness):
    """The DeviceResponse's one document under one witness. Returns the credential's key; raises Refused."""
    try:
        documents = cbor.decode(response)["documents"]
        if not (isinstance(documents, list) and len(documents) == 1):
            raise ValueError("not exactly one document")
        document = documents[0]
        if document["docType"] != doc_type:
            raise ValueError("docType %r, the probe wrote %r" % (document["docType"], doc_type))
        issuer_auth = _sign1(document["issuerSigned"]["issuerAuth"])
        device_signature = _sign1(document["deviceSigned"]["deviceAuth"]["deviceSignature"])
        if device_signature[2] is not None:
            raise ValueError("the DeviceSignature's payload is not detached")
        device_namespaces = document["deviceSigned"]["nameSpaces"]
        if not isinstance(device_namespaces, cbor.Tag24):
            raise ValueError("DeviceNameSpacesBytes is not a tag-24 item")
        issuer_headers = cbor.decode(issuer_auth[0])
        issuer_key = key_from_jwk(issuer_jwk)
        holder_key = key_from_jwk(holder_jwk)
    except (ValueError, KeyError, TypeError, IndexError) as e:
        raise Refused("parse", str(e)) from None
    if not (issuer_key.alg == "ES256" and isinstance(issuer_headers, dict) and issuer_headers.get(1) == -7
            and isinstance(issuer_auth[2], bytes)
            and _es256(issuer_key.public, sig_structure(issuer_auth[0], issuer_auth[2]), issuer_auth[3])):
        raise Refused("issuer_signature", "IssuerAuth does not verify under the issuer key")
    try:
        mso_bytes = cbor.decode(issuer_auth[2])
        if not isinstance(mso_bytes, cbor.Tag24):
            raise ValueError("the IssuerAuth payload is not MobileSecurityObjectBytes")
        mso = cbor.decode(mso_bytes.inner)
        if mso["docType"] != doc_type:
            raise ValueError("the MSO's docType differs")
        credential_key = key_from_cose(mso["deviceKeyInfo"]["deviceKey"])
    except (ValueError, KeyError, TypeError) as e:
        raise Refused("credential_key", "deviceKeyInfo.deviceKey: %s" % e) from None
    key = credential_key
    verify_device_signature(device_signature[0], device_signature[3], key,
                            device_authentication_bytes(transcript, doc_type, device_namespaces.raw), witness)
    if credential_key != holder_key:
        raise Refused("key_equality", "deviceKeyInfo.deviceKey is not holder_public_jwk")
    return credential_key


# ------------------------------------------------------------------------------------- the controls

def flip(data, index):
    """`data` with one bit of the byte at `index` flipped."""
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


def flip_kb_jwt_signature(compact):
    head, kb = compact.rsplit("~", 1)
    h, p, s = kb.split(".")
    return head + "~" + ".".join((h, p, b64u_encode(flip(b64u_decode(s), 10))))


def flip_kb_jwt_payload(compact):
    """One byte flipped inside the nonce's string content, the payload still JSON."""
    head, kb = compact.rsplit("~", 1)
    h, p, s = kb.split(".")
    payload = b64u_decode(p)
    at = payload.index(b'"nonce":"') + len(b'"nonce":"')
    return head + "~" + ".".join((h, b64u_encode(flip(payload, at)), s))


def flip_device_signature(response):
    document = cbor.decode(response)["documents"][0]
    signature = _sign1(document["deviceSigned"]["deviceAuth"]["deviceSignature"])[3]
    if response.count(signature) != 1:
        raise ValueError("the DeviceSignature's bytes are not unique in the response")
    return flip(response, response.index(signature) + 10)


def flip_transcript(transcript):
    """The last byte, inside the transcript's byte string content."""
    return flip(transcript, len(transcript) - 1)


def flip_issuer_jwt_signature(compact):
    """One byte of the issuer-signed JWT's signature flipped; the KB-JWT untouched."""
    issuer_jwt, rest = compact.split("~", 1)
    h, p, s = issuer_jwt.split(".")
    return ".".join((h, p, b64u_encode(flip(b64u_decode(s), 10)))) + "~" + rest


def flip_issuer_auth_signature(response):
    """One byte of the IssuerAuth signature flipped inside the response; the DeviceSignature untouched."""
    document = cbor.decode(response)["documents"][0]
    signature = _sign1(document["issuerSigned"]["issuerAuth"])[3]
    if response.count(signature) != 1:
        raise ValueError("the IssuerAuth signature's bytes are not unique in the response")
    return flip(response, response.index(signature) + 10)


def case_input(row, fmt, case):
    """The bytes a case verifies, made from its row."""
    compact = row["sd_jwt_kb"]
    response = b64u_decode(row["device_response"])
    transcript = b64u_decode(row["session_transcript"])
    if case == "signature_byte_flipped":
        if fmt == "sd_jwt":
            compact = flip_kb_jwt_signature(compact)
        else:
            response = flip_device_signature(response)
    elif case == "payload_byte_flipped":
        compact = flip_kb_jwt_payload(compact)
    elif case == "session_transcript_byte_flipped":
        transcript = flip_transcript(transcript)
    elif case == "issuer_signature_byte_flipped":
        if fmt == "sd_jwt":
            compact = flip_issuer_jwt_signature(compact)
        else:
            response = flip_issuer_auth_signature(response)
    return compact, response, transcript


def run_case(row, fmt, case, witness_name):
    """'accept', 'refuse:<reason>' or 'error:<what>', and the credential's key when it was read."""
    witness = WITNESS_FUNCTIONS[witness_name]
    try:
        compact, response, transcript = case_input(row, fmt, case)
        if fmt == "sd_jwt":
            key = sd_jwt_case(compact, row["sd_jwt_issuer_jwk"], row["holder_public_jwk"], witness)
        else:
            key = mdoc_case(response, transcript, row["doc_type"], row["mdoc_issuer_jwk"],
                            row["holder_public_jwk"], witness)
        return "accept", key, ""
    except Refused as r:
        return "refuse:" + r.reason, None, r.detail
    except WitnessError as e:
        return "error:witness", None, str(e)
    except (ValueError, KeyError, TypeError, IndexError) as e:
        return "error:unreadable", None, "%s: %s" % (type(e).__name__, e)


def why(row, fmt):
    """When a witness refuses a signature Multipaz made and verified: what differs, if it can tell."""
    verdict = row.get("multipaz_kb_jwt_verdict" if fmt == "sd_jwt" else "multipaz_device_signature_verdict")
    notes = ["Multipaz's own verdict on the same bytes: %s" % json.dumps(verdict, sort_keys=True)]
    try:
        if fmt == "sd_jwt":
            signature = b64u_decode(row["sd_jwt_kb"].rsplit("~", 1)[1].split(".")[2])
        else:
            document = cbor.decode(b64u_decode(row["device_response"]))["documents"][0]
            signature = _sign1(document["deviceSigned"]["deviceAuth"]["deviceSignature"])[3]
        if row["alg"] == "ML-DSA-65" and len(signature) != MLDSA65_SIGNATURE_BYTES:
            notes.append("the signature is %d bytes, an ML-DSA-65 signature %d" % (len(signature), MLDSA65_SIGNATURE_BYTES))
        else:
            notes.append("the signature is %d bytes, as the algorithm's; the message bytes, a context "
                         "string or a pre-hash variant may differ, which this verifier cannot tell apart"
                         % len(signature))
    except (ValueError, KeyError, TypeError, IndexError) as e:
        notes.append("the signature could not be read: %s" % e)
    return notes


def main(argv):
    if len(argv) != 2:
        print("usage: verify_probe.py <probe.json>", file=sys.stderr)
        return 2
    rows = {}
    unreadable = ""
    try:
        with open(argv[1], "rb") as f:
            doc = json.loads(f.read())
        listed = doc["rows"]
        if not isinstance(listed, list):
            raise ValueError("rows is not a list")
        for row in listed:
            k = (row["alg"], row["kind"])
            if k in rows:
                raise ValueError("row %s %s appears twice" % k)
            rows[k] = row
    except (OSError, ValueError, KeyError, TypeError) as e:
        unreadable = "%s: %s" % (type(e).__name__, e)
        rows = {}
    if unreadable:
        print("UNREADABLE %s (%s): every case below is missing" % (argv[1], unreadable))
    print("multipaz   %s" % (doc.get("multipaz") if not unreadable and isinstance(doc, dict) else "-"))

    ok = fail = present = 0
    for alg in ALGS:
        for kind in ("genuine", "mismatch"):
            row = rows.get((alg, kind))
            if row is None:
                continue
            for fmt, label in (("sd_jwt", "multipaz_kb_jwt_verdict"), ("mdoc", "multipaz_device_signature_verdict")):
                v = row.get(label)
                print("multipaz   %-9s %-8s %-6s its own verdict on its signature under the credential's key: %s"
                      % (alg, kind, fmt, json.dumps(v, sort_keys=True)))
        for fmt, case, kind, expected in CASES:
            row = rows.get((alg, kind))
            if row is None:
                for w in WITNESSES[alg]:
                    print("FAIL  %-9s %-6s %-32s witness=%-12s MISSING (no %s row)" % (alg, fmt, case, w, kind))
                    fail += 1
                continue
            present += 1
            verdicts = {}
            for w in WITNESSES[alg]:
                verdict, key, detail = run_case(row, fmt, case, w)
                verdicts[w] = verdict
                good = verdict == expected
                print("%s  %-9s %-6s %-32s witness=%-12s verdict=%-24s expected=%s%s" % (
                    "ok  " if good else "FAIL", alg, fmt, case, w, verdict, expected,
                    ("  (%s)" % detail) if (detail and not good) else ""))
                if good:
                    ok += 1
                else:
                    fail += 1
                if key is not None and case == "genuine":
                    print("      key  %-9s %-6s from the credential: %s" % (alg, fmt, key.form))
                if case == "genuine" and verdict.startswith("refuse:" + HOLDER):
                    for note in why(row, fmt):
                        print("      why  %s" % note)
            if len(set(verdicts.values())) > 1:
                print("FAIL  %-9s %-6s %-32s the witnesses disagree: %s" % (
                    alg, fmt, case, ", ".join("%s=%s" % kv for kv in sorted(verdicts.items()))))
                fail += 1
    print("totals     cases present %d of %d; verdicts ok %d of %d, fail %d" % (
        present, EXPECTED_CASES, ok, EXPECTED_VERDICTS, fail))
    passed = fail == 0 and present == EXPECTED_CASES and ok == EXPECTED_VERDICTS
    print("RESULT: %s" % ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
