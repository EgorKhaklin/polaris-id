# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""verify_probe.py takes the algorithm from the key, never from the header.

Fixtures are made here with liboqs (ML-DSA-65) and `cryptography` (ES256), no Multipaz output:
a valid signature under one algorithm's key, with a header that names the other algorithm, must be
refused at the header check by every witness for the key's algorithm. A correctly labelled
signature made the same way must be accepted, so a refusal is the header check's and not the
fixture's.

    OQS_INSTALL_PATH=/abs/path/to/liboqs python -m unittest test_verify_probe
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_probe as vp  # noqa: E402

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402

PAYLOAD = b"DeviceAuthenticationBytes stand-in"


def _oqs():
    path = os.environ.get("OQS_INSTALL_PATH", "")
    if not (os.path.isabs(path) and os.path.isdir(path)):
        raise AssertionError("set OQS_INSTALL_PATH to an absolute path to an installed liboqs")
    import oqs  # noqa: PLC0415
    return oqs


def mldsa_key_and_signer():
    """An ML-DSA-65 key made by liboqs, as the probe's verifier reads it, and a signer."""
    oqs = _oqs()
    signer = oqs.Signature("ML-DSA-65")
    public = signer.generate_keypair()
    jwk = {"kty": "AKP", "alg": "ML-DSA-65", "pub": vp.b64u_encode(public)}
    return vp.key_from_jwk(jwk), vp.key_from_cose({1: 7, 3: -49, -1: public}), signer.sign


def es256_key_and_signer():
    """A P-256 key made by `cryptography`, and a signer writing raw r||s."""
    private = ec.generate_private_key(ec.SECP256R1())
    n = private.public_key().public_numbers()
    x, y = n.x.to_bytes(32, "big"), n.y.to_bytes(32, "big")
    jwk = {"kty": "EC", "crv": "P-256", "x": vp.b64u_encode(x), "y": vp.b64u_encode(y)}

    def sign(message):
        r, s = decode_dss_signature(private.sign(message, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    return vp.key_from_jwk(jwk), vp.key_from_cose({1: 2, -1: 1, -2: x, -3: y}), sign


KEYS = {"ML-DSA-65": mldsa_key_and_signer, "ES256": es256_key_and_signer}
OTHER = {"ML-DSA-65": "ES256", "ES256": "ML-DSA-65"}
CASES = [(alg, w) for alg in ("ML-DSA-65", "ES256") for w in vp.WITNESSES[alg]]


def kb_jwt(header_alg, sign):
    header = vp.b64u_encode(json.dumps({"alg": header_alg, "typ": "kb+jwt"}).encode())
    payload = vp.b64u_encode(json.dumps({"nonce": "n", "aud": "a", "iat": 1}).encode())
    signed = header + "." + payload
    return signed + "." + vp.b64u_encode(sign(signed.encode("ascii")))


def cose_sign1(cose_alg, sign):
    protected = vp.cbor.encode({1: cose_alg})
    return protected, sign(vp.sig_structure(protected, PAYLOAD))


class HeaderAlgorithmTests(unittest.TestCase):
    """Each check over every (algorithm, witness) pair in CASES, one subTest each."""

    def test_kb_jwt_labelled_with_the_other_algorithm_is_refused(self):
        for alg, witness in CASES:
            with self.subTest(alg=alg, witness=witness):
                jwk_key, _, sign = KEYS[alg]()
                with self.assertRaises(vp.Refused) as refused:
                    vp.check_kb_jwt(kb_jwt(vp.JOSE_ALG[OTHER[alg]], sign), jwk_key, vp.WITNESS_FUNCTIONS[witness])
                self.assertEqual(refused.exception.reason, "header_alg")

    def test_cose_sign1_labelled_with_the_other_algorithm_is_refused(self):
        for alg, witness in CASES:
            with self.subTest(alg=alg, witness=witness):
                _, cose_key, sign = KEYS[alg]()
                protected, signature = cose_sign1(vp.COSE_ALG[OTHER[alg]], sign)
                with self.assertRaises(vp.Refused) as refused:
                    vp.verify_device_signature(protected, signature, cose_key, PAYLOAD,
                                               vp.WITNESS_FUNCTIONS[witness])
                self.assertEqual(refused.exception.reason, "header_alg")

    def test_positive_control_correct_labels_are_accepted(self):
        for alg, witness in CASES:
            with self.subTest(alg=alg, witness=witness):
                jwk_key, cose_key, sign = KEYS[alg]()
                vp.check_kb_jwt(kb_jwt(vp.JOSE_ALG[alg], sign), jwk_key, vp.WITNESS_FUNCTIONS[witness])
                protected, signature = cose_sign1(vp.COSE_ALG[alg], sign)
                vp.verify_device_signature(protected, signature, cose_key, PAYLOAD, vp.WITNESS_FUNCTIONS[witness])

    def test_every_witness_is_exercised(self):
        """The pairs above are the three witnesses, so a witness dropped from WITNESSES fails here."""
        self.assertEqual(sorted(CASES), sorted([("ES256", "cryptography"), ("ML-DSA-65", "liboqs"),
                                                ("ML-DSA-65", "openssl")]))


if __name__ == "__main__":
    unittest.main()
