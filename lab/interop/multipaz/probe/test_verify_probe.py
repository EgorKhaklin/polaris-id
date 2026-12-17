# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""verify_probe.py takes the algorithm from the key, never from the header.

Fixtures are made here with liboqs (ML-DSA-65) and `cryptography` (ES256), no Multipaz output:
a valid signature under one algorithm's key, with a header that names the other algorithm, must be
refused at the header check by every witness for the key's algorithm. A correctly labelled
signature made the same way must be accepted, so a refusal is the header check's and not the
fixture's. The unlock_attempts check is tested the same way, on records made here, and the
hand-written totals are held to CASES and WITNESSES.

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


MESSAGE = b"polaris-probe-unlock-attempt-message"
DOC_TYPE = "org.iso.18013.5.1.mDL"
ML_WITNESSES = vp.WITNESSES["ML-DSA-65"]
REFUSED_ATTEMPTS = [n for n, _, _ in vp.UNLOCK_REFUSALS]


def jwk_of(key):
    return {"kty": "AKP", "alg": "ML-DSA-65", "pub": vp.b64u_encode(key.public)}


def attempts_record(holder_named, twin_named, holder_signer, twin_signer):
    """The record Probe.kt writes (made here with liboqs): the keys it names for the holder's four
    attempts and the twin's three, and who signed the right-passphrase and twin_user_auth_only attempts."""
    def attempt(name, alias, key, signature=None, cls=None, msg=None):
        return {"name": name, "alias": alias, "message": vp.b64u_encode(MESSAGE), "public_jwk": jwk_of(key),
                "signed": signature is not None,
                "signature": None if signature is None else vp.b64u_encode(signature),
                "exception_class": cls, "exception_message": msg}

    attempts = [
        attempt(name, "alias-twin" if name in vp.TWIN_ATTEMPTS else "alias-holder",
                twin_named if name in vp.TWIN_ATTEMPTS else holder_named, None, cls, msg)
        for name, cls, msg in vp.UNLOCK_REFUSALS
    ]
    attempts.append(attempt("right_passphrase", "alias-holder", holder_named, holder_signer(MESSAGE)))
    attempts.append(attempt("twin_user_auth_only", "alias-twin", twin_named, twin_signer(MESSAGE)))
    return {"message": vp.b64u_encode(MESSAGE), "holder_alias": "alias-holder", "attempts": attempts}


class UnlockAttemptTests(unittest.TestCase):
    """The unlock_attempts check, on records made here (liboqs signatures, no Multipaz output).

    The refusals are judged by their recorded reason, and a record that shows a refused attempt
    signing (the data controls) must be refused by the check for that reason."""

    def setUp(self):
        self.holder, _, self.holder_sign = mldsa_key_and_signer()
        self.twin, _, self.twin_sign = mldsa_key_and_signer()
        self.record = attempts_record(self.holder, self.twin, self.holder_sign, self.twin_sign)

    def by_name(self, name):
        return next(a for a in self.record["attempts"] if a["name"] == name)

    def check(self, witness):
        return vp.unlock_case(self.record, self.holder, vp.WITNESS_FUNCTIONS[witness])

    def assert_refused(self, reason):
        for witness in ML_WITNESSES:
            with self.subTest(witness=witness):
                with self.assertRaises(vp.Refused) as refused:
                    self.check(witness)
                self.assertEqual(refused.exception.reason, reason)

    def test_positive_control_the_recorded_attempts_are_accepted(self):
        self.assertEqual(len(self.record["attempts"]), 7)
        for witness in ML_WITNESSES:
            with self.subTest(witness=witness):
                self.assertEqual(self.check(witness), self.holder)

    def test_data_control_every_refused_attempt_recorded_as_signing_is_refused(self):
        """Including twin_no_unlock_data and twin_user_auth_false."""
        for name in REFUSED_ATTEMPTS:
            with self.subTest(attempt=name):
                self.setUp()
                a = self.by_name(name)
                sign = self.twin_sign if name in vp.TWIN_ATTEMPTS else self.holder_sign
                a["signed"], a["signature"] = True, vp.b64u_encode(sign(MESSAGE))
                a["exception_class"] = a["exception_message"] = None
                self.assert_refused("unlock_refusal")

    def test_a_refusal_for_another_reason_is_refused(self):
        """An unknown alias, or another lock's message, is not the refusal the call path reaches."""
        for name, cls, msg in (
            ("no_unlock_data", "IllegalArgumentException", "No key with given alias"),
            ("no_unlock_data", "KeyLockedException", "No passphrase provided"),
            ("wrong_passphrase", "KeyLockedException", "No passphrase provided"),
            ("wrong_passphrase", "IllegalArgumentException", "No key with given alias"),
            ("user_authenticated_no_passphrase", "KeyLockedException", "User authentication required"),
            ("twin_no_unlock_data", "KeyLockedException", "User authentication required"),
            ("twin_no_unlock_data", "KeyLockedException",
             "Key is locked and PromptModel is not available to unlock interactively"),
            ("twin_user_auth_false", "KeyLockedException", "No passphrase provided"),
            ("twin_user_auth_false", "KeyLockedException",
             "Key is locked and PromptModel is not available to unlock interactively"),
        ):
            with self.subTest(attempt=name, reason=msg):
                self.setUp()
                a = self.by_name(name)
                a["exception_class"], a["exception_message"] = cls, msg
                self.assert_refused("unlock_refusal")

    def test_right_passphrase_signature_must_verify_under_every_witness(self):
        a = self.by_name("right_passphrase")
        a["signature"] = vp.b64u_encode(vp.flip(vp.b64u_decode(a["signature"]), 10))
        self.assert_refused("unlock_signature")

    def test_right_passphrase_recorded_as_refused_is_refused(self):
        a = self.by_name("right_passphrase")
        a.update(signed=False, signature=None, exception_class="KeyLockedException",
                 exception_message="No passphrase provided")
        self.assert_refused("unlock_signature")

    def test_the_twin_signature_must_verify_under_the_twin_key(self):
        self.by_name("twin_user_auth_only")["signature"] = vp.b64u_encode(self.holder_sign(MESSAGE))
        self.assert_refused("unlock_signature")

    def test_attempts_must_share_one_message_and_the_aliases(self):
        for label, name, edit in (
            ("message", "wrong_passphrase", lambda a: a.update(message=vp.b64u_encode(MESSAGE + b"x"))),
            ("holder alias", "wrong_passphrase", lambda a: a.update(alias="alias-other")),
            ("twin alias is the holder's", "twin_user_auth_false", lambda a: a.update(alias="alias-holder")),
            ("twin alias differs between twin attempts", "twin_no_unlock_data", lambda a: a.update(alias="alias-x")),
        ):
            with self.subTest(differs=label):
                self.setUp()
                edit(self.by_name(name))
                self.assert_refused("parse")

    def test_a_missing_attempt_is_refused(self):
        """Each of the seven, twin_no_unlock_data and twin_user_auth_false included."""
        for name in REFUSED_ATTEMPTS + list(vp.UNLOCK_SIGNATURES):
            with self.subTest(missing=name):
                self.setUp()
                self.record["attempts"].remove(self.by_name(name))
                self.assert_refused("parse")

    def test_the_key_a_record_names_is_judged_against_the_credential_key(self):
        """A holder attempt that names another key, or a twin attempt that names the credential's, is unlock_key."""
        for name, key_name in (("wrong_passphrase", "twin"), ("right_passphrase", "twin"),
                               ("twin_no_unlock_data", "holder"), ("twin_user_auth_only", "holder")):
            with self.subTest(attempt=name):
                self.setUp()
                self.by_name(name)["public_jwk"] = jwk_of(getattr(self, key_name))
                self.assert_refused("unlock_key" if name in ("wrong_passphrase", "right_passphrase") else "parse")

    def test_a_twin_that_is_the_credentials_key_is_refused(self):
        for name in vp.TWIN_ATTEMPTS:
            self.by_name(name)["public_jwk"] = jwk_of(self.holder)
        self.assert_refused("unlock_key")


def credential_row(holder, holder_sign, record, holder_key_named):
    """A passphrase row as Probe.kt writes it, made here: an SD-JWT and an mdoc DeviceResponse issued
    under an ephemeral ES256 key to `holder`, with the holder's signatures; `holder_key_named` is what
    the row's own holder_public_jwk says."""
    issuer, _, issuer_sign = es256_key_and_signer()
    issuer_jwk = {"kty": "EC", "crv": "P-256", "x": vp.b64u_encode(issuer.public[1:33]),
                  "y": vp.b64u_encode(issuer.public[33:])}

    def b64_json(o):
        return vp.b64u_encode(json.dumps(o).encode())

    head, payload = b64_json({"alg": "ES256"}), b64_json({"cnf": {"jwk": jwk_of(holder)}})
    issuer_jwt = head + "." + payload + "." + vp.b64u_encode(issuer_sign((head + "." + payload).encode("ascii")))
    sd_jwt_kb = issuer_jwt + "~" + kb_jwt("ML-DSA-65", holder_sign)

    cbor = vp.cbor
    mso = {"docType": DOC_TYPE, "deviceKeyInfo": {"deviceKey": {1: 7, 3: -49, -1: holder.public}}}
    mso_bytes = cbor.tag24(cbor.encode(mso)).raw
    protected = cbor.encode({1: -7})
    issuer_auth = [protected, {}, mso_bytes, issuer_sign(vp.sig_structure(protected, mso_bytes))]
    namespaces = cbor.tag24(cbor.encode({}))
    transcript = cbor.encode([None, None, b"t" * 16])
    device_protected = cbor.encode({1: -49})
    to_sign = vp.device_authentication_bytes(transcript, DOC_TYPE, namespaces.raw)
    device_signature = [device_protected, {}, None, holder_sign(vp.sig_structure(device_protected, to_sign))]
    response = cbor.encode({"documents": [{
        "docType": DOC_TYPE,
        "issuerSigned": {"issuerAuth": issuer_auth},
        "deviceSigned": {"nameSpaces": namespaces, "deviceAuth": {"deviceSignature": device_signature}},
    }]})
    return {"alg": "ML-DSA-65", "kind": "passphrase", "holder_public_jwk": jwk_of(holder_key_named),
            "sd_jwt_issuer_jwk": issuer_jwk, "sd_jwt_kb": sd_jwt_kb, "mdoc_issuer_jwk": issuer_jwk,
            "device_response": vp.b64u_encode(response), "session_transcript": vp.b64u_encode(transcript),
            "doc_type": DOC_TYPE, "unlock_attempts": record}


class CredentialKeyTests(unittest.TestCase):
    """The passphrase row's three cases through run_case, as the verifier runs them: the key the
    unlock check verifies under is the one the issuer-signed credential binds."""

    CASES = (("sd_jwt", "passphrase_sd_jwt"), ("mdoc", "passphrase_mdoc"), ("secure_area", vp.UNLOCK))

    def setUp(self):
        self.holder, _, self.holder_sign = mldsa_key_and_signer()
        self.twin, _, self.twin_sign = mldsa_key_and_signer()

    def verdicts(self, row, witness):
        return {case: vp.run_case(row, fmt, case, witness)[0] for fmt, case in self.CASES}

    def test_positive_control_a_consistent_row_is_accepted(self):
        record = attempts_record(self.holder, self.twin, self.holder_sign, self.twin_sign)
        row = credential_row(self.holder, self.holder_sign, record, self.holder)
        for witness in ML_WITNESSES:
            with self.subTest(witness=witness):
                self.assertEqual(self.verdicts(row, witness),
                                 {"passphrase_sd_jwt": "accept", "passphrase_mdoc": "accept", vp.UNLOCK: "accept"})

    def test_d3_the_probes_record_swapped_to_the_twins_keys_is_refused(self):
        """The record names the twin's key as the holder's and the holder's as the twin's, and the
        twin's signature stands as right_passphrase's. The credential still binds the holder's key."""
        record = attempts_record(self.twin, self.holder, self.twin_sign, self.holder_sign)
        row = credential_row(self.holder, self.holder_sign, record, self.twin)
        for witness in ML_WITNESSES:
            with self.subTest(witness=witness):
                self.assertEqual(self.verdicts(row, witness), {
                    "passphrase_sd_jwt": "refuse:key_equality", "passphrase_mdoc": "refuse:key_equality",
                    vp.UNLOCK: "refuse:unlock_key"})

    def test_the_sd_jwt_and_the_mdoc_must_bind_one_key(self):
        record = attempts_record(self.holder, self.twin, self.holder_sign, self.twin_sign)
        row = credential_row(self.holder, self.holder_sign, record, self.holder)
        other = credential_row(self.twin, self.twin_sign, record, self.twin)
        row["device_response"], row["mdoc_issuer_jwk"] = other["device_response"], other["mdoc_issuer_jwk"]
        for witness in ML_WITNESSES:
            with self.subTest(witness=witness):
                self.assertEqual(vp.run_case(row, "secure_area", vp.UNLOCK, witness)[0], "refuse:unlock_key")


class CountsTests(unittest.TestCase):
    """The hand-written totals agree with CASES and WITNESSES, so removing a case from either fails."""

    def test_expected_counts_match_the_cases_and_witnesses(self):
        self.assertEqual(vp.EXPECTED_CASES, len(vp.CASES))
        self.assertEqual(vp.EXPECTED_VERDICTS, sum(len(vp.WITNESSES[case[0]]) for case in vp.CASES))

    def test_the_passphrase_row_is_ml_dsa_65_only(self):
        passphrase = [c for c in vp.CASES if c[3] == "passphrase"]
        self.assertEqual(sorted(c[2] for c in passphrase), ["passphrase_mdoc", "passphrase_sd_jwt", vp.UNLOCK])
        self.assertEqual({c[0] for c in passphrase}, {"ML-DSA-65"})


if __name__ == "__main__":
    unittest.main()
