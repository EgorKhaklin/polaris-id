# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_sdk.py -- the polaris-verify Python SDK (P3.5).

Offline authenticity is exercised against the published vectors under real
ML-DSA-65 (cryptography); the presentation decision logic is exercised with an
injected online status (no server); and the conformance runner is driven against
the bundled SDK. Skips where cryptography lacks ML-DSA-65."""
import gc
import io
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
sys.path.insert(0, _HERE)

import polaris_verify as pv

# The `oqs` stubs below run `git clone`, as liboqs-python's import does, against a stub git on
# PATH; a hook's GIT_* (the pre-commit index above all) would still reach any git a test starts,
# so it is dropped for the module and restored after.
_HOOK_GIT_ENV = {}

# Every file a test opens is closed. A file left open warns from its finalizer, where an error
# cannot fail the test that leaked it, so for this module the unclosed-file warning is an error,
# the hook records each one an io object raises (anything else goes to the previous hook), and
# the module fails at its end, naming each file.
_UNCLOSED_FILES = []
_PREVIOUS_UNRAISABLEHOOK = []


def _record_unclosed_file(unraisable):
    if isinstance(unraisable.exc_value, ResourceWarning) and isinstance(unraisable.object, io.IOBase):
        _UNCLOSED_FILES.append(str(unraisable.exc_value))
    else:
        _PREVIOUS_UNRAISABLEHOOK[0](unraisable)


def setUpModule():
    _HOOK_GIT_ENV.update({k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")})
    _PREVIOUS_UNRAISABLEHOOK[:] = [sys.unraisablehook]
    sys.unraisablehook = _record_unclosed_file
    warnings.filterwarnings("error", message="unclosed file ", category=ResourceWarning)


def tearDownModule():
    os.environ.update(_HOOK_GIT_ENV)
    gc.collect()  # a file held only by a reference cycle is finalized here, still under the hook
    sys.unraisablehook = _PREVIOUS_UNRAISABLEHOOK[0]
    if _UNCLOSED_FILES:
        raise AssertionError("%d file(s) opened and never closed: %s"
                             % (len(_UNCLOSED_FILES), "; ".join(_UNCLOSED_FILES)))


def _mldsa_available():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return hasattr(mldsa, "MLDSA65PublicKey")
    except Exception:
        return False


class IdTokenAudienceAndNonceTests(unittest.TestCase):
    """aud and nonce are compared as the TypeScript SDK's `===` compares them. Until 2026-10-15
    `==` let a token signed with "aud": true match audience 1, and nonce 1.0 match 1."""

    @classmethod
    def setUpClass(cls):
        if not _mldsa_available():
            raise unittest.SkipTest("cryptography lacks ML-DSA-65")
        from cryptography.hazmat.primitives.asymmetric import mldsa
        cls.sk = mldsa.MLDSA65PrivateKey.generate()

    def token(self, **over):
        import hashlib
        body = {"format": "polaris-id-token/1", "iss": "https://issuer.example", "sub": "ab" * 32,
                "aud": "rp-1", "nonce": "n-1", "context_id": 1, "disclosure_level": 1,
                "acr": "urn:polaris:acr:1", "enrollment": None, "auth_time": "2026-05-01T00:00:00Z",
                "iat": "2026-05-01T00:00:00Z", "exp": "2026-05-01T01:00:00Z", "algorithm": "ML-DSA-65"}
        body.update(over)
        digest = hashlib.sha3_256(pv._canonical(body, pv._ARTIFACT_KEYS["polaris-id-token/1"])).digest()
        body["signature_hex"] = self.sk.sign(digest).hex()
        body["public_key_hex"] = self.sk.public_key().public_bytes_raw().hex()
        return body

    def test_the_same_text_matches(self):
        v = pv.verify_id_token(self.token(), audience="rp-1", nonce="n-1", now="2026-05-01T00:00:30Z")
        self.assertTrue(v.authentic, v.note)
        self.assertEqual((v.audience_matches, v.nonce_matches), (True, True))

    def test_another_kind_of_value_matches_nothing(self):
        for label, signed, expected in (("true against 1", True, 1), ("1.0 against 1", 1.0, 1),
                                        ("\"1\" against 1", "1", 1)):
            with self.subTest(label):
                v = pv.verify_id_token(self.token(aud=signed, nonce=signed), audience=expected,
                                       nonce=expected, now="2026-05-01T00:00:30Z")
                self.assertTrue(v.authentic, v.note)
                self.assertEqual((v.audience_matches, v.nonce_matches), (False, False))


def _vector(name):
    with open(os.path.join(_ROOT, "vectors", name)) as f:
        return json.load(f)


def _testdata(name):
    with open(os.path.join(_ROOT, "sdk", "testdata", name)) as f:
        return json.load(f)


def _falcon_available():
    try:
        return "Falcon-padded-1024" in pv._import_oqs().get_enabled_sig_mechanisms()
    except Exception:
        return False


def _liboqs_available():
    try:
        pv._import_oqs()
        return True
    except Exception:
        return False


def _conformance_vector(name):
    with open(os.path.join(_ROOT, "conformance", "vectors", name)) as f:
        return json.load(f)


class _OqsKey:
    """A fresh ML-DSA-65 key, made and used through liboqs. The SDK checks a signature with each
    witness it has, so what is signed here is also checked by cryptography's implementation."""

    def __init__(self):
        self._signer = pv._import_oqs().Signature("ML-DSA-65")
        self.pk = self._signer.generate_keypair().hex()

    def sign_digest(self, digest):
        return self._signer.sign(digest).hex()

    def sign(self, obj, keys=None):
        """A copy of `obj` under this key, its signature over `keys` (when None, the keys its format lists)."""
        import hashlib
        o = dict(obj, algorithm="ML-DSA-65", public_key_hex=self.pk)
        o.pop("signature_hex", None)
        statement = pv._canonical(o, keys or pv._ARTIFACT_KEYS[o["format"]])
        o["signature_hex"] = self.sign_digest(hashlib.sha3_256(statement).digest())
        return o


@unittest.skipUnless(_falcon_available(), "liboqs with Falcon is needed to witness the FN-DSA family")
class FnDsaFamilyTests(unittest.TestCase):
    """The FN-DSA family (FIPS 206, in development), verification only, on the published vectors that
    @noble/post-quantum cross-checked when they were made (conformance/make_fndsa_vectors.py)."""

    def test_a_genuine_falcon_padded_1024_pack_is_authentic(self):
        v = pv.verify_authenticity(_conformance_vector("pack-fndsa1024-valid.json"))
        self.assertTrue(v.authentic)

    def test_a_flipped_byte_is_not(self):
        self.assertFalse(pv.verify_authenticity(_conformance_vector("pack-fndsa1024-tampered.json")).authentic)

    def test_category_1_is_below_the_floor_even_when_genuine(self):
        self.assertFalse(pv.verify_authenticity(_conformance_vector("pack-fndsa512-unaccepted.json")).authentic)

    def test_falcon_bytes_claiming_ml_dsa_are_not_authentic(self):
        pack = dict(_conformance_vector("pack-fndsa1024-valid.json"), algorithm="ML-DSA-65")
        self.assertFalse(pv.verify_authenticity(pack).authentic)


@unittest.skipUnless(_mldsa_available(), "cryptography lacks ML-DSA-65 (needs cryptography>=48 / OpenSSL 3.5)")
class AuthenticityTests(unittest.TestCase):
    def test_valid_is_authentic(self):
        self.assertTrue(pv.verify_authenticity(_vector("ml-dsa-65-valid.json")).authentic)

    def test_tampered_and_wrong_key_are_not_authentic(self):
        for n in ("ml-dsa-65-tampered-signature.json", "ml-dsa-65-tampered-token.json", "ml-dsa-65-wrong-key.json"):
            self.assertFalse(pv.verify_authenticity(_vector(n)).authentic, n)

    def test_placeholder_is_not_authenticatable(self):
        v = pv.verify_authenticity(_vector("placeholder.json"))
        self.assertFalse(v.authentic)

    def test_anchor_trust(self):
        valid = _vector("ml-dsa-65-valid.json")
        self.assertIsNone(pv.verify_authenticity(valid).issuer_trusted)
        self.assertTrue(pv.verify_authenticity(valid, anchors=[valid["public_key_hex"]]).issuer_trusted)
        self.assertFalse(pv.verify_authenticity(valid, anchors=["00"]).issuer_trusted)

    def test_a_hex_field_holds_hex_digits_and_nothing_else(self):
        # bytes.fromhex skips a space between bytes, so a genuine signature spelled that way
        # verified here and was refused by the TypeScript SDK and by nothing else; the decoder
        # now refuses it, as it always refused a character that is not hex.
        good = _vector("ml-dsa-65-valid.json")
        self.assertTrue(pv.verify_authenticity(good).authentic)
        sig, pk = good["signature_hex"], good["public_key_hex"]
        for field, value in (("signature_hex", sig[:2] + " " + sig[2:]),
                             ("public_key_hex", pk[:2] + "\n" + pk[2:]),
                             ("signature_hex", sig[:-1] + "g")):
            v = pv.verify_authenticity(dict(good, **{field: value}))
            self.assertFalse(v.authentic, "%s=%r" % (field, value[:8]))
            self.assertIn("not valid hex", v.note or "")


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class PresentationDecisionTests(unittest.TestCase):
    def _verifier(self, status=None, anchors=None):
        v = pv.PolarisVerifier(issuer_url=("http://x" if status is not None else None), anchors=anchors)
        if status is not None:
            v._online_status = lambda cred: status
        return v

    def _pres(self):
        return {"credential": _vector("ml-dsa-65-valid.json")}

    def test_offline_is_provisional(self):
        self.assertEqual(self._verifier().verify_presentation(self._pres()).decision, "provisional")

    def test_active_is_accept(self):
        v = self._verifier(status={"currently_authoritative": True, "status": "ACTIVE"})
        self.assertEqual(v.verify_presentation(self._pres()).decision, "accept")

    def test_only_the_json_boolean_true_is_currently_authoritative(self):
        """2026-10-01: bool() read {} as false and the string "false" as true, and the TypeScript
        SDK read {} as true. Only true is authoritative, in both."""
        for answer, decision in ((True, "accept"), ({}, "reject"), ("true", "reject"), ("false", "reject"), (1, "reject")):
            with self.subTest(answer=answer):
                v = self._verifier(status={"currently_authoritative": answer, "status": "ACTIVE"})
                self.assertEqual(v.verify_presentation(self._pres()).decision, decision)

    def test_revoked_is_reject_but_authentic(self):
        v = self._verifier(status={"currently_authoritative": False, "status": "REVOKED"})
        out = v.verify_presentation(self._pres())
        self.assertEqual(out.decision, "reject")
        self.assertTrue(out.authentic)

    def test_untrusted_issuer_is_reject(self):
        v = self._verifier(status={"currently_authoritative": True}, anchors=["00"])
        self.assertEqual(v.verify_presentation(self._pres()).decision, "reject")

    def test_tampered_is_reject(self):
        out = self._verifier(status={"currently_authoritative": True}).verify_presentation(
            {"credential": _vector("ml-dsa-65-tampered-signature.json")})
        self.assertEqual(out.decision, "reject")
        self.assertFalse(out.authentic)


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class ConformanceRunnerTest(unittest.TestCase):
    def test_bundled_sdk_passes_the_conformance_suite(self):
        r = subprocess.run([sys.executable, os.path.join(_ROOT, "conformance", "run_conformance.py"), "--self"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("conformance cases passed", r.stdout)


class RefusalsAreTestedTests(unittest.TestCase):
    """Every refusal in the SDK, exercised so that inverting it goes red.

    `scripts/polaris-sdk-mutation-drill.py` turns each `return False` in
    `polaris_verify` into `return True` and asks whether anything notices. The first run
    answered 18 of 18: every refusal in the reference implementation an integrator builds
    against could be made to ACCEPT what it exists to reject, with this file and the
    published conformance suite both green.

    That is not the conformance suite being broken -- an SDK whose signature backends
    accept anything IS caught by it. The published cases reach the happy path and a
    tampered-signature path; these guards sit on inputs no case contains. Which is exactly
    why they belong here rather than in the frozen contract.
    """

    # -- the signature backends ------------------------------------------

    def test_an_unaccepted_algorithm_never_verifies(self):
        """Neither backend may VERIFY under a parameter set the SDK does not accept.

        The two answer differently and both are correct: `_verify_liboqs` returns False
        (refused), `_verify_cryptography` returns None (this backend cannot answer, so the
        caller falls through to the other). What neither may do is return True, which is
        what inverting either refusal makes it do.
        """
        for backend in (pv._verify_cryptography, pv._verify_liboqs):
            with self.subTest(backend=backend.__name__):
                self.assertIsNot(backend(b"digest", b"sig", b"\x00" * 32, "RSA-2048"), True,
                                 "an unaccepted algorithm must never verify")
        self.assertIs(pv._verify_liboqs(b"digest", b"sig", b"\x00" * 32, "RSA-2048"), False,
                      "liboqs refuses an unaccepted algorithm outright rather than abstaining")

    def test_a_bad_signature_is_refused_by_both_backends(self):
        """A wrong signature over real material. The backend must answer False, never
        True and never an exception."""
        for backend in (pv._verify_cryptography, pv._verify_liboqs):
            with self.subTest(backend=backend.__name__):
                got = backend(b"a digest", b"not a signature", b"\x01" * 1952, pv.ALGORITHM)
                self.assertIn(got, (False, None),
                              "a bad signature must be refused or unavailable, never accepted")

    def test_a_wrong_length_key_or_signature_is_refused_before_either_witness(self):
        """2026-10-10: the SDK did not check an ML-DSA public key's or signature's length before
        verifying, so a missing or truncated key could come back authentic from one witness.
        `_size_problem` now runs on every door before either witness, and each witness re-checks
        before its library sees the bytes. Arbitrary bytes of the wrong length, not a forgery: a
        wrong length is refused at the size check. A wrong-length key is a recognised conformance
        case (fido-alliance/conformance-test-tools-resources#817)."""
        pk_len, sig_len = pv.ALGORITHM_SIZES[pv.ALGORITHM]
        self.assertEqual((pk_len, sig_len), (1952, 3309))   # ML-DSA-65, FIPS 204
        self.assertIsNone(pv._size_problem(pv.ALGORITHM, b"\x01" * pk_len, b"\x02" * sig_len))
        # Each witness returns False, never None (None would let the other decide alone).
        for bad_pk in (0, 1, 32, pk_len - 1, pk_len + 1):
            for backend in (pv._verify_cryptography, pv._verify_liboqs):
                with self.subTest(backend=backend.__name__, pk=bad_pk):
                    self.assertIs(backend(b"d" * 32, b"\x02" * sig_len, b"\x01" * bad_pk, pv.ALGORITHM), False)
        for bad_sig in (0, 1, sig_len - 1, sig_len + 1):
            for backend in (pv._verify_cryptography, pv._verify_liboqs):
                with self.subTest(backend=backend.__name__, sig=bad_sig):
                    self.assertIs(backend(b"d" * 32, b"\x02" * bad_sig, b"\x01" * pk_len, pv.ALGORITHM), False)

    def test_verify_over_digest_refuses_a_wrong_length_with_its_reason(self):
        pk_len, sig_len = pv.ALGORITHM_SIZES[pv.ALGORITHM]
        ok, ran, note = pv._verify_over_digest(b"d" * 32, (b"\x02" * sig_len).hex(), (b"\x01" * 32).hex())
        self.assertIs(ok, False)
        self.assertEqual(ran, [])
        self.assertIn("public key", note)
        # empty is a wrong length, not an abstention
        ok, ran, note = pv._verify_over_digest(b"d" * 32, (b"\x02" * sig_len).hex(), "")
        self.assertIs(ok, False)
        self.assertIn("public key", note)

    def test_a_lone_witness_that_would_accept_cannot_resurrect_a_wrong_length(self):
        from unittest import mock
        pk_len, sig_len = pv.ALGORITHM_SIZES[pv.ALGORITHM]
        # The only installed witness, stubbed to accept; the size check is upstream of it.
        with mock.patch.object(pv, "_verify_cryptography", return_value=None), \
                mock.patch.object(pv, "_verify_liboqs", return_value=True):
            ok, _ran, note = pv._verify_over_digest(b"d" * 32, (b"\x02" * sig_len).hex(), (b"\x01" * 32).hex())
            self.assertIs(ok, False, "a wrong-length key must not reach the lone witness")
            self.assertIn("public key", note)

    def test_verify_authenticity_refuses_a_wrong_length_key_and_a_real_pack_still_verifies(self):
        pk_len, sig_len = pv.ALGORITHM_SIZES[pv.ALGORITHM]
        tok = "TKN-SDK-SIZE-1"

        def pack(sig_hex, pk_hex):
            return {"format": "polaris-authenticity-pack/1", "token_value": tok,
                    "algorithm": pv.ALGORITHM, "signature_hex": sig_hex, "public_key_hex": pk_hex}
        for bad_pk in (1, 32, pk_len - 1, pk_len + 1):
            v = pv.verify_authenticity(pack((b"\x02" * sig_len).hex(), (b"\x01" * bad_pk).hex()))
            self.assertFalse(v.authentic, bad_pk)
            self.assertIn("public key", v.note or "")
        if _mldsa_available():
            good = _vector("ml-dsa-65-valid.json")
            self.assertTrue(pv.verify_authenticity(good).authentic, "positive control")

    def test_a_signature_that_is_not_bytes_is_refused_rather_than_accepted(self):
        """The catch-all handlers, which the other cases do not reach.

        A wrong signature raises InvalidSignature; a signature that is not bytes at all
        raises something else, and lands in the `except Exception` arm. Inverting that arm
        turns every unexpected error during verification into an ACCEPT, which is the worst
        possible direction for a failure nobody anticipated.
        """
        pk = b"\x01" * 1952   # an ML-DSA-65 public key length
        for label, sig in (("a str", "not bytes"), ("an int", 12345),
                           ("None", None), ("empty", b"")):
            for backend in (pv._verify_cryptography, pv._verify_liboqs):
                with self.subTest(signature=label, backend=backend.__name__):
                    self.assertIsNot(backend(b"a digest", sig, pk, pv.ALGORITHM), True,
                                     "an unexpected error must never verify")
        # Since 2026-10-10 the inputs above are refused at the size check, before the library
        # sees them, so they no longer reach the `except Exception` arm. A key and a signature
        # of the right length (arbitrary bytes) pass the size check; a message that is not
        # bytes then makes the library itself raise, and that arm must refuse.
        sig = b"\x02" * 3309   # an ML-DSA-65 signature length
        for backend, present, library in ((pv._verify_cryptography, _mldsa_available(), "cryptography with ML-DSA"),
                                          (pv._verify_liboqs, _liboqs_available(), "liboqs")):
            with self.subTest(arm="the library's own error", backend=backend.__name__):
                if not present:
                    self.skipTest("%s not installed" % library)   # counted, never a silent pass
                self.assertIs(backend("not bytes", sig, pk, pv.ALGORITHM), False,
                              "an error inside the library must be a refusal")

    # -- Merkle inclusion -------------------------------------------------

    def test_an_index_outside_the_tree_is_refused(self):
        leaf = b"\x11" * 32
        for idx, size in ((-1, 4), (4, 4), (99, 4)):
            with self.subTest(idx=idx, tree_size=size):
                self.assertFalse(pv.verify_inclusion(idx, size, leaf, b"\x22" * 32, []),
                                 "a leaf index outside the tree must not verify")

    def test_a_non_integer_index_is_refused_rather_than_raising(self):
        self.assertFalse(pv.verify_inclusion("two", 4, b"\x11" * 32, b"\x22" * 32, []))

    def test_a_malformed_proof_node_is_refused(self):
        """A path element that is not bytes, and a path longer than the tree can justify."""
        leaf = b"\x11" * 32
        self.assertFalse(pv.verify_inclusion(0, 4, leaf, b"\x22" * 32, ["not bytes"]),
                         "a proof node that is not bytes must not verify")
        self.assertFalse(pv.verify_inclusion(0, 1, leaf, b"\x22" * 32, [b"\x33" * 32]),
                         "a one-leaf tree admits no path; a supplied one must not verify")

    # -- the correlation helpers -----------------------------------------

    def test_linking_refuses_anything_that_is_not_a_pair_of_strings(self):
        """A False from these reads as 'different person'. Returning it for a type error
        would be answering a question that was never asked."""
        for fn in (pv.nullifiers_link, pv.handles_link):
            for a, b in ((None, "ab"), ("ab", None), (1, 2), (b"ab", "ab"), ({}, [])):
                with self.subTest(fn=fn.__name__, a=type(a).__name__, b=type(b).__name__):
                    self.assertFalse(fn(a, b))

    # -- delegation: what a grant covers ---------------------------------

    def test_a_grant_that_is_not_a_dict_covers_nothing(self):
        for bad in (None, "grant", [], 7):
            with self.subTest(grant=type(bad).__name__):
                self.assertFalse(pv.grant_covers(bad, "transfer"))

    def test_a_grant_with_no_usable_action_list_covers_nothing(self):
        """An empty or malformed action list is not 'all actions'."""
        for actions in (None, [], "transfer", {}, 0):
            with self.subTest(actions=repr(actions)[:18]):
                self.assertFalse(pv.grant_covers({"actions": actions}, "transfer"))

    # -- delegation: the limits ------------------------------------------

    def test_a_limit_this_verifier_does_not_understand_is_refused(self):
        """The bounded grant that silently becomes unbounded. A verifier that has never
        heard of `max_transfers` must refuse, not ignore it."""
        ok, note = pv.grant_within_limits({"limits": {"max_transfers": 3}})
        self.assertFalse(ok)
        self.assertIn("max_transfers", note)

    def test_an_exhausted_use_limit_is_refused(self):
        for uses in (3, 4, 99):
            with self.subTest(uses_so_far=uses):
                ok, note = pv.grant_within_limits({"limits": {"max_uses": 3}}, uses_so_far=uses)
                self.assertFalse(ok, "a grant used up must not authorize another use")
                self.assertIn("use limit", note)
        ok, _ = pv.grant_within_limits({"limits": {"max_uses": 3}}, uses_so_far=2)
        self.assertTrue(ok, "a grant with uses remaining must still authorize")

    def test_an_amount_over_the_grants_ceiling_is_refused(self):
        ok, note = pv.grant_within_limits({"limits": {"max_amount": 100}}, amount=100.01)
        self.assertFalse(ok, "an amount above the ceiling must not be authorized")
        self.assertIn("exceeds", note)
        ok, _ = pv.grant_within_limits({"limits": {"max_amount": 100}}, amount=100)
        self.assertTrue(ok, "an amount at the ceiling is within it")

    def test_a_limit_that_is_not_a_number_is_refused(self):
        """Never treated as absent: a grant whose ceiling cannot be compared is refused.

        The assertion reads the FIELD out of the note, not a phrase. 2026-09-17: the note
        was widened from "not a number" to "not a finite number" when NaN and infinity were
        added to the same refusal, and this test held the old phrase, so a correct mechanism
        failed its own test. A note is written for an operator and is allowed to be reworded;
        what must not change is that the refusal names the limit it could not evaluate.
        """
        # `null` is deliberately NOT in this list. Both implementations read an explicit
        # null as "this limit is not set", which is the absent case, not the uncomparable
        # one; `scripts/polaris-verifier-differential.py` is what holds them to the same
        # reading of it.
        for bad in ("lots", [], {}, float("nan"), float("inf"), float("-inf")):
            with self.subTest(limit=repr(bad)):
                ok, note = pv.grant_within_limits({"limits": {"max_amount": bad}}, amount=5)
                self.assertFalse(ok, "a ceiling of %r must not authorize" % bad)
                self.assertIn("max_amount", note)

    # -- delegation: revocation binding ----------------------------------

    def test_a_revocation_must_be_a_revocation_and_name_this_grant(self):
        grant = {"grant_id": "g-1", "public_key_hex": "AA" * 32}
        good = {"format": "polaris-grant-revocation/1", "grant_id": "g-1",
                "public_key_hex": "aa" * 32}
        self.assertTrue(pv.revocation_ends_grant(good, grant),
                        "the matching revocation must end the grant")
        for label, bad in (
                ("not a dict", "revoked"),
                ("wrong format", dict(good, format="polaris-grant/1")),
                ("another grant's id", dict(good, grant_id="g-2")),
                ("a different holder's key", dict(good, public_key_hex="bb" * 32))):
            with self.subTest(case=label):
                self.assertFalse(pv.revocation_ends_grant(bad, grant),
                                 "%s must not end this grant" % label)
        self.assertFalse(pv.revocation_ends_grant(good, "grant"))

    # -- delegation: the principal behind a grant ------------------------

    @unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
    def test_a_grant_speaks_for_a_principal_only_under_an_active_binding(self):
        def conf(name):
            with open(os.path.join(_ROOT, "conformance", "vectors", name)) as f:
                return json.load(f)
        cred = conf("grant-principal-credential.json")
        grant = conf("grant-principal-grant.json")
        active = conf("grant-principal-binding-active.json")
        now = "2026-05-01T00:00:30Z"
        self.assertTrue(pv.grant_principal_bound(grant, active, cred, now),
                        "the key the issuer bound, under an active binding, speaks for the holder")
        for label, g, b, c in (
                ("a binding the issuer revoked (the lost-device case)", grant,
                 conf("grant-principal-binding-revoked.json"), cred),
                ("a grant signed by a key no issuer bound", conf("grant-principal-grant-stranger.json"),
                 active, cred),
                ("a binding for another credential", grant, active, dict(cred, token_value="OTHER")),
                ("a binding edited after signing", grant, dict(active, status="active ",
                                                               holder_public_key_hex="aa" * 32), cred),
                ("not a binding", grant, dict(active, format="polaris-holder-proof/1"), cred),
                ("a genuine issuer-signed object of another type carrying a binding's fields",
                 grant, conf("grant-principal-binding-wrong-type.json"), cred),
                ("not a dict", grant, "binding", cred)):
            with self.subTest(case=label):
                self.assertFalse(pv.grant_principal_bound(g, b, c, now), "%s must not bind" % label)

    @unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
    def test_the_adapter_gives_a_grants_handle_only_for_a_bound_key(self):
        """conformance/SPEC.md: the handle is "of the bound holder key", so it is None when
        `principal_bound` is false."""
        from polaris_verify.conformance import decide

        def conf(name):
            with open(os.path.join(_ROOT, "conformance", "vectors", name)) as f:
                return json.load(f)
        case = {"artifact": "agent-grant-use", "grant": conf("grant-principal-grant.json"),
                "credential": conf("grant-principal-credential.json"),
                "binding": conf("grant-principal-binding-active.json"),
                "verifier_scope": "https://rp.example", "now": "2026-05-01T00:00:30Z"}
        own, other = case["binding"], conf("trust-root-binding-windowed.json")
        v = decide(case)
        self.assertEqual((v["principal_bound"], v["pairwise_handle"], v["correlation"]),
                         (True, pv.pairwise_handle(own["holder_public_key_hex"], "https://rp.example"), "exposed"))
        for label, change in (
                ("another holder's genuine binding", {"binding": other}),
                ("a grant by a key no issuer bound", {"grant": conf("grant-principal-grant-stranger.json")}),
                ("a binding its issuer did not sign", {"binding": dict(own, signature_hex=other["signature_hex"])}),
                ("an object with a format and a key, unsigned",
                 {"binding": {k: own[k] for k in ("format", "holder_public_key_hex")}}),
                ("not an object", {"binding": "binding"})):
            with self.subTest(case=label):
                v = decide(dict(case, **change))
                self.assertEqual((v["principal_bound"], v["pairwise_handle"], v["correlation"]),
                                 (False, None, "exposed"))
        self.assertIsNone(decide(dict(case, verifier_scope=None))["pairwise_handle"])

        # Every one-field change of what the grant's holder sends, and of the scope, gets a verdict.
        odd = (None, True, 0, 7, 1.5, "", "  ", "ab", [], [1], {}, {"a": 1}, "\ud800")
        parts = ("grant", "binding", "credential")
        changes = [{part: value} for part in (*parts, "verifier_scope") for value in odd]
        changes += [{part: dict(case[part], **{field: value})} for part in parts for field in case[part] for value in odd]
        self.assertGreater(len(changes), 400)
        raised = []
        for change in changes:
            try:
                json.dumps(decide(dict(case, **change)))
            except Exception as e:   # noqa: BLE001  any exception is the finding
                raised.append("%s: %s" % (json.dumps(change)[:80], type(e).__name__))
        self.assertEqual(raised, [])

    # -- the exchange in use (1.0.0-rc.64) --------------------------------

    @staticmethod
    def _exchange(name):
        with open(os.path.join(_ROOT, "conformance", "vectors", "exchange-use-%s.json" % name)) as f:
            return json.load(f)

    @unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
    def test_an_exchange_request_answers_who_whether_authorized_and_what_body(self):
        env, man = self._exchange("request"), self._exchange("manifest")
        me = env["requester"]["public_key_hex"]
        now, later = "2026-05-01T00:00:30Z", "2026-05-03T00:00:00Z"
        body = {"account": "notional-7", "ask": "balance"}
        v = pv.verify_exchange_request(env, requester_key=me.upper(), trusted_manifests=[man], body=body, now=now)
        self.assertEqual((v.authentic, v.requester_matches, v.requester_authorized, v.body_bound),
                         (True, True, True, True))
        self.assertEqual(pv.verify_exchange_request(env).requester_authorized, None,
                         "no manifests supplied is no answer, not a refusal")
        for label, kw in (
                ("another requester", {"requester_key": "aa" * 32}),
                ("a key that is not a string", {"requester_key": 7})):
            with self.subTest(case=label):
                self.assertIs(pv.verify_exchange_request(env, now=now, **kw).requester_matches, False)
        mstr = json.loads(json.dumps(man))
        closed = dict(mstr, attestations=[dict(a, valid_until="whenever") for a in mstr["attestations"]])
        for label, e, mans, at in (
                ("a context the requester is not attested in", self._exchange("request-context-3"), [man], now),
                ("an attestation added after the authority signed", self._exchange("request-context-3"),
                 [self._exchange("manifest-forged")], now),
                ("an attestation whose own window closed", self._exchange("request-context-2"), [man], now),
                ("a manifest that expired before the instant decided", env, [man], later),
                ("a manifest decided before it was issued", env, [man], "2026-04-01T00:00:00Z"),
                ("an attestation window nobody can read", env, [closed], now),
                ("manifests that are not a list", env, man, now),
                ("a manifest that is not a dict", env, ["manifest"], now)):
            with self.subTest(case=label):
                self.assertIs(pv.verify_exchange_request(e, trusted_manifests=mans, now=now if at is None else at)
                              .requester_authorized, False, "%s must not authorize" % label)
        self.assertIs(pv.verify_exchange_request(env, body=dict(body, account="x")).body_bound, False)
        for label, bad in (
                ("a stranger's signature in the requester's name", self._exchange("request-stranger")),
                ("edited after signing", self._exchange("request-tampered")),
                ("another format", dict(env, format="polaris-exchange-receipt/1")),
                ("not a dict", "envelope")):
            with self.subTest(case=label):
                v = pv.verify_exchange_request(bad, requester_key=me, trusted_manifests=[man], body=body, now=now)
                self.assertEqual((v.authentic, v.requester_matches, v.requester_authorized, v.body_bound),
                                 (False, None, None, None), "%s answers nothing" % label)

    @unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
    def test_an_exchange_receipt_answers_who_whether_authorized_by_whom_and_what_bodies(self):
        rc, man = self._exchange("receipt"), self._exchange("manifest")
        now = "2026-05-01T00:00:30Z"
        req = '{"account":"notional-7","ask":"balance"}'
        resp = '{"balance":"notional"}'
        v = pv.verify_exchange_receipt(rc, now=now, trusted_manifests=[man], responder_key=rc["public_key_hex"],
                                       request_body=req, response_body=resp.encode("utf-8"))
        self.assertEqual((v.authentic, v.responder_matches, v.requester_authorized, v.via, v.request_bound,
                          v.response_bound, v.responder),
                         (True, True, True, man["authority"], True, True, rc["responder"]))
        self.assertIs(pv.verify_exchange_receipt(rc, responder_key="aa" * 32).responder_matches, False)
        self.assertIs(pv.verify_exchange_receipt(rc, request_body=' ' + req).request_bound, False,
                      "the body is hashed as given, never re-serialized")
        self.assertIs(pv.verify_exchange_receipt(rc, response_body="{}").response_bound, False)
        nameless = self._exchange("manifest-nameless")
        for label, r, mans in (
                ("a receipt that states no context, beside an attestation in context 1",
                 self._exchange("receipt-no-context"), [man]),
                ("a context the requester is not attested in", self._exchange("receipt-context-3"), [man]),
                ("a manifest that is not genuine", rc, [self._exchange("manifest-forged")]),
                ("a genuine manifest that names no authority, so `via` could name nobody", rc, [nameless])):
            with self.subTest(case=label):
                v = pv.verify_exchange_receipt(r, now=now, trusted_manifests=mans)
                self.assertEqual((v.requester_authorized, v.via), (False, None), "%s must not authorize" % label)
        for label, bad in (
                ("edited after signing", self._exchange("receipt-tampered")),
                ("another format", dict(rc, format="polaris-exchange-request/1")),
                ("not a dict", ["receipt"])):
            with self.subTest(case=label):
                v = pv.verify_exchange_receipt(bad, now=now, trusted_manifests=[man],
                                               responder_key=rc["public_key_hex"], request_body=req,
                                               response_body=resp)
                self.assertEqual((v.authentic, v.responder_matches, v.requester_authorized, v.via,
                                  v.request_bound, v.response_bound, v.responder),
                                 (False, None, None, None, None, None, None),
                                 "%s answers nothing, and names no responder" % label)

    @unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
    def test_an_exchange_mint_answers_whose_it_is(self):
        m = self._exchange("mint")
        self.assertEqual((pv.verify_exchange_mint(m, m["public_key_hex"].upper()).authentic,
                          pv.verify_exchange_mint(m, m["public_key_hex"]).responder_matches), (True, True))
        self.assertIs(pv.verify_exchange_mint(m).responder_matches, None)
        self.assertIs(pv.verify_exchange_mint(m, "aa" * 32).responder_matches, False)
        for label, bad in (("edited after signing", self._exchange("mint-tampered")),
                           ("another format", dict(m, format="polaris-exchange-receipt/1")),
                           ("not a dict", "mint")):
            with self.subTest(case=label):
                v = pv.verify_exchange_mint(bad, m["public_key_hex"])
                self.assertEqual((v.authentic, v.responder_matches), (False, None))

    # -- delegation: agent-proof binding ---------------------------------

    def test_an_agent_proof_must_bind_this_grant_action_and_nonce(self):
        grant = {"grant_id": "g-1", "agent_public_key_hex": "AA" * 32, "agent_algorithm": "ML-DSA-65",
                 "issued_at": "2026-05-01T00:00:00Z", "expires_at": "2026-05-01T06:00:00Z"}
        good = {"format": "polaris-agent-proof/1", "grant_id": "g-1", "public_key_hex": "aa" * 32,
                "algorithm": "ML-DSA-65", "action": "read:status", "service_nonce": "n-1",
                "issued_at": "2026-05-01T00:00:00Z"}
        self.assertTrue(pv.agent_proof_proves(good, grant, "read:status", "n-1"),
                        "the matching proof must prove the agent")
        self.assertTrue(pv.agent_proof_proves(good, grant),
                        "without an action or nonce to compare, the binding to the grant decides")
        for label, bad, action, nonce in (
                ("not a dict", "proof", None, None),
                ("wrong format", dict(good, format="polaris-grant-revocation/1"), None, None),
                ("another grant's id", dict(good, grant_id="g-2"), None, None),
                ("a key the grant does not name", dict(good, public_key_hex="bb" * 32), None, None),
                ("an algorithm the holder did not authorize", dict(good, algorithm="ML-DSA-87"), None, None),
                ("another service's nonce (a replay)", good, "read:status", "n-2"),
                ("another action", good, "transfer:funds", "n-1")):
            with self.subTest(case=label):
                self.assertFalse(pv.agent_proof_proves(bad, grant, action, nonce),
                                 "%s must not prove the agent" % label)
        self.assertFalse(pv.agent_proof_proves(good, "grant"))

    # -- online status URL scheme ----------------------------------------

    def test_a_non_http_issuer_url_is_refused_before_urlopen(self):
        import time
        from unittest import mock
        answer = mock.MagicMock()
        answer.__enter__.return_value.read.return_value = json.dumps(
            {"access_token": "new", "expires_in": 300, "currently_authoritative": True, "status": "ACTIVE"}
        ).encode()
        authentic = pv.AuthenticityVerdict(True, True, pv.ALGORITHM)
        for url in ("file:///etc/passwd", "ftp://issuer.example", "http://", "https://",
                    "http://issuer.example"):
            with self.subTest(issuer_url=url):
                v = pv.PolarisVerifier(issuer_url=url, client_id="c", client_secret="s")
                with mock.patch.object(pv, "_open", return_value=answer) as call, \
                     mock.patch.object(pv, "verify_authenticity", return_value=authentic):
                    with self.assertRaises(ValueError):
                        v._access_token()
                    v._bearer, v._bearer_exp = "tok", time.time() + 60
                    with self.assertRaises(ValueError):
                        v._online_status({})
                    out = v.verify_presentation({"credential": {}})
                    self.assertEqual(out.decision, "reject")
                    self.assertEqual(call.call_count, 0)


class _Issuer:
    """A local HTTP issuer for the online path: answers the token and verify endpoints, or
    redirects both to `redirect_to`, and records every request it receives with its
    Authorization header."""

    def __init__(self, redirect_to=None, code=302):
        import http.server
        import threading
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                seen.append((self.command, self.path, self.headers.get("Authorization")))
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                if redirect_to:
                    self.send_response(code)
                    # A fixed path: what matters is whether anything reaches `redirect_to`.
                    self.send_header("Location", redirect_to + "/redirected")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = json.dumps({"access_token": "t", "expires_in": 300,
                                   "currently_authoritative": True, "status": "ACTIVE"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class OnlineTransportTests(unittest.TestCase):
    """The status check sends the client secret (Basic) and then a bearer token. Until
    2026-10-15 an http issuer_url sent both in the clear, and CPython's redirect handler re-sent
    a POST's Authorization header to whatever host a 302 named. Now https is required unless the
    caller asks for http, and no redirect is followed."""

    def setUp(self):
        self.issuers = []

    def tearDown(self):
        for issuer in self.issuers:
            issuer.close()

    def _issuer(self, **kw):
        issuer = _Issuer(**kw)
        self.issuers.append(issuer)
        return issuer

    def test_http_is_refused_unless_the_caller_asks_for_it(self):
        issuer = self._issuer()
        refused = pv.PolarisVerifier(issuer_url=issuer.url, client_id="c", client_secret="s")
        with self.assertRaises(ValueError):
            refused._access_token()
        self.assertEqual(issuer.seen, [], "the secret went out over http")
        asked = pv.PolarisVerifier(issuer_url=issuer.url, client_id="c", client_secret="s",
                                   allow_insecure_http=True)
        self.assertEqual(asked._access_token(), "t")
        self.assertEqual([(m, p) for m, p, _ in issuer.seen], [("POST", "/api/v1/oauth/token")])

    def test_a_redirect_is_not_followed_and_no_secret_reaches_the_other_host(self):
        import urllib.error
        elsewhere = self._issuer()
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                issuer = self._issuer(redirect_to=elsewhere.url, code=code)
                v = pv.PolarisVerifier(issuer_url=issuer.url, client_id="c", client_secret="s",
                                       allow_insecure_http=True)
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    v._access_token()
                self.assertEqual(caught.exception.code, code)
                v._bearer, v._bearer_exp = "bearer-secret", float("inf")
                with self.assertRaises(urllib.error.HTTPError):
                    v._online_status({"token_value": "x", "signature_hex": "00"})
                self.assertEqual(len(issuer.seen), 2)
                self.assertEqual(elsewhere.seen, [], "a redirect carried a request to another host")


if __name__ == "__main__":
    unittest.main()


class MalformedInputIsRefusedTests(unittest.TestCase):
    """Every structural refusal, driven from a table.

    v9.455 inverted the SDK's `return False` statements and closed 18 of 18. It did not
    reach the refusals expressed as a CONSTRUCTED VERDICT -- `AuthenticityVerdict(False,
    ..., note="pack missing token_value or signature_hex")` -- and there are 26 of those.
    Inverted, each returns an AUTHENTIC verdict for material it exists to reject: a pack
    with no signature at all, a status assertion in the wrong format, an attestation whose
    signature is a development placeholder.

    Table-driven because the refusals are regular and a hand-written test per case covers
    the cases somebody remembered.
    """

    #: (label, callable, input) -> the verdict's authenticity must be falsy.
    CASES = [
        # 2026-09-19, from polaris-sdk-mutation-drill.py: the `isinstance(pack, dict)` guard
        # could be inverted, so a pack that is not an object at all reported AUTHENTIC, with
        # this suite and the conformance suite both green. The guard exists because a wallet
        # handed a relying party a compact-serialised credential STRING and crashed it, and
        # the repair for a crash had no test of its own. Every other entry in this table
        # hands a dict that is wrong in one field; none of them asks whether the argument is
        # a dict, which is how a whole branch stayed uncovered in a table built to be
        # exhaustive.
        ("pack that is a string, not an object",
         pv.verify_authenticity,
         "eyJmb3JtYXQiOiAicG9sYXJpcy1hdXRoZW50aWNpdHktcGFjay8xIn0"),
        ("pack that is a list, not an object",
         pv.verify_authenticity,
         [{"format": "polaris-authenticity-pack/1", "token_value": "T"}]),
        ("pack missing signature_hex",
         pv.verify_authenticity,
         {"format": "polaris-authenticity-pack/1", "token_value": "T",
          "algorithm": "ML-DSA-65", "public_key_hex": "ab" * 1952}),
        ("pack missing token_value",
         pv.verify_authenticity,
         {"format": "polaris-authenticity-pack/1", "algorithm": "ML-DSA-65",
          "signature_hex": "ab" * 3309, "public_key_hex": "cd" * 1952}),
        ("pack with non-hex signature",
         pv.verify_authenticity,
         {"format": "polaris-authenticity-pack/1", "token_value": "T",
          "algorithm": "ML-DSA-65", "signature_hex": "zz-not-hex",
          "public_key_hex": "cd" * 1952}),
        ("pack with an unaccepted algorithm",
         pv.verify_authenticity,
         {"format": "polaris-authenticity-pack/1", "token_value": "T",
          "algorithm": "ML-DSA-44", "signature_hex": "ab" * 100,
          "public_key_hex": "cd" * 100}),
        ("status assertion in the wrong format",
         pv.verify_status_assertion,
         {"format": "not-a-status-assertion", "algorithm": "ML-DSA-65",
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
        ("status assertion signed with the dev placeholder",
         pv.verify_status_assertion,
         {"format": "polaris-status-assertion/1", "algorithm": pv.PLACEHOLDER_LABEL,
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
        ("id token in the wrong format",
         pv.verify_id_token,
         {"format": "not-an-id-token", "algorithm": "ML-DSA-65",
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
        ("artifact of an unknown type",
         pv.verify_signed_artifact,
         {"format": "polaris-nonesuch/1", "algorithm": "ML-DSA-65",
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
        ("artifact signed with the dev placeholder",
         pv.verify_signed_artifact,
         {"format": "polaris-revocation-feed/1", "algorithm": pv.PLACEHOLDER_LABEL,
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
        ("cosignature in the wrong format",
         pv.verify_cosignature,
         {"format": "not-a-cosignature", "algorithm": "ML-DSA-65",
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
        ("cosignature signed with the dev placeholder",
         pv.verify_cosignature,
         {"format": "polaris-transparency-cosignature/1", "algorithm": pv.PLACEHOLDER_LABEL,
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
        ("attestation with no signature at all (legacy)",
         pv.verify_attestation,
         {"format": "polaris-trust-attestation/1", "algorithm": "ML-DSA-65"}),
        ("attestation in the wrong format",
         pv.verify_attestation,
         {"format": "not-an-attestation", "algorithm": "ML-DSA-65",
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
        ("attestation signed with the dev placeholder",
         pv.verify_attestation,
         {"format": "polaris-trust-attestation/1", "algorithm": pv.PLACEHOLDER_LABEL,
          "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}),
    ]

    def test_a_cosignature_from_the_wrong_witness_is_refused(self):
        """The expected-key branch, which no structural input reaches.

        A cosignature can be perfectly valid and still be from the wrong witness. That is
        the difference between authentic and authoritative, and inverting this line accepts
        a genuine signature by a key the caller did not ask for.
        """
        cosig = {"format": "polaris-transparency-cosignature/1", "algorithm": "ML-DSA-65",
                 "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}
        v = pv.verify_cosignature(cosig, witness_key="ff" * 1952)
        self.assertFalse(v.authentic,
                         "a cosignature whose key is not the expected witness must be "
                         "refused even when the signature itself is well formed")

    def test_every_structural_refusal_refuses(self):
        for label, fn, obj in self.CASES:
            with self.subTest(case=label):
                v = fn(obj)
                authentic = getattr(v, "authentic", None)
                self.assertFalse(
                    authentic,
                    "%s must not be reported authentic; the verifier returned %r"
                    % (label, authentic))


def _conformance_vector(name):
    """A published conformance vector: real signed material, genuine or tampered."""
    with open(os.path.join(_ROOT, "conformance", "vectors", name)) as f:
        return json.load(f)


def _conformance_log_key(case_name):
    """The log key a published case names (conformance/cases.json): the relying party's input,
    never read off the head being judged."""
    with open(os.path.join(_ROOT, "conformance", "cases.json")) as f:
        return next(c["log_key"] for c in json.load(f)["cases"] if c["name"] == case_name)


@unittest.skipUnless(_mldsa_available(), "cryptography lacks ML-DSA-65")
class TamperedMaterialIsRefusedTests(unittest.TestCase):
    """The SIGNATURE-FAILURE return paths, which structural input cannot reach.

    `return ArtifactVerdict(False, None, note, ran)` is taken only when real material was
    verified and the signature did not check out. Malformed input returns earlier, so the
    table of structural refusals never reaches these lines: inverting them accepts a
    genuine artifact whose signature has been altered, which is the single thing a verifier
    exists to refuse.

    Driven from the published tampered vectors, so the material is real rather than
    constructed to fail.
    """

    TAMPERED = [
        ("epoch-checkpoint-tampered.json", pv.verify_signed_artifact),
        ("revocation-feed-tampered.json", pv.verify_signed_artifact),
        ("federation-manifest-tampered.json", pv.verify_signed_artifact),
        ("trust-list-tampered.json", pv.verify_signed_artifact),
        ("registry-tampered.json", pv.verify_signed_artifact),
        ("signed-document-tampered.json", pv.verify_signed_artifact),
        ("timestamp-tampered.json", pv.verify_signed_artifact),
        ("transparency-sth-tampered.json", pv.verify_signed_artifact),
        ("exchange-receipt-tampered.json", pv.verify_signed_artifact),
        ("exchange-request-tampered.json", pv.verify_signed_artifact),
        ("status-assertion-tampered.json", pv.verify_status_assertion),
        ("id-token-tampered.json", pv.verify_id_token),
        ("trust-attestation-rekeyed.json", pv.verify_attestation),
    ]

    def test_every_tampered_vector_is_refused(self):
        for name, fn in self.TAMPERED:
            with self.subTest(vector=name):
                try:
                    obj = _conformance_vector(name)
                except FileNotFoundError:
                    self.fail("published vector %s is missing; this test cannot measure "
                              "anything without it" % name)
                v = fn(obj)
                authentic = getattr(v, "authentic", None)
                self.assertFalse(
                    authentic,
                    "%s carries an altered signature and must not be reported authentic; "
                    "the verifier returned %r" % (name, authentic))


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class OnlineDecisionHeldOutTests(unittest.TestCase):
    """2026-09-23: a held-out round on the online half of verify_presentation, which the
    tests above reach only through an injected status of the cleanest shape. Four of six
    mutations survived: a status check that FAILED returned accept; `current` read from the
    status string; a missing `currently_authoritative` read as true; an expired bearer token
    reused for an hour. Each test gives every other check a passing answer."""

    def _pres(self):
        return {"credential": _vector("ml-dsa-65-valid.json")}

    def _with(self, status):
        v = pv.PolarisVerifier(issuer_url="http://x")
        v._online_status = status if callable(status) else (lambda cred: status)
        return v

    def test_a_status_check_that_fails_rejects(self):
        def down(cred):
            raise OSError("connection refused")
        out = self._with(down).verify_presentation(self._pres())
        self.assertEqual(out.decision, "reject")
        self.assertTrue(out.authentic)

    def test_only_the_authoritative_flag_makes_a_credential_current(self):
        for status in ({"currently_authoritative": False, "status": "SUSPENDED"},
                       {"currently_authoritative": False, "status": "ACTIVE"},
                       {"status": "ACTIVE"}, {}):
            with self.subTest(status=status):
                self.assertEqual(self._with(status).verify_presentation(self._pres()).decision,
                                 "reject")

    def _token_answer(self, token):
        from unittest import mock
        answer = mock.MagicMock()
        answer.__enter__.return_value.read.return_value = json.dumps(
            {"access_token": token, "expires_in": 300}).encode()
        return answer

    def test_a_bearer_token_is_reused_until_five_seconds_before_expiry_and_no_later(self):
        import time
        from unittest import mock
        v = pv.PolarisVerifier(issuer_url="https://x", client_id="c", client_secret="s")
        v._bearer = "old"
        with mock.patch.object(pv, "_open", return_value=self._token_answer("new")) as call:
            v._bearer_exp = time.time() + 60
            self.assertEqual(v._access_token(), "old")
            self.assertEqual(call.call_count, 0)
            v._bearer_exp = time.time() + 4
            self.assertEqual(v._access_token(), "new", "a token about to expire is replaced")
            v._bearer, v._bearer_exp = "old", time.time() - 1
            self.assertEqual(v._access_token(), "new", "an expired token is never reused")


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class HolderChainHeldOutTests(unittest.TestCase):
    """2026-09-23: a held-out round on verify_holder dropped each of the facts `proved` needs
    and 10 of 12 mutations survived this suite and the conformance runner: only the key match
    and the nonce were ever isolated. Two chains, both genuinely signed: the published
    conformance chain, and sdk/testdata/holder-chain-early-binding.json, whose binding opens a
    day before its proof, so the proof's own one-minute skew can be tested on its own."""

    @classmethod
    def setUpClass(cls):
        cls.early = _testdata("holder-chain-early-binding.json")
        cls.conf = {n: _conformance_vector("holder-%s.json" % n)
                    for n in ("credential", "binding-valid", "proof-valid")}

    def early_proved(self, now="2026-05-01T00:00:10Z", context=1, credential=None, binding=None, proof=None):
        e = self.early
        return pv.verify_holder(credential or e["credential"], binding or e["binding"], proof or e["proof"],
                                expected_nonce="held-out-nonce", expected_context=context, now=now).proved

    @staticmethod
    def _flip(obj):
        out = dict(obj); sig = out["signature_hex"]
        out["signature_hex"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        return out

    def test_the_genuine_chain_proves(self):
        self.assertIs(self.early_proved(), True)

    def test_something_that_is_not_a_holder_chain_proves_nothing(self):
        """The early refusal returns the initial verdict, so the initial verdict IS the
        answer on this path; the SDK drill once declared it unobservable."""
        e = self.early
        for binding, proof in ((dict(e["binding"], format="x"), e["proof"]),
                               (e["binding"], dict(e["proof"], format="x")), (None, None)):
            v = pv.verify_holder(e["credential"], binding, proof, expected_nonce="held-out-nonce",
                                 expected_context=1, now="2026-05-01T00:00:10Z")
            self.assertIs(v.proved, False)

    def test_each_link_alone_refuses(self):
        e = self.early
        for label, kw in (("binding not authentic", {"binding": self._flip(e["binding"])}),
                          ("proof not authentic", {"proof": self._flip(e["proof"])}),
                          ("binding about another token", {"credential": dict(e["credential"], token_value="X")}),
                          ("binding by another issuer", {"credential": dict(e["credential"], public_key_hex="ab" * 1952)}),
                          ("another context", {"context": 2})):
            with self.subTest(label):
                self.assertIs(self.early_proved(**kw), False)

    def test_the_proof_window_is_five_minutes_and_a_minute_of_skew(self):
        for now, proved in (("2026-05-01T00:05:00Z", True), ("2026-05-01T00:05:01Z", False),
                            ("2026-04-30T23:59:00Z", True), ("2026-04-30T23:58:59Z", False)):
            with self.subTest(now=now):
                self.assertIs(self.early_proved(now=now), proved)

    def test_a_binding_not_yet_valid_refuses_while_the_proof_is_fresh(self):
        c = self.conf
        at = lambda now: pv.verify_holder(c["credential"], c["binding-valid"], c["proof-valid"],  # noqa: E731
                                          expected_nonce="rp-nonce-1", now=now)
        self.assertIs(at("2026-05-01T00:00:10Z").proved, True)
        v = at("2026-04-30T23:59:30Z")  # the proof is inside its skew; the binding has not opened
        self.assertIs(v.binding_fresh, False)
        self.assertIs(v.proved, False)


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class CrossAuthorityHeldOutTests(unittest.TestCase):
    """2026-09-23: ten of verify_cross_authority's rules removed in turn, eight survived this
    suite and the conformance runner. sdk/testdata/federation-variants.json is one genuine
    setup and signed variants, each differing from the base in one property."""

    @classmethod
    def setUpClass(cls):
        cls.f = _testdata("federation-variants.json")

    def decide(self, manifest="base", feed="clean", anchors=None, require_signed=False):
        f = self.f
        return pv.verify_cross_authority(
            f["pack"], f["_fixture"]["context_id"], [f["manifests"][manifest]],
            anchors if anchors is not None else [f["trusted_anchor"]], f["feeds"][feed],
            now=f["_fixture"]["now"], require_signed_attestation=require_signed).decision

    def test_the_base_setup_is_accepted(self):
        self.assertEqual(self.decide(), "accept")

    def test_each_variant_is_refused(self):
        for label, kw in (("a stale manifest", {"manifest": "stale"}),
                          ("an attestation of another key", {"manifest": "other_key"}),
                          ("a badly signed attestation", {"manifest": "bad_attestation_signature"}),
                          ("trust in a RETIRED anchor of the manifest", {"anchors": [self.f["retired_anchor"]]}),
                          ("an unsigned edge when signed edges are required", {"require_signed": True}),
                          ("a stale revocation feed", {"feed": "stale"}),
                          ("a feed signed by another issuer", {"feed": "other_issuer"}),
                          ("a feed that is not authentic", {"feed": "not_authentic"})):
            with self.subTest(label):
                self.assertEqual(self.decide(**kw), "reject")


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class CrossAuthorityEdgeWindowTests(unittest.TestCase):
    """2026-09-27: verify_cross_authority never read a signed edge's `valid_until`, so an edge
    its authority time-boxed kept granting acceptance after the box closed, as long as the
    manifest carrying it was fresh (WIRE-SPEC 3.14: the edge binds "the window, so it cannot be
    extended"). sdk/testdata/federation-edge-window.json holds the same signed edge in three
    windows under one fresh manifest each."""

    @classmethod
    def setUpClass(cls):
        cls.f = _testdata("federation-edge-window.json")

    def decide(self, window, require_signed=False):
        f = self.f
        return pv.verify_cross_authority(f["pack"], f["_fixture"]["context_id"], [f["manifests"][window]],
                                         [f["trusted_anchor"]], None, now=f["_fixture"]["now"],
                                         require_signed_attestation=require_signed).decision

    def test_requiring_signed_edges_refuses_only_the_unsigned_one(self):
        """2026-10-15: version 1 manifests carry unsigned edges, so the default accepts one; a
        relying party that wants the attesting agency's own signature sets the requirement."""
        self.assertEqual(self.decide("unsigned-open"), "accept")
        self.assertEqual(self.decide("unsigned-open", require_signed=True), "reject")
        self.assertEqual(self.decide("open", require_signed=True), "accept")

    def test_an_edge_inside_its_window_is_accepted(self):
        self.assertEqual(self.decide("open"), "accept")

    def test_an_edge_past_its_window_is_refused(self):
        self.assertEqual(self.decide("closed"), "reject")

    def test_an_edge_whose_window_cannot_be_read_is_refused(self):
        self.assertEqual(self.decide("unreadable"), "reject")

    def test_an_unsigned_edge_is_held_to_the_window_it_states(self):
        """2026-09-28: the window was read only for a SIGNED edge, so an unsigned (legacy) edge
        that its authority's own manifest said had ended still granted acceptance. One that
        states no window is legacy and stays accepted: the published cross-authority vectors
        carry exactly that edge."""
        for window, want in (("unsigned-open", "accept"), ("unsigned-closed", "reject"),
                             ("unsigned-unreadable", "reject"), ("unsigned-no-window", "accept")):
            with self.subTest(window=window):
                self.assertEqual(self.decide(window), want)


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class ExchangeEdgeSignatureTests(unittest.TestCase):
    """2026-10-15: the exchange paths counted any edge naming the requester's key, so a badly
    signed edge, or one signed by a key the manifest does not anchor, authorized the requester
    (WIRE-SPEC 3.14 refuses both). One exchange and four genuine, fresh manifests that differ
    only in the requester's edge."""

    @classmethod
    def setUpClass(cls):
        cls.f = _testdata("exchange-edge-signature.json")

    def verdicts(self, name):
        f, now = self.f, self.f["_fixture"]["now"]
        m = [f["manifests"][name]]
        q = pv.verify_exchange_request(f["request"], trusted_manifests=m, now=now)
        r = pv.verify_exchange_receipt(f["receipt"], now=now, trusted_manifests=m)
        self.assertTrue(q.authentic and r.authentic, (q.note, r.note))
        return q, r

    def test_a_badly_signed_or_unanchored_edge_authorizes_nothing(self):
        for name in ("badly-signed", "stranger"):
            for v in self.verdicts(name):
                self.assertIs(v.requester_authorized, False, name)
                self.assertIsNone(v.attestation_signed, name)

    def test_the_verdict_says_whether_the_edge_was_signed(self):
        for name, signed in (("signed", True), ("unsigned", False)):
            for v in self.verdicts(name):
                self.assertEqual((v.requester_authorized, v.attestation_signed), (True, signed), name)


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class TimestampAnchorHeldOutTests(unittest.TestCase):
    """2026-09-23: ten of verify_timestamp_anchor's rules removed in turn; nine survived this
    suite and the conformance runner. Several sit BEFORE a signature check, so a test that
    alters a signed field is refused by the signature and not by the rule; those tests replace
    the one signature verdict, so only the rule named can refuse. The base is the genuine,
    twice-witnessed anchor in the published vectors."""

    def setUp(self):
        import copy
        self.ts = copy.deepcopy(_conformance_vector("timestamp-anchor-witnessed.json"))
        self.cos = self.ts["anchor"]["cosignatures"]
        self.both = [c["public_key_hex"] for c in self.cos]
        self.log_key = _conformance_log_key("timestamp-anchor-witnessed")

    def verdict(self, trusted=None, threshold=2, **kw):
        kw.setdefault("log_key", self.log_key)
        return pv.verify_timestamp_anchor(self.ts, trusted_witnesses=self.both if trusted is None else trusted,
                                          threshold=threshold, **kw)

    def test_the_genuine_anchor_is_anchored_and_witnessed(self):
        v = self.verdict()
        self.assertTrue(v.anchored, v.note)
        self.assertTrue(v.witnessed)
        self.assertEqual(v.cosigner_count, 2)

    def test_no_log_key_anchors_nothing(self):
        v = self.verdict(log_key=None)
        self.assertFalse(v.anchored)
        self.assertEqual(v.note, "no log key was named: the head must be signed by a log key the caller names")

    def test_a_proof_for_another_entry_does_not_anchor(self):
        self.ts["anchor"]["proof"]["entry_hex"] = "00" * 32
        self.assertFalse(self.verdict().anchored)

    def test_a_proof_naming_another_root_does_not_anchor(self):
        self.ts["anchor"]["proof"]["root_hash_hex"] = "00" * 32
        self.assertFalse(self.verdict().anchored)

    def test_an_unauthentic_head_does_not_anchor(self):
        sth = self.ts["anchor"]["sth"]
        sth["signature_hex"] = ("0" if sth["signature_hex"][0] != "0" else "1") + sth["signature_hex"][1:]
        v = self.verdict()
        self.assertFalse(v.sth_authentic)
        self.assertFalse(v.anchored)

    def test_a_head_by_another_log_key_does_not_anchor(self):
        self.assertFalse(self.verdict(log_key="ab" * 1952).anchored)

    def test_a_head_from_another_log_does_not_anchor(self):
        from unittest import mock
        self.ts["anchor"]["sth"]["log_id"] = "some-other-log"
        with mock.patch.object(pv, "verify_signed_artifact", return_value=pv.ArtifactVerdict(True, None)):
            self.assertFalse(self.verdict().anchored)

    def test_only_trusted_distinct_witnesses_count(self):
        v = self.verdict(trusted=self.both[:1])
        self.assertEqual((v.cosigner_count, v.witnessed), (1, False), "an untrusted cosigner counted")
        self.ts["anchor"]["cosignatures"] = [self.cos[0], dict(self.cos[0])]
        v = self.verdict()
        self.assertEqual((v.cosigner_count, v.witnessed), (1, False), "one witness counted twice")

    def test_a_cosignature_of_another_head_does_not_count(self):
        from unittest import mock
        for field, value in (("tree_size", 5), ("root_hash_hex", "00" * 32)):
            with self.subTest(field=field):
                self.setUp()
                self.cos[1][field] = value
                with mock.patch.object(pv, "verify_cosignature", return_value=pv.ArtifactVerdict(True, None)):
                    v = self.verdict()
                self.assertEqual((v.cosigner_count, v.witnessed), (1, False))


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class TimestampAnchorNamesItsLogKeyTests(unittest.TestCase):
    """A head anchors a timestamp only under the log key the caller names. The published base
    anchor, and the same anchor with its head re-signed by a key no case names
    (conformance/make_stranger_head_vectors.py): only the signer differs."""

    NO_LOG_KEY = "no log key was named: the head must be signed by a log key the caller names"

    def setUp(self):
        self.base = _conformance_vector("timestamp-anchor-variants-base.json")
        self.stranger = _conformance_vector("timestamp-anchor-stranger-head.json")
        self.log_key = _conformance_log_key("timestamp-anchor-variants-base")

    def test_the_log_s_head_under_its_log_key_is_anchored(self):
        v = pv.verify_timestamp_anchor(self.base, log_key=self.log_key)
        self.assertTrue(v.anchored, v.note)

    def test_a_stranger_s_head_with_no_log_key_is_not_anchored(self):
        self.assertTrue(pv.verify_signed_artifact(self.stranger["anchor"]["sth"]).authentic,
                        "control: the stranger's head is authentic under its own key")
        v = pv.verify_timestamp_anchor(self.stranger)
        self.assertFalse(v.anchored)
        self.assertEqual(v.note, self.NO_LOG_KEY)

    def test_a_stranger_s_head_under_the_log_key_is_not_anchored(self):
        v = pv.verify_timestamp_anchor(self.stranger, log_key=self.log_key)
        self.assertFalse(v.anchored)
        self.assertEqual(v.note, "the head is not signed by the expected log key")


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class HostileFieldsAreAVerdictTests(unittest.TestCase):
    """Fields a third party writes, of the wrong JSON type, are refused, never raised.
    2026-09-28, a type sweep of every published case's payload through the conformance adapter:
    three sites raised, while the TypeScript SDK and the detached verifier refused all three.
    `verify_timestamp_anchor` says it is total on hostile input."""

    def test_cosignatures_that_are_not_a_list_witness_nothing(self):
        import copy
        ts = copy.deepcopy(_conformance_vector("timestamp-anchor-witnessed.json"))
        both = [c["public_key_hex"] for c in ts["anchor"]["cosignatures"]]
        key = _conformance_log_key("timestamp-anchor-witnessed")
        v = pv.verify_timestamp_anchor(ts, log_key=key, trusted_witnesses=both, threshold=2)
        self.assertTrue(v.anchored and v.witnessed, v.note)
        for bad in (True, 5):
            with self.subTest(cosignatures=bad):
                ts["anchor"]["cosignatures"] = bad
                v = pv.verify_timestamp_anchor(ts, log_key=key, trusted_witnesses=both, threshold=2)
                self.assertTrue(v.anchored, v.note)
                self.assertFalse(v.witnessed)

    def test_a_format_that_is_not_a_string_is_an_unknown_artifact(self):
        import copy
        key = _conformance_log_key("timestamp-anchor-witnessed")
        for bad in ([], {}, ["polaris-epoch-checkpoint/1"]):
            with self.subTest(format=bad):
                self.assertFalse(pv.verify_signed_artifact({"format": bad}).authentic)
                ts = copy.deepcopy(_conformance_vector("timestamp-anchor-witnessed.json"))
                ts["anchor"]["sth"]["format"] = bad
                self.assertFalse(pv.verify_timestamp_anchor(ts, log_key=key).anchored)

    def test_a_revocation_feed_that_is_not_an_object_rejects(self):
        f = _testdata("federation-variants.json")

        def decide(feed):
            return pv.verify_cross_authority(f["pack"], f["_fixture"]["context_id"], [f["manifests"]["base"]],
                                             [f["trusted_anchor"]], feed, now=f["_fixture"]["now"]).decision
        self.assertEqual(decide(f["feeds"]["clean"]), "accept")
        for bad in (True, 5, "feed", [f["feeds"]["clean"]]):
            with self.subTest(feed=type(bad).__name__):
                self.assertEqual(decide(bad), "reject")

    def test_manifests_that_are_not_a_list_are_no_manifests(self):
        """2026-09-30: `manifests or []` let `true` and `5` reach the loop, which raised
        TypeError; the detached verifier reads a manifest set that is not a list as none."""
        f = _testdata("federation-variants.json")

        def decide(manifests):
            return pv.verify_cross_authority(f["pack"], f["_fixture"]["context_id"], manifests,
                                             [f["trusted_anchor"]], None, now=f["_fixture"]["now"]).decision
        self.assertEqual(decide([f["manifests"]["base"]]), "accept")
        for bad in (True, 5, "manifests", f["manifests"]["base"]):
            with self.subTest(manifests=type(bad).__name__):
                self.assertEqual(decide(bad), "reject")

    def test_the_conformance_adapter_answers_a_binding_that_is_not_an_object(self):
        import contextlib
        import io
        from unittest import mock
        sys.path.insert(0, os.path.join(_ROOT, "conformance"))
        import run_conformance
        from polaris_verify import conformance as adapter
        payload = next(p for n, p, e in run_conformance._load_cases() if n == "agent-grant-use-principal-bound")
        payload = dict(payload, binding=True, verifier_scope="rp.example")
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(payload))), contextlib.redirect_stdout(out):
            self.assertEqual(adapter.main([]), 0)
        verdict = json.loads(out.getvalue())
        self.assertFalse(verdict["principal_bound"])
        self.assertIsNone(verdict["pairwise_handle"])


class _Key:
    """An ML-DSA-65 key made by the test, signing each artifact the way its authority does:
    SHA3-256 over the canonical JSON of the format's signed fields (a pack: of its serial)."""

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import mldsa
        self._sk = mldsa.MLDSA65PrivateKey.generate()
        self.pk = self._sk.public_key().public_bytes_raw().hex()

    def sign(self, body):
        import hashlib
        body = dict(body)
        body.pop("signature_hex", None)
        body.pop("public_key_hex", None)
        digest = hashlib.sha3_256(pv._canonical(body, pv._ARTIFACT_KEYS[body["format"]])).digest()
        return dict(body, signature_hex=self._sk.sign(digest).hex(), public_key_hex=self.pk)

    def pack(self, token_value):
        return {"format": "polaris-authenticity-pack/1", "token_value": token_value, "algorithm": "ML-DSA-65",
                "public_key_hex": self.pk, "signature_hex": self._sk.sign(pv._digest(token_value)).hex()}


_XA_NOW = "2026-05-01T00:00:30Z"
_XA_ISSUED = "2026-05-01T00:00:00Z"
_XA_EXPIRES = "2026-05-02T00:00:00Z"
_XA_HOME = {"agency_id": 1, "name": "Home Authority"}
_XA_ISSUER = {"agency_id": 2, "name": "Issuing Authority"}


def _xa_checkpoint(authority):
    """An epoch checkpoint in the shape the relying-party API serves it (WIRE-SPEC 3.2)."""
    return {"format": "polaris-epoch-checkpoint/1", "authority": authority,
            "epoch": {"number": 7, "root_hex": "ab" * 32, "committed_count": 3, "valid_until": None},
            "prev": {"number": 6, "root_hex": "cd" * 32}, "as_of": _XA_ISSUED,
            "issued_at": _XA_ISSUED, "expires_at": _XA_EXPIRES, "algorithm": "ML-DSA-65"}


def _xa_feed(authority, leaves, issued=_XA_ISSUED, expires=_XA_EXPIRES):
    leaves = sorted({x.lower() for x in leaves})
    return {"format": "polaris-revocation-feed/1", "authority": authority, "epoch_number": 7,
            "as_of": issued, "revoked_root_hex": pv._revoked_root(leaves), "revoked_count": len(leaves),
            "revoked_leaves": leaves, "issued_at": issued, "expires_at": expires, "algorithm": "ML-DSA-65"}


def _xa_manifest(authority, anchor_keys, attestations):
    return {"format": "polaris-federation-manifest/1", "authority": authority,
            "anchors": [{"public_key_hex": k, "status": "active"} for k in anchor_keys],
            "attestations": attestations, "epoch": None, "revocation": None,
            "issued_at": _XA_ISSUED, "expires_at": _XA_EXPIRES, "algorithm": "ML-DSA-65"}


def _xa_edge(attested_key, signer=None, attesting=_XA_HOME):
    """A trust edge naming `attested_key` in context 1: unsigned (the operator's word carried by
    the manifest's signature), or signed by `signer` in the attesting agency's name."""
    edge = {"attesting_agency_id": attesting["agency_id"], "attested_agency_id": 9,
            "attested_public_key_hex": attested_key, "context_id": 1}
    if signer is None:
        return edge
    return signer.sign(dict(edge, format="polaris-trust-attestation/1", attested_date="2026-04-30",
                            valid_until="2026-06-01T00:00:00Z", algorithm="ML-DSA-65"))


class ReSignedHostileFieldsTests(unittest.TestCase):
    """2026-10-29, a red-team pass that re-signs a hostile field under a key the verifier checks:
    the signature verifies, so only the rule behind it can refuse. Each answer is the detached
    verifier's, which already gave it."""

    @classmethod
    def setUpClass(cls):
        if not _mldsa_available():
            raise unittest.SkipTest("cryptography lacks ML-DSA-65")
        cls.key, cls.home, cls.issuer = _Key(), _Key(), _Key()

    def window(self, **fields):
        return dict({"issued_at": _XA_ISSUED, "expires_at": _XA_EXPIRES, "algorithm": "ML-DSA-65"}, **fields)

    def test_a_signed_collection_that_is_not_a_list_is_a_refusal_not_a_raise(self):
        pk = self.key.pk
        for label, body, field, note in (
                ("trust list", self.window(format="polaris-trust-list/1", publisher={"agency_id": 1},
                                           keys=[{"agency_id": 1, "public_key_hex": pk, "status": "active"}]),
                 "keys", "not signed by a key it lists as active"),
                ("registry", self.window(format="polaris-registry/1", publisher={"agency_id": 1},
                                         authorities=[{"agency_id": 1, "public_key_hex": pk, "status": "active"}]),
                 "authorities", "not signed by the key it lists"),
                ("manifest", _xa_manifest(_XA_HOME, [pk], []), "anchors", "not signed by one of its own")):
            with self.subTest(artifact=label):
                self.assertIs(pv.verify_signed_artifact(self.key.sign(body), now=_XA_NOW).authentic, True, "control")
                for bad in (1, True, 1.5):
                    v = pv.verify_signed_artifact(self.key.sign(dict(body, **{field: bad})), now=_XA_NOW)
                    self.assertIs(v.authentic, False, "%s %s=%r" % (label, field, bad))
                    self.assertIn(note, v.note or "")

    def test_attestations_that_are_not_a_list_carry_no_edge(self):
        pack = self.issuer.pack("XA-ATT-0001")

        def decide(attestations):
            m = self.home.sign(_xa_manifest(_XA_HOME, [self.home.pk], attestations))
            return pv.verify_cross_authority(pack, 1, [m], [self.home.pk], None, now=_XA_NOW).decision
        self.assertEqual(decide([_xa_edge(self.issuer.pk)]), "accept", "control")
        for bad in (1, True):
            with self.subTest(attestations=bad):
                self.assertEqual(decide(bad), "reject")

    def test_a_signed_window_that_is_not_an_instant_is_not_fresh(self):
        body = self.window(format="polaris-trust-list/1", publisher={"agency_id": 1},
                           keys=[{"agency_id": 1, "public_key_hex": self.key.pk, "status": "active"}])
        self.assertIs(pv.verify_signed_artifact(self.key.sign(body), now=_XA_NOW).fresh, True, "control")
        for field in ("issued_at", "expires_at"):
            for bad in ("x", None, "2026-13-45T99:99:99Z"):
                with self.subTest(field=field, value=bad):
                    v = pv.verify_signed_artifact(self.key.sign(dict(body, **{field: bad})), now=_XA_NOW)
                    self.assertEqual((v.authentic, v.fresh), (True, False))
                    self.assertIn("not valid instants", v.note or "")
        import hashlib
        assertion = self.window(format="polaris-status-assertion/1", token_value="T", status="ACTIVE",
                                public_key_hex=self.key.pk)
        for bad, fresh in ((_XA_EXPIRES, True), ("x", False), (None, False)):
            with self.subTest(status_assertion_expires_at=bad):
                a = dict(assertion, expires_at=bad)
                a["signature_hex"] = self.key._sk.sign(
                    hashlib.sha3_256(pv._canonical(a, pv._STATUS_ASSERTION_KEYS)).digest()).hex()
                v = pv.verify_status_assertion(a, now=_XA_NOW)
                self.assertEqual((v.authentic, v.fresh), (True, fresh))
        self.assertIsNone(pv.verify_signed_artifact(self.key.sign(body), now="not a time").fresh,
                          "a caller's clock that does not parse is not the artifact's window")

    def test_a_signed_id_token_window_that_is_not_an_instant_is_not_fresh(self):
        tok = {"format": "polaris-id-token/1", "iss": "https://issuer.example", "sub": "ab" * 32,
               "aud": "rp-1", "nonce": "n-1", "context_id": 1, "disclosure_level": 1,
               "acr": "urn:polaris:acr:1", "enrollment": None, "auth_time": _XA_ISSUED,
               "iat": _XA_ISSUED, "exp": _XA_EXPIRES, "algorithm": "ML-DSA-65"}
        self.assertIs(pv.verify_id_token(self.key.sign(tok), now=_XA_NOW).fresh, True, "control")
        self.assertIs(pv.verify_id_token(self.key.sign(dict(tok, exp=_XA_ISSUED)), now=_XA_NOW).fresh, False,
                      "expired")
        for field, bad in (("exp", None), ("exp", "x"), ("exp", 5), ("iat", None), ("iat", "x")):
            with self.subTest(field=field, value=bad):
                v = pv.verify_id_token(self.key.sign(dict(tok, **{field: bad})), now=_XA_NOW)
                self.assertEqual((v.authentic, v.fresh), (True, False))
                self.assertIn("not valid instants", v.note or "")
        self.assertIsNone(pv.verify_id_token(self.key.sign(dict(tok, exp=None)), now="not a time").fresh,
                          "a caller's clock that does not parse is not the token's window")

    def test_a_signed_statement_that_is_not_json_is_refused_not_raised(self):
        import hashlib
        import json
        import sys
        tok = {"format": "polaris-id-token/1", "iss": "https://issuer.example", "sub": "ab" * 32,
               "aud": "rp-1", "nonce": "n-1", "context_id": 1, "disclosure_level": 1,
               "acr": "urn:polaris:acr:1", "enrollment": None, "auth_time": _XA_ISSUED,
               "iat": _XA_ISSUED, "exp": _XA_EXPIRES, "algorithm": "ML-DSA-65"}

        def signed(body):
            # The bytes Python's json writes by default, NaN and Infinity included, with no limit
            # on an integer's digits: what a signer outside JSON would sign.
            limit = sys.get_int_max_str_digits()
            sys.set_int_max_str_digits(0)
            try:
                text = json.dumps({k: body.get(k) for k in pv._ARTIFACT_KEYS[body["format"]]},
                                  sort_keys=True, separators=(",", ":"))
            finally:
                sys.set_int_max_str_digits(limit)
            return dict(body, signature_hex=self.key._sk.sign(hashlib.sha3_256(text.encode()).digest()).hex(),
                        public_key_hex=self.key.pk)
        self.assertIs(pv.verify_id_token(signed(tok), now=_XA_NOW).authentic, True, "control")
        for value in (float("nan"), float("inf"), float("-inf"), 10 ** 4999):
            with self.subTest(context_id=type(value).__name__ + ("" if isinstance(value, int) else repr(value))):
                v = pv.verify_id_token(signed(dict(tok, context_id=value)), now=_XA_NOW)
                self.assertIs(v.authentic, False)
                self.assertEqual(v.note, pv._NOT_JSON)
        for text in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                pv._json_loads(text)

    def test_an_agent_proof_is_made_inside_its_grant_and_not_ahead_of_the_clock(self):
        grant = {"grant_id": "g-1", "agent_public_key_hex": "ab", "agent_algorithm": "ML-DSA-65",
                 "issued_at": _XA_ISSUED, "expires_at": _XA_EXPIRES}
        proof = {"format": "polaris-agent-proof/1", "grant_id": "g-1", "public_key_hex": "ab",
                 "algorithm": "ML-DSA-65", "action": "read", "service_nonce": "n", "issued_at": _XA_NOW}
        self.assertIs(pv.agent_proof_proves(proof, grant, "read", "n", now=_XA_NOW), True, "control")
        for label, made in (("made as the grant opens", _XA_ISSUED),
                            ("60 seconds ahead of the clock", "2026-05-01T00:01:30Z")):
            with self.subTest(case=label):
                self.assertIs(pv.agent_proof_proves(dict(proof, issued_at=made), grant, "read", "n", now=_XA_NOW), True)
        for label, made, now in (("a second before the grant", "2026-04-30T23:59:59Z", _XA_NOW),
                                 ("as the grant lapses", _XA_EXPIRES, _XA_EXPIRES),
                                 ("after the grant", "2099-01-01T00:00:00Z", "2099-01-01T00:00:00Z"),
                                 ("61 seconds ahead of the clock", "2026-05-01T00:01:31Z", _XA_NOW),
                                 ("not an instant", "x", _XA_NOW),
                                 ("absent", None, _XA_NOW)):
            with self.subTest(case=label):
                self.assertIs(pv.agent_proof_proves(dict(proof, issued_at=made), grant, "read", "n", now=now), False)
        self.assertIs(pv.agent_proof_proves(proof, dict(grant, expires_at="x"), "read", "n", now=_XA_NOW), False,
                      "a grant window that is not an instant")
        self.assertIs(pv.agent_proof_proves(proof, dict(grant, issued_at="x"), "read", "n", now=_XA_NOW), False,
                      "a grant start that is not an instant")
        self.assertIs(pv.agent_proof_proves(proof, grant, "read", "n", now="not a time"), False)

    def test_a_mint_without_algorithm_is_the_set_its_key_length_identifies(self):
        import hashlib
        from cryptography.hazmat.primitives.asymmetric import mldsa
        body = {"format": "polaris-exchange-mint/1", "requester_public_key_hex": "ab" * 1952, "context_id": 1,
                "request_hash": "cd" * 32, "response_hash": "ef" * 32, "responder_agency_id": 1,
                "occurred_at": _XA_ISSUED}
        mint = self.key.sign(body)
        self.assertNotIn("algorithm", mint)
        self.assertIs(pv.verify_exchange_mint(mint, self.key.pk).authentic, True, "control: no label, an ML-DSA-65 key")
        self.assertIs(pv.verify_signed_artifact(dict(mint, algorithm=None)).authentic, True, "null is no label")
        if not hasattr(mldsa, "MLDSA87PrivateKey"):
            self.skipTest("cryptography without ML-DSA-87: the 87 case is not measured here")
        sk87 = mldsa.MLDSA87PrivateKey.generate()
        m87 = dict(body, public_key_hex=sk87.public_key().public_bytes_raw().hex(), signature_hex=sk87.sign(
            hashlib.sha3_256(pv._canonical(body, pv._ARTIFACT_KEYS[body["format"]])).digest()).hex())
        self.assertIs(pv.verify_exchange_mint(m87).authentic, True, "no label, an ML-DSA-87 key")
        for label, bad in (("a label outside the accepted set", dict(mint, algorithm="ML-DSA-44")),
                           ("a label the key does not fit", dict(mint, algorithm="ML-DSA-87")),
                           ("a key no accepted set fits", dict(mint, public_key_hex="ab" * 1000))):
            with self.subTest(case=label):
                v = pv.verify_exchange_mint(bad)
                self.assertIs(v.authentic, False)
                self.assertTrue(v.note, label)


class OnlyARevocationFeedAnswersForRevocationTests(unittest.TestCase):
    """verify_cross_authority reads a supplied revocation feed only when its `format` is
    polaris-revocation-feed/1, as polaris-verify's verify_revocation_feed does. Another artifact
    the issuer's key signed is refused, and the feed's other verdicts are unchanged."""

    @classmethod
    def setUpClass(cls):
        if not _mldsa_available():
            raise unittest.SkipTest("cryptography lacks ML-DSA-65")
        cls.home, cls.issuer, cls.stranger = _Key(), _Key(), _Key()
        cls.tv = "XA-FEED-0001"
        cls.pack = cls.issuer.pack(cls.tv)
        cls.leaf = pv._sha3_hex(cls.tv)
        cls.manifest = cls.home.sign(_xa_manifest(_XA_HOME, [cls.home.pk], [_xa_edge(cls.issuer.pk)]))

    def decide(self, feed):
        return pv.verify_cross_authority(self.pack, 1, [self.manifest], [self.home.pk], feed, now=_XA_NOW)

    def test_an_artifact_of_another_format_signed_by_the_issuer_is_refused_as_the_feed(self):
        checkpoint = self.issuer.sign(_xa_checkpoint(_XA_ISSUER))
        for label, feed in (
                ("the issuer's epoch checkpoint", checkpoint),
                ("the issuer's epoch checkpoint with an unsigned revoked_leaves", dict(checkpoint, revoked_leaves=[])),
                ("a manifest the issuer's key signed",
                 self.issuer.sign(_xa_manifest(_XA_ISSUER, [self.issuer.pk], [])))):
            with self.subTest(case=label):
                self.assertTrue(pv.verify_signed_artifact(feed, now=_XA_NOW).authentic,
                                "%s is authentic as itself" % label)
                v = self.decide(feed)
                self.assertEqual((v.decision, v.reason),
                                 ("reject", "the revocation feed is not a polaris-revocation-feed/1"), label)

    def test_a_real_feed_decides_as_before(self):
        self.assertEqual(self.decide(None).decision, "accept", "no feed: the attestation decision alone")
        self.assertEqual(self.decide(self.issuer.sign(_xa_feed(_XA_ISSUER, ["ef" * 32]))).decision, "accept",
                         "the issuer's real feed listing another leaf")
        v = self.decide(self.issuer.sign(_xa_feed(_XA_ISSUER, [self.leaf])))
        self.assertEqual(v.decision, "reject")
        self.assertIn("revoked", v.reason)
        for label, feed in (
                ("a feed signed by a stranger", self.stranger.sign(_xa_feed(_XA_ISSUER, []))),
                ("an expired real feed", self.issuer.sign(_xa_feed(_XA_ISSUER, [], issued="2026-04-01T00:00:00Z",
                                                                    expires="2026-04-02T00:00:00Z")))):
            with self.subTest(case=label):
                v = self.decide(feed)
                self.assertEqual(v.decision, "reject", label)
                self.assertIn("not authentic, fresh, and bound", v.reason)


class OnlyAFederationManifestIsReadAsOneTests(unittest.TestCase):
    """verify_cross_authority, verify_exchange_request and verify_exchange_receipt read trust
    edges only off an object whose `format` is polaris-federation-manifest/1, as polaris-verify's
    verify_manifest does. An epoch checkpoint or a revocation feed signed by the trusted key, with
    an edge (and an anchor) carried beside its signed fields, is not read as a manifest, with
    require_signed_attestation off and on."""

    @classmethod
    def setUpClass(cls):
        if not _mldsa_available():
            raise unittest.SkipTest("cryptography lacks ML-DSA-65")
        cls.home, cls.own = _Key(), _Key()
        cls.pack = cls.own.pack("XA-MANIFEST-0001")
        unsigned, signed = _xa_edge(cls.own.pk), _xa_edge(cls.own.pk, signer=cls.own)
        own_anchor = [{"public_key_hex": cls.own.pk, "status": "active"}]
        checkpoint = cls.home.sign(_xa_checkpoint(_XA_HOME))
        feed = cls.home.sign(_xa_feed(_XA_HOME, []))
        cls.substitutes = (
            ("an epoch checkpoint carrying an edge", dict(checkpoint, attestations=[unsigned])),
            ("a revocation feed carrying an edge", dict(feed, attestations=[unsigned])),
            ("an epoch checkpoint carrying an anchor and an edge it signed",
             dict(checkpoint, anchors=own_anchor, attestations=[signed])),
            ("a revocation feed carrying an anchor and an edge it signed",
             dict(feed, anchors=own_anchor, attestations=[signed])))
        cls.real = cls.home.sign(_xa_manifest(_XA_HOME, [cls.home.pk], [unsigned]))
        cls.real_signed = cls.home.sign(_xa_manifest(_XA_HOME, [cls.home.pk],
                                                     [_xa_edge(cls.own.pk, signer=cls.home)]))
        body = {"account": "notional-7", "ask": "balance"}
        cls.request = cls.own.sign({
            "format": "polaris-exchange-request/1", "requester": {"agency_id": 9, "public_key_hex": cls.own.pk},
            "target": {"agency_id": 1}, "context_id": 1,
            "request_hash": pv._sha3_hex(json.dumps(body, sort_keys=True, separators=(",", ":"))),
            "nonce": "n-1", "issued_at": _XA_ISSUED, "algorithm": "ML-DSA-65"})
        cls.receipt = cls.home.sign({
            "format": "polaris-exchange-receipt/1", "requester": {"agency_id": 9, "public_key_hex": cls.own.pk},
            "responder": {"agency_id": 1}, "context_id": 1, "request_hash": "aa" * 32,
            "response_hash": "bb" * 32, "authorized_via": None, "occurred_at": _XA_ISSUED,
            "algorithm": "ML-DSA-65"})

    def decide(self, manifest, require_signed):
        return pv.verify_cross_authority(self.pack, 1, [manifest], [self.home.pk], None, now=_XA_NOW,
                                         require_signed_attestation=require_signed)

    def test_another_format_carrying_an_edge_is_not_a_manifest_for_the_cross_authority_decision(self):
        for label, sub in self.substitutes:
            self.assertTrue(pv.verify_signed_artifact(sub, now=_XA_NOW).authentic, "%s is authentic as itself" % label)
            for require_signed in (False, True):
                with self.subTest(case=label, require_signed_attestation=require_signed):
                    v = self.decide(sub, require_signed)
                    self.assertEqual((v.decision, v.issuer_trusted, v.via), ("reject", False, None), label)

    def test_another_format_carrying_an_edge_is_not_a_manifest_for_an_exchange_request(self):
        for label, sub in self.substitutes:
            with self.subTest(case=label):
                v = pv.verify_exchange_request(self.request, trusted_manifests=[sub], now=_XA_NOW)
                self.assertTrue(v.authentic, v.note)
                self.assertEqual((v.requester_authorized, v.attestation_signed), (False, None), label)

    def test_another_format_carrying_an_edge_is_not_a_manifest_for_an_exchange_receipt(self):
        for label, sub in self.substitutes:
            with self.subTest(case=label):
                v = pv.verify_exchange_receipt(self.receipt, now=_XA_NOW, trusted_manifests=[sub])
                self.assertTrue(v.authentic, v.note)
                self.assertEqual((v.requester_authorized, v.via, v.attestation_signed), (False, None, None), label)

    def test_a_real_manifest_decides_as_before(self):
        v = self.decide(self.real, False)
        self.assertEqual((v.decision, v.via, v.attestation_signed), ("accept", _XA_HOME, False))
        self.assertEqual(self.decide(self.real, True).decision, "reject", "an unsigned edge, a signature required")
        v = self.decide(self.real_signed, True)
        self.assertEqual((v.decision, v.via, v.attestation_signed), ("accept", _XA_HOME, True))
        for man, signed in ((self.real, False), (self.real_signed, True)):
            q = pv.verify_exchange_request(self.request, trusted_manifests=[man], now=_XA_NOW)
            self.assertEqual((q.requester_authorized, q.attestation_signed), (True, signed))
            r = pv.verify_exchange_receipt(self.receipt, now=_XA_NOW, trusted_manifests=[man])
            self.assertEqual((r.requester_authorized, r.via, r.attestation_signed), (True, _XA_HOME, signed))


@unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
class TrustListGuardsTheDecisionTests(unittest.TestCase):
    """WIRE-SPEC section 4, rule 4: verify_cross_authority reads the relying party's trust list for
    the issuer's key and for the key of the authority that vouches for the issuer, as polaris-verify
    does. H and K are trusted authorities, L the list's publisher, also trusted, I the issuer both
    vouch for, X an issuer H vouches for and no list carries, S a stranger, R a second active root
    of H."""

    COMPROMISED = {"status": "compromised", "compromised_at": "2026-04-01T00:00:00Z"}
    RETIRED = {"status": "retired", "retired_at": "2026-04-01T00:00:00Z"}
    ISSUER = "the issuer key is listed COMPROMISED by a trusted trust list"
    VOUCHER = ("the key of the authority that vouches for this issuer is listed COMPROMISED "
               "by a trusted trust list")

    @classmethod
    def setUpClass(cls):
        cls.key = {n: _Key() for n in "HKLIXSR"}
        cls.who = {n: {"agency_id": i + 1, "name": n} for i, n in enumerate("HKLIXS")}

        def manifest(name, issuers):
            return cls.key[name].sign(_xa_manifest(cls.who[name], [cls.key[name].pk],
                                                   [_xa_edge(cls.key[i].pk) for i in issuers]))
        cls.h, cls.k = manifest("H", "IX"), manifest("K", "I")
        cls.pack = {n: cls.key[n].pack("XA-LIST-" + n) for n in "IX"}

    def by_two_roots(self, *edges):
        """A manifest of H with two active roots, signed by the first, H, carrying `edges`: (issuer, signer)."""
        return self.key["H"].sign(_xa_manifest(self.who["H"], [self.key["H"].pk, self.key["R"].pk], [
            _xa_edge(self.key[i].pk, s and self.key[s], self.who["H"]) for i, s in edges]))

    def trust_list(self, signer="L", issued=_XA_ISSUED, expires=_XA_EXPIRES, before=(), after=(), **changed):
        def more(entries):      # (key, changes), under another agency
            return [dict({"agency_id": 77, "public_key_hex": self.key[n].pk, "status": "active"}, **c) for n, c in entries]
        keys = more(before) + [
            dict({"agency_id": self.who[n]["agency_id"], "public_key_hex": self.key[n].pk, "status": "active",
                  "registered_at": "2026-01-01T00:00:00Z"}, **changed.get(n, {})) for n in "HKLI"] + more(after)
        if signer not in "HKLI":
            keys.append({"agency_id": self.who[signer]["agency_id"], "public_key_hex": self.key[signer].pk,
                         "status": "active"})
        return self.key[signer].sign({"format": "polaris-trust-list/1", "publisher": self.who[signer], "keys": keys,
                                      "issued_at": issued, "expires_at": expires, "algorithm": "ML-DSA-65"})

    def verdict(self, who="I", manifests=None, now=_XA_NOW, **kw):
        return pv.verify_cross_authority(self.pack[who], 1, [self.h] if manifests is None else manifests,
                                         [self.key[n].pk for n in "HKL"], None, now=now, **kw)

    def said(self, v):
        return v.decision, v.reason, v.key_status, v.voucher_key_status

    def test_a_compromised_issuer_key_is_refused(self):
        v = self.verdict(trust_list=self.trust_list(I=self.COMPROMISED))
        self.assertEqual(self.said(v), ("reject", self.ISSUER, "compromised", "active"))
        self.assertIs(v.issuer_trusted, False)

    def test_a_compromised_voucher_key_is_refused_also_for_an_issuer_in_no_list(self):
        tl = self.trust_list(H=self.COMPROMISED)
        for who, listed in (("I", "active"), ("X", "unlisted")):
            with self.subTest(issuer=who):
                v = self.verdict(who, trust_list=tl)
                self.assertEqual(self.said(v), ("reject", self.VOUCHER, listed, "compromised"))
                self.assertEqual((v.issuer_trusted, v.via, v.attestation_signed), (False, None, None))

    def test_a_refused_voucher_is_passed_over_for_another_that_vouches(self):
        for state in (self.COMPROMISED, {"status": "suspended"}):
            tl = self.trust_list(H=state)
            for order in ([self.h, self.k], [self.k, self.h]):
                with self.subTest(state=state["status"], first=order[0]["authority"]["name"]):
                    v = self.verdict(manifests=order, trust_list=tl)
                    self.assertEqual(self.said(v), ("accept", None, "active", "active"))
                    self.assertEqual(v.via, self.who["K"])

    def test_the_first_voucher_refused_is_the_one_named(self):
        """In the order the manifests, and the attestations in each, were given."""
        tl = self.trust_list(H=self.COMPROMISED, K={"status": "suspended"})
        two = self.trust_list(after=[("R", self.COMPROMISED), ("S", {"status": "suspended"})])

        def one_manifest(*signers):
            return [self.key["H"].sign(_xa_manifest(self.who["H"], [self.key[n].pk for n in "HRS"], [
                _xa_edge(self.key["I"].pk, self.key[s], self.who["H"]) for s in signers]))]
        for label, given, manifests, word in (("H, K", tl, [self.h, self.k], "compromised"),
                                              ("K, H", tl, [self.k, self.h], "unknown"),
                                              ("R, S", two, one_manifest("R", "S"), "compromised"),
                                              ("S, R", two, one_manifest("S", "R"), "unknown")):
            with self.subTest(order=label):
                v = self.verdict(manifests=manifests, trust_list=given)
                self.assertEqual((v.decision, v.key_status, v.voucher_key_status), ("reject", "active", word))
                self.assertIn("listed COMPROMISED" if word == "compromised" else "does not recognize", v.reason)

    def test_an_instant_that_cannot_be_read_counts_against_the_key(self):
        """WIRE-SPEC 3.19, by the word on the verdict: neither refuses the decision."""
        early, late = "2026-04-01T00:00:00Z", "2027-01-01T00:00:00Z"
        for bad in ("soon", "", 5, False):
            for state, word in (({"retired_at": bad}, "retired"), ({"retired_at": bad, "registered_at": late}, "unlisted"),
                                ({"registered_at": bad}, "unlisted"), ({"registered_at": bad, "retired_at": early}, "retired"),
                                ({"registered_at": bad, "retired_at": late}, "unlisted"),
                                ({"registered_at": bad, "retired_at": bad}, "retired"),
                                ({"registered_at": bad, "status": "retired"}, "retired")):
                with self.subTest(unreadable=repr(bad), state={k: v for k, v in state.items() if v is not bad}):
                    self.assertEqual(self.said(self.verdict(trust_list=self.trust_list(I=state))), ("accept", None, word, "active"))
                    self.assertEqual(self.said(self.verdict(trust_list=self.trust_list(H=state))), ("accept", None, "active", word))
            for state, word in (({"registered_at": bad, "status": "compromised"}, "compromised"),
                                ({"registered_at": bad, "status": "suspended"}, "unknown")):
                with self.subTest(unreadable=repr(bad), status=state["status"]):
                    v = self.verdict(trust_list=self.trust_list(I=state))
                    self.assertEqual((v.decision, v.key_status), ("reject", word))
        v = self.verdict(trust_list=self.trust_list(I={"registered_at": None, "retired_at": None, "compromised_at": None}))
        self.assertEqual(self.said(v), ("accept", None, "active", "active"), "null is absent, not unreadable")

    def test_both_keys_compromised_names_the_issuer_and_reports_both(self):
        v = self.verdict(trust_list=self.trust_list(H=self.COMPROMISED, I=self.COMPROMISED))
        self.assertEqual(self.said(v), ("reject", self.ISSUER, "compromised", "compromised"))

    def test_a_list_that_is_not_usable_is_never_read_as_no_list(self):
        good = self.trust_list()
        for label, tl in (("forged", dict(good, signature_hex=self.h["signature_hex"])),
                          ("edited", dict(good, keys=good["keys"][:-1])),
                          ("stale", self.trust_list(issued="2026-04-01T00:00:00Z", expires="2026-04-02T00:00:00Z")),
                          ("published by a stranger", self.trust_list(signer="S")),
                          ("another artifact", self.h), ("an empty object", {}), ("not an object", "x"),
                          ("an empty list", []), ("false", False)):
            with self.subTest(label):
                v = self.verdict(trust_list=tl)
                self.assertEqual(self.said(v), ("reject", "the supplied trust list is not authentic, fresh and trusted",
                                                None, None))
                self.assertIs(v.issuer_trusted, False)

    def test_a_status_word_outside_the_vocabulary_is_refused_for_either_key(self):
        for word in ("COMPROMISED", "suspended", None, 1):
            with self.subTest(word=word):
                v = self.verdict(trust_list=self.trust_list(I={"status": word}))
                self.assertEqual((v.decision, v.key_status, v.voucher_key_status), ("reject", "unknown", "active"))
                self.assertIn("gives this issuer key a status this verifier does not recognize", v.reason)
                v = self.verdict(trust_list=self.trust_list(H={"status": word}))
                self.assertEqual((v.decision, v.key_status, v.voucher_key_status), ("reject", "active", "unknown"))
                self.assertIn("gives the key of the authority that vouches for this issuer a status", v.reason)

    def test_a_compromise_counts_from_its_own_instant(self):
        at = {"status": "compromised", "compromised_at": "2026-05-01T12:00:00Z"}
        for who, reason in (("I", self.ISSUER), ("H", self.VOUCHER)):
            with self.subTest(key=who):
                tl = self.trust_list(**{who: at})
                self.assertEqual(self.said(self.verdict(trust_list=tl)), ("accept", None, "active", "active"))
                after = self.verdict(trust_list=tl, now="2026-05-01T20:00:00Z")
                self.assertEqual((after.decision, after.reason), ("reject", reason))

    def test_a_key_carried_for_two_agencies_is_read_from_every_entry(self):
        later = {"registered_at": "2027-01-01T00:00:00Z"}
        for label, one, other, word in (("active, compromised", {}, self.COMPROMISED, "compromised"),
                                        ("retired, compromised", self.RETIRED, self.COMPROMISED, "compromised"),
                                        ("not registered yet, compromised", later, self.COMPROMISED, "compromised"),
                                        ("active, an unknown word", {}, {"status": "suspended"}, "unknown"),
                                        ("retired, active", self.RETIRED, {}, "active"),
                                        ("not registered yet, retired", later, self.RETIRED, "retired")):
            decision = "reject" if word in ("compromised", "unknown") else "accept"
            for key in "IH":
                want = (word, "active") if key == "I" else ("active", word)
                for tl in (self.trust_list(before=[(key, one)], **{key: other}),
                           self.trust_list(after=[(key, one)], **{key: other})):
                    with self.subTest(entries=label, key=key, first=tl["keys"][0]["agency_id"]):
                        v = self.verdict(trust_list=tl)
                        self.assertEqual((v.decision, v.key_status, v.voucher_key_status), (decision,) + want)

    def test_a_compromise_counts_whatever_else_its_entry_says(self):
        ahead = "2027-01-01T00:00:00Z"
        for label, state, word in (("registered ahead", dict(self.COMPROMISED, registered_at=ahead), "compromised"),
                                   ("the word active", dict(self.COMPROMISED, status="active"), "compromised"),
                                   ("the word retired", dict(self.COMPROMISED, status="retired"), "compromised"),
                                   ("an unreadable instant", {"compromised_at": "soon"}, "compromised"),
                                   ("an unknown word, registered ahead", {"status": "suspended", "registered_at": ahead}, "unknown")):
            with self.subTest(label):
                v = self.verdict(trust_list=self.trust_list(I=state))
                self.assertEqual((v.decision, v.key_status, v.voucher_key_status), ("reject", word, "active"))
                v = self.verdict(trust_list=self.trust_list(H=state))
                self.assertEqual((v.decision, v.key_status, v.voucher_key_status), ("reject", "active", word))

    def test_the_key_that_signed_the_edge_is_the_vouchers_too(self):
        m = [self.by_two_roots(("I", "R"), ("X", "R"))]
        for strict in (False, True):
            kw = {"manifests": m, "require_signed_attestation": strict}
            for label, state, want in (("active", [("R", {})], ("accept", None, "active", "active")),
                                       ("compromised", [("R", self.COMPROMISED)], ("reject", self.VOUCHER, "active", "compromised")),
                                       ("retired", [("R", self.RETIRED)], ("accept", None, "active", "retired")),
                                       ("not carried", [], ("accept", None, "active", "unlisted"))):
                with self.subTest(second_root=label, strict=strict):
                    self.assertEqual(self.said(self.verdict(trust_list=self.trust_list(after=state), **kw)), want)
            # The other way round: an edge under the good root does not clear the manifest's key.
            v = self.verdict(trust_list=self.trust_list(H=self.COMPROMISED, after=[("R", {})]), **kw)
            self.assertEqual(self.said(v), ("reject", self.VOUCHER, "active", "compromised"))
            v = self.verdict(trust_list=self.trust_list(H=self.RETIRED, after=[("R", {})]), **kw)
            self.assertEqual(self.said(v), ("accept", None, "active", "retired"))
            v = self.verdict("X", trust_list=self.trust_list(after=[("R", self.COMPROMISED)]), **kw)
            self.assertEqual(self.said(v), ("reject", self.VOUCHER, "unlisted", "compromised"))

    def test_a_refused_edge_is_passed_over_for_another(self):
        tl = self.trust_list(after=[("R", self.COMPROMISED)])
        for label, manifests, via in (("the same manifest", [self.by_two_roots(("I", "R"), ("I", "H"))], "H"),
                                      ("unsigned", [self.by_two_roots(("I", "R"), ("I", None))], "H"),
                                      ("another authority", [self.by_two_roots(("I", "R")), self.k], "K")):
            with self.subTest(label):
                v = self.verdict(manifests=manifests, trust_list=tl)
                self.assertEqual(self.said(v), ("accept", None, "active", "active"))
                self.assertEqual(v.via, self.who[via])

    def test_a_list_with_an_entry_that_names_no_readable_key_is_not_usable(self):
        k, unreadable = self.key["I"].pk, "the supplied trust list has an entry whose key cannot be read"
        for bad in (" " + k, k + "\n", "0x" + k, [k], "", None, 7):
            with self.subTest(key=str(bad)[:6]):
                v = self.verdict(trust_list=self.trust_list(I=dict(self.COMPROMISED, public_key_hex=bad)))
                self.assertEqual(self.said(v), ("reject", unreadable, None, None))
        good = self.trust_list()
        for junk in (None, "x", 1, []):
            with self.subTest(entry=junk):
                v = self.verdict(trust_list=self.key["L"].sign(dict(good, keys=[junk] + good["keys"])))
                self.assertEqual(self.said(v), ("reject", unreadable, None, None))
        v = self.verdict(trust_list=self.trust_list(I=dict(self.COMPROMISED, public_key_hex=k.upper())))
        self.assertEqual(self.said(v), ("reject", self.ISSUER, "compromised", "active"), "upper case is readable")
        v = self.verdict(trust_list=self.trust_list(after=[("I", dict(self.COMPROMISED, public_key_hex=k[:-1]))]))
        self.assertEqual(self.said(v), ("accept", None, "active", "active"), "hex digits that are no key")

    def test_a_list_in_the_place_of_a_yes_or_no_is_refused(self):
        import inspect
        m = [self.by_two_roots(("I", "H"))]
        for wrong in (self.trust_list(H=self.COMPROMISED), [], {}):
            with self.subTest(wrong=type(wrong).__name__):
                v = self.verdict(manifests=m, require_signed_attestation=wrong)
                self.assertEqual(self.said(v), ("reject", "require_signed_attestation is a yes or no and was given an "
                                                          "object; pass each option by its name", None, None))
        self.assertEqual(self.verdict(manifests=m, require_signed_attestation=True).decision, "accept", "control")
        self.assertIs(inspect.signature(pv.verify_cross_authority).parameters["trust_list"].kind,
                      inspect.Parameter.KEYWORD_ONLY)

    def test_an_accept_says_what_the_list_knew_and_no_list_leaves_both_empty(self):
        retired = self.RETIRED
        for label, who, tl, want in (("both active", "I", self.trust_list(), ("active", "active")),
                                     ("an unlisted issuer", "X", self.trust_list(), ("unlisted", "active")),
                                     ("a retired issuer key", "I", self.trust_list(I=retired), ("retired", "active")),
                                     ("a retired voucher key", "I", self.trust_list(H=retired), ("active", "retired")),
                                     ("no list", "I", None, (None, None))):
            with self.subTest(label):
                self.assertEqual(self.said(self.verdict(who, trust_list=tl)), ("accept", None) + want)

    def test_no_voucher_and_the_early_refusals(self):
        tl = self.trust_list()
        v = self.verdict("X", manifests=[self.k], trust_list=tl)
        self.assertEqual((v.decision, v.key_status, v.voucher_key_status), ("reject", "unlisted", None))
        for label, v in (("not authentic", pv.verify_cross_authority({}, 1, [self.h], [], trust_list=tl)),
                         ("no anchor", pv.verify_cross_authority(self.pack["I"], 1, [self.h], trust_list=tl))):
            with self.subTest(label):
                self.assertEqual((v.decision, v.key_status, v.voucher_key_status), ("reject", None, None))

    def test_the_lookup_answers_as_polaris_verify_answers(self):
        """key_status_at, over every status word and instant a list can carry: this SDK's answer is
        the detached verifier's."""
        import importlib.util
        name = "polaris_verify_detached_for_key_status"
        spec = importlib.util.spec_from_file_location(name, os.path.join(_ROOT, "scripts", "polaris-verify.py"))
        D = sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(D)
        stamps = (None, "", "2026-05-01", "2026-05-01T12:00:00", "2026-05-01T12:00:00Z", "2026-05-01T12:00:00z",
                  "2026-05-01T14:00:00+02:00", "2026-05-01T07:00:00-05:00", "yesterday", 5, True, ["2026-05-01"])
        instants = (None, "2026-04-30T00:00:00Z", "2026-05-01T12:00:00Z", "2026-05-01T11:59:59Z", "never", "")
        asked, answers = 0, set()
        for status in ("active", "retired", "compromised", "COMPROMISED", "suspended", None, 1, []):
            for field in ("registered_at", "retired_at", "compromised_at"):
                for stamp in stamps:
                    tl = {"keys": [None, {"public_key_hex": "AB", "status": status, field: stamp}]}
                    for at in instants:
                        want = D.key_status_at(tl, "ab", at)
                        self.assertEqual(pv.key_status_at(tl, "ab", at), want, (status, field, stamp, at))
                        asked += 1
                        answers.add(want)
        self.assertEqual(asked, 8 * 3 * 12 * 6)
        self.assertEqual(answers, {None, "active", "retired", "compromised", "unknown"}, "each answer is reached")
        # Every instant an entry can state beside every other, then every two entries for one key.
        import itertools
        EARLY, LATE, at = "2026-04-01T00:00:00Z", "2026-06-01T00:00:00Z", "2026-05-01T12:00:00Z"
        entries = [{"public_key_hex": "AB", "status": status, "registered_at": reg, "retired_at": ret, "compromised_at": comp}
                   for status in ("active", "retired", "compromised", "suspended")
                   for reg, ret, comp in itertools.product((None, EARLY, LATE, "soon"), repeat=3)]
        lone = {i: D.key_status_at({"keys": [e]}, "ab", at) for i, e in enumerate(entries)}
        for i, e in enumerate(entries):
            self.assertEqual(pv.key_status_at({"keys": [e]}, "ab", at), lone[i], e)
        first = {}                              # one entry for each answer an entry can give
        for i, e in enumerate(entries):
            first.setdefault(lone[i], e)
        self.assertEqual(set(first), answers)
        worst = ("compromised", "unknown", "active", "retired", None)
        for one, other in itertools.product(first, repeat=2):
            with self.subTest(first=one, second=other):
                tl = {"keys": [first[one], {"public_key_hex": "cd", "status": "compromised"}, first[other]]}
                self.assertEqual([D.key_status_at(tl, "ab", at), pv.key_status_at(tl, "ab", at)],
                                 [min(one, other, key=worst.index)] * 2)
        for tl, key in (({"keys": []}, "ab"), ({"keys": 1}, "ab"), (None, "ab"), ("x", "ab"), ({}, "ab"),
                        ({"keys": [{"public_key_hex": None, "status": "active"}]}, None)):
            with self.subTest(tl=tl, key=key):
                self.assertIsNone(pv.key_status_at(tl, key))


class SignedCountsAreNumbersTests(unittest.TestCase):
    """A signed count is a JSON number, never a boolean, and it must equal what it counts
    (2026-09-30, a three-way differential sweep of the published cases). Python's `==` has
    `True == 1`, so a count of `true` over one member or leaf read as one here and was refused
    by the TypeScript SDK's `===`. The signature is stubbed to verify: only a signer can write
    these counts, so what is under test is the count rule and nothing else."""

    def _verdict(self, obj):
        from unittest import mock
        with mock.patch.object(pv, "_verify_cryptography", return_value=True), \
                mock.patch.object(pv, "_verify_liboqs", return_value=True):
            return pv.verify_signed_artifact(obj)

    def _authentic(self, obj):
        return self._verdict(obj).authentic

    def test_a_status_bundle_is_held_to_its_member_count(self):
        b = _conformance_vector("federation-status-bundle-count-mismatch.json")
        self.assertTrue(self._authentic(dict(b, member_count=1)), "control: one member, counted as one")
        self.assertFalse(self._authentic(b), "the published case: two counted, one listed")
        for bad in (True, "1", None):
            with self.subTest(member_count=bad):
                self.assertFalse(self._authentic(dict(b, member_count=bad)))

    def test_an_epoch_leaves_count_of_true_is_not_one_leaf(self):
        one = ["aa" * 32]
        e = dict(_conformance_vector("epoch-leaves-valid.json"), all_leaves_hex=one,
                 leaves_root_hex=pv._revoked_root(one))
        self.assertTrue(self._authentic(dict(e, leaf_count=1)), "control: one leaf, counted as one")
        self.assertFalse(self._authentic(dict(e, leaf_count=True)))

    def test_a_count_the_signer_wrote_as_1_0_is_not_one(self):
        """WIRE-SPEC section 1: a signed count is an integer, as polaris-verify reads it.
        By `1.0 == 1` this SDK took a count written `1.0` as one; the TypeScript SDK refuses it at the
        signature, because JSON.parse reads `1.0` as 1 and its canonical bytes say `1`."""
        one = ["aa" * 32]
        feed = _conformance_vector("revocation-feed-valid.json")
        feed = dict(feed, revoked_leaves=feed["revoked_leaves"][:1],
                    revoked_root_hex=pv._revoked_root(feed["revoked_leaves"][:1]))
        bundle = _conformance_vector("federation-status-bundle-count-mismatch.json")
        leaves = dict(_conformance_vector("epoch-leaves-valid.json"), all_leaves_hex=one,
                      leaves_root_hex=pv._revoked_root(one))
        for obj, field in ((feed, "revoked_count"), (bundle, "member_count"), (leaves, "leaf_count")):
            with self.subTest(field=field):
                self.assertTrue(self._authentic(dict(obj, **{field: 1})), "control: one, counted as one")
                self.assertFalse(self._authentic(dict(obj, **{field: 1.0})))

    def test_a_head_size_is_an_integer_from_0_to_2_53_minus_1(self):
        """WIRE-SPEC section 1: a head's size is a count its signature covers. polaris-verify
        refused a head signed with 2**53, 10**20, `true`, -1, "1" or null, and this SDK accepted it, as
        the TypeScript SDK did; 2**53 + 1 and `1.0` were accepted here alone."""
        sth = _conformance_vector("timestamp-anchor-variants-base.json")["anchor"]["sth"]
        for size in (0, 1, 2 ** 53 - 1):
            with self.subTest(tree_size=size):
                self.assertTrue(self._authentic(dict(sth, tree_size=size)))
        for size in (2 ** 53, 2 ** 53 + 1, 2 ** 53 + 2, 10 ** 20, 1.0, True, "1", None, -1):
            with self.subTest(tree_size=repr(size)):
                v = self._verdict(dict(sth, tree_size=size))
                self.assertFalse(v.authentic)
                self.assertEqual(v.note, "tree_size is not an integer from 0 to 2**53 - 1")

    def test_a_cosignature_size_of_true_or_1_0_counts_no_witness(self):
        """A cosignature's size is a signed count too. By `==` alone a witness's signed `true`
        or `1.0` was the size 1 and counted toward the threshold; polaris-verify counts neither, nor does
        the TypeScript SDK (`true === 1` is false, and a signed `1.0` fails its signature there)."""
        import copy
        from unittest import mock
        ts = _conformance_vector("timestamp-anchor-variants-base.json")
        both = [c["public_key_hex"] for c in ts["anchor"]["cosignatures"]]
        key = _conformance_log_key("timestamp-anchor-variants-base")

        def anchor(size):
            t = copy.deepcopy(ts)
            for c in t["anchor"]["cosignatures"]:
                c["tree_size"] = size
            with mock.patch.object(pv, "_verify_cryptography", return_value=True), \
                    mock.patch.object(pv, "_verify_liboqs", return_value=True):
                return pv.verify_timestamp_anchor(t, log_key=key, trusted_witnesses=both, threshold=1)
        v = anchor(1)
        self.assertEqual((v.anchored, v.witnessed, v.cosigner_count), (True, True, 2), "control: the integer 1")
        for size in (1.0, True):
            with self.subTest(tree_size=repr(size)):
                v = anchor(size)
                self.assertEqual((v.anchored, v.witnessed, v.cosigner_count), (True, False, 0))


def _node_sdk_available():
    """node, and the TypeScript SDK's pinned dependencies (`npm ci` in sdk/typescript), which the CI
    job that runs this suite installs for the agreement drills."""
    return (shutil.which("node") is not None
            and os.path.isdir(os.path.join(_ROOT, "sdk", "typescript", "node_modules", "@noble", "post-quantum")))


#: The TypeScript SDK's verdicts on a list of [call, wire text, argument], in one node process. Each
#: text is read by JSON.parse, as a JavaScript verifier reads the wire.
_TS_VERDICTS = r"""
import { readFileSync } from "node:fs";
const S = await import(process.argv[1]);
const hb = (h) => Uint8Array.from((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));
const out = JSON.parse(readFileSync(0, "utf8")).map(([call, text, arg]) => {
  const o = JSON.parse(text);
  if (call === "inclusion") {
    return [S.verifyInclusion(o.index, o.tree_size, hb(o.leaf), hb(o.root), o.path.map(hb)), null];
  }
  if (call === "anchor") {
    const v = S.verifyTimestampAnchor(o, arg.log_key, arg.witnesses, 1);
    return [arg.witnesses === null ? v.anchored : v.witnessed, v.note ?? null];
  }
  if (call === "cosignature") {
    const v = S.verifyCosignature(o);
    return [v.authentic, v.note ?? null];
  }
  const v = S.verifySignedArtifact(o, arg);
  return [v.authentic, v.note ?? null];
});
process.stdout.write(JSON.stringify(out));
"""


@unittest.skipUnless(_mldsa_available() and _node_sdk_available(),
                     "needs ML-DSA-65 in cryptography, node, and the TypeScript SDK's dependencies "
                     "(npm ci in sdk/typescript)")
class ThreeVerifiersGiveOneVerdictTests(unittest.TestCase):
    """polaris-verify, this SDK and the TypeScript SDK on the same wire text: one verdict per artifact.
    Each artifact is signed for real and written once by json.dumps, and each verifier
    reads that text as its language reads JSON, the TypeScript SDK by JSON.parse in one node process.

    A count or size a signature covers is an integer from 0 to 2**53 - 1 (WIRE-SPEC section 1). Before
    this change neither SDK read a head's size: a head signed with 2**53, 2**53 + 2, 10**20, `true`, -1,
    1.5, "1" or null was authentic in both and refused by polaris-verify, and a head of 2**53 + 1 or
    `1.0`, a count of `1.0` and a cosignature's size of `1.0` or `true` were accepted by this SDK alone.
    And the TypeScript SDK walked an inclusion proof with 32-bit operators, so index 0 of 2**31 + 1,
    2**32 or 2**53 - 1 leaves was proved in the other two and refused there, and a two-leaf tree's
    one-node path proved index 0 of 2**32 + 1 leaves there alone.
    """

    TOP = 2 ** 53 - 1
    NOW = "2026-10-20T12:00:00Z"
    WINDOW = {"issued_at": "2026-10-20T00:00:00Z", "expires_at": "2026-10-21T00:00:00Z"}
    LEAF = "ab" * 32
    MEMBER = {"authority": {"agency_id": 2}, "label": "member"}
    SIZES = (("1", 1, True), ("2**53 - 1", TOP, True), ("2**53", TOP + 1, False), ("2**53 + 1", TOP + 2, False),
             ("2**53 + 2", TOP + 3, False), ("10**20", 10 ** 20, False), ("1.0", 1.0, False), ("true", True, False),
             ("-1", -1, False), ("1.5", 1.5, False), ('"1"', "1", False), ("null", None, False))
    #: Refused by the TypeScript SDK at the signature: JSON.parse reads 1.0 as 1, so its canonical bytes
    #: are not the signed ones. That is the mechanism, and it says so.
    AT_THE_SIGNATURE = ("head of size 1.0", "revoked_count 1.0", "member_count 1.0", "leaf_count 1.0")
    #: Refused by the rule, read before the signature as polaris-verify reads it (2**53 + 1 read as 2**53).
    BY_THE_RULE = ("head of size 2**53", "head of size 2**53 + 1", "head of size 2**53 + 2", "head of size 10**20",
                   "head of size true", "head of size -1", "head of size 1.5", 'head of size "1"',
                   "head of size null")

    @classmethod
    def setUpClass(cls):
        import hashlib
        import importlib.util
        import pathlib
        from cryptography.hazmat.primitives.asymmetric import mldsa
        name = "polaris_verify_detached_for_test_sdk"
        spec = importlib.util.spec_from_file_location(name, os.path.join(_ROOT, "scripts", "polaris-verify.py"))
        D = sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(D)

        def sha3(b):
            return hashlib.sha3_256(b).digest()
        log, authority, witness = (mldsa.MLDSA65PrivateKey.generate() for _ in range(3))
        log_key, witness_key = (k.public_key().public_bytes_raw().hex() for k in (log, witness))
        rows = []  # [label, expected, call, wire text, argument, polaris-verify, this SDK]

        def signed(obj, canonical, sk):
            obj = dict(obj, algorithm="ML-DSA-65", public_key_hex=sk.public_key().public_bytes_raw().hex())
            obj["signature_hex"] = sk.sign(sha3(canonical(obj))).hex()
            return obj

        def head(size, root_hex):
            return signed({"format": D._STH_FORMAT, "log_id": D._TIMESTAMP_LOG_ID, "tree_size": size,
                           "root_hash_hex": root_hex, "timestamp": "2026-10-20T00:00:00Z"}, D._sth_canonical, log)

        def artifact(label, want, obj, detached, now=None):
            text = json.dumps(obj)
            rows.append([label, want, "artifact", text, now, detached(json.loads(text)),
                         pv.verify_signed_artifact(json.loads(text), now=now).authentic])

        def anchor(label, want, t, witnesses):
            text, key = json.dumps(t), "anchored" if witnesses is None else "witnessed"
            d = D.verify_timestamp_anchor(json.loads(text), log_key=log_key, trusted_witnesses=witnesses)[key]
            p = getattr(pv.verify_timestamp_anchor(json.loads(text), log_key=log_key, trusted_witnesses=witnesses), key)
            rows.append([label, want, "anchor", text, {"log_key": log_key, "witnesses": witnesses}, d, p])

        def inclusion(label, want, index, size, root, path):
            text = json.dumps({"index": index, "tree_size": size, "leaf": leaf.hex(), "root": root.hex(),
                               "path": [p.hex() for p in path]})
            o = json.loads(text)
            args = (o["index"], o["tree_size"], bytes.fromhex(o["leaf"]), bytes.fromhex(o["root"]),
                    [bytes.fromhex(p) for p in o["path"]])
            rows.append([label, want, "inclusion", text, None, D.verify_inclusion(*args), pv.verify_inclusion(*args)])

        # Heads, and a witness's cosignature checked alone: the size is the only thing that differs, and
        # every head is signed by one key and every cosignature by another.
        root = sha3(b"a head").hex()
        for label, size, want in cls.SIZES:
            artifact("head of size " + label, want, head(size, root), lambda o: D.verify_sth(o, log_key)["sth_authentic"])
        for label, size, want in cls.SIZES:
            text = json.dumps(signed({"format": D._COSIGNATURE_FORMAT, "log_id": D._TIMESTAMP_LOG_ID, "tree_size": size,
                                      "root_hash_hex": root}, D._cosignature_canonical, witness))
            rows.append(["cosignature alone, size " + label, want, "cosignature", text, None,
                         D.verify_cosignature(json.loads(text))["cosignature_authentic"],
                         pv.verify_cosignature(json.loads(text)).authentic])

        # Counts: one leaf or member, counted as 1, 1.0 or true.
        def feed(count):
            return signed(dict(cls.WINDOW, format="polaris-revocation-feed/1", authority={"agency_id": 1, "name": "A"},
                               epoch_number=1, as_of="2026-10-20T00:00:00Z", revoked_root_hex=D.revoked_root([cls.LEAF]),
                               revoked_count=count, revoked_leaves=[cls.LEAF]), D._revocation_feed_canonical, authority)

        def bundle(count):
            return signed(dict(cls.WINDOW, format="polaris-federation-status-bundle/1",
                               publisher={"agency_id": 9, "name": "P"}, members=[cls.MEMBER],
                               members_root_hex=D.bundle_members_root([cls.MEMBER]), member_count=count),
                          D._status_bundle_canonical, authority)

        def leaves(count):
            return signed(dict(cls.WINDOW, format="polaris-epoch-leaves/1", authority={"agency_id": 1}, epoch_id=1,
                               context_id=1, merkle_root="cd" * 32, leaf_count=count, all_leaves_hex=[cls.LEAF],
                               leaves_root_hex=D._leaves_root([cls.LEAF])), D._epoch_leaves_canonical, authority)
        for label, count, want in (("1", 1, True), ("1.0", 1.0, False), ("true", True, False)):
            artifact("revoked_count " + label, want, feed(count),
                     lambda o: D.verify_revocation_feed(o, now=cls.NOW)["feed_authentic"], cls.NOW)
            artifact("member_count " + label, want, bundle(count),
                     lambda o: D.verify_status_bundle(o, now=cls.NOW)["bundle_authentic"], cls.NOW)
            artifact("leaf_count " + label, want, leaves(count),
                     lambda o: D.verify_epoch_leaves(o, now=cls.NOW)["leaves_authentic"], cls.NOW)

        # The published timestamp, anchored at index 0 of a tree of `size` under a head the log key signed.
        # Index 0's siblings all sit to its right, so the root is folded here by RFC 6962 alone.
        base = _conformance_vector("timestamp-anchor-variants-base.json")
        tsh = D.timestamp_hash(base)
        leaf = sha3(b"\x00" + tsh.encode())

        def path(k):
            return [sha3(b"sibling %d" % i) for i in range(k)]

        def fold(nodes, right=True):
            r = leaf
            for p in nodes:
                r = sha3(b"\x01" + r + p) if right else sha3(b"\x01" + p + r)
            return r

        def anchored(size, nodes):
            t, r = json.loads(json.dumps(base)), fold(nodes).hex()
            t["anchor"] = {"log_id": D._TIMESTAMP_LOG_ID, "timestamp_hash": tsh, "sth": head(size, r),
                           "proof": {"entry_hex": tsh, "index": 0, "log_id": D._TIMESTAMP_LOG_ID, "tree_size": size,
                                     "root_hash_hex": r, "proof_hex": [p.hex() for p in nodes]}}
            return t

        # A witness's cosignature over the head of size 1, its own size written 1, 1.0 or true.
        for label, size, want in (("1", 1, True), ("1.0", 1.0, False), ("true", True, False)):
            t = anchored(1, [])
            t["anchor"]["cosignatures"] = [signed({"format": D._COSIGNATURE_FORMAT, "log_id": D._TIMESTAMP_LOG_ID,
                                                   "tree_size": size, "root_hash_hex": leaf.hex()},
                                                  D._cosignature_canonical, witness)]
            anchor("cosignature of size " + label, want, t, [witness_key])

        # Inclusion past 2**31, called directly and through an anchored timestamp.
        for label, size, k in (("2**31", 2 ** 31, 31), ("2**31 + 1", 2 ** 31 + 1, 32), ("2**32", 2 ** 32, 32),
                               ("2**53 - 1", cls.TOP, 53)):
            inclusion("index 0 of " + label, True, 0, size, fold(path(k)), path(k))
            anchor("anchored at index 0 of " + label, True, anchored(size, path(k)), None)
        inclusion("index 2**31 of 2**31 + 1", True, 2 ** 31, 2 ** 31 + 1, fold(path(1), right=False), path(1))
        inclusion("index 0 of 2**31, on the path of 2**31 + 1", False, 0, 2 ** 31, fold(path(32)), path(32))
        inclusion("index 0 of 2**32 + 1, on a one-node path", False, 0, 2 ** 32 + 1, fold(path(1)), path(1))
        anchor("anchored at index 0 of 2**32 + 1, on a one-node path", False, anchored(2 ** 32 + 1, path(1)), None)

        url = pathlib.Path(_ROOT, "sdk", "typescript", "src", "index.ts").as_uri()
        r = subprocess.run(["node", "--input-type=module", "-e", _TS_VERDICTS, url], cwd=_ROOT, timeout=300,
                           input=json.dumps([row[2:5] for row in rows]), capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("the TypeScript SDK did not answer: " + r.stderr[-2000:])
        #: (label, expected, polaris-verify, this SDK, the TypeScript SDK, its note)
        cls.rows = [(row[0], row[1], row[5], row[6], t[0], t[1]) for row, t in zip(rows, json.loads(r.stdout))]

    def test_one_verdict_per_artifact(self):
        self.assertEqual(len(self.rows), 48)
        for label, want, detached, sdk, ts, _note in self.rows:
            with self.subTest(label):
                self.assertEqual({"polaris-verify": detached, "python sdk": sdk, "typescript sdk": ts},
                                 dict.fromkeys(("polaris-verify", "python sdk", "typescript sdk"), want))

    def test_the_typescript_sdk_refuses_by_the_signature_or_by_the_rule_and_says_which(self):
        notes = {row[0]: row[5] for row in self.rows}
        for label in self.AT_THE_SIGNATURE:
            with self.subTest(label):
                self.assertTrue(str(notes[label]).startswith(
                    "the signature does not verify, AND this statement carries a whole number"), notes[label])
        for label in self.BY_THE_RULE:
            with self.subTest(label):
                self.assertEqual(notes[label], "tree_size is not an integer from 0 to 2**53 - 1")


@unittest.skipUnless(_liboqs_available(), "needs liboqs to sign ML-DSA-65")
class SignedIntegersAreIntegersTests(unittest.TestCase):
    """2026-10-21, WIRE-SPEC section 1: a signed integer (a head's or a cosignature's tree_size, a
    revoked_count, member_count or leaf_count) is an integer from 0 to 2**53 - 1, read one way in
    every language. `==` read a signed `true` and `1.0` as 1 (a cosignature counted, a count
    matched); a head or a cosignature checked alone had no size rule; and past 2**53 - 1 the
    TypeScript SDK's JSON.parse reads another number than the one signed (2**53 + 1 as 2**53). A
    count must equal a list's length, so the bound shows only at the two sizes. Each artifact is
    signed for real by a key made here, and each refusal is the rule's, by its note."""

    VALUES = (True, 1.0, "1", None, -1)
    PAST = (1.5, 2**53, 2**53 + 1)
    BOUND = 2**53 - 1
    HEAD = "tree_size is not an integer from 0 to 2**53 - 1"
    COSIGNATURE = "the cosignature's tree_size is not an integer from 0 to 2**53 - 1"
    LEAF = "ab" * 32
    WINDOW = {"issued_at": "2026-10-20T00:00:00Z", "expires_at": "2026-10-21T00:00:00Z"}

    @classmethod
    def setUpClass(cls):
        cls.key, cls.witness = _OqsKey(), _OqsKey()

    def head(self, size, root="cd" * 32):
        return self.key.sign({"format": "polaris-transparency-sth/1", "log_id": "polaris-timestamp-log",
                              "tree_size": size, "root_hash_hex": root, "timestamp": "2026-05-01T00:00:10Z"})

    def cosignature(self, size, root="cd" * 32):
        return self.witness.sign({"format": "polaris-transparency-cosignature/1", "log_id": "polaris-timestamp-log",
                                  "tree_size": size, "root_hash_hex": root}, keys=pv._COSIGNATURE_KEYS)

    def test_a_head_checked_alone_is_held_to_its_size(self):
        for size in (1, 0, self.BOUND):
            with self.subTest(control=size):
                v = pv.verify_signed_artifact(self.head(size))
                self.assertTrue(v.authentic, v.note)
        for size in self.VALUES + self.PAST:
            with self.subTest(tree_size=size):
                v = pv.verify_signed_artifact(self.head(size))
                self.assertEqual((v.authentic, v.note), (False, self.HEAD))
        # The rule is read first, as polaris-verify's verify_sth reads it: a placeholder head of a size
        # outside it is refused by the rule.
        v = pv.verify_signed_artifact(dict(self.head(True), algorithm=pv.PLACEHOLDER_LABEL))
        self.assertEqual((v.authentic, v.note), (False, self.HEAD))

    def test_a_cosignature_checked_alone_is_held_to_its_size(self):
        for size in (1, 0, self.BOUND):
            with self.subTest(control=size):
                v = pv.verify_cosignature(self.cosignature(size), witness_key=self.witness.pk)
                self.assertTrue(v.authentic, v.note)
        for size in self.VALUES + self.PAST:
            with self.subTest(tree_size=size):
                v = pv.verify_cosignature(self.cosignature(size), witness_key=self.witness.pk)
                self.assertEqual((v.authentic, v.note), (False, self.COSIGNATURE))

    def test_an_anchor_holds_its_head_to_the_bound(self):
        """A tree of 2**53 - 1 entries anchors a timestamp and is witnessed; a head of 2**53 or
        2**53 + 1 entries is refused at the head, by the rule. Each proof is a real path to entry 0."""
        import copy
        base = _conformance_vector("timestamp-anchor-variants-base.json")

        def anchor(size):
            ts = copy.deepcopy(base)
            path = ["%064x" % (i + 1) for i in range((size - 1).bit_length())]
            root = pv._leaf_hash(ts["anchor"]["proof"]["entry_hex"])
            for node in path:
                root = pv._node_hash(root, bytes.fromhex(node))
            ts["anchor"]["proof"].update(tree_size=size, proof_hex=path, root_hash_hex=root.hex())
            ts["anchor"]["sth"] = self.head(size, root.hex())
            ts["anchor"]["cosignatures"] = [self.cosignature(size, root.hex())]
            return pv.verify_timestamp_anchor(ts, log_key=self.key.pk, trusted_witnesses=[self.witness.pk])
        v = anchor(self.BOUND)
        self.assertEqual((v.anchored, v.sth_authentic, v.witnessed, v.cosigner_count), (True, True, True, 1), v.note)
        for size in (2**53, 2**53 + 1):
            with self.subTest(tree_size=size):
                v = anchor(size)
                self.assertEqual((v.anchored, v.sth_authentic, v.note), (False, False, self.HEAD))

    def test_a_cosignature_counts_only_at_the_heads_integer_size(self):
        import copy
        base = copy.deepcopy(_conformance_vector("timestamp-anchor-variants-base.json"))
        sth = base["anchor"]["sth"] = self.key.sign(base["anchor"]["sth"])

        def anchor(size):
            ts = copy.deepcopy(base)
            ts["anchor"]["cosignatures"] = [self.cosignature(size, sth["root_hash_hex"])]
            return pv.verify_timestamp_anchor(ts, log_key=self.key.pk, trusted_witnesses=[self.witness.pk], threshold=1)
        v = anchor(sth["tree_size"])
        self.assertEqual((v.anchored, v.witnessed, v.cosigner_count), (True, True, 1), v.note)
        for size in self.VALUES:
            with self.subTest(tree_size=size):
                v = anchor(size)
                self.assertEqual((v.anchored, v.witnessed, v.cosigner_count), (True, False, 0), v.note)

    def _count_is_an_integer(self, field, body):
        def authentic(count):
            return pv.verify_signed_artifact(self.key.sign(dict(body, **{field: count}))).authentic
        self.assertTrue(authentic(1), "control: one, counted as one")
        for count in self.VALUES:
            with self.subTest(**{field: count}):
                self.assertFalse(authentic(count))

    def test_a_revocation_feed_is_held_to_an_integer_count(self):
        self._count_is_an_integer("revoked_count", {
            "format": "polaris-revocation-feed/1", "authority": {"agency_id": 1, "name": "A"}, "epoch_number": 1,
            "as_of": "2026-10-20T00:00:00Z", "revoked_root_hex": pv._revoked_root([self.LEAF]),
            "revoked_leaves": [self.LEAF], **self.WINDOW})

    def test_a_status_bundle_is_held_to_an_integer_count(self):
        member = {"authority": {"agency_id": 2}, "label": "member"}
        self._count_is_an_integer("member_count", {
            "format": "polaris-federation-status-bundle/1", "publisher": {"agency_id": 9, "name": "P"},
            "members_root_hex": pv._members_root([member]), "members": [member], **self.WINDOW})

    def test_an_epoch_leaves_bundle_is_held_to_an_integer_count(self):
        self._count_is_an_integer("leaf_count", {
            "format": "polaris-epoch-leaves/1", "authority": {"agency_id": 1}, "epoch_id": 1, "context_id": 1,
            "merkle_root": "cd" * 32, "leaves_root_hex": pv._revoked_root([self.LEAF]),
            "all_leaves_hex": [self.LEAF], **self.WINDOW})


class InclusionProofShapeTests(unittest.TestCase):
    """An inclusion proof's index and tree size are JSON integers and its path a list
    (2026-09-30). `int()` read 1.5 as 1 and true and "1" as 1, while the TypeScript SDK's
    `Number()` read null and false as 0: one proof, anchored under one SDK only."""

    def test_the_index_and_size_are_json_integers(self):
        leaf = b"\x11" * 32
        self.assertTrue(pv.verify_inclusion(0, 1, leaf, leaf, []), "control: a one-leaf tree")
        self.assertTrue(pv.verify_inclusion(0.0, 1.0, leaf, leaf, []), "JSON cannot tell 1.0 from 1")
        for idx, size in ((False, 1), (0, True), ("0", 1), (0, "1"), (0, 1.5), (None, 1), (0, float("inf"))):
            with self.subTest(index=idx, tree_size=size):
                self.assertFalse(pv.verify_inclusion(idx, size, leaf, leaf, []))

    def test_a_path_that_is_not_a_list_is_malformed(self):
        import copy
        ts = copy.deepcopy(_conformance_vector("timestamp-anchor-variants-base.json"))
        key = ts["anchor"]["sth"]["public_key_hex"]
        self.assertTrue(pv.verify_timestamp_anchor(ts, log_key=key).anchored, "control")
        for bad in ({}, 0, "", False):
            with self.subTest(proof_hex=bad):
                ts["anchor"]["proof"]["proof_hex"] = bad
                v = pv.verify_timestamp_anchor(ts, log_key=key)
                self.assertFalse(v.anchored)
                self.assertEqual(v.note, "malformed proof")


class WitnessThresholdTests(unittest.TestCase):
    """A witness threshold is a whole number of at least one (2026-09-30): 0.5 and -1 were met by
    no cosignature at all, and the two SDKs disagreed at 0.5."""

    def test_the_threshold_is_a_whole_number_of_at_least_one(self):
        ts = _conformance_vector("timestamp-anchor-witnessed.json")
        both = [c["public_key_hex"] for c in ts["anchor"]["cosignatures"]]
        key = _conformance_log_key("timestamp-anchor-witnessed")
        self.assertTrue(pv.verify_timestamp_anchor(ts, log_key=key, trusted_witnesses=both, threshold=2).witnessed,
                        "control")
        for bad in (0.5, -1, 0, "2", True, float("nan")):
            with self.subTest(threshold=bad):
                v = pv.verify_timestamp_anchor(ts, log_key=key, trusted_witnesses=both, threshold=bad)
                self.assertIs(v.witnessed, False)
                self.assertIn("whole number", v.note)


class CrossAuthorityViaTests(unittest.TestCase):
    def test_via_names_the_authority_the_edge_was_found_under(self):
        """2026-09-30: `via` kept only a string, and every manifest's authority is an object, so
        it was always None; the TypeScript SDK reports the object."""
        f = _testdata("federation-variants.json")
        v = pv.verify_cross_authority(f["pack"], f["_fixture"]["context_id"], [f["manifests"]["base"]],
                                      [f["trusted_anchor"]], None, now=f["_fixture"]["now"])
        self.assertEqual(v.decision, "accept")
        self.assertEqual(v.via, f["manifests"]["base"]["authority"])


class TrustComesFromTheRelyingPartyTests(unittest.TestCase):
    """The review of 2026-09-30 asked, of every decision, what it trusts that the relying party
    never gave it. Two answers no published case can pin, because the detached verifier's
    equivalents take their trust by name (`trusted_manifests`) or report it separately."""

    def test_a_cross_authority_decision_with_no_anchors_trusts_nothing(self):
        f = _testdata("federation-variants.json")
        args = (f["pack"], f["_fixture"]["context_id"], [f["manifests"]["base"]])
        ok = pv.verify_cross_authority(*args, [f["trusted_anchor"]], None, now=f["_fixture"]["now"])
        self.assertEqual((ok.decision, ok.issuer_trusted), ("accept", True), "control: the relying party's anchor")
        v = pv.verify_cross_authority(*args, None, None, now=f["_fixture"]["now"])
        self.assertEqual((v.decision, v.authentic, v.issuer_trusted), ("reject", True, None))
        self.assertIn("no trust anchors", v.reason)

    def test_a_holder_chain_is_held_to_the_anchors_it_is_given(self):
        cred, b, p = (_conformance_vector("holder-token-%s.json" % n) for n in ("credential", "binding", "proof-this"))
        kw = dict(expected_nonce="rp-nonce-1", expected_context=1, now="2026-05-01T00:00:30Z")
        self.assertIs(pv.verify_holder(cred, b, p, **kw).issuer_trusted, None, "no anchors, not evaluated")
        v = pv.verify_holder(cred, b, p, anchors=[cred["public_key_hex"]], **kw)
        self.assertEqual((v.proved, v.issuer_trusted), (True, True), "control: the issuer is trusted")
        v = pv.verify_holder(cred, b, p, anchors=["ab" * 1952], **kw)
        self.assertEqual((v.proved, v.issuer_trusted), (False, False))
        self.assertIn("not in the anchors", v.note)


class TheVersionIsTheDistributionsTests(unittest.TestCase):
    def test_the_module_says_the_installed_version_or_that_it_is_not_installed(self):
        """`__version__` said "0.1.0" through every 1.0.0 release candidate (2026-09-30), whatever
        pip had installed. It is the distribution's own version now, and from a source tree that
        is not installed it says so rather than guess."""
        import importlib.metadata as m
        try:
            installed = m.version("polaris-sdk-python")
        except m.PackageNotFoundError:
            installed = "0+unknown"
        self.assertEqual(pv.__version__, installed)


class GrantCoverageTests(unittest.TestCase):
    """2026-09-23: a held-out mutation made grant_covers answer yes to ANY action of a grant
    with a non-empty list, and this suite stayed green: every test here asked about empty or
    malformed grants, none about an action the grant does not list. Actions are exact
    strings; a grant for `read:status` does not cover `READ:STATUS` or `transfer:funds`."""

    GRANT = {"actions": ["read:status", "sign:document"]}

    def test_a_listed_action_is_covered(self):
        self.assertTrue(pv.grant_covers(self.GRANT, "read:status"))

    def test_an_unlisted_action_is_not(self):
        for action in ("transfer:funds", "READ:STATUS", "read:status ", "read"):
            with self.subTest(action=action):
                self.assertFalse(pv.grant_covers(self.GRANT, action))


class GrantContextTests(unittest.TestCase):
    """2026-10-15: the holder signs the grant's `context_id`, and no SDK function read it, so a
    grant scoped to one context was usable at a service in another. A context is an id: the
    text "1" and true do not name context 1."""

    GRANT = {"actions": ["read:status"], "context_id": 1}

    def test_the_signed_context_matches(self):
        self.assertTrue(pv.grant_in_context(self.GRANT, 1))

    def test_another_context_or_another_type_does_not(self):
        for ctx in (2, "1", True, 1.5, None):
            with self.subTest(ctx=ctx):
                self.assertFalse(pv.grant_in_context(self.GRANT, ctx))

    def test_a_grant_that_is_not_an_object_names_no_context(self):
        for grant in (None, [], "1", {"actions": ["read:status"]}):
            with self.subTest(grant=grant):
                self.assertFalse(pv.grant_in_context(grant, 1))


class GrantLimitsThatAreNotAnObjectTests(unittest.TestCase):
    """2026-09-30: `limits` present but not an object (a list, a string, a number) read as no
    limits, so a signed bounded grant answered as unlimited: `{"limits": [{"max_uses": 1}]}`
    passed at any use count here and in polaris-verify, while the TypeScript SDK refused the
    list. Absent means unlimited; present and unreadable is refused, as the docstring says."""

    def test_limits_that_are_not_an_object_are_refused(self):
        for limits in ([{"max_uses": 1}], [], "max_uses=1", 1, 0, True):
            with self.subTest(limits=limits):
                ok, note = pv.grant_within_limits({"limits": limits}, 5, 10 ** 9)
                self.assertFalse(ok, "a limit this verifier cannot read must be refused, not ignored")
                self.assertIn("not an object", note)

    def test_a_grant_that_is_not_an_object_is_refused(self):
        for grant in (None, [], "grant", 3):
            with self.subTest(grant=grant):
                self.assertFalse(pv.grant_within_limits(grant, 0)[0])

    def test_absent_or_empty_limits_still_mean_unlimited(self):
        for grant in ({}, {"limits": None}, {"limits": {}}):
            with self.subTest(grant=grant):
                self.assertEqual(pv.grant_within_limits(grant, 10 ** 6, 10 ** 9), (True, None))


class ParityWithTheTypeScriptSdkTests(unittest.TestCase):
    """2026-10-01: inputs on which the two reference SDKs answered differently, each pinned to
    the answer both now give."""

    GRANT = {"grant_id": "g-1", "agent_public_key_hex": "ab",
             "issued_at": "2026-05-01T00:00:00Z", "expires_at": "2026-05-01T06:00:00Z"}
    PROOF = {"format": "polaris-agent-proof/1", "grant_id": "g-1", "public_key_hex": "ab",
             "service_nonce": 0, "action": "read", "issued_at": "2026-05-01T00:00:00Z"}

    def test_an_agent_proofs_nonce_action_and_grant_id_are_text_and_must_be_named(self):
        self.assertIs(pv.agent_proof_proves(self.PROOF, self.GRANT, "read", 0), True, "nonce 0 is a nonce")
        self.assertIs(pv.agent_proof_proves(self.PROOF, self.GRANT, "read", "0"), True)
        self.assertIs(pv.agent_proof_proves(dict(self.PROOF, service_nonce=1.5), self.GRANT, "read", "1.5"), False)
        self.assertIs(pv.agent_proof_proves(dict(self.PROOF, grant_id=None), dict(self.GRANT, grant_id=None), "read", 0),
                      False, "a proof that names no grant binds none")

    def test_a_pairwise_handle_needs_text_that_has_a_utf8_encoding(self):
        for name, scope in (("\ud800", "s"), ("a\udfffb", "s"), ("ab", "\ud800"), ("ab", "s\udc00")):
            with self.subTest(name=ascii(name), scope=ascii(scope)):
                self.assertIsNone(pv.pairwise_handle(name, scope))
        self.assertEqual(pv.pairwise_handle("\U0001f600", "\ufffd"), hashlib.sha3_256(
            "polaris-pairwise/1|\U0001f600|\ufffd".encode("utf-8")).hexdigest(), "control: hashed as it stands")

    def test_a_pairwise_handle_trims_ascii_whitespace_only(self):
        key = "ab" * 32
        self.assertEqual(pv.pairwise_handle(key, " scope\t"), pv.pairwise_handle(key, "scope"))
        self.assertNotEqual(pv.pairwise_handle(key, "scope\ufeff"), pv.pairwise_handle(key, "scope"))
        self.assertNotEqual(pv.pairwise_handle(key, "\x1cscope"), pv.pairwise_handle(key, "scope"))

    def test_a_holder_proof_that_cannot_be_checked_reports_no_nonce(self):
        e = _testdata("holder-chain-early-binding.json")
        v = pv.verify_holder(e["credential"], e["binding"], dict(e["proof"], algorithm="ML-DSA-44"),
                             expected_nonce="held-out-nonce", expected_context=1, now="2026-05-01T00:00:10Z")
        self.assertIs(v.proof_authentic, None)
        self.assertIs(v.nonce_matches, None, "the TypeScript SDK reports null here, and now so does this")
        self.assertIs(v.proved, False)

    def test_a_value_with_no_wire_text_matches_nothing(self):
        """Compared bare, None == None let a proof naming no nonce match an expected nonce of 1.5:
        the first parity fix opened it and a review found it; the published packages refuse it."""
        bare = {k: v for k, v in self.PROOF.items() if k != "service_nonce"}
        for nonce in (1.5, True, [1], {}):
            with self.subTest(nonce=nonce):
                self.assertIs(pv.agent_proof_proves(bare, self.GRANT, "read", nonce), False)
        no_action = {k: v for k, v in self.PROOF.items() if k != "action"}
        self.assertIs(pv.agent_proof_proves(no_action, self.GRANT, 1.5, 0), False)

    def test_an_integer_beyond_2_53_is_not_wire_text(self):
        """JavaScript reads an integer beyond 2**53 as the nearest double; Python reads it exactly."""
        big = 2 ** 53 + 1
        self.assertIs(pv.agent_proof_proves(dict(self.PROOF, grant_id=big), dict(self.GRANT, grant_id=str(big)),
                                            "read", 0), False)
        top = 2 ** 53 - 1
        self.assertIs(pv.agent_proof_proves(dict(self.PROOF, grant_id=top), dict(self.GRANT, grant_id=str(top)),
                                            "read", 0), True, "the largest integer both hold is one")

    def test_a_revocation_names_its_grant_as_text(self):
        """str(x or "") matched a revocation naming 0 to a grant naming none, and "True" to true."""
        rev = {"format": "polaris-grant-revocation/1", "public_key_hex": "cd"}
        grant = {"public_key_hex": "cd"}
        self.assertIs(pv.revocation_ends_grant(dict(rev, grant_id=7), dict(grant, grant_id="7")), True)
        for rid, gid in ((0, None), (True, "True"), (None, None), (2 ** 53 + 1, str(2 ** 53 + 1))):
            with self.subTest(rid=rid, gid=gid):
                self.assertIs(pv.revocation_ends_grant(dict(rev, grant_id=rid), dict(grant, grant_id=gid)), False)

    def test_a_key_is_hex_text(self):
        """A key or a digest is a non-empty string, in any case. JavaScript's String() read [K] as K,
        and str(x or "") read two missing keys as one empty key (2026-10-01)."""
        self.assertTrue(pv._same_hex("AB", "ab"))
        for a, b in ((None, None), ("", ""), (["ab"], "ab"), (0, False)):
            with self.subTest(a=a, b=b):
                self.assertFalse(pv._same_hex(a, b))
        self.assertFalse(pv._hex_in(None, {None, "ab"}), "a value with no hex text is in no set")
        proof = dict(self.PROOF, public_key_hex="ab")
        self.assertIs(pv.agent_proof_proves(proof, dict(self.GRANT, agent_public_key_hex=["ab"]), "read", 0), False)
        self.assertIs(pv.agent_proof_proves(proof, dict(self.GRANT, agent_public_key_hex="AB"), "read", 0), True)

    @unittest.skipUnless(_mldsa_available(), "needs ML-DSA-65")
    def test_anchors_that_are_not_text_are_skipped_not_raised(self):
        """`a.lower()` raised AttributeError on an anchor list holding null (2026-10-01)."""
        cred = _vector("ml-dsa-65-valid.json")
        v = pv.verify_authenticity(cred, [None, 7, cred["public_key_hex"].upper()])
        self.assertIs(v.authentic, True)
        self.assertIs(v.issuer_trusted, True)
        self.assertIs(pv.verify_authenticity(cred, [None]).issuer_trusted, False)

    def test_an_id_is_the_same_string_or_integer(self):
        """An agency or context id: True is not 1, and a missing id is not a null one."""
        self.assertTrue(pv._same_id(1, 1) and pv._same_id("B", "B"))
        for a, b in ((True, 1), (None, None), (1, "1"), (2 ** 53 + 1, 2 ** 53 + 1)):
            with self.subTest(a=a, b=b):
                self.assertFalse(pv._same_id(a, b))


class GrantLimitsAreWholeNumbersTests(unittest.TestCase):
    """2026-10-01. `int()` read a use limit of 2.5 as 2, so a grant the TypeScript SDK refuses was
    within its limit here: the same signed bytes, two answers. A use limit and a use count are
    whole numbers; the whole-number limits are the control."""

    def test_whole_numbers_are_read(self):
        self.assertEqual(pv.grant_within_limits({"limits": {"max_uses": 3}}, uses_so_far=2), (True, None))
        self.assertIs(pv.grant_within_limits({"limits": {"max_uses": 3}}, uses_so_far=3)[0], False)

    def test_a_fractional_limit_or_count_is_refused(self):
        for limits, uses in (({"max_uses": 2.5}, 2), ({"max_uses": 3}, 1.5)):
            with self.subTest(limits=limits, uses=uses):
                ok, note = pv.grant_within_limits({"limits": limits}, uses_so_far=uses)
                self.assertIs(ok, False)
                self.assertIn("whole numbers", note)


class TheTokenCacheLifetimeIsBoundedTests(unittest.TestCase):
    """The issuer says how long its access token lives. The client believed it without
    reading it.

    2026-09-17. `int(body.get("expires_in", 300))` sat outside any try. Two shapes broke it,
    and both arrive from an ordinary `json.loads` of a server response:

      `Infinity`  raised OverflowError out of `_access_token`, a method that only ever
                  promised to return a bearer token.
      `1e308`     converted cleanly and pinned the cached token for longer than the process
                  will ever run, so a client whose credentials were revoked kept presenting
                  a token it should have stopped using at the next refresh.

    The issuer is trusted to issue. It is not trusted to set an unbounded lifetime inside
    someone else's client.
    """

    def test_a_non_finite_lifetime_falls_back_to_the_conservative_default(self):
        for bad in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=repr(bad)):
                self.assertEqual(pv._expires_in(bad), pv._DEFAULT_TOKEN_CACHE_SECONDS)

    def test_a_wrong_typed_or_absent_lifetime_falls_back(self):
        for bad in (None, "300", [], {}, True, False, 0, -1):
            with self.subTest(value=repr(bad)):
                self.assertEqual(pv._expires_in(bad), pv._DEFAULT_TOKEN_CACHE_SECONDS)

    def test_an_enormous_lifetime_is_capped_rather_than_believed(self):
        for huge in (1e308, 10 ** 30, 99999999):
            with self.subTest(value=repr(huge)):
                self.assertEqual(pv._expires_in(huge), pv._MAX_TOKEN_CACHE_SECONDS)

    def test_an_ordinary_lifetime_is_used_as_given(self):
        self.assertEqual(pv._expires_in(300), 300)
        self.assertEqual(pv._expires_in(3599.9), 3599)
        self.assertEqual(pv._expires_in(pv._MAX_TOKEN_CACHE_SECONDS),
                         pv._MAX_TOKEN_CACHE_SECONDS)


@unittest.skipUnless(_mldsa_available(), "cryptography lacks ML-DSA-65")
class HeldOutSemanticMutationsTests(unittest.TestCase):
    """2026-09-23: ten semantic mutations written AFTER the refusal drill was green (a
    not-yet-valid window accepted, a replay window doubled, a future-dated proof accepted,
    an inclusion bound off by one, the exhausted-tree test skipped, a case-sensitive
    revocation lookup, the two-witness disagreement ignored at either site). Eight survived
    this suite and the conformance runner: the drill inverts refusals, and none of these is
    an inverted refusal, it is a boundary moved. Each test below pins one boundary at the
    exact instant or index where the mutation changes the answer."""

    T0 = "2026-05-01T00:00:00Z"   # the conformance holder proof's issued_at

    def test_a_status_assertion_is_not_fresh_before_its_window_opens(self):
        a = _conformance_vector("status-assertion-valid.json")   # [2026-01-01, 2027-01-01)
        self.assertIs(pv.verify_status_assertion(a, "2026-01-01T00:00:00Z").fresh, True)
        self.assertIs(pv.verify_status_assertion(a, "2025-12-31T23:59:59Z").fresh, False,
                      "an assertion is not fresh one second before it was issued")
        self.assertIs(pv.verify_status_assertion(a, "2027-01-01T00:00:00Z").fresh, False,
                      "the window is half-open: expires_at itself is outside it")

    def test_a_holder_proof_is_fresh_for_exactly_its_replay_window(self):
        p = _conformance_vector("holder-proof-valid.json")
        self.assertIs(pv.verify_signed_artifact(p, "2026-05-01T00:05:00Z").fresh, True)
        self.assertIs(pv.verify_signed_artifact(p, "2026-05-01T00:05:01Z").fresh, False,
                      "a holder proof 301 seconds old is a replay")

    def test_a_holder_proof_from_the_future_is_fresh_only_within_the_skew(self):
        p = _conformance_vector("holder-proof-valid.json")
        self.assertIs(pv.verify_signed_artifact(p, "2026-04-30T23:59:00Z").fresh, True)
        self.assertIs(pv.verify_signed_artifact(p, "2026-04-30T23:58:59Z").fresh, False,
                      "a proof 61 seconds ahead of the verifier's clock is not fresh")

    def test_an_index_equal_to_the_tree_size_does_not_verify(self):
        # A one-leaf tree whose root is the leaf: at idx == tree_size an empty path walks
        # nothing and the comparison alone would say yes.
        leaf = bytes([0x11]) * 32
        self.assertTrue(pv.verify_inclusion(0, 1, leaf, leaf, []))
        self.assertFalse(pv.verify_inclusion(1, 1, leaf, leaf, []))

    def test_a_path_too_short_for_the_tree_does_not_verify(self):
        leaf = bytes([0x11]) * 32
        self.assertFalse(pv.verify_inclusion(0, 2, leaf, leaf, []),
                         "a two-leaf tree needs one sibling; an empty path proves nothing")

    def test_an_upper_case_leaf_in_a_genuine_feed_still_revokes(self):
        with open(os.path.join(_ROOT, "sdk", "testdata", "revocation-uppercase-leaf.json")) as f:
            fx = json.load(f)
        meta = fx["_fixture"]
        self.assertTrue(pv.verify_signed_artifact(fx["feed"], meta["now"]).authentic)
        anchors = [fx["manifest"]["public_key_hex"]]   # the relying party trusts the manifest's signer
        v = pv.verify_cross_authority(fx["pack"], meta["context_id"], [fx["manifest"]],
                                      anchors, fx["feed"], now=meta["now"])
        self.assertEqual(v.decision, "reject", v.reason)
        self.assertIn("revoked", v.reason)
        v = pv.verify_cross_authority(fx["pack"], meta["context_id"], [fx["manifest"]],
                                      anchors, None, now=meta["now"])
        self.assertEqual(v.decision, "accept", "without the feed the same inputs are accepted")

    def test_a_cosignature_from_another_witness_is_refused(self):
        cos = _conformance_vector("timestamp-anchor-witnessed.json")["anchor"]["cosignatures"]
        self.assertTrue(pv.verify_cosignature(cos[0], cos[0]["public_key_hex"]).authentic)
        self.assertFalse(pv.verify_cosignature(cos[0], cos[1]["public_key_hex"]).authentic)

    def test_a_grant_amount_is_bounded_at_its_limit(self):
        g = {"limits": {"max_amount": 100}}
        self.assertEqual(pv.grant_within_limits(g, 0, 100)[0], True)
        self.assertEqual(pv.grant_within_limits(g, 0, 100.01)[0], False)
        self.assertEqual(pv.grant_within_limits(g, 0, 150)[0], False)

    def test_two_witnesses_that_disagree_are_not_a_verdict(self):
        from unittest import mock
        pack = _vector("ml-dsa-65-valid.json")
        art = _conformance_vector("holder-proof-valid.json")
        for primary, witness in ((True, False), (False, True)):
            with mock.patch.object(pv, "_verify_cryptography", return_value=primary), \
                 mock.patch.object(pv, "_verify_liboqs", return_value=witness):
                v = pv.verify_authenticity(pack)
                self.assertFalse(v.authentic, (primary, witness))
                self.assertIn("DISAGREE", v.note or "")
                a = pv.verify_signed_artifact(art, "2026-05-01T00:00:00Z")
                self.assertFalse(a.authentic, (primary, witness))
                self.assertIn("DISAGREE", a.note or "")


@unittest.skipUnless(_mldsa_available(), "cryptography lacks ML-DSA-65")
class FreshnessComesFromSignedFieldsTests(unittest.TestCase):
    """verify_signed_artifact's `fresh` comes only from fields the format signs.

    Each vector below is a published, genuine one with only the window fields it does not sign
    added: the signature still verifies, and `fresh` must not follow them. The controls are the
    windows that ARE signed: the ID token's `iat` and `exp`, a format signing both ends, and the
    holder proof's replay window. The TypeScript SDK carries the same tests."""

    NOW = "2026-10-21T00:00:00Z"
    ADDED = {"issued_at": "2026-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z"}
    NO_WINDOW = ("transparency-sth-valid.json", "timestamp-valid.json",
                 "exchange-request-valid.json", "signed-document-valid.json",
                 "exchange-receipt-valid.json", "exchange-mint-valid.json",
                 "grant-revocation-valid.json", "agent-proof-valid.json",
                 "trust-attestation-valid.json")

    def _with_unsigned_window(self, name):
        obj = _conformance_vector(name)
        signed = pv._ARTIFACT_KEYS[obj["format"]]
        added = {k: v for k, v in self.ADDED.items() if k not in obj and k not in signed}
        self.assertTrue(added, "%s signs both ends of its window: a control, not a case" % name)
        return dict(obj, **added)

    def test_a_format_signing_no_window_reports_no_freshness_with_the_fields_added(self):
        for name in self.NO_WINDOW:
            with self.subTest(vector=name):
                v = pv.verify_signed_artifact(self._with_unsigned_window(name), self.NOW)
                self.assertTrue(v.authentic, "the added fields are outside the signed statement")
                self.assertIsNone(v.fresh, "fresh must not come from fields the format does not sign")

    def test_the_id_token_answers_from_its_signed_iat_and_exp(self):
        tok = _conformance_vector("id-token-valid.json")   # iat 12:00:00Z, exp 12:05:00Z, 2026-05-01
        self.assertIs(pv.verify_signed_artifact(tok, "2026-05-01T12:01:00Z").fresh, True)
        self.assertIs(pv.verify_signed_artifact(tok, "2026-05-01T12:05:00Z").fresh, False,
                      "the window is half-open: exp itself is outside it")
        forged = self._with_unsigned_window("id-token-valid.json")
        v = pv.verify_signed_artifact(forged, self.NOW)
        self.assertTrue(v.authentic)
        self.assertIs(v.fresh, False, "an expired token stays expired with issued_at and expires_at added")
        self.assertIs(v.fresh, pv.verify_id_token(forged, now=self.NOW).fresh)

    def test_controls_a_window_signed_at_both_ends_is_unchanged(self):
        cp = _conformance_vector("epoch-checkpoint-valid.json")   # [2026-01-01, 2027-01-01)
        self.assertIs(pv.verify_signed_artifact(cp, self.NOW).fresh, True)
        self.assertIs(pv.verify_signed_artifact(cp, "2027-01-01T00:00:00Z").fresh, False)

    def test_controls_the_holder_proof_keeps_its_replay_window(self):
        p = dict(_conformance_vector("holder-proof-valid.json"),   # issued 2026-05-01T00:00:00Z
                 expires_at=self.ADDED["expires_at"])
        self.assertIs(pv.verify_signed_artifact(p, "2026-05-01T00:05:00Z").fresh, True)
        self.assertIs(pv.verify_signed_artifact(p, "2026-05-01T00:05:01Z").fresh, False,
                      "an unsigned expires_at does not stretch a replay window")


class IsoInstantGrammarTests(unittest.TestCase):
    """sdk/testdata/iso-instants.json: the grammar both reference SDKs share. Until 2026-09-24
    this kit used datetime.fromisoformat, whose grammar depends on the interpreter."""

    def test_the_shared_vectors(self):
        cases = _testdata("iso-instants.json")["cases"]
        for c in cases:
            with self.subTest(c["input"]):
                got = pv._iso_to_epoch(c["input"])
                self.assertEqual(None if got is None else int(got), c["epoch"])


class TokenValueIsASerialTests(unittest.TestCase):
    """WIRE-SPEC 3.7 (2026-09-27): a pack's token_value is a credential serial. A pack is signed
    over SHA3-256(token_value) and every other artifact over SHA3-256 of its canonical JSON
    statement, so without this rule an authority-signed artifact, its signature re-wrapped as a
    pack whose token_value is its canonical statement, verified as an authentic credential."""

    def test_the_rule(self):
        for tok in ("POLARIS-VECTOR-VALID-0001", "A" * 128, "TKN-é-1", "}{", "x{"):
            self.assertIsNone(pv.token_value_serial_problem(tok), tok)
        for tok in ('{"format":"x"}', "{", "", "A" * 129, "é" * 65, "TKN-\n", "TKN-\x7f",
                    "TKN-\u0085", "TKN-\ud800", None, 1, ["x"]):
            self.assertIsNotNone(pv.token_value_serial_problem(tok), repr(tok))

    @unittest.skipUnless(_mldsa_available(), "cryptography lacks ML-DSA-65")
    def test_a_transplanted_artifact_signature_is_not_a_credential(self):
        import hashlib
        m = _conformance_vector("federation-manifest-valid.json")
        canonical = pv._canonical(m, pv._ARTIFACT_KEYS["polaris-federation-manifest/1"])
        # Positive control: the manifest's signature IS genuine over this statement, so the
        # refusal below is the serial rule's and not a bad signature's.
        ok, _ran, _note = pv._verify_over_digest(hashlib.sha3_256(canonical).digest(),
                                                 m["signature_hex"], m["public_key_hex"], m["algorithm"])
        self.assertTrue(ok)
        pack = {"format": "polaris-authenticity-pack/1", "token_value": canonical.decode("utf-8"),
                "algorithm": m["algorithm"], "signature_hex": m["signature_hex"],
                "public_key_hex": m["public_key_hex"]}
        v = pv.verify_authenticity(pack, anchors=[m["public_key_hex"]])
        self.assertFalse(v.authentic)
        self.assertIsNone(v.issuer_trusted)
        self.assertIn("not a credential serial", v.note or "")


@unittest.skipUnless(_mldsa_available(), "cryptography lacks ML-DSA-65")
class APackThatNamesAnotherFormatTests(unittest.TestCase):
    """WIRE-SPEC section 6: a consumer MUST reject an artifact whose major it does not implement.
    Before this change nothing here read a pack's `format`, so a pack naming major 2 was authentic,
    alone and inside every decision that reads a pack. The signature covers token_value alone, so
    every pack here is genuine and only its `format` differs. A pack that states none is read as
    version 1 (3.7)."""

    FORMAT = "polaris-authenticity-pack/1"
    OTHERS = ("polaris-authenticity-pack/2", "polaris-trust-list/1", FORMAT + " ", FORMAT.upper(), "", None,
              1, 1.5, True, False, [], [FORMAT], {}, {"format": FORMAT})

    def decisions(self, **stated):
        """Whether each path that reads a pack accepts a genuine one stating this `format`, or none."""
        def restated(pack):
            return dict({k: v for k, v in pack.items() if k != "format"}, **stated)
        pack = restated(_vector("ml-dsa-65-valid.json"))
        fed, chain = _testdata("federation-variants.json"), _testdata("holder-chain-early-binding.json")
        grant, binding, held = (_conformance_vector("grant-principal-%s.json" % n)
                                for n in ("grant", "binding-active", "credential"))
        verifier = pv.PolarisVerifier(anchors=[pack["public_key_hex"]])
        return {
            "alone": pv.verify_authenticity(pack).authentic,
            "in a presentation": verifier.verify_presentation({"credential": pack}).decision == "provisional",
            "as the presentation": verifier.verify_presentation(pack).decision == "provisional",
            "as a foreign credential": pv.verify_cross_authority(
                restated(fed["pack"]), fed["_fixture"]["context_id"], [fed["manifests"]["base"]],
                [fed["trusted_anchor"]], now=fed["_fixture"]["now"]).decision == "accept",
            "in a holder chain": pv.verify_holder(
                restated(chain["credential"]), chain["binding"], chain["proof"], expected_nonce="held-out-nonce",
                expected_context=1, now="2026-05-01T00:00:10Z").proved,
            "under an agent grant": pv.grant_principal_bound(grant, binding, restated(held), "2026-05-01T00:00:30Z")}

    def test_every_path_accepts_this_format_or_none_and_refuses_any_other(self):
        for label, stated in (("this format", {"format": self.FORMAT}), ("none", {})):
            with self.subTest(label):
                self.assertEqual(set(self.decisions(**stated).values()), {True}, self.decisions(**stated))
        for other in self.OTHERS:
            with self.subTest(format=other):
                self.assertEqual(set(self.decisions(format=other).values()), {False}, self.decisions(format=other))

    def test_the_refusal_names_the_format(self):
        why = "not a polaris-authenticity-pack/1"
        for other in self.OTHERS:
            with self.subTest(format=other):
                pack = dict(_vector("ml-dsa-65-valid.json"), format=other)
                self.assertEqual(pv.verify_authenticity(pack, [pack["public_key_hex"]]),
                                 pv.AuthenticityVerdict(False, None, "ML-DSA-65", note=why))
                self.assertEqual(pv.PolarisVerifier().verify_presentation({"credential": pack}).reasons, [why])


@unittest.skipUnless(_mldsa_available(), "cryptography lacks ML-DSA-65")
class TheWrapperAroundACredentialTests(unittest.TestCase):
    """2026-12-24: a presentation is one format and names one credential. A `format` it states is
    held to polaris-presentation/1, as polaris-verify holds it; a token_value beside the
    credential must be the credential's own; and the verdict names the credential it decided on."""

    PACK = "ml-dsa-65-valid.json"

    def _presented(self, case):
        inside = {} if case.get("without_credential") else {"credential": _vector(self.PACK)}
        return dict(case["outside"], **inside)

    def test_every_shared_case(self):
        """sdk/testdata/presentation-wrapper.json: the TypeScript SDK runs the same ones."""
        pack = _vector(self.PACK)
        for case in _testdata("presentation-wrapper.json")["cases"]:
            with self.subTest(case["name"]):
                v = pv.PolarisVerifier().verify_presentation(self._presented(case))
                self.assertEqual((v.decision, v.authentic, v.token_value),
                                 (case["decision"], case["authentic"],
                                  pack["token_value"] if case["names_the_credential"] else None))
                if "reason" in case:
                    self.assertEqual(v.reasons, [case["reason"]])

    def test_a_refused_wrapper_is_refused_before_the_issuer_is_asked(self):
        asked = []
        v = pv.PolarisVerifier(issuer_url="https://x")
        v._online_status = lambda cred: asked.append(cred) or {"currently_authoritative": True, "status": "ACTIVE"}
        for case in _testdata("presentation-wrapper.json")["cases"]:
            with self.subTest(case["name"]):
                asked.clear()
                out = v.verify_presentation(self._presented(case))
                accepted = case["decision"] == "provisional"
                self.assertEqual((out.decision, len(asked)), ("accept", 1) if accepted else ("reject", 0))

    def test_the_verdict_names_the_credential_on_every_path(self):
        pack = _vector(self.PACK)

        def down(cred):
            raise OSError("connection refused")
        paths = {"offline": (None, None, "provisional"),
                 "an anchor that is not its issuer": (None, ["00"], "reject"),
                 "online, authoritative": (lambda c: {"currently_authoritative": True}, None, "accept"),
                 "online, revoked": (lambda c: {"currently_authoritative": False, "status": "REVOKED"}, None, "reject"),
                 "online, no answer": (down, None, "reject")}
        for path, (status, anchors, decision) in paths.items():
            for shape, presentation in (("a presentation", {"format": "polaris-presentation/1", "credential": pack}),
                                        ("a bare pack", pack)):
                with self.subTest(path=path, shape=shape):
                    v = pv.PolarisVerifier(issuer_url="https://x" if status else None, anchors=anchors)
                    v._online_status = status
                    out = v.verify_presentation(presentation)
                    self.assertEqual((out.decision, out.token_value), (decision, pack["token_value"]))
                    self.assertEqual(out.as_dict()["token_value"], pack["token_value"])

    def test_a_verdict_on_no_authentic_credential_names_none(self):
        forged = _vector("ml-dsa-65-tampered-signature.json")
        for shape, presentation in (("forged", {"credential": forged}), ("forged, bare", forged),
                                    ("no credential", {"credential": None, "token_value": "SOMEBODY-ELSE"}),
                                    ("a text", "SOMEBODY-ELSE"), ("null", None), ("a list", [forged])):
            with self.subTest(shape):
                out = pv.PolarisVerifier().verify_presentation(presentation)
                self.assertEqual((out.decision, out.authentic, out.token_value), ("reject", False, None))



def _have_mldsa_backend():
    """True when cryptography carries ML-DSA, which is what makes a verification RUN."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
        return True
    except Exception:
        return False


class RefusalsNoTestTookTests(unittest.TestCase):
    """2026-09-30, measured the way CI's coverage job measures (this suite plus the conformance
    runner in child processes): these refusals ran in no test. Each is driven by the input that
    should produce it, and asserts the refusal itself, not only that nothing raised."""

    def artifact(self, **over):
        """A holder proof whose signature is well formed and wrong, so verification RUNS and fails."""
        base = {"format": "polaris-holder-proof/1", "token_value": "T", "context_id": "ctx",
                "verifier_nonce": "n", "issued_at": "2026-09-30T00:00:00Z", "algorithm": "ML-DSA-65",
                "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}
        base.update(over)
        return base

    def test_an_unaccepted_algorithm_is_refused_before_any_key_is_read(self):
        for verdict in (pv.verify_signed_artifact(self.artifact(algorithm="RSA-2048")),
                        pv.verify_status_assertion({"format": "polaris-status-assertion/1", "algorithm": "RSA-2048",
                                                    "public_key_hex": "ab", "signature_hex": "cd"}),
                        pv.verify_cosignature({"format": "polaris-transparency-cosignature/1", "algorithm": "RSA-2048",
                                               "public_key_hex": "ab", "signature_hex": "cd"}),
                        pv.verify_attestation({"format": "polaris-trust-attestation/1", "algorithm": "RSA-2048",
                                               "public_key_hex": "ab", "signature_hex": "cd"})):
            with self.subTest(verdict=type(verdict).__name__):
                self.assertFalse(verdict.authentic)
                self.assertIn("unaccepted signature algorithm", verdict.note or "")

    def test_hex_that_is_not_hex_is_refused(self):
        v = pv.verify_signed_artifact(self.artifact(signature_hex="zz" * 3309))
        self.assertFalse(v.authentic)
        self.assertIn("not valid hex", v.note or "")

    @unittest.skipUnless(_have_mldsa_backend(), "needs cryptography with ML-DSA to run a verification")
    def test_a_holder_proof_is_fresh_only_inside_its_window_and_only_on_a_readable_clock(self):
        issued = self.artifact(issued_at="2026-09-30T00:00:00Z")
        self.assertTrue(pv.verify_signed_artifact(issued, now="2026-09-30T00:01:00Z").fresh, "control: 60 s old")
        self.assertFalse(pv.verify_signed_artifact(issued, now="2026-09-30T00:06:00Z").fresh, "past 300 s")
        self.assertIs(pv.verify_signed_artifact(self.artifact(issued_at=None), now="2026-09-30T00:01:00Z").fresh,
                      False, "a signed issuance that is not an instant is not fresh, as in the detached verifier")
        self.assertIsNone(pv.verify_signed_artifact(issued, now="not a time").fresh,
                          "an unreadable clock decides nothing")

    @unittest.skipUnless(_have_mldsa_backend(), "needs cryptography with ML-DSA to run a verification")
    def test_anchors_that_are_not_a_collection_trust_nothing(self):
        # Trust is answered for an authentic signature only, so this one is genuine.
        import hashlib
        from cryptography.hazmat.primitives.asymmetric import mldsa
        sk = mldsa.MLDSA65PrivateKey.generate()
        art = self.artifact(public_key_hex=sk.public_key().public_bytes_raw().hex())
        art["signature_hex"] = sk.sign(hashlib.sha3_256(
            pv._canonical(art, pv._ARTIFACT_KEYS[art["format"]])).digest()).hex()
        self.assertIs(pv.verify_signed_artifact(art, anchors=5).issuer_trusted, False)
        self.assertIs(pv.verify_signed_artifact(art, anchors=[art["public_key_hex"].upper()]).issuer_trusted, True,
                      "control: the signing key, in any case, is trusted")

    @unittest.skipUnless(_have_mldsa_backend(), "needs cryptography with ML-DSA to run a verification")
    def test_a_status_assertion_on_an_unreadable_clock_is_not_fresh(self):
        a = {"format": "polaris-status-assertion/1", "algorithm": "ML-DSA-65", "status": "ACTIVE",
             "issued_at": "2026-09-30T00:00:00Z", "expires_at": "2026-09-30T01:00:00Z",
             "public_key_hex": "ab" * 1952, "signature_hex": "cd" * 3309}
        self.assertTrue(pv.verify_status_assertion(a, now="2026-09-30T00:30:00Z").fresh, "control")
        self.assertIsNone(pv.verify_status_assertion(a, now="not a time").fresh)

    def test_a_timestamp_anchor_that_is_not_shaped_like_one_is_refused_by_name(self):
        # A proof for THIS timestamp from the timestamp log, whose index is not a number: the
        # shape checks before it pass, so only the parse can refuse.
        body = {"format": "polaris-timestamp/1", "digest_hex": "ab" * 32}
        entry = pv.timestamp_hash(body)
        bad_index = dict(body, anchor={"proof": {"entry_hex": entry, "index": "x", "tree_size": 1},
                                       "sth": {"format": "polaris-transparency-sth/1",
                                               "log_id": "polaris-timestamp-log", "root_hash_hex": "00"}})
        for ts, words in (("x", "must be an object"),
                          ({}, "unanchored"),
                          ({"anchor": {"proof": [], "sth": {}}}, "must be objects"),
                          (bad_index, "malformed proof")):
            with self.subTest(ts=ts):
                v = pv.verify_timestamp_anchor(ts)
                self.assertFalse(v.anchored)
                self.assertIn(words, v.note or "")

    def test_a_credential_that_is_not_authentic_never_crosses_authorities(self):
        v = pv.verify_cross_authority({}, "ctx", manifests=[])
        self.assertEqual((v.decision, v.authentic), ("reject", False))
        self.assertIn("not authentic", v.reason or "")

    def test_links_and_handles_are_never_made_from_what_is_not_a_string(self):
        self.assertFalse(pv.nullifiers_link(1, 1))
        self.assertFalse(pv.handles_link(None, None))
        self.assertTrue(pv.handles_link("AB", "ab"), "control: the same handle, case aside")
        self.assertTrue(pv.nullifiers_link("AB", " ab "), "control: exact hex, case and edges aside")
        key = "ab" * 32
        self.assertIsNone(pv.pairwise_handle(key, ""))
        self.assertIsNone(pv.pairwise_handle(key, "   "))
        self.assertIsInstance(pv.pairwise_handle(key, "scope"), str, "control: a scope gives a handle")

    def test_a_verdict_serialises_every_field(self):
        v = pv.Verdict(decision="reject", authentic=False, issuer_trusted=None,
                       currently_authoritative=None, status=None, reasons=["x"], token_value="T-1")
        self.assertEqual(v.as_dict(), {"decision": "reject", "authentic": False, "issuer_trusted": None,
                                       "currently_authoritative": None, "status": None, "reasons": ["x"],
                                       "token_value": "T-1"})


@unittest.skipUnless(_have_mldsa_backend(), "needs cryptography with ML-DSA to sign and verify")
class SignedArtifactTrustNeedsAuthenticityTests(unittest.TestCase):
    """2026-10-21: a forged signature under its signer's key as the anchor reported issuer_trusted
    True beside authentic False, where polaris-verify reports signer_trusted None for the same
    signed document. Trust is answered for an authentic signature only. Signed for real."""

    @classmethod
    def setUpClass(cls):
        import hashlib
        from cryptography.hazmat.primitives.asymmetric import mldsa
        sk = mldsa.MLDSA65PrivateKey.generate()
        cls.S = sk.public_key().public_bytes_raw().hex()
        doc = {"format": "polaris-signed-document/1",
               "document": {"name": "report.txt", "digest_algorithm": "SHA3-256",
                            "digest_hex": hashlib.sha3_256(b"a notional report\n").hexdigest()},
               "signer": {"agency_id": 1, "name": "Notional Authority"}, "on_behalf_of": None,
               "purpose": "approval", "signed_at": "2026-05-01T00:00:00Z", "algorithm": "ML-DSA-65"}
        doc["signature_hex"] = sk.sign(hashlib.sha3_256(
            pv._canonical(doc, pv._ARTIFACT_KEYS["polaris-signed-document/1"])).digest()).hex()
        doc["public_key_hex"] = cls.S
        cls.doc = doc

    def test_control_an_authentic_document_under_its_signers_anchor_is_trusted(self):
        v = pv.verify_signed_artifact(self.doc, anchors=[self.S])
        self.assertEqual((v.authentic, v.issuer_trusted), (True, True), v.note)

    def test_a_forged_document_reports_no_issuer_trust_under_its_signers_anchor(self):
        sig = self.doc["signature_hex"]
        forged = dict(self.doc, signature_hex=("00" if sig[:2] != "00" else "01") + sig[2:])
        v = pv.verify_signed_artifact(forged, anchors=[self.S])
        self.assertEqual((v.authentic, v.issuer_trusted), (False, None))

class AnotherProjectsOqsModule(unittest.TestCase):
    """A module named `oqs` that is not liboqs-python is absent, not a witness that refuses.

    PyPI's `oqs` is an unrelated project whose wheel installs a top-level `oqs` package.
    Imported, its liboqs witness voted every genuine credential invalid, the witnesses
    disagreed, and `verify_authenticity` accepted nothing. A stub with no `Signature` stands
    in for it; the real one is never installed. A fresh interpreter, with this SDK and the
    stub on PYTHONPATH, so no earlier import of liboqs can mask the stub."""

    PROBE = (
        "import json, sys\n"
        "import oqs, polaris_verify as pv\n"
        "out = {'stub': getattr(oqs, 'POLARIS_TEST_STUB', False), 'sdk': pv.__file__}\n"
        "try:\n"
        "    pv._import_oqs(); out['import'] = 'returned'\n"
        "except ImportError:\n"
        "    out['import'] = 'ImportError'\n"
        "for path in sys.argv[1:]:\n"
        "    with open(path) as f:\n"
        "        v = pv.verify_authenticity(json.load(f))\n"
        "    out[path] = [v.authentic, v.witnesses]\n"
        "print(json.dumps(out))\n")

    def setUp(self):
        stub = tempfile.mkdtemp(prefix="polaris-oqs-stub-")
        self.addCleanup(shutil.rmtree, stub, ignore_errors=True)
        os.mkdir(os.path.join(stub, "oqs"))
        with open(os.path.join(stub, "oqs", "__init__.py"), "w") as f:
            f.write("POLARIS_TEST_STUB = True\n")
        self.stub = stub

    @unittest.skipUnless(_mldsa_available(), "cryptography without ML-DSA")
    def test_cryptography_alone_decides_beside_it(self):
        valid = os.path.join(_ROOT, "vectors", "ml-dsa-65-valid.json")
        tampered = os.path.join(_ROOT, "vectors", "ml-dsa-65-tampered-signature.json")
        env = dict(os.environ, PYTHONPATH=os.pathsep.join([self.stub, _HERE]))
        r = subprocess.run([sys.executable, "-c", self.PROBE, valid, tampered], env=env,
                           cwd=self.stub, capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertIs(got["stub"], True, "positive control: the stub must be the `oqs` imported")
        self.assertTrue(got["sdk"].startswith(_HERE), got["sdk"])
        self.assertEqual(got["import"], "ImportError")
        self.assertIs(got[valid][0], True, got[valid])
        self.assertIs(got[tampered][0], False, got[tampered])
        for path in (valid, tampered):
            self.assertFalse([w for w in got[path][1] or [] if "liboqs" in w], got[path])


def _loadable_library():
    """A shared library this interpreter can load: a copy stands in for liboqs."""
    import importlib
    import importlib.machinery
    for name in ("_json", "_ctypes", "select", "_socket", "math", "_struct"):
        try:
            path = getattr(importlib.import_module(name), "__file__", None)
        except ImportError:
            continue
        if path and path.endswith(tuple(importlib.machinery.EXTENSION_SUFFIXES)):
            return path
    return None


class OqsIsImportedOnlyWhenItIsLiboqs(unittest.TestCase):
    """Nothing named `oqs` is imported unless it is liboqs-python with its library in place,
    and a verify call never exits the process. The SDK's copy of the detached verifier's
    OqsIsImportedOnlyWhenItIsLiboqs (scripts/test_verify_refusals.py), with the same stubs:
    - named `oqs` (PyPI's unrelated project), with a `Signature` and an import that writes a
      marker file: never imported, the liboqs witness abstains, and the reason names the repair;
    - named `liboqs-python`, with the liboqs library where liboqs-python looks: imported, and
      the witness runs (the control), whether the library is under lib, lib64 or where
      ctypes.util.find_library finds it (a copy of one of this interpreter's extension modules);
    - the same without its __init__.py (what `pip uninstall oqs` leaves): the same repair;
    - `liboqs-python` without the library, whose import runs `git clone` (a stub git on PATH
      records it) and raises SystemExit, as liboqs-python 0.16.0 does: not imported, nothing
      fetched, the witness abstains;
    - the same with a library file that does not load (an empty one): the same as none;
    - `liboqs-python` whose import raises SystemExit with the library in place: no witness.
    - no `oqs` at all, and no library: the reason is the missing module, not the library.
    - liboqs-python whose import raises (a library that loads but is not liboqs): no witness;
    - and in each, a later verify looks for nothing again.
    A fresh interpreter under -S each time, so an installed liboqs-python cannot stand in for a
    stub, with ctypes.util.find_library answering only what the test names."""

    CODE = ("import os\n"
            "with open(os.environ['POLARIS_OQS_CANARY'], 'w') as f:\n"
            "    f.write('imported')\n"
            "class Signature:\n"
            "    pass\n")
    CLONE = ("import subprocess\n"
             "subprocess.call('git clone https://github.com/open-quantum-safe/liboqs --depth 1',\n"
             "                shell=True)\n"
             "raise SystemExit(1)\n")
    PROBE = (
        "import ctypes.util, json, os, sys\n"
        "ctypes.util.find_library = lambda name: os.environ.get('POLARIS_FIND_LIBRARY')\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import polaris_verify as pv\n"
        "out = {'sdk': pv.__file__}\n"
        "try:\n"
        "    pv._import_oqs(); out['import'] = None\n"
        "except ImportError as e:\n"
        "    out['import'] = str(e)\n"
        "out['witness'] = pv._verify_liboqs(b'd' * 32, b'\\x02' * 3309, b'\\x01' * 1952)\n"
        "print(json.dumps(out))\n")
    REPAIR = "`pip install --force-reinstall --no-deps liboqs-python`"
    LIBRARY = {"Darwin": "liboqs.dylib", "Windows": "oqs.dll"}.get(platform.system(), "liboqs.so")
    LOADABLE = _loadable_library()

    def setUp(self):
        if self.LOADABLE is None:
            self.skipTest("this interpreter has no extension module to stand in for liboqs")

    def site(self, distribution, code=CODE, init=True, library="loads", where="lib"):
        d = tempfile.mkdtemp(prefix="polaris-oqs-dist-")
        self.addCleanup(shutil.rmtree, d, True)
        if code is not None:
            os.mkdir(os.path.join(d, "oqs"))
            with open(os.path.join(d, "oqs", "oqs.py"), "w") as f:
                f.write(code)
            if init:
                with open(os.path.join(d, "oqs", "__init__.py"), "w") as f:
                    f.write("from .oqs import *  # noqa: F401,F403\n")
            info = os.path.join(d, "%s-0.0.0.dist-info" % distribution.replace("-", "_"))
            os.mkdir(info)
            with open(os.path.join(info, "METADATA"), "w") as f:
                f.write("Metadata-Version: 2.1\nName: %s\nVersion: 0.0.0\n" % distribution)
        lib = os.path.join(d, "_oqs", "bin" if platform.system() == "Windows" else where)
        os.makedirs(lib)
        if library == "loads":
            shutil.copyfile(self.LOADABLE, os.path.join(lib, self.LIBRARY))
        elif library == "empty":
            open(os.path.join(lib, self.LIBRARY), "wb").close()
        os.mkdir(os.path.join(d, "stub-bin"))
        git = os.path.join(d, "stub-bin", "git")
        with open(git, "w") as f:
            f.write("#!/bin/sh\necho \"$@\" >> \"$POLARIS_GIT_MARKER\"\nexit 128\n")
        os.chmod(git, 0o700)
        return d

    def probe(self, site, find_library=None):
        env = dict(os.environ, PYTHONPATH=site,
                   POLARIS_OQS_CANARY=os.path.join(site, "imported"),
                   POLARIS_GIT_MARKER=os.path.join(site, "git-called"),
                   OQS_INSTALL_PATH=os.path.join(site, "_oqs"),
                   PATH=os.path.join(site, "stub-bin") + os.pathsep + os.environ.get("PATH", ""))
        env.pop("POLARIS_FIND_LIBRARY", None)
        if find_library:
            env["POLARIS_FIND_LIBRARY"] = find_library
        r = subprocess.run([sys.executable, "-S", "-c", self.PROBE, _HERE], env=env, cwd=site,
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(site, "git-called")),
                         "git ran: %s" % r.stderr[-400:])
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertTrue(got["sdk"].startswith(_HERE), got["sdk"])
        return got, os.path.exists(os.path.join(site, "imported"))

    def test_a_distribution_named_oqs_is_never_imported(self):
        got, imported = self.probe(self.site("oqs"))
        self.assertIs(imported, False, "the package's code ran")
        self.assertIn("a distribution named `oqs` is installed", got["import"])
        self.assertIn(self.REPAIR, got["import"])
        self.assertIsNone(got["witness"])

    def test_liboqs_python_with_its_library_is_imported(self):
        got, imported = self.probe(self.site("liboqs-python"))
        self.assertIs(imported, True, "positive control: liboqs-python's oqs must load")
        self.assertIsNone(got["import"])
        # The stub's Signature takes no algorithm, so the witness ran and refused.
        self.assertIs(got["witness"], False)

    @unittest.skipIf(platform.system() == "Windows", "liboqs-python looks only in bin there")
    def test_the_library_under_lib64_is_found(self):
        got, imported = self.probe(self.site("liboqs-python", where="lib64"))
        self.assertIs(imported, True)
        self.assertIsNone(got["import"])

    def test_the_library_ctypes_finds_on_the_system_path_is_found(self):
        got, imported = self.probe(self.site("liboqs-python", library=None),
                                   find_library=self.LOADABLE)
        self.assertIs(imported, True)
        self.assertIsNone(got["import"])

    def test_what_uninstalling_oqs_leaves_gets_the_same_repair(self):
        got, _ = self.probe(self.site("liboqs-python", init=False))
        self.assertIn("it has no Signature", got["import"])
        self.assertIn(self.REPAIR, got["import"])
        self.assertIsNone(got["witness"])

    def test_without_the_library_nothing_is_fetched_or_imported(self):
        site = self.site("liboqs-python", code=self.CLONE, library=None)
        got, _ = self.probe(site)
        self.assertIn("liboqs-python needs the liboqs shared library", got["import"])
        self.assertIn(os.path.join(site, "_oqs"), got["import"])
        self.assertIsNone(got["witness"])

    def test_a_library_file_that_does_not_load_counts_as_none(self):
        got, _ = self.probe(self.site("liboqs-python", code=self.CLONE, library="empty"))
        self.assertIn("liboqs-python needs the liboqs shared library", got["import"])
        self.assertIsNone(got["witness"])

    def test_an_import_that_exits_is_no_witness(self):
        got, _ = self.probe(self.site("liboqs-python", code="raise SystemExit(1)\n"))
        self.assertIn("importing `oqs` exited (1)", got["import"])
        self.assertIsNone(got["witness"])

    NOT_LIBOQS = "raise AttributeError('undefined symbol: OQS_init')\n"

    def test_an_import_that_raises_is_no_witness(self):
        # A library that loads but is not liboqs: liboqs-python's import raises AttributeError.
        got, _ = self.probe(self.site("liboqs-python", code=self.NOT_LIBOQS))
        self.assertIn("importing `oqs` failed (AttributeError: undefined symbol: OQS_init)",
                      got["import"])
        self.assertIsNone(got["witness"])

    REPEAT = (
        "import ctypes.util, json, os, subprocess, sys\n"
        "ctypes.util.find_library = lambda name: os.environ.get('POLARIS_FIND_LIBRARY')\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import polaris_verify as pv\n"
        "args = (b'd' * 32, b'\\x02' * 3309, b'\\x01' * 1952)\n"
        "first = pv._verify_liboqs(*args)\n"
        "calls = []\n"
        "def counted(name, f):\n"
        "    def g(*a, **k):\n"
        "        calls.append(name)\n"
        "        return f(*a, **k)\n"
        "    return g\n"
        "pv._liboqs_library = counted('_liboqs_library', pv._liboqs_library)\n"
        "pv._unrelated_oqs_installed = counted('_unrelated_oqs_installed', pv._unrelated_oqs_installed)\n"
        "ctypes.util.find_library = counted('find_library', ctypes.util.find_library)\n"
        "subprocess.Popen.__init__ = counted('Popen', subprocess.Popen.__init__)\n"
        "later = [pv._verify_liboqs(*args) for _ in range(3)]\n"
        "print(json.dumps({'first': first, 'later': later, 'calls': calls}))\n")

    def test_liboqs_is_looked_for_once_per_process(self):
        # Finding the library runs ctypes.util.find_library, which on Linux starts ldconfig, then
        # gcc and then ld if the one before found nothing: a later signature, liboqs found, absent
        # or failing to import, looks nowhere and starts nothing.
        for label, site, witness in (
                ("found", self.site("liboqs-python"), False),
                ("no library", self.site("liboqs-python", code=self.CLONE, library=None), None),
                ("a library that is not liboqs", self.site("liboqs-python", code=self.NOT_LIBOQS), None)):
            with self.subTest(label):
                env = dict(os.environ, PYTHONPATH=site,
                           POLARIS_OQS_CANARY=os.path.join(site, "imported"),
                           POLARIS_GIT_MARKER=os.path.join(site, "git-called"),
                           OQS_INSTALL_PATH=os.path.join(site, "_oqs"),
                           PATH=os.path.join(site, "stub-bin") + os.pathsep + os.environ.get("PATH", ""))
                env.pop("POLARIS_FIND_LIBRARY", None)
                r = subprocess.run([sys.executable, "-S", "-c", self.REPEAT, _HERE], env=env, cwd=site,
                                   capture_output=True, text=True, timeout=120)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertFalse(os.path.exists(os.path.join(site, "git-called")), r.stderr[-400:])
                got = json.loads(r.stdout.strip().splitlines()[-1])
                # The stub's Signature takes no algorithm: found, the witness ran and refused.
                self.assertIs(got["first"], witness)
                self.assertEqual(got["later"], [witness] * 3)
                self.assertEqual(got["calls"], [])

    def test_with_no_oqs_module_the_reason_names_no_library(self):
        # `oqs` is located without importing it, before any library is looked for.
        got, _ = self.probe(self.site("liboqs-python", code=None, library=None))
        self.assertEqual(got["import"], "No module named 'oqs'")
        self.assertIsNone(got["witness"])
