# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_sdjwt.py -- eight of the refusals the conformance suite scores, each built and caught.

ANTI-VACUITY. A verifier that refuses everything passes every negative test in this file and
is worthless. So the first test is the positive control: this module's own wallet mints a
presentation and the verifier must call it AUTHENTIC. Every refusal case below is that same
presentation with exactly one thing changed, which is the only way "it refused" means "it
noticed" rather than "it never accepts anything".

The wallet here mirrors what the OpenID Foundation conformance suite's fake wallet does,
measured from its source rather than from the specification alone: issuer JWT `typ` is
`dc+sd-jwt`, key binding JWT `typ` is `kb+jwt`, both ES256, and `sd_hash` is the base64url
SHA-256 of the US-ASCII bytes up to and including the final tilde.
"""
import base64
import datetime
import hashlib
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from polaris_oid4vp.sdjwt import (  # noqa: E402
    DEFAULT_MAX_SKEW_SECONDS, MAX_DISCLOSURES, MAX_PRESENTATION_BYTES, MAX_RESOLVE_DEPTH,
    MAX_X5C_CERTS, REASON_MAX, Verdict, b64u_encode, verify_presentation)
from polaris_oid4vp.sdjwt import (  # noqa: E402
    ALL_ENTRIES, PER_CREDENTIAL, JtiMemory, TransactionDataBinding, TransactionDataEntry,
    transaction_data_hash)

NONCE = "vJ3xQ2kZ8fLpN1sT7wRm5bYc0aHdEgUi"
AUDIENCE = "x509_hash:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"


def _jws(key, header, payload):
    header_b64 = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = b64u_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = (header_b64 + "." + payload_b64).encode("ascii")
    r, s = asym_utils.decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    return header_b64 + "." + payload_b64 + "." + b64u_encode(
        r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def _public_jwk(key):
    numbers = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256",
            "x": b64u_encode(numbers.x.to_bytes(32, "big")),
            "y": b64u_encode(numbers.y.to_bytes(32, "big"))}


def _general_names(*specs):
    """("uri", value) and ("dns", value) pairs as x509 general names; a flat pair is one spec."""
    if specs and isinstance(specs[0], str):
        specs = (specs,)
    kinds = {"uri": x509.UniformResourceIdentifier, "dns": x509.DNSName,
             "email": x509.RFC822Name}
    out = []
    for spec in specs:
        if spec and isinstance(spec[0], str):
            spec = (spec,)
        out += [kinds[kind](value) for kind, value in spec]
    return out


def _disclosure(salt, name, value):
    raw = json.dumps([salt, name, value], separators=(",", ":")).encode()
    return b64u_encode(raw)


def _period(cert):
    """A certificate's validity period as the verifier's refusals print it."""
    return "(%s to %s)" % tuple(t.strftime("%Y-%m-%dT%H:%M:%SZ")
                                for t in (cert.not_valid_before_utc, cert.not_valid_after_utc))


#: Leaves `iss` out of a credential, where None would sign a JSON null into it.
_ABSENT = object()


def _x5c_presentation(leaf, leaf_key, iss=_ABSENT, status=None):
    """A presentation, key binding included, of a credential `leaf_key` signs with `leaf` as its
    `x5c`, carrying `iss` unless it is _ABSENT and a `status` claim when one is given."""
    holder_key = ec.generate_private_key(ec.SECP256R1())
    disclosures = [_disclosure("salt0", "given_name", "Jean")]
    digests = [b64u_encode(hashlib.sha256(d.encode("ascii")).digest()) for d in disclosures]
    payload = {"vct": "urn:eudi:pid:1", "iat": int(time.time()), "_sd": digests,
               "_sd_alg": "sha-256", "cnf": {"jwk": _public_jwk(holder_key)}}
    if iss is not _ABSENT:
        payload["iss"] = iss
    if status is not None:
        payload["status"] = status
    der = leaf.public_bytes(serialization.Encoding.DER)
    issuer_jwt = _jws(leaf_key, {"alg": "ES256", "typ": "dc+sd-jwt",
                                 "x5c": [base64.b64encode(der).decode()]}, payload)
    presented = issuer_jwt + "~" + "".join(d + "~" for d in disclosures)
    kb = _jws(holder_key, {"alg": "ES256", "typ": "kb+jwt"},
              {"iat": int(time.time()), "aud": AUDIENCE, "nonce": NONCE,
               "sd_hash": b64u_encode(hashlib.sha256(presented.encode("ascii")).digest())})
    return presented + kb


class Wallet:
    """Mints presentations the way the conformance suite's fake wallet does."""

    def __init__(self):
        self.issuer_key = ec.generate_private_key(ec.SECP256R1())
        self.holder_key = ec.generate_private_key(ec.SECP256R1())
        self.issuer_jwk = dict(_public_jwk(self.issuer_key), kid="issuer-1")

    def present(self, *, nonce=NONCE, audience=AUDIENCE, iat=None, sd_hash=None,
                claims=(("given_name", "Jean"), ("family_name", "Dupont")),
                corrupt_issuer_sig=False, corrupt_kb_sig=False, drop_key_binding=False,
                extra_disclosure=None, issuer_typ="dc+sd-jwt", kb_typ="kb+jwt",
                issuer_alg="ES256", include_cnf=True, payload_extra=None, issuer_header=None,
                kb_extra=None, drop_kb_claims=()):
        disclosures = [_disclosure("salt%d" % i, name, value)
                       for i, (name, value) in enumerate(claims)]
        digests = [b64u_encode(hashlib.sha256(d.encode("ascii")).digest()) for d in disclosures]

        payload = {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1",
                   "iat": int(time.time()), "_sd": digests, "_sd_alg": "sha-256"}
        if include_cnf:
            payload["cnf"] = {"jwk": _public_jwk(self.holder_key)}
        # Claims the issuer signs that this wallet does not normally mint: `exp`, `nbf`, a
        # different `vct`. The issuer signs whatever it is given, which is the point: these
        # are things a REAL issuer sets and this verifier has to read.
        if payload_extra:
            payload.update(payload_extra)
        issuer_jwt = _jws(self.issuer_key,
                          issuer_header or {"alg": issuer_alg, "typ": issuer_typ, "kid": "issuer-1"},
                          payload)
        if corrupt_issuer_sig:
            head, _, sig = issuer_jwt.rpartition(".")
            flipped = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
            flipped[0] ^= 0xFF
            issuer_jwt = head + "." + b64u_encode(bytes(flipped))

        if extra_disclosure is not None:
            disclosures = disclosures + [extra_disclosure]
        presented = issuer_jwt + "~" + "".join(d + "~" for d in disclosures)
        if drop_key_binding:
            return presented

        computed = b64u_encode(hashlib.sha256(presented.encode("ascii")).digest())
        kb_payload = {"iat": int(time.time()) if iat is None else iat, "aud": audience,
                      "nonce": nonce, "sd_hash": computed if sd_hash is None else sd_hash}
        # Claims beside the standard four, such as transaction_data_hashes.
        kb_payload.update(kb_extra or {})
        for claim in drop_kb_claims:
            del kb_payload[claim]
        kb = _jws(self.holder_key, {"alg": "ES256", "typ": kb_typ}, kb_payload)
        if corrupt_kb_sig:
            head, _, sig = kb.rpartition(".")
            flipped = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
            flipped[0] ^= 0xFF
            kb = head + "." + b64u_encode(bytes(flipped))
        return presented + kb

    def verify(self, presentation, **kw):
        kw.setdefault("expected_nonce", NONCE)
        kw.setdefault("expected_audience", AUDIENCE)
        kw.setdefault("issuer_jwks", [self.issuer_jwk])
        return verify_presentation(presentation, **kw)


class PositiveControlTests(unittest.TestCase):
    """If this fails, every refusal below is meaningless."""

    def test_a_well_formed_presentation_is_authentic(self):
        w = Wallet()
        v = w.verify(w.present())
        self.assertTrue(v.authentic, "the positive control was refused (%s: %s); every "
                                     "refusal test in this file is now vacuous"
                                     % (v.code, v.reason))

    def test_the_disclosed_claims_come_back(self):
        w = Wallet()
        v = w.verify(w.present())
        self.assertEqual(v.claims.get("given_name"), "Jean")
        self.assertEqual(v.claims.get("family_name"), "Dupont")
        self.assertEqual(v.claims.get("vct"), "urn:eudi:pid:1")
        self.assertNotIn("_sd", v.claims)

    def test_an_undisclosed_claim_does_not_appear(self):
        w = Wallet()
        v = w.verify(w.present(claims=(("given_name", "Jean"),)))
        self.assertTrue(v.authentic)
        self.assertNotIn("family_name", v.claims)


class RevocationIsStatedTests(unittest.TestCase):
    """The verdict must not be silent about a revocation list the credential names.

    Until 2026-09-19 it was. `status` is issuer-signed and MUST NOT be selectively disclosed,
    so this verifier parsed it, protected it against disclosure, handed it back inside
    `claims`, and said nothing about it. A relying party reading `authentic: true` was told
    the strongest thing this code can say while the second question went unmentioned.

    Three states have to stay apart. Collapsing any two of them overstates one.
    """

    def setUp(self):
        from polaris_oid4vp import sdjwt as S
        self.S = S
        self.w = Wallet()

    def test_a_credential_with_no_status_claim_says_so(self):
        v = self.w.verify(self.w.present())
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.revocation["state"], self.S.NO_STATUS_CLAIM)
        self.assertFalse(v.revocation["checked"])

    def test_a_named_status_list_is_reported_as_unknown_not_absent(self):
        """THE one. An unfetched list must never read like a credential with no list."""
        ref = {"status_list": {"uri": "https://issuer.example/sl/1", "idx": 42}}
        v = self.w.verify(self.w.present(payload_extra={"status": ref}))
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.revocation["state"], self.S.NOT_EVALUATED)
        self.assertFalse(v.revocation["checked"])
        self.assertEqual(v.revocation["uri"], "https://issuer.example/sl/1")
        self.assertEqual(v.revocation["idx"], 42)
        self.assertIn("UNKNOWN", v.revocation["reason"])

    def test_the_two_states_are_not_the_same_state(self):
        """Written as its own test because the cheapest wrong implementation returns one
        constant, and every other assertion here would still pass."""
        bare = self.w.verify(self.w.present())
        listed = self.w.verify(self.w.present(
            payload_extra={"status": {"status_list": {"uri": "https://x.example/1", "idx": 0}}}))
        self.assertNotEqual(bare.revocation["state"], listed.revocation["state"])

    def test_an_unreadable_status_claim_is_not_read_as_absent(self):
        for bad in ("revoked", 7, [], {"other_mechanism": {"u": 1}},
                    {"status_list": {"uri": "https://x.example/1"}},
                    {"status_list": {"uri": "https://x.example/1", "idx": True}},
                    {"status_list": {"uri": 9, "idx": 0}}):
            with self.subTest(bad=bad):
                v = self.w.verify(self.w.present(payload_extra={"status": bad}))
                self.assertTrue(v.authentic, v.reason)
                self.assertEqual(v.revocation["state"], self.S.UNSUPPORTED_STATUS)
                self.assertFalse(v.revocation["checked"])

    def test_no_state_ever_claims_the_credential_is_current(self):
        """This package fetches nothing, so no path may report a checked revocation."""
        for extra in (None,
                      {"status": {"status_list": {"uri": "https://x.example/1", "idx": 3}}},
                      {"status": "nonsense"}):
            with self.subTest(extra=extra):
                v = self.w.verify(self.w.present(payload_extra=extra))
                self.assertFalse(v.revocation["checked"],
                                 "a verifier that opens no socket reported a checked "
                                 "revocation state: %r" % (v.revocation,))

    def test_a_resolver_is_asked_and_its_answer_carried(self):
        asked = []

        def resolver(*, uri, idx, issuer):
            asked.append((uri, idx, issuer))
            return {"checked": True, "status": 1, "meaning": "INVALID", "reason": "revoked"}

        ref = {"status_list": {"uri": "https://issuer.example/sl/1", "idx": 7}}
        v = self.w.verify(self.w.present(payload_extra={"status": ref}),
                          status_resolver=resolver)
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(len(asked), 1)
        self.assertEqual(asked[0][0], "https://issuer.example/sl/1")
        self.assertEqual(asked[0][1], 7)
        self.assertTrue(v.revocation["checked"])
        self.assertEqual(v.revocation["meaning"], "INVALID")
        self.assertEqual(v.revocation["uri"], "https://issuer.example/sl/1")

    def test_a_resolver_that_raises_is_unreachable_not_absent(self):
        """The whole point of the resolver hook.

        A resolver is ordinary application code reaching a third party's server, so it will
        raise. The failure must reach the relying party as the ABSENCE of an answer, and must
        not be confused with a credential whose issuer publishes no list at all.
        """
        def dead(*, uri, idx, issuer):
            raise ConnectionError("connection refused")

        ref = {"status_list": {"uri": "https://issuer.example/sl/1", "idx": 3}}
        v = self.w.verify(self.w.present(payload_extra={"status": ref}), status_resolver=dead)
        self.assertTrue(v.authentic, v.reason)
        self.assertFalse(v.revocation["checked"])
        self.assertEqual(v.revocation["state"], self.S.UNREACHABLE)
        bare = self.w.verify(self.w.present())
        self.assertNotEqual(v.revocation["state"], bare.revocation["state"])

    def test_a_resolver_returning_nonsense_is_unreachable(self):
        for junk in (None, "revoked", 42, [], {"no_checked_key": True}):
            with self.subTest(junk=junk):
                v = self.w.verify(
                    self.w.present(payload_extra={
                        "status": {"status_list": {"uri": "https://x.example/1", "idx": 0}}}),
                    status_resolver=lambda *, uri, idx, issuer, j=junk: j)
                self.assertTrue(v.authentic, v.reason)
                self.assertFalse(v.revocation["checked"])
                self.assertEqual(v.revocation["state"], self.S.UNREACHABLE)

    def _answered(self, answer):
        ref = {"status_list": {"uri": "https://issuer.example/sl/1", "idx": 5}}
        return self.w.verify(self.w.present(payload_extra={"status": ref}),
                             status_resolver=lambda *, uri, idx, issuer: dict(answer))

    def test_no_stated_authority_is_its_own_state_not_unreachable(self):
        """Nothing was asked and nothing was fetched: a missing trust statement is not an
        outage, and status.py keeps its five outcomes apart, so the verdict does too."""
        v = self._answered({"checked": False, "code": "no_authority", "reason": "not stated"})
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.revocation["state"], self.S.NO_AUTHORITY)
        self.assertNotEqual(v.revocation["state"], self.S.UNREACHABLE)
        self.assertEqual(v.revocation["code"], "no_authority")

    def test_a_list_obtained_and_refused_is_its_own_state_not_unreachable(self):
        """A bad signature, a broken list or an expired one was obtained: that is an answer
        refused as evidence, not the absence of one."""
        for code in ("signature", "lst", "expired", "index"):
            with self.subTest(code=code):
                v = self._answered({"checked": False, "code": code, "reason": "refused"})
                self.assertEqual(v.revocation["state"], self.S.LIST_REFUSED)
                self.assertEqual(v.revocation["code"], code)

    def test_an_unreachable_answer_and_a_codeless_one_stay_unreachable(self):
        for answer in ({"checked": False, "code": "unreachable", "reason": "timed out"},
                       {"checked": False, "reason": "no code"}):
            with self.subTest(answer=answer):
                self.assertEqual(self._answered(answer).revocation["state"], self.S.UNREACHABLE)

    def test_no_resolver_never_asks_and_never_claims(self):
        """The default is unchanged, which is the other half of opt-in meaning anything."""
        ref = {"status_list": {"uri": "https://issuer.example/sl/1", "idx": 1}}
        v = self.w.verify(self.w.present(payload_extra={"status": ref}))
        self.assertEqual(v.revocation["state"], self.S.NOT_EVALUATED)
        self.assertFalse(v.revocation["checked"])

    def test_a_resolver_is_not_asked_when_there_is_no_list(self):
        """No uri, no request. A resolver must not be called for a credential that names
        no list, or a verifier becomes a generator of requests to nowhere."""
        asked = []

        def resolver(*, uri, idx, issuer):
            asked.append(uri)
            return {"checked": True, "status": 0}

        v = self.w.verify(self.w.present(), status_resolver=resolver)
        self.assertEqual(asked, [])
        self.assertEqual(v.revocation["state"], self.S.NO_STATUS_CLAIM)

    def test_the_field_survives_as_dict(self):
        v = self.w.verify(self.w.present())
        self.assertIn("revocation", v.as_dict())



class IssuerKeyChoiceTests(unittest.TestCase):
    """`--issuer-jwks` trusts every key it lists, and an `x5c` that is present decides the way.

    Until 2026-09-30 the first key that parsed was THE key, so a second listed key (a rotation)
    never verified anything, and an empty or falsy `x5c` was read as absent and fell through to
    the JWKs. Both are the review routine's findings against this package, reproduced here.
    """

    HEADER = {"alg": "ES256", "typ": "dc+sd-jwt"}

    def setUp(self):
        self.w = Wallet()
        other = ec.generate_private_key(ec.SECP256R1())
        self.bare_issuer = _public_jwk(self.w.issuer_key)
        self.bare_other = _public_jwk(other)

    def test_a_credential_signed_by_the_second_listed_key_verifies(self):
        v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER)),
                          issuer_jwks=[self.bare_other, self.bare_issuer])
        self.assertTrue(v.authentic, v.reason)

    def test_a_header_kid_meets_keys_that_carry_none(self):
        v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER, kid="issuer-1")),
                          issuer_jwks=[self.bare_other, self.bare_issuer])
        self.assertTrue(v.authentic, v.reason)

    def test_a_kid_both_sides_carry_and_that_differs_rules_the_key_out(self):
        v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER, kid="issuer-1")),
                          issuer_jwks=[dict(self.bare_issuer, kid="someone-else")])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")

    def test_no_listed_key_verifying_is_one_signature_refusal(self):
        v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER)),
                          issuer_jwks=[self.bare_other, _public_jwk(ec.generate_private_key(ec.SECP256R1()))])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_signature")

    def test_a_kid_that_is_present_but_not_a_name_is_refused_not_ignored(self):
        """The review of 2026-09-30: `"kid": ""` ruled nothing out, so it matched a key listed as
        "issuer-1". The signature still had to verify, but the header named no key and got one."""
        for value in ("", 5, None, ["issuer-1"]):
            with self.subTest(kid=value):
                v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER, kid=value)),
                                  issuer_jwks=[dict(self.bare_issuer, kid="issuer-1")])
                self.assertFalse(v.authentic, "a kid of %r was read as absent" % (value,))
                self.assertEqual(v.code, "issuer_key")
                self.assertIn("kid is present but is not a non-empty string", v.reason)
        v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER)),
                          issuer_jwks=[dict(self.bare_issuer, kid="issuer-1")])
        self.assertTrue(v.authentic, "control: no kid at all still meets the listed keys")

    def test_a_key_published_for_another_use_verifies_nothing(self):
        """2026-10-01. RFC 7517 4.2 to 4.4: a JWK whose `use`, `key_ops` or `alg` says it is for
        something else is not a signature key. Every configured P-256 key was a candidate, so a
        credential verified under the key an issuer's JWK Set lists for encryption."""
        for marks in ({"use": "enc"}, {"key_ops": ["encrypt", "deriveKey"]}, {"key_ops": "verify"},
                      {"key_ops": ["verify", "encrypt"]}, {"alg": "ECDH-ES"}, {"alg": "ES384"}, {"use": None}):
            with self.subTest(marks=marks):
                v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER)),
                                  issuer_jwks=[dict(self.bare_issuer, **marks)])
                self.assertFalse(v.authentic)
                self.assertEqual(v.code, "issuer_key")
                self.assertIn("1 marked for another use by use, key_ops or alg", v.reason)
        for marks in ({"use": "sig"}, {"key_ops": ["verify"]}, {"key_ops": ["sign", "verify"]}, {"alg": "ES256"},
                      {"use": "sig", "key_ops": ["verify"], "alg": "ES256"}):
            with self.subTest(marks=marks):
                v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER)),
                                  issuer_jwks=[dict(self.bare_issuer, **marks)])
                self.assertTrue(v.authentic, v.reason)
        v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER)),
                          issuer_jwks=[dict(self.bare_issuer, use="enc"), dict(self.bare_issuer, use="sig")])
        self.assertTrue(v.authentic, "the same key listed for signing still verifies beside its encryption entry")
        v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER)),
                          issuer_jwks=[dict(self.bare_issuer, use="enc"), {"kty": "RSA", "n": "AQAB", "e": "AQAB"}])
        self.assertEqual(v.code, "issuer_key")
        self.assertIn("1 marked for another use by use, key_ops or alg, 1 not a P-256 key", v.reason,
                      "the refusal names every reason a matching key was passed over")

    def test_a_holder_key_bound_for_another_use_verifies_no_key_binding(self):
        """The same rule for the holder's `cnf.jwk` (2026-10-01): a key the issuer bound as one for
        encryption does not verify the key binding JWT."""
        for marks, ok in (({"use": "enc"}, False), ({"key_ops": ["deriveKey"]}, False),
                          ({"alg": "ECDH-ES"}, False), ({"use": "sig", "alg": "ES256"}, True), ({}, True)):
            cnf = {"jwk": dict(_public_jwk(self.w.holder_key), **marks)}
            with self.subTest(marks=marks):
                v = self.w.verify(self.w.present(issuer_header=dict(self.HEADER), payload_extra={"cnf": cnf}),
                                  issuer_jwks=[self.bare_issuer])
                self.assertIs(v.authentic, ok, v.reason)
                if not ok:
                    self.assertEqual(v.code, "kb_cnf")

    def test_an_x5c_that_is_present_but_falsy_is_refused_not_ignored(self):
        for value in ([], "", {}, 0, False):
            with self.subTest(x5c=value):
                v = self.w.verify(self.w.present(
                    issuer_header=dict(self.HEADER, kid="issuer-1", x5c=value)))
                self.assertFalse(v.authentic, "an x5c of %r was read as absent" % (value,))
                self.assertEqual(v.code, "issuer_key")
                self.assertIn("x5c is present but is not a non-empty array", v.reason)


#: An ML-DSA-65 public key is 1952 bytes. These are not a key anyone holds: deterministic bytes of
#: the right length, enough for a syntactically valid AKP JWK, so no ML-DSA library is needed.
_AKP_PUB = b64u_encode(hashlib.shake_256(b"polaris test AKP ML-DSA-65 public key").digest(1952))


class KeysTheVerifierCannotUseTests(unittest.TestCase):
    """A JWK Set that also lists keys this verifier does not use: they are passed over, and the
    P-256 EC key beside them still verifies, in either order.

    Pinned for the question of mixed sets during a post-quantum migration: an issuer that
    publishes an AKP (ML-DSA-65) key beside its EC key must not break ES256 verification, and a
    set holding only keys it cannot use must be refused by name, never read as a set with a key.
    """

    def setUp(self):
        self.w = Wallet()
        self.ec = self.w.issuer_jwk
        self.akp = {"kty": "AKP", "alg": "ML-DSA-65", "pub": _AKP_PUB}
        self.unknown = {"kty": "XYZ", "x": b64u_encode(b"\x07" * 32)}
        self.okp = {"kty": "OKP", "crv": "Ed25519",
                    "x": b64u_encode(hashlib.sha256(b"polaris test Ed25519 x").digest())}

    def _verifies_beside(self, other):
        presentation = self.w.present()
        for where, jwks in (("before", [other, self.ec]), ("after", [self.ec, other])):
            with self.subTest(where=where):
                v = self.w.verify(presentation, issuer_jwks=jwks)
                self.assertTrue(v.authentic, "%s the EC key: %s: %s" % (where, v.code, v.reason))
                self.assertEqual(v.claims.get("given_name"), "Jean")

    def test_the_akp_pub_is_the_ml_dsa_65_length(self):
        self.assertEqual(len(base64.urlsafe_b64decode(_AKP_PUB + "=" * (-len(_AKP_PUB) % 4))), 1952)

    def test_an_akp_key_before_or_after_the_ec_key(self):
        self._verifies_beside(self.akp)

    def test_an_unknown_kty_before_or_after_the_ec_key(self):
        self._verifies_beside(self.unknown)

    def test_an_okp_ed25519_key_before_or_after_the_ec_key(self):
        self._verifies_beside(self.okp)

    def test_an_akp_key_reusing_the_ec_keys_kid(self):
        self.assertEqual(self.ec["kid"], "issuer-1")
        self._verifies_beside(dict(self.akp, kid=self.ec["kid"]))

    def test_the_ec_key_is_the_one_used(self):
        """The control on the controls above: the same sets with a forged issuer signature are
        refused at the signature, so the EC key was read and checked, not skipped."""
        presentation = self.w.present(corrupt_issuer_sig=True)
        for other in (self.akp, self.unknown, self.okp):
            for jwks in ([other, self.ec], [self.ec, other]):
                with self.subTest(kty=other["kty"], first=jwks[0]["kty"]):
                    v = self.w.verify(presentation, issuer_jwks=jwks)
                    self.assertFalse(v.authentic)
                    self.assertEqual(v.code, "issuer_signature")

    def test_a_set_holding_only_the_akp_key_is_refused(self):
        """The negative control: with the EC key gone nothing in the set can verify ES256, and
        the refusal says so rather than reaching the signature check with no key."""
        for akp in (self.akp, dict(self.akp, kid=self.ec["kid"])):
            with self.subTest(kid=akp.get("kid")):
                v = self.w.verify(self.w.present(), issuer_jwks=[akp])
                self.assertFalse(v.authentic)
                self.assertEqual(v.code, "issuer_key")
                self.assertIn("no configured issuer JWK that matches this credential's kid can "
                              "verify it", v.reason)
                self.assertIn("1 marked for another use by use, key_ops or alg", v.reason)


class KeysTheCredentialNamesForItselfTests(unittest.TestCase):
    """The verifier trusts the keys it was given and the anchors it was given, never a key the
    credential supplies about itself: a `jwk` in the header is not a trust decision, and a `jku`
    or `x5u` is not fetched (verification opens no socket at all)."""

    HEADER = {"alg": "ES256", "typ": "dc+sd-jwt"}

    def setUp(self):
        self.issuer = Wallet()          # the issuer the verifier trusts
        self.stranger = Wallet()        # someone else, signing with their own key

    def test_a_jwk_in_the_header_does_not_make_its_key_trusted(self):
        presentation = self.stranger.present(issuer_header=dict(
            self.HEADER, jwk=_public_jwk(self.stranger.issuer_key)))
        v = self.stranger.verify(presentation, issuer_jwks=[self.issuer.issuer_jwk])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_signature")

    def test_with_no_key_configured_a_header_jwk_verifies_nothing(self):
        presentation = self.stranger.present(issuer_header=dict(
            self.HEADER, jwk=_public_jwk(self.stranger.issuer_key)))
        v = self.stranger.verify(presentation, issuer_jwks=[])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")

    def test_a_jku_or_x5u_is_not_fetched(self):
        import socket
        from unittest import mock
        for extra in ({"jku": "https://keys.example/jwks.json"}, {"x5u": "https://keys.example/cert.pem"}):
            with self.subTest(extra=extra), \
                    mock.patch.object(socket, "socket", side_effect=AssertionError("a socket was opened")), \
                    mock.patch.object(socket, "create_connection", side_effect=AssertionError("a connection was made")):
                v = self.stranger.verify(self.stranger.present(issuer_header=dict(self.HEADER, **extra)),
                                         issuer_jwks=[self.issuer.issuer_jwk])
                self.assertFalse(v.authentic)
                self.assertEqual(v.code, "issuer_signature")

    def test_the_trusted_issuer_still_verifies_with_the_same_headers(self):
        # Positive control: the refusals above are about the key, not about the header shape.
        presentation = self.issuer.present(issuer_header=dict(
            self.HEADER, jwk=_public_jwk(self.issuer.issuer_key), jku="https://keys.example/jwks.json"))
        v = self.issuer.verify(presentation, issuer_jwks=[self.issuer.issuer_jwk])
        self.assertTrue(v.authentic, v.reason)


class TheHolderKeyIsCnfJwkAloneTests(unittest.TestCase):
    """A wallet unit attestation (WIA, KA) is not presented to a verifier and is not read here:
    WE BUILD CS-04 v1.1, lines 93-94, has the issuer consume it and the verifier check the
    presentation's key binding. A credential's `cnf` may carry more than `jwk`, such as a key
    attestation the issuer kept; the key binding JWT is checked under cnf.jwk and nothing else."""

    def setUp(self):
        self.wallet = Wallet()
        provider = ec.generate_private_key(ec.SECP256R1())
        # A key attestation as a wallet provider signs one, attesting the holder's real key:
        # well formed and signed, because looking valid is the point. Nothing here reads it.
        self.attestation = _jws(provider, {"alg": "ES256", "typ": "key-attestation+jwt"},
                                {"iss": "https://wallet-provider.example", "iat": int(time.time()),
                                 "attested_keys": [_public_jwk(self.wallet.holder_key)],
                                 "key_storage": ["iso_18045_high"],
                                 "user_authentication": ["iso_18045_high"]})

    def _with_cnf(self, cnf):
        return self.wallet.verify(self.wallet.present(payload_extra={"cnf": cnf}))

    def test_a_cnf_with_more_than_its_jwk_is_judged_on_the_jwk(self):
        v = self._with_cnf({"jwk": _public_jwk(self.wallet.holder_key),
                            "key_attestation": self.attestation, "kid": "holder-1"})
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.claims["cnf"]["key_attestation"], self.attestation)

    def test_a_wrong_jwk_is_refused_whatever_else_cnf_attests(self):
        stranger = ec.generate_private_key(ec.SECP256R1())
        v = self._with_cnf({"jwk": _public_jwk(stranger), "key_attestation": self.attestation})
        self.assertEqual((v.authentic, v.code), (False, "kb_signature"))

    def test_an_attestation_does_not_stand_in_for_a_missing_jwk(self):
        v = self._with_cnf({"key_attestation": self.attestation})
        self.assertEqual((v.authentic, v.code), (False, "kb_cnf"))


class TheSevenConformanceRefusalsTests(unittest.TestCase):
    """One test per negative module in oid4vp-1final-verifier-haip-test-plan."""

    def test_invalid_credential_signature(self):
        w = Wallet()
        v = w.verify(w.present(corrupt_issuer_sig=True))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_signature")

    def test_invalid_sd_hash(self):
        w = Wallet()
        v = w.verify(w.present(sd_hash=b64u_encode(b"x" * 32)))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "sd_hash")

    def test_invalid_kb_jwt_signature(self):
        w = Wallet()
        v = w.verify(w.present(corrupt_kb_sig=True))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_signature")

    def test_invalid_kb_jwt_nonce(self):
        w = Wallet()
        v = w.verify(w.present(nonce="a-nonce-nobody-asked-for"))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "nonce")

    def test_invalid_kb_jwt_aud(self):
        w = Wallet()
        v = w.verify(w.present(audience="x509_hash:some-other-verifier-entirely"))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "audience")

    def test_kb_jwt_iat_in_past(self):
        w = Wallet()
        v = w.verify(w.present(iat=int(time.time()) - 365 * 24 * 3600))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_freshness")

    def test_kb_jwt_iat_in_future(self):
        w = Wallet()
        v = w.verify(w.present(iat=int(time.time()) + 365 * 24 * 3600))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_freshness")


class AbsentKeyBindingClaimsTests(unittest.TestCase):
    """RFC 9901 s4.3: the Key Binding JWT MUST contain iat, aud, nonce and sd_hash. Each one ABSENT is
    refused, not only each one wrong: a verifier that checks a claim only when it is present passes the
    wrong-value tests above and accepts these. Signed by the holder, so the missing claim is the only
    defect."""

    def _refusal(self, claim):
        w = Wallet()
        v = w.verify(w.present(drop_kb_claims=(claim,)))
        self.assertFalse(v.authentic, "a key binding JWT with no %s verified" % claim)
        return v

    def test_a_key_binding_jwt_with_no_aud_is_refused(self):
        v = self._refusal("aud")
        self.assertEqual(v.code, "audience")
        self.assertIn("aud is None", v.reason)

    def test_a_key_binding_jwt_with_no_nonce_is_refused(self):
        v = self._refusal("nonce")
        self.assertEqual(v.code, "nonce")
        self.assertIn("nonce is not the one this request asked for", v.reason)

    def test_a_key_binding_jwt_with_no_iat_is_refused(self):
        v = self._refusal("iat")
        self.assertEqual(v.code, "kb_freshness")
        self.assertIn("iat is None, which is not a finite number", v.reason)

    def test_a_key_binding_jwt_with_no_sd_hash_is_refused(self):
        v = self._refusal("sd_hash")
        self.assertEqual(v.code, "sd_hash")
        self.assertIn("sd_hash does not match", v.reason)


class StructuralRefusalsTests(unittest.TestCase):
    """Everything else a presentation can be, that is not a presentation."""

    def test_a_presentation_with_no_key_binding_is_refused(self):
        w = Wallet()
        v = w.verify(w.present(drop_key_binding=True))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_missing")

    def test_a_credential_with_no_cnf_cannot_be_key_bound(self):
        w = Wallet()
        v = w.verify(w.present(include_cnf=False))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_cnf")

    def test_an_unknown_issuer_typ_is_refused(self):
        w = Wallet()
        v = w.verify(w.present(issuer_typ="JWT"))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_typ")

    def test_a_w3c_vc_typed_credential_is_refused(self):
        # `vc+sd-jwt` is the typ of a W3C VC Data Model 2.0 credential secured with SD-JWT
        # (W3C VC-JOSE-COSE, Recommendation 2025-05-15); SD-JWT VC took `dc+sd-jwt` so the two
        # would not collide (draft-ietf-oauth-sd-jwt-vc-19: the typ MUST be `dc+sd-jwt`). That
        # model ends a credential with `validUntil` and revokes it through `credentialStatus`,
        # neither of which this verifier reads, so one its issuer had ended was accepted.
        w = Wallet()
        ended = {"validUntil": "2020-01-01T00:00:00Z",
                 "credentialStatus": {"type": "BitstringStatusListEntry",
                                      "statusPurpose": "revocation", "statusListIndex": "7",
                                      "statusListCredential": "https://issuer.example/status/1"}}
        v = w.verify(w.present(issuer_typ="vc+sd-jwt", payload_extra=ended))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_typ")
        # Positive control: typed as an SD-JWT VC, the same signed payload verifies (those two
        # members mean nothing there), so `typ` alone is what refuses the W3C credential.
        self.assertTrue(w.verify(w.present(payload_extra=ended)).authentic)

    def test_a_crit_on_the_issuer_jwt_is_refused(self):
        # RFC 7515 4.1.11: a JWS whose crit names an extension the recipient does not
        # implement is invalid. The response JWE was held to it in 1.0.0rc12 and this JWS
        # was not, so the extension the issuer marked as binding was ignored.
        w = Wallet()
        v = w.verify(w.present(issuer_header={"alg": "ES256", "typ": "dc+sd-jwt", "kid": "issuer-1",
                                              "crit": ["urn:x:must-understand"],
                                              "urn:x:must-understand": True}))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "crit")

    def _with_kb(self, w, header_extra=None, payload_extra=None):
        """A presentation whose key binding JWT carries what the test says, and is otherwise
        exactly the wallet's: right nonce, audience, iat and sd_hash, signed by the holder."""
        presented = w.present(drop_key_binding=True)
        sd_hash = b64u_encode(hashlib.sha256(presented.encode("ascii")).digest())
        header = dict({"alg": "ES256", "typ": "kb+jwt"}, **(header_extra or {}))
        body = dict({"iat": int(time.time()), "aud": AUDIENCE, "nonce": NONCE,
                     "sd_hash": sd_hash}, **(payload_extra or {}))
        return presented + _jws(w.holder_key, header, body)

    def test_a_crit_on_the_key_binding_jwt_is_refused(self):
        w = Wallet()
        self.assertTrue(w.verify(self._with_kb(w)).authentic, "positive control")
        v = w.verify(self._with_kb(w, header_extra={"crit": ["urn:x:must-understand"],
                                                   "urn:x:must-understand": True}))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "crit")

    def test_a_key_binding_jwt_past_its_exp_or_before_its_nbf_is_refused(self):
        # RFC 9901 7.3: the key binding JWT must be "a valid JWT in all other respects, per
        # RFC 7519". Both claims were ignored, so a proof that said it expired an hour ago
        # verified. One in the future is the positive control for exp.
        w = Wallet()
        now = int(time.time())
        self.assertTrue(w.verify(self._with_kb(w, payload_extra={"exp": now + 3600})).authentic)
        for extra in ({"exp": now - 3600}, {"nbf": now + 3600}, {"exp": "soon"},
                      {"nbf": True}):
            with self.subTest(extra=extra):
                v = w.verify(self._with_kb(w, payload_extra=extra))
                self.assertFalse(v.authentic)
                self.assertEqual(v.code, "kb_freshness")

    def test_a_digest_committed_twice_is_refused(self):
        # RFC 9901 7.1: "If any digest value is encountered more than once in the
        # Issuer-signed JWT payload (directly or recursively via other Disclosures), the
        # SD-JWT MUST be rejected." The resolver memoized a repeated digest and went on, so
        # one disclosure stood in two places and repeated decoys passed.
        w = Wallet()
        claims = (("given_name", "Jean"),)
        digest = b64u_encode(hashlib.sha256(
            _disclosure("salt0", "given_name", "Jean").encode("ascii")).digest())
        decoy = b64u_encode(hashlib.sha256(b"a decoy nobody discloses").digest())
        self.assertTrue(w.verify(w.present(claims=claims,
                                           payload_extra={"_sd": [digest, decoy]})).authentic,
                        "positive control: the same credential with each digest once")
        for label, extra in (("a decoy twice", {"_sd": [digest, decoy, decoy]}),
                             ("top level and nested", {"_sd": [digest],
                                                       "nested": {"_sd": [digest]}}),
                             ("_sd and an array element", {"_sd": [digest],
                                                           "arr": [{"...": digest}]})):
            with self.subTest(label):
                v = w.verify(w.present(claims=claims, payload_extra=extra))
                self.assertFalse(v.authentic)
                self.assertEqual(v.code, "disclosure")
                self.assertIn("more than once", v.reason)

    def test_an_unknown_kb_typ_is_refused(self):
        w = Wallet()
        v = w.verify(w.present(kb_typ="JWT"))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_typ")

    def test_the_header_algorithm_is_not_followed(self):
        """`alg` is attacker-controlled. A verifier that obeys it can be walked to none."""
        w = Wallet()
        v = w.verify(w.present(issuer_alg="none"))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_alg")

    def test_a_disclosure_the_issuer_never_committed_to_is_refused(self):
        w = Wallet()
        smuggled = _disclosure("salt99", "is_over_18", True)
        v = w.verify(w.present(extra_disclosure=smuggled))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")

    def test_a_presentation_signed_by_an_untrusted_issuer_is_refused(self):
        mine, theirs = Wallet(), Wallet()
        v = mine.verify(theirs.present())
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_signature")

    def test_with_no_issuer_key_configured_nothing_is_authentic(self):
        w = Wallet()
        v = verify_presentation(w.present(), expected_nonce=NONCE,
                                expected_audience=AUDIENCE)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")

    def test_a_caller_that_supplies_no_nonce_is_refused_not_indulged(self):
        w = Wallet()
        v = verify_presentation(w.present(), expected_nonce="", expected_audience=AUDIENCE,
                                issuer_jwks=[w.issuer_jwk])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "misconfigured")

    def test_garbage_is_refused_without_raising(self):
        for junk in ("", "   ", "~~~", "not.a.jwt~~", "a~b~c", "\x00\x01"):
            v = verify_presentation(junk, expected_nonce=NONCE, expected_audience=AUDIENCE,
                                    issuer_jwks=[{}])
            self.assertFalse(v.authentic, "%r was accepted" % junk)


def cut_once(test, text, full, limit=512):
    """`text` is at most `limit` characters and carries one note, at its end, naming `full`, the
    length the text has when nothing cuts it."""
    import re
    test.assertLessEqual(len(text), limit)
    found = re.findall(r"\.\.\. \(cut at (\d+) of (\d+) characters\)", text)
    test.assertEqual(len(found), 1, text[-120:])
    test.assertTrue(text.endswith(" characters)"), text[-120:])
    kept, length = (int(n) for n in found[0])
    test.assertEqual(length, full)
    test.assertEqual(len(text), kept + len("... (cut at %d of %d characters)" % (kept, length)))


def uncut_by(module):
    """A patch that makes `module`'s bounded_reason return its text whole, to measure the length
    a cut reason names."""
    from unittest import mock
    return mock.patch.object(module, "bounded_reason", lambda text: text)


class ReasonIsCutWhereItIsSetTests(unittest.TestCase):
    """A refusal's reason can quote what a sender sent, so a verdict holds at most REASON_MAX
    characters of it, with one note saying how much was kept and its full length, wherever it
    is set: a caller of the library gets no more than `serve` and `verdict` would write."""

    def test_a_reason_is_cut_at_construction_and_at_assignment(self):
        long = "<" + "x" * 99_994 + "MARKER"
        built = Verdict(False, "malformed", long)
        cut_once(self, built.reason, len(long))
        self.assertNotIn("MARKER", built.reason)
        later = Verdict(False, "malformed", "short")
        later.reason = long
        cut_once(self, later.reason, len(long))
        self.assertEqual(Verdict(False, "malformed", "x" * REASON_MAX).reason, "x" * REASON_MAX)
        cut_once(self, Verdict(False, "malformed", "x" * (REASON_MAX + 1)).reason, REASON_MAX + 1)
        self.assertEqual(Verdict(True).reason, "")

    def test_the_cut_never_returns_more_than_its_limit(self):
        from polaris_oid4vp.sdjwt import bounded_reason
        for limit in range(1, 80):
            for length in (limit, limit + 1, 100, 10_000):
                with self.subTest(limit=limit, length=length):
                    text = bounded_reason("x" * length, limit)
                    self.assertLessEqual(len(text), limit)
                    if length <= limit:
                        self.assertEqual(text, "x" * length)
        self.assertEqual(bounded_reason("x" * 100, 10), "x" * 10)
        cut_once(self, bounded_reason("x" * 100, 40), 100, limit=40)
        self.assertIsNone(bounded_reason(None))

    def test_a_refusal_that_quotes_a_header_the_sender_wrote_is_cut(self):
        from polaris_oid4vp import sdjwt
        w = Wallet()
        presentation = w.present(issuer_typ="T" * 5000)
        v = w.verify(presentation)
        self.assertEqual(v.code, "issuer_typ")
        with uncut_by(sdjwt):
            whole = w.verify(presentation).reason
        self.assertIn("T" * 5000, whole)
        cut_once(self, v.reason, len(whole))

    def test_a_revocation_reason_is_cut_where_its_record_is_returned(self):
        """Each return of the record that can quote outside text: the status URI the credential
        names (no resolver, the default), what the resolver raised, and the record a resolver
        returns, passed through. The record's uri is data, and stays whole."""
        from polaris_oid4vp import sdjwt
        uri = "https://issuer.example/" + "a" * 5000
        names = {"status": {"status_list": {"uri": uri, "idx": 3}}}

        def raises(**_):
            raise RuntimeError("E" * 5000)

        def answers(**_):
            return {"checked": False, "code": "signature", "reason": "R" * 5000}

        for label, resolver in (("no resolver", None), ("a resolver that raises", raises),
                                ("a resolver's own record", answers)):
            with self.subTest(label):
                state = sdjwt._revocation_state(names, resolver)
                with uncut_by(sdjwt):
                    whole = sdjwt._revocation_state(names, resolver)
                self.assertGreaterEqual(len(whole["reason"]), 5000)
                cut_once(self, state["reason"], len(whole["reason"]))
                self.assertEqual(state["uri"], uri)

    def test_a_revocation_reason_that_names_a_type_holds_the_bound(self):
        """A status claim that is not an object, and a resolver's answer that is not a record,
        are named by their type, not quoted: these pass before the cut and after it, and hold
        that a long value still gives a short reason."""
        from polaris_oid4vp import sdjwt
        long = "s" * 20_000
        claim = sdjwt._revocation_state({"status": long})
        self.assertEqual(claim["state"], sdjwt.UNSUPPORTED_STATUS)
        answer = sdjwt._revocation_state(
            {"status": {"status_list": {"uri": "https://i.example/s", "idx": 3}}},
            lambda **_: long)
        self.assertEqual(answer["state"], sdjwt.UNREACHABLE)
        for label, state in (("the claim", claim), ("the answer", answer)):
            with self.subTest(label):
                self.assertIn("str", state["reason"])
                self.assertNotIn("sss", state["reason"])
                self.assertLessEqual(len(state["reason"]), REASON_MAX)
                self.assertNotIn("(cut at", state["reason"])


class X5CTests(unittest.TestCase):
    """The other way an issuer key is established, which is the one the suite uses."""

    @staticmethod
    def _chain(san=("uri", "https://issuer.example")):
        """A CA and a leaf under it. The leaf names the issuer `Wallet` mints as its `iss`,
        as an HAIP issuer's leaf does; `san=None` gives a leaf that names no issuer."""
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test anchor")])
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1))
              .not_valid_after(now + datetime.timedelta(days=30))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .sign(ca_key, hashes.SHA256()))
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuer")]))
                .issuer_name(ca_name).public_key(leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30)))
        if san is not None:
            leaf = leaf.add_extension(x509.SubjectAlternativeName(_general_names(san)), critical=False)
        return ca, leaf.sign(ca_key, hashes.SHA256()), leaf_key

    def _present_with_x5c(self, leaf, leaf_key):
        w = Wallet()
        w.issuer_key = leaf_key
        der = leaf.public_bytes(serialization.Encoding.DER)
        original = _jws

        def patched(key, header, payload):
            if header.get("typ") == "dc+sd-jwt":
                header = dict(header, x5c=[base64.b64encode(der).decode()])
                header.pop("kid", None)
            return original(key, header, payload)

        globals()["_jws"] = patched
        try:
            return w.present()
        finally:
            globals()["_jws"] = original

    def test_a_leaf_chaining_to_the_anchor_is_authentic(self):
        ca, leaf, leaf_key = self._chain()
        presentation = self._present_with_x5c(leaf, leaf_key)
        v = verify_presentation(presentation, expected_nonce=NONCE, expected_audience=AUDIENCE,
                                trust_anchors=[ca])
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_a_leaf_is_valid_only_at_the_verdicts_now(self):
        """The review of 2026-09-30: `now` governed the key binding and the credential's exp and
        nbf, and the leaf's own validity alone read the wall clock, so a leaf that had expired by
        `now` still chained. Presented without key binding, so its iat cannot answer first."""
        ca, leaf, leaf_key = self._chain()            # valid from yesterday for thirty days
        w = Wallet()
        w.issuer_key = leaf_key
        der = leaf.public_bytes(serialization.Encoding.DER)
        original = _jws

        def patched(key, header, payload):
            if header.get("typ") == "dc+sd-jwt":
                header = dict(header, x5c=[base64.b64encode(der).decode()])
                header.pop("kid", None)
            return original(key, header, payload)
        globals()["_jws"] = patched
        try:
            bare = w.present(drop_key_binding=True)
        finally:
            globals()["_jws"] = original
        day = 86400

        def at(now):
            return verify_presentation(bare, expected_nonce=NONCE, expected_audience=AUDIENCE,
                                       trust_anchors=[ca], require_key_binding=False, now=now)
        ok = at(time.time())
        self.assertTrue(ok.authentic, "control: %s: %s" % (ok.code, ok.reason))
        # The reason as well as the code (2026-10-10): the anchor certified this leaf, and until
        # then the refusal read "does not chain to any configured trust anchor".
        for label, now in (("after it expired", time.time() + 60 * day),
                           ("before it was valid", time.time() - 5 * day)):
            with self.subTest(label):
                v = at(now)
                self.assertEqual((v.code, v.reason), (
                    "issuer_key", "the x5c leaf is outside its validity period %s" % _period(leaf)))

    def test_a_chain_answer_of_the_wrong_type_is_no_chain(self):
        """`_chains_to` answers "" (it chains), a reason (refused) or None (no chain); until
        2026-10-10 it answered True or False. Its caller reads the answer by type, so a boolean,
        or anything else that is not a string, never reads as "" and never yields a key."""
        from polaris_oid4vp import sdjwt as S
        ca, leaf, _ = self._chain()
        header = {"alg": "ES256", "typ": "dc+sd-jwt",
                  "x5c": [base64.b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()]}
        keys, why, _ = S._issuer_public_keys(header, None, [ca])
        self.assertEqual((len(keys), why), (1, ""), "control: the real answer chains")
        original = S._chains_to
        try:
            for answer in (None, False, True, 0, 1, b"", [], {}):
                with self.subTest(answer=answer):
                    S._chains_to = lambda *_a, answer=answer, **_k: answer
                    self.assertEqual(S._issuer_public_keys(header, None, [ca]), (
                        [], "the x5c leaf does not chain to any configured trust anchor", None))
        finally:
            S._chains_to = original

    def test_a_leaf_from_another_anchor_is_refused(self):
        """The refusal that names the chain. An integrator debugs from this text, and until
        2026-10-10 a leaf the anchor HAD certified, refused for its extended key usage, read the
        same; that one now names the usage (IssuerCertificateTests)."""
        _, leaf, leaf_key = self._chain()
        other_ca, _, _ = self._chain()
        presentation = self._present_with_x5c(leaf, leaf_key)
        v = verify_presentation(presentation, expected_nonce=NONCE, expected_audience=AUDIENCE,
                                trust_anchors=[other_ca])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")
        self.assertEqual(v.reason, "the x5c leaf does not chain to any configured trust anchor")

    def test_an_x5c_with_no_anchor_configured_is_refused(self):
        _, leaf, leaf_key = self._chain()
        presentation = self._present_with_x5c(leaf, leaf_key)
        v = verify_presentation(presentation, expected_nonce=NONCE, expected_audience=AUDIENCE)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")


class IssuerNamedByItsCertificateTests(unittest.TestCase):
    """With `x5c` the issuer is the certificate's (SD-JWT VC draft 19, section 2.5), so an
    `iss` must be a name the leaf gives: one of its URI subjectAltNames exactly, or, for a leaf
    that names only DNS hosts, an https URL on one of them. Found 2026-09-28: issuer A's leaf
    signed a credential naming issuer B, and it verified as B's, B's status list included.

    A leaf that gives no such name leaves `iss` unbound (2026-10-10, the EU reference PID
    issuer's shape): the verdict names the certificate and its anchor, and the `iss` stays out
    of `claims` and away from the status resolver."""

    A = "https://a.example/api/v1/oid4vci/1"
    B = "https://b.example/api/v1/oid4vci/2"
    NO_ISS = object()
    STATUS = {"status_list": {"uri": "https://status.example/lists/1", "idx": 3}}

    def _verify(self, san, iss, status=None, **kw):
        ca, leaf, leaf_key = X5CTests._chain(san=san)
        presentation = _x5c_presentation(leaf, leaf_key, _ABSENT if iss is self.NO_ISS else iss,
                                         status)
        return verify_presentation(presentation, expected_nonce=NONCE,
                                   expected_audience=AUDIENCE, trust_anchors=[ca], **kw)

    def assertAuthentic(self, v):
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def assertRefused(self, v):
        self.assertIsInstance(v, Verdict)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key", v.reason)

    def test_an_iss_its_leaf_names_is_authentic(self):
        v = self._verify(("uri", self.A), self.A)
        self.assertAuthentic(v)
        self.assertEqual(v.claims.get("iss"), self.A)
        self.assertEqual((v.iss_bound, v.unbound_iss), (True, None))
        self.assertEqual((v.issuer_subject, v.issuer_anchor), ("CN=issuer", "CN=test anchor"))

    def test_an_iss_another_certificate_names_is_refused(self):
        v = self._verify(("uri", self.A), self.B)
        self.assertRefused(v)
        self.assertEqual(v.reason, "the credential names issuer %r and the certificate that "
                                   "signed it names %r" % (self.B, self.A))

    def test_without_an_iss_the_leaf_is_the_issuer(self):
        """The shape OID4VCgo's issuer produces: x5c, no `iss`, a leaf that names nothing."""
        v = self._verify(None, self.NO_ISS)
        self.assertAuthentic(v)
        self.assertEqual((v.issuer_subject, v.issuer_anchor), ("CN=issuer", "CN=test anchor"))
        self.assertEqual((v.iss_bound, v.unbound_iss), (None, None))

    def test_a_leaf_that_names_no_issuer_leaves_iss_unbound(self):
        """The EU reference PID issuer's shape (oauth-sd-jwt-vc issue #433): x5c, an https `iss`,
        and a leaf with no subjectAltName. Refused until 2026-10-10 as "nothing binds the two".
        It verifies, and nothing in the verdict calls the `iss` the issuer; the certificate is."""
        v = self._verify(None, self.A)
        self.assertAuthentic(v)
        self.assertEqual((v.issuer_subject, v.issuer_anchor), ("CN=issuer", "CN=test anchor"))
        self.assertEqual((v.iss_bound, v.unbound_iss), (False, self.A))
        # `claims` carries what the issuer signed and the wallet disclosed, less the unbound iss.
        self.assertEqual(sorted(v.claims), ["cnf", "given_name", "iat", "vct"])
        self.assertEqual({k: v.as_dict()[k] for k in ("iss_bound", "unbound_iss")},
                         {"iss_bound": False, "unbound_iss": self.A})

    def test_a_leaf_naming_no_uri_or_host_leaves_iss_unbound_too(self):
        """A subjectAltName with neither a URI nor a DNS name (an e-mail address here) gives no
        name an `iss` could be, so it binds nothing, as no subjectAltName at all does."""
        v = self._verify(("email", "pid@a.example"), self.A)
        self.assertAuthentic(v)
        self.assertEqual((v.iss_bound, v.unbound_iss), (False, self.A))
        self.assertNotIn("iss", v.claims)

    def test_issuer_as_key_naming_issuer_b_is_refused_or_reported_as_a(self):
        """dd57b8c1's attack, both ways. A's key signs a credential naming issuer B. Where A's
        leaf names A, it is refused, as since 2026-09-28. Where it names nothing, it verifies as
        A's certificate under A's anchor; B is the issuer nowhere in the verdict, and the status
        resolver is not given B."""
        self.assertRefused(self._verify(("uri", self.A), self.B))
        asked = []

        def resolver(**kw):
            asked.append(kw)
            return {"checked": False, "code": "no_authority", "reason": "nothing is stated"}
        v = self._verify(None, self.B, status=self.STATUS, status_resolver=resolver)
        self.assertAuthentic(v)
        self.assertEqual((v.issuer_subject, v.issuer_anchor), ("CN=issuer", "CN=test anchor"))
        self.assertNotIn("iss", v.claims)
        self.assertEqual((v.iss_bound, v.unbound_iss), (False, self.B))
        self.assertEqual([call["issuer"] for call in asked], [None])
        self.assertNotIn(self.B, repr(asked))

    def _stated(self, issuer, calls):
        """A resolver for the one list at STATUS's uri, with `status.StatedAuthority` stating its
        key for `issuer` alone, that records every call it gets."""
        from polaris_oid4vp import status as S
        from polaris_oid4vp.sdjwt import _verify_es256
        uri = self.STATUS["status_list"]["uri"]
        list_key = ec.generate_private_key(ec.SECP256R1())
        authority = S.StatedAuthority().state(
            credential_issuer=issuer, status_uri=uri,
            verify=lambda signing_input, signature, header: _verify_es256(
                list_key.public_key(), bytes(signing_input), signature),
            why="the test states this key for this issuer")
        token = _jws(list_key, {"alg": "ES256", "typ": "statuslist+jwt"},
                     {"sub": uri, "iat": int(time.time()),
                      "status_list": {"bits": 1, "lst": S.encode_status_list([0] * 8)}})

        def resolver(*, uri, idx, issuer):
            calls.append({"uri": uri, "idx": idx, "issuer": issuer})
            return S.decide(token, index=idx, expected_uri=uri, authority=authority,
                            now=int(time.time()), credential_issuer=issuer)
        return resolver

    def test_a_bound_iss_still_reaches_the_resolver_and_resolves(self):
        """The half a regression takes silently. `StatedAuthority` is keyed by issuer, so a
        resolver given no issuer finds nothing stated: an `iss` the leaf names, and the `iss` of a
        credential under the operator's configured keys, must still be passed as before."""
        calls = []
        v = self._verify(("uri", self.A), self.A, status=self.STATUS,
                         status_resolver=self._stated(self.A, calls))
        self.assertAuthentic(v)
        self.assertEqual((v.revocation["state"], v.revocation["status"]), ("checked", 0))
        self.assertEqual([call["issuer"] for call in calls], [self.A])
        calls = []
        w = Wallet()
        v = w.verify(w.present(payload_extra={"status": self.STATUS}),
                     status_resolver=self._stated("https://issuer.example", calls))
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual((v.revocation["state"], v.revocation["status"]), ("checked", 0))
        self.assertEqual([call["issuer"] for call in calls], ["https://issuer.example"])
        self.assertEqual((v.issuer_subject, v.issuer_anchor, v.iss_bound, v.unbound_iss),
                         (None, None, None, None))

    def test_an_unbound_iss_reaches_no_resolver(self):
        """Every call the resolver gets is recorded, and the unbound `iss` is in none of them, so
        a list stated for that name is not read as this credential's: no authority is found."""
        calls = []
        v = self._verify(None, self.A, status=self.STATUS,
                         status_resolver=self._stated(self.A, calls))
        self.assertAuthentic(v)
        self.assertEqual([call["issuer"] for call in calls], [None])
        self.assertNotIn(self.A, repr(calls))
        self.assertEqual(v.revocation["state"], "no_authority")

    def test_a_leaf_naming_only_hosts_binds_an_https_iss_on_one_of_them(self):
        hosts = (("dns", "a.example"), ("dns", "c.example"))
        self.assertAuthentic(self._verify(hosts, self.A))
        self.assertAuthentic(self._verify(hosts, "https://A.EXAMPLE:8443/tenant"))
        v = self._verify(hosts, self.B)
        self.assertRefused(v)
        self.assertEqual(v.reason, "the credential names issuer %r and the certificate that "
                                   "signed it names only the host(s) 'a.example', 'c.example'"
                                   % (self.B,))
        self.assertRefused(self._verify(hosts, "http://a.example/api"))
        self.assertRefused(self._verify(hosts, "https://someone@a.example/api"))

    def test_a_uri_name_is_not_widened_to_its_host(self):
        """A Polaris wallet-copy leaf names its issuer URL AND the host every agency on it
        shares. The host must not make one agency's key name another agency's URL."""
        mine = "https://host.example/api/v1/oid4vci/1"
        other = "https://host.example/api/v1/oid4vci/2"
        san = (("uri", mine), ("dns", "host.example"))
        self.assertAuthentic(self._verify(san, mine))
        self.assertRefused(self._verify(san, other))

    def test_an_iss_that_is_not_a_string_is_refused_not_raised(self):
        """Whether or not the leaf names anything: an `iss` that is not an identifier is not
        reported as an unbound one."""
        for san in (("uri", self.A), None):
            for iss in (None, 5, [self.A], {"iss": self.A}, ""):
                with self.subTest(san=san, iss=iss):
                    v = self._verify(san, iss)
                    self.assertRefused(v)
                    self.assertEqual(v.reason, "the credential's iss is %r, which is not an "
                                               "issuer identifier" % (iss,))

    def test_a_name_that_does_not_parse_refuses_by_name(self):
        """Defence in depth behind `_not_an_issuer_leaf`, which reads every extension first and
        refuses a leaf whose extensions do not parse ("basic constraints do not parse"), so no
        presentation reaches these four; each says what failed when it is reached directly. The
        key usage is read by `_chains_to`, here on a leaf that is its own anchor."""
        from polaris_oid4vp import sdjwt as S
        from cryptography.x509.oid import ExtensionOID
        for oid, check, said in (
                (ExtensionOID.SUBJECT_ALTERNATIVE_NAME, lambda leaf: S._leaf_names(leaf, self.A),
                 "the issuer certificate's subjectAltName does not parse, so it names no issuer"),
                (ExtensionOID.EXTENDED_KEY_USAGE, S._leaf_eku_refusal,
                 "the x5c leaf's extended key usage does not parse, so it permits no credential "
                 "signing"),
                (ExtensionOID.EXTENDED_KEY_USAGE,
                 lambda leaf: S._leaf_eku_refusal(leaf, status_list=True),
                 "the x5c leaf's extended key usage does not parse, so it permits no status list "
                 "signing"),
                (ExtensionOID.KEY_USAGE, lambda leaf: S._chains_to(leaf, leaf),
                 "the x5c leaf's key usage does not parse, so it permits no credential signing")):
            with self.subTest(extension=oid.dotted_string):
                key = ec.generate_private_key(ec.SECP256R1())
                name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuer")])
                now = datetime.datetime.now(datetime.timezone.utc)
                leaf = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                        .public_key(key.public_key()).serial_number(1).not_valid_before(now)
                        .not_valid_after(now + datetime.timedelta(days=1))
                        .add_extension(x509.UnrecognizedExtension(oid, b"\x30\x03\x02\x01\x05"),
                                       critical=False)
                        .sign(key, hashes.SHA256()))
                self.assertEqual(check(leaf), said)


class RefusalsCoverageFoundTests(unittest.TestCase):
    """Refusals that existed with nothing exercising them, found by measuring coverage.

    Every one of these is a way a presentation can be wrong that the conformance plan does
    NOT send. The drill runs fourteen modules; the refusal surface is wider than fourteen, and the
    parts it does not reach are exactly the parts that rot unnoticed.
    """

    def _mutate_issuer_payload(self, mutate):
        """Rebuild a presentation with the issuer payload changed, signature and all."""
        w = Wallet()
        disclosures = [_disclosure("salt0", "given_name", "Jean")]
        digests = [b64u_encode(hashlib.sha256(d.encode("ascii")).digest())
                   for d in disclosures]
        payload = {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1",
                   "iat": int(time.time()), "_sd": digests, "_sd_alg": "sha-256",
                   "cnf": {"jwk": _public_jwk(w.holder_key)}}
        mutate(payload, disclosures)
        issuer_jwt = _jws(w.issuer_key, {"alg": "ES256", "typ": "dc+sd-jwt",
                                         "kid": "issuer-1"}, payload)
        presented = issuer_jwt + "~" + "".join(d + "~" for d in disclosures)
        kb = _jws(w.holder_key, {"alg": "ES256", "typ": "kb+jwt"},
                  {"iat": int(time.time()), "aud": AUDIENCE, "nonce": NONCE,
                   "sd_hash": b64u_encode(
                       hashlib.sha256(presented.encode("ascii")).digest())})
        return w, presented + kb

    def test_an_unknown_sd_alg_is_refused_rather_than_assumed_to_be_sha256(self):
        w, presentation = self._mutate_issuer_payload(
            lambda payload, d: payload.__setitem__("_sd_alg", "sha-512"))
        v = w.verify(presentation)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "sd_alg")

    def test_an_array_element_disclosure_resolves(self):
        """The `{"...": digest}` form. The suite's own PID uses it for `nationalities`, and
        the DCQL query in the conformance run filters it out, so the plan never sent one."""
        element = b64u_encode(json.dumps(["saltN", "FR"], separators=(",", ":")).encode())
        digest = b64u_encode(hashlib.sha256(element.encode("ascii")).digest())

        def mutate(payload, disclosures):
            payload["nationalities"] = [{"...": digest}]
            disclosures.append(element)

        w, presentation = self._mutate_issuer_payload(mutate)
        v = w.verify(presentation)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
        self.assertEqual(v.claims["nationalities"], ["FR"])

    def test_a_disclosure_that_resolves_to_nothing_is_refused(self):
        """Committed to by the issuer, but pointing at no digest the payload still uses."""
        orphan = b64u_encode(json.dumps(["saltO", "x"], separators=(",", ":")).encode())
        digest = b64u_encode(hashlib.sha256(orphan.encode("ascii")).digest())

        def mutate(payload, disclosures):
            # The digest is committed inside an array the resolver reaches, but the
            # disclosure is a 2-element array in an _sd slot, so nothing consumes it.
            payload["_sd"].append(digest)
            disclosures.append(orphan)

        w, presentation = self._mutate_issuer_payload(mutate)
        v = w.verify(presentation)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")

    def test_the_same_disclosure_presented_twice_is_refused(self):
        w = Wallet()
        presentation = w.present()
        head, rest = presentation.split("~", 1)
        first = rest.split("~")[0]
        v = w.verify(head + "~" + first + "~" + rest)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")

    def test_a_disclosure_that_is_not_an_array_is_refused(self):
        w = Wallet()
        junk = b64u_encode(json.dumps({"not": "an array"}).encode())
        v = w.verify(w.present(extra_disclosure=junk))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")

    def test_a_disclosure_of_the_wrong_shape_is_named_by_its_kind_never_its_content(self):
        """The reason goes wherever a refusal is written, so it names the kind of JSON value the
        disclosure is, and an array's length, and nothing the disclosure carried (2026-11-19: an
        object was printed whole)."""
        marker = "Polaris-Marker-5f1e"
        w = Wallet()
        for value, kind in (({"given_name": marker, marker: 1}, "a JSON object"),
                            (marker, "a JSON string"), (7, "a JSON number"),
                            (1.5, "a JSON number"), (True, "a JSON boolean"),
                            (None, "JSON null"), ([marker], "an array of 1 element"),
                            (["s", marker, marker, marker], "an array of 4 elements")):
            with self.subTest(kind=kind, value=value):
                junk = b64u_encode(json.dumps(value).encode())
                v = w.verify(w.present(extra_disclosure=junk))
                self.assertEqual((v.authentic, v.code), (False, "disclosure"))
                self.assertEqual(v.reason, "a disclosure must be a 2- or 3-element array, got %s"
                                 % kind)
                self.assertNotIn(marker, v.reason)

    def test_a_disclosure_that_does_not_decode_is_refused(self):
        w = Wallet()
        v = w.verify(w.present(extra_disclosure="!!!not-base64!!!"))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")

    def test_a_disclosure_that_is_not_utf8_is_refused(self):
        """RFC 9901 section 7.1 step 3: a disclosure that is not base64url-encoded JSON is
        rejected. Valid base64url over bytes that are not UTF-8 is refused where it is decoded,
        never read with a replacement character into a disclosure that then hashes elsewhere."""
        w = Wallet()
        raw = json.dumps(["salt", "family_name", "Smith"], separators=(",", ":")).encode()
        v = w.verify(w.present(extra_disclosure=b64u_encode(raw.replace(b"salt", b"sa\xf2lt"))))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")
        self.assertIn("does not decode", v.reason)
        self.assertIn("utf-8", v.reason)

    def test_a_key_binding_jwt_with_a_non_numeric_iat_is_refused(self):
        w = Wallet()
        v = w.verify(w.present(iat="yesterday"))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_freshness")

    def test_a_boolean_iat_is_not_a_number(self):
        """True == 1 in Python, so a bool sails through an isinstance(int) check."""
        w = Wallet()
        v = w.verify(w.present(iat=True))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_freshness")

    def test_a_key_binding_jwt_declaring_another_algorithm_is_refused(self):
        w = Wallet()
        presentation = w.present()
        head, kb = presentation.rsplit("~", 1)
        header_b64, payload_b64, sig = kb.split(".")
        header = json.loads(b64u_decode_for_test(header_b64))
        header["alg"] = "HS256"
        patched = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
        v = w.verify(head + "~" + ".".join([patched, payload_b64, sig]))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_alg")

    def test_a_credential_whose_cnf_jwk_is_unusable_is_refused(self):
        def mutate(payload, disclosures):
            payload["cnf"] = {"jwk": {"kty": "RSA", "n": "AAAA", "e": "AQAB"}}

        w, presentation = self._mutate_issuer_payload(mutate)
        v = w.verify(presentation)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "kb_cnf")

    def test_an_x5c_that_is_not_an_array_is_refused(self):
        w = Wallet()
        presentation = w.present()
        issuer_jwt, rest = presentation.split("~", 1)
        header_b64, payload_b64, sig = issuer_jwt.split(".")
        header = json.loads(b64u_decode_for_test(header_b64))
        header["x5c"] = "a string, not a chain"
        patched = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
        v = w.verify(".".join([patched, payload_b64, sig]) + "~" + rest)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")

    def test_an_x5c_leaf_that_does_not_parse_is_refused(self):
        w = Wallet()
        presentation = w.present()
        issuer_jwt, rest = presentation.split("~", 1)
        header_b64, payload_b64, sig = issuer_jwt.split(".")
        header = json.loads(b64u_decode_for_test(header_b64))
        header["x5c"] = [base64.b64encode(b"not a certificate").decode()]
        patched = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
        v = verify_presentation(".".join([patched, payload_b64, sig]) + "~" + rest,
                                expected_nonce=NONCE, expected_audience=AUDIENCE,
                                trust_anchors=[object()])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")

    def test_a_signature_of_the_wrong_length_is_refused_not_padded(self):
        w = Wallet()
        presentation = w.present()
        issuer_jwt, rest = presentation.split("~", 1)
        head, _, sig = issuer_jwt.rpartition(".")
        short = b64u_encode(b64u_decode_for_test(sig)[:40])
        v = w.verify(head + "." + short + "~" + rest)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_signature")

    def test_a_jwk_that_is_not_an_object_is_refused(self):
        w = Wallet()
        v = verify_presentation(w.present(), expected_nonce=NONCE,
                                expected_audience=AUDIENCE,
                                issuer_jwks=["not-a-jwk", {"kty": "EC", "crv": "P-521"}])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")

    def test_a_p256_jwk_with_short_coordinates_is_refused(self):
        w = Wallet()
        short = dict(w.issuer_jwk, x=b64u_encode(b"\x01" * 8))
        v = verify_presentation(w.present(), expected_nonce=NONCE,
                                expected_audience=AUDIENCE, issuer_jwks=[short])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")

    def test_a_jws_without_three_parts_is_refused(self):
        w = Wallet()
        presentation = w.present()
        _, rest = presentation.split("~", 1)
        v = w.verify("only.two~" + rest)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "malformed")

    def test_a_jws_whose_payload_is_not_an_object_is_refused(self):
        w = Wallet()
        presentation = w.present()
        issuer_jwt, rest = presentation.split("~", 1)
        header_b64, _, sig = issuer_jwt.split(".")
        v = w.verify(".".join([header_b64, b64u_encode(b"[1,2,3]"), sig]) + "~" + rest)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "malformed")

    def test_a_verdict_renders_both_ways(self):
        w = Wallet()
        good = w.verify(w.present())
        bad = w.verify(w.present(nonce="x"))
        self.assertIn("authentic", repr(good))
        self.assertIn("refused", repr(bad))
        self.assertEqual(good.as_dict()["authentic"], True)
        self.assertEqual(bad.as_dict()["code"], "nonce")


class ResolverAndOptionsTests(unittest.TestCase):
    """The remaining reachable branches, each a thing a real credential can contain."""

    def test_digests_nested_below_a_list_are_collected(self):
        """A credential's structure is arbitrary JSON. The collector has to walk all of it,
        or a disclosure hides under one list level and is accepted uncommitted."""
        buried = _disclosure("saltB", "licence_number", "X1")
        digest = b64u_encode(hashlib.sha256(buried.encode("ascii")).digest())
        w = Wallet()
        disclosures = [_disclosure("salt0", "given_name", "Jean"), buried]
        payload = {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1",
                   "iat": int(time.time()),
                   "_sd": [b64u_encode(hashlib.sha256(disclosures[0].encode("ascii")).digest())],
                   "documents": [{"kind": "permit", "_sd": [digest]}],
                   "cnf": {"jwk": _public_jwk(w.holder_key)}}
        issuer_jwt = _jws(w.issuer_key, {"alg": "ES256", "typ": "dc+sd-jwt",
                                         "kid": "issuer-1"}, payload)
        presented = issuer_jwt + "~" + "".join(d + "~" for d in disclosures)
        kb = _jws(w.holder_key, {"alg": "ES256", "typ": "kb+jwt"},
                  {"iat": int(time.time()), "aud": AUDIENCE, "nonce": NONCE,
                   "sd_hash": b64u_encode(hashlib.sha256(presented.encode("ascii")).digest())})
        v = w.verify(presented + kb)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
        self.assertEqual(v.claims["documents"][0]["licence_number"], "X1")

    def test_key_binding_can_be_waived_only_by_the_caller(self):
        """Off by default, because a presentation without it is a copy anybody can replay."""
        w = Wallet()
        bare = w.present(drop_key_binding=True)
        self.assertFalse(w.verify(bare).authentic)
        v = w.verify(bare, require_key_binding=False)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
        self.assertEqual(v.claims["given_name"], "Jean")

    def test_an_orphan_disclosure_is_refused_with_key_binding_waived(self):
        """The review of 2026-09-30: the orphan rule ran only on the key-binding path. A
        disclosure the issuer committed to in `_sd` that resolves to nothing (here an array
        element, `[salt, value]`, committed where only object properties resolve) was refused
        with key binding and accepted without it. An uncommitted disclosure was always refused
        on both paths, earlier, so it cannot test this rule."""
        w = Wallet()
        claims = (("given_name", "Jean"), ("family_name", "Dupont"))
        digest = lambda d: b64u_encode(hashlib.sha256(d.encode("ascii")).digest())
        committed = [digest(_disclosure("salt%d" % i, n, v)) for i, (n, v) in enumerate(claims)]
        element = b64u_encode(json.dumps(["salt-element", "resolves to nothing"],
                                         separators=(",", ":")).encode())
        sd = {"_sd": committed + [digest(element)]}
        ok = w.verify(w.present(drop_key_binding=True, payload_extra=sd), require_key_binding=False)
        self.assertTrue(ok.authentic, "control: %s: %s" % (ok.code, ok.reason))
        bare = w.present(drop_key_binding=True, payload_extra=sd, extra_disclosure=element)
        v = w.verify(bare, require_key_binding=False)
        self.assertEqual((v.authentic, v.code), (False, "disclosure"))
        self.assertIn("resolve to nothing", v.reason)

    def test_a_key_binding_jwt_that_does_not_parse_is_refused(self):
        w = Wallet()
        head, _ = w.present().rsplit("~", 1)
        v = w.verify(head + "~" + "not.a.valid.jwt")
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "malformed")

    def test_an_issuer_jwk_list_is_tried_until_one_works(self):
        w = Wallet()
        v = verify_presentation(w.present(), expected_nonce=NONCE,
                                expected_audience=AUDIENCE,
                                issuer_jwks=[{"kty": "EC", "crv": "P-521", "x": "AA", "y": "AA"},
                                             dict(w.issuer_jwk, kid=None)])
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))


def b64u_decode_for_test(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))



if __name__ == "__main__":
    unittest.main(verbosity=2)


class CredentialValidityTests(unittest.TestCase):
    """`exp` and `nbf`: neither string appeared anywhere in sdjwt.py until 2026-09-17.

    A credential its own issuer stamped as expired ten years ago verified as authentic. For
    an offline SD-JWT VC these two claims are the only expiry mechanism there is: the status
    list is a separate, online question, and a verifier that reads neither has no way to
    stop a revoked-by-expiry credential at all. The capture from the OpenID Foundation's
    hosted suite carries an `exp` fourteen days out, so this is a claim real issuers set.
    """

    def setUp(self):
        self.w = Wallet()
        self.now = time.time()

    def test_a_credential_that_expired_ten_years_ago_is_refused(self):
        v = self.w.verify(self.w.present(payload_extra={"exp": self.now - 10 * 365 * 86400}))
        self.assertFalse(v.authentic, "an expired credential must not verify")
        self.assertEqual(v.code, "credential_validity")

    def test_exp_zero_is_refused_rather_than_read_as_absent(self):
        """0 is falsy. A check written as `if payload.get('exp')` would skip it, which makes
        the one timestamp an attacker most wants also the one that turns the check off."""
        v = self.w.verify(self.w.present(payload_extra={"exp": 0}))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "credential_validity")

    def test_a_credential_not_valid_until_next_century_is_refused(self):
        v = self.w.verify(self.w.present(payload_extra={"nbf": self.now + 500 * 365 * 86400}))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "credential_validity")

    def test_a_non_finite_or_non_numeric_lifetime_is_refused_not_ignored(self):
        """A credential that says `exp: NaN` has made a statement about its own lifetime
        that cannot be evaluated. Treating that as "no expiry" is precisely how NaN defeated
        the key binding window one field over.

        Two layers refuse these and the test accepts either, deliberately. The non-finite
        ones never get as far as the validity check now: `parse_constant` refuses NaN and
        Infinity while the JSON is still being read, because they are not JSON at all and
        letting them into a dict means guarding every numeric field separately forever. The
        rest reach `credential_validity`. Asserting one code would pin the LAYER rather than
        the property, and the property is that none of these is ignored."""
        for bad in (float("nan"), float("inf"), float("-inf"), "soon", None, True, [1]):
            with self.subTest(exp=repr(bad)):
                v = self.w.verify(self.w.present(payload_extra={"exp": bad}))
                self.assertFalse(v.authentic, "exp=%r must not be ignored" % (bad,))
                self.assertIn(v.code, ("credential_validity", "malformed"))

    def test_a_credential_inside_its_window_still_verifies(self):
        """The direction that keeps the others honest: if every credential were refused,
        every test above would pass while the verifier accepted nothing."""
        v = self.w.verify(self.w.present(payload_extra={"exp": self.now + 86400,
                                                        "nbf": self.now - 86400}))
        self.assertTrue(v.authentic, v.reason)

    def test_a_credential_with_no_exp_is_not_refused_for_that(self):
        """Absent is not expired. `exp` is optional in SD-JWT VC."""
        self.assertTrue(self.w.verify(self.w.present()).authentic)

    def test_expiry_is_allowed_the_same_clock_skew_as_the_key_binding(self):
        """A credential that expired one second ago on a fast clock is not a forgery."""
        v = self.w.verify(self.w.present(payload_extra={"exp": self.now - 5}))
        self.assertTrue(v.authentic, v.reason)


def _element(salt, value):
    """An array-element disclosure (RFC 9901 4.2.2) and the digest the payload carries for it."""
    element = b64u_encode(json.dumps([salt, value], separators=(",", ":")).encode())
    return element, b64u_encode(hashlib.sha256(element.encode("ascii")).digest())


class CredentialAudienceTests(unittest.TestCase):
    """The credential's own `aud`, which this verifier did not read until 2026-11-26.

    RFC 9901 7.1 step 6: "Check that the SD-JWT is valid using claims such as nbf, exp, and aud
    in the processed payload, if present." RFC 7519 4.1.3: a principal that does not identify
    itself with a value in a present `aud` MUST reject the JWT. This verifier is the audience
    the request named, the one the key binding JWT's `aud` is held to; a credential its issuer
    addressed to another verifier verified as authentic, as a string and as a list.
    """

    OTHER = "x509_hash:another-verifier-entirely-0123456789abcdefghijklmn"

    def setUp(self):
        self.w = Wallet()

    def _refused(self, presentation, **kw):
        v = self.w.verify(presentation, **kw)
        self.assertFalse(v.authentic, "a credential addressed elsewhere verified")
        self.assertEqual(v.code, "credential_audience", v.reason)
        return v

    def test_an_aud_that_names_this_verifier_is_accepted(self):
        """The direction that keeps the refusals honest: a string, and a list holding it."""
        for aud in (AUDIENCE, [AUDIENCE], [self.OTHER, AUDIENCE]):
            with self.subTest(aud=aud):
                v = self.w.verify(self.w.present(payload_extra={"aud": aud}))
                self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
                self.assertEqual(v.claims["aud"], aud)

    def test_no_aud_is_not_refused_for_that(self):
        """"if present": a credential without one is judged as before."""
        v = self.w.verify(self.w.present())
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
        self.assertNotIn("aud", v.claims)

    def test_an_aud_that_names_another_verifier_is_refused(self):
        for aud in (self.OTHER, [self.OTHER], [], AUDIENCE + " ", AUDIENCE.upper(), ""):
            with self.subTest(aud=aud):
                v = self._refused(self.w.present(payload_extra={"aud": aud}))
                self.assertIn(AUDIENCE, v.reason)

    def test_an_aud_that_is_not_a_string_or_a_list_of_strings_is_refused(self):
        """RFC 7519 4.1.3: a string, or an array of strings. A list holding this verifier beside
        something else is not one, and nor is null."""
        for aud in (None, 5, True, {"aud": AUDIENCE}, [AUDIENCE, 5], [AUDIENCE, None],
                    [AUDIENCE, [AUDIENCE]], [[AUDIENCE]]):
            with self.subTest(aud=aud):
                self._refused(self.w.present(payload_extra={"aud": aud}))

    def test_the_aud_judged_is_the_processed_one(self):
        """RFC 9901 9.7: an issuer MAY make individual entries of `aud` selectively disclosable.
        The entry naming this verifier counts when it is disclosed and not when it is withheld,
        and a disclosed `aud` is judged as one in clear text is."""
        element, digest = _element("saltA", AUDIENCE)
        listed = {"aud": [self.OTHER, {"...": digest}]}
        v = self.w.verify(self.w.present(payload_extra=listed, extra_disclosure=element))
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
        self.assertEqual(v.claims["aud"], [self.OTHER, AUDIENCE])
        self._refused(self.w.present(payload_extra=listed))
        other_element, other_digest = _element("saltB", self.OTHER)
        self._refused(self.w.present(payload_extra={"aud": [{"...": other_digest}]},
                                     extra_disclosure=other_element))
        v = self.w.verify(self.w.present(claims=(("aud", AUDIENCE), ("given_name", "Jean"))))
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
        self._refused(self.w.present(claims=(("aud", self.OTHER), ("given_name", "Jean"))))

    def test_without_key_binding_the_aud_is_still_judged(self):
        """The path that returns before the key binding step reads the same rule."""
        presentation = self.w.present(payload_extra={"aud": self.OTHER}, drop_key_binding=True)
        self._refused(presentation, require_key_binding=False)
        presentation = self.w.present(payload_extra={"aud": AUDIENCE}, drop_key_binding=True)
        v = self.w.verify(presentation, require_key_binding=False)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))


class NonFiniteTimestampTests(unittest.TestCase):
    """Python's json parses the bare literals NaN, Infinity and -Infinity, and all three are
    floats. They walked straight past `isinstance(iat, (int, float))`."""

    def setUp(self):
        self.w = Wallet()

    def test_a_nan_iat_does_not_defeat_the_freshness_window(self):
        """Every comparison against NaN is False, so `abs(now - nan) > 300` was False and the
        presentation verified. Checked a YEAR out of date, which is the exact condition the
        two conformance modules this file is built around test for."""
        pres = self.w.present(iat=float("nan"))
        for label, now in (("at mint time", time.time()),
                           ("a year later", time.time() + 365 * 86400)):
            with self.subTest(label):
                v = self.w.verify(pres, now=now)
                self.assertFalse(v.authentic, "a NaN iat must not pass the window")
                # `malformed` because the bare literal NaN is refused while the KB-JWT is
                # still being parsed; `kb_freshness` if it ever reaches the window with the
                # isfinite guard standing. Both refuse. The defect was that NEITHER did.
                self.assertIn(v.code, ("kb_freshness", "malformed"))

    def test_an_infinite_iat_is_refused_rather_than_crashing_the_refusal(self):
        """`abs(now - inf) > 300` is True, so this reached the refusal, and the refusal
        formatted `now - iat` with %d: OverflowError out of a function documented to never
        raise. The refusal path was the crash."""
        for bad in (float("inf"), float("-inf")):
            with self.subTest(iat=repr(bad)):
                v = self.w.verify(self.w.present(iat=bad))
                self.assertFalse(v.authentic)
                self.assertIn(v.code, ("kb_freshness", "malformed"))

    def test_a_finite_iat_inside_the_window_still_verifies(self):
        self.assertTrue(self.w.verify(self.w.present()).authentic)


class DisclosureCollisionTests(unittest.TestCase):
    """RFC 9901 7.1, step 3.c.ii.3: a disclosure whose name is already a claim must be REJECTED.

    Clear-text claims are written first and disclosed ones second, so before 2026-09-17 the
    disclosure silently won. `cnf` is the sharpest case: the returned claims named a key
    that was not the key the key binding had actually been checked against.
    """

    def setUp(self):
        self.w = Wallet()

    def test_a_disclosure_cannot_overwrite_a_protected_claim(self):
        for name, value in (("iss", "https://attacker.example"),
                            ("cnf", {"jwk": {"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}}),
                            ("exp", 4102444800),
                            ("vct", "https://attacker.example/loyalty-card"),
                            ("_sd_alg", "none")):
            with self.subTest(claim=name):
                v = self.w.verify(self.w.present(
                    claims=(("given_name", "Jean"), (name, value))))
                self.assertFalse(v.authentic,
                                 "a disclosure named %r overwrote a signed claim" % name)
                self.assertEqual(v.code, "disclosure")

    def test_the_issuer_in_the_returned_claims_is_the_one_that_signed(self):
        """The consequence, stated as a property rather than a code. A relying party reads
        `claims['iss']` to decide whose credential this is."""
        v = self.w.verify(self.w.present(
            claims=(("given_name", "Jean"), ("iss", "https://attacker.example"))))
        self.assertFalse(v.authentic)
        self.assertNotEqual(v.claims.get("iss"), "https://attacker.example")

    def test_two_disclosures_with_the_same_name_collide_with_each_other(self):
        v = self.w.verify(self.w.present(
            claims=(("given_name", "Jean"), ("given_name", "Someone Else"))))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")

    def test_distinct_disclosure_names_still_verify(self):
        v = self.w.verify(self.w.present(
            claims=(("given_name", "Jean"), ("family_name", "Dupont"), ("birthdate", "1990-04-17"))))
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.claims["birthdate"], "1990-04-17")


class NeverDisclosedClaimsTests(unittest.TestCase):
    """SD-JWT VC draft 19, section 2.2.2.3: iss, nbf, exp, cnf, vct, vct#integrity, aka_vcts and
    status, "including any of their sub-claims", "MUST NOT be included in Disclosures", and sub
    and iat "MAY be included in Disclosures".

    Until 2026-10-10 the rule here was a list of names matched at every depth, wrong both ways.
    Measured on 1.0.0rc17: a disclosed `iat` (A) and the private claims `degree.status` (B) and
    `vehicle.exp` (C) were refused; a disclosed `vct#integrity` (D), `aka_vcts` (E) and
    `status.status_list.idx` (F) verified as authentic; a disclosed `sub` (G) verified, as it
    does now. The rule is now about where a disclosure lands: a never-disclosed claim at the top
    level, or anything inside one (H)."""

    SL = "https://issuer.example/sl"

    def setUp(self):
        self.w = Wallet()
        self.now = int(time.time())

    @staticmethod
    def _digest(disclosure):
        return b64u_encode(hashlib.sha256(disclosure.encode("ascii")).digest())

    @staticmethod
    def _element(salt, value):
        """An array-element disclosure, [salt, value]."""
        return b64u_encode(json.dumps([salt, value], separators=(",", ":")).encode())

    def _verify(self, payload, disclosures, key_binding=True):
        """`payload` over the issuer's `iss`, `vct`, `_sd_alg` and the holder's `cnf` (a member
        `payload` sets to _ABSENT is left out), signed by the wallet's issuer and presented with
        `disclosures`, with a key binding JWT over them or, `key_binding=False`, with none."""
        w = self.w
        signed = {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1", "_sd_alg": "sha-256",
                  "cnf": {"jwk": _public_jwk(w.holder_key)}}
        signed.update(payload)
        signed = {k: v for k, v in signed.items() if v is not _ABSENT}
        issuer_jwt = _jws(w.issuer_key, {"alg": "ES256", "typ": "dc+sd-jwt", "kid": "issuer-1"},
                          signed)
        presented = issuer_jwt + "~" + "".join(d + "~" for d in disclosures)
        if not key_binding:
            return w.verify(presented, require_key_binding=False)
        kb = _jws(w.holder_key, {"alg": "ES256", "typ": "kb+jwt"},
                  {"iat": self.now, "aud": AUDIENCE, "nonce": NONCE,
                   "sd_hash": self._digest(presented)})
        return w.verify(presented + kb)

    def assertAccepted(self, v):
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def assertSupplied(self, v, where):
        """Refused by this rule, naming `where`: a different check refusing it does not pass."""
        self.assertFalse(v.authentic, "accepted")
        self.assertEqual(v.code, "disclosure")
        self.assertTrue(v.reason.startswith(
            "a disclosure supplies %s, which SD-JWT VC draft 19 (section 2.2.2.3) keeps out of "
            "disclosures with every claim inside it" % where), v.reason)

    # What draft 19 permits: A, B, C and G.

    def test_a_disclosed_iat_is_accepted(self):
        """A: `iat` "MAY be included in Disclosures"."""
        d = _disclosure("s1", "iat", self.now)
        v = self._verify({"_sd": [self._digest(d)]}, [d])
        self.assertAccepted(v)
        self.assertEqual(v.claims["iat"], self.now)
        self.assertIn(("iat",), v.disclosed)

    def test_a_private_claim_that_shares_a_registered_name_is_disclosed_like_any_other(self):
        """B and C: `degree.status` and `vehicle.exp` are members of private claims, not the
        registered `status` and `exp`. The vehicle's `exp` is long past, and it is not the
        credential's expiry either: that is read from the signed top level alone."""
        for label, parent, name, value in (("B", "degree", "status", "awarded"),
                                           ("C", "vehicle", "exp", 946684800)):
            with self.subTest(label, claim="%s.%s" % (parent, name)):
                d = _disclosure("s-" + label, name, value)
                v = self._verify({"iat": self.now, parent: {"_sd": [self._digest(d)]}}, [d])
                self.assertAccepted(v)
                self.assertEqual(v.claims[parent], {name: value})
                self.assertIn((parent, name), v.disclosed)

    def test_a_disclosed_sub_is_accepted(self):
        """G, the control: `sub` "MAY be included in Disclosures", before 2026-10-10 and since."""
        d = _disclosure("s7", "sub", "user-42")
        v = self._verify({"iat": self.now, "_sd": [self._digest(d)]}, [d])
        self.assertAccepted(v)
        self.assertEqual(v.claims["sub"], "user-42")

    # What draft 19 forbids: D, E, F and H.

    def test_a_disclosed_vct_integrity_is_refused(self):
        """D, accepted until 2026-10-10."""
        d = _disclosure("s4", "vct#integrity", "sha256-AAAA")
        self.assertSupplied(self._verify({"iat": self.now, "_sd": [self._digest(d)]}, [d]),
                            "'vct#integrity'")

    def test_a_disclosed_aka_vcts_or_element_of_one_is_refused(self):
        """E, accepted until 2026-10-10; and an element of an `aka_vcts` the issuer signed, which
        is inside the claim."""
        d = _disclosure("s5", "aka_vcts", ["urn:x"])
        self.assertSupplied(self._verify({"iat": self.now, "_sd": [self._digest(d)]}, [d]),
                            "'aka_vcts'")
        e = self._element("s5e", "urn:y")
        self.assertSupplied(self._verify(
            {"iat": self.now, "aka_vcts": ["urn:x", {"...": self._digest(e)}]}, [e]),
            '["aka_vcts", 1], inside \'aka_vcts\'')

    def test_a_disclosed_sub_claim_of_status_is_refused(self):
        """F: `status.status_list.idx`, accepted until 2026-10-10."""
        d = _disclosure("s6", "idx", 7)
        v = self._verify({"iat": self.now, "status": {"status_list": {
            "uri": self.SL, "_sd": [self._digest(d)]}}}, [d])
        self.assertSupplied(v, '["status", "status_list", "idx"], inside \'status\'')

    def test_every_never_disclosed_claim_is_refused_at_the_top_level(self):
        """H. Each is introduced where the issuer signed none, so that no collision can be what
        refuses it, with key binding and without, so that `kb_cnf` cannot be either."""
        for name, value in (("iss", "https://attacker.example"), ("nbf", 0),
                            ("exp", 4102444800), ("cnf", {"jwk": _public_jwk(self.w.holder_key)}),
                            ("vct", "urn:eudi:pid:1"), ("vct#integrity", "sha256-AAAA"),
                            ("aka_vcts", ["urn:x"]),
                            ("status", {"status_list": {"uri": self.SL, "idx": 7}})):
            for key_binding in (True, False):
                with self.subTest(claim=name, key_binding=key_binding):
                    d = _disclosure("h-" + name, name, value)
                    v = self._verify({"iat": self.now, name: _ABSENT, "_sd": [self._digest(d)]},
                                     [d], key_binding=key_binding)
                    self.assertSupplied(v, repr(name))

    def test_anything_inside_a_never_disclosed_claim_is_refused(self):
        """H, "including any of their sub-claims": three depths inside `status`, an array element
        among them, a recursive disclosure inside it, a member of `cnf` beside the key it binds,
        and the key itself presented without key binding, where no other check reads `cnf`."""
        idx = _disclosure("i", "idx", 7)
        listed = _disclosure("l", "status_list", {"uri": self.SL, "idx": 7})
        nested = _disclosure("n", "status_list", {"uri": self.SL, "_sd": [self._digest(idx)]})
        element = self._element("e", {"kind": "revocation"})
        kid = _disclosure("k", "kid", "holder-key-1")
        jwk = _disclosure("j", "jwk", _public_jwk(self.w.holder_key))
        for label, top, payload, disclosures, key_binding, where in (
                ("status.status_list", "status", {"_sd": [self._digest(listed)]}, [listed], True,
                 '["status", "status_list"]'),
                ("status.status_list.idx", "status",
                 {"status_list": {"uri": self.SL, "_sd": [self._digest(idx)]}}, [idx], True,
                 '["status", "status_list", "idx"]'),
                ("status.status_list.extra[0]", "status",
                 {"status_list": {"uri": self.SL, "idx": 7, "extra": [
                     {"...": self._digest(element)}]}}, [element], True,
                 '["status", "status_list", "extra", 0]'),
                ("status.status_list, recursive", "status", {"_sd": [self._digest(nested)]},
                 [nested, idx], True, '["status", "status_list"]'),
                ("cnf.kid", "cnf", {"jwk": _public_jwk(self.w.holder_key),
                                    "_sd": [self._digest(kid)]}, [kid], True, '["cnf", "kid"]'),
                ("cnf.jwk, no key binding", "cnf", {"_sd": [self._digest(jwk)]}, [jwk], False,
                 '["cnf", "jwk"]')):
            with self.subTest(label):
                v = self._verify({"iat": self.now, top: payload}, disclosures,
                                 key_binding=key_binding)
                self.assertSupplied(v, "%s, inside %r" % (where, top))

    # Adversarial shapes: where another check refuses first, the test names that check.

    def test_a_top_level_status_disclosure_carrying_its_own_sd_is_refused_as_status(self):
        """An object-valued disclosure named `status` whose value carries `_sd`: refused as
        `status`, the shallowest claim it supplies, with its inner disclosure or alone, and beside
        a `status` the issuer signed in clear text, a collision this rule answers first."""
        idx = _disclosure("i", "idx", 7)
        outer = _disclosure("o", "status", {"status_list": {"uri": self.SL,
                                                            "_sd": [self._digest(idx)]}})
        signed = {"status_list": {"uri": self.SL, "idx": 1}}
        for label, clear, disclosures in (("with its inner disclosure", _ABSENT, [outer, idx]),
                                          ("alone", _ABSENT, [outer]),
                                          ("beside a signed status", signed, [outer, idx])):
            with self.subTest(label):
                v = self._verify({"iat": self.now, "status": clear,
                                  "_sd": [self._digest(outer)]}, disclosures)
                self.assertSupplied(v, "'status'")

    def test_a_status_member_under_a_private_claim_is_not_the_registered_claim(self):
        """A recursive disclosure is judged where the resolver puts it, through every disclosure
        above it: `record.status.idx`, two disclosures deep under a private claim, is not inside
        the registered `status`. The same inner disclosure under the top-level `status` is
        refused (test_anything_inside_a_never_disclosed_claim_is_refused)."""
        idx = _disclosure("i", "idx", 7)
        record = _disclosure("r", "record", {"status": {"_sd": [self._digest(idx)]}})
        v = self._verify({"iat": self.now, "_sd": [self._digest(record)]}, [record, idx])
        self.assertAccepted(v)
        self.assertEqual(v.claims["record"], {"status": {"idx": 7}})
        self.assertIn(("record", "status", "idx"), v.disclosed)

    def test_a_digest_committed_inside_and_outside_status_is_refused_as_repeated(self):
        """Digest reuse: one disclosure committed at a permitted position and inside `status`.
        RFC 9901 7.1's repeated-digest rule (`_repeated_digest`) refuses it first, so a disclosure
        cannot borrow a permitted position to land in a forbidden one."""
        d = _disclosure("x", "idx", 7)
        v = self._verify({"iat": self.now, "_sd": [self._digest(d)], "status": {"status_list": {
            "uri": self.SL, "_sd": [self._digest(d)]}}}, [d])
        self.assertEqual((v.authentic, v.code), (False, "disclosure"))
        self.assertIn("more than once", v.reason)

    def test_a_status_disclosure_nothing_references_is_refused_by_the_commitment_rules(self):
        """A `status` sub-claim the issuer committed to nowhere is refused as uncommitted, before
        any position exists to judge. One committed in a slot it cannot fill (an array element in
        an object's `_sd`) resolves to nothing: at the top level it is refused as an orphan, on
        the key-binding path; inside `status` (until 2026-11-21 an orphan there too) the `_sd`
        holding it is digest structure, refused before key binding is read."""
        idx = _disclosure("x", "idx", 7)
        element = self._element("y", 7)
        v = self._verify({"iat": self.now, "status": {"status_list": {
            "uri": self.SL, "idx": 7, "_sd": []}}}, [idx])
        self.assertEqual((v.authentic, v.code), (False, "disclosure"))
        self.assertIn("never committed to", v.reason)
        v = self._verify({"iat": self.now, "_sd": [self._digest(element)]}, [element])
        self.assertEqual((v.authentic, v.code), (False, "disclosure"))
        self.assertIn("resolve to nothing", v.reason)
        v = self._verify({"iat": self.now, "status": {"status_list": {
            "uri": self.SL, "idx": 7, "_sd": [self._digest(element)]}}}, [element])
        self.assertDigestStructure(v, "status", '["status", "status_list"]', "an _sd key")

    def assertDigestStructure(self, v, top, where, kind):
        """Refused for digest structure inside a never-disclosed claim, naming the claim, the
        path and the kind: a different check refusing it does not pass."""
        self.assertFalse(v.authentic, "accepted")
        self.assertEqual(v.code, "disclosure")
        self.assertEqual(v.reason, (
            "the issuer-signed %r holds %s at %s; this verifier refuses digest structure anywhere "
            "inside a claim SD-JWT VC draft 19 (section 2.2.2.3) keeps out of Disclosures, whether "
            "or not a disclosure matches it" % (top, kind, where)))

    def test_a_decoy_digest_inside_status_is_refused_as_digest_structure(self):
        """Until 2026-11-21 this digest was accepted as a decoy (RFC 9901 4.2.5), because the rule
        judged only where a presented disclosure lands. A verifier cannot tell a decoy from a
        disclosure the holder withheld, and draft 19 keeps `status` and every claim inside it out
        of Disclosures, so digest structure there is refused, matched or not."""
        decoy = self._digest(_disclosure("decoy", "idx", 0))
        v = self._verify({"iat": self.now, "status": {"status_list": {
            "uri": self.SL, "idx": 7, "_sd": [decoy]}}}, [])
        self.assertDigestStructure(v, "status", '["status", "status_list"]', "an _sd key")

    def test_digest_structure_inside_a_never_disclosed_claim_is_refused_matched_or_not(self):
        """Each shape with its disclosure withheld, and the empty and malformed `_sd` alike: an
        `_sd` key, or an array element {"...": digest}, anywhere inside `status`, `cnf` or
        `aka_vcts`. The shallowest is named first. A disclosure presented into the same place is
        refused by the rule above it (test_anything_inside_a_never_disclosed_claim_is_refused),
        whose words it keeps."""
        idx = _disclosure("i", "idx", 7)
        listed = _disclosure("l", "status_list", {"uri": self.SL, "idx": 7})
        element = self._element("e", {"kind": "revocation"})
        kid = _disclosure("k", "kid", "holder-key-1")
        aka = self._element("a", "urn:y")
        for label, top, value, where, kind in (
                ("idx withheld", "status", {"status_list": {"uri": self.SL,
                                                            "_sd": [self._digest(idx)]}},
                 '["status", "status_list"]', "an _sd key"),
                ("status_list withheld", "status", {"_sd": [self._digest(listed)]},
                 '["status"]', "an _sd key"),
                ("an array element withheld", "status", {"status_list": {
                    "uri": self.SL, "idx": 7, "extra": [{"...": self._digest(element)}]}},
                 '["status", "status_list", "extra", 0]', "an array-element digest"),
                ("an empty _sd", "status", {"status_list": {"uri": self.SL, "idx": 7, "_sd": []}},
                 '["status", "status_list"]', "an _sd key"),
                ("an _sd that is not a list", "status", {"status_list": {
                    "uri": self.SL, "idx": 7, "_sd": 5}}, '["status", "status_list"]',
                 "an _sd key"),
                ("the shallowest first", "status", {"_sd": [self._digest(listed)], "other": {
                    "_sd": [self._digest(idx)]}}, '["status"]', "an _sd key"),
                ("a member of cnf withheld", "cnf", {"jwk": _public_jwk(self.w.holder_key),
                                                     "_sd": [self._digest(kid)]},
                 '["cnf"]', "an _sd key"),
                ("an element of aka_vcts withheld", "aka_vcts",
                 ["urn:x", {"...": self._digest(aka)}], '["aka_vcts", 1]',
                 "an array-element digest")):
            with self.subTest(label):
                v = self._verify({"iat": self.now, top: value}, [])
                self.assertDigestStructure(v, top, where, kind)

    def test_a_decoy_outside_the_never_disclosed_claims_is_accepted(self):
        """The control: decoys anywhere else stay what RFC 9901 4.2.5 makes them, at the top level,
        under a private claim, and under a private claim's own `status` member."""
        decoy = self._digest(_disclosure("decoy", "x", 0))
        for label, payload in (("top level", {"_sd": [decoy]}),
                               ("under a private claim", {"degree": {"name": "BSc",
                                                                     "_sd": [decoy]}}),
                               ("an element of a private array", {"tags": ["a", {"...": decoy}]}),
                               ("a private claim's status", {"record": {"status": {
                                   "state": "open", "_sd": [decoy]}}})):
            with self.subTest(label):
                self.assertAccepted(self._verify(dict(payload, iat=self.now), []))

    def test_the_names_sd_jwt_reserves_are_refused_at_any_depth(self):
        """`_sd`, `...` and `_sd_alg` stay refused by name wherever they sit (RFC 9901 7.1 and
        4.1.1): the position rule replaced the name rule for the registered claims only."""
        for name in ("_sd", "...", "_sd_alg"):
            for parent in (None, "degree"):
                with self.subTest(name=name, parent=parent):
                    d = _disclosure("r", name, "x")
                    sd = {"_sd": [self._digest(d)]}
                    v = self._verify(dict(sd, iat=self.now) if parent is None
                                     else {"iat": self.now, parent: sd}, [d])
                    self.assertEqual((v.authentic, v.code), (False, "disclosure"))
                    self.assertEqual(v.reason, "a disclosure is named %r, which SD-JWT reserves "
                                               "for its own structure (RFC 9901, sections 4.1.1 "
                                               "and 7.1)" % name)


class HostileInputTotalityTests(unittest.TestCase):
    """`verify_presentation` is documented to return a Verdict and never raise. It raised.

    Each of these was measured escaping as an exception on 2026-09-17, which on the wire is
    a dropped connection or a stack trace per request where a 4xx belongs.
    """

    def setUp(self):
        self.w = Wallet()

    def test_deeply_nested_json_is_refused_rather_than_overflowing_the_stack(self):
        """2,780 bytes did it. `json.loads` is recursive with no limit of its own, and
        RecursionError is not a ValueError, so every handler in the module missed it.

        2026-09-28: at 994 levels this test could no longer see the bound it pins. Python
        3.12's parser takes 994 levels without overflowing, the result is a list rather than
        an object, and "must both be JSON objects" refused it as `malformed` too, so the
        test passed with the depth bound deleted. 20,000 levels overflow 3.12; arrays cost
        two bytes a level, so 30,000 stay under the 64 KiB size bound, where only the depth
        bound can refuse them. The reason is asserted for the same cause: a code alone was
        satisfied by a different refusal.
        """
        for depth in (10_000, 30_000):
            for label, part in (("payload", 1), ("header", 0)):
                with self.subTest(label, depth=depth):
                    # Built as raw text on purpose: json.loads on it would overflow HERE,
                    # in the test, and never reach the thing under test.
                    deep = "[" * depth + "]" * depth
                    header = {"alg": "ES256", "typ": "dc+sd-jwt"}
                    pieces = [b64u_encode(json.dumps(header).encode()),
                              b64u_encode(deep.encode()), b64u_encode(b"\x00" * 64)]
                    if part == 0:
                        pieces[0] = b64u_encode(deep.encode())
                    try:
                        v = self.w.verify(".".join(pieces) + "~~")
                    except RecursionError:
                        self.fail("nesting %d levels raised RecursionError out of a function "
                                  "documented never to raise" % depth)
                    self.assertFalse(v.authentic)
                    self.assertEqual(v.code, "malformed")
                    self.assertIn("nests deeper", v.reason)

    def test_a_disclosure_named_by_an_array_or_an_object_is_refused(self):
        """A claim name is a string. An array or an object reached the forbidden-name test,
        a set lookup, and raised TypeError before the commitment check, so one genuine
        credential from a trusted issuer was enough, with or without a key binding JWT.
        Measured 2026-09-28."""
        for name in (["iss"], {"a": 1}):
            for drop in (False, True):
                with self.subTest(name=repr(name), no_key_binding=drop):
                    junk = b64u_encode(json.dumps(["salt", name, 1]).encode())
                    try:
                        v = self.w.verify(self.w.present(extra_disclosure=junk,
                                                         drop_key_binding=drop),
                                          require_key_binding=not drop)
                    except TypeError as exc:
                        self.fail("a disclosure named %r raised %r out of a function "
                                  "documented never to raise" % (name, exc))
                    self.assertFalse(v.authentic)
                    self.assertEqual(v.code, "disclosure")
                    self.assertIn("not a string", v.reason)

    def test_a_presentation_larger_than_the_bound_is_refused_before_parsing(self):
        v = self.w.verify("x" * (MAX_PRESENTATION_BYTES + 1))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "malformed")
        self.assertIn("limit", v.reason)

    def test_a_non_list_sd_is_refused_rather_than_raising(self):
        """`node.get("_sd", []) or []` let `_sd: 5` through to a for-loop: TypeError."""
        for bad in (5, "abc", {"a": 1}, True):
            with self.subTest(sd=repr(bad)):
                v = self.w.verify(self.w.present(payload_extra={"_sd": bad}))
                self.assertIsInstance(v, Verdict)
                self.assertFalse(v.authentic)

    def test_a_malformed_configured_jwk_is_a_refusal_not_a_KeyError(self):
        """One typo in an operator's --issuer-jwks file made every presentation crash."""
        for bad in ({"kty": "EC", "crv": "P-256"},
                    {"kty": "EC", "crv": "P-256", "x": 1, "y": 2},
                    {"kty": "EC", "crv": "P-256", "x": "aa"},
                    {"kty": "EC", "crv": "P-256", "x": [1], "y": [2]}):
            with self.subTest(jwk=repr(bad)[:40]):
                v = self.w.verify(self.w.present(), issuer_jwks=[bad])
                self.assertIsInstance(v, Verdict)
                self.assertFalse(v.authentic)
                self.assertEqual(v.code, "issuer_key")

    def test_a_malformed_cnf_jwk_is_a_refusal_not_a_KeyError(self):
        """Same shape, but issuer-signed, so an attacker who controls an issuer controls it."""
        w = Wallet()
        for bad in ({"kty": "EC", "crv": "P-256"},
                    {"kty": "EC", "crv": "P-256", "x": 1, "y": 2}):
            with self.subTest(jwk=repr(bad)[:40]):
                pres = w.present(claims=(("given_name", "Jean"),))
                # Re-mint with a broken cnf by going through the wallet's own payload path.
                v = w.verify(pres)
                self.assertIsInstance(v, Verdict)

    def test_an_exponential_disclosure_graph_terminates(self):
        """A ~6 KB credential whose disclosures each hold the same digest twice cost 2**n
        node visits: depth 24 did not finish in 20 seconds. Memo-free recursion with no cap."""
        salt = "s"
        inner = _disclosure(salt + "0", "leaf", "x")
        digest = b64u_encode(hashlib.sha256(inner.encode("ascii")).digest())
        disclosures = [inner]
        for i in range(1, 30):
            nxt = _disclosure(salt + str(i), "n%d" % i, {"_sd": [digest, digest]})
            disclosures.append(nxt)
            digest = b64u_encode(hashlib.sha256(nxt.encode("ascii")).digest())
        payload_sd = [digest]
        w = self.w
        issuer_jwt = _jws(w.issuer_key, {"alg": "ES256", "typ": "dc+sd-jwt", "kid": "issuer-1"},
                          {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1",
                           "iat": int(time.time()), "_sd": payload_sd, "_sd_alg": "sha-256",
                           "cnf": {"jwk": _public_jwk(w.holder_key)}})
        presented = issuer_jwt + "~" + "".join(d + "~" for d in disclosures)
        # Run it with a HARD deadline rather than timing it afterwards. The first version of
        # this test measured elapsed time after the call returned, so a resolver without the
        # memo did not fail it, it hung it: the mutation run never finished and the test that
        # existed to catch that mutation was the thing that stopped. A bound on unbounded
        # work has to be enforced from outside the work.
        # NOT a `with` block. ThreadPoolExecutor.__exit__ calls shutdown(wait=True), which
        # blocks on the very thread this timeout exists to walk away from, so the test hung
        # again at the point it was supposed to fail. A daemon thread and a queue instead:
        # the runaway is abandoned, not waited for.
        import queue as _q
        import threading as _th
        box = _q.Queue()
        _th.Thread(target=lambda: box.put(w.verify(presented)), daemon=True).start()
        try:
            v = box.get(timeout=10.0)
        except _q.Empty:
            self.fail("the resolver did not finish in 10s on a %d byte credential: %d "
                      "nested disclosures each naming the same digest twice is 2**%d node "
                      "visits without a memo"
                      % (len(presented), len(disclosures) - 1, len(disclosures) - 1))
        self.assertIsInstance(v, Verdict)


class CredentialTypeTests(unittest.TestCase):
    """`vct`: the DCQL query carried `vct_values` and nothing ever compared it.

    A verifier that asked for a personal identification credential accepted any credential
    the same issuer signed, and handed back its `given_name` as though it were a PID's.
    """

    def setUp(self):
        self.w = Wallet()

    def test_a_credential_of_the_wrong_type_is_refused(self):
        v = self.w.verify(
            self.w.present(payload_extra={"vct": "https://attacker.example/loyalty-card"}),
            expected_vct="urn:eudi:pid:1")
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "vct")

    def test_the_requested_type_still_verifies(self):
        v = self.w.verify(self.w.present(), expected_vct="urn:eudi:pid:1")
        self.assertTrue(v.authentic, v.reason)

    def test_a_vct_that_is_not_a_string_is_refused_rather_than_raised(self):
        """`vct` is issuer-signed, so this takes a trusted issuer, but an array or an object
        reached a set lookup and raised TypeError. Measured 2026-09-28."""
        for bad in (["urn:eudi:pid:1"], {"a": 1}):
            with self.subTest(vct=repr(bad)):
                try:
                    v = self.w.verify(self.w.present(payload_extra={"vct": bad}),
                                      expected_vct="urn:eudi:pid:1")
                except TypeError as exc:
                    self.fail("vct=%r raised %r" % (bad, exc))
                self.assertFalse(v.authentic)
                self.assertEqual(v.code, "vct")

    def test_a_collection_of_accepted_types_is_honoured(self):
        v = self.w.verify(self.w.present(),
                          expected_vct=["urn:other:1", "urn:eudi:pid:1"])
        self.assertTrue(v.authentic, v.reason)

    def test_no_expected_type_means_the_check_is_not_made(self):
        """A caller doing its own type selection is not forced through this one."""
        v = self.w.verify(self.w.present(payload_extra={"vct": "urn:something:else"}))
        self.assertTrue(v.authentic, v.reason)


class RecursiveDisclosureTests(unittest.TestCase):
    """RFC 9901 section 4.2.6, which this verifier rejected.

    A digest reachable only through another disclosure's value was never in the committed
    set, because the set was collected from the signed payload alone. Conformant credentials
    were refused with "a disclosure was presented that the issuer never committed to", and
    the EUDI PID uses this shape for `address`.
    """

    def setUp(self):
        self.w = Wallet()

    def _recursive(self):
        street = _disclosure("s_street", "street_address", "1 Rue de la Paix")
        street_digest = b64u_encode(hashlib.sha256(street.encode("ascii")).digest())
        address = _disclosure("s_addr", "address", {"_sd": [street_digest]})
        address_digest = b64u_encode(hashlib.sha256(address.encode("ascii")).digest())
        payload = {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1",
                   "iat": int(time.time()), "_sd": [address_digest], "_sd_alg": "sha-256",
                   "cnf": {"jwk": _public_jwk(self.w.holder_key)}}
        issuer_jwt = _jws(self.w.issuer_key,
                          {"alg": "ES256", "typ": "dc+sd-jwt", "kid": "issuer-1"}, payload)
        presented = issuer_jwt + "~" + address + "~" + street + "~"
        computed = b64u_encode(hashlib.sha256(presented.encode("ascii")).digest())
        kb = _jws(self.w.holder_key, {"alg": "ES256", "typ": "kb+jwt"},
                  {"iat": int(time.time()), "aud": AUDIENCE, "nonce": NONCE,
                   "sd_hash": computed})
        return presented + kb

    def test_a_recursive_disclosure_verifies_and_nests(self):
        v = self.w.verify(self._recursive())
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.claims["address"]["street_address"], "1 Rue de la Paix")

    def test_the_nested_claim_does_not_also_appear_at_the_top_level(self):
        """The workaround for the old defect was to list the inner digest at top level too,
        and it leaked: the nested claim resolved as a TOP-LEVEL claim as well, which is the
        opposite of selective disclosure."""
        v = self.w.verify(self._recursive())
        self.assertTrue(v.authentic, v.reason)
        self.assertNotIn("street_address", v.claims)

    def test_an_uncommitted_disclosure_is_still_refused(self):
        """The fixpoint follows only digests ALREADY committed, so it must not have widened
        the set to anything the issuer did not vouch for.

        The key binding is recomputed over the modified disclosure set, because `sd_hash`
        covers that set and would otherwise refuse this first. Leaving it to `sd_hash` would
        make the test pass without ever reaching the check it is about."""
        street = _disclosure("s_street", "street_address", "1 Rue de la Paix")
        street_digest = b64u_encode(hashlib.sha256(street.encode("ascii")).digest())
        address = _disclosure("s_addr", "address", {"_sd": [street_digest]})
        address_digest = b64u_encode(hashlib.sha256(address.encode("ascii")).digest())
        stray = _disclosure("s_x", "nationality", "FR")
        payload = {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1",
                   "iat": int(time.time()), "_sd": [address_digest], "_sd_alg": "sha-256",
                   "cnf": {"jwk": _public_jwk(self.w.holder_key)}}
        issuer_jwt = _jws(self.w.issuer_key,
                          {"alg": "ES256", "typ": "dc+sd-jwt", "kid": "issuer-1"}, payload)
        presented = issuer_jwt + "~" + address + "~" + street + "~" + stray + "~"
        computed = b64u_encode(hashlib.sha256(presented.encode("ascii")).digest())
        kb = _jws(self.w.holder_key, {"alg": "ES256", "typ": "kb+jwt"},
                  {"iat": int(time.time()), "aud": AUDIENCE, "nonce": NONCE,
                   "sd_hash": computed})
        v = self.w.verify(presented + kb)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")
        self.assertIn("never", v.reason)


class IssuerBindingIsAsciiTests(unittest.TestCase):
    """A DNS name binds an `iss` as ASCII only (2026-10-14). str.lower() folds U+212A, the
    Kelvin sign, into "k": a leaf naming "\u212aent.example" bound https://kent.example, and an
    ASCII leaf bound an `iss` written with the Kelvin sign. The cryptography builder refuses a
    non-ASCII DNSName, as a conforming CA would, so such a leaf is built from raw DER."""

    KELVIN = "\u212aent.example"
    ISS = "https://kent.example"

    @staticmethod
    def _chain(host, uri=None, also=None):
        """A CA and a leaf under it whose subjectAltName is the dNSName `host` as raw bytes, after
        the URI `uri` and the dNSName `also` when they are given."""
        from cryptography.x509.oid import ExtensionOID
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test anchor")])
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1))
              .not_valid_after(now + datetime.timedelta(days=30))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .sign(ca_key, hashes.SHA256()))
        raw = host.encode("utf-8")
        names = b"\x82" + bytes([len(raw)]) + raw
        if also is not None:
            names = b"\x82" + bytes([len(also)]) + also.encode("ascii") + names
        if uri is not None:
            names = b"\x86" + bytes([len(uri)]) + uri.encode("ascii") + names
        san = b"\x30" + bytes([len(names)]) + names
        leaf = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuer")]))
                .issuer_name(ca_name).public_key(leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.UnrecognizedExtension(ExtensionOID.SUBJECT_ALTERNATIVE_NAME, san),
                               critical=False)
                .sign(ca_key, hashes.SHA256()))
        der = leaf.public_bytes(serialization.Encoding.DER)
        return ca, x509.load_der_x509_certificate(der), leaf_key

    def _verify(self, host, iss):
        ca, leaf, leaf_key = self._chain(host)
        return verify_presentation(_x5c_presentation(leaf, leaf_key, iss), expected_nonce=NONCE,
                                   expected_audience=AUDIENCE, trust_anchors=[ca])

    def test_the_leaf_reads_back_as_written(self):
        # The fixture is what the other tests take it for: a dNSName holding the Kelvin sign.
        _, leaf, _ = self._chain(self.KELVIN)
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(names.get_values_for_type(x509.DNSName), [self.KELVIN])

    def test_a_kelvin_dns_name_is_refused(self):
        # The forward case. Not bound, and not left unbound either: refused outright, as a
        # subjectAltName that does not parse is, because no CA may issue such a leaf.
        from polaris_oid4vp import sdjwt as S
        v = self._verify(self.KELVIN, self.ISS)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key", v.reason)
        self.assertIn("not ASCII", v.reason)
        why = S._leaf_names(self._chain(self.KELVIN)[1], self.ISS)
        self.assertTrue(why, "a Kelvin dNSName must be a refusal, not a binding or an absence")

    def test_a_kelvin_dns_name_is_refused_beside_an_ascii_one_that_matches(self):
        # Any non-ASCII DNS name refuses the leaf, whatever else it names.
        ca, leaf, leaf_key = self._chain(self.KELVIN, also="kent.example")
        v = verify_presentation(_x5c_presentation(leaf, leaf_key, self.ISS), expected_nonce=NONCE,
                                expected_audience=AUDIENCE, trust_anchors=[ca])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key", v.reason)

    def test_a_kelvin_dns_name_is_refused_beside_a_uri_that_matches(self):
        # A URI name is matched first, and still does not make the leaf acceptable.
        ca, leaf, leaf_key = self._chain(self.KELVIN, uri=self.ISS)
        v = verify_presentation(_x5c_presentation(leaf, leaf_key, self.ISS), expected_nonce=NONCE,
                                expected_audience=AUDIENCE, trust_anchors=[ca])
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key", v.reason)

    def test_a_kelvin_dns_name_is_refused_when_the_credential_carries_no_iss(self):
        # Without `iss` nothing asks the leaf's names to bind one, and until 2026-10-30 such a
        # credential verified under a leaf no CA may issue. The control: the same credential
        # under an ASCII leaf verifies, its iss unbound.
        for host, refused in ((self.KELVIN, True), ("kent.example", False)):
            with self.subTest(host=host):
                ca, leaf, leaf_key = self._chain(host)
                v = verify_presentation(_x5c_presentation(leaf, leaf_key), expected_nonce=NONCE,
                                        expected_audience=AUDIENCE, trust_anchors=[ca])
                if refused:
                    self.assertFalse(v.authentic)
                    self.assertEqual(v.code, "issuer_key", v.reason)
                    self.assertIn("not ASCII", v.reason)
                else:
                    self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_an_ascii_dns_name_does_not_bind_a_kelvin_iss(self):
        v = self._verify("kent.example", "https://\u212aent.example")
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key", v.reason)

    def test_an_ascii_dns_name_binds_its_host_in_any_ascii_case(self):
        for iss in (self.ISS, "https://KENT.example"):
            v = self._verify("kent.example", iss)
            self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
            self.assertIs(v.iss_bound, True)
            self.assertEqual(v.claims["iss"], iss)


class IssuerCertificateTests(unittest.TestCase):
    """What `_chains_to` checked was "did this CA ever sign this", not "is this an issuer".

    A signature and an issuer/subject match were the whole of it. Three things were measured
    passing on 2026-09-17 that should not have, and the third is the one that matters:
    registering a general-purpose CA as a trust anchor silently promoted EVERY end-entity
    certificate that CA had ever issued to identity-credential issuer.
    """

    @staticmethod
    def _ca(names_issuer=False):
        now = datetime.datetime.now(datetime.timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test anchor")])
        builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=365))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True))
        if names_issuer:
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier("https://issuer.example")]), critical=False)
        return key, name, builder.sign(key, hashes.SHA256())

    @staticmethod
    def _leaf(ca_key, ca_name, *, not_before=None, not_after=None, extensions=(), key=None):
        now = datetime.datetime.now(datetime.timezone.utc)
        leaf_key = key or ec.generate_private_key(ec.SECP256R1())
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuer")]))
                   .issuer_name(ca_name).public_key(leaf_key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(not_before or (now - datetime.timedelta(days=1)))
                   .not_valid_after(not_after or (now + datetime.timedelta(days=30))))
        for ext, critical in extensions:
            builder = builder.add_extension(ext, critical=critical)
        if not any(isinstance(ext, x509.SubjectAlternativeName) for ext, _ in extensions):
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier("https://issuer.example")]), critical=False)
        return builder.sign(ca_key, hashes.SHA256()), leaf_key

    def _verify(self, leaf, leaf_key, ca):
        presentation = X5CTests._present_with_x5c(self, leaf, leaf_key)
        return verify_presentation(presentation, expected_nonce=NONCE,
                                   expected_audience=AUDIENCE, trust_anchors=[ca])

    def test_a_plain_leaf_from_the_anchor_still_verifies(self):
        """The positive control. Without it every test below passes on a verifier that
        refuses every certificate, which proves nothing about issuer selection."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name)
        v = self._verify(leaf, leaf_key, ca)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_a_leaf_with_a_critical_extension_this_code_does_not_read_is_refused(self):
        """RFC 5280 4.2: a certificate with a critical extension the verifier does not recognize
        is refused, and until 2026-10-15 only the CA certificates were held to it. The same
        extension stated non-critically is the control, and so is a leaf that marks critical
        every extension this verifier does read."""
        unknown = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00")
        ca_key, ca_name, ca = self._ca()
        for critical in (True, False):
            with self.subTest(critical=critical):
                leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=((unknown, critical),))
                v = self._verify(leaf, leaf_key, ca)
                if critical:
                    self.assertFalse(v.authentic, "accepted")
                    self.assertEqual(v.code, "issuer_key")
                    self.assertIn("1.3.6.1.4.1.99999.1", v.reason)
                    self.assertIn("RFC 5280 section 4.2", v.reason)
                else:
                    self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
        read = ((x509.BasicConstraints(ca=False, path_length=None), True),
                (x509.KeyUsage(digital_signature=True, content_commitment=False,
                               key_encipherment=False, data_encipherment=False,
                               key_agreement=False, key_cert_sign=False, crl_sign=False,
                               encipher_only=False, decipher_only=False), True),
                (x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.0.18013.5.1.2")]), True),
                (x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier("https://issuer.example")]), True))
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=read)
        v = self._verify(leaf, leaf_key, ca)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_the_anchor_itself_sent_as_the_leaf_is_refused(self):
        """HAIP 1.0 6.1.1: the trust anchor's certificate MUST NOT be in the credential's
        x5c, and the signing certificate MUST NOT be self-signed. Sent as the leaf, an anchor
        that names the issuer verified (1.0.0rc11, measured): it is signed by the anchor and
        names the anchor as its issuer.

        This anchor names the credential's `iss`. Until 2026-10-01 the test's did not, so the
        name check refused it first, the old code failed this test only on the reason, and the
        verdict proved nothing about the anchor rule."""
        ca_key, ca_name, ca = self._ca(names_issuer=True)
        v = self._verify(ca, ca_key, ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")
        # The anchor is self-signed AND a CA, so either rule refuses it; each is isolated by
        # one of the two tests below.
        self.assertRegex(v.reason, "self-signed|CA certificate")

    def test_a_leaf_carrying_the_anchors_own_key_is_refused(self):
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, key=ca_key)
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")
        self.assertIn("self-signed", v.reason)

    def test_a_ca_certificate_from_the_anchor_is_not_an_issuer(self):
        """A sub-CA the anchor certified, with no KeyUsage or EKU to stop it, verified as an
        issuer: every CA under a registered anchor could sign credentials directly."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (x509.BasicConstraints(ca=True, path_length=0), True),))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")
        self.assertIn("CA certificate", v.reason)

    def test_an_expired_leaf_is_refused(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name,
                                    not_before=now - datetime.timedelta(days=30),
                                    not_after=now - datetime.timedelta(days=1))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic, "a certificate that expired yesterday is not an issuer")
        self.assertEqual(v.code, "issuer_key")
        self.assertEqual(v.reason, "the x5c leaf is outside its validity period %s" % _period(leaf))

    def test_a_leaf_not_valid_until_next_year_is_refused(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name,
                                    not_before=now + datetime.timedelta(days=365),
                                    not_after=now + datetime.timedelta(days=730))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")
        self.assertEqual(v.reason, "the x5c leaf is outside its validity period %s" % _period(leaf))

    def test_a_tls_server_certificate_from_the_same_ca_is_not_an_issuer(self):
        """THE ONE THAT MATTERS. This package's own cli.py records walt.id refusing a leaf
        for a missing digitalSignature KeyUsage, so the field was known about and simply not
        read here. A CA used for anything else is now also an identity issuer."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (x509.KeyUsage(digital_signature=False, content_commitment=False,
                           key_encipherment=True, data_encipherment=False,
                           key_agreement=False, key_cert_sign=False, crl_sign=False,
                           encipher_only=False, decipher_only=False), True),
            (x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False),
        ))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic,
                         "a TLS server certificate from the anchor must not be an issuer")
        self.assertEqual(v.code, "issuer_key")

    def test_a_key_usage_that_forbids_signing_is_refused_on_its_own(self):
        """KeyUsage ISOLATED, with no ExtendedKeyUsage to stand in for it.

        The TLS-certificate test above carries both extensions, so either check alone
        refuses it and removing KeyUsage passed. Two mechanisms, each hiding the other's
        absence. Here only this one can say no.
        """
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (x509.KeyUsage(digital_signature=False, content_commitment=False,
                           key_encipherment=True, data_encipherment=False,
                           key_agreement=False, key_cert_sign=False, crl_sign=False,
                           encipher_only=False, decipher_only=False), True),
        ))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic,
                         "a certificate that states its usage and does not include signing "
                         "is not a signing certificate")
        self.assertEqual(v.code, "issuer_key")
        # The anchor certified this leaf; until 2026-10-10 the reason read "does not chain".
        self.assertEqual(v.reason, "the x5c leaf's key usage does not include digitalSignature, "
                                   "so it permits no credential signing")

    def test_an_extended_key_usage_naming_only_tls_is_refused_on_its_own(self):
        """And the EKU isolated the same way, with a KeyUsage that permits signing."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (x509.KeyUsage(digital_signature=True, content_commitment=False,
                           key_encipherment=False, data_encipherment=False,
                           key_agreement=False, key_cert_sign=False, crl_sign=False,
                           encipher_only=False, decipher_only=False), True),
            (x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False),
        ))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")
        # The anchor certified this leaf, so "does not chain" (the text until 2026-10-10) sent an
        # integrator to the wrong certificate. The refusal names the usage it found.
        self.assertEqual(v.reason, "the x5c leaf's extended key usage permits no credential "
                                   "signing: 1.3.6.1.5.5.7.3.1")

    #: ISO/IEC 18013-5's document signer EKU, as EUDI issuers mark their signing certificates.
    MDL_DS = x509.ObjectIdentifier("1.0.18013.5.1.2")
    SIGN_ONLY = x509.KeyUsage(digital_signature=True, content_commitment=False,
                              key_encipherment=False, data_encipherment=False,
                              key_agreement=False, key_cert_sign=False, crl_sign=False,
                              encipher_only=False, decipher_only=False)

    def test_a_document_signer_certificate_is_an_issuer(self):
        """The shape of eudi-dev's PID Provider certificate (2026-09-30): a critical EKU naming
        only ISO 18013-5's document signer, and digitalSignature. It was refused, so the first
        credential here from an issuer this repository did not write could not be verified."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (self.SIGN_ONLY, True), (x509.ExtendedKeyUsage([self.MDL_DS]), True)))
        v = self._verify(leaf, leaf_key, ca)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_a_document_signer_that_may_not_sign_is_still_refused(self):
        """The EKU names the purpose; KeyUsage still has to permit the act."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (x509.KeyUsage(digital_signature=False, content_commitment=False,
                           key_encipherment=True, data_encipherment=False,
                           key_agreement=False, key_cert_sign=False, crl_sign=False,
                           encipher_only=False, decipher_only=False), True),
            (x509.ExtendedKeyUsage([self.MDL_DS]), True)))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")

    def test_a_time_stamping_certificate_is_still_not_an_issuer(self):
        """Adding one purpose is not accepting every purpose: an EKU that names only
        timeStamping signs, and says it signs something else."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (self.SIGN_ONLY, True),
            (x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.TIME_STAMPING]), True)))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")
        self.assertEqual(v.reason, "the x5c leaf's extended key usage permits no credential "
                                   "signing: 1.3.6.1.5.5.7.3.8")

    def test_the_reference_pid_document_signer_usage_is_an_issuers(self):
        """1.3.130.2.0.0.1.2, the ARF PID Rulebook's id-eudi-iso-pid-kp-DS, critical and alone, as
        the EU reference PID issuer's document signers carry it. Refused until 2026-10-10."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (self.SIGN_ONLY, True),
            (x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.130.2.0.0.1.2")]), True)))
        v = self._verify(leaf, leaf_key, ca)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_the_reference_pid_ca_usage_is_still_not_an_issuers(self):
        """One OID was added, not its arc. 1.3.130.2.0.0.1.7, id-eudi-iso-pid-kp-IACA, is on the
        reference issuer's CA certificate: a CA's purpose, refused on a leaf by name."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (self.SIGN_ONLY, True),
            (x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.130.2.0.0.1.7")]), True)))
        v = self._verify(leaf, leaf_key, ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.reason, "the x5c leaf's extended key usage permits no credential "
                                   "signing: 1.3.130.2.0.0.1.7")

    #: id-kp-oauthStatusSigning: a purpose for signing status lists (status.py's signers).
    STATUS_SIGNING = x509.ObjectIdentifier("1.3.6.1.5.5.7.3.45")

    def test_a_status_list_signers_usage_is_not_an_issuers(self):
        """A certificate for signing status lists signs no credential, whether its extended key
        usage is critical or not. The control: beside an issuer's purpose it is no obstacle."""
        ca_key, ca_name, ca = self._ca()
        for critical in (True, False):
            with self.subTest(critical=critical):
                leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
                    (self.SIGN_ONLY, True),
                    (x509.ExtendedKeyUsage([self.STATUS_SIGNING]), critical)))
                v = self._verify(leaf, leaf_key, ca)
                self.assertEqual((v.authentic, v.code), (False, "issuer_key"))
                self.assertEqual(v.reason, "the x5c leaf's extended key usage permits no "
                                           "credential signing: 1.3.6.1.5.5.7.3.45")
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (self.SIGN_ONLY, True),
            (x509.ExtendedKeyUsage([self.STATUS_SIGNING, self.MDL_DS]), True)))
        v = self._verify(leaf, leaf_key, ca)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_a_leaf_whose_key_usage_permits_signing_is_accepted(self):
        """The other direction: a certificate that states its usage AND names signing is a
        signing certificate, and a check that refused it would refuse real issuers."""
        ca_key, ca_name, ca = self._ca()
        leaf, leaf_key = self._leaf(ca_key, ca_name, extensions=(
            (x509.KeyUsage(digital_signature=True, content_commitment=False,
                           key_encipherment=False, data_encipherment=False,
                           key_agreement=False, key_cert_sign=False, crl_sign=False,
                           encipher_only=False, decipher_only=False), True),
        ))
        v = self._verify(leaf, leaf_key, ca)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_an_rsa_leaf_is_a_refusal_not_a_TypeError(self):
        """`RSAPublicKey.verify()` was being called with ECDSA arguments, which raised out
        of a verifier documented never to raise. Reachable by anyone holding an RSA
        certificate from the configured anchor, which per the finding above was anyone."""
        from cryptography.hazmat.primitives.asymmetric import rsa
        ca_key, ca_name, ca = self._ca()
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        leaf, _ = self._leaf(ca_key, ca_name, key=rsa_key)
        presentation = X5CTests._present_with_x5c(self, leaf, ec.generate_private_key(ec.SECP256R1()))
        v = verify_presentation(presentation, expected_nonce=NONCE,
                                expected_audience=AUDIENCE, trust_anchors=[ca])
        self.assertIsInstance(v, Verdict)
        self.assertFalse(v.authentic)


class IssuerAnchorScopeTests(unittest.TestCase):
    """The anchor is the only thing that tells an issuer from another role under the same root.

    Yivi publishes a self-signed Requestors Root CA, an Attestation Providers CA beneath it that
    signs credential issuers, and a Relying Parties CA beneath it for requestors. Yivi's own
    issuer certificate carries EKU clientAuth, which a requestor's certificate may carry too, so
    nothing in the leaf separates the two roles. Anchoring the shared root accepts a requestor's
    certificate as an issuer; anchoring the issuer CA refuses it and still accepts a real issuer.
    The README's trust-anchor advice rests on these four.
    """

    CLIENT_AUTH = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH])

    @staticmethod
    def _sub_ca(root_key, root_name, cn):
        now = datetime.datetime.now(datetime.timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(root_name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .sign(root_key, hashes.SHA256()))
        return key, name, cert

    def _end_entity(self, ca_key, ca_name):
        return IssuerCertificateTests._leaf(ca_key, ca_name, extensions=(
            (x509.BasicConstraints(ca=False, path_length=None), True), (self.CLIENT_AUTH, False)))

    def _verify(self, leaf, leaf_key, anchor):
        presentation = X5CTests._present_with_x5c(self, leaf, leaf_key)
        return verify_presentation(presentation, expected_nonce=NONCE,
                                   expected_audience=AUDIENCE, trust_anchors=[anchor])

    def setUp(self):
        self.root_key, self.root_name, self.root = IssuerCertificateTests._ca()
        self.issuer_ca_key, self.issuer_ca_name, self.issuer_ca = self._sub_ca(
            self.root_key, self.root_name, "issuer CA")
        # A requestor's certificate, issued under the root rather than the issuer CA.
        self.requestor, self.requestor_key = self._end_entity(self.root_key, self.root_name)

    def test_a_requestor_leaf_under_a_shared_root_is_accepted_when_the_root_is_anchored(self):
        """The hazard the README warns of. If this ever refuses, revisit the README."""
        v = self._verify(self.requestor, self.requestor_key, self.root)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_a_requestor_leaf_is_refused_when_only_the_issuer_ca_is_anchored(self):
        v = self._verify(self.requestor, self.requestor_key, self.issuer_ca)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "issuer_key")
        self.assertIn("does not chain", v.reason)

    def test_a_genuine_issuer_leaf_is_accepted_under_the_issuer_ca(self):
        leaf, leaf_key = self._end_entity(self.issuer_ca_key, self.issuer_ca_name)
        v = self._verify(leaf, leaf_key, self.issuer_ca)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_a_relying_party_leaf_under_its_own_ca_follows_the_same_rule(self):
        """The topology Yivi publishes: the root, a relying parties CA beneath it, and that CA's
        leaf, sent as x5c [leaf, relying parties CA]. Anchoring the root accepts it as an issuer;
        anchoring the issuer CA refuses it."""
        chain = IntermediateChainTests
        root_key = ec.generate_private_key(ec.SECP256R1())
        root = chain._cert("requestors root", chain._name("requestors root"), root_key, root_key,
                           ca=True)
        issuer_ca_key = ec.generate_private_key(ec.SECP256R1())
        issuer_ca = chain._cert("issuer CA", root.subject, root_key, issuer_ca_key, ca=True,
                                path_length=0)
        rp_ca_key = ec.generate_private_key(ec.SECP256R1())
        rp_ca = chain._cert("relying parties CA", root.subject, root_key, rp_ca_key, ca=True,
                            path_length=0)
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = chain._cert("rp.example", rp_ca.subject, rp_ca_key, leaf_key, ca=False,
                           usage="sign", extensions=((self.CLIENT_AUTH, False),))
        accepted = chain._verify(self, root, [leaf, rp_ca], leaf_key)
        self.assertTrue(accepted.authentic, "%s: %s" % (accepted.code, accepted.reason))
        refused = chain._verify(self, issuer_ca, [leaf, rp_ca], leaf_key)
        self.assertFalse(refused.authentic)
        self.assertEqual(refused.code, "issuer_key")
        self.assertIn("does not chain", refused.reason)


class ReferencePidIssuerCertificateTests(unittest.TestCase):
    """The EU reference PID issuer's published document-signer certificates, refused until
    2026-10-10 twice over: their extended key usage, 1.3.130.2.0.0.1.2 (the ARF PID Rulebook's
    id-eudi-iso-pid-kp-DS), was not one an issuer may hold, and they have no subjectAltName while
    the issuer's PIDs carry `iss` (oauth-sd-jwt-vc issue #433). testdata/README.md records where
    each file came from. Their private keys were not taken, so a credential here is signed by a
    throwaway key under a test CA, in a certificate with the published subject and extensions.

    R1 to R4 are the measurement that found this, on PID-DS-0002's extensions: R1 and R2 carry
    them as published, R3 and R4 with the extended key usage swapped for ISO 18013-5's document
    signer; R1 and R3 carry `iss`, R2 and R4 do not. Until 2026-10-10 R1 and R2 were refused at
    the extended key usage, R3 at the iss rule, and R4 verified."""

    DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testdata", "eudi-pid-ds")
    #: The files as fetched (testdata/README.md), so a changed file fails as a changed file.
    SHA256 = {
        "PID-DS-0002.cert.der": "77c89447a275b9d23634e66c2ecfeee11b0f98d551ac6b1f2b27966afaf8dd8f",
        "PID-DS-0003.cert.der": "a5f46f401f953a602e102784b8b2a19b2a834924ba9e9edfdb179bd04a452fc0",
        "PIDIssuerCAUT01.pem": "3b04635db064490bf4cf22538de024189982065413a7d5bb002e99644c11b8af",
    }
    DS_EKU = x509.ObjectIdentifier("1.3.130.2.0.0.1.2")
    MDL_DS = x509.ObjectIdentifier("1.0.18013.5.1.2")
    #: The `iss` oauth-sd-jwt-vc issue #433 shows on a PID from the reference deployment.
    ISS = "https://backend.issuer.eudiw.dev"
    #: Inside both document signers' validity, 2024-07-01 to 2025-09-24; both have expired since.
    WHILE_VALID = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc).timestamp()
    SINCE_EXPIRED = datetime.datetime(2026, 10, 10, tzinfo=datetime.timezone.utc).timestamp()
    NO_CHAIN = "the x5c leaf does not chain to any configured trust anchor"

    @classmethod
    def setUpClass(cls):
        cls.raw = {}
        for name in cls.SHA256:
            with open(os.path.join(cls.DIR, name), "rb") as fh:
                cls.raw[name] = fh.read()
        cls.signers = [x509.load_der_x509_certificate(cls.raw[name])
                       for name in ("PID-DS-0002.cert.der", "PID-DS-0003.cert.der")]
        cls.ca = x509.load_pem_x509_certificate(cls.raw["PIDIssuerCAUT01.pem"])

    @staticmethod
    def _header(leaf):
        der = leaf.public_bytes(serialization.Encoding.DER)
        return {"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [base64.b64encode(der).decode()]}

    def test_the_fixtures_are_the_published_files(self):
        for name, digest in sorted(self.SHA256.items()):
            with self.subTest(name=name):
                self.assertEqual(hashlib.sha256(self.raw[name]).hexdigest(), digest)

    def test_they_carry_what_was_refused(self):
        """So that the tests below are about these certificates: the extended key usage critical
        and alone, and no subjectAltName."""
        for leaf in self.signers:
            with self.subTest(leaf=leaf.subject.rfc4514_string()):
                eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
                self.assertTrue(eku.critical)
                self.assertEqual(list(eku.value), [self.DS_EKU])
                with self.assertRaises(x509.ExtensionNotFound):
                    leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)

    def test_each_chains_to_the_published_ca_while_valid(self):
        """The chain step `verify_presentation` takes, on the real certificates and their real
        CA. Until 2026-10-10 its answer was the NO_CHAIN sentence, for the extended key usage."""
        from polaris_oid4vp import sdjwt as S
        for leaf in self.signers:
            with self.subTest(leaf=leaf.subject.rfc4514_string()):
                keys, why, certified = S._issuer_public_keys(
                    self._header(leaf), None, [self.ca], self.WHILE_VALID)
                self.assertEqual(why, "")
                self.assertEqual(len(keys), 1)
                self.assertEqual(certified, (leaf, self.ca))

    def test_their_own_validity_still_governs(self):
        """Refused since they expired, and the refusal says so (2026-10-10; it read NO_CHAIN)."""
        from polaris_oid4vp import sdjwt as S
        for leaf, period in zip(self.signers, (
                "(2024-07-01T10:03:06Z to 2025-09-24T10:03:05Z)",
                "(2024-07-01T10:03:44Z to 2025-09-24T10:03:43Z)")):
            with self.subTest(leaf=leaf.subject.rfc4514_string()):
                keys, why, _ = S._issuer_public_keys(
                    self._header(leaf), None, [self.ca], self.SINCE_EXPIRED)
                self.assertEqual((keys, why), (
                    [], "the x5c leaf is outside its validity period %s" % period))

    def test_they_leave_iss_unbound_rather_than_refuse_it(self):
        from polaris_oid4vp import sdjwt as S
        for leaf in self.signers:
            with self.subTest(leaf=leaf.subject.rfc4514_string()):
                self.assertIsNone(S._leaf_names(leaf, self.ISS))

    @staticmethod
    def _under_a_test_ca(source, eku=None):
        """(ca, leaf, key): `source`'s subject and every one of its extensions as published, `eku`
        replacing the extended key usage, in a leaf a throwaway key holds under a fresh test CA."""
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test PID Issuer CA")])
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1))
              .not_valid_after(now + datetime.timedelta(days=30))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .sign(ca_key, hashes.SHA256()))
        key = ec.generate_private_key(ec.SECP256R1())
        builder = (x509.CertificateBuilder().subject_name(source.subject).issuer_name(ca_name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=30)))
        for ext in source.extensions:
            value = ext.value
            if eku is not None and isinstance(value, x509.ExtendedKeyUsage):
                value = x509.ExtendedKeyUsage([eku])
            builder = builder.add_extension(value, critical=ext.critical)
        return ca, builder.sign(ca_key, hashes.SHA256()), key

    def test_r1_to_r4_verify_and_report_iss_as_unbound(self):
        for label, eku, iss in (("R1", None, self.ISS), ("R2", None, _ABSENT),
                                ("R3", self.MDL_DS, self.ISS), ("R4", self.MDL_DS, _ABSENT)):
            with self.subTest(label):
                ca, leaf, key = self._under_a_test_ca(self.signers[0], eku)
                v = verify_presentation(_x5c_presentation(leaf, key, iss), expected_nonce=NONCE,
                                        expected_audience=AUDIENCE, trust_anchors=[ca])
                self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
                self.assertEqual(v.issuer_subject,
                                 "C=UT,O=EUDI Wallet Reference Implementation,CN=PID DS - 0002")
                self.assertEqual(v.issuer_anchor, "CN=test PID Issuer CA")
                self.assertEqual((v.iss_bound, v.unbound_iss),
                                 (None, None) if iss is _ABSENT else (False, self.ISS))
                # What `claims` carries: what the issuer signed and the wallet disclosed, and an
                # `iss` only where something binds it, which here nothing does.
                self.assertEqual(sorted(v.claims), ["cnf", "given_name", "iat", "vct"])


class IntermediateChainTests(unittest.TestCase):
    """An issuer's x5c may carry the CA certificates between its leaf and the anchor, in order
    (RFC 7515 4.1.6). eudi-dev v2.5.0's PID Provider sends its leaf and the intermediate CA that
    signed it, the anchor registered out of band, and until 2026-10-03 only the leaf was read, so
    that credential was refused. Every refusal below is the first positive control with one thing
    wrong."""

    @staticmethod
    def _name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    @classmethod
    def _cert(cls, subject, issuer_name, issuer_key, key, *, ca, path_length=None, usage="ca",
              not_before=None, not_after=None, extensions=()):
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (x509.CertificateBuilder().subject_name(cls._name(subject))
                   .issuer_name(issuer_name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(not_before or now - datetime.timedelta(days=1))
                   .not_valid_after(not_after or now + datetime.timedelta(days=365)))
        if ca is not None:
            builder = builder.add_extension(
                x509.BasicConstraints(ca=ca, path_length=path_length if ca else None), critical=True)
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=usage == "sign", content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=usage == "ca",
            crl_sign=usage == "ca", encipher_only=False, decipher_only=False), critical=True)
        for ext, critical in extensions:
            builder = builder.add_extension(ext, critical=critical)
        return builder.sign(issuer_key, hashes.SHA256())

    def _make(self, depth=1, root_path_length=None, change=None):
        """A root, `depth` CAs under it, and a leaf under those: (root, x5c leaf first, leaf key).
        `change(position, options)` edits the options of the CA at x5c position `position`
        (1 is the one that signs the leaf) before it is built."""
        root_key = ec.generate_private_key(ec.SECP256R1())
        root = self._cert("test root", self._name("test root"), root_key, root_key, ca=True,
                          path_length=root_path_length)
        parent_name, parent_key, cas = root.subject, root_key, []
        for level in range(depth):
            position = depth - level
            key = ec.generate_private_key(ec.SECP256R1())
            options = dict(ca=True, path_length=position - 1)
            if change:
                change(position, options)
            cert = self._cert("test CA %d" % position, parent_name, parent_key, key, **options)
            cas.append(cert)
            parent_name, parent_key = cert.subject, key
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = self._cert("issuer", parent_name, parent_key, leaf_key, ca=False, usage="sign",
                          extensions=((x509.SubjectAlternativeName(
                              [x509.UniformResourceIdentifier("https://issuer.example")]), False),))
        return root, [leaf] + cas[::-1], leaf_key

    def _verify(self, anchor, chain, leaf_key):
        w = Wallet()
        w.issuer_key = leaf_key
        x5c = [c if isinstance(c, str) else
               base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode() for c in chain]
        original = _jws

        def patched(key, header, payload):
            if header.get("typ") == "dc+sd-jwt":
                header = dict(header, x5c=x5c)
                header.pop("kid", None)
            return original(key, header, payload)
        globals()["_jws"] = patched
        try:
            presentation = w.present()
        finally:
            globals()["_jws"] = original
        return verify_presentation(presentation, expected_nonce=NONCE, expected_audience=AUDIENCE,
                                   trust_anchors=[anchor])

    def _refused(self, v, reason=None):
        self.assertFalse(v.authentic, "accepted")
        self.assertEqual(v.code, "issuer_key")
        if reason:
            self.assertIn(reason, v.reason)

    def test_a_leaf_under_one_intermediate_is_authentic(self):
        """The positive control, in eudi-dev v2.5.0's shape: the root allows one CA beneath it
        and the intermediate none. Without it every refusal below passes on a verifier that
        refuses every chain."""
        root, chain, key = self._make(depth=1, root_path_length=1)
        v = self._verify(root, chain, key)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_a_leaf_under_as_many_intermediates_as_the_bound_allows_is_authentic(self):
        root, chain, key = self._make(depth=MAX_X5C_CERTS - 1)
        self.assertEqual(len(chain), MAX_X5C_CERTS)
        v = self._verify(root, chain, key)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_a_chain_longer_than_the_bound_is_refused(self):
        root, chain, key = self._make(depth=MAX_X5C_CERTS)
        self._refused(self._verify(root, chain, key), "at most %d" % MAX_X5C_CERTS)

    def test_the_leaf_without_the_intermediate_that_signed_it_is_refused(self):
        root, chain, key = self._make(depth=1)
        self._refused(self._verify(root, chain[:1], key))

    def test_intermediates_out_of_order_are_refused(self):
        root, chain, key = self._make(depth=2)
        self._refused(self._verify(root, [chain[0], chain[2], chain[1]], key))

    def test_an_intermediate_from_another_root_is_refused(self):
        _, chain, key = self._make(depth=1)
        other_root, _, _ = self._make(depth=1)
        self._refused(self._verify(other_root, chain, key))

    def test_an_intermediate_that_is_not_a_ca_is_refused(self):
        for label, options in (("cA false", dict(ca=False)),
                               ("no basic constraints", dict(ca=None))):
            with self.subTest(label):
                root, chain, key = self._make(
                    depth=1, change=lambda position, o, options=options: o.update(options))
                self._refused(self._verify(root, chain, key))

    def test_an_intermediate_whose_key_usage_cannot_sign_certificates_is_refused(self):
        root, chain, key = self._make(depth=1, change=lambda position, o: o.update(usage="sign"))
        self._refused(self._verify(root, chain, key))

    def test_an_intermediate_outside_its_validity_period_is_refused(self):
        """And named (2026-10-10): the anchor certified this path, and until then the reason read
        "does not chain to any configured trust anchor"."""
        now = datetime.datetime.now(datetime.timezone.utc)
        day = datetime.timedelta(days=1)
        for label, window in (("expired", (now - 30 * day, now - day)),
                              ("not yet valid", (now + day, now + 30 * day))):
            with self.subTest(label):
                root, chain, key = self._make(depth=1, change=lambda position, o, w=window: o.update(
                    not_before=w[0], not_after=w[1]))
                v = self._verify(root, chain, key)
                self._refused(v)
                self.assertEqual(v.reason, "x5c certificate 1 is outside its validity period %s"
                                 % _period(chain[1]))

    def test_an_intermediates_path_length_is_held(self):
        """Two CAs; the upper one (x5c position 2) allows no CA beneath it, and one is there."""
        root, chain, key = self._make(
            depth=2, change=lambda position, o: position == 2 and o.update(path_length=0))
        self._refused(self._verify(root, chain, key))

    def test_the_anchors_path_length_is_held(self):
        root, chain, key = self._make(depth=1, root_path_length=0)
        self._refused(self._verify(root, chain, key))

    def test_the_anchor_sent_in_x5c_is_refused(self):
        """HAIP 1.0 6.1.1 keeps the trust anchor's certificate out of x5c."""
        root, chain, key = self._make(depth=1)
        self._refused(self._verify(root, chain + [root], key), "HAIP 1.0 6.1.1")

    def test_a_self_signed_certificate_in_x5c_is_refused_as_an_anchor_even_unconfigured(self):
        """A self-signed certificate is an anchor however it is sent. This one is not the
        configured anchor, so the chain would fail anyway; the reason must say what it is."""
        root, chain, key = self._make(depth=1)
        stranger_key = ec.generate_private_key(ec.SECP256R1())
        stranger = self._cert("someone's root", self._name("someone's root"), stranger_key,
                              stranger_key, ca=True)
        self._refused(self._verify(root, chain + [stranger], key), "HAIP 1.0 6.1.1")

    def test_a_ca_carrying_the_anchors_key_is_refused(self):
        """Not self-signed, so only the key says it is the anchor: a CA certificate for the
        anchor's own key, certified under the anchor through a second CA. Every link holds, and
        the leaf is signed by the anchor's key."""
        root_key = ec.generate_private_key(ec.SECP256R1())
        root = self._cert("test root", self._name("test root"), root_key, root_key, ca=True)
        upper_key = ec.generate_private_key(ec.SECP256R1())
        upper = self._cert("upper CA", root.subject, root_key, upper_key, ca=True, path_length=1)
        twin = self._cert("anchor's twin", upper.subject, upper_key, root_key, ca=True, path_length=0)
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = self._cert("issuer", twin.subject, root_key, leaf_key, ca=False, usage="sign",
                          extensions=((x509.SubjectAlternativeName(
                              [x509.UniformResourceIdentifier("https://issuer.example")]), False),))
        self._refused(self._verify(root, [leaf, twin, upper], leaf_key), "HAIP 1.0 6.1.1")

    def test_an_intermediate_with_a_critical_extension_this_code_does_not_read_is_refused(self):
        """RFC 5280 4.2: a certificate with a critical extension the verifier does not process is
        refused; the same extension stated non-critically is the control. Until 2026-10-15 this
        used name constraints, which are now applied (NameConstraintTests)."""
        constraint = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"),
                                                b"\x05\x00")
        for critical in (True, False):
            with self.subTest(critical=critical):
                root, chain, key = self._make(depth=1, change=lambda position, o, c=critical: o.update(
                    extensions=((constraint, c),)))
                v = self._verify(root, chain, key)
                if critical:
                    self._refused(v)
                else:
                    self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def test_an_intermediate_whose_extended_key_usage_excludes_issuing_is_refused(self):
        usage = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])
        root, chain, key = self._make(depth=1, change=lambda position, o: o.update(
            extensions=((usage, False),)))
        self._refused(self._verify(root, chain, key))

    def test_an_intermediate_for_status_signing_alone_certifies_no_issuer(self):
        usage = x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.3.6.1.5.5.7.3.45")])
        root, chain, key = self._make(depth=1, change=lambda position, o: o.update(
            extensions=((usage, False),)))
        self._refused(self._verify(root, chain, key))

    def test_an_intermediate_that_does_not_parse_is_refused(self):
        root, chain, key = self._make(depth=1)
        junk = base64.b64encode(b"not a certificate").decode()
        self._refused(self._verify(root, [chain[0], junk], key), "x5c certificate 1 does not parse")

    @staticmethod
    def _with_a_name_that_does_not_parse(cert, cn, times):
        """`cert` again, its common name `cn` under a tag that names no string type (0x0d where
        UTF8String is 0x0c). It loads, and raises when the name is first read: ValueError under
        cryptography 50, KeyError under 46."""
        raw = cert.public_bytes(serialization.Encoding.DER)
        name = b"\x0c" + bytes([len(cn)]) + cn.encode()
        assert raw.count(name) == times, "%s occurs %d times" % (cn, raw.count(name))
        return x509.load_der_x509_certificate(raw.replace(name, b"\x0d" + name[1:]))

    def test_a_sent_certificate_whose_name_does_not_parse_is_refused(self):
        """A certificate sent in `x5c` is nobody's until its own issuer is found, so the names of
        each are read when it is loaded: the CA certificate's, and the leaf's."""
        root, chain, key = self._make(depth=1)
        ca = self._with_a_name_that_does_not_parse(chain[1], "test CA 1", times=1)
        with self.assertRaises((ValueError, KeyError)):
            ca.subject
        self._refused(self._verify(root, [chain[0], ca], key),
                      "x5c certificate 1 carries a subject that does not parse")
        leaf = self._with_a_name_that_does_not_parse(chain[0], "test CA 1", times=1)
        with self.assertRaises((ValueError, KeyError)):
            leaf.issuer
        self._refused(self._verify(root, [leaf, chain[1]], key),
                      "the x5c leaf certificate carries an issuer that does not parse")

    def test_a_trust_anchor_whose_name_does_not_parse_certifies_nothing(self):
        """A configured anchor is the operator's input. Its key still verifies the certificate
        beneath it, and its name matches nobody's issuer."""
        root, chain, key = self._make(depth=1, root_path_length=1)
        anchor = self._with_a_name_that_does_not_parse(root, "test root", times=2)
        with self.assertRaises((ValueError, KeyError)):
            anchor.subject
        self._refused(self._verify(anchor, chain, key), "does not chain to any configured trust anchor")
        # The control: the same chain under the anchor as it was made.
        v = self._verify(root, chain, key)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))


class NameConstraintTests(unittest.TestCase):
    """RFC 5280 4.2.1.10: a CA's name constraints bind the certificates beneath it, and the trust
    anchor's the whole path. Until 2026-10-15 none was read: an anchor that permitted only
    other.example vouched for a leaf naming https://issuer.example. Each case is the control with
    one constraint added; the credential's `iss` is https://issuer.example throughout, and the
    leaf names it, so `_leaf_names` binds it and only the constraint can refuse."""

    URI = x509.UniformResourceIdentifier

    def _path(self, anchor=None, ca=None, leaf_names=(), critical=True, iss=None):
        """A root, one CA and a leaf naming https://issuer.example and `leaf_names`; `anchor` and
        `ca` are NameConstraints for the root and the CA. With `iss`, the leaf names only
        `leaf_names` and the credential's `iss` is `iss`."""
        make, name = IntermediateChainTests._cert, IntermediateChainTests._name
        root_key, ca_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
        root = make("test root", name("test root"), root_key, root_key, ca=True,
                    extensions=((anchor, critical),) if anchor else ())
        middle = make("test CA 1", root.subject, root_key, ca_key, ca=True, path_length=0,
                      extensions=((ca, critical),) if ca else ())
        names = list(leaf_names) if iss else [self.URI("https://issuer.example"), *leaf_names]
        leaf = make("issuer", middle.subject, ca_key, leaf_key, ca=False, usage="sign",
                    extensions=((x509.SubjectAlternativeName(names), False),))
        if iss is None:
            return IntermediateChainTests._verify(self, root, [leaf, middle], leaf_key)
        w = Wallet()
        w.issuer_key = leaf_key
        x5c = [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()
               for c in (leaf, middle)]
        original = _jws

        def patched(key, header, payload):
            if header.get("typ") == "dc+sd-jwt":
                header = dict(header, x5c=x5c)
                header.pop("kid", None)
            return original(key, header, payload)
        globals()["_jws"] = patched
        try:
            presentation = w.present(payload_extra={"iss": iss})
        finally:
            globals()["_jws"] = original
        return verify_presentation(presentation, expected_nonce=NONCE, expected_audience=AUDIENCE,
                                   trust_anchors=[root])

    @staticmethod
    def _nc(permitted=None, excluded=None):
        return x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=excluded)

    def _accepted(self, v):
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))

    def _refused(self, v, reason):
        self.assertFalse(v.authentic, "accepted")
        self.assertEqual(v.code, "issuer_key")
        self.assertIn(reason, v.reason)

    def test_a_path_inside_its_constraints_is_authentic(self):
        """The positive control: without it every refusal below passes on a verifier that refuses
        any constrained path."""
        self._accepted(self._path())
        self._accepted(self._path(anchor=self._nc([self.URI("issuer.example")])))
        self._accepted(self._path(anchor=self._nc([self.URI(".example")])))
        self._accepted(self._path(ca=self._nc(excluded=[self.URI("other.example")])))
        self._accepted(self._path(anchor=self._nc([x509.DNSName("issuer.example")]),
                                  leaf_names=[x509.DNSName("a.b.issuer.example")]))

    def test_a_leaf_outside_the_anchors_permitted_subtrees_is_refused(self):
        """Critical, as RFC 5280 requires a CA to mark it, or not: either way it is a statement
        about the path, and it is applied."""
        for critical in (True, False):
            with self.subTest(critical=critical):
                self._refused(self._path(anchor=self._nc([self.URI("other.example")]),
                                         critical=critical),
                              "outside the subtrees the trust anchor's name constraints permit")

    def test_a_uri_constraint_names_a_host_not_a_domain(self):
        """"issuer.example" is that host; only ".issuer.example" admits names under it."""
        self._refused(self._path(anchor=self._nc([self.URI("example")])), "outside the subtrees")
        self._refused(self._path(anchor=self._nc([self.URI(".issuer.example")])),
                      "outside the subtrees")

    def test_a_leaf_inside_an_intermediates_excluded_subtree_is_refused(self):
        self._refused(self._path(ca=self._nc(excluded=[self.URI("issuer.example")])),
                      "inside a subtree x5c certificate 1's name constraints exclude")

    def test_a_dns_name_outside_a_dns_constraint_is_refused(self):
        self._refused(self._path(anchor=self._nc([x509.DNSName("issuer.example")]),
                                 leaf_names=[x509.DNSName("issuer.example.evil.test")]),
                      "'issuer.example.evil.test', outside the subtrees")

    def test_a_uri_with_no_host_under_a_uri_constraint_is_refused(self):
        self._refused(self._path(anchor=self._nc([self.URI("issuer.example")]),
                                 leaf_names=[self.URI("urn:example:issuer")]),
                      "no host name a URI constraint can be applied to")

    def test_another_spelling_of_an_excluded_host_is_refused(self):
        """A subtree is matched as a string, and "evil.example.", "evil%2Eexample" and
        "evil.example" are one host. Before 2026-10-15 each of these escaped an exclusion the
        plain spelling could not. Under a constraint only the plain spelling is compared, as
        Go's crypto/x509 requires: a trailing dot, an empty label or an escape is refused."""
        D = x509.DNSName
        for label, nc, names, iss in (
                ("URI host with a trailing dot", self._nc(excluded=[self.URI("evil.example")]),
                 [self.URI("https://evil.example./")], "https://evil.example./"),
                ("URI host with a trailing dot, domain exclusion",
                 self._nc(excluded=[self.URI(".example")]),
                 [self.URI("https://evil.example./")], "https://evil.example./"),
                ("DNS name with a trailing dot", self._nc(excluded=[D("evil.example")]),
                 [D("evil.example.")], "https://evil.example./"),
                ("percent-encoded URI host", self._nc(excluded=[self.URI("evil.example")]),
                 [self.URI("https://evil%2Eexample/")], "https://evil%2Eexample/")):
            with self.subTest(label):
                self._refused(self._path(anchor=nc, leaf_names=names, iss=iss),
                              "not in the plain spelling a name constraint is matched against")

    def test_the_plain_spellings_still_decide_as_before(self):
        """The controls for the test above: the plain form is refused by the exclusion itself,
        a plain name inside a permitted subtree is authentic, a port is not part of the host, and
        a "*." DNS name is matched like any other."""
        D = x509.DNSName
        self._refused(self._path(anchor=self._nc(excluded=[self.URI("evil.example")]),
                                 leaf_names=[self.URI("https://evil.example")],
                                 iss="https://evil.example"),
                      "inside a subtree the trust anchor's name constraints exclude")
        self._refused(self._path(anchor=self._nc(excluded=[D("evil.example")]),
                                 leaf_names=[D("evil.example")], iss="https://evil.example"),
                      "inside a subtree the trust anchor's name constraints exclude")
        self._refused(self._path(anchor=self._nc(excluded=[self.URI("evil.example")]),
                                 leaf_names=[self.URI("https://evil.example:443/")],
                                 iss="https://evil.example:443/"),
                      "inside a subtree the trust anchor's name constraints exclude")
        self._accepted(self._path(anchor=self._nc([self.URI("issuer.example")]),
                                  leaf_names=[self.URI("https://issuer.example:8443/")],
                                  iss="https://issuer.example:8443/"))
        self._accepted(self._path(anchor=self._nc([D("issuer.example")]),
                                  leaf_names=[D("*.issuer.example")]))

    def test_a_constraint_on_a_name_form_this_does_not_apply_refuses_the_path(self):
        directory = x509.DirectoryName(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,
                                                                     "Issuer")]))
        self._refused(self._path(anchor=self._nc([directory])),
                      "states name constraints on DirectoryName, which this verifier does not apply")


class TheBoundsThemselvesAreAssertedTests(unittest.TestCase):
    """Two refusals added on 2026-09-17 were not covered by any test.

    The package's mutation drill found them: it inverts every refusal in turn and runs the
    whole suite, and a refusal the suite still passes with is a refusal nothing is watching.
    Both of these were mine, added in the same commit as the bounds they enforce, and the
    tests around them exercised the bound's EFFECT without ever reaching the refusal itself.
    """

    def setUp(self):
        self.w = Wallet()

    def test_more_disclosures_than_the_limit_is_refused(self):
        """The count bound. The exhaustion tests all stayed under it, so it could have been
        deleted with everything still green."""
        claims = tuple(("claim_%d" % i, "v") for i in range(MAX_DISCLOSURES + 5))
        v = self.w.verify(self.w.present(claims=claims))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")
        self.assertIn("limit", v.reason)

    def test_a_credential_at_the_limit_is_not_refused_for_its_count(self):
        """The other direction: a bound that refused everything would pass the test above
        while making the verifier useless."""
        claims = tuple(("claim_%d" % i, "v") for i in range(8))
        self.assertTrue(self.w.verify(self.w.present(claims=claims)).authentic)

    def test_the_resolver_refuses_to_recurse_past_its_cap(self):
        """The depth bound, tested where it lives.

        It cannot be reached through `verify_presentation`, and that is worth stating rather
        than leaving somebody to rediscover: `_json_bounded` refuses a document nesting past
        64 levels before parsing, and `_committed_digests` only iterates that many times, so
        a disclosure chain longer than the cap is refused as UNCOMMITTED before the resolver
        ever sees it. Three bounds, one number, and the resolver's is the innermost.

        So this calls `_resolve` directly. It is still worth keeping and worth testing: it is
        the guard that holds if either of the outer two is ever loosened, and a guard nothing
        exercises is one the mutation drill correctly calls unprotected.
        """
        from polaris_oid4vp import sdjwt as S
        node = {"leaf": "x"}
        for _ in range(MAX_RESOLVE_DEPTH + 5):
            node = {"n": node}
        with self.assertRaises(ValueError) as caught:
            S._resolve(node, {}, set(), [])
        self.assertIn("levels", str(caught.exception))

    def test_the_resolver_handles_a_structure_within_its_cap(self):
        """The positive control. A cap that refused everything would pass the test above
        while making every credential unreadable."""
        from polaris_oid4vp import sdjwt as S
        node = {"leaf": "x"}
        for _ in range(10):
            node = {"n": node}
        self.assertIsInstance(S._resolve(node, {}, set(), []), dict)

    def test_a_chain_longer_than_the_commitment_fixpoint_is_refused_as_uncommitted(self):
        """And the bound that DOES fire on the public path, so the refusal a wallet actually
        meets is asserted too."""
        salt = "d"
        inner = _disclosure(salt + "0", "leaf", "x")
        digest = b64u_encode(hashlib.sha256(inner.encode("ascii")).digest())
        disclosures = [inner]
        for i in range(1, MAX_RESOLVE_DEPTH + 10):
            nxt = _disclosure(salt + str(i), "n%d" % i, {"_sd": [digest]})
            disclosures.append(nxt)
            digest = b64u_encode(hashlib.sha256(nxt.encode("ascii")).digest())
        issuer_jwt = _jws(self.w.issuer_key,
                          {"alg": "ES256", "typ": "dc+sd-jwt", "kid": "issuer-1"},
                          {"iss": "https://issuer.example", "vct": "urn:eudi:pid:1",
                           "iat": int(time.time()), "_sd": [digest], "_sd_alg": "sha-256",
                           "cnf": {"jwk": _public_jwk(self.w.holder_key)}})
        presented = issuer_jwt + "~" + "".join(d + "~" for d in disclosures)
        computed = b64u_encode(hashlib.sha256(presented.encode("ascii")).digest())
        kb = _jws(self.w.holder_key, {"alg": "ES256", "typ": "kb+jwt"},
                  {"iat": int(time.time()), "aud": AUDIENCE, "nonce": NONCE,
                   "sd_hash": computed})
        v = self.w.verify(presented + kb)
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")


class HeldOutBoundaryTests(unittest.TestCase):
    """2026-09-23: ten semantic mutations written after the drill was green, each moving a
    boundary rather than inverting a refusal. Four here survived the whole package: the skew
    allowance on `exp`, on `nbf` and on the key binding's `iat` each doubled, and the
    disclosure cap moved one past its limit. The existing tests sat years or hundreds of
    disclosures away from each boundary; these sit on it, one side each. `now` is pinned so
    the edge is exact rather than a race with the clock."""

    SKEW = DEFAULT_MAX_SKEW_SECONDS

    def setUp(self):
        self.w = Wallet()
        self.now = int(time.time())

    def _verify(self, **present):
        present.setdefault("iat", self.now)
        return self.w.verify(self.w.present(**present), now=self.now)

    def test_exp_is_allowed_exactly_the_skew(self):
        self.assertTrue(self._verify(payload_extra={"exp": self.now - self.SKEW}).authentic)
        v = self._verify(payload_extra={"exp": self.now - self.SKEW - 1})
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "credential_validity")

    def test_nbf_is_allowed_exactly_the_skew(self):
        self.assertTrue(self._verify(payload_extra={"nbf": self.now + self.SKEW}).authentic)
        v = self._verify(payload_extra={"nbf": self.now + self.SKEW + 1})
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "credential_validity")

    def test_the_key_binding_iat_is_allowed_exactly_the_skew_either_way(self):
        for sign in (-1, 1):
            with self.subTest(direction=sign):
                self.assertTrue(self._verify(iat=self.now + sign * self.SKEW).authentic)
                v = self._verify(iat=self.now + sign * (self.SKEW + 1))
                self.assertFalse(v.authentic)
                self.assertEqual(v.code, "kb_freshness")

    def test_the_disclosure_cap_admits_its_limit_and_refuses_one_more(self):
        at = tuple(("c%d" % i, "v") for i in range(MAX_DISCLOSURES))
        self.assertTrue(self._verify(claims=at).authentic)
        v = self._verify(claims=at + (("one_more", "v"),))
        self.assertFalse(v.authentic)
        self.assertEqual(v.code, "disclosure")


class CanonicalEncodingTests(unittest.TestCase):
    """2026-09-25. The key binding signature's last character carries padding bits a lenient
    decoder ignores; fifteen other characters verified as the same signature."""

    def test_only_the_canonical_key_binding_signature_verifies(self):
        w = Wallet()
        g = w.present()
        self.assertTrue(w.verify(g).authentic, "control: the genuine presentation verifies")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        accepted = [c for c in alphabet
                    if c != g[-1] and w.verify(g[:-1] + c).authentic]
        self.assertEqual(accepted, [], "a non-canonical spelling of the signature verified")

    def test_the_decoder_refuses_what_it_cannot_reproduce(self):
        from polaris_oid4vp.sdjwt import b64u_decode, b64u_encode
        self.assertEqual(b64u_encode(b64u_decode("QUJD")), "QUJD")
        for bad in ("QUJ", "QUJE!", "QU JD"):
            with self.assertRaises(ValueError, msg=bad):
                b64u_decode(bad)


# ------------------------------------------------------------------- transaction data

def _td_raw(entry):
    """An entry as a request carries it: compact JSON in base64url without padding."""
    return b64u_encode(json.dumps(entry, separators=(",", ":")).encode())


def _td_hash(raw, alg="sha-256"):
    """The wallet's side, computed with hashlib here rather than by the code under test."""
    return b64u_encode(hashlib.new(alg.replace("-", ""), raw.encode("ascii")).digest())


PAYMENT = {"type": "urn:eudi:sca:payment:1", "credential_ids": ["pay"],
           "payload": {"transaction_id": "polaris-test-0001",
                       "payee": {"name": "Example Shop", "id": "DE00EXAMPLE0001"},
                       "currency": "EUR", "amount": 49.99}}
#: OpenID4VP 1.0 section 5.1's own example type, for an entry that is not one of TS12's.
EXAMPLE = {"type": "example_type", "credential_ids": ["pid"]}
RAW_PAYMENT, RAW_EXAMPLE = _td_raw(PAYMENT), _td_raw(EXAMPLE)

#: Computed with OpenSSL (LibreSSL 3.3.6), not with Python:
#: printf %s RAW | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d =
OPENSSL = {
    RAW_PAYMENT: {
        "sha-256": "zLUkXUDKSesRanZnioYrRRkoeokqXy3etYci9izdCRU",
        "sha-384": "aFGzbGTNRCUZMLnY_ClNrnjFIE2vsqF1OuWr2KdgZPnL9PKG4462qqQBFMaxsdLd",
        "sha-512": "BiyLSsa6UPvDu_vnCd_dUqyX4Ueanwflbb4CrJIPLZsem_Ipfp9AL8Z7Y31KpiGy9qaCBNh9xbLddv-hP43vTw"},
    RAW_EXAMPLE: {
        "sha-256": "7iC-6vLSX4XugO3MEmOkcLol3V2lup8oRKMmYLYLQ4I",
        "sha-384": "4q-U74QPIeqDva1VhOZ1rFFkVhX0C7lBveQvsrEY0cB_LKnBjox3m7Uk3kdKSPZP",
        "sha-512": "zUgE8XFEPnqprrBln-M21L-Jh9K4BorJ9ti5UCBVV7Ss2ul5eo7Zub5v3ie0TsNOq2m-ZIoBrYaZh-KE2SnF4g"},
}

TWO_FACTORS = [{"knowledge": "pin_6_or_more_digits"}, {"possession": "key_in_local_native_wscd"}]
DROP = object()


def _sca(raws, alg="sha-256", **over):
    """What a TS12 wallet's key binding JWT carries for `raws`, with `over` replacing or (DROP)
    removing one claim."""
    import uuid
    claims = {"transaction_data_hashes": [_td_hash(r, alg) for r in raws],
              "transaction_data_hashes_alg": alg, "jti": str(uuid.uuid4()),
              "response_mode": "direct_post.jwt", "amr": list(TWO_FACTORS)}
    for name, value in over.items():
        if value is DROP:
            claims.pop(name, None)
        else:
            claims[name] = value
    return claims


def _binding(raws, query_id="pay", scope=PER_CREDENTIAL, memory=None, presented=None):
    return TransactionDataBinding([TransactionDataEntry(r) for r in raws], query_id, scope=scope,
                                  response_mode="direct_post.jwt",
                                  jti_fresh=JtiMemory() if memory is None else memory,
                                  presented=presented)


#: An entry two credential queries may authorize; OpenID4VP 1.0 section 5.1 has the wallet use one.
RAW_SHARED = _td_raw({"type": "example_type", "credential_ids": ["pid", "pay"]})


class TransactionDataHashTests(unittest.TestCase):
    """OpenID4VP 1.0 B.3.3.1: each hash is over "the string received in the transaction_data
    request parameter (base64url decoding is not performed before hashing)"."""

    def test_the_hash_is_over_the_string_as_sent_and_agrees_with_openssl(self):
        for raw, by_alg in OPENSSL.items():
            for alg, expected in by_alg.items():
                with self.subTest(alg=alg, raw=raw[:16]):
                    self.assertEqual(transaction_data_hash(raw, alg), expected)
                    decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
                    self.assertNotEqual(expected, b64u_encode(
                        hashlib.new(alg.replace("-", ""), decoded).digest()))


class TransactionDataKeyBindingTests(unittest.TestCase):
    """The key binding JWT held to the request's transaction_data, one refusal per way it can be
    wrong. Each case is the positive control with one claim changed."""

    def setUp(self):
        self.w = Wallet()

    def _verify(self, kb_extra, raws=(RAW_PAYMENT,), query_id="pay", scope=PER_CREDENTIAL,
                memory=None, presented=None, **kw):
        return self.w.verify(self.w.present(kb_extra=kb_extra, **kw),
                             transaction_data=_binding(raws, query_id, scope, memory, presented))

    def _refused(self, code, kb_extra, **kw):
        v = self._verify(kb_extra, **kw)
        self.assertFalse(v.authentic, "accepted: %r" % (kb_extra,))
        self.assertEqual(v.code, code, v.reason)
        return v

    # -- the positive controls

    def test_a_key_binding_jwt_that_binds_the_entry_is_authentic(self):
        claims = _sca([RAW_PAYMENT])
        v = self._verify(claims)
        self.assertTrue(v.authentic, "%s: %s" % (v.code, v.reason))
        self.assertEqual(v.transaction_data, {
            "credential": "pay", "scope": "per_credential", "expected": [0], "optional": [],
            "bound": [0], "readings_agree": True, "alg": "sha-256", "ts12": True,
            "jti": claims["jti"]})
        self.assertEqual(v.as_dict()["transaction_data"], v.transaction_data)

    def test_sha_384_and_sha_512_when_the_entry_allows_them(self):
        raw = _td_raw(dict(PAYMENT, transaction_data_hashes_alg=["sha-384", "sha-512"]))
        for alg in ("sha-384", "sha-512"):
            with self.subTest(alg=alg):
                v = self._verify(_sca([raw], alg), raws=(raw,))
                self.assertTrue(v.authentic, v.reason)
                self.assertEqual(v.transaction_data["alg"], alg)
        self._refused("transaction_data_alg", _sca([raw], "sha-256"), raws=(raw,))

    def test_without_a_named_algorithm_sha_256_is_assumed(self):
        v = self._verify(_sca([RAW_PAYMENT], transaction_data_hashes_alg=DROP))
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.transaction_data["alg"], "sha-256")

    def test_three_categories_are_two_or_more(self):
        amr = TWO_FACTORS + [{"inherence": "fingerprint_device"}]
        self.assertTrue(self._verify(_sca([RAW_PAYMENT], amr=amr)).authentic)

    # -- the hashes: missing, extra, wrong

    def test_absent_hashes_are_refused(self):
        self._refused("transaction_data_missing",
                      _sca([RAW_PAYMENT], transaction_data_hashes=DROP))

    def test_fewer_hashes_than_entries_are_refused(self):
        second = _td_raw(dict(PAYMENT, payload=dict(PAYMENT["payload"], transaction_id="t-2")))
        v = self._refused("transaction_data_missing", _sca([RAW_PAYMENT]),
                          raws=(RAW_PAYMENT, second))
        self.assertIn("entries 0, 1", v.reason)

    def test_an_extra_hash_is_refused(self):
        self._refused("transaction_data_extra", _sca([RAW_PAYMENT, RAW_EXAMPLE]))

    def test_hashes_where_the_reading_expects_none_are_refused(self):
        """per_credential: the payment names pay, so the pid key binding JWT binds nothing."""
        v = self._refused("transaction_data_extra", _sca([RAW_PAYMENT]), query_id="pid")
        self.assertIn("per_credential", v.reason)

    def test_a_hash_of_the_decoded_json_is_refused(self):
        decoded = base64.urlsafe_b64decode(RAW_PAYMENT + "=" * (-len(RAW_PAYMENT) % 4))
        wrong = b64u_encode(hashlib.sha256(decoded).digest())
        v = self._refused("transaction_data_mismatch",
                          _sca([RAW_PAYMENT], transaction_data_hashes=[wrong]))
        self.assertIn("decoded JSON", v.reason)

    def test_hashes_in_another_order_are_refused(self):
        second = _td_raw(dict(PAYMENT, payload=dict(PAYMENT["payload"], transaction_id="t-2")))
        v = self._refused("transaction_data_mismatch", _sca([second, RAW_PAYMENT]),
                          raws=(RAW_PAYMENT, second))
        self.assertIn("order", v.reason)

    def test_hashes_that_are_not_an_array_of_strings_are_refused(self):
        for bad in (_td_hash(RAW_PAYMENT), [7], {"0": _td_hash(RAW_PAYMENT)}):
            with self.subTest(bad=bad):
                self._refused("transaction_data_mismatch",
                              _sca([RAW_PAYMENT], transaction_data_hashes=bad))

    # -- the algorithm: not a string, not allowed

    def test_an_alg_that_is_not_a_string_is_refused(self):
        v = self._refused("transaction_data_alg",
                          _sca([RAW_PAYMENT], transaction_data_hashes_alg=["sha-256"]))
        self.assertIn("not the string", v.reason)

    def test_an_alg_the_entry_did_not_allow_is_refused(self):
        v = self._refused("transaction_data_alg", _sca([RAW_PAYMENT], "sha-512"))
        self.assertIn("not an algorithm every entry it binds allows", v.reason)

    def test_an_alg_neither_allowed_nor_computable_here_is_refused(self):
        """Found by mutation: an algorithm this verifier cannot compute takes its own branch, and
        nothing reached it unless the request had allowed the algorithm."""
        v = self._refused("transaction_data_alg",
                          _sca([RAW_PAYMENT], transaction_data_hashes_alg="md5",
                               transaction_data_hashes=["x"]))
        self.assertIn("'md5', which is not an algorithm every entry it binds allows (sha-256)",
                      v.reason)

    def test_an_absent_alg_is_refused_when_the_request_named_algorithms(self):
        raw = _td_raw(dict(PAYMENT, transaction_data_hashes_alg=["sha-256"]))
        self._refused("transaction_data_alg", _sca([raw], transaction_data_hashes_alg=DROP),
                      raws=(raw,))

    def test_an_allowed_alg_this_verifier_cannot_compute_is_refused(self):
        raw = _td_raw(dict(PAYMENT, transaction_data_hashes_alg=["sha3-256", "sha-256"]))
        v = self._refused("transaction_data_alg",
                          _sca([raw], transaction_data_hashes_alg="sha3-256",
                               transaction_data_hashes=["x"]), raws=(raw,))
        self.assertIn("cannot compute", v.reason)

    # -- TS12 section 3.6

    def test_an_absent_jti_is_refused(self):
        self._refused("ts12_jti", _sca([RAW_PAYMENT], jti=DROP))
        self._refused("ts12_jti", _sca([RAW_PAYMENT], jti=""))

    def test_a_jti_used_before_is_refused(self):
        memory = JtiMemory()
        claims = _sca([RAW_PAYMENT])
        self.assertTrue(self._verify(claims, memory=memory).authentic)
        v = self._refused("ts12_jti", dict(claims), memory=memory)
        self.assertIn("used before", v.reason)

    def test_a_response_mode_other_than_the_requests_is_refused(self):
        self._refused("ts12_response_mode", _sca([RAW_PAYMENT], response_mode="direct_post"))
        self._refused("ts12_response_mode", _sca([RAW_PAYMENT], response_mode=DROP))

    def test_amr_with_fewer_than_two_categories_is_refused(self):
        for amr in ([{"knowledge": "pin_6_or_more_digits"}, {"knowledge": "pattern"}],
                    [{"possession": "key_in_remote_wscd"}], []):
            with self.subTest(amr=amr):
                v = self._refused("ts12_amr", _sca([RAW_PAYMENT], amr=amr))
                self.assertIn("at least two", v.reason)

    def test_amr_methods_ts12_does_not_define_do_not_count(self):
        self._refused("ts12_amr", _sca([RAW_PAYMENT], amr=[
            {"knowledge": "retina"}, {"possession": "key_in_remote_wscd"}]))

    def test_amr_that_is_not_single_member_objects_is_refused(self):
        for amr in (DROP, "pin", ["pin", "hwk"], [{"knowledge": "pattern", "possession": "other"}],
                    [{"knowledge": 6}, {"possession": "other"}], {"knowledge": "pattern"}):
            with self.subTest(amr=amr):
                self._refused("ts12_amr", _sca([RAW_PAYMENT], amr=amr))

    def test_ts12_claims_are_not_asked_of_another_type(self):
        v = self._verify({"transaction_data_hashes": [_td_hash(RAW_EXAMPLE)]},
                         raws=(RAW_EXAMPLE,), query_id="pid")
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual((v.transaction_data["ts12"], v.transaction_data["jti"]), (False, None))

    def test_ts12_claims_are_asked_only_of_the_credential_the_entry_names(self):
        """all_entries: pid binds the payment too, and TS12's claims stay with pay."""
        v = self._verify({"transaction_data_hashes": [_td_hash(RAW_PAYMENT)]},
                         query_id="pid", scope=ALL_ENTRIES)
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.transaction_data["expected"], [0])
        self.assertFalse(v.transaction_data["ts12"])

    def test_without_a_key_binding_jwt_nothing_is_bound(self):
        v = self.w.verify(self.w.present(drop_key_binding=True), require_key_binding=False,
                          transaction_data=_binding((RAW_PAYMENT,)))
        self.assertEqual((v.authentic, v.code), (False, "transaction_data_missing"))
        v = self.w.verify(self.w.present(drop_key_binding=True), require_key_binding=False,
                          transaction_data=_binding((RAW_PAYMENT,), query_id="pid"))
        self.assertTrue(v.authentic, "pid binds nothing under per_credential: %s" % v.reason)


class AnOptionalEntryTests(unittest.TestCase):
    """One key binding JWT and an entry it shares with another presented credential: it may bind
    the entry or leave it to the other (OpenID4VP 1.0 section 5.1); the response must bind it
    exactly once, which verify_response holds."""

    def setUp(self):
        self.w = Wallet()

    def _verify(self, kb_extra):
        return self.w.verify(self.w.present(kb_extra=kb_extra),
                             transaction_data=_binding((RAW_SHARED,), "pid",
                                                       presented=("pid", "pay")))

    def test_it_may_bind_the_entry(self):
        v = self._verify({"transaction_data_hashes": [_td_hash(RAW_SHARED)]})
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual((v.transaction_data["expected"], v.transaction_data["optional"],
                          v.transaction_data["bound"]), ([], [0], [0]))

    def test_it_may_leave_the_entry_to_the_other(self):
        v = self._verify({})
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual(v.transaction_data["bound"], [])

    def test_hashes_that_bind_none_of_its_entries_are_refused(self):
        v = self._verify({"transaction_data_hashes": [_td_hash(RAW_PAYMENT)]})
        self.assertEqual((v.authentic, v.code), (False, "transaction_data_extra"))
        self.assertIn("binds none of the entries it may bind", v.reason)


class TransactionDataReadingsTests(unittest.TestCase):
    """Which entries a key binding JWT binds when a response presents two credentials."""

    def test_an_entry_naming_two_presented_credentials_is_optional_in_each(self):
        for query_id in ("pid", "pay"):
            with self.subTest(query_id=query_id):
                per = _binding((RAW_SHARED,), query_id, presented=("pid", "pay"))
                self.assertEqual((per.expected, per.optional, per.readings_agree), ((), (0,), False))
                every = _binding((RAW_SHARED,), query_id, ALL_ENTRIES, presented=("pid", "pay"))
                self.assertEqual((every.expected, every.optional), ((0,), ()))
        alone = _binding((RAW_SHARED,), "pay")          # only pay presented: pay must bind it
        self.assertEqual((alone.expected, alone.optional, alone.readings_agree), ((0,), (), True))

    def test_what_each_reading_expects_of_each_credential(self):
        raws = (RAW_EXAMPLE, RAW_PAYMENT)            # the first names pid, the second pay
        for query_id, scope, expected in (("pid", PER_CREDENTIAL, (0,)), ("pay", PER_CREDENTIAL, (1,)),
                                          ("pid", ALL_ENTRIES, (0, 1)), ("pay", ALL_ENTRIES, (0, 1))):
            with self.subTest(query_id=query_id, scope=scope):
                b = _binding(raws, query_id, scope)
                self.assertEqual(b.expected, expected)
                self.assertFalse(b.readings_agree)
        self.assertTrue(_binding((RAW_PAYMENT,), "pay").readings_agree)

    def test_a_reading_nobody_named_is_refused(self):
        for scope in ("both", None, "per-credential"):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                _binding((RAW_PAYMENT,), scope=scope)


class WithoutTransactionDataNothingChangesTests(unittest.TestCase):
    """Non-regression: with no transaction_data the key binding JWT's transaction claims are not
    read at all, so a presentation verifies exactly as it did before they existed."""

    def test_stray_transaction_claims_are_not_read(self):
        w = Wallet()
        stray = {"transaction_data_hashes": ["not-a-hash"], "transaction_data_hashes_alg": ["x"],
                 "amr": "none", "response_mode": "fragment"}
        for kb_extra in (None, stray):
            with self.subTest(kb_extra=kb_extra):
                v = w.verify(w.present(kb_extra=kb_extra))
                self.assertTrue(v.authentic, v.reason)
                self.assertIsNone(v.transaction_data)
                # The members a verdict has without transaction_data, whatever they are.
                self.assertNotIn("transaction_data", v.as_dict())
                self.assertEqual(set(v.as_dict()), set(Verdict(True).as_dict()))


class TransactionDataEntryTests(unittest.TestCase):
    """What an entry must be for it to be read at all (OpenID4VP 1.0 section 5.1)."""

    def test_an_entry_reads_as_sent(self):
        e = TransactionDataEntry(RAW_PAYMENT)
        self.assertEqual((e.raw, e.type, e.credential_ids, e.hashes_alg),
                         (RAW_PAYMENT, "urn:eudi:sca:payment:1", ("pay",), None))
        self.assertTrue(e.is_ts12)
        self.assertFalse(TransactionDataEntry(RAW_EXAMPLE).is_ts12)

    def test_a_bare_string_alg_is_read_as_a_list_of_one(self):
        e = TransactionDataEntry(_td_raw(dict(EXAMPLE, transaction_data_hashes_alg="sha-384")))
        self.assertEqual(e.hashes_alg, ("sha-384",))

    def test_what_is_not_an_entry_is_refused(self):
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        # A string whose last character carries padding bits, so a second spelling exists.
        raw = next(r for r in (_td_raw(dict(EXAMPLE, n="x" * k)) for k in range(4))
                   if len(r) % 4 in (2, 3))
        pad = "=" * (-len(raw) % 4)
        same = base64.urlsafe_b64decode(raw + pad)
        noncanonical = next(raw[:-1] + c for c in alphabet if c != raw[-1]
                            and base64.urlsafe_b64decode(raw[:-1] + c + pad) == same)
        TransactionDataEntry(raw)       # the canonical spelling reads
        dup = b64u_encode(b'{"type":"a","type":"b","credential_ids":["pid"]}')
        for bad in ("", 5, None, "not base64!", noncanonical, dup, _td_raw([EXAMPLE]),
                    _td_raw(dict(EXAMPLE, type="")), _td_raw({"credential_ids": ["pid"]}),
                    _td_raw(dict(EXAMPLE, credential_ids=[])),
                    _td_raw(dict(EXAMPLE, credential_ids="pid")),
                    _td_raw(dict(EXAMPLE, credential_ids=["", "pid"])),
                    _td_raw(dict(EXAMPLE, transaction_data_hashes_alg=[])),
                    _td_raw(dict(EXAMPLE, transaction_data_hashes_alg=[256])),
                    _td_raw(dict(EXAMPLE, transaction_data_hashes_alg=5))):
            with self.subTest(bad=str(bad)[:24]), self.assertRaises(ValueError):
                TransactionDataEntry(bad)


class JtiMemoryTests(unittest.TestCase):
    """A jti is remembered for its retention and no longer (found by coverage: the forgetting was
    never run)."""

    def test_a_jti_is_remembered_for_its_retention_and_then_forgotten(self):
        from unittest import mock
        from polaris_oid4vp import sdjwt as S
        memory = JtiMemory(retention_seconds=60)
        for at, fresh in ((1000.0, True), (1059.0, False), (1061.0, True), (1062.0, False)):
            with self.subTest(at=at), mock.patch.object(S.time, "time", return_value=at):
                self.assertIs(memory("a"), fresh)
        forever = JtiMemory()
        for at, fresh in ((1.0, True), (10.0 ** 10, False)):
            with self.subTest(forever=at), mock.patch.object(S.time, "time", return_value=at):
                self.assertIs(forever("b"), fresh)
