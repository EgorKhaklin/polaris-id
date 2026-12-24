# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_verifier_device.py - the device at the counter (roadmap P4.5).

The drill runs the device end to end under real signatures. What belongs here is the part that
is about the device's own bookkeeping rather than about cryptography: which challenges it
remembers, what it refuses to parse, and above all what it says it LEARNED, which is a separate
question from what it accepted.
"""
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
try:
    from polaris_card import card_profile as cp, verifier_device as vd   # type: ignore
except ImportError:                      # pragma: no cover - the flat layout
    import card_profile as cp            # type: ignore
    import verifier_device as vd         # type: ignore
try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
    _HAVE_MLDSA = True
except ImportError:                      # pragma: no cover - a cryptography without ML-DSA
    _HAVE_MLDSA = False


#: What POST /api/v1/verify answers for a credential that stands, as far as the device reads it.
YES = {"status": "ACTIVE", "currently_authoritative": True, "decision": "accept"}


def _presentation(device, challenge=None, scope=None, card_object=None):
    return {"transport": "test", "scope": scope or device.scope,
            "challenge": challenge if challenge is not None else device.challenge(),
            "handle": b"\x11" * 32, "signature": b"\x22" * 64, "card_object": card_object}


class ChallengeTests(unittest.TestCase):
    def setUp(self):
        self.device = vd.VerifierDevice("counter-1")

    def test_a_device_needs_a_scope(self):
        # Without one its handles belong to nobody, and every device would see the same one.
        with self.assertRaises(ValueError):
            vd.VerifierDevice("")

    def test_challenges_are_fresh_and_long_enough(self):
        seen = {self.device.challenge() for _ in range(200)}
        self.assertEqual(len(seen), 200)
        for c in seen:
            self.assertEqual(len(c), vd.CHALLENGE_BYTES)

    def test_a_challenge_is_answered_once(self):
        # THE thing a signature cannot refuse: the signature over a challenge is perfectly
        # valid the second time, so only the device remembering it can refuse a replay.
        p = _presentation(self.device)
        first = self.device.decide(p, verify_response=lambda b, s: True,
                                   online_status=YES)
        self.assertTrue(first["possession_proven"])
        second = self.device.decide(p, verify_response=lambda b, s: True,
                                    online_status=YES)
        self.assertFalse(second["possession_proven"])
        self.assertIn("already been answered", second["note"])

    def test_a_challenge_this_device_never_issued_is_refused(self):
        p = _presentation(self.device, challenge=b"\x00" * vd.CHALLENGE_BYTES)
        v = self.device.decide(p, verify_response=lambda b, s: True)
        self.assertFalse(v["possession_proven"])
        self.assertIn("did not issue", v["note"])

    def test_a_presentation_for_another_scope_is_refused(self):
        p = _presentation(self.device, scope="somebody-else")
        v = self.device.decide(p, verify_response=lambda b, s: True)
        self.assertFalse(v["possession_proven"])
        self.assertIn("relayed", v["note"])

    def test_a_refused_scope_does_not_burn_the_challenge(self):
        # A relayed presentation must not let an attacker consume challenges the holder is
        # about to use, which would be a denial of service against the honest exchange.
        c = self.device.challenge()
        self.device.decide(_presentation(self.device, challenge=c, scope="elsewhere"),
                           verify_response=lambda b, s: True)
        v = self.device.decide(_presentation(self.device, challenge=c),
                               verify_response=lambda b, s: True,
                               online_status=YES)
        self.assertTrue(v["possession_proven"])


class VerdictShapeTests(unittest.TestCase):
    def setUp(self):
        self.device = vd.VerifierDevice("counter-1")
        self.ok = lambda b, s: True

    def test_possession_alone_is_not_acceptance(self):
        # A card that was revoked this morning still signs.
        v = self.device.decide(_presentation(self.device), verify_response=self.ok)
        self.assertTrue(v["possession_proven"])
        self.assertFalse(v["accepted"])
        self.assertIn("still stands", v["note"])

    def test_the_three_facts_are_reported_separately(self):
        v = self.device.decide(_presentation(self.device), verify_response=self.ok,
                               online_status=YES)
        for field in ("possession_proven", "card_authentic", "authorization_fresh"):
            self.assertIn(field, v)

    def test_authorization_without_a_card_object_does_not_accept(self):
        # The device never saw a signed object, so it has not established that this authority
        # issued this card.
        v = self.device.decide(_presentation(self.device), verify_response=self.ok,
                               online_status=YES)
        self.assertFalse(v["accepted"])
        self.assertIsNone(v["card_authentic"])
        self.assertIn("never saw a signed card object", v["note"])

    def test_a_non_active_status_is_refused(self):
        for status in ("REVOKED", "EXPIRED", "SUSPENDED", None):
            with self.subTest(status=status):
                v = self.device.decide(_presentation(self.device), verify_response=self.ok,
                                       online_status=dict(YES, status=status))
                self.assertFalse(v["accepted"])

    def test_a_response_that_does_not_verify_stops_there(self):
        v = self.device.decide(_presentation(self.device), verify_response=lambda b, s: False,
                               online_status=YES)
        self.assertFalse(v["possession_proven"])
        self.assertIsNone(v["status"], "nothing downstream of possession should have run")

    def test_no_verifier_supplied_is_a_refusal_not_an_acceptance(self):
        v = self.device.decide(_presentation(self.device))
        self.assertFalse(v["accepted"])
        self.assertFalse(v["possession_proven"])

    def test_an_incomplete_presentation_is_refused(self):
        for missing in ("challenge", "handle", "signature", "scope"):
            with self.subTest(missing=missing):
                p = _presentation(self.device)
                p[missing] = None
                v = self.device.decide(p, verify_response=self.ok)
                self.assertFalse(v["accepted"])
                self.assertIn(missing, v["note"])


class LinkabilityTests(unittest.TestCase):
    """What the device says it LEARNED, which is not the same question as what it accepted."""

    def setUp(self):
        self.device = vd.VerifierDevice("counter-1")
        self.ok = lambda b, s: True

    def test_a_handle_only_read_stays_pairwise(self):
        v = self.device.decide(_presentation(self.device), verify_response=self.ok)
        self.assertEqual(v["linkability"], "pairwise")

    def test_an_online_check_that_names_the_credential_is_linkable(self):
        v = self.device.decide(_presentation(self.device), verify_response=self.ok,
                               online_status=dict(YES, token_value="TOK-1"))
        self.assertEqual(v["linkability"], "credential-linkable")

    def test_a_status_assertion_is_linkable_even_when_it_FAILS(self):
        # The ordering is the point. The device read the token value off the assertion the
        # moment it held it; a failed verification does not un-disclose an identifier, and a
        # verdict that reported linkability only on success would be accounting for what the
        # device accepted rather than for what it learned.
        v = self.device.decide(
            _presentation(self.device), verify_response=self.ok,
            status_assertion={"token_value": "TOK-1", "status": "ACTIVE"},
            verify_status_assertion=lambda a, **kw: {"status_authentic": False, "note": "nope"})
        self.assertFalse(v["accepted"])
        self.assertEqual(v["linkability"], "credential-linkable")

    def test_nothing_established_is_unknown_rather_than_pairwise(self):
        v = self.device.decide(_presentation(self.device), verify_response=lambda b, s: False)
        self.assertEqual(v["linkability"], "unknown")


class QrTests(unittest.TestCase):
    def setUp(self):
        self.device = vd.VerifierDevice("kiosk-1")

    def test_the_request_carries_the_scope_and_a_fresh_challenge(self):
        text, challenge = self.device.qr_request()
        prefix, scope, _ = text.split(":")
        self.assertEqual(prefix, vd.QR_REQUEST_PREFIX)
        self.assertEqual(scope, "kiosk-1")
        self.assertEqual(len(challenge), vd.CHALLENGE_BYTES)
        self.assertNotEqual(self.device.qr_request()[1], challenge)

    def test_a_response_round_trips(self):
        _, challenge = self.device.qr_request()
        text = vd.qr_response(challenge, b"\x11" * 32, b"\x22" * 64, b"\x33" * 40)
        parsed = self.device.read_qr(text)
        self.assertEqual(parsed["challenge"], challenge)
        self.assertEqual(parsed["handle"], b"\x11" * 32)
        self.assertEqual(parsed["signature"], b"\x22" * 64)
        self.assertEqual(parsed["card_object"], b"\x33" * 40)
        self.assertEqual(parsed["scope"], "kiosk-1")

    def test_a_response_without_a_card_object_parses(self):
        _, challenge = self.device.qr_request()
        parsed = self.device.read_qr(vd.qr_response(challenge, b"\x11" * 32, b"\x22" * 64))
        self.assertIsNone(parsed["card_object"])

    def test_junk_is_refused_rather_than_parsed(self):
        for junk in ("", "hello", "PCR1", "PCR1:", "PCR1:a:b", "PCQ1:x:y:z",
                     "PCR1:!!!:x:y", "PCR1:a:b:c:d:e", "\x00" * 20):
            with self.subTest(junk=junk[:10]), self.assertRaises(vd.DeviceRefusal):
                self.device.read_qr(junk)

    def test_a_non_string_payload_is_refused(self):
        for junk in (None, 42, b"PCR1:a:b:c", ["PCR1"]):
            with self.subTest(junk=junk), self.assertRaises(vd.DeviceRefusal):
                self.device.read_qr(junk)


class QrCapacityTests(unittest.TestCase):
    """The measurement that decides the protocol rather than decorating it."""

    def test_a_presentation_fits_easily(self):
        report = vd.qr_capacity_report({})
        self.assertTrue(report["presentation_only"]["fits"])
        self.assertLess(report["presentation_only"]["chars"], vd.QR_PRACTICAL_CHARS // 2)

    def test_a_classical_card_object_fits(self):
        report = vd.qr_capacity_report({"classical": 237})
        self.assertTrue(report["classical"]["fits"])

    def test_a_post_quantum_card_object_does_not_fit_at_any_qr_version(self):
        # Not "it is tight": it is past the absolute maximum a version-40 code holds. A device
        # that needs post-quantum authenticity needs NFC.
        report = vd.qr_capacity_report({"dual": 5504})
        self.assertFalse(report["dual"]["fits"])
        self.assertFalse(report["dual"]["fits_absolute_max"])
        self.assertGreater(report["dual"]["chars"], vd.QR_MAX_ALPHANUMERIC)

    def test_the_report_measures_rather_than_asserts(self):
        # The numbers come from encoding, so they move if the encoding does.
        small = vd.qr_capacity_report({"x": 100})["x"]["chars"]
        large = vd.qr_capacity_report({"x": 1000})["x"]["chars"]
        self.assertGreater(large, small)
        self.assertGreater(large - small, 1000)   # base64url expands, it does not shrink


class ResponseBindingTests(unittest.TestCase):
    def test_the_body_the_device_checks_is_the_profile_body(self):
        # The device must not invent its own idea of what the card signed.
        device = vd.VerifierDevice("counter-1")
        seen = {}

        def capture(body, signature):
            seen["body"] = body
            return True
        p = _presentation(device)
        device.decide(p, verify_response=capture, online_status=YES)
        self.assertEqual(seen["body"],
                         cp.response_body(p["challenge"], p["scope"], p["handle"]))


class TheAcceptingPathTests(unittest.TestCase):
    """2026-09-23: a held-out round found that no test here had ever reached `accepted: True`.
    Every presentation carried no card object, so every one was refused by "never saw a signed
    card object" before the status, the freshness or the card's own verdict was consulted, and
    four mutations survived behind that one refusal: a card object that fails verification
    ignored, a status assertion that does not verify accepted, a stale one accepted, and any
    status but REVOKED accepted. Each test here starts from a presentation that IS accepted,
    the positive control, and changes one thing."""

    NOW = 1_800_000_000

    def setUp(self):
        self.device = vd.VerifierDevice("counter-1", status_keys={1: ["aa"], 2: ["bb"]})
        self.ok = lambda b, s: True
        self.card = self._card(1)

    @staticmethod
    def _card(authority):
        return cp.build_card(
            token_value="TOK", issuing_authority=authority, activation_sequence=1,
            issued_at=1_757_000_000, expires_at=1_914_766_400,
            card_key_classical=bytes(cp.CLASSICAL_KEY_LEN),
            sign_classical=lambda d: b"\x01" * 71)

    def _decide(self, card_signature_ok=True, **kw):
        return self.device.decide(_presentation(self.device, card_object=self.card),
                                  verify_response=self.ok,
                                  verify_card_signature=lambda d, s: card_signature_ok,
                                  verify_card_signature_pq=lambda d, s: card_signature_ok,
                                  now=self.NOW, **kw)

    def _assertion(self, authentic=True, fresh=True, status="ACTIVE", key="aa"):
        """The detached verifier's answer for an assertion signed with `key`."""
        return lambda a, now=None, max_window_seconds=None, anchor_keys=None: {
            "status_authentic": authentic, "fresh": fresh, "status": status,
            "issuer_trusted": None if anchor_keys is None else key in anchor_keys}

    def test_online_active_with_a_genuine_card_is_accepted(self):
        self.assertTrue(self._decide(online_status=dict(YES, token_value="TOK"))["accepted"])

    def test_offline_active_fresh_and_genuine_is_accepted(self):
        v = self._decide(status_assertion={"token_value": "TOK"}, verify_status_assertion=self._assertion())
        self.assertTrue(v["accepted"], v["note"])

    def test_a_card_object_that_does_not_verify_is_refused(self):
        v = self._decide(card_signature_ok=False, online_status=dict(YES, token_value="TOK"))
        self.assertFalse(v["accepted"])
        self.assertIs(v["card_authentic"], False)

    def test_every_status_but_active_is_refused_with_a_genuine_card(self):
        for status in ("SUSPENDED", "EXPIRED", "PENDING", None):
            with self.subTest(status=status):
                self.assertFalse(self._decide(online_status=dict(YES, status=status, token_value="TOK"))["accepted"])

    def test_a_status_assertion_that_does_not_verify_is_refused(self):
        v = self._decide(status_assertion={"token_value": "TOK"},
                         verify_status_assertion=self._assertion(authentic=False))
        self.assertFalse(v["accepted"])

    def test_a_stale_status_assertion_is_refused(self):
        v = self._decide(status_assertion={"token_value": "TOK"}, verify_status_assertion=self._assertion(fresh=False))
        self.assertFalse(v["accepted"])
        self.assertIs(v["authorization_fresh"], False)

    def test_a_status_about_another_credential_is_refused(self):
        # A withdrawn card beside somebody else's ACTIVE status: each verifies, and the status
        # says nothing about this card.
        for name, kw in (
                ("offline", {"status_assertion": {"token_value": "OTHER"},
                             "verify_status_assertion": self._assertion()}),
                ("online, by token value", {"online_status": dict(YES, token_value="OTHER")}),
                ("online, by reference", {"online_status": dict(YES, credential_ref=cp.credential_ref("OTHER"))}),
                ("online, one of two names", {"online_status": dict(
                    YES, token_value="TOK", credential_ref=cp.credential_ref("OTHER"))})):
            with self.subTest(name):
                v = self._decide(**kw)
                self.assertFalse(v["accepted"])
                self.assertIs(v["card_authentic"], True)
                self.assertIsNone(v["status"], "it is not the status of this card")
                self.assertIsNone(v["authorization_fresh"], "nor is its age")
                self.assertIn("another credential", v["note"])

    def test_a_status_that_names_no_credential_is_refused(self):
        for name, kw in (
                ("offline", {"status_assertion": {}, "verify_status_assertion": self._assertion()}),
                ("offline, not a string", {"status_assertion": {"token_value": 7},
                                           "verify_status_assertion": self._assertion()}),
                ("online", {"online_status": YES})):
            with self.subTest(name):
                v = self._decide(**kw)
                self.assertFalse(v["accepted"])
                self.assertIsNone(v["status"])

    def test_a_status_not_signed_by_the_cards_own_authority_is_refused(self):
        # Anybody can sign ACTIVE. It counts when the key is one the device was given for the
        # authority the card object names.
        for name, key, keys in (("a stranger's key", "cc", {1: ["aa"], 2: ["bb"]}),
                                ("another authority's key", "bb", {1: ["aa"], 2: ["bb"]}),
                                ("no key for this authority", "aa", {2: ["bb"]}),
                                ("no keys at all", "aa", None)):
            with self.subTest(name):
                self.device = vd.VerifierDevice("counter-1", status_keys=keys)
                v = self._decide(status_assertion={"token_value": "TOK"},
                                 verify_status_assertion=self._assertion(key=key))
                self.assertFalse(v["accepted"])
                self.assertIs(v["card_authentic"], True)
                self.assertIsNone(v["status"], "a status nobody vouches for is not reported")
                self.assertIsNone(v["authorization_fresh"])
                self.assertIn("not signed by a key", v["note"])

    def test_the_authority_is_the_one_the_card_names(self):
        # The same device and the same two keys, now with a card of the second authority.
        self.card = self._card(2)
        for key, accepted in (("bb", True), ("aa", False)):
            with self.subTest(key):
                v = self._decide(status_assertion={"token_value": "TOK"},
                                 verify_status_assertion=self._assertion(key=key))
                self.assertIs(v["accepted"], accepted, v["note"])

    def test_given_an_offline_and_an_online_status_both_have_to_hold(self):
        for name, online, accepted in (
                ("both say yes", dict(YES, token_value="TOK"), True),
                ("the online one says reject", dict(YES, token_value="TOK", decision="reject"), False),
                ("the online one says revoked", dict(YES, token_value="TOK", status="REVOKED"), False),
                ("the online one is about another card", dict(YES, token_value="OTHER"), False)):
            with self.subTest(name):
                v = self._decide(status_assertion={"token_value": "TOK"}, online_status=online,
                                 verify_status_assertion=self._assertion())
                self.assertIs(v["accepted"], accepted, v["note"])
        v = self._decide(status_assertion={"token_value": "TOK"}, online_status=dict(YES, token_value="TOK"),
                         verify_status_assertion=self._assertion(fresh=False))
        self.assertFalse(v["accepted"], "an online yes does not stand in for a stale assertion")

    def test_an_online_name_is_reported_beside_an_offline_status_without_one(self):
        v = self._decide(status_assertion={}, online_status=dict(YES, token_value="TOK"),
                         verify_status_assertion=self._assertion())
        self.assertEqual(v["linkability"], "credential-linkable")

    def test_a_verifier_that_did_not_evaluate_trust_is_refused(self):
        for said in ({}, {"issuer_trusted": None}, {"issuer_trusted": "yes"}):
            with self.subTest(said):
                v = self._decide(status_assertion={"token_value": "TOK"},
                                 verify_status_assertion=lambda a, **kw: dict(
                                     said, status_authentic=True, fresh=True, status="ACTIVE"))
                self.assertFalse(v["accepted"])

    def test_an_online_answer_that_says_no_is_refused_whatever_status_it_shows(self):
        # POST /api/v1/verify answers ACTIVE and reject together for a credential past its date.
        yes = dict(YES, token_value="TOK")
        self.assertTrue(self._decide(online_status=yes)["accepted"], "control")
        for change in ({"currently_authoritative": False}, {"decision": "reject"},
                       {"currently_authoritative": None}, {"decision": None}):
            with self.subTest(change):
                v = self._decide(online_status=dict(yes, **change))
                self.assertFalse(v["accepted"])
                self.assertIn("does not stand behind", v["note"])
        for left_out in ("currently_authoritative", "decision"):
            with self.subTest(left_out=left_out):
                v = self._decide(online_status={k: said for k, said in yes.items() if k != left_out})
                self.assertFalse(v["accepted"])
                self.assertIn("does not stand behind", v["note"])

    def test_a_token_value_that_is_no_text_is_refused_not_raised(self):
        lone = "\ud800"      # JSON allows it; UTF-8 does not
        for name, kw in (("online", {"online_status": dict(YES, token_value=lone)}),
                         ("offline", {"status_assertion": {"token_value": lone},
                                      "verify_status_assertion": self._assertion()}),
                         ("offline, the detached verifier",
                          {"status_assertion": {"token_value": lone},
                           "verify_status_assertion": vd._load_status_verifier()})):
            with self.subTest(name):
                self.assertFalse(self._decide(**kw)["accepted"])

    def test_an_online_status_may_name_the_card_by_its_reference(self):
        ref = cp.credential_ref("TOK")
        for named in (ref, ref.hex()):
            with self.subTest(type(named).__name__):
                self.assertTrue(self._decide(online_status=dict(YES, credential_ref=named))["accepted"])


@unittest.skipUnless(_HAVE_MLDSA or os.environ.get("CI"), "needs a cryptography with ML-DSA")
class EverySignatureOfTheCardTests(unittest.TestCase):
    """A card object can carry a P-256 and an ML-DSA-65 issuer signature. The device takes the card as
    authentic only when it checked every signature the card carries and each one verified, with
    `require_pq` and without it. The signatures here are real."""

    NOW = 1_800_000_000

    @classmethod
    def setUpClass(cls):
        p256, ml_dsa = ec.generate_private_key(ec.SECP256R1()), mldsa.MLDSA65PrivateKey.generate()
        over_digest = ec.ECDSA(utils.Prehashed(hashes.SHA256()))

        def check(verify, *how):
            def answer(digest, signature):
                try:
                    verify(signature, digest, *how)
                except (InvalidSignature, ValueError):
                    return False
                return True
            return answer
        cls.p256 = staticmethod(lambda digest: p256.sign(digest, over_digest))
        cls.ml_dsa = staticmethod(ml_dsa.sign)
        cls.checks = {"verify_card_signature": check(p256.public_key().verify, over_digest),
                      "verify_card_signature_pq": check(ml_dsa.public_key().verify)}

    def _verdicts(self, p256, ml_dsa, given=("verify_card_signature", "verify_card_signature_pq")):
        """What a device says about a card with these signatures: without require_pq, then with it."""
        card = cp.build_card(
            token_value="TOK", issuing_authority=1, activation_sequence=1,
            issued_at=1_757_000_000, expires_at=1_914_766_400,
            card_key_classical=bytes(cp.CLASSICAL_KEY_LEN), sign_classical=p256, sign_pq=ml_dsa)
        said = []
        for require_pq in (False, True):
            device = vd.VerifierDevice("counter-1", require_pq=require_pq)
            said.append(device.decide(
                _presentation(device, card_object=card), verify_response=lambda b, s: True,
                online_status=dict(YES, token_value="TOK"), now=self.NOW,
                **{name: self.checks[name] for name in given}))
        return said

    def _refused(self, verdicts, why):
        for require_pq, v in zip((False, True), verdicts):
            with self.subTest(require_pq=require_pq):
                self.assertFalse(v["accepted"])
                self.assertIs(v["card_authentic"], False)
                self.assertIn(why, v["note"])

    def test_a_card_with_two_good_signatures_is_accepted(self):
        for v in self._verdicts(self.p256, self.ml_dsa):
            self.assertTrue(v["accepted"], v["note"])

    def test_a_bad_ml_dsa_signature_is_refused_beside_a_good_p256_one(self):
        for name, bad in (("junk", lambda d: bytes(3309)),
                          ("over other bytes", lambda d: self.ml_dsa(bytes(32)))):
            with self.subTest(name):
                self._refused(self._verdicts(self.p256, bad), "did not verify")

    def test_a_bad_p256_signature_is_refused_beside_a_good_ml_dsa_one(self):
        for name, bad in (("junk", lambda d: bytes(71)),
                          ("over other bytes", lambda d: self.p256(bytes(32)))):
            with self.subTest(name):
                self._refused(self._verdicts(bad, self.ml_dsa), "did not verify")

    def test_a_signature_the_device_cannot_check_is_refused_good_or_bad(self):
        for unchecked, given, cards in (
                ("ML-DSA-65", "verify_card_signature",
                 ((self.p256, self.ml_dsa), (self.p256, lambda d: bytes(3309)))),
                ("P-256", "verify_card_signature_pq",
                 ((self.p256, self.ml_dsa), (lambda d: bytes(71), self.ml_dsa)))):
            for state, (p256, ml_dsa) in zip(("good", "junk"), cards):
                with self.subTest(unchecked=unchecked, state=state):
                    self._refused(self._verdicts(p256, ml_dsa, given=(given,)),
                                  "%s issuer signature and this reader was given no way to check it"
                                  % unchecked)

    def test_a_card_with_only_a_p256_signature_is_accepted_unless_more_is_required(self):
        for given in (("verify_card_signature",), ("verify_card_signature", "verify_card_signature_pq")):
            with self.subTest(given=given):
                plain, required = self._verdicts(self.p256, None, given=given)
                self.assertTrue(plain["accepted"], plain["note"])
                self.assertFalse(required["accepted"])
                self.assertIn("requires a post-quantum issuer signature", required["note"])


if __name__ == "__main__":
    unittest.main()


class NfcTests(unittest.TestCase):
    """read_nfc drives a card over APDUs, and until 2026-09-30 no test ran it: the two promises
    in its docstring (a duress PIN is answered exactly like the normal one; without the card
    object the device learns nothing that identifies the credential) were held by nothing."""

    def setUp(self):
        try:
            from polaris_card import emulator as em      # type: ignore
        except ImportError:                              # pragma: no cover - the flat layout
            import emulator as em                        # type: ignore
        self.em = em
        self.device = vd.VerifierDevice("counter-1")
        try:
            self.token, self.detail = em.new_software_token()
        except Exception as e:                           # pragma: no cover - needs cryptography
            self.skipTest("the emulator needs cryptography: %s" % e)

    def _recording(self, token):
        sent = []
        real = token.transmit

        def transmit(apdu):
            sent.append(bytes(apdu))
            return real(apdu)
        token.transmit = transmit
        return sent

    def test_the_normal_pin_yields_a_presentation_carrying_the_card_object(self):
        p = self.device.read_nfc(self.token, "1234")
        self.assertEqual((p["transport"], p["scope"]), ("nfc", "counter-1"))
        self.assertEqual(len(p["challenge"]), vd.CHALLENGE_BYTES)
        self.assertEqual(p["card_object"], self.detail["card_object"])
        self.assertTrue(p["handle"] and p["signature"])

    def test_the_duress_pin_is_answered_exactly_like_the_normal_one(self):
        normal = self.device.read_nfc(self.token, "1234")
        duress = self.device.read_nfc(self.token, "9999")
        self.assertEqual(sorted(normal), sorted(duress))
        self.assertEqual((len(normal["handle"]), len(normal["signature"])),
                         (len(duress["handle"]), len(duress["signature"])),
                         "a length would tell the device which PIN it was")
        self.assertEqual(normal["card_object"], duress["card_object"])
        self.assertNotEqual(normal["handle"], duress["handle"], "control: the two slots are different keys")

    def test_a_wrong_pin_is_reported_by_its_status_word_and_never_interpreted(self):
        with self.assertRaises(vd.DeviceRefusal) as caught:
            self.device.read_nfc(self.token, "0000")
        self.assertIn("did not accept the PIN (status 0x63c", str(caught.exception))

    def test_without_the_card_object_the_device_never_asks_for_it(self):
        sent = self._recording(self.token)
        p = self.device.read_nfc(self.token, "1234", want_card_object=False)
        self.assertIsNone(p["card_object"])
        self.assertNotIn(self.em.get_card_object(), sent, "the device asked for what it said it would not")
        self.assertTrue(p["handle"] and p["signature"], "possession is still proved")

    def test_a_card_that_does_not_answer_select_is_refused(self):
        class Silent:
            def transmit(self, apdu):
                return (0x6D00).to_bytes(2, "big")
        with self.assertRaises(vd.DeviceRefusal) as caught:
            self.device.read_nfc(Silent(), "1234")
        self.assertIn("did not answer SELECT", str(caught.exception))

    def test_a_card_that_answers_the_challenge_with_nothing_is_refused(self):
        real = self.token.transmit
        sign = self.em.sign_challenge("counter-1", b"\x00" * vd.CHALLENGE_BYTES)

        def transmit(apdu):
            if bytes(apdu[:4]) == bytes(sign[:4]):
                return (0x9000).to_bytes(2, "big")
            return real(apdu)
        self.token.transmit = transmit
        with self.assertRaises(vd.DeviceRefusal) as caught:
            self.device.read_nfc(self.token, "1234")
        self.assertIn("did not produce a presentation", str(caught.exception))

    def test_the_status_verifier_is_the_detached_one_not_a_second(self):
        import importlib.util
        root = os.path.dirname(_HERE)
        spec = importlib.util.spec_from_file_location("pv_for_device_test", os.path.join(root, "scripts", "polaris-verify.py"))
        pv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pv)
        loaded = vd._load_status_verifier()
        self.assertEqual(loaded.__name__, "verify_status_assertion")
        self.assertEqual(loaded.__code__.co_code, pv.verify_status_assertion.__code__.co_code)

    def test_no_status_assertion_verifier_is_a_verdict_with_a_note_not_an_acceptance(self):
        p = _presentation(self.device)
        v = self.device.decide(p, verify_response=lambda b, s: True,
                               status_assertion={"token_value": "T", "status": "ACTIVE"})
        self.assertFalse(v["accepted"])
        self.assertEqual(v["note"], "no status-assertion verifier was supplied")
        self.assertEqual(v["linkability"], "credential-linkable", "it read the token value all the same")
