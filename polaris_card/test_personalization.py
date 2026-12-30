# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_personalization.py - what personalization.py checks, no database needed.

The flow against a real database is in polaris_web/test_app.py and
scripts/polaris-personalization-drill.py. Here the connection is a stand-in, and the questions are
which signatures personalize() has checked by the time it would write its row, and what the
authority makes of an answer whose fields are not an answer's.
"""
import os
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
try:
    from polaris_card import card_profile as cp, emulator as em, personalization as pz   # type: ignore
    from polaris_card import verifier_device as vd   # type: ignore
except ImportError:                      # pragma: no cover - the flat layout
    import card_profile as cp            # type: ignore
    import emulator as em                # type: ignore
    import personalization as pz         # type: ignore
    import verifier_device as vd         # type: ignore


class CheckedBeforeRecordedTests(unittest.TestCase):
    def _personalize(self, **checks):
        """personalize() for a card with two issuer signatures: the statements it ran, and its result."""
        try:
            import psycopg2                                  # noqa: F401
            card, _ = em.new_blank_token()
        except Exception as e:                               # pragma: no cover
            self.skipTest("the flow needs cryptography and psycopg2: %s" % e)
        card.transmit(em.select())
        row = {"token_id": 1, "token_value": "TOK", "status": "ACTIVE", "expiration_date": None,
               "issuing_agency_id": 1, "activation_sequence": 1}
        conn = mock.MagicMock()
        with mock.patch.object(pz, "credential_for", return_value=row), \
                mock.patch.object(pz, "already_personalized", return_value=False):
            try:
                done = pz.personalize(
                    conn, 1, card, reading_key=em.new_reading_key()[0],
                    issuer_sign=lambda d: b"\x01" * 71, sign_pq=lambda d: b"\x02" * 3309,
                    card_key_pq=bytes(cp.PQ_KEY_LEN), **checks)
            except pz.PersonalizationRefused as refusal:
                done = refusal
        return conn.cursor.called or conn.commit.called, done

    def test_every_signature_of_the_card_is_checked_before_the_row(self):
        def yes(digest, signature):
            return True

        def no(digest, signature):
            return False
        wrote, done = self._personalize(issuer_verify=yes, issuer_verify_pq=yes)
        self.assertTrue(wrote, "control: two good signatures are recorded")
        self.assertIn("issuer_sig_pq", cp.decode(done["card_object"]), "control: the card carries both")
        for name, checks, why in (
                ("the ML-DSA-65 one is bad", {"issuer_verify": yes, "issuer_verify_pq": no}, "did not verify"),
                ("the P-256 one is bad", {"issuer_verify": no, "issuer_verify_pq": yes}, "did not verify"),
                ("no check for the ML-DSA-65 one", {"issuer_verify": yes}, "ML-DSA-65 issuer signature and"),
                ("no check for the P-256 one", {"issuer_verify_pq": yes}, "P-256 issuer signature and")):
            with self.subTest(name):
                wrote, refusal = self._personalize(**checks)
                self.assertFalse(wrote, "nothing is recorded")
                self.assertIsInstance(refusal, pz.PersonalizationRefused)
                self.assertIn(why, str(refusal))


class ForwardedAnswerTests(unittest.TestCase):
    """slot_for_presentation reads what a reader forwards, and a reader may forward anything."""

    def setUp(self):
        try:
            self.card, self.detail = em.new_software_token()
        except Exception as e:                               # pragma: no cover
            self.skipTest("the emulator needs cryptography: %s" % e)
        self.conn = mock.MagicMock()
        self.conn.cursor.return_value.__enter__.return_value.fetchone.return_value = {
            "normal_public_key": self.detail["object_key"], "duress_public_key": self.detail["reading_key"]}

    def _slot(self, pin="1234", without=None, **changed):
        shown = vd.VerifierDevice("reader-a").read_nfc(self.card, pin)
        answer = dict({field: shown[field] for field in cp.ANSWER_FIELDS}, **changed)
        answer.pop(without, None)
        return pz.slot_for_presentation(self.conn, 1, answer, verify_response=vd._card_answered,
                                        agree=lambda key, point: self.detail["agree"](point))

    def test_an_answer_that_is_no_answer_reads_as_none_and_does_not_raise(self):
        self.assertEqual((self._slot("1234"), self._slot("9999")), ("normal", "duress"), "control")
        for field in cp.ANSWER_FIELDS:
            with self.subTest("without", field=field):
                self.assertIsNone(self._slot(without=field))
            for wrong in (None, "x" * 64, "x" * 65, [1], 1.0, {"a": 1}):
                with self.subTest(field=field, wrong=repr(wrong)[:8]):
                    self.assertIsNone(self._slot(**{field: wrong}))
        for name, changed in (("bytes for a scope", {"scope": b"reader-a"}),
                              ("a lone surrogate in the scope", {"scope": "\ud800"}),
                              ("a scope past its two-byte length", {"scope": "r" * 70000}),
                              ("a challenge past its two-byte length", {"challenge": bytes(70000)}),
                              ("a scope key in object mode", {"scope_key": b"\xaa" * cp.SCOPE_KEY_LEN}),
                              ("a short seal", {"seal": b"\x02" * 64}), ("no signature", {"signature": b""})):
            with self.subTest(name):
                self.assertIsNone(self._slot(**changed))


if __name__ == "__main__":
    unittest.main()
