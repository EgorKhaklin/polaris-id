# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_personalization.py - the card object is checked before it is recorded, no database needed.

The flow against a real database is in polaris_web/test_app.py and
scripts/polaris-personalization-drill.py. Here the connection is a stand-in, and the question is
which signatures personalize() has checked by the time it would write its row.
"""
import os
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
try:
    from polaris_card import card_profile as cp, emulator as em, personalization as pz   # type: ignore
except ImportError:                      # pragma: no cover - the flat layout
    import card_profile as cp            # type: ignore
    import emulator as em                # type: ignore
    import personalization as pz         # type: ignore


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
                    conn, 1, card, issuer_sign=lambda d: b"\x01" * 71, sign_pq=lambda d: b"\x02" * 3309,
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


if __name__ == "__main__":
    unittest.main()
