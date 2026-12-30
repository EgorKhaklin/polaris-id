# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_card_answer.py - the card's answer to a reader, one test per mechanism.

The two modes, the key a card derives for one reader's scope, and the seal that the
authority opens with its reading key. p256_witness.py recomputes the answer with arithmetic of its own."""
import hashlib
import json
import pathlib
import sys
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))      # the witness, beside this file

import p256_witness as w  # noqa: E402

from polaris_card import card_profile as cp  # noqa: E402
from polaris_card import emulator as em  # noqa: E402
from polaris_card import verifier_device as vd  # noqa: E402

CH = b"\x07" * 32


def card(**kw):
    return em.new_software_token(**kw)


def answer(token, scope="shop-a", challenge=CH, pin="1234", mode=cp.MODE_KEY):
    token.reset()
    token.transmit(em.select())
    assert em.status_word(token.transmit(em.verify_pin(pin))) == em.SW_OK
    response = token.transmit(em.sign_challenge(scope, challenge, mode))
    parsed = em.parse_signed_response(response)
    assert parsed is not None, hex(em.status_word(response))
    return {"mode": mode, "challenge": challenge, "scope": scope, **parsed}, response


def body_of(a):
    return cp.response_body(a["mode"], a["challenge"], a["scope"], a["handle"], a["scope_key"],
                            a["seal"])


class FixedEphemeral(em.P256Chip):
    """The chip with its randomness held still, so two transcripts can be compared whole."""

    def _fresh(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        return ec.derive_private_key(12345, ec.SECP256R1())

    def _raw_signature(self, private, body):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        r, s = utils.decode_dss_signature(
            private.sign(body, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


class KeyModeTests(unittest.TestCase):
    def test_two_readers_recover_no_key_in_common(self):
        t, d = card()
        seen = []
        for scope in ("shop-a", "clinic-b"):
            a, _ = answer(t, scope)
            seen.append(w.recover(body_of(a), a["signature"]))
        self.assertFalse(seen[0] & seen[1], "two readers computed one key")
        self.assertNotIn(d["object_key"], seen[0] | seen[1], "that key is in the card object")
        # Positive control: the recovery works, on one scope read twice.
        a1, _ = answer(t, "shop-a", b"\x01" * 32)
        a2, _ = answer(t, "shop-a", b"\x02" * 32)
        both = w.recover(body_of(a1), a1["signature"]) & w.recover(body_of(a2), a2["signature"])
        self.assertEqual(both, {a1["scope_key"]})
        self.assertEqual(a1["scope_key"], a2["scope_key"])

    def test_nothing_else_in_a_key_mode_answer_repeats_across_scopes(self):
        t, d = card()
        a, _ = answer(t, "shop-a")
        b, _ = answer(t, "clinic-b")
        for field in ("handle", "scope_key", "seal", "signature"):
            self.assertNotEqual(a[field], b[field], field)
            self.assertNotIn(a[field], d["card_object"])

    def test_an_empty_scope_is_refused(self):
        t, _ = card()
        t.transmit(em.select())
        t.transmit(em.verify_pin("1234"))
        self.assertEqual(em.status_word(t.transmit(em.sign_challenge("", CH))), em.SW_WRONG_DATA)

    def test_an_unknown_mode_is_refused(self):
        t, _ = card()
        t.transmit(em.select())
        t.transmit(em.verify_pin("1234"))
        good = em.sign_challenge("shop-a", CH)
        for p1, p2 in ((2, 0), (0xFF, 0), (0, 1)):
            r = t.transmit(good[:2] + bytes([p1, p2]) + good[4:])
            self.assertEqual(em.status_word(r), em.SW_WRONG_P1P2)


class DuressTests(unittest.TestCase):
    def setUp(self):
        self.t, self.d = card()
        self.seen_pins = ("1234", "9999")

    def test_a_reader_holding_the_object_accepts_both_pins(self):
        named = cp.decode(self.d["card_object"])["card_key_classical"]
        for pin in self.seen_pins:
            a, _ = answer(self.t, pin=pin, mode=cp.MODE_OBJECT)
            self.assertTrue(w.verify(named, body_of(a), a["signature"]), pin)

    def test_a_returning_reader_sees_one_card(self):
        for mode in (cp.MODE_KEY, cp.MODE_OBJECT):
            a, ra = answer(self.t, pin="1234", mode=mode)
            b, rb = answer(self.t, pin="9999", mode=mode)
            self.assertEqual(a["handle"], b["handle"])
            self.assertEqual(a["scope_key"], b["scope_key"])
            self.assertEqual(len(ra), len(rb))
            self.assertEqual(len(ra), (231 if mode == cp.MODE_KEY else 166) + 2)

    def test_the_pin_reaches_the_answer_through_the_tag_alone(self):
        """Chip randomness held still and the tag replaced by a constant: every byte of the two
        transcripts is the same, so the tag is the only thing the PIN can change."""
        chip = FixedEphemeral()
        key = chip.generate_object_key()
        obj = cp.build_card(token_value="T", issuing_authority=1, activation_sequence=1,
                            issued_at=1, expires_at=2, card_key_classical=key,
                            sign_classical=lambda d: b"\x01" * 71)
        t = em.SoftwareToken(card_object=obj, normal_pin="1234", duress_pin="9999", puk="1",
                             card_secret=b"\x11" * 32, reading_key=self.d["reading_key"], chip=chip)

        def transcript(pin, mode):
            t.reset()
            return [t.transmit(c) for c in (em.select(), em.verify_pin(pin), em.get_card_object(),
                                            em.sign_challenge("shop-a", CH, mode), em.select())]
        for mode in (cp.MODE_KEY, cp.MODE_OBJECT):
            self.assertNotEqual(transcript("1234", mode), transcript("9999", mode))
            with mock.patch.object(cp, "seal_tag", return_value=b"\x55" * 32):
                self.assertEqual(transcript("1234", mode), transcript("9999", mode))

    def test_a_repeated_challenge_never_repeats_an_answer(self):
        for pin in self.seen_pins:
            seals = {answer(self.t, pin=pin)[0]["seal"] for _ in range(8)}
            self.assertEqual(len(seals), 8)
            self.assertEqual(len({s[:33] for s in seals}), 8)

    def test_the_authority_reads_the_pin(self):
        for mode in (cp.MODE_KEY, cp.MODE_OBJECT):
            for pin, slot in (("1234", "normal"), ("9999", "duress")):
                a, _ = answer(self.t, pin=pin, mode=mode)
                self.assertEqual(cp.open_seal(a, self.d["reading_key"], self.d["agree"]), slot)

    def test_another_reading_key_opens_nothing(self):
        other, agree = em.new_reading_key()
        for pin in self.seen_pins:
            a, _ = answer(self.t, pin=pin)
            self.assertIsNone(cp.open_seal(a, other, agree))
            self.assertIsNone(cp.open_seal(a, self.d["reading_key"], agree))

    def test_a_changed_answer_opens_to_nothing(self):
        for mode in (cp.MODE_KEY, cp.MODE_OBJECT):
            a, _ = answer(self.t, pin="9999", mode=mode)
            b, _ = answer(self.t, "clinic-b", b"\x09" * 32, "1234", mode)
            for field in ("challenge", "scope", "handle", "scope_key", "seal"):
                if a[field] == b[field]:
                    continue                    # object mode has no scope key
                spliced = dict(a, **{field: b[field]})
                self.assertIsNone(cp.open_seal(spliced, self.d["reading_key"], self.d["agree"]),
                                  (mode, field))
        off_curve = dict(a, seal=b"\x02" + b"\xff" * 32 + a["seal"][33:])
        self.assertIsNone(cp.open_seal(off_curve, self.d["reading_key"], self.d["agree"]))

    def test_the_signature_covers_the_seal(self):
        named = cp.decode(self.d["card_object"])["card_key_classical"]
        for mode in (cp.MODE_KEY, cp.MODE_OBJECT):
            a, _ = answer(self.t, pin="9999", mode=mode)
            key = a["scope_key"] or named
            self.assertTrue(w.verify(key, body_of(a), a["signature"]))
            for i in (0, 32, 33, 64):
                seal = bytearray(a["seal"])
                seal[i] ^= 1
                self.assertFalse(w.verify(key, body_of(dict(a, seal=bytes(seal))), a["signature"]))
            with self.assertRaises(cp.CardProfileError):
                body_of(dict(a, seal=b""))


class CardRefusalTests(unittest.TestCase):
    def blank(self):
        t, _ = em.new_blank_token()
        t.transmit(em.select())
        return t

    def test_a_card_takes_no_reading_key_that_is_not_a_point(self):
        good, _ = em.new_reading_key()
        x = next(x for x in range(5, 99) if w.root(x) is None)
        off = b"\x04" + x.to_bytes(32, "big") + good[33:]
        t = self.blank()
        self.assertEqual(em.status_word(t.transmit(em.generate_keypair(off))), em.SW_WRONG_DATA)
        self.assertEqual(em.status_word(t.transmit(bytes([0x80, em.INS_GENERATE_KEYPAIR, 0, 0]))),
                         em.SW_WRONG_LENGTH)
        # A refusal spends nothing: the card still takes a good one, once.
        self.assertIsNotNone(em.parse_generated_key(t.transmit(em.generate_keypair(good))))
        self.assertEqual(em.status_word(t.transmit(em.generate_keypair(good))),
                         em.SW_ALREADY_PERSONALIZED)

    def test_a_card_with_an_object_needs_a_reading_key(self):
        _, d = card()
        with self.assertRaisesRegex(ValueError, "reading key"):
            em.SoftwareToken(card_object=d["card_object"], normal_pin="1234", puk="1",
                             card_secret=b"s" * 32)

    def test_an_out_of_range_scalar_is_skipped_and_not_reduced(self):
        n = cp.P256_ORDER
        outs = [n.to_bytes(32, "big"), bytes(32), b"\xff" * 32, (n - 1).to_bytes(32, "big")]
        calls = []

        class Fake:
            def __init__(self, key, msg, digestmod):
                calls.append(msg)

            def digest(self):
                return outs[len(calls) - 1]
        with mock.patch.object(cp.hmac, "new", Fake):
            self.assertEqual(cp.scope_key_scalar(b"s" * 32, "r"), outs[3])
        self.assertEqual([m[len(b"polaris-card-scope-key/1")] for m in calls], [0, 1, 2, 3])

    def test_the_authority_refuses_a_point_off_the_curve(self):
        t, d = card()
        a, _ = answer(t, pin="9999")
        x = next(x for x in range(5, 99) if w.root(x) is None)
        for e in (b"\x02" + x.to_bytes(32, "big"), b"\x02" + b"\xff" * 32, b"\x04" + bytes(32)):
            self.assertIsNone(cp.open_seal(dict(a, seal=e + a["seal"][33:]), d["reading_key"],
                                           d["agree"]))


class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.t, self.d = card()

    def device(self, scope="shop-a"):
        issuer = em.P256Chip._bytes(self.d["issuer_private"].public_key())
        return vd.VerifierDevice(scope, card_keys={1: [issuer.hex()]})

    def read(self, dev, token, pin="1234", obj=False):
        token.reset()
        return dev.read_nfc(token, pin, want_card_object=obj)

    def issuer(self, key, digest, sig):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        try:
            em.P256Chip._point(key).verify(sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return True
        except InvalidSignature:
            return False

    def decide(self, dev, p, **kw):
        # What POST /api/v1/verify answers. The device names the credential it asked about only
        # when the card handed over an object: a key-mode answer names none.
        said = {"status": "ACTIVE", "currently_authoritative": True, "decision": "accept"}
        if p.get("card_object"):
            said["token_value"] = "POLARIS-EMULATOR-0001"
        return dev.decide(p, verify_card_signature=self.issuer, online_status=said, **kw)

    def test_both_modes_accept_both_pins(self):
        dev = self.device()
        for obj in (False, True):
            verdicts = [self.decide(dev, self.read(dev, self.t, pin, obj)) for pin in ("1234", "9999")]
            for v in verdicts:
                self.assertTrue(v["possession_proven"], v["note"])
                self.assertEqual(v["card_authentic"], True if obj else None)
            self.assertEqual(verdicts[0], verdicts[1])
        self.assertTrue(verdicts[0]["accepted"])

    def test_an_answer_is_checked_under_the_key_its_own_object_names(self):
        other, d2 = card()
        dev = self.device()
        p = self.read(dev, self.t, obj=True)
        p["card_object"] = d2["card_object"]
        v = self.decide(dev, p)
        self.assertFalse(v["possession_proven"])
        self.assertFalse(v["accepted"])

    def test_an_object_in_hand_is_credential_linkable(self):
        dev = self.device()
        v = self.decide(dev, self.read(dev, self.t, obj=True))
        self.assertEqual(v["linkability"], "credential-linkable")
        v = self.decide(dev, self.read(dev, self.t))
        self.assertEqual(v["linkability"], "pairwise")
        # Even when the response does not verify: the object was still read.
        p = self.read(dev, self.t, obj=True)
        p["signature"] = bytes(64)
        self.assertEqual(self.decide(dev, p)["linkability"], "credential-linkable")

    def test_a_mode_without_its_proof_is_refused(self):
        dev = self.device()
        p = self.read(dev, self.t, obj=True)
        self.assertFalse(self.decide(dev, dict(p, card_object=None))["possession_proven"])
        p = self.read(dev, self.t, obj=True)
        self.assertFalse(self.decide(dev, dict(p, mode=cp.MODE_KEY))["possession_proven"])
        p = self.read(dev, self.t)
        self.assertFalse(self.decide(dev, dict(p, mode=cp.MODE_OBJECT))["possession_proven"])

    def test_an_answer_for_another_scope_and_a_replay_are_refused(self):
        a, b = self.device("shop-a"), self.device("clinic-b")
        p = self.read(a, self.t)
        self.assertFalse(self.decide(b, p)["possession_proven"])
        self.assertTrue(self.decide(a, p)["possession_proven"])
        self.assertFalse(self.decide(a, p)["possession_proven"])

    def test_the_scope_alone_refuses_an_answer_made_for_another_reader(self):
        # The challenge IS this device's: whoever sat in the middle passed it on, and the card
        # was asked under the other reader's scope.
        b = self.device("clinic-b")
        a, _ = answer(self.t, "shop-a", b.challenge())
        v = self.decide(b, dict(a, card_object=None))
        self.assertFalse(v["possession_proven"])
        # Control: the same path with this device's own scope is a presentation.
        a, _ = answer(self.t, "clinic-b", b.challenge())
        self.assertTrue(self.decide(b, dict(a, card_object=None))["possession_proven"])

    def test_qr_round_trip_in_both_modes(self):
        dev = self.device()
        for obj in (False, True):
            ch = dev.challenge()
            a, _ = answer(self.t, "shop-a", ch, mode=cp.MODE_OBJECT if obj else cp.MODE_KEY)
            text = vd.qr_response(ch, a, self.d["card_object"] if obj else None)
            v = self.decide(dev, dev.read_qr(text))
            self.assertTrue(v["possession_proven"], v["note"])


class SecondWitnessTests(unittest.TestCase):
    """Every byte recomputed from the design's text by arithmetic that shares nothing here."""

    def test_the_whole_answer_recomputes(self):
        secret, a_priv = bytes(range(1, 33)), 0x1234567890ABCDEF
        A = w.enc65(w.mul(a_priv, w.G))
        chip = em.P256Chip()
        key = chip.generate_object_key()
        obj = cp.build_card(token_value="T", issuing_authority=1, activation_sequence=1,
                            issued_at=1, expires_at=2, card_key_classical=key,
                            sign_classical=lambda d: b"\x01" * 71)
        t = em.SoftwareToken(card_object=obj, normal_pin="1234", duress_pin="9999", puk="1",
                             card_secret=secret, reading_key=A, chip=chip)
        for mode in (0, 1):
            for pin, cls in (("1234", 0), ("9999", 1)):
                a, _ = answer(t, "shop-a", CH, pin, mode)
                handle = hashlib.sha3_256(b"polaris-pairwise/1" + secret + b"shop-a").digest()
                qs = w.enc65(w.mul(int.from_bytes(w.scope_scalar(secret, "shop-a"), "big"), w.G))
                self.assertEqual(a["handle"], handle)
                self.assertEqual(a["scope_key"], qs if mode == 0 else b"")
                e33 = a["seal"][:33]
                z = w.mul(a_priv, w.dec33(e33))[0].to_bytes(32, "big")
                m = w.message(mode, CH, "shop-a", handle, a["scope_key"], e33)
                tag = w.tag(w.seal_key(z, e33, A), cls, m)
                self.assertEqual(a["seal"][33:], tag)
                self.assertTrue(w.verify(qs if mode == 0 else key, m + tag, a["signature"]))

    def test_the_published_answers_recompute(self):
        """polaris_card/vectors/apdu-exchanges.json, from the test secrets it prints and nothing else."""
        doc = json.loads((HERE / "vectors" / "apdu-exchanges.json").read_text())["answers"]
        raw = {k: bytes.fromhex(v) for k, v in doc.items() if k.endswith("_hex")}
        secret, scope, ch = raw["card_secret_hex"], doc["reader_scope"], raw["challenge_hex"]
        reading, ephemeral = (int.from_bytes(raw[k], "big")
                              for k in ("reading_private_hex", "ephemeral_private_hex"))
        A, E = w.enc65(w.mul(reading, w.G)), w.enc33(w.mul(ephemeral, w.G))
        z = w.mul(reading, w.dec33(E))[0].to_bytes(32, "big")
        self.assertEqual((raw["reading_key_hex"], raw["ephemeral_hex"], raw["shared_x_hex"]), (A, E, z))
        scalar = w.scope_scalar(secret, scope)
        qs = w.enc65(w.mul(int.from_bytes(scalar, "big"), w.G))
        handle = hashlib.sha3_256(b"polaris-pairwise/1" + secret + scope.encode()).digest()
        self.assertEqual((raw["scope_key_scalar_hex"], raw["scope_key_hex"], raw["handle_hex"]),
                         (scalar, qs, handle))
        for case in doc["cases"]:
            with self.subTest(mode=case["mode"], pin=case["pin"]):
                mode = int(case["mode"], 16)
                m = w.message(mode, ch, scope, handle, qs if mode == 0 else b"", E)
                tag = w.tag(w.seal_key(z, E, A), {"normal": 0, "duress": 1}[case["pin"]], m)
                self.assertEqual(case["seal_hex"], (E + tag).hex())
                self.assertEqual(case["response_body_hex"], (m + tag).hex())


if __name__ == "__main__":
    unittest.main()
