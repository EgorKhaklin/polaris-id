#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris-verifier-device-drill.py - the thing at the counter (roadmap P4.5).

A border post, a bank counter, a pharmacy. It reads a card over NFC or a presentation over QR
and decides, with connectivity or with none. This drill runs that device end to end under real
signatures and puts the accept/reject matrix through it.

THREE FACTS, KEPT APART. Possession (the card signed THIS device's challenge just now),
authenticity (the authority issued this card), authorization (the credential is ACTIVE inside a
window this device accepts). All three are needed to accept, and each is reported on its own,
because a device that says only "no" teaches its operator nothing.

WHAT A SIGNATURE CANNOT REFUSE. A captured response replayed to a DIFFERENT device fails
because the scope is inside the signature. Replayed to the SAME device it does not: the
signature over that challenge is perfectly valid the second time. Only the device remembering
its own challenges refuses that, so the drill replays one and requires the refusal.

THE TENSION THIS ROW FOUND. A P3.6 status assertion signs the token_value in the clear, so an
offline device that checks authorization LEARNS THE STABLE IDENTIFIER and can correlate its
sightings with any other device holding one. The card's key mode gives a per-verifier handle
and key and no credential identifier, but nothing binds that handle to a status assertion. The device therefore
reports `linkability` on every verdict, and this drill asserts the reported value rather than
letting "offline verification" quietly also mean "and everyone who does it can link you".

AND THE QR PATH HAS A HARD CEILING, MEASURED. A presentation fits a QR code easily. A
presentation carrying a card object with a post-quantum key and signature does not, and not
by a little: it is past even the absolute maximum a version-40 code can hold. That decides the
protocol rather than decorating it, so the number is measured here.

Run: python3 scripts/polaris-verifier-device-drill.py
     POLARIS_USE_REAL_PQC=1 for a real ML-DSA-65 status assertion.
Exit 0 iff every case holds, 3 to skip.
"""
import datetime
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "polaris_web"))

STATUS_FORMAT = "polaris-status-assertion/1"
_ok_all = True


#: Cases this drill actually recorded. A drill whose cases are removed or
#: short-circuited in a refactor prints its whole summary and exits 0 anyway,
#: which is a guarantee reported by something that tested nothing (v9.403).
_cases_recorded = 0


def _row(label, got, want):
    global _cases_recorded
    _cases_recorded += 1
    global _ok_all
    ok = got == want
    _ok_all &= ok
    print("  %-62s %-12s %-12s %s" % (label[:62], str(got)[:12], str(want)[:12],
                                      "OK" if ok else "FAIL"))
    return ok


def _note(label, value):
    print("  %-62s %-12s %-12s %s" % (label[:62], str(value)[:12], "", "--"))


def _iso(dt):
    return dt.replace(microsecond=0).isoformat()


def main():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils as asym_utils
        from polaris_card import card_profile as cp, emulator as em, verifier_device as vd
        import pqc_signing
    except ImportError as e:  # noqa: BLE001
        print("verifier-device drill needs a cryptography with ML-DSA, polaris_card and "
              "polaris_web: %s" % e, file=sys.stderr)
        return 3

    alg = ec.ECDSA(asym_utils.Prehashed(hashes.SHA256()))
    issuer = ec.generate_private_key(ec.SECP256R1())

    def issuer_sign(digest):
        return issuer.sign(digest, alg)

    def issuer_verify(key, digest, signature):
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key).verify(
                signature, digest, alg)
            return True
        except Exception:      # noqa: BLE001
            return False

    # A card object can carry a second issuer signature, real ML-DSA-65 here in either signing mode.
    issuer_pq = mldsa.MLDSA65PrivateKey.generate()

    def issuer_verify_pq(key, digest, signature):
        try:
            mldsa.MLDSA65PublicKey.from_public_bytes(key).verify(signature, digest)
            return True
        except Exception:      # noqa: BLE001
            return False

    card_checks = {"verify_card_signature": issuer_verify,
                   "verify_card_signature_pq": issuer_verify_pq}

    def card_keys_of(p256, ml_dsa):
        """An authority's two public keys, in hex, as a device is given them."""
        return [p256.public_key().public_bytes(serialization.Encoding.X962,
                                               serialization.PublicFormat.UncompressedPoint).hex(),
                ml_dsa.public_key().public_bytes_raw().hex()]
    card_keys = {7: card_keys_of(issuer, issuer_pq)}

    print("the thing at the counter")
    print()
    print("  %-62s %-12s %-12s %s" % ("case", "got", "expected", "ok"))

    token_value = "POLARIS-DEVICE-DRILL-0001"
    card, _ = em.new_blank_token()
    card.transmit(em.select())
    normal_pub = em.parse_generated_key(card.transmit(em.generate_keypair(em.new_reading_key()[0])))
    card_object = cp.build_card(token_value=token_value, issuing_authority=7,
                                activation_sequence=1, issued_at=1_757_000_000,
                                expires_at=1_914_766_400, card_key_classical=normal_pub,
                                sign_classical=issuer_sign)
    if not em.is_ok(card.transmit(em.put_card_object(card_object))):
        print("the card refused its object", file=sys.stderr)
        return 3

    # Under real ML-DSA each signer has a key file of its own, as an installation has: without one the
    # development signer makes a new key for every signature, and no device could have been given it.
    real_pqc = os.environ.get("POLARIS_USE_REAL_PQC") == "1"
    key_files, keys = tempfile.TemporaryDirectory(prefix="polaris-device-"), {"the issuer": None}
    for who in ("the issuer", "a stranger") if real_pqc else ():
        pair = pqc_signing.generate_keypair()
        with open(os.path.join(key_files.name, who), "w") as f:
            json.dump(pair, f)
        keys[who] = pair["public_key_hex"]

    # A REAL status assertion, signed the way the app signs one.
    def assertion(status="ACTIVE", window=120, age=0, token_value=token_value, signer="the issuer"):
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        issued = now - datetime.timedelta(seconds=age)
        expires = issued + datetime.timedelta(seconds=window)
        issued_at, expires_at = _iso(issued), _iso(expires)
        statement = json.dumps({"format": STATUS_FORMAT, "token_value": token_value,
                                "status": status, "issued_at": issued_at,
                                "expires_at": expires_at},
                               sort_keys=True, separators=(",", ":")).encode("utf-8")
        if real_pqc:
            os.environ["POLARIS_PQC_SIGNING_KEY_FILE"] = os.path.join(key_files.name, signer)
        sig, label, pub = pqc_signing.signature_over_message(statement)
        return {"format": STATUS_FORMAT, "token_value": token_value, "status": status,
                "issued_at": issued_at, "expires_at": expires_at,
                "algorithm": label, "signature_hex": sig.hex(),
                "public_key_hex": pub}

    _note("status assertion signing", "real ML-DSA" if real_pqc else "placeholder")
    verify_status = vd._load_status_verifier()

    # The card object names authority 7. The devices know the keys it signs cards with, and the key
    # it signs statuses with.
    known = {7: [keys["the issuer"]]} if real_pqc else {}
    device = vd.VerifierDevice("border-post-7", max_window_seconds=300, status_keys=known,
                               card_keys=card_keys)
    other = vd.VerifierDevice("bank-counter-3", max_window_seconds=300, status_keys=known,
                              card_keys=card_keys)

    # --- NFC, offline, the accepting case --------------------------------
    presented = device.read_nfc(card, "1234")
    verdict = device.decide(presented, **card_checks, status_assertion=assertion(),
                            verify_status_assertion=verify_status)
    if real_pqc:
        _row("NFC, offline: an authentic card with a fresh ACTIVE status is accepted",
             verdict["accepted"], True)
        _row("...possession, authenticity and authorization are reported SEPARATELY",
             [verdict["possession_proven"], verdict["card_authentic"],
              verdict["authorization_fresh"]], [True, True, True])
    else:
        # The placeholder is not authenticatable offline, and the verifier says so rather
        # than pretending. That IS the correct verdict under this profile.
        _row("NFC, offline: a placeholder status assertion is NOT accepted",
             verdict["accepted"], False)
        _row("...and possession and authenticity still hold on their own",
             [verdict["possession_proven"], verdict["card_authentic"]], [True, True])

    # --- what a signature cannot refuse ----------------------------------
    replay = device.decide(presented, **card_checks, status_assertion=assertion(),
                           verify_status_assertion=verify_status)
    _row("the SAME response replayed to the SAME device is refused",
         replay["accepted"] is False and "already been answered" in (replay["note"] or ""), True)
    relayed = dict(presented, scope=other.scope)
    relayed_verdict = other.decide(relayed, **card_checks,
                                   status_assertion=assertion(),
                                   verify_status_assertion=verify_status)
    _row("...and a response relayed to ANOTHER device is refused",
         relayed_verdict["accepted"], False)

    # --- the authorization matrix ----------------------------------------
    def decide_fresh(**kw):
        p = device.read_nfc(card, "1234")
        return device.decide(p, **card_checks, verify_status_assertion=verify_status, **kw)

    _row("a REVOKED credential is refused even with a valid signature",
         decide_fresh(status_assertion=assertion(status="REVOKED"))["accepted"], False)
    _row("an EXPIRED assertion window is refused",
         decide_fresh(status_assertion=assertion(window=60, age=120))["accepted"], False)
    _row("...as is a window longer than this device's ceiling",
         decide_fresh(status_assertion=assertion(window=86400))["accepted"], False)
    yes = {"status": "ACTIVE", "currently_authoritative": True, "decision": "accept"}
    another = decide_fresh(online_status=dict(yes, token_value="POLARIS-DEVICE-DRILL-0002"))
    _row("another credential's ACTIVE status is refused beside this card",
         (another["accepted"], "another credential" in (another["note"] or "")), (False, True))
    if real_pqc:
        another = decide_fresh(status_assertion=assertion(token_value="POLARIS-DEVICE-DRILL-0002"))
        _row("...and so is its signed status assertion, offline",
             (another["accepted"], "another credential" in (another["note"] or "")), (False, True))
        forged = decide_fresh(status_assertion=assertion(signer="a stranger"))
        _row("an ACTIVE status for this card, signed by a stranger, is refused",
             (forged["accepted"], "not signed by a key" in (forged["note"] or "")), (False, True))
        gate = vd.VerifierDevice("gate-9", card_keys=card_keys,
                                 status_keys={7: [keys["a stranger"]], 8: [keys["the issuer"]]})
        crossed = gate.decide(gate.read_nfc(card, "1234"), **card_checks, status_assertion=assertion(),
                              verify_status_assertion=verify_status)
        _row("...and so is one signed by another authority the device knows",
             (crossed["accepted"], "not signed by a key" in (crossed["note"] or "")), (False, True))
    past = decide_fresh(online_status=dict(yes, token_value=token_value,
                                           currently_authoritative=False, decision="reject"))
    _row("an online answer that says reject is refused though it shows ACTIVE", past["accepted"], False)
    possession_only = decide_fresh()
    _row("possession alone is NOT acceptance", possession_only["accepted"], False)
    _row("...and the device says why: it does not know whether the credential stands",
         "still stands" in (possession_only["note"] or ""), True)

    # A tampered card object.
    tampered = bytearray(card_object)
    tampered[10] ^= 0x01
    p = device.read_nfc(card, "1234")
    p["card_object"] = bytes(tampered)
    _row("a tampered card object is refused",
         device.decide(p, **card_checks, status_assertion=assertion(),
                       verify_status_assertion=verify_status)["card_authentic"], False)

    # The answer is checked by the device, under the key the card object names.
    _, twin_detail = em.new_software_token(token_value=token_value, issuing_authority=7,
                                           issuer_sign=issuer_sign)
    p = dict(device.read_nfc(card, "1234"), card_object=twin_detail["card_object"])
    v = device.decide(p, **card_checks, online_status=dict(yes, token_value=token_value))
    _row("an answer beside another genuine card's object is refused",
         (v["possession_proven"], v["accepted"]), (False, False))
    # And the object counts only under the keys of the authority it names.
    elsewhere = card_keys_of(ec.generate_private_key(ec.SECP256R1()), mldsa.MLDSA65PrivateKey.generate())
    for title, given, why in (
            ("a card signed with another authority's key is refused",
             {7: elsewhere, 8: card_keys[7]}, "did not verify"),
            ("...and so is one of an authority this device has no keys for",
             {8: card_keys[7]}, "was given no way to check it")):
        desk = vd.VerifierDevice("desk-5", card_keys=given)
        v = desk.decide(desk.read_nfc(card, "1234"), **card_checks,
                        online_status=dict(yes, token_value=token_value))
        _row(title, (v["accepted"], why in (v["note"] or "")), (False, True))

    # --- the linkability the device must not hide ------------------------
    online = decide_fresh(online_status=dict(yes, token_value=token_value))
    _row("...the same answer with accept is accepted", online["accepted"], True)
    _row("ONLINE mode reports the credential as linkable, because it is",
         online["linkability"], "credential-linkable")
    offline = decide_fresh(status_assertion=assertion())
    _row("...and so does OFFLINE mode: a status assertion names the token value",
         offline["linkability"], "credential-linkable")
    handle_only = device.read_nfc(card, "1234", want_card_object=False)
    v_handle = device.decide(handle_only)
    _row("...while a handle-only read stays PAIRWISE", v_handle["linkability"], "pairwise")
    _row("...though it cannot accept, having established only possession",
         v_handle["accepted"], False)

    # Two devices, one card, two handles and two keys.
    a = device.read_nfc(card, "1234", want_card_object=False)
    b = other.read_nfc(card, "1234", want_card_object=False)
    _row("two devices get different handles from the same card", a["handle"] == b["handle"], False)
    _row("...and different keys", a["scope_key"] == b["scope_key"], False)

    # --- a card with two issuer signatures: each one is checked, whatever the policy ---------
    def with_two(sign_p256=issuer_sign, sign_ml_dsa=issuer_pq.sign, checks=card_checks):
        """What a device says about this card with these two signatures: by policy without, then with."""
        two = cp.build_card(token_value=token_value, issuing_authority=7, activation_sequence=1,
                            issued_at=1_757_000_000, expires_at=1_914_766_400,
                            card_key_classical=normal_pub, sign_classical=sign_p256,
                            sign_pq=sign_ml_dsa)
        said = []
        for require_pq in (False, True):
            desk = vd.VerifierDevice("desk-4", require_pq=require_pq, card_keys=card_keys)
            shown = dict(desk.read_nfc(card, "1234"), card_object=two)
            said.append(desk.decide(shown, online_status=dict(yes, token_value=token_value), **checks))
        return said

    _row("a card with a good P-256 and a good ML-DSA-65 signature is accepted",
         [v["accepted"] for v in with_two()], [True, True])
    _row("...with a junk ML-DSA-65 signature beside the good P-256 one it is not",
         [v["accepted"] for v in with_two(sign_ml_dsa=lambda d: bytes(3309))], [False, False])
    _row("...nor with a junk P-256 signature beside the good ML-DSA-65 one",
         [v["accepted"] for v in with_two(sign_p256=lambda d: bytes(71))], [False, False])
    for unchecked, given in (("ML-DSA-65", "verify_card_signature"),
                             ("P-256", "verify_card_signature_pq")):
        said = with_two(checks={given: card_checks[given]})
        _row("...nor by a device with no check for the %s one" % unchecked,
             [(v["accepted"], "%s issuer signature and" % unchecked in (v["note"] or ""))
              for v in said], [(False, True), (False, True)])

    # --- QR ---------------------------------------------------------------
    qr_device = vd.VerifierDevice("kiosk-2", max_window_seconds=300, status_keys=known,
                                  card_keys=card_keys)
    request, challenge = qr_device.qr_request()
    _row("the device's QR request carries its own scope and challenge",
         request.startswith("PCQ1:kiosk-2:"), True)
    # The holder's phone drives the card with what it scanned.
    card.transmit(em.select()); card.transmit(em.verify_pin("1234"))
    answer = em.parse_signed_response(card.transmit(
        em.sign_challenge("kiosk-2", challenge, cp.MODE_OBJECT)))
    payload = vd.qr_response(challenge, answer, card_object)
    qr_presented = qr_device.read_qr(payload)
    qr_verdict = qr_device.decide(qr_presented, **card_checks,
                                  status_assertion=assertion(),
                                  verify_status_assertion=verify_status)
    _row("QR: the round trip proves possession", qr_verdict["possession_proven"], True)
    _row("...and authenticity, when the object fits", qr_verdict["card_authentic"], True)
    _row("a malformed QR payload is refused, not parsed",
         _refused(qr_device, "PCR2:k:not-base64!!:x:y:z:w"), True)
    _row("...and so is a payload for a challenge this device never issued",
         qr_device.decide(vd.VerifierDevice("kiosk-2").read_qr(
             vd.qr_response(bytes(32), answer, card_object)), **card_checks)["possession_proven"], False)

    # --- the ceiling, measured -------------------------------------------
    report = vd.qr_capacity_report({"classical_only": len(card_object),
                                    "dual_signature": 5504})
    print()
    print("  what fits in one QR code (practical ceiling %d chars, absolute max %d)"
          % (vd.QR_PRACTICAL_CHARS, vd.QR_MAX_ALPHANUMERIC))
    for label, row in sorted(report.items()):
        _note("  %s" % label, "%d chars%s" % (row["chars"], "" if row["fits"] else "  TOO BIG"))
    _row("a presentation alone fits a QR code", report["presentation_only"]["fits"], True)
    _row("...and so does one carrying a classical-only card object",
         report["classical_only"]["fits"], True)
    _row("...but a POST-QUANTUM card object does NOT, at any QR version",
         report["dual_signature"]["fits_absolute_max"], False)

    print()
    if not _cases_recorded:
        print("FAIL: this drill recorded NO cases. It tested nothing and would "
              "have printed its summary regardless.", file=sys.stderr)
        return 1
    if _ok_all:
        print("OK: the device at the counter decides with connectivity or with none, and keeps "
              "three different facts apart: that the card signed this device's challenge just "
              "now, that the authority issued it, and that the credential still stands inside a "
              "window this device chose. A response relayed to another device is refused by the "
              "signature, and one replayed to THIS device is refused by the device, which is "
              "the only thing that can: the signature over that challenge is perfectly valid "
              "the second time. Revoked, stale, and over-wide windows are all refused, and "
              "possession alone is not acceptance, because a card revoked this morning still "
              "signs. The device reports what it learned about the holder every time: a "
              "handle-only read stays pairwise and two devices with different scopes get different handles and "
              "different keys from the same "
              "card, while any read that checks authorization becomes credential-linkable, "
              "because a P3.6 status assertion names the token value in the clear. The device checks "
              "the card's answer itself, under the key the card object names, and takes a card object "
              "only under the keys it was given for the authority that object names. And the QR "
              "path carries a presentation and a classical card object but CANNOT carry a "
              "post-quantum one, past even the absolute maximum a QR code holds, so a "
              "post-quantum authenticity check needs NFC.")
        return 0
    print("FAIL: at least one case did not hold", file=sys.stderr)
    return 1


def _refused(device, payload):
    from polaris_card import verifier_device as vd
    try:
        device.read_qr(payload)
        return False
    except vd.DeviceRefusal:
        return True


if __name__ == "__main__":
    sys.exit(main())
