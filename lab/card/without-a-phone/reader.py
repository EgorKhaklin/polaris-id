# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/card/without-a-phone/reader.py: the reader at the counter, which has no connection.

It keeps one folder with two files, both fetched while it had a connection:

    office.json     the office this reader accepts: its number, its name, its address and its two public keys
    ended.json      the office's signed list of ended IDs (polaris-revocation-feed/1)

The card profile, the reference reader and polaris-verify decide; this file asks them in order and says the
answer in words. It holds no key of any card: a card is command bytes out and answer bytes back.

    python reader.py update ADDRESS FOLDER    with a connection: fetch the list, and at setup the keys too
    python reader.py counter FOLDER           without one: check the cards that walk.py puts on the reader.
                                              It stops when it finds that it has a connection.
"""
import datetime
import json
import pathlib
import socket
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / "packages" / "polaris-verify")]

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils  # noqa: E402
from polaris_card import card_profile as cp, emulator as em, verifier_device as vd  # noqa: E402
from polaris_verify_cli import verifier  # noqa: E402

DAY = 24 * 60 * 60          # the longest a list may be good for on this reader: it is updated once a night

ACCEPTED = "accepted"
WRONG_PIN = "wrong PIN"
COPIED = "a copy"
UNKNOWN_OFFICE = "unknown office"
FORGED = "forged"
EXPIRED = "past its last day"
OTHER_NUMBER = "another ID's number"
ENDED = "ended"
TOO_OLD = "the reader needs an update"
LIST_NOT_GENUINE = "the reader's list is not genuine"
UNREADABLE = "not a card this reader can read"


def fetch(address):
    """The JSON document at an address of the office."""
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(address, timeout=10) as answer:
        return json.load(answer)


def no_answer_from(address):
    """Why there is no answer from an address of the office, or None when there is one of any kind."""
    try:
        fetch(address)
    except urllib.error.HTTPError:
        pass
    except OSError as why:
        return str(getattr(why, "reason", why))
    return None


def list_path(agency_id):
    """Where an office publishes its signed list: the path of the same route in Polaris."""
    return "/api/v1/revocation-feed/%d" % agency_id


def said(instant):
    """An instant of a signed file, in words."""
    return instant.replace("T", " ").replace("Z", " UTC")


def genuine(call, *given):
    """Whether a signature is good: `call` returns, or it raises."""
    try:
        call(*given)
    except (InvalidSignature, ValueError):
        return False
    return True


class Reader:

    def __init__(self, folder):
        self.office, self.ended = (json.loads((pathlib.Path(folder) / name).read_text(encoding="utf-8"))
                                   for name in ("office.json", "ended.json"))
        self.device = vd.VerifierDevice("counter-1")
        self.p256 = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), bytes.fromhex(self.office["p256_hex"]))
        self.ml_dsa = mldsa.MLDSA65PublicKey.from_public_bytes(bytes.fromhex(self.office["ml_dsa_65_hex"]))

    def list_verdict(self, listed, now):
        return verifier.verify_revocation_feed(listed, now=now, max_window_seconds=DAY,
                                               issuer_key=self.office["ml_dsa_65_hex"])

    def signed_p256(self, digest, signature):
        return genuine(self.p256.verify, signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    def signed_ml_dsa(self, digest, signature):
        return genuine(self.ml_dsa.verify, signature, digest)

    def check(self, card, pin, number, now):
        """(label, words) for a card on the reader, the PIN typed by the person who brought it, and the number
        on that person's slip of paper."""
        listed = self.list_verdict(self.ended, now)
        if not (listed["feed_authentic"] and listed["issuer_matches"]):
            return LIST_NOT_GENUINE, "its list of ended IDs is not signed by the office. Connect it and update it"
        if not listed["fresh"]:
            return TOO_OLD, "its list of ended IDs is from %s and was good until %s. Connect it and update it" % (
                said(self.ended["as_of"]), said(self.ended["expires_at"]))

        try:
            shown = self.device.read_nfc(card, pin)
        except vd.DeviceRefusal as why:
            return (WRONG_PIN, "the card did not open") if "PIN" in str(why) else (UNREADABLE, str(why))

        # The office's signatures on the card: the ML-DSA-65 one has to be there, and each one there has to be good.
        at = int(now.timestamp())
        written = cp.verify_card(shown["card_object"] or b"", verify_classical=self.signed_p256,
                                 verify_pq=self.signed_ml_dsa, require_pq=True, now=at)
        fields = written["fields"]
        if fields is None:
            return UNREADABLE, written["note"]
        if fields["issuing_authority"] != self.office["agency_id"]:
            return UNKNOWN_OFFICE, "the card is from office number %d, and this reader was given the keys of number %d" % (
                fields["issuing_authority"], self.office["agency_id"])
        if written["unexpired"] is False:
            return EXPIRED, "the card's last day has passed"
        if not written["authentic"]:
            return FORGED, "the card names the office, and the office did not sign it"

        # The card's own answer to this reader's question, with the key the office signed for.
        def answered(body, signature):
            return genuine(lambda: ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), fields["card_key_classical"]).verify(
                    em.der_from_raw(signature), body, ec.ECDSA(hashes.SHA256())))
        possession = self.device.decide(shown, verify_card_signature=self.signed_p256,
                                        verify_card_signature_pq=self.signed_ml_dsa, verify_response=answered, now=at)
        if not possession["possession_proven"]:
            return COPIED, "the card does not hold the key that the office signed for"

        # Does the ID still stand? The signed list goes by the ID's number, and the card holds only a
        # fingerprint of it. So the number comes from the slip, and has to be this card's.
        if cp.credential_ref(number) != fields["credential_ref"]:
            return OTHER_NUMBER, "the number on the slip is not the number of the ID on this card"
        if verifier.is_revoked(self.ended, number):
            return ENDED, "this ID is on the office's list of ended IDs of %s" % said(self.ended["as_of"])
        return ACCEPTED, ("signed by the office, and not on its list of ended IDs of %s; the reader knows of nothing "
                          "later" % said(self.ended["as_of"]))


def update(address, folder):
    """With a connection. The keys are fetched once, at setup; the list every time, and kept only when it is
    the office's own, in date, and holds every ID the last one held."""
    folder = pathlib.Path(folder)
    keys, kept = folder / "office.json", folder / "ended.json"
    if not keys.exists():
        keys.write_text(json.dumps(dict(fetch(address + "/keys"), address=address)), encoding="utf-8")
    office = json.loads(keys.read_text(encoding="utf-8"))
    new = fetch(address + list_path(office["agency_id"]))
    found = verifier.verify_revocation_feed(new, max_window_seconds=DAY, issuer_key=office["ml_dsa_65_hex"])
    if not (found["feed_authentic"] and found["issuer_matches"] and found["fresh"]):
        sys.exit("the list was not kept: %s" % (found["note"] or "it is not signed by the office"))
    if kept.exists():
        step = verifier.check_revocation_progression(json.loads(kept.read_text(encoding="utf-8")), new)
        if not step["progresses"]:
            sys.exit("the list was not kept: %s" % step["note"])
    kept.write_text(json.dumps(new), encoding="utf-8")


def route_out():
    """Whether this process has a route to an address outside this computer. A UDP connect asks the kernel for
    a route and sends nothing; both addresses are reserved for documentation."""
    for family, address in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((address, 9))
        except OSError:
            continue
        return True
    return False


def tell(**line):
    print(json.dumps(line), flush=True)


class Contact:
    """The card on the reader. Its bytes travel over this process's own input and output."""

    def transmit(self, command):
        tell(card=command.hex())
        return bytes.fromhex(sys.stdin.readline())


def counter(folder):
    reader = Reader(folder)
    no_answer = no_answer_from(reader.office["address"] + list_path(reader.office["agency_id"]))
    if no_answer is None:
        sys.exit("this reader is meant to run with no network, and the office answered it")
    if route_out():
        sys.exit("this reader is meant to run with no network, and it has a route out")
    tell(no_answer=no_answer)
    for line in sys.stdin:
        asked = json.loads(line)
        now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=asked["days_ahead"])
        tell(answer=reader.check(Contact(), asked["pin"], asked["number"], now))


if __name__ == "__main__":
    if sys.argv[1:2] == ["update"] and len(sys.argv) == 4:
        update(*sys.argv[2:])
    elif sys.argv[1:2] == ["counter"] and len(sys.argv) == 3:
        counter(sys.argv[2])
    else:
        sys.exit(__doc__)
