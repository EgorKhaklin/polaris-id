# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris_card/verifier_device.py - the reference verifier device (roadmap P4.5).

What a border post, a bank counter or a pharmacy actually runs. It reads a card over NFC or a
presentation over QR, and decides, online or with no connectivity at all.

THREE DIFFERENT FACTS, KEPT APART. A verdict that collapses them is a verdict somebody acts on
without knowing what was checked:

  POSSESSION. The holder's card signed this device's challenge just now. Establishes that the
  card is present, and nothing else.
  AUTHENTICITY. The card object carries the issuing authority's signature. Establishes that the
  authority issued this card, and says nothing about whether it still stands.
  AUTHORIZATION. The credential is ACTIVE as of an instant inside a window the device accepts.
  This is the one that changes after issuance, and the only one that can go stale.

All three are required to accept. They are reported separately because a device that says only
"accepted" teaches its operator nothing about what a failure meant.

THE TENSION THIS ROW FOUND, AND DOES NOT HIDE. A status assertion (P3.6) signs the
`token_value` in the clear, because that is what binds it to a credential. So an offline device
that checks authorization LEARNS THE STABLE IDENTIFIER, and two such devices can tell they saw
the same person. The card's key mode gives a per-verifier pairwise handle and no credential
identifier, but nothing binds that handle to a status assertion, so a device using it alone cannot check
authorization offline.

The device therefore reports `linkability` on every verdict, as one of:

  "pairwise"            the device learned a handle and a key scoped to itself
  "credential-linkable" the device learned a stable credential identifier, so it can correlate
                        its own sightings with any other device holding the same. A card object
                        in hand is one: it carries a reference and a key
  "unknown"             nothing was established

That is a property of the P3.6 protocol, not of this file, and closing it means a status
assertion keyed to something other than the token value. Reporting it is what stops "offline
verification" from quietly meaning "offline verification, and by the way everyone who does it
can now link you".

See docs/design/verifier-device.md.
"""
from __future__ import annotations

import base64
import os
import re
import secrets

try:
    from polaris_card import card_profile as cp, emulator as em   # type: ignore
except ImportError:                      # pragma: no cover - the flat layout
    import card_profile as cp            # type: ignore
    import emulator as em                # type: ignore

CHALLENGE_BYTES = 32
QR_REQUEST_PREFIX = "PCQ1"               # device to holder: scope and challenge
QR_RESPONSE_PREFIX = "PCR2"              # holder to device: mode, answer, scope key or card object

# A QR code holds at most 2,953 bytes of binary or 4,296 alphanumeric characters, at version 40
# with the lowest error correction, which is already past what a phone screen renders and a
# handheld scanner reads reliably. The number matters: see `qr_capacity_report`.
QR_MAX_ALPHANUMERIC = 4296
QR_PRACTICAL_CHARS = 1800                # what a phone renders and a scanner reads in one go


class DeviceRefusal(Exception):
    """The device refused to proceed. Distinct from a verdict of not-accepted: this means the
    exchange itself was malformed or replayed, and no verdict was reached."""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    # The decoder drops a character it does not know, so the text is held to the alphabet first.
    if not re.fullmatch("[A-Za-z0-9_-]*={0,2}", text):
        raise ValueError("a character outside the alphabet")
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _names_card(status: dict, card_ref: bytes) -> bool:
    """Whether a status names the credential of the card whose object carries `card_ref`: by token
    value, by reference (bytes or hex), or by both, and then both have to match."""
    token_value, reference = status.get("token_value"), status.get("credential_ref")
    found = []
    if token_value is not None:
        try:
            found.append(isinstance(token_value, str) and cp.credential_ref(token_value) == card_ref)
        except UnicodeEncodeError:       # a lone surrogate: JSON allows it and no credential has one
            return False
    if reference is not None:
        found.append(reference in (card_ref, card_ref.hex()))
    return bool(found) and all(found)


# What a reading leaves the device holding, by mode: key mode hands over a handle and a key for
# this scope alone; object mode hands over the card object, with a reference and a key that are
# the same at every reader.
LINKABILITY = {cp.MODE_KEY: "pairwise", cp.MODE_OBJECT: "credential-linkable"}


def _card_answered(card_key: bytes, body: bytes, signature: bytes) -> bool:
    """Whether `signature` is the card's own over `body`: ECDSA P-256 with SHA-256, raw r||s, under
    `card_key`.

    The device checks this itself, with the key the answer's mode names, and takes neither the
    check nor the key from its caller."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), card_key).verify(
            em.der_from_raw(signature), body, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


class VerifierDevice:
    """One device, one scope. The scope is what makes its pairwise handles its own."""

    def __init__(self, scope: str, *, max_window_seconds: int | None = 300,
                 require_pq: bool = False, status_keys=None, card_keys=None):
        if not scope:
            raise ValueError("a device must have a scope, or its handles are nobody's")
        self.scope = scope
        self.max_window_seconds = max_window_seconds
        self.require_pq = require_pq
        #: {issuing authority: the public keys, in hex, it signs status assertions with}. A key the
        #: device was not given vouches for nothing, so without this no offline status is accepted.
        self.status_keys = status_keys or {}
        #: {issuing authority: the public keys, in hex, it signs card objects with}: 65 bytes for
        #: P-256 (SEC1 uncompressed) and 1,952 for ML-DSA-65. A key the device was not given vouches
        #: for nothing, so without this no card object is authentic.
        self.card_keys = {authority: [bytes.fromhex(key) for key in keys]
                          for authority, keys in (card_keys or {}).items()}
        self._open: set[bytes] = set()
        self._spent: set[bytes] = set()

    # -- the challenge ----------------------------------------------------
    def challenge(self) -> bytes:
        """A fresh challenge, remembered until it is used exactly once.

        The signature binds the challenge, which stops a captured response being replayed to a
        DIFFERENT device. Retiring it here is what stops one being replayed to THIS device,
        which the signature cannot help with because the signature over that challenge is
        perfectly valid the second time."""
        c = secrets.token_bytes(CHALLENGE_BYTES)
        self._open.add(c)
        return c

    def _retire(self, challenge: bytes):
        if challenge in self._spent:
            raise DeviceRefusal(
                "this challenge has already been answered. The signature over it is still "
                "valid, which is exactly why the device has to remember: a replay to the same "
                "device is not something a signature can refuse")
        if challenge not in self._open:
            raise DeviceRefusal("this device did not issue that challenge")
        self._open.discard(challenge)
        self._spent.add(challenge)

    # -- NFC --------------------------------------------------------------
    @staticmethod
    def _ask(card, command: bytes) -> bytes:
        """The card's response to one command. Fewer than two bytes carry no status word."""
        response = card.transmit(command)
        if len(response) < 2:
            raise DeviceRefusal("the card's response carries no status word")
        return response

    def read_nfc(self, card, pin: str, *, want_card_object: bool = True) -> dict:
        """Drive a card over APDUs. The PIN comes from the holder at a pinpad, not from here.

        `want_card_object` is the difference between the two modes. With it, the device asks
        for the signed object and can check authenticity itself, and the card answers with the key
        that object names. Without it, the device gets a pairwise handle, the card's key for this
        scope, a seal it does not read and a signature."""
        challenge = self.challenge()
        if not em.is_ok(self._ask(card, em.select())):
            raise DeviceRefusal("the card did not answer SELECT")
        pin_response = self._ask(card, em.verify_pin(pin))
        if not em.is_ok(pin_response):
            # Reported, never interpreted. The device cannot tell a wrong PIN from a duress
            # one because both correct PINs answer 0x9000, and that is the design.
            raise DeviceRefusal("the card did not accept the PIN (status 0x%04x)"
                                % em.status_word(pin_response))
        mode = cp.MODE_OBJECT if want_card_object else cp.MODE_KEY
        signed = self._ask(card, em.sign_challenge(self.scope, challenge, mode))
        parsed = em.parse_signed_response(signed)
        if parsed is None:
            raise DeviceRefusal("the card did not produce a presentation")
        card_object = None
        if want_card_object:
            response = self._ask(card, em.get_card_object())
            if em.is_ok(response):
                card_object = em.payload(response)
        return {"transport": "nfc", "mode": mode, "scope": self.scope, "challenge": challenge,
                "card_object": card_object, **parsed}

    # -- QR ---------------------------------------------------------------
    def qr_request(self) -> tuple[str, bytes]:
        """What the device DISPLAYS: its scope and a fresh challenge. Returns (text, challenge).

        A card has no screen, so the QR path is the holder's phone: it scans this, asks the
        card to sign, and shows the answer back. The device is the one that must supply the
        challenge, because a challenge the holder chose is not a challenge."""
        challenge = self.challenge()
        return "%s:%s:%s" % (QR_REQUEST_PREFIX, self.scope, _b64(challenge)), challenge

    def read_qr(self, payload: str) -> dict:
        """Parse what the holder's phone showed back. Never trusts its length or its shape."""
        if not isinstance(payload, str) or not payload.startswith(QR_RESPONSE_PREFIX + ":"):
            raise DeviceRefusal("not a %s presentation" % QR_RESPONSE_PREFIX)
        parts = payload.split(":")
        if len(parts) != 7 or parts[1] not in ("k", "o"):
            raise DeviceRefusal("a QR presentation is prefix:mode:challenge:handle:seal:"
                                "signature and then the scope key (mode k) or the card "
                                "object (mode o)")
        try:
            challenge, handle, seal, signature, last = (_unb64(p) for p in parts[2:])
        except (ValueError, TypeError) as exc:
            raise DeviceRefusal("the QR payload is not valid base64url: %s" % exc) from exc
        key_mode = parts[1] == "k"
        return {"transport": "qr", "mode": cp.MODE_KEY if key_mode else cp.MODE_OBJECT,
                "scope": self.scope, "challenge": challenge, "handle": handle, "seal": seal,
                "signature": signature, "scope_key": last if key_mode else b"",
                "card_object": None if key_mode else last}

    # -- the decision -----------------------------------------------------
    def _issuer_check(self, authority, key_length, check):
        """The profile's `(digest, signature) -> bool` for one algorithm, held to the card keys this
        device was given for `authority`. None without a check or without a key, and the profile
        then refuses the signature as one nobody checked."""
        keys = [key for key in self.card_keys.get(authority, ()) if len(key) == key_length]
        if check is None or not keys:
            return None
        return lambda digest, signature: any(check(key, digest, signature) for key in keys)

    def decide(self, presented: dict, *, verify_card_signature=None,
               verify_card_signature_pq=None, status_assertion=None,
               online_status=None, verify_status_assertion=None, now=None) -> dict:
        """Reach a verdict. Offline when `status_assertion` is given, online with `online_status`;
        given both, both have to hold.

        The card's answer to the challenge is checked here, by the device itself: under the key the
        card object names in object mode, and in key mode under the key the card handed over for
        this device's scope. A caller supplies neither the check nor the key.

        The other two signatures have a verifier already: the card object goes to the profile's own
        and the status assertion to the detached one. The detached one is handed the keys in
        `status_keys` for the authority the card object names.

        A card object can carry two issuer signatures. `verify_card_signature` checks the P-256
        one and `verify_card_signature_pq` the ML-DSA-65 one, each given a public key, the 32-byte
        digest and the signature. The key is one of `card_keys` for the authority the card object
        names. A card with a signature the device was given no check or no key for is refused.

        `online_status` is what POST /api/v1/verify answered, with the token value that was asked
        about added as `token_value`: the answer itself does not name the credential."""
        v = {"possession_proven": False, "card_authentic": None, "status": None,
             "authorization_fresh": None, "accepted": False, "mode": None,
             "linkability": "unknown", "handle": None, "card_key": None, "note": None}
        mode = presented.get("mode")
        if not isinstance(mode, int) or mode not in LINKABILITY:
            v["note"] = "the presentation does not say whether it is key mode or object mode"
            return v
        proof = "scope_key" if mode == cp.MODE_KEY else "card_object"
        for field in ("challenge", "handle", "seal", "signature", "scope", proof):
            if not presented.get(field):
                v["note"] = "the presentation is missing %s" % field
                return v
        wrong = cp.misshapen(presented)
        if wrong is None and not isinstance(presented[proof], bytes):
            wrong = proof
        if wrong:
            v["note"] = "the presentation's %s is not of the type an answer has" % wrong
            return v
        if mode == cp.MODE_KEY and presented.get("card_object") is not None:
            v["linkability"] = LINKABILITY[cp.MODE_OBJECT]      # the device has read it
            v["note"] = ("a card object lies beside a key-mode answer, and such an answer is not "
                         "signed with the key a card object names")
            return v
        if presented["scope"] != self.scope:
            v["note"] = ("this presentation was made for scope %r, not this device's %r. A "
                         "response relayed from another verifier is not a presentation to this "
                         "one" % (presented["scope"], self.scope))
            return v
        try:
            self._retire(presented["challenge"])
        except DeviceRefusal as exc:
            v["note"] = str(exc)
            return v
        # Recorded before anything is verified, for the reason the status assertion below has.
        if mode == cp.MODE_OBJECT:
            v["linkability"] = LINKABILITY[mode]

        # POSSESSION. The card signed THIS device's challenge, its scope, the handle and the
        # seal, under the key this mode names: the one the card object carries, or the one the
        # card handed over for this scope. The device never supplies a key of its own, because
        # an answer checked under any other key says nothing about this card object.
        card = None
        try:
            if mode == cp.MODE_KEY:
                card_key = presented["scope_key"]
            else:
                card = cp.decode(presented["card_object"])
                card_key = card["card_key_classical"]
        except cp.CardProfileError as exc:
            v["card_authentic"] = False
            v["note"] = str(exc)
            return v
        try:
            # The scope key as it was shown, in both modes: an object-mode answer has none, and the
            # profile refuses one that brings one along.
            body = cp.response_body(mode, presented["challenge"], presented["scope"],
                                    presented["handle"], presented["scope_key"], presented["seal"])
        except cp.CardProfileError as exc:
            v["note"] = str(exc)
            return v
        try:
            answered = _card_answered(card_key, body, presented["signature"])
        except ImportError as exc:
            v["note"] = "this device has no way to check the card's response: %s" % exc
            return v
        if not answered:
            v["note"] = "the card's response did not verify"
            return v
        v["possession_proven"] = True
        v["handle"] = presented["handle"]
        v["card_key"] = card_key
        v["linkability"] = LINKABILITY[mode]

        # AUTHENTICITY, when the device asked for the object: under the keys the device was given for
        # the authority the object names, and no other authority's.
        authority = None
        if card is not None:
            authority = card["issuing_authority"]
            verdict = cp.verify_card(
                presented["card_object"],
                verify_classical=self._issuer_check(authority, cp.CLASSICAL_KEY_LEN,
                                                    verify_card_signature),
                verify_pq=self._issuer_check(authority, cp.PQ_KEY_LEN, verify_card_signature_pq),
                require_pq=self.require_pq, now=now)
            v["card_authentic"] = verdict["authentic"]
            if not verdict["authentic"]:
                v["note"] = verdict["note"] or "the card object did not verify"
                return v

        # AUTHORIZATION.
        if online_status is not None and (online_status.get("token_value")
                                          or online_status.get("credential_ref")):
            v["linkability"] = "credential-linkable"
        if status_assertion is not None:
            v["mode"] = "offline"
            if status_assertion.get("token_value"):
                # Recorded BEFORE the assertion is verified, and that ordering is the point.
                # The device read the token value off the assertion the moment it held it. A
                # verdict that reported linkability only when the check SUCCEEDED would be
                # accounting for what the device accepted rather than for what it learned, and
                # a failed verification does not un-disclose an identifier.
                v["linkability"] = "credential-linkable"
            if verify_status_assertion is None:
                v["note"] = "no status-assertion verifier was supplied"
                return v
            sv = verify_status_assertion(status_assertion, now=now,
                                         max_window_seconds=self.max_window_seconds,
                                         anchor_keys=self.status_keys.get(authority, ()))
            if not sv.get("status_authentic"):
                v["note"] = sv.get("note") or "the status assertion did not verify"
                return v
            # Anybody can sign ACTIVE with a key of their own. And with two authorities known, the
            # second one's word must not stand for a card of the first.
            if sv.get("issuer_trusted") is not True:
                v["note"] = ("the status is not signed by a key this device was given for the "
                             "authority the card object names")
                return v
            v["status"] = sv.get("status")
            v["authorization_fresh"] = sv.get("fresh")
            if not sv.get("fresh"):
                v["note"] = sv.get("note") or "the status assertion is not fresh enough"
                return v
        elif online_status is not None:
            v["mode"] = "online"
            v["status"] = online_status.get("status")
            v["authorization_fresh"] = True
        else:
            v["note"] = ("possession was proven and nothing else. Without a status assertion "
                         "or an online check this device does not know whether the credential "
                         "still stands, and a card that was revoked this morning still signs")
            return v

        # The status has to be THIS card's. Each of the two can verify on its own and be about
        # different credentials, so the names in the status are compared with the card object's.
        if card is not None:
            for said in (s for s in (status_assertion, online_status) if s is not None):
                if not _names_card(said, card["credential_ref"]):
                    v["status"] = v["authorization_fresh"] = None
                    v["note"] = "the status is about another credential, or names none"
                    return v

        if v["status"] != "ACTIVE":
            v["note"] = "the credential is %s" % (v["status"] or "of unknown status")
            return v
        if online_status is not None and not (online_status.get("status") == "ACTIVE"
                                              and online_status.get("currently_authoritative") is True
                                              and online_status.get("decision") == "accept"):
            # ACTIVE is the stored status. Past its date a credential still has it. And an answer
            # that leaves its decision out has not said yes.
            v["note"] = "the authority does not stand behind the credential now"
            return v
        if card is None:
            v["note"] = ("authorization holds but the device never saw a signed card object, "
                         "so it has not established that this authority issued this card")
            return v
        v["accepted"] = True
        return v


# ---------------------------------------------------------------------------
# The QR path's hard limit, measured rather than asserted
# ---------------------------------------------------------------------------
def qr_response(challenge: bytes, answer: dict, card_object=None) -> str:
    """What the phone shows back. `answer` is `emulator.parse_signed_response`'s; the last part
    is the scope key in key mode and the card object in object mode."""
    key_mode = card_object is None
    return ":".join([QR_RESPONSE_PREFIX, "k" if key_mode else "o", _b64(challenge),
                     _b64(answer["handle"]), _b64(answer["seal"]), _b64(answer["signature"]),
                     _b64(answer["scope_key"] if key_mode else card_object)])


def qr_capacity_report(card_object_sizes: dict) -> dict:
    """What fits in one QR code, and what does not.

    A presentation alone is small. A presentation carrying the CARD OBJECT is not, once the
    object holds a post-quantum key and a post-quantum signature, and the difference decides
    the protocol: a device that cannot receive the card object over QR cannot establish
    authenticity over QR, and must either read the card over NFC or accept a narrower verdict.
    This is measured here so the design records a number instead of an impression."""
    blank = {"handle": bytes(cp.HANDLE_LEN), "seal": bytes(cp.SEAL_LEN), "signature": bytes(64),
             "scope_key": bytes(cp.SCOPE_KEY_LEN)}
    base = len(qr_response(bytes(CHALLENGE_BYTES), blank))
    rows = {"presentation_only": {"chars": base, "fits": base <= QR_PRACTICAL_CHARS}}
    for label, size in sorted(card_object_sizes.items()):
        n = len(qr_response(bytes(CHALLENGE_BYTES), blank, bytes(size)))
        rows[label] = {"chars": n, "card_object_bytes": size,
                       "fits": n <= QR_PRACTICAL_CHARS,
                       "fits_absolute_max": n <= QR_MAX_ALPHANUMERIC}
    return rows


def _load_status_verifier():
    """The detached verifier's verify_status_assertion, loaded by path.

    A device is allowed a heavier dependency than the profile is; what it is not allowed is a
    SECOND implementation of a decision the detached verifier already makes, which would be
    two answers to one question with nothing saying which is right."""
    import importlib.util
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, "scripts", "polaris-verify.py")
    spec = importlib.util.spec_from_file_location("polaris_verify_device", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.verify_status_assertion
