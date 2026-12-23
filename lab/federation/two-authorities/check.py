# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/federation/two-authorities/check.py: a checker who trusts one authority and has no network.

two-authorities.sh runs it in a container started with `--network none`, where the only Polaris code
is polaris-verify from PyPI. It reads one folder of saved files:

    names.json              what the two authorities are called, for the printed words only
    trusted-key.hex         the one key this checker trusts: the vouching authority's
    credential.json         the credential, issued by the other authority
    statement.json          the vouching authority's signed statement of whom it trusts, and where
    trust-list.json         its signed list of keys and their standing; trust-list-after.json: later
    revocations.json        the issuer's signed list of revocations;    revocations-after.json: later

The first case is accepted. Every other case changes one thing about it, and must be refused for the
reason that change gives. polaris-verify decides each case; this file chooses the inputs, and asks
polaris-verify about each document to say in words which one the answer came from.

    python check.py FOLDER          exit 0 when every answer and its reason are the expected ones,
                                    3 when one is not, 1 when a file cannot be read
"""
import datetime
import hashlib
import json
import os
import socket
import sys

import polaris_verify_cli
from cryptography.hazmat.primitives.asymmetric import mldsa
from polaris_verify_cli import verifier

BANKING, EMPLOYMENT = 1, 2
CONTEXTS = {BANKING: "BANKING", EMPLOYMENT: "EMPLOYMENT"}

# The seven answers the cases expect. Any other answer has a label of its own (see `document`), or
# none, and is not what any case expects.
ACCEPTED = "accepted"
FORGED = "forged"
REVOKED = "revoked"
WRONG_CONTEXT = "wrong context"
UNKNOWN_ISSUER = "unknown issuer"
KEY_COMPROMISED = "the issuer's key is not trusted"
STATEMENT_EXPIRED = "the statement is out of date"


def stop(message):
    """End with one line and exit code 1."""
    sys.stdout.flush()
    sys.exit(message)


def no_route_out():
    """True when this container has no route to an address outside it. A UDP connect asks the kernel for
    a route and sends nothing; both addresses are reserved for documentation."""
    for family, address in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((address, 9))
        except OSError:
            continue
        return False
    return True


def read_text(folder, name):
    try:
        with open(os.path.join(folder, name), encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError) as e:
        stop("%s cannot be read: %s" % (name, getattr(e, "strerror", None) or "it is not text"))


def read_json(folder, name):
    text = read_text(folder, name)
    try:
        found = json.loads(text)
    except (ValueError, RecursionError) as e:
        stop("%s is damaged, it is not valid JSON: %s" % (name, e))
    if not isinstance(found, dict):
        stop("%s is damaged, it is not a JSON object" % name)
    return found


def words_in(found, field, name):
    """The text in one field of a file, which must be there."""
    if not isinstance(found.get(field), str) or not found[field]:
        stop('%s is damaged, it has no "%s"' % (name, field))
    return found[field]


def stranger_credential():
    """A credential whose signature is genuine, by an issuer nobody here has heard of: the key is
    minted now, in this container."""
    key = mldsa.MLDSA65PrivateKey.generate()
    serial = "TKN-STRANGER-1"
    return {"format": "polaris-authenticity-pack/1", "token_value": serial, "algorithm": "ML-DSA-65",
            "signature_hex": key.sign(hashlib.sha3_256(serial.encode()).digest()).hex(),
            "public_key_hex": key.public_key().public_bytes_raw().hex()}


def decide(case):
    """polaris-verify's own decision on one set of inputs."""
    return verifier.verify_cross_authority(
        case["credential"], case["context"], [case["statement"]], now=case["now"],
        trusted_anchors=[case["trusted_key"]], trust_list=case["trust_list"],
        revocation_feed=case["revocations"], require_signed_attestation=True)


def document(name, whose, found, authentic, signer_ok, fresh, now):
    """(label, words) for a signed document that does not count, from what polaris-verify found out about
    it, in the order that matters: is it genuine, is it from the right signer, is it current. (None,
    None) when it counts, or when none of the three is the reason."""
    if not authentic:
        return "%s is not authentic" % name, "polaris-verify does not find it genuine, so nothing in it counts"
    if signer_ok is False:
        return "%s is from the wrong signer" % name, "it is not signed by %s" % whose
    if fresh is False:
        try:
            at, end = (datetime.datetime.fromisoformat(t.replace("Z", "+00:00")) for t in (now, found["expires_at"]))
            if at >= end:
                return "%s is out of date" % name, "it was good until %s, and this check is made at %s" % (
                    found["expires_at"], now)
        except (AttributeError, KeyError, TypeError, ValueError):
            pass
    return None, None


def reason(case, verdict, issuer, voucher):
    """(label, words, note): why polaris-verify answered as it did. It gives one reason for every
    statement that does not apply and one for every list that does not count, so each document is
    put to polaris-verify's own check of it, in the order its decision reads them. The label is None
    when nothing found here explains the answer: then polaris-verify's reason stands alone. The note
    is what polaris-verify said about the one document."""
    credential, now, trusted = case["credential"], case["now"], [case["trusted_key"]]
    if verdict["decision"] == "accept":
        return ACCEPTED, "signed by a key that %s vouches for in %s, and not on the issuer's list of revocations" % (
            voucher, CONTEXTS[case["context"]]), None

    if not verdict["authentic"]:
        found = verifier.verify_pack(credential)
        if found["authenticity"] == "forged-or-tampered":
            return FORGED, "the signature does not match the credential's serial", found["note"]
        return None, None, found["note"]

    if not verdict["via"]:                       # no statement applied
        found = verifier.verify_manifest(case["statement"], now=now, trusted_anchors=trusted)
        label, words = document("the statement", "the one key this checker trusts", case["statement"],
                                found["manifest_authentic"], found["issuer_trusted"], found["fresh"], now)
        if label or not (found["issuer_trusted"] and found["fresh"]):
            return label, words, found["note"]
        named = [a.get("context_id") for a in found["attestations"] if isinstance(a, dict)
                 and str(a.get("attested_public_key_hex")).lower() == credential["public_key_hex"].lower()]
        if not named:
            return UNKNOWN_ISSUER, "nobody this checker trusts vouches for the key that signed it", None
        # Only a context in which polaris-verify honors the statement is one the voucher vouches in.
        honored = [c for c in named if decide(dict(case, context=c))["via"]]
        if honored and case["context"] not in named:
            return WRONG_CONTEXT, "%s vouches for this issuer in %s, and it was presented in %s" % (
                voucher, ", ".join(str(CONTEXTS.get(c, c)) for c in honored), CONTEXTS[case["context"]]), None
        return None, None, None

    if not verdict["revocation_checked"]:        # the trust list stopped it
        if verdict.get("key_status") == "compromised":
            return KEY_COMPROMISED, ("%s lists that key as compromised. This is about the issuer's key, not about "
                                     "the person or the credential" % voucher), None
        found = verifier.verify_trust_list(case["trust_list"], now=now, trusted_anchors=trusted)
        return document("the trust list", "the one key this checker trusts", case["trust_list"],
                        found["trust_list_authentic"], found["issuer_trusted"], found["fresh"], now) + (found["note"],)

    if verdict["revoked"]:
        return REVOKED, "%s lists this credential in its signed list of revocations" % issuer, None
    found = verifier.verify_revocation_feed(case["revocations"], now=now, issuer_key=credential["public_key_hex"])
    return document("the list of revocations", "the credential's issuer", case["revocations"],
                    found["feed_authentic"], found["issuer_matches"], found["fresh"], now) + (found["note"],)


def cases(folder):
    """(title, the expected reason, inputs). Every case after the first changes one input of it."""
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    instant = "%Y-%m-%dT%H:%M:%SZ"
    good = {"credential": read_json(folder, "credential.json"), "context": BANKING,
            "statement": read_json(folder, "statement.json"), "trust_list": read_json(folder, "trust-list.json"),
            "revocations": read_json(folder, "revocations.json"),
            "trusted_key": read_text(folder, "trusted-key.hex").strip(), "now": now.strftime(instant)}
    serial = words_in(good["credential"], "token_value", "credential.json")
    forged = dict(good["credential"], token_value=serial[:-1] + ("1" if serial[-1] != "1" else "2"))
    later = (now + datetime.timedelta(days=2)).strftime(instant)
    return [
        ("the credential, as issued", ACCEPTED, good),
        ("a forged credential: one digit of its serial changed", FORGED, dict(good, credential=forged)),
        ("the same credential, after its issuer revoked it", REVOKED,
         dict(good, revocations=read_json(folder, "revocations-after.json"))),
        ("the same credential, presented in the wrong context", WRONG_CONTEXT, dict(good, context=EMPLOYMENT)),
        ("a credential from an authority nobody vouched for", UNKNOWN_ISSUER,
         dict(good, credential=stranger_credential())),
        ("the same credential, after its issuer's key was marked compromised", KEY_COMPROMISED,
         dict(good, trust_list=read_json(folder, "trust-list-after.json"))),
        ("the same credential and statement, with the checker's clock set two days ahead", STATEMENT_EXPIRED,
         dict(good, now=later)),
    ]


def main(folder):
    names = read_json(folder, "names.json")
    issuer, voucher = words_in(names, "issuer", "names.json"), words_in(names, "voucher", "names.json")
    crypto, problem = verifier.resolve_crypto_mode("cryptography", False)
    if problem:
        stop(problem)
    if not no_route_out():
        stop("this check is meant to run with no network, and this container has a route out")
    print("  polaris-verify %s from PyPI, signatures checked with %s; no route out of this container"
          % (polaris_verify_cli.__version__, crypto))
    print("  This checker trusts one key, %s's. The credential is from %s." % (voucher, issuer))
    unexpected = 0
    for title, expected, case in cases(folder):
        verdict = decide(case)
        label, words, note = reason(case, verdict, issuer, voucher)
        print("\n  %s %s" % ("ACCEPTED" if verdict["decision"] == "accept" else "REFUSED ", title))
        if label:
            print("           %s." % (words if label == ACCEPTED else "%s: %s" % (label, words)))
        said = verdict["reasons"] + ([note] if note else [])
        if said:
            print("           (polaris-verify: %s)" % "; ".join(said))
        if label != expected:
            unexpected += 1
            print("           NOT EXPECTED: the answer here should be: %s."
                  % (expected if expected == ACCEPTED else "refused, " + expected))
    return 3 if unexpected else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
