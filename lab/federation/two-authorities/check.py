# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/federation/two-authorities/check.py: a checker who trusts one authority and has no network.

two-authorities.sh runs it in a container started with `--network none`, where the only Polaris code
is the installed polaris-verify. It reads one folder of saved files:

    trusted-key.hex         the one key this checker trusts: the vouching authority's
    credential.json         the credential, issued by the other authority
    statement.json          the vouching authority's signed statement of whom it trusts, and where
    trust-list.json         its signed list of keys and their standing; trust-list-after.json: later
    revocations.json        the issuer's signed list of revocations;    revocations-after.json: later

The first case is accepted. Every other case changes one thing about it, and must be refused for the
reason that change gives. polaris-verify decides each case; this file chooses the inputs, and asks
polaris-verify about each document to say in words which one the answer came from.

What the two authorities are called is read from the signed files, after polaris-verify has found them
genuine and signed with the trusted key (see `names`). A name is the only text of a file that is printed. It has
rows of its own, in quotation marks behind a label, and `refusal` says what may be in it. Each of those rows is at
most 40 columns wide. The rest is in this file's own words, or one of polaris-verify's reasons for a decision.

    python check.py FOLDER          exit 0 when every answer and its reason are the expected ones,
                                    3 when one is not, 1 when a file cannot be read
    python check.py --names A B     exit 0 when both names can be used, 1 and the reason when one cannot;
                                    two-authorities.sh asks this before it builds anything
"""
import datetime
import hashlib
import json
import os
import re
import socket
import sys
import unicodedata

try:
    import polaris_verify_cli
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from polaris_verify_cli import verifier
except ImportError:
    if sys.argv[1:2] != ["--names"]:       # that question needs neither, and the machine that asks has neither
        raise

BANKING, EMPLOYMENT = 1, 2
CONTEXTS = {BANKING: "BANKING", EMPLOYMENT: "EMPLOYMENT"}
ALGORITHMS = ("ML-DSA-65", "ML-DSA-87")
INSTANT = "%Y-%m-%dT%H:%M:%SZ"

# The seven answers the cases expect. Any other answer has a label of its own (see `document`), or
# none, and is not what any case expects.
ACCEPTED = "accepted"
FORGED = "forged"
REVOKED = "revoked"
WRONG_CONTEXT = "wrong context"
UNKNOWN_ISSUER = "unknown issuer"
KEY_COMPROMISED = "the issuer's key is not trusted"
STATEMENT_EXPIRED = "the statement is out of date"

# Letters, marks and symbols that leave no ink: the ones Unicode calls default ignorable, and six blank signs
# (U+2800, U+FFFC, U+13441, U+13442, U+16FE4, U+1D159).
NO_INK = re.compile(r"[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\ufffc"
                    r"\U00013441\U00013442\U00016fe4\U0001d159\U000e0100-\U000e01ef]")
ROW = 29        # the columns of a name on one row: with the label and the quotation marks, 40
MARKS = 4       # the marks one letter can have: Burmese writes the word for a town with four, Hebrew and Tibetan use three


def refusal(name):
    """Why a name cannot be printed, or None. A name is made of letters, digits, punctuation and symbols that
    leave ink, by Unicode category, except the quotation mark it stands in; of marks, directly after a letter or a
    digit and at most MARKS in a row; and of single plain spaces between them."""
    before, marks = " ", 0
    for number, character in enumerate(name, 1):
        kind = unicodedata.category(character)[0]
        marks = marks + 1 if kind == "M" else 0
        if character == " ":
            fits, kind = before != " ", " "
        else:
            fits = kind in "LNPS" or (kind == "M" and before in "LNM" and marks <= MARKS)
        if not fits or character == '"' or NO_INK.match(character):
            return "character %d is U+%04X, which a name cannot have there" % (number, ord(character))
        before = kind
    return "it is empty" if not name else "it ends in a space" if before == " " else None


def rows(name):
    """A name cut into pieces of at most ROW columns, a wide character counted as two. A letter and its marks
    stay together."""
    letters = []
    for character in name:
        if unicodedata.category(character)[0] == "M":
            letters[-1] += character
        else:
            letters.append(character)
    pieces, left = [], 0
    for letter in letters:
        columns = sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in letter)
        if columns > left:
            pieces, left = pieces + [""], ROW
        pieces[-1] += letter
        left -= columns
    return pieces


def visible(text):
    """`text` with every character but the plain printable ones replaced by its number, such as <U+000A>, and
    then every run of spaces by one."""
    return re.sub(" +", " ", re.sub("[^ -~]", lambda found: "<U+%04X>" % ord(found[0]), text))


def say(text="", start=""):
    """Print one line: `start` as it is, then `text`. Everything this file prints goes through here or through
    `stop`, except the rows of a name (`introduce`)."""
    print(start + visible(text))


def introduce(who, name, key):
    """Print one authority: the name a signed file gives it, on at most two rows, and under it the first half
    of its key's SHA3-256 fingerprint."""
    say(who, start="  ")
    why = "the signed files give none" if name is None else refusal(name)
    if why:
        say("name not printed: %s" % why, start="    ")
    else:
        pieces = rows(name)
        for label, piece in zip(("name", "    "), pieces):
            print('    %s "%s"' % (label, piece))
        if len(pieces) > 2:
            say("(the name goes on)", start=" " * 9)
    try:
        shown = hashlib.sha3_256(bytes.fromhex(key)).hexdigest()[:32]
    except (TypeError, ValueError):
        shown = "not known"
    say(shown, start="    key  ")


def stop(message):
    """End with one line and exit code 1."""
    sys.stdout.flush()
    sys.exit(visible(message))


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
        at = " (line %d, column %d)" % (e.lineno, e.colno) if isinstance(e, json.JSONDecodeError) else ""
        stop("%s is damaged, it is not valid JSON%s" % (name, at))
    if not isinstance(found, dict):
        stop("%s is damaged, it is not a JSON object" % name)
    return found


def names(case):
    """((name, key) of the voucher, (name, key) of the issuer). A name is None when no signed file gives it.
    The voucher's is in its statement. The issuer's is in the voucher's trust list, beside the key that signed
    the credential. Neither is read before polaris-verify finds the file genuine and signed with the one key
    this checker trusts, and the issuer has no key either before its signature on the credential is genuine."""
    credential, trusted = case["credential"], [case["trusted_key"]]
    issuer = voucher = key = None
    found = verifier.verify_manifest(case["statement"], now=case["now"], trusted_anchors=trusted)
    if found["manifest_authentic"] and found["issuer_trusted"]:
        voucher = name_of(case["statement"].get("authority"))
    if verifier.verify_pack(credential)["authenticity"] == "genuine":
        key = credential["public_key_hex"].lower()
        found = verifier.verify_trust_list(case["trust_list"], now=case["now"], trusted_anchors=trusted)
        if found["trust_list_authentic"] and found["issuer_trusted"]:
            listed = {name_of(entry) for entry in case["trust_list"]["keys"] if isinstance(entry, dict)
                      and str(entry.get("public_key_hex")).lower() == key}
            issuer = listed.pop() if len(listed) == 1 else None
    return (voucher, case["trusted_key"]), (issuer, key)


def name_of(entry):
    """The "name" in one entry of a signed file, or None."""
    name = entry.get("name") if isinstance(entry, dict) else None
    return name if isinstance(name, str) else None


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


def not_genuine(document):
    """What is said of a file whose signature does not count. The algorithm it states is named when this checker
    knows it by name, and is never printed in the file's own words."""
    stated = document.get("algorithm")
    return "polaris-verify does not find it genuine (it states %s), so nothing in it counts" % (
        stated if stated in ALGORITHMS else "an algorithm this checker does not know")


def document(name, whose, found, authentic, signer_ok, fresh, now):
    """(label, words) for a signed document that does not count, from what polaris-verify found out about
    it, in the order that matters: is it genuine, is it from the right signer, is it current. (None,
    None) when it counts."""
    if not authentic:
        return "%s is not authentic" % name, not_genuine(found)
    if signer_ok is False:
        return "%s is from the wrong signer" % name, "it is not signed by %s" % whose
    if fresh is False:
        try:
            at, end = (datetime.datetime.fromisoformat(t.replace("Z", "+00:00")) for t in (now, found["expires_at"]))
            if at >= end:
                return "%s is out of date" % name, "it was good until %s, and this check is made at %s" % (
                    end.astimezone(datetime.timezone.utc).strftime(INSTANT), now)
        except (AttributeError, KeyError, OverflowError, TypeError, ValueError):
            pass
        return "%s is not in force" % name, "it begins later than this check, or its dates cannot be read"
    return None, None


def reason(case, verdict):
    """(label, words): why polaris-verify answered as it did. It gives one reason for every statement that
    does not apply and one for every list that does not count, so each document is put to polaris-verify's
    own check of it, in the order its decision reads them. The label is None when nothing found here
    explains the answer: then polaris-verify's reason stands alone."""
    credential, now, trusted = case["credential"], case["now"], [case["trusted_key"]]
    if verdict["decision"] == "accept":
        return ACCEPTED, ("signed by a key that the trusted authority vouches for in %s, and not on the issuer's list "
                          "of revocations" % CONTEXTS[case["context"]])

    if not verdict["authentic"]:
        if verifier.verify_pack(credential)["authenticity"] == "forged-or-tampered":
            return FORGED, "the signature does not match the credential's serial"
        return "the credential is not authentic", not_genuine(credential)

    if not verdict["via"]:                       # no statement applied
        found = verifier.verify_manifest(case["statement"], now=now, trusted_anchors=trusted)
        label, words = document("the statement", "the one key this checker trusts", case["statement"],
                                found["manifest_authentic"], found["issuer_trusted"], found["fresh"], now)
        if label:
            return label, words
        named = [a.get("context_id") for a in found["attestations"] if isinstance(a, dict)
                 and str(a.get("attested_public_key_hex")).lower() == credential["public_key_hex"].lower()]
        if not named:
            return UNKNOWN_ISSUER, "nobody this checker trusts vouches for the key that signed it"
        if any(type(c) is not int or not 0 <= c < 10**9 for c in named):
            return "the statement cannot be used", "it gives a context that is not a number"
        # Only a context in which polaris-verify honors the statement is one the voucher vouches in.
        honored = [c for c in named if decide(dict(case, context=c))["via"]]
        if honored and case["context"] not in named:
            return WRONG_CONTEXT, "the trusted authority vouches for this issuer in %s, and it was presented in %s" % (
                ", ".join(CONTEXTS.get(c, "context %d" % c) for c in honored), CONTEXTS[case["context"]])
        return None, None

    if not verdict["revocation_checked"]:        # the trust list stopped it
        if verdict.get("key_status") == "compromised":
            return KEY_COMPROMISED, ("the trusted authority lists that key as compromised. This is about the issuer's "
                                     "key, not about the person or the credential")
        found = verifier.verify_trust_list(case["trust_list"], now=now, trusted_anchors=trusted)
        return document("the trust list", "the one key this checker trusts", case["trust_list"],
                        found["trust_list_authentic"], found["issuer_trusted"], found["fresh"], now)

    if verdict["revoked"]:
        return REVOKED, "the issuer lists this credential in its signed list of revocations"
    found = verifier.verify_revocation_feed(case["revocations"], now=now, issuer_key=credential["public_key_hex"])
    return document("the list of revocations", "the credential's issuer", case["revocations"],
                    found["feed_authentic"], found["issuer_matches"], found["fresh"], now)


def cases(folder):
    """(title, the expected reason, inputs). Every case after the first changes one input of it."""
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    good = {"credential": read_json(folder, "credential.json"), "context": BANKING,
            "statement": read_json(folder, "statement.json"), "trust_list": read_json(folder, "trust-list.json"),
            "revocations": read_json(folder, "revocations.json"),
            "trusted_key": read_text(folder, "trusted-key.hex").strip(), "now": now.strftime(INSTANT)}
    serial = words_in(good["credential"], "token_value", "credential.json")
    forged = dict(good["credential"], token_value=serial[:-1] + ("1" if serial[-1] != "1" else "2"))
    later = (now + datetime.timedelta(days=2)).strftime(INSTANT)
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
    crypto, problem = verifier.resolve_crypto_mode("cryptography", False)
    if problem:
        stop(problem)
    if not no_route_out():
        stop("this check is meant to run with no network, and this container has a route out")
    say("polaris-verify %s, signatures checked with %s; no route out of this container"
        % (polaris_verify_cli.__version__, crypto), start="  ")
    asked = cases(folder)
    voucher, issuer = names(asked[0][2])
    introduce("The trusted authority. What this checker trusts is the key, not the name:", *voucher)
    introduce("The issuer, whose key signed the credential:", *issuer)
    unexpected, under = 0, " " * 11
    for title, expected, case in asked:
        verdict = decide(case)
        label, words = reason(case, verdict)
        say()
        say(title, start="  ACCEPTED " if verdict["decision"] == "accept" else "  REFUSED  ")
        if label:
            say("%s." % (words if label == ACCEPTED else "%s: %s" % (label, words)), start=under)
        if verdict["reasons"]:
            say("(polaris-verify: %s)" % "; ".join(verdict["reasons"]), start=under)
        if label != expected:
            unexpected += 1
            say("NOT EXPECTED: the answer here should be: %s."
                % (expected if expected == ACCEPTED else "refused, " + expected), start=under)
    return 3 if unexpected else 0


def names_given(given):
    """Why one of two names given on a command line cannot be used, or None."""
    first, second = (os.fsencode(name).decode("utf-8", "surrogateescape") for name in given)
    for which, name in (("first", first), ("second", second)):
        why = "it has %d characters, and a name has at most 200" % len(name) if len(name) > 200 else refusal(name)
        if why:
            return "the %s name cannot be used: %s" % (which, why)
    # An accented letter is the same letter in one character or in two.
    first, second = (unicodedata.normalize("NFC", name) for name in (first, second))
    return "the two names are the same; choose two different names" if first == second else None


if __name__ == "__main__":
    if sys.argv[1:2] == ["--names"] and len(sys.argv) == 4:
        sys.exit(names_given(sys.argv[2:]))
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
