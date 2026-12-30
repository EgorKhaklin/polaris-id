#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Generate the vectors for the foreign-credential decision made with a trust list
(WIRE-SPEC section 4, rule 4): artifact `cross-authority-trust-list`.

The decision rests on two keys: the issuer's, and the key of the authority that vouches for the
issuer. A relying party that holds a trust list must be protected by it for both. One credential,
the manifests of two authorities and a set of lists, all signed for real:

- both keys active: accept (the positive control);
- the issuer's key compromised, or the voucher's: reject;
- the voucher's key compromised under a credential whose issuer key the list does not carry: reject;
- the same list with a second authority vouching: accept, by that authority;
- a list that was altered after it was signed, is past its window, or was signed by a key that is
  not one of the relying party's anchors: reject, never read as no list;
- a status word outside the vocabulary, on either key: reject;
- one list that dates both compromises ahead: accept before, reject from each instant on;
- a key the list does not carry, and a key it lists retired: accept, and the verdict says so;
- one key carried for two agencies, as a list carries a signing key they share: a compromise under
  either is the key's, in both orders and for both keys, and a retirement under one leaves it active;
- a compromise dated before the key's registration, or stated beside another status word, and an
  unknown word dated before the registration: reject;
- an edge signed by a second root of the vouching authority, which the list gives as compromised,
  in a manifest signed by the first: reject, beside the same edge under the list with every key active,
  and beside it again where the first root is the compromised one: reject;
- a list with an entry that names no readable key: reject;
- a credential whose signature does not verify, under the usable list: reject.

The artifact has a name of its own, so that a runner or a verifier that predates the rule answers
that it does not know it. A `cross-authority` case with a field it ignores would be accepted.

Each case is decided through the detached verifier's conformance harness before it is published;
on any disagreement the vectors are removed and nothing is published. Keys are fresh per run.

    python3 conformance/make_trust_list_decision_vectors.py
"""
import copy
import hashlib
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "conformance" / "vectors"
CASES = ROOT / "conformance" / "cases.json"
SINCE = "1.1.0"
ARTIFACT = PREFIX = "cross-authority-trust-list"
NOW = "2026-06-01T00:00:00Z"
PROVENANCE = "real ML-DSA-65 (liboqs); conformance/make_trust_list_decision_vectors.py"
LIST_WINDOW = {"issued_at": "2026-05-31T00:00:00Z", "expires_at": "2026-06-30T00:00:00Z"}
#: The manifests outlast the lists, so at the stale case's instant only the list is out of date.
MANIFEST_WINDOW = {"issued_at": "2026-05-31T00:00:00Z", "expires_at": "2026-07-31T00:00:00Z"}


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def main():
    try:
        import oqs  # type: ignore
    except Exception as e:  # noqa: BLE001
        print("needs liboqs-python: %s" % e, file=sys.stderr)
        return 3
    doc = json.loads(CASES.read_text(encoding="utf-8"))
    if any(c.get("artifact") == ARTIFACT for c in doc["cases"]):
        # Keys are fresh per run, so a second run would replace published vectors.
        print("the %s cases are published already; a published vector is never replaced" % ARTIFACT, file=sys.stderr)
        return 1
    V = _load("polaris_verify_script", ROOT / "scripts" / "polaris-verify.py")
    sys.path.insert(0, str(ROOT / "scripts"))
    harness = _load("polaris_conformance_harness", ROOT / "scripts" / "test_verify_conformance.py")

    class Key:
        def __init__(self, agency_id, name):
            self.agency_id, self.name = agency_id, name
            with oqs.Signature("ML-DSA-65") as s:
                self.hex, self._sk = bytes(s.generate_keypair()).hex(), bytes(s.export_secret_key())

        def sign(self, message):
            with oqs.Signature("ML-DSA-65", secret_key=self._sk) as s:
                return bytes(s.sign(hashlib.sha3_256(message).digest())).hex()

    issuer, unlisted = Key(1, "Authority A"), Key(5, "Authority E")
    voucher, second = Key(2, "Authority B"), Key(3, "Authority C")
    voucher_root_2 = Key(2, "Authority B")      # the same authority's second active root
    publisher, stranger = Key(4, "Authority D"), Key(6, "Authority F")
    other_agency = Key(7, "Authority G")        # signs under a key another agency also uses
    files = {}

    def publish(name, obj, note):
        rel = "conformance/vectors/%s-%s.json" % (PREFIX, name)
        obj["_vector"] = {"name": "%s-%s" % (PREFIX, name), "provenance": PROVENANCE, "note": note}
        files[rel] = obj
        return rel

    def pack(name, key, note):
        token = "TKN-XA-TRUST-LIST-%d" % key.agency_id
        return publish(name, {"format": "polaris-authenticity-pack/1", "algorithm": "ML-DSA-65",
                              "token_value": token, "public_key_hex": key.hex,
                              "signature_hex": key.sign(token.encode("utf-8"))}, note)

    def manifest(name, by, attested, note, edges_by=None):
        """`by` signs the manifest; `edges_by`, another root of the same authority, the edges."""
        edges_by = edges_by or by
        m = {"format": "polaris-federation-manifest/1", "algorithm": "ML-DSA-65",
             "authority": {"agency_id": by.agency_id, "name": by.name},
             "anchors": [{"public_key_hex": k.hex, "algorithm": "ML-DSA-65", "status": "active"}
                         for k in ([by] if edges_by is by else [by, edges_by])],
             "attestations": [], "epoch": {"number": 1, "root_hex": "bb" * 32},
             "revocation": {"as_of": MANIFEST_WINDOW["issued_at"]}, **MANIFEST_WINDOW,
             "public_key_hex": by.hex}
        for key in attested:
            att = {"format": "polaris-trust-attestation/1", "algorithm": "ML-DSA-65",
                   "attesting_agency_id": by.agency_id, "attested_agency_id": key.agency_id,
                   "attested_public_key_hex": key.hex, "context_id": 1,
                   "attested_date": "2026-01-01T00:00:00", "valid_until": "2026-12-31",
                   "public_key_hex": edges_by.hex}
            att["signature_hex"] = edges_by.sign(V._attestation_canonical(att))
            m["attestations"].append(att)
        m["signature_hex"] = by.sign(V._manifest_canonical(m))
        return publish(name, m, note)

    def trust_list(name, note, by=publisher, alter=None, **states):
        """A list signed by `by`: every named authority's key active, but for what `states` says. A
        role given two states is carried twice, in that order, under its own agency and another."""
        keys = []
        for role, key in (("issuer", issuer), ("voucher", voucher), ("voucher_root_2", voucher_root_2),
                          ("second", second), ("publisher", by)):
            state = states.get(role, {})
            if state is None:
                continue
            for i, one in enumerate(state if isinstance(state, tuple) else (state,)):
                whose = key if i == 0 else other_agency
                keys.append({"agency_id": whose.agency_id, "name": whose.name, "public_key_hex": key.hex,
                             "algorithm": "ML-DSA-65", "status": "active", "registered_at": "2026-01-01T00:00:00Z",
                             "retired_at": None, "compromised_at": None, **one})
        tl = {"format": "polaris-trust-list/1", "algorithm": "ML-DSA-65",
              "publisher": {"agency_id": by.agency_id, "name": by.name}, "keys": keys, **LIST_WINDOW,
              "public_key_hex": by.hex}
        tl["signature_hex"] = by.sign(V._trust_list_canonical(tl))
        if alter:
            alter(tl)
        return publish(name, tl, note)

    def stolen(at):
        return {"status": "compromised", "compromised_at": at}

    credential = pack("pack", issuer, "a credential of authority A")
    invented = pack("pack-unlisted-issuer", unlisted, "a credential under a key no list carries")
    flipped = copy.deepcopy(files[credential])
    flipped["signature_hex"] = ("00" if flipped["signature_hex"][:2] != "00" else "01") + flipped["signature_hex"][2:]
    forged = publish("pack-forged", flipped, "the credential of authority A with one byte of its signature changed")
    by_b = manifest("manifest-b", voucher, [issuer, unlisted], "authority B attests A's key and E's")
    by_c = manifest("manifest-c", second, [issuer], "authority C attests A's key")

    def clear_the_compromise(tl):
        for k in tl["keys"]:
            if k["status"] == "compromised":
                k.update(status="active", compromised_at=None)

    active = trust_list("list-active", "every key active")
    issuer_stolen = trust_list("list-issuer-compromised", "A's key compromised",
                               issuer=stolen("2026-05-20T00:00:00Z"))
    voucher_stolen = trust_list("list-voucher-compromised", "B's key compromised",
                                voucher=stolen("2026-05-20T00:00:00Z"))
    altered = trust_list("list-altered", "B's key compromised when the list was signed; the entry was "
                         "changed to active afterwards, with no new signature",
                         voucher=stolen("2026-05-20T00:00:00Z"), alter=clear_the_compromise)
    foreign = trust_list("list-stranger", "every key active, by a publisher the relying party did not "
                         "choose", by=stranger)
    issuer_word = trust_list("list-issuer-status-unknown", "A's key has a status outside the vocabulary",
                             issuer={"status": "suspended"})
    voucher_word = trust_list("list-voucher-status-unknown", "B's key has a status outside the vocabulary",
                              voucher={"status": "suspended"})
    ahead = trust_list("list-compromise-ahead", "B's key compromised from June 10, A's from June 20",
                       voucher=stolen("2026-06-10T00:00:00Z"), issuer=stolen("2026-06-20T00:00:00Z"))
    silent = trust_list("list-unlisted", "carries neither A's key nor B's", issuer=None, voucher=None)
    retired = trust_list("list-retired", "A's key and B's retired",
                         issuer={"status": "retired", "retired_at": "2026-05-20T00:00:00Z"},
                         voucher={"status": "retired", "retired_at": "2026-05-20T00:00:00Z"})

    gone, took = {"status": "retired", "retired_at": "2026-05-20T00:00:00Z"}, stolen("2026-05-20T00:00:00Z")
    issuer_twice = trust_list("list-issuer-twice", "A's key carried for two agencies: active for one, "
                              "compromised for the other", issuer=({}, took))
    issuer_twice_2 = trust_list("list-issuer-twice-reversed", "the same two entries in the other order",
                                issuer=(took, {}))
    voucher_twice = trust_list("list-voucher-twice", "B's key carried for two agencies: active for one, "
                               "compromised for the other", voucher=({}, took))
    voucher_twice_2 = trust_list("list-voucher-twice-reversed", "the same two entries in the other order",
                                 voucher=(took, {}))
    half_retired = trust_list("list-retired-for-one-agency", "A's key and B's each carried for two agencies: "
                              "retired for one, active for the other", issuer=(gone, {}), voucher=({}, gone))
    before_use = trust_list("list-compromised-before-registration", "A's key compromised before the day it "
                            "was registered for", issuer={**took, "registered_at": "2026-06-10T00:00:00Z"})
    word_before_use = trust_list("list-status-unknown-before-registration", "A's key has a status outside the "
                                 "vocabulary and a registration still ahead",
                                 issuer={"status": "suspended", "registered_at": "2026-06-10T00:00:00Z"})
    active_word = trust_list("list-active-but-compromised", "A's key has the status active and a compromise "
                             "that has passed", issuer={**took, "status": "active"})
    root_2_stolen = trust_list("list-voucher-second-root-compromised", "B's second root compromised, its first "
                               "active", voucher_root_2=took)
    unreadable = trust_list("list-entry-unreadable", "A's key compromised, in an entry that writes the key "
                            "with a space before it", issuer={**took, "public_key_hex": " " + issuer.hex})
    by_b_root_2 = manifest("manifest-b-second-root", voucher, [issuer], "authority B attests A's key under its "
                           "second root, in a manifest its first root signed", edges_by=voucher_root_2)

    anchors = sorted([voucher.hex, second.hex, publisher.hex])
    authority_b = {"agency_id": voucher.agency_id, "name": voucher.name}
    authority_c = {"agency_id": second.agency_id, "name": second.name}

    def case(name, lst, want, key_status, voucher_key_status, note, manifests=(by_b,), via=None,
             pack_file=credential, now=NOW):
        # Who vouches is constrained on an accept: a refusal may stop before it knows. A credential
        # that is not genuine ends the decision before any key's status matters.
        vouched = {"via": via} if want == "accept" else {}
        if pack_file == forged:
            expect = {"authentic": False, "decision": want}
        else:
            expect = {"authentic": True, "decision": want, **vouched, "key_status": key_status,
                      "voucher_key_status": voucher_key_status}
        return {"name": "%s-%s" % (PREFIX, name), "artifact": ARTIFACT, "pack_file": pack_file,
                "manifest_files": list(manifests), "trusted_anchors": anchors, "trust_list_file": lst,
                "context_id": 1, "now": now,
                "expect": expect, "since": SINCE, "note": note}

    new = [
        case("both-active", active, "accept", "active", "active",
             "The positive control: a usable list that names both keys active.", via=authority_b),
        case("issuer-compromised", issuer_stolen, "reject", "compromised", "active",
             "The issuer's key is listed compromised; no voucher mends that."),
        case("voucher-compromised", voucher_stolen, "reject", "active", "compromised",
             "The one authority that vouches does it with a key listed compromised."),
        case("voucher-compromised-unlisted-issuer", voucher_stolen, "reject", "unlisted", "compromised",
             "The same voucher, for an issuer key the list does not carry.", pack_file=invented),
        case("second-voucher", voucher_stolen, "accept", "active", "active",
             "A compromised voucher is passed over; another trusted authority vouches and is the one named.",
             manifests=(by_b, by_c), via=authority_c),
        case("altered", altered, "reject", None, None,
             "A list changed after it was signed is refused, and is never read as no list."),
        case("stale", active, "reject", None, None,
             "The control's own list at the end of its window: a stale list is not used, and is never read "
             "as no list.", now="2026-06-30T00:00:00Z"),
        case("from-a-stranger", foreign, "reject", None, None,
             "A genuine list by a key that is not one of the relying party's anchors."),
        case("issuer-status-unknown", issuer_word, "reject", "unknown", "active",
             "A status word outside the vocabulary is not a reason to assume the key is active."),
        case("voucher-status-unknown", voucher_word, "reject", "active", "unknown",
             "The same for the voucher's key."),
        case("compromise-ahead", ahead, "accept", "active", "active",
             "Both compromises are dated ahead of now: the control of the two cases below.", via=authority_b),
        case("compromise-reached-voucher", ahead, "reject", "active", "compromised",
             "The same list from the instant the voucher's key is compromised.", now="2026-06-10T00:00:00Z"),
        case("compromise-reached-issuer", ahead, "reject", "compromised", "compromised",
             "The same list from the instant the issuer's key is compromised too.", now="2026-06-20T00:00:00Z"),
        case("unlisted", silent, "accept", "unlisted", "unlisted",
             "A key the list does not carry is not refused, and the verdict says that it is not carried.",
             via=authority_b),
        case("retired", retired, "accept", "retired", "retired",
             "A key listed retired is not refused, and the verdict says so.", via=authority_b),
        case("credential-forged", active, "reject", None, None,
             "The control's own list and manifest, under a credential whose signature does not verify.",
             pack_file=forged),
        case("issuer-key-listed-twice", issuer_twice, "reject", "compromised", "active",
             "One signing key may serve two agencies, and the list then carries it for each. A compromise "
             "recorded for either is the key's."),
        case("issuer-key-listed-twice-reversed", issuer_twice_2, "reject", "compromised", "active",
             "The same two entries in the other order: the order decides nothing."),
        case("voucher-key-listed-twice", voucher_twice, "reject", "active", "compromised",
             "The same for the voucher's key."),
        case("voucher-key-listed-twice-reversed", voucher_twice_2, "reject", "active", "compromised",
             "The same for the voucher's key, in the other order."),
        case("retired-for-one-agency", half_retired, "accept", "active", "active",
             "A key one agency retired and another still uses is active, whichever entry comes first.",
             via=authority_b),
        case("compromised-before-registration", before_use, "reject", "compromised", "active",
             "A compromise counts before the key's registration too: the key was stolen before it was used."),
        case("status-unknown-before-registration", word_before_use, "reject", "unknown", "active",
             "A status word outside the vocabulary is refused before the key's registration too."),
        case("active-but-compromised", active_word, "reject", "compromised", "active",
             "The instant of a compromise decides, whatever the status word beside it says."),
        case("edge-signed-by-second-root", active, "accept", "active", "active",
             "An authority with two active roots signs its manifest with one and the edge in it with the "
             "other: the control of the case below.", manifests=(by_b_root_2,), via=authority_b),
        case("edge-signed-by-compromised-root", root_2_stolen, "reject", "active", "compromised",
             "The key that signed the edge is a key of the authority that vouches. It is listed compromised, "
             "so the edge vouches for nobody, whichever root signed the manifest.", manifests=(by_b_root_2,)),
        case("manifest-signed-by-compromised-root", voucher_stolen, "reject", "active", "compromised",
             "The same manifest where the root that signed it is the one listed compromised: an edge signed "
             "under the good root does not clear it.", manifests=(by_b_root_2,)),
        case("entry-unreadable", unreadable, "reject", None, None,
             "A list with an entry whose key cannot be read may say anything of any key: it is not usable."),
    ]
    for rel, obj in files.items():
        (ROOT / rel).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    wrong = []
    for c in copy.deepcopy(new):
        got = harness._verdict_for(c)
        wrong += ["%s: %s is %r, not %r" % (c["name"], k, got.get(k), v)
                  for k, v in c["expect"].items() if k not in got or got[k] != v]
    if wrong:
        for rel in files:
            (ROOT / rel).unlink()
        print("NOT PUBLISHED, the detached verifier disagrees:\n  " + "\n  ".join(wrong), file=sys.stderr)
        return 1
    doc["cases"].extend(new)
    CASES.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print("wrote %d vectors, %d cases (total %d)" % (len(files), len(new), len(doc["cases"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
