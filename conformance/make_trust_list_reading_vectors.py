#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Generate the vectors for how an entry of a trust list is read (WIRE-SPEC 3.19), as the
foreign-credential decision shows it: artifact `cross-authority-trust-list`.

The credential of authority A and the manifest in which authority B vouches for it are the
published ones (make_trust_list_decision_vectors.py). What is new is six lists by a publisher of
their own, each about the keys of A and B, and each written in one way a reader can misread:

- A's key with the status `compromised` and no instant: reject;
- A's key with a compromise whose instant cannot be read, beside the status `active`: reject;
- A's key compromised, in an entry that writes the key in upper case: reject;
- a retirement whose instant cannot be read: `retired` from the key's registration, and not carried
  before it;
- a registration that cannot be read: not carried, and `retired` where the entry states a retirement
  that has passed;
- the instants written as a Polaris instance writes them: with no offset, which is UTC, and null
  where the key register states none.

The last three accept, because neither word refuses, and the verdict's two words are what they hold.

Each case is decided through the detached verifier's conformance harness before it is published;
on any disagreement the vectors are removed and nothing is published. The key is fresh per run.

    python3 conformance/make_trust_list_reading_vectors.py
"""
import copy
import hashlib
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASES = ROOT / "conformance" / "cases.json"
SINCE = "1.1.0"
ARTIFACT = PREFIX = "cross-authority-trust-list"
VEC = "conformance/vectors/%s-" % PREFIX
NOW = "2026-06-01T00:00:00Z"
PROVENANCE = "real ML-DSA-65 (liboqs); conformance/make_trust_list_reading_vectors.py"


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
    V = _load("polaris_verify_script", ROOT / "scripts" / "polaris-verify.py")
    sys.path.insert(0, str(ROOT / "scripts"))
    harness = _load("polaris_conformance_harness", ROOT / "scripts" / "test_verify_conformance.py")
    credential, manifest = VEC + "pack.json", VEC + "manifest-b.json"
    a_key = json.loads((ROOT / credential).read_text(encoding="utf-8"))["public_key_hex"]
    b = json.loads((ROOT / manifest).read_text(encoding="utf-8"))
    b_key, authority_b = b["public_key_hex"], b["authority"]

    with oqs.Signature("ML-DSA-65") as s:
        publisher_key, secret = bytes(s.generate_keypair()).hex(), bytes(s.export_secret_key())

    def sign(message):
        with oqs.Signature("ML-DSA-65", secret_key=secret) as s:
            return bytes(s.sign(hashlib.sha3_256(message).digest())).hex()

    files, new = {}, []

    def case(name, note, decision, words, issuer=None, voucher=None):
        """A list whose entries for A's key and B's state `issuer` and `voucher`, and its case."""
        full = "%s-%s" % (PREFIX, name)
        tl = {"format": "polaris-trust-list/1", "algorithm": "ML-DSA-65",
              "publisher": {"agency_id": 8, "name": "Authority H"},
              "keys": [{"agency_id": number, "name": who, "public_key_hex": key, "algorithm": "ML-DSA-65",
                        "status": "active", "registered_at": "2026-01-01T00:00:00Z", "retired_at": None,
                        "compromised_at": None, **(state or {})}
                       for number, who, key, state in ((1, "Authority A", a_key, issuer),
                                                       (authority_b["agency_id"], authority_b["name"], b_key, voucher),
                                                       (8, "Authority H", publisher_key, None))],
              "issued_at": "2026-05-31T00:00:00Z", "expires_at": "2026-06-30T00:00:00Z",
              "public_key_hex": publisher_key}
        tl["signature_hex"] = sign(V._trust_list_canonical(tl))
        rel = VEC + "list-%s.json" % name
        tl["_vector"] = {"name": "%s-list-%s" % (PREFIX, name), "provenance": PROVENANCE, "note": note}
        files[rel] = tl
        vouched = {"via": authority_b} if decision == "accept" else {}
        new.append({"name": full, "artifact": ARTIFACT, "pack_file": credential, "manifest_files": [manifest],
                    "trusted_anchors": sorted([b_key, publisher_key]), "trust_list_file": rel, "context_id": 1, "now": NOW,
                    "expect": {"authentic": True, "decision": decision, **vouched, "key_status": words[0],
                               "voucher_key_status": words[1]}, "since": SINCE, "note": note})

    stolen = {"status": "compromised", "compromised_at": "2026-05-20T00:00:00Z"}
    case("compromised-without-instant", "The status compromised with no instant is a compromise at every instant.",
         "reject", ("compromised", "active"), issuer={"status": "compromised"})
    case("compromise-unreadable", "A compromise whose instant cannot be read is a compromise at every instant, "
         "whatever the status word beside it says.",
         "reject", ("compromised", "active"), issuer={"compromised_at": "20 May 2026"})
    case("key-in-upper-case", "Hex digits are compared without regard to case: the entry is the issuer's key.",
         "reject", ("compromised", "active"), issuer={**stolen, "public_key_hex": a_key.upper()})
    case("retirement-unreadable", "A retirement whose instant cannot be read counts from the key's registration on: A's key "
         "is retired, and B's, registered from June 10, is not carried yet.",
         "accept", ("retired", "unlisted"), issuer={"retired_at": "20 May 2026"},
         voucher={"retired_at": "20 May 2026", "registered_at": "2026-06-10T00:00:00Z"})
    case("registration-unreadable", "A registration that cannot be read is none: A's key is not carried. It does not hide a "
         "retirement: B's key is retired.",
         "accept", ("unlisted", "retired"), issuer={"registered_at": "1 January 2026"},
         voucher={"status": "retired", "registered_at": "1 January 2026", "retired_at": "2026-05-20T00:00:00Z"})
    case("instants-without-offset", "Instants as an instance writes them. One with no offset is UTC: B's key is registered from "
         "the instant of the decision and retires a quarter of a second later. Null is no instant: A's "
         "key has no recorded registration and is active.",
         "accept", ("active", "active"), issuer={"registered_at": None},
         voucher={"status": "retired", "registered_at": "2026-06-01T00:00:00", "retired_at": "2026-06-01T00:00:00.250000"})

    doc = json.loads(CASES.read_text(encoding="utf-8"))
    held = {c.get("name") for c in doc["cases"]}
    if any(c["name"] in held for c in new) or any((ROOT / rel).exists() for rel in files):
        # The key is fresh per run, so a second run would replace published vectors.
        print("these cases are published already; a published vector is never replaced", file=sys.stderr)
        return 1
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
