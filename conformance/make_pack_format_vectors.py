#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Generate the vectors for the `format` of an authenticity pack (WIRE-SPEC 3.7 and section 6).

The signature of a pack covers its token_value alone, so the published genuine pack
(vectors/ml-dsa-65-valid.json) stays genuine whatever its `format` says. Two vectors change that
field and nothing else, with no new signature:

    pack-format-other-major    `format` names major 2, which version 1 does not define: refused
    pack-format-absent         no `format`: read as polaris-authenticity-pack/1, authentic

Before anything is written, every expected value is checked against the detached verifier and the
Python SDK, beside the control that the published pack is authentic to both. Never modifies a
published vector: it refuses to run when either file exists.

    python3 conformance/make_pack_format_vectors.py
"""
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "conformance" / "vectors"
CASES = ROOT / "conformance" / "cases.json"
VEC = "conformance/vectors/"
SINCE = "1.1.0"


def main():
    genuine = json.loads((ROOT / "vectors" / "ml-dsa-65-valid.json").read_text(encoding="utf-8"))
    del genuine["_vector"]
    unnamed = {k: v for k, v in genuine.items() if k != "format"}
    made = (
        ("pack-format-other-major", dict(genuine, format="polaris-authenticity-pack/2"), False,
         "The published genuine pack with `format` naming major 2 and nothing else changed. A verifier "
         "refuses a major it does not implement, whatever the signature says."),
        ("pack-format-absent", unnamed, True,
         "The published genuine pack without its `format`. A pack that states none is read as "
         "polaris-authenticity-pack/1."),
    )
    existing = [name for name, *_ in made if (OUT / (name + ".json")).exists()]
    if existing:
        print("refusing: %s is published; a published vector is frozen" % ", ".join(existing), file=sys.stderr)
        return 2

    spec = importlib.util.spec_from_file_location("polaris_verify_script", ROOT / "scripts" / "polaris-verify.py")
    V = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(V)
    sys.path.insert(0, str(ROOT / "sdk" / "python"))
    import polaris_verify as P  # noqa: E402
    for name, pack, authentic in [("the published pack", genuine, True)] + [m[:3] for m in made]:
        got = (V.verify_pack(pack)["signature_valid"], P.verify_authenticity(pack).authentic)
        if got != (authentic, authentic):
            print("%s: a verifier disagrees (detached, SDK) = %r" % (name, got), file=sys.stderr)
            return 1

    for name, pack, authentic, note in made:
        pack["_vector"] = {"expect": "valid" if authentic else "invalid", "name": name, "note": note}
        (OUT / (name + ".json")).write_text(json.dumps(pack, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    doc = json.loads(CASES.read_text(encoding="utf-8"))
    doc["cases"] += [{"name": name, "artifact": "authenticity-pack", "pack_file": VEC + name + ".json",
                      "expect": {"authentic": authentic}, "since": SINCE, "note": note}
                     for name, _pack, authentic, note in made]
    CASES.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print("wrote %d vectors and %d cases (total %d)" % (len(made), len(made), len(doc["cases"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
