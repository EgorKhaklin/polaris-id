#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris-compat-suite.py -- cross-version compatibility, both directions (P8.8b, v9.330).

  1. IMMUTABILITY.  conformance/frozen/v1/SHA256SUMS is recomputed; a changed frozen file fails.
  2. NEW <- FROZEN. The CURRENT detached verifier (and the current Python SDK, and the current
     TypeScript SDK when node is present) run the FROZEN version-1 cases: every frozen
     expectation must hold. A verifier that stops accepting what version 1 published has
     broken the protocol.
  3. OLD <- CURRENT. A PINNED OLDER detached verifier (the vendored v9.317 by default) runs
     the CURRENT cases under the cross-version rule: it MUST agree on every case at or before
     its own release (`since`), MUST NOT accept anything a later case expects rejected
     (fail-closed across versions), and may only decline (never accept wrongly) what it
     predates. Artifact types it does not implement are reported as predated, not failed.

Exit 0 when every direction holds, 1 on any violation, 3 when the frozen set is missing.
No database, no network. Needs liboqs or cryptography for real ML-DSA verification.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
from datetime import datetime, timezone

sys.dont_write_bytecode = True   # importing the vendored verifier must not write into the frozen set
ROOT = pathlib.Path(__file__).resolve().parents[1]
FROZEN = ROOT / "conformance" / "frozen" / "v1"
CURRENT_CASES = ROOT / "conformance" / "cases.json"
CURRENT_VERIFIER = ROOT / "scripts" / "polaris-verify.py"
OLD_VERIFIER = FROZEN / "verifiers" / "polaris-verify-v9.317.py"

# artifact -> the detached verifier's function and the verdict key that means "authentic"
FUNCTIONS = {
    "epoch-checkpoint": ("verify_epoch_checkpoint", "checkpoint_authentic"),
    "revocation-feed": ("verify_revocation_feed", "feed_authentic"),
    "federation-manifest": ("verify_manifest", "manifest_authentic"),
    "federation-status-bundle": ("verify_status_bundle", "bundle_authentic"),
    "transparency-sth": ("verify_sth", "sth_authentic"),
    "timestamp": ("verify_timestamp", "timestamp_authentic"),
    "registry": ("verify_registry", "registry_authentic"),
    "exchange-request": ("verify_exchange_request", "request_authentic"),
    "signed-document": ("verify_signed_document", "document_authentic"),
    "id-token": ("verify_id_token", "token_authentic"),
    "trust-list": ("verify_trust_list", "trust_list_authentic"),
    "exchange-receipt": ("verify_exchange_receipt", "receipt_authentic"),
    "exchange-mint": ("verify_exchange_mint", "mint_authentic"),
    # P9.5 / P9.1 / P9.2 (v9.348-v9.350): the trust edge, the holder chain, the anonymity set.
    "trust-attestation": ("verify_attestation", "attestation_authentic"),
    "holder-binding": ("verify_holder_binding", "binding_authentic"),
    "holder-proof": ("verify_holder_proof", "proof_authentic"),
    "epoch-leaves": ("verify_epoch_leaves", "leaves_authentic"),
}


def _load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _at(iso):
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(timezone.utc) if iso else None


#: Cases whose expected REJECTION the pinned older verifier cannot meet because the case pins a
#: defect IN that verifier, fixed after its release. The cross-version rule ("never accept what a
#: later case rejects") assumes the pinned verifier is correct for what it understands; a security
#: fix to that verifier is exactly the exception. Each entry is declared, reported, and checked
#: both ways: the pinned verifier must still accept it (or the entry is stale and fails), and
#: every CURRENT verifier is held to the case in full. SECURITY.md names each defect.
PINNED_KNOWN_DEFECTS = {
    "pack-transplanted-artifact-signature":
        "2026-09-27: a signature from any authority-signed artifact, re-wrapped as a credential "
        "pack, verified as authentic; the pinned verifier predates the credential-serial rule",
    "cross-authority-no-context":
        "2026-09-27: a cross-authority decision with no context presented matched an edge from "
        "any context; the pinned verifier treats a missing context as a wildcard",
    "cross-authority-edge-window-signed-closed":
        "2026-09-17: nothing read a trust edge's own valid_until, so an edge its authority had "
        "time-boxed kept granting acceptance past its end; the pinned verifier predates that rule",
    "cross-authority-edge-window-unsigned-closed":
        "2026-09-28: no verifier read an unsigned (legacy) edge's valid_until; the pinned "
        "verifier predates any window rule",
    "cross-authority-variants-attestation-bad-signature":
        "v9.348: an edge carrying a signature that does not verify is refused; the pinned verifier "
        "predates signed attestations and reads every edge as the manifest's word",
    "cross-authority-require-signed-unsigned-edge":
        "v9.348: a relying party may require signed edges; the pinned verifier predates signed "
        "attestations and has no such option, so it accepts the legacy edge",
    "pack-signature-hex-whitespace":
        "2026-09-29: bytes.fromhex skips whitespace between bytes, so a genuine signature with a "
        "space in its hex verified; the pinned verifier predates the strict hex reader",
    "cross-authority-manifest-lists-trusted-anchor":
        "2026-09-30: a manifest was trusted when any key it merely LISTED was trusted, so one signed "
        "by a stranger that listed the relying party's anchor was a trusted authority; the pinned "
        "verifier predates the signer rule",
    "cross-authority-edge-signed-by-a-stranger":
        "2026-09-30: a signed edge counts only when one of its authority's anchors signed it; the "
        "pinned verifier predates signed attestations and reads every edge as the manifest's word",
    "revocation-feed-count-not-a-number":
        "2026-09-30: a revoked_count of true read as 1; the pinned verifier predates the rule that a "
        "count is a JSON integer",
    "manifest-signer-status-empty":
        "2026-10-01: a status that is present and not \"active\" names no state; the pinned verifier "
        "reads `status or \"active\"`, so an anchor signed with status \"\" was active",
    "manifest-signer-status-false":
        "2026-10-01: the same rule; the pinned verifier read an anchor signed with status false as active",
    "cross-authority-edge-anchor-status-empty":
        "2026-10-01: the same rule for the anchor that signed a trust edge; the pinned verifier read "
        "status \"\" as active",
    "revocation-feed-leaf-null-python-root":
        "2026-10-01: a revoked leaf is 64 hex digits (WIRE-SPEC 3.3); the pinned verifier turns a null "
        "leaf into the string \"none\" and accepts a root computed over it",
    "revocation-feed-leaf-a-number":
        "2026-10-01: the same rule; the pinned verifier turns the leaf 1.0 into \"1.0\" and accepts it",
    "cross-authority-edge-context-boolean":
        "2026-10-01: a context is an id, so true is not context 1; the pinned verifier compares "
        "with Python's ==, which reads true as 1, and accepts the edge",
    "transparency-sth-size-2-53":
        "2026-10-21: a size a signature covers is an integer from 0 to 2**53 - 1, which JavaScript "
        "holds exactly; the pinned verifier predates any rule on a head's tree_size and accepts 2**53",
    "transparency-sth-size-10-20":
        "2026-10-21: the same rule; the pinned verifier accepts a head of size 10**20",
    "revocation-feed-count-one-point-zero":
        "2026-10-21: a signed count is an integer, and 1.0 is not one; the pinned verifier compares "
        "with Python's ==, which reads 1.0 as 1, and accepts the feed",
    "pack-format-other-major":
        "2026-12-23: a consumer refuses an artifact whose major it does not implement (WIRE-SPEC "
        "section 6); the pinned verifier does not read a pack's format and accepts major 2",
}


def _vkey(v):
    # The tree stopped counting ships at v9.467 and continued as 1.0.0 release candidates, so a
    # case added in the 1.0 line (`since: "1.0.0-rc.N"`) sorts after every v9 release, and a
    # release (`1.1.0`) after every candidate before it, and a later major (`2.0.0`) after both.
    # Read as numbers, 1.1.0 sorted below v9.317, so a pinned v9 verifier declining a 1.1 case
    # would have counted as a violation.
    s = str(v)
    if s.startswith("1.0.0-rc."):
        return (10, 0, 0, 0, int(s.rsplit(".", 1)[1]))
    parts = tuple(int(x) for x in s.split("."))
    if len(parts) == 3 and 1 <= parts[0] < 9:
        return (9 + parts[0], parts[1], parts[2], 1, 0)
    return parts


def _read(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def decide(V, case):
    """The detached verifier's decision for one case, normalized to the expectation keys.
    Returns (got, None) or (None, "predates <artifact>") when V lacks the function."""
    art = case.get("artifact", "authenticity-pack")
    if art == "authenticity-pack":
        pack = _read(case["pack_file"])
        anchors = case.get("anchors")
        anchors = [pack.get("public_key_hex")] if anchors == "self" else anchors
        v = V.verify_pack(pack, anchors)
        return {"authentic": v.get("signature_valid"), "issuer_trusted": v.get("issuer_trusted")}, None
    if art == "status-assertion":
        v = V.verify_status_assertion(_read(case["assertion_file"]), now=_at(case.get("now")))
        return {"authentic": v.get("status_authentic"), "fresh": v.get("fresh"), "active": (v.get("status") == "ACTIVE")}, None
    if art == "cross-authority":
        pack = _read(case["pack_file"])
        ms = [_read(f) for f in case.get("manifest_files", [])]
        anchors = case.get("trusted_anchors")
        if anchors == "manifest":
            anchors = sorted({a["public_key_hex"] for m in ms for a in m.get("anchors", [])
                              if a.get("status") in (None, "active") and a.get("public_key_hex")})
        kw = {"now": _at(case.get("now"))}
        if "feed_file" in case:
            kw["revocation_feed"] = _read(case["feed_file"])
        v = V.verify_cross_authority(pack, case.get("context_id"), ms, trusted_anchors=anchors, **kw)
        return {"decision": v.get("decision"), "authentic": v.get("authentic"), "issuer_trusted": v.get("issuer_trusted")}, None
    if art == "timestamp-anchor":
        # P9.6: the composite anchor decision, not a per-artifact authenticity check.
        fn = getattr(V, "verify_timestamp_anchor", None)
        if fn is None:
            return None, "predates %s" % art
        ts = _read(case["timestamp_file"])
        log_key = case.get("log_key")
        tw = case.get("trusted_witnesses")
        if tw == "cosigners":
            tw = sorted({x["public_key_hex"] for x in ts["anchor"].get("cosignatures", [])
                         if isinstance(x, dict) and x.get("public_key_hex")})
        v = fn(ts, log_key=log_key, trusted_witnesses=tw, threshold=int(case.get("threshold") or 1))
        return {"anchored": v.get("anchored"), "witnessed": v.get("witnessed")}, None
    if art == "holder-chain":
        # P9.1: the composite chain decision.
        fn = getattr(V, "verify_holder_proof", None)
        if fn is None:
            return None, "predates %s" % art
        cred, b, pr = _read(case["credential_file"]), _read(case["binding_file"]), _read(case["proof_file"])
        now = _at(case.get("now"))
        bv = V.verify_holder_binding(b, credential=cred, now=now)
        pv = fn(pr, binding=b if bv.get("binding_authentic") else None,
                expected_nonce=case.get("expected_nonce"), expected_context=case.get("expected_context"), now=now)
        proved = bool(bv.get("binding_authentic") and bv.get("fresh") and bv.get("bound_to_credential") is not False
                      and pv.get("proof_authentic") and pv.get("fresh") and pv.get("key_matches_binding")
                      and pv.get("nonce_matches") is not False and pv.get("context_matches") is not False)
        return {"proved": proved}, None
    if art not in FUNCTIONS:
        return None, "predates %s" % art
    fn_name, key = FUNCTIONS[art]
    fn = getattr(V, fn_name, None)
    if fn is None:
        return None, "predates %s" % art
    kw = {"now": _at(case["now"])} if "now" in case else {}
    v = fn(_read(case["object_file"]), **kw)
    return {"authentic": v.get(key), "fresh": v.get("fresh")}, None


def check_sums():
    sums = (FROZEN / "SHA256SUMS").read_text(encoding="utf-8").split("\n")
    bad, n = [], 0
    for line in sums:
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        n += 1
        p = FROZEN / rel
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            bad.append(rel)
    listed = {line.split("  ", 1)[1] for line in sums if line.strip()}
    extra = [f.relative_to(FROZEN).as_posix() for f in FROZEN.rglob("*") if f.is_file() and f.name != "SHA256SUMS"
             and "__pycache__" not in f.parts and f.relative_to(FROZEN).as_posix() not in listed]
    return n, bad, extra


def positive_controls(cases):
    """The cases that assert an artifact IS good: authentic, or a decision to accept.

    A negative case -- "this forgery is refused" -- is evidence only when one of these
    holds. Without them, a verifier that refuses everything scores every negative.
    """
    return [c for c in cases
            if c["expect"].get("authentic") is True
            or c["expect"].get("decision") == "accept"]


def run_is_void(cases, held_names):
    """True when the run proved nothing: positive controls exist and none of them held.

    Extracted as a named predicate so it can be exercised directly. A rule buried in an
    `if` can be disabled by editing the condition, and a check that looks for the rule's
    TEXT still passes -- which is how a guard becomes decorative.
    """
    positives = positive_controls(cases)
    return bool(positives) and not any(c["name"] in held_names for c in positives)


def run_sdk_cli(cmd, env, cases):
    """Drive a stdin->stdout conformance verifier (the SDKs' CLI protocol) over frozen cases."""
    failures = []
    for c in cases:
        art = c.get("artifact", "authenticity-pack")
        payload = {"artifact": art}
        if art == "authenticity-pack":
            pack = _read(c["pack_file"]); payload["pack"] = pack
            anchors = c.get("anchors")
            if anchors == "self":
                anchors = [pack["public_key_hex"]]
            if anchors is not None:
                payload["anchors"] = anchors
        elif art == "status-assertion":
            payload["assertion"] = _read(c["assertion_file"])
            if "now" in c:
                payload["now"] = c["now"]
        elif art == "cross-authority":
            payload["pack"] = _read(c["pack_file"])
            ms = [_read(f) for f in c.get("manifest_files", [])]
            payload["manifests"] = ms
            payload["context_id"] = c.get("context_id")
            anchors = c.get("trusted_anchors")
            if anchors == "manifest":
                anchors = sorted({a["public_key_hex"] for m in ms for a in m.get("anchors", [])
                                  if a.get("status") in (None, "active") and a.get("public_key_hex")})
            payload["trusted_anchors"] = anchors
            if "feed_file" in c:
                payload["revocation_feed"] = _read(c["feed_file"])
            if "now" in c:
                payload["now"] = c["now"]
        else:
            payload["object"] = _read(c["object_file"])
            if "now" in c:
                payload["now"] = c["now"]
        try:
            p = subprocess.run(cmd, input=json.dumps(payload), capture_output=True, text=True, timeout=120, env=env, cwd=str(ROOT))
            got = json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {}
        except Exception as e:  # noqa: BLE001 - any failure to answer is a failure to conform
            got = {"error": str(e)}
        mism = {k: (got.get(k), e) for k, e in c["expect"].items() if got.get(k) != e}
        if mism:
            failures.append((c["name"], mism))
    return failures


def main(argv=None):
    ap = argparse.ArgumentParser(description="Polaris cross-version compatibility suite")
    ap.add_argument("--old-verifier", default=str(OLD_VERIFIER), help="a pinned older scripts/polaris-verify.py")
    ap.add_argument("--old-version", default=None, help="its release (default: _VERIFIER_VERSION in the file, else from its filename)")
    ap.add_argument("--skip-sdks", action="store_true", help="only the detached verifiers (no SDK CLIs)")
    ap.add_argument("--typescript-only", action="store_true", help="immutability + the frozen cases under the TypeScript SDK only (no ML-DSA libraries needed in Python)")
    args = ap.parse_args(argv)
    if not (FROZEN / "SHA256SUMS").is_file():
        print("no frozen set at %s" % FROZEN, file=sys.stderr)
        return 3
    failures = []

    n, bad, extra = check_sums()
    print("1. immutability: %d frozen files pinned; %s" % (n, "all match" if not bad and not extra else "CHANGED %s EXTRA %s" % (bad, extra)))
    failures += ["frozen file changed: %s" % b for b in bad] + ["unpinned file in the frozen set: %s" % e for e in extra]

    frozen_cases = json.loads((FROZEN / "cases.json").read_text(encoding="utf-8"))["cases"]
    if args.typescript_only:
        f = run_sdk_cli(["node", "sdk/typescript/src/conformance.ts"], dict(os.environ), frozen_cases)
        print("2. current TypeScript SDK <- frozen v1: %s" % ("all %d cases hold" % len(frozen_cases) if not f else "FAILED %s" % f[:3]))
        failures += ["typescript sdk on frozen %s: %s" % x for x in f]
        if failures:
            print("\nFAILED:")
            for x in failures:
                print("  - " + x)
            return 1
        print("\nOK: the current TypeScript SDK accepts everything version 1 published.")
        return 0
    NEW = _load_module(CURRENT_VERIFIER, "polaris_verify_current")
    n_ok = 0
    for c in frozen_cases:
        got, why = decide(NEW, c)
        mism = {} if got is None else {k: (got.get(k), e) for k, e in c["expect"].items() if got.get(k) != e}
        if why or mism:
            failures.append("current verifier on frozen %s: %s" % (c["name"], why or mism))
        else:
            n_ok += 1
    print("2. current detached verifier (%s) <- frozen v1: %d/%d cases hold" % (getattr(NEW, "_VERIFIER_VERSION", "?"), n_ok, len(frozen_cases)))

    # A PARTIAL SCORE IS MEANINGLESS WHEN NO POSITIVE CONTROL HELD (v9.392).
    #
    # A verifier with no post-quantum backend reports authentic=False to every case,
    # so every case expecting a REJECTION "holds" and the line above prints a
    # reassuring fraction -- 24 of 44 on a machine without liboqs. It is not a partial
    # pass. It is a verifier that verifies nothing, and the cases it "held" are the
    # ones that ask whether a forgery is refused, answered by something that refuses
    # everything.
    #
    # The same rule guards conformance/run_conformance.py. Both tools are deliberately
    # standalone, so the rule is stated twice rather than shared through an import;
    # check_conformance_suite requires both to carry it.
    held = {c["name"] for c in frozen_cases
            if not any(f.startswith("current verifier on frozen %s:" % c["name"])
                       for f in failures)}
    positives = positive_controls(frozen_cases)
    if run_is_void(frozen_cases, held):
        print("\n  VOID: not one of the %d frozen cases that expect a GENUINE artifact held,\n"
              "  so the %d case(s) this verifier 'held' are rejections answered by something\n"
              "  that rejects everything. A partial score is not a partial pass."
              % (len(positives), n_ok), file=sys.stderr)
        try:
            import oqs  # noqa: F401 - availability probe only
        except ImportError:
            print("  The likely cause is a missing post-quantum backend: "
                  "`pip install liboqs-python cryptography`.\n"
                  "  The TypeScript SDK verifies independently of it: "
                  "`python3 scripts/polaris-compat-suite.py --typescript-only`.",
                  file=sys.stderr)
        return 2
    if not args.skip_sdks:
        env = dict(os.environ); env["PYTHONPATH"] = str(ROOT / "sdk" / "python") + os.pathsep + env.get("PYTHONPATH", "")
        f = run_sdk_cli([sys.executable, "-m", "polaris_verify.conformance"], env, frozen_cases)
        print("   current Python SDK <- frozen v1: %s" % ("all %d cases hold" % len(frozen_cases) if not f else "FAILED %s" % f[:3]))
        failures += ["python sdk on frozen %s: %s" % x for x in f]
        if shutil.which("node") and (ROOT / "sdk" / "typescript" / "node_modules").is_dir():
            f = run_sdk_cli(["node", "sdk/typescript/src/conformance.ts"], dict(os.environ), frozen_cases)
            print("   current TypeScript SDK <- frozen v1: %s" % ("all %d cases hold" % len(frozen_cases) if not f else "FAILED %s" % f[:3]))
            failures += ["typescript sdk on frozen %s: %s" % x for x in f]
        else:
            print("   current TypeScript SDK <- frozen v1: skipped (node or node_modules absent)")

    OLD = _load_module(args.old_verifier, "polaris_verify_pinned")
    old_version = args.old_version or getattr(OLD, "_VERIFIER_VERSION", None)
    if old_version is None:
        import re
        m = re.search(r"v?(9\.\d+)", pathlib.Path(args.old_verifier).name)
        old_version = m.group(1) if m else "0.0"
    current_cases = json.loads(CURRENT_CASES.read_text(encoding="utf-8"))["cases"]
    agreed = predated = declined = known = 0
    for c in current_cases:
        got, why = decide(OLD, c)
        if why:
            predated += 1
            continue
        mism = {k: (got.get(k), e) for k, e in c["expect"].items() if got.get(k) != e}
        if not mism:
            agreed += 1
            continue
        newer = _vkey(c.get("since", "0.0")) > _vkey(old_version)
        # Fail-closed across versions: a wrong ACCEPTANCE is always a violation; on a case newer
        # than the pinned release a wrong rejection is the verifier declining what it predates.
        wrong_accept = any(e in (False, "reject") and g not in (False, None, "reject") for k, (g, e) in mism.items())
        if wrong_accept and newer and c["name"] in PINNED_KNOWN_DEFECTS:
            known += 1
            print("   KNOWN DEFECT of pinned v%s, declared: %s (%s)"
                  % (old_version, c["name"], PINNED_KNOWN_DEFECTS[c["name"]]))
            continue
        if newer and not wrong_accept:
            declined += 1
        else:
            failures.append("pinned v%s verifier on %s (since %s): %s" % (old_version, c["name"], c.get("since"), mism))
    # Two-way: a declared defect the pinned verifier no longer exhibits (or a case that no longer
    # exists) is a stale declaration.
    names = {c["name"] for c in current_cases}
    for name in sorted(PINNED_KNOWN_DEFECTS):
        if name not in names:
            failures.append("pinned known-defect declaration names no current case: %s" % name)
    if known != len([n for n in PINNED_KNOWN_DEFECTS if n in names]):
        failures.append("pinned known-defect declarations: %d declared, %d observed; a declaration the "
                        "pinned verifier no longer exhibits is stale" % (len(PINNED_KNOWN_DEFECTS), known))
    print("3. pinned v%s verifier <- current cases: %d agreed, %d predated (types it lacks), %d declined (newer than it, fail-closed), %d known defects of the pinned version (declared), %d violations"
          % (old_version, agreed, predated, declined, known, len([f for f in failures if f.startswith("pinned")])))

    if failures:
        print("\nFAILED:")
        for f in failures:
            print("  - " + f)
        return 1
    print("\nOK: version 1 is compatible in both directions -- the current verifiers accept everything version 1 "
          "published, and the pinned older verifier never accepts what the current suite rejects, except the defects of its own version declared in PINNED_KNOWN_DEFECTS.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
