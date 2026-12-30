#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""
run_conformance.py -- the Polaris verification conformance runner (P3.5).

Drives ANY verifier implementation over the published authenticity cases and
checks every verdict. Passing this suite is the integration contract (ROADMAP
P3.5): an external team certifies its own verifier, in any language, by pointing
this runner at it.

A verifier is a command that reads ONE case as JSON on stdin --
`{"pack": {...}, "anchors": ["<hex>", ...]}` (anchors present only when the case
supplies them) -- and prints `{"authentic": bool, "issuer_trusted": bool|null}`
on stdout. See SPEC.md.

    python3 conformance/run_conformance.py --self                 # the bundled Python SDK
    python3 conformance/run_conformance.py --verifier "node my_verifier.js"

Exit 0 iff every case matches; 1 on any mismatch; 2 if a case could not be run.
"""
import argparse
import json
import os
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)


def _load_file(rel):
    with open(os.path.join(_ROOT, rel)) as f:
        return json.load(f)


def _load_cases():
    with open(os.path.join(_HERE, "cases.json")) as f:
        manifest = json.load(f)
    cases = []
    for c in manifest["cases"]:
        artifact = c.get("artifact", "authenticity-pack")
        payload = {"artifact": artifact}
        if artifact == "authenticity-pack":
            pack = _load_file(c["pack_file"])
            payload["pack"] = pack
            anchors = c.get("anchors")
            if anchors == "self":
                anchors = [pack["public_key_hex"]]
            if anchors is not None:
                payload["anchors"] = anchors
        elif artifact == "status-assertion":
            payload["assertion"] = _load_file(c["assertion_file"])
            if "now" in c:
                payload["now"] = c["now"]
        elif artifact == "trust-attestation":
            # v9.421: an attestation is an edge between two agencies. Whether its
            # signature verifies and whether it is the edge you are relying on are
            # different questions, so the case supplies the agency and key in hand.
            payload["object"] = _load_file(c["object_file"])
            for k in ("attesting_agency_id", "expected_key", "now"):
                if k in c:
                    payload[k] = c[k]
        elif artifact == "id-token":
            # v9.420: an ID token is not just a signed object. Who it was issued TO
            # and which login it belongs to are the security properties, so the case
            # supplies them and the verifier is asked about them.
            payload["object"] = _load_file(c["object_file"])
            for k in ("audience", "nonce", "now"):
                if k in c:
                    payload[k] = c[k]
            anchors = c.get("anchors")
            if anchors == "self":
                anchors = [payload["object"].get("public_key_hex")]
            if anchors is not None:
                payload["anchors"] = anchors
        elif artifact in ("epoch-checkpoint", "revocation-feed", "federation-manifest",
                          "federation-status-bundle", "transparency-sth", "timestamp", "registry", "exchange-request", "signed-document", "trust-list", "exchange-receipt", "exchange-mint", "holder-binding", "holder-proof", "epoch-leaves",
                          "agent-grant", "grant-revocation", "agent-proof"):
            payload["object"] = _load_file(c["object_file"])
            if "now" in c:
                payload["now"] = c["now"]
            # v9.431: anchors too. A relying party asks two questions of a signed
            # artifact, not one: is the signature genuine, and is it by a key I trust.
            # The pack branch above has forwarded anchors since v9.274; these artifacts
            # never did, so no case could ask the second question of them.
            anchors = c.get("anchors")
            if anchors == "self":
                anchors = [payload["object"].get("public_key_hex")]
            if anchors is not None:
                payload["anchors"] = anchors
        elif artifact == "agent-grant-use":
            # 2026-09-27: a grant in use. Each link is supplied only when the case asks about it.
            payload["grant"] = _load_file(c["grant_file"])
            if "revocation_file" in c:
                payload["revocation"] = _load_file(c["revocation_file"])
            if "proof_file" in c:
                payload["agent_proof"] = _load_file(c["proof_file"])
            if "binding_file" in c:
                payload["binding"] = _load_file(c["binding_file"])
            # A binding may arrive without its credential (1.0.0-rc.68), and it then binds nothing.
            if "credential_file" in c:
                payload["credential"] = _load_file(c["credential_file"])
            for k in ("requested_action", "expected_nonce", "expected_context", "verifier_scope", "now"):
                if k in c:
                    payload[k] = c[k]
        elif artifact == "exchange-use":
            # 1.0.0-rc.64: an exchange artifact in use. What each question needs is supplied
            # only when the case asks it; `manifests` are the ones this party trusts.
            payload["object"] = _load_file(c["object_file"])
            if "manifest_files" in c:
                payload["manifests"] = [_load_file(f) for f in c["manifest_files"]]
            for k in ("requester_key", "responder_key", "body", "request_body", "response_body", "now"):
                if k in c:
                    payload[k] = c[k]
        elif artifact == "holder-chain":
            payload["credential"] = _load_file(c["credential_file"])
            payload["binding"] = _load_file(c["binding_file"])
            payload["proof"] = _load_file(c["proof_file"])
            for k in ("expected_nonce", "expected_context", "now"):
                if k in c:
                    payload[k] = c[k]
        elif artifact == "timestamp-anchor":
            payload["timestamp"] = _load_file(c["timestamp_file"])
            for k in ("log_key", "trusted_witnesses", "threshold"):
                if k in c:
                    payload[k] = c[k]
            if c.get("trusted_witnesses") == "cosigners":
                payload["trusted_witnesses"] = sorted(
                    {x["public_key_hex"] for x in payload["timestamp"]["anchor"].get("cosignatures", [])
                     if isinstance(x, dict) and x.get("public_key_hex")})
        elif artifact in ("cross-authority", "cross-authority-trust-list"):
            payload["pack"] = _load_file(c["pack_file"])
            manifests = [_load_file(f) for f in c.get("manifest_files", [])]
            payload["manifests"] = manifests
            payload["context_id"] = c.get("context_id")
            anchors = c.get("trusted_anchors")
            if anchors == "manifest":
                # trust every active anchor the supplied manifests declare
                anchors = sorted({a["public_key_hex"] for m in manifests
                                  for a in m.get("anchors", [])
                                  if a.get("status") in (None, "active") and a.get("public_key_hex")})
            payload["trusted_anchors"] = anchors
            if "feed_file" in c:
                payload["revocation_feed"] = _load_file(c["feed_file"])
            if "now" in c:
                payload["now"] = c["now"]
            if "require_signed_attestation" in c:
                payload["require_signed_attestation"] = c["require_signed_attestation"]
            if artifact == "cross-authority-trust-list":
                # The same decision with the relying party's trust list. It has a name of its own
                # because a verifier that ignored the field would answer as if none were given.
                payload["trust_list"] = _load_file(c["trust_list_file"])
        else:
            raise ValueError("unknown artifact %r in case %r" % (artifact, c["name"]))
        cases.append((c["name"], payload, c["expect"]))
    return cases


def _optional_algorithms():
    """{case name: algorithm} for the cases that apply only to a verifier implementing an
    OPTIONAL algorithm (WIRE-SPEC section 6: the FN-DSA family is optional in version 1). Kept
    apart from _load_cases, whose (name, payload, expect) shape other tools read."""
    with open(os.path.join(_HERE, "cases.json")) as f:
        manifest = json.load(f)
    return {c["name"]: c["optional_algorithm"] for c in manifest["cases"] if c.get("optional_algorithm")}


def _self_implements(alg):
    """Whether the bundled Python SDK can witness `alg` on this machine: the FN-DSA family
    needs liboqs built with it (cryptography carries no Falcon)."""
    env = _self_verifier_cmd()[1]
    probe = ("import sys, polaris_verify as pv\n"
             "try:\n    ok = %r in pv._import_oqs().get_enabled_sig_mechanisms()\n"
             "except Exception:\n    ok = False\nsys.exit(0 if ok else 1)\n" % alg)
    return subprocess.run([sys.executable, "-c", probe], env=env, capture_output=True).returncode == 0


def _self_verifier_cmd():
    # Run the bundled Python SDK's conformance CLI with the SDK on the path.
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.join(_ROOT, "sdk", "python") + os.pathsep + env.get("PYTHONPATH", "")
    return [sys.executable, "-m", "polaris_verify.conformance"], env


def main(argv=None):
    ap = argparse.ArgumentParser(description="Polaris verification conformance runner")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--self", action="store_true", dest="use_self",
                   help="run the bundled Python reference SDK")
    g.add_argument("--verifier", help="a verifier command (reads a case on stdin, prints a verdict)")
    ap.add_argument("--json", action="store_true", help="machine-readable summary")
    ap.add_argument("--algorithm", action="append", default=[], metavar="NAME",
                    help="an OPTIONAL algorithm this verifier implements (e.g. Falcon-padded-1024); its "
                         "cases are skipped, and reported as skipped, unless declared. --self detects it.")
    args = ap.parse_args(argv)

    if args.use_self:
        cmd, env = _self_verifier_cmd()
        shell = False
    else:
        cmd, env, shell = args.verifier, None, True

    cases = _load_cases()
    optional = _optional_algorithms()
    declared = set(args.algorithm)
    if args.use_self:
        declared |= {a for a in set(optional.values()) if _self_implements(a)}
    skipped = []
    results, failures = [], 0
    for name, payload, expect in cases:
        if name in optional and optional[name] not in declared:
            skipped.append(name)
            print("  [SKIP] %-28s %s is optional and this verifier does not implement it "
                  "(declare it with --algorithm %s)" % (name, optional[name], optional[name]))
            continue
        try:
            proc = subprocess.run(cmd, input=json.dumps(payload), capture_output=True,
                                  text=True, env=env, shell=shell, timeout=120)
        except Exception as e:
            print("  [ERROR] %-24s could not run the verifier: %s" % (name, e), file=sys.stderr)
            return 2
        if proc.returncode != 0:
            print("  [ERROR] %-24s verifier exited %d: %s" % (name, proc.returncode, proc.stderr.strip()[:200]),
                  file=sys.stderr)
            return 2
        try:
            got = json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception as e:
            print("  [ERROR] %-24s verifier output not JSON: %r (%s)" % (name, proc.stdout[:120], e), file=sys.stderr)
            return 2
        # A verdict conforms iff it matches the case on EVERY key the case constrains; the
        # verifier may report additional keys. `authentic` must be a JSON boolean: the string
        # "false" and the number 1 are truthy, and a relying party testing the field the way
        # its language reads truth would act on them.
        def _match(k, v):
            g = got.get(k)
            if k == "authentic":
                return isinstance(g, bool) and g == v
            return g == v
        ok = all(_match(k, v) for k, v in expect.items())
        results.append({"name": name, "expect": expect, "got": got, "pass": ok})
        if not ok:
            failures += 1
        summary = " ".join("%s=%s" % (k, got.get(k)) for k in expect)
        print("  [%s] %-28s %s (expected %s)"
              % ("PASS" if ok else "FAIL", name, summary,
                 " ".join("%s=%s" % (k, v) for k, v in expect.items())))

    # THE POSITIVE CONTROLS DECIDE WHETHER ANY OF THIS IS EVIDENCE.
    #
    # A verifier that cannot verify anything reports authentic=False to every case.
    # Every case expecting authentic=False then PASSES -- for the wrong reason. Run
    # this suite on a machine with no post-quantum backend and 35 of 71 cases pass
    # while proving nothing at all: "a tampered signature is rejected" is only
    # evidence when an untampered one is accepted.
    #
    # So the run is VOID when no positive control passed. The rule names no cause,
    # which is what makes it durable: a missing library, a misconfigured backend and
    # a future regression all produce the same false reassurance, and all are caught.
    positives = [r for r in results if r["expect"].get("authentic") is True]
    if positives and not any(r["pass"] for r in positives):
        diagnosis = ""
        try:
            import oqs  # noqa: F401 - availability probe only
        except ImportError:
            diagnosis = ("\n  The likely cause is a missing post-quantum backend: "
                         "`pip install liboqs-python cryptography`.")
        print("\n  VOID: not one of the %d cases that expect a GENUINE artifact passed, "
              "so the\n  %d case(s) that expect a REJECTION passed only because this verifier "
              "rejects\n  everything. A negative result is evidence when the positive control "
              "holds, and\n  it did not.%s"
              % (len(positives), len(results) - len(positives), diagnosis), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"total": len(cases), "failures": failures, "results": results, "skipped": skipped}))
    if failures:
        print("\nFAIL: %d/%d conformance cases did not match." % (failures, len(results)), file=sys.stderr)
        return 1
    if skipped:
        print("\nOK: all %d applicable conformance cases passed -- the verifier is conformant; %d case(s) "
              "for an optional algorithm it does not implement were skipped." % (len(results), len(skipped)))
        return 0
    print("\nOK: all %d conformance cases passed -- the verifier is conformant." % len(cases))
    return 0


if __name__ == "__main__":
    sys.exit(main())
