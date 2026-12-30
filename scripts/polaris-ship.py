#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris-ship.py -- the ship tool (v9.345): what a change needs verified, run it fast, read a red run.

    python3 scripts/polaris-ship.py plan                 # the paths changed since the last tag -> the suites and
                                                         # drills to run (drills by changed route handler, helper-aware)
    python3 scripts/polaris-ship.py run [--shards N] [--module M ...] [--keep]
                                                         # the product suite sharded across processes, one database,
                                                         # one Redis and one state directory per shard
    python3 scripts/polaris-ship.py run --no-unsharded --part I/N [--module M ...]
                                                         # only machine I's share of N (CI's coverage shards)
    python3 scripts/polaris-ship.py triage [RUN_ID]      # a red CI run: known flake (the rerun command) or the first
                                                         # failing lines per job

Engine and tool only. `plan` is the release recipe as code, selected by the paths that moved,
plus the drills that mention a route whose handler changed, directly or through a helper it
calls (the v9.334 lesson: a changed verdict shipped without its drills). `run` cuts the wall time
of the database-backed suites by running test classes in parallel shards, each against its own
freshly loaded database, with the classes that spawn processes or bind ports pinned to one
serial shard. `triage` classifies a failed run's logs against the known flake signatures.
"""
import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "polaris_web")
SQL = os.path.join(ROOT, "polaris_sql")


def _git(*args):
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True).stdout


def _show(tag, path):
    r = subprocess.run(["git", "-C", ROOT, "show", "%s:%s" % (tag, path)], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


def _last_tag():
    r = subprocess.run(["git", "-C", ROOT, "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*"], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


# --------------------------------------------------------------------------------------
# plan: the verification a change needs.
# --------------------------------------------------------------------------------------

#: The polaris-oid4vp row's pattern; verification_for adds the lab tests that reach the package.
OID4VP_ROW = r"^packages/polaris-oid4vp/"

VERIFICATION = [
    # `polaris-procedure-mutation-drill.py` is named rather than left to the catch-all beside
    # it because CI runs it with `--changed`: it decides for itself whether this ship touched
    # 05_procedures.sql or a migration. A drill that gates on a path has to be NAMED for that
    # path, or the only thing that runs it is CI, and a local gate that says READY is saying
    # it about less than the reader thinks.
    (r"^polaris_sql/",
     ["python3 scripts/polaris-ship.py run",
      "python3 scripts/polaris-procedure-mutation-drill.py",
      "every drill CI runs (the schema sits under all of them)"],
     "the schema moved"),
    (r"^polaris_web/app\.py$", ["python3 scripts/polaris-ship.py run"], "the app moved"),
    (r"^scripts/polaris-(rotate-secret|generate-secrets|key-event|secrets|env|host-lock)\.sh$"
     r"|^docs/operator/KEY-CEREMONY\.md$|^lab/strategy/006/rotate\.sh$",
     ["cd scripts && python3 -m unittest test_key_replacement"],
     "the replacement of a signing key in a file, the scripts it runs or the drill its order comes from moved"),
    (r"^polaris_web/(custody|pqc_signing|kms_standin|secretstore)\.py$",
     ["cd polaris_web && python3 -m unittest test_custody test_pqc_signing test_secretstore", "python3 scripts/polaris-verifier-fuzz.py (ML-DSA-65 and ML-DSA-87)",
      "python3 scripts/polaris-federation-instances-drill.py with POLARIS_DRILL_ALGORITHM_A set (mixed algorithms)"], "signing, custody or secrets moved"),
    (r"^scripts/polaris-verify\.py$|^sdk/|^conformance/|^polaris_web/anchoring\.py$",
     ["python3 scripts/polaris-compat-suite.py", "python3 conformance/run_conformance.py against the Python, the TypeScript and the detached verifier",
      "cd polaris_web && python3 -m unittest test_canonical_equivalence"], "a verifier or a wire format moved"),
    (r"^polaris_web/credential_copy_keys\.py$|^scripts/polaris-credential-copy-test-pki\.py$",
     ["cd polaris_web && python3 -m unittest test_credential_copy_keys"], "the wallet-copy keys moved"),
    (r"^polaris_web/(security|rp_auth|webauthn_auth)\.py$",
     ["python3 scripts/polaris-ship.py run", "python3 scripts/polaris-auth-broker-drill.py", "python3 scripts/polaris-presentation-drill.py"], "authentication or authorization moved"),
    (r"^polaris_web/zk\.py$|^polaris_zk/", ["cd polaris_web && python3 -m unittest test_zk_second_witness", "python3 scripts/polaris-cross-authority-zk-drill.py",
                                            "cargo test in polaris_zk and polaris_zk/witness2"], "the prover or its binding moved"),
    (r"^polaris_checks/checks\.py$", ["python3 -m pytest polaris_checks/test_checks.py"], "a check moved: its detection test must still discriminate"),
    (r"^polaris_cli/", ["cd polaris_cli && python3 -m unittest test_cli"], "the CLI moved"),
    (r"^polaris_web/(templates|static)/", ["python3 scripts/polaris-ship.py run", "bash scripts/polaris-ui-drill.sh"], "templates or static assets moved (CSP, inline scripts)"),
    # The ten constraints. Keyed on every file that CARRIES an enforcement C1-C10 names, and
    # on checks.py itself, because the way C8 came to be unenforced on 2026-09-17 was not a
    # change to the clamp: it was a check whose regex accepted a lower bound as a cap, and
    # which therefore would not have noticed the clamp leaving either.
    (r"^polaris_sql/(01_schema|02_indexes|06_triggers|11_atlas)\.sql$"
     r"|^polaris_web/(app|security|pqc_signing|test_app)\.py$"
     r"|^polaris_checks/checks\.py$",
     ["python3 scripts/polaris-constitution-mutation-drill.py"],
     "a surface where C1-C10 is enforced, or a check that pins one, moved"),
    # Coverage, which is the other half of the question the drill above asks. That one
    # deletes a mechanism; this one ADDS a member to a surface that lacks it, because the
    # defect this project actually keeps finding is a check whose "every" reaches only the
    # members it was handed. Keyed on checks.py (where reach lives) and on every surface the
    # drill grows: routes, the schema's guards, the migration set, the alert set, docs/.
    (r"^polaris_checks/checks\.py$|^polaris_web/app\.py$"
     r"|^polaris_sql/06_triggers\.sql$|^polaris_sql/migrations/"
     r"|^deploy/observability/polaris-alerts\.yml$|^docs/design/",
     ["python3 scripts/polaris-coverage-mutation-drill.py"],
     "a surface a check quantifies over, or a check that quantifies, moved"),
    # Keyed on the application package and on checks.py: either a module moved, or the
    # thing that has to follow it did.
    (r"^polaris_web/[^/]+\.py$|^polaris_checks/checks\.py$",
     ["python3 scripts/polaris-move-mutation-drill.py"],
     "an application module or the check layer that reads it moved"),
    # The rest of what reads the check layer. This row exists because on 2026-09-19 a new
    # check shipped green through everything above and the check-mutation drill failed it in
    # CI: the drill whose entire subject is "can a check pass on a tree where its property is
    # gone" was not on the list of what to run when a check changes. The other two resolve
    # citations INTO the layer, so a renamed or deleted check takes them red, and neither was
    # listed either. check_verification_plan_covers_the_check_layer keeps this row honest.
    (r"^polaris_checks/checks\.py$",
     ["python3 scripts/polaris-check-mutation-drill.py",
      "python3 scripts/polaris-assurance-mapping-drill.py",
      "python3 scripts/polaris-review-packet-drill.py"],
     "a check moved: the drills that mutate it, and the documents that cite it, must hold"),
    # The reference SDKs, which the wire-format row above matches but does not serve. That row
    # names the compat suite, run_conformance and test_canonical_equivalence, which are about
    # the FORMAT. None of them is what CI runs when an SDK moves, and on 2026-09-19 that cost
    # a red build: a change to conformance/SPEC.md tripped the SDK mutation drill's --changed
    # gate in CI, the drill found six refusals in the reference SDKs that can be inverted to
    # ACCEPT what they refuse, and nothing local had named it so nothing local had run it.
    #
    # Worse than the red build: the two commits after it went GREEN, because neither touched
    # sdk/ or conformance/ so the drill did not run at all. The tip of main was green while
    # the defect was live. A gate that only fires on some paths needs the plan to name it on
    # exactly those paths, or it is a gate you meet by accident.
    (r"^sdk/|^conformance/",
     ["python3 scripts/polaris-sdk-mutation-drill.py",
      "python3 scripts/polaris-sdk-agreement-drill.py (and --prove-control)",
      "python3 scripts/polaris-hostile-agreement-drill.py (and --prove-control)",
      "python3 scripts/polaris-contract-reach-drill.py",
      "cd sdk/python && python3 -m unittest test_sdk",
      "cd sdk/typescript && npx tsc --noEmit && node --test"],
     "a reference SDK or the contract it is certified against moved"),
    # The two artifacts a stranger actually installs. They were invisible here until
    # 2026-09-19: `packages/` was not in PRODUCT_PREFIXES, so the plan did not consider a
    # change to polaris-verify or polaris-oid4vp a product change at all and named nothing to
    # run for it. `sdk/` and `conformance/` were both listed. This is the external door, and
    # it had no row.
    (OID4VP_ROW,
     ["cd packages/polaris-oid4vp && python3 -m unittest test_sdjwt test_verifier test_jwe "
      "test_serve test_cli test_conformance_capture test_status test_mdoc test_annex_c "
      "test_age_page",
      "python3 -m unittest lab/strategy/007/test_gate.py",
      "python3 -m unittest lab/strategy/030/test_030.py",
      "python3 -m unittest lab/interop/eudi-dev/capture/test_capture.py",
      "python3 -m unittest lab/interop/negative-vectors/test_vectors.py",
      "python3 -m unittest lab/interop/swiyu/test_swiyu.py",
      "lab/interop/waltid/README.md end to end if the presentation path changed"],
     "the OpenID4VP verifier moved: the one external wallet result rests on it"),
    (r"^lab/strategy/007/",
     ["python3 -m unittest lab/strategy/007/test_gate.py"],
     "the access gate moved (lab, record 007): its OIDC flow over the verifier"),
    (r"^lab/strategy/030/",
     ["python3 -m unittest lab/strategy/030/test_030.py"],
     "the holder's photo moved (lab, record 030): the two requests and the drawing rule, each rule removed in a copy"),
    (r"^(lab/federation/two-authorities/|scripts/polaris-(host-lock|env|key-event|create-operator)\.sh$)",
     ["python3 -m unittest lab/federation/two-authorities/test_two_authorities.py"],
     "the two-authority demonstration (lab), or a script it is built on, moved"),
    (r"^(lab/card/without-a-phone/|polaris_card/(card_profile|emulator|verifier_device)\.py$)",
     ["python3 -m unittest lab/card/without-a-phone/test_without_a_phone.py"],
     "the walk with a card and no phone (lab), or the card code it runs, moved"),
    (r"^lab/interop/eudi-dev/",
     ["python3 -m unittest lab/interop/eudi-dev/capture/test_capture.py",
      "python3 -m unittest lab/interop/eudi-dev/test_walk.py",
      "bash -n lab/interop/eudi-dev/run.sh"],
     "the eudi-dev walk or its captured presentation moved: the capture verifies offline, "
     "and each of the walk's verdicts passes and fails where it should"),
    (r"^lab/interop/negative-vectors/",
     ["python3 -m unittest lab/interop/negative-vectors/test_vectors.py",
      "python3 -m unittest lab/interop/status-list/revoked/test_fixture.py",
      "python3 scripts/polaris-mdoc-mutation-drill.py"],
     "the negative vectors moved (lab, record 018): regenerated, and every verdict reached"),
    (r"^lab/interop/swiyu/",
     ["python3 -m unittest lab/interop/swiyu/test_swiyu.py",
      "bash -n lab/interop/swiyu/run.sh"],
     "the swiyu lab verifier moved: each lab check refuses over the package's own verdict, and none accepts"),
    (r"^lab/interop/status-list/revoked/",
     ["python3 -m unittest lab/interop/status-list/revoked/test_fixture.py"],
     "the revoked-credential fixture moved: regenerated, and read as revoked at index 3"),
    (r"^lab/interop/fixtures/ed25519-holder/",
     ["python3 -m unittest lab/interop/fixtures/ed25519-holder/test_fixture.py"],
     "the Ed25519-holder fixture moved: regenerated, and each file checked"),
    (r"^lab/interop/",
     ["python3 -m unittest lab/interop/test_exit_trap.py",
      "python3 -m unittest lab/interop/test_walk_containers.py"],
     "a lab harness moved: its EXIT trap must still fail a run that stops early, and each of its containers must still be given only what it needs"),
    (r"^lab/interop/waltid/(setup\.sh|test_setup_rerun\.py)$",
     ["python3 -m unittest lab/interop/waltid/test_setup_rerun.py"],
     "the stranger's step 4 moved: run again, the wallet must trust the new certificate and hold only the new credential"),
    (r"^lab/interop/mdoc/",
     ["python3 -m unittest lab/interop/mdoc/witness-eudi/test_witness_eudi.py",
      "python3 -m unittest lab/interop/mdoc/witness-oid4vcgo/test_check.py",
      "python3 -m unittest lab/interop/mdoc/witness-oid4vcgo/test_agree.py",
      "python3 -m unittest lab/interop/mdoc/test_verify_mdoc.py",
      "python3 -m unittest lab/interop/mdoc/test_capture_shim.py",
      "python3 -m unittest lab/interop/altid/test_avp.py",
      "python3 scripts/polaris-mdoc-mutation-drill.py",
      "lab/interop/mdoc/witness-eudi/run.sh if a witness, a case or verify_mdoc.py changed"],
     "the mdoc lab moved (record 025, M1b): M1's captures against the two witnesses' recorded verdicts"),
    (r"^lab/interop/altid/",
     ["python3 -m unittest lab/interop/altid/test_avp.py",
      "bash -n lab/interop/altid/run_tunnel.sh",
      "bash -n lab/interop/altid/witness.sh",
      "lab/interop/altid/witness.sh if a vector, witness_jobs.py or a witness changed"],
     "the AltID lab moved: Appendix D's checks, its vectors, the tunnel runner and the witness table"),
    (r"^lab/interop/multipaz/probe/",
     ["python3 -m unittest lab/interop/multipaz/probe/test_verify_probe.py",
      "bash -n lab/interop/multipaz/probe/run.sh",
      "lab/interop/multipaz/probe/run.sh if Probe.kt, the build or verify_probe.py changed"],
     "the Multipaz ML-DSA-65 probe moved (record 027): the header checks, and the probe end to end"),
    (r"^lab/wallet/engine/",
     ["bash -n lab/wallet/engine/run.sh",
      "lab/wallet/engine/run.sh (the JVM tests, verify_engine.py, test_round_trip.py, test_end_to_end.py and "
      "test_zk_contract.py; Docker, liboqs, a loaded database and POLARIS_ZK_BINARY)"],
     "the wallet engine moved: its JVM tests, the witnesses, the end-to-end test and the zero-knowledge contract test"),
    (r"^lab/wallet/(android/|engine/src/)",
     ["bash -n lab/wallet/android/walk.sh",
      "lab/wallet/android/walk.sh PICTURES (an Android SDK with the emulator and the plain arm64 image, a JDK 21, Gradle)"],
     "the wallet app or the engine it compiles moved: its walk on the emulator, show, ask, unlock, answer and refuse"),
    (r"^lab/interop/oid4vcgo/",
     ["python3 -m unittest lab/interop/oid4vcgo/test_wallet_inputs.py",
      "bash -n lab/interop/oid4vcgo/run.sh"],
     "the OID4VCgo harness moved: OID4VCgo's CI runs it, with OID4VCGO_BIN / _SRC / _VERSION"),
    (r"^lab/interop/yivi/",
     ["python3 -m unittest lab/interop/yivi/test_public_capture.py",
      "bash -n lab/interop/yivi/walk.sh",
      "lab/interop/yivi/walk.sh --rehearse if the runner changed (a quick tunnel, no phone)"],
     "the Yivi walk moved: its public files must still carry no holder data"),
    (r"^(polaris\.sh|Polaris\.command|scripts/test_polaris_start\.py)$",
     ["python3 -m unittest scripts/test_polaris_start.py",
      "./polaris.sh, then ./polaris.sh stop, with Docker running"],
     "the laptop start moved: its answers to a missing Docker, a taken port, a failing build and a reset must hold"),
    (r"^scripts/(polaris-dev-tunnel\.sh|test_dev_tunnel\.py)$",
     ["python3 -m unittest scripts/test_dev_tunnel.py"],
     "the dev tunnel moved: its passthrough and its PKI reuse must hold"),
    (r"^scripts/(polaris-transparency-(monitor|witness)\.py|test_transparency_tools\.py)$",
     ["python3 -m unittest scripts/test_transparency_tools.py"],
     "the transparency monitor or witness moved: each must follow the log --log names"),
    (r"^scripts/(polaris-window-(traffic\.py|drill\.sh)|test_window_traffic\.py)$",
     ["python3 -m unittest scripts/test_window_traffic.py",
      "scripts/polaris-window-drill.sh on a throwaway blue-green stack (CI's rolling job runs it)"],
     "the window drill or its traffic moved: each failure keeps its class, and only a close before an answer is retried"),
    (r"^packages/polaris-verify/",
     ["python3 scripts/polaris-compat-suite.py",
      "python3 conformance/run_conformance.py --self",
      "python3 scripts/polaris-product-boundary-drill.py",
      "python3 scripts/polaris-hostile-agreement-drill.py (and --prove-control)",
      "python3 -m unittest lab/federation/two-authorities/test_two_authorities.py",
      "python3 -m unittest lab/card/without-a-phone/test_without_a_phone.py"],
     "the detached verifier moved: it promises no socket and no dependencies"),
    # 2026-09-23. The mutation drill that inverts a surface's refusals was named for neither
    # of the two packages: a change to the detached verifier never named the SDK mutation
    # drill, which inverts the verifier's 45 refusals, and a change to polaris-oid4vp never
    # named its own drill. Nor did a change to test_verify_refusals, the verifier's half of
    # the SDK drill's instruments. That matters because a new test can close a survivor the
    # drill DECLARES, and a stale declaration fails the drill: it happened three times that
    # day, and each time it was found only because the drill was run by hand.
    (r"^packages/polaris-verify/polaris_verify_cli/verifier\.py$|^scripts/test_verify_refusals\.py$",
     ["python3 scripts/polaris-sdk-mutation-drill.py"],
     "the detached verifier or its refusal tests moved: the drill inverts its refusals"),
    (r"^packages/polaris-oid4vp/",
     ["python3 scripts/polaris-oid4vp-mutation-drill.py"],
     "the OpenID4VP verifier or its tests moved: the drill inverts its refusals"),
    (r"^scripts/polaris-.*drill\.(py|sh)$", ["the changed drill itself"], "a drill moved"),
    # 2026-12-10: an Ubuntu 26.04 runner's apt reached no Ubuntu archive, so `apt-get install age`
    # failed. age comes from its release through ci-install-age.sh, and every other apt install in a
    # workflow runs only when its tool is absent; test_ci_installs holds both.
    # 2026-12-10: vex.openvex.json says go-jose v3 runs in none of the edge configurations the image
    # ships with; test_caddy_vex_premise fails when one of them gains a directive that says otherwise.
    (r"^polaris_web/Caddyfile|^deploy/helm/polaris/templates/configmap-caddy\.yaml$|^vex\.openvex\.json$"
     r"|^scripts/test_caddy_vex_premise\.py$",
     ["cd scripts && python3 -m unittest test_caddy_vex_premise test_govulncheck_gate"],
     "a shipped edge configuration or the VEX statements moved"),
    (r"^scripts/ci-install-age\.sh$|^\.github/workflows/|^polaris_web/test_secretstore\.py$",
     ["cd scripts && python3 -m unittest test_ci_installs"],
     "a workflow's installs, the age installer or the suite that requires age moved"),
    (r"^deploy/helm/polaris/|^docs/operator/KUBERNETES\.md$|^scripts/polaris-helm-upgrade-drill\.sh$"
     r"|^scripts/test_helm_chart\.py$|^polaris_web/(config_schema|custody)\.py$",
     ["cd scripts && POLARIS_REQUIRE_HELM=1 python3 -m unittest test_helm_chart   (needs helm)"],
     "the chart, its guide, or the contract the app holds it to moved"),
    (r"^deploy/|^polaris_web/Dockerfile|^\.github/workflows/", ["the deploy jobs in CI (helm, rolling, failover drills); nothing runs locally"], "deployment moved"),
]
#: What counts as a product path. "packages/" was missing until 2026-09-19, which meant
#: the two artifacts on PyPI, the ones docs/RELEASING.md calls "the four artifacts a
#: stranger installs", were not product to the tool that decides what a change must run.
PRODUCT_PREFIXES = ("polaris_web/", "polaris_sql/", "polaris_cli/", "polaris_zk/", "polaris_checks/",
                    "scripts/", "sdk/", "conformance/", "packages/", "deploy/", ".github/")
_ROUTE_DECORATOR = re.compile(r'@app\.route\(\s*["\']([^"\']+)["\']')


#: The row for a change to polaris-oid4vp, and what it adds at plan time. 2026-12-10: a change to the
#: package went red in CI on lab/interop/swiyu's pin test, which the row names but a hand-picked subset
#: of the row skipped; and about twenty lab files import the package, few of them listed. So the lab
#: tests that reach the package are found when the plan is made, not kept by hand: every test_*.py
#: under lab/ that imports polaris_oid4vp, or that names (an import, or "NAME.py" in a string) a module
#: beside it that does; and the status-list attack harness, a script, not a test.
OID4VP_LAB_SCRIPTS = ("lab/strategy/attack_status_list.py",)
_OID4VP_IMPORT = re.compile(r"^\s*(?:from|import)\s+polaris_oid4vp\b", re.M)


def oid4vp_lab_runs(root=None):
    """The commands for every lab test that reaches polaris_oid4vp, and the lab scripts that exercise it.
    Raises when the search finds no test at all: an empty answer is a broken search, never "none"."""
    root = root or ROOT
    lab = os.path.join(root, "lab")
    texts = {}
    for dirpath, dirnames, filenames in os.walk(lab):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in ("node_modules", "__pycache__"))
        for f in sorted(filenames):
            if f.endswith(".py"):
                path = os.path.join(dirpath, f)
                try:
                    with open(path, encoding="utf-8") as fh:
                        texts[path] = fh.read()
                except (OSError, UnicodeDecodeError):
                    continue
    importers = {path for path, text in texts.items() if _OID4VP_IMPORT.search(text)}
    runs = []
    for path, text in sorted(texts.items()):
        name = os.path.basename(path)
        if not (name.startswith("test_") and name.endswith(".py")):
            continue
        reaches = path in importers
        if not reaches:
            for sibling in importers:
                if os.path.dirname(sibling) != os.path.dirname(path):
                    continue
                stem = os.path.basename(sibling)[:-3]
                if re.search(r"^\s*(?:import|from)\s+%s\b|[\"']%s\.py[\"']" % (re.escape(stem), re.escape(stem)),
                             text, re.M):
                    reaches = True
                    break
        if reaches:
            runs.append("python3 -m unittest " + os.path.relpath(path, root).replace(os.sep, "/"))
    if not runs:
        raise RuntimeError("found no lab test that imports polaris_oid4vp under %s: the search is broken" % lab)
    for script in OID4VP_LAB_SCRIPTS:
        if not os.path.isfile(os.path.join(root, script)):
            raise RuntimeError("%s is gone: the plan names it for a polaris-oid4vp change" % script)
        runs.append("python3 " + script)
    return runs


def verification_for(changed_paths, root=None):
    """The entries of VERIFICATION whose path pattern matches any changed path. The polaris-oid4vp row
    also carries every lab test that reaches the package, found now (oid4vp_lab_runs)."""
    out, found = [], False
    for pattern, what, why in VERIFICATION:
        hits = sorted(p for p in changed_paths if re.search(pattern, p))
        if hits:
            run = list(what)
            if pattern == OID4VP_ROW and not found:  # the suites row, first; the drill row shares its text
                found = True
                run += [cmd for cmd in oid4vp_lab_runs(root) if cmd not in run]
            out.append({"why": why, "run": run, "paths": hits})
    return out


def top_level_defs(src):
    """name -> {src, routes}: every top-level def or class of a module, with the route paths that decorate it."""
    out, pending, cur = {}, [], None
    for line in src.split("\n"):
        if line.startswith("@"):
            pending.append(line)
            continue
        m = re.match(r"^(?:async def|def|class) (\w+)", line)
        if m:
            cur = m.group(1)
            out[cur] = {"deco": list(pending), "lines": [line]}
            pending = []
            continue
        if cur is not None and (line.startswith((" ", "\t")) or line.strip() == ""):
            out[cur]["lines"].append(line)
        else:
            cur = None
            pending = []
    for d in out.values():
        d["routes"] = _ROUTE_DECORATOR.findall("\n".join(d["deco"]))
        d["src"] = "\n".join(d["lines"]).rstrip()
        del d["lines"]
    return out


def changed_routes(base_src, now_src):
    """The route paths whose handler changed between two versions of the app module: the handler's own
    source differs (or is new), or it references a top-level name whose source differs."""
    base, now = top_level_defs(base_src), top_level_defs(now_src)
    changed = {n for n, d in now.items() if n not in base or base[n]["src"] != d["src"]}
    helpers = {n for n in changed if not now[n]["routes"]}
    routes = set()
    for n, d in now.items():
        if not d["routes"]:
            continue
        if n in changed or any(re.search(r"\b%s\b" % re.escape(h), d["src"]) for h in helpers):
            routes.update(d["routes"])
    return sorted(routes)


def _route_regex(route):
    parts = re.split(r"(<[^>]+>)", route)
    return "".join(r"[^/\"'?\s]+" if p.startswith("<") else re.escape(p) for p in parts) + r"(?=[\"'?\s/]|$)"


def drills_for_routes(routes, drill_sources):
    """The drills (name -> source) that mention any of the routes, with the routes each mentions."""
    out = {}
    for name, src in sorted(drill_sources.items()):
        hit = [r for r in routes if re.search(_route_regex(r), src)]
        if hit:
            out[name] = hit
    return out


def _drill_sources():
    out = {}
    for f in sorted(os.listdir(os.path.join(ROOT, "scripts"))):
        if re.match(r"polaris-.*drill\.(py|sh)$", f):
            with open(os.path.join(ROOT, "scripts", f), encoding="utf-8", errors="replace") as fh:
                out[f] = fh.read()
    return out


def _changed_paths(last):
    changed = set(_git("diff", "--name-only", "--diff-filter=d", last).split("\n")) | set(_git("ls-files", "--others", "--exclude-standard").split("\n"))
    return sorted(p for p in changed if p)


def plan(out=None):
    out = out or sys.stdout
    last = _last_tag()
    if not last:
        print("plan: no tag reachable from this checkout (shallow clone?); skipped", file=out)
        return 0
    changed = _changed_paths(last)
    product = [p for p in changed if p.startswith(PRODUCT_PREFIXES)]
    # How stale the baseline is, said out loud (v9.428). Tags here are rare: at v9.427
    # the last reachable one was v9.345, ninety-one ships back, so this plan had been
    # answering "what changed in the last quarter" while reading like "what this ship
    # needs". A reader who cannot tell those apart learns to skim the answer.
    try:
        behind = subprocess.check_output(["git", "rev-list", "--count", "%s..HEAD" % last],
                                         cwd=ROOT, text=True,
                                         stderr=subprocess.DEVNULL).strip()
    except Exception:
        behind = None
    span = ""
    if behind and behind.isdigit() and int(behind) > 1:
        span = (" -- %s ships back, so this is the accumulated surface, not this ship's; "
                "`drills` scopes to this ship" % behind)
    print("plan for the %d path(s) changed since %s%s (working tree, uncommitted and untracked included):"
          % (len(changed), last, span), file=out)
    # The rows are matched against EVERY changed path, lab included (2026-11-13). Matching only
    # the product paths dropped the lab rows of VERIFICATION before they were read: #547 changed
    # lab/interop/swiyu/run.sh, whose row names lab/interop/test_exit_trap.py, the plan printed
    # only its product paths' rows, and CI ran test_exit_trap.py and went red.
    selected = verification_for(changed)
    if not product and not selected:
        print("  ✓ no product path moved: the gate, the detection suite and the link check are the verification", file=out)
        return 0
    covered = {path for v in selected for path in v["paths"]}
    for v in selected:
        print("  %s (%s):" % (v["why"], ", ".join(v["paths"][:4]) + (" ..." if len(v["paths"]) > 4 else "")), file=out)
        for cmd in v["run"]:
            print("      run: %s" % cmd, file=out)
    rest = [path for path in product if path not in covered]
    if rest:
        print("  no listed verification for %s: the gate and the detection suite cover them" % ", ".join(rest[:6]), file=out)
    if "polaris_web/app.py" in product:
        with open(os.path.join(WEB, "app.py"), encoding="utf-8") as fh:
            routes = changed_routes(_show(last, "polaris_web/app.py"), fh.read())
        if routes:
            print("  routes whose handler changed: %s" % ", ".join(routes), file=out)
            hits = drills_for_routes(routes, _drill_sources())
            for name, rs in hits.items():
                runner = "python3" if name.endswith(".py") else "bash"
                print("      run: %s scripts/%s   (mentions %s)" % (runner, name, ", ".join(rs[:3])), file=out)
            if not hits:
                print("      no drill mentions a changed route", file=out)
        else:
            print("  no route handler changed (helpers or module level only)", file=out)
    return 0


# --------------------------------------------------------------------------------------
# run: the product suite sharded across processes, one database per shard.
# --------------------------------------------------------------------------------------

# The four DB-heavy polaris_web suites, worth sharding. They are NOT the whole product
# suite: scripts/polaris-coverage.sh runs fourteen more in CI, and v9.440 shipped twice
# with a red CI because this list looks like the product suite and is not. Everything
# coverage.sh runs and this does not is named in UNSHARDED_SUITES below, preflight
# prints it, and check_local_gate_covers_ci fails if the two drift apart.
DEFAULT_MODULES = ["test_app", "test_check_constraints", "test_invariants_property", "test_redaction_property"]

#: Run these too before a ship. Sharding buys nothing here (they are fast, or they bind
#: ports), but skipping them is how a break reaches CI. Keyed by the directory to run from.
UNSHARDED_SUITES = {
    "polaris_web": ["test_pqc_signing", "test_custody", "test_secretstore", "test_transparency",
                    "test_capacity", "test_referee", "test_enrollment_code",
                    "test_canonical_equivalence", "test_credential_copy_keys",
                    "test_wallet_copy", "test_issuance_tunnel"],
    "polaris_cli": ["test_cli"],
    "scripts": ["test_verify_load", "test_wallet", "test_relying_party",
                "test_verify_conformance", "test_verify_p9", "test_verify_refusals",
                "test_conformance_runner", "test_ship_tool", "test_pgbouncer_entrypoint",
                "test_sbom_enrich", "test_issuance_scope", "test_pin_chart_images", "test_release_tag_guard",
                "test_chain_anchor_tool", "test_polaris_origin",
                "test_migrate_runner", "test_coverage_script",
                "test_trigger_drill", "test_procedure_drill", "test_oid4vp_drill",
                "test_oid4vp_conformance_drill", "test_sdk_drill", "test_app_drill",
                "test_mdoc_drill",
                "test_ci_changes", "test_ci_gate", "test_compose_parse", "test_operator_env", "test_key_event",
                "test_key_replacement",
                "test_doctor", "test_evaluate", "test_restore_schema_check", "test_sync_objects_parity", "test_restore_check",
                "test_event_partition_migration", "test_database_settings", "test_db_state", "test_db_reference", "test_operator_data",
                "test_pgbackrest_conf", "test_db_init", "test_dev_tunnel", "test_tree_gate",
                "test_transparency_tools", "test_govulncheck_gate", "test_window_traffic", "test_ci_installs",
                "test_caddy_vex_premise", "test_helm_chart", "test_polaris_start", "test_linux_install"],
    # The standalone packages. 2026-09-17: none of these was named here, and
    # `check_local_gate_covers_ci` did not notice because it compared this list against
    # `polaris-coverage.sh` instead of against the workflow that gates the push. Nine
    # suites ran in CI that nothing local knew about, and one of them (test_sdk) went red
    # on a commit whose local gate had reported READY. `polaris-preflight.sh` RUNS the
    # first two groups now rather than only naming them: they need no database, no
    # network and no ML-DSA, so there is no reason to learn about a break from CI.
    "sdk/python": ["test_sdk"],
    "packages/polaris-oid4vp": ["test_sdjwt", "test_jwe", "test_verifier", "test_serve",
                                "test_cli", "test_conformance_capture", "test_status", "test_mdoc",
                                "test_mdoc_status", "test_annex_c", "test_age_page"],
    "lab/strategy/007": ["test_gate"],
    "lab/strategy/030": ["test_030"],
    "lab/federation/two-authorities": ["test_two_authorities"],
    "lab/card/without-a-phone": ["test_without_a_phone"],
    "lab/interop/eudi-dev/capture": ["test_capture"],
    "lab/interop/eudi-dev": ["test_walk"],
    "lab/interop/negative-vectors": ["test_vectors"],
    "lab/interop/same-answer-vectors": ["test_vectors"],
    # Needs node and npm; packs and installs offline into a temporary project.
    "packages/polaris-negative-vectors": ["test_package"],
    "lab/interop/swiyu": ["test_swiyu"],
    "lab/interop/status-list/revoked": ["test_fixture"],
    "lab/interop/fixtures/ed25519-holder": ["test_fixture"],
    "lab/interop": ["test_exit_trap", "test_cryptography_pin", "test_walk_containers"],
    "lab/interop/oid4vcgo": ["test_wallet_inputs"],
    "lab/interop/yivi": ["test_public_capture"],
    "lab/interop/waltid": ["test_setup_rerun"],
    # Needs requirements.txt there; without it the suite skips here and CI, which installs it, runs it.
    "packages/polaris-oid4vp/examples/yivi-checkin": ["test_checkin"],
    "lab/interop/mdoc/witness-eudi": ["test_witness_eudi"],
    "lab/interop/mdoc/witness-oid4vcgo": ["test_check", "test_agree"],
    "lab/interop/mdoc": ["test_verify_mdoc", "test_capture_shim"],
    # Needs liboqs at OQS_INSTALL_PATH (an absolute path) and cryptography with ML-DSA-65.
    "lab/interop/multipaz/probe": ["test_verify_probe"],
    # pytest, not unittest, and the card suite is a directory discovery. Named so the
    # coverage check can see them; run them with the commands CI uses.
    "polaris_zk/witness2": ["test_witness2"],
    ".": ["polaris_sim.test_sim", "polaris_web/test_e2e_atlas.py",
          "discover:polaris_card"],
}
#: How each UNSHARDED_SUITES group is RUN, and by whom. The list above says what CI runs; this
#: says what runs it locally, because naming a suite is not running it.
#:
#: 2026-09-18: rp_api.py was split out of app.py and two files outside test_app.py reached into
#: the app module for names that had moved. The local gate reported READY and CI went red. That
#: is the same gap closed for the standalone packages on 2026-09-17, one level up: the packages
#: were named and not run, and now the DB-requiring groups were named and not run.
#: check_local_gate_covers_ci compares UNSHARDED_SUITES against the workflow, so it holds the
#: NAMING honest and could not see this.
#:
#: "preflight" means polaris-preflight.sh already runs it (no database, no network, no ML-DSA),
#: so `run` does not repeat it. Everything else runs here, against a loaded database, with the
#: command CI uses.
UNSHARDED_RUNNERS = {
    "polaris_web":              ("unittest", None),
    "polaris_cli":              ("unittest", None),
    "scripts":                  ("unittest", {"test_verify_p9": "preflight",
                                              "test_verify_refusals": "preflight",
                                              "test_conformance_runner": "preflight"}),
    "sdk/python":               ("preflight", None),
    "packages/polaris-oid4vp":  ("preflight", None),
    "lab/strategy/007":         ("unittest", None),
    "lab/strategy/030":         ("unittest", None),
    "lab/federation/two-authorities": ("unittest", None),
    "lab/card/without-a-phone": ("unittest", None),
    "lab/interop/eudi-dev/capture": ("unittest", None),
    "lab/interop/eudi-dev":     ("unittest", None),
    "lab/interop/negative-vectors": ("unittest", None),
    "lab/interop/same-answer-vectors": ("unittest", None),
    "packages/polaris-negative-vectors": ("unittest", None),
    "lab/interop/swiyu":        ("unittest", None),
    "lab/interop/status-list/revoked": ("unittest", None),
    "lab/interop/fixtures/ed25519-holder": ("unittest", None),
    "lab/interop":              ("unittest", None),
    "lab/interop/oid4vcgo":     ("unittest", None),
    "lab/interop/yivi":         ("unittest", None),
    "lab/interop/waltid":       ("unittest", None),
    "packages/polaris-oid4vp/examples/yivi-checkin": ("unittest", None),
    "lab/interop/mdoc/witness-eudi": ("unittest", None),
    "lab/interop/mdoc/witness-oid4vcgo": ("unittest", None),
    "lab/interop/mdoc":         ("unittest", None),
    "lab/interop/multipaz/probe": ("unittest", None),
    "polaris_zk/witness2":      ("pytest-file", None),
    ".":                        ("mixed", None),
}


#: 2026-09-25. test_e2e_atlas drives whatever answers on POLARIS_E2E_PORT (2222 by default). On a
#: machine with an old Polaris container bound there, the gate tested that container, reported
#: seven failures on every run, and they had to be explained away each time, which is how a real
#: failure gets missed. The gate starts the CURRENT application on its own port, against the
#: gate's own database, for that one suite.
E2E_GATE_PORT = 2298


def _start_e2e_server(py, env, db):
    import urllib.request
    subprocess.run(["psql", "-q", "-h", env.get("POLARIS_DB_HOST", "localhost"),
                    "-U", env.get("POLARIS_DB_USER", "postgres"), "-d", db, "-c",
                    "UPDATE AppUser SET locked_until = NULL, failed_login_count = 0"],
                   env=env, capture_output=True)
    server_env = dict(env, POLARIS_PORT=str(E2E_GATE_PORT),
                      POLARIS_SECRET_KEY=env.get("POLARIS_SECRET_KEY") or "gate-e2e-not-a-real-key-000000")
    server = subprocess.Popen([py, "app.py"], cwd=os.path.join(ROOT, "polaris_web"), env=server_env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/login" % E2E_GATE_PORT, timeout=2).read()
            break
        except Exception:
            time.sleep(1)
    return dict(env, POLARIS_E2E_PORT=str(E2E_GATE_PORT)), server


def run_unsharded(py, base_env, db, out):
    """Run the CI suites `run` does not shard, against one already-loaded database.

    Returns (groups_run, tests_run, failures) where failures is a list of (label, tail)."""
    state = "/tmp/polaris-state-unsharded"
    os.makedirs(state, exist_ok=True)
    env = dict(base_env, POLARIS_DB_NAME=db, POLARIS_STATE_DIR=state, POLARIS_PORT="2299")
    groups, ran, failures, skipped = 0, 0, [], 0
    for group in sorted(UNSHARDED_SUITES):
        kind, per_suite = UNSHARDED_RUNNERS.get(group, ("unittest", None))
        if kind == "preflight":
            continue
        suites = [x for x in UNSHARDED_SUITES[group]
                  if not (per_suite or {}).get(x)]
        if not suites:
            continue
        cwd = ROOT if group == "." else os.path.join(ROOT, group)
        cmds = []
        if kind == "unittest":
            cmds.append(([py, "-m", "unittest"] + suites, cwd, group))
        elif kind == "pytest-file":
            cmds.append(([py, "-m", "pytest", "-q"] + ["%s.py" % x for x in suites], cwd, group))
        else:   # mixed: the "." group carries three different forms
            mods = [x for x in suites if not x.endswith(".py") and not x.startswith("discover:")]
            files = [x for x in suites if x.endswith(".py")]
            disc = [x.split(":", 1)[1] for x in suites if x.startswith("discover:")]
            if mods:
                cmds.append(([py, "-m", "unittest"] + mods, ROOT, "unittest " + " ".join(mods)))
            if files:
                cmds.append(([py, "-m", "pytest", "-q"] + files, ROOT, "pytest " + " ".join(files)))
            for d in disc:
                cmds.append(([py, "-m", "unittest", "discover", "-s", d, "-t", ".", "-p", "test_*.py"],
                             ROOT, "discover " + d))
        for cmd, wd, label in cmds:
            groups += 1
            run_env, server = env, None
            if any(str(c).endswith("test_e2e_atlas.py") for c in cmd):
                run_env, server = _start_e2e_server(py, env, db)
            try:
                pr = subprocess.run(cmd, cwd=wd, env=run_env, capture_output=True, text=True)
            finally:
                if server is not None:
                    server.terminate()
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
            text = _plain((pr.stdout or "") + (pr.stderr or ""))
            m = re.search(r"Ran (\d+) tests?", text) or re.search(r"(\d+) passed", text)
            n = int(m.group(1)) if m else 0
            ran += n
            # Both spellings: unittest prints `OK (skipped=18)`, pytest prints `3 skipped`.
            sk = (sum(int(x) for x in re.findall(r"skipped=(\d+)", text))
                  + sum(int(x) for x in re.findall(r"(\d+) skipped", text)))
            skipped += sk
            ok = pr.returncode == 0
            print("  %-34s %s %d tests%s" % (label[:34], "ok  " if ok else "FAIL", n,
                                             (", %d skipped" % sk) if sk else ""), file=out)
            if not ok:
                failures.append((label, text[-2500:]))
    return groups, ran, failures, skipped


# A class that spawns processes, binds a port or runs gunicorn cannot share a machine slot with
# another such class; they run one after another in the serial shard.
SERIAL_MARKERS = ("subprocess", "gunicorn", "socket", "multiprocessing")
DB_PREFIX = "polaris_test_s"
REDIS_BASE_PORT = 6400

#: One run at a time per server. Every run drops and reloads the same shard databases by name, so a
#: second run beside the first (a gate beside a coverage run, or two sessions' gates) dropped the
#: first one's databases mid-suite. Measured 2026-09-30: a coverage run's real-signer stage failed
#: 79 tests on "database polaris_test_s0 does not exist", and the gate beside it died mid-migration
#: on "tuple concurrently updated". A session-level advisory lock, held by one psql session for the
#: whole run, makes the second run refuse before it touches a database, and the lock goes with the
#: session however the run ends.
RUN_LOCK = int.from_bytes(hashlib.sha256(("polaris-ship run " + DB_PREFIX).encode()).digest()[:8],
                          "big", signed=True)


#: What the ZK prover is built from: a binary older than the last change to any of these reaching
#: this branch was built from an earlier circuit.
ZK_SOURCES = ("polaris_zk/src", "polaris_zk/Cargo.toml", "polaris_zk/Cargo.lock", "polaris_zk/rust-toolchain.toml")


def zk_source_tree(root=ROOT):
    """The git tree of ZK_SOURCES as they stand in the working copy, uncommitted changes included:
    what polaris_zk/build.rs stamps into the binary. None when git cannot read them."""
    import tempfile
    zk = os.path.join(root, "polaris_zk")
    with tempfile.TemporaryDirectory() as d:
        # A scratch index, and none of a hook's GIT_* (they name another repository's index).
        genv = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        genv["GIT_INDEX_FILE"] = os.path.join(d, "index")

        def git(*args):
            r = subprocess.run(["git", *args], cwd=zk, env=genv, capture_output=True, text=True)
            return r.stdout.strip() if r.returncode == 0 else None
        if git("read-tree", "--empty") is None:
            return None
        present = [p[len("polaris_zk/"):] for p in ZK_SOURCES if os.path.exists(os.path.join(root, p))]
        if not present or git("add", "-A", "--", *present) is None:
            return None
        tree = git("write-tree", "--prefix=polaris_zk/")
        return tree if tree and re.fullmatch(r"[0-9a-f]{40}", tree) else None


def zk_prover_stale(root=ROOT, env=None):
    """Why the ZK prover ZKSnarkTests would run cannot be trusted, or None.

    2026-10-10: a worktree's polaris_zk/target linked to the main checkout's ran a binary built on
    09-23, before the 10-06 change to Plonky2's zero-knowledge configuration, so the tests checked
    the old circuit. A missing binary is not a reason here: the tests skip, and the verdict counts
    the tests that did not run. A source history that cannot be read is one: nothing then says the
    binary is current."""
    env = os.environ if env is None else env
    binary = env.get("POLARIS_ZK_BINARY") or os.path.join(root, "polaris_zk", "target", "release", "polaris-zk")
    if not os.path.isfile(binary):
        return None
    # Exact first: a binary that reports the source tree it was built from (polaris_zk/build.rs) is
    # current when that tree is the working copy's, and stale when it is not, whatever the file times.
    try:
        r = subprocess.run([binary, "source-tree"], stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=30)
        stamp = r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        stamp = ""
    if re.fullmatch(r"[0-9a-f]{40}", stamp):
        tree = zk_source_tree(root)
        if tree is None:
            return ("the source tree of %s could not be read, so nothing says %s is current"
                    % (", ".join(ZK_SOURCES), binary))
        if stamp == tree:
            return None
        return ("%s was built from source tree %s and the working copy's is %s: ZKSnarkTests would check "
                "the old circuit. Build it: cd polaris_zk && cargo build --release" % (binary, stamp[:12], tree[:12]))
    # A binary from before the stamp, or one built outside git: by file times.
    # --first-parent: a change made on a side branch reaches this one when it is merged, and a binary
    # built in between is still the earlier circuit (the 10-06 change reached main on 10-07).
    r = subprocess.run(["git", "-C", root, "log", "-1", "--first-parent", "--format=%ct %h", "--", *ZK_SOURCES],
                       capture_output=True, text=True)
    fields = r.stdout.split()
    if r.returncode != 0 or len(fields) != 2 or not fields[0].isdigit():
        return ("the history of %s could not be read, so nothing says %s is current"
                % (", ".join(ZK_SOURCES), binary))
    changed, commit = int(fields[0]), fields[1]
    built = os.stat(binary).st_mtime
    # Uncommitted changes to the sources count from when each file was last written.
    st = subprocess.run(["git", "-C", root, "status", "--porcelain", "--", *ZK_SOURCES],
                        capture_output=True, text=True)
    if st.returncode != 0:
        return "the working tree's state of %s could not be read" % ", ".join(ZK_SOURCES)
    for line in st.stdout.splitlines():
        path = os.path.join(root, line[3:].split(" -> ")[-1])
        if os.path.exists(path) and os.stat(path).st_mtime > built:
            return ("%s was built before an uncommitted change to %s: ZKSnarkTests would check the old "
                    "circuit. Build it: cd polaris_zk && cargo build --release" % (binary, line[3:]))
    if built >= changed:
        return None
    return ("%s was built %s, before %s changed the prover's source (%s): ZKSnarkTests would check the "
            "old circuit. Build it: cd polaris_zk && cargo build --release (in a worktree, with "
            "CARGO_TARGET_DIR set to a scratch directory, and polaris_zk/target linked to it); if cargo "
            "reports nothing to build, the binary was built from this source already: touch it"
            % (binary, time.strftime("%Y-%m-%d %H:%M", time.gmtime(built)), commit,
               time.strftime("%Y-%m-%d %H:%M", time.gmtime(changed))))


def hold_run_lock(env, key=RUN_LOCK):
    """(session, None) with the run lock held by `session`, or (None, why) when it cannot be
    taken: another run holds it, or the server gave no answer."""
    session = subprocess.Popen(
        ["psql", "-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1",
         "-h", env.get("POLARIS_DB_HOST", "localhost"), "-d", "postgres"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=dict(env, PGCONNECT_TIMEOUT="10"), text=True)
    try:
        session.stdin.write("SELECT pg_try_advisory_lock(%d);\n" % key)
        session.stdin.flush()
        answer = session.stdout.readline().strip()
    except OSError:  # psql exited before it read the question: it could not connect
        answer = ""
    if answer == "t":
        return session, None
    said = release_run_lock(session)
    if answer == "f":
        return None, "another polaris-ship run holds the shard databases (%s*) on this server" % DB_PREFIX
    return None, "the run lock could not be taken: %s" % (said or "psql gave no answer")


def release_run_lock(session):
    """End the session that holds the lock, which releases it; returns what psql said on stderr.
    communicate() closes psql's stdin, which ends the session, and reaps it."""
    if session is None or session.returncode is not None:
        return ""
    _out, err = session.communicate(timeout=30)
    return (err or "").strip()


def _python():
    py = os.environ.get("POLARIS_TEST_PYTHON") or sys.executable
    r = subprocess.run([py, "-c", "import flask, psycopg2"], capture_output=True)
    if r.returncode != 0:
        raise SystemExit("run: %s lacks flask + psycopg2; set POLARIS_TEST_PYTHON to a venv that has them" % py)
    return py


def list_units(py, modules, env):
    """[(module, class, n_tests)] for every class the unittest loader finds with at least one test."""
    code = (
        "import json, sys, unittest\n"
        "out = []\n"
        "dest = sys.argv[1]\n"
        "for name in sys.argv[2:]:\n"
        "    mod = __import__(name)\n"
        "    counts = {}\n"
        "    def walk(s):\n"
        "        for t in s:\n"
        "            if isinstance(t, unittest.TestSuite): walk(t)\n"
        "            else: counts[type(t).__name__] = counts.get(type(t).__name__, 0) + 1\n"
        "    walk(unittest.defaultTestLoader.loadTestsFromModule(mod))\n"
        "    out += [(name, c, n) for c, n in sorted(counts.items())]\n"
        "json.dump(out, open(dest, 'w'))\n"
    )
    dest = "/tmp/polaris-ship-units-%d.json" % os.getpid()
    r = subprocess.run([py, "-c", code, dest] + modules, cwd=WEB, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("run: could not load the test modules:\n" + r.stderr[-2000:])
    with open(dest) as fh:
        units = [tuple(u) for u in json.load(fh)]
    os.unlink(dest)
    return units


def serial_classes(modules):
    """The classes whose body carries a SERIAL_MARKER."""
    out = set()
    for m in modules:
        path = os.path.join(WEB, m + ".py")
        if not os.path.isfile(path):
            continue
        src = open(path, encoding="utf-8", errors="replace").read()
        classes = [(x.group(1), x.start()) for x in re.finditer(r"^class (\w+)", src, flags=re.M)]
        for i, (name, start) in enumerate(classes):
            end = classes[i + 1][1] if i + 1 < len(classes) else len(src)
            if any(k in src[start:end] for k in SERIAL_MARKERS):
                out.add((m, name))
    return out


def distribute(units, n_shards, serial):
    """Shard 0 takes the serial classes; the rest go to the least-loaded shard, heaviest first."""
    shards = [[] for _ in range(n_shards)]
    load = [0] * n_shards
    for m, c, n in units:
        if (m, c) in serial:
            shards[0].append((m, c, n))
            load[0] += n
    for m, c, n in sorted((u for u in units if (u[0], u[1]) not in serial), key=lambda u: -u[2]):
        i = min(range(n_shards), key=lambda k: load[k])
        shards[i].append((m, c, n))
        load[i] += n
    return shards


def parse_part(text):
    """`I/N` as (I, N), 1-based, or None when it is not that."""
    m = re.fullmatch(r"\s*(\d+)\s*/\s*(\d+)\s*", text or "")
    if not m:
        return None
    i, n = int(m.group(1)), int(m.group(2))
    return (i, n) if n >= 1 and 1 <= i <= n else None


def machine_part(units, part, serial):
    """The test classes machine I of N runs (2026-10-15, CI's coverage shards): distribute()'s
    deal over N machines instead of N processes, so the N parts are disjoint, cover every unit,
    are balanced by test count, and put every serial class on machine 1. Each machine lists the
    same units from the same tree, so the N machines agree on the deal without talking."""
    i, n = part
    return distribute(units, n, serial)[i - 1]


def _psql(db, args, env):
    return subprocess.run(["psql", "-v", "ON_ERROR_STOP=1", "-q", "-h", env.get("POLARIS_DB_HOST", "localhost"), "-d", db] + args,
                          cwd=SQL, env=env, capture_output=True, text=True)


def make_db(db, env):
    """A fresh database loaded the way CI loads polaris_test: 00_load_all.sql, then the up migrations in order."""
    subprocess.run(["dropdb", "--if-exists", "-h", env.get("POLARIS_DB_HOST", "localhost"), db], env=env, capture_output=True)
    r = subprocess.run(["createdb", "-h", env.get("POLARIS_DB_HOST", "localhost"), db], env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("run: createdb %s failed: %s" % (db, r.stderr.strip()))
    r = _psql(db, ["-f", "00_load_all.sql"], env)
    if r.returncode != 0:
        raise SystemExit("run: loading the schema into %s failed:\n%s" % (db, r.stderr[-1500:]))
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    from polaris_sql_self_tests import sql_self_tests
    passed, said = sql_self_tests(r.stdout + r.stderr)
    if not passed:
        raise SystemExit("run: the SQL self-tests failed on %s: %s" % (db, said))
    for f in sorted(glob.glob(os.path.join(SQL, "migrations", "*.up.sql"))):
        r = _psql(db, ["-f", f], env)
        if r.returncode != 0:
            raise SystemExit("run: migration %s failed on %s:\n%s" % (os.path.basename(f), db, r.stderr[-1500:]))


def run_schema_drift(py, env, db, out):
    """The schema drift drill against `db`: every INSERT column list and UPDATE target in the
    tree must resolve against the live catalog. Sub-second, run by CI on every push, and it
    reads every file for SQL, so a statement in any path can fail it. True when it passes."""
    sd = subprocess.run([py, os.path.join(ROOT, "scripts", "polaris-schema-drift-drill.py")],
                        cwd=ROOT, env=dict(env, POLARIS_DB_NAME=db), capture_output=True, text=True)
    if sd.returncode == 0:
        print("run: schema drift: PASS", file=out)
        return True
    print("run: schema drift: FAILED", file=out)
    for x in _plain((sd.stdout or "") + (sd.stderr or "")).splitlines()[-12:]:
        print("    " + x, file=out)
    return False


def drop_db(db, env):
    subprocess.run(["dropdb", "--if-exists", "-h", env.get("POLARIS_DB_HOST", "localhost"), db], env=env, capture_output=True)


def start_redis(port):
    if not shutil.which("redis-server"):
        return None
    pidfile = "/tmp/polaris-ship-redis-%d.pid" % port
    subprocess.run(["redis-server", "--daemonize", "yes", "--port", str(port), "--dir", "/tmp", "--pidfile", pidfile, "--save", ""], capture_output=True)
    for _ in range(20):
        if subprocess.run(["redis-cli", "-p", str(port), "PING"], capture_output=True, text=True).stdout.strip() == "PONG":
            return port
        time.sleep(0.1)
    return None


def stop_redis(port):
    if port:
        subprocess.run(["redis-cli", "-p", str(port), "SHUTDOWN", "NOSAVE"], capture_output=True)


_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _plain(text):
    return _ANSI.sub("", text)


#: A class unittest skipped whole: its setUpClass raised SkipTest, so none of its tests ran and
#: none is counted in "Ran N tests". Only the verbose log names it.
_CLASS_SKIP = re.compile(r"^setUpClass \((?:[\w.]+\.)?(\w+)\) \.\.\. skipped '(.*)'$", re.M)


def class_skips(log):
    """[(class, reason)] for every class a unittest log skipped whole in setUpClass."""
    return _CLASS_SKIP.findall(_plain(log))


def _failure_blocks(log):
    """The FAIL/ERROR blocks of a unittest log, each running to the next separator.

    unittest prints the header, the test's docstring if it has one, a DASHED line, then the
    traceback. That first dashed line belongs inside the block. Until 2026-09-24 the block
    ended there whenever a docstring had made it longer than one line, so a CI failure in a
    documented test showed its name and docstring and dropped the assertion saying what went
    wrong. A block now ends at the next `=====`, or at a second dashed line (the one before
    the `Ran N tests` summary)."""
    blocks, cur, dashes = [], None, 0
    for line in _plain(log).splitlines():
        if re.match(r"^(FAIL|ERROR): ", line):
            cur, dashes = [line], 0
            blocks.append(cur)
        elif cur is not None:
            if line.startswith("====="):
                cur = None
                continue
            if line.startswith("-----"):
                dashes += 1
                if dashes > 1:
                    cur = None
                continue
            cur.append(line)
    return ["\n".join(b).rstrip() for b in blocks]


def run(argv, out=None):
    out = out or sys.stdout
    n_shards = max(1, min(int(_opt(argv, "--shards", os.cpu_count() or 4)), 16))
    modules = _opts(argv, "--module") or DEFAULT_MODULES
    keep = "--keep" in argv
    part = None
    if "--part" in argv:
        part = parse_part(_opt(argv, "--part", ""))
        if part is None:
            print("run: --part takes I/N with 1 <= I <= N, as in 2/3", file=out)
            return 2
        # A part runs a share of the sharded classes. The unsharded suites are not divided, so
        # with them each of the N machines would run all of them again.
        if "--no-unsharded" not in argv:
            print("run: --part needs --no-unsharded; the unsharded suites are not divided between "
                  "machines", file=out)
            return 2
    py = _python()
    owner = os.environ.get("POLARIS_DB_USER") or subprocess.run(["whoami"], capture_output=True, text=True).stdout.strip()
    base_env = dict(os.environ)
    base_env.update({"POLARIS_DB_HOST": os.environ.get("POLARIS_DB_HOST", "localhost"), "POLARIS_DB_USER": owner,
                     "POLARIS_DB_PASSWORD": os.environ.get("POLARIS_DB_PASSWORD", ""), "POLARIS_PQC_PROFILE": "placeholder",
                     "POLARIS_SECRET_KEY": "test-secret-%d" % int(time.time()), "POLARIS_TEST_RELOAD_VIA": "direct",
                     "POLARIS_TEST_RELOAD_USER": owner, "PGUSER": owner, "PYTHON_COLORS": "0", "NO_COLOR": "1"})
    if base_env["POLARIS_DB_PASSWORD"]:
        base_env["PGPASSWORD"] = base_env["POLARIS_DB_PASSWORD"]
    stale = zk_prover_stale(ROOT, base_env)
    if stale:
        print("run: refused: %s." % stale, file=out)
        return 2
    lock, why = hold_run_lock(base_env)
    if lock is None:
        print("run: refused: %s. Two runs drop each other's databases mid-suite; wait for it to "
              "finish." % why, file=out)
        return 75
    t0 = time.time()
    print("run: loading %d database(s) and listing the tests of %s" % (n_shards, ", ".join(modules)), file=out)
    dbs = ["%s%d" % (DB_PREFIX, i) for i in range(n_shards)]
    procs = []
    for db in dbs:  # the loads run in parallel; each is a few seconds
        procs.append((db, subprocess.Popen([py, __file__, "_make_db", db], env=base_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)))
    probe_env = dict(base_env, POLARIS_DB_NAME=dbs[0], POLARIS_STATE_DIR="/tmp/polaris-state-s0")
    redis_ports, logs, running = [], [], []
    try:
        for db, pr in procs:
            text = pr.communicate()[0]
            if pr.returncode != 0:
                raise SystemExit("run: %s: %s" % (db, text[-1500:]))
        units = list_units(py, modules, probe_env)
        serial = serial_classes(modules)
        if part:
            every = units
            units = machine_part(every, part, serial)
            print("run: part %d/%d: %d of %d classes, %d of %d tests"
                  % (part[0], part[1], len(units), len(every), sum(n for _, _, n in units),
                     sum(n for _, _, n in every)), file=out)
            if not units and len(every) >= part[0]:
                print("run: FAILED: part %d/%d received no class although there are %d, so the deal "
                      "has dropped work no machine will run" % (part[0], part[1], len(every)), file=out)
                return 1
        shards = distribute(units, n_shards, serial)
        total = sum(n for _, _, n in units)
        print("run: %d tests in %d classes across %d shards (serial shard: %d tests); databases loaded in %.0fs"
              % (total, len(units), n_shards, sum(n for _, _, n in shards[0]), time.time() - t0), file=out)
        for i, shard in enumerate(shards):
            if not shard:
                redis_ports.append(None)
                logs.append(None)
                running.append(None)
                continue
            port = start_redis(REDIS_BASE_PORT + i)
            redis_ports.append(port)
            state = "/tmp/polaris-state-s%d" % i
            os.makedirs(state, exist_ok=True)
            env = dict(base_env, POLARIS_DB_NAME=dbs[i], POLARIS_STATE_DIR=state, POLARIS_PORT=str(2222 + i),
                       POLARIS_TEST_REDIS_URL="redis://localhost:%d/0" % port if port else "")
            if not port:
                # No local redis-server, which is the normal case on a CI runner where Redis
                # is a SERVICE CONTAINER rather than a binary on PATH. Popping the variable
                # would silently run these shards without Redis, skipping the tests that need
                # it and dropping the coverage the floor gate measures. Instead, keep the
                # ambient server and give each shard its own logical database: one Redis, N
                # numbered keyspaces, which is the isolation the per-shard server was for.
                ambient = base_env.get("POLARIS_TEST_REDIS_URL", "")
                if ambient:
                    env["POLARIS_TEST_REDIS_URL"] = re.sub(r"/\d+$", "", ambient) + "/%d" % (i % 16)
                else:
                    env.pop("POLARIS_TEST_REDIS_URL", None)
            ids = ["%s.%s" % (m, c) for m, c, _ in shard]
            log = open("/tmp/polaris-ship-shard-%d.log" % i, "w")
            logs.append(log.name)
            # POLARIS_SHIP_COVERAGE: run each shard under `coverage run -p`, so the same
            # sharding that makes these suites fast can also produce the measurement CI
            # gates on. `-p` writes a distinct data file per process, which is exactly what
            # it is for, and `coverage combine` merges them; verified 2026-09-18 by running
            # two modules serially and then as two concurrent processes and getting the
            # identical total (6433 statements, 6274 missed, both ways).
            #
            # Off by default: a local `run` is for speed and should not litter .coverage.*
            # files or pay the instrumentation cost.
            # -v: a class skipped whole in setUpClass is named, with its reason, only in the
            # verbose log. Without it a shard just reports fewer tests than it was given.
            cmd = [py, "-m", "unittest", "-v"] + ids
            if os.environ.get("POLARIS_SHIP_COVERAGE") == "1":
                src = ",".join(os.path.join(ROOT, d) for d in
                               ("polaris_web", "polaris_cli", "polaris_checks", "polaris_sim"))
                cmd = [py, "-m", "coverage", "run", "-p", "--source=" + src,
                       "-m", "unittest", "-v"] + ids
                env = dict(env, COVERAGE_RCFILE=os.path.join(ROOT, ".coveragerc"),
                           COVERAGE_FILE=os.path.join(ROOT, ".coverage"))
            running.append(subprocess.Popen(cmd, cwd=WEB, env=env, stdout=log, stderr=subprocess.STDOUT, text=True))
            log.close()
        t1 = time.time()
        results, failed = [], False
        for i, pr in enumerate(running):
            if pr is None:
                continue
            pr.wait()
            text = _plain(open(logs[i], encoding="utf-8", errors="replace").read())
            m = re.search(r"Ran (\d+) tests? in ([\d.]+)s", text)
            ok = bool(re.search(r"^OK( \(.*\))?$", text, flags=re.M)) and pr.returncode == 0
            # SKIPS ARE PART OF THE VERDICT. "PASS: 912 of 912 tests ran" said nothing about
            # how many of those never executed, and on 2026-09-19 that was 46 of them: the
            # real-ML-DSA paths skip without liboqs, which the contributor guide calls optional. A green
            # line covering less than it claims is the thing this repository refuses
            # everywhere else, and it was invisible here until an optional dependency was
            # installed and the number moved.
            sk = sum(int(x) for x in re.findall(r"skipped=(\d+)", text))
            results.append((i, int(m.group(1)) if m else 0, float(m.group(2)) if m else 0.0,
                            ok, text, sk))
            failed = failed or not ok
        wall = time.time() - t1
        ran = sum(r[1] for r in results)
        skipped = sum(r[5] for r in results)
        test_time = sum(r[2] for r in results)
        for i, n, secs, ok, _, _sk in results:
            print("  shard %d: %s %d tests in %.0fs%s" % (i, "ok  " if ok else "FAIL", n, secs, " (serial)" if i == 0 else ""), file=out)
        print("run: %s: %d of %d tests ran%s, %.0fs wall for %.0fs of test time (%.1fx)"
              % ("FAILED" if failed or ran != total else "PASS", ran, total,
                 (", %d SKIPPED" % skipped) if skipped else "",
                 wall, test_time, (test_time / wall) if wall else 0), file=out)
        if ran != total:
            # A shard that runs fewer tests than it was given fails the verdict; say which class
            # went missing and why, or the number points nowhere. On 2026-09-30 it was the 48
            # tests of ZKSnarkTests, skipped because the prover binary was not built here.
            sizes = {c: n for _m, c, n in units}
            for _i, _n, _secs, _ok, text, _sk in results:
                for cls, why in class_skips(text):
                    print("    %s: %d tests did not run: its setUpClass skipped (%s)"
                          % (cls, sizes.get(cls, 0), why), file=out)
        for i, _, _, ok, text, _sk in results:
            if not ok:
                blocks = _failure_blocks(text)
                for b in blocks[:6]:
                    lines = b.splitlines()
                    # Head AND tail: the assertion that says what went wrong is the LAST line
                    # of a traceback, which a head-only cut drops on a deep stack.
                    if len(lines) > 30:
                        lines = lines[:4] + ["..."] + lines[-25:]
                    print("\n" + "\n".join("    " + x for x in lines), file=out)
                if not blocks:
                    print("\n    shard %d ended without a unittest summary; its log: /tmp/polaris-ship-shard-%d.log\n%s" % (i, i, text[-1200:]), file=out)
                print("    full log: /tmp/polaris-ship-shard-%d.log" % i, file=out)

        # The suites CI runs that this command does not shard. Skipped with --no-unsharded,
        # which is for a fast inner loop, never for a gate: on 2026-09-18 a commit whose local
        # gate said READY went red in CI on a file none of the sharded modules imports. The one
        # other caller is polaris-coverage.sh, which runs the unsharded suites itself and whose
        # CI job sits beside the steps that run the rest.
        if "--no-unsharded" not in argv:
            print("run: the unsharded suites CI also runs, against %s" % dbs[0], file=out)
            u_groups, u_ran, u_failures, u_skipped = run_unsharded(py, base_env, dbs[0], out)
            print("run: unsharded: %s: %d tests across %d command(s)%s"
                  % ("FAILED" if u_failures else "PASS", u_ran, u_groups,
                     (", %d SKIPPED" % u_skipped) if u_skipped else ""), file=out)
            for label, text in u_failures:
                print("\n    %s:\n%s" % (label, "\n".join("    " + x for x in text.splitlines()[-30:])), file=out)
                failed = True
            if not run_schema_drift(py, base_env, dbs[0], out):
                failed = True
            # 2026-09-25: CI's application-role suite, locally. The suites above connect as the
            # owner; this re-runs the web and CLI suites with the application and the CLI as
            # polaris_app, which is where a route needing more than that role fails. Found two
            # such failures the first time it ran; CI ran it before anything local did.
            ar_env = dict(base_env, POLARIS_DB_NAME=dbs[0])
            ar = subprocess.run([py, os.path.join(ROOT, "scripts", "polaris-app-role-suite.py")],
                                cwd=ROOT, env=ar_env, capture_output=True, text=True)
            summary = [x for x in _plain(ar.stdout or "").splitlines()
                       if x.startswith(("app-role suite:", "OK:", "  FAIL", "       "))]
            if ar.returncode == 3:
                print("run: app-role suite: SKIPPED (polaris_app cannot connect)", file=out)
            elif ar.returncode != 0:
                print("run: app-role suite: FAILED", file=out)
                for x in summary:
                    print("    " + x, file=out)
                failed = True
            else:
                print("run: app-role suite: PASS (%s)" % "; ".join(
                    x.split(": ", 1)[1] for x in summary if x.startswith("app-role suite:")), file=out)
            # 2026-09-25: the same module under real ML-DSA-65. Everything above signs with the
            # development placeholder; the first real run found five tests asserting the
            # placeholder's bytes. Skipped (and said so) where liboqs is not installed. CI runs this
            # gate inside the main job, which has no liboqs; there the suite belongs to the pqc-real
            # job, where the script fails closed. So CI is unset for this one call: without liboqs
            # the gate reports SKIPPED rather than failing a job that was never meant to run it.
            rs_env = {k: v for k, v in ar_env.items() if k != "CI"}
            rs = subprocess.run([py, os.path.join(ROOT, "scripts", "polaris-real-signer-suite.py")],
                                cwd=ROOT, env=rs_env, capture_output=True, text=True)
            summary = [x for x in _plain(rs.stdout or "").splitlines()
                       if x.startswith(("real-signer suite:", "OK:", "  FAIL", "       "))]
            if rs.returncode == 3:
                print("run: real-signer suite: SKIPPED (liboqs is not importable here)", file=out)
            elif rs.returncode != 0:
                print("run: real-signer suite: FAILED", file=out)
                for x in summary:
                    print("    " + x, file=out)
                failed = True
            else:
                print("run: real-signer suite: PASS (%s)" % "; ".join(
                    x.split(": ", 1)[1] for x in summary if x.startswith("real-signer suite:")), file=out)
        return 1 if (failed or ran != total) else 0
    finally:
        for port in redis_ports:
            stop_redis(port)
        if not keep:
            for db in dbs:
                drop_db(db, base_env)
        release_run_lock(lock)  # after the drops, so the next run never loads beside them


def _opt(argv, name, default):
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else default


def _opts(argv, name):
    return [argv[i + 1] for i, a in enumerate(argv) if a == name and i + 1 < len(argv)]


# --------------------------------------------------------------------------------------
# triage: a red CI run. Needs the GitHub CLI, authenticated; never runs in CI.
# --------------------------------------------------------------------------------------

FLAKE_SIGNATURES = [
    ("apt-index", r"Hash Sum mismatch|Some index files failed to download|E: Failed to fetch",
     "the runner's apt index failed to download (mirror hash mismatch); rerun the failed jobs"),
    # 2026-09-16: this signature used to read `sum\.golang\.org|stream error|...`, and the bare
    # `stream error` matched EVERY container log in the tree. Not because the flake was common:
    # because `polaris_web/Dockerfile.caddy`'s retry loop echoes the words "a module fetch or a
    # checksum-database stream error" in the message it prints when an attempt fails, BuildKit
    # prints a RUN step's command text when the step starts, and the command text contains the
    # echo. So the string appeared whether or not xcaddy ever failed, and any genuinely broken
    # container job was answered "known flake, rerun the failed jobs". Run 35174791045 was a
    # hard pip dependency conflict and got exactly that verdict.
    #
    # The rule this cost: match what a failure PRINTS, never a word that also appears in the
    # command that would print it. The retry loop's two real outputs are matched here, plus the
    # proxy hosts when they appear on a line that also carries a transport error.
    #
    # Both real outputs need care for the same reason, and they need DIFFERENT care. The echo
    # carries `attempt $attempt failed`, so requiring a digit separates the printed line from
    # the command that prints it. The giving-up line has nothing to interpolate and reads
    # identically in both, so the only thing separating them is the `echo "` in front of it;
    # that is six fixed characters, which Python's lookbehind accepts.
    ("caddy-module-proxy",
     r"xcaddy build attempt \d+ failed|"
     r"(?<!echo \")xcaddy build failed 4 times; giving up|"
     r"(?:sum|proxy)\.golang\.org[^\n]*(?:stream error|unexpected EOF|i/o timeout|"
     r"connection reset|TLS handshake|no such host|50[023])|"
     r"xcaddy build.*(?:unexpected EOF|i/o timeout|connection reset)",
     "known network flake in the Caddy build (Go module proxy); rerun the failed jobs"),
    # v9.377: the Alpine analogue of the apt-index flake. An apk layer fails on the runner
    # while building clean locally with --no-cache. Added after one was investigated by hand:
    # the tool returning "investigate" for a signature somebody has already chased is the cost
    # this table exists to avoid.
    #
    # 2026-09-19: and it happened again, for the same root cause in a different image. The
    # pattern required `apk add ... pip3 install`, which is the POSTGRES image's layer; the
    # pgbouncer image runs `apk upgrade && apk add pgbouncer netcat-openbsd`, no pip, so an
    # identical package-index failure came back as "investigate" and cost another hand
    # investigation. The signature was scoped to the image somebody was looking at.
    #
    # Both failure markers are required, never the bare step text: BuildKit ECHOES a RUN step
    # when it starts, which is how the Caddy retry loop's own message made every container log
    # look like a Caddy flake until 2026-09-16. `failed to solve: process "..."` and `process
    # "..." did not complete successfully` are what a failure actually prints.
    ("alpine-apk-layer",
     r"(?:failed to solve: process \"/bin/sh -c apk"
     r"|process \"/bin/sh -c apk[^\"]*\" did not complete successfully)",
     "an Alpine apk layer failed on the runner (package index, or PyPI where the layer also "
     "pip installs). Confirm with a local `docker build --no-cache` of the image the log names "
     "-- polaris_web/Dockerfile.postgres and the pgbouncer target are the two that do this -- "
     "and rerun the failed jobs if it builds"),
    # v9.447: buildx resolving the `# syntax=docker/dockerfile:1` frontend from Docker Hub.
    # It fails BEFORE the Dockerfile is read, so the failure has nothing to do with what is
    # being built and the job's own output is a bare exit 1. Added after one was chased by
    # hand on a run where four pushes had twenty jobs competing: the same run's DR drill
    # passed on the three commits before it, and the commit that failed touched no image,
    # no compose file and no Dockerfile.
    #
    # Note the overlap with registry-removal below. That one is `pull access denied ...
    # repository does not exist`, a definite answer from a registry that is up. This one is
    # DeadlineExceeded or a timeout resolving metadata, which is the registry not answering.
    # Rerunning clears the second and never clears the first, so they must not be one rule.
    # v9.456: the concurrency tests measure one worker, then two, and assert the pair cost
    # less than one plus most of another sleep. A runner that stalls between the two
    # readings produces an elapsed ABOVE even the serialized estimate, which is a
    # measurement that cannot happen and therefore says nothing. The test names it now;
    # this classifies the build.
    ("concurrency-measurement-stall",
     r"the measurement is UNUSABLE, not a failure of parallelism",
     "a concurrency test's timing sample exceeded even its own serialized estimate, which "
     "two parallel workers cannot do; the runner stalled mid-measurement. Not a "
     "concurrency regression; rerun the failed jobs"),
    ("buildkit-frontend",
     r"failed to resolve source metadata for docker\.io/docker/dockerfile|"
     r"DeadlineExceeded.*failed to resolve source metadata|"
     r"failed to solve: DeadlineExceeded",
     "buildx could not resolve the dockerfile frontend from Docker Hub (DeadlineExceeded). "
     "The build failed before reading the Dockerfile, so this is the registry not answering "
     "rather than anything in the tree; rerun the failed jobs"),
    # 2026-09-19, run 35473066452, chased by hand because triage said "investigate". The HA
    # job died in `docker compose up -d` with `pg-router Error received unexpected HTTP
    # status: 502 Bad Gateway`, then reported no containers at all. The commit touched two
    # Markdown files under lab/strategy/ and nothing else; the commit AFTER it, carrying the
    # same content plus a package change, passed the same job. Three pushes were competing
    # for runners at the time, which is the same shape as the buildkit-frontend flake above.
    #
    # This is the registry answering with a 5xx while images are PULLED, where that one is
    # the registry not answering while metadata is RESOLVED. They are separate rules for the
    # reason recorded there: rerunning clears a registry that is briefly unwell, and never
    # clears a registry that has given a definite answer. A 4xx is deliberately NOT matched
    # here, because `pull access denied` and `repository does not exist` are definite and
    # belong to registry-removal.
    #
    # Anchored on `HTTP status: 5xx` rather than on `Error response from daemon`, which also
    # prefixes `No such container` and would have swallowed a genuinely dead service. The
    # string appears nowhere in the tree, so it cannot be matched out of a command's own text
    # the way `stream error` once was.
    ("registry-5xx",
     r"received unexpected HTTP status: 5\d\d",
     "the image registry returned a 5xx while pulling (502/503 from Docker Hub is the usual "
     "one), so the containers were never created and the job's later errors are all 'No such "
     "container'. Nothing in the tree is implicated; confirm the failing job names no "
     "container it built itself and rerun the failed jobs"),
    # 2026-10-09, runs 37988431584, 37988431625 and 37988697783: every image build on main
    # a3a93714 and on #306 failed resolving its FROM digests (caddy, postgres, alpine) with a
    # 4xx, and triage said "investigate". The status was 429 with Docker Hub's
    # `toomanyrequests` message: the unauthenticated pull rate limit, nothing in the tree.
    # Retries inside the same window failed the same way; the reruns an hour later passed.
    #
    # A 4xx, yet a flake: rerunning DOES clear it once the window passes, which is the test
    # this table applies. It stays apart from registry-removal, whose 4xx is a definite
    # answer that no rerun clears. Matched on the registry's own message, which appears in
    # no command in the tree, so a step's echoed text cannot match it. Both of its wordings
    # match: the unauthenticated limit, and an account's own ("as <user>"). Their remedies
    # differ, so the advice names both.
    ("dockerhub-rate-limit",
     r"toomanyrequests: You have reached your (?:unauthenticated )?pull rate limit",
     "Docker Hub refused a pull under its pull rate limit (429 toomanyrequests). Nothing in "
     "the tree is implicated, but a rerun inside the same window fails the same way: wait, "
     "then rerun the failed jobs. If it keeps recurring, raise the limit rather than "
     "rerunning: an 'unauthenticated' limit needs a docker login on the image-building jobs; "
     "an account's own limit ('as <user>') needs fewer pulls or a higher tier"),
    # 2026-11-13, run 43398751023: a procedure drill shard died before its first step. Its
    # postgres service container was never created: each of the runner's three pulls failed
    # fetching a layer from Docker Hub's blob CDN, `read: connection reset by peer`, and the
    # rerun passed unchanged. Triage said "investigate".
    #
    # Anchored on the fetch, never on the wrapper. `Docker pull failed with exit code 1` is what
    # GitHub prints for EVERY failed service pull, `pull access denied` and `repository does not
    # exist` included, and those are definite: a rule on the wrapper would tell a removed image
    # to rerun. The pattern needs the Get of a registry-v2 blob from production.cloudfront.
    # docker.com and a transport ending on the same line: a reset, an i/o timeout, a TLS
    # handshake timeout. An HTTP status is not one of them.
    #
    # On a log carrying both this and a removed image, registry-removal wins:
    # classify_failure_log tests UPSTREAM_SIGNATURES before FLAKE_SIGNATURES.
    ("dockerhub-blob-fetch",
     r'Get "https://production\.cloudfront\.docker\.com/registry-v2/[^"\n]*": [^\n]*'
     r"(?:connection reset by peer|i/o timeout|TLS handshake timeout)",
     "Docker Hub's blob CDN dropped a layer fetch while a service container's image was pulled "
     "(a connection reset or a timeout, not an HTTP status), so the service never started and "
     "the job's later errors are 'connection refused'. Nothing in the tree is implicated; rerun "
     "the failed jobs once. If the same pull fails on the rerun, do not rerun again: read the "
     "log for a registry answer such as 'pull access denied' and investigate"),
    # 2026-09-16: the rolling drill's preflight asks `docker compose config --services` for
    # `app-green` and refuses when it is absent. On run 35110741726 it was absent seconds
    # after the boot step of the same job had started both colours and printed them healthy,
    # the commit touched only docs/paper, README and NOTICE, the same command lists
    # `app-green` locally, and the rerun passed unchanged. So `docker compose config` returned
    # nothing once on the runner. The message is the drill's own, which is why it is safe to
    # match: a genuinely missing overlay would fail every run with it, and the advice says
    # what to confirm before calling it a flake.
    ("compose-config-empty",
     r"the blue-green overlay is not active \(set POLARIS_COMPOSE_EXTRA\)",
     "the rolling drill's preflight found no app-green service in `docker compose config "
     "--services`; confirm the same job's boot step listed app and app-green as healthy "
     "(then `docker compose config` returned nothing transiently on the runner) and rerun "
     "the failed jobs. If the boot step did not list app-green, the overlay really is "
     "missing and POLARIS_COMPOSE_EXTRA is the thing to check"),
    # 2026-09-20, run 35510591888: the Linux server install job died with exit 35 on a commit
    # that touched one drill script and nothing that job runs. The line underneath was
    # `curl: (35) OpenSSL SSL_connect: Connection reset by peer in connection to
    # download.docker.com:443`, inside the Rocky Linux package stage. A third-party CDN reset
    # a TLS connection mid-fetch; there is nothing in the tree to fix and the next run gets a
    # different socket.
    #
    # Matched on curl's own error PREFIX plus a transient message, never on the host. Scoping
    # this to download.docker.com would repeat the mistake the alpine-apk entry above records:
    # that signature was written for the one image somebody was looking at, and an identical
    # failure in a sibling image came back as "investigate" and cost a second hand
    # investigation. Every package stage in this tree fetches over curl from somewhere.
    #
    # The transient codes only. `curl: (22)` is an HTTP 4xx with --fail, which is a URL that
    # moved or a credential that expired: a real failure that reruns forever, and it does not
    # print any of these messages.
    # 2026-09-20, hours later, run 35516415530: it happened again and NOT in a package stage.
    # The formal-specs step fetches tla2tools from github.com, curl timed out after 135
    # seconds, the step exited 3 and printed `tla drill could not fetch tla2tools v1.7.4`.
    # A different host, a different step, a different curl code, and it classified, which is
    # the whole return on not writing `download.docker.com` into the pattern. The name is
    # about the failure and not about package stages for the same reason.
    ("transient-fetch-network",
     r"curl: \(\d+\) (?:OpenSSL SSL_connect|SSL connection timeout|Recv failure|"
     r"Send failure|Failed to connect|Could not resolve host|Empty reply from server|"
     r"Operation timed out|Connection timed out|Connection reset by peer)",
     "a fetch over the network failed transiently: a curl connect, reset or timeout "
     "rather than an HTTP status, from whatever a step downloads (a package mirror, a "
     "tool release). Rerun the failed jobs. If it repeats on the rerun, read the URL: a "
     "host that has genuinely moved fails the same way every time"),
]

#: Failures that are NOT flakes and that rerunning will never clear: something
#: upstream changed and the tree has to follow it. Kept separate from the table
#: above on purpose, because the advice is the opposite one. v9.416: MinIO
#: retired `minio/minio` from Docker Hub and the drill's pull started failing
#: with a message Docker also uses for a rate limit, so it reads exactly like a
#: flake. Rerunning it would have failed forever.
# 2026-09-30: a job GitHub could not give a runner never starts: it has no steps and no log,
# so `--log-failed` returns nothing for a run that has in fact finished, and triage used to say
# "UNKNOWN, no log to read yet" about it (run 36712294233, "Full prod compose boots"). The reason
# exists only in the job's check-run annotation, which triage reads (see _failed_job_reasons).
FLAKE_SIGNATURES.append(
    ("runner-not-acquired", r"was not started because it repeatedly failed to be acquired",
     "GitHub could not give the job a runner, so it never started and left no log; rerun the "
     "failed jobs"))
# 2026-11-20, job 136108679515 (the HA failover drill, PR #583, run 44682384966): GitHub lost the
# job's runner mid-run. The job had started, so it has steps; `--log-failed` printed nothing ("log
# not found" for the job, on stderr), and triage, which read annotations only for jobs with no
# steps, said UNKNOWN about the finished run. The rerun, on another runner, passed. GitHub's text
# adds that a job which starves or kills its runner causes the same error, so a job that loses its
# runner again is the job's fault, not a flake.
FLAKE_SIGNATURES.append(
    ("runner-lost", r"The hosted runner lost communication with the server",
     "GitHub lost the job's runner mid-run, so the job left no log; rerun the failed jobs (if "
     "the same job loses its runner again, it is starving or killing the runner: investigate)"))
# 2026-11-19, job 135639532621 (procedure drill shard 3 of 6, PR #596): the runner's apt-get
# update fetched packages.microsoft.com and no Ubuntu archive, so `apt-get install ... age` found
# no package and exited 100; the rerun, on another runner, passed. The match is the whole block:
# every index line of the update names packages.microsoft.com (the line before the first is not an
# index line), then Fetched, then Unable to locate package. A package missing on a runner whose
# update lists an Ubuntu archive is a real failure and does not match.
FLAKE_SIGNATURES.append(
    ("apt-no-ubuntu-sources",
     r"(?m)^(?![^\n]*\b(?:Get|Hit|Ign|Err):\d+ )[^\n]*\n"
     r"(?:[^\n]*\b(?:Get|Hit|Ign):\d+ https?://packages\.microsoft\.com/[^\n]*\n)+"
     r"[^\n]*\bFetched [^\n]*\n(?:[^\n]*\n){0,8}?[^\n]*E: Unable to locate package ",
     "the runner's apt-get update listed no Ubuntu archive (only packages.microsoft.com), so no "
     "Ubuntu package could be found; rerun the failed jobs"))
# 2026-11-19, run 44565122170 (the wallet canary's eudi-issuer job on PR #597): a fetch from
# raw.githubusercontent.com was answered 429 Too Many Requests, a limit on the runner's address;
# the rerun passed. Keyed on the host, which the lab fetch names in its message: a 429 from any
# other host, the verifier under test among them, is not this.
# 2026-12-02, runs 46782916451 (job 143125439829, 00:55Z) and 46802535269 (job 143192315007, 03:27Z), the
# wallet canary's EUDI OpenID4VP library lane both times: Gradle resolved the Kotlin plugin through the
# plugin portal's Maven mirror, which served the plugin's POM and then not the BOM that POM names ("Could
# not find org.jetbrains.kotlin:kotlin-gradle-plugins-bom:2.4.21", searched at plugins.gradle.org/m2 only).
# The same URL answered 200 within the hour and each run's attempt 2 passed. Keyed on that BOM with the
# portal as the one location searched: another artifact the portal lacks, or the BOM missing from a
# repository the build itself names, is not this.
FLAKE_SIGNATURES.append(
    ("gradle-portal-kotlin-bom",
     r"Could not find org\.jetbrains\.kotlin:kotlin-gradle-plugins-bom:[0-9][^\s]*\.\n"
     r"[^\n]*Searched in the following locations:\n"
     r"[^\n]*- https://plugins\.gradle\.org/m2/org/jetbrains/kotlin/kotlin-gradle-plugins-bom/[^\n]*\n"
     r"(?![^\n]*- https?://)",
     "the Gradle plugin portal's Maven mirror served the Kotlin plugin's POM but not the "
     "kotlin-gradle-plugins-bom it names, a lag of the mirror; rerun the failed jobs"))
FLAKE_SIGNATURES.append(
    ("github-raw-rate-limit",
     r"could not fetch https://raw\.githubusercontent\.com/\S+: HTTP Error 429",
     "raw.githubusercontent.com answered 429 Too Many Requests, a rate limit on the runner's "
     "address; rerun the failed jobs"))
# 2026-11-19, run 44569876571 (Pages on main at 4439a5eb): deploy-pages, which runs only after its
# job's upload-pages-artifact passed, found no github-pages artifact 1 s after the upload made it;
# a fresh dispatch, 44575082485, passed. A re-run of that run (attempt 2) failed at the same step
# for another reason: the run then held attempt 1's artifact and its own, and deploy-pages refuses
# two of one name. So the remedy for both is a fresh run, which the triage verdict prints.
FLAKE_SIGNATURES.append(
    ("pages-artifact-not-listed",
     r"Found 0 artifact\(s\)\n[^\n]*##\[error\]Fetching artifact metadata failed\.[^\n]*\n"
     r"[^\n]*##\[error\]Error: No artifacts named \"github-pages\" were found",
     "deploy-pages found no github-pages artifact just after its job's upload made one, so the "
     "artifact API had not listed it yet; start a fresh run, not a re-run, which would hold two"))
FLAKE_SIGNATURES.append(
    ("pages-artifact-twice",
     r"##\[error\]Error: Multiple artifacts named \"github-pages\" were unexpectedly found for "
     r"this workflow run",
     "a re-run of a Pages run keeps its first attempt's github-pages artifact beside its own, "
     "and deploy-pages refuses two of one name; start a fresh run"))

#: Known flakes whose remedy is a fresh run of the workflow, which triage prints in place of the
#: re-run of the failed jobs.
FRESH_RUN_FLAKES = frozenset({"pages-artifact-not-listed", "pages-artifact-twice"})

#: The Pages deploy job's last step, which fails unless exactly one attempt deployed. The attempts
#: run with continue-on-error, so a failed attempt concludes success and its lines are not in
#: --log-failed: on run 45674121986 (drill=all) that log held 19 lines, all of them this step's.
#: When the failed log holds this line, triage reads the run's whole log and judges the attempts.
PAGES_LAST_STEP = re.compile(r"[0-9]+ of the deploy attempts succeeded \(outcomes: ")
PAGES_ATTEMPT_STEP = re.compile(r"Deploy, attempt [0-9]+")


def classify_pages_attempts(text):
    """A Pages run's whole log (gh run view --log: job, step and line, tab-separated), judged by
    its deploy attempts. A known flake only when every attempt that ran failed on one and the same
    fresh-run signature. An attempt that deployed, an attempt that failed on anything else, or no
    attempt in the log at all leaves it unmatched."""
    attempts = {}
    for line in text.split("\n"):
        parts = line.split("\t", 2)
        if len(parts) == 3 and PAGES_ATTEMPT_STEP.fullmatch(parts[1]):
            attempts.setdefault(parts[1], []).append(line)
    names = set()
    for lines in attempts.values():
        body = "\n".join(lines)
        if "Reported success!" in body:
            return ("investigate", None, None)
        verdict, name, _ = classify_failure_log(body)
        if verdict != "flake" or name not in FRESH_RUN_FLAKES:
            return ("investigate", None, None)
        names.add(name)
    if len(names) != 1:
        return ("investigate", None, None)
    (name,) = names
    return next(("flake", n, advice) for n, _, advice in FLAKE_SIGNATURES if n == name)


UPSTREAM_SIGNATURES = [
    ("registry-removal",
     r"pull access denied for \S+, repository does not exist or may require 'docker login'",
     "an image the tree pulls is no longer at that registry. This is NOT a flake and rerunning "
     "will not clear it: find where the image moved and re-point the reference, keeping the "
     "DIGEST if the new registry serves the same manifest, which makes it a registry move "
     "rather than a version bump. Precedent: bitnami/pgbouncer at v9.110, minio/minio at "
     "v9.416"),
    # 2026-09-16: a dependency bump that no solution satisfies. Dependabot proposed
    # ydiff==1.5 into requirements-patroni.txt while patroni 4.1.5 requires
    # ydiff!=1.4.0,!=1.4.1,<1.5,>=1.2.0, so the postgres image stopped building and nine
    # container jobs went down with it. It belongs here rather than beside the flakes for
    # two reasons. First, pip has ANSWERED: the requirement set is unsatisfiable, and no
    # number of reruns makes it satisfiable. Second, it surfaces inside the same Docker step
    # the alpine-pip-layer flake describes, so without this rule the run matched a flake and
    # was told to rerun. UPSTREAM is tested before FLAKE, which is what makes the definite
    # answer win over the transient one.
    ("pip-resolution-impossible",
     r"ERROR: ResolutionImpossible|"
     r"ERROR: Cannot install .* because these package versions have conflicting dependencies",
     "a pip requirement set in the tree has no solution: the versions pinned cannot be "
     "installed together. This is NOT a flake and rerunning will not clear it. The log names "
     "both sides; pin the one the other forbids, and record the constraint beside the pin so "
     "the next bump does not repeat it. If a bot proposed the bump, add the bound to "
     "`.github/dependabot.yml` as well, or it will be proposed again. Precedent: ydiff 1.5 "
     "against patroni 4.1.5, 2026-09-16"),
]


def classify_failure_log(text):
    """A failed run's log against the known signatures.

    ('flake', name, advice)      rerun it
    ('upstream', name, advice)   rerunning cannot help; the tree has to change
    ('investigate', None, None)  nobody has chased this one yet
    """
    for name, pattern, advice in UPSTREAM_SIGNATURES:
        if re.search(pattern, text):
            return ("upstream", name, advice)
    for name, pattern, advice in FLAKE_SIGNATURES:
        if re.search(pattern, text):
            return ("flake", name, advice)
    return ("investigate", None, None)


def _gh(*args):
    r = subprocess.run(["gh"] + list(args), capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        raise SystemExit("gh %s: %s" % (" ".join(args[:2]), r.stderr.strip()[:200]))
    return r.stdout


def _failed_job_reasons(jobs):
    """The annotations on the failed jobs: (job name, [message, ...]) for each, in the run's
    order, the list empty for a job with none to read. A job that never got a runner has no steps;
    a job whose runner was lost has steps. Neither leaves a log, so every failed job is read, not
    only the ones that ran no step."""
    reasons = []
    for job in jobs.get("jobs", []):
        if job.get("conclusion") == "failure":
            notes = json.loads(_gh("api", "repos/{owner}/{repo}/check-runs/%s/annotations"
                                   % job["databaseId"]) or "[]") if job.get("databaseId") else []
            reasons.append((job.get("name", "?"), [n.get("message", "") for n in notes]))
    return reasons


def triage(run_id=None, out=None):
    out = out or sys.stdout
    if not run_id:
        latest = json.loads(_gh("run", "list", "--workflow", "ci.yml", "--branch", "main", "--status", "failure", "--limit", "1", "--json", "databaseId"))
        if not latest:
            print("triage: no failed run on main", file=out)
            return 0
        run_id = str(latest[0]["databaseId"])
    jobs = json.loads(_gh("run", "view", str(run_id), "--json", "jobs,conclusion,headBranch,workflowName"))
    failed = [j["name"] for j in jobs.get("jobs", []) if j.get("conclusion") == "failure"]
    log = subprocess.run(["gh", "run", "view", str(run_id), "--log-failed"], capture_output=True, text=True, cwd=ROOT).stdout
    print("run %s: %s; failed jobs: %s" % (run_id, jobs.get("conclusion"), ", ".join(failed) or "none"), file=out)
    # A finished run with no failed-job log: a job that never started, or one whose runner was
    # lost, has no log to give, and GitHub records why only as an annotation on it. Read those, so
    # the verdict rests on them.
    annotated = None
    if jobs.get("conclusion") is not None and not log.strip():
        annotated = _failed_job_reasons(jobs)
        log = "\n".join("%s\t%s" % (job, note) for job, notes in annotated for note in notes)

    # v9.377: "I could not look" is not "I looked and found nothing". gh refuses --log-failed
    # while ANY job in the run is still going, so triaging a run whose failure has already
    # landed used to print "investigate (no known flake signature matched)" over an empty
    # string. That verdict reads as a considered one, and a tool that reports a conclusion it
    # did not reach is worse than one that reports nothing.
    if jobs.get("conclusion") is None or "still in progress" in log or not log.strip():
        print("  verdict: UNKNOWN, no log to read yet. gh refuses --log-failed until every job "
              "in the run finishes, and %d have already failed." % len(failed), file=out)
        print("  re-run this triage when the run completes: "
              "python3 scripts/polaris-ship.py triage %s" % run_id, file=out)
        return 1

    if PAGES_LAST_STEP.search(log):
        full = subprocess.run(["gh", "run", "view", str(run_id), "--log"], capture_output=True, text=True, cwd=ROOT)
        if full.returncode != 0 or not (full.stdout or "").strip():
            print("  verdict: UNKNOWN, the Pages deploy's attempts are not in --log-failed, and the run's "
                  "whole log could not be read (gh run view --log: %s)"
                  % ((full.stderr or "").strip()[:160] or "no output"), file=out)
            print("  re-run this triage: python3 scripts/polaris-ship.py triage %s" % run_id, file=out)
            return 1
        verdict, name, advice = classify_pages_attempts(full.stdout)
    else:
        verdict, name, advice = classify_failure_log(log)
    # Read from annotations, each failed job is judged on its own: one job's lost runner does not
    # explain another job's exit code, so the run is a flake only when every failed job's own
    # annotations name one. A job with none to read is a reason nobody read.
    unexplained = [i for i, (_, notes) in enumerate(annotated or [])
                   if classify_failure_log("\n".join(notes))[0] != "flake"]
    if verdict == "flake" and unexplained:
        verdict = "investigate"
    if verdict == "flake":
        print("  verdict: known flake [%s]: %s" % (name, advice), file=out)
        if name in FRESH_RUN_FLAKES:
            if jobs.get("workflowName") and jobs.get("headBranch"):
                print("  gh workflow run %s --ref %s"
                      % (shlex.quote(jobs["workflowName"]), shlex.quote(jobs["headBranch"])), file=out)
            else:
                print("  start a fresh run of the run's workflow on its branch; do NOT rerun", file=out)
        else:
            print("  gh run rerun %s --failed" % run_id, file=out)
        return 0
    if verdict == "upstream":
        print("  verdict: upstream change [%s]: %s" % (name, advice), file=out)
        print("  do NOT rerun; fix the reference and push", file=out)
        return 1
    if annotated is not None:
        print("  verdict: investigate (no known flake signature explains: %s)"
              % ", ".join(annotated[i][0] for i in unexplained), file=out)
        for i in unexplained:
            job, notes = annotated[i]
            for note in notes[:6] or ["(no annotation)"]:
                print("  %s: %s" % (job, note.strip()[:160]), file=out)
        return 1
    print("  verdict: investigate (no known flake signature matched)", file=out)
    shown = {}
    for line in log.splitlines():
        parts = line.split("\t", 2)
        job, text = (parts[0], parts[-1]) if len(parts) >= 2 else ("?", line)
        if re.search(r"FAIL|Error|error:|Traceback|✗|AssertionError|exit code", text) and shown.get(job, 0) < 6:
            shown[job] = shown.get(job, 0) + 1
            print("  %s: %s" % (job, text.strip()[:160]), file=out)
    return 1


# --------------------------------------------------------------------------------------
# drills (v9.428): the plan's drill list, made binding.
#
# `plan` has named the drills a change needs since v9.345, and preflight printed that
# list as step 4 under the word "Informational". v9.424, v9.425 and v9.426 each moved
# polaris_sql/, so the plan said "every drill CI runs (the schema sits under all of
# them)" all three times. I read READY and pushed. Two of those runs went red on the
# same line of scripts/polaris-abuse-drill.sh, which no unit suite executes.
#
# Preflight's own step 2b already says the principle: "a preflight that stays silent
# about what it did not check is how READY stops meaning anything." A list printed and
# not acted on is the same silence with extra words.
#
# So a drill named by the plan now has to have RUN, against the paths that named it.
# The receipt records a fingerprint of exactly those paths' contents, so an unrelated
# edit does not invalidate it and a relevant one does. Receipts live under .git/, which
# is per-clone and never committed: a receipt that could be committed would be a claim
# travelling to a machine that never ran anything.
# --------------------------------------------------------------------------------------

def _receipts_dir(root=ROOT):
    """The repository's own git directory, which its worktrees share. In a worktree .git is a
    file, so <root>/.git/polaris-drill-receipts could not be made and no worktree could record a
    drill (2026-10-10). A receipt fingerprints the contents it ran on, so one store serves every
    worktree of the clone."""
    r = subprocess.run(["git", "-C", root, "rev-parse", "--git-common-dir"], capture_output=True, text=True)
    common = r.stdout.strip()
    if r.returncode != 0 or not common:
        return os.path.join(root, ".git", "polaris-drill-receipts")
    return os.path.join(common if os.path.isabs(common) else os.path.join(root, common), "polaris-drill-receipts")


RECEIPTS = _receipts_dir()

#: A plan entry's `run` line is prose as often as a command. These are the shapes that
#: name an actual drill this tool can execute and fingerprint.
_DRILL_RE = re.compile(r"^(?:python3|bash)\s+(scripts/polaris-[a-z0-9-]+drill\.(?:py|sh))"
                       r"(?:\s|$)")


def _drill_jobs(since=None):
    """[(command, [paths that named it])] for every drill a product path's row names.

    A changed route in polaris_web/app.py names the drills that mention it, too. plan also
    prints the rows of lab paths (2026-11-13); this binds none of them.

    'every drill CI runs' is prose, not a command, so it expands here to the drills CI
    actually invokes. That phrase is what the schema rule emits, and it is the rule that
    fired for the three ships this mechanism exists because of.
    """
    last = since or _ship_baseline()
    if not last:
        return []
    product = [p for p in _changed_paths(last) if p.startswith(PRODUCT_PREFIXES)]
    if not product:
        return []
    jobs = {}
    for v in verification_for(product):
        for line in v["run"]:
            for cmd in _expand_drill_line(line, last):
                jobs.setdefault(cmd, set()).update(v["paths"])
    if "polaris_web/app.py" in product:
        try:
            with open(os.path.join(WEB, "app.py"), encoding="utf-8") as fh:
                routes = changed_routes(_show(last, "polaris_web/app.py"), fh.read())
            for name in drills_for_routes(routes, _drill_sources()):
                runner = "python3" if name.endswith(".py") else "bash"
                jobs.setdefault("%s scripts/%s" % (runner, name), set()).add("polaris_web/app.py")
        except Exception:                      # the plan tolerates this; so does this
            pass
    return sorted((cmd, sorted(paths)) for cmd, paths in jobs.items())


def _ship_baseline():
    """What THIS ship changed, which is not what has changed since the last tag.

    `plan` diffs against the last reachable tag, and tags here are rare: at v9.427 the
    last one was v9.345, ninety-one ships back. So plan's answer was "nearly everything
    moved", every time, for ninety-one ships. A signal that broad is one a reader learns
    to skim, which is part of how three ships went out with a drill unrun.

    A ship in this repo is one commit. So the baseline is the working tree against HEAD
    when there is anything uncommitted, and HEAD against its parent when there is not:
    either way, the change under consideration and not the quarter's worth around it.

    Except when HEAD is ahead of its upstream, and then the baseline is the upstream:
    what the gate must answer for is what the next push carries. 2026-09-23: a commit made
    before its drills had run, in a tree holding one unrelated untracked file, read as
    "dirty", so the baseline became HEAD, the diff was the untracked file alone, and the
    gate said READY with every drill the commit needed unrun. Any stray file hid any
    unpushed commit from the drill requirement.

    And in CI, the commit the push started from, which the workflow names as
    POLARIS_CHANGED_BASE: a push carries several commits and HEAD~1 sees only the last
    (scripts/polaris_changed_base.py). A named commit this checkout cannot reach answers with
    the last tag, the broad baseline, because under-selecting is the failure this guards.
    """
    if os.environ.get("POLARIS_CHANGED_BASE", "").strip().strip("0"):
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        from polaris_changed_base import changed_base
        return changed_base(ROOT) or _last_tag()
    try:
        upstream = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "@{u}"], cwd=ROOT,
                                  capture_output=True, text=True).stdout.strip()
        if upstream:
            ahead = subprocess.check_output(["git", "rev-list", "--count", "%s..HEAD" % upstream],
                                            cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
            if ahead.isdigit() and int(ahead) > 0:
                return upstream
        dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT,
                                        text=True, stderr=subprocess.DEVNULL).strip()
        if dirty:
            return "HEAD"
        return subprocess.check_output(["git", "rev-parse", "HEAD~1"], cwd=ROOT,
                                       text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return _last_tag()


def _schema_objects_touched(last):
    """The schema TABLES whose definition lines moved since `last`.

    The plan's rule for polaris_sql/ says "every drill CI runs (the schema sits under
    all of them)", which is true and useless as a gate: it names 66 drills, several
    needing Docker, an HSM or a three-node cluster. A gate that large is one people
    turn off.

    So this narrows it the way `drills_for_routes` narrows app.py: to the objects that
    actually moved. A drill whose source names a table this change altered is a drill
    that exercises this change. v9.424 altered AgencyQuota; polaris-abuse-drill.sh is
    the one drill in the tree that writes it, and it is the one that went red.
    """
    try:
        with open(os.path.join(ROOT, "polaris_sql", "01_schema.sql"),
                  encoding="utf-8", errors="replace") as fh:
            known = set(re.findall(r"CREATE TABLE (?:IF NOT EXISTS )?(\w+)", fh.read(), re.I))
    except OSError:
        return set()
    if not known:
        return set()
    lower = {t.lower(): t for t in known}
    try:
        diff = subprocess.check_output(
            ["git", "diff", "-U0", last, "--", "polaris_sql/"],
            cwd=ROOT, text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return set()
    touched = set()
    for line in diff.splitlines():
        if not (line.startswith("+") or line.startswith("-")) or line.startswith(("+++", "---")):
            continue
        body = line[1:].strip()
        # A comment naming a table does not change the table. Most of the churn in a
        # schema diff is the prose explaining the change, and counting it would put
        # every drill that mentions any table back in the list.
        if body.startswith("--") or not body:
            continue
        for word in re.findall(r"\w+", body):
            t = lower.get(word.lower())
            if t:
                touched.add(t)
    return touched


def _drills_touching(objects):
    """Drill file names whose own source mentions any of these tables."""
    out = {}
    for name, src in sorted(_drill_sources().items()):
        hits = sorted(o for o in objects if re.search(r"\b%s\b" % re.escape(o), src, re.I))
        if hits and _runs_in_ci(name):
            out[name] = hits
    return out


def _expand_drill_line(line, last=None):
    """The drill commands a plan `run` line names, if any."""
    m = _DRILL_RE.match(line.strip())
    if m:
        runner = "python3" if m.group(1).endswith(".py") else "bash"
        return ["%s %s" % (runner, m.group(1))]
    if "every drill CI runs" in line and last:
        objects = _schema_objects_touched(last)
        return ["%s scripts/%s" % ("python3" if n.endswith(".py") else "bash", n)
                for n in sorted(_drills_touching(objects))]
    return []


def _runs_in_ci(name):
    """Does any workflow invoke this drill? A drill CI never runs is not a gate."""
    wf = os.path.join(ROOT, ".github", "workflows")
    for f in sorted(os.listdir(wf)) if os.path.isdir(wf) else []:
        if not f.endswith((".yml", ".yaml")):
            continue
        with open(os.path.join(wf, f), encoding="utf-8", errors="replace") as fh:
            if name in fh.read():
                return True
    return False


#: Comment prefixes, per suffix, for the fingerprint below.
_COMMENT_PREFIX = {".sql": "--", ".py": "#", ".sh": "#", ".yml": "#", ".yaml": "#"}


def _substantive(path, raw):
    """The lines of a file that can change what it does.

    Comments and blank lines are stripped before fingerprinting, for the same reason
    _schema_objects_touched ignores them: a comment naming a table does not change the
    table. Without this, adding a sentence of explanation to 01_schema.sql invalidates
    every receipt and asks for fourteen drills again, and a gate that expensive is one
    people route around. Inline trailing comments are left alone: telling them from a
    string literal or a SQL operator needs a parser, and guessing wrong would silently
    weaken the fingerprint rather than merely widen it.
    """
    prefix = _COMMENT_PREFIX.get(os.path.splitext(path)[1])
    out = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or (prefix and stripped.startswith(prefix)):
            continue
        out.append(stripped)
    return "\n".join(out)


def _fingerprint(paths):
    """sha256 over the substantive content of the paths that named a drill.

    Content, not mtime and not the commit: the question is whether what the drill
    exercised is still what is on disk. A deleted path contributes its absence.
    """
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.encode("utf-8"))
        full = os.path.join(ROOT, p)
        if os.path.isfile(full):
            with open(full, encoding="utf-8", errors="replace") as fh:
                h.update(_substantive(p, fh.read()).encode("utf-8"))
        else:
            h.update(b"\0absent")
    return h.hexdigest()


def _receipt_path(cmd):
    return os.path.join(RECEIPTS,
                        re.sub(r"[^a-z0-9]+", "-", cmd.lower()).strip("-") + ".txt")


def _with_this_interpreter(cmd):
    """Run a `python3 ...` drill under the interpreter running THIS tool.

    The drill commands are written as `python3 scripts/...`, which is what a reader should
    type, and `--run` used to hand that string to the shell unchanged. Three drills annotate
    with `str | None`, which needs 3.10, and macOS still ships 3.9 as `python3`: on such a
    machine polaris-contract-reach-drill, polaris-sdk-agreement-drill and
    polaris-sdk-mutation-drill all died with `TypeError: unsupported operand type(s) for |`
    before running a single case. They pass under the application interpreter, so the failure
    was this tool's choice of python and not the drills.

    That mattered more than a failed run, because `--run` is the only thing that writes a
    receipt and preflight reads receipts. Three drills that cannot be run through the tool
    are three drills preflight can never see, and the visible symptom is a gate that withholds
    READY for a reason that has nothing to do with the change. Invoke this tool with the
    interpreter the suites use and the drills get the same one.
    """
    return (sys.executable + cmd[len("python3"):]) if cmd.startswith("python3 ") else cmd


#: Drills `--run` deals across processes that run at once, one per `--shard I/N` (2026-10-29).
#: The SDK mutation drill inverts the refusals of three verifiers one at a time, each against
#: full suites: on the merge export of a change to the detached verifier it took 106 minutes in
#: one process (259 refusals), the slowest step before that change's push. Each shard copies the
#: tree into a temporary directory of its own and none touches a database, so they share nothing.
SHARDED_DRILLS = {"python3 scripts/polaris-sdk-mutation-drill.py": 3,
                  "python3 scripts/polaris-mdoc-mutation-drill.py": 2}


def _run_drill(cmd):
    """Run one drill and return its exit code. A drill in SHARDED_DRILLS starts all its shards
    before waiting on any, and fails when any shard does."""
    n = SHARDED_DRILLS.get(cmd, 1)
    if n == 1:
        return subprocess.call(_with_this_interpreter(cmd), shell=True, cwd=ROOT)
    procs = [subprocess.Popen("%s --shard %d/%d" % (_with_this_interpreter(cmd), i, n), shell=True, cwd=ROOT)
             for i in range(1, n + 1)]
    codes = [p.wait() for p in procs]
    return next((rc for rc in codes if rc != 0), 0)


def drills(argv):
    """List, run, or verify the drills a product path names."""
    check = "--check" in argv
    do_run = "--run" in argv
    since = None
    if "--since" in argv:
        since = argv[argv.index("--since") + 1]
    jobs = _drill_jobs(since)
    if not jobs:
        if not check:
            print("drills: no product path names a drill "
                  "(no product path moved, or none of the rules that name one matched)")
        return 0

    if do_run:
        os.makedirs(RECEIPTS, exist_ok=True)
        failed = []
        for cmd, paths in jobs:
            print("── %s" % cmd, flush=True)
            rc = _run_drill(cmd)
            if rc != 0:
                failed.append(cmd)
                print("   FAILED (exit %d); no receipt written" % rc, flush=True)
                continue
            with open(_receipt_path(cmd), "w", encoding="utf-8") as fh:
                fh.write(_fingerprint(paths))
            print("   passed; receipt recorded", flush=True)
        if failed:
            print("\ndrills: %d of %d FAILED: %s" % (len(failed), len(jobs), ", ".join(failed)))
            return 1
        print("\ndrills: all %d passed and recorded" % len(jobs))
        return 0

    stale = []
    for cmd, paths in jobs:
        want = _fingerprint(paths)
        try:
            with open(_receipt_path(cmd), encoding="utf-8") as fh:
                got = fh.read().strip()
        except OSError:
            got = None
        if got != want:
            stale.append((cmd, "never run against this tree" if got is None
                               else "the paths that need it have changed since it ran"))
    if check:
        for cmd, why in stale:
            print("  ✗ %s: %s" % (cmd, why))
        return 1 if stale else 0
    print("drills a product path names (%d):" % len(jobs))
    for cmd, paths in jobs:
        mark = "✗" if any(cmd == c for c, _ in stale) else "✓"
        print("  %s %s" % (mark, cmd))
        print("      named by: %s" % ", ".join(paths[:4]) + (" ..." if len(paths) > 4 else ""))
    if stale:
        print("\nRun them: python3 scripts/polaris-ship.py drills --run")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "plan"
    if cmd == "plan":
        return plan()
    if cmd == "run":
        return run(argv[1:])
    if cmd == "drills":
        return drills(argv[1:])
    if cmd == "triage":
        return triage(argv[1] if len(argv) > 1 else None)
    if cmd == "_make_db":  # the parallel loader's entry point
        make_db(argv[1], dict(os.environ))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
