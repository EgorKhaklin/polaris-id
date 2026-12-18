# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The wallet's end-to-end test: red, for its stated reason, until every stage exists.

One parameterized test runs import, select, consent, sign, seal, and an independent open and
verify, across the four wallet profiles (W1: dc+sd-jwt direct response; W2: mso_mdoc direct
response; W3 and W4: the same through the platform), under ES256, ML-DSA-65 and mixed keys (the
request, issuer, holder and status keys each varied), with both CWT kinds (a status-list token and
an identifier-list token).

Each parameter is an expected failure that may fail only with NotBuilt, which the harness raises
from one place: the stage table, at the first stage marked not built. An import error, a missing
fixture or any other exception is a FAIL, never an expected failure. A stage flips to built in the
slice that builds it; the whole test is green when the last one does.

The part that runs now: the engine's ML-DSA-65 outputs presented to the HAIP profile are refused by
name, and its ES256 outputs are read.

Needs ENGINE_INSTALL (the engine's installDist directory) and ENGINE_IMAGE (the JDK image), which
run.sh sets, and Docker. liboqs and OpenSSL's ML-DSA are imported at the top: without either this
file is red, not skipped.
"""

import json
import os
import subprocess
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine_process import engine  # noqa: E402

# The ML-DSA-65 witnesses the open-and-verify stage will use. An ImportError here is red (no skipif).
import oqs  # noqa: F401
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))


class NotBuilt(Exception):
    """The one exception an expected failure may end with: the next stage is not built yet."""


PROFILES = ("W1", "W2", "W3", "W4")
ALL = frozenset(PROFILES)
NONE = frozenset()

# The stage table: (stage, the profiles it is built for), in order. The only place NotBuilt comes
# from. Builtness is per profile: seal and open_and_verify are built for W1 and W2 at E7 and for W3
# and W4 at E8, so each parameter keeps NotBuilt as its reason until its own profile is built.
STAGES = (
    ("import", NONE),             # a credential into the engine (E4)
    ("select", NONE),             # what a request asks for, against what is held (E5)
    ("consent", NONE),            # the holder's decision on what leaves (E5)
    ("sign", ALL),                # the dispatcher (E3, this slice)
    ("seal", NONE),               # the response encrypted to the verifier (E7: W1, W2; E8: W3, W4)
    ("open_and_verify", NONE),    # an independent verifier opens and checks it (E7: W1, W2; E8: W3, W4)
)


def run_stages(stages, implementations, context):
    """Run each stage in order for context["profile"]. A stage not built for that profile raises
    NotBuilt; a built stage runs its implementation, and whatever that raises propagates unchanged
    (no stage is wrapped in a catch)."""
    for name, built_for in stages:
        if context["profile"] not in built_for:
            raise NotBuilt("stage %r is not built for %s" % (name, context["profile"]))
        implementations[name](context)
    return context


def _sign(context):
    """The built stage: the engine signs the stage's payload under the holder key's algorithm."""
    alg = context["keys"]["holder"]
    for fmt in ("jws", "cose"):
        run = engine(["sign", alg, fmt])
        if run.returncode != 0:
            raise RuntimeError("engine sign %s %s exited %d: %s" % (alg, fmt, run.returncode, run.stderr.decode()))
        context.setdefault("signed", {})[fmt] = json.loads(run.stdout)


IMPLEMENTATIONS = {"sign": _sign}

ROLES = ("request", "issuer", "holder", "status")
KEY_PLANS = {"all-ES256": dict.fromkeys(ROLES, "ES256"), "all-ML-DSA-65": dict.fromkeys(ROLES, "ML-DSA-65")}
for _role in ROLES:  # mixed: one role under ML-DSA-65, the others under ES256
    KEY_PLANS["mixed-%s-ML-DSA-65" % _role] = dict(dict.fromkeys(ROLES, "ES256"), **{_role: "ML-DSA-65"})
CWT_KINDS = ("status-list", "identifier-list")
PARAMETERS = [(w, plan, cwt) for w in PROFILES for plan in KEY_PLANS for cwt in CWT_KINDS]
assert len(PARAMETERS) == 4 * 6 * 2  # written by hand: 4 profiles x 6 key plans x 2 CWT kinds


@pytest.mark.parametrize("profile,plan,cwt", PARAMETERS, ids=["-".join(p) for p in PARAMETERS])
@pytest.mark.xfail(strict=True, raises=NotBuilt)
def test_end_to_end(profile, plan, cwt):
    context = {"profile": profile, "keys": KEY_PLANS[plan], "cwt": cwt}
    run_stages(STAGES, IMPLEMENTATIONS, context)


# ----------------------------------------------------------------------- the meta-test

META = '''
import sys
sys.path.insert(0, %r)
import pytest
import test_end_to_end as harness

def boom(context):
    raise ValueError("a built stage that fails")

@pytest.mark.xfail(strict=True, raises=harness.NotBuilt)
def test_built_stage_raising_valueerror():
    harness.run_stages((("import", harness.ALL), ("sign", harness.NONE)), {"import": boom}, {"profile": "W1"})

@pytest.mark.xfail(strict=True, raises=harness.NotBuilt)
def test_first_stage_not_built():
    harness.run_stages((("import", harness.NONE),), {}, {"profile": "W1"})
'''


def test_the_harness_fails_on_any_exception_but_notbuilt():
    """A built stage raising ValueError gives pytest's outcome `failed`; the control, a stage not
    built, gives `xfailed`. Run in a pytest process of its own and read from its junit report."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "test_meta.py")
        with open(path, "w") as f:
            f.write(META % HERE)
        report = os.path.join(tmp, "junit.xml")
        subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "--junitxml", report, path], capture_output=True, check=False, timeout=120)
        import xml.etree.ElementTree as ET  # noqa: PLC0415
        outcomes = {}
        for case in ET.parse(report).getroot().iter("testcase"):
            if case.find("failure") is not None or case.find("error") is not None:
                outcomes[case.get("name")] = "failed"
            elif (skipped := case.find("skipped")) is not None and skipped.get("type") == "pytest.xfail":
                outcomes[case.get("name")] = "xfailed"
            else:
                outcomes[case.get("name")] = "passed-or-other"
    assert outcomes == {"test_built_stage_raising_valueerror": "failed", "test_first_stage_not_built": "xfailed"}


# ----------------------------------------------------------------------- runs now: HAIP refuses lab variants

@pytest.mark.parametrize("fmt", ["jws", "cose"])
def test_haip_refuses_mldsa65_outputs_by_name_and_reads_es256(fmt, tmp_path):
    verdicts, payloads = {}, {}
    for alg in ("ML-DSA-65", "ES256"):
        signed = engine(["sign", alg, fmt])
        assert signed.returncode == 0, signed.stderr.decode()
        out = json.loads(signed.stdout)
        payloads[alg] = out["payload"]
        (tmp_path / alg).mkdir()
        (tmp_path / alg / "key.jwk").write_text(json.dumps(out["public_jwk"]))
        verdicts[alg] = engine(["verify", "haip", fmt, "/k/key.jwk"], stdin=out["signed"].encode(),
                               mounts=[(str(tmp_path / alg), "/k")])
    refused = verdicts["ML-DSA-65"]
    assert refused.returncode == 4, refused.stderr.decode()
    assert "REFUSED profile_refused: ML-DSA-65 is not admitted by the HAIP profile" in refused.stderr.decode()
    assert refused.stdout == b""
    read = verdicts["ES256"]
    assert read.returncode == 0, read.stderr.decode()
    assert json.loads(read.stdout)["payload"] == payloads["ES256"], "the payload read is the one signed"
