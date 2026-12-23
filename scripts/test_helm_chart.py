# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Tests that render the Helm chart (deploy/helm/polaris) with `helm template`, no cluster.

Custody: the issuer key's three drivers, and no key at all. The app container's environment is read
out of the rendering and given to the application's own configuration contract
(polaris_web/config_schema.py) and driver selection (polaris_web/custody.py), against a directory
holding the files that pod would have: what its volumes take from the Secrets, where its mounts put
them, and what its image carries. The PKCS#11 and AWS KMS values are the ones docs/operator/KUBERNETES.md
gives an operator, read from that file. No token and no KMS answers here: the two drivers are stood in
for, and the test holds what they are handed.

Upgrade: the command docs/operator/KUBERNETES.md gives, and the one the upgrade drill runs, take the
new chart's defaults and name every image the chart cannot default.

Helm is on the CI runner's image. The coverage shards set POLARIS_REQUIRE_HELM=1, which turns the
skip without it into a failure.

    python3 -m unittest test_helm_chart      (from scripts/)
"""
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

import yaml

_HERE = pathlib.Path(__file__).resolve().parent
ROOT = _HERE.parent
CHART = ROOT / "deploy" / "helm" / "polaris"
GUIDE = ROOT / "docs" / "operator" / "KUBERNETES.md"
DRILL = _HERE / "polaris-helm-upgrade-drill.sh"

sys.path.insert(0, str(ROOT / "polaris_web"))
import config_schema  # noqa: E402
import custody  # noqa: E402

_HELM = shutil.which("helm")
_REQUIRE_HELM = os.environ.get("POLARIS_REQUIRE_HELM") == "1"

KEY_FILE = "POLARIS_PQC_SIGNING_KEY_FILE"
#: What scripts/polaris-generate-secrets.sh puts in the Secret, as far as the app reads it.
SECRET = {name: f"notional {name}" for name in (
    "polaris_secret_key", "polaris_secret_key_fallbacks", "polaris_db_password",
    "polaris_redis_password", "pgbouncer_server.crt")}
#: The right shape and no key: nothing here signs.
SIGNING_KEY = json.dumps({"algorithm": "ML-DSA-65", "secret_key_hex": "00" * 4032, "public_key_hex": "00" * 1952})


class PodDoesNotStart(Exception):
    """The kubelet would not start the container: a volume names a Secret or a key that is not there,
    or a mount point would have to be created inside a read-only volume."""


def app_template(values=None):
    """The app Deployment's pod template, rendered with `values` on top of the chart's defaults."""
    with tempfile.TemporaryDirectory(prefix="polaris-helm-") as tmp:
        given = pathlib.Path(tmp) / "values.yaml"
        given.write_text(yaml.safe_dump({"secrets": {"existingSecret": "polaris-secrets"}}))
        own = pathlib.Path(tmp) / "own.yaml"
        own.write_text(yaml.safe_dump(values or {}))
        env = dict(os.environ, **{f"HELM_{d}_HOME": f"{tmp}/{d.lower()}" for d in ("CACHE", "CONFIG", "DATA")})
        r = subprocess.run([_HELM, "template", "polaris", str(CHART), "-f", str(given), "-f", str(own),
                            "--show-only", "templates/app.yaml"], capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise AssertionError(f"helm template failed: {r.stderr}")
    (deployment,) = [d for d in yaml.safe_load_all(r.stdout) if d and d["kind"] == "Deployment"]
    return deployment["spec"]["template"]


def app_pod(values=None):
    return app_template(values)["spec"]


def environment(pod):
    """The container's environment; of two entries with one name the last one wins, as in a pod."""
    return {e["name"]: e.get("value", "") for e in pod["containers"][0]["env"]}


def files(pod, secrets, image):
    """{path: text}: every file the container's volumes and `image` give it."""
    held = {}
    for volume in pod["volumes"]:
        if "projected" in volume:
            sources = [s["secret"] for s in volume["projected"]["sources"]]
        elif "secret" in volume:
            sources = [dict(volume["secret"], name=volume["secret"]["secretName"])]
        elif "emptyDir" in volume:
            sources = []
        else:
            raise AssertionError(f"a volume this test does not model: {volume}")
        content = held[volume["name"]] = {}
        for source in sources:
            data = secrets.get(source["name"], {})
            for item in source.get("items") or [{"key": k, "path": k} for k in data] or [{"key": "(any)"}]:
                if item["key"] in data:
                    content[item["path"]] = data[item["key"]]
                elif not source.get("optional"):
                    raise PodDoesNotStart(f"Secret {source['name']} has no {item['key']}")
    out = dict(image)
    mounts = pod["containers"][0]["volumeMounts"]
    for m in mounts:
        for outer in mounts:
            if outer.get("readOnly") and m["mountPath"].startswith(outer["mountPath"] + "/"):
                raise PodDoesNotStart(f"{m['mountPath']} is inside the read-only {outer['mountPath']}")
        if "subPath" in m:
            out[m["mountPath"]] = held[m["name"]][m["subPath"]]
        else:
            out.update({f"{m['mountPath']}/{rel}": text for rel, text in held[m["name"]].items()})
    return out


def guide_yaml():
    """Every YAML block of docs/operator/KUBERNETES.md, parsed."""
    return [yaml.safe_load(textwrap.dedent(body))
            for _indent, body in re.findall(r"(?ms)^( *)```yaml\n(.*?)^\1```$", GUIDE.read_text())]


def documented(driver):
    """The values the guide gives for `driver`: its one YAML block that selects it."""
    chosen = [b for b in guide_yaml() if {"name": "POLARIS_CUSTODY_DRIVER", "value": driver}
              in ((b.get("app") or {}).get("extraEnv") or [])]
    if len(chosen) != 1:
        raise AssertionError(f"KUBERNETES.md has {len(chosen)} YAML blocks that select {driver}, not one")
    return chosen[0]


@unittest.skipUnless(_HELM or _REQUIRE_HELM, "helm not installed")
class CustodyTests(unittest.TestCase):

    def setUp(self):
        if not _HELM:
            self.fail("POLARIS_REQUIRE_HELM=1, but helm is not on PATH")
        self.root = tempfile.mkdtemp(prefix="polaris-pod-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def start(self, values=None, secret=None, image=None):
        """(what the contract refuses, the environment, the files) of the app container. The files are
        written under self.root and the environment's absolute paths point there, so the contract
        and the drivers open what the pod would have and nothing else."""
        pod = app_pod(values)
        held = files(pod, {"polaris-secrets": dict(SECRET, **(secret or {}))}, image or {})
        for path, text in held.items():
            at = pathlib.Path(self.root + path)
            at.parent.mkdir(parents=True, exist_ok=True)
            at.write_text(text)
        env = environment(pod)
        self.env = {k: self.root + v if v.startswith("/") else v for k, v in env.items()}
        return config_schema.production_problems(self.env), env, held

    def driver(self):
        """The driver the application builds from this environment, with the token and KMS stood in for."""
        with mock.patch.dict(os.environ, self.env, clear=True), \
                mock.patch.object(custody, "Pkcs11Custody") as token, \
                mock.patch.object(custody, "AwsKmsCustody") as kms:
            built = custody.from_env()
        return built, token, kms

    def assertNoFileKey(self, env, held):
        self.assertNotIn(KEY_FILE, env)
        self.assertNotIn(SIGNING_KEY, held.values(), "the pod holds a file key its driver does not use")

    def test_the_key_file_is_the_default(self):
        for values in (None, {"app": {"extraEnv": [{"name": "POLARIS_CUSTODY_DRIVER", "value": "file"}]}}):
            with self.subTest(values=values):
                refused, env, _held = self.start(values, secret={"polaris_signing_key": SIGNING_KEY})
                self.assertEqual(refused, [])
                self.assertEqual(env[KEY_FILE], "/run/secrets/polaris_signing_key")
                self.assertEqual(self.driver()[0].driver, "file")

    def test_no_key_file_and_no_driver_refuses_to_start(self):
        refused, _env, _held = self.start()
        self.assertEqual([p.split(":")[0] for p in refused], [KEY_FILE])
        with self.assertRaises(custody.CustodyError):
            self.driver()

    def test_an_unknown_driver_refuses_to_start(self):
        refused, _env, _held = self.start({"app": {"extraEnv": [{"name": "POLARIS_CUSTODY_DRIVER", "value": "hsm"}]}})
        self.assertEqual([p.split(":")[0] for p in refused], ["POLARIS_CUSTODY_DRIVER", KEY_FILE])

    def test_pkcs11_as_documented(self):
        module = "/opt/polaris-custody/pkcs11/libpkcs11.so"
        # The generator mints a file key into the same Secret; the pod must not get it.
        refused, env, held = self.start(documented("pkcs11"), image={module: "the vendor's module"},
                                        secret={"polaris_signing_key": SIGNING_KEY, "pkcs11_pin": "notional-pin\n"})
        self.assertEqual(refused, [])
        self.assertNoFileKey(env, held)
        _built, token, kms = self.driver()
        token.assert_called_once_with(self.root + module, "polaris", "notional-pin", "polaris-issuer")
        kms.assert_not_called()

    def test_awskms_as_documented(self):
        refused, env, held = self.start(documented("awskms"), secret={"polaris_signing_key": SIGNING_KEY,
                                                                      "aws_credentials": "[default]\n"})
        self.assertEqual(refused, [])
        self.assertNoFileKey(env, held)
        self.assertIn(env["AWS_SHARED_CREDENTIALS_FILE"], held)
        _built, token, kms = self.driver()
        kms.assert_called_once_with(env["POLARIS_CUSTODY_AWSKMS_KEY_ID"], env["POLARIS_CUSTODY_AWSKMS_REGION"], None)
        self.assertRegex(env["POLARIS_CUSTODY_AWSKMS_KEY_ID"], r"^arn:aws:kms:")
        token.assert_not_called()

    def test_the_documented_policy_selects_the_app(self):
        """The chart's policies let the app reach pgbouncer and Redis only, so the way to an HSM or to KMS
        is the policy the guide adds beside them; it opens nothing unless it selects these pods."""
        (policy,) = [b for b in guide_yaml() if b.get("kind") == "NetworkPolicy"]
        self.assertEqual(policy["spec"]["policyTypes"], ["Egress"])
        self.assertLessEqual(policy["spec"]["podSelector"]["matchLabels"].items(), app_template()["metadata"]["labels"].items())

    def test_the_chart_reads_the_driver_as_the_application_does(self):
        """Trimmed, in any case, and the last of two entries: a chart that read it another way would
        leave the key file out for an application that wants it, or the reverse."""
        def picked(*drivers):
            env = environment(app_pod({"app": {"extraEnv": [{"name": "POLARIS_CUSTODY_DRIVER", "value": d}
                                                            for d in drivers]}}))
            return KEY_FILE in env
        self.assertFalse(picked(" AwsKms "))
        self.assertFalse(picked("file", "pkcs11"))
        self.assertTrue(picked("pkcs11", "file"))
        self.assertTrue(picked("pkcs11", ""))


class UpgradeCommandTests(unittest.TestCase):
    """--reuse-values keeps the old chart's defaults, and a self-built image has no default a registry
    serves: an upgrade that leaves images.postgres behind migrates from the old release."""

    @staticmethod
    def images():
        spec = importlib.util.spec_from_file_location("pin_chart", _HERE / "polaris-pin-chart-images.py")
        pin_chart = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pin_chart)
        return pin_chart.CHART_IMAGES

    def assertUpgrades(self, command):
        self.assertIn(" --reset-then-reuse-values ", command)
        self.assertNotIn(" --reuse-values ", command)
        for name in self.images():
            self.assertRegex(command, rf" --set images\.{name}=\S*polaris-{name}:", f"the upgrade leaves images.{name} behind")

    @staticmethod
    def command(text, start):
        """The one command beginning with `start`, its continuation lines joined."""
        (found,) = re.findall(r"(?m)^\s*" + re.escape(start) + r"(?:.*\\\n)*.*$", text)
        return re.sub(r"\s*\\\n\s*", " ", found) + " "

    def test_the_documented_upgrade(self):
        self.assertUpgrades(self.command(GUIDE.read_text(), "helm upgrade polaris deploy/helm/polaris "))

    def test_the_drill_runs_the_documented_upgrade(self):
        self.assertUpgrades(self.command(DRILL.read_text(), "helm upgrade "))


if __name__ == "__main__":
    unittest.main()
