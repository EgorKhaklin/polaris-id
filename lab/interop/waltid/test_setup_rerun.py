# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""setup.sh can be run again on the same walt.id: the wallet then trusts the new certificate and
holds only the new credential.

docs/STRANGER-PATH.md step 3 run a second time makes a new CA and TLS certificate. setup.sh
imported the listener's certificate under a fixed alias with its error discarded, and keytool
refuses an alias that exists, so the first certificate stayed and walt.id refused the verifier
("PKIX path validation failed"). Step 4 now deletes the alias first; only its absence, on a
first run, is not an error. And every run's wallet used stores of one fixed name, so a second
wallet held the first run's credential too and presented it, which the verifier refused under
the new issuer key. Step 1 now names the stores for the run.

wallet-api2 1.2.1 refuses outbound fetches to private networks unless the service opts in through
config/network-fetch-guard.conf, read at startup, and the verifier the walk reaches is
host.docker.internal, a private address. Step 5 copies in the opt-in walt.id's own docker-compose
uses for that address, before the restart that loads it, and loopback stays refused.

walt.id's images have moved their JDK between releases (1.3.0 runs another JDK, installed at
another path, than 1.2.1), so step 4 names the trust store as `-cacerts`, the store of the JDK
that runs, never a path. And keytool reports a store that is not there in words close to an
absent alias's ("Keystore file does not exist: PATH"), so step 4 lets pass only the alias's own
message: a wrong store stops the run instead of reading as a first run.

The tests run setup.sh's own lines under /bin/bash (3.2.57 on macOS, 5.2 on the Linux CI
runners): step 4 against a `docker` whose keytool answers as keytool does (an alias that exists
is refused on import, an absent one on delete, a store path that is not its JDK's on both),
step 1 against a `curl` that records what it is asked to create.
"""
import json
import pathlib
import subprocess
import tempfile
import unittest

SETUP = pathlib.Path(__file__).resolve().parent / "setup.sh"
STEP1 = ("\nSTORE=$(", "\n\n# 2.")
STEP4 = ('docker cp "$PKI/tls.pem"', '\n"$PY" -c \'')
RESTART = ('docker cp wallet-service.conf', '\nfor _ in $(seq 30)')

FAKE_DOCKER = r'''#!/bin/bash
# The container's keystore is a directory, one file per alias.
store="$FAKE_ROOT/cacerts"
case "$1" in
  cp) cp "$2" "$FAKE_ROOT/polaris-tls.pem" ;;
  exec)
    shift 2
    [ "$1" = keytool ] || exit 2
    op=$2; shift 2; alias=""; keystore=""; cacerts=""
    while [ $# -gt 0 ]; do
      [ "$1" = -alias ] && alias=$2
      [ "$1" = -keystore ] && keystore=$2
      [ "$1" = -cacerts ] && cacerts=yes
      shift
    done
    # FAKE_BROKEN names the one operation that fails with an error other than the alias's;
    # FAKE_BROKEN_MESSAGE is what keytool says then.
    if [ "${FAKE_BROKEN:-}" = "$op" ]; then
      echo "${FAKE_BROKEN_MESSAGE:-keytool error: java.io.IOException: keystore password was incorrect}"; exit 1
    fi
    # This JDK's trust store is at FAKE_JAVA_HOME; another -keystore path is one whose JDK is not
    # installed. keytool's words then, on wallet-api2 1.1.1 and 1.3.0: the delete cannot open it,
    # and the import reports the certificate added, then cannot write the store.
    if [ -n "$keystore" ]; then
      if [ "$keystore" = "$FAKE_JAVA_HOME/lib/security/cacerts" ]; then
        echo "Warning: use -cacerts option to access cacerts keystore" >&2
      elif [ "$op" = -importcert ]; then
        echo "Certificate was added to keystore" >&2
        echo "keytool error: java.io.FileNotFoundException: $keystore (No such file or directory)"; exit 1
      else
        echo "keytool error: java.lang.Exception: Keystore file does not exist: $keystore"; exit 1
      fi
    elif [ -z "$cacerts" ]; then
      echo "fake keytool: setup.sh named no store"; exit 1
    fi
    case "$op" in
      -delete)
        [ -f "$store/$alias" ] || { echo "keytool error: java.lang.Exception: Alias <$alias> does not exist"; exit 1; }
        rm "$store/$alias" ;;
      -importcert)
        [ -f "$store/$alias" ] && { echo "keytool error: java.lang.Exception: Certificate not imported, alias <$alias> already exists"; exit 1; }
        cp "$FAKE_ROOT/polaris-tls.pem" "$store/$alias"; echo "Certificate was added to keystore" >&2 ;;
      *) exit 2 ;;
    esac ;;
  *) exit 2 ;;
esac
'''


# Records each store and wallet it is asked to create; FAKE_FAIL names a URL part it refuses.
FAKE_CURL = r'''#!/bin/bash
url=""; data=""
while [ $# -gt 0 ]; do
  case "$1" in
    -d) data=$2; shift ;;
    -H|-X) shift ;;
    http*) url=$1 ;;
  esac
  shift
done
[ -n "${FAKE_FAIL:-}" ] && case "$url" in *"$FAKE_FAIL"*) exit 22 ;; esac
echo "$url $data" >> "$FAKE_ROOT/curl.log"
case "$url" in */wallet) echo '{"walletId": "w-1"}' ;; esac
'''


def lines(span):
    text = SETUP.read_text()
    start = text.find(span[0])
    end = text.find(span[1], start)
    assert start >= 0 and end > start, "setup.sh's lines from %r were not found" % span[0]
    return text[start:end + 1]


class TrustImport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        for d in ("bin", "cacerts", "pki"):
            (self.root / d).mkdir()
        docker = self.root / "bin" / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        (self.root / "step4.sh").write_text('set -euo pipefail\nPKI="$1"\nCONTAINER=polaris-waltid\n' + lines(STEP4))

    def tearDown(self):
        self.tmp.cleanup()

    def run_step4(self, cert, **env):
        (self.root / "pki" / "tls.pem").write_text(cert)
        return subprocess.run(
            ["/bin/bash", str(self.root / "step4.sh"), str(self.root / "pki")],
            capture_output=True, text=True, timeout=30,
            env={"PATH": "%s:/usr/bin:/bin" % (self.root / "bin"), "FAKE_ROOT": str(self.root),
                 "FAKE_JAVA_HOME": "/usr/lib/jvm/some-other-jdk", **env})

    def trusted(self):
        return (self.root / "cacerts" / "polaris-stranger").read_text()

    def test_a_second_run_trusts_the_new_certificate(self):
        first = self.run_step4("first certificate")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(self.trusted(), "first certificate")
        second = self.run_step4("second certificate")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.trusted(), "second certificate",
                         "a second run must leave the wallet trusting the new certificate")
        self.assertEqual(first.stdout + first.stderr + second.stdout + second.stderr, "",
                         "keytool's output is shown only when it fails")

    def test_a_keystore_error_stops_the_run(self):
        # Each operation alone: the delete failing while the import works, and the reverse.
        for op in ("-delete", "-importcert"):
            with self.subTest(failing=op):
                (self.root / "cacerts" / "polaris-stranger").unlink(missing_ok=True)
                r = self.run_step4("a certificate", FAKE_BROKEN=op)
                self.assertNotEqual(r.returncode, 0, "a keytool error other than an absent alias must fail the run")
                self.assertIn("keystore password was incorrect", r.stderr)

    def test_a_store_that_is_not_there_is_not_taken_for_a_first_run(self):
        # keytool's words for a missing store also hold "does not exist"; only the alias's may pass.
        message = "keytool error: java.lang.Exception: Keystore file does not exist: /no/such/jdk/lib/security/cacerts"
        r = self.run_step4("a certificate", FAKE_BROKEN="-delete", FAKE_BROKEN_MESSAGE=message)
        self.assertNotEqual(r.returncode, 0, "a missing trust store must stop the run at the delete")
        self.assertIn("Keystore file does not exist", r.stderr)
        self.assertFalse((self.root / "cacerts" / "polaris-stranger").exists(), "nothing is imported after it")

    def test_the_certificate_reaches_the_store_of_whichever_jdk_the_image_runs(self):
        # The JDK's home differs between walt.id releases: a fixed path reaches one of them only.
        for home in ("/opt/java/openjdk", "/usr/lib/jvm/java-25-amazon-corretto"):
            with self.subTest(java_home=home):
                (self.root / "cacerts" / "polaris-stranger").unlink(missing_ok=True)
                r = self.run_step4("a certificate", FAKE_JAVA_HOME=home)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.trusted(), "a certificate")


class StoresPerRun(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "bin").mkdir()
        curl = self.root / "bin" / "curl"
        curl.write_text(FAKE_CURL)
        curl.chmod(0o755)
        (self.root / "step1.sh").write_text(
            'set -euo pipefail\nWALTID=http://waltid.test\nPY=python3\n' + lines(STEP1) + 'echo "$WID"\n')

    def tearDown(self):
        self.tmp.cleanup()

    def run_step1(self, **env):
        log = self.root / "curl.log"
        log.write_text("")
        r = subprocess.run(
            ["/bin/bash", str(self.root / "step1.sh")], capture_output=True, text=True, timeout=30,
            env={"PATH": "%s:/usr/bin:/bin" % (self.root / "bin"), "FAKE_ROOT": str(self.root), **env})
        return r, log.read_text().splitlines()

    def stores(self, calls):
        made = {}
        for call in calls:
            url, _, data = call.partition(" ")
            if "/stores/" in url:
                kind, name = url.split("/stores/")[1].split("/")
                made[kind] = name
            else:
                wallet = json.loads(data)
        self.assertEqual(sorted(made), ["credentials", "dids", "keys"])
        self.assertEqual(len(set(made.values())), 1, "the three stores share the run's name: %s" % made)
        name = made["keys"]
        self.assertEqual((wallet["keyStoreIds"], wallet["credentialStoreIds"], wallet["didStoreId"]),
                         ([name], [name], name), "the wallet is made on this run's stores")
        return name

    def test_each_run_makes_its_wallet_on_stores_of_its_own(self):
        first, calls1 = self.run_step1()
        second, calls2 = self.run_step1()
        self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stderr)
        self.assertEqual(first.stdout, "w-1\n")
        one, two = self.stores(calls1), self.stores(calls2)
        self.assertRegex(one, r"^stranger-[0-9a-f]{16}$")
        self.assertNotEqual(one, two, "a second run must not reuse the first run's stores")

    def test_a_store_walt_id_did_not_create_stops_the_run(self):
        for kind in ("keys", "credentials", "dids"):
            with self.subTest(store=kind):
                r, calls = self.run_step1(FAKE_FAIL="/stores/%s/" % kind)
                self.assertNotEqual(r.returncode, 0, "the run must stop when a store is not created")
                self.assertIn("did not create the %s store" % kind, r.stderr)
                self.assertFalse([c for c in calls if c.startswith("http://waltid.test/wallet ")],
                                 "no wallet is made without its stores")


# Records each copy's destination (and the copied file under its own name) and each restart, in order.
RECORDING_DOCKER = r'''#!/bin/bash
case "$1" in
  cp) echo "cp $3" >> "$FAKE_ROOT/calls.log"; cp "$2" "$FAKE_ROOT/copied-$(basename "$3")" ;;
  restart) echo "restart $2" >> "$FAKE_ROOT/calls.log" ;;
  *) echo "unexpected docker $*" >&2; exit 1 ;;
esac
'''


class FetchGuard(unittest.TestCase):
    """Step 5: the opt-in reaches the service's config directory before the restart that loads it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        (self.root / "bin").mkdir()
        docker = self.root / "bin" / "docker"
        docker.write_text(RECORDING_DOCKER)
        docker.chmod(0o755)
        (self.root / "wallet-service.conf").write_text("publicBaseUrl = \"http://localhost:7006\"\n")
        (self.root / "restart.sh").write_text('set -euo pipefail\nCONTAINER=polaris-waltid\n' + lines(RESTART))

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_opt_in_is_copied_before_the_restart_that_loads_it(self):
        r = subprocess.run(["/bin/bash", str(self.root / "restart.sh")], cwd=self.root, capture_output=True,
                           text=True, timeout=30,
                           env={"PATH": "%s:/usr/bin:/bin" % (self.root / "bin"), "FAKE_ROOT": str(self.root)})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "calls.log").read_text().splitlines(), [
            "cp polaris-waltid:/waltid-wallet-api2/config/wallet-service.conf",
            "cp polaris-waltid:/waltid-wallet-api2/config/network-fetch-guard.conf",
            "restart polaris-waltid"])
        self.assertEqual((self.root / "copied-network-fetch-guard.conf").read_text().splitlines(),
                         ["allowLoopback = false", "allowPrivateNetworks = true", "trustedHostSuffixes = []"])


if __name__ == "__main__":
    unittest.main()
