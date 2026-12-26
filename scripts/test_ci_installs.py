# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Tests for how CI installs its tools on a runner whose apt may reach no Ubuntu archive.

An Ubuntu 26.04 runner's `apt-get update` can fetch packages.microsoft.com and no Ubuntu archive,
so an install of any package dpkg does not already hold fails ("Unable to locate package"). Two
answers, each held here:

- age comes from its release, through scripts/ci-install-age.sh: a pinned URL and SHA-256, only
  age/age and age/age-keygen extracted, both reporting v1.4.0, or nothing installed. The script
  runs as written, with a stand-in curl on PATH that serves a tarball built here.
- every other apt install in .github/workflows runs only when the tool it provides is absent:
  `<probe> || { sudo apt-get update && sudo apt-get install -y <package>; }`, one package to a
  line, with the probe GUARDS names for that package.

And the suite that needs age fails, rather than skips, without it where CI sets
POLARIS_REQUIRE_AGE=1, as each job that installs it for test_secretstore does. The holder wallet's
tests that sign with liboqs do the same under POLARIS_REQUIRE_OQS=1, which the Real PQC job sets.
"""
import hashlib
import io
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

import yaml

_HERE = pathlib.Path(__file__).resolve().parent
ROOT = _HERE.parent
SCRIPT = _HERE / "ci-install-age.sh"
WORKFLOWS = ROOT / ".github" / "workflows"

AGE_URL = "https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz"
AGE_SHA256 = "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd"

#: The probe that guards each package an apt line may install: apt runs only when it fails.
GUARDS = {
    "postgresql-client": "command -v psql > /dev/null",
    "cmake": "command -v cmake > /dev/null",
    "ninja-build": "command -v ninja > /dev/null",
    "wrk": "command -v wrk > /dev/null",
    # The evaluation makes its venv with the system python under sudo; --help would pass without
    # ensurepip, which is what python3-venv provides.
    "python3-venv": 'sudo python3 -m venv "$(mktemp -d)/venv-probe" > /dev/null 2>&1',
}
# Each word between apt and install is an option (starts with -) or a Key=Value word (does not), so a
# line matches one way only and the search takes linear time.
_APT = re.compile(r"\bapt(?:-get)?\b(?:\s+(?:-\S+|[^\s=-][^\s=]*=\S+))*\s+install\b")
_GUARDED = re.compile(r"^\s*(?:run:\s*)?(?P<probe>.+?) \|\| \{ sudo apt-get(?: -o \S+)* update(?: -q)?"
                      r" && sudo apt-get(?: -o \S+)* install -y(?: -q)? (?P<pkg>[a-z0-9.+-]+)"
                      r"(?: > /dev/null)?; \}\s*$")

#: The jobs whose suites include test_secretstore and install age for it.
AGE_TEST_JOBS = ("test-core", "test-coverage-shard", "test-procedures-shard", "test-app-role", "test-zk",
                 "test-trigger-drill", "test-trigger-refusals")


def apt_problems(workflows_dir):
    """Each apt install line under workflows_dir that is not guarded as GUARDS says, as text."""
    out = []
    for wf in sorted(pathlib.Path(workflows_dir).glob("*.y*ml")):
        for n, line in enumerate(wf.read_text().splitlines(), 1):
            if line.lstrip().startswith("#") or not _APT.search(line):
                continue
            m = _GUARDED.match(line)
            if not m:
                out.append(f"{wf.name}:{n}: an apt install that is not one guarded package: {line.strip()}")
            elif m.group("pkg") not in GUARDS:
                out.append(f"{wf.name}:{n}: {m.group('pkg')} is not a package GUARDS names a probe for")
            elif m.group("probe") != GUARDS[m.group("pkg")]:
                out.append(f"{wf.name}:{n}: {m.group('pkg')} is guarded by {m.group('probe')!r}, "
                           f"not {GUARDS[m.group('pkg')]!r}")
    return out


def age_job_problems(ci_text):
    """What is wrong with how ci.yml installs and requires age, as text."""
    out = []
    jobs = yaml.safe_load(ci_text)["jobs"]
    for name, job in jobs.items():
        runs = [s.get("run", "") for s in job.get("steps", [])]
        installs = [i for i, r in enumerate(runs) if "scripts/ci-install-age.sh" in r]
        for i, r in enumerate(runs):
            if re.search(r"\bage-keygen\b", r) and not any(j <= i for j in installs):
                out.append(f"{name}: step {i + 1} runs age-keygen with no scripts/ci-install-age.sh before it")
        if name in AGE_TEST_JOBS:
            if not installs:
                out.append(f"{name}: does not run scripts/ci-install-age.sh")
            if str((job.get("env") or {}).get("POLARIS_REQUIRE_AGE")) != "1":
                out.append(f"{name}: does not set POLARIS_REQUIRE_AGE to 1")
    missing = [j for j in AGE_TEST_JOBS if j not in jobs]
    out += [f"{j}: no such job" for j in missing]
    return out


def _tarball(path, members):
    """A gzip tarball at path holding members {name: text}, each mode 0755; a value ("link", target)
    makes that member a symbolic link to target."""
    with tarfile.open(path, "w:gz") as tf:
        for name, text in members.items():
            if isinstance(text, tuple):
                info = tarfile.TarInfo(name)
                info.type, info.linkname, info.mode = tarfile.SYMTYPE, text[1], 0o777
                tf.addfile(info)
                continue
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            tf.addfile(info, io.BytesIO(data))
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def _tool(version):
    return f"#!/bin/sh\n[ \"$1\" = --version ] && echo {version}\n"


class AgeInstallScript(unittest.TestCase):
    """scripts/ci-install-age.sh as written, against a tarball a stand-in curl serves."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-age-install-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fake = self.tmp / "fakebin"
        self.fake.mkdir()
        self.dest = self.tmp / "dest"
        self.dest.mkdir()
        self.served = self.tmp / "served.tar.gz"
        curl = self.fake / "curl"
        curl.write_text('#!/bin/sh\nout=\nurl=\nwhile [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift 2 ;;'
                        ' --retry) shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac; done\n'
                        'echo "$url" > "$FAKE_CURL_URL"\ncp "$FAKE_CURL_SERVES" "$out"\n')
        curl.chmod(0o755)

    def run_script(self, script=SCRIPT):
        env = {"PATH": f"{self.fake}:{self.dest}:/usr/bin:/bin", "HOME": str(self.tmp),
               "FAKE_CURL_SERVES": str(self.served), "FAKE_CURL_URL": str(self.tmp / "url")}
        return subprocess.run(["bash", str(script), str(self.dest)], env=env, capture_output=True, text=True)

    def pinned_to(self, sha):
        """A copy of the script whose pinned SHA-256 is sha: what a tarball built here needs to
        reach the steps after the checksum."""
        text = SCRIPT.read_text()
        self.assertEqual(text.count(f"AGE_SHA256={AGE_SHA256}\n"), 1)
        copy = self.tmp / "ci-install-age.sh"
        copy.write_text(text.replace(f"AGE_SHA256={AGE_SHA256}\n", f"AGE_SHA256={sha}\n"))
        return copy

    def test_the_pins(self):
        text = SCRIPT.read_text()
        self.assertIn(f"\nAGE_URL={AGE_URL}\n", text)
        self.assertIn(f"\nAGE_SHA256={AGE_SHA256}\n", text)
        self.assertIn("\nAGE_VERSION=v1.4.0\n", text)
        self.assertIn("\nset -euo pipefail\n", text)

    def test_a_good_tarball_installs_age_and_age_keygen_only(self):
        sha = _tarball(self.served, {"age/age": _tool("v1.4.0"), "age/age-keygen": _tool("v1.4.0"),
                                     "age/age-inspect": _tool("v1.4.0"), "age/LICENSE": "license\n"})
        r = self.run_script(self.pinned_to(sha))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ["age", "age-keygen"])
        self.assertEqual((self.tmp / "url").read_text().strip(), AGE_URL)
        self.assertIn(f"{self.dest}/age-keygen reports v1.4.0", r.stdout)

    def test_a_wrong_sha_is_refused_and_installs_nothing(self):
        _tarball(self.served, {"age/age": _tool("v1.4.0"), "age/age-keygen": _tool("v1.4.0")})
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(f"not the pinned {AGE_SHA256}; nothing installed", r.stderr)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_a_tarball_without_age_keygen_is_refused(self):
        sha = _tarball(self.served, {"age/age": _tool("v1.4.0"), "age/age-inspect": _tool("v1.4.0")})
        r = self.run_script(self.pinned_to(sha))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("does not hold both age/age and age/age-keygen; nothing installed", r.stderr)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_a_tarball_without_age_is_refused(self):
        sha = _tarball(self.served, {"age/age-keygen": _tool("v1.4.0")})
        r = self.run_script(self.pinned_to(sha))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_another_age_earlier_on_path_is_refused(self):
        sha = _tarball(self.served, {"age/age": _tool("v1.4.0"), "age/age-keygen": _tool("v1.4.0")})
        (self.fake / "age").write_text(_tool("v1.4.0"))
        (self.fake / "age").chmod(0o755)
        r = self.run_script(self.pinned_to(sha))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(f"PATH resolves age to {self.fake}/age, not {self.dest}/age", r.stderr)

    def test_a_symbolic_link_member_is_refused(self):
        # The link resolves to a working v1.4.0 age, so only the regular-file check refuses it.
        sha = _tarball(self.served, {"age/age": _tool("v1.4.0"), "age/age-keygen": ("link", "age")})
        r = self.run_script(self.pinned_to(sha))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("age/age-keygen in the tarball is not a regular file; nothing installed", r.stderr)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_another_version_is_refused(self):
        sha = _tarball(self.served, {"age/age": _tool("v1.4.0"), "age/age-keygen": _tool("v1.3.1")})
        r = self.run_script(self.pinned_to(sha))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("age/age-keygen reports 'v1.3.1', not v1.4.0; nothing installed", r.stderr)
        self.assertEqual(list(self.dest.iterdir()), [])


class SecretstoreRequiresAge(unittest.TestCase):
    """test_secretstore's age class skips without age, and fails without it under POLARIS_REQUIRE_AGE=1."""

    def run_suite(self, require):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-age-path-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "age").write_text(_tool("v1.4.0"))  # age on PATH, age-keygen not
        (tmp / "age").chmod(0o755)
        env = {k: v for k, v in os.environ.items() if k != "POLARIS_REQUIRE_AGE"}
        env["PATH"] = str(tmp)
        if require:
            env["POLARIS_REQUIRE_AGE"] = "1"
        return subprocess.run([sys.executable, "-B", "-m", "unittest", "test_secretstore.AgeBackendTests"],
                              cwd=ROOT / "polaris_web", env=env, capture_output=True, text=True)

    def test_required_and_age_keygen_absent_fails(self):
        r = self.run_suite(require=True)
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertIn("POLARIS_REQUIRE_AGE=1, but age or age-keygen is not on PATH", r.stderr)

    def test_not_required_and_age_keygen_absent_skips(self):
        r = self.run_suite(require=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stderr, r"OK \(skipped=\d+\)")


class WalletRequiresLiboqs(unittest.TestCase):
    """test_wallet's tests that sign with liboqs skip without it, and fail without it under POLARIS_REQUIRE_OQS=1."""

    # A test that carries the guard, a class that does (five tests), and a test that needs no library.
    NAMES = ("HolderWalletTests.test_a_refused_registration_leaves_no_key", "ProveMembershipFromAnInstanceTests",
             "HolderWalletTests.test_a_mistyped_code_never_leaves_the_device")

    def run_suite(self, require):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-no-liboqs-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "oqs.py").write_text('raise ImportError("no liboqs here")\n')  # found first, installed or not
        env = {k: v for k, v in os.environ.items() if k != "POLARIS_REQUIRE_OQS"}
        env["PYTHONPATH"] = str(tmp)
        if require:
            env["POLARIS_REQUIRE_OQS"] = "1"
        return subprocess.run([sys.executable, "-B", "-m", "unittest", *("test_wallet." + n for n in self.NAMES)],
                              cwd=_HERE, env=env, capture_output=True, text=True)

    def test_required_and_liboqs_absent_fails(self):
        r = self.run_suite(require=True)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(r.stderr.count("AssertionError: POLARIS_REQUIRE_OQS=1, but liboqs-python cannot be imported"), 6,
                         r.stderr)
        self.assertRegex(r.stderr, r"Ran 7 tests in .*\n\nFAILED \(failures=6\)")

    def test_not_required_and_liboqs_absent_skips(self):
        r = self.run_suite(require=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stderr, r"Ran 7 tests in .*\n\nOK \(skipped=6\)")


class WorkflowInstalls(unittest.TestCase):
    def test_every_apt_install_is_guarded(self):
        self.assertEqual(apt_problems(WORKFLOWS), [])

    def test_the_apt_check_finds_each_unguarded_form(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-apt-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        good = "          command -v psql > /dev/null || { sudo apt-get update && sudo apt-get install -y postgresql-client; }\n"
        for bad, expect in [
            ("          sudo apt-get install -y postgresql-client age\n", "not one guarded package"),
            ("          sudo apt-get install -y age > /dev/null\n", "not one guarded package"),
            ("        run: sudo apt-get update && sudo apt-get install -y postgresql-client\n", "not one guarded package"),
            ("          sudo apt-get -o Acquire::Retries=3 install -y -q wrk\n", "not one guarded package"),
            ("          command -v psql > /dev/null || { sudo apt-get update && sudo apt-get install -y cmake; }\n",
             "cmake is guarded by 'command -v psql > /dev/null'"),
            ("          command -v age > /dev/null || { sudo apt-get update && sudo apt-get install -y age; }\n",
             "age is not a package GUARDS names"),
            ("          python3 -m venv --help > /dev/null || { sudo apt-get update && sudo apt-get install -y python3-venv; }\n",
             "python3-venv is guarded by"),
        ]:
            (tmp / "w.yml").write_text("steps:\n" + good + bad)
            found = apt_problems(tmp)
            self.assertEqual(len(found), 1, (bad, found))
            self.assertIn(expect, found[0])
            self.assertTrue(found[0].startswith("w.yml:3: "), found[0])
        (tmp / "w.yml").write_text("steps:\n" + good + "          # sudo apt-get install -y age\n")
        self.assertEqual(apt_problems(tmp), [])

    def test_the_apt_search_takes_linear_time(self):
        # A run of words that an option and a Key=Value argument could each claim; the earlier
        # pattern took about 1 s at 22 repetitions and doubled with each one more.
        line = "apt" + " -=! -!" * 26 + " x"
        start = time.perf_counter()
        self.assertIsNone(_APT.search(line))
        self.assertLess(time.perf_counter() - start, 0.5)
        for found in ("sudo apt-get -o Acquire::Retries=3 install -y -q wrk",
                      "apt-get -q -o Dpkg::Options::=--force-confold install foo",
                      "sudo apt install -y age"):
            self.assertTrue(_APT.search(found), found)
        for missed in ("sudo apt-get update", "apt-cache policy"):
            self.assertIsNone(_APT.search(missed), missed)

    def test_age_is_installed_where_it_is_used_and_required_where_it_is_tested(self):
        self.assertEqual(age_job_problems((WORKFLOWS / "ci.yml").read_text()), [])

    def test_the_age_job_check_detects_each_gap(self):
        ci = (WORKFLOWS / "ci.yml").read_text()
        install = "          bash scripts/ci-install-age.sh\n"
        self.assertGreaterEqual(ci.count(install), 7)
        dropped = ci.replace(install, "", 1)
        self.assertTrue(any("does not run scripts/ci-install-age.sh" in p for p in age_job_problems(dropped)))
        keygen = "          bash scripts/ci-install-age.sh\n          age-keygen -o /tmp/ci-age.identity"
        self.assertEqual(ci.count(keygen), 1)
        self.assertIn("runs age-keygen with no scripts/ci-install-age.sh before it",
                      " ".join(age_job_problems(ci.replace(keygen, "          age-keygen -o /tmp/ci-age.identity"))))
        req = "      POLARIS_REQUIRE_AGE: '1'\n"
        self.assertEqual(ci.count(req), 7)
        self.assertIn("does not set POLARIS_REQUIRE_AGE to 1",
                      " ".join(age_job_problems(ci.replace(req, "", 1))))


if __name__ == "__main__":
    unittest.main()
