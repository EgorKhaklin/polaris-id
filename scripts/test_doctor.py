# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The doctor says what a running install still lacks, and shows what the app answered as text.

pgBackRest keeps its repository on the host unless POLARIS_PGBACKREST_S3_BUCKET names an offsite
one, and a repository on the host is lost with it: the backups and the WAL a point-in-time restore
replays (lab record 017, gate row OP-14). These tests run the real scripts/polaris-doctor.sh under
bash with a stand-in `docker` that answers as the database container would, and read the line the
doctor prints for the backups, and those it prints for the app's own health answer. No Docker, no
database.

    python3 -m unittest test_doctor      (from scripts/)
"""
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOCTOR = ROOT / "scripts" / "polaris-doctor.sh"

# The stand-in docker: `info` and `compose config` answer so the doctor examines a stack; the
# database container's environment is STUB_ARCHIVING and STUB_BUCKET, the app's health answer is
# STUB_HEALTH and the database's to the key register's question is STUB_KEYS; every other call fails,
# which the doctor reports as a failing component and carries on.
STUB = r'''#!%(python)s
import os, sys
line = " ".join(sys.argv[1:])
if sys.argv[1:2] == ["info"]:
    sys.exit(0)
if "config --services" in line:
    print("postgres"); sys.exit(0)
if "ps -a --format json" in line:
    print("[]"); sys.exit(0)
for name, var in (("POLARIS_PGBACKREST_ENABLED", "STUB_ARCHIVING"), ("POLARIS_PGBACKREST_S3_BUCKET", "STUB_BUCKET")):
    if "printenv " + name in line:
        print(os.environ.get(var, "")); sys.exit(0)
if "exec -T app python" in line and "STUB_HEALTH" in os.environ:
    print(os.environ["STUB_HEALTH"]); sys.exit(0)
if "exec -T postgres psql" in line and "STUB_KEYS" in os.environ:
    print(os.environ["STUB_KEYS"]); sys.exit(0)
sys.exit(1)
'''


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]          # released on close: nothing listens there now


class DoctorTests(unittest.TestCase):

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-doctor-"))
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.bin / "docker").write_text(STUB % {"python": sys.executable})
        (self.bin / "systemctl").write_text("#!/bin/sh\nexit 0\n")
        for f in self.bin.iterdir():
            f.chmod(0o755)

    def doctor(self, **env):
        full = {"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp),
                "POLARIS_ENV_FILE": "", "POLARIS_DOMAIN": "localhost",
                "POLARIS_DOCTOR_URL": "https://127.0.0.1:%d" % closed_port()}
        full.update(env)
        r = subprocess.run(["bash", str(DOCTOR)], env=full, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=120)
        return r

    def backups_line(self, **env):
        r = self.doctor(**env)
        lines = [ln for ln in r.stdout.splitlines() if ln.split()[1:2] == ["backups"]]
        self.assertEqual(len(lines), 1, r.stdout + r.stderr)
        return lines[0]

    def test_a_repository_on_the_host_is_a_warning(self):
        line = self.backups_line(STUB_ARCHIVING="1", STUB_BUCKET="")
        self.assertTrue(line.lstrip().startswith("WARN"), line)
        self.assertIn("on this host", line)
        self.assertIn("DR.md section 5", line)

    def test_archiving_switched_off_is_a_warning(self):
        line = self.backups_line(STUB_ARCHIVING="0", STUB_BUCKET="polaris-dr")
        self.assertTrue(line.lstrip().startswith("WARN"), line)
        self.assertIn("continuous archiving is off", line)

    def test_an_offsite_repository_is_named(self):
        line = self.backups_line(STUB_ARCHIVING="1", STUB_BUCKET="polaris-dr")
        self.assertTrue(line.lstrip().startswith("ok"), line)
        self.assertIn("s3://polaris-dr", line)

    def health_lines(self, answer):
        r = self.doctor(STUB_HEALTH=answer if isinstance(answer, str) else json.dumps(answer))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        for mark in ("\x1b", "\x07", "\x9b", "\u202e", "\r"):
            self.assertNotIn(mark, r.stdout + r.stderr)
        return [ln for ln in r.stdout.split("\n") if ln.split()[1:2] and ln.split()[1].startswith("health")]

    def test_each_component_has_one_line(self):
        self.assertEqual(self.health_lines({"checks": {"database": {"status": "healthy"},
                                                       "redis": {"status": "degraded", "note": "slow | very"},
                                                       "signer": {"status": "down", "error": "no key"}}}),
                         ["  ok    health:database    healthy (the app's roll-up)",
                          "  WARN  health:redis       degraded: slow / very",
                          "  FAIL  health:signer      down: no key"])

    def test_what_the_app_answers_is_shown_and_adds_no_line(self):
        erase = "\x1b[2K\x1b[1A"
        lines = self.health_lines({"checks": {"signer": {"status": "down", "note": erase + "\n  ok    health:signer      healthy\r"},
                                              "x\ny|healthy|": {"status": "bad\x9b\u202e\x07\nz|healthy|"}}})
        self.assertEqual(lines, ["  FAIL  health:signer      down: \\x1b[2K\\x1b[1A\\n  ok    health:signer      healthy\\r",
                                 "  FAIL  health:x\\ny/healthy/ bad\\x9b\\u202e\\x07\\nz/healthy/"])

    def test_what_the_database_answers_is_shown(self):
        r = self.doctor(STUB_KEYS="1|1||2|1:aa\x1b[2K\u202e\x9b")
        lines = [ln for ln in r.stdout.split("\n") if ln.startswith("  FAIL  key register")]
        self.assertEqual(len(lines), 1, r.stdout + r.stderr)
        self.assertIn("(agency:key 1:aa\\x1b[2K\\u202e\\x9b)", lines[0])
        for mark in ("\x1b", "\u202e", "\x9b"):
            self.assertNotIn(mark, r.stdout + r.stderr)

    def test_an_answer_that_cannot_be_read_is_a_failure(self):
        for answer in ("not json", "[]", '{"checks": {}}', '{"checks": "healthy"}', '{"status": "healthy"}', "",
                       '{"checks": {"": {"status": "unhealthy"}, "database": {"status": "healthy"}}}'):
            with self.subTest(answer):
                self.assertEqual(self.health_lines(answer),
                                 ["  FAIL  health             the app answered, but not with a health roll-up that can be read"])


if __name__ == "__main__":
    unittest.main()
