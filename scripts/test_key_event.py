# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""An install's last steps are one command each: the signing key, and a relying party.

Under real signing every relying-party route refuses a credential whose key its authority had not
registered when it signed (KEY-CEREMONY.md), and no install path registered one: a fresh install's
relying-party API refused its own credentials. `polaris-key-event.sh register AGENCY --current`
reads the key from the running app's custody, registers an authority's first key, and never rotates. On
the Docker stack the documented `polaris rp-register` could not reach the database as its owner;
`polaris-rp-register.sh` runs the CLI's statements there. These tests run the real scripts under
bash with a stand-in `docker` that answers as the stack would and records every call. No Docker,
no database.

    python3 -m unittest test_key_event      (from scripts/)
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
KEY_EVENT = ROOT / "scripts" / "polaris-key-event.sh"
RP_REGISTER = ROOT / "scripts" / "polaris-rp-register.sh"
REGISTRATION_CODE = ROOT / "scripts" / "polaris-registration-code.sh"
ROTATE_SECRET = ROOT / "scripts" / "polaris-rotate-secret.sh"
DOCKER_INIT = ROOT / "polaris_web" / "docker-init.sh"
KEY = "ab" * 1952                           # an ML-DSA-65 public key's length in hex: 3904
OTHER = "cd" * 1952

# The stand-in docker: `compose ... exec -T app python ...` answers as the app would and
# `compose ... exec -T postgres psql ...` as the database; every call (its argv and its stdin) is
# appended to calls.jsonl, so a test reads exactly what reached the stack.
STUB = r'''#!%(python)s
import json, os, sys
args = sys.argv[1:]
stdin = "" if sys.stdin.isatty() else sys.stdin.read()
with open(os.environ["STUB_LOG"], "a") as f:
    f.write(json.dumps({"argv": args, "stdin": stdin}) + "\n")
line = " ".join(args)
if args[0] == "network":                        # the host's image lock (polaris-host-lock.sh)
    if args[1] in ("create", "ls"):
        print("lock-network")
    sys.exit(0)
if args[0] == "compose" and "ps" in args:
    print("running"); sys.exit(0)
if "psql" in line and "ALTER USER" in line + stdin:
    if os.environ.get("STUB_REFUSE"):
        sys.exit(3)
    print("ALTER ROLE"); sys.exit(0)
if "custody.py public-key" in line:
    if not os.environ.get("STUB_PK"):
        sys.stderr.write("custody: no signing key is configured\n"); sys.exit(3)
    if os.environ.get("STUB_BANNER"):
        print("liboqs-python faulthandler is disabled")
    print(os.environ["STUB_PK"]); sys.exit(0)
if "generate_password_hash" in line:
    print(os.environ.get("STUB_HASH", "scrypt:32768:8:1$" + "s" * 16 + "$" + "0" * 128)); sys.exit(0)
if "psql" in line and "uc_create_registration_code" in stdin:
    if os.environ.get("STUB_REFUSE"):
        sys.stderr.write("ERROR:  no live credential has this value\n"); sys.exit(3)
    print("logged" if os.environ.get("STUB_LOGGED") else "2027-01-22 09:00"); sys.exit(0)
if "psql" in line:
    if "FROM AuthorityKeyCurrent" in stdin:     # --current's read: the key's status|events|active keys
        print(os.environ.get("STUB_STATE", "none|0|")); sys.exit(0)
    if "INSERT INTO RelyingParty" in stdin:
        if os.environ.get("STUB_REFUSE"):
            sys.stderr.write("ERROR:  refused\n"); sys.exit(3)
        print("42"); sys.exit(0)
    if "INSERT INTO AuthorityKeyEvent" in stdin:
        print("recorded key event #7"); sys.exit(0)
sys.stderr.write("stub docker: unexpected call: %%s\n" %% line); sys.exit(99)
'''


class _Base(unittest.TestCase):

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-key-event-"))
        self.log = self.tmp / "calls.jsonl"
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.bin / "docker").write_text(STUB % {"python": sys.executable})
        # The loader asks systemd which configuration the unit runs; this host runs none.
        (self.bin / "systemctl").write_text("#!/bin/sh\nexit 0\n")
        for f in self.bin.iterdir():
            f.chmod(0o755)

    def run_script(self, script, *args, **env):
        full = {"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp),
                "STUB_LOG": str(self.log), "POLARIS_ENV_FILE": ""}       # set and empty: no file
        full.update(env)
        # stdin closed: a call that sends nothing must read nothing, not wait on the runner's own input.
        return subprocess.run(["bash", str(script), *args], env=full, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=60)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def inserts(self, table):
        return [c for c in self.calls() if ("INSERT INTO %s" % table) in c["stdin"]]

    @staticmethod
    def var(call, name):
        """The value a psql -v NAME=VALUE argument carried."""
        argv = call["argv"]
        for i, a in enumerate(argv):
            if a == "-v" and i + 1 < len(argv) and argv[i + 1].startswith(name + "="):
                return argv[i + 1].split("=", 1)[1]
        return None


class RegisterCurrentTests(_Base):

    def test_the_key_is_read_from_the_app_and_registered(self):
        r = self.run_script(KEY_EVENT, "register", "1", "--current", STUB_PK=KEY)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        [ins] = self.inserts("AuthorityKeyEvent")
        self.assertEqual(self.var(ins, "pk"), KEY)
        self.assertEqual(self.var(ins, "ev"), "registered")
        self.assertEqual(self.var(ins, "agency"), "1")
        self.assertIn("--current", self.var(ins, "note"))
        self.assertEqual(self.var(ins, "first"), "1")
        read = [c for c in self.calls() if "custody.py public-key" in " ".join(c["argv"])]
        self.assertEqual(len(read), 1)
        self.assertIn("--agency 1", " ".join(read[0]["argv"]))

    def test_a_banner_on_stdout_is_not_taken_for_the_key(self):
        r = self.run_script(KEY_EVENT, "register", "1", "--current", STUB_PK=KEY, STUB_BANNER="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.var(self.inserts("AuthorityKeyEvent")[0], "pk"), KEY)

    def test_a_key_already_active_is_left_alone(self):
        r = self.run_script(KEY_EVENT, "register", "1", "--current", STUB_PK=KEY, STUB_STATE="active|1|" + KEY)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("already registered", r.stdout)
        self.assertEqual(self.inserts("AuthorityKeyEvent"), [])

    def test_another_active_key_is_never_rotated_by_the_script(self):
        r = self.run_script(KEY_EVENT, "register", "1", "--current", STUB_PK=KEY, STUB_STATE="none|1|" + OTHER)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("rotation", r.stderr)
        self.assertEqual(self.inserts("AuthorityKeyEvent"), [])

    def test_a_key_that_signed_before_its_registration_is_extended_back(self):
        r = self.run_script(KEY_EVENT, "register", "1", "--current", STUB_PK=KEY,
                            STUB_STATE="active|1|" + KEY + "|true")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("extending it back", r.stdout)
        [ins] = self.inserts("AuthorityKeyEvent")
        self.assertEqual(self.var(ins, "first"), "1")

    def test_an_ended_key_is_never_registered_again(self):
        for status in ("retired", "compromised"):
            with self.subTest(status):
                r = self.run_script(KEY_EVENT, "register", "1", "--current", STUB_PK=KEY, STUB_STATE=status + "|2|")
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("never registered again", r.stderr)
                self.assertEqual(self.inserts("AuthorityKeyEvent"), [])

    def test_a_key_after_the_first_is_the_ceremonys(self):
        r = self.run_script(KEY_EVENT, "register", "1", "--current", STUB_PK=KEY, STUB_STATE="none|2|")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("first key", r.stderr)
        self.assertEqual(self.inserts("AuthorityKeyEvent"), [])

    def test_no_key_in_the_app_is_refused(self):
        r = self.run_script(KEY_EVENT, "register", "1", "--current")      # placeholder profile
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.inserts("AuthorityKeyEvent"), [])

    def test_a_key_of_no_accepted_length_is_refused(self):
        r = self.run_script(KEY_EVENT, "register", "1", "--current", STUB_PK="ab" * 100)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.inserts("AuthorityKeyEvent"), [])

    def test_current_is_for_registration_only_and_dates_itself(self):
        for args in (("retire", "1", "--current"), ("compromise", "1", "--current"),
                     ("register", "1", "--current", "--effective-at", "2026-01-01T00:00:00")):
            with self.subTest(args):
                r = self.run_script(KEY_EVENT, *args, STUB_PK=KEY)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(self.inserts("AuthorityKeyEvent"), [])

    def test_a_key_named_by_its_hex_still_registers_without_asking_the_app(self):
        r = self.run_script(KEY_EVENT, "register", "1", OTHER.upper())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.var(self.inserts("AuthorityKeyEvent")[0], "pk"), OTHER)
        self.assertEqual(self.var(self.inserts("AuthorityKeyEvent")[0], "first"), "0")
        self.assertFalse([c for c in self.calls() if "custody.py" in " ".join(c["argv"])])


class RelyingPartyTests(_Base):

    WHY = "the bank that verifies credentials at account opening"

    def test_a_party_is_registered_with_the_clis_statement(self):
        r = self.run_script(RP_REGISTER, "First Bank", "--justification", self.WHY, "--scope", "verify",
                            "--rate-limit-per-min", "60", "--required-enrollment", "ENROLLED",
                            "--required-context", "3", "--require-holder-key")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        [ins] = self.inserts("RelyingParty")
        for name, want in (("org", "First Bank"), ("scope", "verify"), ("rate", "60"), ("holder_key", "true"),
                           ("enroll", "ENROLLED"), ("ctx", "3"), ("why", self.WHY)):
            self.assertEqual(self.var(ins, name), want, name)
        self.assertRegex(self.var(ins, "cid"), r"\Arp_[0-9a-f]{24}\Z")
        self.assertTrue(self.var(ins, "h").startswith("scrypt:"))
        self.assertIn("polaris.actor", ins["stdin"])
        self.assertIn("polaris.justification", ins["stdin"])
        self.assertIn("registered relying party #42: First Bank", r.stdout)

    def test_the_secret_is_shown_once_and_never_on_a_command_line(self):
        r = self.run_script(RP_REGISTER, "First Bank", "--justification", self.WHY)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        secret = re.search(r"client_secret: (\S+)", r.stdout).group(1)
        [hashed] = [c for c in self.calls() if "generate_password_hash" in " ".join(c["argv"])]
        self.assertEqual(hashed["stdin"], secret, "the secret is hashed from stdin")
        for c in self.calls():
            self.assertNotIn(secret, " ".join(c["argv"]))
            if "generate_password_hash" not in " ".join(c["argv"]):
                self.assertNotIn(secret, c["stdin"], "only the hashing call receives the secret")

    def test_a_short_reason_is_refused_before_the_stack_is_asked(self):
        r = self.run_script(RP_REGISTER, "First Bank", "--justification", "   because   ")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.calls(), [])

    def test_an_unknown_scope_or_option_is_usage(self):
        for args in (("First Bank", "--justification", self.WHY, "--scope", "everything"),
                     ("First Bank", "--justification", self.WHY, "--rate-limit-per-min", "fast"),
                     ("--justification", self.WHY)):
            with self.subTest(args):
                r = self.run_script(RP_REGISTER, *args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(self.calls(), [])

    def test_an_answer_whose_last_line_is_not_one_hash_registers_nothing(self):
        good = "scrypt:32768:8:1$" + "s" * 16 + "$" + "0" * 128
        for answer in ("scrypt:32768:8:1$salt$" + "0" * 16, good.replace("32768:8", "2:1"), good + "\nSELECT 1;", good + "'); --", "x" + good, ""):
            with self.subTest(answer):
                r = self.run_script(RP_REGISTER, "First Bank", "--justification", self.WHY, STUB_HASH=answer)
                self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertFalse([c for c in self.calls() if "INSERT INTO RelyingParty" in c["stdin"]])

    def test_a_refusal_by_the_database_is_an_error(self):
        r = self.run_script(RP_REGISTER, "First Bank", "--justification", self.WHY, STUB_REFUSE="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("client_secret", r.stdout)


class RegistrationCodeTests(_Base):
    """The one-time code a holder registers their key with, made on the stack as polaris_registrar."""

    def test_a_code_is_printed_once_and_the_database_gets_only_its_key(self):
        r = self.run_script(REGISTRATION_CODE, "TKN-1", "--days", "7")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        code, = re.findall(r"\b(?:[0-9A-Z]{4}-){6}[0-9A-Z]{3}\b", r.stdout)
        [call] = self.calls()
        argv = " ".join(call["argv"])
        self.assertIn("-U polaris_registrar", argv)
        self.assertEqual((self.var(call, "credential"), self.var(call, "days")), ("TKN-1", "7"))
        spec = importlib.util.spec_from_file_location("polaris_wallet", ROOT / "scripts" / "polaris-wallet.py")
        wallet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wallet)
        key = wallet._registration_code_key(code).hex()
        self.assertIn("decode('%s', 'hex')" % key, call["stdin"])
        self.assertNotIn(key, argv, "the key is as good as the code, and a command line is readable by others")
        for sent in (argv, call["stdin"]):
            self.assertNotIn(code, sent)
            self.assertNotIn(code.replace("-", ""), sent)
        self.assertLess(call["stdin"].index("log_statement"), call["stdin"].index(key),
                        "the logging settings are read before the key is sent")
        for name in ("debug_print_parse", "debug_print_rewritten", "debug_print_plan"):
            self.assertRegex(call["stdin"].split(key)[0], r"(?m)^SET %s = off;$" % name,
                             "a printed plan holds the key it was sent")
        self.assertIn("until 2027-01-22 09:00 UTC", r.stdout)

    def test_two_codes_are_never_the_same(self):
        shown = {re.findall(r"\b(?:[0-9A-Z]{4}-){6}[0-9A-Z]{3}\b", self.run_script(REGISTRATION_CODE, "TKN-1").stdout)[0]
                 for _ in range(3)}
        self.assertEqual(len(shown), 3)

    def test_no_code_is_shown_when_none_was_made(self):
        for env, said in (({"STUB_REFUSE": "1"}, "polaris-rotate-secret.sh polaris_registrar_password"),
                          ({"STUB_LOGGED": "1"}, "SECRETS.md")):
            with self.subTest(**env):
                r = self.run_script(REGISTRATION_CODE, "TKN-1", **env)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertEqual(r.stdout, "")
                self.assertIn(said, r.stderr)

    def _rotate(self, **env):
        secrets_dir = self.tmp / "secrets"
        secrets_dir.mkdir(exist_ok=True)
        (secrets_dir / "polaris_registrar_password").write_text("the-old-password\n")
        r = self.run_script(ROTATE_SECRET, "polaris_registrar_password", POLARIS_SECRETS_DIR=str(secrets_dir), **env)
        return r, (secrets_dir / "polaris_registrar_password").read_text().strip()

    def test_the_logins_password_reaches_the_server_as_its_verifier(self):
        """The statement that sets it is one a server may log, and its command line is one others can
        read; so neither holds the password."""
        r, password = self._rotate()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(password, "^[0-9a-f]{64}$")
        for call in self.calls():
            for sent in (" ".join(call["argv"]), call["stdin"]):
                self.assertNotIn(password, sent)
        alter, = [c["stdin"] for c in self.calls() if "ALTER USER" in c["stdin"]]
        m = re.fullmatch(r"ALTER USER polaris_registrar WITH PASSWORD "
                         r"'SCRAM-SHA-256\$(\d+):([\w+/=]+)\$([\w+/=]+):([\w+/=]+)' LOGIN;\n", alter)
        self.assertIsNotNone(m, alter)
        salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(m[2]), int(m[1]))
        client, server = (hmac.new(salted, b"%s Key" % who, hashlib.sha256).digest() for who in (b"Client", b"Server"))
        self.assertEqual((m[3], m[4]), (base64.b64encode(hashlib.sha256(client).digest()).decode(),
                                        base64.b64encode(server).decode()), "the verifier of the password in the file")

    def test_the_file_keeps_the_old_password_when_the_server_was_not_told(self):
        r, password = self._rotate(STUB_REFUSE="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(password, "the-old-password")
        (self.bin / "python3").write_text("#!/bin/sh\nexit 1\n")      # no verifier could be made
        (self.bin / "python3").chmod(0o755)
        self.log.unlink()
        r, password = self._rotate()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(password, "the-old-password")
        self.assertEqual([c for c in self.calls() if "ALTER USER" in " ".join(c["argv"]) + c["stdin"]], [])

    def test_usage(self):
        for args in ((), ("--days", "7"), ("TKN-1", "--days"), ("TKN-1", "--days", "x"), ("TKN-1", "more")):
            with self.subTest(args=args):
                self.assertEqual(self.run_script(REGISTRATION_CODE, *args).returncode, 2)
        self.assertEqual(self.calls(), [])


# The stand-in psql of the classes below: it runs the real one on the test's own server, and reads the
# process list while that runs.
SERVER_PSQL = r'''#!%(python)s
import os, subprocess, sys
sent = b"" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.buffer.read()
p = subprocess.Popen([os.environ["STUB_PSQL"], "-X", "-h", os.environ["STUB_SOCKET"], "-p", os.environ["STUB_PORT"]]
                     + sys.argv[1:], stdin=subprocess.PIPE)
with open(os.environ["STUB_LOG"], "ab") as f:
    f.write(subprocess.run(["ps", "-axww", "-o", "args="], capture_output=True, check=True).stdout)
p.communicate(sent)
sys.exit(p.returncode)
'''

# And the stand-in docker: `compose exec -T postgres psql ...` is that psql. The other calls answer that all is well.
SERVER_DOCKER = r'''#!%(python)s
import os, sys
args = sys.argv[1:]
if args[0] == "network":
    print("lock-network" if args[1] in ("create", "ls") else "")
elif "ps" in args:
    print("running")
elif "psql" in args:
    if os.environ.get("STUB_LOSES") == "the statement":     # as `docker compose exec -T` does when its input is lost
        os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    if os.environ.get("STUB_LOSES") == "the answer":
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
    os.execvp("psql", args[args.index("psql"):])
'''


def _server_programs():
    """The folder that holds initdb and pg_ctl, or None."""
    beside = [os.path.dirname(os.path.realpath(found)) for found in map(shutil.which, ("initdb", "pg_ctl")) if found]
    for folder in beside + sorted(map(str, pathlib.Path("/usr/lib/postgresql").glob("*/bin")), reverse=True):
        if all(os.access(os.path.join(folder, x), os.X_OK) for x in ("initdb", "pg_ctl", "psql")):
            return folder
    return None


class PasswordsOnAServerTests(_Base):
    """The two scripts that set a role's password, against a PostgreSQL server of this test's own, which logs
    its statements and asks every login over TCP for its password."""

    FIRST = "the-first-password-of-this-test"

    def setUp(self):
        super().setUp()
        programs = _server_programs()
        if programs is None:
            self.assertFalse(os.environ.get("CI"), "CI has to run this test, and finds no PostgreSQL server programs")
            self.skipTest("needs PostgreSQL's server programs (initdb, pg_ctl)")
        self.programs = pathlib.Path(programs)
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="polaris-rot-", dir="/tmp"))   # a socket's path has to be short
        self.addCleanup(shutil.rmtree, self.home)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = str(s.getsockname()[1])
        self.server_log = self.home / "server.log"
        (self.home / "first").write_text(self.FIRST + "\n")
        self.program("initdb", "-D", self.home / "data", "-U", "postgres", "--auth-local=trust", "--auth-host=scram-sha-256",
                     "--pwfile", self.home / "first", "--no-sync")
        self.program("pg_ctl", "-D", self.home / "data", "-l", self.server_log, "-w", "-o",
                     "-c listen_addresses=127.0.0.1 -c port=%s -c unix_socket_directories=%s -c log_statement=ddl -c fsync=off"
                     % (self.port, self.home), "start")
        self.addCleanup(self.program, "pg_ctl", "-D", self.home / "data", "-m", "immediate", "-w", "stop")
        self.sql("CREATE DATABASE polaris")
        for name, text in (("docker", SERVER_DOCKER), ("psql", SERVER_PSQL)):
            (self.bin / name).write_text(text % {"python": sys.executable})
            (self.bin / name).chmod(0o755)
        self.secrets = self.tmp / "secrets"
        self.secrets.mkdir()
        self.server = {"STUB_SOCKET": str(self.home), "STUB_PORT": self.port, "STUB_PSQL": str(self.programs / "psql")}

    def sql(self, *statements):
        self.program("psql", "-X", "-q", "-h", self.home, "-p", self.port, "-U", "postgres", "-v", "ON_ERROR_STOP=1",
                     *[x for s in statements for x in ("-c", s)])

    def program(self, name, *args):
        r = subprocess.run([str(self.programs / name), *map(str, args)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=60) if name != "pg_ctl" else \
            subprocess.run([str(self.programs / name), *map(str, args)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=60)       # the server keeps what it inherits open
        self.assertEqual(r.returncode, 0, "%s: %s" % (name, r.stdout))

    def signs_in(self, role, password, database="dbname=polaris", ask="SELECT current_user"):
        r = subprocess.run([str(self.programs / "psql"), "-X", "-h", "127.0.0.1", "-p", self.port, "-U", role, "-d", database,
                            "-Atc", ask], env={"PGPASSWORD": password, "PATH": os.environ["PATH"]},
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        if r.returncode:
            self.assertIn("password authentication failed", r.stderr)
        return r.returncode == 0

    def assertOnlyItsVerifierWasSent(self, statement, password, said):
        logged = [x for x in self.server_log.read_text().splitlines() if statement in x]
        self.assertEqual(len(logged), 1, "the server logs the statement once, or this test reads nothing")
        processes = self.log.read_text()
        self.assertIn("%s -" % (self.bin / "psql"), processes, "the list is read while the script waits for psql, or this test reads nothing")
        for where, text in (("the server's log", self.server_log.read_text()), ("the process list", processes),
                            ("the script's output", said)):
            self.assertNotIn(password, text, "%s holds the password" % where)
        self.assertIn("PASSWORD 'SCRAM-SHA-256$", logged[0])

    def test_a_rotated_password_is_in_no_log_and_in_no_process_list(self):
        self.sql(*["CREATE ROLE %s LOGIN PASSWORD '%s'" % (role, self.FIRST) for role in ("polaris_app", "polaris_registrar")])
        for secret, role in (("polaris_db_password", "polaris_app"), ("polaris_db_root_password", "postgres"),
                             ("polaris_registrar_password", "polaris_registrar")):
            with self.subTest(role):
                self.assertTrue(self.signs_in(role, self.FIRST))
                (self.secrets / secret).write_text(self.FIRST + "\n")
                r = self.run_script(ROTATE_SECRET, secret, POLARIS_SECRETS_DIR=str(self.secrets), **self.server)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                password = (self.secrets / secret).read_text().strip()
                self.assertRegex(password, "^[0-9a-f]{64}$")
                self.assertOnlyItsVerifierWasSent("ALTER USER %s " % role, password, r.stdout + r.stderr)
                self.assertTrue(self.signs_in(role, password), "the new password is refused")
                self.assertFalse(self.signs_in(role, self.FIRST), "the old password still opens the database")

    def test_the_file_changes_only_when_the_database_confirms_the_new_password(self):
        """The statement does not reach the server, or its answer does not come back."""
        roles = (("polaris_db_password", "polaris_app"), ("polaris_db_root_password", "postgres"),
                 ("polaris_registrar_password", "polaris_registrar"))
        self.sql(*["CREATE ROLE %s LOGIN PASSWORD '%s'" % (role, self.FIRST) for role in ("polaris_app", "polaris_registrar")])
        for lost, old_signs_in in (("the statement", True), ("the answer", False)):
            for secret, role in roles:
                with self.subTest(role, lost=lost):
                    (self.secrets / secret).write_text(self.FIRST + "\n")
                    r = self.run_script(ROTATE_SECRET, secret, POLARIS_SECRETS_DIR=str(self.secrets), STUB_LOSES=lost, **self.server)
                    self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                    self.assertIn("the database did not confirm the new password; %s keeps the old one" % (self.secrets / secret), r.stderr)
                    self.assertIn("\\password %s " % role, r.stderr)
                    self.assertNotIn("Nothing was changed", r.stderr)
                    self.assertNotIn("rotated", r.stdout)
                    self.assertEqual((self.secrets / secret).read_text(), self.FIRST + "\n")
                    self.assertEqual(self.signs_in(role, self.FIRST), old_signs_in)

    def test_without_python3_the_script_says_so_and_touches_nothing(self):
        tools = self.tmp / "tools"
        tools.mkdir()
        for folder in ("/usr/bin", "/bin"):
            for name in os.listdir(folder):
                if not name.startswith("python") and not (tools / name).is_symlink():
                    (tools / name).symlink_to(os.path.join(folder, name))
        for secret in ("polaris_db_password", "polaris_db_root_password", "polaris_registrar_password"):
            with self.subTest(secret):
                (self.secrets / secret).write_text(self.FIRST + "\n")
                r = self.run_script(ROTATE_SECRET, secret, POLARIS_SECRETS_DIR=str(self.secrets), **dict(self.server, PATH=str(tools)))
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("error: python3 computes the password's SCRAM verifier and is not on PATH. Nothing was changed.", r.stderr)
                self.assertEqual((self.secrets / secret).read_text(), self.FIRST + "\n")
        self.assertFalse((self.secrets / ".archive").exists())

    def _set_up(self, **given):
        """docker-init.sh as the image runs it on a new database, with a package of SQL that only creates the counter's login."""
        package = self.tmp / "sql"
        package.mkdir(exist_ok=True)
        (package / "00_load_all.sql").write_text("CREATE ROLE polaris_registrar NOLOGIN;\n")
        files = {}
        for name, password in given.items():
            (self.secrets / name).write_text(password + "\n")
            files["POLARIS_%s_PASSWORD_FILE" % name.upper()] = str(self.secrets / name)
        return self.run_script(DOCKER_INIT, POSTGRES_USER="postgres", POSTGRES_DB="polaris", PGDATA=str(self.home / "data"),
                               POLARIS_SQL_DIR=str(package), POLARIS_PGBACKREST_ENABLED="0", **files, **self.server)

    def test_a_new_databases_passwords_are_in_no_log_and_in_no_process_list(self):
        given = {name: hashlib.sha256(os.urandom(16)).hexdigest()[:48] for name in ("app", "registrar", "replicator")}
        r = self._set_up(**given)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertOnlyItsVerifierWasSent("CREATE ROLE polaris_app ", given["app"], r.stdout + r.stderr)
        self.assertOnlyItsVerifierWasSent("ALTER ROLE polaris_registrar ", given["registrar"], r.stdout + r.stderr)
        self.assertOnlyItsVerifierWasSent("CREATE ROLE polaris_replicator ", given["replicator"], r.stdout + r.stderr)
        for name, password in given.items():
            standby = {"database": "replication=true", "ask": "IDENTIFY_SYSTEM"} if name == "replicator" else {}
            self.assertTrue(self.signs_in("polaris_" + name, password, **standby), "%s's own password is refused" % name)
            self.assertFalse(self.signs_in("polaris_" + name, self.FIRST, **standby), "%s signs in with another password" % name)

    def test_a_standbys_password_libpq_would_rewrite_is_refused(self):
        """The verifier is computed over the password's bytes, and libpq normalizes other characters before it proves them."""
        r = self._set_up(replicator="a password\u00a0with sixteen")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("printable ASCII", r.stderr)
        self.assertNotIn("CREATE ROLE polaris_replicator", self.server_log.read_text())


if __name__ == "__main__":
    unittest.main()
