# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""Replacing a signing key that lies in a file: docs/operator/KEY-CEREMONY.md, run as it is written.

The section "Replacing a key that lies in a file" is a list of commands an operator pastes. These
tests take its command blocks out of the document and run them, in the order they stand there, in a
copy of the scripts they name. The scripts are the real ones. `docker` is a stand-in that keeps what
the stack would keep: which key file the app was started with, and each authority's key events. So a
command the document prints has to exist, take the options it is given and do its step, and the
order the steps happen in is compared with the one lab/strategy/006/rotate.sh runs on a real stack.

No Docker, no database, no `age`, no real key: the keys here are random hex of a key's length.

    python3 -m unittest test_key_replacement      (from scripts/)
"""
import datetime
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CEREMONY = ROOT / "docs" / "operator" / "KEY-CEREMONY.md"
HEADING = "Replacing a key that lies in a file"
ROTATE_DRILL = ROOT / "lab" / "strategy" / "006" / "rotate.sh"
SCRIPTS = ("polaris-rotate-secret.sh", "polaris-generate-secrets.sh", "polaris-key-event.sh",
           "polaris-secrets.sh", "polaris-env.sh", "polaris-host-lock.sh")

# The stand-in docker. $STUB_STATE is a JSON file: the key each app container was started with, each
# authority's current key and key events, and the switches a test sets. Each step that matters is
# appended to its "steps", every argument vector to $STUB_LOG.
DOCKER = r'''#!%(python)s -IS
import json, os, re, secrets, sys
args, line = sys.argv[1:], " ".join(sys.argv[1:])
path = os.environ["STUB_STATE"]
state = json.load(open(path))
stdin = "" if sys.stdin.isatty() else sys.stdin.read()
with open(os.environ["STUB_LOG"], "a") as f:
    f.write(json.dumps({"argv": args, "stdin": stdin}) + "\n")


def done(code=0, out="", err=""):
    json.dump(state, open(path, "w"))
    if out:
        print(out)
    if err:
        sys.stderr.write(err + "\n")
    sys.exit(code)


def var(name):
    return next((a.split("=", 1)[1] for a in args if a.startswith(name + "=")), "")


if args[0] == "network":                                    # the host lock lives in a network
    done(0, "lock-id" if args[1] in ("create", "ls") else "")
if line.startswith("image inspect polaris-app:prod"):
    done(1 if state.get("no_image") else 0)
if args[0] == "run" and "polaris-app:prod" in args and "generate_keypair" in line:
    pair = {"algorithm": "ML-DSA-65", "secret_key_hex": secrets.token_hex(4032), "public_key_hex": secrets.token_hex(1952)}
    state["minted"].append(pair)
    state["steps"].append(["mint", pair["public_key_hex"]])
    done(0, json.dumps(pair))
if args[0] == "inspect":
    done(0, "healthy")
if args[0] == "exec" and args[1] == "polaris-postgres" and "FROM IdentityToken" in line:
    state["listed"].append(args[-1])
    done(0, " token_id \n----------\n(0 rows)")
if args[0] == "compose":
    if "config" in args and "--services" in args:
        done(0, "\n".join(state["services"]))
    if "ps" in args:
        done(0, "" if state.get("stopped") else "cid")
    if state.get("stopped"):
        done(1, "", "service is not running")
    if "up" in args and "--force-recreate" in args:
        service = args[-1]
        folder = os.environ.get("POLARIS_SECRETS_DIR") or "secrets"      # compose runs in polaris_web
        if service != state.get("stuck"):
            state["apps"][service] = json.load(open(os.path.join(folder, "polaris_signing_key")))["public_key_hex"]
        state["steps"].append(["recreate " + service, state["apps"][service]])
        done()
    if "custody.py public-key" in line:
        service = args[args.index("-T") + 1]
        done(0, "liboqs-python faulthandler is disabled\n" + state["apps"][service])
    if "psql" in args and "count(*) FILTER" in line:
        new, old = re.findall(r"= '([0-9a-f]{3904})'", args[-1])
        held = state["current"]
        done(0, "%%d|%%s" %% (sum(k == new for k in held.values()),
                           " ".join(a for a in sorted(held, key=int) if held[a] == old)))
    if "psql" in args and "INSERT INTO AuthorityKeyEvent" in stdin:
        agency, key, event, at = var("agency"), var("pk"), var("ev"), var("eff")
        if agency not in state["current"]:
            done(3, "", "ERROR:  insert or update violates foreign key constraint")
        if at and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?", at):
            done(3, "", "ERROR:  invalid input syntax for type timestamp")
        state["steps"].append([event, key])
        state["events"].append([agency, event, key, at])
        if event == "registered":
            state["current"][agency] = key
        done(0, "recorded key event #7")
done(99, "", "stand-in docker: unexpected call: " + line[:300])
'''
# `age` that reverses the bytes: enough to tell a sealed file from a plain one.
AGE = r'''#!%(python)s -IS
import sys
sys.stdout.buffer.write(sys.stdin.buffer.read()[::-1])
'''
# `sudo` runs the command. As with the real one, what it runs is the only thing that reads the secrets.
SUDO = '#!/bin/sh\nexec "$@"\n'
SHRED = '#!/bin/sh\n[ "$1" = -u ] || exit 64\nshift\nexec rm "$@"\n'


def section():
    """The section of KEY-CEREMONY.md under test, up to the next heading of its level."""
    text = CEREMONY.read_text()
    return re.search(r"(?ms)^### %s\n(.*?)(?=^##? |^### )" % re.escape(HEADING), text).group(1)


def blocks(part):
    return re.findall(r"(?ms)^```bash\n(.*?)^```", part)


def parts():
    """{"": the steps, "A planned change": ..., ...}: the section by its sub-headings."""
    pieces = re.split(r"(?m)^#### (.*)\n", section())
    return dict([("", pieces[0])] + list(zip(pieces[1::2], pieces[2::2])))


PLANNED = "A planned change"
KNOWN = "The old key may be known to somebody else"
SEALED = "Sealed secrets"


class _Base(unittest.TestCase):
    services = ("postgres", "app", "caddy")

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-key-replacement-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "home"
        self.install = self.tmp / "install"                 # stands for /opt/polaris
        self.secrets = self.install / "polaris_web" / "secrets"
        self.live = self.secrets                            # the directory the stack reads
        for folder in (self.home, self.install / "scripts", self.secrets, self.tmp / "bin"):
            folder.mkdir(parents=True)
        self.secrets.chmod(0o700)
        for name in SCRIPTS:
            shutil.copy(ROOT / "scripts" / name, self.install / "scripts" / name)
        shutil.copy(ROOT / "polaris_web" / "secretstore.py", self.install / "polaris_web")
        self.old = {"algorithm": "ML-DSA-65", "secret_key_hex": os.urandom(4032).hex(),
                    "public_key_hex": os.urandom(1952).hex()}
        self.write_key(self.secrets / "polaris_signing_key")
        python = {"python": sys.executable}
        for name, text in (("docker", DOCKER % python), ("age", AGE % python), ("sudo", SUDO), ("shred", SHRED),
                           ("systemctl", "#!/bin/sh\nexit 0\n"), ("sleep", "#!/bin/sh\nexit 0\n")):
            (self.tmp / "bin" / name).write_text(text)
            (self.tmp / "bin" / name).chmod(0o755)
        self.log = self.tmp / "calls.jsonl"
        self.log.touch()
        old = self.old["public_key_hex"]
        self.save_state(apps={s: old for s in self.services if s.startswith("app")}, services=list(self.services),
                        current={"1": old, "2": None}, events=[], steps=[], minted=[], listed=[])
        self.env = {"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % (self.tmp / "bin"), "HOME": str(self.home),
                    "STUB_STATE": str(self.tmp / "state.json"), "STUB_LOG": str(self.log),
                    "POLARIS_ENV_FILE": ""}                 # set and empty: no configuration file

    def write_key(self, target):
        target.write_text(json.dumps(self.old) + "\n")
        target.chmod(0o644)

    def save_state(self, **state):
        (self.tmp / "state.json").write_text(json.dumps(state))

    def state(self):
        return json.loads((self.tmp / "state.json").read_text())

    def set(self, **changes):
        self.save_state(**dict(self.state(), **changes))

    def bash(self, *commands):
        script = "set -euo pipefail\n" + "\n".join(commands)
        return subprocess.run(["bash", "-c", script.replace("/opt/polaris", str(self.install))], env=self.env,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)

    def rotate(self, *args):
        return self.bash("cd /opt/polaris", "scripts/polaris-rotate-secret.sh " + " ".join(args))

    def key(self):
        return json.loads((self.live / "polaris_signing_key").read_text())["public_key_hex"]

    def files(self, folder):
        return sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []

    def assert_no_private_half(self, r):
        """No private key in what the commands print, nor in an argument list, which `ps` shows."""
        said = r.stdout + r.stderr + self.log.read_text()
        for pair in [self.old, *self.state()["minted"]]:
            self.assertNotIn(pair["secret_key_hex"][:64], said)


class TheSectionRuns(_Base):
    """The command blocks, pasted in order."""

    def test_a_planned_change(self):
        r = self.bash(*blocks(parts()[""]), *blocks(parts()[PLANNED]))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        state = self.state()
        [new] = [pair["public_key_hex"] for pair in state["minted"]]
        old = self.old["public_key_hex"]
        self.assertEqual(state["events"], [["1", "registered", new, ""], ["1", "retired", old, ""]])
        self.assertEqual((self.key(), state["apps"], state["current"]["1"]), (new, {"app": new}, new))
        self.assertEqual((self.live / "polaris_signing_key").stat().st_mode & 0o777, 0o644)
        self.assertEqual(json.loads((self.home / "issuer-keys.json").read_text()), {"public_keys_hex": [new, old]})
        self.assertEqual(self.files(self.live / ".archive"), [], "the old private key is destroyed")
        self.assertNotIn("polaris_signing_key", self.files(self.live / ".next"), "no second copy of the new one")
        [query] = state["listed"]
        self.assertIn("lower(s.signing_public_key_hex) = '%s'" % old, query)
        self.assert_no_private_half(r)

    def test_the_old_key_may_be_known(self):
        [declare] = blocks(parts()[KNOWN])
        placeholder = re.search(r"(?m)^SINCE='(.*)'$", declare).group(1)
        with self.assertRaises(ValueError):
            datetime.datetime.fromisoformat(placeholder)     # pasted unfilled, the database refuses it
        r = self.bash(*blocks(parts()[""]), declare)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("compromised", [e[1] for e in self.state()["events"]])

        r = self.bash("cd /opt/polaris", "OLD=%s" % self.old["public_key_hex"], "NEW=%s" % self.key(),
                      declare.replace(placeholder, "2026-01-02T03:04:05"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        new, old = self.key(), self.old["public_key_hex"]
        self.assertEqual(self.state()["events"], [["1", "registered", new, ""], ["1", "retired", old, ""],
                                                  ["1", "compromised", old, "2026-01-02T03:04:05"]])
        self.assertEqual(json.loads((self.home / "issuer-keys.json").read_text()), {"public_keys_hex": [new]})
        self.assert_no_private_half(r)

    def test_the_order_is_the_one_the_drill_runs_on_a_real_stack(self):
        drill = ROTATE_DRILL.read_text()
        drill = drill[drill.index("the ceremony for K2: mint"):]
        marks = {"mint": r"docker run [^\n]*polaris-app:prod[^\n]*GEN", "registered": r'key_event register 1 "\$\{K2\}"',
                 "recreate app": r"--force-recreate app", "retired": r'key_event retire 1 "\$\{K1\}"',
                 "compromised": r'key_event compromise 1 "\$\{K1\}"'}
        at = {}
        for step, mark in marks.items():
            [found] = re.finditer(mark, drill)               # each step once, or this comparison means nothing
            at[step] = found.start()
        placed = drill.index('mv "${SECRETS}/polaris_signing_key.new" "${SECRETS}/polaris_signing_key"')
        self.assertTrue(at["registered"] < placed < at["recreate app"], "the drill registers, places, recreates")
        tested = [[step, "old" if step in ("retired", "compromised") else "new"] for step in sorted(at, key=at.get)]

        [declare] = blocks(parts()[KNOWN])
        r = self.bash(*blocks(parts()[""]), re.sub(r"SINCE='.*'", "SINCE=2026-01-02T03:04:05", declare))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        name = {self.old["public_key_hex"]: "old", self.key(): "new"}
        self.assertEqual([[step, name[key]] for step, key in self.state()["steps"]], tested)

    def test_every_script_and_link_the_section_names_exists(self):
        named = set(re.findall(r"scripts/([\w.-]+\.(?:sh|py))", section()))
        self.assertGreaterEqual(named, {"polaris-rotate-secret.sh", "polaris-key-event.sh", "polaris-secrets.sh"})
        for name in named:
            self.assertTrue((ROOT / "scripts" / name).is_file(), name)
        anchor = "#" + HEADING.lower().replace(" ", "-")
        self.assertIn("](%s)" % anchor, CEREMONY.read_text().split("## Rotation")[1].split("### ")[0])
        self.assertIn("](KEY-CEREMONY.md%s)" % anchor, (ROOT / "docs" / "operator" / "SECRETS.md").read_text())

    def test_the_section_names_the_other_keys_and_the_other_copies(self):
        steps = " ".join(parts()[""].split())
        self.assertIn("except an authority that has a key file of its own in `POLARIS_AGENCY_KEYS_DIR`", steps)
        self.assertIn("The sealed backup of the old key,", steps.partition("**Step 5.")[2])

    def test_the_section_says_what_a_compromise_means(self):
        text = " ".join(parts()[KNOWN].split())
        for sentence in ("every credential the old key signed at that time or later is refused",
                         "Everyone who checks offline against a copy of the old key has to remove it.",
                         "A checker that has removed the old key refuses every credential it signed,"):
            self.assertIn(sentence, text)

    def test_the_list_reads_columns_the_schema_has(self):
        [query] = re.findall(r'psql [^"]*"(SELECT.*?)"', parts()[PLANNED])
        schema = (ROOT / "polaris_sql" / "01_schema.sql").read_text()
        for table, alias in (("IdentityToken", "t"), ("TokenSignature", "s")):
            self.assertIn("%s %s" % (table, alias), query)
            body = re.search(r"(?ms)^CREATE TABLE %s \((.*?)^\)" % table, schema).group(1)
            for column in set(re.findall(r"\b%s\.(\w+)" % alias, query)):
                self.assertRegex(body, r"(?m)^\s+%s\s" % column)


class _Sealed(_Base):
    """A host whose secrets are sealed: the plaintext is in a directory of its own."""

    def setUp(self):
        super().setUp()
        self.live = self.tmp / "run-secrets"
        self.secrets.rename(self.live)                       # a sealed install has no polaris_web/secrets
        (self.live / "polaris_db_password").write_text("ab" * 24 + "\n")
        (self.tmp / "recipients").write_text("age1stand-in\n")
        (self.tmp / "identity").write_text("stand-in\n")
        (self.tmp / "polaris.env").write_text(
            "POLARIS_SECRETS_BACKEND=age\nPOLARIS_SECRETS_DIR=%s\nPOLARIS_SECRETS_AGE_RECIPIENTS=%s\n"
            "POLARIS_SECRETS_AGE_IDENTITY=%s\n" % (self.live, self.tmp / "recipients", self.tmp / "identity"))
        self.env["POLARIS_ENV_FILE"] = str(self.tmp / "polaris.env")
        self.sealed = self.install / "polaris_web" / "secrets.sealed"
        r = self.bash("cd /opt/polaris", 'POLARIS_SECRETS_PLAIN_DIR="%s" scripts/polaris-secrets.sh seal' % self.live)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def unsealed(self, name):
        return json.loads((self.sealed / name).read_bytes()[::-1])["public_key_hex"]


class SealedSecrets(_Sealed):
    """The same commands on such a host."""

    def test_the_same_commands_and_nothing_in_plaintext_on_the_disk(self):
        steps, after = blocks(parts()[""]), blocks(parts()[SEALED])
        r = self.bash(*steps)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(self.secrets.exists(), "a plaintext directory appeared on the disk")
        self.assertEqual(self.unsealed("polaris_signing_key.age"), self.key())
        self.assertEqual(self.unsealed("polaris_signing_key.age.prev"), self.old["public_key_hex"])
        r = self.bash("cd /opt/polaris", *after)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('"drift": []', r.stdout)
        self.assertEqual(self.files(self.sealed), ["MANIFEST.json", "polaris_db_password.age", "polaris_signing_key.age"])

    def test_a_restart_between_the_steps_keeps_the_prepared_key(self):
        self.assertEqual(self.rotate("polaris_signing_key", "--prepare").returncode, 0)
        r = self.bash("cd /opt/polaris", "scripts/polaris-secrets.sh unseal-if-configured")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("polaris_signing_key", self.files(self.live / ".next"))


class _Steps(_Base):

    def prepared(self):
        r = self.rotate("polaris_signing_key", "--prepare")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return self.state()["minted"][-1]["public_key_hex"]

    def register(self, key, *agencies):
        self.set(current=dict(self.state()["current"], **{a: key for a in agencies}))

    def refused(self, r, words):
        """Exit 1 with those words, the old key in place, no archived copy, the app not touched."""
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(words, r.stderr)
        self.assertIn("othing was changed", r.stderr)
        self.assertEqual(self.key(), self.old["public_key_hex"])
        self.assertEqual(self.files(self.live / ".archive"), [])
        self.assertFalse([s for s in self.state()["steps"] if s[0].startswith("recreate")])


class TheScriptRefuses(_Steps):
    """polaris-rotate-secret.sh polaris_signing_key, when a step is missing."""

    def test_a_switch_with_no_prepared_key(self):
        self.refused(self.rotate("polaris_signing_key"), "no new signing key is prepared")

    def test_a_switch_before_the_registration(self):
        self.prepared()
        self.refused(self.rotate("polaris_signing_key"), "still on the old key: 1\n")

    def test_a_switch_while_a_second_authority_has_the_old_key(self):
        self.register(self.old["public_key_hex"], "3")
        self.register(self.prepared(), "1")
        self.refused(self.rotate("polaris_signing_key"), "still on the old key: 3\n")
        self.register(self.state()["current"]["1"], "3")
        self.assertEqual(self.rotate("polaris_signing_key").returncode, 0)

    def test_a_switch_on_a_stopped_stack(self):
        self.register(self.prepared(), "1")
        self.set(stopped=True)
        self.refused(self.rotate("polaris_signing_key"), "the stack has to be running")

    def test_a_prepare_when_the_app_signs_with_a_key_that_is_not_in_the_file(self):
        self.set(apps={"app": "ef" * 1952})
        self.refused(self.rotate("polaris_signing_key", "--prepare"), "PKCS#11 token or a KMS")
        self.assertEqual(self.files(self.live / ".next"), [])
        self.assertEqual(self.state()["minted"], [])

    def test_a_prepare_with_nothing_to_make_a_key_with(self):
        self.set(no_image=True)
        r = self.rotate("polaris_signing_key", "--prepare")
        self.refused(r, "no new key was made")

    def test_prepare_belongs_to_the_signing_key(self):
        r = self.rotate("polaris_db_password", "--prepare")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_preparing_twice_keeps_the_first_new_key(self):
        """The first one may be registered already; another would leave a registered key nobody holds."""
        first = self.prepared()
        r = self.rotate("polaris_signing_key", "--prepare")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(self.state()["minted"]), 1)
        self.assertEqual((self.live / ".next" / "new-public-key.hex").read_text().strip(), first)

    def test_the_folder_of_the_new_key_is_its_owners_alone(self):
        self.prepared()
        self.assertEqual((self.live / ".next").stat().st_mode & 0o777, 0o700)


class ASwitchThatStoppedIsRunAgain(_Steps):
    """Step 3 again after an error: it goes on with the key it has, and the old one can then be ended."""

    def started(self):
        """A switch that ended with an error because the app stayed on the old key."""
        new = self.prepared()
        self.register(new, "1")
        self.set(stuck="app")
        r = self.rotate("polaris_signing_key")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("run this again", r.stderr)
        self.assertEqual(self.key(), new)
        return new

    def archived(self):
        return [json.loads(p.read_text())["public_key_hex"] for p in (self.live / ".archive").iterdir()]

    def test_when_the_app_came_up_late(self):
        old, new = self.old["public_key_hex"], self.started()
        self.set(stuck=None)
        self.assertEqual(self.rotate("polaris_signing_key").returncode, 0)
        self.assertEqual((self.key(), self.state()["apps"], self.archived()), (new, {"app": new}, [old]))
        self.assertEqual(self.files(self.live / ".next"), ["new-public-key.hex", "old-public-key.hex"])
        # Steps 4 and 5 in a new shell, which has the variables of step 1 set again as the guide says.
        steps = blocks(parts()[""])
        again = [line for line in steps[0].splitlines() if "--prepare" not in line]
        r = self.bash(*again, *steps[3:])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.state()["events"], [["1", "retired", old, ""]])
        self.assertEqual((self.archived(), len(self.state()["minted"])), ([], 1))

    def test_no_other_key_is_made_meanwhile(self):
        old, new = self.old["public_key_hex"], self.started()
        for apps in ({"app": old}, {"app": new}):            # the app before it came up, and after
            self.set(apps=apps)
            r = self.rotate("polaris_signing_key", "--prepare")
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("polaris-rotate-secret.sh polaris_signing_key to finish it. Nothing was changed.", r.stderr)
            self.assertEqual(len(self.state()["minted"]), 1)
            self.assertEqual((self.live / ".next" / "old-public-key.hex").read_text().strip(), old)

    def test_a_refusal_on_the_way_keeps_the_old_key_file(self):
        self.started()
        self.set(stopped=True)
        r = self.rotate("polaris_signing_key")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("the stack has to be running", r.stderr)
        self.assertEqual(self.archived(), [self.old["public_key_hex"]])

    def test_a_key_file_that_holds_a_third_key_is_not_replaced(self):
        new = self.prepared()
        self.register(new, "1")
        third = "cd" * 1952
        (self.live / "polaris_signing_key").write_text(json.dumps(dict(self.old, public_key_hex=third)))
        r = self.rotate("polaris_signing_key")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("neither the prepared key nor", r.stderr)
        self.assertEqual((self.key(), self.files(self.live / ".archive")), (third, []))
        self.set(apps={"app": third})                       # as it says: --prepare again takes that key as the old one
        self.assertEqual(self.prepared(), new)
        self.assertEqual(self.rotate("polaris_signing_key").returncode, 0)
        self.assertEqual((self.key(), self.archived()), (new, [third]))


class ASealingThatFails(_Sealed, _Steps):

    def broken(self):
        """`age` ends with an error until the function returned is called."""
        age = self.tmp / "bin" / "age"
        kept = age.read_text()
        age.write_text("#!/bin/sh\nexit 1\n")
        return lambda: age.write_text(kept)

    def starts(self):
        r = self.bash("cd /opt/polaris", "scripts/polaris-secrets.sh unseal-if-configured")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_switch_is_run_again(self):
        old = self.old["public_key_hex"]
        for restarted in (False, True):                     # a restart in between unseals the old key again
            with self.subTest(restarted=restarted):
                self.write_key(self.live / "polaris_signing_key")
                shutil.rmtree(self.live / ".archive", True)
                self.set(apps={"app": old})
                self.assertEqual(self.bash("cd /opt/polaris", 'POLARIS_SECRETS_PLAIN_DIR="%s" scripts/polaris-secrets.sh seal'
                                           % self.live).returncode, 0)
                new = self.prepared()
                self.register(new, "1")
                repair = self.broken()
                r = self.rotate("polaris_signing_key")
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("run this again", r.stderr)
                self.assertEqual((self.key(), self.state()["apps"]["app"]), (new, old))
                self.assertEqual(self.unsealed("polaris_signing_key.age"), old)
                repair()
                if restarted:
                    self.starts()
                    self.assertEqual(self.key(), old)
                r = self.rotate("polaris_signing_key")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual((self.key(), self.state()["apps"]["app"]), (new, new))
                self.assertEqual(self.unsealed("polaris_signing_key.age"), new)
                self.assertEqual(self.unsealed("polaris_signing_key.age.prev"), old)

    def test_the_next_start_has_every_secret(self):
        for name in ("polaris_db_password", "polaris_signing_key"):
            with self.subTest(name):
                kept = (self.live / name).read_bytes()
                (self.live / name).write_text("a value the store never took\n")
                repair = self.broken()
                r = self.bash("cd /opt/polaris", 'POLARIS_SECRETS_PLAIN_DIR="%s" scripts/polaris-secrets.sh seal --only %s'
                              % (self.live, name))
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                repair()
                self.starts()
                self.assertEqual((self.live / name).read_bytes(), kept)


class EveryAppHasToReportTheNewKey(_Steps):
    """Blue-green: the old key is retired next, so an app container still on it has to stop the run."""
    services = ("postgres", "app", "app-green", "caddy")

    def test_both_are_recreated_and_asked(self):
        new = self.prepared()
        self.register(new, "1")
        r = self.rotate("polaris_signing_key")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.state()["apps"], {"app": new, "app-green": new})

    def test_one_still_on_the_old_key_is_an_error(self):
        for stuck in ("app", "app-green"):
            with self.subTest(stuck):
                self.write_key(self.live / "polaris_signing_key")
                shutil.rmtree(self.live / ".next", True)
                self.set(stuck=stuck, apps={"app": self.old["public_key_hex"], "app-green": self.old["public_key_hex"]})
                self.register(self.prepared(), "1")
                r = self.rotate("polaris_signing_key")
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("error: %s does not report the new signing key" % stuck, r.stderr)
                self.assertNotIn("Rotation complete", r.stdout)

    def test_no_app_container_to_ask_is_an_error(self):
        self.register(self.prepared(), "1")
        self.set(services=["postgres", "caddy"])
        r = self.rotate("polaris_signing_key")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("Rotation complete", r.stdout)


class TheGenerator(_Base):

    def generate(self, *args):
        return self.bash("cd /opt/polaris", "scripts/polaris-generate-secrets.sh " + " ".join(args))

    def test_it_names_a_command_only_where_the_command_works(self):
        self.assertEqual(self.generate().returncode, 0)
        r = self.generate()                                  # now every file exists
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        kept = dict(re.findall(r"(?m)^  ✓ (polaris_\w+)  \(exists; not overwriting(.*)\)$", r.stdout))
        self.assertIn('docs/operator/KEY-CEREMONY.md, "%s"' % HEADING, kept.pop("polaris_signing_key"))
        named = {name for name, how in kept.items() if "polaris-rotate-secret.sh" in how}
        for name, how in kept.items():
            if name in named:
                self.assertIn("polaris-rotate-secret.sh %s" % name, how)
        accepted = {name for name in kept if "unknown secret" not in self.rotate(name).stderr}
        self.assertEqual(named, accepted)
        self.assertGreater(len(kept), len(named))

    def test_the_signing_key_alone(self):
        self.live.rename(self.tmp / "away")
        r = self.generate("--signing-key-only", str(self.tmp / "one"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.files(self.tmp / "one"), ["polaris_signing_key"])
        self.assertFalse(self.secrets.exists(), "it wrote to polaris_web/secrets as well")

    def test_an_option_it_does_not_know_writes_nothing(self):
        self.live.rename(self.tmp / "away")
        for args in (("--signing-key-only",), ("--signing-key-only", "''"), ("--help",)):
            with self.subTest(args):
                r = self.generate(*args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertFalse(self.secrets.exists())


if __name__ == "__main__":
    unittest.main()
