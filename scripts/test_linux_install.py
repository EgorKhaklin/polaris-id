# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""deploy/linux/install.sh starts a new authority with secrets of its own.

A folder copied from an installation brings that installation's secrets along. These tests run the real
installer and the real polaris-generate-secrets.sh in a temporary folder that stands for the server: every
path the installer writes to lies in it, and `docker`, `systemctl`, `install` and `sudo` are stand-ins on PATH.
The stack is not started and no image is built. No Docker, no systemd, no root.

    python3 -m unittest test_linux_install      (from scripts/)
"""
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SECRETS = "polaris_web/secrets"
KEY = SECRETS + "/polaris_signing_key"
SESSION_KEY = SECRETS + "/polaris_secret_key"
EXAMPLE = "deploy/linux/polaris.env.example"
GUIDE = ROOT / "docs" / "operator" / "LINUX-SERVER.md"
SETTINGS = "etc/polaris/polaris.env"
DOMAIN = "id.example.org"
#: The one file of the secrets folder that is the same everywhere until an operator fills it in.
TEMPLATE = "pgbackrest_repo_creds.conf"
MADE = "; the signing key was made now"
FOUND = "; the signing key was found there, not made now"

DOCKER = """#!/bin/sh
echo "docker $*" >> "$STAND_IN_LOG"
case "$1 $2" in "network create"|"network ls") echo 0123456789ab; exit 0 ;; esac
case " $* " in *" build "*) test ! -e "$STAND_IN_LOG.no-build"; exit ;; esac
[ "$1" = run ] || exit 0
test ! -e "$STAND_IN_LOG.no-key" || exit 1
new=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \\n')
printf '{"algorithm": "ML-DSA-65", "public_key_hex": "aa%s", "secret_key_hex": "bb%s"}\\n' "$new" "$new"
"""
#: The generator asks for a local liboqs first; there is none here, so it asks the image, which is DOCKER.
PYTHON = """#!/bin/sh
[ "$2" = "import oqs" ] && exit 1
exec "%s" "$@"
""" % sys.executable
SYSTEMCTL = '#!/bin/sh\necho "systemctl $*" >> "$STAND_IN_LOG"\n'
SUDO = '#!/bin/sh\nexec "$@"\n'
#: The installer makes /var/backups/polaris by its full name: not on the machine that runs this test. And -D is
#: GNU's, which makes the folders above the file; the install of macOS reads it as something else.
INSTALL = """#!/bin/sh
echo "install $*" >> "$STAND_IN_LOG"
for last; do case "$last" in /var/backups/*) exit 0 ;; esac; done
[ "$1" = -D ] || exec /usr/bin/install "$@"
shift
mkdir -p "$(dirname "$last")" && exec /usr/bin/install "$@"
"""
#: What else the installer changes a machine with: each call is written down, and then done, or, where it would
#: reach the packages or the network, not done.
WRITES = ("cp", "mv", "rm", "ln", "mkdir", "chmod", "touch", "tee", "git")
REACHES_OUT = ("apt-get", "dnf", "rpm", "curl", "gpg")

_HOOK_GIT_ENV = {}


def setUpModule():
    # Run from a hook, git hands this process GIT_INDEX_FILE and GIT_DIR: the checkout one test makes would
    # write into the index of the commit being made.
    _HOOK_GIT_ENV.update({k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")})


def tearDownModule():
    os.environ.update(_HOOK_GIT_ENV)


class SecretsStayWithTheirInstallation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.first = pathlib.Path(tempfile.mkdtemp(prefix="polaris-install-first-")).resolve()
        cls.addClassCleanup(shutil.rmtree, cls.first, True)

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-install-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.tmp / "tmp").mkdir()
        stand_ins = {"docker": DOCKER, "python3": PYTHON, "systemctl": SYSTEMCTL, "install": INSTALL, "sudo": SUDO}
        for name in WRITES + REACHES_OUT:
            then = "exit 1" if name in REACHES_OUT else 'exec %s "$@"' % shutil.which(name, path="/usr/bin:/bin")
            stand_ins[name] = '#!/bin/sh\necho "%s $*" >> "$STAND_IN_LOG"\n%s\n' % (name, then)
        for name, text in stand_ins.items():
            (self.bin / name).write_text(text)
            (self.bin / name).chmod(0o755)
        self.log = self.tmp / "calls"
        self.clean = self.tmp / "clean-source"
        shutil.copytree(ROOT / "deploy" / "linux", self.clean / "deploy" / "linux")
        (self.clean / "scripts").mkdir()
        for name in ("polaris-generate-secrets.sh", "polaris-host-lock.sh"):
            shutil.copy(ROOT / "scripts" / name, self.clean / "scripts")
        (self.clean / "polaris_web").mkdir()
        (self.clean / "polaris_web" / "docker-compose.prod.yml").write_text("services: {}\n")

    # --- a machine, and what a person does there -----------------------------------------------------------

    def server(self, name, source=None):
        """A machine with nothing installed in it, or with a copy of SOURCE where Polaris runs from."""
        root = self.tmp / name
        root.mkdir()
        if source is not None:
            shutil.copytree(source, root / "opt" / "polaris", symlinks=True)
        return root

    def env(self, server=None, domain=DOMAIN):
        env = {"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp), "LC_ALL": "C",
               "TMPDIR": str(self.tmp / "tmp"), "STAND_IN_LOG": str(self.log)}
        if server is not None:
            env.update({"POLARIS_DOMAIN": domain, "POLARIS_INSTALL_DIR": str(server / "opt" / "polaris"),
                        "POLARIS_ENV_FILE": str(server / SETTINGS),
                        "POLARIS_SYSTEMD_DIR": str(server / "etc" / "systemd")})
        return env

    def run_installer(self, server, source=None, *args, domain=DOMAIN, build=False, **settings):
        """The installer out of SOURCE, or out of the folder where Polaris runs, as an operator starts it."""
        script = (source or server / "opt" / "polaris") / "deploy" / "linux" / "install.sh"
        return subprocess.run(["bash", str(script), "--no-start", *([] if build else ["--skip-build"]), *args],
                              env=dict(self.env(server, domain), **settings), cwd=str(self.tmp),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)

    def installed(self, server, source=None, *args, **kw):
        """It comes to its end. The answer is what its line about the secrets says after the folder's name."""
        r = self.run_installer(server, source, *args, **kw)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((server / "etc" / "systemd" / "polaris.service").is_file(), r.stdout)
        start = "  ok   secrets present under polaris_web/secrets/"
        lines = [line for line in r.stdout.splitlines() if line.startswith(start)]
        self.assertEqual(len(lines), 1, r.stdout)
        return lines[0][len(start):]

    def stopped(self, server, source=None, *args, **kw):
        """It stops before its first step: every file is as it was, and no command that changes a machine ran."""
        before = self.everything()
        self.log.write_text("")
        r = self.run_installer(server, source, *args, **kw)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.log.read_text(), "", "it went on before it stopped")
        self.assertEqual(self.everything(), before, "something was changed")
        self.assertIn("install: stopped, nothing was changed: ", r.stderr)
        return r.stderr

    def everything(self):
        """Every file and folder of the test, the source and the server alike, but the log of the calls."""
        found = {}
        for folder, folders, files in os.walk(str(self.tmp)):
            for path in [folder] + [os.path.join(folder, name) for name in folders + files]:
                if path in (str(self.log), str(self.tmp)):
                    continue
                info, what = os.lstat(path), None
                if stat.S_ISLNK(info.st_mode):
                    what = os.readlink(path)
                elif stat.S_ISREG(info.st_mode) and os.access(path, os.R_OK):
                    what = pathlib.Path(path).read_bytes()
                found[path] = (info.st_mode, info.st_mtime_ns, what)
        return found

    def typed(self, command):
        """A command of the message, typed as it stands."""
        r = subprocess.run(["bash", "-c", command], env=self.env(), cwd=str(self.tmp), stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stderr), (0, ""), command)

    @staticmethod
    def commands(said):
        return re.findall(r"^ {6}(sudo .*)$", said, re.M)

    @staticmethod
    def secrets(folder):
        store = pathlib.Path(folder) / SECRETS
        return {str(p.relative_to(store)): p.read_bytes() for p in store.rglob("*") if p.is_file()}

    def another(self):
        """The folder of an installation that runs on another machine. Made once; each test gets its own copy."""
        if not (self.first / "opt").exists():
            machine = self.server("first-authority")
            self.installed(machine, self.clean)
            shutil.copytree(machine, self.first, dirs_exist_ok=True)
        return pathlib.Path(shutil.copytree(self.first / "opt" / "polaris", self.tmp / "another"))

    def copies(self, remove=lambda name: False):
        """That folder copied to a machine with no installation, without the secrets REMOVE names: to the place Polaris
        runs from, and to another place, where it is the source of the install. (server, copied folder, source)"""
        folder = self.another()
        for path in (folder / SECRETS).iterdir():
            if remove(path.name):
                path.unlink()
        in_place, as_source = self.server("in-place", folder), self.server("as-source")
        shutil.copytree(folder, as_source / "home" / "copied")
        return ((in_place, in_place / "opt" / "polaris", None),
                (as_source, as_source / "home" / "copied", as_source / "home" / "copied"))

    def settings(self, server, text=None):
        """The server's polaris.env, with this TEXT or as the installer writes it."""
        path = server / SETTINGS
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.edited((ROOT / EXAMPLE).read_text()) if text is None else text)
        return path

    @staticmethod
    def edited(text):
        return re.sub(r"(?m)^POLARIS_DOMAIN=.*$", "POLARIS_DOMAIN=" + DOMAIN, text)

    # --- a copied folder on a machine with no installation -------------------------------------------------

    def test_a_copied_folder_stops_it_and_the_message_names_what_was_found(self):
        for server, copied, source in self.copies():
            with self.subTest(server.name):
                said = self.stopped(server, source)
                self.assertEqual(said.splitlines()[0],
                                 "install: stopped, nothing was changed: this server has no %s, and %s already holds secrets "
                                 "of an installation, among them %s" % (server / SETTINGS, copied, copied / SESSION_KEY))
                self.assertEqual(self.stopped(server, source, "--stage", "app"), said)
                for name, secret in self.secrets(copied).items():
                    if name != TEMPLATE:
                        self.assertNotIn(secret.decode().strip(), said, "%s itself was printed" % name)

    def test_a_new_authority_goes_the_way_the_message_names_to_its_end(self):
        """Where Polaris runs from, a clean copy alone is not enough: that place is looked at first."""
        for server, copied, source in self.copies():
            with self.subTest(server.name):
                theirs = self.secrets(copied)
                said = self.stopped(server, source)
                self.assertIn("a clean copy of the source", said)
                move = [c for c in self.commands(said) if c.startswith("sudo mv ")]
                if source is None:
                    self.assertEqual(self.stopped(server, self.clean), said)
                    self.assertEqual(move, ["sudo mv %s %s.copied" % (copied, copied)])
                    self.typed(move[0])
                    copied = copied.with_name("polaris.copied")
                else:
                    self.assertEqual(move, [], "that folder is in nobody's way")
                self.assertEqual(self.installed(server, self.clean), MADE)
                own = self.secrets(server / "opt" / "polaris")
                self.assertEqual(sorted(own), sorted(theirs))
                self.assertEqual([name for name in own if own[name] == theirs[name]], [TEMPLATE])
                self.assertEqual(self.secrets(copied), theirs, "the copied folder lost something")

    def test_the_folder_moves_to_a_name_that_is_free(self):
        server = self.server("a server", self.another())
        (server / "opt" / "polaris.copied").mkdir()
        (server / "opt" / "polaris.copied-2").symlink_to("nowhere")
        move = self.commands(self.stopped(server))[0]
        self.assertEqual(shlex.split(move), ["sudo", "mv", str(server / "opt/polaris"), str(server / "opt/polaris.copied-3")])
        with_a_slash = self.stopped(server, POLARIS_INSTALL_DIR=str(server / "opt/polaris") + "/")
        self.assertEqual(self.commands(with_a_slash)[0], move)
        self.typed(move)
        self.assertTrue((server / "opt" / "polaris.copied-3" / KEY).is_file())

    def test_this_authoritys_own_settings_put_in_place_keep_its_secrets(self):
        """The authority goes on on another machine: its polaris.env comes from the first one."""
        for server, copied, source in self.copies():
            with self.subTest(server.name):
                theirs = self.secrets(copied)
                self.assertIn("put its polaris.env at %s" % (server / SETTINGS), self.stopped(server, source))
                text = (self.first / SETTINGS).read_text() + "WEB_CONCURRENCY=6\n"
                self.settings(server, text)
                self.assertEqual(self.installed(server, source), FOUND)
                self.assertEqual(self.secrets(server / "opt" / "polaris"), theirs)
                self.assertEqual((server / SETTINGS).read_text(), text)

    def test_this_authoritys_settings_made_from_the_example_keep_its_secrets(self):
        """An installation that never had the file: a Compose stack started by hand (docs/operator/DEPLOYMENT.md), or
        a server where the secrets were made first."""
        for server, copied, source in self.copies():
            with self.subTest(server.name):
                theirs = self.secrets(copied)
                said = self.stopped(server, source)
                make = [c for c in self.commands(said) if c.startswith("sudo install ")]
                self.assertEqual(make, ["sudo install -D -m 0600 %s %s" % (copied / EXAMPLE, server / SETTINGS)])
                self.assertIn("POLARIS_DOMAIN", said.split(make[0], 1)[1])
                self.typed(make[0])
                path = server / SETTINGS
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertIn("polaris.example.org", self.stopped(server, source), "the file is as it was copied")
                path.write_text(self.edited(path.read_text()))
                self.assertEqual(self.installed(server, source), FOUND)
                self.assertEqual(self.secrets(server / "opt" / "polaris"), theirs)
                self.assertIn("POLARIS_DOMAIN=%s\n" % DOMAIN, path.read_text())

    def test_the_guide_gives_the_same_commands(self):
        server = self.server("server", self.another())
        commands = self.commands(self.stopped(server).replace(str(server), ""))
        self.assertEqual([c.split()[1] for c in commands], ["mv", "install"])
        for command in commands:
            self.assertIn(command + "\n", GUIDE.read_text())
        self.assertIn("The message names one of the secrets it found; there can be others.", " ".join(GUIDE.read_text().split()))

    def test_a_copy_whose_signing_key_is_gone_or_was_never_made_stops_it_too(self):
        """Its other secrets are still the first authority's: polaris_secret_key signs sessions and access tokens."""
        for server, copied, source in self.copies(remove=lambda name: name == "polaris_signing_key"):
            with self.subTest(server.name):
                self.assertIn(str(copied / SESSION_KEY), self.stopped(server, source))

    def test_a_copy_with_the_signing_key_alone_stops_it_too(self):
        for server, copied, source in self.copies(remove=lambda name: name != "polaris_signing_key"):
            with self.subTest(server.name):
                self.assertIn(str(copied / KEY), self.stopped(server, source))

    def test_a_sealed_secret_stops_it_too(self):
        for name in ("secrets.sealed/polaris_signing_key.age", "secrets.sealed/polaris_secret_key.kms",
                     "secrets.sealed.prev/polaris_signing_key.kms", "secrets.sealed.prev/polaris_secret_key.age"):
            with self.subTest(name):
                server = self.server("server-" + name.replace("/", "-"), self.clean)
                sealed = server / "opt" / "polaris" / "polaris_web" / name
                sealed.parent.mkdir()
                sealed.write_text("sealed")
                self.assertIn(str(sealed), self.stopped(server))

    def test_a_secret_beside_the_one_in_use_and_a_link_to_one_stop_it(self):
        """The next key of a rotation, a secret that was replaced, and one that lies elsewhere."""
        (self.tmp / "elsewhere").write_text("a secret")
        for name in (".next/polaris_signing_key", ".archive/polaris_signing_key.20261201T000000Z",
                     ".archive/polaris_secret_key.20261201T000000Z", "polaris_secret_key_fallbacks",
                     "polaris_signing_key", "polaris_secret_key"):
            with self.subTest(name):
                server = self.server("server-" + name.replace("/", "-"), self.clean)
                secret = server / "opt" / "polaris" / SECRETS / name
                secret.parent.mkdir(parents=True)
                if name in ("polaris_signing_key", "polaris_secret_key"):
                    secret.symlink_to(self.tmp / "elsewhere")
                else:
                    secret.write_text("a secret")
                self.assertIn(str(secret), self.stopped(server))

    def test_it_stops_where_an_earlier_run_ended_before_a_secret_was_made(self):
        """The images did not build, so the operator brings the folder of the server where they did."""
        folder = self.another()
        second = self.server("second")
        no_build = pathlib.Path(str(self.log) + ".no-build")
        no_build.touch()
        r = self.run_installer(second, self.clean, build=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("the production images did not build", r.stderr)
        no_build.unlink()
        shutil.rmtree(second / "opt" / "polaris")
        shutil.copytree(folder, second / "opt" / "polaris")
        self.stopped(second)

    def test_a_clone_brings_no_secrets_so_it_goes_on(self):
        """The source is a checkout: git clones what is committed, and secrets are not."""
        checkout = self.another()
        theirs = self.secrets(checkout)
        (checkout / ".gitignore").write_text("polaris_web/secrets/\n")
        for args in (["init", "-q", "--template="], ["add", "-A"],
                     ["-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false",
                      "-c", "core.hooksPath=/dev/null", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
                      "commit", "-q", "-m", "x"]):
            subprocess.run(["git", "-C", str(checkout)] + args, check=True, timeout=60)
        second = self.server("second")
        self.assertEqual(self.installed(second, checkout), MADE)
        own = self.secrets(second / "opt" / "polaris")
        self.assertEqual([name for name in own if own[name] == theirs[name]], [TEMPLATE])

    def test_the_packages_stage_alone_looks_at_no_folder(self):
        r = self.run_installer(self.server("server", self.another()), None, "--stage", "packages")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # --- what an operator puts in place before the install ------------------------------------------------

    def test_a_backup_fragment_and_an_old_database_password_put_in_place_first_go_on(self):
        """docs/operator/DR.md has the fragment filled in before a restore, and docs/operator/OPERATIONS.md the
        database password the volume was made with. Neither one says whose server this is."""
        for name, text in ((TEMPLATE, "[global]\nrepo2-cipher-pass=" + "x" * 32 + "\n"),
                           ("polaris_db_password", "the original password\n")):
            with self.subTest(name):
                server = self.server("server-" + name, self.clean)
                store = server / "opt" / "polaris" / SECRETS
                store.mkdir(mode=0o700)
                (store / name).write_text(text)
                self.assertEqual(self.installed(server), MADE)
                self.assertEqual((store / name).read_text(), text)

    def test_an_empty_file_is_no_secret(self):
        """What a run cut short leaves: the generator writes it anew, as before."""
        (self.clean / SECRETS).mkdir()
        (self.clean / KEY).write_text("")
        (self.clean / SESSION_KEY).write_text("")
        self.assertEqual(self.installed(self.server("first"), self.clean), MADE)

    def test_a_restore_from_clean_source_goes_on_and_the_key_can_be_put_back(self):
        """docs/operator/DR.md: Polaris from clean source, then the database. The key follows from its own backup."""
        key = (self.another() / KEY).read_bytes()
        second = self.server("second")
        self.assertEqual(self.installed(second, self.clean), MADE)
        put_back = second / "opt" / "polaris" / KEY
        self.assertNotEqual(put_back.read_bytes(), key)
        put_back.write_bytes(key)
        self.assertEqual(self.installed(second), FOUND)
        self.assertEqual(put_back.read_bytes(), key)

    # --- the same machine again ----------------------------------------------------------------------------

    def test_running_it_again_on_the_same_machine_keeps_its_secrets(self):
        server = self.server("first")
        self.assertEqual(self.installed(server, self.clean), MADE)
        own = self.secrets(server / "opt" / "polaris")
        env_file = server / SETTINGS
        self.assertIn("POLARIS_DOMAIN=%s\n" % DOMAIN, env_file.read_text())
        env_file.write_text(env_file.read_text() + "WEB_CONCURRENCY=6\n")
        before = env_file.read_bytes()
        self.assertEqual(self.installed(server), FOUND)
        self.assertEqual(self.installed(server, self.clean), FOUND)
        self.assertEqual(self.secrets(server / "opt" / "polaris"), own)
        self.assertEqual(env_file.read_bytes(), before)

    def test_a_run_that_failed_at_the_images_takes_the_domain_of_the_next_one(self):
        """As it always did: a domain typed wrong the first time is not kept."""
        server = self.server("first")
        no_build = pathlib.Path(str(self.log) + ".no-build")
        no_build.touch()
        self.assertEqual(self.run_installer(server, self.clean, domain="id.exmaple.org", build=True).returncode, 1)
        no_build.unlink()
        self.installed(server, build=True)
        self.assertIn("POLARIS_DOMAIN=%s\n" % DOMAIN, (server / SETTINGS).read_text())

    def test_a_first_run_that_failed_after_the_key_was_made_can_be_run_again(self):
        """The generator makes the key and stops at a folder that lies where a later file belongs."""
        server = self.server("first")
        in_the_way = pathlib.Path(SECRETS) / TEMPLATE
        (self.clean / in_the_way).mkdir(parents=True)
        r = self.run_installer(server, self.clean)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("the secrets were not generated", r.stderr)
        home = server / "opt" / "polaris"
        key = (home / KEY).read_bytes()
        (home / in_the_way).rmdir()
        self.assertEqual(self.installed(server), FOUND)
        self.assertEqual((home / KEY).read_bytes(), key)

    # --- what it says about the signing key ----------------------------------------------------------------

    def test_a_folder_replaced_by_another_authoritys_shows_in_the_line_about_the_secrets(self):
        """The server has its own polaris.env, so the installer goes on, and says that it made no key. It says nothing of
        a public key that a replacement left on file: an older key may have been put back since."""
        server = self.server("server", self.another())
        self.settings(server)
        key = server / "opt" / "polaris" / KEY
        (key.parent / ".next").mkdir()
        (key.parent / ".next" / "new-public-key.hex").write_text("0a1b" * 976 + "\n")
        key.chmod(0)       # found, and not opened: it could not be
        self.assertEqual(self.installed(server), FOUND)

    def test_the_closing_text_and_the_guide_do_not_say_that_the_key_was_made_here(self):
        """The closing text comes after a start, which no test here does: its lines are cut from the script and run."""
        text = (ROOT / "deploy" / "linux" / "install.sh").read_text()
        closing = text[text.index("    printf '  Next, once ("):]
        r = subprocess.run(["bash", "-c", "INSTALL_DIR=/opt/polaris\n" + closing[:closing.index("\n}\n")]], env=self.env(),
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        for where, words, said in (("closing text", "register the signing key this install signs with, for each authority", r.stdout),
                                   ("guide", "registers the signing key this install signs with, for authority 1", GUIDE.read_text())):
            with self.subTest(where):
                self.assertIn(words, " ".join(said.split()))
                self.assertNotIn("minted", said)

    def test_a_key_that_could_not_be_made_is_not_called_made(self):
        """No liboqs and no image: the generator leaves the key out and goes on."""
        pathlib.Path(str(self.log) + ".no-key").touch()
        self.assertEqual(self.installed(self.server("server"), self.clean), "; there is no signing key there yet")

    # --- without root --------------------------------------------------------------------------------------

    def closed(self, server, path, source=None, *args):
        """What it says while PATH is closed to the one who starts it, as root's 0700 folder is."""
        mode = stat.S_IMODE(path.stat().st_mode)
        path.chmod(0)
        try:
            said = self.stopped(server, source, *args)
        finally:
            path.chmod(mode)
        self.assertIn("sudo", said)
        self.assertNotIn("has no", said)
        self.assertEqual(self.commands(said), [])
        return said

    @unittest.skipIf(os.geteuid() == 0, "root may look into every folder")
    def test_settings_it_may_not_look_at_are_not_called_missing(self):
        server = self.server("server", self.another())
        self.settings(server)
        for path in ("etc/polaris", "etc", SETTINGS):
            with self.subTest(path):
                self.assertIn(str(server / path), self.closed(server, server / path))

    @unittest.skipIf(os.geteuid() == 0, "root may look into every folder")
    def test_secrets_it_may_not_look_at_are_not_called_none(self):
        server = self.server("server", self.clean)
        home = server / "opt" / "polaris"
        (home / SECRETS / ".archive").mkdir(parents=True)
        for path in (home / SECRETS / ".archive", home / SECRETS, home / "polaris_web", home):
            with self.subTest(path.name):
                self.assertIn(str(path), self.closed(server, path, self.clean))

    @unittest.skipIf(os.geteuid() == 0, "root may look into every folder")
    def test_a_source_it_may_not_look_at_is_not_called_absent(self):
        """The folder --source names lies in one that is closed: then it is not known what the folder holds."""
        source = self.tmp / "above" / "copy"
        shutil.copytree(self.another(), source, symlinks=True)
        server = self.server("server")
        for path in (source, source.parent):
            with self.subTest(path.name):
                self.assertIn(str(path), self.closed(server, path, self.clean, "--source", str(source)))

    # --- the domain ----------------------------------------------------------------------------------------

    def test_settings_with_another_domain_stop_it_and_both_are_named(self):
        server = self.server("server", self.clean)
        for text, has in (((ROOT / EXAMPLE).read_text(), "polaris.example.org"),
                          ("POLARIS_DOMAIN=old.example.org\n", "old.example.org"),
                          ('POLARIS_DOMAIN="old.example.org" \n', "old.example.org"),
                          ("  POLARIS_DOMAIN= 'old.example.org'\n", "old.example.org"),
                          ("POLARIS_DOMAIN=%s\nPOLARIS_DOMAIN=old.example.org\n" % DOMAIN, "old.example.org"),
                          ("POLARIS_DOMAIN=%s\nPOLARIS_DOMAIN \t= old.example.org\n" % DOMAIN, "old.example.org")):
            with self.subTest(text[-60:]):
                path = self.settings(server, text)
                said = self.stopped(server)
                self.assertIn("%s has POLARIS_DOMAIN=%s" % (path, has), said)
                self.assertIn("this run was given %s" % DOMAIN, said)
        self.assertIn("this run was given new.example.org", self.stopped(server, None, "--domain", "new.example.org"))
        self.settings(server, "WEB_CONCURRENCY=4\n")
        said = self.stopped(server)
        self.assertIn("has no POLARIS_DOMAIN", said)
        self.assertIn("this run was given %s" % DOMAIN, said)

    def test_the_domain_of_the_example_stops_it_when_that_one_is_given_too(self):
        server = self.server("server", self.clean)
        self.settings(server, (ROOT / EXAMPLE).read_text())
        said = self.stopped(server, domain="polaris.example.org")
        self.assertIn("has POLARIS_DOMAIN=polaris.example.org, the example's, ", said)

    def test_the_guides_command_as_it_stands_stops_and_a_domain_of_ones_own_goes_on(self):
        """No polaris.env yet: the example's domain would be written into it, and each later run would stop there. The
        name `localhost` goes on: the job linux-install of ci.yml gives it."""
        given = re.search(r"(?m)^sudo POLARIS_DOMAIN=(\S+) /opt/polaris/deploy/linux/install\.sh$", GUIDE.read_text()).group(1)
        self.assertIn("POLARIS_DOMAIN=%s\n" % given, (ROOT / EXAMPLE).read_text())
        server = self.server("server", self.clean)
        for said in (self.stopped(server, domain=given), self.stopped(server, None, "--domain", given)):
            self.assertIn("this run was given %s, the example's domain" % given, said)
        self.assertEqual(self.installed(server, domain="localhost"), MADE)
        self.assertIn("POLARIS_DOMAIN=localhost\n", (server / SETTINGS).read_text())
        self.assertEqual(self.installed(server, domain="localhost"), FOUND)

    def test_the_domain_is_read_as_systemd_reads_it(self):
        """A comment does not count, the last line does, and quotes and blanks around it are not part of it. A blank
        before the = is not part of the name."""
        server = self.server("server", self.clean)
        path = self.settings(server, 'POLARIS_DOMAIN=old.example.org\nPOLARIS_DOMAIN="%s" \n#POLARIS_DOMAIN=older.example.org\n'
                             % DOMAIN)
        before = path.read_bytes()
        self.installed(server)
        self.assertEqual(path.read_bytes(), before)
        self.settings(server, "POLARIS_DOMAIN = %s\n" % DOMAIN)
        self.installed(server)

    def test_without_a_domain_it_asks_for_one_as_before(self):
        server = self.server("server", self.clean)
        self.settings(server)
        r = self.run_installer(server, domain="")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("POLARIS_DOMAIN (or --domain) is required for the app stage", r.stderr)


if __name__ == "__main__":
    unittest.main()
