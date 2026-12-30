# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""An operator script run by hand reads the configuration polaris.service runs with.

On a systemd host the unit reads /etc/polaris/polaris.env; `sudo` resets the environment, so a
script run by hand had none of it: docker-compose.prod.yml refused to load for want of
POLARIS_DOMAIN, and a domain exported alone gave a deploy without the rest of the file. And
polaris.service runs compose with POLARIS_SECRETS_DIR alone, so a sealed host with that variable
empty started from the shredded plaintext directory. These tests run scripts/polaris-env.sh and
the real scripts under bash, with a stand-in `systemctl` and `docker` on PATH. They need no
database, no Docker and no systemd.

    python3 -m unittest test_operator_env      (from scripts/)
"""
import json
import os
import pathlib
import re
import shutil
import sys
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


# Run from a git hook, the environment names the repository being committed (GIT_INDEX_FILE,
# GIT_DIR, GIT_WORK_TREE). A scratch repository's `git add` or `git commit` here then writes into
# THAT index: from a linked worktree, where its path is absolute, the tool-tests hook replaced a
# 1680-entry index with a scratch repository's one file (2026-10-10). No test here sees any of it.
_HOOK_GIT_ENV = {}


def setUpModule():
    _HOOK_GIT_ENV.update({k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")})


def tearDownModule():
    os.environ.update(_HOOK_GIT_ENV)
LOADER = ROOT / "scripts" / "polaris-env.sh"

ENV_FILE = "\n".join([
    "# polaris.env the way install.sh writes it",
    "; a systemd comment",
    "POLARIS_DOMAIN=polaris.example.org",
    "POLARIS_COMPOSE_EXTRA=-f docker-compose.citest.yml",
    'WEB_CONCURRENCY="6"',
    "POLARIS_QUOTED='a b'",
    "POLARIS_TRAILING=x" + "   ",
    "POLARIS_LEADING=   y",
    "POLARIS_INLINE=v # systemd keeps this",
    "POLARIS_NEVER_RUN=$(touch {canary})",
    "  POLARIS_INDENTED=ok",
    "POLARIS_SPACED \t= a blank before the sign",
    "not a variable line",
    "POLARIS_SECRETS_DIR=",
    "POLARIS_LAST=no-newline",
])


#: The secret files a production deploy requires: the app's (each secret_file setting in
#: config_schema.py the prod compose mounts) and Redis's users, the root password and the
#: pgBackRest fragment.
APP_SECRETS = ("polaris_db_password", "polaris_redis_password", "polaris_secret_key_fallbacks",
               "polaris_secret_key")
ALL_SECRETS = APP_SECRETS + ("redis_users.acl", "polaris_db_root_password", "pgbackrest_repo_creds.conf")
#: What a v1.0.0-rc.70 install holds: its polaris-generate-secrets.sh wrote neither the Redis
#: password nor its users file nor the fallback keys, and its deploy checked these four.
RC70_SECRETS = ("polaris_secret_key", "polaris_db_password", "polaris_db_root_password",
                "pgbackrest_repo_creds.conf")


def prod_stack():
    """What docker-compose.prod.yml mounts from the secrets directory: its secrets' files and its
    bind sources there, read from the file itself so the tests cannot describe another stack."""
    import re
    import yaml
    compose = yaml.safe_load((ROOT / "polaris_web" / "docker-compose.prod.yml").read_text())
    prefix = "${POLARIS_SECRETS_DIR:-./secrets}/"
    secrets = {name: spec["file"][len(prefix):] for name, spec in compose["secrets"].items()
               if spec.get("file", "").startswith(prefix)}
    binds = set()
    for svc in compose["services"].values():
        for v in svc.get("volumes") or []:
            m = re.match(r"\$\{POLARIS_SECRETS_DIR:-\./secrets\}/([^:]+):", v) if isinstance(v, str) else None
            if m:
                binds.add(m.group(1))
    return secrets, sorted(binds)


def stack_json(fixture_dir, secrets, binds, extra=None, postgres=None):
    """The stack as `docker compose config --format json` prints it, as far as the deploy's
    pre-flights read it: each secret's file in fixture_dir, mounted by the app and by postgres; each
    bind source a file in fixture_dir, mounted by postgres; EXTRA services merged in."""
    pg = dict(postgres or {"environment": {}})
    pg.setdefault("secrets", [{"source": n, "target": n} for n in secrets])
    pg.setdefault("volumes", [])
    pg["volumes"] = pg["volumes"] + [{"type": "bind", "source": str(fixture_dir / b), "target": "/etc/stack/" + b,
                                      "read_only": True} for b in binds]
    services = {"app": {"secrets": [{"source": n, "target": n} for n in secrets],
                        "environment": {"POLARIS_DB_PASSWORD_FILE": "/run/secrets/polaris_db_password"}
                        if "polaris_db_password" in secrets else {}},
                "postgres": pg}
    services.update(extra or {})
    return json.dumps({"name": "secrets", "services": services,
                       "secrets": {n: {"name": n, "file": str(fixture_dir / f)} for n, f in secrets.items()}})


class _Base(unittest.TestCase):

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-env-"))
        self.canary = self.tmp / "executed"
        self.env_file = self.tmp / "polaris.env"
        self.env_file.write_text(ENV_FILE.format(canary=self.canary))
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        # The stand-in systemctl answers `show -p <property> --value polaris.service`.
        (self.bin / "systemctl").write_text(
            '#!/bin/sh\ncase "$*" in\n'
            '  *WorkingDirectory*) printf "%s\\n" "$STUB_WD" ;;\n'
            '  *EnvironmentFiles*) [ -n "$STUB_EF" ] && printf "%s (ignore_errors=no)\\n" "$STUB_EF" ;;\n'
            'esac\nexit 0\n')
        # The stand-in docker records that it was called and fails, so a script that reaches it
        # is caught rather than run against this machine.
        self.docker_log = self.tmp / "docker-called"
        (self.bin / "docker").write_text('#!/bin/sh\necho "$*" >> "%s"\nexit 99\n' % self.docker_log)
        for f in self.bin.iterdir():
            f.chmod(0o755)

    def _bash(self, script, **env):
        full = {"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp),
                "STUB_WD": "", "STUB_EF": ""}
        full.update(env)
        return subprocess.run(["bash", "-c", script], env=full, capture_output=True, text=True, timeout=60)

    def _load(self, *names, **env):
        script = 'set -euo pipefail\nsource "%s"\n' % LOADER
        script += "".join('printf "%%s=[%%s]\\n" %s "${%s-UNSET}"\n' % (n, n) for n in names)
        r = self._bash(script, **env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return dict(line.split("=", 1) for line in r.stdout.splitlines()), r


class LoaderTests(_Base):

    def test_the_named_file_is_parsed_the_way_systemd_reads_it(self):
        got, r = self._load("POLARIS_DOMAIN", "POLARIS_COMPOSE_EXTRA", "WEB_CONCURRENCY", "POLARIS_QUOTED",
                            "POLARIS_TRAILING", "POLARIS_LEADING", "POLARIS_INLINE", "POLARIS_INDENTED",
                            "POLARIS_SPACED", "POLARIS_SECRETS_DIR", "POLARIS_LAST", POLARIS_ENV_FILE=str(self.env_file))
        self.assertEqual(got["POLARIS_DOMAIN"], "[polaris.example.org]")
        self.assertEqual(got["POLARIS_COMPOSE_EXTRA"], "[-f docker-compose.citest.yml]")
        self.assertEqual(got["WEB_CONCURRENCY"], "[6]")
        self.assertEqual(got["POLARIS_QUOTED"], "[a b]")
        self.assertEqual(got["POLARIS_TRAILING"], "[x]")
        self.assertEqual(got["POLARIS_LEADING"], "[y]")
        self.assertEqual(got["POLARIS_INLINE"], "[v # systemd keeps this]")
        self.assertEqual(got["POLARIS_INDENTED"], "[ok]")
        self.assertEqual(got["POLARIS_SPACED"], "[a blank before the sign]")
        self.assertEqual(got["POLARIS_SECRETS_DIR"], "[]", "an empty value is set, and empty")
        self.assertEqual(got["POLARIS_LAST"], "[no-newline]", "a last line without a newline is read")
        self.assertIn("polaris-env: read %s" % self.env_file, r.stderr)

    def test_nothing_in_the_file_is_executed(self):
        got, _ = self._load("POLARIS_NEVER_RUN", "POLARIS_COMPOSE_EXTRA", POLARIS_ENV_FILE=str(self.env_file))
        self.assertFalse(self.canary.exists(), "a $(...) in a value ran")
        self.assertEqual(got["POLARIS_NEVER_RUN"], "[$(touch %s)]" % self.canary)
        self.assertFalse((self.bin / "docker-compose.citest.yml").exists())

    def test_a_variable_the_caller_set_wins(self):
        got, _ = self._load("POLARIS_DOMAIN", "WEB_CONCURRENCY", POLARIS_ENV_FILE=str(self.env_file),
                            POLARIS_DOMAIN="from.the.command.line", WEB_CONCURRENCY="")
        self.assertEqual(got["POLARIS_DOMAIN"], "[from.the.command.line]")
        self.assertEqual(got["WEB_CONCURRENCY"], "[]", "set and empty is still the caller's")

    def test_the_last_of_two_lines_for_one_name_counts(self):
        """As it does for polaris.service. What the caller set wins over both."""
        for first in ("POLARIS_DOMAIN=old.example.org", "POLARIS_DOMAIN = old.example.org"):
            with self.subTest(first=first):
                self.env_file.write_text(first + "\nWEB_CONCURRENCY=6\nPOLARIS_DOMAIN=id.example.org\nWEB_CONCURRENCY=\n")
                got, _ = self._load("POLARIS_DOMAIN", "WEB_CONCURRENCY", POLARIS_ENV_FILE=str(self.env_file))
                self.assertEqual(got["POLARIS_DOMAIN"], "[id.example.org]")
                self.assertEqual(got["WEB_CONCURRENCY"], "[]", "an empty value replaces one, too")
                got, _ = self._load("POLARIS_DOMAIN", POLARIS_ENV_FILE=str(self.env_file), POLARIS_DOMAIN="")
                self.assertEqual(got["POLARIS_DOMAIN"], "[]")

    def test_the_units_file_is_read_only_for_the_checkout_the_unit_runs(self):
        got, _ = self._load("POLARIS_DOMAIN", STUB_WD=str(ROOT / "polaris_web"), STUB_EF=str(self.env_file))
        self.assertEqual(got["POLARIS_DOMAIN"], "[polaris.example.org]")
        other = self.tmp / "another-checkout" / "polaris_web"
        other.mkdir(parents=True)
        got, r = self._load("POLARIS_DOMAIN", STUB_WD=str(other), STUB_EF=str(self.env_file))
        self.assertEqual(got["POLARIS_DOMAIN"], "[UNSET]", "another checkout's unit was read")
        self.assertNotIn("polaris-env: read", r.stderr)
        got, _ = self._load("POLARIS_DOMAIN")
        self.assertEqual(got["POLARIS_DOMAIN"], "[UNSET]", "without a unit nothing is read")

    def test_an_empty_POLARIS_ENV_FILE_reads_nothing(self):
        got, _ = self._load("POLARIS_DOMAIN", POLARIS_ENV_FILE="", STUB_WD=str(ROOT / "polaris_web"),
                            STUB_EF=str(self.env_file))
        self.assertEqual(got["POLARIS_DOMAIN"], "[UNSET]")

    def test_an_unreadable_file_is_named_and_not_fatal(self):
        got, r = self._load("POLARIS_DOMAIN", POLARIS_ENV_FILE=str(self.tmp / "missing.env"))
        self.assertEqual(got["POLARIS_DOMAIN"], "[UNSET]")
        self.assertIn("cannot read", r.stderr)


class SecretsDirTests(_Base):

    def _dir(self, **env):
        return self._bash('set -euo pipefail\nsource "%s"\npolaris_secrets_dir' % LOADER,
                          POLARIS_ENV_FILE="", **env)

    def test_the_file_backend_reads_the_plaintext_directory(self):
        r = self._dir()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), str(ROOT / "polaris_web" / "secrets"))

    def test_a_sealed_backend_without_a_directory_is_refused(self):
        for backend in ("age", "awskms"):
            with self.subTest(backend=backend):
                r = self._dir(POLARIS_SECRETS_BACKEND=backend, POLARIS_SECRETS_DIR="")
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertEqual(r.stdout, "")
                self.assertIn("needs POLARIS_SECRETS_DIR=/run/polaris/secrets", r.stderr)

    def test_a_sealed_backend_reads_the_directory_it_names(self):
        r = self._dir(POLARIS_SECRETS_BACKEND="age", POLARIS_SECRETS_DIR="/run/polaris/secrets")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "/run/polaris/secrets")


class ScriptsRefuseBeforeTouchingTheStack(_Base):
    """The real scripts, run as `sudo` would run them: an empty environment, the unit's file found
    through systemctl. A sealed store without a directory is refused before Docker is called."""

    def _script(self, *argv, env_text):
        self.env_file.write_text(env_text)
        r = subprocess.run(["bash", str(ROOT / "scripts" / argv[0]), *argv[1:]], capture_output=True, text=True,
                           timeout=60, env={"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin,
                                            "HOME": str(self.tmp), "STUB_WD": str(ROOT / "polaris_web"),
                                            "STUB_EF": str(self.env_file)})
        self.assertFalse(self.docker_log.exists(), "Docker was called: %s" % (
            self.docker_log.read_text() if self.docker_log.exists() else ""))
        return r

    SEALED_NO_DIR = "POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=age\nPOLARIS_SECRETS_DIR=\n"

    def test_deploy_refuses_a_sealed_store_without_a_directory(self):
        r = self._script("polaris-deploy.sh", "prod", "--no-pull", env_text=self.SEALED_NO_DIR)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("needs POLARIS_SECRETS_DIR", r.stderr)
        self.assertNotIn("POLARIS_DOMAIN must be set", r.stderr, "the domain came from the unit's file")

    def test_the_units_unseal_refuses_it_too(self):
        r = self._script("polaris-secrets.sh", "unseal-if-configured", env_text=self.SEALED_NO_DIR)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("needs POLARIS_SECRETS_DIR", r.stderr)

    def test_rotation_refuses_it_too(self):
        r = self._script("polaris-rotate-secret.sh", "polaris_db_password", env_text=self.SEALED_NO_DIR)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("needs POLARIS_SECRETS_DIR", r.stderr)

    def test_the_file_backend_says_the_secrets_are_plaintext_on_disk(self):
        r = self._script("polaris-secrets.sh", "unseal-if-configured",
                         env_text="POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=file\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("plaintext files in", r.stdout)
        self.assertIn("seal them", r.stdout)


class ComposeRunsWhereTheUnitRunsIt(_Base):
    """polaris.service runs compose in polaris_web, so an overlay polaris.env names (CI's
    `-f docker-compose.citest.yml`, an operator's blue-green file) is relative to it. #311's first CI
    run: the rotation, run by hand from /opt/polaris, passed that overlay to compose there, compose
    did not find it, and a running stack read as stopped."""

    def test_every_compose_call_runs_in_polaris_web(self):
        cwd_log = self.tmp / "docker-cwd"
        # Only compose cares where it runs (`docker info` does not): record its directory, answer the
        # rest, and fail compose so nothing runs against this machine.
        (self.bin / "docker").write_text('#!/bin/sh\ncase "$1" in compose) pwd -P >> "%s"; exit 99 ;; esac\nexit 0\n'
                                         % cwd_log)
        (self.bin / "docker").chmod(0o755)
        env_file = self.tmp / "overlay.env"
        env_file.write_text("POLARIS_DOMAIN=polaris.example.org\nPOLARIS_COMPOSE_EXTRA=-f docker-compose.citest.yml\n")
        want = str((ROOT / "polaris_web").resolve())
        for script, args in (("polaris-key-event.sh", "register 1 " + "ab" * 1952),
                             ("polaris-doctor.sh", "")):
            with self.subTest(script):
                cwd_log.unlink(missing_ok=True)
                self._bash('cd "%s" && bash "%s" %s' % (self.tmp, ROOT / "scripts" / script, args),
                           POLARIS_ENV_FILE=str(env_file))
                ran = cwd_log.read_text().split() if cwd_log.exists() else []
                self.assertTrue(ran, "%s never reached compose" % script)
                self.assertEqual(set(ran), {want}, "%s ran compose outside polaris_web" % script)


class DeploysTakeTurns(_Base):
    """A deploy pins the running app image as its rollback point. Under one host-wide tag, a second
    deploy that started during the first one's smoke test pinned the first one's failed release over
    it, and the first "rolled back" onto that release; and every stack on a host builds the same tags
    (reviews of #317, 2026-10-09). One build or deploy of the host's images runs at a time, and the pin
    is named for the project. The lock is a network in the Docker daemon; this stand-in daemon keeps each
    network as a file, named by its ID, holding its labels."""

    # The stand-in Docker: compose names the project and a stopped app (only `ps -a` lists it), inspect
    # names its image, tag succeeds; networks are files in $NETS. A create of the name is refused while one
    # exists, unless STUB_OLD_ENGINE is set (an engine before 25, which checked and then created); inspect by
    # name answers only when the name is unambiguous; rm removes by ID. Anything further fails, so the deploy
    # stops at step 4 having run nothing against this machine.
    DOCKER = r'''#!/bin/sh
echo "$*" >> "%(log)s"
NETS="%(nets)s"; mkdir -p "$NETS"
resolve() {   # NAME-OR-ID -> the one file it names, or nothing
    if [ "$1" = polaris-host-lock ]; then
        [ "$(ls "$NETS" | grep -c .)" -eq 1 ] && echo "$NETS/$(ls "$NETS")"
    elif [ -e "$NETS/$1" ]; then echo "$NETS/$1"; fi
}
case "$*" in
  "compose version") exit 0 ;;
  *" config --format json") cat "%(json)s"; exit $? ;;
  *" config") echo "name: %(project)s"; exit 0 ;;
  *" ps -a -q app") echo cid-app; exit 0 ;;
  "inspect --format={{.Image}} cid-app") echo sha256:feed; exit 0 ;;
  "tag "*) exit 0 ;;
  "network create "*)
    if [ -z "${STUB_OLD_ENGINE:-}" ] && [ -n "$(ls "$NETS")" ]; then
        echo "Error response from daemon: network with name polaris-host-lock already exists" >&2; exit 1
    fi
    id="net$$"
    for a in "$@"; do case "$a" in org.polaris.lock.*) echo "$a" >> "$NETS/$id" ;; esac; done
    echo "$id"; exit 0 ;;
  "network ls -q --filter name=^polaris-host-lock\$") ls "$NETS"; exit 0 ;;
  "network inspect -f "*)
    eval "last=\${$#}"; f=$(resolve "$last"); [ -n "$f" ] || exit 1
    key=$(printf %%s "$*" | sed -n "s/.*org.polaris.lock.\([a-z]*\).*/\1/p")
    sed -n "s/^org.polaris.lock.$key=//p" "$f"; exit 0 ;;
  "network rm "*) f=$(resolve "$3"); [ -n "$f" ] && rm -f "$f"; exit 0 ;;
esac
exit 99
'''

    def setUp(self):
        super().setUp()
        self.project = "lockt%d" % (abs(hash(str(self.tmp))) % 10 ** 8)
        self.nets = self.tmp / "networks"
        secrets = self.tmp / "secrets"
        secrets.mkdir()
        stack_secrets, stack_binds = prod_stack()
        for name in set(ALL_SECRETS) | set(stack_secrets.values()) | set(stack_binds):
            (secrets / name).write_text("x\n")
        self.env_text = ("POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=file\n"
                         "POLARIS_SECRETS_DIR=%s\n" % secrets)
        # The stack as `compose config --format json` resolves it: its secrets, and no bucket.
        self.compose_json = self.tmp / "compose.json"
        self.compose_json.write_text(stack_json(secrets, stack_secrets, stack_binds,
                                                postgres={"environment": {"POLARIS_PGBACKREST_S3_BUCKET": ""}}))
        (self.bin / "docker").write_text(self.DOCKER % {"log": self.docker_log, "nets": self.nets,
                                                        "project": self.project, "json": self.compose_json})
        (self.bin / "docker").chmod(0o755)

    def _deploy(self, **env):
        self.env_file.write_text(self.env_text)
        return subprocess.run(["bash", str(ROOT / "scripts" / "polaris-deploy.sh"), "prod", "--no-pull"],
                              capture_output=True, text=True, timeout=60,
                              env=dict({"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin,
                                        "HOME": str(self.tmp), "STUB_WD": str(ROOT / "polaris_web"),
                                        "STUB_EF": str(self.env_file)}, **env))

    def _run(self, text, **env):
        script = self.tmp / "caller.sh"
        script.write_text(text)
        return subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=30,
                              env=dict({"PATH": "%s:/usr/bin:/bin" % self.bin, "HOME": str(self.tmp)}, **env))

    def _calls(self):
        return self.docker_log.read_text().splitlines() if self.docker_log.exists() else []

    def _networks(self):
        return sorted(p.name for p in self.nets.iterdir()) if self.nets.is_dir() else []

    def _held(self, token, holder, host="another-host", boot="b", pid="1", pidns="none", net="netX"):
        self.nets.mkdir(exist_ok=True)
        for p in self.nets.iterdir():
            p.unlink()
        (self.nets / net).write_text("org.polaris.lock.token=%s\norg.polaris.lock.holder=%s\n"
                                     "org.polaris.lock.host=%s\norg.polaris.lock.boot=%s\norg.polaris.lock.pid=%s\n"
                                     "org.polaris.lock.pidns=%s\n" % (token, holder, host, boot, pid, pidns))

    def _here(self, fn):
        """What the helper itself says this machine is (_polaris_host_id, _polaris_boot_id, _polaris_pid_ns)."""
        return subprocess.run(["bash", "-c", 'source "%s"; %s' % (HELPER, fn)],
                              capture_output=True, text=True).stdout.strip()

    def test_a_deploy_pins_the_running_image_under_its_projects_name(self):
        r = self._deploy()
        tag = "tag sha256:feed polaris-app:rollback-%s" % self.project
        self.assertIn(tag, self._calls(), r.stdout + r.stderr)
        self.assertIn("pinned as polaris-app:rollback-%s" % self.project, r.stdout)
        self.assertEqual(self._networks(), [], "the deploy's lock outlived it")
        again = self._deploy()
        self.assertEqual(self._calls().count(tag), 2, again.stdout + again.stderr)

    def test_a_second_deploy_on_the_host_changes_nothing_and_says_who_holds_it(self):
        self._held("other", "try.sh, pid 7 on host")
        r = self._deploy()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("another Polaris build or deploy holds this host's images (try.sh, pid 7 on host)", r.stderr)
        self.assertIn("docker network rm polaris-host-lock", r.stderr)
        self.assertFalse([c for c in self._calls() if c.startswith(("tag", "inspect")) or " pull" in c],
                         "the refused deploy acted: %s" % self._calls())
        self.assertEqual(self._networks(), ["netX"], "the refused deploy released another run's lock")

    def test_a_lock_this_host_left_is_taken_over_naming_its_holder(self):
        """Review 4 of #317: a network outlives its run, a reboot too. One this host left, by an earlier boot or
        a process that is gone, is taken over; one from another host, or a namesake machine, is not."""
        here = self._here("_polaris_host_id")
        # Review 5: two machines can share a host name (one daemon through DOCKER_HOST); the identity carries the
        # machine's own ID beside it, or a namesake's lock reads as this host's.
        self.assertTrue(here.partition(" ")[2], "this host's identity is its name alone: %r" % here)
        self._held("old", "a killed deploy", host=here, boot="an-earlier-boot")
        r = self._deploy()
        self.assertIn("left by a killed deploy, which is gone: taking it over", r.stderr)
        self.assertIn("tag sha256:feed polaris-app:rollback-%s" % self.project, self._calls(), r.stdout + r.stderr)
        for host in ("elsewhere", here.split(" ")[0] + " another-machine-id"):
            self._held("old", "a deploy on " + host, host=host, boot="an-earlier-boot")
            r = self._deploy()
            self.assertEqual(r.returncode, 1, "%s's lock was taken over: %s" % (host, r.stdout + r.stderr))

    def test_in_this_boot_a_gone_process_is_stale_and_a_live_one_holds(self):
        import os
        here, boot, ns = self._here("_polaris_host_id"), self._here("_polaris_boot_id"), self._here("_polaris_pid_ns")
        self._held("old", "a deploy that was killed", host=here, boot=boot, pid="999999", pidns=ns)
        r = self._deploy()
        self.assertIn("which is gone: taking it over", r.stderr, r.stdout + r.stderr)
        # A holder in another pid namespace (a container with this host's name): its pid means nothing here.
        self._held("ns", "a deploy in a container", host=here, boot=boot, pid="999999", pidns="pid:[other]")
        r = self._deploy()
        self.assertEqual(r.returncode, 1, "a holder in another pid namespace was taken over: %s" % (r.stdout + r.stderr))
        self._held("live", "a deploy still running", host=here, boot=boot, pid=str(os.getpid()), pidns=ns)
        r = self._deploy()
        self.assertEqual(r.returncode, 1, "a running holder's lock was taken over: %s" % (r.stdout + r.stderr))
        self.assertIn("(a deploy still running)", r.stderr)

    def test_an_older_engine_never_lets_two_hold_it_and_still_clears_a_stale_one(self):
        """Review 5 of #317: an engine before 25 creates a second network of the name rather than refusing, so
        a run counts after creating; a stale lock it finds there is taken over, a live one wins."""
        here = self._here("_polaris_host_id")
        self._held("old", "a killed deploy", host=here, boot="an-earlier-boot")
        r = self._deploy(STUB_OLD_ENGINE="1")
        self.assertIn("left by a killed deploy, which is gone: taking it over", r.stderr, r.stdout + r.stderr)
        self.assertIn("tag sha256:feed polaris-app:rollback-%s" % self.project, self._calls(), r.stdout + r.stderr)
        self.assertEqual(self._networks(), [], "the deploy left its lock, or the stale one")
        self._held("live", "a deploy elsewhere", host="elsewhere", boot="b")
        r = self._deploy(STUB_OLD_ENGINE="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("took this host's images at the same moment", r.stderr)
        self.assertEqual(self._networks(), ["netX"], "the run did not give its own network back")

    def test_a_run_releases_only_its_own_network(self):
        """Review 4 of #317: an operator removes a lock by hand and another run takes the name; the first run,
        exiting, must not remove the second's."""
        r = self._run('set -euo pipefail\nsource "%s"\npolaris_host_lock first\n'
                      'rm -f "%s"/*; printf "org.polaris.lock.holder=second\\n" > "%s/net-second"\n'
                      % (HELPER, self.nets, self.nets))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self._networks(), ["net-second"], "the first run removed the second's")

    def test_what_the_holder_runs_goes_on_under_its_lock(self):
        self._held("drill-1", "the upgrade drill")
        r = self._deploy(POLARIS_HOST_LOCK_TOKEN="drill-1")
        self.assertIn("tag sha256:feed polaris-app:rollback-%s" % self.project, self._calls(), r.stdout + r.stderr)
        self.assertEqual(self._networks(), ["netX"], "a deploy run under the drill's lock released it")
        forged = self._deploy(POLARIS_HOST_LOCK_TOKEN="not-the-holders")
        self.assertEqual(forged.returncode, 1, "a token that is not the holder's is no lock")

    def test_the_callers_own_exit_trap_still_runs_before_the_release(self):
        # The caller sets its own trap, takes the lock, and runs a child that takes it too (the upgrade drill
        # runs try.sh and the deploy): the child goes on under it and leaves it held. Its trap carries a quote
        # (review 4 of #317: pasted into one trap string, it no longer parsed).
        import shlex
        caller_trap = shlex.quote('echo "caller\'s cleanup"')
        r = self._run('set -euo pipefail\ntrap %s EXIT\n'
                      'source "%s"\npolaris_host_lock "a caller"\necho holding\n'
                      'bash -c \'source "%s"; polaris_host_lock child; echo child-under-lock\'\n'
                      '[ -n "$(ls "%s")" ] && echo still-held\n' % (caller_trap, HELPER, HELPER, self.nets))
        self.assertEqual(r.stdout.splitlines(), ["holding", "child-under-lock", "still-held", "caller's cleanup"],
                         r.stdout + r.stderr)
        self.assertEqual(self._networks(), [], "released after the caller's own trap")

    def test_a_run_can_give_the_lock_back_before_it_ends(self):
        """install.sh builds under the lock, then starts polaris.service, whose ExecStartPre takes it in a process
        of its own: it gives its own back first, and its exit then releases nothing more."""
        r = self._run('set -euo pipefail\nsource "%s"\npolaris_host_lock install\npolaris_host_release\n'
                      '[ -z "$(ls "%s")" ] && echo released\nbash -c \'source "%s"; polaris_host_lock unit; echo unit-took-it\'\n'
                      % (HELPER, self.nets, HELPER))
        self.assertEqual(r.stdout.splitlines(), ["released", "unit-took-it"], r.stdout + r.stderr)
        self.assertEqual(self._networks(), [])

    def test_a_failing_caller_trap_neither_skips_the_release_nor_loses_the_status(self):
        """Review 5 of #317: under set -e a caller's trap that fails ended the trap before the release, and it saw
        $? as 0 rather than the status the run ended with."""
        r = self._run('set -euo pipefail\ncleanup() { echo "saw $?"; false; echo never; }\ntrap cleanup EXIT\n'
                      'source "%s"\npolaris_host_lock "a caller"\nexit 3\n' % HELPER)
        self.assertEqual(r.stdout.splitlines(), ["saw 3"], r.stdout + r.stderr)
        self.assertEqual(r.returncode, 3, "the run's own status was lost")
        self.assertEqual(self._networks(), [], "a failing caller trap kept the lock")


class DeployRefusesAnOffsiteRepoThePostgresImageWouldRefuse(_Base):
    """The postgres image refuses to start with a bucket and no repo2-cipher-pass (or one under 32
    characters, or a fragment still naming repo1-s3-* from before the bucket became repo2). Found
    there, that is the database down in the middle of a deploy, so polaris-deploy.sh runs the same
    renderer against the host's fragment and the postgres service's resolved settings first, and
    stops before it starts anything. The stand-in Docker is DeploysTakeTurns', which also answers
    `compose config --format json` with the postgres service as the test writes it."""

    FIXTURE_CIPHER_TEXT = "an-offsite-test-passphrase-0123456789"
    FULL = "[global]\nrepo2-s3-key=AKIATEST\nrepo2-s3-key-secret=test-secret\nrepo2-cipher-pass=%s\n" % FIXTURE_CIPHER_TEXT

    def setUp(self):
        super().setUp()
        self.nets = self.tmp / "networks"
        self.fixture_dir = self.tmp / "secrets"
        self.fixture_dir.mkdir()
        for name in ALL_SECRETS:
            if name != "pgbackrest_repo_creds.conf":
                (self.fixture_dir / name).write_text("x\n")
        self.compose_json = self.tmp / "compose.json"
        (self.bin / "docker").write_text(DeploysTakeTurns.DOCKER % {
            "log": self.docker_log, "nets": self.nets, "project": "offsite", "json": self.compose_json})
        (self.bin / "docker").chmod(0o755)

    def _deploy(self, fragment, bucket, mounted=None, compose_json=None):
        (self.fixture_dir / "pgbackrest_repo_creds.conf").write_text(fragment)
        env = dict([("POLARIS_PGBACKREST_ENABLED", "1"),
                    ("POLARIS_DB_PASSWORD_FILE", "/run/secrets/polaris_db_password"),
                    ("POLARIS_PGBACKREST_S3_BUCKET", bucket)])
        if bucket:
            env.update(POLARIS_PGBACKREST_S3_ENDPOINT="s3.eu-central-1.amazonaws.com",
                       POLARIS_PGBACKREST_S3_REGION="eu-central-1")
        volumes = [{"type": "bind", "source": str(self.fixture_dir / "pgbackrest_repo_creds.conf"),
                    "target": "/etc/pgbackrest/conf.d/repo-creds.conf", "read_only": True}]
        if mounted is not None:
            (self.tmp / "operator-repo.conf").write_text(mounted)
            volumes.append({"type": "bind", "source": str(self.tmp / "operator-repo.conf"),
                            "target": "/etc/pgbackrest/conf.d/repo.conf", "read_only": True})
        if compose_json is None:
            secrets, _binds = prod_stack()
            for f in secrets.values():
                (self.fixture_dir / f).write_text("x\n")
            compose_json = stack_json(self.fixture_dir, secrets, [], postgres={"environment": env, "volumes": volumes})
        self.compose_json.write_text(compose_json)
        self.env_file.write_text("POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=file\n"
                                 "POLARIS_SECRETS_DIR=%s\n" % self.fixture_dir)
        return subprocess.run(["bash", str(ROOT / "scripts" / "polaris-deploy.sh"), "prod", "--no-pull"],
                              capture_output=True, text=True, timeout=60,
                              env={"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp),
                                   "STUB_WD": str(ROOT / "polaris_web"), "STUB_EF": str(self.env_file)})

    def _started_nothing(self, r):
        calls = self.docker_log.read_text().splitlines() if self.docker_log.exists() else []
        acted = [c for c in calls if c.startswith(("tag", "inspect", "run")) or " pull" in c or " up" in c]
        self.assertFalse(acted, "the refused deploy acted: %s\n%s" % (acted, r.stdout + r.stderr))
        self.assertFalse(list(self.nets.iterdir()) if self.nets.is_dir() else [], "the refused deploy kept its lock")

    def test_a_bucket_without_a_passphrase_stops_the_deploy_before_anything_starts(self):
        r = self._deploy("[global]\nrepo2-s3-key=AKIATEST\nrepo2-s3-key-secret=test-secret\n", "polaris-dr")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("repo2-cipher-pass. The offsite repo", r.stderr)
        self.assertIn("nothing was started", r.stderr)
        self._started_nothing(r)

    def test_a_fragment_from_before_the_bucket_became_repo2_is_told_how_to_migrate(self):
        r = self._deploy("[global]\nrepo1-s3-key=AKIATEST\nrepo1-s3-key-secret=test-secret\n", "polaris-dr")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("rename those lines repo2-s3-*", r.stderr)
        self._started_nothing(r)

    def test_a_short_passphrase_stops_it_too(self):
        r = self._deploy(self.FULL.replace(self.FIXTURE_CIPHER_TEXT, "too-short"), "polaris-dr")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("At least 32 are required", r.stderr)
        self.assertNotIn("too-short", r.stdout + r.stderr)
        self._started_nothing(r)

    def test_a_mounted_repo_conf_off_this_host_without_a_cipher_stops_it(self):
        # The image does not rewrite a mounted repo.conf, and refuses one naming an S3 repo with no
        # cipher; the deploy reads which host file compose mounts there, and refuses it first.
        conf = "[global]\nrepo1-path=/var/lib/pgbackrest\nrepo2-type=s3\nrepo2-s3-bucket=b\nrepo2-path=/p\n"
        r = self._deploy(self.FULL, "", mounted=conf)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("configures repo2 (repo2-type=s3) with no cipher", r.stderr)
        self._started_nothing(r)
        r = self._deploy(self.FULL, "", mounted=conf + "repo2-cipher-type=aes-256-cbc\n")
        self.assertIn("is one the postgres image accepts", r.stdout, r.stdout + r.stderr)

    def test_a_resolved_configuration_that_cannot_be_read_stops_it(self):
        # A bucket set only in polaris_web/.env is in no shell's environment: a deploy that fell back
        # to its own environment would pass a configuration the image refuses.
        secrets, _binds = prod_stack()
        for f in secrets.values():
            (self.fixture_dir / f).write_text("x\n")
        no_postgres = json.loads(stack_json(self.fixture_dir, secrets, []))
        del no_postgres["services"]["postgres"]
        for what, text in (("compose failed", None), ("not json", "name: offsite\n"),
                           ("no postgres service", json.dumps(no_postgres))):
            with self.subTest(what=what):
                self.docker_log.unlink(missing_ok=True)
                if text is None:
                    self.compose_json.unlink(missing_ok=True)
                    (self.fixture_dir / "pgbackrest_repo_creds.conf").write_text(self.FULL)
                    self.env_file.write_text("POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=file\n"
                                             "POLARIS_SECRETS_DIR=%s\n" % self.fixture_dir)
                    r = subprocess.run(["bash", str(ROOT / "scripts" / "polaris-deploy.sh"), "prod", "--no-pull"],
                                       capture_output=True, text=True, timeout=60,
                                       env={"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin,
                                            "HOME": str(self.tmp), "STUB_WD": str(ROOT / "polaris_web"),
                                            "STUB_EF": str(self.env_file)})
                else:
                    r = self._deploy(self.FULL, "polaris-dr", compose_json=text)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                if what == "no postgres service":
                    self.assertIn("could not read the postgres service's resolved configuration", r.stderr)
                else:
                    # The secrets pre-flight reads the same configuration first, and refuses it there.
                    self.assertIn("could not read the secret files the stack mounts", r.stdout + r.stderr)
                self._started_nothing(r)

    def test_a_configuration_the_image_accepts_goes_on(self):
        for fragment, bucket in ((self.FULL, "polaris-dr"), ("# commented template\n", "")):
            with self.subTest(bucket=bucket or "none"):
                self.docker_log.unlink(missing_ok=True)
                r = self._deploy(fragment, bucket)
                self.assertIn("is one the postgres image accepts", r.stdout, r.stdout + r.stderr)
                # It goes on to step 3, where DeploysTakeTurns' stand-in pins the running image.
                self.assertIn("tag sha256:feed polaris-app:rollback-offsite", self.docker_log.read_text())
                self.assertNotIn(self.FIXTURE_CIPHER_TEXT, r.stdout + r.stderr)


class DeployRequiresEverySecretTheStackMounts(_Base):
    """The deploy reads which files the stack mounts from `docker compose config --format json`, the
    stack as compose resolves it with its overlays, and refuses before it builds or starts anything
    while one is missing or is a directory. A list kept in the script fell behind: v1.0.0-rc.70's
    upgrade checked four, the app production validates needed six, and the HA and DR overlays mount
    three more. The stand-in Docker is DeploysTakeTurns', answering `compose config` from a file."""

    def setUp(self):
        super().setUp()
        self.nets = self.tmp / "networks"
        self.fixture_dir = self.tmp / "secrets"
        self.fixture_dir.mkdir()
        self.secrets, self.binds = prod_stack()
        self.files = sorted(set(self.secrets.values()) | set(self.binds))
        self.compose_json = self.tmp / "compose.json"
        self.compose_json.write_text(stack_json(self.fixture_dir, self.secrets, self.binds))
        (self.bin / "docker").write_text(DeploysTakeTurns.DOCKER % {
            "log": self.docker_log, "nets": self.nets, "project": "secrets", "json": self.compose_json})
        (self.bin / "docker").chmod(0o755)
        self.env_file.write_text("POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=file\n"
                                 "POLARIS_SECRETS_DIR=%s\n" % self.fixture_dir)

    def _deploy(self, present, directory=None):
        for p in self.fixture_dir.iterdir():
            p.rmdir() if p.is_dir() else p.unlink()
        for name in present:
            (self.fixture_dir / name).write_text("# template\n" if name == "pgbackrest_repo_creds.conf" else "x\n")
        if directory:
            (self.fixture_dir / directory).mkdir()
        self.docker_log.unlink(missing_ok=True)
        r = subprocess.run(["bash", str(ROOT / "scripts" / "polaris-deploy.sh"), "prod", "--no-pull"],
                           capture_output=True, text=True, timeout=60,
                           env={"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp),
                                "STUB_WD": str(ROOT / "polaris_web"), "STUB_EF": str(self.env_file)})
        return r, r.stdout + r.stderr

    def _refused_before_anything(self, r, out):
        self.assertEqual(r.returncode, 1, out)
        calls = self.docker_log.read_text().splitlines() if self.docker_log.exists() else []
        self.assertEqual([c for c in calls if c != "compose version" and not c.endswith(" config --format json")], [],
                         "the refused deploy went on: %s\n%s" % (calls, out))
        self.assertFalse(list(self.nets.iterdir()) if self.nets.is_dir() else [], "the refused deploy took the lock")

    def test_the_stack_the_tests_describe_mounts_what_the_generator_writes(self):
        generator = (ROOT / "scripts" / "polaris-generate-secrets.sh").read_text()
        for f in self.files:
            self.assertIn(f, generator, "the generator does not write %s" % f)
        for f in ("polaris_redis_password", "redis_users.acl", "polaris_secret_key_fallbacks",
                  "pgbackrest_repo_creds.conf", "postgres_server.key"):
            self.assertIn(f, self.files)

    def test_an_rc70_install_is_refused_naming_the_three_files_it_lacks(self):
        lacks = ("polaris_redis_password", "redis_users.acl", "polaris_secret_key_fallbacks")
        r, out = self._deploy([f for f in self.files if f not in lacks])
        self._refused_before_anything(r, out)
        self.assertIn("run: ./scripts/polaris-generate-secrets.sh", out)
        named = sorted(line.split("missing secret: ")[1] for line in out.splitlines() if "missing secret: " in line)
        self.assertEqual(named, sorted(lacks))

    def test_each_file_is_required_and_a_directory_is_not_one(self):
        for name in self.files:
            with self.subTest(missing=name):
                r, out = self._deploy([n for n in self.files if n != name])
                self._refused_before_anything(r, out)
                self.assertIn("missing secret: %s\n" % name, out)
        # Docker Compose creates a directory at a missing bind source.
        r, out = self._deploy([n for n in self.files if n != "pgbackrest_repo_creds.conf"],
                              directory="pgbackrest_repo_creds.conf")
        self._refused_before_anything(r, out)
        self.assertIn("a directory where a secret file belongs", out)

    def test_an_overlays_secret_is_required_too(self):
        secrets = dict(self.secrets, polaris_patroni_restapi_password="polaris_patroni_restapi_password")
        self.compose_json.write_text(stack_json(self.fixture_dir, secrets, self.binds))
        r, out = self._deploy(self.files)
        self._refused_before_anything(r, out)
        self.assertIn("missing secret: polaris_patroni_restapi_password\n", out)
        r, out = self._deploy(self.files + ["polaris_patroni_restapi_password"])
        self.assertIn("every secret file the stack mounts is present", out)

    def test_the_full_set_goes_on(self):
        r, out = self._deploy(self.files)
        self.assertIn("every secret file the stack mounts is present (this checkout)", out)
        self.assertIn("tag sha256:feed polaris-app:rollback-secrets", self.docker_log.read_text(), out)

    @unittest.skipIf(sys.platform.startswith("linux") and os.geteuid() == 0,
                     "as root on Linux the unseal mounts a tmpfs over the test's directory")
    def test_a_sealed_store_is_told_to_seal_only_what_is_missing(self):
        # The deploy unseals into POLARIS_SECRETS_DIR first, so a file missing there is missing from
        # the store; the generator writes plaintext, all of it when polaris_web/secrets is gone, and a
        # full seal would put new values over the live ones. A stand-in interpreter makes the unseal
        # a no-op over the directory the test fills.
        stub = self.bin / "unseal-noop"
        stub.write_text("#!/bin/sh\nexit 0\n")
        stub.chmod(0o755)
        self.env_file.write_text("POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=age\n"
                                 "POLARIS_SECRETS_DIR=%s\nPOLARIS_PYTHON=%s\n" % (self.fixture_dir, stub))
        r, out = self._deploy([f for f in self.files if f != "polaris_redis_password"])
        self._refused_before_anything(r, out)
        self.assertIn("missing secret: polaris_redis_password\n", out)
        self.assertIn("./scripts/polaris-secrets.sh seal --only <name> for each one named", out)
        r, out = self._deploy(self.files)
        self.assertIn("every secret file the stack mounts is present", out)

    def test_the_file_backend_is_not_told_to_seal(self):
        r, out = self._deploy([f for f in self.files if f != "polaris_redis_password"])
        self._refused_before_anything(r, out)
        self.assertNotIn("seal --only", out)


class DeployRechecksTheSecretsAfterItsOwnPull(_Base):
    """A deploy that pulls checks the secrets again: the release it pulled may mount one the checkout
    it started from did not. The deploy runs from a clone of a repository whose second commit makes
    the stack (as the stand-in `docker compose config` reports it, from a file in the checkout) mount
    a new secret."""

    def setUp(self):
        super().setUp()
        self.nets = self.tmp / "networks"
        self.fixture_dir = self.tmp / "secrets"
        self.fixture_dir.mkdir()
        self.secrets, self.binds = prod_stack()
        for f in set(self.secrets.values()) | set(self.binds):
            (self.fixture_dir / f).write_text("x\n")
        self.git_env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
        seed, origin, self.clone = self.tmp / "seed", self.tmp / "origin.git", self.tmp / "clone"
        (seed / "scripts").mkdir(parents=True)
        (seed / "polaris_web").mkdir()
        for name in ("polaris-deploy.sh", "polaris-env.sh", "polaris-host-lock.sh", "polaris_stack_secrets.py"):
            shutil.copy(ROOT / "scripts" / name, seed / "scripts" / name)
        shutil.copy(ROOT / "polaris_web" / "docker-compose.prod.yml", seed / "polaris_web" / "docker-compose.prod.yml")
        (seed / "polaris_web" / "stack.json").write_text(stack_json(self.fixture_dir, self.secrets, self.binds))
        self.git(seed, "init", "-q")
        self.git(seed, "add", "-A")
        self.git(seed, "commit", "-q", "-m", "the stack")
        subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(origin)], check=True, capture_output=True)
        subprocess.run(["git", "clone", "-q", str(origin), str(self.clone)], check=True, capture_output=True)
        # The next release mounts a secret this one does not.
        (seed / "polaris_web" / "stack.json").write_text(stack_json(
            self.fixture_dir, dict(self.secrets, polaris_new_secret="polaris_new_secret"), self.binds))
        self.git(seed, "commit", "-q", "-am", "a release that mounts a new secret")
        self.git(seed, "push", "-q", str(origin), "HEAD:" + self.git(self.clone, "rev-parse", "--abbrev-ref", "HEAD"))
        (self.bin / "docker").write_text(DeploysTakeTurns.DOCKER % {
            "log": self.docker_log, "nets": self.nets, "project": "pull",
            "json": self.clone / "polaris_web" / "stack.json"})
        (self.bin / "docker").chmod(0o755)
        self.env_file.write_text("POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=file\n"
                                 "POLARIS_SECRETS_DIR=%s\n" % self.fixture_dir)

    def git(self, where, *args):
        return subprocess.run(["git", "-C", str(where), *args], env=self.git_env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def test_the_pulled_release_s_new_secret_is_required_before_anything_starts(self):
        r = subprocess.run(["bash", str(self.clone / "scripts" / "polaris-deploy.sh"), "prod"],
                           capture_output=True, text=True, timeout=60,
                           env={"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp),
                                "STUB_WD": str(self.clone / "polaris_web"), "STUB_EF": str(self.env_file)})
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 1, out)
        self.assertIn("every secret file the stack mounts is present (this checkout)", out)
        self.assertIn("git pull", out)
        self.assertIn("missing secret: polaris_new_secret", out)
        self.assertIn("Nothing was started (after git pull)", out)
        calls = self.docker_log.read_text().splitlines() if self.docker_log.exists() else []
        self.assertFalse([c for c in calls if c.startswith(("tag", "run")) or " up" in c or " build" in c],
                         "the deploy went on after the pull: %s" % calls)


class DeployRefusesWhenItCannotTellWhichSecretsTheStackMounts(_Base):
    """The files come from `docker compose config`. One that cannot be read, a secret that names no
    file, a *_FILE setting naming a secret its service does not mount, or a stack that mounts
    nothing is a refusal, never a pre-flight that checks nothing."""

    def setUp(self):
        super().setUp()
        self.nets = self.tmp / "networks"
        self.fixture_dir = self.tmp / "secrets"
        self.fixture_dir.mkdir()
        self.secrets, self.binds = prod_stack()
        for f in set(self.secrets.values()) | set(self.binds):
            (self.fixture_dir / f).write_text("x\n")
        self.compose_json = self.tmp / "compose.json"
        (self.bin / "docker").write_text(DeploysTakeTurns.DOCKER % {
            "log": self.docker_log, "nets": self.nets, "project": "secrets", "json": self.compose_json})
        (self.bin / "docker").chmod(0o755)
        self.env_file.write_text("POLARIS_DOMAIN=polaris.example.org\nPOLARIS_SECRETS_BACKEND=file\n"
                                 "POLARIS_SECRETS_DIR=%s\n" % self.fixture_dir)

    def _deploy(self, compose_text):
        if compose_text is None:
            self.compose_json.unlink(missing_ok=True)
        else:
            self.compose_json.write_text(compose_text)
        self.docker_log.unlink(missing_ok=True)
        r = subprocess.run(["bash", str(ROOT / "scripts" / "polaris-deploy.sh"), "prod", "--no-pull"],
                           capture_output=True, text=True, timeout=60,
                           env={"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % self.bin, "HOME": str(self.tmp),
                                "STUB_WD": str(ROOT / "polaris_web"), "STUB_EF": str(self.env_file)})
        return r, r.stdout + r.stderr

    def test_a_stack_that_cannot_be_read_or_accounted_for_is_refused(self):
        good = json.loads(stack_json(self.fixture_dir, self.secrets, self.binds))
        no_file = json.loads(json.dumps(good))
        del no_file["secrets"]["polaris_redis_password"]["file"]
        unmounted = json.loads(json.dumps(good))
        unmounted["services"]["app"]["environment"]["POLARIS_SIGNING_KEY_FILE"] = "/run/secrets/not_mounted"
        nothing = {"name": "secrets", "services": {"app": {}, "postgres": {"environment": {}}}}
        for what, text, says in (("compose failed", None, "could not read the secret files the stack mounts"),
                                 ("not json", "not json", "could not read the secret files the stack mounts"),
                                 ("a secret with no file", json.dumps(no_file), "polaris_redis_password, which names no file"),
                                 ("a *_FILE naming an unmounted secret", json.dumps(unmounted),
                                  "POLARIS_SIGNING_KEY_FILE=/run/secrets/not_mounted, a secret it does not mount"),
                                 ("a stack that mounts nothing", json.dumps(nothing),
                                  "could not read the secret files the stack mounts")):
            with self.subTest(what):
                r, out = self._deploy(text)
                self.assertEqual(r.returncode, 1, out)
                self.assertIn(says, out)
                calls = self.docker_log.read_text().splitlines() if self.docker_log.exists() else []
                self.assertEqual([c for c in calls if c != "compose version" and not c.endswith(" config --format json")],
                                 [], out)
        r, out = self._deploy(json.dumps(good))
        self.assertIn("every secret file the stack mounts is present", out)


class StackSecretsReadTheResolvedStack(unittest.TestCase):
    """The deploy's pre-flight once read the compose file as text, and a quoted POLARIS_*_FILE value
    dropped that secret from its list without a word (a review of the fix3 pre-flight, 2026-10-10).
    scripts/polaris_stack_secrets.py reads `docker compose config --format json` instead, where
    Compose has already resolved the quoting: a quoted value names its secret exactly as a bare one."""

    def setUp(self):
        if not shutil.which("docker") or subprocess.run(["docker", "compose", "version"],
                                                        capture_output=True).returncode != 0:
            if os.environ.get("CI") == "true":
                self.fail("Docker Compose is missing in CI")
            self.skipTest("no Docker Compose on this host")
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="polaris-stack-secrets-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        (self.dir / "secrets").mkdir()
        (self.dir / "secrets" / "x").write_text("x\n")

    def parse(self, value, mounted):
        (self.dir / "c.yml").write_text(
            "services:\n  app:\n    image: alpine\n    environment:\n      POLARIS_X_FILE: %s\n" % value
            + ("    secrets: [x]\n" if mounted else "")
            + "secrets:\n  x:\n    file: ./secrets/x\n")
        env = dict(os.environ, DOCKER_HOST="unix:///nonexistent/docker.sock")
        cfg = subprocess.run(["docker", "compose", "-f", str(self.dir / "c.yml"), "config", "--format", "json"],
                             cwd=self.dir, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(cfg.returncode, 0, cfg.stderr)
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "polaris_stack_secrets.py"), str(self.dir / "secrets")],
                              input=cfg.stdout, capture_output=True, text=True, timeout=30)

    def test_a_quoted_value_names_its_secret_as_a_bare_one_does(self):
        want = os.path.realpath(self.dir / "secrets" / "x")
        for value in ('"/run/secrets/x"', "'/run/secrets/x'", "/run/secrets/x"):
            with self.subTest(value=value):
                r = self.parse(value, mounted=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                files = [os.path.realpath(line[len("FILE "):]) for line in r.stdout.splitlines() if line.startswith("FILE ")]
                self.assertEqual(files, [want], r.stdout)   # paths compared resolved: /var is /private/var on macOS

    def test_a_quoted_value_whose_secret_is_not_mounted_is_refused_by_name(self):
        for value in ('"/run/secrets/x"', "'/run/secrets/x'"):
            with self.subTest(value=value):
                r = self.parse(value, mounted=False)
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                self.assertIn("BAD app sets POLARIS_X_FILE=/run/secrets/x, a secret it does not mount", r.stdout)

class GeneratorRefusesADirectoryWhereASecretBelongs(unittest.TestCase):
    """docker creates a directory at a bind source that is missing when the stack starts, and `-s`
    is true for a directory: the generator said the secret existed and never wrote it, so a host
    that started the stack before generating stayed broken. It now refuses and names the
    directory, and leaves it for the operator to remove. Runs the real generator in a copy of the
    tree, with a Docker that fails (so no signing key is minted)."""

    def _generate(self, directory=None):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-gen-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "scripts").mkdir()
        (tmp / "polaris_web").mkdir()
        (tmp / "bin").mkdir()
        shutil.copy(ROOT / "scripts" / "polaris-generate-secrets.sh", tmp / "scripts")
        (tmp / "bin" / "docker").write_text("#!/bin/sh\nexit 99\n")
        (tmp / "bin" / "docker").chmod(0o755)
        secrets = tmp / "polaris_web" / "secrets"
        if directory:
            (secrets / directory).mkdir(parents=True)
        r = subprocess.run(["bash", str(tmp / "scripts" / "polaris-generate-secrets.sh")], capture_output=True,
                           text=True, timeout=120,
                           env={"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % (tmp / "bin"), "HOME": str(tmp)})
        return r, secrets

    def test_a_directory_at_a_secrets_path_is_refused_and_kept(self):
        for name in ("polaris_redis_password", "redis_users.acl", "polaris_secret_key_fallbacks",
                     "pgbackrest_repo_creds.conf", "postgres_server.key"):
            with self.subTest(name):
                r, secrets = self._generate(directory=name)
                self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("remove the directory %s," % (secrets / name), r.stderr)
                self.assertIn("created by docker for a missing secret, then rerun", r.stderr)
                self.assertTrue((secrets / name).is_dir(), "the generator removed the directory itself")

    def test_without_one_every_file_is_written(self):
        r, secrets = self._generate()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for name in ALL_SECRETS:
            self.assertTrue((secrets / name).is_file() and (secrets / name).stat().st_size > 0, name)


class TheSigningKeyReachesOnlyTheGenerator(unittest.TestCase):
    """On a host without liboqs the generator makes the signing key in a container of the app's image and
    reads it from the container's standard output. With the log driver `none` the script is the only
    reader of what the container prints. The stand-in Docker writes down the driver the container names,
    and the test fails when the container names another driver or none."""

    DOCKER = r"""#!/bin/bash
[ "$1 $2" = "image inspect" ] && exit 0
[ "$1" = run ] || exit 99
shift
driver="no driver" image=""
while [ $# -gt 0 ]; do
    case "$1" in
        --log-driver)   driver=$2; shift ;;
        --log-driver=*) driver=${1#*=} ;;
        -*)             ;;
        *)              image=$1; break ;;
    esac
    shift
done
[ "$image" = polaris-app:prod ] || exit 98
key='{"algorithm": "ML-DSA-65", "secret_key_hex": "5ec2e7", "public_key_hex": "9b11c0"}'
echo "$driver" > "NAMED"
echo "$key"
"""

    def test_the_key_file_is_written_and_the_container_names_the_driver(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-gen-key-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for d in ("scripts", "polaris_web", "bin", "no-oqs"):
            (tmp / d).mkdir()
        shutil.copy(ROOT / "scripts" / "polaris-generate-secrets.sh", tmp / "scripts")
        named = tmp / "log-driver"
        (tmp / "bin" / "docker").write_text(self.DOCKER.replace("NAMED", str(named)))
        (tmp / "bin" / "docker").chmod(0o755)
        # Whatever this machine has installed, the script finds no liboqs of its own.
        (tmp / "no-oqs" / "oqs.py").write_text("raise ImportError('none in this test')\n")
        r = subprocess.run(["bash", str(tmp / "scripts" / "polaris-generate-secrets.sh")], capture_output=True,
                           text=True, timeout=120,
                           env={"PATH": "%s:/usr/bin:/bin:/usr/sbin:/sbin" % (tmp / "bin"), "HOME": str(tmp),
                                "PYTHONPATH": str(tmp / "no-oqs")})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        key = json.loads((tmp / "polaris_web" / "secrets" / "polaris_signing_key").read_text())
        self.assertEqual((key["algorithm"], key["secret_key_hex"]), ("ML-DSA-65", "5ec2e7"))
        self.assertNotIn("5ec2e7", r.stdout + r.stderr)
        self.assertEqual(named.read_text(), "none\n", "the container names another log driver or none")

    #: A container's start in a shell line (its continuation lines joined) or in a Python list, to its end or a backtick.
    START = re.compile(r"""\bdocker(?:\s+container)?\s+run\b[^`\n]*|\bdocker\s+compose\b[^`\n]*\srun\s[^`\n]*"""
                       r"""|["']docker["'],\s*(?:["']container["'],\s*)?["']run["'][^]]*""")
    #: The ways to print a key it is read for: the app's generator, openssl's two, and `cat` of a key or a .pem.
    WAY = r"generate_keypair|\bgen(?:pkey|rsa)\b|\bcat\b[^|;&]*(?:key|\.pem)\b"
    #: Read by hand: starts that match and print no key.
    PRINT_NO_KEY = {
        "lab/interop/protocolsoup/run.sh": "joins certificates into a file inside the container",
        "polaris_checks/test_checks.py": "fixtures of the generator's check, never run",
        "scripts/test_operator_env.py": "this test",
    }

    @staticmethod
    def own_git():
        """A hook hands its own index to what it runs; Git started here reads and writes only the folder it is given."""
        return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def starts_that_print_a_key(self, root):
        """{file: [start]} over every tracked text file under `root`: the starts that hold one of the ways
        above, themselves or in a quoted variable the same file sets. What a container reads from a
        here-document or from a mounted script is not looked at."""
        listed = subprocess.run(["git", "-C", str(root), "grep", "-zlI", "docker"], env=self.own_git(),
                                capture_output=True, text=True, check=True)
        found = {}
        for name in filter(None, listed.stdout.split("\0")):
            text = (root / name).read_text(encoding="utf-8").replace("\\\n", " ")
            held = [v for v, quoted in re.findall(r"""\b(\w+)=('[^']*'|"[^"]*")""", text) if re.search(self.WAY, quoted)]
            ways = "|".join([self.WAY] + [r"\$\{?%s\b" % v for v in held])
            starts = [start for start in self.START.findall(text) if re.search(ways, start)]
            if starts:
                found[name] = starts
        return found

    def test_every_start_that_prints_a_key_names_the_driver(self):
        found = self.starts_that_print_a_key(ROOT)
        self.assertLessEqual(set(self.PRINT_NO_KEY), set(found))      # an entry that matches nothing goes
        found = {name: starts for name, starts in found.items() if name not in self.PRINT_NO_KEY}
        self.assertLessEqual({"scripts/polaris-generate-secrets.sh", "lab/strategy/006/rotate.sh",
                              "lab/interop/eudi-dev/run.sh"}, set(found))
        # This one runs a tool whose name says nothing about the signed proof of possession it prints.
        found["lab/interop/swiyu/common.sh"] = self.START.findall((ROOT / "lab/interop/swiyu/common.sh").read_text().replace("\\\n", " "))
        self.assertTrue(found["lab/interop/swiyu/common.sh"])
        for name, starts in found.items():
            for start in starts:
                self.assertRegex(start, r"""--log-driver[\s="',]+none\b""", name)

    def test_the_starts_are_found_wherever_they_are_written(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-starts-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        printing = {
            "scripts/a.sh": 'K=$(docker run --rm app:prod python -c "import p; print(p.generate_keypair())")\n',
            "polaris_web/b.sh": "docker run --rm app:prod \\\n    python -c 'print(p.generate_keypair())'\n",
            "c.sh": "MAKE='import p\nprint(p.generate_keypair())'\ndocker container run app:prod python -c \"${MAKE}\"\n",
            "lab/d.py": 'subprocess.run(["docker", "run", "--rm",\n    "app:prod", "cat", "/keys/issuer.pem"])\n',
            "docs/e.md": "```bash\ndocker run --rm alpine openssl genpkey -algorithm ed25519\n```\n",
            "deploy/f.yml": "run: docker compose -f x.yml run --rm app cat /run/secrets/polaris_signing_key\n",
            "Makefile": "key:\n\tdocker run --rm alpine openssl genrsa 2048\n",
        }
        other = {
            "scripts/g.sh": "openssl genpkey -out key.pem\ndocker run -d --name db postgres:16\n",
            "docs/h.md": "`docker run` starts a container; `generate_keypair` makes a key.\n",
        }
        for name, text in {**printing, **other}.items():
            (tmp / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp / name).write_text(text)
        # As from a hook that is committing something else: its index keeps its bytes, and is not what is read.
        index = tmp / ".git" / "a-hooks-index"
        subprocess.run(["git", "init", "-q", str(tmp)], env=self.own_git(), check=True, capture_output=True)
        subprocess.run(["git", "-C", str(tmp), "read-tree", "--empty"], env=dict(self.own_git(), GIT_INDEX_FILE=str(index)), check=True)
        kept = index.read_bytes()
        with mock.patch.dict(os.environ, GIT_INDEX_FILE=str(index)):
            subprocess.run(["git", "-C", str(tmp), "add", "-A"], env=self.own_git(), check=True, capture_output=True)
            found = self.starts_that_print_a_key(tmp)
        self.assertEqual(index.read_bytes(), kept)
        self.assertEqual(set(found), set(printing))


HELPER = ROOT / "scripts" / "polaris-host-lock.sh"


# A stand-in kubectl for a cluster where one member never schedules: it answers as kubectl does,
# failing for a pod with no previous container, a Pending pod's log and Endpoints not yet made.
_KUBECTL = r"""#!/bin/bash
case "$*" in
  *"get pods -o name"*) printf 'pod/polaris-app-1\npod/polaris-postgres-1\n' ;;
  *"get pods"*) echo "polaris-postgres-1 0/1 Pending" ;;
  *"get endpoints"*) echo 'Error from server (NotFound): endpoints not found' >&2; exit 1 ;;
  *"get events"*) echo "Warning FailedScheduling pod/polaris-postgres-1 0/1 nodes are available: 1 Insufficient cpu." ;;
  *"describe nodes"*) printf 'Allocated resources:\n  cpu 3950m (98%%)\nEvents: <none>\n' ;;
  *describe*) printf 'Events:\n  Warning FailedScheduling Insufficient cpu\n' ;;
  *"--previous"*) echo 'Error from server (BadRequest): previous terminated container not found' >&2; exit 1 ;;
  *postgres-1*) echo 'Error from server (BadRequest): container "postgres" is waiting to start' >&2; exit 1 ;;
  *logs*) echo "a log line" ;;
esac
"""


class DrillDiagnosticsReachTheirFail(unittest.TestCase):
    """A drill's diagnostics run when something already failed, so each command in them may fail
    too. Under `set -euo pipefail` the first that did ended the drill there: the kind job of
    2026-10-09 stopped at the first pod's previous log, before the Pending member whose scheduler
    reason was the answer, and before the `fail` that names what broke. The blocks run here, cut
    from the drills, under their own options and a stand-in kubectl."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        bin_dir = pathlib.Path(self.tmp.name)
        (bin_dir / "kubectl").write_text(_KUBECTL)
        (bin_dir / "kubectl").chmod(0o755)
        self.path = f"{bin_dir}:/usr/bin:/bin"

    def tearDown(self):
        self.tmp.cleanup()

    def run_block(self, block):
        script = ('NS=polaris; REL=polaris; LAST_INSERT_ERR=; fail() { echo "FAIL: $*"; exit 1; }\n'
                  + block + '\necho "REACHED THE FAIL"\n')
        return subprocess.run(["bash", "-euo", "pipefail", "-c", script], capture_output=True, text=True,
                              env={"PATH": self.path}, timeout=30)

    def function(self, rel, name):
        lines = (ROOT / rel).read_text().splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith(name + "() {"))
        end = next(i for i in range(start, len(lines)) if lines[i] == "}")
        return "\n".join(lines[start:end + 1])

    def diagnose(self, rel):
        lines = (ROOT / rel).read_text().splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith("diagnose() {"))
        if lines[start].rstrip().endswith("}"):
            return lines[start] + "\ndiagnose"
        end = next(i for i in range(start, len(lines)) if lines[i] == "}")
        return "\n".join(lines[start:end + 1]) + "\ndiagnose"

    def test_each_diagnose_reaches_the_fail_after_it(self):
        for rel in ("scripts/polaris-helm-drill.sh", "scripts/polaris-helm-upgrade-drill.sh",
                    "scripts/polaris-zone-loss-drill.sh"):
            with self.subTest(rel):
                r = self.run_block(self.diagnose(rel))
                self.assertIn("REACHED THE FAIL", r.stdout, f"{rel}: diagnose ended the drill:\n{r.stdout}{r.stderr}")

    def test_the_zone_loss_restarted_node_block_reaches_the_fail(self):
        # The node that started again is read through docker; a docker that fails each call must not end the drill.
        bin_dir = pathlib.Path(self.tmp.name)
        (bin_dir / "docker").write_text('#!/bin/bash\necho "Error response from daemon: No such container" >&2\nexit 1\n')
        (bin_dir / "docker").chmod(0o755)
        r = self.run_block("CLUSTER=polaris-zones; RESTARTED=polaris-zones-worker2; RESTART_AT=0\n"
                           + self.function("scripts/polaris-zone-loss-drill.sh", "inotify_report") + "\n"
                           + self.diagnose("scripts/polaris-zone-loss-drill.sh"))
        self.assertIn("[polaris-zones-worker2] kubelet and containerd errors since it started", r.stderr,
                      "the block for the node that started again must run")
        self.assertIn("the last lines of its previous run", r.stderr, "kube-proxy's previous run must be asked for")
        self.assertIn("[polaris-zones-worker2] inotify descriptors held (count uid) per node: unread", r.stderr,
                      "the inotify report must run and say what it could not read")
        self.assertIn("REACHED THE FAIL", r.stdout, r.stdout + r.stderr)

    def test_the_zone_loss_kube_proxy_lookup_may_fail(self):
        # A kubectl that cannot list the node's kube-proxy must not end the drill, and no log is asked for.
        bin_dir = pathlib.Path(self.tmp.name)
        (bin_dir / "docker").write_text("#!/bin/bash\nexit 1\n")
        (bin_dir / "docker").chmod(0o755)
        kubectl = bin_dir / "kubectl"
        kubectl.write_text(kubectl.read_text().replace(
            'case "$*" in\n', 'case "$*" in\n  *k8s-app=kube-proxy*) echo "Unable to connect to the server" >&2; exit 1 ;;\n', 1))
        r = self.run_block("CLUSTER=polaris-zones; RESTARTED=polaris-zones-worker2; RESTART_AT=0\n"
                           + self.function("scripts/polaris-zone-loss-drill.sh", "inotify_report") + "\n"
                           + self.diagnose("scripts/polaris-zone-loss-drill.sh"))
        self.assertNotIn("the last lines of its previous run", r.stderr, r.stderr)
        self.assertIn("[polaris-zones-worker2] inotify descriptors held", r.stderr, "the block must go on past the lookup")
        self.assertIn("REACHED THE FAIL", r.stdout, r.stdout + r.stderr)

    def test_the_install_diagnostics_reach_the_pending_member(self):
        text = (ROOT / "scripts/polaris-helm-drill.sh").read_text()
        block = text.split("--wait --timeout 12m >/dev/null || {\n", 1)[1].split("\n    }\n", 1)[0]
        r = self.run_block(block)
        self.assertIn("FAIL: helm install did not reach ready", r.stdout, r.stdout + r.stderr)
        self.assertIn("== pod/polaris-postgres-1: events ==", r.stdout, "the loop must reach the Pending member")
        self.assertIn("Insufficient cpu", r.stdout, "the scheduler's reason must be printed")
        self.assertIn("Allocated resources", r.stdout, "the node's room must be printed")



class HelmUpgradeCountsTheMigrationsSinceTheRelease(unittest.TestCase):
    """scripts/polaris-helm-upgrade-drill.sh requires the upgrade to apply exactly the up-migrations this
    commit has and the previous release does not. It required "at least one", and once v1.0.0-rc.71 was
    cut with nothing added since, every pull request read 114 before, 114 after and failed. Its own two
    functions run here, cut from the drill, against a scratch repository of three commits."""

    def functions(self):
        lines = (ROOT / "scripts" / "polaris-helm-upgrade-drill.sh").read_text().splitlines()
        out = []
        for name in ("migrations_new", "migrations_since"):
            start = next(i for i, line in enumerate(lines) if line.startswith(name + "() {"))
            end = next(i for i in range(start, len(lines)) if lines[i] == "}")
            out += lines[start:end + 1]
        return "\n".join(out)

    def setUp(self):
        self.repo = pathlib.Path(tempfile.mkdtemp(prefix="polaris-helm-count-"))
        self.addCleanup(shutil.rmtree, self.repo, True)
        # A hook's GIT_DIR or GIT_INDEX_FILE would send these commits into the repository being committed.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
        mig = self.repo / "polaris_sql" / "migrations"
        mig.mkdir(parents=True)
        self.git("init", "-q")
        for f in ("2026-01-01-001-a.up.sql", "2026-01-01-001-a.down.sql"):
            (mig / f).write_text("SELECT 1;\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "the release")
        self.release = self.git("rev-parse", "HEAD")
        self.git("commit", "-q", "--allow-empty", "-m", "nothing added")
        self.same = self.git("rev-parse", "HEAD")
        for f in ("2026-02-01-001-b.up.sql", "2026-02-01-001-b.down.sql"):
            (mig / f).write_text("SELECT 2;\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "one migration")
        self.one = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def run_fn(self, call, target="TARGETSHA"):
        script = 'ROOT=%s; FROM=v-release; TARGET=%s\n%s\n%s' % (self.repo, target, self.functions(), call)
        return subprocess.run(["bash", "-c", script], env=self.env, capture_output=True, text=True, timeout=30)

    def test_nothing_added_since_the_release_is_zero_and_passes(self):
        r = self.run_fn("migrations_new %s %s" % (self.release, self.same))
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "0"), r.stderr)
        r = self.run_fn("migrations_since 114 114 0")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("no migration since v-release", r.stdout)
        # The form this replaced fails on the same numbers: the defect, kept visible.
        old = subprocess.run(["bash", "-c", 'AFTER=114 BEFORE=114; [[ "${AFTER}" -gt "${BEFORE}" ]]'],
                             env=self.env, capture_output=True, text=True)
        self.assertNotEqual(old.returncode, 0)

    def test_one_added_must_be_applied_exactly_once(self):
        r = self.run_fn("migrations_new %s %s" % (self.release, self.one))
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "1"), r.stderr)
        self.assertEqual(self.run_fn("migrations_since 114 115 1").returncode, 0)
        for before, after in ((114, 114), (114, 116), (115, 114)):
            with self.subTest(before=before, after=after):
                r = self.run_fn("migrations_since %d %d 1" % (before, after))
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("has 1 that v-release does not", r.stdout)
        r = self.run_fn("migrations_since 114 115 0")
        self.assertNotEqual(r.returncode, 0, "a migration applied that the commit does not add must fail")

    def test_a_count_that_was_not_read_is_named(self):
        for args in ("'' 114 0", "114 '' 0", "114 114 ''", "114 x 0"):
            with self.subTest(args=args):
                r = self.run_fn("migrations_since %s" % args)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("the migration counts could not be read", r.stdout)

    def test_a_revision_that_cannot_be_read_is_refused(self):
        r = self.run_fn("migrations_new %s 0000000000000000000000000000000000000000" % self.release)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not list the migrations", r.stdout)

# A stand-in polaris-migrate.sh: records the environment it was run with and its arguments, and
# fails --up or --sync-objects when the case asks.
_MIGRATE = r"""#!/bin/sh
echo "POLARIS_ENV=${POLARIS_ENV-unset} $*" >> "$STUB_LOG"
case "$*" in
  *--up*) exit "${STUB_UP_RC:-0}" ;;
  *--sync-objects*) exit "${STUB_SYNC_RC:-0}" ;;
esac
exit 0
"""


class UpgradesRunTheSyncAsProduction(unittest.TestCase):
    """Every path that upgrades a production database runs `polaris-migrate.sh --sync-objects` with
    POLARIS_ENV=production, so the sync raises the notional sample's anonymity floor of one there
    (test_migrate_runner.py proves the raise); and the Linux installer stops when a migration fails.
    Until 2026-10-10 it ran both inside an && list, which set -e does not stop, and went on to the
    health check. The blocks run here, cut from the scripts, under their own options."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-upgrade-env-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "scripts").mkdir()
        (self.tmp / "scripts" / "polaris-migrate.sh").write_text(_MIGRATE)
        (self.tmp / "scripts" / "polaris-migrate.sh").chmod(0o755)
        self.log = self.tmp / "migrate.log"

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def run_block(self, block, **env):
        full = {"PATH": "/usr/bin:/bin", "HOME": str(self.tmp), "STUB_LOG": str(self.log)}
        full.update(env)
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + block + '\necho "REACHED THE HEALTH CHECK"\n'],
                              env=full, capture_output=True, text=True, timeout=30)

    @staticmethod
    def function(text, name):
        lines = text.splitlines()
        start = lines.index(name + "() {")
        end = next(i for i in range(start, len(lines)) if lines[i] == "}")
        return "\n".join(lines[start:end + 1])

    def install_block(self):
        text = (ROOT / "deploy" / "linux" / "install.sh").read_text()
        helpers = [line for line in text.splitlines() if line.startswith(("ok()", "die()"))]
        self.assertEqual(len(helpers), 2, helpers)
        return "\n".join(helpers + [self.function(text, "migrate_stack"),
                                    'INSTALL_DIR="%s"' % self.tmp, "migrate_stack"])

    def test_the_installer_migrates_and_syncs_as_production(self):
        r = self.run_block(self.install_block())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls(), ["POLARIS_ENV=production --up --target=docker-stack",
                                        "POLARIS_ENV=production --sync-objects --target=docker-stack"])
        self.assertIn("ok   migrations applied + DB objects synced", r.stdout)

    def test_a_failed_migration_stops_the_install(self):
        r = self.run_block(self.install_block(), STUB_UP_RC="5")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("install: the migrations did not apply", r.stderr)
        self.assertNotIn("REACHED THE HEALTH CHECK", r.stdout)
        self.assertEqual(len(self.calls()), 1, "the objects were synced after a migration failed")

    def test_a_failed_sync_stops_the_install(self):
        r = self.run_block(self.install_block(), STUB_SYNC_RC="5")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("install: the database objects did not sync", r.stderr)
        self.assertNotIn("REACHED THE HEALTH CHECK", r.stdout)

    def test_the_installer_migrates_only_through_that_step(self):
        text = (ROOT / "deploy" / "linux" / "install.sh").read_text()
        self.assertIn("\n    migrate_stack\n", self.function(text, "stage_app") + "\n",
                      "stage_app no longer runs the migration step")
        outside = text.replace(self.function(text, "migrate_stack"), "")
        self.assertNotIn("polaris-migrate.sh --", outside, "a migration call outside migrate_stack")

    def test_the_deploy_migrates_and_syncs_as_production(self):
        text = (ROOT / "scripts" / "polaris-deploy.sh").read_text()
        lines = [line for line in text.splitlines()
                 if "polaris-migrate.sh" in line and not line.lstrip().startswith("#")]
        self.assertEqual(len(lines), 2, lines)
        r = self.run_block('SCRIPT_DIR="%s"\n%s' % (self.tmp / "scripts", "\n".join(lines)), POLARIS_ENV="staging")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls(), ["POLARIS_ENV=production --up --target=docker-stack",
                                        "POLARIS_ENV=production --sync-objects --target=docker-stack"])

    def test_the_charts_migration_job_runs_as_production(self):
        job = (ROOT / "deploy" / "helm" / "polaris" / "templates" / "migrate-job.yaml").read_text()
        container = job.split("        - name: migrate\n", 1)[1]
        env = container.split("          env:\n", 1)[1].split("          resources:", 1)[0]
        self.assertIn("            - {name: POLARIS_ENV, value: production}\n", env)
        self.assertIn("/opt/polaris/scripts/polaris-migrate.sh --sync-objects", container)

    def test_the_databases_they_upgrade_are_initialised_as_production(self):
        """What the three rest on: the database each upgrades was initialised by docker-init.sh with
        POLARIS_ENV=production, so its production block (the demo accounts, the floor) ran there."""
        compose = (ROOT / "polaris_web" / "docker-compose.prod.yml").read_text()
        block = []
        for line in compose.split("\n  postgres:\n", 1)[1].splitlines():
            if line.startswith("  ") and not line.startswith("    "):
                break
            block.append(line)
        self.assertIn("      POLARIS_ENV: production", block)
        chart = (ROOT / "deploy" / "helm" / "polaris" / "templates" / "postgres.yaml").read_text()
        self.assertIn("- {name: POLARIS_ENV, value: production}", chart)


class TheInstallerStopsAtAFailedStep(unittest.TestCase):
    """install.sh's docker.service, image build and secrets steps, cut from the script and run under its
    options: each failure stops the install there, naming the command to re-run. Until 2026-10-10 each
    ran as `... && ok`, which set -e does not stop, so the install went on without a running Docker,
    its images or its secrets."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-install-steps-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "polaris_web").mkdir()
        (self.tmp / "scripts").mkdir()
        (self.tmp / "bin").mkdir()
        for path, rc in ((self.tmp / "bin" / "docker", "STUB_BUILD_RC"),
                         (self.tmp / "bin" / "systemctl", "STUB_SYSTEMCTL_RC"),
                         (self.tmp / "scripts" / "polaris-generate-secrets.sh", "STUB_SECRETS_RC")):
            path.write_text('#!/bin/sh\necho "$(basename "$0") $*" >> "%s"\nexit "${%s:-0}"\n'
                            % (self.tmp / "calls.log", rc))
            path.chmod(0o755)
        self.text = (ROOT / "deploy" / "linux" / "install.sh").read_text()

    def cut(self, first, last):
        lines = self.text.splitlines()
        start = next(i for i, line in enumerate(lines) if first in line)
        end = next(i for i in range(start, len(lines)) if last in lines[i])
        self.assertLessEqual(end - start, 3, "the step grew: %r" % lines[start:end + 1])
        return "\n".join(lines[start:end + 1])

    def run_step(self, step, **env):
        helpers = [line for line in self.text.splitlines() if line.startswith(("ok()", "die()"))]
        script = "set -euo pipefail\n%s\nINSTALL_DIR=\"%s\"\n%s\necho \"REACHED THE NEXT STEP\"\n" % (
            "\n".join(helpers), self.tmp, step)
        full = {"PATH": "%s:/usr/bin:/bin" % (self.tmp / "bin"), "HOME": str(self.tmp)}
        full.update(env)
        return subprocess.run(["bash", "-c", script], env=full, capture_output=True, text=True, timeout=30)

    def test_a_docker_service_that_does_not_start_stops_the_install(self):
        step = self.cut("systemctl enable --now docker", 'ok "docker.service enabled and running"')
        ok = self.run_step(step)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("ok   docker.service enabled and running", ok.stdout)
        self.assertIn("systemctl enable --now docker", (self.tmp / "calls.log").read_text())
        r = self.run_step(step, STUB_SYSTEMCTL_RC="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("install: docker.service could not be enabled and started (systemctl enable --now docker",
                      r.stderr)
        self.assertNotIn("REACHED THE NEXT STEP", r.stdout)
        self.assertNotIn("docker.service enabled and running", r.stdout)

    def test_no_step_reports_ok_through_an_and_list(self):
        self.assertEqual([line for line in self.text.splitlines() if "&& ok" in line], [])

    def test_a_failed_image_build_stops_the_install(self):
        step = self.cut("docker-compose.prod.yml build -q )", 'ok "production images built"')
        ok = self.run_step(step)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("ok   production images built", ok.stdout)
        r = self.run_step(step, STUB_BUILD_RC="17")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("install: the production images did not build (cd %s/polaris_web && docker compose" % self.tmp,
                      r.stderr)
        self.assertNotIn("REACHED THE NEXT STEP", r.stdout)
        self.assertNotIn("production images built", r.stdout)

    def test_failed_secrets_stop_the_install(self):
        step = self.cut("bash scripts/polaris-generate-secrets.sh >/dev/null )", 'ok "secrets present')
        ok = self.run_step(step)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("ok   secrets present under polaris_web/secrets/", ok.stdout)
        r = self.run_step(step, STUB_SECRETS_RC="3")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("install: the secrets were not generated (cd %s && bash scripts/polaris-generate-secrets.sh)"
                      % self.tmp, r.stderr)
        self.assertNotIn("REACHED THE NEXT STEP", r.stdout)


def _cut(rel, first, last="}"):
    """The lines of ROOT/rel from the one starting with FIRST to the first after it that is exactly LAST."""
    lines = (ROOT / rel).read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(first))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == last)
    return "\n".join(lines[start:end + 1])


class _CutBlock(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_bash(self, script, **env):
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + script], capture_output=True, text=True,
                              timeout=60, env=dict({"PATH": "/usr/bin:/bin", "HOME": self.tmp.name}, **env))


class ArchivingFailureWarnsAndTheDeployGoesOn(_CutBlock):
    """polaris-deploy.sh's step 5c promises that a pgBackRest failure warns and does not block. Its
    failure branch printed the log's ERROR and HINT lines with a grep, and under the deploy's
    `set -euo pipefail` a log without them (a daemon or compose failure says "Error") ended the deploy
    there, after the infrastructure was up and before the app was rolled. The block runs here, cut from
    the script, with a stand-in compose."""

    BLOCK = _cut("scripts/polaris-deploy.sh", 'if [[ "${POLARIS_PGBACKREST_ENABLED:-1}" == "1" ]]; then', "fi")
    COMPOSE = r'''COMPOSE_FILE=polaris_web/docker-compose.prod.yml; SCRIPT_DIR=/nonexistent
compose() {
    case "$*" in
      *"SHOW archive_mode"*) echo on ;;
      *stanza-create*) [ -n "${STUB_CREATE_FAILS:-}" ] && { printf '%s\n' "$STUB_CREATE_FAILS"; return 1; }; return 0 ;;
      *"--stanza=polaris check"*) printf '%s\n' "$STUB_CHECK_FAILS"; return 28 ;;
      *) echo "unexpected compose $*" >&2; return 99 ;;
    esac
}
'''

    def run_5c(self, **env):
        self.assertIn("stanza-create", self.BLOCK, "the cut missed step 5c")
        tmpdir = self.dir / "t"
        tmpdir.mkdir()
        r = self.run_bash(self.COMPOSE + self.BLOCK + '\necho "THE DEPLOY GOES ON"\n', TMPDIR=str(tmpdir), **env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("THE DEPLOY GOES ON", r.stdout)
        self.assertEqual(list(tmpdir.iterdir()), [], "the stanza log was left behind")
        return r

    def test_a_failure_without_pgbackrest_lines_warns_and_goes_on(self):
        r = self.run_5c(STUB_CREATE_FAILS="Error response from daemon: container 4f2a is restarting")
        self.assertIn("pgBackRest stanza-create/check FAILED", r.stderr)
        self.assertIn("pgbackrest --stanza=polaris check", r.stderr, "the generic advice must be printed")

    def test_error_028_names_the_stanza_upgrade_and_the_backup_after_it(self):
        r = self.run_5c(STUB_CHECK_FAILS="ERROR: [028]: backup and archive info files exist but do not match the database\n"
                                         "HINT: is this the correct stanza?")
        self.assertIn("       ERROR: [028]", r.stderr, "pgBackRest's own line must be printed")
        self.assertIn("pgbackrest --stanza=polaris stanza-upgrade", r.stderr)
        self.assertIn("pgbackrest --stanza=polaris --type=full backup", r.stderr)


class DeployRefusesAnotherMajorsCluster(_CutBlock):
    """A PostgreSQL server refuses a cluster another major initialised. A FROM line moved to a new major
    and deployed recreated postgres on a cluster it could not open, and the database stayed down until the
    line went back. The deploy's check, cut from polaris-deploy.sh, with a stand-in docker that lists the
    project's pg_data volumes and reads PG_VERSION from one, with the stack's postgres image or, when that
    image is absent, the pinned alpine, whose pull can fail as Docker Hub's rate limit makes it fail."""

    FN = _cut("scripts/polaris-deploy.sh", "pg_major_check() {")
    DOCKER = r'''PROJECT=proj
compose() { [ "$*" = "config --format json" ] && echo '{"services": {"postgres": {"image": "polaris-postgres:prod"}}}'; }
docker() {
    echo "docker $*" >> "$STUB_CALLS"
    case "$1 $2" in
      "volume ls") printf '%s' "${STUB_VOLS:-}" ;;
      "image inspect") [ -n "${STUB_IMAGE_PRESENT:-}" ] ;;
      "run --rm")
        case "$*" in
          *"--pull=never "*polaris-postgres:prod*) ;;
          *"--pull=missing "*alpine:3.25@sha256:*)
            [ -z "${STUB_PULL_FAILS:-}" ] || { echo "docker: toomanyrequests: You have reached your unauthenticated pull rate limit" >&2; return 125; } ;;
          *) echo "unexpected docker run $*" >&2; return 99 ;;
        esac
        [ -z "${STUB_RUN_FAILS:-}" ] || { echo "docker: Error response from daemon: mounts denied" >&2; return 125; }
        printf '%s\n' "$STUB_PG_VERSION" ;;
      *) echo "unexpected docker $*" >&2; return 99 ;;
    esac
}
'''

    def check(self, from_line, vols="proj_pg_data", pg_version="16", run_fails="", image_present="1", pull_fails=""):
        (self.dir / "polaris_web").mkdir(exist_ok=True)
        (self.dir / "polaris_web" / "Dockerfile.postgres").write_text("# the base\n%s\nENTRYPOINT [\"x\"]\n" % from_line)
        self.calls = self.dir / "calls"
        self.calls.write_text("")
        r = self.run_bash(self.DOCKER + self.FN + '\nif pg_major_check; then echo PASSED; else echo REFUSED; fi\n',
                          POLARIS_ROOT=self.tmp.name, STUB_VOLS=vols, STUB_PG_VERSION=pg_version,
                          STUB_RUN_FAILS=run_fails, STUB_IMAGE_PRESENT=image_present, STUB_PULL_FAILS=pull_fails,
                          STUB_CALLS=str(self.calls), TMPDIR=self.tmp.name)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir() if p.name.startswith("polaris-pg-major")), [],
                         "the check left its error file behind")
        return r.stdout.strip(), r.stderr

    def test_a_same_major_deploy_needs_no_registry(self):
        """Read with the stack's own image, never pulled: Docker Hub's rate limit cannot refuse a correct deploy."""
        base = "FROM postgres:16-alpine@sha256:%s" % ("ab" * 32)
        got, err = self.check(base, pull_fails="1")
        self.assertEqual(got, "PASSED", err)
        self.assertIn("run --rm --pull=never --entrypoint sh -v proj_pg_data:/d:ro polaris-postgres:prod",
                      self.calls.read_text())
        got, err = self.check(base, image_present="", pull_fails="")
        self.assertEqual(got, "PASSED", "without the stack's image the pinned alpine reads it: " + err)
        got, err = self.check(base, image_present="", pull_fails="1")
        self.assertEqual(got, "REFUSED", err)
        self.assertIn("pull rate limit", err, "docker's own words must be in the refusal")

    def test_a_cluster_of_another_major_is_refused_both_ways(self):
        for cluster, image in (("16", "17"), ("17", "16")):
            with self.subTest(cluster=cluster, image=image):
                got, err = self.check("FROM postgres:%s-alpine@sha256:%s" % (image, "ab" * 32), pg_version=cluster)
                self.assertEqual(got, "REFUSED", err)
                self.assertIn("proj_pg_data holds a PostgreSQL %s cluster" % cluster, err)
                self.assertIn("is PostgreSQL %s" % image, err)
                self.assertIn('"Postgres version upgrade"', err)

    def test_the_same_major_a_new_volume_and_an_empty_one_pass(self):
        base = "FROM postgres:16-alpine@sha256:%s" % ("ab" * 32)
        self.assertEqual(self.check(base)[0], "PASSED")
        self.assertEqual(self.check(base, vols="")[0], "PASSED", "a first deploy has no volume")
        self.assertEqual(self.check(base, pg_version="none")[0], "PASSED", "an empty volume is initialised by the image")

    def test_what_cannot_be_read_is_refused(self):
        base = "FROM postgres:16-alpine@sha256:%s" % ("ab" * 32)
        for name, kw, says in (("unreadable cluster", {"run_fails": "1"}, "could not read proj_pg_data's PG_VERSION"),
                               ("two volumes", {"vols": "proj_pg_data\nproj_other"}, "more than one pg_data volume"),
                               ("no major in FROM", {"from_line": "FROM postgres:latest"}, "no single 'FROM postgres:<major>'")):
            with self.subTest(name):
                got, err = self.check(kw.pop("from_line", base), **kw)
                self.assertEqual(got, "REFUSED", err)
                self.assertIn(says, err)


class UpgradeRollbackStopsAtAFailedCopy(_CutBlock):
    """OPERATIONS.md's rollback from a PostgreSQL major upgrade copies the old cluster back and redeploys,
    then moves pgBackRest's stanza back to it. Pasted into a shell, its lines ran one after another, so a
    copy that failed (a full disk) was followed by a deploy onto half a cluster. The block runs here, cut
    from the document the way scripts/polaris-pg-upgrade-drill.sh cuts it, with a stand-in docker and deploy."""

    DOCKER = r'''#!/bin/sh
echo "docker $*" >> "$CALLS"
case "$*" in
  *"docker-compose.prod.yml config") echo "name: proj" ;;
  "volume inspect"*) ;;
  *" down") ;;
  "run --rm"*) exit "${STUB_COPY_RC:-0}" ;;
  *"printenv POLARIS_PGBACKREST_ENABLED") echo "$STUB_ARCHIVING" ;;
  *pgbackrest*) ;;
  *) echo "unexpected docker $*" >&2; exit 99 ;;
esac
'''

    def walk(self, **env):
        doc = (ROOT / "docs" / "operator" / "OPERATIONS.md").read_text()
        sec = doc[doc.index("### Postgres version upgrade"):doc.index("### TLS certificate renewal")]
        a = sec.index("```bash", sec.index("To go back")) + len("```bash\n")
        block = sec[a:sec.index("```", a)]
        for d in ("bin", "polaris_web", "scripts"):
            (self.dir / d).mkdir(exist_ok=True)
        (self.dir / "bin" / "docker").write_text(self.DOCKER)
        (self.dir / "scripts" / "polaris-deploy.sh").write_text('#!/bin/sh\necho "deploy $*" >> "$CALLS"\n')
        # The block reads the project with polaris.env loaded, as the deploy does; here there is none.
        shutil.copy(LOADER, self.dir / "scripts" / "polaris-env.sh")
        for f in (self.dir / "bin" / "docker", self.dir / "scripts" / "polaris-deploy.sh"):
            f.chmod(0o755)
        calls = self.dir / "calls"
        r = subprocess.run(["bash", "-c", block], cwd=self.dir, capture_output=True, text=True, timeout=60,
                           env=dict({"PATH": "%s:/usr/bin:/bin" % (self.dir / "bin"), "CALLS": str(calls),
                                     "POLARIS_ENV_FILE": ""}, **env))
        return r, (calls.read_text().splitlines() if calls.exists() else [])

    def test_a_failed_copy_is_not_deployed_onto(self):
        r, calls = self.walk(STUB_COPY_RC="1", STUB_ARCHIVING="1")
        self.assertNotEqual(r.returncode, 0, "a failed rollback must end non-zero")
        self.assertTrue(any(c.startswith("docker run --rm") for c in calls), calls)
        self.assertFalse([c for c in calls if c.startswith("deploy") or "pgbackrest" in c or "printenv" in c], calls)

    def test_the_stanza_follows_the_old_cluster_back_when_the_stack_archives(self):
        r, calls = self.walk(STUB_ARCHIVING="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        tail = [c for c in calls if c.startswith("deploy") or "pgbackrest" in c]
        self.assertEqual(len(tail), 3, calls)
        self.assertTrue(tail[0].startswith("deploy prod --no-pull"), tail)
        self.assertTrue(tail[1].endswith("pgbackrest --stanza=polaris stanza-upgrade"), tail)
        self.assertTrue(tail[2].endswith("pgbackrest --stanza=polaris --type=full backup"), tail)

    def test_a_stack_that_does_not_archive_skips_pgbackrest(self):
        r, calls = self.walk(STUB_ARCHIVING="0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(any(c.startswith("deploy") for c in calls), calls)
        self.assertFalse([c for c in calls if "pgbackrest" in c], calls)


class PgUpgradeDrillStateFailsClosed(_CutBlock):
    """The PostgreSQL upgrade drill compares each table's count and a digest of its rows before and after.
    Read inside printf's arguments, a failed count or copy went unseen by set -e, and a table never read
    hashed as empty input: both states compared equal and the drill passed. state() runs here, cut from
    the drill, with a stand-in database of 42 tables."""

    FN = _cut("scripts/polaris-pg-upgrade-drill.sh", "state() {")
    DB = r'''fail() { echo "FAIL: $*" >&2; exit 1; }
CANONICAL_CONSTRAINTS="SELECT the constraints, each read back"
sql() {
    case "$*" in
      *"format('%I.%I'"*) for i in $(seq 10 51); do echo "public.t$i"; done ;;
      *"count(*) FROM public.t${STUB_COUNT_FAILS:-none}") return 2 ;;
      *"count(*) FROM"*) echo 2 ;;
      *) for kind in ${STUB_KINDS-seq trigger constraint index function owner grant execute seqgrant colgrant defacl}; do
             echo "${kind} a b"; done ;;
    esac
}
compose() {
    local q; q=$(cat)
    case "$q" in
      *"FROM public.t${STUB_COPY_FAILS:-none})"*) echo "ERROR:  could not read" >&2; return 3 ;;
      *"FROM public.t${STUB_COPY_EMPTY:-none})"*) return 0 ;;
      *) printf 'r1\nr2\n' ;;
    esac
}
'''

    def state(self, **env):
        out = self.dir / "state.txt"
        r = self.run_bash(self.DB + self.FN + '\nstate "%s"\necho "STATE WRITTEN"\n' % out, **env)
        return r, out

    def test_every_table_is_read(self):
        r, out = self.state()
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [line for line in out.read_text().splitlines() if line.startswith("rows ")]
        self.assertEqual(len(rows), 42)
        self.assertNotIn("e3b0c442", out.read_text())

    def test_a_failed_read_fails_and_names_its_table(self):
        for env, says in (({"STUB_COPY_FAILS": "23"}, "could not copy public.t23"),
                          ({"STUB_COUNT_FAILS": "11"}, "could not count public.t11"),
                          ({"STUB_COPY_EMPTY": "37"}, "public.t37 counts 2 rows, but its copy read none"),
                          ({"STUB_KINDS": "seq trigger index function owner grant execute seqgrant colgrant defacl"},
                           "the state read no constraint facts")):
            with self.subTest(**env):
                r, _ = self.state(**env)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn(says, r.stderr)
                self.assertNotIn("STATE WRITTEN", r.stdout)


if __name__ == "__main__":
    unittest.main()
