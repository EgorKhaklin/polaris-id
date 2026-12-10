# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""run.sh's three wallet inputs: each one is the wallet that runs, and a wrong one stops the run.

OID4VCgo runs run.sh in its own CI and asked to test a pull request before its release
(idfoundry/oid4vcgo#312): OID4VCGO_BIN, a prebuilt binary, and OID4VCGO_SRC, a checkout built
with `go build`. OID4VCGO_VERSION stays the default.

No Docker, network or database: `docker` on PATH and PYTHON are stand-ins. The stand-in docker
records every call, "builds" a wallet that carries a token from what it was built from, and
"runs" the container by running $WORK/wallet with the container's arguments. Every wallet here
records its token and arguments, then exits 3, so the harness stops at the wallet's start.
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
import uuid

HERE = pathlib.Path(__file__).resolve().parent
RUN = HERE / "run.sh"
REAL_PY = sys.executable

# Records its argv (one call per line, fields split by \x1f); emulates the two builds and the
# wallet container.
FAKE_DOCKER = r'''#!%(py)s
import json, os, re, sys
args = sys.argv[1:]
work = os.environ["WORK"]
with open(os.path.join(work, "docker.argv"), "a") as f:
    f.write("\x1f".join(args) + "\n")
mounts = {}
for i, a in enumerate(args):
    if a == "-v":
        host, _, rest = args[i + 1].partition(":")
        mounts[rest.split(":")[0]] = host
def wallet(token):
    p = os.path.join(mounts["/out"], "conformance-wallet-vp")
    with open(p, "w") as f:
        f.write(WALLET %% token)
    os.chmod(p, 0o755)
    with open(os.path.join(work, "built.ino"), "w") as f:
        f.write("%%d\n" %% os.stat(p).st_ino)
WALLET = %(wallet)r
SUMS = %(sums)r
if args[:1] == ["run"] and "go" in args:
    assert any(a.startswith("golang:1.26@sha256:") for a in args), args  # the Go image, by digest
    go = args[args.index("go"):]
    if go[1] == "mod":
        sums = json.loads(os.environ.get("FAKE_GO_SUMS") or "null") or SUMS
        path, _, version = go[-1].partition("@")
        print(json.dumps(dict({"Path": path, "Version": version}, **sums.get(go[-1], {})), indent="\t"))
    elif go[1] == "install":
        wallet("INSTALLED " + go[-1])
    elif go[1] == "build":
        wd = args[args.index("-w") + 1]
        main = os.path.join(mounts[wd], go[-1], "main.go")
        wallet("BUILT " + re.search(r"token: (\S+)", open(main).read()).group(1))
    sys.exit(0)
if args[:2] == ["run", "-d"]:
    with open(os.path.join(work, "wallet.modes"), "a") as f:
        for dest, host in sorted(mounts.items()):
            f.write("%%s %%o\n" %% (dest, os.stat(host).st_mode & 0o7777))
    with open(os.path.join(work, "mounted.ino"), "w") as f:
        f.write("%%d\n" %% os.stat(mounts["/w/wallet"]).st_ino)
    i = next(k for k, a in enumerate(args) if a.startswith("alpine:3.20@sha256:"))  # by digest
    assert args[i + 1] == "/w/wallet", args
    os.execv(mounts["/w/wallet"], [args[i + 1]] + args[i + 2:])
sys.exit(0)
'''

# The two lines sum.golang.org records for each release run.sh lists, read independently of run.sh
# (2026-12-10, log records 65008195 and 73210094).
SUMS = {
    "github.com/idfoundry/oid4vcgo@v0.12.0": {
        "Sum": "h1:0S48shym0HCNkh95aBA9W+v3r5daoOVG858PX3B7RrQ=",
        "GoModSum": "h1:owtYyCKR0Wo0KgGkgeljY5F1u1P50/dpadwlFCRe9bk="},
    "go.idfoundry.dev/oid4vcgo@v0.100.0": {
        "Sum": "h1:206f6Pb/H3B1vdtJGCK7SxHDDyBPBQ7GnPVKdks7LO8=",
        "GoModSum": "h1:QMylf2Q/BYBqc69cnG55SI+DnNpYlm5sQsfoTy3IUdg="},
}

# A wallet: writes its token and argv to $WORK/wallet.ran, then exits 3.
WALLET = '#!/bin/sh\nprintf "%%s\\n" "%s" "$@" > "$WORK/wallet.ran"\nexit 3\n'

# PYTHON: `-m venv venv` makes a venv whose pip, polaris-oid4vp and setup_pki.py do nothing more
# than the walk up to the wallet needs.
FAKE_PYTHON = r'''#!/bin/sh
[ "$1 $2" = "-m venv" ] && [ $# = 3 ] || exit 97
case "$3" in "$WORK"/run.??????/venv) ;; *) exit 96;; esac
mkdir -p "$3/bin"
ln -s "%(stubs)s/vpython" "$3/bin/python"
ln -s "%(stubs)s/pip" "$3/bin/pip"
ln -s "%(stubs)s/oid4vp" "$3/bin/polaris-oid4vp"
'''
VPYTHON = r'''#!/bin/sh
case "$1" in */setup_pki.py) echo '{}' > "$2/config.json"; exit 0;; esac
PYTHONPATH="%(stubs)s/site" exec "%(py)s" "$@"
'''
OID4VP = r'''#!/bin/sh
case "$1" in
  serve) echo "  --issuer-trust-anchor PEM"; echo "  --result FILE";;
  keygen) mkdir -p pki && echo anchor > pki/anchor.pem;;
  *) exit 98;;
esac
'''


def setUpModule():
    # run.sh runs git on OID4VCGO_SRC, and so does this file: from a hook, a GIT_* left set
    # would point that git at the index of the commit being made.
    for k in [k for k in os.environ if k.startswith("GIT_")]:
        os.environ.pop(k)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# pip: `wheel -w DIR ...` writes one wheel into DIR; `install` with a file argument (no -r) needs
# that file to exist and records its path in $WORK/pip.installed, so a test sees which wheel ran.
FAKE_PIP = r"""#!/bin/sh
cmd=$1; shift
if [ "$cmd" = wheel ]; then
  while [ $# -gt 0 ]; do
    if [ "$1" = -w ]; then mkdir -p "$2" && : > "$2/polaris_oid4vp-0.0.0-py3-none-any.whl" || exit 95; fi
    shift
  done
  exit 0
fi
if [ "$cmd" = install ]; then
  while [ $# -gt 0 ]; do
    case "$1" in
      -r) shift 2; continue;;
      -*) shift; continue;;
    esac
    [ -f "$1" ] || { echo "pip stub: no file $1" >&2; exit 94; }
    printf "%s\n" "$1" >> "$WORK/pip.installed"
    shift
  done
  exit 0
fi
exit 0
"""


def write_exec(path, text):
    path.write_text(text)
    path.chmod(0o755)


class WalletInputs(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        stubs = self.tmp / "stubs"
        (stubs / "site" / "polaris_oid4vp-0.0.0.dist-info").mkdir(parents=True)
        (stubs / "site" / "polaris_oid4vp-0.0.0.dist-info" / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: polaris-oid4vp\nVersion: 0.0.0\n")
        bindir = self.tmp / "bin"
        bindir.mkdir()
        write_exec(bindir / "docker", FAKE_DOCKER % {"py": REAL_PY, "wallet": WALLET, "sums": SUMS})
        # No network: curl answers FAKE_LATEST as the proxy's @latest, records its arguments, and
        # fails (exit 99) when the test gives no answer.
        write_exec(bindir / "curl", '#!/bin/sh\nprintf "%s\\n" "$*" >> "$WORK/curl.argv"\n'
                                    '[ -n "$FAKE_LATEST" ] || exit 99\nprintf "%s" "$FAKE_LATEST"\n')
        write_exec(stubs / "python", FAKE_PYTHON % {"stubs": stubs})
        write_exec(stubs / "vpython", VPYTHON % {"stubs": stubs, "py": REAL_PY})
        write_exec(stubs / "pip", FAKE_PIP)
        write_exec(stubs / "oid4vp", OID4VP)
        self.work = self.tmp / "work"
        self.work.mkdir()
        # GIT_* are gone already (setUpModule); any OID4VCGO_* of the caller's is dropped too.
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("GIT_", "OID4VCGO_"))
               and k not in ("POLARIS_OID4VP", "PORT", "WALLET_PORT", "WORK", "PYTHON")}
        env.update(PATH="%s:/usr/bin:/bin:/usr/sbin:/sbin" % bindir, WORK=str(self.work),
                   PYTHON=str(stubs / "python"), POLARIS_OID4VP="polaris-oid4vp",
                   PORT=str(free_port()), WALLET_PORT=str(free_port()))
        self.env = env

    def fresh_work(self):
        """An empty $WORK, so each subtest's run starts as a first run does."""
        shutil.rmtree(self.work)
        self.work.mkdir()

    def run_sh(self, umask=None, **extra):
        r = subprocess.run(["bash", str(RUN)], env=dict(self.env, **extra), capture_output=True,
                           text=True, timeout=120,
                           preexec_fn=None if umask is None else (lambda: os.umask(umask)))
        self.out = r.stdout + r.stderr
        return r

    def docker_calls(self):
        p = self.work / "docker.argv"
        return [ln.split("\x1f") for ln in p.read_text().splitlines()] if p.exists() else []

    def builds(self):
        return [c for c in self.docker_calls() if "go" in c]

    def wallet_ran(self):
        p = self.work / "wallet.ran"
        self.assertTrue(p.exists(), "no wallet ran:\n" + self.out)
        lines = p.read_text().splitlines()
        self.assertEqual(lines[1:], ["-config", "/w/config.json"], self.out)
        return lines[0]

    def stopped_at_the_wallet(self, r):
        self.assertEqual(r.returncode, 3, self.out)
        self.assertNotIn("RESULT", self.out)

    def go_module(self):
        src = self.tmp / "checkout"
        (src / "cmd" / "conformance-wallet-vp").mkdir(parents=True)
        (src / "go.mod").write_text("module github.com/idfoundry/oid4vcgo\n\ngo 1.22\n")
        token = uuid.uuid4().hex
        (src / "cmd" / "conformance-wallet-vp" / "main.go").write_text(
            "package main\n\n// token: %s\nfunc main() {}\n" % token)
        return src, token

    # -- the verifier the walk judges by

    def test_a_release_without_serve_result_is_refused_before_any_wallet(self):
        """The walk reads the verifier's verdict from `serve --result`; a polaris-oid4vp whose `serve --help`
        does not list it is refused (exit 2, saying why), not walked with a judge that has nothing to read."""
        stub = OID4VP.replace('; echo "  --result FILE"', '')
        self.assertNotEqual(stub, OID4VP, "the fixture drifted: the stub no longer lists --result")
        write_exec(self.tmp / "stubs" / "oid4vp", stub)
        r = self.run_sh()
        self.assertEqual(r.returncode, 2, self.out)
        self.assertIn("reads the verifier's verdict from serve --result", self.out)
        self.assertFalse((self.work / "wallet.ran").exists(), self.out)

    # -- each input is the wallet that runs

    def test_default_installs_the_pinned_version(self):
        r = self.run_sh()
        self.stopped_at_the_wallet(r)
        pkg = "github.com/idfoundry/oid4vcgo/cmd/conformance-wallet-vp@v0.12.0"
        self.assertEqual([c[c.index("go"):] for c in self.builds()],
                         [["go", "mod", "download", "-json", "github.com/idfoundry/oid4vcgo@v0.12.0"],
                          ["go", "install", pkg]])
        self.assertEqual(self.wallet_ran(), "INSTALLED " + pkg)
        self.assertIn("\nwallet     github.com/idfoundry/oid4vcgo v0.12.0, "
                      "cmd/conformance-wallet-vp\n", r.stdout)

    def test_version_is_the_one_installed(self):
        r = self.run_sh(OID4VCGO_VERSION="v0.100.0")
        self.stopped_at_the_wallet(r)
        pkg = "go.idfoundry.dev/oid4vcgo/cmd/conformance-wallet-vp@v0.100.0"
        self.assertEqual(self.wallet_ran(), "INSTALLED " + pkg)
        self.assertIn("\nwallet     go.idfoundry.dev/oid4vcgo v0.100.0, "
                      "cmd/conformance-wallet-vp\n", r.stdout)

    def test_bin_is_the_wallet_that_runs(self):
        token = uuid.uuid4().hex
        b = self.tmp / "dist" / "conformance-wallet-vp"
        b.parent.mkdir()
        write_exec(b, WALLET % token)
        r = self.run_sh(OID4VCGO_BIN=str(b), OID4VCGO_VERSION="latest")
        self.stopped_at_the_wallet(r)
        self.assertEqual(self.wallet_ran(), token)
        self.assertEqual(self.builds(), [], "a binary is run as is, nothing is built")
        self.assertIn("\nwallet     binary %s, sha256 %s\n"
                      % (b, hashlib.sha256(b.read_bytes()).hexdigest()), r.stdout)

    def test_src_is_built_from_that_checkout(self):
        src, token = self.go_module()
        g = ["git", "-C", str(src)]
        subprocess.run(g + ["init", "-q"], check=True, env=self.env)
        subprocess.run(g + ["add", "-A"], check=True, env=self.env)
        subprocess.run(g + ["-c", "user.name=t", "-c", "user.email=t@t", "-c",
                            "commit.gpgsign=false", "commit", "-qm", "x"], check=True, env=self.env)
        head = subprocess.run(g + ["rev-parse", "HEAD"], check=True, env=self.env,
                              capture_output=True, text=True).stdout.strip()
        self.assertRegex(head, r"^[0-9a-f]{40}$")
        r = self.run_sh(OID4VCGO_SRC=str(src))
        self.stopped_at_the_wallet(r)
        self.assertEqual(self.wallet_ran(), "BUILT " + token)
        (build,) = self.builds()
        self.assertIn("%s:/src:ro" % src, build)
        self.assertEqual(build[build.index("go"):], ["go", "build", "-buildvcs=false", "-o",
                         "/out/conformance-wallet-vp", "./cmd/conformance-wallet-vp"])
        self.assertIn("\nwallet     source %s, commit %s, cmd/conformance-wallet-vp built with "
                      "go build\n" % (src, head), r.stdout)

    # -- a wrong input stops the run, with its reason, before anything runs

    def refused(self, reason, **extra):
        r = self.run_sh(**extra)
        self.assertEqual(r.returncode, 2, self.out)
        self.assertIn(reason, r.stderr)
        self.assertEqual(self.docker_calls(), [], "it went on to build or run a wallet")
        self.assertNotIn("work dir", r.stdout)

    def test_missing_bin(self):
        b = self.tmp / "nowhere" / "conformance-wallet-vp"
        self.refused("OID4VCGO_BIN=%s: no such file" % b, OID4VCGO_BIN=str(b))

    def test_bin_not_executable(self):
        b = self.tmp / "conformance-wallet-vp"
        b.write_text(WALLET % "x")
        b.chmod(stat.S_IRUSR | stat.S_IWUSR)
        self.refused("OID4VCGO_BIN=%s: not executable" % b, OID4VCGO_BIN=str(b))

    def test_bin_and_src(self):
        src, _ = self.go_module()
        b = self.tmp / "conformance-wallet-vp"
        write_exec(b, WALLET % "x")
        self.refused("OID4VCGO_BIN and OID4VCGO_SRC are both set", OID4VCGO_BIN=str(b),
                     OID4VCGO_SRC=str(src))

    def test_src_not_a_module(self):
        src, _ = self.go_module()
        (src / "go.mod").unlink()
        self.refused("OID4VCGO_SRC=%s: not a Go module (no go.mod)" % src, OID4VCGO_SRC=str(src))

    def test_src_without_the_wallet(self):
        src, _ = self.go_module()
        shutil.rmtree(src / "cmd")
        self.refused("OID4VCGO_SRC=%s: no cmd/conformance-wallet-vp in it" % src,
                     OID4VCGO_SRC=str(src))

    # -- the wallet is a named release, read from the module proxy only

    def test_a_version_that_is_not_a_named_release_is_refused(self):
        """`latest`, a branch, a partial version or a release run.sh does not list would install
        whatever the module's host serves that day; each stops the run (exit 2) before anything is
        fetched, built or run."""
        for version in ("LATEST", "main", "master", "v0.98", "0.98.0", "v0.98.0-rc.1", "v0.98.0",
                        "v0.19.0", "v0.100.1", "v0.12.0 github.com/idfoundry/oid4vcgo",
                        "v0.98.0 ", " v0.98.0", "v0.98.0\nv0.12.0", "v0.98.0\n"):
            with self.subTest(version=version):
                self.refused("OID4VCGO_VERSION=%s: name a release this walk lists" % version,
                             OID4VCGO_VERSION=version)

    def test_the_install_reads_the_module_proxy_only_with_the_checksum_database_on(self):
        for version in ("v0.12.0", "v0.100.0"):
            with self.subTest(version=version):
                self.fresh_work()
                r = self.run_sh(OID4VCGO_VERSION=version)
                self.stopped_at_the_wallet(r)
                calls = self.builds()
                self.assertEqual(len(calls), 2, calls)
                for call in calls:
                    env = [call[i + 1] for i, a in enumerate(call[:-1]) if a == "-e"]
                    self.assertEqual([e for e in env if e.startswith("GOPROXY=")],
                                     ["GOPROXY=https://proxy.golang.org"], "one GOPROXY, no direct")
                    self.assertIn("GOSUMDB=sum.golang.org", env)
                    for name in ("GONOSUMDB", "GOPRIVATE", "GOINSECURE", "GONOPROXY", "GONOSUMCHECK"):
                        self.assertFalse([e for e in env if e.startswith(name + "=")], name)
                    self.assertFalse([e for e in env if "insecure" in e.lower()], env)
                mounts = [[c[i + 1] for i, a in enumerate(c[:-1]) if a == "-v" and c[i + 1].endswith(":/go/pkg/mod")]
                          for c in calls]
                self.assertEqual(len(mounts[0]), 1, calls)
                self.assertRegex(mounts[0][0], r"\A%s/gomodcache\.[A-Za-z0-9]{6}:/go/pkg/mod\Z" % re.escape(str(self.work)))
                self.assertEqual(mounts[0], mounts[1], "the install builds the download that was checked")

    def test_a_module_cache_left_in_work_is_never_read(self):
        """The checksum covers the module's zip, not a tree already extracted in a cache: a cache an
        earlier run left in WORK (and a wallet that ran then could write) is never mounted."""
        left = self.work / "gomodcache" / "go.idfoundry.dev" / "oid4vcgo@v0.100.0"
        left.mkdir(parents=True)
        (left / "planted.go").write_text("package planted\n")
        r = self.run_sh(OID4VCGO_VERSION="v0.100.0")
        self.stopped_at_the_wallet(r)
        mounted = [c[i + 1].rsplit(":", 1)[0] for c in self.builds() for i, a in enumerate(c[:-1])
                   if a == "-v" and c[i + 1].endswith(":/go/pkg/mod")]
        self.assertEqual(len(mounted), 2, mounted)
        for path in mounted:
            self.assertNotEqual(path, str(self.work / "gomodcache"))
            self.assertFalse((pathlib.Path(path) / "go.idfoundry.dev").exists(), path)
        self.assertEqual(len(set(mounted)), 1)

    # -- OID4VCgo's own CI: `latest`, from the project's own repository only

    LATEST_URL = "https://proxy.golang.org/go.idfoundry.dev/oid4vcgo/@latest"

    def latest(self, version="v0.101.0", vcs="git", url="https://gitlab.com/idfoundry/oid4vcgo.git"):
        return json.dumps({"Version": version, "Time": "2026-12-10T00:00:00Z",
                           "Origin": {"VCS": vcs, "URL": url, "Hash": "0" * 40,
                                      "Ref": "refs/tags/" + version}}, separators=(",", ":"))

    def curl_calls(self):
        p = self.work / "curl.argv"
        return p.read_text().splitlines() if p.exists() else []

    def test_latest_from_the_projects_own_repository_runs_and_says_it_is_unlisted(self):
        r = self.run_sh(OID4VCGO_VERSION="latest", FAKE_LATEST=self.latest())
        self.stopped_at_the_wallet(r)
        self.assertEqual(self.curl_calls(), ["-fsSL " + self.LATEST_URL])
        pkg = "go.idfoundry.dev/oid4vcgo/cmd/conformance-wallet-vp@v0.101.0"
        self.assertEqual(self.wallet_ran(), "INSTALLED " + pkg)
        self.assertIn("unlisted version v0.101.0, resolved from latest; sum.golang.org alone checks it\n",
                      r.stdout)
        self.assertIn("\nwallet     go.idfoundry.dev/oid4vcgo v0.101.0, cmd/conformance-wallet-vp\n", r.stdout)

    def test_latest_takes_a_table_row_only_at_the_new_path(self):
        """v0.12.0 is listed at the old path; a `latest` of v0.12.0 at go.idfoundry.dev is another
        module, so it is installed from the new path and named unlisted."""
        r = self.run_sh(OID4VCGO_VERSION="latest", FAKE_LATEST=self.latest("v0.12.0"))
        self.stopped_at_the_wallet(r)
        self.assertEqual(self.wallet_ran(), "INSTALLED go.idfoundry.dev/oid4vcgo/cmd/conformance-wallet-vp@v0.12.0")
        self.assertIn("unlisted version v0.12.0, resolved from latest", r.stdout)

    def test_a_latest_answer_with_spaces_is_read_as_json(self):
        r = self.run_sh(OID4VCGO_VERSION="latest", FAKE_LATEST=json.dumps(
            {"Version": "v0.101.0", "Origin": {"VCS": "git", "URL": "https://gitlab.com/idfoundry/oid4vcgo.git"}}))
        self.stopped_at_the_wallet(r)
        self.assertIn("unlisted version v0.101.0, resolved from latest", r.stdout)

    def test_latest_that_the_table_lists_is_compared_with_the_table(self):
        r = self.run_sh(OID4VCGO_VERSION="latest", FAKE_LATEST=self.latest("v0.100.0"))
        self.stopped_at_the_wallet(r)
        self.assertIn("listed version v0.100.0, resolved from latest", r.stdout)
        self.assertNotIn("unlisted", r.stdout)
        self.fresh_work()
        changed = dict(SUMS["go.idfoundry.dev/oid4vcgo@v0.100.0"],
                       Sum="h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        r = self.run_sh(OID4VCGO_VERSION="latest", FAKE_LATEST=self.latest("v0.100.0"),
                        FAKE_GO_SUMS=json.dumps({"go.idfoundry.dev/oid4vcgo@v0.100.0": changed}))
        self.assertEqual(r.returncode, 2, self.out)
        self.assertEqual([c[c.index("go") + 1] for c in self.builds()], ["mod"])

    def test_latest_is_refused_unless_the_projects_own_repository_names_a_release(self):
        cases = {
            "another host": self.latest(url="https://example.org/idfoundry/oid4vcgo.git"),
            "a trailing slash": self.latest(url="https://gitlab.com/idfoundry/oid4vcgo.git/"),
            "a longer URL": self.latest(url="https://gitlab.com/idfoundry/oid4vcgo.git.example"),
            "no .git": self.latest(url="https://gitlab.com/idfoundry/oid4vcgo"),
            "another VCS": self.latest(vcs="hg"),
            "no Origin": json.dumps({"Version": "v0.101.0"}, separators=(",", ":")),
            "a pre-release": self.latest(version="v0.101.0-rc.1"),
            "a pseudo-version": self.latest(version="v0.0.0-20261210000000-000000000000"),
            "no Version": json.dumps({"Origin": {"VCS": "git",
                                     "URL": "https://gitlab.com/idfoundry/oid4vcgo.git"}}),
            "no answer": "",
            "the URL outside Origin": json.dumps({"Version": "v0.101.0", "URL": "https://gitlab.com/idfoundry/oid4vcgo.git",
                                                  "Origin": {"VCS": "git", "URL": "https://example.org/x.git"}},
                                                 separators=(",", ":")),
            "the URL only outside Origin": json.dumps({"Version": "v0.101.0", "URL": "https://gitlab.com/idfoundry/oid4vcgo.git",
                                                       "Origin": {"VCS": "git"}}, separators=(",", ":")),
            "the VCS only outside Origin": json.dumps({"Version": "v0.101.0", "VCS": "git",
                                                       "Origin": {"URL": "https://gitlab.com/idfoundry/oid4vcgo.git"}},
                                                      separators=(",", ":")),
            "a second Origin nested later": json.dumps(
                {"Version": "v0.101.0", "Origin": {"VCS": "git", "URL": "https://example.org/x.git"},
                 "X": {"Origin": {"VCS": "git", "URL": "https://gitlab.com/idfoundry/oid4vcgo.git"}}},
                separators=(",", ":")),
            "spaces after the colons": json.dumps({"Version": "v0.101.0", "Origin": {"VCS": "hg",
                                                   "URL": "https://gitlab.com/idfoundry/oid4vcgo.git"}}),
            "a newline in the version": self.latest(version="v0.101.0\nv0.100.0"),
            "not JSON": "Version v0.101.0 Origin git https://gitlab.com/idfoundry/oid4vcgo.git",
            "a JSON array around a good answer": "[%s]" % self.latest(version="v0.101.0"),
            # JSON's escape: the shell would drop a raw U+0000 before the compare.
            "a U+0000 in the version": self.latest(version="v0.101.0").replace("v0.101.0", "v0.101.0\\u0000", 1),
            "a U+0000 in the URL": self.latest(version="v0.101.0").replace(".git", ".git\\u0000", 1),
        }
        for label, answer in cases.items():
            with self.subTest(answer=label):
                self.fresh_work()
                self.refused("OID4VCGO_VERSION=latest: the", OID4VCGO_VERSION="latest",
                             FAKE_LATEST=answer)
                self.assertEqual(self.curl_calls(), ["-fsSL " + self.LATEST_URL])

    def test_a_name_planted_in_work_is_never_written_through(self):
        """The wallet, config.json, pki and the logs are written in the run's own directory: a link
        an earlier run or the caller left in WORK at one of those names is never written through,
        and the wallet that runs is the one this run made."""
        b = self.tmp / "prebuilt"
        b.write_text(WALLET % "PREBUILT")
        b.chmod(0o755)
        names = ("wallet", "config.json", "download.json", "pki", "verifier.log", "verifier.err")
        for label, env in (("a listed release", {"OID4VCGO_VERSION": "v0.100.0"}),
                           ("a prebuilt binary", {"OID4VCGO_BIN": str(b)})):
            with self.subTest(wallet=label):
                self.fresh_work()
                outside = self.tmp / "outside"
                if outside.exists():
                    shutil.rmtree(outside)
                outside.mkdir()
                for name in names:
                    (outside / name).write_text("OUTSIDE\n")
                    os.symlink(outside / name, self.work / name)
                self.stopped_at_the_wallet(self.run_sh(**env))
                for name in names:
                    self.assertEqual((outside / name).read_text(), "OUTSIDE\n", name)
                    self.assertTrue((self.work / name).is_symlink(), name)
                ran = (self.work / "wallet.ran").read_text().splitlines()
                self.assertNotIn("OUTSIDE", ran, self.out)

    def test_the_wallet_gets_its_two_files_read_only(self):
        """The wallet is the one program the walk runs that it did not build from this repository:
        its container gets the wallet and its config, read-only, and nothing else of the run's
        directory (which holds the venv the host runs next), with a read-only root, no
        capabilities, no new privileges and a user other than root."""
        b = self.tmp / "prebuilt"
        b.write_text(WALLET % "PREBUILT")
        b.chmod(0o755)
        src, _ = self.go_module()
        for label, env in (("a listed release", {"OID4VCGO_VERSION": "v0.100.0"}),
                           ("latest", {"OID4VCGO_VERSION": "latest", "FAKE_LATEST": self.latest()}),
                           ("a prebuilt binary", {"OID4VCGO_BIN": str(b)}),
                           ("a checkout", {"OID4VCGO_SRC": str(src)})):
            with self.subTest(wallet=label):
                self.fresh_work()
                self.stopped_at_the_wallet(self.run_sh(**env))
                starts = [c for c in self.docker_calls() if c[:2] == ["run", "-d"]]
                self.assertEqual(len(starts), 1, starts)
                c = starts[0]
                mounts = [c[i + 1] for i, a in enumerate(c[:-1]) if a in ("-v", "--volume", "--mount")]
                runs = list(self.work.glob("run.??????"))
                self.assertEqual(len(runs), 1, runs)
                self.assertEqual(sorted(mounts), sorted(["%s/wallet:/w/wallet:ro" % runs[0],
                                                         "%s/config.json:/w/config.json:ro" % runs[0]]), c)
                self.assertIn("--read-only", c)
                self.assertEqual(c[c.index("--cap-drop") + 1], "ALL", c)
                self.assertEqual(c[c.index("--security-opt") + 1], "no-new-privileges", c)
                user = c[c.index("--user") + 1]
                self.assertRegex(user, r"\A[1-9][0-9]*:[1-9][0-9]*\Z", c)
                self.assertFalse([a for a in c if a.startswith("--privileged") or a.startswith("--cap-add")], c)
                # Published on loopback only: authorize() calls localhost.
                self.assertEqual([c[i + 1] for i, a in enumerate(c[:-1]) if a in ("-p", "--publish")],
                                 ["127.0.0.1:%s:8443" % self.env["WALLET_PORT"]], c)

    def test_the_wallet_can_read_its_files_as_its_user_under_any_umask(self):
        """The wallet runs as user 1000, not the host user that wrote its files: under umask 077 a
        config.json at 0600 or a wallet copied at 0700 would be unreadable to it on a host that
        enforces file modes in a bind mount. Each start gives the config 0644 and the wallet 0755."""
        b = self.tmp / "prebuilt0700"
        b.write_text(WALLET % "PREBUILT")
        b.chmod(0o700)
        for label, env in (("a listed release", {"OID4VCGO_VERSION": "v0.100.0"}),
                           ("a prebuilt binary at 0700", {"OID4VCGO_BIN": str(b)})):
            with self.subTest(wallet=label):
                self.fresh_work()
                self.stopped_at_the_wallet(self.run_sh(umask=0o077, **env))
                modes = dict(ln.split() for ln in (self.work / "wallet.modes").read_text().splitlines())
                self.assertEqual(modes, {"/w/config.json": "644", "/w/wallet": "755"}, self.out)

    def test_the_go_containers_write_to_an_out_directory_of_their_own(self):
        """The go install and go build containers get an empty out directory under WORK, made for
        this run, and no other writable mount of WORK."""
        src, _ = self.go_module()
        for label, env in (("a listed release", {"OID4VCGO_VERSION": "v0.100.0"}),
                           ("a checkout", {"OID4VCGO_SRC": str(src)})):
            with self.subTest(wallet=label):
                self.fresh_work()
                self.stopped_at_the_wallet(self.run_sh(**env))
                builds = [c for c in self.builds() if c[c.index("go") + 1] in ("install", "build")]
                self.assertEqual(len(builds), 1, self.builds())
                c = builds[0]
                mounts = [c[i + 1] for i, a in enumerate(c[:-1]) if a in ("-v", "--volume", "--mount")]
                outs = [m for m in mounts if m.endswith(":/out")]
                self.assertEqual(len(outs), 1, mounts)
                self.assertRegex(outs[0], r"\A%s/out\.[A-Za-z0-9]{6}:/out\Z" % re.escape(str(self.work)))
                self.assertNotIn("%s:/out" % self.work, mounts)
                for m in mounts:
                    host = m.split(":")[0]
                    self.assertNotEqual(host.rstrip("/"), str(self.work), mounts)

    def test_nothing_left_in_work_by_an_earlier_run_is_run_installed_or_removed(self):
        """The venv and the wheel are made in a directory of this run's own: a venv and a wheel left
        in WORK (an earlier run's, or the caller's own) are neither run, installed nor removed."""
        (self.work / "venv" / "lib").mkdir(parents=True)
        (self.work / "venv" / "lib" / "planted.pth").write_text("import os\n")
        (self.work / "wheel").mkdir()
        (self.work / "wheel" / "planted-0-py3-none-any.whl").write_text("x")
        self.stopped_at_the_wallet(self.run_sh(OID4VCGO_VERSION="v0.100.0"))
        self.assertTrue((self.work / "venv" / "lib" / "planted.pth").exists(), self.out)
        self.assertTrue((self.work / "wheel" / "planted-0-py3-none-any.whl").exists(), self.out)
        runs = sorted(p.name for p in self.work.glob("run.*"))
        self.assertEqual(len(runs), 1, runs)
        self.assertRegex(runs[0], r"\Arun\.[A-Za-z0-9]{6}\Z")
        self.assertTrue((self.work / runs[0] / "venv" / "bin" / "python").exists(), self.out)
        installed = (self.work / "pip.installed").read_text().splitlines()
        self.assertEqual(installed, [str(self.work / runs[0] / "wheel" / "polaris_oid4vp-0.0.0-py3-none-any.whl")],
                         self.out)

    def test_the_wallet_is_a_copy_of_the_go_containers_output(self):
        """Under rootful Docker on Linux the Go container's output is root's, and the runner's user
        cannot chmod it: the wallet the container mounts is a copy (another inode), not the output
        moved into place."""
        src, _ = self.go_module()
        for label, env in (("a listed release", {"OID4VCGO_VERSION": "v0.100.0"}),
                           ("a checkout", {"OID4VCGO_SRC": str(src)})):
            with self.subTest(wallet=label):
                self.fresh_work()
                self.stopped_at_the_wallet(self.run_sh(**env))
                built = (self.work / "built.ino").read_text().strip()
                mounted = (self.work / "mounted.ino").read_text().strip()
                self.assertTrue(built and mounted, self.out)
                self.assertNotEqual(built, mounted, self.out)

    def test_a_download_whose_checksums_differ_stops_before_the_build(self):
        good = SUMS["github.com/idfoundry/oid4vcgo@v0.12.0"]
        other = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        for label, sums in (("the module's", dict(good, Sum=other)),
                            ("its go.mod's", dict(good, GoModSum=other)),
                            ("none", {})):
            with self.subTest(changed=label):
                self.fresh_work()
                r = self.run_sh(FAKE_GO_SUMS=json.dumps(
                    {"github.com/idfoundry/oid4vcgo@v0.12.0": sums}))
                self.assertEqual(r.returncode, 2, self.out)
                self.assertIn("github.com/idfoundry/oid4vcgo@v0.12.0: the download's checksums", r.stderr)
                self.assertEqual([c[c.index("go") + 1] for c in self.builds()], ["mod"],
                                 "go install ran after a checksum that is not the listed one")
                self.assertFalse((self.work / "wallet.ran").exists(), self.out)


class PinnedElsewhere(unittest.TestCase):
    """The other places an OID4VCgo module is chosen: the canary's matrix and Dependabot."""

    ROOT = HERE.parent.parent.parent

    def releases(self):
        text = (self.ROOT / "lab/interop/oid4vcgo/run.sh").read_text()
        found = re.findall(r"(?ms)^RELEASES='(.*?)'$", text)
        self.assertEqual(len(found), 1, "run.sh's RELEASES table moved")
        rows = [ln.split() for ln in found[0].splitlines()]
        self.assertTrue(rows and all(len(r) == 4 for r in rows), rows)
        return rows

    def test_the_table_is_the_checksum_logs(self):
        rows = self.releases()
        self.assertEqual({"%s@%s" % (m, v): {"Sum": s, "GoModSum": g} for v, m, s, g in rows}, SUMS)

    def test_the_canary_runs_exactly_the_tables_releases(self):
        text = (self.ROOT / ".github/workflows/wallet-canary.yml").read_text()
        job = text.split("\n  oid4vcgo:\n", 1)
        self.assertEqual(len(job), 2, "no oid4vcgo job in wallet-canary.yml")
        block = re.split(r"\n  [A-Za-z0-9_-]+:\n", job[1], maxsplit=1)[0]
        found = re.findall(r"(?m)^\s+version:\s*\[([^\]]*)\]\s*$", block)
        self.assertEqual(len(found), 1, "the oid4vcgo job's version list moved: " + block[:400])
        versions = [v.strip() for v in found[0].split(",")]
        self.assertEqual(sorted(versions), sorted(r[0] for r in self.releases()))
        self.assertNotIn("OID4VCGO_BIN", block)
        self.assertNotIn("OID4VCGO_SRC", block)

    def test_no_workflow_of_ours_runs_latest(self):
        """`latest` is for OID4VCgo's own CI; every workflow here runs a release the table lists."""
        flows = sorted((self.ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertTrue(flows)
        for flow in flows:
            text = flow.read_text()
            for line in text.splitlines():
                if "OID4VCGO_VERSION" in line:
                    self.assertFalse("latest" in line, "%s: %s" % (flow.name, line))

    def test_dependabot_moves_no_idfoundry_module(self):
        text = (self.ROOT / ".github/dependabot.yml").read_text()
        entries = re.split(r"(?m)^  - (?=package-ecosystem:)", text)[1:]
        gomod = [e for e in entries if re.match(r"package-ecosystem:\s*gomod\b", e)]
        self.assertEqual(len(gomod), 1, "expected one gomod entry")
        ignored = re.findall(r'(?m)^\s+- dependency-name:\s*"([^"]+)"', gomod[0])
        self.assertIn("github.com/idfoundry/*", ignored)
        self.assertIn("go.idfoundry.dev/*", ignored)
        witness = (self.ROOT / "lab/interop/mdoc/witness-oid4vcgo/go.mod").read_text()
        pins = re.findall(r"(?m)^\s*github\.com/idfoundry/(\S+)\s+(\S+)", witness)
        self.assertTrue(pins, "the witness requires no idfoundry module")
        for module, version in pins:
            self.assertRegex(version, r"^v[0-9]+[.][0-9]+[.][0-9]+$", module)


if __name__ == "__main__":
    unittest.main()
