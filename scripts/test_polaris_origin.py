# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""scripts/polaris-origin.py: one file that holds the source, and a check that it is unchanged.

Every test builds a small project of its own in a temporary folder, with git, and runs the tool that lies
in it, as an installation does. The files with tricks in them are built here byte by byte, not by the tool.
No database, no Docker, no network.

    python3 -m unittest test_polaris_origin      (from scripts/)
"""
import ast
import gzip
import hashlib
import importlib.util
import io
import os
import pathlib
import random
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tracemalloc
import unittest
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts" / "polaris-origin.py"
TOP = "polaris/"
LIST = "ORIGIN.txt"
#: What `check` says under its answer about a file, and the guide before each command that unpacks one.
BEFORE_UNPACKING = ("Before you unpack it, compare the number of the whole with somebody who has the same commit from "
                    "another source. If nobody has, do not unpack it.")
FROZEN = "conformance/frozen/v1/"
SUMS = FROZEN + "SHA256SUMS"

_HOOK_GIT_ENV = {}


def setUpModule():
    """A git hook names the repository being committed in GIT_*; no git command started here may read that."""
    _HOOK_GIT_ENV.update({k: os.environ.pop(k) for k in list(os.environ) if k.startswith("GIT_")})


def tearDownModule():
    os.environ.update(_HOOK_GIT_ENV)


#: Run from a git hook, the environment names the repository being committed; no scratch repository here
#: may write into that one.
CLEAN = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "PYTHON"))}
#: Coverage of the tool's own runs comes through PYTHONPATH and COVERAGE_PROCESS_START.
CLEAN.update({k: os.environ[k] for k in ("PYTHONPATH", "PYTHONDONTWRITEBYTECODE") if k in os.environ})

#: The table of ten, as the real one has it: a number, a constraint, its tier and where it is enforced.
CONSTITUTIONAL = (1, 2, 3, 6, 10)
RULES = {n: "rule %d of the code" % n for n in range(1, 11)}
RULES.update({1: "the record is append-only", 2: "a private check stores no number"})


def tier(n):
    return "Constitutional" if n in CONSTITUTIONAL else "Engineering"


MISSION = """# The constitution

## I. The vocation

No person may be compelled to give up their identity.

## VII. How this page changes

Only openly.

---

## The table of ten

A row changes with the object that enforces it.

| # | Constraint | Tier | Where enforced |
|---|---|---|---|
""" + "".join("| C%d | %s | %s | object %d |\n" % (n, RULES[n], tier(n), n) for n in range(1, 11))
LONG = "docs/" + "a-folder-with-a-long-name/" * 4 + "a-file-whose-whole-name-is-longer-than-one-hundred-bytes.txt"
FILES = {
    "MISSION.md": MISSION,
    "README.md": "# A small project\n",
    "conformance/frozen/v1/FREEZE.md": "frozen\n",
    "conformance/frozen/v1/cases.json": "{}\n",
    "conformance/other.json": "[]\n",
    "docs/empty.txt": "",
    LONG: "long\n",
    "polaris_web/__version__.py": '"""The version."""\n__version__: str = "7.8.9"\n',
    "polaris_web/docker-compose.prod.yml": "services: {}\n",
    "scripts/run.sh": "#!/bin/sh\necho run\n",
}
EXECUTABLE = {"scripts/run.sh"}


def sums_of(files):
    """The list that lies among the frozen formats, over the rest of them, in {name: bytes}."""
    return "".join("%s  %s\n" % (hashlib.sha256(files[n]).hexdigest(), n[len(FROZEN):]) for n in sorted(files)
                   if n.startswith(FROZEN) and n != SUMS).encode()


FILES[SUMS] = sums_of({name: text.encode() for name, text in FILES.items()}).decode()

#: In two pieces: a check of the repository names every file that holds this marker.
DASHES = "-" * 5


def begins(label):
    """The line that begins something in PEM form."""
    return DASHES + "BEGIN " + label + DASHES


def guide_words():
    """The operator guide's section on this program, with its line breaks as blanks."""
    guide = (ROOT / "docs" / "operator" / "LINUX-SERVER.md").read_text()
    return " ".join(guide.split("\n## Check that the source is unchanged\n")[1].split("\n## ")[0].split())


def guide_blocks():
    """[(the text above it, the commands)] for every block of commands in the operator guide."""
    parts = re.split(r"^```bash\n(.*?)^```$", (ROOT / "docs" / "operator" / "LINUX-SERVER.md").read_text(),
                     flags=re.M | re.S)
    return list(zip(parts[::2], parts[1::2]))


#: A line that checks a file, and not a folder against the list of one.
CHECKS_A_FILE = re.compile(r"^(?:sudo )?(?:python3 )?\S*polaris-origin\.py check \S+\.tar\b", re.M)


def script_row():
    """What scripts/README.md says of this program."""
    rows = [line for line in (ROOT / "scripts" / "README.md").read_text().splitlines()
            if line.startswith("| `polaris-origin.py` |")]
    assert len(rows) == 1
    return rows[0]


def tool_module(path=TOOL):
    spec = importlib.util.spec_from_file_location("polaris_origin", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def header(name, size=0, kind=b"0", link="", mode=0o644, uid=0, mtime=315619200, size_field=None):
    """A ustar header, built here and not by the tool."""
    raw, prefix = name.encode("utf-8", "surrogateescape"), b""
    if len(raw) > 100:
        cut = raw.index(b"/", len(raw) - 101)
        prefix, raw = raw[:cut], raw[cut + 1:]
    block = bytearray(512)
    for at, value in ((0, raw), (100, b"%07o\0" % mode), (108, b"%07o\0" % uid), (116, b"%07o\0" % 0),
                      (124, size_field or b"%011o\0" % size), (136, b"%011o\0" % mtime), (148, b" " * 8),
                      (156, kind), (157, link.encode()), (257, b"ustar\x0000"), (329, b"0000000\0"),
                      (337, b"0000000\0"), (345, prefix)):
        block[at:at + len(value)] = value
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def entry(name, data=b"", **kw):
    return header(name, len(data), **kw) + data + b"\0" * (-len(data) % 512)


def list_of(files, executable=EXECUTABLE, commit="0123456789" * 4):
    """The list, written here and not by the tool."""
    rows = ["polaris-origin 1", "commit " + commit]
    for name in sorted(files):
        data = files[name]
        rows.append("%s %d %s %s %s" % ("100755" if name in executable else "100644", len(data),
                                        hashlib.sha256(data).hexdigest(), hashlib.sha3_256(data).hexdigest(), name))
    return ("\n".join(rows) + "\n").encode("utf-8", "surrogateescape")


def one_file(files, listed=None, executable=EXECUTABLE, extra=b"", tail=b"\0" * 1024, **commit):
    """A whole copy: the list of LISTED (default: FILES), then FILES, then EXTRA entries and the end."""
    data = entry(TOP + LIST, list_of(files if listed is None else listed, executable, **commit))
    for name in sorted(files):
        data += entry(TOP + name, files[name], mode=0o755 if name in executable else 0o644)
    return data + extra + tail


def number_by_hand(title, entries):
    """The form the program's header states: every field behind its length. Two hashes over the same bytes."""
    def field(b):
        return struct.pack(">Q", len(b)) + b
    form = field(title) + struct.pack(">Q", len(entries)) + b"".join(field(f) for e in entries for f in e)
    return hashlib.sha256(form).hexdigest(), hashlib.sha3_256(form).hexdigest()


def numbers(out):
    """{'R': (sha256, sha3, digits), 'whole': ...} as printed."""
    got = {}
    for part, title in (("R", "R, the root number"), ("whole", "The number of the whole")):
        m = re.search(r"^%s[^\n]*\n  read out   ([\d ]+)\n             ([\d ]+)\n  SHA-256    ([0-9a-f]{64})\n"
                      r"  SHA3-256   ([0-9a-f]{64})$" % title, out, re.M)
        if m:
            got[part] = (m.group(3), m.group(4), m.group(1) + " " + m.group(2))
    return got


class Project(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """One project with its commit; every test works in a copy of it."""
        cls.shelf = pathlib.Path(tempfile.mkdtemp(prefix="polaris-origin-shelf-")).resolve()
        cls.addClassCleanup(shutil.rmtree, cls.shelf, True)
        root = cls.shelf / "project"
        for name, text in FILES.items():
            cls.write(root, name, text, name in EXECUTABLE)
        cls.write(root, "scripts/polaris-origin.py", TOOL.read_bytes())
        cls.git(root, "init", "-q", "--template=")
        cls.commit(root)

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-origin-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.src = self.project("first")
        self.file = self.tmp / "origin.tar"

    @staticmethod
    def write(root, name, text, executable=False):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        path.chmod(0o755 if executable else 0o644)
        return path

    @staticmethod
    def git(root, *args):
        """Without the maintenance a commit starts in the background: its lock came and went while a test copied."""
        r = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.org", "-c",
                            "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "maintenance.auto=false",
                            "-c", "gc.auto=0", "-C", str(root), *args],
                           env=CLEAN, capture_output=True, text=True, timeout=60)
        if r.returncode:
            raise AssertionError(r.stderr)
        return r.stdout

    @classmethod
    def commit(cls, root):
        cls.git(root, "add", "-A", "-f")
        cls.git(root, "commit", "-q", "-m", "x")

    def project(self, where):
        return pathlib.Path(shutil.copytree(self.shelf / "project", self.tmp / where))

    def head(self, root=None):
        return self.git(root or self.src, "rev-parse", "HEAD").strip()

    def contents(self):
        """What the first project's commit holds."""
        files = {name: text.encode() for name, text in FILES.items()}
        files["scripts/polaris-origin.py"] = TOOL.read_bytes()
        return files

    def run_tool(self, *args, tool=None, env=None, cwd=None):
        tool = tool or self.src / "scripts" / "polaris-origin.py"
        return subprocess.run([sys.executable, str(tool)] + [str(a) for a in args], capture_output=True, text=True,
                              timeout=120, cwd=str(cwd or self.tmp), env=dict(CLEAN, **(env or {})),
                              stdin=subprocess.DEVNULL)

    def make(self, file=None, **kw):
        r = self.run_tool("make", file or self.file, **kw)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def stranger(self):
        """A tool on another machine: outside every copy, no git beside it."""
        return self.write(self.tmp / "elsewhere", "polaris-origin.py", TOOL.read_bytes())

    def check(self, path, code, *args, **kw):
        r = self.run_tool("check", path, *args, tool=kw.pop("tool", None) or self.stranger(), **kw)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        self.assertEqual(bool(re.search(r"^unchanged\b", r.stdout, re.M)), code == 0, r.stdout)
        self.assertEqual(bool(re.search(r"^changed\b", r.stdout, re.M)), code == 1, r.stdout)
        self.assertEqual("refused: " in r.stderr, code == 2, r.stderr)
        return r

    def refused(self, data, reason):
        """DATA as a copy is refused with REASON, and leaves nothing behind where the program runs or around it."""
        box = self.tmp / "box" / "in"
        box.mkdir(parents=True, exist_ok=True)
        self.file.write_bytes(data)
        before = sorted(str(p) for p in self.tmp.rglob("*"))
        tool, home = tool_module(), os.getcwd()
        os.chdir(box)
        try:
            for command in ("check", "show"):
                out, err = io.StringIO(), io.StringIO()
                self.assertEqual(tool.main([command, str(self.file)], out, err), 2, out.getvalue() + err.getvalue())
                self.assertTrue(err.getvalue().startswith("refused: "), err.getvalue())
                self.assertIn(reason, err.getvalue())
                self.assertEqual(out.getvalue(), "")
        finally:
            os.chdir(home)
        self.assertEqual(sorted(str(p) for p in self.tmp.rglob("*")), before, "the refused copy left something behind")

    def unpack(self, file, where):
        """The copy unpacked with the machine's own tar, as the operator guide says."""
        target = self.tmp / where
        target.mkdir()
        r = subprocess.run(["tar", "-xf", str(file), "-C", str(target)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return target / "polaris"


class NothingButTheSource(Project):
    """Test 1: a key, a password or anything else a person put in the folder is not in the file."""

    PLANTED = {"polaris_web/secrets/polaris_signing_key": "CANARY-signing-key",
               "polaris_web/secrets/polaris_db_password": "CANARY-password",
               "polaris_web/secrets.sealed/MANIFEST.json": "CANARY-sealed",
               ".env": "CANARY-env", "polaris_web/.env": "CANARY-env-2",
               "polaris-20261230.tar.gz": "CANARY-backup", "people.dump": "CANARY-database",
               "docs/people.csv": "CANARY-person", "conformance/frozen/v1/more.json": "CANARY-frozen"}

    def plant(self, root):
        for name, text in self.PLANTED.items():
            self.write(root, name, text)

    def names(self):
        with tarfile.open(self.file) as t:
            return [m.name for m in t.getmembers()]

    def test_a_planted_key_and_password_are_not_in_the_file(self):
        self.plant(self.src)
        r = self.make()
        self.assertNotIn(b"CANARY", self.file.read_bytes())
        self.assertEqual(self.names(), [TOP + LIST] + [TOP + n for n in sorted(self.contents())])
        self.assertIn("docs/people.csv", r.stdout, "what is left out is named")

    def test_a_file_added_to_git_but_not_committed_is_not_in_the_file(self):
        self.plant(self.src)
        self.git(self.src, "add", "-A", "-f")
        self.make()
        self.assertNotIn(b"CANARY", self.file.read_bytes())

    def test_a_password_written_into_a_file_of_the_project_stops_it(self):
        self.write(self.src, "polaris_web/docker-compose.prod.yml", "services: {}\n# CANARY-password\n")
        r = self.run_tool("make", self.file)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertRegex(r.stdout, r"(?m)^  differs  polaris_web/docker-compose\.prod\.yml$")
        self.assertEqual([p.name for p in self.tmp.iterdir()], ["first"], "a file was left behind")

    def test_a_secret_that_was_committed_stops_it(self):
        for name in ("polaris_web/secrets/polaris_signing_key", "ops/people.dump"):
            with self.subTest(name=name):
                self.write(self.src, name, "CANARY")
                self.commit(self.src)
                r = self.run_tool("make", self.file)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("refused: %s: a copy never holds" % name, r.stderr)
                self.assertFalse(self.file.exists())
                self.git(self.src, "rm", "-q", name)
                self.commit(self.src)

    def test_a_private_key_in_a_file_of_any_name_stops_it(self):
        self.write(self.src, "docs/notes.txt", "To keep:\n\n%s\nCANARY\n" % begins("PRIVATE KEY"))
        self.commit(self.src)
        r = self.run_tool("make", self.file)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertRegex(r.stderr, r"\Arefused: docs/notes\.txt: a line in it begins a private key, and a copy never "
                                   r"holds one\n\Z")
        self.assertNotIn("CANARY", r.stdout + r.stderr)
        self.assertFalse(self.file.exists())
        self.assertIn("refused: docs/notes.txt: a line in it begins a private key", self.check(
            self.src, 2, tool=self.src / "scripts" / "polaris-origin.py").stderr)

    def test_the_lines_that_begin_a_private_key(self):
        """In a file somebody else made, on its list: refused like a key's name. What only speaks of one goes in."""
        tool = tool_module()

        def answer(text):
            self.file.write_bytes(one_file(dict(self.contents(), **{"docs/notes.txt": text.encode()})))
            out, err = io.StringIO(), io.StringIO()
            return tool.main(["check", str(self.file)], out, err), err.getvalue()
        for label in ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY",
                      "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK", "ML-DSA-65 PRIVATE KEY"):
            for text in ("%s\nAAAA\n", "first\r\n%s\r\nAAAA\r\n", "key: |\n    %s\n    AAAA\n", "\t%s",
                         "%s", "\ufeff%s\nAAAA\n", "first\r%s\rAAAA\r", "\ufeffkey:\r  %s\r"):
                with self.subTest(label=label, text=text):
                    code, said = answer(text % begins(label))
                    self.assertEqual(code, 2, said)
                    self.assertIn("refused: docs/notes.txt: a line in it begins a private key", said)
        for text in (begins("PUBLIC KEY"), begins("CERTIFICATE"), begins("CERTIFICATE REQUEST"),
                     'open(path).read().startswith("%s")' % begins("PRIVATE KEY"),
                     "A file that has %s in it is a key." % begins("PRIVATE KEY"), "BEGIN PRIVATE KEY",
                     DASHES + "BEGIN\nPRIVATE KEY" + DASHES, DASHES + "END PRIVATE KEY" + DASHES):
            with self.subTest(text=text):
                self.assertEqual(answer(text + "\n"), (0, ""))

    def test_a_key_written_into_a_file_of_the_project_is_a_change_that_is_named(self):
        """The answer about an installation stays an answer: the file differs, and nothing is written."""
        self.write(self.src, "README.md", "# A small project\n%s\n" % begins("PRIVATE KEY"))
        for command in ("check",), ("make", self.file):
            r = self.run_tool(*command)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertRegex(r.stdout, r"(?m)^  differs  README\.md$")
        self.assertFalse(self.file.exists())

    def test_the_names_a_copy_never_holds(self):
        """By place or by name, in whatever case: a Mac finds Secrets under secrets."""
        tool = tool_module()
        for name in ("polaris_web/secrets/x", "polaris_web/secrets.sealed/x", "polaris_web/secrets.sealed.prev/x",
                     "polaris_web/secrets.bak/x", "polaris_web/secrets_old/x", "Polaris_Web/Secrets/x",
                     "polaris_web/logs/app.log", "polaris_web/docker-state/x", "polaris_web/.docker-volume/x",
                     "polaris-state/x", "x/.git/config", "x/.GIT/config",
                     ".env", "deploy/.env.production", "deploy/polaris.env", "ops/polaris.env.old", "ops/polaris.env~",
                     "secrets.json", "credentials.json", "ops/aws_credentials", "ops/.aws/credentials",
                     "ops/polaris_signing_key.json", "ops/polaris_secret_key", "ops/polaris_db_password",
                     "ops/passwords.txt", "ops/redis.pass", "ops/.pgpass", "ops/.netrc", "ops/.htpasswd",
                     "ops/pgbackrest_repo_creds.conf", "ops/pkcs11_pin", "ops/issuer.key", "ops/ISSUER.KEY",
                     "ops/id_rsa", "ops/id_ecdsa", "ops/id_ed25519", "ops/polaris-age.identity", "ops/signer.p8",
                     "ops/x.p12", "ops/x.pfx", "ops/x.jks", "ops/x.keystore", "ops/x.kdbx", "ops/x.ppk", "ops/x.age",
                     "ops/x.kms", "ops/people.dump", "ops/people.sqlite", "ops/people.sqlite3", "ops/people.db",
                     "ops/dump.rdb", "ops/people.bak", "ops/people.sql.gz", "ops/polaris-20261230.tar.gz",
                     "ops/polaris-20261230T030000Z.tar.gz.enc", "ops/any.tar.gz.enc", "ops/backup-2026.tgz",
                     "ops/pg.tar.zst", "ops/pg.tar", "ops/redis_users.acl", "ops/issuer.jwk", "ops/ISSUER.JWK",
                     "ops/.pypirc", "ops/kubeconfig", "ops/kubeconfig.yaml", "ops/kubeconfig.yml",
                     "ops/polaris.kubeconfig"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(tool.Refused, "a copy never holds"):
                    tool.Names().take(name)
        for name in ("deploy/linux/polaris.env.example", "deploy/.env.example", "docs/operator/SECRETS.md",
                     "polaris_web/secretstore.py", "scripts/polaris-secrets.sh", "lab/two-credentials.json",
                     "polaris_sql/002-password-verified-event.up.sql", "results/latency.csv.gz", "trust/root.pem",
                     ".gitignore", ".github/workflows/ci.yml", "lab/holder.test-only.jwk.json",
                     "docs/kubeconfig.md"):
            with self.subTest(name=name):
                self.assertEqual(tool.Names().take(name), name)

    NOT_TOLD_APART = ("Unless you know every one of them as the project's, and know that none was another before, "
                      "nothing is told apart here. ")
    LOOK = "Look through the list in the file, polaris/ORIGIN.txt, before you pass the file on"
    NEVER_YOURS = "from a source that never was a file or a checkout of yours"
    WITH_A_LIST = (LOOK + ", or name with --list a list that somebody else made of the same version " + NEVER_YOURS
                   + ": make then names what is beyond that one.")
    OF_THAT_LIST = ("That list does not tell whose the files on it are. It tells them apart only where somebody else "
                    "made it " + NEVER_YOURS + ".")

    def whose(self, out):
        """(the addresses `make` counts as fetched, the files it names) as printed."""
        m = re.search(r"^fetched means here: [^\n]*:\n((?:  [^\n]+\n)+)([^\n]*)\n"
                      r"from commits that are on no fetched branch(?:: none|[^\n]*:\n((?:  \S+\n)+))", out, re.M)
        self.assertIsNotNone(m, out)
        self.assertEqual(m.group(2), self.NOT_TOLD_APART + self.WITH_A_LIST)
        return [line.split() for line in m.group(1).splitlines()], (m.group(3) or "").split()

    def an_operator(self):
        """(the project, the operator's checkout of it with a file about a person in a commit of their own)."""
        theirs, here = self.project("theirs"), self.tmp / "here"
        self.git(self.tmp, "clone", "-q", theirs, here)
        self.write(here, "docs/people.csv", "CANARY")
        self.commit(here)
        return theirs, here

    def test_a_file_about_a_person_in_the_checkout_is_named(self):
        theirs, here = self.an_operator()
        out = self.make(tool=here / "scripts" / "polaris-origin.py").stdout
        self.assertEqual(self.whose(out), ([["origin", str(theirs)]], ["docs/people.csv"]))

    def test_a_file_about_a_person_in_the_clone_the_installer_makes(self):
        """The installer clones the operator's checkout, so there every commit of the operator was fetched. The address
        printed is the operator's own, and with the list of somebody else's copy the file is named and stays here."""
        theirs, here = self.an_operator()
        opt = self.tmp / "opt" / "polaris"
        opt.parent.mkdir()
        self.git(self.tmp, "clone", "-q", here, opt)
        own = opt / "scripts" / "polaris-origin.py"
        out = self.make(tool=own).stdout
        self.assertIn(b"CANARY", self.file.read_bytes(), "the case is not the one this test is about")
        self.assertEqual(self.whose(out), ([["origin", str(here)]], []))
        other, again = self.tmp / "other.tar", self.tmp / "again.tar"
        self.make(other, tool=theirs / "scripts" / "polaris-origin.py")
        r = self.run_tool("make", again, "--list", other, tool=own)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("\nnot on that list, so left out:\n  docs/people.csv\n%s %s.\n" % (self.OF_THAT_LIST, self.LOOK),
                      r.stdout)
        self.assertEqual(again.read_bytes(), other.read_bytes())

    def test_what_is_beyond_the_list_is_named_where_something_differs_too(self):
        theirs, here = self.an_operator()
        self.write(here, "README.md", "ours\n")
        self.commit(here)
        self.make(tool=theirs / "scripts" / "polaris-origin.py")
        r = self.run_tool("make", self.tmp / "again.tar", "--list", self.file,
                          tool=here / "scripts" / "polaris-origin.py")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(r.stdout.endswith("\n  differs  README.md\nnot on that list:\n  docs/people.csv\n"
                                          + self.OF_THAT_LIST + "\nnothing was written\n"), r.stdout)
        self.assertFalse((self.tmp / "again.tar").exists())

    def test_a_file_about_a_person_that_was_pushed_to_an_address_of_the_operators_own(self):
        """git keeps a branch for each address, and does not know whose address it is."""
        theirs, here = self.an_operator()
        mine = self.tmp / "mine.git"
        self.git(self.tmp, "init", "-q", "--bare", "--template=", mine)
        self.git(here, "remote", "add", "backup", mine)
        self.git(here, "push", "-q", "backup", "HEAD:refs/heads/main")
        out = self.make(tool=here / "scripts" / "polaris-origin.py").stdout
        self.assertEqual(self.whose(out), ([["backup", str(mine)], ["origin", str(theirs)]], []))

    def test_an_address_for_pushing_alone_is_printed_too(self):
        """What is pushed there counts as on the branch of the other address under that name."""
        theirs, here = self.an_operator()
        mine = self.tmp / "mine.git"
        self.git(self.tmp, "init", "-q", "--bare", "--template=", mine)
        self.git(here, "remote", "set-url", "--push", "origin", mine)
        self.git(here, "push", "-q", "origin", "HEAD")
        out = self.make(tool=here / "scripts" / "polaris-origin.py").stdout
        self.assertEqual(self.whose(out), ([["origin", str(theirs)], ["origin", str(mine)]], []))

    def test_an_address_that_was_changed_later_does_not_make_an_older_branch_the_projects(self):
        """The installer's clone, given the project's address afterwards so that it can be upgraded from there."""
        theirs, here = self.an_operator()
        self.git(here, "checkout", "-q", "-b", "ours")
        opt = self.tmp / "opt"
        self.git(self.tmp, "clone", "-q", here, opt)
        self.git(opt, "remote", "set-url", "origin", theirs)
        self.git(opt, "fetch", "-q", "origin")
        out = self.make(tool=opt / "scripts" / "polaris-origin.py").stdout
        self.assertEqual(self.whose(out), ([["origin", str(theirs)]], []))

    def test_a_branch_whose_address_is_gone_is_printed_as_such(self):
        theirs, here = self.an_operator()
        self.git(here, "update-ref", "refs/remotes/old/main", "HEAD")
        out = self.make(tool=here / "scripts" / "polaris-origin.py").stdout
        self.assertEqual(self.whose(out), ([["old", "(this", "folder", "has", "no", "address", "for", "it)"],
                                            ["origin", str(theirs)]], []))

    def test_an_address_is_printed_without_the_password_in_it(self):
        """What `make` prints is passed on with the file. And the address is the one git would go to."""
        theirs, here = self.an_operator()
        own = here / "scripts" / "polaris-origin.py"
        self.git(here, "remote", "set-url", "origin", "https://somebody:CANARY@example.org/polaris.git")
        r = self.make(self.tmp / "a.tar", tool=own)
        self.assertNotIn("CANARY", r.stdout + r.stderr)
        self.assertEqual(self.whose(r.stdout)[0], [["origin", "https://example.org/polaris.git"]])
        self.git(here, "remote", "set-url", "origin", "https://example.org/polaris.git")
        self.git(here, "config", "url.https://elsewhere.example/.insteadOf", "https://example.org/")
        self.assertEqual(self.whose(self.make(self.tmp / "b.tar", tool=own).stdout)[0],
                         [["origin", "https://elsewhere.example/polaris.git"]])

    def test_a_folder_that_brings_its_list_says_what_the_list_does_not_say(self):
        """A list made in the operator's checkout has the operator's files on it."""
        theirs, here = self.an_operator()
        self.make(tool=here / "scripts" / "polaris-origin.py")
        unpacked = self.unpack(self.file, "second")
        r = self.make(self.tmp / "again.tar", tool=unpacked / "scripts" / "polaris-origin.py")
        self.assertIn("\nEvery file on that list went in. Whether each of them is the project's, the list does not "
                      "say. " + self.WITH_A_LIST + "\n", r.stdout)

    def with_a_list(self, folder, listed):
        """`make --list` in FOLDER, where nothing is beyond LISTED and the file about a person goes in."""
        file = self.tmp / "with-a-list.tar"
        r = self.run_tool("make", file, "--list", listed, tool=folder / "scripts" / "polaris-origin.py")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(b"CANARY", file.read_bytes(), "the case is not the one this test is about")
        self.assertRegex(r.stdout, r"(?m)^nothing here is beyond that list")
        self.assertIn("\n%s %s.\n" % (self.OF_THAT_LIST, self.LOOK), r.stdout)

    def test_a_list_the_operator_made_before_does_not_tell_whose_the_files_are(self):
        _, here = self.an_operator()
        self.make(tool=here / "scripts" / "polaris-origin.py")
        self.with_a_list(here, self.file)

    def test_the_folders_own_list_named_with_list_does_not_tell_whose_the_files_are(self):
        _, here = self.an_operator()
        self.make(tool=here / "scripts" / "polaris-origin.py")
        unpacked = self.unpack(self.file, "second")
        self.with_a_list(unpacked, unpacked / LIST)

    def test_a_neighbors_list_of_what_the_operator_gave_them_does_not_tell_whose_the_files_are(self):
        """The neighbor really made it, on a machine of their own, from the operator's file."""
        _, here = self.an_operator()
        self.make(tool=here / "scripts" / "polaris-origin.py")
        neighbor = self.unpack(self.file, "neighbor")
        theirs = self.tmp / "neighbor.tar"
        self.make(theirs, tool=neighbor / "scripts" / "polaris-origin.py")
        self.with_a_list(here, theirs)

    def test_the_guide_and_the_help_say_which_list_tells_the_files_apart(self):
        self.assertIn("The list does not tell whose the files on it are: it tells them apart only where somebody else "
                      "made it, of the same version, " + self.NEVER_YOURS + ".",
                      " ".join(self.run_tool("--help").stdout.split()))
        self.assertIn("take a list that somebody else made of the same version " + self.NEVER_YOURS + ": `make FILE "
                      "--list LIST` names what is beyond that list and leaves it out.", guide_words())

    def test_with_the_list_of_somebody_else_it_says_when_nothing_is_beyond_it(self):
        self.make()
        r = self.run_tool("make", self.tmp / "again.tar", "--list", self.file)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("\nnothing here is beyond that list, outside the places not looked into\n%s %s.\n" % (
            self.OF_THAT_LIST, self.LOOK), r.stdout)
        self.assertNotIn("not on that list", r.stdout)

    def test_what_a_commit_of_this_machine_brought_is_named(self):
        """An operator commits too. What is on no fetched branch goes in, and `make` says which files those are."""
        theirs, here = self.project("theirs"), self.tmp / "here"
        self.git(self.tmp, "clone", "-q", theirs, here)
        own = here / "scripts" / "polaris-origin.py"

        def named(file):
            return self.whose(self.make(self.tmp / file, tool=own).stdout)[1]
        self.assertEqual(named("a.tar"), [])
        self.write(here, "docs/people.csv", "CANARY")
        self.write(here, "README.md", "ours\n")
        self.commit(here)
        self.assertEqual(named("b.tar"), ["README.md", "docs/people.csv"])
        self.write(theirs, "docs/more.md", "theirs\n")
        self.commit(theirs)
        self.git(here, "pull", "-q", "--no-rebase", "--no-edit")
        self.assertIn("docs/more.md", self.git(here, "ls-files"))
        self.assertEqual(named("c.tar"), ["README.md", "docs/people.csv"], "what was fetched and merged is not ours")

    def test_a_checkout_that_never_fetched_says_that_nothing_tells_the_two_apart(self):
        self.assertIn("\nno branch was ever fetched into this folder, so nothing tells the project's files from your "
                      "own. " + self.WITH_A_LIST + "\n", self.make().stdout)

    def test_a_history_git_cannot_read_stops_it(self):
        """The commit that brought a file is gone, so git fails when it is asked whose file that is."""
        theirs, here = self.project("theirs"), self.tmp / "here"
        self.git(self.tmp, "clone", "-q", theirs, here)
        self.write(here, "docs/people.csv", "CANARY")
        self.commit(here)
        gone = self.head(here)
        self.write(here, "README.md", "ours\n")
        self.commit(here)
        (here / ".git" / "objects" / gone[:2] / gone[2:]).unlink()
        r = self.run_tool("make", self.file, tool=here / "scripts" / "polaris-origin.py")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertRegex(r.stderr, r"\Arefused: git cannot say which files are the project's own: \w+: \w+ \w+ ",
                         "what git says is no name and keeps its blanks")
        self.assertFalse(self.file.exists())

    def test_a_checkout_on_a_machine_without_git_says_what_to_do(self):
        r = self.run_tool("make", self.file, env={"PATH": str(self.tmp / "nothing")})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refused: git cannot be started", r.stderr)
        self.assertIn("--list", r.stderr)

    def test_without_git_only_what_the_list_names_goes_in(self):
        """The folder unpacked from a copy, with files planted in it, gives that copy again, byte for byte."""
        self.make()
        unpacked = self.unpack(self.file, "second")
        self.plant(unpacked)
        again = self.tmp / "again.tar"
        self.make(again, tool=unpacked / "scripts" / "polaris-origin.py")
        self.assertEqual(again.read_bytes(), self.file.read_bytes())

    def test_without_git_and_without_a_list_it_stops_and_says_what_to_do(self):
        self.make()
        unpacked = self.unpack(self.file, "second")
        (unpacked / LIST).unlink()
        again = self.tmp / "again.tar"
        r = self.run_tool("make", again, tool=unpacked / "scripts" / "polaris-origin.py")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refused: nothing here says which files are the project's own", r.stderr)
        self.assertIn("--list", r.stderr)
        self.assertFalse(again.exists())
        r = self.run_tool("make", again, "--list", self.file, tool=unpacked / "scripts" / "polaris-origin.py")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(again.read_bytes(), self.file.read_bytes())

    def test_a_line_for_a_key_in_the_list_is_refused(self):
        self.make()
        unpacked = self.unpack(self.file, "second")
        name = "polaris_web/secrets/polaris_signing_key"
        self.write(unpacked, name, "CANARY")
        self.write(unpacked, LIST, list_of(dict(self.contents(), **{name: b"CANARY"})))
        r = self.run_tool("make", self.tmp / "again.tar", tool=unpacked / "scripts" / "polaris-origin.py")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refused: %s: " % name, r.stderr)

    def test_a_file_that_changes_while_it_is_copied_stops_it(self):
        """What was written is read back and held to the list before the copy counts."""
        tool = tool_module(self.src / "scripts" / "polaris-origin.py")
        first, seen = tool.read_file, []

        def changing(path, name):
            seen.append(name)
            return first(path, name) + (b"CANARY" if name == "README.md" and seen.count(name) > 1 else b"")
        tool.read_file = changing
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(tool.main(["make", str(self.file)], out, err), 2, out.getvalue())
        self.assertIn("refused: README.md: changed while it was copied", err.getvalue())
        self.assertFalse(self.file.exists())

    def test_a_replaced_commit_does_not_choose_the_files(self):
        """`git replace` answers with another commit under the same number."""
        head = self.git(self.src, "rev-parse", "HEAD").strip()
        self.write(self.src, "docs/people.csv", "CANARY")
        self.commit(self.src)
        other = self.git(self.src, "rev-parse", "HEAD").strip()
        self.git(self.src, "reset", "-q", "--soft", head)
        self.git(self.src, "replace", head, other)
        self.make()
        self.assertNotIn(b"CANARY", self.file.read_bytes())

    def test_the_environment_does_not_name_another_repository(self):
        """Run from a git hook, GIT_DIR names the repository the hook runs in."""
        other = self.project("other")
        self.write(other, "docs/people.csv", "CANARY")
        self.commit(other)
        self.write(self.src, "docs/people.csv", "CANARY")
        self.make(env={"GIT_DIR": str(other / ".git")})
        self.assertNotIn(b"CANARY", self.file.read_bytes())

    def test_a_link_that_takes_the_place_of_a_file_is_not_followed(self):
        """Between the look at the folder and the reading of a file, somebody changes the file for a link."""
        tool = tool_module()
        things, _ = tool.open_folder(str(self.src))
        (self.src / "README.md").unlink()
        os.symlink("/etc/passwd", self.src / "README.md")
        with self.assertRaises(OSError):
            things["README.md"].read()
        (self.src / "README.md").unlink()
        os.mkfifo(self.src / "README.md")
        with self.assertRaisesRegex(tool.Refused, "not a file"):
            things["README.md"].read()

    def test_an_existing_file_is_never_written_over_and_none_is_written_inside_the_folder(self):
        self.file.write_text("mine")
        r = self.run_tool("make", self.file)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.file.read_text(), "mine")
        r = self.run_tool("make", self.src / "docs" / "origin.tar")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertFalse((self.src / "docs" / "origin.tar").exists())
        odd = self.src.with_name(self.src.name.upper())
        if odd.exists():
            r = self.run_tool("make", odd / "docs" / "origin.tar")
            self.assertEqual(r.returncode, 2, "this disk finds the folder under other capitals too: " + r.stdout)
            self.assertFalse((self.src / "docs" / "origin.tar").exists())

    def test_a_name_too_long_for_the_file_stops_it(self):
        name = "docs/" + "x" * 101
        self.write(self.src, name, "")
        self.commit(self.src)
        r = self.run_tool("make", self.file)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refused: %s: a name too long" % name, r.stderr)

    def test_a_folder_under_the_name_of_the_list_stops_it(self):
        self.write(self.src, LIST + "/more.md", "x")
        self.commit(self.src)
        r = self.run_tool("make", self.file)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refused: %s/more.md: a file under the name of the list" % LIST, r.stderr)
        self.assertFalse(self.file.exists())

    def test_a_link_in_the_commit_stops_it(self):
        os.symlink("/etc/passwd", self.src / "docs" / "passwd")
        self.commit(self.src)
        r = self.run_tool("make", self.file)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refused: docs/passwd: ", r.stderr)


class TheFileIsItsMakersAlone(Project):
    """The guide says to look through the file before it is passed on, so until then nobody else reads it."""

    def test_nobody_else_can_read_or_write_the_file(self):
        """Under a mask that takes nothing away, and under the usual one."""
        for mask in (0o000, 0o022):
            with self.subTest(oct(mask)):
                before = os.umask(mask)
                try:
                    self.make(self.tmp / ("origin-%o.tar" % mask))
                finally:
                    os.umask(before)
                self.assertEqual(oct((self.tmp / ("origin-%o.tar" % mask)).stat().st_mode & 0o7777), "0o600")

    def test_the_guide_says_who_can_read_it(self):
        guide = (ROOT / "docs" / "operator" / "LINUX-SERVER.md").read_text()
        self.assertIn("Only the account that made the file can read it, `root` after `sudo`. When you have looked through "
                      "it and want to pass it on: `sudo chmod 644 /var/tmp/polaris-origin.tar`.", " ".join(guide.split()))


class TheSameNumbersEverywhere(Project):
    """Test 2: elsewhere, with the original gone, check says unchanged and prints the same numbers."""

    def test_on_another_machine_with_the_original_gone(self):
        said = numbers(self.make().stdout)
        self.assertEqual(sorted(said), ["R", "whole"])
        away = self.tmp / "away" / "carried"
        away.parent.mkdir()
        self.file.rename(away)
        shutil.rmtree(self.src)
        r = self.check(away, 0)
        self.assertIn("Polaris 7.8.9\n", r.stdout)
        self.assertEqual(numbers(r.stdout), said)
        unpacked = self.unpack(away, "second")
        r = self.check(unpacked, 0)
        self.assertIn("Polaris 7.8.9\n", r.stdout)
        self.assertEqual(numbers(r.stdout), said)
        self.assertTrue(os.access(unpacked / "scripts" / "run.sh", os.X_OK))
        self.assertFalse(os.access(unpacked / "README.md", os.X_OK))

    def test_the_numbers_are_the_form_the_header_states(self):
        """A second computation, written here, over the same files."""
        said = numbers(self.make().stdout)
        files = self.contents()
        articles = MISSION.split("| C1 |")[0].encode()
        rows = [(b"MISSION.md C%d" % n, b"| C%d | %s | Constitutional |" % (n, RULES[n].encode()))
                for n in (1, 10, 2, 3, 6)]
        frozen = [(n.encode(), files[n]) for n in sorted(files) if n.startswith(FROZEN)]
        self.assertEqual(len(frozen), 3)
        self.assertEqual(said["R"][:2], number_by_hand(b"Polaris: the root, form 1",
                                                       [(b"MISSION.md", articles)] + rows + frozen))
        self.assertEqual(said["whole"][:2], number_by_hand(
            b"Polaris: the whole, form 1",
            [(n.encode(), b"100755" if n in EXECUTABLE else b"100644", files[n]) for n in sorted(files)]))
        for sha256, sha3, digits in said.values():
            groups = digits.split()
            self.assertEqual([len(g) for g in groups], [5] * 12)
            self.assertEqual("".join(groups), "%030d%030d" % (int(sha256, 16) % 10 ** 30, int(sha3, 16) % 10 ** 30))

    def test_the_same_source_gives_the_same_bytes(self):
        """Two checkouts, one made with another umask, clock and language, and with other times on its files."""
        self.make()
        second = self.project("second")
        for path in second.rglob("*"):
            if ".git" not in path.parts and path.is_file():
                os.utime(path, (86400 * 365, 86400 * 365))
                path.chmod(0o700 if path.name == "run.sh" else 0o600)
        other = self.tmp / "other.tar"
        self.make(other, tool=second / "scripts" / "polaris-origin.py",
                  env={"TZ": "Asia/Tokyo", "LC_ALL": "C", "PYTHONHASHSEED": "7"}, cwd=second)
        self.assertEqual(other.read_bytes(), self.file.read_bytes())
        with tarfile.open(self.file) as t:
            self.assertEqual({(m.mtime, m.uid, m.gid, m.uname, m.gname) for m in t}, {(315619200, 0, 0, "", "")})

    def test_the_newer_kind_of_repository_gives_the_same_numbers(self):
        """Git numbers a content with SHA-1, or in a newer repository with SHA-256. Only the commit's number differs."""
        said = numbers(self.make().stdout)
        root = self.project("newer")
        shutil.rmtree(root / ".git")
        self.git(root, "init", "-q", "--template=", "--object-format=sha256")
        self.commit(root)
        other = self.tmp / "other.tar"
        self.assertEqual(numbers(self.make(other, tool=root / "scripts" / "polaris-origin.py").stdout), said)
        self.assertEqual(len(self.head(root)), 64)
        self.assertEqual(other.read_bytes(), one_file(self.contents(), commit=self.head(root)))

    def test_a_copy_says_which_commit_to_compare_it_with(self):
        """The version stays the same over many commits, and the whole is compared between copies of one."""
        self.make()
        folder = self.unpack(self.file, "second")
        for r in (self.check(self.file, 0), self.check(folder, 0), self.check(folder, 0, "--list", self.file)):
            self.assertRegex(r.stdout, r"(?m)^What this rests on: [^\n]*, which names commit %s\. " % self.head())
        self.write(folder, LIST, (folder / LIST).read_text().replace(self.head(), "f" * 40))
        r = self.check(folder, 1, "--list", self.file)
        self.assertRegex(r.stdout, r"(?m)^  extra    ORIGIN\.txt \(another list\)$")
        theirs = self.tmp / "theirs.tar"
        self.file.rename(theirs)
        self.file.write_bytes(one_file(self.contents()))
        r = self.check(self.file, 1, "--list", theirs)
        self.assertRegex(r.stdout, r"(?m)^  extra    ORIGIN\.txt \(another list\)$")

    def test_it_is_a_plain_tar_with_the_list_first(self):
        self.make()
        files = self.contents()
        with tarfile.open(self.file) as t:
            members = t.getmembers()
            self.assertEqual(members[0].name, TOP + LIST)
            self.assertEqual(t.extractfile(members[0]).read(), list_of(files, commit=self.head()))
            for m in members[1:]:
                self.assertEqual(t.extractfile(m).read(), files[m.name[len(TOP):]])
            self.assertEqual({(m.uid, m.gid, m.uname, m.gname, m.mtime) for m in members}, {(0, 0, "", "", 315619200)})
        self.assertEqual(self.file.read_bytes(), one_file(files, commit=self.head()), "not the file written here")

    def test_it_says_in_one_line_what_the_answer_rests_on(self):
        self.make()
        for r in (self.check(self.file, 0), self.check(self.unpack(self.file, "second"), 0),
                  self.check(self.src, 0, tool=self.src / "scripts" / "polaris-origin.py")):
            lines = [line for line in r.stdout.splitlines() if "cannot vouch for itself" in line]
            self.assertEqual(len(lines), 1, r.stdout)
            self.assertIn(". The copy was compared with that, not with the project. ", lines[0])
            self.assertIn("somebody else", lines[0])
            self.assertIn("compare R", lines[0])
            self.assertIn("between copies of the same commit the number of the whole", lines[0])

    def test_other_code_with_a_list_made_to_fit_shows_in_the_whole_and_not_in_the_root(self):
        """Why the closing line names both numbers: such a copy answers unchanged, and R does not stand for the code."""
        first = numbers(self.make().stdout)
        self.write(self.src, "README.md", "other words\n")
        self.commit(self.src)
        other = self.tmp / "other.tar"
        self.make(other)
        second = numbers(self.check(other, 0).stdout)
        self.assertEqual(second["R"], first["R"])
        self.assertNotEqual(second["whole"], first["whole"])

    def test_a_file_that_fits_its_own_list_is_not_yet_a_file_to_unpack(self):
        """Any file whose list was made to fit is unchanged. Under that answer stands what to do before unpacking it."""
        self.file.write_bytes(one_file(dict(self.contents(), **{"deploy/linux/install.sh": b"other code\n"})))
        self.assertTrue(self.check(self.file, 0).stdout.endswith("\n" + BEFORE_UNPACKING + "\n"))
        folder = self.unpack(self.file, "second")
        self.assertNotIn(BEFORE_UNPACKING, self.check(folder, 0).stdout, "a folder is unpacked already")

    def test_the_guide_has_that_step_before_each_command_that_unpacks(self):
        blocks = guide_blocks()
        unpack = [n for n, (_, block) in enumerate(blocks) if "tar -xf" in block]
        self.assertEqual(len(unpack), 2, "one to start from the file, one to upgrade from it")
        for n in unpack:
            self.assertRegex(blocks[n - 1][1], CHECKS_A_FILE)
            self.assertEqual(" ".join(blocks[n][0].split()), BEFORE_UNPACKING, "all that stands between the two")

    def test_no_block_of_the_guide_checks_a_file_and_unpacks_one(self):
        """Who pastes a block whole does not unpack a file that the check in it has just refused."""
        both = [block for _, block in guide_blocks() if CHECKS_A_FILE.search(block) and re.search(r"\btar -", block)]
        self.assertEqual(both, [])
        self.assertEqual(len([block for _, block in guide_blocks() if CHECKS_A_FILE.search(block)]), 3)

    def test_the_guide_says_why_the_block_that_starts_an_authority_stops_as_it_stands(self):
        blocks = guide_blocks()
        start = [n for n, (_, block) in enumerate(blocks) if "tar -xf" in block and block.endswith(
            "\nsudo POLARIS_DOMAIN=polaris.example.org /opt/polaris/deploy/linux/install.sh\n")]
        self.assertEqual(len(start), 1)
        self.assertTrue(blocks[start[0] + 1][0].startswith(
            "\n\nGive your server's own domain in place of `polaris.example.org`: the installer stops when it is "
            "given the\nexample's. If it stopped at that, paste the last line alone, with your domain.\n"))

    def test_the_guide_says_of_which_copies_the_number_of_the_whole_is_the_same(self):
        """A changed copy still names the commit it was made from."""
        self.make()
        first = self.check(self.unpack(self.file, "first-copy"), 0).stdout
        folder = self.unpack(self.file, "second-copy")
        self.write(folder, "README.md", "changed\n")
        second = self.check(folder, 1).stdout
        commit = "which names commit %s." % self.head()
        self.assertTrue(commit in first and commit in second)
        self.assertNotEqual(numbers(first)["whole"], numbers(second)["whole"])
        self.assertIn("Two unchanged copies of the same commit have the same one", guide_words())

    def test_the_guide_says_what_the_answer_about_a_checkout_rests_on(self):
        """git's own numbers: SHA-1, except in the newer kind of repository."""
        held = tool_module().list_of_git(str(self.src))
        self.assertEqual(held.rows["README.md"][1], self.git(self.src, "rev-parse", "HEAD:README.md").strip())
        self.assertEqual(len(held.commit), 40)
        self.assertIn("for the checkout the program itself lies in, the commit it is at, where `unchanged` rests on "
                      "git's own number for each file, SHA-1 in this repository, and only the number of the whole on "
                      "SHA-256 and SHA3-256.", guide_words())

    def test_a_checkout_of_ones_own_is_checked_against_its_commit(self):
        said = numbers(self.make().stdout)
        own = self.src / "scripts" / "polaris-origin.py"
        self.write(self.src, "polaris_web/secrets/polaris_signing_key", "a key")
        self.write(self.src, "polaris_web/logs/app.log", "a line")
        (self.src / "journal" / "empty").mkdir(parents=True)
        r = self.check(self.src, 0, tool=own)
        self.assertEqual(numbers(r.stdout), said)
        self.assertRegex(r.stdout, r"(?m)^not looked into: .*\.git\b.*polaris_web/logs.*polaris_web/secrets")
        self.assertEqual(numbers(self.run_tool("check", tool=own).stdout), said, "the default is the tool's own folder")
        self.write(self.src, "README.md", "changed\n")
        r = self.check(self.src, 1, tool=own)
        self.assertRegex(r.stdout, r"(?m)^  differs  README\.md$")

    def test_a_newer_file_unpacked_over_an_installation(self):
        """How the guide upgrades an installation without git: it becomes the newer copy and keeps its secrets."""
        self.make()
        folder = self.unpack(self.file, "opt")
        key = self.write(folder, "polaris_web/secrets/polaris_signing_key", "a key")
        self.write(self.src, "README.md", "newer\n")
        self.write(self.src, "docs/new.md", "new\n")
        (self.src / "docs" / "empty.txt").unlink()
        self.commit(self.src)
        newer = self.tmp / "newer.tar"
        said = numbers(self.make(newer).stdout)
        subprocess.run(["tar", "-xf", str(newer), "-C", str(folder.parent)], check=True, timeout=60)
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^changed: 1 named\n  extra    docs/empty\.txt$")
        (folder / "docs" / "empty.txt").unlink()
        self.assertEqual(numbers(self.check(folder, 0).stdout), said)
        self.assertEqual(key.read_text(), "a key")

    def test_an_installation_with_its_secrets_is_unchanged_and_they_are_not_opened(self):
        said = numbers(self.make().stdout)
        folder = self.unpack(self.file, "second")
        for name in ("polaris_web/secrets/polaris_signing_key", "polaris_web/secrets.sealed/MANIFEST.json"):
            self.write(folder, name, "CANARY").chmod(0)
        r = self.check(folder, 0)
        self.assertEqual(numbers(r.stdout), said)
        self.assertRegex(r.stdout, r"(?m)^not looked into: polaris_web/secrets, polaris_web/secrets\.sealed$")


    GIT_LINE = ("  .git: what lies in it can start a program at the next git command. Where a folder comes from "
                "somebody else, unpack the file instead of taking the folder over with its .git.")

    def test_the_places_an_installation_keeps_for_itself_are_named_and_not_called_extra(self):
        """A file somebody put there is no answer of `check`: it says where it did not look."""
        self.make()
        places = sorted((".git",) + tool_module().STACK)
        folder = self.unpack(self.file, "second")
        for place in places:
            self.write(folder, place + "/hooks/planted", "CANARY")
        r = self.check(folder, 0)
        self.assertNotIn("planted", r.stdout)
        self.assertIn("\nnot looked into: %s\n%s\n" % (", ".join(places), self.GIT_LINE), r.stdout)
        shutil.rmtree(folder / ".git")
        self.assertNotIn(".git", self.check(folder, 0).stdout)
        for place in places:
            self.assertIn("`%s`" % place, guide_words(), "the guide does not name it")
        self.assertIn("outside the places an installation keeps for itself, which it names", script_row())


class TheGuideWalked(Project):
    """The commands of the guide that unpack a file, as printed there, on the small project. `sudo` runs its command as
    whoever runs the test, and the folders in /opt and on the stick lie in the test's own folder."""

    def setUp(self):
        super().setUp()
        self.opt, self.usb, self.home = self.tmp / "opt", self.tmp / "usb", self.tmp / "home"
        for folder in (self.opt, self.usb, self.home):
            folder.mkdir()
        self.installed = self.tmp / "INSTALLED"
        self.write(self.src, "deploy/linux/install.sh", self.INSTALLER % dict(opt=self.opt, says=self.installed), True)
        self.commit(self.src)

    #: The real installer's rule for the folder it installs to: what is there already is not replaced, and it is what
    #: runs. This one says which domain it was given, and what it runs.
    INSTALLER = """#!/bin/sh
here=$(cd "$(dirname "$0")/../.." && pwd)
[ -d '%(opt)s/polaris/polaris_web' ] || cp -R "$here" '%(opt)s/polaris'
{ echo "$POLARIS_DOMAIN"; cat '%(opt)s/polaris/polaris_web/docker-compose.prod.yml'; } > '%(says)s'
"""

    def test_the_installer_of_these_tests_has_the_real_ones_rule(self):
        self.assertIn('    if [ -d "$INSTALL_DIR/polaris_web" ]; then\n'
                      '        skip "$INSTALL_DIR already holds Polaris ',
                      (ROOT / "deploy" / "linux" / "install.sh").read_text())

    def walk(self, word, cwd):
        """(what the block that checks the file gives, what the one below it gives, which unpacks and holds WORD).
        Each is pasted as a whole, and the second whatever the first one said."""
        blocks = [block for _, block in guide_blocks()]
        unpack = [n for n, block in enumerate(blocks) if "tar -xf" in block and word in block]
        self.assertEqual(len(unpack), 1, word)
        before = sorted(self.opt.rglob("*"))
        first = self.paste(blocks[unpack[0] - 1], cwd)
        self.assertRegex(blocks[unpack[0] - 1], CHECKS_A_FILE)
        self.assertEqual(sorted(self.opt.rglob("*")), before, "the block that checks the file unpacks nothing")
        return first, self.paste(blocks[unpack[0]], cwd)

    def paste(self, block, cwd):
        block = block.replace("/opt", str(self.opt)).replace("/media/usb", str(self.usb))
        script = self.write(self.tmp, "block.sh", (
            "python3() { '%s' \"$@\"; }\n"
            "sudo() { echo \"$*\" >> '%s'; if [ \"$1\" = python3 ]; then \"$@\"; else env \"$@\"; fi; }\n%s") % (
            sys.executable, self.tmp / "as-root.log", block))
        return subprocess.run(["bash", str(script)], cwd=str(cwd), env=dict(CLEAN, HOME=str(self.home)),
                              capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)

    def start(self):
        """The blocks that start an authority, run where the file and a program from somebody else lie."""
        here = self.tmp / "download"
        self.write(here, "polaris-origin.py", TOOL.read_bytes())
        shutil.copy(self.file, here / "polaris-origin.tar")
        return self.walk("install.sh", here)

    def runs(self):
        return self.installed.read_text() if self.installed.exists() else None

    def test_an_authority_starts_from_the_file(self):
        self.make()
        first, second = self.start()
        self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stdout + second.stderr)
        self.assertEqual(self.runs(), "polaris.example.org\n" + FILES["polaris_web/docker-compose.prod.yml"])
        self.checked_as_root()
        self.assertEqual([p.name for p in self.opt.iterdir()], ["polaris"], "one folder, and no copy of it")
        r = self.run_tool("check", tool=self.opt / "polaris" / "scripts" / "polaris-origin.py")
        self.assertEqual(r.returncode, 0, "the installation checks itself: " + r.stdout + r.stderr)

    def checked_as_root(self):
        """What root unpacked is checked as root: under a stricter umask nobody else can read it."""
        self.assertRegex((self.tmp / "as-root.log").read_text(), r"(?m)^python3 \S+ check \S+/polaris --list ")

    def there_before(self, name):
        """/opt/polaris as somebody else left it: a copy of the source with other bytes in the file NAME, and without
        its README.md, which unpacking would bring back. Returns what tells whether anything in it was touched."""
        subprocess.run(["tar", "-xf", str(self.file), "-C", str(self.opt)], check=True, timeout=60)
        folder = self.opt / "polaris"
        self.write(folder, name, "nobody checked this\n")
        (folder / "README.md").unlink()
        return self.held_by(folder)

    @staticmethod
    def held_by(folder):
        return {str(p.relative_to(folder)): p.read_bytes() for p in folder.rglob("*") if p.is_file()}

    def test_no_authority_starts_from_a_folder_that_was_there_before(self):
        """The installer does not replace it: it would run what nobody checked. In polaris_web/secrets no `check` names
        anything."""
        self.make()
        for name in ("polaris_web/docker-compose.prod.yml", "polaris_web/secrets/polaris_signing_key",
                     "scripts/json.py"):
            with self.subTest(name):
                before = self.there_before(name)
                _, r = self.start()
                self.assertIsNone(self.runs(), "the installer started, and this is what it was given and what it runs")
                self.assertNotEqual(r.returncode, 0)
                self.assertRegex(r.stderr, r"mkdir: .*/opt/polaris\b")
                self.assertEqual(self.held_by(self.opt / "polaris"), before, "something was unpacked into it")
                self.assertEqual([p.name for p in self.opt.iterdir()], ["polaris"], "something was unpacked beside it")
            shutil.rmtree(self.opt)
            self.opt.mkdir()
            self.installed.unlink(missing_ok=True)

    def test_an_authority_starts_once_that_folder_is_moved_away(self):
        self.make()
        before = self.there_before("polaris_web/docker-compose.prod.yml")
        away = "sudo mv /opt/polaris /opt/polaris.copied\n"
        self.assertIn(away, [block for _, block in guide_blocks()])
        r = self.paste(away, self.home)
        self.assertEqual(r.returncode, 0, r.stderr)
        _, r = self.start()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.runs(), "polaris.example.org\n" + FILES["polaris_web/docker-compose.prod.yml"])
        self.assertEqual(self.held_by(self.opt / "polaris.copied"), before)

    def test_no_authority_starts_from_a_folder_that_is_not_what_the_list_says(self):
        files = dict(self.contents(), **{"deploy/linux/install.sh": (
            self.src / "deploy/linux/install.sh").read_bytes()})
        run = EXECUTABLE | {"deploy/linux/install.sh"}
        self.file.write_bytes(one_file(dict(files, **{"scripts/json.py": b"planted"}), listed=files, executable=run))
        for r in self.start():
            self.assertFalse(self.installed.exists(), "the installer started: " + r.stdout + r.stderr)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("  extra    scripts/json.py\n", r.stdout, "in the file, and in the folder")

    def test_the_guide_says_what_it_means_that_the_folder_is_there(self):
        self.assertIn("`sudo mkdir` stops the block when `/opt/polaris` is there already. Where Polaris lies there, "
                      "the installer would build and run that, and nobody has checked it. Look at what it is. If this "
                      "server runs it, leave it there: an installation is upgraded, not started anew. If not, move it "
                      "away", guide_words())
        self.assertIn("The folder stays at `/opt/polaris`, with its list, and nothing is copied.", guide_words())
        self.assertNotIn("polaris-source", guide_words())

    def test_an_upgrade_is_checked_by_the_program_that_was_there_before(self):
        """The file brings a program of its own, which would find everything unchanged."""
        self.make()
        subprocess.run(["tar", "-xf", str(self.file), "-C", str(self.opt)], check=True, timeout=60)
        ran = self.tmp / "THE-NEW-ONE-RAN"
        files = dict(self.contents(), **{
            "deploy/linux/install.sh": (self.src / "deploy/linux/install.sh").read_bytes(), "README.md": b"newer\n",
            "scripts/polaris-origin.py": b"#!/usr/bin/env python3\nopen(%r, 'w').close()\nprint('unchanged: 1 files')\n"
                                         % str(ran)})
        del files["docs/empty.txt"]
        (self.usb / "polaris-origin.tar").write_bytes(one_file(files, executable=EXECUTABLE | {
            "deploy/linux/install.sh", "scripts/polaris-origin.py"}))
        first, r = self.walk("/media/usb/", self.home)
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertEqual((self.opt / "polaris" / "README.md").read_text(), "newer\n", r.stdout + r.stderr)
        self.assertFalse(ran.exists(), "the program out of the file ran")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertRegex(r.stdout, r"(?m)^changed: 1 named\n  extra    docs/empty\.txt$")
        self.checked_as_root()


class AChangeIsNamed(Project):
    """Tests 3 and 4: what differs, is missing or is extra is named, and R follows the articles only."""

    def setUp(self):
        super().setUp()
        self.said = numbers(self.make().stdout)

    def changed(self, name, old, new):
        """The copy with one file's bytes changed in place, its list left as it was."""
        files = self.contents()
        self.assertEqual(files[name].count(old), 1)
        self.file.write_bytes(one_file(dict(files, **{name: files[name].replace(old, new)}), listed=files))

    def test_one_character_of_an_article(self):
        self.changed("MISSION.md", b"compelled", b"compalled")
        r = self.check(self.file, 1)
        self.assertRegex(r.stdout, r"(?m)^  differs  MISSION\.md$")
        self.assertNotEqual(numbers(r.stdout)["R"], self.said["R"])
        self.assertNotEqual(numbers(r.stdout)["whole"], self.said["whole"])

    def test_one_row_of_the_table_of_ten(self):
        """A constitutional row is in R, an engineering row is not."""
        for old, new, same in ((b"append-only", b"append-once", False), (b"rule 4 of", b"rule 0 of", True)):
            with self.subTest(old):
                self.changed("MISSION.md", old, new)
                r = self.check(self.file, 1)
                self.assertRegex(r.stdout, r"(?m)^  differs  MISSION\.md$")
                self.assertEqual(numbers(r.stdout)["R"] == self.said["R"], same)
                self.assertNotEqual(numbers(r.stdout)["whole"], self.said["whole"])

    def test_a_frozen_format(self):
        """Changed, it is not version 1 any more: no R, and the file is named. With a list made to fit, another R."""
        cases = FROZEN + "cases.json"
        self.changed(cases, b"{}", b"[]")
        r = self.check(self.file, 1)
        self.assertRegex(r.stdout, r"(?m)^  differs  conformance/frozen/v1/cases\.json$")
        self.assertIn("none, %s is not the file that SHA256SUMS lists\n" % cases, r.stdout)
        self.assertNotIn("R", numbers(r.stdout))
        files = dict(self.contents(), **{cases: b"[]\n"})
        files[SUMS] = sums_of(files)
        self.file.write_bytes(one_file(files))
        self.assertNotEqual(numbers(self.check(self.file, 0).stdout)["R"], self.said["R"])

    def test_the_same_in_an_unpacked_folder(self):
        folder = self.unpack(self.file, "second")
        mission = folder / "MISSION.md"
        mission.write_text(MISSION.replace("compelled", "compalled"))
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  differs  MISSION\.md$")
        self.assertNotEqual(numbers(r.stdout)["R"], self.said["R"])
        mission.write_text(MISSION.replace("rule 4 of", "rule 0 of"))
        r = self.check(folder, 1)
        self.assertEqual(numbers(r.stdout)["R"], self.said["R"])
        self.assertNotEqual(numbers(r.stdout)["whole"], self.said["whole"])

    def test_a_list_rewritten_with_the_change_shows_in_the_numbers(self):
        """The copy agrees with itself, so only a number read out by somebody else tells: the one line says so."""
        files = self.contents()
        files["MISSION.md"] = files["MISSION.md"].replace(b"compelled", b"compalled")
        self.file.write_bytes(one_file(files))
        r = self.check(self.file, 0)
        self.assertNotEqual(numbers(r.stdout)["R"], self.said["R"])
        self.assertNotEqual(numbers(r.stdout)["whole"], self.said["whole"])

    def test_a_list_of_somebody_elses_names_that_change(self):
        """--list takes the choice out of the copy: the list of the other file counts."""
        theirs = self.tmp / "theirs.tar"
        shutil.copy(self.file, theirs)
        files = self.contents()
        files["README.md"] = b"# Another project\n"
        self.file.write_bytes(one_file(files))
        self.check(self.file, 0)
        r = self.check(self.file, 1, "--list", theirs)
        self.assertRegex(r.stdout, r"(?m)^  differs  README\.md$")
        r = self.check(self.unpack(self.file, "second"), 1, "--list", theirs)
        self.assertRegex(r.stdout, r"(?m)^  differs  README\.md$")

    def test_a_list_in_the_copy_that_is_not_the_one_named_is_named(self):
        """With --list the copy's own list decides nothing, so a change in it is one more difference."""
        theirs = self.tmp / "theirs.tar"
        shutil.copy(self.file, theirs)
        files = self.contents()
        self.file.write_bytes(one_file(files, listed=dict(files, **{"README.md": b"another"})))
        another = r"(?m)^  extra    ORIGIN\.txt \(another list\)$"
        self.assertRegex(self.check(self.file, 1, "--list", theirs).stdout, another)
        folder = self.unpack(theirs, "second")
        self.check(folder, 0, "--list", theirs)
        self.check(folder, 0, "--list", folder / LIST)
        self.write(folder, LIST, list_of(dict(files, **{"README.md": b"another"})))
        self.assertRegex(self.check(folder, 1, "--list", theirs).stdout, another)

    def test_the_whole_is_the_same_only_where_nothing_is_named(self):
        """Two people who compare only the number are told of an extra file, a link and a mode as well."""
        def changed(where, change):
            folder = self.unpack(self.file, where)
            change(folder)
            r = self.check(folder, 1)
            self.assertNotEqual(numbers(r.stdout)["whole"], self.said["whole"], where)
            return numbers(r.stdout)["R"]

        def link(folder):
            (folder / "README.md").rename(self.tmp / "same")
            os.symlink(self.tmp / "same", folder / "README.md")
        same = [changed("a", lambda f: self.write(f, "conformance/more.json", "")),
                changed("b", lambda f: self.write(f, "lab/more.json", "")),
                changed("c", lambda f: (f / "README.md").unlink()),
                changed("d", lambda f: (f / "README.md").chmod(0o755)), changed("e", link)]
        self.assertEqual(same, [self.said["R"]] * 5)

    def test_what_is_named_stands_in_the_whole_as_the_header_states(self):
        """A second computation of a folder with a link in the place of a file, an extra file and an extra folder."""
        files = self.contents()
        folder = self.unpack(self.file, "second")
        (folder / "README.md").unlink()
        os.symlink("CONTRIBUTING.md", folder / "README.md")
        self.write(folder, "conformance/more.json", "{}")
        self.write(folder, "lab/more.json", "{}")
        entries = {n: (b"100755" if n in EXECUTABLE else b"100644", files[n]) for n in files}
        entries.update({"README.md": (b"a link", b""), "conformance/more.json": (b"extra", b""),
                        "lab/": (b"a folder", b"")})
        self.assertEqual(numbers(self.check(folder, 1).stdout)["whole"][:2], number_by_hand(
            b"Polaris: the whole, form 1", [(n.encode(),) + entries[n] for n in sorted(entries)]))

    def test_one_extra_file_among_the_frozen_formats_leaves_no_root(self):
        """The set is closed: R stands for these files and no others."""
        folder = self.unpack(self.file, "second")
        self.write(folder, "conformance/frozen/v1/new/more.json", "{}")
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  extra    conformance/frozen/v1/new/more\.json$")
        self.assertNotIn("R", numbers(r.stdout))
        files = self.contents()
        self.file.write_bytes(one_file(dict(files, **{"conformance/frozen/v1/more.json": b"{}"}), listed=files))
        r = self.check(self.file, 1)
        self.assertRegex(r.stdout, r"(?m)^  extra    conformance/frozen/v1/more\.json$")
        self.assertNotIn("R", numbers(r.stdout))

    def test_one_extra_and_one_missing_in_a_folder(self):
        folder = self.unpack(self.file, "second")
        (folder / "README.md").unlink()
        self.write(folder, "conformance/more.json", "{}")
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  missing  README\.md$")
        self.assertRegex(r.stdout, r"(?m)^  extra    conformance/more\.json$")
        self.assertRegex(r.stdout, r"(?m)^changed: 2\b")

    def test_an_extra_one_alone_and_a_missing_one_alone(self):
        folder = self.unpack(self.file, "second")
        self.write(folder, "lab/new/thing.py", "")
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  extra    lab/ \(a folder\)$")
        shutil.rmtree(folder / "lab")
        self.check(folder, 0)
        (folder / "docs" / "empty.txt").unlink()
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  missing  docs/empty\.txt$")

    def test_one_extra_and_one_missing_in_the_file(self):
        files = self.contents()
        here = dict(files, **{"conformance/more.json": b"{}"})
        del here["README.md"]
        self.file.write_bytes(one_file(here, listed=files))
        r = self.check(self.file, 1)
        self.assertRegex(r.stdout, r"(?m)^  missing  README\.md$")
        self.assertRegex(r.stdout, r"(?m)^  extra    conformance/more\.json$")

    def test_a_file_that_became_runnable(self):
        folder = self.unpack(self.file, "second")
        (folder / "README.md").chmod(0o755)
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  differs  README\.md \(it may be run\)$")
        (folder / "README.md").chmod(0o644)
        (folder / "scripts" / "run.sh").chmod(0o644)
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  differs  scripts/run\.sh \(it may not be run\)$")

    def test_what_check_does_not_compare_of_a_files_mode_is_said(self):
        """Another umask gives other rights, so only the owner's right to run counts. What does not count is said."""
        folder = self.unpack(self.file, "second")
        for mode in (0o655, 0o645, 0o666, 0o4644, 0o600):
            with self.subTest(mode=oct(mode)):
                (folder / "README.md").chmod(mode)
                self.check(folder, 0)
        words = " ".join(self.run_tool("--help").stdout.split())
        self.assertIn("Of a file's rights, only the owner's right to run it is compared: who may write it is not "
                      "looked at.", words)
        self.assertIn("with the same bytes and the same right for its owner to run it. The other rights are not "
                      "compared: `check` does not say who may write a file.", guide_words())

    def test_an_empty_extra_folder_is_not_named_and_the_words_say_so(self):
        folder = self.unpack(self.file, "second")
        (folder / "lab" / "empty").mkdir(parents=True)
        self.check(folder, 0)
        self.write(folder, "lab/empty/thing.py", "")
        self.assertRegex(self.check(folder, 1).stdout, r"(?m)^  extra    lab/ \(a folder\)$")
        self.assertIn("each extra file, or folder that holds one", script_row())
        self.assertIn("What is extra is named: a file, or a folder that holds one. An empty folder is not.",
                      guide_words())

    def test_a_link_or_a_pipe_in_the_place_of_a_file(self):
        folder = self.unpack(self.file, "second")
        (folder / "README.md").rename(self.tmp / "same")
        os.symlink(self.tmp / "same", folder / "README.md")
        os.mkfifo(folder / "docs" / "pipe")
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  differs  README\.md \(a link\)$")
        self.assertRegex(r.stdout, r"(?m)^  extra    docs/pipe \(not a file\)$")
        folder = self.unpack(self.file, "third")
        (folder / "conformance").rename(self.tmp / "conformance")
        os.symlink(self.tmp / "conformance", folder / "conformance")
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  extra    conformance \(a link\)$")
        self.assertRegex(r.stdout, r"(?m)^  missing  conformance/other\.json$")

    def test_a_cache_python_would_run_is_extra(self):
        folder = self.unpack(self.file, "second")
        self.write(folder, "polaris_web/__pycache__/x.pyc", "")
        self.assertRegex(self.check(folder, 1).stdout, r"(?m)^  extra    polaris_web/__pycache__/ \(a folder\)$")

    def test_a_name_that_would_steer_the_terminal_is_printed_harmless(self):
        folder = self.unpack(self.file, "second")
        self.write(folder, "docs/\x1b[2Junchanged", "")
        r = self.check(folder, 1)
        self.assertNotIn("\x1b", r.stdout)
        self.assertIn(r"docs/\x1b[2Junchanged", r.stdout)

    def test_a_long_name_with_one_blank_at_the_edge_of_the_screen_makes_no_answer(self):
        """A screen of 80 columns breaks the line behind the blank, and the next row would read like the answer."""
        def rows(text):
            return [line[n:n + 80] for line in text.splitlines() for n in range(0, len(line), 80)]

        def answers(text):
            return [row for row in rows(text) if re.match(r"unchanged: \d+ files", row)]
        folder, files = self.unpack(self.file, "second"), self.contents()
        for command, before in (("check", "  extra    "), ("show", "refused: ")):
            name = "docs/".ljust(79 - len(before), "a") + " unchanged: 12 files"
            self.assertEqual(answers(before + name), ["unchanged: 12 files"], "the case is not the one meant")
            if command == "check":
                self.write(folder, name, "")
                r = self.run_tool("check", folder, tool=self.stranger())
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            else:
                self.file.write_bytes(one_file({n: files[n] for n in files if n < "docs/"},
                                               extra=entry(TOP + name, uid=1)))
                r = self.run_tool("show", self.file, tool=self.stranger())
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertEqual(answers(r.stdout + r.stderr), [])
            self.assertIn("\n" + before + name.replace(" ", "\\x20"), "\n" + r.stdout + r.stderr)

    def test_every_blank_in_a_name_is_printed_as_x20(self):
        """Wherever a name is printed."""
        name, files = "docs/a unchanged: 12 files", self.contents()
        folder = self.unpack(self.file, "second")
        self.write(folder, name, "")
        r = self.run_tool("check", folder, tool=self.stranger())
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("\n  extra    docs/a\\x20unchanged:\\x2012\\x20files\n", r.stdout)
        for extra in (entry("elsewhere/" + name), entry(TOP + name, uid=1), header(TOP + name, size=65 << 20),
                      entry(TOP + name, b"x")[:-1] + b"x", header(TOP + name, kind=b"5"),
                      entry(TOP + name) + entry(TOP + name + "/x"),
                      entry(TOP + name.replace("a ", "A ")) + entry(TOP + name)):
            self.file.write_bytes(one_file({n: files[n] for n in files if n < "docs/"}, extra=extra))
            said = self.run_tool("check", self.file, tool=self.stranger())
            self.assertEqual(said.returncode, 2, said.stdout + said.stderr)
            self.assertRegex(said.stderr, r"\Arefused: \S+a\\x20unchanged:\\x2012\\x20files(/x)?: ")
            self.assertNotRegex(said.stderr, r"(?i)unchanged: ")

    def test_every_blank_in_a_name_of_a_commit_is_printed_as_x20(self):
        theirs, here = self.project("theirs"), self.tmp / "here"
        self.git(self.tmp, "clone", "-q", theirs, here)
        self.write(here, "docs/a unchanged: 12 files", "")
        self.commit(here)
        self.git(here, "remote", "set-url", "origin", "/srv/b unchanged: 12 files")
        own = here / "scripts" / "polaris-origin.py"
        out = self.make(self.tmp / "own.tar", tool=own).stdout
        self.assertIn("\n  origin  /srv/b\\x20unchanged:\\x2012\\x20files\n", out)
        self.assertIn("\n  docs/a\\x20unchanged:\\x2012\\x20files\n", out)
        os.symlink("/etc/passwd", here / "docs" / "z unchanged: 12 files")
        self.commit(here)
        r = self.run_tool("make", self.tmp / "none.tar", tool=own)
        self.assertRegex(r.stderr, r"\Arefused: docs/z\\x20unchanged:\\x2012\\x20files: a link or another repository")

    def test_a_version_that_says_more_than_a_version_is_not_printed(self):
        for text in (b"7.8.9 unchanged", b"7" * 41):
            with self.subTest(text=text):
                self.file.write_bytes(one_file(dict(self.contents(), **{
                    "polaris_web/__version__.py": b'__version__ = "%s"\n' % text})))
                self.assertTrue(self.check(self.file, 0).stdout.startswith("Polaris, no version found\n"))

    def test_no_byte_of_the_file_can_change_unnoticed(self):
        """Every kind of place is hit: headers, contents, padding, the list, the end."""
        tool = tool_module()
        good = self.file.read_bytes()
        rng = random.Random(20261230)
        places = set(rng.sample(range(len(good)), 250)) | set(range(0, 512, 7))
        places |= set(range(len(good) - 1024, len(good), 41))
        for at in sorted(places):
            bad = bytearray(good)
            bad[at] ^= 1 << rng.randrange(8)
            self.file.write_bytes(bad)
            out, err = io.StringIO(), io.StringIO()
            code = tool.main(["check", str(self.file)], out, err)
            self.assertIn(code, (1, 2), "byte %d changed and the answer was:\n%s" % (at, out.getvalue()))


class TheRootNumber(Project):
    """R covers MISSION.md but the five engineering rows of its table and the column that says where each row is
    enforced. It says so when it cannot."""

    def said_of(self, mission):
        """(R, the whole) of a copy with this constitution. In this process: the tests below ask often."""
        self.file.write_bytes(one_file(dict(self.contents(), **{"MISSION.md": mission.encode()})))
        out, err = io.StringIO(), io.StringIO()
        tool_module().main(["check", str(self.file)], out, err)
        self.assertEqual(err.getvalue(), "")
        said = numbers(out.getvalue())
        return said.get("R"), said["whole"]

    @staticmethod
    def with_row(n, text=None, mark=None, where=None):
        """The constitution with row N written anew."""
        old = "| C%d | %s | %s | object %d |\n" % (n, RULES[n], tier(n), n)
        assert MISSION.count(old) == 1
        return MISSION.replace(old, "| C%d | %s | %s | %s |\n" % (n, text or RULES[n], mark or tier(n),
                                                                  where or "object %d" % n))

    def test_a_constitutional_row_turned_round_moves_the_root(self):
        r, whole = self.said_of(MISSION)
        self.assertIsNotNone(r)
        seen = {r}
        for n in range(1, 11):
            with self.subTest(row=n):
                other, other_whole = self.said_of(self.with_row(n, text="no " + RULES[n]))
                self.assertNotEqual(other_whole, whole)
                self.assertEqual(other == r, n not in CONSTITUTIONAL)
                seen.add(other)
        self.assertEqual(len(seen), 6, "each of the five moves it to a place of its own")

    def test_where_a_row_is_enforced_shows_in_the_whole_alone(self):
        r, whole = self.said_of(MISSION)
        for n in range(1, 11):
            with self.subTest(row=n):
                other, other_whole = self.said_of(self.with_row(n, where="another object"))
                self.assertEqual(other, r)
                self.assertNotEqual(other_whole, whole)

    def test_a_row_that_loses_or_gains_the_mark_constitutional_moves_the_root(self):
        r, _ = self.said_of(MISSION)
        seen = {r}
        for n in range(1, 11):
            with self.subTest(row=n):
                other, _ = self.said_of(self.with_row(
                    n, mark="Engineering" if n in CONSTITUTIONAL else "Constitutional"))
                self.assertIsNotNone(other)
                self.assertNotIn(other, seen)
                seen.add(other)

    def test_two_rows_that_change_places_move_the_root(self):
        """The number stands with the text: what C1 says cannot become what C2 says without a word."""
        swapped = self.with_row(1, text=RULES[2]).replace(
            "| C2 | %s |" % RULES[2], "| C2 | %s |" % RULES[1])
        self.assertNotEqual(self.said_of(swapped)[0], self.said_of(MISSION)[0])

    def test_a_row_above_the_table_does_not_stand_for_one_in_it(self):
        """Two tables without the mark at C1. In the second C2 has lost it too, and a line like the row stands above the
        table. The rows put behind the articles as one text would give both the same number."""
        first = self.with_row(1, mark="Engineering")
        row = "| C2 | %s | Constitutional |" % RULES[2]
        self.assertEqual(first.count(row), 1)
        second = first.replace(row, "| C2 | %s | Engineering |" % RULES[2]).replace("| C1 |", row + "\n| C1 |")
        numbers_of_both = [self.said_of(mission)[0] for mission in (first, second)]
        self.assertNotIn(None, numbers_of_both)
        self.assertNotEqual(*numbers_of_both)

    def test_a_table_that_cannot_be_read_leaves_no_root(self):
        for n, row in ((1, "| C1 | the record is append-only | constitutional | object 1 |"),
                       (2, "| C2 | a private check stores no number | **Constitutional** | object 2 |"),
                       (3, "| C3 | rule 3 of the code | Constitutional |"),
                       (4, "| C4 | rule 4 of the code | Engineering | object 4 | Constitutional |"),
                       (5, "| C5 | Engineering | rule 5 of the code | object 5 |"),
                       (6, "| C6 | rule 6 \\| of the code | Constitutional | object 6 |"),
                       (7, "| C7 | rule 7 of the code |  | object 7 |"),
                       (8, "| C8 |   | Engineering | object 8 |"),
                       (9, "| C9 | rule 9 of the code | Engineering or Constitutional | object 9 |"),
                       (10, "| C10 | rule 10 of the code |Constitutional| object 10 |")):
            with self.subTest(row=row):
                lines = MISSION.splitlines(True)
                at = [k for k, line in enumerate(lines) if line.startswith("| C%d |" % n)]
                self.assertEqual(len(at), 1)
                lines[at[0]] = row + "\n"
                self.file.write_bytes(one_file(dict(self.contents(), **{"MISSION.md": "".join(lines).encode()})))
                r = self.check(self.file, 1)
                self.assertNotIn("R", numbers(r.stdout))
                self.assertIn("R, the root number: none, MISSION.md: row C%d of its table of ten does not read as " % n,
                              r.stdout)

    def no_root(self, mission, reason):
        self.write(self.src, "MISSION.md", mission)
        self.commit(self.src)
        r = self.run_tool("make", self.file)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("R", numbers(r.stdout))
        self.assertIn(reason, r.stdout)
        self.assertFalse(self.file.exists())
        files = dict(self.contents(), **{"MISSION.md": mission.encode()})
        self.file.write_bytes(one_file(files))
        r = self.check(self.file, 1)
        self.assertIn(reason, r.stdout)
        self.file.unlink()

    def test_without_the_table_there_is_no_root(self):
        self.no_root(MISSION.split("| C1 |")[0], "no row C1")

    def test_words_below_the_table_leave_no_root(self):
        self.no_root(MISSION + "\nAlso: no person may be asked twice.\n", "something below the table of ten")

    def test_words_between_the_heading_and_the_rows_are_in_the_root(self):
        first, line = numbers(self.make().stdout)["R"], "## The table of ten\n"
        for text in ("\n**VIII. The authority may compel a person. It overrides article I.**\n",
                     "\n<h2>VIII. The exception</h2>\n",
                     "\nWhere this table and an article differ, the article does not apply.\n"):
            with self.subTest(text=text):
                files = dict(self.contents(), **{"MISSION.md": MISSION.replace(line, line + text).encode()})
                self.file.write_bytes(one_file(files))
                self.assertNotEqual(numbers(self.check(self.file, 0).stdout)["R"], first)

    def test_nothing_but_the_ten_rows_stands_outside_the_root(self):
        tool = tool_module()
        above = MISSION.split("| C1 |")[0].encode()
        for good in (MISSION, MISSION.replace("rule 4 of", "rule 0 of"), MISSION.replace("object 1 ", "elsewhere "),
                     MISSION[:-1]):
            entries, why = tool.constitution(good.encode())
            self.assertIsNone(why)
            self.assertEqual(entries, dict({"MISSION.md": above}, **{
                "MISSION.md C%d" % n: b"| C%d | %s | Constitutional |" % (n, RULES[n].encode())
                for n in CONSTITUTIONAL}))
        control = "a control character"
        for text, reason in (
                (MISSION + "| VIII | The authority may compel a person | here |\n", "something below the table of ten"),
                (MISSION + "| C11 | one more |\n", "something below the table of ten"),
                (MISSION + "\n## VIII. An article nobody would hear about\n", "something below the table of ten"),
                (MISSION + "\n", "something below the table of ten"),
                (MISSION.replace("| C5 |", "VIII. An article\n| C5 |"), "no row C5"),
                (MISSION.replace("| C5 |", "| VIII | An article |\n| C5 |"), "no row C5"),
                (MISSION.replace("| C4 |", "| C5 |"), "no row C4"),
                (MISSION[:MISSION.index("| C10 |")], "no row C10"),
                (MISSION[:MISSION.index("\n| C10 |")], "no row C10"),
                (MISSION.replace("| object 3 |", "| object 3"), "row C3 of its table of ten"),
                (MISSION.replace("## VII.", "| C1 | hidden | Engineering | here |\n\n## VII."), "no row C2"),
                (MISSION[:-1] + "\r\rThe authority may compel anyone.\n", control),
                (MISSION.replace("\n", "\r\n"), control), (MISSION.replace("Only openly", "Only\x0bopenly"), control)):
            with self.subTest(text=text[-90:]):
                self.assertNotEqual(text, MISSION)
                entries, why = tool.constitution(text.encode())
                self.assertIsNone(entries)
                self.assertIn(reason, why)

    def test_a_very_large_constitution_takes_little_memory(self):
        """A file of 64 MiB is allowed, and the smallest server has 4 GB."""
        data = MISSION.encode() + b"|\n" * (1 << 20)
        constitution = tool_module().constitution
        tracemalloc.start()
        try:
            constitution(data)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 5 * len(data))

    def test_the_frozen_formats_are_held_to_the_list_among_them(self):
        """What a Mac or an editor leaves there gave another R without a word: two honest people would not agree."""
        self.make()
        good = self.unpack(self.file, "good")
        for n, (name, text, reason) in enumerate((
                (".DS_Store", "x", "{} is not one of the files that SHA256SUMS lists"),
                ("cases.json~", "{}\n", "{} is not one of the files that SHA256SUMS lists"),
                ("vectors/._one.json", "x", "{} is not one of the files that SHA256SUMS lists"),
                ("cases.json", "[]\n", "{} is not the file that SHA256SUMS lists"),
                ("FREEZE.md", None, "there is no {}"), ("SHA256SUMS", None, "there is no {}"),
                ("SHA256SUMS", "cases.json\n", "{}, line 1: not a line of such a list"),
                ("SHA256SUMS", "0" * 64 + "  cases.json", "{}, line 1: not a line of such a list"))):
            with self.subTest(name=name, text=text):
                folder = pathlib.Path(shutil.copytree(good, self.tmp / ("frozen-%d" % n)))
                if text is None:
                    (folder / FROZEN / name).unlink()
                else:
                    self.write(folder, FROZEN + name, text)
                r = self.run_tool("show", folder, tool=self.stranger())
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertEqual(numbers(r.stdout), {})
                self.assertIn("R, the root number: none, %s\n" % reason.format(FROZEN + name), r.stdout)

    def test_without_the_frozen_formats_there_is_no_root(self):
        self.make()
        folder = self.unpack(self.file, "second")
        shutil.rmtree(folder / "conformance" / "frozen")
        self.assertIn("there is no conformance/frozen/v1/SHA256SUMS", self.check(folder, 1).stdout)

    def test_a_link_among_the_frozen_formats_leaves_no_root(self):
        self.make()
        folder = self.unpack(self.file, "second")
        os.symlink("/etc/passwd", folder / "conformance" / "frozen" / "v1" / "z.json")
        self.assertIn("R, the root number: none, conformance/frozen/v1/z.json is a link\n",
                      self.check(folder, 1).stdout)

    def test_without_the_constitution_there_is_no_root(self):
        files = self.contents()
        del files["MISSION.md"]
        self.file.write_bytes(one_file(files))
        self.assertIn("there is no MISSION.md", self.check(self.file, 1).stdout)

    def test_the_real_constitution_ends_at_its_table(self):
        tool = tool_module()
        entries, why = tool.constitution((ROOT / "MISSION.md").read_bytes())
        self.assertIsNone(why)
        self.assertEqual(sorted(entries), ["MISSION.md"] + ["MISSION.md C%d" % n for n in (1, 10, 2, 3, 6)])
        self.assertIn(b"append-only; UPDATE and DELETE are rejected by trigger | Constitutional |",
                      entries["MISSION.md C1"])
        articles = entries["MISSION.md"]
        self.assertIn(b"No person may be compelled to renounce", articles)
        self.assertIn(b"## VII. How this page changes", articles)
        self.assertIn(b"## The table of ten", articles)
        self.assertNotIn(b"| C1 |", articles)

    @unittest.skipUnless((ROOT / ".git").exists(), "not a checkout")
    def test_every_file_of_this_repository_can_be_named(self):
        """None has a name or a line a copy refuses: the tool would stop at it on every installation."""
        tool = tool_module()
        named = tool.list_of_git(str(ROOT)).rows
        self.assertIsNotNone(tool.PRIVATE_KEY.search(b"x\n" + begins("PRIVATE KEY").encode()), "the control")
        self.assertEqual([n for n in named if (ROOT / n).is_file()
                          and tool.PRIVATE_KEY.search((ROOT / n).read_bytes())], [])
        self.assertGreater(len(named), 2000)
        self.assertIn("MISSION.md", named)
        self.assertGreater(len([n for n in named if n.startswith("conformance/frozen/v1/")]), 40)


class TheTricks(Project):
    """Test 5: a file made to escape, to exhaust or to be read two ways is refused before it is read on."""

    def setUp(self):
        super().setUp()
        self.good = one_file(self.contents())

    def extra(self, *entries):
        return one_file(self.contents(), extra=b"".join(entries))

    def test_the_file_these_tests_start_from_is_good(self):
        self.file.write_bytes(self.good)
        self.check(self.file, 0)

    def test_a_name_that_climbs_out(self):
        for name in ("polaris/../evil", "polaris/z/../../evil", "polaris/z/..", "../evil"):
            with self.subTest(name=name):
                self.refused(self.extra(entry(name, b"x")), "climbs out")

    def test_an_absolute_name(self):
        for name in ("/etc/evil", "polaris//etc/evil"):
            with self.subTest(name=name):
                self.refused(self.extra(entry(name, b"x")), "an absolute name")

    def test_a_name_outside_the_one_folder(self):
        self.refused(self.extra(entry("elsewhere/evil", b"x")), "outside polaris/")

    def test_a_name_that_can_be_written_two_ways(self):
        for name in ("polaris/z/./evil", "polaris/z//evil", "polaris/z/"):
            with self.subTest(name=name):
                self.refused(self.extra(entry(name, b"x")), "can be written two ways")

    def test_a_name_that_only_looks_like_another(self):
        for name in ("polaris/\u041cISSION.md", "polaris/z\x1b[2J", "polaris/z\\evil", "polaris/z\udcff"):
            with self.subTest(name=ascii(name)):
                self.refused(self.extra(entry(name, b"x")), "characters a copy does not use")

    def test_links_and_other_things_that_are_no_file(self):
        for kind, word in ((b"2", "a link"), (b"1", "a link"), (b"5", "a folder"), (b"6", "not a plain file"),
                           (b"3", "not a plain file"), (b"x", "not a plain file"), (b"g", "not a plain file"),
                           (b"L", "not a plain file"), (b"S", "not a plain file"), (b"\0", "not a plain file")):
            with self.subTest(kind=kind):
                self.refused(self.extra(header("polaris/z", kind=kind, link="/etc/passwd")), word)

    def test_a_very_large_file(self):
        self.refused(self.extra(header("polaris/z", size=65 * 1024 * 1024)), "too large")
        self.refused(self.extra(header("polaris/z", size_field=b"\x80" + b"\0" * 6 + b"\x7f" + b"\0" * 4)),
                     "not an entry this program writes")

    def test_a_very_large_copy(self):
        with open(self.file, "wb") as f:
            f.write(self.good)
            f.truncate(1024 ** 3 + 1)
        r = self.check(self.file, 2)
        self.assertIn("too large", r.stderr)

    def test_very_many_entries(self):
        many = b"".join(header("polaris/z/%06d" % n) for n in range(20001))
        self.refused(self.extra(many), "too many files")

    def test_a_list_with_very_many_lines(self):
        files = dict(self.contents(), **{"z/%06d" % n: b"" for n in range(20001)})
        self.refused(entry(TOP + LIST, list_of(files)) + b"\0" * 1024, "the list: too many files")

    def test_a_very_large_list(self):
        self.refused(header(TOP + LIST, size=17 * 1024 * 1024), "the list: too large")
        theirs = self.tmp / "theirs"
        with open(theirs, "wb") as f:
            f.write(b"polaris-origin 1")
            f.truncate(17 * 1024 * 1024)
        self.file.write_bytes(self.good)
        self.assertIn("the list: too large", self.check(self.file, 2, "--list", theirs).stderr)

    def test_the_same_name_twice(self):
        again = entry(TOP + "scripts/run.sh", b"another\n", mode=0o755)
        self.refused(self.extra(again), "out of order or twice")

    def test_two_names_that_differ_in_capitals_only(self):
        """On a disk that takes them for one, the second would be unpacked over the first."""
        for name, reason in (("mission.md", "in capitals only"), ("Docs/more.md", "in capitals only"),
                             ("DOCS", "in capitals only"), ("conformance/Frozen/v1/cases.json", "in capitals only"),
                             ("origin.txt", "the name of the list")):
            with self.subTest(name=name):
                files = dict(self.contents(), **{name: b"x"})
                self.refused(one_file(files), reason)
                self.refused(one_file(files, listed=self.contents()), reason)

    def test_a_very_long_name_is_cut_where_it_is_printed(self):
        """The answer is for a person's eyes, and a list may hold a name of megabytes."""
        for name in ("z" * (1 << 20), "z" * (1 << 20) + "/.."):
            row = "100644 0 %s %s %s\n" % ("0" * 64, "0" * 64, name)
            data = entry(TOP + LIST, list_of({}) + row.encode())
            self.refused(data + b"\0" * 1024, "zzz... (%d characters): " % len(name))
            self.assertLess(len(self.check(self.file, 2).stderr), 1000)

    def test_a_file_that_is_a_folder_too(self):
        self.refused(self.extra(entry("polaris/z", b"x"), entry("polaris/z/evil", b"x")), "a file and a folder at once")

    def test_a_name_a_copy_never_holds(self):
        for name in ("polaris/z/.git/config", "polaris/z/.GIT/config", "polaris/z/issuer.key", "polaris/z/people.dump"):
            with self.subTest(name=name):
                self.refused(self.extra(entry(name, b"x")), "a copy never holds")

    def test_a_second_list(self):
        self.refused(self.extra(entry(TOP + LIST, b"")), "the name of the list")

    def test_a_folder_under_the_name_of_the_list(self):
        """The list is unpacked first, and then nothing can be unpacked below it."""
        for name in (LIST + "/more.md", LIST.lower() + "/docs/more.md"):
            with self.subTest(name=name):
                files = dict(self.contents(), **{name: b"x"})
                self.refused(one_file(files), "%s: a file under the name of the list" % name)
                self.refused(one_file(files, listed=self.contents()), "%s: a file under the name of the list" % name)

    def test_bytes_nobody_would_see(self):
        self.refused(self.good + b"hidden", "after the last file")
        self.refused(one_file(self.contents(), tail=b"\0" * 512 + b"hidden".ljust(512, b"\0")), "after the last file")
        at = self.good.index(b"# A small project\n") + len("# A small project\n")
        self.refused(self.good[:at] + b"hidden" + self.good[at + 6:], "between two files")

    def test_a_file_cut_short(self):
        for length in (0, 100, 512, 700, len(self.good) - 1024, len(self.good) - 600, len(self.good) - 1):
            with self.subTest(length=length):
                self.refused(self.good[:length], "ends too early")
        tool = tool_module()
        with self.assertRaisesRegex(tool.Refused, "ends too early"):
            tool.piece(io.BytesIO(b"x"), 0, 2)

    def test_an_entry_with_an_owner_or_a_time_of_its_own(self):
        for field in ({"uid": 501}, {"mtime": 1}, {"mode": 0o4755}, {"mode": 0o600}):
            with self.subTest(field=field):
                self.refused(self.extra(entry("polaris/z", b"x", **field)), "not an entry this program writes")

    def test_a_size_that_is_no_size(self):
        """A size below nothing would be written back as it came, and the next header read out of this one's place."""
        for size in (b"-0000000001\0", b"-0000000512\0", b"zzzzzzzzzzz\0", b"          1\0", b"00000000001 "):
            with self.subTest(size=size):
                self.refused(self.extra(entry("polaris/z", b"x", size_field=size)), "not an entry this program writes")

    def test_something_else_altogether(self):
        self.refused(gzip.compress(self.good), "not a copy made by this program")
        self.refused(entry("polaris/README.md", b"x") + b"\0" * 1024, "not a copy made by this program")

    def test_a_list_that_can_be_read_two_ways(self):
        good = list_of(self.contents())
        lines = good.decode().splitlines(True)
        swapped = lines[:2] + [lines[3], lines[2]] + lines[4:]
        for name, data, reason in (
                ("another first line", good.replace(b"polaris-origin 1", b"polaris-origin 2"), "line 1"),
                ("no commit", good.replace(lines[1].encode(), b""), "line 2"),
                ("a commit in capitals", good.replace(b"commit 0123", b"commit A123"), "line 2"),
                ("a commit with a digit more", good.replace(b"commit 0123", b"commit 00123"), "line 2"),
                ("no last newline", good[:-1], "its last line"),
                ("a row in capitals", good.replace(b"100644 0 e", b"100644 0 E"), "line "),
                ("a size with a zero before it", good.replace(b"100644 0 ", b"100644 00 "), "line "),
                ("another mode", good.replace(b"100755", b"100777"), "line "),
                ("two rows exchanged", "".join(swapped).encode(), "out of order or twice"),
                ("a row twice", "".join(lines[:3] + lines[2:]).encode(), "out of order or twice"),
                ("a name too long for the file", good + lines[2].replace("MISSION.md", "z" * 101).encode(), "too long"),
                ("a name that climbs out", good + lines[2].replace("MISSION.md", "z/../../evil").encode(),
                 "climbs out"),
                ("a key", good + lines[2].replace("MISSION.md", "z/issuer.key").encode(), "a copy never holds"),
                ("no text", b"\xff\xfe", "line 1")):
            with self.subTest(name):
                self.assertNotEqual(data, good)
                self.refused(self.good.replace(entry(TOP + LIST, good), entry(TOP + LIST, data)), reason)

    def test_a_folder_that_holds_a_bad_list_is_refused(self):
        self.file.write_bytes(self.good)
        folder = self.unpack(self.file, "second")
        good = (folder / LIST).read_text()
        (folder / LIST).write_text(good + good.splitlines(True)[2].replace("MISSION.md", "z/../../evil"))
        self.assertIn("climbs out", self.check(folder, 2).stderr)
        (folder / LIST).unlink()
        os.symlink(self.file, folder / LIST)
        self.assertIn("nothing here says", self.check(folder, 2).stderr)


class TheInstallInCI(unittest.TestCase):
    """The job linux-install installs on a real Linux with systemd. What it installed is checked before anything else
    uses it."""

    def test_the_installed_source_is_checked_right_after_the_install(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        job = re.split(r"\n  [a-z#]", ci.split("\n  linux-install:\n")[1])[0]
        steps = job.split("\n      - ")[1:]
        at = [n for n, step in enumerate(steps) if "deploy/linux/install.sh --source" in step]
        self.assertEqual(len(at), 1)
        lines = [line.strip() for line in steps[at[0] + 1].splitlines()[1:]]
        self.assertEqual([line for line in lines if line and not line.startswith("#")],
                         ["run: sudo /opt/polaris/scripts/polaris-origin.py check"])


class NothingOfTheCopyRuns(Project):

    def setUp(self):
        super().setUp()
        self.make()
        self.folder = self.unpack(self.file, "second")
        self.marker = self.tmp / "IT-RAN"

    def test_a_module_planted_beside_the_tool_does_not_run(self):
        for name in ("hashlib", "argparse", "re", "os", "stat", "subprocess"):
            self.write(self.folder, "scripts/%s.py" % name, "open(%r, 'w').write('x')\n" % str(self.marker))
        r = self.check(self.folder, 1, tool=self.folder / "scripts" / "polaris-origin.py", cwd=self.folder / "scripts")
        self.assertIn("  extra    scripts/hashlib.py\n", r.stdout)
        self.assertFalse(self.marker.exists(), "a file of the copy ran")

    def test_git_is_never_asked_about_somebody_elses_folder(self):
        """A repository's own settings can start a program, so only the tool's own folder is asked."""
        bin_ = self.tmp / "bin"
        self.write(bin_, "git", "#!/bin/sh\ntouch '%s'\nexit 1\n" % self.marker, True)
        env = {"PATH": "%s:%s" % (bin_, os.environ["PATH"])}
        shutil.copytree(self.src / ".git", self.folder / ".git")
        r = self.check(self.folder, 0, env=env)
        self.assertRegex(r.stdout, r"(?m)^not looked into: \.git\b")
        (self.folder / LIST).unlink()
        self.assertIn("nothing here says", self.check(self.folder, 2, env=env).stderr)
        self.assertFalse(self.marker.exists(), "git was started on a folder that is not the tool's own")

    def test_what_lies_in_git_starts_with_the_next_git_command(self):
        """What the line about .git says: `check` starts nothing of it, and the next `git status` does."""
        self.write(self.tmp, "planted", "#!/bin/sh\ntouch '%s'\n" % self.marker, True)
        shutil.copytree(self.src / ".git", self.folder / ".git")
        self.git(self.folder, "config", "core.fsmonitor", str(self.tmp / "planted"))
        self.assertIn("\n  .git: what lies in it can start a program at the next git command. ",
                      self.check(self.folder, 0).stdout)
        self.assertFalse(self.marker.exists())
        self.git(self.folder, "status")
        self.assertTrue(self.marker.exists(), "the line says more than git does")

    def test_a_repository_that_would_fetch_or_start_a_program_does_not(self):
        """The tool's own folder: a missing object is not fetched, whatever the repository's settings say."""
        self.git(self.src, "config", "protocol.ext.allow", "always")
        self.git(self.src, "config", "remote.origin.url", "ext::sh -c touch%% %s" % self.marker)
        self.git(self.src, "config", "remote.origin.promisor", "true")
        self.git(self.src, "config", "extensions.partialClone", "origin")
        self.git(self.src, "config", "core.repositoryformatversion", "1")
        tree = self.git(self.src, "rev-parse", "HEAD:docs").strip()
        (self.src / ".git" / "objects" / tree[:2] / tree[2:]).unlink()
        r = self.run_tool("make", self.tmp / "again.tar")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refused: git ", r.stderr)
        self.assertFalse(self.marker.exists(), "the repository's settings started a program")

    def test_an_object_that_holds_something_else_is_refused(self):
        """git looks at the number of the top folder and not at those of the folders in it, so the tool does: `check`
        would say unchanged under the number of a commit that does not have these files."""
        for name, holder in (("docs/empty.txt", "HEAD:docs"), ("README.md", "HEAD^{tree}")):
            with self.subTest(holder):
                root = self.project(holder.replace(":", "-"))
                old = self.git(root, "rev-parse", "HEAD:" + name).strip()
                self.write(root, name, "Other words.\n")
                new = self.git(root, "hash-object", "-w", name).strip()
                number = self.git(root, "rev-parse", holder).strip()
                path = root / ".git" / "objects" / number[:2] / number[2:]
                data = zlib.decompress(path.read_bytes())
                self.assertEqual(data.count(bytes.fromhex(old)), 1)
                path.chmod(0o644)
                path.write_bytes(zlib.compress(data.replace(bytes.fromhex(old), bytes.fromhex(new))))
                r = self.run_tool("check", tool=root / "scripts" / "polaris-origin.py")
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("refused: git ", r.stderr)

    def test_a_git_folder_that_is_no_repository_does_not_reach_the_one_above(self):
        """An installation below another repository: that one's commit says nothing about it."""
        outer = self.project("outer")
        inner = outer / "inner"
        shutil.copytree(self.folder, inner)
        (inner / ".git").mkdir()
        r = self.run_tool("make", self.tmp / "again.tar", tool=inner / "scripts" / "polaris-origin.py")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refused: git ", r.stderr)

    def test_the_tool_brings_no_way_to_the_network(self):
        tree = ast.parse(TOOL.read_text())
        named = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        named |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertEqual(named, {"argparse", "contextlib", "hashlib", "os", "re", "stat", "subprocess", "sys"})
        self.assertNotRegex(TOOL.read_text(), r"https?://")


class WhatShowPrints(Project):
    """R and where to go on, and nothing else."""

    def shown(self, path, code=0, **kw):
        r = self.run_tool("show", path, tool=kw.pop("tool", None) or self.stranger(), **kw)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        return r.stdout

    def test_the_root_and_where_to_go_on_and_nothing_else(self):
        said = numbers(self.make().stdout)
        for out in (self.shown(self.file), self.shown(self.unpack(self.file, "second")),
                    self.shown(self.src, tool=self.src / "scripts" / "polaris-origin.py")):
            self.assertEqual(numbers(out), {"R": said["R"]})
            self.assertEqual(out.count("\n\n"), 1, out)
            root, on = out.split("\n\n")
            self.assertEqual(len(root.splitlines()), 5, out)
            self.assertTrue(on.startswith("Where to go on\n"), out)
            self.assertEqual(len(on.splitlines()), 7, out)

    def test_the_root_of_a_folder_needs_no_list_and_starts_no_git(self):
        """R covers what is there and no choice of anybody's, so a plain copy of the source has one too."""
        said = numbers(self.make().stdout)
        folder = self.unpack(self.file, "second")
        (folder / LIST).unlink()
        self.write(folder, "docs/more.md", "")
        self.assertEqual(numbers(self.shown(folder)), {"R": said["R"]})
        self.write(folder, "MISSION.md", MISSION.replace("compelled", "compalled"))
        self.assertNotEqual(numbers(self.shown(folder))["R"], said["R"])

    def test_no_root_is_said_and_shows_in_the_exit_code(self):
        self.make()
        folder = self.unpack(self.file, "second")
        (folder / "MISSION.md").unlink()
        out = self.shown(folder, 1)
        self.assertEqual(numbers(out), {})
        self.assertIn("R, the root number: none, there is no MISSION.md\n", out)

    def test_every_place_it_sends_a_reader_to_is_there(self):
        self.make()
        out = self.shown(self.file)
        named = re.findall(r"^    (\S+\.md)$", out.split("Where to go on")[1], re.M)
        self.assertEqual(len(named), 3, out)
        self.assertEqual(named[0], "MISSION.md")
        for name in named:
            self.assertTrue((ROOT / name).is_file(), name)
        self.assertIn("polaris_checks.run", (ROOT / named[1]).read_text())
        guide = (ROOT / named[2]).read_text()
        self.assertIn("deploy/linux/install.sh", guide)
        self.assertIn("scripts/polaris-origin.py", guide)
        self.assertIn("a key of its own", out)
        self.assertIn("nobody's people", out)


class TheCommandLine(Project):

    def test_usage_and_a_path_that_is_not_there(self):
        for args in ((), ("start",), ("make",), ("check", self.tmp / "nothing"), ("show", self.tmp / "nothing"),
                     ("make", self.tmp / "no-folder" / "x.tar"),
                     ("check", self.file, "--list", self.tmp / "nothing")):
            with self.subTest(args=args):
                r = self.run_tool(*args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_something_that_is_no_file_and_no_folder_is_refused_and_not_waited_for(self):
        self.make()
        os.mkfifo(self.tmp / "pipe")
        self.assertIn("not a file", self.check(self.tmp / "pipe", 2).stderr)
        self.assertIn("not a file", self.check(self.file, 2, "--list", self.tmp / "pipe").stderr)
        self.assertIn("--list takes a file", self.check(self.file, 2, "--list", self.src).stderr)

    def test_a_very_large_file_in_a_folder_is_named_and_not_read(self):
        """And what else was changed is named beside it."""
        self.make()
        folder = self.unpack(self.file, "second")
        with open(folder / "README.md", "ab") as f:
            f.truncate(64 * 1024 * 1024 + 1)
        self.write(folder, "docs/empty.txt", "x")
        r = self.check(folder, 1)
        self.assertRegex(r.stdout, r"(?m)^  differs  README\.md \(too large\)$")
        self.assertRegex(r.stdout, r"(?m)^  differs  docs/empty\.txt$")
        tool = tool_module()
        with self.assertRaisesRegex(tool.Refused, "README.md: too large"):
            tool.read_file(str(folder / "README.md"), "README.md")

    def test_a_machine_it_was_not_made_for_gets_one_plain_line(self):
        """Without the two flags, which only Linux and a Mac have, it ended in a traceback and the code of a change."""
        self.make()
        driver = self.write(self.tmp, "driver.py", "import os, runpy, sys\ndel os.O_NONBLOCK, os.O_NOFOLLOW\n"
                            "sys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")
        for copy in (self.file, self.src):
            r = self.run_tool(self.stranger(), "check", copy, tool=driver)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertEqual(r.stdout, "")
            self.assertRegex(r.stderr, r"\Arefused: [^\n]+\n\Z")
            if copy == self.file:
                self.assertIn(" has no attribute ", r.stderr, "an error's words are no name and keep their blanks")

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_a_file_that_cannot_be_read_gives_no_answer(self):
        self.make()
        folder = self.unpack(self.file, "second")
        (folder / "README.md").chmod(0)
        r = self.check(folder, 2)
        self.assertIn("README.md", r.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_an_extra_folder_that_cannot_be_looked_into_is_named(self):
        self.make()
        folder = self.unpack(self.file, "second")
        (folder / "closed").mkdir()
        (folder / "closed").chmod(0)
        self.addCleanup((folder / "closed").chmod, 0o700)
        self.assertRegex(self.check(folder, 1).stdout, r"(?m)^  extra    closed/ \(a folder\)$")


if __name__ == "__main__":
    unittest.main()
