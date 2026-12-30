#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""
polaris-origin.py: the source of Polaris in one file, and a check on another machine that it is unchanged.

    polaris-origin.py make FILE [--list LIST]        write the source of this folder into FILE
    polaris-origin.py check [COPY] [--list LIST]     is COPY, a file or a folder, unchanged?
    polaris-origin.py show [COPY]                    R, the root number, and where to go on

COPY is the folder this program lies in when none is named. Any Linux or Mac machine with Python 3.9 or later, and
nothing but its standard library; git only to `make` or `check` a checkout. Nothing is unpacked, nothing out of a copy
is run, and no network is used.

The two numbers. Each is the SHA-256 and the SHA3-256 (two hash functions of different design) of one form,
in which every field stands behind its length, 8 bytes, big-endian, so that it can be read in one way only:

    title | how many entries (8 bytes) | each entry, in byte order of the names, with its fields

    R, the root number     "Polaris: the root, form 1". Entries of a name and a content, of three kinds:
                             "MISSION.md": that file as far as row C1 of its table of ten.
                             "MISSION.md C1", and so for each row of the table that is marked Constitutional: the
                               row as far as the bar behind that mark, which is its number, its constraint and its
                               tier, and not the column that says where it is enforced.
                             Every file of conformance/frozen/v1/, under its name.
                           The rows marked Engineering are not in it. Each of the ten rows has to read as a number, a
                           constraint, one of the two tiers and a place, and nothing may stand below them; the
                           frozen files have to be those that the SHA256SUMS among them lists. Where that is not so
                           there is no R, and the program says why. A new version that keeps all of this keeps R.
    the whole              "Polaris: the whole, form 1". Entries of a name, a mode (100644 or 100755) and a
                           content: every file of the copy. An extra file, or a link in the place of a file,
                           stands in it with a word for its mode and no content: the number is that of an
                           unchanged copy only where nothing is named.

To read a number out, each of the two hashes is written as thirty digits: the hash as a number, modulo 10^30.
Digits need no shared alphabet. The first row is SHA-256, the second SHA3-256.

The file is a plain tar without compression, so it opens without this program: polaris/ORIGIN.txt, which names the
commit and lists every file with its mode, size and two hashes, then the files. The same commit gives the same bytes on
every machine.

Which files go in. In a checkout, those of the commit it is at, with the bytes that commit has: a file that was
added to the folder, or to git and not committed, is no part of it, and one that was changed stops `make` by name.
Without git, those of a list that was made where git was: ORIGIN.txt, which comes along when the file is unpacked,
or the list of another copy, named with --list. Without any list, `make` and `check` stop. A rule by folder, ending
or .gitignore would take in a new file that fits the rule; a list with a hash for every name takes in none.
The names that a key, a password file, an environment file, a database or a backup usually has (KEPT_OUT, below) are
refused, whatever a list says, and so is a file with a line that begins a private key in PEM form. A key written in
another way, under another name, is not noticed.

Whose files they are, git does not know. It keeps a branch for each address it fetched from or pushed to, whoever that
address belongs to: a clone of an operator's own checkout has fetched every commit of the operator. `make` prints those
addresses, and names every file that came with a commit on none of their branches. With --list, it names what is beyond
that list, and leaves it out. The list does not tell whose the files on it are: it tells them apart only where somebody
else made it, of the same version, from a source that never was a file or a checkout of yours.

What an answer rests on: the list it was held to, which `check` names, and not the project. A file cannot vouch for
itself, so compare R, and between copies of the same commit the number of the whole, with what somebody else reads out
from a copy of their own; do that before you unpack a file. The whole stands for every file, and R for what is listed
above and for no code. Of a file's rights, only the owner's right to run it is compared: who may write it is not looked
at. In a folder, .git and the places where the running stack keeps what is its own (STACK, below) are not looked into:
`check` names them. What is extra is named: a file, or a folder that holds one.

Exit codes: 0 unchanged, or done; 1 something is named; 2 no answer (refused, no list, a wrong command line).
"""
import sys

if __name__ == "__main__" and not (sys.flags.isolated or getattr(sys.flags, "safe_path", False)):
    # Python looks for the imports below in a script's own folder first, where a file somebody added would run.
    del sys.path[0]

import argparse
import contextlib
import hashlib
import os
import re
import stat
import subprocess

EXIT_UNCHANGED = 0
EXIT_NAMED = 1
EXIT_NO_ANSWER = 2

HOME = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
TOP = "polaris/"
LIST = "ORIGIN.txt"
LIST_HEAD = b"polaris-origin 1"
MISSION = "MISSION.md"
FROZEN = "conformance/frozen/v1/"
FROZEN_LIST = FROZEN + "SHA256SUMS"
VERSION = "polaris_web/__version__.py"
ROOT_TITLE = b"Polaris: the root, form 1"
WHOLE_TITLE = b"Polaris: the whole, form 1"
PLAIN, RUNS = "100644", "100755"

MAX_COPY = 1 << 30
MAX_FILE = 64 << 20
MAX_LIST = 16 << 20
MAX_FILES = 20000
MAX_SHOWN = 300
#: One time for every entry, 1980-01-02 UTC: a zip file made of the source later cannot hold an earlier one.
TIME = 315619200

#: Where the running stack keeps what is its own. Never in a copy, and not opened by a check.
STACK = ("polaris_web/secrets", "polaris_web/secrets.sealed", "polaris_web/secrets.sealed.prev", "polaris_web/logs",
         "polaris_web/docker-state", "polaris_web/.docker-volume", "polaris-state")
#: The first of these places under a name somebody gave a copy of it: secrets.bak, secrets_old.
SECRETS = re.compile(r"polaris_web/secrets(?![a-z])")
#: The last part of a name that is a key's, a password's, an environment file's, a database's or a backup's.
KEPT_OUT = re.compile(
    r"polaris_signing_key.*|polaris_secret_key.*|pgbackrest_repo_creds\.conf|pkcs11_pin|id_(rsa|ecdsa|ed25519)"
    r"|.*\.(key|p8|ppk|p12|pfx|jks|keystore|kdbx|age|kms|identity|jwk)"
    r"|.*passwords?(\.txt)?|.*\.pass|\.pgpass|\.netrc|\.htpasswd|\.pypirc|redis_users\.acl"
    r"|secrets\.json|(.*_)?credentials(\.json)?|kubeconfig(\.ya?ml)?|.*\.kubeconfig"
    r"|.*\.env(?!\.example\Z)([.~].*)?|.*\.(dump|db|rdb|sqlite3?|bak)|.*\.sql\..+|.*\.(tar|tgz)(\..*)?", re.I)

#: A line that begins a private key in PEM form, indented or not, behind a byte order mark or not. A carriage return
#: alone ends a line too.
PRIVATE_KEY = re.compile(rb"(?:\A|[\r\n])(?:\xef\xbb\xbf)?[ \t]*-{5}BEGIN (?:[!-~]+ )*PRIVATE KEY(?: BLOCK)?-{5}")

FIRST_ROW = re.compile(rb"^\| C1 \|", re.M)
#: A row of the table of ten. The first group is what R has of it.
TABLE_ROW = re.compile(rb"(\| C[0-9]+ \| [^| ][^|]* \| (Constitutional|Engineering) \|) [^| ][^|]* \|")
CONTROL = re.compile(rb"[\x00-\x09\x0b-\x1f\x7f]")
FROZEN_ROW = re.compile(rb"([0-9a-f]{64})  ([ -~]+)")
LIST_COMMIT = re.compile(rb"commit ([0-9a-f]{40}|[0-9a-f]{64})")
LIST_ROW = re.compile(rb"(100644|100755) (0|[1-9][0-9]{0,9}) ([0-9a-f]{64}) ([0-9a-f]{64}) (.+)")

LOOK = "Look through the list in the file, polaris/ORIGIN.txt, before you pass the file on"
NEVER_YOURS = "from a source that never was a file or a checkout of yours"
WITH_A_LIST = (LOOK + ", or name with --list a list that somebody else made of the same version " + NEVER_YOURS
               + ": make then names what is beyond that one.")
OF_THAT_LIST = ("That list does not tell whose the files on it are. It tells them apart only where somebody else "
                "made it " + NEVER_YOURS + ".")
BEFORE_UNPACKING = ("Before you unpack it, compare the number of the whole with somebody who has the same commit from "
                    "another source. If nobody has, do not unpack it.")
OF_GIT = ("  .git: what lies in it can start a program at the next git command. Where a folder comes from somebody "
          "else, unpack the file instead of taking the folder over with its .git.")

WHERE_TO_GO_ON = """Where to go on
    MISSION.md
        the constitution
    CONTRIBUTING.md
        how to run the tests
    docs/operator/LINUX-SERVER.md
        how to start an authority with a key of its own and nobody's people"""


class Refused(Exception):
    """There is no answer, and this is why."""


def plain(text, blank=" "):
    """TEXT in characters that cannot steer a terminal and cannot pass for others, and no more than a person reads."""
    out = "".join(blank if c == " " else c if "!" <= c <= "~" and c != "\\" else c.encode("unicode_escape").decode()
                  for c in text[:MAX_SHOWN])
    return out if len(text) <= MAX_SHOWN else "%s... (%d characters)" % (out, len(text))


def shown(name):
    r"""NAME in such characters, and every blank in it as \x20. A screen breaks a long line at a blank or at its edge,
    and no row that a name makes there can read like an answer of this program, which has blanks in it."""
    return plain(name, r"\x20")


# --- names -----------------------------------------------------------------------------------------------

def tar_name(name):
    """The two fields a tar header has for a name: up to 155 bytes, a slash, up to 100 bytes. None: it does not fit."""
    raw, prefix = (TOP + name).encode("ascii"), b""
    if len(raw) > 100:
        cut = raw.find(b"/", len(raw) - 101)
        if not 0 < cut <= 155:
            return None
        prefix, raw = raw[:cut], raw[cut + 1:]
    return prefix, raw


def kept_out(name):
    """Is NAME a place or a kind of file a copy never holds?"""
    low = name.lower()
    return (".git" in low.split("/") or any((low + "/").startswith(place + "/") for place in STACK)
            or SECRETS.match(low) is not None
            or KEPT_OUT.fullmatch(name.rsplit("/", 1)[-1]) is not None)


def clean(raw):
    """RAW, the bytes of a name, as text: one way to write it, and no way out of the folder."""
    name = raw.decode("latin-1")
    if not re.fullmatch(r"[ -\[\]-~]+", name):
        raise Refused("%s: characters a copy does not use" % shown(name))
    parts = name.split("/")
    if ".." in parts:
        raise Refused("%s: a name that climbs out of its folder" % shown(name))
    if not parts[0]:
        raise Refused("%s: an absolute name" % shown(name))
    if "" in parts or "." in parts:
        raise Refused("%s: a name that can be written two ways" % shown(name))
    return name


class Names:
    """The names of a copy, taken in one after the other."""

    def __init__(self):
        self.files, self.spelled, self.last = set(), {}, ""

    def take(self, name):
        if name.split("/")[0].lower() == LIST.lower():
            raise Refused("%s: a file under the name of the list" % shown(name))
        if kept_out(name):
            raise Refused("%s: a copy never holds a key, a password, a database or a backup" % shown(name))
        if not name > self.last:
            raise Refused("%s: out of order or twice" % shown(name))
        if tar_name(name) is None:
            raise Refused("%s: a name too long for a copy" % shown(name))
        parts = name.split("/")
        paths = ["/".join(parts[:n]) for n in range(1, len(parts) + 1)]
        if any(path in self.files for path in paths[:-1]):
            raise Refused("%s: a file and a folder at once" % shown(name))
        for path in paths:
            # Many disks take the two for one: the second would be unpacked over the first.
            if self.spelled.setdefault(path.lower(), path) != path:
                raise Refused("%s: differs from %s in capitals only" % (shown(path),
                                                                        shown(self.spelled[path.lower()])))
        if len(self.files) == MAX_FILES:
            raise Refused("too many files: more than %d" % MAX_FILES)
        self.files.add(name)
        self.last = name
        return name


# --- the list a copy is held to --------------------------------------------------------------------------

def marks(data):
    """What a list says of a content."""
    return len(data), hashlib.sha256(data).hexdigest(), hashlib.sha3_256(data).hexdigest()


def as_a_list(said, data):
    return said == marks(data)


def git_number(kind, data, like):
    """git's own number for an object, in the older kind of repository or, where LIKE is a longer one, in the newer."""
    raw = b"%s %d\0" % (kind, len(data)) + data
    return (hashlib.sha1(raw, usedforsecurity=False) if len(like) == 40 else hashlib.sha256(raw)).hexdigest()


def as_git(said, data):
    return said == git_number(b"blob", data, said)


def folder_number(rows, like):
    """git's number for a folder that holds ROWS, {name: (mode, number)}, counted from the files up."""
    here = {}
    for name, about in rows.items():
        first, slash, rest = name.partition("/")
        if slash:
            here.setdefault(first + slash, {})[rest] = about
        else:
            here[name] = about
    data = b""
    for name in sorted(here):
        mode, number = ("40000", folder_number(here[name], like)) if name.endswith("/") else here[name]
        data += b"%s %s\0" % (mode.encode(), name.rstrip("/").encode()) + bytes.fromhex(number)
    return git_number(b"tree", data, like)


class Held:
    """What a copy is held to: for every name a mode and marks, and where that was read."""

    def __init__(self, source, commit, rows, agrees):
        self.source, self.commit, self.rows, self.agrees = source, commit, rows, agrees


def written(commit, rows):
    """The bytes of the list of ROWS, {name: (mode, marks)}."""
    lines = ["commit %s\n" % commit]
    lines += ["%s %d %s %s %s\n" % ((mode,) + said + (name,)) for name, (mode, said) in sorted(rows.items())]
    return LIST_HEAD + b"\n" + "".join(lines).encode("ascii")


def read_list(data, source):
    if data.count(b"\n") > MAX_FILES + 2:
        raise Refused("the list: too many files: more than %d" % MAX_FILES)
    lines = data.split(b"\n")
    if lines[0] != LIST_HEAD:
        raise Refused("the list, line 1: not the first line of a list")
    if lines[-1]:
        raise Refused("the list: its last line has no end")
    commit = LIST_COMMIT.fullmatch(lines[1])
    if not commit:
        raise Refused("the list, line 2: not the number of a commit")
    commit, names, rows = commit.group(1).decode(), Names(), {}
    for number, line in enumerate(lines[2:-1], 3):
        row = LIST_ROW.fullmatch(line)
        if not row:
            raise Refused("the list, line %d: not a line of a list" % number)
        mode, size, sha256, sha3, name = row.groups()
        rows[names.take(clean(name))] = mode.decode(), (int(size), sha256.decode(), sha3.decode())
    return Held("%s, which names commit %s" % (source, commit), commit, rows, as_a_list)


def list_of_file(path):
    """The list of another copy: that copy itself, or its ORIGIN.txt."""
    if os.path.isdir(path):
        raise Refused("%s: a folder; --list takes a file, another copy or the %s in it" % (shown(path), LIST))
    source = "the list in %s" % shown(path)
    with opened(path) as f:
        if f.read(len(LIST_HEAD)) == LIST_HEAD:
            f.seek(0)
            return read_list(at_most(f, MAX_LIST, "the list"), source)
        return open_file(f, source)[1]


def git(folder, *args, given=b""):
    """What git says of FOLDER. Nothing is fetched, and no answer is taken from the environment or a replaced object."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C")
    try:
        r = subprocess.run(["git", "--no-pager", "-C", folder] + list(args), env=env, input=given,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        raise Refused("git cannot be started (%s); name the list of another copy with --list" % e.strerror)
    if r.returncode:
        said = r.stderr.decode("utf-8", "replace").strip().splitlines() or ["no reason given"]
        raise Refused("git cannot say which files are the project's own: %s" % plain(said[0]))
    return r.stdout


def list_of_git(folder):
    """The files of the commit FOLDER is at. Not of the index: a file that was only added is not the project's."""
    top, commit = os.fsdecode(git(folder, "rev-parse", "--show-toplevel", "HEAD")).rstrip("\n").rsplit("\n", 1)
    if os.path.realpath(top) != os.path.realpath(folder):
        raise Refused("git answers for another folder, %s" % shown(top))
    names, rows = Names(), {}
    entries = [e.split(b"\t", 1) for e in git(folder, "ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0") if e]
    for about, raw in sorted(entries, key=lambda e: e[1]):
        mode, _, number = about.decode("ascii").split(" ")
        name = names.take(clean(raw))
        if mode not in (PLAIN, RUNS):
            raise Refused("%s: a link or another repository; a copy holds plain files only" % shown(name))
        rows[name] = mode, number
    # git holds the commit and its top folder to their numbers, and not the folders in it.
    about = git(folder, "cat-file", "commit", commit)
    if (git_number(b"commit", about, commit) != commit
            or not about.startswith(b"tree %s\n" % folder_number(rows, commit).encode())):
        raise Refused("git gives a list of files that is not the one of commit %s" % commit)
    return Held("commit %s, which this folder is at" % commit, commit, rows, as_git)


def addresses(folder, branches):
    """[(name, address)] of what git keeps BRANCHES for, as git would go there: a fetch or a push wrote them. None is
    the address of a branch whose name has none."""
    found = {}
    for line in os.fsdecode(git(folder, "remote", "-v")).split("\n")[:-1]:
        name, _, address = line.partition("\t")
        address = re.sub(r" \((fetch|push)\)( \[[^]]*\])?\Z", "", address)
        # Without the name and the password in it: what `make` prints is passed on.
        found[name, re.sub(r"://[^/]*@", "://", address)] = None
    names = tuple(name + "/" for name, _ in found)
    found.update({(b.split("/")[0], None): None
                  for b in os.fsdecode(branches).split("\n")[:-1] if not b.startswith(names)})
    return sorted(found, key=lambda about: about[0])


def of_ones_own(folder, held):
    """What `make` says of whose files these are. Those that came with a commit on no fetched branch are named. They go
    in, because whoever runs Polaris may change it, and a person looks whether one of them was not meant to leave. What
    is on a fetched branch is the project's only where the address is, which git cannot say."""
    branches = git(folder, "for-each-ref", "--format=%(refname:lstrip=2)", "refs/remotes")
    if not branches:
        return ["no branch was ever fetched into this folder, so nothing tells the project's files from your own. "
                + WITH_A_LIST]
    commits = git(folder, "rev-list", held.commit, "--not", "--remotes")
    changed = git(folder, "diff-tree", "--stdin", "-r", "-c", "--root", "--no-commit-id", "--name-only", "-z",
                  given=commits)
    names = sorted({os.fsdecode(name) for name in changed.split(b"\0")} & set(held.rows))
    return (["fetched means here: on a branch this folder last fetched from, or pushed to, one of these addresses:"]
            + ["  %s  %s" % (shown(name), "(this folder has no address for it)" if address is None else shown(address))
               for name, address in addresses(folder, branches)]
            + ["Unless you know every one of them as the project's, and know that none was another before, nothing is "
               "told apart here. " + WITH_A_LIST]
            + ["from commits that are on no fetched branch" + (
                ", look at each before you pass the file on:" if names else ": none")]
            + ["  " + shown(name) for name in names])


# --- what is there ---------------------------------------------------------------------------------------

class Thing:
    """What lies under one name: a file with its mode and a way to read it, or a word for what it is instead."""

    def __init__(self, mode, read=None, word=None):
        self.mode, self.read, self.word = mode, read, word


def at_most(f, size, name):
    data = f.read(size + 1)
    if len(data) > size:
        raise Refused("%s: too large" % name)
    return data


def opened(path, flags=0):
    """PATH open for reading: a plain file. A pipe is refused, not waited for."""
    number = os.open(path, os.O_RDONLY | os.O_NONBLOCK | flags)
    if not stat.S_ISREG(os.fstat(number).st_mode):
        os.close(number)
        raise Refused("%s: not a file" % shown(path))
    return os.fdopen(number, "rb")


def read_file(path, name):
    """A file of a folder. Refused when a link took its place since the folder was read."""
    with opened(path, os.O_NOFOLLOW) as f:
        return at_most(f, MAX_FILE, shown(name))


def holds_a_file(folder):
    """A folder with nothing but folders in it is nothing: neither git nor a copy has one. One that cannot be looked
    into is named."""
    waiting = [folder]
    while waiting:
        try:
            with os.scandir(waiting.pop()) as entries:
                for e in entries:
                    if not e.is_dir(follow_symlinks=False):
                        return True
                    waiting.append(e.path)
        except PermissionError:
            return True
    return False


def open_folder(folder, named=()):
    """({name: Thing}, [the places not looked into]). NAMED are the names of the list: a folder without one of them
    is one Thing and is not entered, except under conformance/frozen/v1/, where every file is a part of R."""
    inside = {FROZEN[:n] for n, c in enumerate(FROZEN) if c == "/"}
    for name in named:
        inside.update(name[:n] for n, c in enumerate(name) if c == "/")
    things, own, waiting = {}, [], [""]
    while waiting:
        here = waiting.pop()
        with os.scandir(os.path.join(folder, here)) as entries:
            for e in entries:
                name, about = here + e.name, e.stat(follow_symlinks=False)
                mode = about.st_mode
                if name == ".git" or name in STACK:
                    own.append(name)
                elif stat.S_ISLNK(mode):
                    things[name] = Thing(None, word="a link")
                elif stat.S_ISREG(mode) and about.st_size > MAX_FILE:
                    things[name] = Thing(None, word="too large")
                elif stat.S_ISREG(mode):
                    things[name] = Thing(RUNS if mode & stat.S_IXUSR else PLAIN,
                                         lambda path=e.path, name=name: read_file(path, name))
                elif not stat.S_ISDIR(mode):
                    things[name] = Thing(None, word="not a file")
                elif name in inside or name.startswith(FROZEN):
                    waiting.append(name + "/")
                elif holds_a_file(e.path):
                    things[name + "/"] = Thing(None, word="a folder")
    return things, sorted(own)


# --- the one file ----------------------------------------------------------------------------------------

def header(name, mode, size):
    """The 512 bytes that stand before a file: a ustar header with no owner and one fixed time."""
    prefix, last = tar_name(name)
    block = bytearray(512)
    for at, value in ((0, last), (100, b"00%s\0" % mode[1:].encode()), (108, b"0000000\0"), (116, b"0000000\0"),
                      (124, b"%011o\0" % size), (136, b"%011o\0" % TIME), (148, b" " * 8), (156, b"0"),
                      (257, b"ustar\x0000"), (329, b"0000000\0"), (337, b"0000000\0"), (345, prefix)):
        block[at:at + len(value)] = value
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def read_header(block):
    """(name, mode, size). The header is written anew from what it states and has to come out the same, so an owner,
    a time or a second way to write a size has no place in it."""
    if block[257:265] != b"ustar\x0000":
        raise Refused("not a copy made by this program")
    prefix, last = block[345:500].rstrip(b"\0"), block[:100].rstrip(b"\0")
    raw = prefix + b"/" + last if prefix else last
    name = clean(raw[len(TOP):] if raw.startswith(TOP.encode()) else raw)
    if not raw.startswith(TOP.encode()):
        raise Refused("%s: a name outside %s" % (shown(name), TOP))
    kind = block[156:157]
    if kind != b"0":
        word = {b"1": "a link", b"2": "a link", b"5": "a folder"}.get(kind, "not a plain file")
        raise Refused("%s: %s" % (shown(name), word))
    mode = {b"0000644\0": PLAIN, b"0000755\0": RUNS}.get(block[100:108])
    size = int(block[124:135], 8) if re.fullmatch(rb"[0-7]{11}\0", block[124:136]) else None
    if mode is None or size is None or tar_name(name) is None or header(name, mode, size) != block:
        raise Refused("%s: not an entry this program writes" % shown(name))
    if size > MAX_FILE:
        raise Refused("%s: too large" % shown(name))
    return name, mode, size


def open_file(f, source="the list this file brings"):
    """({name: Thing}, the list it brings). The whole shape is judged before any content counts."""
    if os.fstat(f.fileno()).st_size > MAX_COPY:
        raise Refused("the copy: too large")
    names, things, held, at = Names(), {}, None, 0
    while True:
        f.seek(at)
        block = f.read(512)
        if len(block) < 512:
            raise Refused("the copy: it ends too early")
        if held and block == bytes(512):
            end = f.read(513)
            if end.strip(b"\0") or len(end) > 512:
                raise Refused("the copy: something stands after the last file")
            if len(end) < 512:
                raise Refused("the copy: it ends too early")
            return things, held
        name, mode, size = read_header(block)
        start, gap = at + 512, -size % 512
        at = start + size + gap
        f.seek(start + size)
        if f.read(gap).strip(b"\0"):
            raise Refused("%s: something stands between two files, after it" % shown(name))
        if held:
            things[names.take(name)] = Thing(mode, lambda start=start, size=size: piece(f, start, size))
            continue
        if name != LIST or mode != PLAIN:
            raise Refused("not a copy made by this program: the list does not stand first")
        if size > MAX_LIST:
            raise Refused("the list: too large")
        held = read_list(piece(f, start, size), source)


def piece(f, start, size):
    f.seek(start)
    data = f.read(size)
    if len(data) < size:
        raise Refused("the copy: it ends too early")
    return data


@contextlib.contextmanager
def load(path, list_path=None, listed=True):
    """(things, what they are held to, the places not looked into) of the copy at PATH."""
    held = list_of_file(list_path) if list_path else None
    if not os.path.isdir(path):
        with opened(path) as f:
            things, brought = open_file(f)
            if held and (brought.commit, brought.rows) != (held.commit, held.rows):
                things[LIST] = Thing(None, word="another list")
            yield things, held or brought, []
        return
    beside = os.path.join(path, LIST)
    if listed and not held:
        # git is asked only about the folder this program lies in: who runs it from there runs that folder's code
        # already. The settings in any other folder's repository can start programs.
        if os.path.samefile(path, HOME) and os.path.lexists(os.path.join(path, ".git")):
            held = list_of_git(os.path.realpath(path))
        elif os.path.isfile(beside) and not os.path.islink(beside):
            held = read_list(read_file(beside, LIST), "the list this folder brings, %s" % LIST)
        else:
            raise Refused("nothing here says which files are the project's own: %s has no %s. Name the list of another "
                          "copy with --list" % (shown(path), LIST))
    things, own = open_folder(path, held.rows if held else ())
    if LIST in things and held and held.agrees is as_a_list and not things[LIST].word:
        if things[LIST].read() == written(held.commit, held.rows):
            del things[LIST]
        else:
            things[LIST].word = "another list"
    yield things, held, own


# --- the two numbers -------------------------------------------------------------------------------------

class Number:
    """The form at the head of this file, through two hash functions."""

    def __init__(self, title, count):
        self.both = hashlib.sha256(), hashlib.sha3_256()
        self.field(title)
        self.add(count.to_bytes(8, "big"))

    def add(self, data):
        for one in self.both:
            one.update(data)

    def field(self, data):
        self.add(len(data).to_bytes(8, "big"))
        self.add(data)

    def told(self):
        """As two people read it to each other, and in full."""
        full = [one.hexdigest() for one in self.both]
        digits = ["%030d" % (int(h, 16) % 10 ** 30) for h in full]
        rows = [" ".join(d[n:n + 5] for n in range(0, 30, 5)) for d in digits]
        return ["  read out   " + rows[0], "             " + rows[1],
                "  SHA-256    " + full[0], "  SHA3-256   " + full[1]]


def in_order(things):
    return sorted(things, key=os.fsencode)


def constitution(data):
    """({name: content} of what R has of MISSION.md, None), or (None, why there is no telling). The rows marked
    Engineering, and where each row is enforced, follow the code and are not in it. A line more, a row that can be read
    two ways, or a character that some programs show as the end of a line and others do not, could say something that R
    does not have."""
    if CONTROL.search(data):
        return None, "%s holds a control character, such as a carriage return" % MISSION
    first = FIRST_ROW.search(data)
    rows = data[first.start():].split(b"\n", 10) if first else []
    entries = {MISSION: data[:first.start()] if first else b""}
    for n in range(1, 11):
        if len(rows) < n or not rows[n - 1].startswith(b"| C%d |" % n):
            return None, "%s has no row C%d where its table of ten should have it" % (MISSION, n)
        row = TABLE_ROW.fullmatch(rows[n - 1])
        if not row:
            return None, ("%s: row C%d of its table of ten does not read as a number, a constraint, Constitutional or "
                          "Engineering, and a place" % (MISSION, n))
        if row.group(2) == b"Constitutional":
            entries["%s C%d" % (MISSION, n)] = row.group(1)
    if rows[10:] not in ([], [b""]):
        return None, "%s has something below the table of ten, which R would not cover" % MISSION
    return entries, None


def frozen_files(data):
    """({name: SHA-256}, None) from the list that lies among the frozen formats, or (None, why)."""
    said, (*lines, rest) = {}, data.split(b"\n", MAX_FILES)
    for number, line in enumerate(lines + [None] * bool(rest), 1):
        row = FROZEN_ROW.fullmatch(line or b"")
        if not row:
            return None, "%s, line %d: not a line of such a list" % (FROZEN_LIST, number)
        said[FROZEN + row.group(2).decode()] = row.group(1).decode()
    return said, None


def root(things):
    """(R, None), or (None, why there is none)."""
    frozen = [name for name in in_order(things) if name.startswith(FROZEN)]
    for name in (MISSION, FROZEN_LIST):
        if name not in things:
            return None, "there is no %s" % name
    for name in [MISSION] + frozen:
        if things[name].word:
            return None, "%s is %s" % (shown(name), things[name].word)
    entries, why = constitution(things[MISSION].read())
    if why:
        return None, why
    said, why = frozen_files(things[FROZEN_LIST].read())
    if why:
        return None, why
    for name in in_order(said):
        if name not in things:
            return None, "there is no %s" % shown(name)
    r = Number(ROOT_TITLE, len(entries) + len(frozen))
    for name in in_order(entries):
        r.field(name.encode())
        r.field(entries[name])
    for name in frozen:
        data = things[name].read()
        if name != FROZEN_LIST and name not in said:
            return None, "%s is not one of the files that SHA256SUMS lists" % shown(name)
        if name != FROZEN_LIST and hashlib.sha256(data).hexdigest() != said[name]:
            return None, "%s is not the file that SHA256SUMS lists" % shown(name)
        r.field(os.fsencode(name))
        r.field(data)
    return r, None


def look(things, held):
    """(what is not as it should be, the whole, {name: (mode, marks)} of the files that are on the list)."""
    named, rows, whole = [], {}, Number(WHOLE_TITLE, len(things))
    for name in in_order(things):
        thing, (mode, said) = things[name], held.rows.get(name, (None, None))
        whole.field(os.fsencode(name))
        if mode is None or thing.word:
            named.append((name, "extra  " if mode is None else "differs", thing.word))
            whole.field((thing.word or "extra").encode())
            whole.field(b"")
            continue
        data = thing.read()
        rows[name] = thing.mode, marks(data)
        whole.field(thing.mode.encode())
        whole.field(data)
        if not held.agrees(said, data):
            named.append((name, "differs", None))
        elif PRIVATE_KEY.search(data):
            raise Refused("%s: a line in it begins a private key, and a copy never holds one" % shown(name))
        elif thing.mode != mode:
            named.append((name, "differs", "it may be run" if thing.mode == RUNS else "it may not be run"))
    named += [(name, "missing", None) for name in held.rows if name not in things]
    return sorted(named, key=lambda n: os.fsencode(n[0])), whole, rows


# --- the three commands ----------------------------------------------------------------------------------

def say_root(r, why):
    if why:
        return ["R, the root number: none, %s" % why]
    return ["R, the root number: the articles of the constitution, its rows marked Constitutional, and version 1 of "
            "the formats"] + r.told()


def say_numbers(things, r, why, whole):
    found = None
    if VERSION in things and not things[VERSION].word:
        found = re.search(rb'^__version__(?:: str)? = "([0-9A-Za-z.+-]{1,40})"$', things[VERSION].read(), re.M)
    files = sum(1 for thing in things.values() if not thing.word)
    return (["Polaris %s" % found.group(1).decode() if found else "Polaris, no version found", ""] + say_root(r, why)
            + ["", "The number of the whole: %d files" % files] + whole.told() + [""])


def say_named(named, why):
    lines = ["  %s  %s%s" % (what, shown(name), " (%s)" % word if word else "") for name, what, word in named]
    return lines + (["  no root  %s" % why] if why else [])


def lies_in(path, folder):
    """Is PATH the folder or anywhere in it? By what the disk says and not by the spelling: some disks take A for a."""
    while not os.path.samefile(path, folder):
        above = os.path.dirname(path)
        if above == path:
            return False
        path = above
    return True


def make(args, out):
    if lies_in(os.path.realpath(os.path.dirname(os.path.abspath(args.file))), HOME):
        raise Refused("%s: inside the folder it would be made of" % shown(args.file))
    with load(HOME, args.list) as (things, held, own):
        named, whole, rows = look(things, held)
        extra = [n for n in named if n[0] not in held.rows]
        wrong = [n for n in named if n[0] in held.rows]
        why = root({name: things[name] for name in rows})[1]
        beyond = "not in that commit" if held.agrees is as_git else "not on that list"
        others = ["  " + shown(name) for name, _, _ in extra]
        if wrong or why:
            print("\n".join(["changed: %d named, held to %s" % (len(wrong) + bool(why), held.source)]
                            + say_named(wrong, why) + [beyond + ":"] * bool(others) + others
                            + [OF_THAT_LIST] * bool(args.list) + ["nothing was written"]), file=out)
            return EXIT_NAMED
        if held.agrees is as_git:
            look_at = of_ones_own(HOME, held)
        elif args.list:
            look_at = [] if extra else ["nothing here is beyond that list"
                                        + (", outside the places not looked into" if own else "")]
            look_at.append("%s %s." % (OF_THAT_LIST, LOOK))
        else:
            look_at = ["Every file on that list went in. Whether each of them is the project's, the list does not say. "
                       + WITH_A_LIST]
        listing = written(held.commit, rows)
        files = [(LIST, PLAIN, lambda: listing)] + [(name, rows[name][0], things[name].read) for name in sorted(rows)]
        try:
            # Its maker's alone: somebody has to look through it before it is passed on.
            f = os.fdopen(os.open(args.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")
        except FileExistsError:
            raise Refused("%s: is there already, and nothing is written over" % shown(args.file))
        try:
            with f:
                for name, mode, read in files:
                    data = read()
                    f.write(header(name, mode, len(data)) + data + bytes(-len(data) % 512))
                f.write(bytes(1024))
            with load(args.file) as (copy, brought, _):
                named, whole, _ = look(copy, brought)
                if named:
                    raise Refused("%s: changed while it was copied" % shown(named[0][0]))
                lines = say_numbers(copy, *root(copy), whole)
        except BaseException:
            os.unlink(args.file)
            raise
    lines += ["written: %s, %d bytes" % (shown(args.file), os.path.getsize(args.file)), "made from: %s" % held.source]
    if own:
        lines += ["not looked into: %s" % ", ".join(own)]
    if extra:
        lines += [beyond + ", so left out:"] + others
    lines += look_at
    lines += ["On the other machine: polaris-origin.py check, and compare the numbers with these."]
    print("\n".join(lines), file=out)
    return EXIT_UNCHANGED


def check(args, out):
    with load(args.copy, args.list) as (things, held, own):
        named, whole, rows = look(things, held)
        r, why = root(things)
        lines = say_numbers(things, r, why, whole)
        if own:
            lines += ["not looked into: %s" % ", ".join(own)] + [OF_GIT] * (".git" in own)
        if named or why:
            lines += ["changed: %d named" % (len(named) + bool(why))] + say_named(named, why)
        else:
            lines += ["unchanged: %d files" % len(rows)]
    lines += ["What this rests on: %s. The copy was compared with that, not with the project. A file cannot vouch for "
              "itself, so compare R, and between copies of the same commit the number of the whole, with what somebody "
              "else reads out from a copy of their own." % held.source]
    lines += [BEFORE_UNPACKING] * (not os.path.isdir(args.copy))
    print("\n".join(lines), file=out)
    return EXIT_NAMED if named or why else EXIT_UNCHANGED


def show(args, out):
    with load(args.copy, listed=False) as (things, _, _):
        r, why = root(things)
    print("\n".join(say_root(r, why) + ["", WHERE_TO_GO_ON]), file=out)
    return EXIT_NAMED if why else EXIT_UNCHANGED


def main(argv=None, out=None, err=None):
    p = argparse.ArgumentParser(prog="polaris-origin.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = p.add_subparsers(dest="command", required=True, metavar="make | check | show")
    listed = argparse.ArgumentParser(add_help=False)
    listed.add_argument("--list", metavar="LIST", help="the list of another copy: that file, or the ORIGIN.txt in it")
    m = commands.add_parser("make", parents=[listed], help="write the source of this folder into one file")
    m.add_argument("file", metavar="FILE", help="the file to write; it must not be there yet")
    m.set_defaults(run=make)
    c = commands.add_parser("check", parents=[listed], help="is a copy unchanged? names every file that is not")
    c.set_defaults(run=check)
    s = commands.add_parser("show", help="print R, the root number, and where to go on")
    s.set_defaults(run=show)
    for q in (c, s):
        q.add_argument("copy", metavar="COPY", nargs="?", default=HOME,
                       help="a file or a folder; without it, the folder this program lies in")
    args = p.parse_args(argv)
    try:
        return args.run(args, out or sys.stdout)
    except Refused as e:
        print("refused: %s" % e, file=err or sys.stderr)
    except OSError as e:
        name = shown(os.fsdecode(e.filename)) if isinstance(e.filename, (str, bytes)) else "a file"
        print("refused: %s: %s" % (name, e.strerror), file=err or sys.stderr)
    except Exception as e:
        # Python would end with 1, which here means that something is named.
        print("refused: an error in this program, %s: %s" % (type(e).__name__, plain(str(e))), file=err or sys.stderr)
    return EXIT_NO_ANSWER


if __name__ == "__main__":
    sys.exit(main())
