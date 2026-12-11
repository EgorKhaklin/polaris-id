# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""What each container of a wallet walk is given, read from the walks' own text.

The walks run third-party code in containers (a wallet, a build step) and then the host runs what
is left in its work directory: the verifier's virtualenv, and the files it reads as its verdict.
A container that can write that directory can replace what the host runs next, and one that can
read it holds the verifier's private keys. So:

  Rule 1  No container mounts the work directory ($WORK, read-write or read-only).
  Rule 2  A container that runs a wallet gets named files or directories only, each :ro (but one
          dedicated, named output directory where the wallet must write), a read-only root, a
          tmpfs /tmp, no capabilities, no new privileges, user 1000:1000, and any published port
          bound to 127.0.0.1.
  Rule 3  A build container in the nine walks drops privilege escalation (no-new-privileges) and
          mounts its source and a dedicated output directory, never $WORK.
  Rule 4  No container is given the verifier's PKI directories or key files.

How containers are found. Every *.sh and *.py file under lab/interop is read; backslash
continuations are joined and each `docker run`, `docker container run` and `docker create` is
tokenised, whether docker is spelled out or called through a variable ($DOCKER, "${DOCKER[@]}").
Arguments held in a shell array (ADD_HOST=(...), GO_ENV=(...)) are resolved from the array's
assignments in the same file; an array that cannot be resolved is a finding. Compose files (any
YAML with a top-level `services:`) are read the same way, per service. A start the parser cannot
read is reported by name: nothing is skipped silently. The number of starts found is pinned
(EXPECTED_STARTS); an empty search or a changed count fails.

Which containers run a wallet is an explicit table (WALLET_RUNS): the file, and a marker that
must occur in exactly one start of that file. A marker that matches nothing, or two starts, fails.
Those entries get Rule 2 and Rule 4; every start gets Rule 1. Starts in files outside the ten walks
that still break Rule 1 are listed exactly in NOT_YET_HARDENED, with the comment "not yet
hardened; tracked separately"; each entry must match a start the test found, and that start must
still break the rule, so the list cannot go stale.

No Docker, network or database.
"""
import pathlib
import posixpath
import re
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
THIS = pathlib.Path(__file__).name

# The ten walks (oid4vcgo is the pattern, the other nine follow it).
THE_NINE = ("axle", "eudi-issuer", "eudi-kt", "irmago", "multipaz", "procivis", "protocolsoup",
            "spruceid", "vck")
THE_TEN = THE_NINE + ("oid4vcgo",)

# One row per container that runs a wallet: (walk, marker found in exactly one start of that
# walk's files, container paths the wallet may write: its one dedicated output directory).
WALLET_RUNS = (
    ("axle", '-d --name "$HARNESS"', ("/in/jobs",)),
    ("eudi-issuer", "keytool -importcert -keystore /tmp/cacerts", ("/out",)),
    ("eudi-kt", "/w/bin/polaris-eudi-kt-wallet", ()),
    ("irmago", None, ()),  # irmago's wallet runs on the host; its only container is a build
    ("multipaz", "-e JAVA_OPTS=-Djdk.httpclient", ()),
    ("procivis", '-d --name "$CONTAINER"', ("/data",)),
    ("protocolsoup", '-d --name "$NAME-$1"', ()),
    ("spruceid", '-d --name "$WALLET"', ()),
    ("vck", "polaris-vck-wallet issue", ("/out",)),
    ("vck", "polaris-vck-wallet present", ()),
    ("oid4vcgo", '-d --name polaris-oid4vcgo-wallet', ()),
)

# Starts found elsewhere that still mount the work directory. Each entry is (file, marker); it must
# match one start the test found, and that start must still break Rule 1.
# not yet hardened; tracked separately
NOT_YET_HARDENED = (
    ("mdoc/capture.sh", "keytool -exportcert"),   # mounts $WORK as /out
    ("erica/run.sh", '--add-host "$VHOST:$NET.10"'),   # extra arguments pass through "$@", unread
)

# Starts and compose services the test reads in lab/interop (shell, Python and compose together).
EXPECTED_STARTS = 55  # 51 shell starts (four of them inside $(...) in altid and mdoc) and 4 compose services, measured

VERIFIER_KEY_FILES = ("client-key", "tls-key", "anchor-key")
VERIFIER_PKI_DIRS = ("pki", "other-pki")
# What a build container may keep once everything is dropped: root writing the directories the
# host user owns (the build's output, the source copy) needs it on Linux.
BUILD_CAPS = {"DAC_OVERRIDE"}
VENV_DIRS = ("venv", ".venv")
RESULT_SUFFIXES = (".result.json", "result.json")
WORK_NAMES = ("$WORK", "${WORK}", "$PWD", "${PWD}", ".", "$(pwd)", "`pwd`")


class Unparsed(Exception):
    pass


# ---------------------------------------------------------------- shell tokenising

def skip_single(s, i):
    j = s.find("'", i)
    if j < 0:
        raise Unparsed("unterminated '")
    return j + 1


def skip_double(s, i):
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1
        elif s.startswith("$(", i):
            i = skip_paren(s, i + 2)
        elif s.startswith("${", i):
            i = skip_brace(s, i + 2)
        elif c == "`":
            i = s.find("`", i + 1) + 1 or n + 1
        else:
            i += 1
    raise Unparsed('unterminated "')


def skip_paren(s, i):
    depth, n = 1, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == "'":
            i = skip_single(s, i + 1)
        elif c == '"':
            i = skip_double(s, i + 1)
        elif c == "(":
            depth += 1
            i += 1
        elif c == ")":
            depth -= 1
            i += 1
            if depth == 0:
                return i
        else:
            i += 1
    raise Unparsed("unterminated $(")


def skip_brace(s, i):
    depth, n = 1, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
        elif c == "'":
            i = skip_single(s, i + 1)
        elif c == '"':
            i = skip_double(s, i + 1)
        elif c == "{":
            depth += 1
            i += 1
        elif c == "}":
            depth -= 1
            i += 1
            if depth == 0:
                return i
        else:
            i += 1
    raise Unparsed("unterminated ${")


STOPS = " \t\n|&;<>)"


def scan_word(s, i, extra=""):
    n, j = len(s), i
    while j < n:
        c = s[j]
        if c in STOPS or c in extra:
            break
        if c == "\\":
            j += 2
        elif c == "'":
            j = skip_single(s, j + 1)
        elif c == '"':
            j = skip_double(s, j + 1)
        elif s.startswith("$(", j):
            j = skip_paren(s, j + 2)
        elif s.startswith("${", j):
            j = skip_brace(s, j + 2)
        elif c == "`":
            k = s.find("`", j + 1)
            if k < 0:
                raise Unparsed("unterminated `")
            j = k + 1
        else:
            j += 1
    return s[i:j], j


def words_from(s, i, multiline=False, extra=""):
    """The words of one command starting at s[i]; it ends at a newline or an operator."""
    out, n = [], len(s)
    while i < n:
        c = s[i]
        if c in " \t" or (multiline and c == "\n"):
            i += 1
            continue
        if c == "#" and not multiline:
            break
        if c in "\n|&;<>)" or c in extra:
            break
        raw, i2 = scan_word(s, i, extra)
        if i2 == i:
            raise Unparsed("no progress at %r" % s[i:i + 20])
        out.append(raw)
        i = i2
    return out, i


def bare(word):
    """A word without its quotes: enough to compare paths and flags."""
    return re.sub(r"""["'\\]""", "", word)


def join_continuations(text):
    """The text with backslash-continued lines joined, and the file's line number of each joined line."""
    out, linemap, buf, start = [], [], "", None
    for no, line in enumerate(text.split("\n"), 1):
        if start is None:
            start = no
        if line.endswith("\\"):
            buf += line[:-1]
            continue
        out.append(buf + line)
        linemap.append(start)
        buf, start = "", None
    if buf:
        out.append(buf)
        linemap.append(start)
    return "\n".join(out), linemap


def strip_comments(text):
    """Whole-line comments and trailing ` # ...` comments (where the quotes before it balance)."""
    out = []
    for line in text.split("\n"):
        if line.lstrip().startswith("#"):
            out.append("")
            continue
        for m in re.finditer(r"\s#", line):
            prefix = line[:m.start()]
            if prefix.count('"') % 2 == 0 and prefix.count("'") % 2 == 0:
                line = prefix
                break
        out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------- docker run flags

VALUE_FLAGS = {
    "-v", "--volume", "--mount", "-e", "--env", "--env-file", "-p", "--publish", "--name",
    "--network", "--net", "-w", "--workdir", "-u", "--user", "--tmpfs", "--security-opt",
    "--cap-drop", "--cap-add", "--add-host", "--sysctl", "--entrypoint", "--platform", "-l",
    "--label", "--device", "-m", "--memory", "--cpus", "--pids-limit", "--shm-size", "--ulimit",
    "-h", "--hostname", "--log-driver", "--restart", "--pull", "--group-add", "--dns", "--ipc",
    "--pid", "--stop-timeout", "--volumes-from", "--cidfile", "--userns", "--cgroupns", "--ip",
    "--ip6", "--network-alias", "--dns-search", "--mac-address", "--expose", "--link",
    "--cgroup-parent", "--stop-signal", "--gpus", "--tmpfs-size",
}
BOOL_FLAGS = {"-d", "--detach", "--rm", "--read-only", "-i", "-t", "-it", "-ti", "--interactive",
              "--tty", "--init", "--privileged", "--no-healthcheck", "-q", "--quiet", "-T", "--no-deps",
              "--service-ports", "--build", "--use-aliases", "--remove-orphans", "--quiet-pull"}
COMPOSE_VALUE_FLAGS = {"-p", "--project-name", "-f", "--file", "--profile", "--env-file",
                       "--project-directory", "--ansi", "--parallel", "--progress"}
NOT_STARTS = {"info", "ps", "logs", "rm", "rmi", "pull", "volume", "image", "inspect", "cp", "stop",
              "kill", "version", "login", "logout", "buildx", "build", "network", "manifest", "tag",
              "push", "save", "load", "start", "stats", "wait", "port", "top", "events", "exec",
              "images", "container", "system", "context", "restart", "rename", "diff",
              "commit", "export", "import", "history", "search", "update", "pause", "unpause"}
# `docker` after a slash is read too (/usr/local/bin/docker, "$HERE"/docker): the lookbehind refuses
# only a word character, a dot, a dollar sign or a hyphen, so a path needs no group of its own.
DOCKER_RE = re.compile(r'(?<![\w.$-])(?:docker|"?\$\{?\w*DOCKER\w*(?:\[@\])?\}?"?)(?=[ \t])')
# A command that starts with a variable followed by run or create: docker through a name this test
# does not know, or an array that holds it.
VAR_RE = re.compile(r'(?:^|[;&|({`]|\$\()[ \t]*(?:(?:if|then|do|else|elif|while|until|!)[ \t]+)*'
                    r'("?)\$\{?(\w+)(?:\[@\])?\}?\1[ \t]+(run|create)\b', re.M)


class Start:
    """One container start: where, what was found, and what could not be read."""

    def __init__(self, path, line, kind, text):
        self.path, self.line, self.kind, self.text = path, line, kind, text
        self.problems = []
        self.volumes = []      # (source, destination, mode)
        self.published = []
        self.tmpfs = []
        self.cap_drop = []
        self.cap_add = []
        self.security_opt = []
        self.flags = set()
        self.user = None
        self.network = None
        self.denied = []       # flags no container of a walk may carry
        self.name = None
        self.image = None
        self.command = []

    @property
    def label(self):
        return "%s:%d" % (self.path, self.line)

    @property
    def walk(self):
        return self.path.split("/")[0]


def array_assignments(text):
    """name -> list of words, from NAME=(...) and NAME+=(...) anywhere in the file."""
    arrays = {}
    for m in re.finditer(r"(?<![\w$])(\w+)(\+?)=\(", text):
        try:
            words, _ = words_from(text, m.end(), multiline=True)
        except Unparsed:
            arrays.setdefault(m.group(1), None)
            continue
        if arrays.get(m.group(1), []) is None:
            continue
        arrays.setdefault(m.group(1), []).extend(words)
    return arrays


def expand(words, arrays, problems, seen=()):
    out = []
    for w in words:
        m = re.match(r'^"?\$\{(\w+)\[[@*]\]', w)
        if not m:
            out.append(w)
            continue
        name = m.group(1)
        if name in seen or arrays.get(name) is None:
            problems.append("array %s cannot be resolved from this file" % name)
            continue
        out.extend(expand(arrays[name], arrays, problems, seen + (name,)))
    return out


def split_colon(v):
    """v split on the colons that are not inside ${...}, $(...) or backticks."""
    parts, depth, cur, i = [], 0, "", 0
    while i < len(v):
        c = v[i]
        if c == "$" and v[i + 1:i + 2] in ("{", "("):
            depth += 1
            cur += v[i:i + 2]
            i += 2
            continue
        if c == "`":
            depth = depth - 1 if depth and v[:i].count("`") % 2 == 1 else depth + 1
        elif c in "})" and depth:
            depth -= 1
        if c == ":" and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    parts.append(cur)
    return parts


def parse_mount_flag(flag, value):
    v = bare(value)
    if flag == "--mount":
        kv = dict(p.partition("=")[::2] for p in v.split(","))
        src = kv.get("source") or kv.get("src") or ""
        dst = kv.get("destination") or kv.get("dst") or kv.get("target") or ""
        ro = "ro" if ("readonly" in kv or "ro" in kv) and kv.get("readonly", "true") != "false" else ""
        return (src, dst, ro)
    parts = split_colon(v)
    return (parts[0], parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "")


def read_start(path, line, kind, words, arrays, text):
    st = Start(path, line, kind, text)
    words = expand(words, arrays, st.problems)
    i = 0
    while i < len(words):
        w = bare(words[i])
        if w in ("$@", "$*"):
            st.problems.append("arguments passed through %s are not read" % w)
            i += 1
            continue
        if not w.startswith("-"):
            st.image = words[i]
            st.command = words[i + 1:]
            break
        flag, eq, val = w.partition("=")
        if flag in VALUE_FLAGS:
            if eq:
                value = val
            else:
                i += 1
                if i >= len(words):
                    st.problems.append("flag %s has no value" % flag)
                    break
                value = words[i]
            v = bare(value)
            if flag in ("-v", "--volume", "--mount"):
                st.volumes.append(parse_mount_flag(flag, value))
            elif flag in ("-p", "--publish"):
                st.published.append(v)
            elif flag == "--tmpfs":
                st.tmpfs.append(v)
            elif flag == "--cap-drop":
                st.cap_drop.append(v)
            elif flag == "--cap-add":
                st.cap_add.append(v)
            elif flag == "--security-opt":
                st.security_opt.append(v)
                if UNCONFINED.match(v):
                    st.denied.append("--security-opt %s is not allowed" % v)
            elif flag in ("-u", "--user"):
                st.user = v
            elif flag in ("--network", "--net"):
                st.network = v
                if v == "host":
                    st.denied.append("--network host is not allowed")
            elif flag == "--volumes-from":
                st.denied.append("--volumes-from is not allowed")
            elif flag == "--device":
                st.denied.append("--device is not allowed")
            elif flag in ("--pid", "--ipc", "--userns", "--uts", "--cgroupns") and v == "host":
                st.denied.append("%s host is not allowed" % flag)
            elif flag == "--name":
                st.name = v
        elif flag in BOOL_FLAGS:
            st.flags.add(flag)
        else:
            st.problems.append("unknown docker flag %s" % w)
        i += 1
    else:
        st.problems.append("no image found")
    if st.image is None and not st.problems:
        st.problems.append("no image found")
    return st


def quote_context(prefix):
    """The quotes and substitutions still open at the end of prefix, outermost first."""
    stack, i, n = [], 0, len(prefix)
    while i < n:
        c = prefix[i]
        top = stack[-1][0] if stack else None
        if top == "sq":
            if c == "'":
                stack.pop()
        elif c == "\\":
            i += 1
        elif c == "'" and top != "dq":
            stack.append(("sq", i))
        elif c == '"':
            if top == "dq":
                stack.pop()
            else:
                stack.append(("dq", i))
        elif c == "$" and prefix.startswith("$(", i):
            stack.append(("paren", i))
            i += 1
        elif c == "$" and prefix.startswith("${", i):
            stack.append(("brace", i))
            i += 1
        elif c == "`":
            if top == "btick":
                stack.pop()
            else:
                stack.append(("btick", i))
        elif c == "(" and top != "dq":
            stack.append(("paren", i))
        elif c == ")" and top == "paren":
            stack.pop()
        elif c == "}" and top == "brace":
            stack.pop()
        i += 1
    return stack


UNCONFINED = re.compile(r"^(?:(?:seccomp|apparmor|systempaths)[=:]unconfined|label[=:]disable)$")
PIPED_INTO_SHELL = re.compile(r"\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:\S*/)?(?:sh|bash|zsh|dash)\b")
PRINTS = re.compile(r"(?:^|[;&|({\s])(?:echo|printf)(?:\s+-\w+)*\s*$")


def is_docker_path(word):
    return bare(word).rsplit("/", 1)[-1] == "docker"


def one_start(path, line, words, arrays, text):
    """The Start a docker command's words make, or None when they do not start a container."""
    verb_at = 0
    while verb_at < len(words) and bare(words[verb_at]).startswith("-"):
        verb_at += 2 if bare(words[verb_at]) in ("-H", "--host", "--context", "-c", "--config") else 1
    if verb_at >= len(words):
        return None
    verb = bare(words[verb_at])
    if not re.match(r"^[A-Za-z$]", verb):
        return None  # `docker` named in a test or an expression (docker ] , docker = ...), not a command
    if verb == "compose":
        i = verb_at + 1
        while i < len(words) and bare(words[i]).startswith("-"):
            i += 2 if bare(words[i]).partition("=")[0] in COMPOSE_VALUE_FLAGS and "=" not in words[i] else 1
        if i < len(words) and bare(words[i]) in ("run", "create"):
            st = read_start(path, line, bare(words[i]), words[i + 1:], arrays, text)
            st.text = " ".join(words)
            return st
        return None
    if verb == "container" and verb_at + 1 < len(words):
        verb = bare(words[verb_at + 1])
        verb_at += 1
    if verb in ("run", "create"):
        st = read_start(path, line, verb, words[verb_at + 1:], arrays, text)
        st.text = " ".join(words)
        return st
    if verb.startswith("$"):
        st = Start(path, line, "?", " ".join(words))
        st.problems.append("docker verb %s is a variable" % verb)
        return st
    if verb in NOT_STARTS:
        return None
    st = Start(path, line, "?", " ".join(words))
    st.problems.append("docker verb %r is not one this test knows" % verb)
    return st


def shell_starts(path, text):
    """Every docker start in a shell file, as Start objects (problems filled in)."""
    text, linemap = join_continuations(text)
    text = strip_comments(text)
    arrays = array_assignments(text)
    candidates = []  # (position of the first word read, line start, words that come first, start of match)
    for m in DOCKER_RE.finditer(text):
        candidates.append((m.end(), m.start(), []))
    for m in VAR_RE.finditer(text):
        name = m.group(2)
        if "DOCKER" in name:
            continue  # DOCKER_RE reads these
        arr = arrays.get(name)
        if arr and is_docker_path(arr[0]):
            candidates.append((m.start(3), m.start(1), list(arr[1:])))
        else:
            candidates.append((-1, m.start(1), name))
    found = []
    for after, at, first in sorted(candidates, key=lambda c: c[1]):
        line_start = text.rfind("\n", 0, at) + 1
        line = linemap[text.count("\n", 0, at)]
        stack = quote_context(text[line_start:at])
        top = stack[-1][0] if stack else None
        if top in ("sq", "dq"):
            head = text[line_start:line_start + stack[0][1]]
            if PRINTS.search(head):
                if PIPED_INTO_SHELL.search(text[line_start:text.find("\n", at) if text.find("\n", at) >= 0 else len(text)]):
                    st = Start(path, line, "?", text[at:at + 80])
                    st.problems.append("docker text piped into a shell: the start is not read")
                    found.append(st)
                continue  # the argument of echo or printf: text, not a command
            st = Start(path, line, "?", text[at:at + 80])
            st.problems.append("a docker start inside a quoted string (not an echo or printf argument)")
            found.append(st)
            continue
        if after == -1:
            st = Start(path, line, "?", text[at:at + 80])
            st.problems.append("docker invoked through the variable $%s: the start is not read" % first)
            found.append(st)
            continue
        try:
            words, _ = words_from(text, after, extra="`" if top == "btick" else "")
        except Unparsed as e:
            st = Start(path, line, "?", text[at:at + 80])
            st.problems.append("cannot tokenise: %s" % e)
            found.append(st)
            continue
        st = one_start(path, line, first + words, arrays, text[at:at + 200])
        if st is not None:
            found.append(st)
    return found


PY_ARGV = re.compile(r"""["']docker["']\s*,\s*(?:["']container["']\s*,\s*)?["'](run|create)["']""")
PY_STR = re.compile(r"""["']docker\s+(?:container\s+)?(run|create)\b""")


def python_starts(path, text):
    found = []
    for m in list(PY_ARGV.finditer(text)) + list(PY_STR.finditer(text)):
        line = text.count("\n", 0, m.start()) + 1
        st = Start(path, line, m.group(1), text[m.start():m.start() + 120])
        st.problems.append("a Python start of a container: its arguments are not read here")
        found.append(st)
    return found


# ---------------------------------------------------------------- compose

class Service:
    def __init__(self, path, name, line):
        self.path, self.name, self.line = path, name, line
        self.problems = []
        self.volumes = []
        self.ports = []
        self.read_only = False
        self.cap_drop = []
        self.security_opt = []
        self.user = None
        self.network_mode = None
        self.denied = []
        self.cap_add = []
        self.devices = []
        self.volumes_from = []

    @property
    def label(self):
        return "%s:%d (service %s)" % (self.path, self.line, self.name)

    @property
    def walk(self):
        return self.path.split("/")[0]


def compose_services(path, text):
    """Services of a compose file. Reads the shapes these files use; anything else is a problem."""
    lines = text.split("\n")
    out, svc, key = [], None, None
    in_services = False
    for no, raw in enumerate(lines, 1):
        if "\t" in raw.split("#")[0]:
            raise Unparsed("%s:%d tab indentation" % (path, no))
        s = re.sub(r"\s+#.*$", "", raw) if not raw.lstrip().startswith("#") else ""
        if not s.strip():
            continue
        hit = YAML_REUSE.search(re.sub(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'", '""', s))
        if hit:
            raise Unparsed("line %d: a YAML anchor, alias or merge key (%s) is not read here: a service's "
                           "fields would not be seen through it" % (no, hit.group(0).strip()))
        indent = len(s) - len(s.lstrip())
        body = s.strip()
        if indent == 0:
            in_services = body == "services:"
            svc = key = None
            continue
        if not in_services:
            continue
        if indent == 2 and body.endswith(":"):
            svc = Service(path, body[:-1], no)
            out.append(svc)
            key = None
        elif svc is None:
            svc.problems.append("line %d is outside a service" % no) if svc else None
        elif indent == 4:
            k, _, v = body.partition(":")
            key = k
            v = v.strip()
            if k == "read_only":
                svc.read_only = v.lower() == "true"
            elif k == "user":
                svc.user = v.strip("\"'")
            elif k == "network_mode":
                svc.network_mode = v
                if v.strip("\"'") == "host":
                    svc.denied.append("network_mode host is not allowed")
            elif k == "privileged":
                if v.strip("\"'").lower() == "true":
                    svc.denied.append("privileged: true is not allowed")
            elif k in ("pid", "ipc", "userns_mode", "uts", "cgroup"):
                if v.strip("\"'") == "host":
                    svc.denied.append("%s host is not allowed" % k)
            elif k in COMPOSE_LISTS and v:
                if v.startswith("["):
                    items = [i.strip().strip("\"'") for i in v.strip("[]").split(",") if i.strip()]
                    for item in items:
                        add_item(svc, k, item)
                else:
                    svc.problems.append("%s: value %r not read" % (k, v))
        elif indent >= 6 and body.startswith("- ") and key in COMPOSE_LISTS:
            add_item(svc, key, body[2:].strip().strip("\"'"))
        elif indent >= 6 and key in ("volumes",):
            svc.problems.append("volume entry %r is not a short-form string" % body)
    return out


# An anchor (&name), an alias (*name) or a merge key (<<:) outside quotes.
YAML_REUSE = re.compile(r"(?<![\w$&*])[&*][\w-]+|(?:^|[\s{,\[])<<\s*:")
COMPOSE_LISTS = ("volumes", "ports", "cap_drop", "security_opt", "cap_add", "devices", "volumes_from")


def add_item(svc, key, item):
    if key == "volumes":
        parts = split_colon(item)
        svc.volumes.append((parts[0], parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else ""))
    elif key == "ports":
        svc.ports.append(item)
    elif key == "cap_drop":
        svc.cap_drop.append(item)
    elif key == "cap_add":
        svc.cap_add.append(item)
        svc.denied.append("cap_add %s is not allowed" % item)
    elif key == "devices":
        svc.devices.append(item)
        svc.denied.append("devices %s is not allowed" % item)
    elif key == "volumes_from":
        svc.volumes_from.append(item)
        svc.denied.append("volumes_from %s is not allowed" % item)
    else:
        svc.security_opt.append(item)
        if UNCONFINED.match(item):
            svc.denied.append("security_opt %s is not allowed" % item)


# ---------------------------------------------------------------- the rules

def work_aliases(text):
    """Names the file assigns to $WORK itself (NAME=$WORK, NAME="${WORK}")."""
    names = set()
    for m in re.finditer(r'(?m)^\s*(?:local\s+|export\s+)?(\w+)=["\']?\$\{?WORK\}?/?["\']?\s*(?:#.*)?$', text):
        names.add(m.group(1))
    return names


def is_work_source(source, aliases=()):
    s = posixpath.normpath(bare(source)) if bare(source) else ""
    if s in WORK_NAMES:
        return True
    m = re.match(r"^\$\{?(\w+)\}?$", s)
    return bool(m and m.group(1) in aliases)


def is_bind(source):
    return source[:1] in ("/", "$", ".", "~") or "/" in source


def rule1(volumes, aliases):
    return ["mounts the work directory (%s:%s)" % (s, d) for s, d, _ in volumes if is_work_source(s, aliases)]


def is_verifier_secret(source):
    """The verifier's PKI and keys, the venv the host runs next, and the result files it reads."""
    segs = [p for p in posixpath.normpath(bare(source)).split("/") if p]
    if any(re.sub(r"[${}]", "", p) in VERIFIER_PKI_DIRS + VENV_DIRS for p in segs):
        return True
    base = segs[-1] if segs else ""
    return any(k in base for k in VERIFIER_KEY_FILES) or base.endswith(RESULT_SUFFIXES)


def rule2(st, writable_dests):
    bad = []
    if "--read-only" not in st.flags:
        bad.append("no --read-only")
    if not any(t == "/tmp" or t.startswith("/tmp:") for t in st.tmpfs):
        bad.append("no --tmpfs /tmp")
    if "ALL" not in st.cap_drop:
        bad.append("no --cap-drop ALL")
    if "no-new-privileges" not in st.security_opt and "no-new-privileges:true" not in st.security_opt:
        bad.append("no --security-opt no-new-privileges")
    if st.user != "1000:1000":
        bad.append("no --user 1000:1000")
    if "--privileged" in st.flags or st.cap_add:
        bad.append("privileged or adds capabilities")
    if st.network in ("host",):
        bad.append("host network")
    for p in st.published:
        if not p.startswith("127.0.0.1:"):
            bad.append("published port %s not bound to 127.0.0.1" % p)
    for s, d, mode in st.volumes:
        if not is_bind(s):
            bad.append("named volume %s mounted into a wallet" % s)
        elif "ro" not in mode.split(",") and d not in writable_dests:
            bad.append("bind mount %s:%s is not :ro" % (s, d))
    for s, d, _ in st.volumes:
        if is_verifier_secret(s):
            bad.append("mounts the verifier's PKI, key, venv or result file (%s)" % s)
    return bad


# Where a bind mount may come from, in the walks' own variables: the run's directory and what is
# copied into it, the walk's own directory, and a subdirectory of the work directory.
SOURCE_HEADS = ("RUN", "IN", "OUT", "JOBS", "HERE", "KOUT")
WORK_BARRED = ("venv", ".venv", "pki", "other-pki")
# Extra sources by walk: a build's cache volumes held in a variable, and the source a caller names.
EXTRA_SOURCES = {
    "procivis": ("$CARGO_VOLUME", "$CARGO_VOLUME-git", "$TARGET_VOLUME"),
    "oid4vcgo": ("$MODCACHE", "$WALLET_SRC"),
}


def source_problem(source, is_build, extras=()):
    """Why a bind source is outside the allowlist, or None."""
    raw = bare(source)
    if "docker.sock" in raw:
        return "mounts the docker socket (%s)" % raw
    outside = "mount source %s is outside the allowed sources" % raw
    if "$(" in raw or "`" in raw:
        return outside + " (command substitution)"
    if raw.count("${") != raw.count("}") or re.search(r"\$\{[^}]*[^\w}][^}]*\}", raw):
        return outside + " (parameter expansion with an operator)"
    s = re.sub(r"\$\{(\w+)\}", r"$\1", raw)
    if is_build and re.match(r"^[A-Za-z0-9][\w.-]*$", s):
        return None  # a named volume
    norm = posixpath.normpath(s)
    for extra in extras:
        if is_build and (norm == extra or norm.startswith(extra + "/")):
            return None
    parts = norm.split("/")
    if parts[0] in ["$" + h for h in SOURCE_HEADS]:
        return None
    if parts[0] == "$WORK" and len(parts) > 1 and parts[1] not in WORK_BARRED:
        return None
    return outside


# The only forms in which a walk assigns the variables the allowlist trusts as heads.
MKTEMP = r'^\$\(mktemp -d "\$(?:%s)/[\w.-]+\.XXXXXX"\)$'
HEAD_FORMS = {
    "HERE": (r'^"\$\(cd "\$\(dirname "\$0"\)" && pwd\)"$',),
    "RUN": (MKTEMP % "WORK",),
    "OUT": (MKTEMP % "WORK|RUN", r'^"\$RUN/out"$'),
    "KOUT": (MKTEMP % "WORK|RUN",),
    "IN": (r'^"\$RUN/in"$',),
    "JOBS": (r'^"\$IN/jobs"$',),
}
HEAD_NAMES = "|".join(HEAD_FORMS)
SEP = r"(?:^|[;&|({)]|\b(?:then|do|else)\b)[ \t]*"   # where a command starts, a case arm's ")" included
ASSIGN_RE = re.compile(SEP + r"(?:(?:local|export|readonly|declare|typeset)(?:[ \t]+-\w+)*[ \t]+)*"
                       r"(%s)(\+?)=" % HEAD_NAMES, re.M)
OTHER_SET_RE = re.compile(r"\bfor[ \t]+(%s)[ \t]+in\b|\bprintf[ \t]+-v[ \t]+[\"']?(%s)[\"']?(?!\w)" % (HEAD_NAMES, HEAD_NAMES))
# declare, local, typeset or readonly: with -n among its flags, a name=value word whose value is a head
NAMEREF_RE = re.compile(SEP + r"(?:declare|local|typeset|readonly)\b([^\n;&|]*)", re.M)
# read, mapfile, readarray and getopts, after any prefix assignments (IFS= read ...), a head in any argument
READ_RE = re.compile(SEP + r"(?:\w+=\S*[ \t]+)*(?:read|mapfile|readarray|getopts)\b([^\n;&|<]*)", re.M)
# ${HEAD:=x} and ${HEAD=x} anywhere on a line
EXPANSION_RE = re.compile(r"\$\{(%s):?=" % HEAD_NAMES)
# eval with a head in its text
EVAL_RE = re.compile(SEP + r"eval\b([^\n;&|]*)", re.M)
# (( HEAD = ... )) and let HEAD=...
ARITH_RE = re.compile(r"\(\([^)\n]*?\b(%s)\b[ \t]*(?:[-+*/%%&|^]|<<|>>)?=(?!=)|"
                      r"\blet\b[^\n;&|]*?\b(%s)\b[ \t]*(?:[-+*/%%&|^]|<<|>>)?=" % (HEAD_NAMES, HEAD_NAMES))


def head_assignments(text):
    """(line, finding) for each assignment of a head that is not one of the forms in HEAD_FORMS."""
    text, linemap = join_continuations(text)
    text = strip_comments(text)
    out = []
    for m in ASSIGN_RE.finditer(text):
        name, plus = m.group(1), m.group(2)
        line = linemap[text.count("\n", 0, m.start(1))]
        try:
            rhs, _ = scan_word(text, m.end())
        except Unparsed:
            rhs = text[m.end():m.end() + 40]
        if plus or not any(re.match(f, rhs) for f in HEAD_FORMS[name]):
            out.append((line, "%s is assigned %s%s, not one of the forms the walks use" % (name, plus, rhs)))
    for m in OTHER_SET_RE.finditer(text):
        name = next(g for g in m.groups() if g)
        out.append((linemap[text.count("\n", 0, m.start())], "%s is assigned by a loop or a read, not one of the forms the walks use" % name))
    for m in READ_RE.finditer(text):
        for arg in m.group(1).split():
            if bare(arg) in HEAD_FORMS:
                out.append((linemap[text.count("\n", 0, m.start())],
                            "%s is assigned by a loop or a read, not one of the forms the walks use" % bare(arg)))
    for m in EXPANSION_RE.finditer(text):
        out.append((linemap[text.count("\n", 0, m.start())],
                    "%s is assigned by a ${%s:=...} expansion, not one of the forms the walks use" % (m.group(1), m.group(1))))
    for m in EVAL_RE.finditer(text):
        hit = re.search(r"\b(%s)\b" % HEAD_NAMES, m.group(1))
        if hit:
            out.append((linemap[text.count("\n", 0, m.start())],
                        "%s may be assigned by an eval that names it, not one of the forms the walks use" % hit.group(1)))
    for m in NAMEREF_RE.finditer(text):
        words = m.group(1).split()
        if not any(w.startswith("-") and not w.startswith("--") and "n" in w[1:] for w in words):
            continue
        for w in words:
            if not w.startswith("-") and "=" in bare(w) and bare(w).split("=", 1)[1] in HEAD_FORMS:
                out.append((linemap[text.count("\n", 0, m.start())],
                            "%s is assigned through a nameref, not one of the forms the walks use"
                            % bare(w).split("=", 1)[1]))
    for m in ARITH_RE.finditer(text):
        name = next(g for g in m.groups() if g)
        out.append((linemap[text.count("\n", 0, m.start())],
                    "%s is assigned by arithmetic or let, not one of the forms the walks use" % name))
    return out


def deny_rule(st):
    """Flags and mounts no container of a walk gets, wallet or build."""
    bad = list(st.denied)
    if "--privileged" in st.flags:
        bad.append("--privileged is not allowed")
    return bad


def build_rule(st):
    bad = []
    if not any(o.startswith("no-new-privileges") for o in st.security_opt):
        bad.append("no --security-opt no-new-privileges")
    if "ALL" not in st.cap_drop:
        bad.append("no --cap-drop ALL")
    extra = sorted(set(st.cap_add) - BUILD_CAPS)
    if extra:
        bad.append("adds capabilities beyond %s: %s" % (", ".join(sorted(BUILD_CAPS)), ", ".join(extra)))
    return bad


def check_compose_service(svc, aliases=()):
    bad = ["mounts the work directory (%s:%s)" % (s, d) for s, d, _ in svc.volumes if is_work_source(s, aliases)]
    return bad + list(svc.problems)


# ---------------------------------------------------------------- the whole tree

def census(root):
    starts, services, problems = [], [], []
    for p in sorted(root.rglob("*")):
        if p.is_dir() or p.name == THIS or "node_modules" in p.parts or ".git" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        if p.suffix in (".sh", ".bash"):
            starts.extend(shell_starts(rel, p.read_text(encoding="utf-8", errors="replace")))
        elif p.suffix == ".py":
            starts.extend(python_starts(rel, p.read_text(encoding="utf-8", errors="replace")))
        elif p.suffix in (".yml", ".yaml"):
            text = p.read_text(encoding="utf-8", errors="replace")
            if re.search(r"(?m)^services:\s*$", text):
                try:
                    services.extend(compose_services(rel, text))
                except Unparsed as e:
                    problems.append("%s: %s" % (rel, e))
    return starts, services, problems


def verdicts(root, wallet_runs, not_yet, nine=THE_NINE):
    """Every finding, as strings that begin with the file and line; an empty list is a pass."""
    starts, services, problems = census(root)
    out = list(problems)
    texts = {}

    def aliases_of(rel):
        if rel not in texts:
            texts[rel] = work_aliases((root / rel).read_text(encoding="utf-8", errors="replace"))
        return texts[rel]

    # What each start or service breaks, keyed by its label. Unreadable ones are named too.
    findings, things = {}, {}
    for st in starts:
        things[st.label] = st
        for pr in st.problems:
            findings.setdefault(st.label, []).append("cannot read this container start: %s" % pr)
        if not st.path.endswith(".py"):
            for b in rule1(st.volumes, aliases_of(st.path)):
                findings.setdefault(st.label, []).append(b)
    for sv in services:
        things[sv.label] = sv
        for pr in sv.problems:
            findings.setdefault(sv.label, []).append("cannot read this service: %s" % pr)
        for b in check_compose_service(sv, ()):
            if b not in findings.get(sv.label, []):
                findings.setdefault(sv.label, []).append(b)

    # A compose service gets the deny rules and, in the ten walks, the source allowlist; "./" is the
    # walk's own directory.
    for sv in services:
        for b in sv.denied:
            findings.setdefault(sv.label, []).append(b)
        if sv.walk in tuple(nine) + ("oid4vcgo",):
            for s_, d, _ in sv.volumes:
                why = source_problem("$HERE/" + s_[2:] if s_.startswith("./") else s_, True, ())
                if why:
                    findings.setdefault(sv.label, []).append(why)
    # Where the heads of the allowlist come from, in the ten walks' shell files.
    for rel in sorted(str(q.relative_to(root)) for q in root.rglob("*.sh")):
        if rel.split("/")[0] in tuple(nine) + ("oid4vcgo",):
            for line, why in head_assignments((root / rel).read_text(encoding="utf-8", errors="replace")):
                out.append("%s:%d: %s" % (rel, line, why))

    wallets = {}
    for walk, marker, writable in wallet_runs:
        if marker is None:
            continue
        hits = [st for st in starts if st.walk == walk and marker in st.text and not st.path.endswith(".py")]
        if len(hits) != 1:
            out.append("%s: wallet marker %r matches %d starts, not 1" % (walk, marker, len(hits)))
            continue
        wallets[id(hits[0])] = (hits[0], writable)

    # Rule 2 and 4 for each wallet start.
    for st, writable in wallets.values():
        for b in rule2(st, writable):
            findings.setdefault(st.label, []).append("wallet container: " + b)
    # What no container gets, in any file (a wallet or a build alike).
    for st in starts:
        if not st.path.endswith(".py"):
            for b in deny_rule(st):
                findings.setdefault(st.label, []).append(
                    ("wallet container: " if id(st) in wallets else "build container: ") + b)
    # Bind sources, in the ten walks' own files: an allowlist.
    for st in starts:
        if st.walk in tuple(nine) + ("oid4vcgo",) and not st.path.endswith(".py") and not st.problems:
            is_build = id(st) not in wallets
            for s_, d, _ in st.volumes:
                if is_bind(s_) or is_build:
                    why = source_problem(s_, is_build, EXTRA_SOURCES.get(st.walk, ()))
                    if why:
                        findings.setdefault(st.label, []).append(
                            ("build container: " if is_build else "wallet container: ") + why)
    # Rule 3 for builds in the nine.
    for st in starts:
        if st.walk in nine and id(st) not in wallets and not st.path.endswith(".py") and not st.problems:
            for b in build_rule(st):
                findings.setdefault(st.label, []).append("build container: " + b)
            for s_, d, _ in st.volumes:
                if is_verifier_secret(s_):
                    findings.setdefault(st.label, []).append(
                        "build container mounts the verifier's PKI, key, venv or result file (%s)" % s_)

    # The exact not-yet-hardened list: each entry names one start that still breaks a rule.
    exempt = set()
    for rel, marker in not_yet:
        found = [lbl for lbl, t in things.items()
                 if t.path == rel and marker in (t.text if isinstance(t, Start) else t.name)]
        if len(found) != 1:
            out.append("%s: not-yet-hardened entry %r matches %d starts (stale)" % (rel, marker, len(found)))
        elif not findings.get(found[0]):
            out.append("%s: not-yet-hardened entry %r no longer breaks a rule: remove it" % (rel, marker))
        else:
            exempt.add(found[0])
    for lbl in sorted(findings):
        if lbl in exempt:
            continue
        for f in findings[lbl]:
            out.append("%s: %s" % (lbl, f))
    return out


def count_starts(root):
    starts, services, _ = census(root)
    return len(starts) + len(services)


# ---------------------------------------------------------------- the tests

class TheTree(unittest.TestCase):
    def test_the_search_found_the_containers(self):
        n = count_starts(HERE)
        self.assertGreater(n, 0, "no docker start found in lab/interop: the search is broken")
        self.assertEqual(n, EXPECTED_STARTS, "the number of container starts and services found changed: "
                         "update EXPECTED_STARTS after reading what was added")

    def test_every_start_is_read_and_follows_the_rules(self):
        found = verdicts(HERE, WALLET_RUNS, NOT_YET_HARDENED)
        self.assertEqual(found, [], "\n" + "\n".join(found))

    def test_the_ten_walks_each_have_a_wallet_row(self):
        self.assertEqual(sorted({w for w, _, _ in WALLET_RUNS}), sorted(THE_TEN))

    def test_the_protocolsoup_wallet_cannot_see_the_verifiers_keys(self):
        # The wallet gets the verifier's listener certificate and nothing under pki/ or other-pki/
        # but the public files its own request names; no key file of the verifier, and no directory
        # that holds one, is among its mounts.
        starts, _, _ = census(HERE)
        (st,) = [s for s in starts if s.walk == "protocolsoup" and '-d --name "$NAME-$1"' in s.text]
        text = (HERE / st.path).read_text()
        for src, dst, mode in st.volumes:
            self.assertFalse(is_work_source(src, work_aliases(text)), src)
            self.assertFalse(is_verifier_secret(src), src)
            self.assertIn("ro", mode.split(","), "%s:%s" % (src, dst))
            self.assertNotIn("key", pathlib.PurePosixPath(bare(src)).name, src)
            m = re.match(r"^\$\{?RUN\}?/(\S+)$", bare(src))
            self.assertIsNotNone(m, "%s is not a file staged under the run's own directory" % src)
            staged = re.findall(r"(?m)^\s*(?:install|cp)\b[^\n]*?\s(\S+)\s+\"?\$RUN/%s\"?" % re.escape(m.group(1)),
                                text)
            self.assertTrue(staged, "no install or cp line stages %s" % src)
            for source_file in staged:
                self.assertNotIn("key", pathlib.PurePosixPath(bare(source_file)).name, source_file)
                self.assertFalse(is_verifier_secret(source_file) and not source_file.endswith(("tls.pem", "anchor.pem")),
                                 source_file)
        # What the wallets are started with: the certificates, never a key file or a PKI directory.
        calls = re.findall(r"(?m)^start_wallet [a-z] .*$", text)
        self.assertEqual(len(calls), 3)
        for call in calls:
            for arg in call.split()[3:]:
                self.assertNotIn("key", arg, call)
                self.assertTrue(arg.endswith(("/anchor.pem", "/tls.pem")), call)


# ---------------------------------------------------------------- the parser's own tests

def one(text, path="x/run.sh"):
    return shell_starts(path, text)


HARDENED = '''
docker run -d --name w ${ADD_HOST[@]+"${ADD_HOST[@]}"} -p "127.0.0.1:$WALLET_PORT:8443" \\
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 \\
  -v "$RUN/wallet:/w/wallet:ro" -v "$RUN/config.json:/w/config.json:ro" \\
  "$ALPINE_IMAGE" /w/wallet -config /w/config.json >/dev/null
'''
ARRAYS = "ADD_HOST=()\n[ x ] && ADD_HOST=(--add-host host.docker.internal:host-gateway)\n"


def verdicts_for(files, wallet_runs, not_yet=(), nine=("x",)):
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d)
        for name, body in files.items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body)
        return verdicts(root, wallet_runs, not_yet, nine), count_starts(root)


def wallet_text(**drops):
    t = HARDENED
    for old in drops.values():
        t = t.replace(old, "")
    return ARRAYS + t


WALLET_X = (("x", "--name w", ()),)


class ParserTests(unittest.TestCase):
    def sources(self, text):
        (st,) = one(text)
        self.assertEqual(st.problems, [])
        return [s for s, _, _ in st.volumes]

    def test_work_mounted_every_way_is_red(self):
        for body in ('docker run --rm -v "$WORK":/in img cmd', 'docker run --rm -v "$WORK:/in:ro" img cmd',
                     "docker run --rm -v ${WORK}:/x img cmd", 'docker run --rm -v "${WORK}":/x:ro img cmd',
                     "docker run --rm -v '$WORK':/x img cmd", 'docker run --rm --volume "$WORK:/x" img',
                     'docker run --rm --mount type=bind,src="$WORK",dst=/x img',
                     'docker run --rm --mount type=bind,source=$WORK,target=/x,readonly img',
                     'docker run --rm -v "$WORK/":/x img', 'docker run --rm -v "$PWD":/x img',
                     'docker run --rm -v .:/x img'):
            found, _ = verdicts_for({"x/run.sh": body + "\n"}, ())
            self.assertTrue(any("mounts the work directory" in f for f in found), (body, found))

    def test_a_continued_line_is_joined(self):
        found, n = verdicts_for({"x/run.sh": 'docker run --rm \\\n  -v "$WORK":/in \\\n  img cmd\n'}, ())
        self.assertEqual(n, 1)
        self.assertTrue(any("mounts the work directory" in f for f in found), found)

    def test_a_subdirectory_is_green(self):
        found, _ = verdicts_for({"x/run.sh": 'docker run --rm -v "$WORK/wallet":/w -w /w img gradle\n'}, ())
        self.assertEqual([f for f in found if "mounts the work" in f], [])

    def test_a_work_alias_is_red(self):
        found, _ = verdicts_for({"x/run.sh": 'D="$WORK"\ndocker run --rm -v "$D":/in img\n'}, ())
        self.assertTrue(any("mounts the work directory" in f for f in found), found)

    def test_other_spellings_of_docker_are_found(self):
        for text in ('docker container run --rm img', 'DOCKER=docker\n$DOCKER run --rm img',
                     '"${DOCKER[@]}" run --rm img', 'docker create --name c img',
                     'if ! docker run --rm img; then :; fi', 'x=$(docker run --rm img)'):
            (st,) = one(text)
            self.assertEqual(st.problems, [], text)
            self.assertEqual(st.image, "img", text)

    def test_an_array_is_resolved_or_named(self):
        (st,) = one('G=(-v "$WORK:/g" -e A=1)\ndocker run --rm "${G[@]}" img\n')
        self.assertEqual(st.problems, [])
        self.assertEqual([s for s, _, _ in st.volumes], ["$WORK"])
        (st,) = one('docker run --rm "${NOPE[@]}" img\n')
        self.assertTrue(any("NOPE" in p for p in st.problems))

    def test_an_unreadable_start_is_reported_by_name(self):
        for text, what in (('docker run --rm --frobnicate img', "frobnicate"),
                           ('docker run --rm -v "$WORK:/x img', "unterminated"),
                           ('docker blargh x', "blargh"), ('docker run --rm', "image")):
            found, _ = verdicts_for({"x/run.sh": text + "\n"}, ())
            self.assertTrue(any("cannot read this container start" in f and what in f and "x/run.sh:1" in f
                                for f in found), (text, found))

    def test_python_starts_are_reported(self):
        found, n = verdicts_for({"x/w.py": 'subprocess.run(["docker", "run", "--rm", "img"])\n'}, ())
        self.assertEqual(n, 1)
        self.assertTrue(any("Python start" in f for f in found), found)

    def test_a_compose_service_is_read_and_red_on_work(self):
        good = "services:\n  a:\n    image: i\n    volumes:\n      - ${WORK}/x:/x:ro\n"
        bad = "services:\n  a:\n    image: i\n    volumes:\n      - ${WORK}:/in:ro\n"
        self.assertEqual(verdicts_for({"x/compose.yaml": good}, ())[0], [])
        found, n = verdicts_for({"x/compose.yaml": bad}, ())
        self.assertEqual(n, 1)
        self.assertTrue(any("mounts the work directory" in f and "service a" in f for f in found), found)

    def test_the_empty_search_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(count_starts(pathlib.Path(d)), 0)

    def test_the_hardened_wallet_run_is_green(self):
        found, n = verdicts_for({"x/run.sh": wallet_text()}, WALLET_X)
        self.assertEqual((found, n), ([], 1))

    def test_a_wallet_run_missing_one_rule_is_red(self):
        drops = {
            "read-only": ("--read-only ", "no --read-only"),
            "tmpfs": ("--tmpfs /tmp ", "no --tmpfs /tmp"),
            "cap": ("--cap-drop ALL ", "no --cap-drop ALL"),
            "nnp": ("--security-opt no-new-privileges ", "no --security-opt no-new-privileges"),
            "user": ("--user 1000:1000 ", "no --user 1000:1000"),
            "port": ('127.0.0.1:$WALLET_PORT', "not bound to 127.0.0.1"),
        }
        for name, (old, expect) in drops.items():
            body = wallet_text().replace(old, "" if name != "port" else '$WALLET_PORT')
            found, _ = verdicts_for({"x/run.sh": body}, WALLET_X)
            self.assertTrue(any(expect in f for f in found), (name, found))
        body = wallet_text().replace("/w/wallet:ro", "/w/wallet")
        found, _ = verdicts_for({"x/run.sh": body}, WALLET_X)
        self.assertTrue(any("is not :ro" in f for f in found), found)
        body = wallet_text().replace('-v "$RUN/config.json:/w/config.json:ro"', '-v "$WORK/pki/anchor.pem:/a:ro"')
        found, _ = verdicts_for({"x/run.sh": body}, WALLET_X)
        self.assertTrue(any("PKI, key, venv or result file" in f for f in found), found)
        body = wallet_text().replace('-v "$RUN/config.json:/w/config.json:ro"', '-v "$WORK:/in:ro"')
        found, _ = verdicts_for({"x/run.sh": body}, WALLET_X)
        self.assertTrue(any("mounts the work directory" in f for f in found), found)
        found, _ = verdicts_for({"x/run.sh": wallet_text().replace("-v ", "-v ", 1).replace(
            ":/w/config.json:ro", ":/w/config.json")}, WALLET_X)
        self.assertTrue(any("is not :ro" in f for f in found), found)

    def test_a_declared_output_directory_may_be_writable(self):
        body = wallet_text().replace('-v "$RUN/config.json:/w/config.json:ro"', '-v "$RUN/out:/out"')
        self.assertTrue(verdicts_for({"x/run.sh": body}, WALLET_X)[0])
        found, _ = verdicts_for({"x/run.sh": body}, (("x", "--name w", ("/out",)),))
        self.assertEqual(found, [])

    def test_a_build_without_no_new_privileges_is_red(self):
        found, _ = verdicts_for({"x/run.sh": 'docker run --rm -v "$WORK/src":/src img go build\n'}, ())
        self.assertTrue(any("build container: no --security-opt no-new-privileges" in f for f in found), found)
        found, _ = verdicts_for({"x/run.sh": 'docker run --rm --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges -v "$WORK/src":/src img go build\n'}, ())
        self.assertEqual(found, [])

    def test_a_build_keeps_no_more_than_its_one_capability(self):
        good = 'docker run --rm --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges -v "$WORK/src":/src img go build\n'
        for body, expect in ((good.replace("--cap-drop ALL ", ""), "no --cap-drop ALL"),
                             (good.replace("--cap-add DAC_OVERRIDE", "--cap-add DAC_OVERRIDE --cap-add CHOWN"),
                              "adds capabilities beyond DAC_OVERRIDE: CHOWN"),
                             (good.replace("--cap-add DAC_OVERRIDE", "--cap-add SYS_ADMIN"),
                              "adds capabilities beyond DAC_OVERRIDE: SYS_ADMIN")):
            found, _ = verdicts_for({"x/run.sh": body}, ())
            self.assertTrue(any(expect in f for f in found), (body, found))

    def test_a_wallet_marker_that_matches_nothing_is_red(self):
        found, _ = verdicts_for({"x/run.sh": wallet_text()}, (("x", "no such marker", ()),))
        self.assertTrue(any("matches 0 starts" in f for f in found), found)

    def test_the_not_yet_hardened_list_cannot_go_stale(self):
        bad = 'docker run --rm -v "$WORK":/in other-img cmd\n'
        found, _ = verdicts_for({"y/run.sh": bad}, (), (("y/run.sh", "other-img"),), nine=())
        self.assertEqual(found, [])  # listed and still breaking: accepted
        fixed = 'docker run --rm -v "$WORK/in":/in other-img cmd\n'
        found, _ = verdicts_for({"y/run.sh": fixed}, (), (("y/run.sh", "other-img"),), nine=())
        self.assertTrue(any("no longer breaks a rule" in f for f in found), found)
        found, _ = verdicts_for({"y/run.sh": bad}, (), (("y/run.sh", "gone-img"),), nine=())
        self.assertTrue(any("stale" in f for f in found), found)
        self.assertTrue(any("mounts the work directory" in f for f in found), found)

    def test_a_pki_directory_or_key_mount_is_red(self):
        for src in ('"$WORK/pki"', '"$WORK/other-pki/tls-key.pem"', '"$RUN/client-key.pem"'):
            body = wallet_text().replace('"$RUN/config.json', src.rstrip('"') + ':/x:ro" -v "$RUN/config.json')
            found, _ = verdicts_for({"x/run.sh": body}, WALLET_X)
            self.assertTrue(any("PKI, key, venv or result file" in f for f in found), (src, found))

    def test_the_hardened_reference_form_parses(self):
        found = one(ARRAYS + HARDENED)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].problems, [])
        self.assertEqual(found[0].user, "1000:1000")


class ReviewItemTests(unittest.TestCase):
    """Starts the first parser did not read: quoted ones, a path to docker, compose run, a variable."""

    def work_found(self, body):
        found, n = verdicts_for({"x/run.sh": body + "\n"}, ())
        return any("mounts the work directory" in f for f in found), found, n

    def test_item1_a_start_inside_double_quotes_is_read(self):
        for body in ('X="$(docker run --rm -v "$WORK":/in img cmd)"',
                     'X="$(docker create --name c -v "$WORK":/in img)"',
                     'X="`docker run --rm -v "$WORK":/in img cmd`"',
                     'echo "$(docker run --rm -v "$WORK:/in" img cmd)"'):
            hit, found, n = self.work_found(body)
            self.assertEqual(n, 1, (body, found))
            self.assertTrue(hit, (body, found))

    def test_item1_a_start_inside_another_quote_fails_by_name(self):
        for body in ("bash -c 'docker run --rm -v \"$WORK\":/in img'",
                     'sh -c "docker run --rm -v $WORK:/in img"'):
            found, _ = verdicts_for({"x/run.sh": body + "\n"}, ())
            self.assertTrue(any("x/run.sh:1" in f and "quoted string" in f for f in found), (body, found))

    def test_item1_an_echo_or_printf_argument_is_not_a_start(self):
        for body in ('echo "to run it: docker run --rm -v $WORK:/in img"',
                     "printf 'RUN docker run --rm --name %s %s\\n' \"$n\" \"$i\" >&2",
                     'echo "docker run failed" >&2'):
            found, n = verdicts_for({"x/run.sh": body + "\n"}, ())
            self.assertEqual((found, n), ([], 0), body)

    def test_item2_a_path_to_docker_is_read(self):
        for body in ('/usr/local/bin/docker run --rm -v "$WORK":/in img', '"$HERE"/docker run --rm -v "$WORK":/in img'):
            hit, found, n = self.work_found(body)
            self.assertEqual(n, 1, (body, found))
            self.assertTrue(hit, (body, found))

    def test_item3_compose_run_is_read_under_rule_one(self):
        for body in ('docker compose -f c.yaml run --rm -v "$WORK":/in svc',
                     'COMPOSE=(docker compose -p p -f c.yaml)\n"${COMPOSE[@]}" run --rm -v "$WORK":/in svc',
                     'docker compose -p p run -T --no-deps -v "$WORK":/in svc cmd'):
            hit, found, n = self.work_found(body)
            self.assertEqual(n, 1, (body, found))
            self.assertTrue(hit, (body, found))
        found, n = verdicts_for({"x/run.sh": 'docker compose -f c.yaml up -d\n'}, ())
        self.assertEqual((found, n), ([], 0))

    def test_item4_the_venv_and_the_result_files_are_refused(self):
        for src in ('"$WORK/venv":/v:ro', '"$WORK/venv/bin/python":/p:ro', '"$WORK/verifier.result.json":/r:ro',
                    '"$WORK/.venv":/v:ro'):
            body = wallet_text().replace('-v "$RUN/config.json:/w/config.json:ro"', "-v " + src)
            found, _ = verdicts_for({"x/run.sh": body}, WALLET_X)
            self.assertTrue(any("PKI, key, venv or result file" in f for f in found), (src, found))
            found, _ = verdicts_for({"x/run.sh": "docker run --rm --security-opt no-new-privileges -v %s img\n" % src}, ())
            self.assertTrue(any("PKI, key, venv or result file" in f for f in found), (src, found))

    def test_item5_a_dotdot_path_back_to_work_is_work(self):
        for src in ('"$WORK/run/..":/in', '"$WORK/a/b/../..":/in:ro', '"${WORK}/./":/in'):
            hit, found, _ = self.work_found("docker run --rm -v %s img" % src)
            self.assertTrue(hit, (src, found))
        hit, found, _ = self.work_found('docker run --rm -v "$WORK/run/../wallet":/w img')
        self.assertFalse(hit, found)

    def test_item5_a_variable_before_run_fails_by_name(self):
        for body in ('D=docker\n$D run --rm -v "$WORK":/in img', 'D=docker\n"$D" create img',
                     'D=docker\nif ! $D run --rm img; then :; fi'):
            found, _ = verdicts_for({"x/run.sh": body + "\n"}, ())
            self.assertTrue(any("x/run.sh:2" in f and "variable" in f for f in found), (body, found))


BUILD_X = 'docker run --rm --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges %s -v "$WORK/src":/src img go build\n'


class AllowlistTests(unittest.TestCase):
    """Bind sources are an allowlist; a build and a wallet may not be given more of the host."""

    def wallet_with(self, extra_mount="", extra_flags=""):
        body = wallet_text().replace('-v "$RUN/config.json:/w/config.json:ro"',
                                     (extra_mount + " " if extra_mount else "") + '-v "$RUN/config.json:/w/config.json:ro"')
        return body.replace("--read-only ", "--read-only " + (extra_flags + " " if extra_flags else ""), 1)

    def test_must1_a_build_with_privileged_is_red(self):
        found, _ = verdicts_for({"x/run.sh": BUILD_X % "--privileged"}, ())
        self.assertTrue(any("build container" in f and "privileged" in f for f in found), found)
        found, _ = verdicts_for({"x/run.sh": BUILD_X % ""}, ())
        self.assertEqual(found, [])

    def test_should2_a_wallet_mount_outside_the_allowlist_is_red(self):
        for src in ('/:/host:ro', '"$TMPDIR":/t:ro', '"$HOME":/h:ro', '"$(dirname "$WORK")":/x:ro',
                    '"${WORK%/}":/x:ro', '"$(realpath "$WORK")":/x:ro', '/var/run/docker.sock:/var/run/docker.sock:ro',
                    '"`pwd`/x":/x:ro', '"$RUN/../..":/x:ro', '"$WORK/a/../..":/x:ro', '"$WORK/pki/..":/x:ro'):
            body = self.wallet_with("-v " + src)
            found, _ = verdicts_for({"x/run.sh": body}, WALLET_X)
            self.assertTrue(any("wallet container" in f and "outside the allowed" in f or "docker socket" in f
                                for f in found), (src, found))

    def test_should2_a_build_mount_outside_the_allowlist_is_red(self):
        for src in ('"$HOME":/h', '/:/host', '/var/run/docker.sock:/var/run/docker.sock', '"$(dirname "$WORK")":/x'):
            found, _ = verdicts_for({"x/run.sh": BUILD_X % ("-v " + src)}, ())
            self.assertTrue(any("build container" in f and ("outside the allowed" in f or "docker socket" in f)
                                for f in found), (src, found))

    def test_should2_work_needs_a_subdirectory_that_is_not_the_venv_or_pki(self):
        for src in ('"$WORK":/x:ro', '"$WORK/venv":/x:ro', '"$WORK/.venv/bin":/x:ro', '"${WORK}/pki":/x:ro',
                    '"$WORK/other-pki/tls.pem":/x:ro'):
            found, _ = verdicts_for({"x/run.sh": self.wallet_with("-v " + src)}, WALLET_X)
            self.assertTrue(found, src)

    def test_should2_real_tree_sources_still_pass(self):
        for src in ('"$RUN/a.pem":/a:ro', '"$IN":/in:ro', '"$WORK/wallet/build/install/w":/w:ro',
                    '"${WORK}/data":/data:ro', '"$HERE":/walk:ro', '"$RUN/listener-$1.pem":/l:ro',
                    '"$WORK/a/../wallet":/w:ro'):
            found, _ = verdicts_for({"x/run.sh": self.wallet_with("-v " + src)}, WALLET_X)
            self.assertEqual([f for f in found if "outside the allowed" in f], [], src)
        for src in ('"$KOUT":/k', 'polaris-gradle-cache:/home/gradle/.gradle', '"$OUT":/out', '"$HERE/wallet":/s:ro'):
            found, _ = verdicts_for({"x/run.sh": BUILD_X % ("-v " + src)}, ())
            self.assertEqual(found, [], src)

    def test_should2_host_namespaces_devices_and_unconfined_profiles_are_red(self):
        flags = ("--volumes-from other", "--pid host", "--ipc=host", "--userns host", "--device /dev/kvm",
                 "--security-opt seccomp=unconfined", "--security-opt apparmor=unconfined")
        for fl in flags:
            found, _ = verdicts_for({"x/run.sh": self.wallet_with(extra_flags=fl)}, WALLET_X)
            self.assertTrue(any("wallet container" in f and "not allowed" in f for f in found), (fl, found))
            found, _ = verdicts_for({"x/run.sh": BUILD_X % fl}, ())
            self.assertTrue(any("build container" in f and "not allowed" in f for f in found), (fl, found))

    def test_should2_a_shared_network_namespace_is_left_alone(self):
        body = self.wallet_with(extra_flags='--network "container:$HAPROXY"')
        found, _ = verdicts_for({"x/run.sh": body}, WALLET_X)
        self.assertEqual(found, [])

    def test_nit3_text_piped_into_a_shell_fails_by_name(self):
        for body in ('echo "docker run -v $WORK:/in img" | sh', "printf 'docker run --rm img\\n' | bash",
                     'echo "docker run --rm img" | sudo zsh -s'):
            found, _ = verdicts_for({"x/run.sh": body + "\n"}, ())
            self.assertTrue(any("x/run.sh:1" in f and "piped into a shell" in f for f in found), (body, found))
        found, _ = verdicts_for({"x/run.sh": 'echo "docker run --rm img" | tee log\n'}, ())
        self.assertEqual(found, [])


COMPOSE_OK = "services:\n  a:\n    image: i\n    volumes:\n      - ${WORK}/upstream/x:/x:ro\n"


def compose_found(extra, walk="x"):
    body = "services:\n  a:\n    image: i\n" + extra
    found, n = verdicts_for({walk + "/compose.yaml": body}, (), nine=(walk,))
    return found, n


class ComposeAndHeadTests(unittest.TestCase):
    """Compose services under the same deny rules and allowlist; where the heads of a source come from."""

    def test_must1_a_compose_service_may_not_be_privileged_or_share_the_host(self):
        for extra, expect in (("    privileged: true\n", "privileged"), ("    pid: host\n", "pid host"),
                              ("    ipc: host\n", "ipc host"), ("    network_mode: host\n", "network_mode host"),
                              ("    userns_mode: host\n", "userns_mode host"),
                              ("    cap_add:\n      - SYS_ADMIN\n", "cap_add"),
                              ("    cap_add: [SYS_ADMIN]\n", "cap_add"),
                              ("    devices:\n      - /dev/kvm:/dev/kvm\n", "devices"),
                              ("    volumes_from:\n      - other\n", "volumes_from"),
                              ("    security_opt:\n      - seccomp=unconfined\n", "seccomp=unconfined"),
                              ("    security_opt:\n      - label=disable\n", "label=disable")):
            found, _ = compose_found(extra)
            self.assertTrue(any("not allowed" in f and expect in f and "service a" in f for f in found),
                            (extra, found))

    def test_must1_a_compose_volume_outside_the_allowlist_is_red(self):
        for src, expect in (("/:/host", "outside the allowed"), ("${WORK}:/in:ro", "mounts the work directory"),
                            ("/var/run/docker.sock:/var/run/docker.sock", "docker socket"),
                            ("${HOME}:/h", "outside the allowed"), ("${WORK}/venv:/v:ro", "outside the allowed"),
                            ("./../x:/x:ro", "outside the allowed")):
            found, _ = compose_found("    volumes:\n      - %s\n" % src)
            self.assertTrue(any(expect in f and "service a" in f for f in found), (src, found))

    def test_must1_a_service_in_the_tree_still_passes(self):
        body = (HERE / "eudi-issuer" / "compose.yaml").read_text()
        found, n = verdicts_for({"eudi-issuer/compose.yaml": body}, (), nine=("eudi-issuer",))
        self.assertEqual((found, n), ([], 4))

    def assign_found(self, body):
        found, _ = verdicts_for({"x/run.sh": body + "\n"}, ())
        return [f for f in found if "x/run.sh:" in f and "assign" in f]

    def test_should2_a_head_assigned_from_the_host_is_red(self):
        for body in ('IN=/', 'IN="$HOME"', 'RUN=$(dirname "$WORK")', 'HERE=/', 'OUT=$(mktemp -d "/tmp/o.XXXXXX")',
                     'JOBS="${CARGO_JOBS:-4}"', 'KOUT=$HOME/k', 'export IN=/', 'local OUT=/x', 'RUN="$WORK"',
                     'x=1; IN=/', 'RUN=$(mktemp -d "$HOME/run.XXXXXX")', 'IN="$RUN/in/.."', 'OUT+=/x',
                     'for IN in a b; do :; done', 'read -r OUT', 'printf -v RUN %s /'):
            self.assertTrue(self.assign_found(body), body)

    def test_should2_the_trees_own_assignments_are_green(self):
        for body in ('HERE="$(cd "$(dirname "$0")" && pwd)"', 'RUN=$(mktemp -d "$WORK/run.XXXXXX") || exit 2',
                     'OUT=$(mktemp -d "$WORK/out.XXXXXX") || exit 2', 'OUT=$(mktemp -d "$RUN/out.XXXXXX") || exit 2',
                     'KOUT=$(mktemp -d "$RUN/kout.XXXXXX") || exit 2', 'IN="$RUN/in"', 'OUT="$RUN/out"',
                     'JOBS="$IN/jobs"', '  OUT=$(mktemp -d "$WORK/out.XXXXXX") || exit 2  # a comment'):
            self.assertEqual(self.assign_found(body), [], body)

    def test_nit3a_the_docker_socket_is_refused_after_an_allowed_head(self):
        found, _ = verdicts_for({"x/run.sh": wallet_text().replace(
            '-v "$RUN/config.json:/w/config.json:ro"', '-v "$RUN/docker.sock":/s:ro')}, WALLET_X)
        self.assertTrue(any("docker socket" in f for f in found), found)

    def test_nit3b_a_command_substitution_is_refused_after_an_allowed_head(self):
        for src in ('"$RUN/$(printf ../..)"', '"$RUN/`printf ../..`"'):
            found, _ = verdicts_for({"x/run.sh": wallet_text().replace(
                '-v "$RUN/config.json:/w/config.json:ro"', "-v %s:/s:ro" % src)}, WALLET_X)
            self.assertTrue(any("command substitution" in f for f in found), (src, found))

    def test_nit3c_a_parameter_operator_is_refused_after_an_allowed_head(self):
        for src in ('"$RUN/${SUB:-..}"', '"$RUN/${SUB%%/*}"', '"$RUN/${SUB/a/b}"'):
            found, _ = verdicts_for({"x/run.sh": wallet_text().replace(
                '-v "$RUN/config.json:/w/config.json:ro"', "-v %s:/s:ro" % src)}, WALLET_X)
            self.assertTrue(any("parameter expansion with an operator" in f for f in found), (src, found))

    def test_nit3d_a_build_cache_variable_is_not_a_wallet_source(self):
        body = wallet_text().replace('-v "$RUN/config.json:/w/config.json:ro"', '-v "$CARGO_VOLUME":/c:ro')
        found, _ = verdicts_for({"procivis/run.sh": body}, (("procivis", "--name w", ()),), nine=("procivis",))
        self.assertTrue(any("wallet container" in f and "outside the allowed" in f for f in found), found)
        found, _ = verdicts_for({"procivis/run.sh": BUILD_X % '-v "$CARGO_VOLUME":/c'}, (), nine=("procivis",))
        self.assertEqual([f for f in found if "outside the allowed" in f], [])

    def test_nit4_systempaths_and_label_disable_are_refused(self):
        for opt in ("systempaths=unconfined", "label=disable", "label:disable", "systempaths:unconfined"):
            found, _ = verdicts_for({"x/run.sh": wallet_text().replace(
                "--read-only ", "--read-only --security-opt %s " % opt, 1)}, WALLET_X)
            self.assertTrue(any("wallet container" in f and "not allowed" in f for f in found), (opt, found))
            found, _ = verdicts_for({"x/run.sh": BUILD_X % ("--security-opt " + opt)}, ())
            self.assertTrue(any("build container" in f and "not allowed" in f for f in found), (opt, found))


class ComposeAnchorTests(unittest.TestCase):
    """A compose file the test reads may not hide a service's fields behind an anchor, alias or merge key."""

    def found(self, body):
        found, _ = verdicts_for({"x/compose.yaml": body}, ())
        return found

    def test_the_reviewers_example_is_red(self):
        body = ('x-defaults: &d { privileged: true, volumes: ["/:/host"] }\n'
                "services:\n  a:\n    image: i\n    <<: *d\n")
        found = self.found(body)
        self.assertTrue(any("x/compose.yaml" in f and "anchor, alias or merge key" in f and "line 1" in f for f in found),
                        found)

    def test_a_bare_anchor_alias_or_merge_key_is_red(self):
        for body, line in (("services:\n  a:\n    image: &img i\n", 3),
                           ("services:\n  a:\n    image: i\n    other: *img\n", 4),
                           ("services:\n  a:\n    image: i\n    <<: {privileged: true}\n", 4),
                           ("services:\n  a: &svc\n    image: i\n", 2),
                           ("services:\n  a:\n    image: i\n    volumes:\n      - *vol\n", 5)):
            found = self.found(body)
            self.assertTrue(any("anchor, alias or merge key" in f and "line %d" % line in f for f in found),
                            (body, found))

    def test_quoted_text_and_operators_are_not_anchors(self):
        body = ('services:\n  a:\n    image: i\n    command: ["a && b", "*.txt", \'&x\']\n'
                "    healthcheck:\n      test: [\"CMD-SHELL\", \"x >&0; y\"]\n")
        self.assertEqual(self.found(body), [])

    def test_the_trees_compose_file_is_the_passing_control(self):
        body = (HERE / "eudi-issuer" / "compose.yaml").read_text()
        found, n = verdicts_for({"eudi-issuer/compose.yaml": body}, (), nine=("eudi-issuer",))
        self.assertEqual((found, n), ([], 4))

    def test_nit2_appending_to_a_head_is_red_even_in_an_allowed_form(self):
        for body in ('IN+="$RUN/in"', 'RUN+=$(mktemp -d "$WORK/run.XXXXXX")', 'OUT+="$RUN/out"', 'JOBS+="$IN/jobs"'):
            found, _ = verdicts_for({"x/run.sh": body + "\n"}, ())
            self.assertTrue(any("x/run.sh:1" in f and "assign" in f for f in found), (body, found))
        found, _ = verdicts_for({"x/run.sh": 'IN="$RUN/in"\n'}, ())
        self.assertEqual(found, [])


class MoreHeadFormsTests(unittest.TestCase):
    """Assignments of a head in a case arm, through typeset, or by a read with a prefix or options."""

    def assigned(self, body):
        found, _ = verdicts_for({"x/run.sh": body + "\n"}, ())
        return [f for f in found if "x/run.sh:" in f and "assign" in f]

    def test_a_case_arm_assignment_is_red(self):
        for body in ('case x in x) IN=/ ;; esac', 'case "$a" in\n  x)\n    RUN=$HOME ;;\nesac',
                     'case x in a) : ;; b) OUT=/x ;; esac'):
            self.assertTrue(self.assigned(body), body)
        self.assertEqual(self.assigned('case x in x) : ;; esac'), [])
        self.assertEqual(self.assigned('case x in x) IN="$RUN/in" ;; esac'), [])

    def test_typeset_is_read_like_declare(self):
        for body in ("typeset IN=/", "typeset -r RUN=/", "declare -x OUT=/x"):
            self.assertTrue(self.assigned(body), body)

    def test_a_read_with_a_prefix_or_options_is_red(self):
        for body in ("IFS= read -r IN <<< /", "IFS=, read -r a OUT <<< x", "read -r -p prompt RUN",
                     "LC_ALL=C IFS= read -rs KOUT", "read -a HERE"):
            self.assertTrue(self.assigned(body), body)
        self.assertEqual(self.assigned("IFS= read -r line <<< x"), [])

    def test_a_default_assigning_expansion_is_red(self):
        for body in (': "${IN:=/}"', ': ${OUT:=$HOME}', 'x=${RUN=/}', 'echo ${KOUT:=/x}', 'echo "a ${HERE:=/} b"',
                     'f() { : "${JOBS=1}"; }'):
            self.assertTrue(self.assigned(body), body)
        for body in ('echo "${IN:-x}"', 'echo "${IN}" "${OUT:+y}" "${RUN%/}"', 'x=${other:=1}'):
            self.assertEqual(self.assigned(body), [], body)

    def test_an_eval_that_names_a_head_is_red(self):
        for body in ("eval IN=/", 'eval "RUN=$HOME"', "eval 'OUT=/x'", 'eval "$IN"', "x=1; eval KOUT=/"):
            self.assertTrue(self.assigned(body), body)
        self.assertEqual(self.assigned("eval echo hi"), [])

    def test_other_ways_to_write_a_head_are_red(self):
        for body in ("let IN=1", "(( OUT = 1 ))", "(( RUN += 1 ))", "declare -n r=IN", "local -n r=HERE",
                     "mapfile -t OUT", "readarray IN", "getopts ab: JOBS", "read -a HERE"):
            self.assertTrue(self.assigned(body), body)
        for body in ("declare -n r=other", "mapfile -t lines", "(( n = 1 ))", "let n=1"):
            self.assertEqual(self.assigned(body), [], body)


class QuotedHeadTests(unittest.TestCase):
    """A head named in quotes is still named: printf -v, read, mapfile and the namerefs."""

    def assigned(self, body):
        found, _ = verdicts_for({"x/run.sh": body + "\n"}, ())
        return [f for f in found if "x/run.sh:" in f and "assign" in f]

    def test_1a_printf_v_with_a_quoted_head_is_red(self):
        for body in ('printf -v "IN" %s /x', "printf -v 'OUT' %s /x", 'printf -v "RUN" %s /x', "printf -v KOUT %s /x"):
            self.assertTrue(self.assigned(body), body)
        self.assertEqual(self.assigned('printf -v "line" %s /x'), [])

    def test_1b_every_nameref_to_a_head_is_red(self):
        for body in ('declare -n r="IN"', "declare -n r='OUT'", 'local -n r="RUN"', "declare -n -g r=IN",
                     "local -n -r r=HERE", "declare -n a=x r=IN", "declare -rn r=KOUT", "declare -nr r=JOBS", "declare -n r=IN a=x", 'local -n r="HERE" -g',
                     "typeset -n r=IN", "readonly -n r=OUT", "declare -gn r='HERE'", "declare -n -r -g r=\"RUN\""):
            self.assertTrue(self.assigned(body), body)

    def test_1b_namerefs_and_declarations_that_name_no_head_are_green(self):
        for body in ("declare -n r=x", "declare -n a=x r=y", 'local -n r="line"', "declare -r r=IN", "declare r=IN",
                     "declare -g IN_NAME=x", 'declare -n r="${x}"'):
            self.assertEqual(self.assigned(body), [], body)

    def test_nit4_read_mapfile_and_getopts_with_a_quoted_head_are_red(self):
        for body in ('read -r "IN"', "read -r 'OUT'", 'mapfile -t "KOUT"', 'IFS= read -r "RUN" <<< /',
                     'getopts ab: "JOBS"', "readarray 'HERE'"):
            self.assertTrue(self.assigned(body), body)
        self.assertEqual(self.assigned('read -r "line"'), [])


if __name__ == "__main__":
    unittest.main()
