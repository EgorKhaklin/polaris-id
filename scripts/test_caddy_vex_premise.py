# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The premise of vex.openvex.json's go-jose v3 statements for polaris-caddy, held to the tree.

Caddy 2.11.9 compiles github.com/go-jose/go-jose/v3 v3.0.5 into polaris-caddy through
github.com/smallstep/certificates v0.30.2, its latest release, and go-jose v3 has no release that
fixes GO-2026-6810, 6811, 6812 or 6813. A coverage build of the same modules, with go-jose v3
instrumented, ran no go-jose v3 statement (0 of 3537) in any of the seven configurations the image
ships with (polaris_web/Caddyfile for a hostname, localhost and an IP address,
polaris_web/Caddyfile.citest, and the Helm chart's configmap-caddy.yaml with edge.tls internal,
acme and secret), internal certificate issuance included; the same build with `acme_server`
routed ran 496 of them on the same requests. The statements rest on that measurement, so they
name `acme_server`, and `on_demand` (under which a client's SNI picks the names the internal CA
signs, which the study did not exercise), as what voids them.

This test fails when a shipped configuration gains either directive or imports a file it does not
read, when Dockerfile.caddy compiles a Caddy release other than 2.11.9 or a plugin set other than
the one the study built (caddy-ratelimit v0.1.0), and when a statement stops naming the
configurations, the directives, the Caddy release and its re-evaluation trigger.
"""
import json
import pathlib
import re
import shlex
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHIPPED = ("polaris_web/Caddyfile", "polaris_web/Caddyfile.citest",
           "deploy/helm/polaris/templates/configmap-caddy.yaml")
#: The directives the statements' measurement did not cover. The global option on_demand_tls is
#: deliberately not matched: on its own it issues nothing, only a site's `tls { on_demand }` does,
#: and that is matched here.
RULED_OUT = ("acme_server", "on_demand")
#: The Caddy release the statements studied, and the file whose compile image names it.
CADDY_VERSION = "2.11.9"
DOCKERFILE = "polaris_web/Dockerfile.caddy"
#: The plugins the study's build compiled in (xcaddy --with): its package graph, and so the statement
#: that no package outside smallstep's acme and authority reaches go-jose v3, holds for these alone.
PLUGINS = ("github.com/mholt/caddy-ratelimit@v0.1.0",)
#: The modules the statements' package graph rests on: go-jose (every import path), smallstep/certificates
#: v0.30.2 (its acme and authority packages are the only importers), go.step.sm/crypto (its jose package
#: imports go-jose v3) and Caddy itself (the statements name its release). A --replace of one of them (a
#: fork, or a floor) changes the code the statements answer for, so it fails unless STUDIED_REPLACES lists
#: the word. Floors of other modules move by hand and are not pinned here.
STUDIED_REPLACES = ()   # the study's build carried none
#: The plugins' own modules, read from PLUGINS so the two cannot drift: a replace of one moves the plugin
#: as surely as another --with would.
_PLUGIN_MODULES = {p.split("@", 1)[0] for p in PLUGINS}
_STUDIED = re.compile(r"(?:github\.com/(?:go-jose|square)/go-jose|gopkg\.in/(?:square|go-jose)/go-jose"
                      r"|github\.com/smallstep/certificates|go\.step\.sm/crypto|github\.com/caddyserver/caddy/v2)"
                      r"(?:[./@=]|$)")
#: A Go module path, with an optional @version, as a --replace word's left side: anything else fails closed.
_MODULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~/-]*(?:@[A-Za-z0-9._+-]+)?")
#: A --replace target: a module path with its version, or a local directory.
_TARGET = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._~/-]*@[A-Za-z0-9._+-]+|\.{1,2}/[A-Za-z0-9._~/-]*|/[A-Za-z0-9._~/-]+)")


_CONTINUATION = re.compile(r"(?<!\\)\\[ \t]*$")   # two backslashes do not continue, as in BuildKit
_OPERATOR = set("();<>|&")
_RESERVED = {"!", "{", "}", "case", "do", "done", "elif", "else", "esac", "fi", "for", "if", "in", "then",
             "until", "while"}


def _instructions(lines):
    """(first line number, text) for each instruction, joined as BuildKit's parser joins them: a comment
    line or a blank line is dropped, inside a continuation too, and a backslash at the end of a line
    (spaces or tabs may follow it) joins the next line on with nothing in between."""
    out, start, text = [], None, ""
    for n, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if start is None:
            start = n
        if _CONTINUATION.search(line):
            text += _CONTINUATION.sub("", line)
            continue
        out.append((start, text + line))
        start, text = None, ""
    if start is not None:
        out.append((start, text))
    return out


def _segments(tokens):
    """The simple commands among a RUN instruction's words, each with the operator that ends it."""
    seg = []
    for t in tokens:
        if t and set(t) <= _OPERATOR and not set(t) & set("<>"):
            yield seg, t
            seg = []
        else:
            seg.append(t)
    yield seg, ""


def _is_stderr_message(seg, end):
    """An echo or printf whose output goes to standard error and nowhere else (the retry loop's messages)."""
    i = 0
    while i < len(seg) and (seg[i] in _RESERVED or re.fullmatch(r"[A-Za-z_]\w*=\S*", seg[i])):
        i += 1
    redirects = [j for j, w in enumerate(seg) if w and set(w) <= _OPERATOR]
    runs = any("`" in w or re.search(r"\$\((?!\()", w) for w in seg)   # a substitution, not $((arithmetic))
    return (i < len(seg) and seg[i] in ("echo", "printf") and end not in ("|", "|&") and not runs
            and len(redirects) == 1 and seg[redirects[0]:redirects[0] + 2] == [">&", "2"])


def _xcaddy_problems(lines):
    """The file's one xcaddy build command, read as the shell hands xcaddy its words, against the build
    the statements were measured with: its plugins, and no replace of a module they rest on. Whatever
    this cannot read (a variable, another word, a second build, xcaddy named any other way) fails by name."""
    out, builds = [], []
    for n, text in _instructions(lines):
        if "xcaddy" not in text:
            continue
        keyword, _, rest = text.strip().partition(" ")
        if keyword.upper() != "RUN":
            out.append(f"{DOCKERFILE}:{n}: names xcaddy outside a RUN instruction this test reads "
                       f"({text.strip()[:60]}): build Caddy with one plain xcaddy build command")
            continue
        lex = shlex.shlex(rest, posix=True, punctuation_chars=True)
        lex.whitespace_split, lex.commenters = True, ""   # the shell reads a # inside a word as a letter
        try:
            tokens = list(lex)
        except ValueError as e:
            out.append(f"{DOCKERFILE}:{n}: a RUN instruction this test cannot split ({e})")
            continue
        if any(t.startswith("#") for t in tokens):
            out.append(f"{DOCKERFILE}:{n}: a # comment inside the RUN instruction that names xcaddy, which "
                       f"this test does not read: move it to its own line")
            continue
        for seg, end in _segments(tokens):
            pairs = [i for i in range(len(seg) - 1)
                     if (seg[i] == "xcaddy" or seg[i].endswith("/xcaddy")) and seg[i + 1] == "build"]
            builds.extend((n, seg[i + 2:]) for i in pairs)
            stray = [t for t in seg[:pairs[0] if pairs else len(seg)] if "xcaddy" in t]
            if stray and (pairs or not _is_stderr_message(seg, end)):
                out.append(f"{DOCKERFILE}:{n}: names xcaddy in a way this test cannot read ({stray[0]}): "
                           f"build Caddy with one plain xcaddy build command")
    if len(builds) != 1:
        out.append(f"{DOCKERFILE}: {len(builds)} xcaddy build commands, not 1")
        return out
    n, words = builds[0]
    variables = [w for w in words if "$" in w or "`" in w]
    out.extend(f"{DOCKERFILE}:{n}: a variable or a command substitution in the xcaddy build command ({w}): "
               f"write the plugins and replaces plainly, so the go-jose v3 statements' premise can be checked"
               for w in variables)
    if variables:
        return out
    plugins, replaces, i = [], [], 0
    while i < len(words):
        flag, eq, value = words[i].partition("=")
        i += 1
        if flag not in ("--with", "--replace"):
            out.append(f"{DOCKERFILE}:{n}: a word in the xcaddy build command this test cannot read "
                       f"({words[i - 1]}): only --with and --replace are read")
            continue
        if not eq:
            value = words[i] if i < len(words) else None
            i += 1
        (plugins if flag == "--with" else replaces).append(value)
    if sorted(p or "" for p in plugins) != sorted(PLUGINS):
        out.append(f"{DOCKERFILE}: compiles the plugins {plugins or 'none'}, but the go-jose v3 statements in "
                   f"vex.openvex.json were measured with {list(PLUGINS)}: re-run the reachability study")
    for word in replaces:
        left, eq, target = (word or "").partition("=")
        if not (eq and _MODULE.fullmatch(left) and _TARGET.fullmatch(target)):
            out.append(f"{DOCKERFILE}:{n}: a --replace this test cannot read ({word or 'no word'}): write it as "
                       f"module=target, so the go-jose v3 statements' premise can be checked")
        elif (_STUDIED.match(left) or left.split("@", 1)[0] in _PLUGIN_MODULES) and word not in STUDIED_REPLACES:
            out.append(f"{DOCKERFILE}:{n}: replaces a module the go-jose v3 statements rest on ({word}), "
                       f"which vex.openvex.json was not measured with: re-run the reachability study")
    return out
IDS = ("GO-2026-6810", "GO-2026-6811", "GO-2026-6812", "GO-2026-6813")
PRODUCT = "pkg:oci/polaris-caddy?repository_url=ghcr.io/egorkhaklin/polaris-caddy"


def premise_problems(root):
    """Each shipped configuration that is missing, uses a ruled-out directive or imports a file this
    test does not read, and a compile image or plugin set other than the build studied, as text."""
    out = []
    image = pathlib.Path(root) / DOCKERFILE
    lines = image.read_text().splitlines() if image.is_file() else []
    froms = [(n, m.group(1)) for n, line in enumerate(lines, 1)
             if (m := re.match(r"FROM caddy:(\S+?)-builder-alpine@", line))]
    if len(froms) != 1:
        out.append(f"{DOCKERFILE}: {len(froms)} Caddy compile images, not 1")
    elif froms[0][1] != CADDY_VERSION:
        n, version = froms[0]
        out.append(f"{DOCKERFILE}:{n}: compiles Caddy {version}, but the go-jose v3 statements in "
                   f"vex.openvex.json answer for Caddy {CADDY_VERSION}: re-run the reachability study")
    out.extend(_xcaddy_problems(lines))
    for rel in SHIPPED:
        path = pathlib.Path(root) / rel
        if not path.is_file():
            out.append(f"{rel}: missing, so the statements name a configuration the tree does not ship")
            continue
        for n, line in enumerate(path.read_text().splitlines(), 1):
            code = line.split("#", 1)[0]
            if re.match(r"\s*import(\s|$)", code):
                out.append(f"{rel}:{n}: imports another file, which the go-jose v3 statements in "
                           f"vex.openvex.json were not measured with and this test does not read")
            for word in RULED_OUT:
                if re.search(rf"(?<![\w-]){word}(?![\w-])", code):
                    out.append(f"{rel}:{n}: uses {word}, which the go-jose v3 statements in "
                               f"vex.openvex.json rule out: re-run the reachability study")
    return out


def statement_problems(vex):
    """What is missing from the four statements, as text."""
    out = []
    for osv in IDS:
        found = [st for st in vex.get("statements", [])
                 if st.get("vulnerability", {}).get("name") == osv
                 and any(p.get("@id") == PRODUCT for p in st.get("products", []))]
        if len(found) != 1:
            out.append(f"{osv}: {len(found)} statements for polaris-caddy, not 1")
            continue
        st = found[0]
        if st.get("status") != "not_affected":
            out.append(f"{osv}: status {st.get('status')}")
        text = st.get("impact_statement", "")
        for must in (*SHIPPED, *RULED_OUT, f"Caddy {CADDY_VERSION}", "Re-evaluate when",
                     "scripts/test_caddy_vex_premise.py"):
            if must not in text:
                out.append(f"{osv}: the impact statement does not name {must}")
    return out


class CaddyVexPremise(unittest.TestCase):
    def test_no_shipped_configuration_uses_a_ruled_out_directive(self):
        self.assertEqual(premise_problems(ROOT), [])

    def test_each_statement_names_its_configurations_directives_and_trigger(self):
        self.assertEqual(statement_problems(json.loads((ROOT / "vex.openvex.json").read_text())), [])

    def test_a_ruled_out_directive_in_any_shipped_configuration_is_found(self):
        planted = {"polaris_web/Caddyfile": ("    encode gzip zstd\n", "    encode gzip zstd\n    {word}\n"),
                   "polaris_web/Caddyfile.citest": ("    tls internal\n", "    tls internal\n    {word}\n"),
                   "deploy/helm/polaris/templates/configmap-caddy.yaml":
                       ("        encode gzip zstd\n", "        encode gzip zstd\n        {word}\n")}
        for word, line in (("acme_server", "{word}"), ("on_demand", "tls internal {{\n        {word}\n    }}")):
            for rel, (anchor, new) in planted.items():
                with tempfile.TemporaryDirectory() as tmp:
                    for other in (*SHIPPED, DOCKERFILE):
                        dst = pathlib.Path(tmp) / other
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.write_text((ROOT / other).read_text())
                    self.assertEqual(premise_problems(tmp), [], "the copy starts clean")
                    text = (ROOT / rel).read_text()
                    self.assertEqual(text.count(anchor), 1, (rel, anchor))
                    (pathlib.Path(tmp) / rel).write_text(text.replace(anchor, new.format(word=line.format(word=word))))
                    found = premise_problems(tmp)
                    self.assertEqual(len(found), 1, (rel, word, found))
                    self.assertIn(f"uses {word}", found[0])
                    self.assertTrue(found[0].startswith(rel + ":"), found[0])

    @staticmethod
    def _copy(tmp, rels):
        for rel in rels:
            dst = pathlib.Path(tmp) / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text((ROOT / rel).read_text())

    def test_another_caddy_version_in_the_compile_image_is_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp, (*SHIPPED, DOCKERFILE))
            self.assertEqual(premise_problems(tmp), [], "the copy starts clean")
            path = pathlib.Path(tmp) / DOCKERFILE
            text = path.read_text()
            self.assertEqual(text.count(f"FROM caddy:{CADDY_VERSION}-builder-alpine@"), 1)
            path.write_text(text.replace(f"FROM caddy:{CADDY_VERSION}-builder-alpine@", "FROM caddy:2.12.0-builder-alpine@"))
            found = premise_problems(tmp)
            self.assertEqual(len(found), 1, found)
            self.assertTrue(found[0].startswith(DOCKERFILE + ":"), found[0])
            self.assertIn("2.12.0", found[0])
            path.write_text("FROM alpine:3.24\n")
            found = premise_problems(tmp)
            self.assertEqual(len(found), 2, found)
            self.assertIn("0 Caddy compile images", found[0])
            self.assertIn("0 xcaddy build commands, not 1", found[1])

    def test_another_plugin_set_in_the_compile_image_is_found(self):
        line = "            --with github.com/mholt/caddy-ratelimit@v0.1.0 \\\n"
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp, (*SHIPPED, DOCKERFILE))
            path = pathlib.Path(tmp) / DOCKERFILE
            text = path.read_text()
            self.assertEqual(text.count(line), 1, "the study's one plugin line")
            for planted, expect in (
                    (text.replace(line, line + "            --with github.com/example/auth@v1.0.0 \\\n"),
                     "github.com/example/auth@v1.0.0"),
                    (text.replace(line, line.replace("v0.1.0", "v0.2.0")), "caddy-ratelimit@v0.2.0"),
                    (text.replace(line, line + "            --wi\\\nth github.com/example/auth@v1.0.0 \\\n"),
                     "github.com/example/auth@v1.0.0"),
                    (text.replace(line, line.replace("--with ", "--with=")), None),
                    (text.replace(line, ""), "plugins none")):
                path.write_text(planted)
                found = premise_problems(tmp)
                if expect is None:   # the = spelling names the same plugin
                    self.assertEqual(found, [], planted)
                    continue
                self.assertEqual(len(found), 1, found)
                self.assertTrue(found[0].startswith(DOCKERFILE + ": compiles the plugins"), found[0])
                self.assertIn(expect, found[0])
            path.write_text(text.replace(line, line + "            # --with github.com/example/auth@v1.0.0\n"))
            self.assertEqual(premise_problems(tmp), [], "a comment naming a plugin is not a use")

    def test_a_replace_of_a_module_the_statements_rest_on_is_found(self):
        anchor = "            --replace golang.org/x/net=golang.org/x/net@v0.64.0 \\\n"
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp, (*SHIPPED, DOCKERFILE))
            path = pathlib.Path(tmp) / DOCKERFILE
            text = path.read_text()
            self.assertEqual(premise_problems(tmp), [], "the copy starts clean")
            self.assertEqual(text.count(anchor), 1)
            for planted in (
                    "github.com/go-jose/go-jose/v3=github.com/example/go-jose/v3@v3.0.6",   # a fork redirect
                    "github.com/go-jose/go-jose/v4=github.com/go-jose/go-jose/v4@v4.1.7",   # a new go-jose floor
                    "github.com/go-jose/go-jose/v3@v3.0.5=../go-jose",                      # a local copy
                    "gopkg.in/square/go-jose.v2=gopkg.in/square/go-jose.v2@v2.6.0",         # the old import paths
                    "github.com/square/go-jose=github.com/square/go-jose@v2.6.0",
                    "github.com/smallstep/certificates=github.com/smallstep/certificates@v0.31.0",  # a smallstep floor
                    "go.step.sm/crypto=go.step.sm/crypto@v0.80.0",                             # a go.step.sm/crypto floor
                    "github.com/caddyserver/caddy/v2=github.com/caddyserver/caddy/v2@v2.12.1",  # Caddy itself
                    "github.com/mholt/caddy-ratelimit=github.com/mholt/caddy-ratelimit@v0.2.0",  # the plugin: a floor,
                    "github.com/mholt/caddy-ratelimit=github.com/example/caddy-ratelimit@v0.1.0",  # another source,
                    "github.com/mholt/caddy-ratelimit=../rl"):                                    # a local folder
                # each spelling the shell hands xcaddy as the same word
                for spelling in (f"--replace {planted} \\\n", f"--replace={planted} \\\n",
                                 f'--replace "{planted}" \\\n', f"--replace '{planted}' \\\n",
                                 f'--replace="{planted}" \\\n',
                                 f"--replace \\\n            # a note\n            {planted} \\\n",   # Docker drops it
                                 f"--replace \\\n\n            {planted} \\\n",
                                 f"--replace \\\n            {planted} \\\n",
                                 f"--replace \\\n            \\\n            {planted} \\\n",   # a line of only a backslash
                                 f"--replace \\  \n            {planted} \\\n",   # spaces after the backslash
                                 f"--replace {planted[:8]}\\\n{planted[8:]} \\\n",   # the name cut across two lines
                                 f'--replace {planted[:8]}"{planted[8:16]}"{planted[16:]} \\\n',   # quotes in the name
                                 f"--replace {planted[:8]}\\{planted[8:]} \\\n",   # a backslash before one letter
                                 f'--replace ""{planted} \\\n',   # empty quotes in front
                                 '--replace "{}"={} \\\n'.format(*planted.split("=", 1)),   # only the module quoted
                                 f"--repl\\\nace {planted} \\\n"):   # the flag cut across two lines
                    path.write_text(text.replace(anchor, anchor + f"            {spelling}"))
                    found = premise_problems(tmp)
                    self.assertEqual(len(found), 1, (spelling, found))
                    self.assertTrue(found[0].startswith(DOCKERFILE + ":"), found[0])
                    self.assertIn(f"replaces a module the go-jose v3 statements rest on ({planted})", found[0])
            # controls: a floor of another module moved by hand, quoted, cut and spaced, a module whose name
            # merely contains go-jose, a comment naming a go-jose replace, and the retry loop's own variable
            for control in (text.replace("golang.org/x/net@v0.64.0", "golang.org/x/net@v0.65.0"),
                            text.replace(anchor, '            --replace "golang.org/x/net=golang.org/x/net@v0.64.0" \\\n'),
                            text.replace(anchor, "            --replace \\\n            # x/net: a floor\n\n"
                                                 "            golang.org/x/net=golang.org/x/net@v0.64.0 \\\n"),
                            text.replace(anchor, anchor + "            --replace example.com/not-go-jose=example.com/not-go-jose@v1.0.0 \\\n"),
                            text.replace(anchor, anchor + "            --replace example.com/mirror/github.com/go-jose/go-jose/v3"
                                                          "=example.com/mirror/github.com/go-jose/go-jose/v3@v3.0.5 \\\n"),
                            text.replace(anchor, anchor + "            --replace github.com/mholt/caddy-ratelimit-extra"
                                                          "=github.com/mholt/caddy-ratelimit-extra@v0.1.0 \\\n"),
                            text.replace(anchor, anchor + "            # --replace github.com/go-jose/go-jose/v3=github.com/example/go-jose/v3@v3.0.6\n"),
                            text.replace(anchor, anchor.replace(" \\\n", " \\  \n")),
                            text.replace(anchor, "            --replace golang.org/x/net=golang.org/\\\nx/net@v0.64.0 \\\n"),
                            text.replace(anchor, anchor + "            # a note between two floors\n"),
                            text.replace("        && break; \\\n",
                                         '        && echo "built on attempt $attempt" >&2 && break; \\\n')):
                path.write_text(control)
                self.assertEqual(premise_problems(tmp), [], control)

    def test_what_the_test_cannot_read_fails_closed(self):
        anchor = "            --replace golang.org/x/net=golang.org/x/net@v0.64.0 \\\n"
        run = "RUN for attempt"
        brk = "        && break; \\\n"
        jose = "github.com/go-jose/go-jose/v3=github.com/example/go-jose/v3@v3.0.6"
        floor = "github.com/smallstep/certificates=github.com/smallstep/certificates@v0.31.0"
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp, (*SHIPPED, DOCKERFILE))
            path = pathlib.Path(tmp) / DOCKERFILE
            text = path.read_text()
            self.assertEqual((text.count(anchor), text.count(run), text.count(brk)), (1, 1, 1))

            def after(line, arg=None):
                planted = text.replace(anchor, anchor + line)
                return planted.replace(run, f"{arg}\n{run}", 1) if arg else planted
            for planted, expect in (
                    # a build variable, set by an ARG with a default or without one
                    (after('            --replace "$STEP_FLOOR" \\\n', f"ARG STEP_FLOOR={floor}"),
                     ["a variable or a command substitution in the xcaddy build command ($STEP_FLOOR)"]),
                    (after("            ${GOJOSE_FORK} \\\n", "ARG GOJOSE_FORK"),
                     ["a variable or a command substitution in the xcaddy build command (${GOJOSE_FORK})"]),
                    (after("            $XCADDY_EXTRA \\\n", f"ARG XCADDY_EXTRA=--replace {floor}"),
                     ["a variable or a command substitution in the xcaddy build command ($XCADDY_EXTRA)"]),
                    (after(f"            $R {floor} \\\n", "ARG R=--replace"),
                     ["a variable or a command substitution in the xcaddy build command ($R)"]),
                    (after("            --replace go.step.sm/crypto=$FORK \\\n"),
                     ["in the xcaddy build command (go.step.sm/crypto=$FORK)"]),
                    (after("            --replace go.step.sm/crypto=`pwd` \\\n"),
                     ["in the xcaddy build command (go.step.sm/crypto=`pwd`)"]),
                    (after("            --replace go.step.sm/crypto=$(cat f) \\\n"),
                     ["in the xcaddy build command (go.step.sm/crypto=$)"]),
                    # words the reader cannot take apart
                    (after(f"            --replace \"'{jose}'\" \\\n"), [f"a --replace this test cannot read ('{jose}')"]),
                    (after(f'            --replace "{jose} \\\n'), ["a RUN instruction this test cannot split",
                                                                 "0 xcaddy build commands, not 1"]),
                    (after("            --replace github.com/go-jose/go-jose/v3 \\\n"),
                     ["a --replace this test cannot read (github.com/go-jose/go-jose/v3)"]),
                    (text.replace(brk, "            --replace \\\n" + brk), ["a --replace this test cannot read (no word)"]),
                    (after(f"            --replace golang.org/x/net=../net#fork --replace {floor} \\\n"),
                     ["a --replace this test cannot read (golang.org/x/net=../net#fork)",
                      f"rest on ({floor})"]),
                    (after(f"            --replace {jose} # a fork \\\n"), ["a # comment inside the RUN instruction",
                                                                            "0 xcaddy build commands, not 1"]),
                    (after("            --replace golang.org/x/net=../net#fork --with github.com/example/auth@v1.0.0 \\\n"),
                     ["compiles the plugins", "a --replace this test cannot read (golang.org/x/net=../net#fork)"]),
                    (after("            >/dev/null \\\n"), ["a word in the xcaddy build command this test cannot read (>)",
                                                         "a word in the xcaddy build command this test cannot read (/dev/null)"]),
                    (text.replace("        xcaddy build \\\n", "        xcaddy build v2.12.1 \\\n"),
                     ["a word in the xcaddy build command this test cannot read (v2.12.1)"])):
                path.write_text(planted)
                found = premise_problems(tmp)
                self.assertEqual(len(found), len(expect), (expect, found))
                for line, want in zip(found, expect):
                    self.assertTrue(line.startswith(DOCKERFILE + ":"), line)
                    self.assertIn(want, line)

    def test_a_second_or_hidden_xcaddy_build_is_found(self):
        floor = "go.step.sm/crypto=go.step.sm/crypto@v0.80.0"
        runtime = f"FROM caddy:{CADDY_VERSION}-alpine@"
        brk = "        && break; \\\n"
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp, (*SHIPPED, DOCKERFILE))
            path = pathlib.Path(tmp) / DOCKERFILE
            text = path.read_text()
            self.assertEqual((text.count(runtime), text.count(brk)), (1, 1))
            for planted, expect in (
                    (text.replace(runtime, f"RUN sh -c 'xcaddy build --replace {floor}'\n" + runtime),
                     "names xcaddy in a way this test cannot read (xcaddy build --replace"),
                    (text.replace(runtime, f"RUN <<EOF\nxcaddy build --replace {floor}\nEOF\n" + runtime),
                     "names xcaddy outside a RUN instruction this test reads"),
                    (text.replace(runtime, f"RUN /usr/bin/xcaddy build --replace {floor}\n" + runtime),
                     "2 xcaddy build commands, not 1"),
                    (text.replace(runtime, f"RUN env XCADDY_SKIP_CLEANUP=1 xcaddy build --replace {floor}\n" + runtime),
                     "2 xcaddy build commands, not 1"),
                    (text.replace(brk, brk + f"        xcaddy build --replace {floor}; \\\n"),
                     "2 xcaddy build commands, not 1"),
                    (text.replace(runtime, f'RUN echo "xcaddy build --replace {floor}" | sh\n' + runtime),
                     "names xcaddy in a way this test cannot read"),
                    (text.replace(runtime, f'RUN echo "$(xcaddy build --replace {floor})" >&2\n' + runtime),
                     "names xcaddy in a way this test cannot read"),
                    (text.replace(runtime, f'RUN echo "`xcaddy build --replace {floor}`" >&2\n' + runtime),
                     "names xcaddy in a way this test cannot read"),
                    (text.replace(runtime, f'RUN printf "%s" "$(xcaddy build --replace {floor})" >&2\n' + runtime),
                     "names xcaddy in a way this test cannot read"),
                    (text.replace(runtime, f'RUN echo "$(( $(xcaddy build --replace {floor}) ))" >&2\n' + runtime),
                     "names xcaddy in a way this test cannot read"),   # inside the arithmetic, not at its start
                    (text.replace(runtime, f'RUN echo "xcaddy build --replace {floor}" >&2 |& sh\n' + runtime),
                     "names xcaddy in a way this test cannot read"),
                    (text.replace(runtime, f'RUN echo "xcaddy build --replace {floor}" >&2 > b.sh\n' + runtime),
                     "names xcaddy in a way this test cannot read")):
                path.write_text(planted)
                found = premise_problems(tmp)
                self.assertEqual(len(found), 1, (expect, found))
                self.assertTrue(found[0].startswith(DOCKERFILE + ":"), found[0])
                self.assertIn(expect, found[0])

    def test_instructions_join_as_buildkit_does(self):
        self.assertEqual(_instructions(["RUN a \\", "  # note", "", "  b"]), [(1, "RUN a   b")])
        self.assertEqual(_instructions(["RUN a \\  ", "b"]), [(1, "RUN a b")])
        self.assertEqual(_instructions(["RUN a\\", "b"]), [(1, "RUN ab")])
        self.assertEqual(_instructions(["RUN a \\\\", "RUN b"]), [(1, "RUN a \\\\"), (2, "RUN b")])

    def test_an_import_in_any_shipped_configuration_is_found(self):
        planted = {"polaris_web/Caddyfile": "    encode gzip zstd\n",
                   "polaris_web/Caddyfile.citest": "    tls internal\n",
                   "deploy/helm/polaris/templates/configmap-caddy.yaml": "        encode gzip zstd\n"}
        for rel, anchor in planted.items():
            with tempfile.TemporaryDirectory() as tmp:
                self._copy(tmp, (*SHIPPED, DOCKERFILE))
                text = (ROOT / rel).read_text()
                self.assertEqual(text.count(anchor), 1, (rel, anchor))
                indent = anchor[:len(anchor) - len(anchor.lstrip())]
                (pathlib.Path(tmp) / rel).write_text(text.replace(anchor, anchor + indent + "import extra.caddy\n"))
                found = premise_problems(tmp)
                self.assertEqual(len(found), 1, (rel, found))
                self.assertTrue(found[0].startswith(rel + ":"), found[0])
                self.assertIn("imports", found[0])

    def test_a_comment_naming_a_directive_is_not_a_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp, (DOCKERFILE,))
            for rel in SHIPPED:
                dst = pathlib.Path(tmp) / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text((ROOT / rel).read_text() + "\n# no acme_server, no on_demand, no import here\n")
            self.assertEqual(premise_problems(tmp), [])

    def test_the_global_on_demand_tls_option_is_not_a_use(self):
        # on_demand_tls alone issues nothing (see RULED_OUT); matching it would be a false alarm.
        with tempfile.TemporaryDirectory() as tmp:
            self._copy(tmp, (*SHIPPED, DOCKERFILE))
            path = pathlib.Path(tmp) / "polaris_web/Caddyfile"
            path.write_text("{\n    on_demand_tls {\n        ask http://app:8000/check\n    }\n}\n" + path.read_text())
            self.assertEqual(premise_problems(tmp), [])

    def test_a_missing_configuration_is_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            for rel in (*SHIPPED[1:], DOCKERFILE):
                dst = pathlib.Path(tmp) / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text((ROOT / rel).read_text())
            self.assertEqual(premise_problems(tmp),
                             ["polaris_web/Caddyfile: missing, so the statements name a configuration the tree "
                              "does not ship"])

    def test_a_statement_that_drops_a_name_is_found(self):
        vex = json.loads((ROOT / "vex.openvex.json").read_text())
        st = next(s for s in vex["statements"] if s["vulnerability"]["name"] == "GO-2026-6812")
        st["impact_statement"] = st["impact_statement"].replace("on_demand", "on-demand")
        self.assertEqual(statement_problems(vex), ["GO-2026-6812: the impact statement does not name on_demand"])
        st["impact_statement"] = st["impact_statement"].replace("on-demand", "on_demand")
        st["status"] = "under_investigation"
        self.assertEqual(statement_problems(vex), ["GO-2026-6812: status under_investigation"])
        st["status"] = "not_affected"
        st["impact_statement"] = st["impact_statement"].replace("Re-evaluate when", "Look again when")
        self.assertEqual(statement_problems(vex),
                         ["GO-2026-6812: the impact statement does not name Re-evaluate when"])
        st["impact_statement"] = st["impact_statement"].replace("Look again when", "Re-evaluate when")
        st["impact_statement"] = st["impact_statement"].replace(f"Caddy {CADDY_VERSION}", "Caddy")
        self.assertEqual(statement_problems(vex),
                         [f"GO-2026-6812: the impact statement does not name Caddy {CADDY_VERSION}"])
        vex["statements"].remove(st)
        self.assertEqual(statement_problems(vex), ["GO-2026-6812: 0 statements for polaris-caddy, not 1"])


if __name__ == "__main__":
    unittest.main()
