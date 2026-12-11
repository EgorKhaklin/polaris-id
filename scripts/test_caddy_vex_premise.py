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
    plugins = [m.group(1) for line in lines
               for m in re.finditer(r"(?<![\w-])--with(?:\s+|=)(\S+)", line.split("#", 1)[0])]
    if sorted(plugins) != sorted(PLUGINS):
        out.append(f"{DOCKERFILE}: compiles the plugins {plugins or 'none'}, but the go-jose v3 statements in "
                   f"vex.openvex.json were measured with {list(PLUGINS)}: re-run the reachability study")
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
            self.assertIn("compiles the plugins none", found[1])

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
