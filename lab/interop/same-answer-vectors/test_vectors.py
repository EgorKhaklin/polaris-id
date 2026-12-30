# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/interop/same-answer-vectors/test_vectors.py: the file is what its generator writes, its results hold under
other code, its runner fails when it should, and each of a list of wrong programs is noticed.

    python3 -m unittest test_vectors.py

The two classes that compare with this repository's own code are skipped in a copy of the folder.
"""
import ast
import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
IN_THE_REPOSITORY = os.path.isfile(os.path.join(ROOT, "MISSION.md"))


def _load(name, *folders):
    path = os.path.join(HERE, *folders, name + ".py")
    spec = importlib.util.spec_from_file_location("sav_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


make, runner, example = _load("make_vectors"), _load("run_vectors"), _load("example_adapter")
DOC = json.loads(_read("vectors.json"))
CASES = {case["id"]: case for case in DOC["cases"]}


def quiet(*_):
    pass


def run(ask, layers=None, without=(), doc=DOC):
    return runner.run(doc, ask, layers, without, say=quiet)


def wrong_rows(out):
    return [r["row"] for r in out["results"] if r["verdict"] is False]


def changed(a, b, at=()):
    """The paths at which two JSON values differ."""
    if isinstance(a, dict) and isinstance(b, dict):
        return sorted(p for k in set(a) | set(b)
                      for p in ([at + (k,)] if k not in a or k not in b else changed(a[k], b[k], at + (k,))))
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return sorted(p for i, (x, y) in enumerate(zip(a, b)) for p in changed(x, y, at + (i,)))
    return [] if type(a) is type(b) and a == b else [at]


def rows(layer):
    return [row for case in DOC["cases"] if case["layer"] == layer for row in runner.rows_of(case)]


class TheFile(unittest.TestCase):
    def test_it_is_what_the_generator_writes_twice_over(self):
        path = os.path.join(HERE, "make_vectors.py")
        with open(os.path.join(HERE, "vectors.json"), "rb") as fh:
            there = fh.read()
        for seed in ("1", "2"):
            made = subprocess.run([sys.executable, "-B", path], capture_output=True, check=True,
                                  env=dict(os.environ, PYTHONHASHSEED=seed)).stdout
            self.assertEqual(made, there)

    def test_the_cases(self):
        self.assertEqual([c["layer"] for c in DOC["cases"]], ["dcql"] * 10 + ["transcript"] * 10)
        self.assertEqual(len(CASES), 20)
        self.assertEqual([c["id"] for c in DOC["cases"] if c.get("control")], ["dcql-two-claims", "st-redirect", "st-page"])
        for case in DOC["cases"]:
            with self.subTest(case["id"]):
                self.assertIn(case["class"], ("spec", "policy"))
                self.assertIn(case["expected"], ("accept", "refuse", "ignore", "exact"))
                self.assertEqual("twin" in case, not case.get("control"))
                self.assertTrue(case["clauses"])
                for row in [case] + ([case["twin"]] if "twin" in case else []):
                    self.assertEqual(row["class"] == "policy", "policy" in row)
                    self.assertIn(row.get("policy"), [None, *DOC["policies"]])
                    self.assertLessEqual(set(row.get("needs", [])), set(DOC["needs"]))
                for clause in case["clauses"]:
                    self.assertIn(clause["ref"].rsplit(" s", 1)[0], DOC["documents"])
                    # An RFC has no errata draft here, and a sentence that only the draft has is not compared with itself.
                    self.assertEqual(clause["draft"] is None, not clause["ref"].startswith("OpenID4VP 1.0 s"))
                # No case rests on the draft alone.
                self.assertTrue(any(make.DRAFT not in clause["ref"] for clause in case["clauses"]))
        self.assertEqual({c["policy"] for c in DOC["cases"] if "policy" in c}, set(DOC["policies"]))
        self.assertEqual({n for c in DOC["cases"] for n in c.get("needs", [])}, set(DOC["needs"]))

    def test_every_transcript_names_what_it_needs(self):
        """The controls and the twins too: a program that answers one way of invocation only is not asked the other."""
        needs = {"direct_post.jwt": ["redirects"], "direct_post": ["redirects", "unencrypted-response"],
                 "fragment": ["redirects", "unencrypted-response", "fragment"], "dc_api.jwt": ["digital-credentials-api"],
                 "dc_api": ["digital-credentials-api", "unencrypted-response"]}
        for row in rows("transcript"):
            self.assertEqual(row["needs"], needs[row["input"]["response_mode"]], row["row"])
        self.assertFalse([row["row"] for row in rows("dcql") if "needs" in row])

    def test_a_should_is_never_graded_spec(self):
        """A case that rests on a SHOULD alone is a policy; a spec case quotes a MUST or a plain rule."""
        for case in DOC["cases"]:
            if any("SHOULD" in clause["text"] for clause in case["clauses"]):
                self.assertEqual(case["class"], "policy", case["id"])
            if case["class"] == "spec":
                self.assertTrue(any("MUST" in clause["text"] for clause in case["clauses"]), case["id"])

    def test_the_form_of_a_cbor_length_is_a_policy(self):
        """OpenID4VP names no serialization and RFC 8949 enforces none: the two cases say so, and so do their twins."""
        found = [row["row"] for row in rows("transcript") if row.get("policy") == "shortest-cbor-lengths"]
        self.assertEqual(found, ["st-nonce-of-23", "st-nonce-of-23+twin", "st-address-of-255", "st-address-of-255+twin"])
        for cid in ("st-nonce-of-23", "st-address-of-255"):
            self.assertEqual([c["ref"] for c in CASES[cid]["clauses"]],
                             ["RFC 8949 s4.1", "RFC 8949 s4.1", "OpenID4VP 1.0 sB.2.6.1"])
            self.assertIn("does not put the burden of enforcing this preference on either the encoder or decoder",
                          CASES[cid]["clauses"][1]["text"])
            self.assertIn("both must hash the same bytes", CASES[cid]["note"])

    def test_a_link_to_a_project_names_a_fixed_commit(self):
        for case in DOC["cases"]:
            for link in case["also_in"]:
                if link["url"].startswith("https://github.com/"):
                    self.assertRegex(link["url"], r"/blob/[0-9a-f]{40}/", case["id"])

    def test_a_twin_differs_by_its_one_change_only(self):
        q = ("dcql_query", "credentials", 0)
        self.assertEqual({cid: changed(c["input"], c["twin"]["input"]) for cid, c in CASES.items() if "twin" in c}, {
            "dcql-one-claim-missing": [q + ("claims", 1, "path", 0)],
            "dcql-one-query-not-met": [("dcql_query", "credentials", 1, "claims")],
            "dcql-no-option-met": [q + ("claim_sets", 1, 0)],
            "dcql-first-of-two-options": [q + ("claim_sets", 0, 0), q + ("claim_sets", 1, 0)],
            "dcql-unknown-property-top": [("dcql_query", "urn:example:unknown")],
            "dcql-unknown-property-inside": [q + ("urn:example:unknown",)],
            "dcql-value-of-other-type": [q + ("claims", 0, "values", 0)],
            "dcql-none-of-two-values": [q + ("claims", 0, "values", 1)],
            "dcql-claim-sets-without-claims": [q + ("claim_sets",)],
            "st-redirect-no-key": [("response_mode",)],
            "st-page-no-key": [("response_mode",)],
            "st-redirect-uri": [("redirect_uri",), ("response_mode",), ("response_uri",)],
            "st-nonce-of-23": [("nonce",)],
            "st-address-of-255": [("response_uri",)],
            "st-key-with-unknown-member": [("encryption_jwk", "urn:example:unknown")],
            "st-key-with-leading-zero": [("encryption_jwk", "x"), ("encryption_jwk", "y")],
            "st-page-key-with-leading-zero": [("encryption_jwk", "x"), ("encryption_jwk", "y")],
        })

    def test_the_cases_whose_twin_has_the_same_result(self):
        """The unknown thing is ignored, or a parameter's name is not part of the bytes; every other twin differs."""
        self.assertEqual([cid for cid, c in CASES.items() if "twin" in c and c["result"] == c["twin"]["result"]],
                         ["dcql-unknown-property-top", "dcql-unknown-property-inside", "st-redirect-uri",
                          "st-key-with-unknown-member"])

    def test_every_key_is_a_point_of_p256_with_full_coordinates(self):
        p = 2**256 - 2**224 + 2**192 + 2**96 - 1
        b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
        for row in rows("transcript"):
            raw = [base64.urlsafe_b64decode(row["input"]["encryption_jwk"][name] + "=") for name in ("x", "y")]
            self.assertEqual([len(r) for r in raw], [32, 32], row["row"])
            x, y = (int.from_bytes(r, "big") for r in raw)
            self.assertEqual((y * y - x**3 + 3 * x - b) % p, 0, row["row"])
        zero = CASES["st-key-with-leading-zero"]["input"]["encryption_jwk"]
        self.assertEqual(base64.urlsafe_b64decode(zero["x"] + "=")[0], 0)

    def test_the_readme_says_how_many_are_public_as_data(self):
        public = [cid for cid, c in CASES.items() if any(a["kind"] == "data" for a in c["also_in"])]
        self.assertEqual(public, ["dcql-two-claims", "dcql-one-claim-missing", "dcql-no-option-met",
                                  "dcql-none-of-two-values", "st-redirect", "st-page", "st-redirect-no-key",
                                  "st-page-no-key"])
        other = [cid for cid in public if not any(a["same"] == "values" for a in CASES[cid]["also_in"])]
        self.assertEqual(len(other), 6)
        self.assertIn("eight of the 20 cases are public as data, six of them with other inputs.",
                      " ".join(_read("README.md").split()))


class TheTranscriptAgain(unittest.TestCase):
    """The transcript values without the generator's encoder."""

    def test_the_two_examples_printed_in_the_specification(self):
        """OpenID4VP 1.0 Final, B.2.6.1 and B.2.6.2, copied from the text."""
        self.assertEqual(CASES["st-redirect"]["result"], {
            "info_hex": "847818783530395f73616e5f646e733a6578616d706c652e636f6d782b6578633767"
                        "426b786a7831726463397564527276654b7653734a4971383061766c58654c486847"
                        "7771744158204283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6"
                        "bd669047781c68747470733a2f2f6578616d706c652e636f6d2f726573706f6e7365",
            "session_transcript_hex": "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8e"
                                      "ed494cefdd9d95240d254b046b11b68013722aad38ac"})
        self.assertEqual(CASES["st-page"]["result"], {
            "info_hex": "837368747470733a2f2f6578616d706c652e636f6d782b6578633767426b786a7831"
                        "726463397564527276654b7653734a4971383061766c58654c486847777174415820"
                        "4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047",
            "session_transcript_hex": "83f6f682764f70656e4944345650444341504948616e646f7665725820fbece366f4"
                                      "212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a"})

    def test_three_values_with_the_cbor_written_by_hand(self):
        key = bytes.fromhex("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047")
        by_hand = {
            # array(4), text(24) in two bytes, text(23) in one byte (0x60 + 23 = 0x77), bytes(32), text(28)
            "st-nonce-of-23": b"\x84" b"\x78\x18x509_san_dns:example.com" b"\x77exc7gBkxjx1rdc9udRrveKv"
                              b"\x58\x20" + key + b"\x78\x1chttps://example.com/response",
            # text(255): 0x78 and the one byte ff
            "st-address-of-255": b"\x84" b"\x78\x18x509_san_dns:example.com"
                                 b"\x78\x2bexc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA"
                                 b"\x58\x20" + key + b"\x78\xffhttps://example.com/" + b"a" * 235,
            # the third element is the one byte f6, null
            "st-redirect-uri": b"\x84" b"\x78\x18x509_san_dns:example.com"
                               b"\x78\x2bexc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA"
                               b"\xf6" b"\x78\x1chttps://example.com/response",
        }
        for cid, info in by_hand.items():
            # array(3), null, null, array(2), text(17), bytes(32)
            whole = b"\x83\xf6\xf6\x82\x71OpenID4VPHandover\x58\x20" + hashlib.sha256(info).digest()
            self.assertEqual(CASES[cid]["result"], {"info_hex": info.hex(), "session_transcript_hex": whole.hex()})


@unittest.skipUnless(IN_THE_REPOSITORY, "a copy of the folder: the first set's code is not beside it")
class AgainstTheFirstSet(unittest.TestCase):
    """A second witness for every transcript value: the first set's functions, over cbor2. The test decides the null
    and the fourth element itself, by the response mode's name."""
    THIRD_IS_A_KEY = {"direct_post.jwt": True, "dc_api.jwt": True, "direct_post": False, "dc_api": False,
                      "fragment": False}
    FOURTH = {"direct_post.jwt": "response_uri", "direct_post": "response_uri", "fragment": "redirect_uri"}

    @classmethod
    def setUpClass(cls):
        import cbor2
        cls.cbor2 = cbor2
        cls.first = _load("make_mdoc_vectors", "..", "negative-vectors")

    def test_every_transcript_value(self):
        seen = 0
        for row in rows("transcript"):
            given, mode = row["input"], row["input"]["response_mode"]
            key = self.first.thumbprint(given["encryption_jwk"]) if self.THIRD_IS_A_KEY[mode] else None
            if mode in self.FOURTH:
                info = [given["client_id"], given["nonce"], key, given[self.FOURTH[mode]]]
                whole = self.first.redirect_transcript(*info)
            else:
                info = [given["origin"], given["nonce"], key]
                whole = self.first.dcapi_transcript(*info)
            self.assertEqual(row["result"], {"info_hex": self.cbor2.dumps(info).hex(),
                                             "session_transcript_hex": self.cbor2.dumps(whole).hex()}, row["row"])
            seen += 1
        self.assertEqual(seen, 18)

    def test_the_key_with_the_leading_zero_is_379_times_the_base_point(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        n = ec.derive_private_key(379, ec.SECP256R1()).public_key().public_numbers()
        jwk = CASES["st-key-with-leading-zero"]["input"]["encryption_jwk"]
        self.assertEqual([base64.urlsafe_b64decode(jwk[name] + "=") for name in ("x", "y")],
                         [n.x.to_bytes(32, "big"), n.y.to_bytes(32, "big")])


@unittest.skipUnless(IN_THE_REPOSITORY, "a copy of the folder: the package is not beside it")
class AgainstTheVerifier(unittest.TestCase):
    """The verifier's side of the same rules (packages/polaris-oid4vp), where it has one. It reads no claim_sets, and it
    builds a transcript only for an encrypted response."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(ROOT, "packages", "polaris-oid4vp"))
        try:
            from polaris_oid4vp import mdoc, verifier
        finally:
            sys.path.pop(0)
        cls.mdoc, cls.verifier = mdoc, verifier

    def test_dcql_results_answer_the_query_and_a_claim_more_or_fewer_does_not(self):
        held = DOC["settings"]["wallet"]["credentials"][0]["claims"]
        seen = []
        for row in rows("dcql"):
            queries = row["input"]["dcql_query"]["credentials"]
            q = queries[0]
            if len(queries) > 1 or "claims" not in q or "claim_sets" in q:
                continue
            seen.append(row["row"])
            asked = [self.verifier.claim_query({k: v for k, v in c.items() if k != "id"}) for c in q["claims"]]

            def refusal(names):
                return self.verifier.mdoc_query_refusal(asked, {(name,): held[name] for name in names})
            if not row["result"]["answer"]:
                # Nothing may be returned: the verifier refuses the claim asked for, with the value the wallet holds.
                self.assertIsNotNone(refusal([path[0] for path, _ in asked if path[0] in held]), row["row"])
                continue
            names = [path[0] for path in row["result"]["disclosed"]["q"]]
            self.assertIsNone(refusal(names), row["row"])
            self.assertIsNotNone(refusal(names[1:]), row["row"])
            self.assertIsNotNone(refusal(names + ["birthdate"]), row["row"])
        self.assertEqual(seen, ["dcql-two-claims", "dcql-one-claim-missing", "dcql-one-claim-missing+twin",
                                "dcql-unknown-property-top", "dcql-unknown-property-top+twin",
                                "dcql-unknown-property-inside", "dcql-unknown-property-inside+twin",
                                "dcql-value-of-other-type", "dcql-value-of-other-type+twin",
                                "dcql-none-of-two-values", "dcql-none-of-two-values+twin"])

    def test_transcripts_of_an_encrypted_response(self):
        seen = 0
        for row in rows("transcript"):
            given = row["input"]
            if not given["response_mode"].endswith(".jwt"):
                continue
            key = self.mdoc.jwk_thumbprint(given["encryption_jwk"])
            if "origin" in given:
                got = self.mdoc.dc_api_session_transcript(origin=given["origin"], nonce=given["nonce"], jwk_thumbprint=key)
            else:
                got = self.mdoc.redirect_session_transcript(client_id=given["client_id"], nonce=given["nonce"],
                                                            jwk_thumbprint=key, response_uri=given["response_uri"])
            self.assertEqual(got.hex(), row["result"]["session_transcript_hex"], row["row"])
            seen += 1
        self.assertEqual(seen, 14)


class WrongPrograms(unittest.TestCase):
    """Each named mistake, and exactly the rows that notice it."""
    NO_NULL = ["st-redirect-no-key", "st-page-no-key", "st-redirect-uri", "st-redirect-uri+twin"]
    NOT_HELD = ["dcql-one-claim-missing", "dcql-one-query-not-met", "dcql-no-option-met", "dcql-value-of-other-type",
                "dcql-none-of-two-values"]
    RED = {
        "an empty selection counts as met": NOT_HELD,
        "a partial credential is returned": NOT_HELD,
        "the last option is taken": ["dcql-first-of-two-options", "dcql-first-of-two-options+twin"],
        "only the first option is tried": ["dcql-no-option-met+twin"],
        "an unknown property is refused at the top": ["dcql-unknown-property-top"],
        "an unknown property is refused inside": ["dcql-unknown-property-inside"],
        "values are compared as text": ["dcql-value-of-other-type"],
        "values are not looked at": ["dcql-value-of-other-type", "dcql-none-of-two-values"],
        "only the type of a value is compared": ["dcql-none-of-two-values"],
        "only the first of values is compared": ["dcql-none-of-two-values+twin"],
        "every one of values has to match": ["dcql-none-of-two-values+twin"],
        "claim_sets without claims is overlooked": ["dcql-claim-sets-without-claims"],
        "no claims is read as all claims": ["dcql-one-query-not-met+twin", "dcql-claim-sets-without-claims+twin"],
        "a partial credential is returned, without claim_sets only": ["dcql-one-claim-missing"],
        "only the first credential query is read": ["dcql-one-query-not-met", "dcql-one-query-not-met+twin"],
        "a query that has no answer is left out": ["dcql-one-query-not-met"],
        "empty bytes stand for the null": NO_NULL,
        "the key is used whatever the mode": NO_NULL,
        "the key is used whatever the mode, on a page only": ["st-page-no-key"],
        "only response_uri is read": ["st-redirect-uri"],
        "a head of two bytes for 23": ["st-nonce-of-23"],
        "a head of three bytes for 255": ["st-address-of-255"],
        "use, alg and kid are hashed too": [
            "st-redirect", "st-page", "st-redirect-no-key+twin", "st-page-no-key+twin", "st-nonce-of-23",
            "st-nonce-of-23+twin", "st-address-of-255", "st-address-of-255+twin", "st-key-with-unknown-member",
            "st-key-with-unknown-member+twin",
            "st-key-with-leading-zero", "st-key-with-leading-zero+twin", "st-page-key-with-leading-zero",
            "st-page-key-with-leading-zero+twin"],
        "an unknown member of the key is hashed too": ["st-key-with-unknown-member"],
        "the leading zero byte is dropped": ["st-key-with-leading-zero", "st-page-key-with-leading-zero"],
        "the leading zero byte is dropped, on a page only": ["st-page-key-with-leading-zero"],
    }

    def test_each_mistake_is_noticed_by_its_rows(self):
        self.assertEqual(set(self.RED), {m for names in example.MISTAKES.values() for m in names})
        for layer, names in example.MISTAKES.items():
            for mistake in names:
                with self.subTest(mistake):
                    out = run(lambda case: example.adapter(case, mistake), [layer])
                    self.assertFalse(out["passed"])
                    self.assertEqual(wrong_rows(out), self.RED[mistake])

    def test_each_case_notices_a_mistake_the_controls_do_not(self):
        controls = {cid for cid, c in CASES.items() if c.get("control")}
        found = {row.split("+")[0] for red in self.RED.values() if not controls & set(red) for row in red}
        self.assertEqual(found, set(CASES) - controls)

    def test_two_mistakes_need_the_disclosed_claims(self):
        """An adapter that gives only `answer` passes with these two, and the run says those cases were judged on
        answer alone."""
        unseen = []
        for mistake in example.MISTAKES["dcql"]:
            def ask(case):
                return {"answer": example.adapter(case, mistake)["answer"]}
            if run(ask, ["dcql"])["passed"]:
                unseen.append(mistake)
        self.assertEqual(unseen, ["the last option is taken", "no claims is read as all claims"])


class TheRunner(unittest.TestCase):
    def main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = runner.main([os.path.join(HERE, "vectors.json"), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_the_example_adapter_as_a_file_and_as_a_command(self):
        path = os.path.join(HERE, "example_adapter.py")
        for how in (["--adapter", path], ["--command", '"%s" -B "%s"' % (sys.executable, path)]):
            code, out, err = self.main(*how)
            self.assertEqual((code, err), (0, ""))
            self.assertTrue(out.endswith("20 cases: 20 judged in full, 0 only on answer, 0 not judged; 17 twins judged\n"
                                         "done\n"), out)

    def test_an_adapter_may_hold_a_dataclass_whose_annotations_are_text(self):
        """`dataclasses` looks the adapter's module up by its name."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "held.py")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("from __future__ import annotations\nimport sys\nfrom dataclasses import dataclass\n\n"
                         "sys.path.insert(0, %r)\nimport example_adapter\n\n\n@dataclass\nclass Held:\n    case: dict\n\n\n"
                         "def adapter(case):\n    return example_adapter.adapter(Held(case).case)\n" % HERE)
            code, out, err = self.main("--adapter", path)
            self.assertEqual((code, err), (0, ""))

    def test_the_controls_run_first_in_each_layer(self):
        self.assertEqual([r["row"] for r in run(example.adapter, ["dcql"])["results"]][:1], ["dcql-two-claims"])
        doc = dict(DOC, cases=DOC["cases"][::-1])
        order = [r["row"] for r in run(example.adapter, doc=doc)["results"]]
        self.assertEqual(order[:2], ["st-page", "st-redirect"])
        self.assertEqual(order[18], "dcql-two-claims")

    def test_only_on_answer_is_counted(self):
        out = run(lambda case: {"answer": example.adapter(case)["answer"]}, ["dcql"])
        self.assertTrue(out["passed"])
        self.assertEqual((len(out["full"]), len(out["answer"]), len(out["not_judged"])), (0, 10, 10))

    def test_a_program_for_one_way_of_invocation_only(self):
        """It raises on every request of the other way. It says so, and passes on the rest."""
        encrypted_only = ["unencrypted-response", "fragment"]
        for lacks, prefix, full in (("digital-credentials-api", ("direct_post", "fragment"), (7, 5)),
                                    ("redirects", ("dc_api",), (3, 2))):
            for without, count in zip(([lacks], [lacks] + encrypted_only), full):
                def ask(case):
                    mode = case["input"]["response_mode"]
                    if not mode.startswith(prefix) or (len(without) > 1 and not mode.endswith(".jwt")):
                        raise NotImplementedError("this program does not answer %s" % mode)
                    return example.adapter(case)
                out = run(ask, ["transcript"], without)
                self.assertTrue(out["passed"], (without, out["problems"]))
                self.assertEqual(len(out["full"]), count, without)
                self.assertFalse(run(ask, ["transcript"], without[1:])["passed"])

    def test_a_program_for_encrypted_responses_only(self):
        """It raises on every other mode, and is not judged there."""
        def ask(case):
            if not case["input"]["response_mode"].endswith(".jwt"):
                raise ValueError("this program reads encrypted responses only")
            return example.adapter(case)
        out = run(ask, ["transcript"], ["unencrypted-response", "fragment"])
        self.assertTrue(out["passed"], out["problems"])
        self.assertEqual((len(out["full"]), len(out["not_judged"])), (7, 13))
        self.assertFalse(run(ask, ["transcript"])["passed"])

    def test_a_policy_chosen_otherwise_is_not_failed_and_a_spec_twin_still_counts(self):
        def ask(case):
            return example.adapter(case, "claim_sets without claims is overlooked")
        out = run(ask, ["dcql"], ["malformed-query-refused"])
        self.assertTrue(out["passed"], out["problems"])
        self.assertIn("dcql-claim-sets-without-claims (malformed-query-refused; its twin was judged)", out["not_judged"])
        out = run(lambda case: example.adapter(case, "no claims is read as all claims"), ["dcql"], ["malformed-query-refused"])
        self.assertEqual(wrong_rows(out), ["dcql-one-query-not-met+twin", "dcql-claim-sets-without-claims+twin"])

    def test_a_program_with_another_form_of_a_cbor_length_says_so_and_is_not_judged_there(self):
        for mistake, cid in (("a head of two bytes for 23", "st-nonce-of-23"),
                             ("a head of three bytes for 255", "st-address-of-255")):
            def ask(case):
                return example.adapter(case, mistake)
            self.assertEqual(wrong_rows(run(ask, ["transcript"])), [cid])
            out = run(ask, ["transcript"], ["shortest-cbor-lengths"])
            self.assertTrue(out["passed"], out["problems"])
            self.assertEqual((len(out["full"]), len(out["not_judged"])), (8, 12))

    def test_no_answer_is_never_a_refusal(self):
        def raises(case):
            raise RuntimeError("broken")
        for ask in (raises, lambda case: None, lambda case: {}, lambda case: {"answer": None},
                    lambda case: {"answer": {}, "disclosures": {}}, lambda case: "refused"):
            out = run(ask, ["dcql"])
            self.assertEqual(len(wrong_rows(out)), 19)
        for line in ("false", "true", "no-such-command-here"):
            code, _, err = self.main("--layer", "dcql", "--command", line)
            self.assertEqual(code, 1)
            self.assertIn("case dcql-no-option-met has another answer", err)

    def test_an_adapter_that_ends_the_program_fails_the_run(self):
        """sys.exit(0) in an adapter, or in a program loaded without a main guard, is no answer and never exit 0."""
        with tempfile.TemporaryDirectory() as tmp:
            for body, expected in (("import sys\ndef adapter(case):\n    sys.exit(0)\n", 1), ("import sys\nsys.exit(0)\n", 2)):
                path = os.path.join(tmp, "ends_%d.py" % expected)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(body)
                done = subprocess.run([sys.executable, "-B", os.path.join(HERE, "run_vectors.py"),
                                       os.path.join(HERE, "vectors.json"), "--adapter", path], capture_output=True, text=True)
                self.assertEqual(done.returncode, expected, done.stdout + done.stderr)
                self.assertNotIn("done", done.stdout.split())
                self.assertIn("SystemExit", done.stdout + done.stderr)

    def test_a_query_id_without_a_path_may_be_left_out_or_empty(self):
        def empty_list(case):
            got = example.adapter(case)
            return dict(got, disclosed={"q": []}) if got.get("answer") == {} else got

        def left_out(case):
            got = example.adapter(case)
            return dict(got, disclosed={k: v for k, v in got["disclosed"].items() if v}) if "disclosed" in got else got
        for ask in (empty_list, left_out):
            out = run(ask, ["dcql"])
            self.assertTrue(out["passed"], out["problems"])
        # A claim that is there or not still counts.
        out = run(lambda case: dict(example.adapter(case), disclosed={}), ["dcql"])
        self.assertIn("control dcql-two-claims has another answer", out["problems"])
        out = run(lambda case: {"answer": {}, "disclosed": {"q": [["given_name"]]}}, ["dcql"])
        self.assertIn("dcql-one-claim-missing", wrong_rows(out))

    def test_a_program_that_refuses_everything_fails_on_the_control(self):
        out = run(lambda case: {"answer": {}}, ["dcql"])
        self.assertIn("control dcql-two-claims has another answer", out["problems"])

    def test_a_control_alone_or_a_twin_alone_fails_the_run(self):
        for wrong in ("st-page", "st-nonce-of-23+twin"):
            def ask(case):
                got = example.adapter(case)
                if case["id"] == wrong:
                    got["session_transcript_hex"] = "00"
                return got
            out = run(ask, ["transcript"])
            self.assertEqual((out["passed"], wrong_rows(out)), (False, [wrong]))

    def test_a_layer_that_judged_only_its_controls_fails(self):
        doc = dict(DOC, cases=[c for c in DOC["cases"] if c.get("control") or c["layer"] == "dcql"])
        self.assertEqual(run(example.adapter, doc=doc)["problems"],
                         ["layer transcript judged nothing beyond its controls"])
        doc = dict(DOC, cases=[c for c in DOC["cases"] if c.get("control") or "unencrypted-response" in c.get("needs", [])])
        out = run(example.adapter, ["transcript"], ["unencrypted-response"], doc=doc)
        self.assertEqual(out["problems"], ["layer transcript judged nothing beyond its controls"])

    def test_a_layer_that_judged_none_of_its_controls_fails(self):
        """Every other case is still judged here, so only the missing controls can fail the run."""
        doc = copy.deepcopy(DOC)
        for case in doc["cases"]:
            if case.get("control"):
                case["needs"] = ["fragment"]
        out = run(example.adapter, ["dcql"], ["fragment"], doc=doc)
        self.assertEqual(out["problems"], ["layer dcql judged none of its controls"])

    def test_a_file_with_no_cases_no_control_or_no_twin_fails(self):
        self.assertEqual(run(example.adapter, doc=dict(DOC, cases=[]))["problems"], ["the run judged nothing"])
        doc = dict(DOC, cases=[c for c in DOC["cases"] if not c.get("control")])
        self.assertEqual(run(example.adapter, doc=doc)["problems"],
                         ["layer dcql has no control", "layer transcript has no control"])
        doc = copy.deepcopy(DOC)
        del doc["cases"][1]["twin"]
        self.assertEqual(run(example.adapter, doc=doc)["problems"], ["case dcql-one-claim-missing has no twin"])

    def test_the_adapter_never_sees_the_result_and_cannot_change_the_case(self):
        before = copy.deepcopy(DOC)

        def ask(case):
            self.assertEqual(set(case), {"id", "layer", "input", "settings"})
            got = example.adapter(case)
            case["input"].clear()
            case["settings"].clear()
            return got
        self.assertTrue(run(ask)["passed"])
        self.assertEqual(DOC, before)

    def test_a_name_nobody_defined_stops_the_run(self):
        path = os.path.join(HERE, "example_adapter.py")
        for more in (["--without", "encryption"], ["--layer", "cbor"]):
            code, out, err = self.main("--adapter", path, *more)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("could not start", err)

    def test_the_results_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "results.json")
            code, _, _ = self.main("--adapter", os.path.join(HERE, "example_adapter.py"), "--json", path)
            with open(path, encoding="utf-8") as fh:
                saved = json.load(fh)
        self.assertEqual((code, saved["passed"], saved["vectors"], len(saved["results"])), (0, True, "0.1.0", 37))

    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "Python 3.9 has no list of its own modules")
    def test_the_folder_needs_the_standard_library_only(self):
        for name in ("run_vectors.py", "make_vectors.py", "example_adapter.py"):
            for node in ast.walk(ast.parse(_read(name))):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) else []
                for module in names:
                    self.assertIn(module.split(".")[0], sys.stdlib_module_names, name)


class TheReadme(unittest.TestCase):
    """The README's own commands and its own adapter, in a copy of the folder."""

    def test_it_names_the_classes_of_the_file_and_the_id_of_a_twin(self):
        text = _read("README.md")
        line, = [line for line in text.splitlines() if line.startswith("| `class` |")]
        named = re.findall(r"`([a-z-]+)`: ", line)
        self.assertEqual(set(named), {row["class"] for layer in ("dcql", "transcript") for row in rows(layer)})
        asked = []

        def ask(case):
            asked.append(case["id"])
            return example.adapter(case)
        self.assertTrue(run(ask)["passed"])
        twin, = re.findall(r"`([a-z0-9-]+\+twin)`", text)
        self.assertIn(twin, asked)
        # The last line a run prints is `done`; the count stands above it.
        self.assertNotIn("It ends `20 cases", text)

    def test_the_walk(self):
        text = _read("README.md")
        blocks = re.findall(r"```(\w+)\n(.*?)```", text, re.S)
        adapter = [body for kind, body in blocks if kind == "python"]
        self.assertEqual(len(adapter), 1)
        self.assertLessEqual(len([line for line in adapter[0].splitlines() if line.strip()]), 5)
        commands = [line for kind, body in blocks if kind == "bash" for line in body.splitlines()]
        self.assertEqual(len(commands), 3)
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("vectors.json", "run_vectors.py", "example_adapter.py"):
                shutil.copy(os.path.join(HERE, name), tmp)
            with open(os.path.join(tmp, "my_adapter.py"), "w", encoding="utf-8") as fh:
                fh.write(adapter[0])
            counts = []
            for command in commands:
                self.assertTrue(command.startswith("python3 run_vectors.py "), command)
                done = subprocess.run([sys.executable, "-B"] + command.split()[1:], cwd=tmp, capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, command + "\n" + done.stdout + done.stderr)
                self.assertTrue(done.stdout.endswith("\ndone\n"), command)
                counts.append([line for line in done.stdout.splitlines() if line.startswith("20 cases: ")])
        # What each command prints is what the README says it prints, in the same order.
        self.assertEqual([line for line, in counts], re.findall(r"`(20 cases: [^`]*)`", text))


if __name__ == "__main__":
    unittest.main()
