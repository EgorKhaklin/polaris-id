# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The OpenID4VP conformance drill's own logic, without a suite (2026-12-17).

The drill runs against the OpenID Foundation's suite, which no unit test starts. What it decides
before and after the suite is tested here: which modules `--only` selects (a selection of none
exits 2, not "0 of 0 modules clean" and 0), the prefix the suite writes its status lists under,
the sd_jwt_vc verifier it builds from a serve command line (the shipped same-key status path,
not its own resolver), and the decisive trace that holds each module's verdict to the fetches
it rests on.

    python3 -m unittest test_oid4vp_conformance_drill      (from scripts/)
"""
import base64
import contextlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
_spec = importlib.util.spec_from_file_location("oid4vp_conformance_drill",
                                               HERE / "polaris-oid4vp-conformance-drill.py")
drill = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(drill)

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
from polaris_oid4vp import status as S  # noqa: E402
from polaris_oid4vp import status_fetch  # noqa: E402

LOCAL = "https://localhost:8443"
HOSTED = "https://www.certification.openid.net"
#: A list URI of the form the local suite writes (`_STATUS_PATH`), under its public name.
LIST_URI = "https://%s:8443/test/a/polaris-verifier-1a2b/statuslists/AbC123" % drill.SUITE_PUBLIC_HOST
JWT = status_fetch.STATUS_LIST_JWT
CWT = status_fetch.STATUS_LIST_CWT


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def status_list_jwt(key, uri, statuses=(0, 1)):
    """A Token Status List JWT for `uri`, one bit per entry, signed ES256 with `key`."""
    now = int(time.time())
    header = {"alg": "ES256", "typ": "statuslist+jwt"}
    payload = {"sub": uri, "iat": now - 10, "exp": now + 3600, "ttl": 600,
               "status_list": {"bits": 1, "lst": S.encode_status_list(list(statuses), 1)}}
    signing_input = "%s.%s" % (b64u(json.dumps(header).encode()), b64u(json.dumps(payload).encode()))
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return ("%s.%s" % (signing_input, b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big")))).encode()


def ca_pem():
    """A self-signed CA certificate, PEM: what --suite-ca names, for a TLS context to load."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "drill test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


def main_of(*argv):
    """(exit code, stderr) of the drill's main() on `argv`, nothing past its checks allowed to run."""
    err = io.StringIO()
    with mock.patch.object(drill, "build_pki", side_effect=AssertionError("ran past the checks")), \
            contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        return drill.main(list(argv)), err.getvalue()


class OnlySelects(unittest.TestCase):

    def test_none_selects_every_module_in_the_plans_order(self):
        for fmt, modules in drill.FORMATS.items():
            with self.subTest(fmt):
                self.assertEqual(drill.select_modules(modules, None), list(modules))

    def test_a_full_or_short_name_selects_that_module_in_the_plans_order(self):
        got = drill.select_modules(drill.MODULES, "wrong-vct,oid4vp-1final-verifier-happy-flow")
        self.assertEqual([m for m, _ in got], ["oid4vp-1final-verifier-happy-flow",
                                               "oid4vp-1final-verifier-wrong-vct"])

    def test_a_name_no_module_has_is_refused_by_name(self):
        with self.assertRaises(ValueError) as caught:
            drill.select_modules(drill.MDOC_MODULES, "happy-flow,wrong-vct")
        self.assertIn("--only names wrong-vct, which no module of this plan has", str(caught.exception))

    def test_a_selection_of_none_is_refused(self):
        for only in ("", ",", " , "):
            with self.subTest(only=only), self.assertRaises(ValueError) as caught:
                drill.select_modules(drill.MODULES, only)
            self.assertIn("selects no module", str(caught.exception))

    def test_main_exits_2_before_anything_runs(self):
        """Found in review, 2026-12-17: `--only` matching nothing ran 0 of 0 modules and exited
        0. Now main exits 2 before the PKI, the suite or the listener; the twin, a selection that
        names a module, goes on to the next check (here: a local suite needs --suite-ca)."""
        for only in ("no-such-module", "oid4vp-1final-verifier-happy-flowx", ""):
            with self.subTest(only=only):
                rc, err = main_of("--only", only)
                self.assertEqual(rc, 2, err)
                self.assertTrue(err.startswith("--only "), err)
        rc, err = main_of("--only", "happy-flow")
        self.assertEqual(rc, 2, err)
        self.assertNotIn("--only", err)
        self.assertIn("a suite on this machine needs --suite-ca", err)


class HarnessStatusIsExplicit(unittest.TestCase):

    def test_harness_status_is_refused_where_a_plan_is_published_or_for_iso_mdl(self):
        for argv in (("--harness-status", "--certification"),
                     ("--harness-status", "--credential-format", "iso_mdl", "--suite-ca", "ca.pem")):
            with self.subTest(argv=argv):
                rc, err = main_of(*argv)
                self.assertEqual(rc, 2, err)
                self.assertIn("--harness-status is for an sd_jwt_vc run outside --certification", err)

    def test_a_local_suite_without_suite_ca_names_both_ways_on(self):
        rc, err = main_of()
        self.assertEqual(rc, 2, err)
        self.assertIn("needs --suite-ca", err)
        self.assertIn("--harness-status", err)
        rc, err = main_of("--credential-format", "iso_mdl")
        self.assertEqual(rc, 2, err)
        self.assertNotIn("--harness-status", err)

    def test_a_hosted_suite_needs_no_suite_ca(self):
        # It goes on to the PKI, which main_of forbids: past every check.
        with self.assertRaises(AssertionError):
            main_of("--suite", HOSTED)


class SuiteStatusPrefix(unittest.TestCase):

    def test_the_prefix_is_where_the_suite_writes_its_lists(self):
        self.assertEqual(drill.suite_status_prefix(LOCAL),
                         "https://%s:8443/test/a/" % drill.SUITE_PUBLIC_HOST)
        self.assertEqual(drill.suite_status_prefix("https://127.0.0.1:8443"),
                         "https://%s:8443/test/a/" % drill.SUITE_PUBLIC_HOST)
        self.assertEqual(drill.suite_status_prefix(HOSTED), "https://www.certification.openid.net/test/a/")
        self.assertEqual(drill.suite_status_prefix("https://suite.example:9000"),
                         "https://suite.example:9000/test/a/")

    def test_the_prefix_covers_a_list_the_suite_writes_and_nothing_beside_it(self):
        authority = S.SameKeyAuthority(drill.suite_status_prefix(LOCAL), "test")
        self.assertTrue(drill._STATUS_PATH.match(LIST_URI.split(":8443", 1)[1]))
        self.assertTrue(authority.covers(LIST_URI))
        for other in ("https://%s:8444/test/a/x/statuslists/A" % drill.SUITE_PUBLIC_HOST,
                      "https://elsewhere.example:8443/test/a/x/statuslists/A",
                      "https://%s:8443/other/a/x/statuslists/A" % drill.SUITE_PUBLIC_HOST):
            with self.subTest(other):
                self.assertFalse(authority.covers(other))


class SdJwtVerifierReadsTheShippedSameKeyPath(unittest.TestCase):
    """The verifier the drill builds for sd_jwt_vc is serve's: its status resolver is the
    same-key one `_status_options` makes over the fetch `sd_jwt_verifier` installed first, and it
    counts a list only under the suite's prefix and only under the key that verified the
    credential. The shipped `fetch_status_list` is a mock here, put in place before the build as
    a run finds the real one, so each test sees what the run would hand it: the uri, the media
    type and, for a suite on this machine only, the two seams; and the row the run records."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-runner-test-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        self.key = ec.generate_private_key(ec.SECP256R1())
        numbers = self.key.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "suite-issuer",
                    "x": b64u(numbers.x.to_bytes(32, "big")), "y": b64u(numbers.y.to_bytes(32, "big")),
                    "d": "never-read"}
        self.cafile = self.tmp / "suite-ca.pem"
        self.cafile.write_bytes(ca_pem())
        self.calls = []
        original = status_fetch.fetch_status_list
        self.addCleanup(setattr, status_fetch, "fetch_status_list", original)
        trace = list(drill.TRACE)
        self.addCleanup(drill.TRACE.__setitem__, slice(None), trace)

        def shipped(uri, accept=JWT, **seams):
            self.calls.append((uri, accept, sorted(seams)))
            return status_list_jwt(self.key, uri)
        self.shipped = shipped
        drill.build_pki(self.tmp)
        self.build(LOCAL)

    def build(self, suite):
        """sd_jwt_verifier for `suite`, on a fresh run: the shipped fetch in place, TRACE empty."""
        status_fetch.fetch_status_list = self.shipped
        del drill.TRACE[:]
        self.verifier, self.command, self.seams = drill.sd_jwt_verifier(
            self.tmp, suite, self.jwk, str(self.cafile))
        self.resolver = self.verifier.status_resolver

    def fetched(self):
        return [row[:3] for row in drill.TRACE if row[0] == "fetch"]

    def test_the_command_is_serves_with_the_same_key_prefix(self):
        prefix = self.command[self.command.index("--status-same-key-prefix") + 1]
        self.assertEqual(prefix, drill.suite_status_prefix(LOCAL))
        written = json.loads((self.tmp / "issuer-jwks.json").read_text())
        self.assertEqual(written, {"keys": [{k: v for k, v in self.jwk.items() if k != "d"}]})
        self.assertIs(getattr(self.resolver, "takes_credential_key", False), True)
        self.assertIn("the CA at %s alone" % self.cafile, self.seams)

    def test_a_list_under_the_prefix_is_read_under_the_credentials_key(self):
        for idx, status in ((0, 0), (1, 1)):
            with self.subTest(idx=idx):
                state = self.resolver(uri=LIST_URI, idx=idx, issuer="https://issuer.example",
                                      credential_key=self.key.public_key())
                self.assertEqual((state["checked"], state["status"], state["authority"], state["fresh"]),
                                 (True, status, "same_key", True), state)
        self.assertEqual(self.calls, [(LIST_URI, JWT, ["connect", "context"])] * 2)
        self.assertEqual(self.fetched(), [("fetch", LIST_URI, JWT)] * 2)

    def test_another_key_or_another_place_is_not_counted(self):
        other = ec.generate_private_key(ec.SECP256R1()).public_key()
        state = self.resolver(uri=LIST_URI, idx=1, issuer="https://issuer.example", credential_key=other)
        self.assertIs(state["checked"], False, state)
        outside = "https://elsewhere.example:8443/test/a/x/statuslists/A"
        state = self.resolver(uri=outside, idx=1, issuer="https://issuer.example",
                              credential_key=self.key.public_key())
        self.assertIs(state["checked"], False, state)
        self.assertNotIn(outside, [uri for uri, _, _ in self.calls])

    def test_a_hosted_suite_gets_the_shipped_fetch_with_no_seam_and_recorded(self):
        """The hosted run's branch, which no local run reaches: the shipped function as it is
        (its own trust store and public-address connect), each list it returns in TRACE."""
        self.build(HOSTED)
        self.assertTrue(self.seams.startswith("no seam"), self.seams)
        uri = drill.suite_status_prefix(HOSTED) + "polaris-verifier-1a2b/statuslists/AbC123"
        state = self.resolver(uri=uri, idx=1, issuer="https://issuer.example",
                              credential_key=self.key.public_key())
        self.assertEqual((state["checked"], state["status"], state["authority"]),
                         (True, 1, "same_key"), state)
        self.assertEqual(self.calls, [(uri, JWT, [])])
        self.assertEqual(self.fetched(), [("fetch", uri, JWT)])


def verdict(http, authentic, code=None, **rev):
    return ("verdict", http, types.SimpleNamespace(authentic=authentic, code=code, revocation=rev))


def checked(status, authority="same_key", uri=LIST_URI):
    return dict(state="checked", status=status, fresh=True, stale=False, authority=authority, uri=uri)


class DecisiveTraceForSdJwtVc(unittest.TestCase):

    def judged(self, module, seen, basis="same_key"):
        return drill.decisive("oid4vp-1final-verifier-" + module, seen, "sd_jwt_vc", basis)[0]

    def test_a_revoked_credential_is_refused_on_its_own_list_under_the_runs_basis(self):
        fetched = ("fetch", LIST_URI, JWT, 300)
        self.assertTrue(self.judged("present-revoked-credential",
                                    [fetched, verdict(400, False, "revoked", **checked(1))]))
        for label, seen, basis in (
                ("another basis", [fetched, verdict(400, False, "revoked", **checked(1, "HARNESS"))], "same_key"),
                ("the harness run's basis", [fetched, verdict(400, False, "revoked", **checked(1))], "HARNESS"),
                ("nothing fetched", [verdict(400, False, "revoked", **checked(1))], "same_key"),
                ("fetched as a CWT", [("fetch", LIST_URI, CWT, 300),
                                      verdict(400, False, "revoked", **checked(1))], "same_key"),
                ("another list", [("fetch", LIST_URI + "x", JWT, 300),
                                  verdict(400, False, "revoked", **checked(1))], "same_key"),
                ("status 0", [fetched, verdict(400, False, "revoked", **checked(0))], "same_key"),
                ("refused for something else", [fetched, verdict(400, False, "kb_jwt", **checked(1))], "same_key"),
                ("two verdicts", [fetched, verdict(400, False, "revoked", **checked(1)),
                                  verdict(400, False, "revoked", **checked(1))], "same_key")):
            with self.subTest(label):
                self.assertFalse(self.judged("present-revoked-credential", seen, basis))

    def test_a_current_credential_is_accepted_on_a_checked_zero_or_on_no_list(self):
        fetched = ("fetch", LIST_URI, JWT, 300)
        self.assertTrue(self.judged("happy-flow", [fetched, verdict(200, True, **checked(0))]))
        self.assertTrue(self.judged("happy-flow", [verdict(200, True, state="no_status_claim")]))
        self.assertFalse(self.judged("happy-flow", [fetched, verdict(200, True, **checked(0, "HARNESS"))]))
        self.assertFalse(self.judged("happy-flow", [verdict(200, True, state="unreachable")]))
        self.assertTrue(self.judged("present-credential-without-status",
                                    [verdict(200, True, state="no_status_claim")]))
        self.assertFalse(self.judged("present-credential-without-status",
                                     [fetched, verdict(200, True, state="no_status_claim")]))

    def test_another_negative_module_is_a_refusal(self):
        self.assertTrue(self.judged("invalid-kb-jwt-signature", [verdict(400, False, "kb_jwt")]))
        self.assertFalse(self.judged("invalid-kb-jwt-signature", [verdict(200, True, state="no_status_claim")]))

    def test_the_judge_runs_on_the_published_release(self):
        """The weekly canary runs this drill on polaris-oid4vp from PyPI, whose status_fetch
        (1.4.0) names no STATUS_LIST_JWT: the sd_jwt_vc judge read it and the run died with an
        AttributeError (found 2026-12-17, the canary's form run locally). The drill names the
        media type itself, and it is the package's."""
        self.assertEqual(drill.STATUS_LIST_JWT, status_fetch.STATUS_LIST_JWT)
        seen = [("fetch", LIST_URI, JWT, 300), verdict(400, False, "revoked", **checked(1, "HARNESS"))]
        with mock.patch.dict(status_fetch.__dict__):
            del status_fetch.__dict__["STATUS_LIST_JWT"]
            self.assertTrue(self.judged("present-revoked-credential", seen, "HARNESS"))

    def test_iso_mdl_is_judged_as_before(self):
        fetched = ("fetch", LIST_URI, status_fetch.IDENTIFIER_LIST_CWT, 300)
        rev = dict(checked(1, authority="iaca"), mechanism="identifier_list")
        self.assertTrue(drill.decisive("oid4vp-1final-verifier-present-credential-on-identifier-list",
                                       [fetched, verdict(400, False, "revoked", **rev)])[0])


if __name__ == "__main__":
    unittest.main()
