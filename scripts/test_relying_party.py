# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_relying_party.py — the relying-party verifier (holder<->verifier flow, PE follow-up).

Drives the decision logic of scripts/polaris-relying-party.py with injected
authenticity and status verdicts (no crypto, no server), so the ACCEPT/REJECT/
PROVISIONAL combinations and the duress-deniability property are covered in the
suite. The full real-ML-DSA issue->pack->wallet->relying-party flow runs where
liboqs and a database are present."""
import base64
import contextlib
import http.server
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)


def _load_rp():
    spec = importlib.util.spec_from_file_location(
        "polaris_relying_party", os.path.join(_HERE, "polaris-relying-party.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class _RealWrapperRule:
    """What every stubbed verifier below keeps of the real one: the rule about the wrapper."""
    wrapper_refusal = staticmethod(_load_rp()._load_verifier().wrapper_refusal)


class RelyingPartyDecisionTests(unittest.TestCase):
    def setUp(self):
        self.rp = _load_rp()
        self.verdict = {"signature_valid": True, "issuer_trusted": None, "note": None}
        outer = self

        class _StubVerifier(_RealWrapperRule):
            def verify_pack(self, pack, anchor_keys=None):
                return outer.verdict

            def _load_anchor(self, path):
                return []
        # Inject the stubbed detached verifier so we control authenticity.
        self.rp._load_verifier = lambda: _StubVerifier()

    def _present(self, code=None):
        return {"format": "polaris-presentation/1",
                "credential": {"token_id": 42, "token_value": "T"},
                "presented_code": code}

    @staticmethod
    def _status(active):
        return lambda credential: {"currently_authoritative": active,
                                   "status": "ACTIVE" if active else "REVOKED"}

    def test_status_is_asked_by_the_signed_serial_not_the_presentations_token_id(self):
        """The review of 2026-09-30: the status was asked by the presentation's `token_id`,
        which nothing signs, so a holder who edited it to another credential's id read that
        credential's ACTIVE and a revoked credential was accepted. The checker is handed the
        credential itself, whose token_value the issuer signed."""
        asked = []

        def issuer(credential):
            asked.append(credential)
            active = credential.get("token_value") != "REVOKED-T"
            return {"currently_authoritative": active, "status": "ACTIVE" if active else "REVOKED"}
        edited = {"format": "polaris-presentation/1",
                  "credential": {"token_id": 8, "token_value": "REVOKED-T"}}
        v = self.rp.verify_presentation(edited, status_checker=issuer)
        self.assertEqual((v["decision"], asked), ("reject", [edited["credential"]]))

    def test_accept_when_authentic_and_active(self):
        v = self.rp.verify_presentation(self._present(), status_checker=self._status(True))
        self.assertEqual(v["decision"], "accept")

    def test_reject_when_authentic_but_revoked(self):
        v = self.rp.verify_presentation(self._present(), status_checker=self._status(False))
        self.assertEqual(v["decision"], "reject")
        self.assertTrue(v["authentic"])  # the signature is still genuine; it is just not current

    def test_reject_when_not_authentic(self):
        self.verdict = {"signature_valid": False, "issuer_trusted": None, "note": "tampered"}
        v = self.rp.verify_presentation(self._present(), status_checker=self._status(True))
        self.assertEqual(v["decision"], "reject")

    def test_reject_when_issuer_untrusted(self):
        self.verdict = {"signature_valid": True, "issuer_trusted": False, "note": None}
        v = self.rp.verify_presentation(self._present(), status_checker=self._status(True))
        self.assertEqual(v["decision"], "reject")

    def test_provisional_when_offline(self):
        v = self.rp.verify_presentation(self._present(), status_checker=None)
        self.assertEqual(v["decision"], "provisional")  # authentic, but status unverified

    def test_duress_presentation_is_indistinguishable_in_the_decision(self):
        normal = self.rp.verify_presentation(self._present(code="real-code"),
                                             status_checker=self._status(True))
        duress = self.rp.verify_presentation(self._present(code="duress-code"),
                                             status_checker=self._status(True))
        # The relying party cannot tell a duress presentation from a normal one.
        self.assertEqual(normal["decision"], duress["decision"])
        self.assertEqual(normal["decision"], "accept")
        self.assertEqual(sorted(normal), sorted(duress))
        self.assertTrue(normal["presented_code_present"] and duress["presented_code_present"])



class _Issuer(http.server.ThreadingHTTPServer):
    """A stand-in issuer on 127.0.0.1: answers from a route table and records each request."""

    def __init__(self, routes):
        self.routes, self.seen = routes, []
        super().__init__(("127.0.0.1", 0), _IssuerHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.server_address[1]


class _IssuerHandler(http.server.BaseHTTPRequestHandler):
    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.command, self.path, dict(self.headers), body))
        route = self.server.routes.get((self.command, self.path))
        code, payload = route(self.headers, body) if callable(route) else route or (404, {"error": "no route"})
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _answer

    def log_message(self, *args):
        pass


class RelyingPartyCommandLineTests(unittest.TestCase):
    """The command a relying party runs: it reads the presentation, reaches the issuer (plainly
    or as an OAuth client), and exits 0 ACCEPT, 2 REJECT or 3 PROVISIONAL. Authenticity is
    stubbed as in the class above; what is exercised here is everything after it."""

    def setUp(self):
        self.rp = _load_rp()

        class _StubVerifier(_RealWrapperRule):
            def verify_pack(self, pack, anchor_keys=None):
                return {"signature_valid": True, "issuer_trusted": None, "note": None}

            def verify_stapled(self, credential, assertion, now=None, max_window_seconds=None,
                               anchor_keys=None, signature_only=False):
                # The detached verifier's stapled decision, stubbed: "issuer-signed" stands for a
                # genuine signature by the credential's own key.
                a = assertion if isinstance(assertion, dict) else {}
                bound = a.get("token_value") == credential.get("token_value")
                authentic = a.get("signature_hex") == "issuer-signed"
                ok = bound and authentic and a.get("status") == "ACTIVE"
                return {"decision": "accept" if ok else "reject", "status": a.get("status"),
                        "bound": bound, "reasons": [] if ok else ["stub refusal"],
                        "status_assertion": {"status_authentic": authentic, "issuer_trusted": None}}

            def _load_anchor(self, path):
                return []
        self.rp._load_verifier = lambda: _StubVerifier()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.presentation = os.path.join(tmp.name, "p.json")
        with open(self.presentation, "w") as f:
            json.dump({"format": "polaris-presentation/1",
                       "credential": {"token_id": 42, "token_value": "T", "signature_hex": "ab"},
                       "presented_code": None}, f)
        self.garbage = os.path.join(tmp.name, "garbage.json")
        with open(self.garbage, "w") as f:
            f.write("{not json")

    def _issuer(self, routes):
        issuer = _Issuer(routes)
        self.addCleanup(issuer.server_close)
        self.addCleanup(issuer.shutdown)
        return issuer

    def _run(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = self.rp.main(["verify-presentation", "--presentation", self.presentation, *argv])
        return code, out.getvalue()

    def test_offline_is_provisional_and_exits_3(self):
        code, out = self._run("--offline", "--issuer-url", "http://127.0.0.1:9")
        self.assertEqual(code, 3)
        self.assertIn("PROVISIONAL", out)

    @staticmethod
    def _assertion(status, token_value="T", signature_hex="issuer-signed"):
        """The issuer's answer to a possession-authenticated status request."""
        def route(headers, body):
            if json.loads(body) != {"token_value": "T", "signature_hex": "ab"}:
                return 400, {"error": "not_verifiable"}
            return 200, {"format": "polaris-status-assertion/1", "token_value": token_value,
                         "status": status, "signature_hex": signature_hex}
        return route

    def test_an_active_status_from_the_issuer_accepts_with_exit_0(self):
        issuer = self._issuer({("POST", "/api/v1/status-assertion"): self._assertion("ACTIVE")})
        code, out = self._run("--issuer-url", issuer.url + "/")
        self.assertEqual((code, "ACCEPT" in out), (0, True), out)
        # Asked by POSSESSION of the credential: its signed serial and signature, no token_id.
        self.assertEqual([(m, p) for m, p, _, _ in issuer.seen], [("POST", "/api/v1/status-assertion")])

    def test_a_revoked_status_rejects_with_exit_2(self):
        issuer = self._issuer({("POST", "/api/v1/status-assertion"): self._assertion("REVOKED")})
        code, out = self._run("--issuer-url", issuer.url, "--json")
        verdict = json.loads(out)
        self.assertEqual((code, verdict["decision"], verdict["currently_authoritative"]),
                         (2, "reject", False))
        self.assertIn("status=REVOKED", " ".join(verdict["reasons"]))

    def test_an_issuer_that_errors_is_a_reject_not_an_accept(self):
        issuer = self._issuer({("POST", "/api/v1/status-assertion"): (500, {"error": "down"})})
        code, out = self._run("--issuer-url", issuer.url, "--json")
        verdict = json.loads(out)
        self.assertEqual((code, verdict["decision"]), (2, "reject"))
        self.assertIn("status could not be read from the issuer", verdict["reasons"])

    def test_an_assertion_that_does_not_verify_is_not_believed(self):
        """An ACTIVE the issuer's key did not sign, or one naming another credential, is a status
        that could not be read: it says nothing about THIS credential."""
        for label, route in (("unsigned", self._assertion("ACTIVE", signature_hex="forged")),
                             ("another credential", self._assertion("ACTIVE", token_value="OTHER"))):
            with self.subTest(label):
                issuer = self._issuer({("POST", "/api/v1/status-assertion"): route})
                code, out = self._run("--issuer-url", issuer.url, "--json")
                verdict = json.loads(out)
                self.assertEqual((code, verdict["decision"], verdict["currently_authoritative"]),
                                 (2, "reject", None))
                self.assertIn("status could not be read from the issuer", verdict["reasons"])

    def test_as_an_oauth_client_it_authenticates_then_presents_the_credential(self):
        expected = "Basic " + base64.b64encode(b"rp-client:rp-secret").decode()

        def token(headers, body):
            if headers.get("Authorization") != expected or body != b"grant_type=client_credentials":
                return 401, {"error": "invalid_client"}
            return 200, {"access_token": "tok-123", "token_type": "Bearer"}

        def verify(headers, body):
            if headers.get("Authorization") != "Bearer tok-123":
                return 401, {"error": "invalid_token"}
            sent = json.loads(body)
            ok = sent == {"token_value": "T", "signature_hex": "ab"}
            return 200, {"currently_authoritative": ok, "status": "ACTIVE" if ok else "UNKNOWN"}

        issuer = self._issuer({("POST", "/api/v1/oauth/token"): token,
                               ("POST", "/api/v1/verify"): verify})
        code, out = self._run("--issuer-url", issuer.url, "--oauth-client-id", "rp-client",
                              "--oauth-client-secret", "rp-secret", "--json")
        self.assertEqual((code, json.loads(out)["decision"]), (0, "accept"), out)
        self.assertEqual([(m, p) for m, p, _, _ in issuer.seen],
                         [("POST", "/api/v1/oauth/token"), ("POST", "/api/v1/verify")])

    def test_an_oauth_client_the_issuer_refuses_is_a_reject(self):
        """Until 2026-09-30 the token request ran before any decision, so a refused client
        escaped main() as an HTTPError traceback, an exit status the docstring's table does
        not have. It is a status that could not be read, as an unreachable issuer is."""
        issuer = self._issuer({("POST", "/api/v1/oauth/token"): (401, {"error": "invalid_client"})})
        code, out = self._run("--issuer-url", issuer.url, "--oauth-client-id", "rp-client",
                              "--oauth-client-secret", "wrong", "--json")
        verdict = json.loads(out)
        self.assertEqual((code, verdict["decision"]), (2, "reject"))
        self.assertIn("status could not be read from the issuer", verdict["reasons"])
        self.assertEqual([p for _, p, _, _ in issuer.seen], ["/api/v1/oauth/token"],
                         "nothing is presented to /api/v1/verify without a token")

    def test_an_unreadable_presentation_exits_3(self):
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            code = self.rp.main(["verify-presentation", "--presentation", self.garbage, "--offline"])
        self.assertEqual(code, 3)
        self.assertIn("could not read the presentation", out.getvalue())

    def test_input_that_is_json_but_not_a_presentation_exits_3_or_rejects(self):
        """The review of 2026-09-30: a presentation file holding `[1]` raised AttributeError and
        an anchor path that did not exist raised FileNotFoundError, both tracebacks outside the
        exit table. A credential that is not an object got as far as `.get` too."""
        with open(self.garbage, "w") as f:
            f.write("[1]")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.rp.main(["verify-presentation", "--presentation", self.garbage, "--offline"])
        self.assertEqual(code, 3)
        self.assertIn("not a JSON object", err.getvalue())

        class _FileAnchors(_RealWrapperRule):
            def verify_pack(self, pack, anchor_keys=None):
                return {"signature_valid": True, "issuer_trusted": None, "note": None}

            def _load_anchor(self, path):
                return json.load(open(path))
        self.rp._load_verifier = lambda: _FileAnchors()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.rp.main(["verify-presentation", "--presentation", self.presentation,
                                 "--issuer-anchor", "/nonexistent/issuer.json", "--offline"])
        self.assertEqual(code, 3)
        self.assertIn("could not read the issuer anchor", err.getvalue())

        for credential in ([1], "credential", 7):
            with self.subTest(credential=credential):
                v = self.rp.verify_presentation({"credential": credential})
                self.assertIsNone(v["token_value"])
                self.assertIn(v["decision"], ("reject", "provisional"))

    def test_an_anchor_is_loaded_and_passed_to_the_verifier(self):
        seen = {}

        class _Recording(_RealWrapperRule):
            def verify_pack(self, pack, anchor_keys=None):
                seen["anchor"] = anchor_keys
                return {"signature_valid": True, "issuer_trusted": True, "note": None}

            def _load_anchor(self, path):
                seen["path"] = path
                return ["key"]
        self.rp._load_verifier = lambda: _Recording()
        code, out = self._run("--issuer-anchor", "issuer.json", "--offline")
        self.assertEqual((code, seen), (3, {"path": "issuer.json", "anchor": ["key"]}))
        self.assertIn("issuer_trusted:        True", out)

    def test_the_real_detached_verifier_is_what_it_loads(self):
        fresh = _load_rp()
        verifier = fresh._load_verifier()
        self.assertTrue(callable(verifier.verify_pack) and callable(verifier._load_anchor))


def _cryptography_mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except Exception:  # noqa: BLE001  absent or too old: the same answer
        return False
    return hasattr(mldsa, "MLDSA65PublicKey")


@unittest.skipUnless(_cryptography_mldsa(), "cryptography without ML-DSA")
class TheWrapperAroundACredentialTests(unittest.TestCase):
    """2026-12-24: sdk/testdata/presentation-wrapper.json, the cases both SDKs and the detached
    verifier run, through this script's decision over the published genuine pack. Every one applies.
    A wrapper that states no format is read here, as the SDKs read it."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(_ROOT, "sdk", "testdata", "presentation-wrapper.json"), encoding="utf-8") as f:
            doc = json.load(f)
        with open(os.path.join(_ROOT, doc["_fixture"]["credential"]), encoding="utf-8") as f:
            cls.pack = json.load(f)
        cls.cases, cls.rp = doc["cases"], _load_rp()

    def _presented(self, case):
        return dict(case["outside"], **({} if case.get("without_credential") else {"credential": self.pack}))

    def test_every_shared_case(self):
        asked = []

        def active(credential):
            asked.append(credential)
            return {"currently_authoritative": True, "status": "ACTIVE"}
        accepted = set()
        for case in self.cases:
            with self.subTest(case["name"]):
                asked.clear()
                offline = self.rp.verify_presentation(self._presented(case))
                online = self.rp.verify_presentation(self._presented(case), status_checker=active)
                self.assertEqual(offline["decision"], case["decision"])
                if case["decision"] == "provisional":
                    accepted.add(case["name"])
                    self.assertEqual((online["decision"], online["reasons"], asked), ("accept", [], [self.pack]))
                else:
                    self.assertEqual((online["decision"], online["currently_authoritative"], asked), ("reject", None, []),
                                     "refused before any status is asked for")
                    self.assertIn(case["reason"], online["reasons"])
                    self.assertEqual(offline["reasons"], online["reasons"], "and never called provisional")
        self.assertEqual(accepted, {"no format", "this format", "every field a wallet writes",
                                    "the credential's own token_value outside too"})

    def test_the_command_line_exits_2_and_prints_the_reason(self):
        case = next(c for c in self.cases if c["name"] == "the token_value outside is somebody else's")
        with tempfile.TemporaryDirectory() as d:
            path, out = os.path.join(d, "presentation.json"), io.StringIO()
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._presented(case), f)
            with contextlib.redirect_stdout(out):
                code = self.rp.main(["verify-presentation", "--presentation", path, "--offline"])
        self.assertEqual(code, 2)
        self.assertIn(case["reason"], out.getvalue())


@unittest.skipUnless(_cryptography_mldsa(), "cryptography without ML-DSA")
class RelyingPartyStatusBindingTests(unittest.TestCase):
    """The review of 2026-09-30, end to end with real ML-DSA-65 and the real detached verifier:
    a revoked credential whose presentation names another credential's `token_id` is still
    rejected, because the status is asked by the signed serial and the answer is verified."""

    def setUp(self):
        import hashlib
        from cryptography.hazmat.primitives.asymmetric import mldsa
        self.rp = _load_rp()
        self.V = self.rp._load_verifier()
        self.key = mldsa.MLDSA65PrivateKey.generate()
        self.pk = self.key.public_key().public_bytes_raw().hex()
        self.hashlib = hashlib

    def _credential(self, token_value):
        sig = self.key.sign(self.hashlib.sha3_256(token_value.encode()).digest()).hex()
        return {"format": "polaris-authenticity-pack/1", "token_value": token_value,
                "algorithm": "ML-DSA-65", "public_key_hex": self.pk, "signature_hex": sig}

    def _assertion(self, token_value, status):
        a = {"format": "polaris-status-assertion/1", "token_value": token_value, "status": status,
             "issued_at": "2026-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
             "algorithm": "ML-DSA-65", "public_key_hex": self.pk}
        a["signature_hex"] = self.key.sign(
            self.hashlib.sha3_256(self.V._status_assertion_canonical(a)).digest()).hex()
        return a

    def _decide(self, token_value, status, token_id, anchors=()):
        issuer = _Issuer({
            ("POST", "/api/v1/status-assertion"):
                lambda h, b: (200, self._assertion(json.loads(b)["token_value"], status)),
            # The route the status used to be asked at, by the holder's unsigned token_id,
            # answering ACTIVE for the credential the edited id points at. Nothing may ask it.
            ("GET", "/api/tokens/%d/verify" % token_id): (200, {"currently_authoritative": True,
                                                                 "status": "ACTIVE"})})
        self.addCleanup(issuer.server_close)
        self.addCleanup(issuer.shutdown)
        presentation = {"format": "polaris-presentation/1", "token_id": token_id,
                        "credential": dict(self._credential(token_value), token_id=token_id)}
        anchors = [self.pk] if anchors == () else anchors
        checker = self.rp._http_status_checker(issuer.url, anchors)
        return self.rp.verify_presentation(presentation, anchor_keys=anchors,
                                           status_checker=checker), issuer

    def test_a_revoked_credential_with_an_edited_token_id_is_rejected(self):
        v, issuer = self._decide("RP-REVOKED-0007", "REVOKED", token_id=8)
        self.assertEqual((v["decision"], v["currently_authoritative"]), ("reject", False), v)
        self.assertEqual([(m, p) for m, p, _, _ in issuer.seen], [("POST", "/api/v1/status-assertion")])

    def test_an_active_credential_is_accepted(self):
        v, _ = self._decide("RP-ACTIVE-0008", "ACTIVE", token_id=8)
        self.assertEqual((v["decision"], v["currently_authoritative"]), ("accept", True), v)

    def test_with_no_anchor_the_answer_is_held_to_the_credentials_own_key(self):
        """With no --issuer-anchor the status is still read: the issuer's answer must verify
        under the credential's own key. The detached verifier abstains on a stapled pair with no
        anchor unless the caller asks for the signature alone, so this command now asks."""
        v, _ = self._decide("RP-ACTIVE-0009", "ACTIVE", token_id=9, anchors=None)
        self.assertEqual((v["decision"], v["currently_authoritative"], v["issuer_trusted"]),
                         ("accept", True, None), v)
        v, _ = self._decide("RP-REVOKED-0010", "REVOKED", token_id=10, anchors=None)
        self.assertEqual((v["decision"], v["currently_authoritative"]), ("reject", False), v)


if __name__ == "__main__":
    unittest.main()
