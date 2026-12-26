# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_wallet.py — the holder wallet (scripts/polaris-wallet.py, roadmap PE.7).

Runs the wallet as a subprocess exactly as a holder would. Covers: hold a
credential, show it without leaking the duress code, the deniability property
(present and present --duress are structurally identical), a ZK membership proof
that round-trips through polaris-zk, and the non-member refusal."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
_WALLET = os.path.join(_HERE, "polaris-wallet.py")


def _zk_binary():
    return (os.environ.get("POLARIS_ZK_BINARY")
            or os.path.join(_ROOT, "polaris_zk", "target", "release", "polaris-zk"))


def _leaf(binary, token_id, token_value, context_id):
    """The published epoch leaf for a member: Poseidon(secret || context_id).

    Since P9.3 the leaf is a commitment the circuit opens, so a test cannot build an epoch
    out of bare SHA3-256 seeds any more: the prover would hold a secret that opens nothing.
    """
    secret = _holder_secret(token_id, token_value, context_id)
    out = subprocess.run([binary, "leaf"],
                         input=json.dumps({"secret_hex": secret, "context_id": context_id}),
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)["leaf_hex"]


def _holder_secret(token_id, token_value, context_id):
    return hashlib.sha3_256(("%s|%s|%s" % (token_id, token_value, context_id)).encode()).hexdigest()


try:
    import oqs as _oqs  # noqa: F401
    _HAVE_OQS = True
except Exception:  # noqa: BLE001
    _HAVE_OQS = False
# CI's Real PQC job installs liboqs and sets POLARIS_REQUIRE_OQS=1, so a runner where the library
# cannot be imported fails the tests that sign with it instead of skipping them.
_REQUIRE_OQS = os.environ.get("POLARIS_REQUIRE_OQS") == "1"


def _needs_oqs(why):
    """A test, or a class of them, that signs with liboqs. Without it: skipped for `why`, or failed
    under POLARIS_REQUIRE_OQS=1."""
    if _HAVE_OQS:
        return lambda item: item
    if not _REQUIRE_OQS:
        return unittest.skip(why)

    def missing(self):
        self.fail("POLARIS_REQUIRE_OQS=1, but liboqs-python cannot be imported")

    def failing(item):
        if not isinstance(item, type):
            return missing
        item.setUp = missing
        return item
    return failing


class HolderWalletTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.wallet = os.path.join(self.dir, "w")
        self.pack = {
            "format": "polaris-authenticity-pack/1", "token_id": 42,
            "token_value": "WALLET-TEST-TOKEN-0001", "algorithm": "ML-DSA-65",
            "signature_hex": "ab", "public_key_hex": "cd", "issuer": "Issuer A",
            "issued_at": "2026-09-08T00:00:00",
        }
        self.pack_file = os.path.join(self.dir, "cred.json")
        with open(self.pack_file, "w") as f:
            json.dump(self.pack, f)

    def _run(self, *args, **kw):
        return subprocess.run([sys.executable, _WALLET, "--wallet", self.wallet, *args],
                              capture_output=True, text=True, **kw)

    def _enroll(self, duress=None):
        a = ["enroll", "--pack", self.pack_file]
        if duress:
            a += ["--duress-code", duress]
        r = self._run(*a)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_enroll_and_show_do_not_leak_duress(self):
        self._enroll(duress="secret-duress-code")
        r = self._run("show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WALLET-TEST-TOKEN-0001", r.stdout)
        self.assertIn("Issuer A", r.stdout)
        # The duress code must never appear in `show`.
        self.assertNotIn("secret-duress-code", r.stdout)
        self.assertNotIn("duress", r.stdout.lower())

    def test_present_and_duress_are_indistinguishable(self):
        self._enroll(duress="secret-duress-code")
        normal = os.path.join(self.dir, "n.json")
        duress = os.path.join(self.dir, "d.json")
        self.assertEqual(self._run("present", "--code", "realcode", "--out", normal).returncode, 0)
        self.assertEqual(self._run("present", "--duress", "--out", duress).returncode, 0)
        with open(normal) as fa, open(duress) as fb:
            a = json.load(fa); b = json.load(fb)
        # The vocation property: same structure, same credential — only the opaque
        # code value differs, so an observer cannot tell a duress presentation apart.
        self.assertEqual(sorted(a), sorted(b))
        self.assertEqual(a["format"], b["format"])
        self.assertEqual(a["credential"], b["credential"])
        self.assertEqual(set(a), {"format", "credential", "presented_code"})
        self.assertNotEqual(a["presented_code"], b["presented_code"])
        self.assertEqual(b["presented_code"], "secret-duress-code")

    def _instance(self, *answers):
        """A stand-in instance: gives the answers in turn, (path, status, body), and records what it
        was sent. An answer of None closes the connection without one."""
        import http.server
        import threading
        answers, sent = list(answers), []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                sent.append((self.path, body))
                answer = answers.pop(0)
                if answer is None:
                    self.connection.close()
                    return
                path, status, reply = answer
                assert path == self.path, (path, self.path)
                raw = json.dumps(reply(body) if callable(reply) else reply).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *a):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return "http://127.0.0.1:%d" % server.server_port, sent

    def _wallet_module(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("polaris_wallet_under_test", _WALLET)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m

    def _registration_code(self):
        """A code this wallet accepts: 26 characters and the check character that goes with them."""
        w = self._wallet_module()
        for check in w._CODE_ALPHABET:
            try:
                w._registration_code_key("7" * 26 + check)
            except ValueError:
                continue
            return "7" * 26 + check
        raise AssertionError("no check character is accepted")

    _BOUND = staticmethod(lambda body: {
        "status": "active", "holder_public_key_hex":
            json.loads(body["registration"]["statement"])["holder_public_key_hex"]})

    @_needs_oqs("holder-keygen needs liboqs; CI runs it in the Real PQC job")
    def test_a_first_binding_sends_a_mac_made_with_the_code_and_never_the_code(self):
        self._enroll()
        code = self._registration_code()
        url, sent = self._instance(("/api/v1/holder-key", 200, self._BOUND))
        shown = "-".join(code[i:i + 4] for i in range(0, 27, 4)).lower()
        r = self._run("holder-keygen", "--instance", url, "--code", shown)
        self.assertEqual(r.returncode, 0, r.stderr)
        (_, body), = sent
        self.assertNotIn(code.lower(), json.dumps(body).lower().replace("-", ""))
        statement = json.loads(body["registration"]["statement"])
        with open(os.path.join(self.wallet, "holder_key.json")) as f:
            key = json.load(f)
        self.assertEqual(statement, {
            "format": "polaris-holder-registration/1", "token_value": "WALLET-TEST-TOKEN-0001",
            "holder_public_key_hex": key["public_key_hex"], "holder_algorithm": key["algorithm"], "leaves": {}})
        import hmac
        mac_key = hashlib.sha256(b"polaris-registration-code/1|" + code.encode()).digest()
        self.assertEqual(body["registration"]["mac_hex"], hmac.new(
            mac_key, body["registration"]["statement"].encode(), hashlib.sha256).hexdigest())
        self.assertNotIn(key["secret_key_hex"], json.dumps(body))

    def test_a_mistyped_code_never_leaves_the_device(self):
        self._enroll()
        url, sent = self._instance()
        code = self._registration_code()
        r = self._run("holder-keygen", "--instance", url, "--code", "8" + code[1:])
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Traceback", r.stderr)
        if _HAVE_OQS:
            self.assertIn("check it against the slip", r.stderr)
        self.assertEqual(sent, [])

    @_needs_oqs("holder-keygen needs liboqs; CI runs it in the Real PQC job")
    def test_a_lost_answer_is_finished_with_the_same_code_and_the_same_key(self):
        """A code works once. If the instance registered the key and the answer was lost, a new key
        would be refused for good: the wallet sends the waiting key again, and when the code is
        already spent it asks whether that key is the one now bound.

        Until then nothing here says a key is bound, so a presentation made in between carries no
        holder proof that no binding stands beside."""
        self._enroll()
        code = self._registration_code()
        live = os.path.join(self.wallet, "holder_key.json")
        r = self._run("holder-keygen", "--instance", "http://127.0.0.1:1", "--code", code)
        self.assertNotEqual(r.returncode, 0, "an unreachable instance is not a success")
        self.assertNotIn("Traceback", r.stderr)
        for phrase in ("could not reach", ".pending", "the same code"):
            self.assertIn(phrase, r.stderr)
        self.assertFalse(os.path.exists(live), "an unconfirmed key was put in use")
        with open(live + ".pending") as f:
            waiting = json.load(f)
        self.assertEqual(os.stat(live + ".pending").st_mode & 0o777, 0o600)
        url, sent = self._instance(
            ("/api/v1/holder-key", 403, {"error": "registration_refused"}),
            ("/api/v1/holder-binding", 200, {"status": "active", "holder_public_key_hex": waiting["public_key_hex"]}))
        r = self._run("holder-keygen", "--instance", url, "--code", code)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(live) as f:
            self.assertEqual(json.load(f), waiting)
        self.assertFalse(os.path.exists(live + ".pending"))

    @_needs_oqs("holder-keygen needs liboqs; CI runs it in the Real PQC job")
    def test_a_refused_registration_leaves_no_key(self):
        self._enroll()
        url, _ = self._instance(
            ("/api/v1/holder-key", 403, {"error": "registration_refused"}),
            ("/api/v1/holder-binding", 200, {"status": "active", "holder_public_key_hex": "ab"}))
        r = self._run("holder-keygen", "--instance", url, "--code", self._registration_code())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("registration_refused", r.stderr)
        for name in ("holder_key.json", "holder_key.json.pending", "holder_binding.json"):
            self.assertFalse(os.path.exists(os.path.join(self.wallet, name)), name)

    @_needs_oqs("holder-keygen needs liboqs before it reaches the rotation; CI runs it in the Real PQC job")
    def test_a_rotation_needs_the_live_key_and_never_loses_it(self):
        """2026-10-01 (review S1): a bound key is changed only by that key, so --rotate signs
        with the key on disk. With none it is refused before the network; with one, an instance
        that never answers leaves the live key where it was and the new one waiting beside it."""
        self._enroll()
        r = self._run("holder-keygen", "--rotate", "--instance", "http://127.0.0.1:1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no holder key in this wallet to rotate from", r.stderr)
        url, _ = self._instance(("/api/v1/holder-key", 200, self._BOUND))
        self.assertEqual(self._run("holder-keygen", "--instance", url, "--code", self._registration_code()).returncode, 0)
        live = os.path.join(self.wallet, "holder_key.json")
        with open(live) as f:
            before = f.read()
        r = self._run("holder-keygen", "--rotate", "--instance", "http://127.0.0.1:1")
        self.assertNotEqual(r.returncode, 0, "an unanswered rotation is not a success")
        self.assertNotIn("Traceback", r.stderr)
        with open(live) as f:
            self.assertEqual(f.read(), before, "the live key must survive a rotation nobody answered")
        self.assertTrue(os.path.exists(live + ".pending"), "the new key waits beside the live one")
        self.assertIn(".pending", r.stderr, "and the message says where")

    @_needs_oqs("a step-up needs liboqs; CI runs it in the Real PQC job")
    def test_a_step_up_names_the_relying_party_it_signs_for(self):
        self._enroll()
        url, sent = self._instance(("/api/v1/holder-key", 200, self._BOUND),
                                   ("/api/v1/auth/authorize", 200, {"code": "c", "expires_in": 120}))
        login = ("login", "--instance", url, "--client-id", "rp_shop", "--nonce", "n-1",
                 "--code-challenge", "c" * 43, "--context", "1", "--step-up")
        r = self._run(*login)
        self.assertNotEqual(r.returncode, 0, "a wallet with no registered key stepped a login up")
        self.assertIn("holder-keygen", r.stderr)
        self.assertEqual(sent, [])
        self.assertEqual(self._run("holder-keygen", "--instance", url, "--code", self._registration_code()).returncode, 0)
        r = self._run(*login, "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('for the relying party with client id "rp_shop" (context 1)', r.stderr)
        self.assertEqual(json.loads(r.stdout), {"code": "c", "expires_in": 120}, "stdout is the answer and nothing else")
        body = sent[-1][1]
        with open(os.path.join(self.wallet, "holder_key.json")) as f:
            key = json.load(f)
        statement = json.dumps({
            "format": "polaris-login-proof/1", "token_value": "WALLET-TEST-TOKEN-0001", "client_id": "rp_shop",
            "context_id": body["context_id"], "nonce": "n-1", "code_challenge": "c" * 43,
            "issued_at": body["login_proof"]["issued_at"], "algorithm": key["algorithm"]},
            sort_keys=True, separators=(",", ":")).encode()
        with _oqs.Signature(key["algorithm"]) as v:
            self.assertTrue(v.verify(hashlib.sha3_256(statement).digest(),
                                     bytes.fromhex(body["login_proof"]["signature_hex"]),
                                     bytes.fromhex(key["public_key_hex"])))

    def _asked(self, answer, *args):
        """Run the wallet on a terminal and answer once its question stands there: (exit code, stdout,
        what the terminal showed)."""
        import threading
        ours, its = os.openpty()
        p = subprocess.Popen([sys.executable, _WALLET, "--wallet", self.wallet, *args],
                             stdin=its, stderr=its, stdout=subprocess.PIPE)
        os.close(its)
        late = threading.Timer(60, p.kill)
        late.start()
        shown = chunk = b""
        while chunk or not shown:
            try:
                chunk = os.read(ours, 4096)
            except OSError:     # Linux reports the closed end as an error, macOS as an empty read
                break
            shown += chunk
            if answer and b"Enter for no: " in shown:
                os.write(ours, answer)
                answer = None
        out = p.communicate()[0]
        late.cancel()
        os.close(ours)
        return p.returncode, out.decode(), shown.decode()

    def _sent_on_a_yes_alone(self, *how):
        """What the instance received from one typed yes and one --yes, after every other answer sent nothing."""
        url, sent = self._instance(*[("/api/v1/auth/authorize", 200, {"code": "c"})] * 9)
        # A client id that would write over itself on a terminal: the question shows each character.
        login = ("login", "--instance", url, "--client-id", "rp_bank\r\x1b[2Krp_shop", "--nonce", "n-1",
                 "--code-challenge", "c" * 43, "--context", "7", *how)
        for name, answer in (("no", b"no\n"), ("an empty line", b"\n"), ("y", b"y\n"), ("the end of the input", b"\x04")):
            with self.subTest(answer=name):
                code, out, shown = self._asked(answer, *login)
                self.assertEqual(sent, [], "the wallet sent a login without a yes")
                self.assertEqual((code, out), (4, ""))
                self.assertIn(r'client id "rp_bank\r\u001b[2Krp_shop" (context 7)', shown)
                self.assertIn("Say no if you did not start this login yourself", shown)
                self.assertIn("Nothing was sent", shown)
        ours, its = os.openpty()
        self.addCleanup(os.close, ours)
        self.addCleanup(os.close, its)
        os.write(ours, b"yes\n")
        for name, given in (("no input", {"stdin": subprocess.DEVNULL}), ("a yes from a pipe", {"input": "yes\n"}),
                            ("a yes to a question nobody saw", {"stdin": its})):
            with self.subTest(no_terminal=name):
                r = self._run(*login, **given)
                self.assertEqual(sent, [], "the wallet sent a login with no terminal to ask on")
                self.assertEqual((r.returncode, r.stdout), (4, ""))
        code, out, shown = self._asked(b"yes\n", *login)
        self.assertEqual((code, json.loads(out), shown.count("Enter for no")), (0, {"code": "c"}, 1), shown)
        self.assertEqual(self._run(*login, "--yes", stdin=subprocess.DEVNULL).returncode, 0)
        return [body for _, body in sent]

    def test_a_login_is_sent_on_the_holders_yes_alone(self):
        self._enroll()
        self.assertEqual(["login_proof" in body for body in self._sent_on_a_yes_alone()], [False, False])

    @_needs_oqs("a step-up needs liboqs; CI runs it in the Real PQC job")
    def test_a_step_up_is_signed_and_sent_on_the_holders_yes_alone(self):
        self._enroll()
        url, _ = self._instance(("/api/v1/holder-key", 200, self._BOUND))
        self.assertEqual(self._run("holder-keygen", "--instance", url, "--code", self._registration_code()).returncode, 0)
        self.assertEqual(["login_proof" in body for body in self._sent_on_a_yes_alone("--step-up")], [True, True])

    def test_prove_membership_roundtrips_through_polaris_zk(self):
        binary = _zk_binary()
        if not os.path.exists(binary):
            self.skipTest("polaris-zk binary not built")
        self._enroll()
        mine = _leaf(binary, 42, "WALLET-TEST-TOKEN-0001", 1)
        others = [_leaf(binary, i, "OTHER-%d" % i, 1) for i in range(3)]
        epoch = os.path.join(self.dir, "epoch.json")
        with open(epoch, "w") as f:
            json.dump({"epoch_id": 7, "context_id": 1, "nonce": 0,
                       "all_leaves_hex": [others[0], mine, others[1], others[2]]}, f)
        proof = os.path.join(self.dir, "proof.json")
        r = self._run("prove-membership", "--epoch", epoch, "--out", proof)
        self.assertEqual(r.returncode, 0, r.stderr)
        # The proof must verify under the real polaris-zk verifier.
        with open(proof) as pf:
            proof_json = pf.read()
        v = subprocess.run([binary, "verify"], input=proof_json, capture_output=True, text=True)
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertTrue(json.loads(v.stdout)["verified"], "the wallet's membership proof did not verify")

    def test_prove_membership_carries_a_scoped_nullifier(self):
        # P9.3 through the wallet: proving to one relying party twice yields the same
        # nullifier, so it can refuse the repeat; proving to another yields a value the two
        # cannot correlate. The holder never asks the issuer for either.
        binary = _zk_binary()
        if not os.path.exists(binary):
            self.skipTest("polaris-zk binary not built")
        self._enroll()
        mine = _leaf(binary, 42, "WALLET-TEST-TOKEN-0001", 1)
        others = [_leaf(binary, i, "OTHER-%d" % i, 1) for i in range(3)]
        epoch = os.path.join(self.dir, "epoch.json")
        with open(epoch, "w") as f:
            json.dump({"epoch_id": 7, "context_id": 1, "nonce": 0,
                       "all_leaves_hex": [others[0], mine, others[1], others[2]]}, f)

        def prove(scope, name):
            out = os.path.join(self.dir, name)
            r = self._run("prove-membership", "--epoch", epoch, "--scope", str(scope), "--out", out)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out) as fh:
                return json.load(fh)

        at_a, at_a_again = prove(1001, "a1.json"), prove(1001, "a2.json")
        at_b = prove(2002, "b.json")
        self.assertEqual(at_a["public_inputs"]["nullifier_hex"],
                         at_a_again["public_inputs"]["nullifier_hex"],
                         "one relying party must recognise a second proof from the same holder")
        self.assertNotEqual(at_a["public_inputs"]["nullifier_hex"],
                            at_b["public_inputs"]["nullifier_hex"],
                            "two relying parties must not see the same value for one holder")
        for bundle in (at_a, at_b):
            v = subprocess.run([binary, "verify"], input=json.dumps(bundle),
                               capture_output=True, text=True)
            self.assertTrue(json.loads(v.stdout)["verified"])

    def test_prove_membership_refuses_non_member(self):
        binary = _zk_binary()
        if not os.path.exists(binary):
            self.skipTest("polaris-zk binary not built")
        self._enroll()
        others = [_leaf(binary, i, "OTHER-%d" % i, 1) for i in range(3)]
        epoch = os.path.join(self.dir, "epoch_non.json")
        with open(epoch, "w") as f:
            json.dump({"epoch_id": 7, "context_id": 1, "nonce": 0, "all_leaves_hex": others}, f)
        r = self._run("prove-membership", "--epoch", epoch)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a member", (r.stderr + r.stdout).lower())

    def test_verify_reports_placeholder_as_not_authentic(self):
        # A placeholder pack must not be reported as authentic (no oqs needed).
        ph = dict(self.pack, algorithm="DETERMINISTIC-PLACEHOLDER-SHA3-256",
                  public_key_hex=None, real_signature=False,
                  signature_hex=hashlib.sha3_256("WALLET-TEST-TOKEN-0001".encode()).hexdigest())
        with open(self.pack_file, "w") as f:
            json.dump(ph, f)
        self._enroll()
        r = self._run("verify")
        self.assertNotEqual(r.returncode, 0)  # a placeholder is not authenticatable
        self.assertIn("placeholder", (r.stdout + r.stderr).lower())



def _load_verifier():
    import importlib.util
    spec = importlib.util.spec_from_file_location("polaris_verify_for_wallet_tests",
                                                  os.path.join(_HERE, "polaris-verify.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class _StandInIssuer:
    """An issuing authority on 127.0.0.1 that answers from a route table and records requests."""

    def __init__(self, routes):
        import http.server
        import threading
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                seen.append((self.path, body))
                code, payload = routes.get(self.path, (404, {"error": "no route"}))
                data = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST   # a GET has no body: the same route table answers it

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class WalletAgainstAnIssuerTests(unittest.TestCase):
    """The commands that reach an issuing authority, and the presentation variants, driven as a
    holder runs them. Until 2026-09-30 no test ran `sign`, `login` or any `present` option but
    the duress one, so none of their promises was held: that a document never leaves the wallet,
    that a login presents under PKCE S256, that a refusal is an exit with its reason."""

    PACK = {"format": "polaris-authenticity-pack/1", "token_id": 42, "token_value": "WALLET-TEST-TOKEN-0002",
            "algorithm": "ML-DSA-65", "signature_hex": "ab", "public_key_hex": "cd", "issuer": "Issuer A",
            "issued_at": "2026-09-08T00:00:00"}

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.wallet = os.path.join(self.dir, "w")
        pack = os.path.join(self.dir, "cred.json")
        with open(pack, "w") as f:
            json.dump(self.PACK, f)
        self.assertEqual(self._run("enroll", "--pack", pack).returncode, 0)

    def _run(self, *args):
        return subprocess.run([sys.executable, _WALLET, "--wallet", self.wallet, *args],
                              capture_output=True, text=True)

    def _issuer(self, routes):
        issuer = _StandInIssuer(routes)
        self.addCleanup(issuer.close)
        return issuer

    def test_sign_sends_the_digest_and_never_the_document(self):
        signed = {"format": "polaris-signed-document/1", "signature_hex": "ef"}
        issuer = self._issuer({"/api/v1/sign/1/holder": (200, signed)})
        doc = os.path.join(self.dir, "report.pdf")
        contents = b"%PDF-1.7 contents that must stay on this machine"
        with open(doc, "wb") as f:
            f.write(contents)
        out = os.path.join(self.dir, "signed.json")
        r = self._run("sign", "--document", doc, "--instance", issuer.url + "/", "--agency", "1",
                      "--purpose", "approval", "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        (path, raw), = issuer.seen
        self.assertEqual(path, "/api/v1/sign/1/holder")
        self.assertNotIn(b"contents that must stay", raw, "the document itself left the wallet")
        body = json.loads(raw)
        self.assertEqual((body["digest_hex"], body["digest_algorithm"], body["name"], body["purpose"]),
                         (hashlib.sha3_256(contents).hexdigest(), "SHA3-256", "report.pdf", "approval"))
        self.assertEqual((body["token_value"], body["signature_hex"]), (self.PACK["token_value"], "ab"))
        with open(out) as f:
            self.assertEqual(json.load(f), signed)

    def test_a_refused_signature_is_an_exit_with_the_reason(self):
        issuer = self._issuer({"/api/v1/sign/1/holder": (403, {"error": "not this credential"})})
        doc = os.path.join(self.dir, "report.pdf")
        with open(doc, "wb") as f:
            f.write(b"x")
        r = self._run("sign", "--document", doc, "--instance", issuer.url, "--agency", "1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("signing refused: HTTP 403", r.stderr)

    def test_login_presents_the_credential_under_pkce_and_prints_the_code(self):
        issuer = self._issuer({"/api/v1/auth/authorize": (200, {"code": "code-1"})})
        base = ["login", "--instance", issuer.url, "--client-id", "rp-1", "--nonce", "n-1",
                "--code-challenge", "ch-1", "--context", "3", "--yes"]
        r = self._run(*base)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"code": "code-1"})
        r = self._run(*base, "--code", "4321")
        self.assertEqual(r.returncode, 0, r.stderr)
        (p1, b1), (p2, b2) = issuer.seen
        first, second = json.loads(b1), json.loads(b2)
        self.assertEqual((p1, first["code_challenge_method"], first["code_challenge"], first["client_id"],
                          first["nonce"], first["context_id"], first["disclosure_level"], first["token_value"]),
                         ("/api/v1/auth/authorize", "S256", "ch-1", "rp-1", "n-1", 3, "ZERO_KNOWLEDGE",
                          self.PACK["token_value"]))
        self.assertNotIn("presented_code", first, "no code is sent unless the holder gives one")
        self.assertEqual(second["presented_code"], "4321")

    def test_a_relying_partys_value_is_taken_whatever_it_begins_with(self):
        """Its nonce and challenge are random: one in 64 begins with a hyphen, and none is read as an option."""
        issuer = self._issuer({"/api/v1/auth/authorize": (200, {"code": "c"})})
        for value in ("-x", "--yes"):
            for written in (lambda option: [option, value], lambda option: [option + "=" + value]):
                with self.subTest(written=written("--nonce")):
                    r = self._run("login", "--instance", issuer.url, *written("--client-id"), *written("--nonce"),
                                  *written("--code-challenge"), "--context", "1", "--yes")
                    self.assertEqual(r.returncode, 0, r.stderr)
                    body = json.loads(issuer.seen[-1][1])
                    self.assertEqual([body[k] for k in ("client_id", "nonce", "code_challenge")], [value] * 3)
                    r = self._run("present", *written("--verifier-scope"))
                    self.assertEqual(json.loads(r.stdout or "{}").get("verifier_scope"), value, r.stderr)
                    r = self._run("present", *written("--holder-nonce"))
                    self.assertIn("no holder key in this wallet", r.stderr, "the nonce was not taken as one")

    def test_a_refused_login_is_an_exit_with_the_reason(self):
        issuer = self._issuer({"/api/v1/auth/authorize": (401, {"error": "invalid_client"})})
        r = self._run("login", "--instance", issuer.url, "--client-id", "rp-1", "--nonce", "n",
                      "--code-challenge", "c", "--context", "1", "--yes")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("authorization refused: HTTP 401", r.stderr)

    def test_present_carries_what_the_holder_staples_and_scopes(self):
        sa = {"format": "polaris-status-assertion/1", "status": "ACTIVE"}
        zk = {"proof_hex": "00", "epoch_id": 1}
        files = {}
        for name, obj in (("sa", sa), ("zk", zk)):
            files[name] = os.path.join(self.dir, name + ".json")
            with open(files[name], "w") as f:
                json.dump(obj, f)
        out = os.path.join(self.dir, "p.json")
        r = self._run("present", "--status-assertion", files["sa"], "--zk-proof", files["zk"], "--context", "3",
                      "--disclosure-level", "ZERO_KNOWLEDGE", "--verifier-scope", "rp.example", "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            p = json.load(f)
        self.assertEqual((p["status_assertion"], p["zk_proof"], p["context_id"], p["disclosure_level"],
                          p["verifier_scope"]), (sa, zk, 3, "ZERO_KNOWLEDGE", "rp.example"))
        V = _load_verifier()
        self.assertEqual(p["pairwise_handle"], V.pairwise_handle(self.PACK["token_value"], "rp.example"),
                         "with no holder key bound, the handle is keyed on the credential")
        self.assertNotEqual(p["pairwise_handle"], V.pairwise_handle(self.PACK["token_value"], "other.example"))

    def test_the_verifier_derives_the_handle_the_wallet_states_beside_a_stapled_proof(self):
        zk, out = os.path.join(self.dir, "zk.json"), os.path.join(self.dir, "p.json")
        with open(zk, "w") as f:
            json.dump({"proof_hex": "00", "public_inputs": {"nullifier_hex": "9e" * 32}}, f)
        r = self._run("present", "--zk-proof", zk, "--verifier-scope", "rp.example", "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            p = json.load(f)
        self.assertTrue(p["pairwise_handle"])
        v = _load_verifier().verify_presentation(p, verifier_scope="rp.example")
        self.assertEqual((v["pairwise_handle"], v["zk_present"]), (p["pairwise_handle"], True))

    def test_present_as_qr_frames_round_trips_to_the_same_presentation(self):
        plain = self._run("present", "--context", "3")
        frames = self._run("present", "--context", "3", "--qr", "--frame-bytes", "120")
        self.assertEqual((plain.returncode, frames.returncode), (0, 0), plain.stderr + frames.stderr)
        lines = [line for line in frames.stdout.splitlines() if line.strip()]
        self.assertGreater(len(lines), 1, "a presentation longer than one frame is split")
        V = _load_verifier()
        decoded = V.decode_presentation_frames(lines)
        decoded = decoded[0] if isinstance(decoded, tuple) else decoded
        self.assertEqual(decoded, json.loads(plain.stdout))



class GrantLimitsAreSignedAsVerifiersReadThem(unittest.TestCase):
    """2026-10-01: --max-amount 100 was signed as 100.0, which the TypeScript SDK reads as 100, so its
    canonical bytes differed and a genuine grant failed there. A whole amount is now an integer."""

    def _grant(self, amount):
        import argparse
        import importlib.util
        spec = importlib.util.spec_from_file_location("polaris_wallet", _WALLET)
        w = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(w)
        w._sign_with_holder_key = lambda wallet, digest, algorithm=None: ("00", "ab" * 32, "ML-DSA-65")
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "grant.json")
            args = argparse.Namespace(wallet=d, action=["pay"], max_uses=None, max_amount=amount,
                                      grant_id="g-1", agent_key="cd" * 32, agent_algorithm="ML-DSA-65",
                                      context=1, hours=1, out=out)
            w.cmd_grant(args)
            with open(out) as f:
                return json.load(f)

    def test_a_whole_amount_is_an_integer(self):
        g = self._grant(100.0)
        self.assertEqual(g["limits"]["max_amount"], 100)
        self.assertIs(type(g["limits"]["max_amount"]), int)

    def test_a_fraction_stays_a_fraction(self):
        self.assertEqual(self._grant(12.5)["limits"]["max_amount"], 12.5)

    def test_a_limit_that_is_not_finite_is_refused(self):
        with self.assertRaises(SystemExit):
            self._grant(float("nan"))


@_needs_oqs("liboqs-python is not installed")
class ProveMembershipFromAnInstanceTests(unittest.TestCase):
    """prove-membership --from-instance, as a holder runs it against a stand-in authority.
    Before this change the fetched set was checked against no key, so a set re-signed with any key passed
    and the wallet said the issuing authority had signed it; a set of any size was proved in; and
    the proof's root was never compared with the root signed beside the set."""

    PACK = WalletAgainstAnIssuerTests.PACK
    THREE = ["%064x" % i for i in range(1, 4)]

    def setUp(self):
        import oqs
        self.dir = tempfile.mkdtemp()
        self.wallet = os.path.join(self.dir, "w")
        pack = os.path.join(self.dir, "cred.json")
        with open(pack, "w") as f:
            json.dump(self.PACK, f)
        self.assertEqual(self._run("enroll", "--pack", pack).returncode, 0)
        self.V = _load_verifier()
        self.key = oqs.Signature("ML-DSA-65")
        self.pk = self.key.generate_keypair().hex()
        self.anchor = self._anchor(self.pk)

    def _run(self, *args):
        return subprocess.run([sys.executable, _WALLET, "--wallet", self.wallet, *args],
                              capture_output=True, text=True)

    def _anchor(self, *keys):
        path = os.path.join(self.dir, "anchor-%d.json" % len(os.listdir(self.dir)))
        with open(path, "w") as f:
            json.dump(list(keys), f)
        return path

    def _set(self, leaves, merkle_root="ab" * 32):
        """A polaris-epoch-leaves/1 set for epoch 7 in context 1, current, signed by this test's key."""
        from datetime import datetime, timedelta, timezone
        now = datetime.now(timezone.utc).replace(microsecond=0)
        b = {"format": "polaris-epoch-leaves/1", "authority": {"agency_id": 1, "name": "Authority A"},
             "epoch_id": 7, "context_id": 1, "merkle_root": merkle_root, "leaf_count": len(leaves),
             "all_leaves_hex": leaves, "leaves_root_hex": self.V._leaves_root(leaves),
             "issued_at": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "expires_at": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "algorithm": "ML-DSA-65", "public_key_hex": self.pk}
        b["signature_hex"] = self.key.sign(hashlib.sha3_256(self.V._epoch_leaves_canonical(b)).digest()).hex()
        return b

    def _prove(self, bundle, *flags):
        issuer = _StandInIssuer({"/api/v1/epoch/7/leaves": (200, bundle)})
        self.addCleanup(issuer.close)
        return self._run("prove-membership", "--from-instance", issuer.url, "--epoch-id", "7", *flags)

    def test_a_set_signed_by_a_key_nobody_named_is_refused(self):
        r = self._prove(self._set(self.THREE))
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("signed by the issuing authority", r.stderr)
        self.assertIn("no --issuer-anchor", r.stderr)

    def test_a_set_the_anchor_did_not_sign_is_refused(self):
        import oqs
        published = oqs.Signature("ML-DSA-65").generate_keypair().hex()
        r = self._prove(self._set(self.THREE), "--issuer-anchor", self._anchor(published))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not signed by a key among your --issuer-anchor keys", r.stderr)

    def test_a_set_below_the_floor_is_refused(self):
        r = self._prove(self._set(self.THREE), "--issuer-anchor", self.anchor)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("has 3 members, below the minimum of 20", r.stderr)

    def _twenty(self):
        binary = _zk_binary()
        if not os.path.exists(binary):
            self.skipTest("polaris-zk binary not built")
        leaves = [_leaf(binary, 42, self.PACK["token_value"], 1)] + [
            _leaf(binary, i, "OTHER-%d" % i, 1) for i in range(19)]
        out = subprocess.run([binary, "compute-root"], input=json.dumps({"leaves_hex": leaves}),
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return binary, leaves, json.loads(out.stdout)["epoch_root_hex"]

    def test_control_a_set_the_anchor_signed_is_proved_in_and_the_wallet_says_whose_key(self):
        binary, leaves, root = self._twenty()
        out = os.path.join(self.dir, "proof.json")
        r = self._prove(self._set(leaves, merkle_root=root), "--issuer-anchor", self.anchor, "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("anonymity set: 20 members, signed by key %s..., one of your --issuer-anchor keys"
                      % self.pk[:16], r.stderr)
        with open(out) as f:
            proof = f.read()
        self.assertEqual(json.loads(proof)["public_inputs"]["epoch_root_hex"], root)
        v = subprocess.run([binary, "verify"], input=proof, capture_output=True, text=True)
        self.assertTrue(json.loads(v.stdout)["verified"])

    def test_a_proof_over_another_root_than_the_signed_one_is_not_written(self):
        _binary, leaves, root = self._twenty()
        out = os.path.join(self.dir, "proof.json")
        r = self._prove(self._set(leaves, merkle_root="ab" * 32), "--issuer-anchor", self.anchor, "--out", out)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not the merkle_root the authority signed", r.stderr)
        self.assertFalse(os.path.exists(out), "no proof is written over a root the authority did not sign")


if __name__ == "__main__":
    unittest.main()
