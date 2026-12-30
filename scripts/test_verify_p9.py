# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""test_verify_p9.py — unit tests for the P9 additions to scripts/polaris-verify.py.

The P9 surface is exercised end to end by drills and the conformance suite, both of which
run outside the coverage harness. These are the fast tests: the pure logic, the refusal
paths, and above all TOTALITY. A detached verifier is a trust boundary that strangers feed
hostile input to, so every function here must return a verdict rather than raise.

One test is not about coverage at all. `test_holder_proof_statement_ignores_the_presented_code`
is the anti-coercion property in unit-test form: if the holder proof ever covered the
presented code, a coerced presentation would become distinguishable from a consenting one.
The invariant check reads the key list statically; this proves it on the bytes.

Run: python3 -m unittest test_verify_p9   (from scripts/)
"""
import hashlib
import importlib.util
import json
import os
import unittest
from datetime import datetime, timedelta, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("polaris_verify", os.path.join(_HERE, "polaris-verify.py"))
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

# Every P9 entry point, with an argument shape that is valid but meaningless. Used by the
# totality tests, which feed each of them the same battery of hostile inputs.
_HOSTILE = [None, 0, "", [], {}, {"format": None}, {"format": 123}, [1, 2, 3], True,
            {"format": "polaris-holder-proof/1", "signature_hex": "zz", "public_key_hex": "zz"},
            # 2026-09-17: the battery above had no dict carrying a WRONG-TYPED value, and
            # that is the class that broke five functions. `token_value: 1` reached
            # `.encode()`; `signature_hex: 1` reached `bytes.fromhex`, which raises TypeError
            # where only ValueError was caught; `_sd`-style list fields reached iteration;
            # `public_key_hex: 5` reached `.lower()`. Every one of them raised out of a
            # function whose docstring promises a verdict.
            {"token_value": 1, "algorithm": "ML-DSA-65", "signature_hex": "aa", "public_key_hex": "bb"},
            {"token_value": "t", "algorithm": "ML-DSA-65", "signature_hex": 1, "public_key_hex": 1},
            {"public_key_hex": 5}, {"root_hash_hex": 5}, {"revoked_leaves": 5},
            {"epoch": {"number": "a"}}, {"epoch": {"number": float("nan")}},
            {"epoch": 5}, {"prev": 5}, {"keys": 5}, {"cosignatures": ["a string"]},
            # And no non-finite number anywhere, which is the other half of the same story.
            {"number": float("inf")}, {"tree_size": "1"}, {"leaf_index": float("inf")}]


class TotalityTests(unittest.TestCase):
    """A refusal is a verdict. None of these may raise, whatever they are handed."""

    def _each(self, fn, **kw):
        for bad in _HOSTILE:
            with self.subTest(value=repr(bad)[:40]):
                out = fn(bad, **kw)
                self.assertIsInstance(out, dict, "a verdict, not an exception")

    def test_verify_attestation_is_total(self):
        self._each(V.verify_attestation)

    def test_verify_holder_binding_is_total(self):
        self._each(V.verify_holder_binding)

    def test_verify_holder_proof_is_total(self):
        self._each(V.verify_holder_proof)

    def test_verify_epoch_leaves_is_total(self):
        self._each(V.verify_epoch_leaves)

    def test_verify_timestamp_anchor_is_total(self):
        for bad in _HOSTILE:
            with self.subTest(value=repr(bad)[:40]):
                self.assertIsInstance(V.verify_timestamp_anchor(bad), dict)

    def test_member_index_is_total(self):
        for bad in _HOSTILE:
            self.assertIsNone(V.member_index(bad, "aa"))
        self.assertIsNone(V.member_index({"all_leaves_hex": "not-a-list"}, "aa"))


class ScopedNullifierTests(unittest.TestCase):
    """P9.3: the verifier's half of one-person-once. No Plonky2 needed for these.

    Every case here is about the PUBLIC INPUTS, which is where a relying party's rule
    actually lives. The proof bytes are the crate's business; whether this verifier binds
    the scope and holds a ledger is this file's.
    """

    ROOT = "ab" * 32
    NULL = "cd" * 32

    def _bundle(self, **over):
        pi = {"epoch_root_hex": self.ROOT, "epoch_id": 7, "context_id": 3, "nonce": 11,
              "scope": 1001, "nullifier_hex": self.NULL}
        pi.update(over)
        return {"proof_hex": "00", "public_inputs": pi}

    def test_a_proof_made_for_another_verifier_is_refused(self):
        v = V.verify_zk_against_root(self._bundle(), self.ROOT, 7, 3, expected_scope=2002)
        self.assertFalse(v["bound"])
        self.assertIn("scope", v["note"])

    def test_the_verifier_gets_the_nullifier_back(self):
        v = V.verify_zk_against_root(self._bundle(), self.ROOT, 7, 3, expected_scope=1001)
        self.assertTrue(v["bound"])
        self.assertEqual(v["nullifier"], self.NULL)

    def test_a_repeat_in_the_same_scope_is_refused(self):
        ledger = {self.NULL}
        v = V.verify_zk_against_root(self._bundle(), self.ROOT, 7, 3, expected_scope=1001,
                                     seen_nullifiers=ledger)
        self.assertFalse(v["fresh_nullifier"])
        self.assertIn("already been accepted", v["note"])

    def test_a_first_visit_is_fresh(self):
        v = V.verify_zk_against_root(self._bundle(), self.ROOT, 7, 3, expected_scope=1001,
                                     seen_nullifiers=set())
        self.assertTrue(v["fresh_nullifier"])

    def test_the_ledger_comparison_ignores_hex_case(self):
        v = V.verify_zk_against_root(self._bundle(nullifier_hex=self.NULL.upper()), self.ROOT, 7, 3,
                                     seen_nullifiers={self.NULL})
        self.assertFalse(v["fresh_nullifier"], "hex case must not let one person prove twice")

    def test_a_proof_with_no_nullifier_cannot_satisfy_a_scoped_verifier(self):
        # A pre-P9.3 bundle carries no nullifier. Accepting it would mean the verifier's
        # one-person-once rule silently stops applying to exactly the proofs that predate it.
        bundle = self._bundle()
        del bundle["public_inputs"]["nullifier_hex"]
        v = V.verify_zk_against_root(bundle, self.ROOT, 7, 3, seen_nullifiers=set())
        self.assertFalse(v["fresh_nullifier"])
        self.assertIn("no nullifier", v["note"])

    def test_without_a_ledger_the_verifier_does_not_guess(self):
        v = V.verify_zk_against_root(self._bundle(), self.ROOT, 7, 3)
        self.assertIsNone(v["fresh_nullifier"], "no ledger means no opinion, not a free pass")

    def test_a_public_input_is_an_integer_as_the_binary_reads_it(self):
        """2026-10-01: `int()` read "7", 7.9 and `true` as 7, 7 and 1, which the polaris-zk binary
        refuses, so such a proof was reported bound, and with no binary it abstained (exit 3)
        where the binary refuses it. Each of the four is one the binary requires."""
        absent = "/nonexistent/polaris-zk"
        for key, value in (("epoch_id", "7"), ("epoch_id", 7.0), ("context_id", True),
                           ("context_id", 3.9), ("nonce", "11"), ("scope", 2 ** 64), ("nonce", -1)):
            with self.subTest(key=key, value=value):
                v = V.verify_zk_against_root(self._bundle(**{key: value}), self.ROOT, 7, 3, zk_binary=absent)
                self.assertFalse(v["bound"])
                self.assertIn("malformed", v["note"])
        for key in ("nonce", "scope"):
            bundle = self._bundle()
            del bundle["public_inputs"][key]
            with self.subTest(missing=key):
                self.assertFalse(V.verify_zk_against_root(bundle, self.ROOT, 7, 3, zk_binary=absent)["bound"])
        v = V.verify_zk_against_root(self._bundle(scope=2 ** 64 - 1), self.ROOT, 7, 3, zk_binary=absent)
        self.assertTrue(v["bound"], "the largest u64 is one the binary reads")
        self.assertIsNone(v["proof_verified"], "and with no binary the check abstains")
        self.assertFalse(V.verify_zk_against_root(self._bundle(), self.ROOT, 7, 3, expected_nonce="11",
                                                  zk_binary=absent)["bound"],
                         "a caller's nonce that is not an integer matches nothing")
        # The nullifier too: 64 hex digits, as the binary decodes it, and always present.
        for value in (5, "cd" * 31, "zz" * 32, " " + "cd" * 32, ["cd" * 32]):
            with self.subTest(nullifier_hex=value):
                v = V.verify_zk_against_root(self._bundle(nullifier_hex=value), self.ROOT, 7, 3, zk_binary=absent)
                self.assertFalse(v["bound"])
                self.assertIn("malformed", v["note"])
        bundle = self._bundle()
        del bundle["public_inputs"]["nullifier_hex"]
        v = V.verify_zk_against_root(bundle, self.ROOT, 7, 3, zk_binary=absent)
        self.assertFalse(v["bound"], "a bundle with no nullifier is one the binary refuses")
        self.assertIn("no nullifier", v["note"])
        self.assertTrue(V.verify_zk_against_root(self._bundle(nullifier_hex=self.NULL.upper()), self.ROOT, 7, 3,
                                                 zk_binary=absent)["bound"])

    def test_it_is_total_on_hostile_public_inputs(self):
        for bad in (None, {}, {"public_inputs": None}, {"public_inputs": {"scope": "many"}},
                    {"public_inputs": {"epoch_root_hex": ROOT_JUNK}}):
            with self.subTest(value=repr(bad)[:40]):
                self.assertIsInstance(
                    V.verify_zk_against_root(bad, self.ROOT, 7, 3, expected_scope=1), dict)


ROOT_JUNK = object()


class CorrelationIsAboutTheTranscriptTests(unittest.TestCase):
    """`correlation: bounded` is a claim about THIS transcript, not about the mechanism.

    Until it was measured, the verdict was set whenever a scoped nullifier was present and
    never checked its own stated premise, that the presentation showed no stable
    credential. A presentation carrying a nullifier AND the full credential pack reported
    "bounded" while handing the verifier a stable token value, issuer key and signature.
    Two colluding verifiers link on any one of the three in a single comparison, and both
    of their verifiers had told them the correlation was bounded.

    That is the shape the lab exists to catch: a mechanism was present, so the property was
    assumed. Mechanism existence is not the property.
    """

    CRED = {"format": "polaris-authenticity-pack/1", "token_value": "STABLE-TOKEN-0001",
            "algorithm": "ML-DSA-65", "public_key_hex": "aa" * 1952,
            "signature_hex": "bb" * 3309}
    ZK = {"proof_hex": "00", "public_inputs": {"nullifier_hex": "cc" * 32}}

    def _corr(self, **parts):
        pres = {"format": "polaris-presentation/1"}
        pres.update(parts)
        return V.verify_presentation(pres, verifier_scope="verifier-A")

    def test_a_nullifier_beside_the_credential_is_not_bounded(self):
        v = self._corr(credential=self.CRED, zk_proof=self.ZK)
        self.assertEqual(v["correlation"], "exposed",
                         "a transcript containing a stable token value is correlatable "
                         "whatever handle the verifier keys its records by")

    def test_a_nullifier_with_the_credential_withheld_is_bounded(self):
        v = self._corr(zk_proof=self.ZK)
        self.assertEqual(v["correlation"], "bounded")
        self.assertEqual(v["pairwise_handle"], "cc" * 32)

    def test_the_holder_key_alone_exposes_it(self):
        """The holder key is the same value at every verifier, which is exactly why the
        pairwise handle is derived FROM it and why showing it defeats the point."""
        v = self._corr(zk_proof=self.ZK,
                       holder_binding={"holder_public_key_hex": "dd" * 32})
        self.assertEqual(v["correlation"], "exposed")

    def test_each_stable_field_alone_is_enough(self):
        for field in ("token_value", "public_key_hex", "signature_hex"):
            with self.subTest(field=field):
                v = self._corr(credential={"format": "polaris-authenticity-pack/1",
                                           field: "ee" * 8},
                               zk_proof=self.ZK)
                self.assertEqual(v["correlation"], "exposed",
                                 "%s is identical at every verifier" % field)

    def test_no_nullifier_is_never_bounded(self):
        self.assertEqual(self._corr(credential=self.CRED)["correlation"], "exposed")

    # ---- 2026-09-16: the same defect, one container over -------------------------------
    # The fix above enumerated the containers somebody had thought of, not the ones the
    # presentation format defines. `holder_proof` carries the token value AND the holder's
    # public key, and neither was looked at, so this transcript reported `bounded`.

    HOLDER_PROOF = {"format": "polaris-holder-proof/1", "token_value": "STABLE-TOKEN-0001",
                    "context_id": 4, "verifier_nonce": "nonce-from-verifier-A",
                    "issued_at": "2026-09-16T00:00:00Z", "algorithm": "ML-DSA-65",
                    "signature_hex": "bb" * 3309, "public_key_hex": "aa" * 1952}

    def test_a_holder_proof_without_a_binding_is_not_bounded(self):
        """The counterexample. The wallet emits `holder_proof` whenever a verifier supplies
        a nonce, and `holder_binding` only when the wallet holds a binding file, so a
        transcript with the proof and no binding is a shape the shipped tool produces."""
        v = self._corr(zk_proof=self.ZK, holder_proof=self.HOLDER_PROOF)
        self.assertEqual(v["correlation"], "exposed",
                         "the holder proof showed a stable token value and the holder's "
                         "public key; two verifiers link on either in one comparison")

    def test_each_container_that_can_carry_stable_material_is_checked(self):
        """One field per container, alone, with nothing else stable in the transcript."""
        for container, field, value in (
                ("credential", "token_value", "STABLE-TOKEN-0001"),
                ("credential", "token_id", 4711),
                ("holder_binding", "token_value", "STABLE-TOKEN-0001"),
                ("holder_binding", "signature_hex", "ff" * 64),
                ("holder_proof", "token_value", "STABLE-TOKEN-0001"),
                ("holder_proof", "public_key_hex", "aa" * 1952),
                ("status_assertion", "token_value", "STABLE-TOKEN-0001"),
                ("status_assertion", "signature_hex", "ff" * 64)):
            with self.subTest(container=container, field=field):
                v = self._corr(zk_proof=self.ZK, **{container: {field: value}})
                self.assertEqual(v["correlation"], "exposed",
                                 "%s.%s is the same value at every verifier" % (container, field))

    def test_an_integer_token_id_is_as_linkable_as_a_string_one(self):
        """The check tested `isinstance(val, str)`, so a numeric id would have walked past
        it. A token id is a small integer in every pack the application builds."""
        v = self._corr(zk_proof=self.ZK, credential={"token_id": 4711})
        self.assertEqual(v["correlation"], "exposed")

    def test_the_presented_code_alone_is_enough(self):
        """It is opaque and never interpreted. It does not have to be interpreted to be a
        handle: the holder sends the same code wherever they present."""
        v = self._corr(zk_proof=self.ZK, presented_code="CODE-HOLDER-0001")
        self.assertEqual(v["correlation"], "exposed")

    def test_the_strong_form_still_reaches_bounded(self):
        """The direction that keeps the widening honest. If every transcript became
        `exposed`, these tests would all pass and the verdict would carry no information."""
        v = self._corr(zk_proof=self.ZK)
        self.assertEqual(v["correlation"], "bounded")
        self.assertEqual(v["pairwise_handle"], "cc" * 32)

    def test_the_handle_of_a_proof_alone_is_said_to_be_unchecked(self):
        """With no credential the handle is the nullifier as the proof states it. The verdict is
        never usable and says that the proof is not checked here."""
        v = self._corr(zk_proof=self.ZK)
        self.assertIs(v["usable_offline"], False)
        self.assertIn(V._HANDLE_OF_A_PROOF_ALONE, v["note"].split("; "))
        for other in (self._corr(credential=self.CRED, zk_proof=self.ZK), self._corr(credential=self.CRED),
                      self._corr(), V.verify_presentation({"format": "polaris-presentation/1", "zk_proof": self.ZK})):
            self.assertNotIn(V._HANDLE_OF_A_PROOF_ALONE, other["note"], "said of a nullifier given as the handle alone")

    def test_a_credential_object_that_names_nobody_gives_no_handle(self):
        """The nullifier beside it does not stand in for the name it lacks."""
        for cred in ({}, {"format": "polaris-authenticity-pack/1"}, {"token_value": None}, {"token_value": 7}):
            with self.subTest(credential=cred):
                self.assertIsNone(self._corr(credential=cred, zk_proof=self.ZK)["pairwise_handle"])

    def test_the_epoch_root_does_not_make_a_presentation_exposed(self):
        """It is identical at every verifier and must NOT be listed: it is the commitment
        the proof is made against and is deliberately shared by the whole epoch. Listing it
        would make `bounded` unreachable and would misdescribe the anonymity set."""
        zk = {"proof_hex": "00",
              "public_inputs": {"epoch_root_hex": "ab" * 32, "epoch_id": 3, "scope": 77,
                                "nullifier_hex": "cc" * 32}}
        self.assertEqual(self._corr(zk_proof=zk)["correlation"], "bounded")

    def test_every_container_the_format_defines_has_been_decided_about(self):
        """The structural guard, and the actual lesson. An allowlist of field paths repeats
        this defect every time a sub-object is added. This fails if a container appears in
        the format with no entry in the stable-field table and no recorded reason."""
        listed = {c for c, _, _ in V._STABLE_CROSS_VERIFIER_FIELDS}
        # zk_proof carries nothing stable, for reasons stated beside the table: its
        # nullifier is scoped and its epoch root is the anonymity set.
        decided = listed | {"zk_proof"}
        self.assertEqual(set(V._PRESENTATION_CONTAINERS) - decided, set(),
                         "a container the presentation format defines has no decision "
                         "recorded about whether stable material can ride in it")
        for container, _field, why in V._PER_VERIFIER_SIGNATURES:
            self.assertIn(container, V._PRESENTATION_CONTAINERS)
            self.assertTrue(why.strip(), "say WHY it differs per verifier, not just that it does")


def _ml_dsa():
    """cryptography's ML-DSA module, or None where this installation has none."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return None
    return mldsa if hasattr(mldsa, "MLDSA65PrivateKey") else None


class _Key:
    """A fresh ML-DSA-65 key that seals a statement as its signer does."""

    def __init__(self):
        self._sk = _ml_dsa().MLDSA65PrivateKey.generate()
        self.hex = self._sk.public_key().public_bytes_raw().hex()

    def sign(self, data):
        return self._sk.sign(hashlib.sha3_256(data).digest()).hex()

    def seal(self, body, canonical):
        body = dict(body, algorithm="ML-DSA-65", public_key_hex=self.hex)
        return dict(body, signature_hex=self.sign(canonical(body)))


#: What JSON can put where a field is expected; the last is an unpaired surrogate, which has no UTF-8.
ODD_VALUES = (None, True, 0, 7, 1.5, "", "  ", "ab", [], [1], {}, {"a": 1}, "\ud800")


def one_field_changes(whole):
    """(path, value, a copy of `whole` with that value there), for every field at every depth."""
    def paths(o, at=()):
        for k, v in o.items():
            yield at + (k,)
            if isinstance(v, dict):
                yield from paths(v, at + (k,))

    def put(o, path, value):
        return dict(o, **{path[0]: value if len(path) == 1 else put(o[path[0]], path[1:], value)})

    for path in paths(whole):
        for value in ODD_VALUES:
            yield ".".join(path), value, put(whole, path, value)


class _TwoHolders(unittest.TestCase):
    """One issuer, two holders A and B, each with a credential, a status assertion, a binding and
    a holder key. Every signature is real, so a verdict here is the verifier's whole decision."""

    SCOPE, NONCE = "bar.example", "n-1"
    NAME = {"A": "TKN-HANDLE-A", "B": "TKN-HANDLE-B"}

    @classmethod
    def setUpClass(cls):
        cls.issuer, cls.key = _Key(), {"A": _Key(), "B": _Key()}
        cls.now = datetime.now(timezone.utc).replace(microsecond=0)
        cls.window = {"issued_at": cls.at(-5), "expires_at": cls.at(50)}

    @classmethod
    def at(cls, minutes):
        return (cls.now + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")

    def credential(self, who):
        return {"format": "polaris-authenticity-pack/1", "token_value": self.NAME[who], "algorithm": "ML-DSA-65",
                "public_key_hex": self.issuer.hex, "signature_hex": self.issuer.sign(self.NAME[who].encode("utf-8"))}

    def binding(self, who, signer=None, **over):
        body = dict({"format": "polaris-holder-binding/1", "token_value": self.NAME[who],
                     "holder_public_key_hex": self.key[who].hex, "holder_algorithm": "ML-DSA-65",
                     "bound_at": self.at(-5), "status": "active"}, **self.window)
        return (signer or self.issuer).seal(dict(body, **over), V._holder_binding_canonical)

    def not_signed_by_the_issuer(self):
        """A binding of B's key to A's credential that A signed and that names the issuer's key."""
        return dict(self.binding("A", self.key["A"], holder_public_key_hex=self.key["B"].hex),
                    public_key_hex=self.issuer.hex)

    def handle(self, value):
        return V.pairwise_handle(value, self.SCOPE)

    def raised(self, whole, ask):
        """Which one-field changes to `whole` get an exception, and not a verdict JSON can carry."""
        out, asked = [], 0
        for path, value, changed in one_field_changes(whole):
            asked += 1
            try:
                json.dumps(ask(changed))
            except Exception as e:   # noqa: BLE001  any exception is the finding
                out.append("%s=%s: %s" % (path, json.dumps(value), type(e).__name__))
        self.assertGreater(asked, 400)
        return out


@unittest.skipUnless(_ml_dsa(), "cryptography without ML-DSA")
class TheHandleOfAPresentationTests(_TwoHolders):
    """`pairwise_handle` is what a relying party keys its records by. Beside a credential it is
    derived from what was checked: the holder key when the holder proof is `proved`, so when the
    issuer bound that key to this credential and it signed this verifier's nonce, else the
    credential's own token_value. Nothing else in the presentation changes it."""

    def proof(self, who, **over):
        return self.key[who].seal(dict({"format": "polaris-holder-proof/1", "token_value": self.NAME[who], "context_id": 1,
                                        "verifier_nonce": self.NONCE, "issued_at": self.at(0)}, **over),
                                  V._holder_proof_canonical)

    def shown(self, who, held=False, **more):
        p = {"format": "polaris-presentation/1", "context_id": 1, "credential": self.credential(who),
             "status_assertion": self.issuer.seal(dict({"format": "polaris-status-assertion/1", "status": "ACTIVE",
                                                        "token_value": self.NAME[who]}, **self.window),
                                                  V._status_assertion_canonical)}
        if held:
            p.update(holder_binding=self.binding(who), holder_proof=self.proof(who))
        return dict(p, **more)

    def ask(self, presentation, **kw):
        return V.verify_presentation(presentation, **dict({
            "anchor_keys": [self.issuer.hex], "now": self.now, "expected_nonce": self.NONCE,
            "verifier_scope": self.SCOPE}, **kw))

    @staticmethod
    def nullifier(value):
        return {"proof_hex": "00", "public_inputs": {"nullifier_hex": value}}

    #: (the holder proof is shown, it is required)
    WAYS = ((False, False), (True, False), (True, True))

    def test_the_control_each_holder_has_one_handle_of_what_was_checked(self):
        for held, required in self.WAYS:
            for who in "AB":
                with self.subTest(held=held, required=required, who=who):
                    v = self.ask(self.shown(who, held), require_holder_proof=required)
                    self.assertEqual((v["usable_offline"], v["correlation"], v["note"]), (True, "exposed", None))
                    self.assertEqual(v["pairwise_handle"], self.handle(self.key[who].hex if held else self.NAME[who]))

    def test_a_stapled_proof_changes_neither_the_handle_nor_the_decision(self):
        """The nullifier here is the handle the other holder has at this verifier."""
        for held, required in self.WAYS:
            with self.subTest(held=held, required=required):
                own = self.ask(self.shown("A", held), require_holder_proof=required)
                other = self.ask(self.shown("B", held), require_holder_proof=required)["pairwise_handle"]
                v = self.ask(self.shown("A", held, zk_proof=self.nullifier(other)), require_holder_proof=required)
                self.assertEqual((v["usable_offline"], v["token_value"]), (True, self.NAME["A"]), v["note"])
                self.assertEqual(v["pairwise_handle"], own["pairwise_handle"])
                self.assertNotEqual(v["pairwise_handle"], other)
                self.assertEqual((v["correlation"], v["note"]), ("exposed", V._HANDLE_BESIDE_A_PROOF))

    def test_twenty_nullifiers_give_one_handle(self):
        for held in (False, True):
            with self.subTest(held=held):
                base = self.shown("A", held)
                handles = {self.ask(dict(base, zk_proof=self.nullifier("%064x" % n)))["pairwise_handle"]
                           for n in range(20)}
                self.assertEqual(handles, {self.ask(base)["pairwise_handle"]})

    def test_a_binding_of_the_other_holders_key_gives_no_handle_of_that_key(self):
        """The handle stays the credential's own, and the verdict is not usable."""
        for label, binding in (("the other holder's genuine binding", self.binding("B")),
                               ("the issuer's binding of that key to this credential",
                                self.binding("A", holder_public_key_hex=self.key["B"].hex)),
                               ("a binding the issuer did not sign", self.not_signed_by_the_issuer())):
            for by in ("no proof", "A", "B"):
                for zk in ({}, {"zk_proof": self.nullifier(self.handle(self.key["B"].hex))}):
                    with self.subTest(binding=label, holder_proof=by, stapled=bool(zk)):
                        more = dict(zk, holder_binding=binding, **({} if by == "no proof" else {"holder_proof": self.proof(by)}))
                        v = self.ask(self.shown("A", **more))
                        self.assertEqual((v["usable_offline"], v["token_value"]), (False, self.NAME["A"]))
                        self.assertEqual(v["pairwise_handle"], self.handle(self.NAME["A"]))

    def test_a_key_gives_its_handle_only_once_it_is_proved(self):
        """The issuer's own binding for this credential, with a proof that does not prove the key."""
        for label, more, kw in (
                ("no holder proof", {"holder_proof": None}, {}),
                ("no nonce given", {}, {"expected_nonce": None}),
                ("a proof over another nonce", {"holder_proof": self.proof("A", verifier_nonce="n-0")}, {}),
                ("a proof an hour old", {"holder_proof": self.proof("A", issued_at=self.at(-60))}, {}),
                ("a binding the issuer revoked", {"holder_binding": self.binding("A", status="revoked")}, {})):
            with self.subTest(label):
                v = self.ask(self.shown("A", True, **more), **kw)
                self.assertEqual((v["usable_offline"], v["holder"]["proved"], v["pairwise_handle"]),
                                 (False, False, self.handle(self.NAME["A"])))

    def test_every_one_field_change_gets_a_verdict_with_a_scope(self):
        """verify_presentation is total on hostile input, with a `verifier_scope` as without one."""
        whole = self.shown("A", True, zk_proof=self.nullifier("cc" * 32), token_value=self.NAME["A"])
        self.assertEqual(self.raised(whole, self.ask), [])
        self.assertEqual(self.raised(whole, lambda p: self.ask({k: x for k, x in p.items() if k != "credential"})), [])

    def test_public_inputs_that_are_no_object_state_no_nullifier(self):
        for value in (True, 7, 1.5, "  ", "ab", [1], "\ud800"):
            zk = {"proof_hex": "00", "public_inputs": value}
            with self.subTest(public_inputs=ascii(value), credential=True):
                self.assertEqual(self.ask(self.shown("A", zk_proof=zk)),
                                 self.ask(self.shown("A", zk_proof=self.nullifier("cc" * 32))))
            with self.subTest(public_inputs=ascii(value), credential=False):
                v = self.ask({k: x for k, x in self.shown("A", zk_proof=zk).items() if k != "credential"})
                self.assertEqual((v["usable_offline"], v["zk_present"], v["pairwise_handle"], v["correlation"]),
                                 (False, True, None, "exposed"))

    def test_a_name_that_cannot_be_encoded_has_no_handle_and_the_rest_of_the_verdict_stays(self):
        p = self.shown("A")
        p["credential"] = dict(p["credential"], token_value="\ud800")
        v = self.ask(p)
        self.assertEqual((v["credential_authentic"], v["usable_offline"], v["pairwise_handle"]), (False, False, None))
        self.assertEqual(dict(v, correlation=None), self.ask(p, verifier_scope=None))

    def test_two_issuers_each_name_their_own_credentials(self):
        """The README's sentence on more than one issuer: one name gives one handle, two proved keys give two."""
        second = _Key()

        def by_second(held):
            p = self.shown("B", held)
            p["credential"] = dict(p["credential"], token_value=self.NAME["A"], public_key_hex=second.hex,
                                   signature_hex=second.sign(self.NAME["A"].encode("utf-8")))
            for name, canonical in (("status_assertion", V._status_assertion_canonical),
                                    ("holder_binding", V._holder_binding_canonical)):
                if name in p:
                    p[name] = second.seal(dict(p[name], token_value=self.NAME["A"]), canonical)
            return dict(p, holder_proof=self.proof("B", token_value=self.NAME["A"])) if held else p

        for held in (False, True):
            with self.subTest(held=held):
                one, two = (self.ask(p, anchor_keys=[self.issuer.hex, second.hex], require_holder_proof=held)
                            for p in (self.shown("A", held), by_second(held)))
                self.assertEqual((one["usable_offline"], two["usable_offline"]), (True, True), two["note"])
                self.assertEqual(one["pairwise_handle"] == two["pairwise_handle"], not held)

    def test_a_proof_by_a_key_the_issuer_did_not_bind_gives_no_handle_of_it(self):
        """The proof is genuine, about this credential and over this nonce; the binding is not the issuer's."""
        v = self.ask(self.shown("A", holder_binding=self.not_signed_by_the_issuer(),
                                holder_proof=self.proof("B", token_value=self.NAME["A"])))
        self.assertEqual((v["usable_offline"], v["holder"]["proof_authentic"], v["pairwise_handle"]),
                         (False, True, self.handle(self.NAME["A"])))


@unittest.skipUnless(_ml_dsa(), "cryptography without ML-DSA")
class TheHandleOfAGrantTests(_TwoHolders):
    """An agent grant's handle is "of the bound holder key" (conformance/SPEC.md): given only when
    the grant's key is one the issuer bound to the credential, so when `principal_bound` is true."""

    def grant(self, by):
        return self.key[by].seal(dict({
            "format": "polaris-agent-grant/1", "grant_id": "g-1", "agent_public_key_hex": "ab" * 32,
            "agent_algorithm": "ML-DSA-65", "actions": ["read"], "limits": {}, "context_id": 1}, **self.window),
            V._agent_grant_canonical)

    def decide(self, binding, grant_by="A", credential="A", **kw):
        v = V.verify_agent_grant(self.grant(grant_by), binding=binding, credential=self.credential(credential), **dict({
            "now": self.now, "anchor_keys": [self.issuer.hex], "verifier_scope": self.SCOPE}, **kw))
        self.assertIs(v["grant_authentic"], True, v["note"])
        return v

    def test_the_control_the_bound_holders_own_handle(self):
        for who in "AB":
            v = self.decide(self.binding(who), who, who)
            self.assertEqual((v["principal_bound"], v["pairwise_handle"], v["correlation"]),
                             (True, self.handle(self.key[who].hex), "exposed"), v["note"])
        self.assertIsNone(self.decide(self.binding("A"), verifier_scope=None)["pairwise_handle"])

    def test_every_one_field_change_gets_a_verdict_with_a_scope(self):
        whole = {"grant": self.grant("A"), "binding": self.binding("A"), "credential": self.credential("A"),
                 "scope": self.SCOPE}

        def ask(o):
            return V.verify_agent_grant(o["grant"], binding=o["binding"], credential=o["credential"], now=self.now,
                                        anchor_keys=[self.issuer.hex], verifier_scope=o["scope"],
                                        requested_action="read", expected_context=1)
        self.assertEqual(ask(whole)["pairwise_handle"], self.handle(self.key["A"].hex))
        self.assertEqual(self.raised(whole, ask), [])

    def test_a_grant_whose_key_is_not_bound_has_no_handle(self):
        unsigned = {"format": "polaris-holder-binding/1", "holder_public_key_hex": self.key["B"].hex}
        for label, args, kw in (
                ("the other holder's genuine binding", (self.binding("B"),), {}),
                ("the other holder's binding and credential", (self.binding("B"), "A", "B"), {}),
                ("a binding the issuer did not sign", (self.not_signed_by_the_issuer(),), {}),
                ("an object with a format and a key, unsigned", (unsigned,), {}),
                ("a binding the issuer revoked", (self.binding("A", status="revoked"),), {}),
                ("an issuer this service does not trust", (self.binding("A"),), {"anchor_keys": [self.key["B"].hex]})):
            with self.subTest(label):
                v = self.decide(*args, **kw)
                self.assertEqual((v["principal_bound"], v["usable"], v["pairwise_handle"], v["correlation"]),
                                 (False, False, None, "exposed"))


class TheTextOfAHandleTests(unittest.TestCase):
    """`pairwise_handle` hashes UTF-8, so text that has none gives no handle."""

    def test_text_that_cannot_be_encoded_gives_none(self):
        for name, scope in (("\ud800", "s"), ("a\udfffb", "s"), ("ab", "\ud800"), ("ab", "s\udc00")):
            with self.subTest(name=ascii(name), scope=ascii(scope)):
                self.assertIsNone(V.pairwise_handle(name, scope))

    def test_the_control_text_that_can_be_encoded_is_hashed_as_it_stands(self):
        for name, scope in (("ab" * 32, "bar.example"), ("\u00e9\u6f22", "s"), ("\U0001f600", "\ufffd")):
            with self.subTest(name=ascii(name)):
                self.assertEqual(V.pairwise_handle(name, scope), hashlib.sha3_256(
                    ("polaris-pairwise/1|%s|%s" % (name, scope)).encode("utf-8")).hexdigest())


class HolderProofStatementTests(unittest.TestCase):
    """P9.1's constitutional property, on the bytes."""

    BASE = {"format": "polaris-holder-proof/1", "token_value": "T", "context_id": 1,
            "verifier_nonce": "n", "issued_at": "2026-09-10T00:00:00Z", "algorithm": "ML-DSA-65"}

    def test_holder_proof_statement_ignores_the_presented_code(self):
        consent = V._holder_proof_canonical(dict(self.BASE, presented_code="ORDINARY"))
        duress = V._holder_proof_canonical(dict(self.BASE, presented_code="PLEASE-HELP-ME"))
        self.assertEqual(consent, duress,
                         "a holder proof that covered the presented code would make a coerced "
                         "presentation distinguishable from a consenting one")

    def test_the_statement_covers_what_it_must(self):
        signed = json.loads(V._holder_proof_canonical(self.BASE).decode("utf-8"))
        self.assertEqual(set(signed), {"format", "token_value", "context_id",
                                       "verifier_nonce", "issued_at", "algorithm"})

    def test_the_statement_is_canonical(self):
        a = V._holder_proof_canonical({k: self.BASE[k] for k in sorted(self.BASE)})
        b = V._holder_proof_canonical({k: self.BASE[k] for k in reversed(sorted(self.BASE))})
        self.assertEqual(a, b, "key order must not change the bytes a holder signs")


class MerkleTests(unittest.TestCase):
    """RFC 6962 inclusion, the arithmetic the SDKs had to reimplement (P9.6)."""

    def setUp(self):
        self.entries = [hashlib.sha3_256(("e%d" % i).encode()).hexdigest() for i in range(7)]
        self.root = V.merkle_tree_head(self.entries)

    def test_every_entry_proves(self):
        for i, e in enumerate(self.entries):
            self.assertTrue(V.verify_inclusion(i, len(self.entries), V._lh(e), self.root,
                                               V.inclusion_proof(i, self.entries)),
                            "entry %d must prove" % i)

    def test_a_wrong_index_does_not_prove(self):
        self.assertFalse(V.verify_inclusion(1, len(self.entries), V._lh(self.entries[0]),
                                            self.root, V.inclusion_proof(0, self.entries)))

    def test_an_index_out_of_range_is_refused(self):
        self.assertFalse(V.verify_inclusion(99, 7, V._lh(self.entries[0]), self.root, []))
        self.assertFalse(V.verify_inclusion(-1, 7, V._lh(self.entries[0]), self.root, []))

    def test_a_truncated_path_does_not_prove(self):
        self.assertFalse(V.verify_inclusion(3, len(self.entries), V._lh(self.entries[3]),
                                            self.root, V.inclusion_proof(3, self.entries)[:-1]))


class EpochLeavesTests(unittest.TestCase):
    """P9.2: the published anonymity set, checkable with SHA3-256 alone."""

    def setUp(self):
        self.leaves = [hashlib.sha3_256(("m%d" % i).encode()).hexdigest() for i in range(5)]

    def test_the_commitment_is_order_independent(self):
        import random
        shuffled = list(self.leaves)
        random.shuffle(shuffled)
        self.assertEqual(V._leaves_root(self.leaves), V._leaves_root(shuffled),
                         "the set is a set; publishing order must not change its commitment")

    def test_the_commitment_changes_when_a_member_changes(self):
        swapped = self.leaves[:-1] + [hashlib.sha3_256(b"intruder").hexdigest()]
        self.assertNotEqual(V._leaves_root(self.leaves), V._leaves_root(swapped))

    def test_a_member_finds_itself_and_a_stranger_does_not(self):
        bundle = {"all_leaves_hex": self.leaves}
        self.assertEqual(V.member_index(bundle, self.leaves[2]), 2)
        self.assertEqual(V.member_index(bundle, self.leaves[2].upper()), 2, "hex case must not matter")
        self.assertIsNone(V.member_index(bundle, "ff" * 32))

    def test_a_non_bundle_is_refused_by_format(self):
        v = V.verify_epoch_leaves({"format": "polaris-revocation-feed/1"})
        self.assertFalse(v["leaves_authentic"])
        self.assertIn("not a", v["note"])


class LegacyAndRefusalTests(unittest.TestCase):
    """The paths that decide without a signature: legacy attestations, absent anchors."""

    def test_an_unsigned_attestation_is_legacy_not_a_failure(self):
        v = V.verify_attestation({"attested_agency_id": 2, "context_id": 1})
        self.assertFalse(v["signed"])
        self.assertFalse(v["attestation_authentic"])
        self.assertIn("legacy", v["note"])

    def test_a_signed_attestation_of_the_wrong_format_is_refused(self):
        v = V.verify_attestation({"format": "polaris-timestamp/1", "signature_hex": "ab",
                                  "public_key_hex": "cd"})
        self.assertTrue(v["signed"])
        self.assertFalse(v["attestation_authentic"])

    def test_a_timestamp_without_an_anchor_says_so(self):
        v = V.verify_timestamp_anchor({"format": "polaris-timestamp/1"})
        self.assertFalse(v["anchored"])
        self.assertIn("no anchor", v["note"])

    def test_an_anchor_proof_for_another_timestamp_is_refused(self):
        ts = {"format": "polaris-timestamp/1", "digest_hex": "00" * 32,
              "anchor": {"proof": {"entry_hex": "ff" * 32}, "sth": {}}}
        v = V.verify_timestamp_anchor(ts)
        self.assertFalse(v["anchored"])
        self.assertIn("not for this timestamp", v["note"])

    def test_a_holder_binding_of_the_wrong_format_is_refused(self):
        v = V.verify_holder_binding({"format": "polaris-status-assertion/1"})
        self.assertFalse(v["binding_authentic"])

    def test_a_holder_proof_with_bad_hex_is_refused_not_raised(self):
        v = V.verify_holder_proof({"format": "polaris-holder-proof/1", "algorithm": "ML-DSA-65",
                                   "public_key_hex": "nothex", "signature_hex": "alsonothex"})
        self.assertFalse(v["proof_authentic"])
        self.assertIn("hex", v["note"])


if __name__ == "__main__":
    unittest.main()


class TheEightFunctionsTheBatteryDidNotCoverTests(unittest.TestCase):
    """Totality for the entry points `_HOSTILE` never reached, and the class it never had.

    An adversarial review on 2026-09-17 found every one of these raising out of a function
    whose docstring promises a verdict. `verify_pack` is the sharpest: it is the primary
    external door, the stranger chooses the JSON, and the crash came out of the shipped
    command as a traceback on stderr, an EMPTY stdout and exit 1, a code the module's own
    docstring does not define. A relying party parsing stdout got nothing.
    """

    def _each(self, label, call):
        for bad in _HOSTILE:
            with self.subTest(fn=label, value=repr(bad)[:44]):
                out = call(bad)
                self.assertTrue(isinstance(out, (dict, tuple, bool, type(None))),
                                "%s must return a verdict, got %r" % (label, out))

    def test_verify_pack_is_total(self):
        self._each("verify_pack", V.verify_pack)

    def test_verify_stapled_is_total_in_both_arguments(self):
        self._each("verify_stapled(pack)", lambda b: V.verify_stapled(b, {}))
        self._each("verify_stapled(assertion)", lambda b: V.verify_stapled({}, b))

    def test_verify_cosignature_is_total(self):
        self._each("verify_cosignature", V.verify_cosignature)

    def test_verify_publication_is_total(self):
        self._each("verify_publication", lambda b: V.verify_publication(b, b, "k"))

    def test_the_three_structural_detectors_are_total(self):
        """These take two artifacts off the wire from two DIFFERENT sources and compare
        them, which is the whole point of a fork detector, and none had a type guard."""
        for label, call in (("check_epoch_chain", lambda b: V.check_epoch_chain(b, {})),
                            ("check_epoch_chain(2)", lambda b: V.check_epoch_chain({}, b)),
                            ("epoch_aligned", lambda b: V.epoch_aligned(b, {})),
                            ("epoch_aligned(2)", lambda b: V.epoch_aligned({}, b)),
                            ("check_revocation_progression",
                             lambda b: V.check_revocation_progression(b, {})),
                            ("check_revocation_progression(2)",
                             lambda b: V.check_revocation_progression({}, b))):
            self._each(label, call)

    def test_a_hostile_cosignature_list_does_not_crash_the_anchor_check(self):
        """`anchor` is unsigned by design, so an attacker writes the list freely, and
        `verify_witnessed_checkpoint` calls `verify_cosignature` on every element of it.
        One string in that list raised out of `verify_timestamp_anchor`, whose docstring
        ends "Total on hostile input"."""
        for junk in (["a string"], [None], [5], [[]], "not-a-list", 5):
            with self.subTest(cosignatures=repr(junk)[:30]):
                ts = {"format": "polaris-timestamp/1",
                      "anchor": {"proof": {}, "sth": {}, "cosignatures": junk}}
                self.assertIsInstance(V.verify_timestamp_anchor(ts), dict)


class RevocationProgressionFailsClosedTests(unittest.TestCase):
    """check_revocation_progression compares as_of; one it cannot read is not a forward step.

    Until 2026-10-15 a parse failure was swallowed and the pair reported as progressing."""

    @staticmethod
    def _feed(as_of, leaves=("aa" * 32,)):
        feed = {"public_key_hex": "ab" * 32, "revoked_leaves": list(leaves)}
        if as_of is not None:
            feed["as_of"] = as_of
        return feed

    def test_an_unreadable_as_of_does_not_progress(self):
        older = self._feed("2026-05-01T00:00:00Z")
        for label, newer in (("not a timestamp", self._feed("yesterday")),
                             ("a number", self._feed(5)),
                             ("missing", self._feed(None))):
            with self.subTest(label):
                r = V.check_revocation_progression(older, newer)
                self.assertIs(r["progresses"], False, r["note"])
                self.assertIn("cannot be decided", r["note"])
                r = V.check_revocation_progression(newer, older)
                self.assertIs(r["progresses"], False, r["note"])

    def test_readable_feeds_still_decide(self):
        """The controls: forward progresses, backward is a rollback."""
        older, newer = self._feed("2026-05-01T00:00:00Z"), self._feed("2026-05-02T00:00:00Z")
        self.assertIs(V.check_revocation_progression(older, newer)["progresses"], True)
        r = V.check_revocation_progression(newer, older)
        self.assertEqual((r["progresses"], r["rolled_back"]), (False, True))


class ForkDetectionSurvivesANonFiniteEpochTests(unittest.TestCase):
    """A fork detector defeated by three characters is a fork detector that is not there.

    Every comparison against NaN is False, so `n1 <= n2`, `nlo == nhi` and `nhi == nlo + 1`
    were all False and the pair fell through to the "monotone but non-adjacent" SUCCESS
    return at the bottom of the function. `json.loads` accepts the bare literal `NaN` by
    default, which is how it arrives.
    """

    KEY = "ab" * 32

    def _cp(self, number, root, prev=None):
        # `prev` hangs off the CHECKPOINT, not the epoch: check_epoch_chain reads
        # `hi.get("prev")` where `hi` is the checkpoint it decided was the later one.
        cp = {"public_key_hex": self.KEY, "epoch": {"number": number, "root_hex": root}}
        if prev is not None:
            cp["prev"] = prev
        return cp

    def test_two_roots_at_one_epoch_is_a_fork(self):
        v = V.check_epoch_chain(self._cp(5, "aa"), self._cp(5, "bb"))
        self.assertTrue(v["fork"], "the positive control: this IS a fork")

    def test_a_non_finite_epoch_number_cannot_turn_a_fork_into_agreement(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(number=repr(bad)):
                v = V.check_epoch_chain(self._cp(5, "aa"), self._cp(bad, "bb"))
                self.assertFalse(v["consistent"],
                                 "a checkpoint whose epoch number is %r must not be "
                                 "reported as consistent with anything" % bad)

    def test_a_non_numeric_epoch_number_is_refused_rather_than_compared(self):
        for bad in ("5", None, [], True, {}):
            with self.subTest(number=repr(bad)):
                v = V.check_epoch_chain(self._cp(5, "aa"), self._cp(bad, "bb"))
                self.assertFalse(v["consistent"])

    def test_a_clean_adjacent_pair_still_chains(self):
        """The direction that keeps the rest honest. A detector that called every pair
        inconsistent would pass every test above while telling a relying party nothing."""
        later = self._cp(6, "bb", prev={"number": 5, "root_hex": "aa"})
        v = V.check_epoch_chain(self._cp(5, "aa"), later)
        self.assertTrue(v["consistent"], v["note"])
        self.assertFalse(v["fork"])


class GrantLimitsSurviveANonFiniteNumberTests(unittest.TestCase):
    """`limits` is inside the SIGNED statement, so a grant signed with `max_amount: NaN` was
    a signed UNLIMITED grant wearing a limit field."""

    def test_a_nan_limit_does_not_authorise_any_amount(self):
        ok, note = V.grant_within_limits({"limits": {"max_amount": float("nan")}}, 0, 10 ** 9)
        self.assertFalse(ok, "a limit this verifier cannot evaluate must be REFUSED, which "
                             "is what the docstring promises, not ignored")
        self.assertIn("finite", note)

    def test_a_nan_amount_does_not_clear_a_real_limit(self):
        ok, _ = V.grant_within_limits({"limits": {"max_amount": 100}}, 0, float("nan"))
        self.assertFalse(ok)

    def test_an_infinite_use_count_is_refused_rather_than_crashing(self):
        """`int(float('inf'))` raises OverflowError, which `(TypeError, ValueError)` does
        not catch, so this crashed instead of refusing."""
        for grant, uses in (({"limits": {"max_uses": float("inf")}}, 0),
                            ({"limits": {"max_uses": 3}}, float("inf"))):
            with self.subTest(uses=repr(uses)):
                ok, note = V.grant_within_limits(grant, uses)
                self.assertFalse(ok)
                self.assertIsInstance(note, str)

    def test_a_real_limit_still_admits_and_still_refuses(self):
        self.assertEqual(V.grant_within_limits({"limits": {"max_amount": 100}}, 0, 50), (True, None))
        self.assertFalse(V.grant_within_limits({"limits": {"max_amount": 100}}, 0, 1000)[0])
        self.assertEqual(V.grant_within_limits({"limits": {"max_uses": 3}}, 1), (True, None))
        self.assertFalse(V.grant_within_limits({"limits": {"max_uses": 3}}, 3)[0])


class GrantLimitsThatAreNotAnObjectTests(unittest.TestCase):
    """2026-09-30: `limits` present but not an object (a list, a string, a number) read as no
    limits, so a signed bounded grant answered as unlimited: `{"limits": [{"max_uses": 1}]}`
    passed at any use count here and in polaris-verify, while the TypeScript SDK refused the
    list. Absent means unlimited; present and unreadable is refused, as the docstring says."""

    def test_limits_that_are_not_an_object_are_refused(self):
        for limits in ([{"max_uses": 1}], [], "max_uses=1", 1, 0, True):
            with self.subTest(limits=limits):
                ok, note = V.grant_within_limits({"limits": limits}, 5, 10 ** 9)
                self.assertFalse(ok, "a limit this verifier cannot read must be refused, not ignored")
                self.assertIn("not an object", note)

    def test_a_grant_that_is_not_an_object_is_refused(self):
        for grant in (None, [], "grant", 3):
            with self.subTest(grant=grant):
                self.assertFalse(V.grant_within_limits(grant, 0)[0])

    def test_absent_or_empty_limits_still_mean_unlimited(self):
        for grant in ({}, {"limits": None}, {"limits": {}}):
            with self.subTest(grant=grant):
                self.assertEqual(V.grant_within_limits(grant, 10 ** 6, 10 ** 9), (True, None))


class TheCrossAuthorityDecisionReadsEveryStatedWindowTests(unittest.TestCase):
    """The detached verifier held to the SDKs' answers on one fixture, under real ML-DSA-65.

    2026-09-28: `verify_cross_authority` read an edge's window only when the edge was SIGNED.
    `verify_attestation` returns before it looks at `valid_until` for an unsigned (legacy)
    edge, so `expired` stayed None and an edge whose own manifest said it had ended still
    granted acceptance; the exchange and zero-knowledge paths in this file already applied
    `_attestation_window_open` to every edge. An edge that states no window is legacy and is
    accepted as before: the published cross-authority vectors carry exactly that edge.
    """

    WANT = {"open": "accept", "closed": "reject", "unreadable": "reject",
            "unsigned-open": "accept", "unsigned-closed": "reject",
            "unsigned-unreadable": "reject", "unsigned-no-window": "accept"}

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(_HERE, "..", "sdk", "testdata", "federation-edge-window.json")) as fh:
            cls.f = json.load(fh)

    def test_every_window_decides_as_the_sdks_do(self):
        f = self.f
        if not any(V._provider_available(name) for name in V.REAL_PROVIDERS):
            self.skipTest("needs an ML-DSA-65 provider")
        self.assertEqual(set(f["manifests"]), set(self.WANT), "the fixture and this table drifted")
        for window, want in self.WANT.items():
            with self.subTest(window=window):
                got = V.verify_cross_authority(f["pack"], f["_fixture"]["context_id"],
                                               [f["manifests"][window]], now=f["_fixture"]["now"],
                                               trusted_anchors=[f["trusted_anchor"]])
                self.assertEqual(got["decision"], want, got.get("reasons"))


class TheAttestationWindowIsReadTests(unittest.TestCase):
    """`valid_until` is in the signed statement and was compared to NOTHING.

    It appeared exactly once in the verifier, inside `_attestation_canonical`, and no
    consumer read it. A trust edge an authority time-boxed to one year kept granting
    cross-authority acceptance six years past its end, because the manifest carrying the row
    was fresh and the row's own window was never looked at. Two published promises said
    otherwise: WIRE-SPEC section 3.14 ("and the window, so it cannot be extended") and the
    Python SDK's own comment ("which the trust decision reads").
    """

    def _att(self, valid_until):
        return {"format": "polaris-trust-attestation/1", "attesting_agency_id": "A",
                "attested_agency_id": "B", "attested_public_key_hex": "cc" * 32,
                "context_id": 1, "attested_date": "2020-01-01", "valid_until": valid_until}

    def test_an_expired_window_is_closed(self):
        for until in ("2020-01-01T00:00:00Z", "1970-01-01T00:00:00Z"):
            with self.subTest(valid_until=until):
                self.assertFalse(V._attestation_window_open(self._att(until),
                                                            "2026-09-17T00:00:00Z"))

    def test_an_unreadable_window_is_closed_not_open(self):
        """Otherwise `valid_until: "forever"` is how you sign a permanent trust edge."""
        for until in ("not-a-date", "", 5, [], {}, True):
            with self.subTest(valid_until=repr(until)):
                self.assertFalse(V._attestation_window_open(self._att(until),
                                                            "2026-09-17T00:00:00Z"))

    def test_a_live_window_is_open(self):
        self.assertTrue(V._attestation_window_open(self._att("2099-01-01T00:00:00Z"),
                                                   "2026-09-17T00:00:00Z"))

    def test_no_window_stated_is_not_a_window_that_closed(self):
        att = self._att(None)
        att.pop("valid_until")
        self.assertTrue(V._attestation_window_open(att, "2026-09-17T00:00:00Z"))

    def test_the_verdict_reports_the_window_it_read(self):
        v = V.verify_attestation(self._att("2020-01-01T00:00:00Z"), now="2026-09-17T00:00:00Z")
        self.assertIn("expired", v)
        self.assertIn("valid_until", v)


class TheKeyStatusDefaultSaysUnknownTests(unittest.TestCase):
    """A key-revocation function defaulted to "active" for every value it did not
    recognise, so `COMPROMISED` with a capital letter read as a usable key."""

    KEY = "ab" * 32

    def _tl(self, status):
        return {"keys": [{"public_key_hex": self.KEY, "status": status,
                          "registered_at": "2020-01-01T00:00:00Z"}]}

    def test_the_three_words_the_specification_fixes_are_read(self):
        for status in ("active", "retired", "compromised"):
            with self.subTest(status=status):
                self.assertEqual(V.key_status_at(self._tl(status), self.KEY,
                                                 "2026-09-17T00:00:00Z"), status)

    def test_a_compromised_key_was_active_before_it_was_compromised(self):
        """The case the first version of this guard broke, caught by the
        timestamp-transparency drill rather than by any test here.

        `compromised_at` exists separately from the status precisely because a compromise is
        usually discovered after it happened, so asking about an instant BEFORE it must
        answer `active`. A guard written as `status != "active"` returns `unknown` for that
        and takes a genuine, correctly-dated timestamp down with it. The test is membership
        in the vocabulary, not equality with one word.
        """
        tl = {"keys": [{"public_key_hex": self.KEY, "status": "compromised",
                        "registered_at": "2020-01-01T00:00:00Z",
                        "compromised_at": "2026-01-01T00:00:00Z", "retired_at": None}]}
        self.assertEqual(V.key_status_at(tl, self.KEY, "2025-06-01T00:00:00Z"), "active",
                         "before the compromise instant, the key WAS active")
        self.assertEqual(V.key_status_at(tl, self.KEY, "2026-06-01T00:00:00Z"), "compromised",
                         "after it, it is not")

    def test_anything_else_is_unknown_rather_than_active(self):
        for status in ("COMPROMISED", "Compromised", "revoked", "suspended", None, 1, [], {}):
            with self.subTest(status=repr(status)):
                self.assertEqual(V.key_status_at(self._tl(status), self.KEY,
                                                 "2026-09-17T00:00:00Z"), "unknown",
                                 "an out-of-vocabulary status must not read as usable")

    def test_every_entry_that_carries_the_key_is_read(self):
        """A key several agencies sign with is carried once for each of them, and the order of the
        entries decides nothing."""
        at = "2026-09-17T00:00:00Z"
        entry = {"compromised": {"status": "compromised"}, "unknown": {"status": "suspended"},
                 "active": {"status": "active"}, "retired": {"status": "retired"},
                 None: {"status": "active", "registered_at": "2027-01-01T00:00:00Z"}}
        order = list(entry)             # the first of these that either entry gives is the answer
        for i, one in enumerate(order):
            for j, other in enumerate(order):
                with self.subTest(first=one, second=other):
                    tl = {"keys": [dict(entry[one], public_key_hex=self.KEY),
                                   {"public_key_hex": "cd" * 32, "status": "compromised"},
                                   dict(entry[other], public_key_hex=self.KEY.upper())]}
                    self.assertEqual(V.key_status_at(tl, self.KEY, at), order[min(i, j)])

    def test_the_instants_decide_whatever_the_status_word(self):
        before, at, after = ("2026-09-%d" % d + "T00:00:00Z" for d in (16, 17, 18))
        for status in ("active", "retired", "compromised"):
            entry = {"public_key_hex": self.KEY, "status": status, "registered_at": at, "retired_at": None,
                     "compromised_at": before}
            with self.subTest(status=status, instant="between the compromise and the registration"):
                self.assertEqual(V.key_status_at({"keys": [entry]}, self.KEY, before), "compromised")
            entry = dict(entry, registered_at=before, retired_at=at, compromised_at=after)
            for instant, word in ((before, "active"), (at, "retired"), (after, "compromised")):
                with self.subTest(status=status, instant=instant):
                    self.assertEqual(V.key_status_at({"keys": [entry]}, self.KEY, instant), word)

    def test_an_instant_that_cannot_be_read_counts_against_the_key(self):
        """WIRE-SPEC 3.19: a retirement stated at an instant nobody can read has happened, and a
        registration stated so has not. A compromise and an unknown word are asked first. Null is no
        instant at all; an empty string is one that cannot be read."""
        early, late, at = "2026-08-01T00:00:00Z", "2027-01-01T00:00:00Z", "2026-09-17T00:00:00Z"
        for bad in ("soon", "", "2026-02-31T00:00:00Z", 5, False, ["2026-08-01"]):
            for entry, word in (
                    ({"retired_at": bad}, "retired"),
                    ({"retired_at": bad, "registered_at": early}, "retired"),
                    ({"retired_at": bad, "registered_at": late}, None),
                    ({"retired_at": bad, "compromised_at": late}, "retired"),
                    ({"registered_at": bad}, None),
                    ({"registered_at": bad, "retired_at": late}, None),
                    ({"registered_at": bad, "retired_at": early}, "retired"),
                    ({"registered_at": bad, "retired_at": bad}, "retired"),
                    ({"registered_at": bad, "status": "retired"}, "retired"),
                    ({"registered_at": bad, "status": "retired", "retired_at": late}, None),
                    ({"registered_at": bad, "compromised_at": early}, "compromised"),
                    ({"registered_at": bad, "compromised_at": late}, None),
                    ({"registered_at": bad, "status": "compromised"}, "compromised"),
                    ({"registered_at": bad, "status": "suspended"}, "unknown"),
                    ({"compromised_at": bad}, "compromised"),
                    ({"compromised_at": bad, "registered_at": late}, "compromised")):
                with self.subTest(unreadable=repr(bad), entry={k: v for k, v in entry.items() if v is not bad}):
                    tl = {"keys": [{"public_key_hex": self.KEY, "status": "active", **entry}]}
                    self.assertEqual(V.key_status_at(tl, self.KEY, at), word)
        for entry in ({}, {"registered_at": None}, {"registered_at": None, "retired_at": None, "compromised_at": None}):
            with self.subTest(null=entry):
                tl = {"keys": [{"public_key_hex": self.KEY, "status": "active", **entry}]}
                self.assertEqual(V.key_status_at(tl, self.KEY, at), "active", "null is absent, not unreadable")

    def test_an_instant_written_without_an_offset_is_utc(self):
        """An instance writes the instants of a listed key without one (WIRE-SPEC 2.2)."""
        tl = {"keys": [{"public_key_hex": self.KEY, "status": "retired", "registered_at": "2026-09-17T09:30:00",
                        "retired_at": "2026-09-17T09:30:01.250000", "compromised_at": None}]}
        for at, word in (("2026-09-17T09:29:59Z", None), ("2026-09-17T09:30:00Z", "active"),
                         ("2026-09-17T09:30:01Z", "active"), ("2026-09-17T09:30:02Z", "retired")):
            with self.subTest(at):
                self.assertEqual(V.key_status_at(tl, self.KEY, at), word)

    def test_an_instant_with_no_time_zone_is_utc_and_an_unreadable_one_answers_none(self):
        import datetime
        tl = {"keys": [{"public_key_hex": self.KEY, "status": "compromised", "compromised_at": "2026-09-17T00:00:00Z"}]}
        self.assertEqual(V.key_status_at(tl, self.KEY, datetime.datetime(2026, 9, 17)), "compromised")
        self.assertEqual(V.key_status_at(tl, self.KEY, datetime.datetime(2026, 9, 16, 23, 59)), "active")
        self.assertIsNone(V.key_status_at(tl, self.KEY, "not a time"))


class TheCborDecoderIsBoundedTests(unittest.TestCase):
    """996 nested arrays, 997 bytes of input, raised RecursionError out of `verify_mdoc`,
    whose catch clause does not list it. With the recursion limit raised, which embedders
    do, the same input segmentation-faulted the process, and a SIGSEGV is not an exception
    anybody can catch."""

    def test_deep_nesting_is_a_verdict_not_a_stack_overflow(self):
        for label, data in (("996 nested arrays", b"\x81" * 996 + b"\x00"),
                            ("50000 nested maps", b"\xaa" * 50000)):
            with self.subTest(label):
                self.assertIsInstance(V.verify_mdoc(data), dict)

    def test_a_non_scalar_cbor_map_key_is_a_verdict(self):
        """`out[k] = v` raised `TypeError: unhashable type`, which the handler did not
        catch. The two INNER cbor decodes already caught it; the outer one did not."""
        for label, data in (("map with a list key", b"\xa1\x80\x00"),
                            ("map with a map key", b"\xa1\xa0\x00")):
            with self.subTest(label):
                self.assertIsInstance(V.verify_mdoc(data), dict)

    def test_a_shallow_document_still_decodes(self):
        self.assertIsInstance(V.verify_mdoc(b"\xa1\x00\x00"), dict)


class TheQrDecoderIsTotalOnANonAsciiFrameTests(unittest.TestCase):
    """The digest line sat OUTSIDE the try, so one stray byte raised UnicodeEncodeError out
    of a function documented "Total: hostile input yields a reason, never a crash". A QR or
    NFC payload is exactly where a stray byte arrives."""

    def test_a_non_ascii_frame_is_a_reason(self):
        frame = "PLRS1/1/0/" + "00" * 32 + "/é"
        out, reason = V.decode_presentation_frames([frame])
        self.assertIsNone(out)
        self.assertIn("ASCII", reason)

    def test_an_ascii_frame_still_reaches_the_digest_check(self):
        frame = "PLRS1/1/0/" + "00" * 32 + "/abcd"
        out, reason = V.decode_presentation_frames([frame])
        self.assertIsNone(out)
        self.assertIn("digest", reason)


class TheWindowCapFailsClosedOnANonFiniteValueTests(unittest.TestCase):
    """Two functions hand-rolled `if width > max_window_seconds` and failed OPEN on a
    non-finite cap, because `anything > nan` is False, while the shared gate, written as
    `0 < width <= max`, refused. And the shared gate then RAISED while formatting the note
    that said so: `"%ds" % nan` is a ValueError."""

    OBJ = {"issued_at": "2026-01-01T00:00:00Z", "expires_at": "2125-01-01T00:00:00Z"}

    def test_a_99_year_window_is_refused_under_every_cap_shape(self):
        for cap in (60, float("nan"), float("inf"), float("-inf"), "x", []):
            with self.subTest(cap=repr(cap)):
                v = {"fresh": None, "note": None}
                V._verify_window(self.OBJ, v, "2026-06-01T00:00:00Z", cap)
                self.assertFalse(v["fresh"], "cap=%r must not admit a 99-year window" % cap)
                self.assertIsInstance(v["note"], str)

    def test_no_cap_supplied_still_means_no_cap(self):
        v = {"fresh": None, "note": None}
        V._verify_window(self.OBJ, v, "2026-06-01T00:00:00Z", None)
        self.assertTrue(v["fresh"], "None is 'the caller set no cap', not 'the cap is zero'")


class TheInclusionProofSitesRefuseANonFiniteIndexTests(unittest.TestCase):
    """`int(float('inf'))` raises OverflowError, and `(TypeError, ValueError)` does not
    catch it.

    2026-09-17. The grant-limit path was repaired for exactly this on the morning of the
    same day; four sibling sites were not, and each is a function whose docstring promises a
    verdict on hostile input. `json.loads` accepts the bare literal `Infinity`, so the value
    arrives without anyone having to construct it, and every one of these takes its document
    from a stranger.

    Each test below builds the SMALLEST document that reaches the conversion. A document
    that is refused earlier, for a shape reason, proves nothing about this defect: it would
    pass with the fix reverted.
    """

    def test_a_timestamp_anchor_with_an_infinite_index_returns_a_verdict(self):
        ts = json.loads('{"format": "polaris-timestamp/1", "timestamp_hash_hex": "aa",'
                        ' "anchor": {"proof": {"index": Infinity, "tree_size": 4,'
                        '                      "proof_hex": []},'
                        '            "sth": {"log_id": "polaris-timestamp-log",'
                        '                    "tree_size": 4, "root_hash_hex": "00"}}}')
        self.assertEqual(ts["anchor"]["proof"]["index"], float("inf"),
                         "the literal must survive json.loads, or this tests nothing")
        ts["anchor"]["proof"]["entry_hex"] = V.timestamp_hash(ts)
        out = V.verify_timestamp_anchor(ts)
        self.assertIsInstance(out, dict)
        self.assertFalse(out["anchored"])
        self.assertEqual(out["note"], "malformed proof")

    def test_a_receipt_inclusion_proof_with_an_infinite_index_returns_a_verdict(self):
        receipt = {"format": "polaris-exchange-receipt/1", "receipt_id": "r1"}
        proof = json.loads('{"index": Infinity, "tree_size": 4, "proof_hex": []}')
        proof["entry_hex"] = V.receipt_hash(receipt)
        sth = {"log_id": "polaris-exchange-receipt-log", "tree_size": 4,
               "root_hash_hex": "00"}
        out = V.verify_receipt_inclusion(receipt, proof, sth)
        self.assertIsInstance(out, dict)
        self.assertEqual(out["note"], "malformed proof")

    def test_a_zk_proof_bundle_with_an_infinite_epoch_id_returns_a_verdict(self):
        bundle = json.loads('{"public_inputs": {"epoch_root_hex": "ab",'
                            ' "epoch_id": Infinity, "context_id": 1}}')
        out = V.verify_zk_against_root(bundle, "ab", 7, 1)
        self.assertIsInstance(out, dict)
        self.assertFalse(out["bound"])
        self.assertEqual(out["note"], "proof public inputs are malformed")

    def test_a_publication_receipt_with_an_infinite_leaf_index_returns_a_verdict(self):
        """This one is behind an authentic ledger head, so the head check is stubbed. The
        shim executes the verifier's source into its own namespace precisely so that a
        patched global is seen by the module's own calls; the conformance mutation drill
        relies on the same property."""
        log_sth = {"log_id": "L", "tree_size": 4, "root_hash_hex": "00"}
        receipt = json.loads('{"format": "%s", "log_id": "L", "tree_size": 4,'
                             ' "root_hash_hex": "00", "leaf_index": Infinity,'
                             ' "inclusion_proof_hex": [],'
                             ' "ledger_sth": {"tree_size": 9, "root_hash_hex": "00"}}'
                             % V._PUBLICATION_FORMAT)
        real = V.verify_sth
        V.verify_sth = lambda sth, issuer_key=None: {
            "sth_authentic": True, "issuer_matches": True, "tree_size": sth.get("tree_size"),
            "note": None}
        try:
            out = V.verify_publication(log_sth, receipt, None)
        finally:
            V.verify_sth = real
        self.assertIsInstance(out, dict)
        self.assertFalse(out["published"])
        self.assertIn("malformed", out["note"])

    def test_a_publication_receipt_index_or_path_of_the_wrong_type_is_malformed(self):
        """2026-09-30. `int()` read 0.5 and "0" as the index 0 and `or []` read an object as
        the empty path, so a receipt with a malformed field reached the proof arithmetic as if
        it were well formed. An inclusion proof's index is a JSON integer and its path a list,
        in every Polaris verifier."""
        log_sth = {"log_id": "L", "tree_size": 4, "root_hash_hex": "00"}
        real = V.verify_sth
        V.verify_sth = lambda sth, issuer_key=None: {
            "sth_authentic": True, "issuer_matches": True, "tree_size": sth.get("tree_size"),
            "note": None}
        try:
            for over in ({"leaf_index": 0.5}, {"leaf_index": "0"}, {"leaf_index": True},
                         {"inclusion_proof_hex": {}}):
                receipt = {"format": V._PUBLICATION_FORMAT, "log_id": "L", "tree_size": 4,
                           "root_hash_hex": "00", "leaf_index": 0, "inclusion_proof_hex": [],
                           "ledger_sth": {"tree_size": 9, "root_hash_hex": "00"}}
                receipt.update(over)
                with self.subTest(**{k: repr(v) for k, v in over.items()}):
                    out = V.verify_publication(log_sth, receipt, None)
                    self.assertFalse(out["published"])
                    self.assertIn("malformed", out["note"])
        finally:
            V.verify_sth = real

    def test_an_ordinary_index_still_verifies_the_same_way(self):
        """The refusal must be narrow. A finite index reaches the proof arithmetic, which is
        what a document from an honest log does, and the note is not 'malformed'."""
        ts = {"format": "polaris-timestamp/1", "timestamp_hash_hex": "aa",
              "anchor": {"proof": {"index": 0, "tree_size": 1, "proof_hex": []},
                         "sth": {"log_id": "polaris-timestamp-log", "tree_size": 1,
                                 "root_hash_hex": "00"}}}
        ts["anchor"]["proof"]["entry_hex"] = V.timestamp_hash(ts)
        out = V.verify_timestamp_anchor(ts)
        self.assertIsInstance(out, dict)
        self.assertNotEqual(out["note"], "malformed proof")
        self.assertEqual(out["index"], 0)


class ParityWithBothSdksTests(unittest.TestCase):
    """2026-10-01: inputs on which this verifier and the reference SDKs answered differently,
    each pinned to the answer all three now give."""

    def test_every_limit_argument_that_is_present_is_a_finite_number(self):
        self.assertIs(V.grant_within_limits({"limits": {}}, 0, amount=float("nan"))[0], False)
        self.assertIs(V.grant_within_limits({"limits": {}}, float("nan"))[0], False)
        self.assertIs(V.grant_within_limits({"limits": {"max_amount": 100}}, 0)[0], True, "control")

    def test_a_pairwise_handle_trims_ascii_whitespace_only(self):
        key = "ab" * 32
        self.assertEqual(V.pairwise_handle(key, " scope\t"), V.pairwise_handle(key, "scope"))
        self.assertNotEqual(V.pairwise_handle(key, "scope\ufeff"), V.pairwise_handle(key, "scope"))
        self.assertNotEqual(V.pairwise_handle(key, "\x1cscope"), V.pairwise_handle(key, "scope"))


class AnAgentProofsTextFieldsTests(unittest.TestCase):
    """The agent proof's grant id, nonce and action are strings or integers, compared as text, as
    in both SDKs: `str(x or "")` read nonce 0 as missing (2026-10-01). Signatures are stubbed, so
    only the comparisons decide."""

    GRANT = {"format": "polaris-agent-grant/1", "grant_id": "g-1", "public_key_hex": "cd" * 32,
             "algorithm": "ML-DSA-65", "agent_public_key_hex": "ab" * 32, "agent_algorithm": "ML-DSA-65",
             "actions": ["read"], "limits": {}, "issued_at": "2026-05-01T00:00:00Z",
             "expires_at": "2026-05-01T06:00:00Z"}

    def setUp(self):
        self._real = V._signed_by
        V._signed_by = lambda obj, msg, pk, alg: (True, ["stub"], None)

    def tearDown(self):
        V._signed_by = self._real

    def _proved(self, grant=None, **proof):
        p = dict({"format": "polaris-agent-proof/1", "grant_id": "g-1", "public_key_hex": "ab" * 32,
                  "action": "read", "service_nonce": 0, "algorithm": "ML-DSA-65",
                  "issued_at": "2026-05-01T00:00:10Z", "signature_hex": "00" * 8}, **proof)
        return V.verify_agent_grant(grant or self.GRANT, agent_proof=p, requested_action="read",
                                    expected_nonce=0, now="2026-05-01T00:00:30Z")["agent_proved"]

    def test_nonce_zero_is_a_nonce(self):
        self.assertIs(self._proved(), True)

    def test_a_fractional_nonce_is_not_text(self):
        self.assertIs(self._proved(service_nonce=0.0), False)

    def test_a_proof_that_names_no_grant_binds_none(self):
        """A grant with no grant_id has no revocation handle (WIRE-SPEC 3.17), so it is not a grant
        and nothing is proved for it."""
        p = {"format": "polaris-agent-proof/1", "grant_id": None, "public_key_hex": "ab" * 32,
             "action": "read", "service_nonce": 0, "algorithm": "ML-DSA-65", "signature_hex": "00" * 8}
        v = V.verify_agent_grant(dict(self.GRANT, grant_id=None), agent_proof=p, requested_action="read",
                                 expected_nonce=0)
        self.assertIs(v["grant_authentic"], False)
        self.assertIs(v["usable"], False)
        self.assertIs(self._proved(grant_id=None), False, "and a proof naming none binds a real grant to nothing")

    def test_a_value_with_no_wire_text_matches_nothing(self):
        """Compared bare, None == None let a proof naming no nonce match an expected nonce of 1.5."""
        p = {"format": "polaris-agent-proof/1", "grant_id": "g-1", "public_key_hex": "ab" * 32,
             "action": "read", "algorithm": "ML-DSA-65", "signature_hex": "00" * 8}
        for nonce in (1.5, True, [1]):
            with self.subTest(nonce=nonce):
                self.assertIs(V.verify_agent_grant(self.GRANT, agent_proof=p, requested_action="read",
                                                   expected_nonce=nonce)["agent_proved"], False)

    def test_an_integer_beyond_2_53_is_not_an_id(self):
        big = 2 ** 53 + 1
        self.assertIs(self._proved(grant=dict(self.GRANT, grant_id=str(big)), grant_id=big), False)


class GrantLimitsAreWholeNumbersTests(unittest.TestCase):
    """2026-10-01, the detached verifier's twin of the SDK test: `int()` read 2.5 uses as 2, where
    the TypeScript SDK refuses a fraction, so one signed grant had two answers."""

    def test_whole_numbers_are_read(self):
        self.assertEqual(V.grant_within_limits({"limits": {"max_uses": 3}}, uses_so_far=2), (True, None))

    def test_a_fractional_limit_or_count_is_refused(self):
        for limits, uses in (({"max_uses": 2.5}, 2), ({"max_uses": 3}, 1.5)):
            with self.subTest(limits=limits, uses=uses):
                ok, note = V.grant_within_limits({"limits": limits}, uses_so_far=uses)
                self.assertIs(ok, False)
                self.assertIn("whole numbers", note)


class AGrantWhoseLimitsAreNotUnderstoodIsNotUsableTests(unittest.TestCase):
    """2026-10-01. `verify_agent_grant` called a grant usable without reading its limits, while
    `grant_within_limits` in the same module refuses a limit it does not understand: a grant
    signed with `max_transfers: 3` was a bounded grant read as an unbounded one.

    Every other link is stubbed to hold (the signatures, the credential, the binding), so the
    limits are the only thing that can make the verdict differ. The known limits are the
    control: without it a verifier that called nothing usable would pass.
    """

    GRANT = {"format": "polaris-agent-grant/1", "grant_id": "g-1",
             "public_key_hex": "cd" * 32, "algorithm": "ML-DSA-65",
             "agent_public_key_hex": "ab" * 32, "agent_algorithm": "ML-DSA-65",
             "actions": ["read"], "issued_at": "2026-05-01T00:00:00Z",
             "expires_at": "2026-05-01T06:00:00Z"}
    PROOF = {"format": "polaris-agent-proof/1", "grant_id": "g-1", "public_key_hex": "ab" * 32,
             "action": "read", "service_nonce": "n-1", "algorithm": "ML-DSA-65",
             "issued_at": "2026-05-01T00:00:10Z", "signature_hex": "00" * 8}

    def setUp(self):
        self._saved = (V._signed_by, V.verify_pack, V.verify_holder_binding)
        V._signed_by = lambda obj, msg, pk, alg: (True, ["stub"], None)
        V.verify_pack = lambda cred, anchor_keys=None: {"signature_valid": True,
                                                        "issuer_trusted": True, "note": None}
        V.verify_holder_binding = lambda b, credential=None, now=None, anchor_keys=None: {
            "binding_authentic": True, "fresh": True, "holder_public_key_hex": "cd" * 32,
            "bound_to_credential": True}

    def tearDown(self):
        V._signed_by, V.verify_pack, V.verify_holder_binding = self._saved

    def _usable(self, **limits):
        grant = dict(self.GRANT, **limits)
        return V.verify_agent_grant(grant, binding={"status": "active"}, credential={},
                                    now="2026-05-01T00:00:30Z", requested_action="read",
                                    agent_proof=self.PROOF, expected_nonce="n-1",
                                    anchor_keys=["cd" * 32])

    def test_known_limits_and_none_at_all_are_usable(self):
        for extra in ({}, {"limits": {}}, {"limits": {"max_uses": 3, "max_amount": 100}}):
            with self.subTest(extra=extra):
                v = self._usable(**extra)
                self.assertIs(v["usable"], True, v["note"])

    def test_a_limit_this_verifier_does_not_understand_is_not_usable(self):
        for limits in ({"max_transfers": 3}, "3", [3], {"max_uses": "3"}, {"max_amount": float("nan")}):
            with self.subTest(limits=limits):
                v = self._usable(limits=limits)
                self.assertIs(v["usable"], False)
                self.assertTrue(v["note"])


class TheGrantPinsTheAgentsAlgorithmTests(unittest.TestCase):
    """`agent_algorithm` is inside the statement the HOLDER signs, and was read by nothing.

    2026-09-17, found by sweeping every canonicaliser for fields the verifier signs over and
    never reads: the same sweep shape that found `valid_until` that morning. The grant says
    which algorithm the agent's key is for; `verify_agent_grant` verified the agent's proof
    under the algorithm the PROOF declared, which is the agent's own unsigned word about
    itself. The holder signed a constraint and the verifier did not enforce it.

    `_signed_by` is stubbed to succeed, which isolates the mechanism under test. The
    algorithm comparison happens BEFORE any signature is checked, so a real signature would
    only mean these tests needed ML-DSA to run; what is measured is whether the algorithm the
    proof declares can differ from the one the grant authorizes and still be accepted. The
    shim executes the verifier's source into its own namespace precisely so a patched global
    is seen by the module's own calls.
    """

    GRANT = {"format": "polaris-agent-grant/1", "grant_id": "g-1",
             "public_key_hex": "cd" * 32, "algorithm": "ML-DSA-65",
             "agent_public_key_hex": "ab" * 32, "agent_algorithm": "ML-DSA-65",
             "actions": ["read"], "limits": {}, "issued_at": "2026-05-01T00:00:00Z",
             "expires_at": "2026-05-01T06:00:00Z"}

    def setUp(self):
        self._real = V._signed_by
        V._signed_by = lambda obj, msg, pk, alg: (True, ["stub"], None)

    def tearDown(self):
        V._signed_by = self._real

    def _proof(self, **over):
        p = {"format": "polaris-agent-proof/1", "grant_id": "g-1",
             "public_key_hex": "ab" * 32, "action": "read", "algorithm": "ML-DSA-65",
             "issued_at": "2026-05-01T00:00:10Z", "signature_hex": "00" * 8}
        p.update(over)
        return p

    def test_a_proof_naming_another_algorithm_than_the_grant_is_refused(self):
        v = V.verify_agent_grant(self.GRANT, agent_proof=self._proof(algorithm="ML-DSA-87"))
        self.assertIs(v["agent_proved"], False)
        self.assertIn("not the one the holder authorized", v["note"])
        self.assertFalse(v["usable"], "an unproved agent cannot make the grant usable")

    def test_a_proof_with_no_algorithm_at_all_is_refused(self):
        v = V.verify_agent_grant(self.GRANT, agent_proof=self._proof(algorithm=None))
        self.assertIs(v["agent_proved"], False)
        self.assertIn("not the one the holder authorized", v["note"])

    def test_the_authorized_algorithm_is_accepted(self):
        """The control. Without it a function that refused every proof would pass the two
        tests above and look correct."""
        v = V.verify_agent_grant(self.GRANT, agent_proof=self._proof())
        self.assertIs(v["agent_proved"], True)

    def test_a_grant_that_names_no_algorithm_still_verifies_the_proof(self):
        """Backwards compatibility is a refusal decision too. A grant carrying no
        `agent_algorithm` must not become unverifiable: the proof's own algorithm is all
        there is, and the gate does not fire."""
        grant = dict(self.GRANT)
        del grant["agent_algorithm"]
        v = V.verify_agent_grant(grant, agent_proof=self._proof(algorithm="ML-DSA-87"))
        self.assertIs(v["agent_proved"], True)


class ATrimmedStapleIsStillAHandleTests(unittest.TestCase):
    """`bounded` must not rest on a container the verifier did not read.

    2026-09-17, lab/linkability measuring the status-artifact bullet. The stable-material
    list caught a WELL-FORMED status assertion, which always names its credential. It did
    not catch a TRIMMED one: drop `token_value` and the keys, keep the timestamps, and the
    verdict said `bounded` while the holder handed over an instant to the second that is
    byte-identical at every verifier the same assertion is stapled to. Assertions are
    short-lived and a person doing two things in a row staples one artifact to both.

    This is Finding 1 in a third container, and the reason it keeps recurring is that
    `bounded` is a claim about a TRANSCRIPT while the fix each time was about a FIELD.
    """

    BARE = {"format": "polaris-presentation/1", "context_id": 4,
            "disclosure_level": "ZERO_KNOWLEDGE",
            "zk_proof": {"proof_hex": "00" * 8,
                         "public_inputs": {"epoch_root_hex": "ab" * 32, "epoch_id": 5,
                                           "context_id": 4, "nonce": 7, "scope": 1001,
                                           "nullifier_hex": "cc" * 32}}}

    def _corr(self, **extra):
        p = dict(self.BARE)
        p.update(extra)
        return V.verify_presentation(p, verifier_scope="RP-1")["correlation"]

    def test_a_bare_zk_presentation_is_still_bounded(self):
        """The control. Without it every assertion below would pass on a verdict that had
        simply stopped saying `bounded` at all."""
        self.assertEqual(self._corr(), "bounded")

    def test_a_status_assertion_trimmed_to_its_timestamps_is_not_bounded(self):
        for field in ("issued_at", "expires_at"):
            with self.subTest(field=field):
                self.assertEqual(self._corr(status_assertion={
                    "format": "polaris-status-assertion/1", "status": "ACTIVE",
                    field: "2026-09-17T10:00:00Z"}), "exposed")

    def test_a_holder_binding_trimmed_to_its_instant_is_not_bounded(self):
        """The binding is fetched once and stapled for its lifetime, so its instant is
        stable at every verifier that sees it."""
        self.assertEqual(self._corr(holder_binding={
            "format": "polaris-holder-binding/1", "bound_at": "2026-09-01T00:00:00Z"}),
            "exposed")

    def test_the_holder_proofs_instant_is_NOT_treated_as_stable(self):
        """And it must not be. A holder proof is minted per presentation against the
        verifier's own nonce, so its instant differs at each verifier by construction.
        Listing it would make `bounded` unreachable for any holder who proves possession,
        which is the mistake the epoch-root note in the verifier warns about.
        """
        self.assertEqual(self._corr(holder_proof={
            "format": "polaris-holder-proof/1", "issued_at": "2026-09-17T10:00:00Z",
            "verifier_nonce": "n1"}), "bounded")

    def test_status_alone_does_not_expose(self):
        """`ACTIVE` is shared by almost everyone and narrows nothing. A list that counted it
        would report every stapled presentation as exposed for the wrong reason."""
        self.assertEqual(self._corr(status_assertion={
            "format": "polaris-status-assertion/1", "status": "ACTIVE"}), "bounded")


class QrFramesAreOneTransfer(unittest.TestCase):
    """2026-09-23: a held-out round on decode_presentation_frames. Four rules survived every
    suite and drill: frames of two transfers mixed, a frame whose index equals the total, a
    conflicting duplicate, and a decoded object that is not a presentation. The first was
    masked by the payload digest in every existing case; the next two let a scanner accept a
    transfer with an extra or a disagreeing frame, because the genuine frames still decode."""

    PRES = {"format": V._PRESENTATION_FORMAT, "credential": {"token_value": "QR-HELD-OUT-1"}}

    def frames(self, pres=None, chunk=24):
        return V.encode_presentation_frames(pres or self.PRES, chunk)

    def test_the_genuine_frames_decode_in_any_order(self):
        f = self.frames()
        out, reason = V.decode_presentation_frames(list(reversed(f)))
        self.assertEqual(out, self.PRES, reason)

    def test_frames_of_two_transfers_are_refused_as_mixed(self):
        a = self.frames()
        b = self.frames(dict(self.PRES, credential={"token_value": "QR-HELD-OUT-2"}))
        out, reason = V.decode_presentation_frames(a[:1] + b[1:])
        self.assertIsNone(out)
        self.assertIn("different transfers", reason)

    def test_a_frame_past_the_end_is_refused(self):
        f = self.frames()
        prefix, total, _i, digest, chunk = f[0].split("/", 4)
        extra = "/".join([prefix, total, total, digest, chunk])
        out, reason = V.decode_presentation_frames(f + [extra])
        self.assertIsNone(out, "an extra frame must not be silently ignored")
        self.assertIn("out of range", reason)

    def test_a_conflicting_duplicate_is_refused_even_when_the_genuine_one_comes_last(self):
        f = self.frames()
        head, chunk = f[0].rsplit("/", 1)
        forged = head + "/" + ("A" if chunk[0] != "A" else "B") + chunk[1:]
        out, reason = V.decode_presentation_frames([forged] + f)
        self.assertIsNone(out, "the last copy must not silently win")
        self.assertIn("conflicting duplicate", reason)

    def test_a_decoded_object_that_is_not_a_presentation_is_refused(self):
        out, reason = V.decode_presentation_frames(self.frames({"format": "something-else"}))
        self.assertIsNone(out)
        self.assertIn("not a", reason)
