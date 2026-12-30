# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""An mdoc's MSO revocation status (ISO/IEC 18013-5 12.3.6): the CBOR the lists need, the CWT
status list and identifier list decisions, and the verifier's use of them."""

import time
import unittest
import zlib

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

from polaris_oid4vp import cbor, mdoc_status, status
from test_mdoc import (DEVICE_KEY, DS, DS_KEY, IACA, IACA_KEY, P256, cose_key, der, judge, make_cert, make_ds,
                       make_root, mint, sign1)

URI = "https://status.example/lists/7"
STATUS_TYP = "application/statuslist+cwt"
IDENTIFIER_TYP = "application/identifierlist+cwt"
LIST_KEY = ec.generate_private_key(P256)
#: The suite's profile: issued by the IACA, digitalSignature only, no EKU, not a CA.
LIST_SIGNER = make_cert("Test Status List Signer", LIST_KEY.public_key(), "Test IACA", IACA_KEY,
                        usage="sign", ski=True)
NOW = int(time.time())


def statuses(values, bits=1):
    """The packed, compressed array of `values` at `bits` per entry, least significant first."""
    per = 8 // bits
    out = bytearray((len(values) + per - 1) // per)
    for i, v in enumerate(values):
        out[i // per] |= v << ((i % per) * bits)
    return zlib.compress(bytes(out))


def payload(mechanism=mdoc_status.STATUS_LIST, **changes):
    claims = {2: URI, 4: NOW + 3600, 6: NOW - 10, 65534: 3600}
    if mechanism == mdoc_status.STATUS_LIST:
        claims[65533] = {"bits": 1, "lst": statuses([0, 1, 0, 0, 0, 0, 0, 0, 1])}
    else:
        claims[65530] = {"identifiers": {b"revoked-id": {}, b"decoy-1": {}, b"decoy-2": {}}}
    for key, value in changes.items():
        label = int(key[1:])
        if value is None:
            claims.pop(label, None)
        else:
            claims[label] = value
    return claims


def token(mechanism=mdoc_status.STATUS_LIST, *, claims=None, protected=None, unprotected=None,
          key=LIST_KEY, chain=None, tag=True, raw_payload=None, wrap=None):
    """A list token: COSE_Sign1 under tag 18 over the CWT claims, signed by `key`."""
    typ = STATUS_TYP if mechanism == mdoc_status.STATUS_LIST else IDENTIFIER_TYP
    header = {1: -7, 16: typ, 33: der(LIST_SIGNER) if chain is None else chain}
    for label, value in (protected or {}).items():
        if value is None:
            header.pop(label, None)
        else:
            header[label] = value
    body = raw_payload if raw_payload is not None else cbor2.dumps(
        payload(mechanism) if claims is None else claims)
    out = sign1(key, header, unprotected or {}, body, tag=tag)
    if wrap is not None:
        out = cbor2.CBORTag(wrap, out)
    return cbor2.dumps(out)


def decide(tok, mechanism=mdoc_status.STATUS_LIST, **kw):
    args = dict(mechanism=mechanism, expected_uri=URI, anchor=IACA, ds_leaf=DS, now=NOW)
    if mechanism == mdoc_status.STATUS_LIST:
        args["index"] = 1
    else:
        args["identifier"] = b"revoked-id"
    args.update(kw)
    return mdoc_status.decide_cwt(tok, **args)


def _identifier_map(identifiers):
    """The CBOR of a map from byte-string identifiers to empty maps, written here: the package's
    encoder writes no byte-string key, as nothing it signs carries one."""
    head = cbor._head_bytes(5, len(identifiers))
    return head + b"".join(cbor.encode(bytes(i)) + b"\xa0" for i in identifiers)


def _identifiers_payload(identifiers):
    """{"identifiers": {id: {}, ...}}, encoded."""
    return b"\xa1" + cbor.encode("identifiers") + _identifier_map(identifiers)


class ListDecodeTests(unittest.TestCase):
    """cbor.decode_list admits what an identifier list needs and nothing the mdoc decode does not."""

    def test_a_byte_string_key_is_read_in_a_list_and_refused_in_an_mdoc(self):
        encoded = _identifiers_payload([b"\x01\x02", b"\x03"])
        self.assertEqual(cbor.decode_list(encoded), {"identifiers": {b"\x01\x02": {}, b"\x03": {}}})
        with self.assertRaisesRegex(cbor.CborError, "not an integer or a text string"):
            cbor.decode(encoded)

    def test_a_repeated_identifier_is_refused(self):
        # {"identifiers": {h'01': {}, h'01': {}}}, written by hand: the encoder writes no repeat.
        encoded = bytes.fromhex("a1" "6b") + b"identifiers" + bytes.fromhex("a2" "4101a0" "4101a0")
        with self.assertRaisesRegex(cbor.CborError, "repeats"):
            cbor.decode_list(encoded)

    def test_a_realistic_list_is_read_past_the_mdoc_bounds(self):
        encoded = _identifiers_payload([i.to_bytes(4, "big") for i in range(50000)])
        self.assertEqual(len(cbor.decode_list(encoded)["identifiers"]), 50000)
        with self.assertRaisesRegex(cbor.CborError, "over the %d entry limit" % cbor.MAX_ENTRIES):
            cbor.decode(encoded)

    def test_a_map_stating_more_pairs_than_bytes_follow_is_refused(self):
        # A map head stating 2**32 pairs over three bytes: refused at the head, before a pair.
        encoded = bytes.fromhex("bb0000000100000000" "a0a0a0")
        with self.assertRaisesRegex(cbor.CborError, "over the 12 entry limit"):
            cbor.decode_list(encoded)

    def test_what_is_not_bytes_is_refused(self):
        # Without the check, [0xa0] reads as {}; 0xa0 is refused for trailing bytes, and a str or
        # None raise TypeError, none of them as not bytes.
        for bad in ("a0", [0xa0], None, 0xa0):
            with self.subTest(bad=bad), self.assertRaisesRegex(cbor.CborError, "not bytes"):
                cbor.decode_list(bad)

    def test_everything_else_decode_refuses_this_refuses(self):
        for name, encoded in (("indefinite", bytes.fromhex("bf6161a0ff")),
                              ("float", bytes.fromhex("f93c00")),
                              ("unknown tag", bytes.fromhex("c240")),
                              ("trailing", bytes.fromhex("a000"))):
            with self.subTest(name), self.assertRaises(cbor.CborError):
                cbor.decode_list(encoded)


class DecideCwtTests(unittest.TestCase):
    """decide_cwt: the positive controls, then one defect each from a token that passes."""

    def refused(self, verdict, code, text=""):
        self.assertFalse(verdict["checked"], verdict)
        self.assertEqual(verdict["code"], code, verdict["reason"])
        self.assertIn(text, verdict["reason"])

    def test_status_list_values_are_read_at_the_index(self):
        for idx, want in ((0, status.VALID), (1, status.INVALID), (8, status.INVALID), (2, status.VALID)):
            with self.subTest(idx=idx):
                v = decide(token(), index=idx)
                self.assertTrue(v["checked"], v)
                self.assertEqual((v["status"], v["authority"], v["fresh"]), (want, "iaca", True))

    def test_a_suspended_value_at_two_bits(self):
        claims = payload(c65533={"bits": 2, "lst": statuses([0, 2, 1], bits=2)})
        self.assertEqual(decide(token(claims=claims), index=1)["status"], status.SUSPENDED)

    def test_identifier_list_listed_and_not_listed(self):
        il = mdoc_status.IDENTIFIER_LIST
        self.assertEqual(decide(token(il), il)["status"], status.INVALID)
        self.assertEqual(decide(token(il), il, identifier=b"current-id")["status"], status.VALID)

    def test_a_large_identifier_list_inside_the_token_bound_is_decided(self):
        il = mdoc_status.IDENTIFIER_LIST
        ids = {i.to_bytes(8, "big"): {} for i in range(50000)}
        ids[b"revoked-id"] = {}
        claims = payload(il, c65530={"identifiers": ids})
        self.assertEqual(decide(token(il, claims=claims), il)["status"], status.INVALID)

    def test_a_large_status_list_inside_the_token_bound_is_decided(self):
        values = [0] * 1000000
        values[999999] = 1
        claims = payload(c65533={"bits": 1, "lst": statuses(values)})
        self.assertEqual(decide(token(claims=claims), index=999999)["status"], status.INVALID)

    # ---- the envelope
    def test_untagged_is_refused(self):
        self.refused(decide(token(tag=False)), "malformed", "tag 18")

    def test_tag_61_around_tag_18_is_refused(self):
        self.refused(decide(token(wrap=61)), "malformed", "tag 61")

    def test_an_alg_outside_the_allowlist_is_refused(self):
        self.refused(decide(token(protected={1: -36})), "malformed", "alg")

    def test_a_crit_header_is_refused(self):
        self.refused(decide(token(protected={2: [16]})), "malformed", "crit")

    def test_a_wrong_typ_is_refused(self):
        self.refused(decide(token(protected={16: "application/cwt"})), "typ")

    def test_the_other_mechanisms_typ_is_refused(self):
        self.refused(decide(token(protected={16: IDENTIFIER_TYP})), "typ")
        il = mdoc_status.IDENTIFIER_LIST
        self.refused(decide(token(il, protected={16: STATUS_TYP}), il), "typ")

    def test_a_typ_only_in_the_unprotected_header_is_refused(self):
        self.refused(decide(token(protected={16: None}, unprotected={16: STATUS_TYP})), "typ", "unprotected")

    def test_an_x5chain_only_in_the_unprotected_header_is_refused(self):
        self.refused(decide(token(protected={33: None}, unprotected={33: der(LIST_SIGNER)})),
                     "signer", "unprotected")

    def test_an_oversized_token_is_refused(self):
        self.refused(decide(b"\xd2" + b"\x00" * status.MAX_TOKEN_BYTES), "malformed", "over")

    # ---- provenance
    def test_a_sub_mismatch_is_refused(self):
        self.refused(decide(token(claims=payload(c2="https://status.example/lists/8"))), "sub_mismatch")

    def test_a_missing_sub_is_refused(self):
        self.refused(decide(token(claims=payload(c2=None))), "sub")

    # ---- authority
    def test_a_signer_under_another_root_is_refused(self):
        other_key, other_root = make_root("Other IACA")
        key = ec.generate_private_key(P256)
        cert = make_cert("Other Signer", key.public_key(), "Other IACA", other_key, usage="sign", ski=True)
        self.refused(decide(token(key=key, chain=der(cert))), "signer", "does not chain")

    def test_a_list_signed_with_the_document_signers_key_is_refused(self):
        cert = make_cert("Test Status List Signer", DS_KEY.public_key(), "Test IACA", IACA_KEY,
                         usage="sign", ski=True)
        self.refused(decide(token(key=DS_KEY, chain=der(cert))), "signer", "document signer's own key")

    def test_a_list_signed_by_a_document_signer_certificate_is_refused(self):
        key, ds = make_ds()
        self.refused(decide(token(key=key, chain=der(ds))), "signer", "1.0.18013.5.1.2")

    def test_a_signer_naming_the_status_signing_usage_is_accepted(self):
        """No extended key usage is asked of an mdoc's list signer and only the document signer's
        is refused, so id-kp-oauthStatusSigning (1.3.6.1.5.5.7.3.45) is no obstacle to either list."""
        key = ec.generate_private_key(P256)
        cert = make_cert("Test Status List Signer", key.public_key(), "Test IACA", IACA_KEY, usage="sign",
                         ski=True, eku=[mdoc_status.sdjwt.x509.ObjectIdentifier("1.3.6.1.5.5.7.3.45")])
        for mechanism in mdoc_status.MECHANISMS:
            with self.subTest(mechanism=mechanism):
                verdict = decide(token(mechanism, key=key, chain=der(cert)), mechanism)
                self.assertEqual((verdict["checked"], verdict["status"]), (True, status.INVALID),
                                 verdict["reason"])

    def test_a_ca_leaf_is_refused(self):
        key = ec.generate_private_key(P256)
        cert = make_cert("Signer CA", key.public_key(), "Test IACA", IACA_KEY, ca=True, usage="ca", ski=True)
        self.refused(decide(token(key=key, chain=der(cert))), "signer", "CA")

    def test_a_leaf_with_no_key_usage_is_refused(self):
        key = ec.generate_private_key(P256)
        cert = make_cert("No Usage", key.public_key(), "Test IACA", IACA_KEY, ski=True)
        self.refused(decide(token(key=key, chain=der(cert))), "signer", "digitalSignature")

    def test_an_anchor_sent_in_the_chain_is_refused(self):
        self.refused(decide(token(chain=[der(LIST_SIGNER), der(IACA)])), "signer", "trust anchor")

    def test_a_signer_other_than_the_element_certificate_is_refused(self):
        key, ds = make_ds()
        self.refused(decide(token(), certificate=der(ds)), "signer", "the certificate the MSO")
        self.assertTrue(decide(token(), certificate=der(LIST_SIGNER))["checked"])

    def test_a_bad_signature_is_refused(self):
        other = ec.generate_private_key(P256)
        self.refused(decide(token(key=other)), "signature")

    def test_no_anchor_is_no_authority(self):
        self.refused(decide(token(), anchor=None), "no_authority", "no IACA root reached the decision")

    # ---- time
    def test_a_missing_exp_is_refused(self):
        self.refused(decide(token(claims=payload(c4=None))), "exp")

    def test_a_passed_exp_is_refused(self):
        self.refused(decide(token(claims=payload(c4=NOW - 1))), "expired")

    def test_the_second_it_expires_is_refused_and_the_second_before_is_read(self):
        # RFC 8392 3.1.4 gives exp RFC 7519 4.1.4's processing: the current time MUST be before it.
        self.refused(decide(token(claims=payload(c4=NOW))), "expired")
        self.assertTrue(decide(token(claims=payload(c4=NOW + 1)))["checked"])

    def test_a_missing_iat_is_refused(self):
        self.refused(decide(token(claims=payload(c6=None))), "iat")

    def test_an_iat_beyond_the_allowance_is_refused(self):
        self.refused(decide(token(claims=payload(c6=NOW + status.MAX_IAT_SKEW_SECONDS + 5))), "iat_future")

    def test_past_the_ttl_or_the_callers_bound_is_stale_not_fresh(self):
        old = decide(token(claims=payload(c6=NOW - 4000)))
        self.assertTrue(old["checked"])
        self.assertEqual((old["stale"], old["fresh"]), (True, False))
        bounded = decide(token(claims=payload(c6=NOW - 100)), max_age_seconds=60)
        self.assertEqual((bounded["stale"], bounded["fresh"]), (True, False))

    # ---- the list
    def test_lst_not_zlib_is_refused(self):
        self.refused(decide(token(claims=payload(c65533={"bits": 1, "lst": b"not zlib"}))), "lst")

    def test_an_inflate_bomb_is_refused(self):
        bomb = zlib.compress(b"\x00" * (status.MAX_DECOMPRESSED_BYTES + 1))
        self.refused(decide(token(claims=payload(c65533={"bits": 1, "lst": bomb}))), "lst", "more than")

    def test_bits_three_is_refused(self):
        self.refused(decide(token(claims=payload(c65533={"bits": 3, "lst": statuses([0])}))), "bits")

    def test_an_index_past_the_end_is_refused(self):
        self.refused(decide(token(), index=10000), "index")

    def test_a_status_list_token_carrying_an_identifier_list_is_refused(self):
        self.refused(decide(token(claims=payload(c65530={"identifiers": {}}))), "list")

    def test_identifiers_not_a_map_is_refused(self):
        il = mdoc_status.IDENTIFIER_LIST
        self.refused(decide(token(il, claims=payload(il, c65530={"identifiers": [b"revoked-id"]})), il),
                     "identifier_list")

    def test_an_identifier_written_as_text_is_refused(self):
        il = mdoc_status.IDENTIFIER_LIST
        self.refused(decide(token(il, claims=payload(il, c65530={"identifiers": {"revoked-id": {}}})), il),
                     "identifier_list")

    # ---- the caller's arguments, each refused before the token is read
    def test_arguments_a_decision_cannot_rest_on_are_refused(self):
        il = mdoc_status.IDENTIFIER_LIST
        cases = [
            ("an unknown mechanism", lambda: decide(token(), "crl"), "misconfigured", "the mechanism is 'crl'"),
            ("an empty token", lambda: decide(b""), "malformed", "not a non-empty byte string"),
            ("a token as text", lambda: decide("d28443a10126"), "malformed", "not a non-empty byte string"),
            ("now as a float", lambda: decide(token(), now=NOW + 0.5), "misconfigured", "now must be an integer"),
            ("now as a bool", lambda: decide(token(), now=True), "misconfigured", "now must be an integer"),
            ("a zero max age", lambda: decide(token(), max_age_seconds=0), "misconfigured", "max_age_seconds"),
            ("no expected uri", lambda: decide(token(), expected_uri=None), "misconfigured", "expected_uri"),
            ("an empty expected uri", lambda: decide(token(), expected_uri=""), "misconfigured", "expected_uri"),
            ("a negative idx", lambda: decide(token(), index=-1), "misconfigured", "unsigned integer idx"),
            ("a bool idx", lambda: decide(token(), index=True), "misconfigured", "unsigned integer idx"),
            ("no idx", lambda: decide(token(), index=None), "misconfigured", "unsigned integer idx"),
            ("an id as text", lambda: decide(token(il), il, identifier="revoked-id"), "misconfigured",
             "non-empty byte string id"),
            ("an empty id", lambda: decide(token(il), il, identifier=b""), "misconfigured",
             "non-empty byte string id"),
        ]
        for name, run, code, words in cases:
            with self.subTest(name):
                self.refused(run(), code, words)

    # ---- the envelope and the payload
    def test_a_detached_payload_is_refused(self):
        header = {1: -7, 16: STATUS_TYP, 33: der(LIST_SIGNER)}
        detached = cbor2.dumps(sign1(LIST_KEY, header, {}, cbor2.dumps(payload()), detached=True, tag=True))
        self.refused(decide(detached), "malformed", "payload is detached")

    def test_a_payload_that_is_not_cbor_is_refused(self):
        self.refused(decide(token(raw_payload=b"\xff")), "malformed", "payload is not CBOR")

    def test_a_payload_that_is_not_a_map_is_refused(self):
        self.refused(decide(token(raw_payload=cbor2.dumps([URI, NOW + 3600]))), "malformed", "payload is not a map")

    def test_an_x5chain_that_holds_no_certificate_is_a_signer_refusal(self):
        self.refused(decide(token(chain=7)), mdoc_status.SIGNER, "neither a certificate nor an array")

    # ---- time, beyond the missing and passed claims
    def test_a_time_claim_that_is_not_an_integer_is_refused(self):
        # A float never reaches this check: the list decoder refuses it as CBOR first.
        for label, value in (("iat", True), ("exp", str(NOW + 3600)), ("ttl", b"\x0e\x10")):
            with self.subTest(label):
                claim = {"iat": "c6", "exp": "c4", "ttl": "c65534"}[label]
                self.refused(decide(token(claims=payload(**{claim: value}))), "time",
                             "%s is %r, not an integer" % (label, value))

    def test_a_ttl_that_is_not_positive_is_refused(self):
        for ttl in (0, -60):
            with self.subTest(ttl=ttl):
                self.refused(decide(token(claims=payload(c65534=ttl))), "time",
                             "ttl is %d, not a positive number of seconds" % ttl)


class StatusElementTests(unittest.TestCase):
    """read_status_element: the two mechanisms, and the two states for what is neither."""

    def test_the_two_recognized_shapes(self):
        self.assertEqual(mdoc_status.read_status_element({"status_list": {"idx": 3, "uri": URI}})["idx"], 3)
        got = mdoc_status.read_status_element({"identifier_list": {"id": b"x", "uri": URI, "certificate": b"c"}})
        self.assertEqual((got["identifier"], got["certificate"]), (b"x", b"c"))

    def test_an_unknown_mechanism_is_unsupported(self):
        self.assertEqual(mdoc_status.read_status_element({"crl": {"uri": URI}})[0], mdoc_status.UNSUPPORTED_STATUS)

    def test_shapes_the_standard_does_not_give_are_malformed(self):
        for element in ([1], {"status_list": {"idx": 1, "uri": URI}, "identifier_list": {"id": b"x", "uri": URI}},
                        {"status_list": {"idx": -1, "uri": URI}}, {"status_list": {"idx": True, "uri": URI}},
                        {"status_list": {"idx": 1}}, {"identifier_list": {"id": "text", "uri": URI}},
                        {"status_list": {"idx": 1, "uri": URI, "extra": 1}},
                        {"status_list": {"idx": 1, "uri": URI, "certificate": "pem"}}):
            with self.subTest(element=element):
                got = mdoc_status.read_status_element(element)
                self.assertIsInstance(got, tuple, "read as a status element: %r" % (got,))
                self.assertEqual(got[0], mdoc_status.MALFORMED_STATUS)


def with_status(element):
    """An edit_mso hook that gives the MSO `element` as its status."""
    def edit(mso):
        mso["status"] = element
    return edit


class Fetches:
    """A fetch that serves `tokens` by uri and records each (uri, accept) it was asked for."""

    def __init__(self, tokens=None, error=None):
        self.tokens, self.error, self.calls = dict(tokens or {}), error, []

    def __call__(self, uri, accept):
        self.calls.append((uri, accept))
        if self.error is not None:
            raise self.error
        return self.tokens[uri]


class FetchingTests(unittest.TestCase):
    """decide_cwt_by_fetching and make_mdoc_resolver: what is refused before or instead of a list."""

    ELEMENT = mdoc_status.read_status_element({"status_list": {"idx": 1, "uri": URI}})

    def refused(self, verdict, code, text):
        self.assertFalse(verdict["checked"], verdict)
        self.assertEqual(verdict["code"], code, verdict["reason"])
        self.assertIn(text, verdict["reason"])

    def test_without_an_iaca_root_nothing_is_fetched(self):
        fetch = Fetches({URI: token()})
        self.refused(mdoc_status.decide_cwt_by_fetching(self.ELEMENT, anchor=None, ds_leaf=DS, fetch=fetch),
                     "no_authority", "nothing was fetched")
        self.assertEqual(fetch.calls, [])

    def test_a_body_not_shaped_like_a_cose_sign1_is_unreachable(self):
        for body, says in ((b"<html>not found</html>", "returned 22 bytes"), (b"", "returned nothing"),
                           (None, "returned nothing")):
            with self.subTest(body=body):
                verdict = mdoc_status.decide_cwt_by_fetching(self.ELEMENT, anchor=IACA, ds_leaf=DS,
                                                             fetch=Fetches({URI: body}), now=NOW)
                self.refused(verdict, status.UNREACHABLE, says)

    def test_the_resolver_refuses_a_max_age_that_is_not_a_bound(self):
        for bad in (0, -1, True, 1.5, float("nan"), "60"):
            with self.subTest(max_age_seconds=bad), self.assertRaisesRegex(ValueError, "max_age_seconds"):
                mdoc_status.make_mdoc_resolver(fetch=Fetches(), max_age_seconds=bad)
        self.assertTrue(mdoc_status.make_mdoc_resolver(fetch=Fetches(), max_age_seconds=60).reads_mdoc_status)


class JudgeWithStatusTests(unittest.TestCase):
    """mdoc.judge_device_response with a status resolver: the list is read only for an authentic
    document, and what it said, or why it could not be read, is the verdict's `revocation`."""

    def judged(self, element, fetch, **kw):
        return judge(mint(edit_mso=with_status(element)),
                     status_resolver=mdoc_status.make_mdoc_resolver(fetch=fetch), **kw)

    def test_a_valid_and_a_revoked_index(self):
        fetch = Fetches({URI: token()})
        for idx, want in ((0, status.VALID), (1, status.INVALID)):
            with self.subTest(idx=idx):
                v = self.judged({"status_list": {"idx": idx, "uri": URI}}, fetch)
                self.assertTrue(v.authentic, v.reason)
                r = v.revocation
                self.assertEqual((r["state"], r["checked"], r["status"], r["authority"]),
                                 ("checked", True, want, "iaca"))
                self.assertEqual((r["mechanism"], r["uri"], r["idx"], r["identifier"]), ("status_list", URI, idx, None))
        self.assertEqual(fetch.calls, [(URI, STATUS_TYP)] * 2)

    def test_an_identifier_list_with_the_signer_named(self):
        il = mdoc_status.IDENTIFIER_LIST
        fetch = Fetches({URI: token(il)})
        v = self.judged({"identifier_list": {"id": b"revoked-id", "uri": URI, "certificate": der(LIST_SIGNER)}}, fetch)
        self.assertEqual((v.revocation["state"], v.revocation["status"]), ("checked", status.INVALID))
        self.assertEqual(v.revocation["identifier"], "cmV2b2tlZC1pZA")
        self.assertEqual(fetch.calls, [(URI, IDENTIFIER_TYP)])

    def test_a_fetch_that_fails_is_unreachable_and_the_document_stays_authentic(self):
        v = self.judged({"status_list": {"idx": 0, "uri": URI}}, Fetches(error=OSError("refused")))
        self.assertTrue(v.authentic)
        self.assertEqual((v.revocation["state"], v.revocation["checked"]), ("unreachable", False))

    def test_a_list_from_another_root_is_list_refused(self):
        other_key, _ = make_root("Other IACA")
        key = ec.generate_private_key(P256)
        cert = make_cert("Other Signer", key.public_key(), "Other IACA", other_key, usage="sign", ski=True)
        v = self.judged({"status_list": {"idx": 0, "uri": URI}}, Fetches({URI: token(key=key, chain=der(cert))}))
        self.assertEqual((v.revocation["state"], v.revocation["code"]), ("list_refused", "signer"))

    def test_a_refused_list_is_list_refused(self):
        v = self.judged({"status_list": {"idx": 0, "uri": URI}},
                        Fetches({URI: token(claims=payload(c2="https://status.example/other"))}))
        self.assertEqual((v.revocation["state"], v.revocation["code"]), ("list_refused", "sub_mismatch"))

    def test_nothing_is_fetched_for_a_document_that_is_not_authentic(self):
        fetch = Fetches({URI: token()})
        other = ec.generate_private_key(P256)
        v = judge(mint(edit_mso=with_status({"status_list": {"idx": 1, "uri": URI}}), device_key=other, mso_device_key=cose_key(DEVICE_KEY.public_key())),
                  status_resolver=mdoc_status.make_mdoc_resolver(fetch=fetch))
        self.assertFalse(v.authentic)
        self.assertEqual(fetch.calls, [])

    def test_without_a_resolver_nothing_is_fetched_and_the_state_says_so(self):
        v = judge(mint(edit_mso=with_status({"status_list": {"idx": 1, "uri": URI}})))
        self.assertEqual((v.revocation["state"], v.revocation["checked"], v.revocation["idx"]),
                         ("not_evaluated", False, 1))

    def test_a_malformed_element_is_reported_and_not_fetched(self):
        fetch = Fetches({URI: token()})
        v = self.judged({"status_list": {"idx": -1, "uri": URI}}, fetch)
        self.assertTrue(v.authentic)
        self.assertEqual(v.revocation["state"], mdoc_status.MALFORMED_STATUS)
        self.assertEqual(fetch.calls, [])

    def test_a_resolver_that_is_not_an_mdoc_resolver_is_misconfigured(self):
        def sd_jwt_resolver(*, uri, idx, issuer):
            raise AssertionError("not called")
        v = judge(mint(), status_resolver=sd_jwt_resolver)
        self.assertEqual((v.authentic, v.code), (False, "misconfigured"))

    def test_a_resolver_that_raises_is_unreachable(self):
        def broken(**kw):
            raise RuntimeError("boom")
        broken.reads_mdoc_status = True
        v = judge(mint(edit_mso=with_status({"status_list": {"idx": 1, "uri": URI}})), status_resolver=broken)
        self.assertTrue(v.authentic)
        self.assertEqual(v.revocation["state"], "unreachable")
        self.assertIn("boom", v.revocation["reason"])


class MdocStatusTests(unittest.TestCase):
    """Record 025's deferred case (S16): an MSO status reference with no `certificate` element, and a
    list whose x5chain is one self-signed certificate, chaining to neither the document signer nor
    its IACA. The list is refused and the credential's revocation is never `checked`."""

    def test_a_status_list_signed_outside_the_ds_chain_is_refused(self):
        key = ec.generate_private_key(P256)
        own = make_cert("Self-Signed Status List", key.public_key(), "Self-Signed Status List", key,
                        usage="sign", ski=True)
        fetch = Fetches({URI: token(key=key, chain=der(own))})
        v = judge(mint(edit_mso=with_status({"status_list": {"idx": 0, "uri": URI}})),
                  status_resolver=mdoc_status.make_mdoc_resolver(fetch=fetch))
        self.assertTrue(v.authentic, v.reason)
        self.assertEqual((v.revocation["state"], v.revocation["checked"], v.revocation["code"]),
                         ("list_refused", False, "signer"))
        self.assertEqual(fetch.calls, [(URI, STATUS_TYP)])


if __name__ == "__main__":
    unittest.main()
