#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/interop/same-answer-vectors/make_vectors.py: writes vectors.json.

    python3 make_vectors.py > vectors.json

Python standard library only, no clock and no randomness: the same bytes on every run. The dcql results are
written here by hand from the quoted sentences. The transcript results are computed here from each input;
test_vectors.py computes them a second time with other code and compares.
"""
import copy
import hashlib
import json
import sys

FINAL = "OpenID4VP 1.0"
DRAFT = "OpenID4VP 1.0 errata set 1, editor's draft"
VERSIONS = ["1.0 Final", "1.0 errata set 1, editor's draft of 21 December 2026"]

# --- the transcript, from the request's own parameters ----------------------------------------------------------------


def _head(major, n):
    """A CBOR head in its shortest form (RFC 8949 s3), for the lengths that occur here."""
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    return bytes([major << 5 | 25]) + n.to_bytes(2, "big")


def cbor(value):
    if value is None:
        return b"\xf6"
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        return _head(3, len(value.encode("utf-8"))) + value.encode("utf-8")
    return _head(4, len(value)) + b"".join(cbor(item) for item in value)


def thumbprint(jwk):
    """RFC 7638: SHA-256 over the required members of an EC key, in lexicographic order, with no white space."""
    text = json.dumps({name: jwk[name] for name in ("crv", "kty", "x", "y")}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).digest()


def transcript(given):
    mode = given["response_mode"]
    key = thumbprint(given["encryption_jwk"]) if mode.endswith(".jwt") else None
    if mode.startswith("dc_api"):
        name, info = "OpenID4VPDCAPIHandover", [given["origin"], given["nonce"], key]
    else:
        where = "response_uri" if mode.startswith("direct_post") else "redirect_uri"
        name, info = "OpenID4VPHandover", [given["client_id"], given["nonce"], key, given[where]]
    encoded = cbor(info)
    return {"info_hex": encoded.hex(),
            "session_transcript_hex": cbor([None, None, [name, hashlib.sha256(encoded).digest()]]).hex()}


# --- the sentences ----------------------------------------------------------------------------------------------------
# (reference, the sentence in the final text, the section in the errata draft, the sentence there or None when it
# reads the same). An RFC has no errata draft here: its draft is None.


def vp(section, text, draft_section=None, draft_text=None):
    return {"ref": "%s s%s" % (FINAL, section), "text": text,
            "draft": {"section": draft_section or section, "reads_the_same": draft_text is None,
                      **({} if draft_text is None else {"text": draft_text})}}


def rfc(ref, text):
    return {"ref": ref, "text": text, "draft": None}


def draft_only(section, text):
    """A sentence the errata draft adds: the final text does not have it."""
    return {"ref": "%s s%s" % (DRAFT, section), "text": text, "draft": None}


ONLY_SELECTED = vp(
    "6.4", "Wallets MUST NOT send selectively disclosable claims that have not been selected according to the rules below.",
    draft_text="Wallets MUST NOT send Selectively Disclosable Claims that have not been selected according to the rules "
               "below, except for claims that are returned as a result of processing transaction data requested by the "
               "Verifier (see Section 8.4).")
ALL_LISTED = vp("6.4.1", "If claims is present, but claim_sets is absent, the Verifier requests all claims listed in claims.")
NO_OPTION = vp("6.4.1", "If the Wallet cannot satisfy any of the options, it MUST NOT return any claims.")
NOT_ALL = vp("6.4.1", "If the Wallet cannot deliver all claims requested by the Verifier according to these rules, it "
                      "MUST NOT return the respective Credential.")
FIRST_OPTION = vp("6.4.1", "the Wallet SHOULD return the first option that it can satisfy.")
UNKNOWN = vp("6", "Note: Future extensions may define additional properties both at the top level and in the rest of the "
                  "DCQL data structure. Implementations MUST ignore any unknown properties.")
UNKNOWN_DRAFT = draft_only("14.13", "Unknown parameters MUST be ignored.")
CHECKED_DRAFT = draft_only("14.13", "Wallets SHOULD implement at least the following steps: Enforce input validation: Verify "
                                    "that the Authorization Request and DCQL query contain no malformed properties.")
ALL_QUERIES = vp("6.4.2", "If credential_sets is not provided, the Verifier requests presentations for all Credentials in "
                          "credentials to be returned.")
NOT_ANY = vp("6.4.2", "If the Wallet cannot deliver all non-optional Credentials requested by the Verifier according to these "
                      "rules, it MUST NOT return any Credential(s).")
SAME_CREDENTIAL = vp("6.1", "Multiple Credential Queries in a request MAY request a presentation of the same Credential.")
TYPE_AND_VALUE = vp("6.3", "If the values property is present, the Wallet SHOULD return the claim only if the type and "
                           "value of the claim both match exactly for at least one of the elements in the array.")
AS_IF_ABSENT = vp("6.4.1", "When a Claims Query contains a restriction on the values of a claim, the Wallet SHOULD NOT "
                           "return the claim if its value does not match according to the rules for values defined in "
                           "Section 6.3, i.e., the claim should be treated the same as if it did not exist in the "
                           "Credential.")
SETS_NEED_CLAIMS = vp("6.4.1", "claim_sets MUST NOT be present if claims is absent.")
NO_CLAIMS = vp(
    "6.4.1", "If claims is absent, the Verifier is requesting no claims that are selectively disclosable; the Wallet MUST "
             "return only the claims that are mandatory to present (e.g., SD-JWT and Key Binding JWT for a Credential of "
             "format IETF SD-JWT VC).",
    draft_text="If claims is absent, the Verifier is requesting no Selectively Disclosable Claims; the Wallet MUST return "
               "only the claims that are mandatory to present (e.g., SD-JWT and Key Binding JWT for a Credential of format "
               "IETF SD-JWT VC).")

R_NULLS = vp("B.2.6.1", "DeviceEngagementBytes MUST be null. EReaderKeyBytes MUST be null. Handover MUST be the "
                        "OpenID4VPHandover CBOR structure as defined below.", "B.2.7.1")
R_NONCE = vp("B.2.6.1", "The second element MUST be the value of the nonce request parameter.", "B.2.7.1")
R_CLIENT = vp("B.2.6.1", "The first element MUST be the client_id request parameter. If applicable, this includes the "
                         "Client Identifier Prefix.", "B.2.7.1")
R_HASH = vp("B.2.6.1", "The second element MUST be a Byte String which contains the sha-256 hash of the bytes of "
                       "OpenID4VPHandoverInfo when encoded as CBOR.", "B.2.7.1")
R_KEY = vp("B.2.6.1", "If the response is encrypted, e.g., using direct_post.jwt, the third element MUST be the JWK SHA-256 "
                      "Thumbprint as defined in [RFC7638], encoded as a Byte String, of the Verifier's public key used to "
                      "encrypt the response. Otherwise, the third element MUST be null.", "B.2.7.1")
R_WHERE = vp("B.2.6.1", "The fourth element MUST be either the redirect_uri or response_uri request parameter, depending on "
                        "which is present, as determined by the Response Mode.", "B.2.7.1")
P_NULLS = vp("B.2.6.2", "DeviceEngagementBytes MUST be null. EReaderKeyBytes MUST be null. Handover MUST be the "
                        "OpenID4VPDCAPIHandover CBOR structure as defined below.", "B.2.7.2")
P_NONCE = vp("B.2.6.2", "The second element MUST be the value of the nonce request parameter.", "B.2.7.2")
P_ORIGIN = vp("B.2.6.2", "The first element MUST be the string representing the Origin of the request as described in "
                         "Appendix A.2. It MUST NOT be prefixed with origin:.", "B.2.7.2")
P_HASH = vp("B.2.6.2", "The second element MUST be a Byte String which contains the sha-256 hash of the bytes of "
                       "OpenID4VPDCAPIHandoverInfo when encoded as CBOR.", "B.2.7.2")
P_KEY = vp("B.2.6.2", "For the Response Mode dc_api.jwt, the third element MUST be the JWK SHA-256 Thumbprint as defined in "
                      "[RFC7638], encoded as a Byte String, of the Verifier's public key used to encrypt the response. If "
                      "the Response Mode is dc_api, the third element MUST be null.", "B.2.7.2")
SHORTEST = rfc("RFC 8949 s4.1", "The preferred serialization always uses the shortest form of representing the argument "
                                "(Section 3); it also uses the shortest floating-point encoding that preserves the value "
                                "being encoded.")
NOT_ENFORCED = rfc("RFC 8949 s4.1", "For many applications, it is desirable that an encoder always chooses a preferred "
                                    "serialization (preferred encoding); however, the present specification does not put "
                                    "the burden of enforcing this preference on either the encoder or decoder.")
REQUIRED_MEMBERS = rfc("RFC 7638 s3.2", "Only the required members of a key's representation are used when computing its "
                                        "JWK Thumbprint value.")
MORE_MEMBERS = rfc("RFC 7517 s4", "Additional members can be present in the JWK; if not understood by implementations "
                                  "encountering them, they MUST be ignored.")
FULL_SIZE = rfc("RFC 7518 s6.2.1.2", "The length of this octet string MUST be the full size of a coordinate for the curve "
                                     "specified in the \"crv\" parameter.")

ONE_FORM = rfc("RFC 7638 s7", "A JWK Thumbprint will only uniquely identify a particular key if a single unambiguous JWK "
                              "representation for that key is defined and used when computing the JWK Thumbprint.")

# --- what is public elsewhere -----------------------------------------------------------------------------------------


def public(repository, commit, path, kind, same, what):
    """kind: data (a file any program can load) or test (inside one project's test code). same: values (this input and
    this result) or question (the same question with another input)."""
    return {"url": "https://github.com/%s/blob/%s/%s" % (repository, commit, path), "kind": kind, "same": same,
            "what": what}


def zk(same, what):
    return public("sirosfoundation/zk-cred-vega", "6bc2622c4e52223507dc74b0431f98bca23e907c",
                  "test-vectors/nymauth/challenge-vectors.json", "data", same, what)


def reallyme(path, kind, same, what):
    return public("reallyme/openid4vp", "17512bcbe9eb4163d43a2528ebb4f7c712a4b66f", path, kind, same, what)


def openeudi(path, kind, what):
    return public("openeudi/dcql", "2b623970c3c285f8a874ba4d567a06349d7da8f9", path, kind, "question", what)


def cmwallet(name, what):
    return public("digitalcredentialsdev/CMWallet", "85e2335584df11627197754a58387cd3084ddaad",
                  "matcher/testdata/%s_request.json" % name, "data", "question", what)


SPEC_EXAMPLE = "https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html"


def example(section):
    return {"url": SPEC_EXAMPLE, "kind": "data", "same": "values", "what": "the example printed in %s" % section}


# --- the inputs -------------------------------------------------------------------------------------------------------
VCT = "urn:example:member:1"
SETTINGS = {
    "wallet": {"credentials": [{
        "id": "c1", "format": "dc+sd-jwt", "vct": VCT,
        "claims": {"given_name": "Erika", "family_name": "Mustermann", "birthdate": "1964-08-12", "level": 1},
        "selectively_disclosable": [["given_name"], ["family_name"], ["birthdate"], ["level"]],
        "always_visible": [["vct"], ["cnf"]], "holder_key": True}]},
    "assumptions": [
        "The wallet holds c1 and no other credential.",
        "given_name, family_name, birthdate and level each have a Disclosure of their own. vct and cnf are always visible.",
        "c1 has a cnf claim and the wallet holds its key.",
        "c1 is valid at the time of the run.",
        "No query carries transaction_data.",
        "The holder agrees to everything the wallet proposes."],
}
POLICIES = {
    "first-option-it-can-satisfy": "The wallet returns the first option of claim_sets it can satisfy. The text says SHOULD.",
    "values-checked": "The wallet compares values with the claim before it returns it. The text says SHOULD.",
    "malformed-query-refused": "The wallet returns nothing for a query that breaks a rule written for the verifier. The "
                               "final text leaves the wallet's answer open. The errata draft says a wallet SHOULD check "
                               "the query for malformed properties.",
    "shortest-cbor-lengths": "The program writes the length of a CBOR text in its shortest form, the preferred serialization "
                             "of RFC 8949. OpenID4VP 1.0 names no serialization, and RFC 8949 leaves the preference open.",
}
NEEDS = {
    "redirects": "The program answers requests invoked by redirect (direct_post, direct_post.jwt, fragment).",
    "digital-credentials-api": "The program answers requests invoked by the Digital Credentials API (dc_api, dc_api.jwt).",
    "unencrypted-response": "The program supports a response mode without encryption (direct_post, dc_api, fragment).",
    "fragment": "The program supports the response mode fragment.",
}


def needs_of(given):
    """What a program must support to be asked this row: a transcript's response mode says it."""
    if "response_mode" not in given:
        return []
    mode = given["response_mode"]
    return (["digital-credentials-api" if mode.startswith("dc_api") else "redirects"]
            + ([] if mode.endswith(".jwt") else ["unencrypted-response"]) + (["fragment"] if mode == "fragment" else []))


def credential_query(claims=None, claim_sets=None, name="q"):
    q = {"id": name, "format": "dc+sd-jwt", "meta": {"vct_values": [VCT]}}
    if claims is not None:
        q["claims"] = claims
    if claim_sets is not None:
        q["claim_sets"] = claim_sets
    return q


def query(claims=None, claim_sets=None):
    return {"dcql_query": {"credentials": [credential_query(claims, claim_sets)]}}


def two_queries(second_claims=None):
    """q asks for no claim that has a Disclosure, and r for second_claims."""
    return {"dcql_query": {"credentials": [credential_query(), credential_query(second_claims, name="r")]}}


def returned(*names):
    return {"answer": {"q": "c1"}, "disclosed": {"q": [[name] for name in names]}}


NOTHING = {"answer": {}, "disclosed": {}}
GIVEN, FAMILY = {"path": ["given_name"]}, {"path": ["family_name"]}
Q = query([GIVEN, FAMILY])
A, B, C = {"id": "a", **GIVEN}, {"id": "b", "path": ["not_held"]}, {"id": "c", **FAMILY}
AT_TOP = copy.deepcopy(Q)
AT_TOP["dcql_query"]["urn:example:unknown"] = {"a": 1}
INSIDE = copy.deepcopy(Q)
INSIDE["dcql_query"]["credentials"][0]["urn:example:unknown"] = 1

JWK = {"kty": "EC", "crv": "P-256", "x": "DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0",
       "y": "XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc", "use": "enc", "alg": "ECDH-ES", "kid": "1"}
# 379 times the base point of P-256: the first byte of x is zero. Test material, its private key is public.
ZERO_JWK = dict(JWK, x="AFVDiUrz0A7X10Cr29dclrBod7eH219w7qeLkKjXwAo", y="u0yFo9jqKe-q-iRAaRLdhNWxTcMr9lbvbGvVil2UP5I")
NONCE = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA"
REDIRECT = {"response_mode": "direct_post.jwt", "client_id": "x509_san_dns:example.com", "nonce": NONCE,
            "response_uri": "https://example.com/response", "encryption_jwk": JWK}
PAGE = {"response_mode": "dc_api.jwt", "origin": "https://example.com", "nonce": NONCE, "encryption_jwk": JWK}
OPEN = dict(REDIRECT, response_mode="direct_post")
FRAGMENT = {"response_mode": "fragment", "client_id": REDIRECT["client_id"], "nonce": NONCE,
            "redirect_uri": REDIRECT["response_uri"], "encryption_jwk": JWK}


def address_of(size):
    """An address of this many bytes."""
    return "https://example.com/".ljust(size, "a")


# --- the cases --------------------------------------------------------------------------------------------------------


def case(cid, layer, cls, expected, asks, clauses, given, result=None, *, twin=None, control=False, policy=None,
         note=None, also_in=()):
    if (layer == "transcript") != (result is None) or control != (twin is None):
        raise ValueError("%s: a transcript is computed, a dcql result is given, and only a control has no twin" % cid)
    out = {"id": cid, "layer": layer, "class": cls, "expected": expected}
    if control:
        out["control"] = True
    if policy:
        out["policy"] = policy
    if needs_of(given):
        out["needs"] = needs_of(given)
    out.update({"asks": asks, "versions": VERSIONS, "clauses": clauses, "input": given,
                "result": transcript(given) if layer == "transcript" else result})
    if twin:
        out["twin"] = twin
    if note:
        out["note"] = note
    out["also_in"] = list(also_in)
    return out


def twin(change, cls, expected, given, result=None, policy=None):
    out = {"change": change, "class": cls, "expected": expected}
    if policy:
        out["policy"] = policy
    if needs_of(given):
        out["needs"] = needs_of(given)
    out.update({"input": given, "result": result or transcript(given)})
    return out


def build():
    cases = [
        case("dcql-two-claims", "dcql", "spec", "accept",
             "Are exactly the two claims asked for returned, and no third?",
             [ALL_LISTED, ONLY_SELECTED], Q, returned("given_name", "family_name"), control=True,
             also_in=[openeudi("tests/fixtures/animo-vectors/basic-match.json", "data",
                               "two claims asked for and held; the result names the credential")]),
        case("dcql-one-claim-missing", "dcql", "spec", "refuse",
             "Is nothing returned when one of the two claims asked for is not held?",
             [ALL_LISTED, NOT_ALL], query([GIVEN, {"path": ["not_held"]}]), NOTHING,
             twin=twin("the second claim is family_name, which is held", "spec", "accept", Q,
                  returned("given_name", "family_name")),
             also_in=[cmwallet("TC16_FailMissingClaims", "a query for one claim, which is not held"),
                      public("spruceid/openid4vp", "78bcd48070ea9f0640194ca7601413c922932221", "tests/dcql_matching.rs",
                             "test", "question", "requested_claims_must_exist, its query with_birthdate")]),
        case("dcql-one-query-not-met", "dcql", "spec", "refuse",
             "Is nothing returned when one of two credential queries cannot be met?",
             [ALL_QUERIES, NOT_ANY, NOT_ALL, SAME_CREDENTIAL, NO_CLAIMS], two_queries([{"path": ["not_held"]}]), NOTHING,
             twin=twin("the second query asks for no claims, so c1 answers both", "spec", "accept", two_queries(),
                  {"answer": {"q": "c1", "r": "c1"}, "disclosed": {"q": [], "r": []}}),
             note="In the twin c1 is returned for q and for r. Neither query names a claim there, because one "
                  "presentation may carry the claims of both queries (s6.4).",
             also_in=[openeudi("tests/match.query.spec.ts", "test",
                               "requires all CredentialQueries without credential_sets")]),
        case("dcql-no-option-met", "dcql", "spec", "refuse",
             "Is nothing returned when no option of claim_sets can be met, though one of its claims is held?",
             [NO_OPTION, NOT_ALL], query([A, B], [["a", "b"], ["b"]]), NOTHING,
             twin=twin("the second option names a, which is held, in place of b", "spec", "accept",
                  query([A, B], [["a", "b"], ["a"]]), returned("given_name")),
             also_in=[cmwallet("TC23_FailAllClaimSets", "two options, none can be met (mso_mdoc)"),
                      cmwallet("TC22_MatchSecondClaimSet", "the second option can be met (mso_mdoc)"),
                      public("spruceid/openid4vp", "78bcd48070ea9f0640194ca7601413c922932221", "tests/dcql_matching.rs",
                             "test", "question", "claim_sets_need_one_complete_option")]),
        case("dcql-first-of-two-options", "dcql", "policy", "accept",
             "When both options can be met, is the first one returned?",
             [FIRST_OPTION], query([A, C], [["a"], ["c"]]), returned("given_name"),
             twin=twin("the two options change places", "policy", "accept", query([A, C], [["c"], ["a"]]),
                  returned("family_name"), policy="first-option-it-can-satisfy"),
             policy="first-option-it-can-satisfy",
             note="answer is the same for both options: only disclosed tells them apart."),
        case("dcql-unknown-property-top", "dcql", "spec", "ignore",
             "Is an unknown member beside credentials ignored?",
             [UNKNOWN, UNKNOWN_DRAFT], AT_TOP, returned("given_name", "family_name"),
             twin=twin("the unknown member is gone", "spec", "accept", Q, returned("given_name", "family_name"))),
        case("dcql-unknown-property-inside", "dcql", "spec", "ignore",
             "Is an unknown member inside a credential query ignored?",
             [UNKNOWN, UNKNOWN_DRAFT], INSIDE, returned("given_name", "family_name"),
             twin=twin("the unknown member is gone", "spec", "accept", Q, returned("given_name", "family_name"))),
        case("dcql-value-of-other-type", "dcql", "policy", "refuse",
             "Does the text \"1\" fail to match the number 1?",
             [TYPE_AND_VALUE, AS_IF_ABSENT, NOT_ALL], query([{"path": ["level"], "values": ["1"]}]), NOTHING,
             twin=twin("values holds the number 1", "spec", "accept", query([{"path": ["level"], "values": [1]}]),
                  returned("level")),
             policy="values-checked",
             also_in=[openeudi("tests/match.claim.spec.ts", "test", "deep-equals number and boolean values strictly")]),
        case("dcql-none-of-two-values", "dcql", "policy", "refuse",
             "Is nothing returned when the number held is neither of the two numbers in values?",
             [TYPE_AND_VALUE, AS_IF_ABSENT, NOT_ALL], query([{"path": ["level"], "values": [2, 3]}]), NOTHING,
             twin=twin("the second of the two numbers is 1, the one held", "spec", "accept",
                  query([{"path": ["level"], "values": [2, 1]}]), returned("level")),
             policy="values-checked",
             also_in=[cmwallet("TC20_FailClaimValuesInt", "one number, which is not the one held (mso_mdoc)"),
                      cmwallet("TC19_MatchClaimValuesInt", "two numbers, the first of them held (mso_mdoc)")]),
        case("dcql-claim-sets-without-claims", "dcql", "policy", "refuse",
             "Is nothing returned when claim_sets is there and claims is not?",
             [SETS_NEED_CLAIMS, NO_CLAIMS, CHECKED_DRAFT], query(claim_sets=[["a"]]), NOTHING,
             twin=twin("claim_sets is gone too: a query without claims, which asks for no Disclosure", "spec", "accept",
                  query(), returned()),
             policy="malformed-query-refused",
             note="The rule binds the verifier that writes the query. The final text does not say what the wallet "
                  "answers; the errata draft says it SHOULD check the query. So the case is a policy. Its twin rests on the "
                  "second sentence and is judged under every policy.",
             also_in=[openeudi("tests/validate.spec.ts", "test", "rejects claim_sets when claims is absent")]),
        case("st-redirect", "transcript", "spec", "exact", "The example of the specification, invoked by redirect.",
             [R_NULLS, R_HASH, R_CLIENT, R_NONCE, R_KEY, R_WHERE], REDIRECT, control=True,
             also_in=[example("B.2.6.1"), zk("values", "derive_redirect, the first entry"),
                      reallyme("crates/dc-api/src/mdoc_tests.rs", "test", "values",
                               "canonical_redirect_matches_final_specification_vectors")]),
        case("st-page", "transcript", "spec", "exact",
             "The example of the specification, invoked by the Digital Credentials API.",
             [P_NULLS, P_HASH, P_ORIGIN, P_NONCE, P_KEY], PAGE, control=True,
             also_in=[example("B.2.6.2"),
                      reallyme("crates/dc-api/src/mdoc_tests.rs", "test", "values",
                               "canonical_dc_api_matches_final_specification_vectors")]),
        case("st-redirect-no-key", "transcript", "spec", "exact",
             "Is the third element null for direct_post, though the request still carries a key?",
             [R_KEY], OPEN,
             twin=twin("the response mode is direct_post.jwt", "spec", "exact", REDIRECT),
             also_in=[reallyme("vectors/mdoc/annex-b-handover.json", "data", "question",
                               "a redirect transcript whose third element is null; the file carries no key")]),
        case("st-page-no-key", "transcript", "spec", "exact",
             "Is the third element null for dc_api, though the request still carries a key?",
             [P_KEY], dict(PAGE, response_mode="dc_api"),
             twin=twin("the response mode is dc_api.jwt", "spec", "exact", PAGE),
             also_in=[zk("question", "derive, its entries without a thumbprint; the thumbprint is given as null")]),
        case("st-redirect-uri", "transcript", "spec", "exact",
             "Is the fourth element the redirect_uri when the response mode is fragment?",
             [R_WHERE, R_KEY], FRAGMENT,
             twin=twin("the response mode is direct_post, and the same address stands in response_uri", "spec", "exact", OPEN),
             note="The result has the same bytes as its twin: the array carries the address and not the parameter's name."),
        case("st-nonce-of-23", "transcript", "policy", "exact",
             "Does a text of 23 bytes get a head of one byte?",
             [SHORTEST, NOT_ENFORCED, R_HASH], dict(REDIRECT, nonce=NONCE[:23]),
             twin=twin("the nonce has 24 characters, the first length whose head takes two bytes", "policy", "exact",
                  dict(REDIRECT, nonce=NONCE[:24]), policy="shortest-cbor-lengths"),
             policy="shortest-cbor-lengths",
             note="The wallet and the verifier each encode this array, and both must hash the same bytes. OpenID4VP says "
                  "\"encoded as CBOR\" and names no serialization. Its printed examples use the shortest form: 73 for 19 "
                  "bytes, 78 18 for 24. RFC 8949 defines that form as the preferred one and does not enforce it."),
        case("st-address-of-255", "transcript", "policy", "exact",
             "Does a text of 255 bytes get a head of two bytes?",
             [SHORTEST, NOT_ENFORCED, R_HASH], dict(REDIRECT, response_uri=address_of(255)),
             twin=twin("the address has 254 bytes", "policy", "exact", dict(REDIRECT, response_uri=address_of(254)),
                  policy="shortest-cbor-lengths"),
             policy="shortest-cbor-lengths",
             note="The wallet and the verifier each encode this array, and both must hash the same bytes. 255 is the "
                  "largest length whose shortest head takes two bytes: 78 ff."),
        case("st-key-with-unknown-member", "transcript", "spec", "ignore",
             "Is a member of the key that nobody has defined left out of the thumbprint?",
             [REQUIRED_MEMBERS, MORE_MEMBERS], dict(REDIRECT, encryption_jwk={**JWK, "urn:example:unknown": "1"}),
             twin=twin("the unknown member is gone", "spec", "exact", REDIRECT),
             note="The result has the same bytes as its twin."),
        case("st-key-with-leading-zero", "transcript", "spec", "exact",
             "Does the leading zero byte of x stay in the thumbprint?",
             [FULL_SIZE, REQUIRED_MEMBERS, ONE_FORM], dict(REDIRECT, encryption_jwk=ZERO_JWK),
             twin=twin("the key of the example, whose x starts with another byte", "spec", "exact", REDIRECT),
             note="The key is 379 times the base point of P-256. Test material: its private key is public."),
        case("st-page-key-with-leading-zero", "transcript", "spec", "exact",
             "Does the leading zero byte of x stay in the thumbprint on a page too?",
             [FULL_SIZE, REQUIRED_MEMBERS, ONE_FORM], dict(PAGE, encryption_jwk=ZERO_JWK),
             twin=twin("the key of the example, whose x starts with another byte", "spec", "exact", PAGE),
             note="The key of st-key-with-leading-zero."),
    ]
    return {
        "name": "same-answer vectors",
        "version": "0.1.0",
        "license": "Apache-2.0",
        "specification": {"title": "OpenID for Verifiable Presentations 1.0", "status": "Final", "date": "2025-07-09",
                          "url": SPEC_EXAMPLE},
        "documents": {
            "OpenID4VP 1.0": {"date": "2025-07-09", "url": SPEC_EXAMPLE,
                              "sha256": "08e635ea3563b192309c627382c281c81de176e94cdb5ffb11b13ac624f7e12e"},
            DRAFT: {
                "date": "2026-12-21",
                "url": "https://openid.github.io/OpenID4VP/openid-4-verifiable-presentations-1_0-wg-draft.html",
                "sha256": "31e2396c42421b7b44fdde3f9efe8a0f281cadc10fb3db55f13396c0066d1ea3"},
            "RFC 7517": {"date": "2015-05", "url": "https://www.rfc-editor.org/rfc/rfc7517.txt",
                         "sha256": "681c19b92a85068716b7e89c5815aa821bd3f11c755ff1c641b40ae9851bb33c"},
            "RFC 7518": {"date": "2015-05", "url": "https://www.rfc-editor.org/rfc/rfc7518.txt",
                         "sha256": "9a9ae524b09ea700ad3f189bac115df95ba69af84b26ffdbe3cdfb8d2152b1fc"},
            "RFC 7638": {"date": "2015-09", "url": "https://www.rfc-editor.org/rfc/rfc7638.txt",
                         "sha256": "98b29ab9652070e6a5fec748d43e221bbedc66b6b22e05903fb5366c04ef3110"},
            "RFC 8949": {"date": "2020-12", "url": "https://www.rfc-editor.org/rfc/rfc8949.txt",
                         "sha256": "f1164a5b31a39350ad46abe29b83575eb933ca6c45366989c118b6b1058a214a"},
        },
        "settings": SETTINGS, "policies": POLICIES, "needs": NEEDS, "cases": cases,
    }


def render(doc):
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    sys.stdout.buffer.write(render(build()).encode("utf-8"))
