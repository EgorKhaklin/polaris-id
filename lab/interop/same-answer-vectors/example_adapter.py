#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/interop/same-answer-vectors/example_adapter.py: a small program that answers every case.

    python3 run_vectors.py vectors.json --adapter example_adapter.py
    python3 run_vectors.py vectors.json --command "python3 example_adapter.py"

It is here to show the shape of an adapter and to test the set: it reads the wallet and the request, never the
expected result. Python standard library only. It covers what the cases use and is not a wallet library.

adapter(case, mistake="...") makes one named mistake on purpose. test_vectors.py runs each of MISTAKES and
requires the set to notice it.
"""
import base64
import hashlib
import json
import struct
import sys

MISTAKES = {
    "dcql": (
        "an empty selection counts as met", "a partial credential is returned", "the last option is taken",
        "only the first option is tried", "an unknown property is refused at the top",
        "an unknown property is refused inside", "values are compared as text", "values are not looked at",
        "claim_sets without claims is overlooked", "no claims is read as all claims",
        "a partial credential is returned, without claim_sets only", "only the first credential query is read",
        "a query that has no answer is left out", "only the type of a value is compared",
        "only the first of values is compared", "every one of values has to match"),
    "transcript": (
        "empty bytes stand for the null", "the key is used whatever the mode",
        "the key is used whatever the mode, on a page only", "only response_uri is read", "a head of two bytes for 23",
        "a head of three bytes for 255",
        "use, alg and kid are hashed too", "an unknown member of the key is hashed too",
        "the leading zero byte is dropped", "the leading zero byte is dropped, on a page only"),
}


class Malformed(ValueError):
    pass


# --- dcql: which credential, and which of its claims ------------------------------------------------------------------


def _held(credential, claim, mistake):
    path, node = claim["path"], credential["claims"]
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return False
        node = node[key]
    if "values" not in claim or mistake == "values are not looked at":
        return True
    if mistake == "values are compared as text":
        return str(node) in [str(value) for value in claim["values"]]
    if mistake == "only the type of a value is compared":
        return type(node) in [type(value) for value in claim["values"]]
    if mistake == "only the first of values is compared":
        claim = dict(claim, values=claim["values"][:1])
    if mistake == "every one of values has to match":
        return [node] * len(claim["values"]) == claim["values"]
    return any(type(node) is type(value) and node == value for value in claim["values"])


def _choose(credential, q, mistake):
    """The paths to disclose, or None when the credential cannot answer the query."""
    if "claims" not in q:
        if "claim_sets" in q and mistake != "claim_sets without claims is overlooked":
            raise Malformed("claim_sets without claims")
        return credential["selectively_disclosable"] if mistake == "no claims is read as all claims" else []
    claims = q["claims"]
    by_id = {claim.get("id"): claim for claim in claims}
    options = [[by_id[i] for i in names] for names in q["claim_sets"]] if "claim_sets" in q else [claims]
    if mistake == "the last option is taken":
        options = options[::-1]
    if mistake == "only the first option is tried":
        options = options[:1]
    for option in options:
        if all(_held(credential, claim, mistake) for claim in option):
            return [claim["path"] for claim in option]
    if mistake == "an empty selection counts as met":
        return []
    if mistake == "a partial credential is returned":
        return [claim["path"] for claim in options[0] if _held(credential, claim, mistake)]
    if mistake == "a partial credential is returned, without claim_sets only" and "claim_sets" not in q:
        return [claim["path"] for claim in claims if _held(credential, claim, mistake)] or None
    return None


def dcql(query, wallet, mistake=None):
    if mistake == "an unknown property is refused at the top" and set(query) - {"credentials", "credential_sets"}:
        raise Malformed("unknown property")
    answer, disclosed = {}, {}
    for q in query["credentials"][:1 if mistake == "only the first credential query is read" else None]:
        if mistake == "an unknown property is refused inside" and \
                set(q) - {"id", "format", "multiple", "meta", "trusted_authorities",
                          "require_cryptographic_holder_binding", "claims", "claim_sets"}:
            raise Malformed("unknown property")
        for credential in wallet["credentials"]:
            if credential["format"] != q["format"] or credential["vct"] not in q["meta"]["vct_values"]:
                continue
            paths = _choose(credential, q, mistake)
            if paths is not None:
                answer[q["id"]], disclosed[q["id"]] = credential["id"], paths
                break
        else:
            if mistake == "a query that has no answer is left out":
                continue
            return {"answer": {}, "disclosed": {}}  # every query is required, and this one has no answer
    return {"answer": answer, "disclosed": disclosed}


# --- transcript: the bytes of the mdoc SessionTranscript ---------------------------------------------------------------


def _cbor(value, mistake=None):
    if value is None:
        return b"\xf6"
    major = {bytes: 0x40, str: 0x60, list: 0x80}[type(value)]
    size = len(value.encode("utf-8")) if isinstance(value, str) else len(value)
    one_byte = 22 if mistake == "a head of two bytes for 23" else 23
    head = struct.pack("B", major + size) if size <= one_byte else struct.pack("BB", major + 24, size)
    two_bytes = 254 if mistake == "a head of three bytes for 255" else 255
    if size > two_bytes:
        head = struct.pack(">BH", major + 25, size)
    if isinstance(value, list):
        return head + b"".join(_cbor(item, mistake) for item in value)
    return head + (value.encode("utf-8") if isinstance(value, str) else value)


def _thumbprint(jwk, mistake=None):
    members = ["crv", "kty", "x", "y"]
    jwk = dict(jwk)
    if mistake == "use, alg and kid are hashed too":
        members += ["alg", "kid", "use"]
    if mistake == "an unknown member of the key is hashed too":
        members += [name for name in jwk if name not in members + ["alg", "kid", "use"]]
    if mistake == "the leading zero byte is dropped":
        raw = base64.urlsafe_b64decode(jwk["x"] + "=").lstrip(b"\0")
        jwk["x"] = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    text = "{%s}" % ",".join('"%s":"%s"' % (name, jwk[name]) for name in sorted(members))
    return hashlib.sha256(text.encode("utf-8")).digest()


def transcript(request, mistake=None):
    mode = request["response_mode"]
    page = mode in ("dc_api", "dc_api.jwt")
    if mistake == "the leading zero byte is dropped, on a page only" and page:
        mistake = "the leading zero byte is dropped"
    encrypted = mode in ("direct_post.jwt", "dc_api.jwt") or mistake == "the key is used whatever the mode" \
        or (mistake == "the key is used whatever the mode, on a page only" and page)
    third = _thumbprint(request["encryption_jwk"], mistake) if encrypted else None
    if third is None and mistake == "empty bytes stand for the null":
        third = b""
    if page:
        kind, info = "OpenID4VPDCAPIHandover", [request["origin"], request["nonce"], third]
    else:
        name = "redirect_uri" if mode == "fragment" and mistake != "only response_uri is read" else "response_uri"
        kind, info = "OpenID4VPHandover", [request["client_id"], request["nonce"], third, request.get(name)]
    encoded = _cbor(info, mistake)
    return {"info_hex": encoded.hex(),
            "session_transcript_hex": _cbor([None, None, [kind, hashlib.sha256(encoded).digest()]]).hex()}


def adapter(case, mistake=None):
    if case["layer"] == "transcript":
        return transcript(case["input"], mistake)
    try:
        return dcql(case["input"]["dcql_query"], case["settings"]["wallet"], mistake)
    except Malformed:
        return {"answer": {}}  # a refusal is an answer: nothing is returned


if __name__ == "__main__":
    json.dump(adapter(json.load(sys.stdin)), sys.stdout)
