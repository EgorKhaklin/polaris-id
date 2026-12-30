# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""verifier.py -- the listening half: ask for a presentation, and answer 200 or 4xx.

`sdjwt.py` decides and `jwe.py` opens. This is what puts them on a wire. It builds the
OpenID4VP 1.0 authorization request the High Assurance Interoperability Profile requires,
serves it at a `request_uri`, receives the wallet's `direct_post.jwt` POST, and answers.

**The answer IS the result.** Nine of the fourteen modules of
`oid4vp-1final-verifier-haip-test-plan` that the conformance drill runs are negative: the
wallet sends a presentation broken in one specific way, and the module passes automatically
if the verifier responds 4xx. So every refusal `sdjwt` or `jwe` can produce has to become a
4xx here, and a verifier that swallows bad presentations and returns 200 is not merely
wrong, it gets the automatic pass on none of the nine, in a way that looks like nothing
happening.

WHAT THE PROFILE PINS, none of it optional, all of it measured against the running suite
rather than read off the specification (see `lab/interop/`):

    client_id_prefix    x509_hash, so the client_id is the SHA-256 of the leaf certificate
    request_method      request_uri_signed, so the request object is a signed JAR with an
                        x5c header, fetched over HTTPS, and the trust anchor is registered
                        out of band and MUST NOT be in the chain
    response_mode       direct_post.jwt, so the response comes back encrypted
    client_metadata     exactly three keys: jwks, vp_formats_supported, and
                        encrypted_response_enc_values_supported carrying BOTH A128GCM and
                        A256GCM. A fourth key is a warning; the older
                        authorization_encrypted_response_* names are a failure
    the direct_post
    response body       HTTP 200, application/json, and ONLY a redirect_uri (HAIP 5.1)

A FRESH ENCRYPTION KEY PER REQUEST. The suite checks that the key in `client_metadata.jwks`
is not reused between tests, and it is right to: one long-lived response-encryption key makes
every presentation ever sent to this verifier readable by anybody who later obtains it.

OVER THE DIGITAL CREDENTIALS API (OpenID4VP 1.0 Appendix A), for an mso_mdoc:
`dc_api_request(origin)` builds the signed request a page passes to `navigator.credentials.get`,
and `dc_api_response(data, origin=...)` judges the DigitalCredential's `data` the page posts
back. The response comes encrypted (dc_api.jwt), and the document's SessionTranscript binds it
to the origin, the nonce and the response key (B.2.6.2).
"""
import base64
import functools
import json
import re
import secrets
import threading
import time

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
    from cryptography.exceptions import InvalidSignature
    from cryptography.x509 import load_pem_x509_certificates
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    _HAVE_CRYPTO = False

from .jwe import (ACCEPTED_ALG, ACCEPTED_ENC, MAX_RESPONSE_BYTES, JweError, _loads_depth_bounded,
                  _open_response, _public_key_from_jwk, _read_compact, b64u_decode, b64u_encode,
                  check_compact_length, encrypt_compact)
from .sdjwt import (ALL_ENTRIES, NO_STATUS_CLAIM, PER_CREDENTIAL, TRANSACTION_DATA_HASH_ALGS,
                    TRANSACTION_DATA_SCOPES, JtiMemory, TransactionDataBinding,
                    TransactionDataEntry, Verdict, REASON_MAX, bounded_reason,
                    verify_presentation)
from . import cose, mdoc
from .status import signer_refused_said

#: How long an outstanding request stays answerable. A nonce that is accepted forever is not
#: a nonce; this is the other half of the key binding JWT's own freshness check, on our side,
#: where we control it.
DEFAULT_REQUEST_TTL_SECONDS = 300
#: The credential type a dc+sd-jwt query asks for when the caller names none: the EU PID.
DEFAULT_VCT_VALUES = ("urn:eudi:pid:1",)

#: The audience of a request object, fixed by OpenID4VP 1.0 for a wallet that is not a
#: specific named entity.
WALLET_AUDIENCE = "https://self-issued.me/v2"

#: The response mode HAIP pins and every request here names. TS12 section 3.6 has the key
#: binding JWT of an SCA presentation repeat it.
RESPONSE_MODE = "direct_post.jwt"

#: A request over the Digital Credentials API (`Verifier.dc_api_request`): the exchange protocol
#: of a signed one, OpenID4VP 1.0 A.1, "Signed requests (JWS Compact Serialization):
#: openid4vp-v1-signed", and the response mode HAIP 1.0 section 5.2 pins: "The Verifier MUST use
#: the Response Mode dc_api.jwt."
DC_API_PROTOCOL = "openid4vp-v1-signed"
DC_API_RESPONSE_MODE = "dc_api.jwt"
#: The most requests over the Digital Credentials API outstanding at once. serve makes them on a
#: public route: a browser's page posts to it only from the configured origin, but any client that
#: sets the Origin header itself can post to it. `dc_api_response` tries each response against every
#: outstanding request's key, so their number is capped: at the cap, `dc_api_request` raises
#: DcApiRequestsFull and makes none until one is answered or expires.
DC_API_MAX_OUTSTANDING = 64
#: The largest `Verifier(dc_api_client_metadata=...)`, written as compact JSON.
DC_API_CLIENT_METADATA_MAX_BYTES = 16384

#: The credential formats a request can ask for, one per verifier: an SD-JWT VC unless named.
#: `mso_mdoc` asks for an ISO/IEC 18013-5 mdoc, which `mdoc.py` judges.
SD_JWT_FORMAT = "dc+sd-jwt"
MDOC_FORMAT = "mso_mdoc"
CREDENTIAL_FORMATS = (SD_JWT_FORMAT, MDOC_FORMAT)

#: The fresh value an accepted response's `redirect_uri` carries, as its `response_code`. OpenID4VP
#: 1.0 section 8.2: a Verifier that answers with a redirect URI "MUST include a fresh,
#: cryptographically random value in the URL", so that "only the receiver of the redirect can
#: fetch and process the Authorization Response"; 128 bits or more is RECOMMENDED. 16 bytes.
RESPONSE_CODE_BYTES = 16

#: How long a verifier remembers a TS12 `jti` it has checked: a day. TS12 3.6 makes the value
#: unique to each presentation; memory is per Verifier instance and bounded, and a relying party
#: that needs a register for longer records `verdict.transaction_data["jti"]` in its own.
JTI_RETENTION_SECONDS = 24 * 3600

#: OpenID4VP 1.0 section 6.1, a Credential Query's id: "a non-empty string consisting of
#: alphanumeric, underscore (_), or hyphen (-) characters."
_DCQL_ID = re.compile(r"[A-Za-z0-9_-]+")

#: The `error` of an Authorization Error Response this verifier processes. OpenID4VP 1.0
#: section 8.5 follows RFC 6749, whose syntax is one or more of %x20-21 / %x23-5B / %x5D-7E
#: (section 4.1.2.1); every code RFC 6749, OpenID Connect and OpenID4VP define, and every one in
#: IANA's OAuth Extensions Error Registry, is letters and underscores. This is that shape,
#: bounded at 64. The rest of the syntax, a space or a `<` among them, would let a sender write
#: `<- 200 authentic` into the line `serve` prints, which is what the lab walks grep for.
_ERROR_CODE = re.compile(r"[A-Za-z0-9_]{1,64}")

#: The most of a wallet's `error_description` an operator is shown (`_printable`).
ERROR_DESCRIPTION_MAX = 200

#: The longest `wallet_nonce` a request object carries back. OpenID4VP 1.0 section 5.10 makes it
#: a string and sets no length; every POST that carries one is answered with a freshly signed
#: request object holding it, so an unbounded one let an unauthenticated client have a body of
#: up to the server's limit signed and sent back, again and again. 1024 characters of RFC 6749's
#: VSCHAR (%x20-7E, the syntax of `state`, Appendix A.5) is far beyond any nonce a wallet sends.
WALLET_NONCE_MAX = 1024
_WALLET_NONCE = re.compile(r"[\x20-\x7e]+")


def wallet_nonce_acceptable(value):
    """True when `value` is a `wallet_nonce` a request object may carry: a string of 1 to
    WALLET_NONCE_MAX printable ASCII characters (%x20-7E)."""
    return (isinstance(value, str) and 0 < len(value) <= WALLET_NONCE_MAX
            and _WALLET_NONCE.fullmatch(value) is not None)

#: TS12's payment transaction type (section 4.3.1).
TS12_PAYMENT = "urn:eudi:sca:payment:1"

#: TS12's JSON Schema for the `payload` of a urn:eudi:sca:payment:1 entry, as published at
#: eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/docs/technical-specifications/api/ts12-urn-eudi-sca-payment-1-data-model.json
#: (commit ee91a294, git blob 0c9a0c60). TS12 v1.0.1, (c) European Union 2025-2026, CC BY 4.0
#: (https://creativecommons.org/licenses/by/4.0/). Transcribed from JSON into this mapping, with
#: `$schema`, `examples` and `format` left out: `format` is an annotation in JSON Schema 2020-12,
#: not an assertion, so a validator does not apply it by default and neither does this one.
#: lab/interop/transaction-data/ fetches the file at that commit and holds this mapping to it.
_TS12_PAYMENT_SCHEMA = {
    "type": "object",
    "properties": {
        "transaction_id": {"type": "string", "maxLength": 36, "minLength": 1},
        "date_time": {"type": "string"},
        "payee": {"type": "object",
                  "properties": {"name": {"type": "string"}, "id": {"type": "string"},
                                 "logo": {"type": "string"}, "website": {"type": "string"}},
                  "required": ["name", "id"]},
        "pisp": {"type": "object",
                 "properties": {"legal_name": {"type": "string"}, "brand_name": {"type": "string"},
                                "domain_name": {"type": "string"}},
                 "required": ["legal_name", "brand_name", "domain_name"]},
        "execution_date": {"type": "string"},
        "currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
        "amount": {"type": "number"},
        "amount_estimated": {"type": "boolean"},
        "amount_earmarked": {"type": "boolean"},
        "sct_inst": {"type": "boolean"},
        "recurrence": {
            "type": "object",
            "properties": {
                "start_date": {"type": "string"},
                "end_date": {"type": "string"},
                "number": {"type": "integer"},
                "frequency": {"type": "string",
                              "enum": ["INDA", "DAIL", "WEEK", "TOWK", "TWMN", "MNTH", "TOMN",
                                       "QUTR", "FOMN", "SEMI", "YEAR", "TYEA"]},
                "mit_options": {"type": "object",
                                "properties": {"amount_variable": {"type": "boolean"},
                                               "min_amount": {"type": "number"},
                                               "max_amount": {"type": "number"},
                                               "total_amount": {"type": "number"},
                                               "initial_amount": {"type": "number"},
                                               "initial_amount_number": {"type": "integer"},
                                               "apr": {"type": "number"}}},
            },
            "required": ["frequency"],
        },
    },
    "required": ["transaction_id", "payee", "currency", "amount"],
    "additionalProperties": False,
}

#: JSON Schema's types over what `json.loads` returns. A boolean is not a number, and 2020-12
#: counts a number with no fractional part as an integer, 1.0 included.
_JSON_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "integer": lambda v: ((isinstance(v, int) and not isinstance(v, bool))
                          or (isinstance(v, float) and v.is_integer())),
}


def _schema_problems(value, schema, where):
    """What `schema` refuses in `value`, for the keywords TS12's payment schema uses: type,
    properties, required, additionalProperties, minLength, maxLength, pattern and enum."""
    if not _JSON_TYPES[schema["type"]](value):
        return ["%s is not a JSON %s" % (where, schema["type"])]
    problems = []
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            problems.append("%s is shorter than %d characters" % (where, schema["minLength"]))
        if len(value) > schema.get("maxLength", len(value)):
            problems.append("%s is longer than %d characters" % (where, schema["maxLength"]))
        # ECMA-262, as JSON Schema specifies: `$` ends the input. Python's `$` also matches
        # before a final newline, so "EUR\n" would pass it.
        pattern = schema.get("pattern")
        if pattern is not None and not re.search(
                pattern[:-1] + r"\Z" if pattern.endswith("$") else pattern, value):
            problems.append("%s does not match %s" % (where, pattern))
        if "enum" in schema and value not in schema["enum"]:
            problems.append("%s is %r, not one of %s" % (where, value, ", ".join(schema["enum"])))
    if isinstance(value, dict):
        for name in schema.get("required", ()):
            if name not in value:
                problems.append("%s has no %s" % (where, name))
        members = schema.get("properties", {})
        for name, member in value.items():
            if name in members:
                problems.extend(_schema_problems(member, members[name], "%s.%s" % (where, name)))
            elif schema.get("additionalProperties", True) is False:
                problems.append("%s carries %r, which the schema does not allow" % (where, name))
    return problems


def ts12_payment_problems(payload):
    """Why `payload` does not satisfy TS12's JSON Schema for urn:eudi:sca:payment:1, one sentence
    per problem; an empty list when it does. The schema is TS12's own (above), never one written
    here: a wallet validates a payment against it (TS12 3.2, step 4) and refuses what it refuses.
    TS12's prose rules that the schema does not encode (an execution_date not in the past, none
    beside a recurrence) are not checked."""
    return _schema_problems(payload, _TS12_PAYMENT_SCHEMA, "payload")


def transaction_data_entries(entries, credential_ids):
    """`transaction_data` for a request object (OpenID4VP 1.0 section 5.1), refused here, at
    construction, when a wallet would refuse it, rather than sent.

    `entries` is a non-empty list. A string is sent exactly as given, so a vector's `raw` reaches
    the wallet byte for byte and its published hashes apply. An object is encoded here, as compact
    UTF-8 JSON in unpadded base64url. Either way the string the request carries is the one the
    hashes are checked over. Each must decode to an object with a non-empty string `type` and
    `credential_ids` naming this request's credential queries, each once. A
    `transaction_data_hashes_alg` is a non-empty array (B.3.3.1) naming an algorithm this
    verifier computes, and the entries must share one, since one key binding JWT binds them with
    one. A TS12 type (urn:eudi:sca:...) carries a `payload` object (TS12 section 4.2), and a
    payment's must satisfy TS12's schema for it (ts12_payment_problems). Returns a tuple of
    TransactionDataEntry; raises ValueError naming the entry and the rule.
    """
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValueError("transaction_data must be a non-empty JSON array of entries")
    out = []
    for position, item in enumerate(entries):
        if isinstance(item, dict):
            raw = b64u_encode(json.dumps(item, separators=(",", ":"), ensure_ascii=False)
                              .encode("utf-8"))
        elif isinstance(item, str):
            raw = item
        else:
            raise ValueError("transaction_data entry %d is a JSON %s; an entry is a base64url "
                             "string or a JSON object" % (position, type(item).__name__))
        try:
            entry = TransactionDataEntry(raw)
        except ValueError as exc:
            raise ValueError("transaction_data entry %d: %s" % (position, exc)) from None
        if not isinstance(entry.document.get("transaction_data_hashes_alg", []), list):
            raise ValueError("transaction_data entry %d: transaction_data_hashes_alg is an array "
                             "(OpenID4VP 1.0 B.3.3.1), not a bare string" % position)
        if entry.hashes_alg is not None and not set(entry.hashes_alg) & set(TRANSACTION_DATA_HASH_ALGS):
            raise ValueError("transaction_data entry %d allows %s, none of which this verifier "
                             "computes (%s)" % (position, ", ".join(entry.hashes_alg),
                                                ", ".join(sorted(TRANSACTION_DATA_HASH_ALGS))))
        unknown = [i for i in entry.credential_ids if i not in credential_ids]
        if unknown or len(set(entry.credential_ids)) != len(entry.credential_ids):
            raise ValueError("transaction_data entry %d: credential_ids %s must name this "
                             "request's credential queries (%s), each once"
                             % (position, list(entry.credential_ids), ", ".join(credential_ids)))
        if entry.is_ts12 and not isinstance(entry.document.get("payload"), dict):
            raise ValueError("transaction_data entry %d is of the TS12 type %s and carries no "
                             "payload object (TS12 section 4.2)" % (position, entry.type))
        if entry.type == TS12_PAYMENT:
            problems = ts12_payment_problems(entry.document["payload"])
            if problems:
                raise ValueError("transaction_data entry %d is a TS12 payment whose payload does "
                                 "not satisfy TS12's schema: %s" % (position, "; ".join(problems)))
        out.append(entry)
    shared = set(TRANSACTION_DATA_HASH_ALGS)
    for entry in out:
        shared &= entry.allowed_algs()
    if not shared:
        raise ValueError("the transaction_data entries share no hash algorithm this verifier "
                         "computes, so no key binding JWT could hash them all")
    return tuple(out)


def claim_query(claim):
    """One claim the DCQL query asks for, as `(path, values)`.

    A claim is a name (`"given_name"`), a path of object keys (`["age_equal_or_over", "18"]`:
    the EUDI PID Rulebook nests its age statements, so asking for `age_equal_or_over` alone
    asks the wallet for every age statement at once), or a DCQL claim object
    `{"path": [...], "values": [...]}`, whose `values` the disclosed value must match.

    Array indices and the null wildcard are refused: an undisclosed array element is left out
    of the disclosed claims, so a position counted after disclosure is not the position the
    issuer signed, and a verifier that checked it would check the wrong element.
    """
    if isinstance(claim, str):
        path, values = [claim], None
    elif isinstance(claim, dict):
        unknown = sorted(set(claim) - {"path", "values"})
        if unknown:
            raise ValueError("a claim object has `path` and `values` only, not %s" % ", ".join(unknown))
        path, values = claim.get("path"), claim.get("values")
    elif isinstance(claim, (list, tuple)):
        path, values = list(claim), None
    else:
        raise ValueError("a claim is a name, a path or a DCQL claim object: %r" % (claim,))
    if not isinstance(path, list) or not path or not all(isinstance(k, str) and k for k in path):
        raise ValueError("a claim's path is one or more object keys (non-empty strings); array "
                         "indices and null are not supported: %r" % (claim,))
    # bool is an int in Python, which is what DCQL allows: strings, integers and booleans.
    if values is not None and (not isinstance(values, list) or not values
                               or not all(isinstance(v, (str, int)) for v in values)):
        raise ValueError("a claim's values are a non-empty list of strings, integers or "
                         "booleans: %r" % (claim,))
    return tuple(path), (tuple(values) if values is not None else None)


def disclosed_at(claims, path):
    """`(True, value)` when the disclosed claims hold `path`, key by key; else `(False, None)`."""
    node = claims
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return False, None
        node = node[key]
    return True, node


def value_matches(value, values):
    """DCQL `values`: the type and the value both match one of them, so `true` is not `1`."""
    return any(type(value) is type(v) and value == v for v in values)


def _shown(path):
    return repr(".".join(str(key) for key in path))


def _selected(path, requested):
    """Whether a disclosed claim at `path` is one the request selected (OpenID4VP 1.0 6.4).

    It is when it lies on the way to a requested path (the object a requested member is
    reached through) or inside one (a member of a requested object or array).
    """
    return any(path == r[:len(path)] or r == path[:len(r)] for r in requested)


def mdoc_claim_query(claim):
    """One element an `mso_mdoc` query asks for, as `(path, values)`: a claim as `claim_query`
    reads it, whose path is the namespace and then the element (OpenID4VP 1.0 section 7.2)."""
    path, values = claim_query(claim)
    if len(path) != 2:
        raise ValueError("an mso_mdoc claim's path is a namespace and an element, two strings "
                         "(OpenID4VP 1.0 section 7.2): %r" % (claim,))
    return path, values


def mdoc_query_refusal(claims, elements):
    """None when a verified mdoc's `elements` answer an `mso_mdoc` query's `claims`, else the
    refusal as `(code, reason)`.

    `claims` are `(path, values)` pairs as `mdoc_claim_query` gives them. `elements` is
    `{(namespace, element): value}` in CBOR's types, as `mdoc.judge_device_response` returns
    it. Every claim is required (the query names no `claim_sets`). A claim's `values` are held by
    type and value, so the integer 1 is not `true` and a date is not its text. An element the
    query did not ask for refuses the response (OpenID4VP 1.0 section 6.4), whatever it holds.
    """
    asked = {tuple(path): values for path, values in claims}
    missing = [path for path in asked if path not in elements]
    if missing:
        return "claims", ("the presentation does not disclose %s, which the request asked for"
                          % ", ".join(_shown(p) for p in missing))
    unaccepted = [path for path, values in asked.items()
                  if values is not None and not value_matches(elements[path], values)]
    if unaccepted:
        return "claims", ("the presentation discloses %s with a value the request does not accept"
                          % ", ".join(_shown(p) for p in unaccepted))
    extra = sorted((path for path in elements if path not in asked), key=repr)
    if extra:
        return "claims", ("the presentation discloses %s, which the request did not select"
                          % ", ".join(_shown(p) for p in extra[:5]))
    return None


class Session:
    """One outstanding presentation request, and the secrets that make it answerable once."""

    __slots__ = ("state", "nonce", "enc_key", "created", "answered", "transaction_data", "claims",
                 "vct_values")

    def __init__(self, enc_key, transaction_data=(), claims=None, vct_values=None):
        self.state = secrets.token_urlsafe(16)
        # 256 bits. OpenID4VP 1.0 section 5.2 requires "sufficient entropy" and the suite
        # warns below 128 bits, which is a floor rather than a target.
        self.nonce = secrets.token_urlsafe(32)
        self.enc_key = enc_key
        self.created = time.time()
        self.answered = False
        # This request's transaction_data entries (TransactionDataEntry), empty for none.
        self.transaction_data = tuple(transaction_data)
        # What THIS request asks for when it was made with a specification of its own
        # (Verifier.new_request): the claims as `claim_query` returns them and the credential
        # types. None, the default, means the verifier's own, read at the time it is used.
        self.claims = claims
        self.vct_values = vct_values


class DcApiSession:
    """One outstanding request made over the Digital Credentials API (`Verifier.dc_api_request`),
    and the secrets that make it answerable once. It is kept under its nonce: the DC API defines
    no state (OpenID4VP 1.0 A.2, "since the state parameter is not defined for the DC API, the
    Verifier cannot expect it to be included in the response")."""

    __slots__ = ("nonce", "kid", "enc_key", "origin", "created", "answered")

    def __init__(self, enc_key, origin):
        # 256 bits, as a redirect request's (Session).
        self.nonce = secrets.token_urlsafe(32)
        # The response key's `kid`, which the JWE header repeats (OpenID4VP 1.0 section 8.3). It
        # names the key in the request and the response; nothing is looked up by it.
        self.kid = "enc-" + secrets.token_urlsafe(16)
        self.enc_key = enc_key
        # The origin the request was made for, as `mdoc.dc_api_origin` writes it.
        self.origin = origin
        self.created = time.time()
        self.answered = False


def _encryption_jwk(enc_key, kid):
    """The public JWK of a request's response key, as its request object carries it."""
    numbers = enc_key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "use": "enc", "alg": "ECDH-ES", "kid": kid,
            "x": b64u_encode(numbers.x.to_bytes(32, "big")),
            "y": b64u_encode(numbers.y.to_bytes(32, "big"))}


def _says_how_the_vp_token_came(handler):
    """Every verdict handle_direct_post returns carries `vp_token_from_string`: True when that
    call read the vp_token out of a JSON string (`_read_vp_token`), whether the response was then
    refused or accepted. A response refused before its vp_token is read (one that decrypts under
    no open request's key, carries another request's state, or an `error`) carries False: the
    read never ran. Set at the one exit, so a refusal added after the read carries it too."""
    @functools.wraps(handler)
    def handle(self, form):
        read = self._vp_token_read
        read.from_string = False
        self._attributed.state = None
        result = handler(self, form)
        if isinstance(result[2], Verdict):
            result[2].vp_token_from_string = read.from_string
        return result
    return handle


def verifier_info_entries(entries, credential_ids=()):
    """`verifier_info` for the request object, checked against OpenID4VP 1.0 section 5.1.

    A non-empty array of attestations about the verifier: each an object with `format` (a
    string, such as "registration_cert" for the registration certificate a registrar issues)
    and `data` (a string or an object), and optionally `credential_ids`, the credential queries
    it applies to. The German EUDI Wallet ecosystem requires one for a PID request, and its
    verifier testing tool, ERICA, refuses a request without it (2026-10-04). ERICA and the German
    developer guide read a single object, `verifier_info.data`, where section 5.1 has an array,
    so a single object is carried as a single object: the operator supplies the shape its
    ecosystem reads. This package does not issue or check the attestation; it carries what the
    operator was given. Anything else is refused here, at construction, rather than sent, and
    so is a registration certificate labelled with its own media type (_registration_cert_labels).
    `check_etsi_119472_2` holds it to ETSI TS 119 472-2 when the verifier selects that profile.
    """
    _registration_cert_labels(entries)
    if isinstance(entries, dict):
        return verifier_info_entries([entries], credential_ids)[0]
    if not isinstance(entries, list) or not entries:
        raise ValueError("verifier_info must be a JSON object or a non-empty JSON array of them")
    out = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("each verifier_info entry must be a JSON object, not %r" % (entry,))
        unknown = set(entry) - {"format", "data", "credential_ids"}
        if unknown:
            raise ValueError("verifier_info entry has unknown member(s) %s"
                             % ", ".join(sorted(map(str, unknown))))
        if not isinstance(entry.get("format"), str) or not entry["format"]:
            raise ValueError("each verifier_info entry needs a non-empty string format")
        if not isinstance(entry.get("data"), (str, dict)) or entry["data"] in ("", {}):
            raise ValueError("each verifier_info entry needs data: a string or an object")
        ids = entry.get("credential_ids")
        if ids is not None and (not isinstance(ids, list) or not ids
                                or not all(isinstance(i, str) and i in credential_ids
                                           for i in ids)):
            raise ValueError("verifier_info credential_ids must be a non-empty array naming "
                             "this request's credential queries (%s)" % ", ".join(credential_ids))
        out.append(json.loads(json.dumps(entry)))
    return out


# ------------------------------------------------- verifier_info under ETSI TS 119 472-2

#: The verifier_info profile `Verifier(verifier_info_profile=...)` and `serve
#: --verifier-info-profile` select: ETSI TS 119 472-2 V1.2.1 (2026-03), whose HAIP-common request
#: object requires verifier_info (OIDFVP-HAIP-COMMON-REQ-RO-01 to -16). Opt-in: without a profile
#: verifier_info is held to OpenID4VP 1.0 section 5.1 alone (OPTIONAL, a non-empty array), and the
#: request object is the one it always was.
ETSI_119472_2 = "etsi-119472-2"
VERIFIER_INFO_PROFILES = (ETSI_119472_2,)

#: ETSI TS 119 475's media types for a registration certificate, the JWT's and the CWT's.
_REGISTRATION_CERT_TYPS = {"rc-wrp+jwt": "JWT", "rc-wrp+cwt": "CWT"}

#: RFC 3986 section 4.3, absolute-URI: a scheme, ":", then the hier-part and an optional query,
#: and no fragment. Each character is one RFC 3986 allows, "%" only begins a percent-encoded
#: octet, and something follows the ":".
_ABSOLUTE_URI = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9._~!$&'()*+,;=:@/?\[\]-]|%[0-9A-Fa-f]{2})+")

_MISSING = object()


class VerifierInfoError(ValueError):
    """verifier_info refused at construction, so no request carrying it is ever made. The
    message names the requirement it fails."""


class DcApiRequestsFull(RuntimeError):
    """`dc_api_request` at DC_API_MAX_OUTSTANDING outstanding requests: none is made. Not a
    ValueError, which `dc_api_request` raises for a configuration it cannot serve; this passes
    when a request is answered or expires (serve answers it 503)."""


def _client_metadata_of(enc_jwk, vp_formats):
    """`client_metadata` for a request whose response is encrypted to `enc_jwk`, for a verifier
    that asks for `vp_formats` (`Verifier._vp_formats`)."""
    # Exactly three keys. The suite warns on a fourth and fails on the older
    # authorization_encrypted_response_alg/_enc names, which an earlier draft used.
    return {
        "jwks": {"keys": [enc_jwk]},
        "vp_formats_supported": vp_formats,
        "encrypted_response_enc_values_supported": ["A128GCM", "A256GCM"],
    }


def dc_api_client_metadata_of(extra):
    """`Verifier(dc_api_client_metadata=...)` as every `dc_api_request` adds it to the
    `client_metadata` it writes: members a wallet asks a relying party to send, added and never
    put in place of one the verifier writes. None or `{}` adds nothing. Raises ValueError for what
    is not a JSON object with string names, for a member `_client_metadata_of` writes (named; the
    response key among them, so the `jwks` a request carries is always its own), for a value that
    does not serialize as JSON, and for more than DC_API_CLIENT_METADATA_MAX_BYTES written as
    compact JSON. Returns a copy: what the caller does with its own dict afterwards changes no
    request. `serve --dc-api-client-metadata` holds its file to this before anything is read."""
    if extra is None:
        return {}
    if not isinstance(extra, dict):
        raise ValueError("dc_api_client_metadata is a JSON object of members to add to the "
                         "client_metadata of each Digital Credentials API request, not a %s"
                         % type(extra).__name__)
    unnamed = [name for name in extra if not isinstance(name, str)]
    if unnamed:
        raise ValueError("dc_api_client_metadata names its members with strings, as a JSON object "
                         "does, not %r" % (unnamed[0],))
    written = sorted(set(extra) & set(_client_metadata_of({}, {})))
    if written:
        raise ValueError("dc_api_client_metadata sets %s, which this verifier writes itself: its "
                         "members are added to client_metadata, never put in place of one"
                         % ", ".join(repr(name) for name in written))
    try:
        text = json.dumps(extra, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("dc_api_client_metadata does not serialize as JSON: %s" % exc) from None
    except RecursionError:
        # json.dumps recurses once per level; an object nested past the interpreter's limit is
        # refused as one that does not serialize, never with the interpreter's own error.
        raise ValueError("dc_api_client_metadata does not serialize as JSON: it nests deeper than "
                         "this interpreter writes") from None
    size = len(text.encode("utf-8"))
    if size > DC_API_CLIENT_METADATA_MAX_BYTES:
        raise ValueError("dc_api_client_metadata is %d bytes as compact JSON; the most it may be is "
                         "%d bytes" % (size, DC_API_CLIENT_METADATA_MAX_BYTES))
    return json.loads(text)


def _etsi_refusal(numbers, reason):
    """A refusal naming the ETSI TS 119 472-2 V1.2.1 requirements it fails by their IDs."""
    return VerifierInfoError("verifier_info fails ETSI TS 119 472-2 V1.2.1 %s: %s" % (
        " and ".join("OIDFVP-HAIP-COMMON-REQ-RO-%02d" % n for n in numbers), reason))


def _etsi_reading_refusal(numbers, reason):
    """A refusal by this package's reading of the ETSI TS 119 472-2 V1.2.1 requirements it names,
    where their text states no such rule; the reason gives the grounds."""
    return VerifierInfoError("verifier_info fails this package's reading of ETSI TS 119 472-2 "
                             "V1.2.1 %s: %s" % (" and ".join("OIDFVP-HAIP-COMMON-REQ-RO-%02d" % n
                                                           for n in numbers), reason))


def _over_asking_refusal(reason):
    """A refusal by the over-asking check (_within_registration), saying what it read."""
    return VerifierInfoError(
        "verifier_info: the over-asking check refuses this request: %s. A wallet that enforces "
        "the registration certificate refuses a request asking for more than it registers. (The "
        "certificate's payload is read for this; its signature is NOT checked.)" % reason)


def _given(value):
    """How a refusal shows the value it was given: "absent", or the value as JSON, cut short."""
    if value is _MISSING:
        return "absent"
    text = json.dumps(value, ensure_ascii=False, default=repr)
    return text if len(text) <= 60 else text[:57] + "..."


def _nonempty_string(value):
    return isinstance(value, str) and bool(value)


def _media_type(value):
    """A media type as RFC 7515 section 4.1.9 compares one: case-insensitively, with
    "application/" understood where it is left out."""
    value = value.strip().lower()
    return value[len("application/"):] if value.startswith("application/") else value


def _compact_jws_parts(data):
    """The three parts of the JWS compact serialization `data` holds, read either way RO-16's
    "the base64url encoding of the serialized RP registration certificate" can be read: the
    compact serialization as it is (its parts are base64url already), or that serialization
    base64url-encoded once more, which must decode to ASCII. None when it is neither."""
    if not isinstance(data, str):
        return None
    parts = data.split(".")
    if len(parts) == 3:
        return parts
    try:
        parts = b64u_decode(data).decode("ascii").split(".")
    except ValueError:
        return None
    return parts if len(parts) == 3 else None


def _jws_typ(data):
    """The `typ` in the header of `data` read as a JWS compact serialization (_compact_jws_parts),
    or None when it is not one. Only the header is read; no signature is checked."""
    parts = _compact_jws_parts(data)
    if parts is None:
        return None
    try:
        header = _loads_depth_bounded(b64u_decode(parts[0]), "JWS header")
    except ValueError:
        return None
    typ = header.get("typ") if isinstance(header, dict) else None
    return _media_type(typ) if isinstance(typ, str) else None


def _registration_cert_labels(verifier_info):
    """The label check, profile or none: a registration certificate carried under its own media
    type, as a format or in a JWS header, instead of the format RO-15 gives it. The German EUDI
    Wallet's iOS issue #38, "WRPRC policy is configured but no WRPRC found in verifier_info", is
    this mistake. ETSI TS 119 472-2 RO-15 and the German developer guide both say
    "registration_cert", so refusing either label changes no correct request."""
    entries = verifier_info if isinstance(verifier_info, list) else [verifier_info]
    for position, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("format"), str):
            continue
        where = "entry %d" % position if isinstance(verifier_info, list) else "the entry"
        typ = _media_type(entry["format"])
        # RO-15: the registration certificate's verifier_info format is registration_cert, and
        # rc-wrp+jwt / rc-wrp+cwt are its JWT and CWT typ (ETSI TS 119 475), never that format.
        if typ in _REGISTRATION_CERT_TYPS:
            raise _etsi_refusal((15,), "%s has format %r: %s is the registration certificate's %s "
                                       "typ (ETSI TS 119 475); its verifier_info format is "
                                       "registration_cert (ETSI TS 119 472-2 RO-15)"
                                % (where, entry["format"], typ, _REGISTRATION_CERT_TYPS[typ]))
        # RO-15: a JWS typed rc-wrp+jwt IS a registration certificate, under whatever label.
        if entry["format"] != "registration_cert" and _jws_typ(entry.get("data")) == "rc-wrp+jwt":
            raise _etsi_refusal((15,), "%s has format %r and its data is a JWS typed rc-wrp+jwt, a "
                                       "registration certificate (ETSI TS 119 475); its "
                                       "verifier_info format is registration_cert (ETSI TS 119 "
                                       "472-2 RO-15)" % (where, entry["format"]))


def _names_a_registration_cert(label):
    """Whether a verifier_info format names a registration certificate: RO-15's own words in
    another case or spelling ("Registration-Cert", "registration_certificate"), or TS 119 475's
    names for one ("WRPRC", "rc-wrp")."""
    folded = re.sub(r"[^a-z0-9]", "", label.lower())
    return folded.startswith(("registrationcert", "wrprc", "rcwrp"))


def _absolute_uri(value):
    return isinstance(value, str) and _ABSOLUTE_URI.fullmatch(value) is not None


def _identifiers(value):
    """A non-empty array of ETSI TS 119 475 B.2.5 Class Identifier objects: each a `type` and an
    `identifier`, both [1..1] string, and neither empty."""
    return (isinstance(value, list) and bool(value)
            and all(isinstance(item, dict) and _nonempty_string(item.get("type"))
                    and _nonempty_string(item.get("identifier")) for item in value))


def _multilang_strings(value):
    """A non-empty array of ETSI TS 119 475 Class MultiLangString objects: each a `lang` and a
    `content`, both non-empty strings."""
    return (isinstance(value, list) and bool(value)
            and all(isinstance(item, dict) and _nonempty_string(item.get("lang"))
                    and _nonempty_string(item.get("content")) for item in value))


def _meta_within(asked, registered):
    """Whether a credential query's `meta` asks for nothing a registered credential's `meta`
    does not allow. Each member the certificate states, the query states too and keeps inside it:
    a list to a subset of the certificate's, any other value to the same value. A credential that
    states no meta restricts none, as one with no `claim` restricts no claim."""
    if registered is _MISSING:
        return True
    if not isinstance(asked, dict):
        return False
    for name, allowed in registered.items():
        if name not in asked:
            return False
        if isinstance(allowed, list):
            if not isinstance(asked[name], list) or any(v not in allowed for v in asked[name]):
                return False
        elif asked[name] != allowed:
            return False
    return True


def _within_registration(certificate, dcql_query):
    """The over-asking check: the request's DCQL query asks for no credential, and no claim
    path, that the registration certificate does not register. The German EUDI Wallet refuses
    such a request: iOS 0.3.9, "Presentation requests are refused when the relying party is
    asking more than what was registered in the registration certificate"; Android #40, "the
    registration cert credentials object has the same structure as the DCQL, so it has to be
    identical". This checks this verifier's own request. It judges no wallet's.

    The certificate's payload is read WITHOUT checking its signature: it is the operator's own
    certificate, read only to hold the operator's own request to it. What it registers is its
    `credentials`, each ETSI TS 119 475's Class Credential: a `format`, a `meta`, and "claim
    [0..*] Claim", each claim with a `path`. A credential query is registered by one credential
    of the same format whose meta allows the query's (_meta_within) and which registers each
    claim path the query asks for, exactly, as the Android wallet compares them; `values` are
    not compared. TS 119 475: "If claim is absent, the WRPRC does not declare any specific
    attributes intended to be requested by the WRP", so a credential without `claim` is held
    to its format and meta only. The certificate is read in either form RO-16 allows
    (_compact_jws_parts). One this cannot read registers nothing it can rely on, and is refused
    rather than passed.
    """
    parts = _compact_jws_parts(certificate)
    payload = None
    if parts is not None:
        try:
            payload = _loads_depth_bounded(b64u_decode(parts[1]),
                                           "registration certificate payload")
        except ValueError:
            payload = None
    if not isinstance(payload, dict):
        raise _over_asking_refusal("the registration certificate is not a JWT this check can "
                                   "read, a JWS compact serialization as it is or base64url-"
                                   "encoded once more, with a JSON object payload; so what it "
                                   "registers cannot be read")
    registered = payload.get("credentials", _MISSING)
    if not isinstance(registered, list) or not registered:
        raise _over_asking_refusal("the registration certificate's credentials are %s, so it "
                                   "registers no credential to ask for" % _given(registered))
    for position, credential in enumerate(registered):
        if not isinstance(credential, dict):
            raise _over_asking_refusal("the registration certificate's credentials[%d] is %s, "
                                       "not an object" % (position, _given(credential)))
        # The certificate's key is `claim` (TS 119 475, "claim [0..*] Claim"); the DCQL's is
        # `claims`. A certificate using `claims` is not read as registering no claim.
        if "claims" in credential:
            raise _over_asking_refusal("the registration certificate's credentials[%d] has "
                                       "`claims`, which is not ETSI's key: ETSI TS 119 475's "
                                       "Class Credential names it `claim`" % position)
        claim = credential.get("claim", _MISSING)
        if claim is not _MISSING and not (isinstance(claim, list) and all(
                isinstance(c, dict) and isinstance(c.get("path"), list) for c in claim)):
            raise _over_asking_refusal("the registration certificate's credentials[%d].claim is "
                                       "%s, not an array of claims each with a path"
                                       % (position, _given(claim)))
        if "meta" in credential and not isinstance(credential["meta"], dict):
            raise _over_asking_refusal("the registration certificate's credentials[%d].meta is "
                                       "%s, not an object" % (position, _given(credential["meta"])))
    for query in dcql_query["credentials"]:
        matching = [c for c in registered if c.get("format") == query.get("format")
                    and _meta_within(query.get("meta"), c.get("meta", _MISSING))]
        if not matching:
            raise _over_asking_refusal("credential query %r asks for format %s with meta %s, and "
                                       "none of the certificate's credentials registers that"
                                       % (query.get("id"), _given(query.get("format")),
                                          _given(query.get("meta"))))
        asked = [list(c["path"]) for c in query.get("claims", [])]

        def unregistered(credential):
            if "claim" not in credential:
                return []
            paths = [list(c["path"]) for c in credential["claim"]]
            return [path for path in asked if path not in paths]

        gaps = min((unregistered(c) for c in matching), key=len)
        if gaps:
            raise _over_asking_refusal("credential query %r asks for the claim path %s, which the "
                                       "certificate's credential of that type does not register"
                                       % (query.get("id"), ", ".join(_given(p) for p in gaps)))


def check_etsi_119472_2(verifier_info, dcql_query):
    """Hold verifier_info, before any request carries it, to ETSI TS 119 472-2 V1.2.1's
    requirements for the HAIP-common request object (OIDFVP-HAIP-COMMON-REQ-RO-01 to -16), and
    the request's `dcql_query` to the registration certificate it carries (_within_registration).
    Returns whether that over-asking check ran, which it does when verifier_info carries a
    registration certificate; raises VerifierInfoError naming the requirement it fails.

    Shape and labels only. The registration certificate's signature, its chain and the
    registrar's data are NOT validated, here or anywhere in this package: the certificate's
    payload is read, unverified, only to hold this verifier's own request to it. RO-16 has the
    certificate element's data be "the base64url encoding of the serialized RP registration
    certificate", which leaves open whether a JWT goes as its compact serialization (the EU
    reference verifier's README: "serialized using JWS Compact Serialization"; EUDIPLO sends the
    JWT string as is) or encoded once more. RO-16 is therefore checked as any non-empty string,
    and the over-asking check, which must read the certificate, reads either form.
    """
    _registration_cert_labels(verifier_info)
    # RO-01: "The RO JWT body shall contain the verifier_info parameter." An empty array carries
    # none of it, and OpenID4VP 1.0 section 5.1 has the parameter a non-empty array.
    if verifier_info is None or verifier_info == []:
        raise _etsi_refusal((1,), "the request carries no verifier_info" if verifier_info is None
                            else "verifier_info is an empty array")
    # RO-03 and RO-14 speak of "the element in the verifier_info array": under this profile it is
    # an array. A single object, as the German developer guide shows, is carried outside it.
    if not isinstance(verifier_info, list):
        raise _etsi_refusal((3, 14), "verifier_info is %s, not an array of elements" % (
            "a single object" if isinstance(verifier_info, dict) else _given(verifier_info)))
    # Each element is a JSON object, as RO-03 and RO-14's elements are, and OpenID4VP 1.0
    # section 5.1's: a string beside them is no element.
    for position, element in enumerate(verifier_info):
        if not isinstance(element, dict):
            raise _etsi_refusal((3, 14), "verifier_info element %d is %s, not an object"
                                % (position, _given(element)))
    elements = [e for e in verifier_info if isinstance(e, dict)]
    # RO-02 and RO-04: an element with format registrar_dataset carries the registrar's data.
    registrars = [e for e in elements if e.get("format") == "registrar_dataset"]
    if not registrars:
        raise _etsi_refusal((2, 4), "verifier_info has 0 elements with format registrar_dataset")
    # One, not two, is this package's reading: RO-03 to RO-05 speak of "the" registrar_dataset
    # element, and no requirement states a count.
    if len(registrars) > 1:
        raise _etsi_reading_refusal((2, 4), "verifier_info has %d elements with format "
                                            "registrar_dataset; this package carries one, as "
                                            "RO-03 to RO-05 speak of the registrar_dataset "
                                            "element, though no requirement states a count"
                                    % len(registrars))
    registrar = registrars[0]
    # RO-03: the registrar_dataset element carries no credential_ids.
    if "credential_ids" in registrar:
        raise _etsi_refusal((3,), "the registrar_dataset element carries credential_ids")
    data = registrar.get("data", _MISSING)
    # RO-05: its data is a JSON object, and a non-empty one.
    if not isinstance(data, dict) or not data:
        raise _etsi_refusal((5,), "the registrar_dataset element's data is %s, not a non-empty "
                                  "JSON object" % _given(data))
    # RO-06: identifier, Class Identifier objects (ETSI TS 119 475 B.2.5).
    if not _identifiers(data.get("identifier", _MISSING)):
        raise _etsi_refusal((6,), "data.identifier is %s, not a non-empty array of objects each "
                                  "with a non-empty string type and identifier"
                            % _given(data.get("identifier", _MISSING)))
    # RO-07: srvDescription, Class MultiLangString objects (ETSI TS 119 475).
    if not _multilang_strings(data.get("srvDescription", _MISSING)):
        raise _etsi_refusal((7,), "data.srvDescription is %s, not a non-empty array of "
                                  "MultiLangString objects (a non-empty string lang and content)"
                            % _given(data.get("srvDescription", _MISSING)))
    # RO-08: registryURI, an absolute URI.
    if not _absolute_uri(data.get("registryURI", _MISSING)):
        raise _etsi_refusal((8,), "data.registryURI is %s, not an absolute URI (RFC 3986 section "
                                  "4.3)" % _given(data.get("registryURI", _MISSING)))
    # RO-09: intendedUseIdentifier, a non-empty string.
    if not _nonempty_string(data.get("intendedUseIdentifier", _MISSING)):
        raise _etsi_refusal((9,), "data.intendedUseIdentifier is %s, not a non-empty string"
                            % _given(data.get("intendedUseIdentifier", _MISSING)))
    # RO-10: purpose, Class MultiLangString objects.
    if not _multilang_strings(data.get("purpose", _MISSING)):
        raise _etsi_refusal((10,), "data.purpose is %s, not a non-empty array of MultiLangString "
                                   "objects (a non-empty string lang and content)"
                            % _given(data.get("purpose", _MISSING)))
    # RO-11: policyURI, an absolute URI.
    if not _absolute_uri(data.get("policyURI", _MISSING)):
        raise _etsi_refusal((11,), "data.policyURI is %s, not an absolute URI (RFC 3986 section "
                                   "4.3)" % _given(data.get("policyURI", _MISSING)))
    # RO-12: data "May contain" credential; when it does, a non-empty array of objects.
    credential = data.get("credential", _MISSING)
    if credential is not _MISSING and not (isinstance(credential, list) and credential and all(
            isinstance(c, dict) for c in credential)):
        raise _etsi_refusal((12,), "data.credential is %s, not a non-empty array of objects"
                            % _given(credential))
    # RO-13 and RO-15: an element carrying the registration certificate has RO-15's format,
    # registration_cert; one whose format names a certificate otherwise is mislabelled. (One
    # labelled with the certificate's own typ was refused above, in every mode.)
    for position, element in enumerate(verifier_info):
        label = element.get("format") if isinstance(element, dict) else None
        if (isinstance(label, str) and label != "registration_cert"
                and _names_a_registration_cert(label)):
            raise _etsi_refusal((13, 15), "element %d has format %r, which names a registration "
                                          "certificate; its verifier_info format is "
                                          "registration_cert" % (position, label))
    certificates = [e for e in elements if e.get("format") == "registration_cert"]
    # At most one registration certificate, on three grounds: RO-13 provides for "a" registration
    # certificate; "two separately issued certificates cannot be combined" (Mibuw's
    # miEUDIverifier, Apache-2.0); and the German wallet's registration certificate policy.
    if len(certificates) > 1:
        raise _etsi_refusal((13,), "verifier_info has %d registration_cert elements; a request "
                                   "carries at most one registration certificate, since two "
                                   "separately issued certificates cannot be combined"
                            % len(certificates))
    for certificate in certificates:
        # RO-14: the registration certificate's element carries no credential_ids.
        if "credential_ids" in certificate:
            raise _etsi_refusal((14,), "the registration_cert element carries credential_ids")
        # RO-16: its data is the certificate, serialized and base64url-encoded: a string, and
        # not an empty one. Any non-empty string passes here (see above).
        cert_data = certificate.get("data", _MISSING)
        if not _nonempty_string(cert_data):
            raise _etsi_refusal((16,), "the registration_cert element's data is %s, not a "
                                       "non-empty string" % _given(cert_data))
        _within_registration(cert_data, dcql_query)
    return bool(certificates)


def request_object_encryption(wallet_metadata):
    """Where to encrypt the request object for a wallet that asked, or None.

    OpenID4VP 1.0 section 5.10: a wallet that requires the request object encrypted passes its
    public encryption keys as `jwks` in `wallet_metadata`, beside the algorithms it can open,
    `request_object_encryption_alg_values_supported` and `..._enc_values_supported`. The EUDI
    iOS wallet kit (0.54.5) always asks, ECDH-ES with A128GCM on P-256, and refuses a request
    object that is not encrypted (lab/interop/eudi-ios, 2026-10-04).

    Returns (public_key, enc, kid) when the wallet names ECDH-ES, an `enc` this package can
    produce (A128GCM or A256GCM, the wallet's order) and a P-256 key that is not marked for
    another use or algorithm. Otherwise None, and the signed object is served as it always
    was: to a wallet that asked for nothing, to one asking for what this cannot produce, and to
    metadata that does not parse, because the verifier MUST ignore what it does not recognise.
    The key is the wallet's to name; the object is public and signed, so encrypting it to
    whoever asks gives them nothing an unencrypted fetch would not.
    """
    if isinstance(wallet_metadata, (str, bytes, bytearray)):
        try:
            wallet_metadata = _loads_depth_bounded(wallet_metadata, "wallet_metadata")
        except ValueError:
            return None
    if not isinstance(wallet_metadata, dict):
        return None
    algs = wallet_metadata.get("request_object_encryption_alg_values_supported")
    encs = wallet_metadata.get("request_object_encryption_enc_values_supported")
    if not isinstance(algs, list) or ACCEPTED_ALG not in algs or not isinstance(encs, list):
        return None
    enc = next((e for e in encs if isinstance(e, str) and e in ACCEPTED_ENC), None)
    jwks = wallet_metadata.get("jwks")
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if enc is None or not isinstance(keys, list):
        return None
    for jwk in keys:
        if (not isinstance(jwk, dict) or jwk.get("use", "enc") != "enc"
                or jwk.get("alg", ACCEPTED_ALG) != ACCEPTED_ALG):
            continue
        try:
            public_key = _public_key_from_jwk(jwk)
        except JweError:
            continue
        kid = jwk.get("kid")
        return public_key, enc, kid if isinstance(kid, str) else None
    return None


def _form_values(form, name):
    """Every value a posted form gives `name`: `urllib.parse.parse_qs` makes a list, and a
    framework that keeps one value per name, a string. A blank value is no value, as parse_qs
    has it."""
    value = form.get(name)
    values = list(value) if isinstance(value, (list, tuple)) else [value]
    return [v for v in values if v is not None and v != ""]


def _printable(text, limit=ERROR_DESCRIPTION_MAX):
    """`text` as an operator's terminal and log may show it. The characters RFC 6749 allows an
    `error_description` (%x20-21 / %x23-5B / %x5D-7E) are kept, except `<`; anything else, a
    control byte, the ESC that starts a terminal escape sequence, a line break, a quote, a
    letter outside ASCII, becomes `?`, and so does `<`: `serve` prints each answer as
    `<- STATUS ...`, and text that could carry `<-` could read as another answer to a grep. It
    is cut to `limit` characters."""
    kept = "".join(ch if " " <= ch <= "~" and ch not in "\"\\<" else "?"
                   for ch in text[:limit + 1])
    return kept if len(kept) <= limit else kept[:limit - 3] + "..."


def operator_text(text):
    """`text` as it goes on a line `serve` prints for an operator: printable ASCII, and `?` for
    `<` and for every other character (`_printable` keeps less, and cuts)."""
    return "".join(ch if " " <= ch <= "~" and ch != "<" else "?" for ch in str(text))


#: The most characters of a refusal's reason that `serve` and the `verdict` command write: on a
#: line printed or logged, in the --result file and in a control read. A reason can quote what a
#: sender sent, a header value for one, so without a bound each refused post writes as much of
#: its own bytes as the verifier read, to streams that accumulate (2026-11-19).
WRITTEN_REASON_MAX = REASON_MAX


def cut_to(text, limit):
    """`text`, or at most `limit` characters of it and its full length when it is longer."""
    if len(text) <= limit:
        return text
    return "%s... (cut at %d of %d characters)" % (text[:limit], limit, len(text))


def written_reason(text, limit=WRITTEN_REASON_MAX):
    """A reason as it is written: quoted as `operator_text` quotes it, one character for one,
    then at most `limit` characters of it, and when it is cut, its full length. None, the
    `problem` of a response that was accepted, stays None. `serve`'s verbose log writes a
    request's path the same way."""
    if text is None:
        return None
    return cut_to(operator_text(text), limit)


#: The most characters of one line `serve` writes, to stderr or to stdout: room for a reason at
#: its own bound, its cut note and the name of its request (2026-11-19).
LINE_MAX = 2 * WRITTEN_REASON_MAX


def logged_line(text):
    """One line as `serve` writes it, whoever composed it (this code, or the standard library's
    server for a request line it refuses): quoted as `operator_text` quotes it, and at most
    LINE_MAX characters, with its full length when it is cut."""
    return cut_to(operator_text(text), LINE_MAX)


def _issued_by(cert, issuer):
    """Whether `issuer`'s key signed `cert` under `issuer`'s subject name, RSA and ECDSA alike."""
    try:
        cert.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def request_signer_chain(client_cert_pem, key):
    """The certificates the request object's `x5c` carries, read from `client_cert_pem`: the leaf,
    whose key is `key`, then any intermediates, each the issuer of the one before it (RFC 7515
    section 4.1.6: the certificate with the signing key MUST be the first, and each subsequent one
    is the one used to certify the previous one). A self-signed certificate after the leaf is a
    trust anchor, which HAIP 1.0 section 5 says MUST NOT be in `x5c`. A file that breaks any of
    these is refused here, when the verifier is made, rather than sent to a wallet that refuses it
    later or cut to its first certificate without a word."""
    certs = load_pem_x509_certificates(client_cert_pem)
    for i, cert in enumerate(certs[1:], 2):
        if _issued_by(cert, cert):
            raise ValueError("certificate %d of %d in the request signer's file is self-signed, a "
                             "trust anchor: the file holds the leaf and its intermediates, and the "
                             "trust anchor stays out of x5c (HAIP 1.0 section 5)" % (i, len(certs)))
    for i in range(1, len(certs)):
        if not _issued_by(certs[i - 1], certs[i]):
            raise ValueError("certificate %d of %d in the request signer's file did not issue "
                             "certificate %d: the leaf comes first, then each intermediate after "
                             "the certificate it issued (RFC 7515 section 4.1.6)"
                             % (i + 1, len(certs), i))
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(*spki) != certs[0].public_key().public_bytes(*spki):
        raise ValueError("the request signer's key is not the key of the first certificate in its "
                         "file, the leaf, which x5c puts first and whose hash is the client_id")
    return certs


class Verifier:
    """Builds requests and judges responses. Holds no socket: see `serve()` for that.

    Split this way so the decision path can be tested without a network, which is also how
    the refusals get regression tests that do not need the conformance suite running.
    """

    def __init__(self, *, client_cert_pem, client_key_pem, request_uri, response_uri,
                 issuer_jwks=None, issuer_trust_anchors=None, redirect_uri=None,
                 request_ttl_seconds=DEFAULT_REQUEST_TTL_SECONDS,
                 vct_values=None, claims=("given_name", "family_name"),
                 status_resolver=None, verifier_info=None, credential_query_id=None,
                 verifier_info_profile=None, redirect=True, accept_vp_token_as_json_string=False,
                 credential_format=SD_JWT_FORMAT, doctype_value=None, iaca_roots=None,
                 dc_api_client_metadata=None, require_status=False, mdoc_status_resolver=None):
        if not _HAVE_CRYPTO:
            raise RuntimeError("polaris-oid4vp requires the cryptography package")
        # The format the one credential query asks for. A name this verifier does not build is
        # refused: one misspelt would otherwise ask for the default and say nothing.
        if not isinstance(credential_format, str) or credential_format not in CREDENTIAL_FORMATS:
            raise ValueError("credential_format is one of %s, not %r"
                             % (", ".join(CREDENTIAL_FORMATS), credential_format))
        self.credential_format = credential_format
        as_mdoc = credential_format == MDOC_FORMAT
        # The id of the request's one DCQL credential query, "pid" unless named ("mdoc" for an
        # mso_mdoc query: "pid" names the EU PID). A
        # transaction_data entry names it in credential_ids, and the published TS12 vectors
        # name "pay" inside the very string that is hashed, so it cannot be rewritten to fit.
        default_id = self.MDOC_QUERY_ID if as_mdoc else self.DCQL_QUERY_ID
        self.query_id = default_id if credential_query_id is None else credential_query_id
        if not isinstance(self.query_id, str) or not _DCQL_ID.fullmatch(self.query_id):
            raise ValueError("a credential query id is a non-empty string of letters, digits, _ "
                             "and - (OpenID4VP 1.0 section 6.1), not %r" % (self.query_id,))
        self.key = serialization.load_pem_private_key(client_key_pem, password=None)
        chain = request_signer_chain(client_cert_pem, self.key)
        self.cert = chain[0]
        der = self.cert.public_bytes(serialization.Encoding.DER)
        # x509_hash: the client identifier IS the leaf's digest, so the wallet can tie the
        # request object's signing certificate to the identifier without a directory.
        self.client_id = "x509_hash:" + b64u_encode(_sha256(der))
        # The leaf, then the intermediates in the file's order: a wallet that trusts only a root
        # finds the path to it here, without fetching anything.
        self.x5c = [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode("ascii")
                    for c in chain]
        self.request_uri = request_uri
        self.response_uri = response_uri
        self.redirect_uri = redirect_uri or (response_uri.rsplit("/", 1)[0] + "/done")
        # Whether an accepted response is answered with a redirect_uri at all. OpenID4VP 1.0
        # section 8.2 makes it OPTIONAL. A cross-device flow whose screen learns the result by
        # polling has nobody to send there, so `redirect=False` answers `{}` and issues no
        # response_code that nobody would redeem.
        self.redirect = bool(redirect)
        # OpenID4VP 1.0 section 8.3 puts vp_token in a direct_post.jwt payload as a top-level JSON
        # member, both of its example payloads show the object, and 8.6 asks a verifier to reject
        # a vp_token whose format is not 8.1's. The swiyu Sandbox Wallet 1.19.0 sends the
        # object's JSON as a string instead. Off by default, and only True turns it on, so a
        # truthy or misspelt value reads nothing new, here or set later (`_read_vp_token`).
        self.accept_vp_token_as_json_string = accept_vp_token_as_json_string is True
        self.issuer_jwks = list(issuer_jwks or [])
        self.issuer_trust_anchors = list(issuer_trust_anchors or [])
        self.request_ttl_seconds = request_ttl_seconds
        # A string is iterable, and was taken one character at a time.
        if isinstance(claims, str):
            raise ValueError("claims is a list of claims, not a string")
        if isinstance(vct_values, str):
            raise ValueError("vct_values is a list of credential types, not a string")
        # None asks for the default type. It is None rather than the type itself so that a value
        # given with an mso_mdoc query, which names a docType and has no vct, is seen and refused.
        self.vct_values = list(DEFAULT_VCT_VALUES if vct_values is None else vct_values)
        # An mso_mdoc query names its docType (OpenID4VP 1.0 B.2.3) and asks for elements, each a
        # namespace and an element. Its trust is IACA roots, each bound to the docTypes it may
        # sign; with none, every mdoc is refused. Neither belongs to a dc+sd-jwt query, and given
        # with one they are refused rather than ignored.
        self.doctype_value, self.iaca_roots = None, []
        if as_mdoc:
            if not isinstance(doctype_value, str) or not doctype_value:
                raise ValueError("an mso_mdoc query names the docType it asks for: doctype_value is "
                                 "a non-empty string, not %r" % (doctype_value,))
            if iaca_roots is not None and not (isinstance(iaca_roots, (list, tuple)) and all(
                    isinstance(root, mdoc.IacaRoot) for root in iaca_roots)):
                raise ValueError("iaca_roots is a list of IacaRoot, each a certificate bound to the "
                                 "docTypes it may sign, not %s" % _given(iaca_roots))
            # An SD-JWT VC's issuer keys, trust anchors, status resolver and credential types are
            # not read for an mdoc, whose issuer is held to the IACA roots and whose type is its
            # docType. Given with mso_mdoc they are refused rather than ignored: an operator who
            # named one would take it for something this verifier holds a document to.
            # An mdoc's status is read by `mdoc_status_resolver`, which reads a CWT list under the
            # IACA root (`mdoc_status.make_mdoc_resolver`); `status_resolver` reads a JWT one.
            unread = [name for name, given in (("issuer_jwks", issuer_jwks),
                                               ("issuer_trust_anchors", issuer_trust_anchors),
                                               ("status_resolver", status_resolver),
                                               ("vct_values", vct_values))
                      if given is not None]
            if unread:
                raise ValueError("%s belong%s to credential_format %s; this verifier asks for %s "
                                 "and holds a document's issuer to iaca_roots"
                                 % (" and ".join(unread), "s" if len(unread) == 1 else "",
                                    SD_JWT_FORMAT, MDOC_FORMAT))
            if mdoc_status_resolver is not None and getattr(
                    mdoc_status_resolver, "reads_mdoc_status", False) is not True:
                raise ValueError("mdoc_status_resolver is not an mdoc status resolver: make one with "
                                 "mdoc_status.make_mdoc_resolver")
            self.doctype_value = doctype_value
            self.iaca_roots = list(iaca_roots or ())
            self.vct_values = []
            self.claims = [mdoc_claim_query(c) for c in claims]
            if not self.claims:
                raise ValueError("an mso_mdoc query asks for at least one element")
        else:
            if doctype_value is not None or iaca_roots is not None or mdoc_status_resolver is not None:
                raise ValueError("doctype_value, iaca_roots and mdoc_status_resolver belong to "
                                 "credential_format %s; this verifier asks for %s"
                                 % (MDOC_FORMAT, credential_format))
            self.claims = [claim_query(c) for c in claims]
            # OpenID4VP 1.0 section 6.1: a credential query's `claims` is "A non-empty array of
            # objects". A verifier built with no claim, no credential type for `meta.vct_values`,
            # or a type that is not a non-empty string would sign a DCQL query built from them. It
            # is refused here by the rule `new_request` holds one request to.
            if not self.claims:
                raise ValueError("a verifier asks for at least one claim")
            if not self.vct_values:
                raise ValueError("a verifier asks for at least one credential type")
            if not all(isinstance(v, str) and v for v in self.vct_values):
                raise ValueError("a verifier's credential types are non-empty strings")
        # Revocation. None means the verdict reports `not_evaluated`, which is what this
        # verifier can honestly say about a status list nobody read. Threaded from here
        # rather than left on `verify_presentation` alone because THIS is the surface an
        # operator uses: the class that answers the wallet. A parameter reachable only from
        # the function underneath it is a capability the product does not have.
        self.status_resolver = status_resolver
        self.mdoc_status_resolver = mdoc_status_resolver
        # The relying party's own rule, off by default (2026-11-21): when on, only a status the
        # resolver checked, VALID and fresh, lets a presentation through (`_status_refusal`).
        # Without a resolver no status is ever established, so a verifier that would refuse every
        # presentation is refused here instead.
        if require_status and (mdoc_status_resolver if credential_format == MDOC_FORMAT
                               else status_resolver) is None:
            raise ValueError("require_status needs %s: without one no status is established, and "
                             "every presentation would be refused"
                             % ("an mdoc_status_resolver" if credential_format == MDOC_FORMAT
                                else "a status_resolver"))
        self.require_status = bool(require_status)
        # A profile the verifier_info is held to before any request carries it. An unknown name
        # is refused: one misspelt would otherwise check nothing and say nothing.
        if verifier_info_profile is not None and verifier_info_profile not in VERIFIER_INFO_PROFILES:
            raise VerifierInfoError("verifier_info_profile %r is not a profile this verifier knows "
                                    "(%s)" % (verifier_info_profile, ", ".join(VERIFIER_INFO_PROFILES)))
        self.verifier_info_profile = verifier_info_profile
        # Whether the request was held to a registration certificate's credentials: under the
        # profile, when verifier_info carries one. Never claimed otherwise.
        self.over_asking_checked = False
        if verifier_info_profile == ETSI_119472_2:
            self.over_asking_checked = check_etsi_119472_2(verifier_info, self._dcql_query())
        self.verifier_info = (None if verifier_info is None
                              else verifier_info_entries(verifier_info, (self.query_id,)))
        self._sessions = {}
        self._by_request = {}
        # Outstanding requests made over the Digital Credentials API (`dc_api_request`), keyed by
        # their nonce: under the same lock, lifetime and once-only rule as `_sessions`, and in a
        # table of their own, so that no redirect path finds one and `dc_api_response` finds no
        # redirect request.
        self._dc_api = {}
        # Accepted responses waiting to be fetched with their response_code (`redeem`), keyed by
        # the code's SHA-256 so the lookup compares no secret: digest -> (when, state, verdict).
        self._results = {}
        self._lock = threading.Lock()
        # What a request with a specification of its own is held to when the profile is on: the
        # verifier_info as it was given, which is what `check_etsi_119472_2` reads.
        self._verifier_info_given = verifier_info
        # Per call of handle_direct_post: whether it read the vp_token out of a JSON string.
        self._vp_token_read = threading.local()
        # Per thread: the request the last `request_object` or `handle_direct_post` call on it was
        # about (`attributed_request`).
        self._attributed = threading.local()
        self._jti_memory = JtiMemory(retention_seconds=JTI_RETENTION_SECONDS)
        self.dc_api_client_metadata = dc_api_client_metadata_of(dc_api_client_metadata)

    # ------------------------------------------------------------------ the request

    def new_request(self, transaction_data=None, claims=None, vct_values=None):
        """Start one presentation request. Returns (session, the signed request object).

        `transaction_data`, opt-in per request, is the entries this request asks the wallet to
        authorize (OpenID4VP 1.0 section 8.4), as `transaction_data_entries` takes them; an entry
        a wallet would refuse raises ValueError here and no request is made. The request object
        carries them, and the presentation's key binding JWT must bind every one: with one
        credential query, every entry names it, so both readings of which entries a key binding
        JWT binds expect all of them. Without it the request is exactly what it always was.

        `claims` and `vct_values`, opt-in per request (2026-11-17), are what THIS request asks
        for in place of the verifier's own: each claim as `claim_query` takes it, the credential
        types as strings. They govern the whole life of the request, held on its session: its
        request object, the judging of its answer (the claims it must disclose and may not
        exceed, the credential type it must be) and, under the verifier_info profile, the
        over-asking check against the registration certificate, which refuses here with the
        refusal construction gives. Anything refused raises ValueError and no request is made.
        The verifier's own claims and types, and every request made without these, are untouched.
        """
        if transaction_data is not None and self.credential_format == MDOC_FORMAT:
            raise ValueError("transaction_data is not read for an %s presentation: what binds it "
                             "is an SD-JWT VC's key binding JWT" % MDOC_FORMAT)
        # A request's own claims and types are a dc+sd-jwt query's paths and vct values. An
        # mso_mdoc query asks for the docType and elements the verifier was built with, and its
        # request object is built from those alone (`_dcql_query`): one given here is refused,
        # never parsed as SD-JWT paths and then judged against while the wallet was asked for
        # something else.
        if (claims is not None or vct_values is not None) and self.credential_format == MDOC_FORMAT:
            raise ValueError("claims and vct_values per request are read for a %s query; an %s "
                             "verifier asks for the docType and elements it was built with"
                             % (SD_JWT_FORMAT, MDOC_FORMAT))
        entries = (() if transaction_data is None
                   else transaction_data_entries(transaction_data, (self.query_id,)))
        # A string is iterable, and was taken one character at a time, as the constructor's was.
        if isinstance(claims, str):
            raise ValueError("claims is a list of claims, not a string")
        if isinstance(vct_values, str):
            raise ValueError("vct_values is a list of credential types, not a string")
        asked_claims = asked_types = None
        if claims is not None:
            asked_claims = [claim_query(c) for c in claims]
            if not asked_claims:
                raise ValueError("a request asks for at least one claim")
        if vct_values is not None:
            asked_types = list(vct_values)
            if not asked_types or not all(isinstance(v, str) and v for v in asked_types):
                raise ValueError("a request's credential types are one or more non-empty strings")
        if (asked_claims is not None or asked_types is not None) \
                and self.verifier_info_profile == ETSI_119472_2:
            check_etsi_119472_2(self._verifier_info_given, self._dcql_query(asked_claims, asked_types))
        enc_key = ec.generate_private_key(ec.SECP256R1())
        session = Session(enc_key, entries, asked_claims, asked_types)
        jar = self._request_object(session)
        with self._lock:
            self._expire_locked()
            self._sessions[session.state] = session
            self._by_request[session.state] = jar
        return session, jar

    def close_request(self, state):
        """End the outstanding request `state`: it is served no more, and a response to it is
        refused as one to no outstanding request is. Returns whether it was outstanding. Only a
        caller that owns the request's lifetime calls this (`serve --once --rearm` does, for a
        request any answer has ended); nothing in the verifier does."""
        with self._lock:
            self._expire_locked()
            outstanding = self._sessions.pop(state, None) is not None
            self._by_request.pop(state, None)
        return outstanding

    def outstanding(self):
        """How many requests are outstanding now: made, not answered, not expired."""
        with self._lock:
            self._expire_locked()
            return len(self._sessions)

    def is_outstanding(self, state):
        """Whether the request `state` is outstanding now."""
        with self._lock:
            self._expire_locked()
            return state in self._sessions

    def attributed_request(self):
        """The `state` of the request the last `request_object`, `handle_direct_post` or
        `dc_api_response` call on THIS thread was about, or None. A response is about a request
        when it decrypted under that request's key and carried its state (an error response in
        the clear, when its state names one outstanding); a fetch, when the state it asked for is
        outstanding. A response that decrypted under no outstanding request's key, which is also
        what an answer to a request that has closed looks like, is about none, and so is every
        `dc_api_response` call: the requests it answers have no state. Read by a caller that
        holds hooks run on the thread that answered, to tell an answer about the request it
        follows from one about another."""
        return getattr(self._attributed, "state", None)

    def request_object(self, state, wallet_nonce=None, wallet_metadata=None):
        """The JAR for an outstanding request, served as many times as it is asked for.

        The plan has a module that fetches the `request_uri` TWICE. Making a request object
        single-use would look like prudence and would fail it, and would fail nothing real:
        the object is signed, public, and carries its own expiry.

        `wallet_nonce` is the other half of `request_uri_method=post`. OpenID4VP 1.0 section
        5.10: when a wallet POSTs one, the verifier MUST return a request object carrying it
        as a top-level claim. It is the wallet's replay protection against a request object
        minted before the wallet existed, and the mirror of the `nonce` we send it, so a
        verifier that serves a cached object to a POST has taken that protection away. A
        `wallet_nonce` that `wallet_nonce_acceptable` refuses gets None: nothing is signed for it.

        `wallet_metadata`, posted beside it, may ask for the object encrypted to the wallet's
        key (`request_object_encryption`). Then the same signed object comes back encrypted:
        a signed-then-encrypted nested JWT, as RFC 9101 section 6.1 has it.
        """
        # An outstanding request only: a session past its lifetime is gone, and neither its cached
        # object nor a fresh one minted for a wallet nonce is served. Until 2026-10-01 this path
        # never expired anything, so an hour-old request was re-signed with a new `exp`.
        with self._lock:
            self._expire_locked()
            session = self._sessions.get(state)
            cached = self._by_request.get(state)
        self._attributed.state = state if session is not None else None
        if wallet_nonce is None:
            jar = cached
        elif session is None or not wallet_nonce_acceptable(wallet_nonce):
            return None
        else:
            jar = self._request_object(session, wallet_nonce=wallet_nonce)
        target = None if jar is None else request_object_encryption(wallet_metadata)
        if target is None:
            return jar
        public_key, enc, kid = target
        header = {"cty": "JWT"}
        if kid is not None:
            header["kid"] = kid
        return encrypt_compact(jar.encode("ascii"), public_key, enc, extra_header=header)

    @staticmethod
    def _response_jwk(session):
        """The key a request asks its response to be encrypted to, as its request object carries
        it. An mdoc's SessionTranscript hashes this key's RFC 7638 thumbprint."""
        return _encryption_jwk(session.enc_key, "enc-" + session.state)

    def _vp_formats(self):
        """`client_metadata.vp_formats_supported` for the one format this verifier asks for. For
        an mdoc (OpenID4VP 1.0 B.2.2): the COSE algorithms `cose.py` reads, for the issuer's
        signature and the device's; no MAC algorithm, since a device MAC is refused."""
        if self.credential_format == MDOC_FORMAT:
            return {MDOC_FORMAT: {"issuerauth_alg_values": list(cose.ALG_VALUES),
                                  "deviceauth_alg_values": list(cose.ALG_VALUES)}}
        return {"dc+sd-jwt": {"sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"]}}

    def _request_object(self, session, wallet_nonce=None):
        enc_jwk = self._response_jwk(session)
        now = int(time.time())
        claims = {
            "iss": self.client_id,
            "aud": WALLET_AUDIENCE,
            "client_id": self.client_id,
            "response_type": "vp_token",
            "response_mode": RESPONSE_MODE,
            "response_uri": self.response_uri,
            "nonce": session.nonce,
            "state": session.state,
            "iat": now,
            "exp": now + self.request_ttl_seconds,
            "client_metadata": self._client_metadata(enc_jwk),
            "dcql_query": self._dcql_query(session.claims, session.vct_values),
        }
        if session.transaction_data:
            # The strings exactly as they will be hashed: never re-encoded after this point.
            claims["transaction_data"] = [entry.raw for entry in session.transaction_data]
        if wallet_nonce is not None:
            claims["wallet_nonce"] = wallet_nonce
        if self.verifier_info:
            claims["verifier_info"] = self.verifier_info
        return self._signed(claims)

    def _client_metadata(self, enc_jwk):
        """`client_metadata` for a request whose response is encrypted to `enc_jwk`."""
        return _client_metadata_of(enc_jwk, self._vp_formats())

    def _signed(self, claims):
        """`claims` as a signed request object: a JWS under this verifier's key, carrying its
        leaf certificate and any intermediates in `x5c`."""
        header = {"alg": "ES256", "typ": "oauth-authz-req+jwt", "x5c": self.x5c}
        return _sign_es256(self.key, header, claims)

    def _dcql_query(self, claims=None, vct_values=None):
        """The DCQL query every request object carries, one credential query. Built in one place
        so the over-asking check holds the registration certificate to the query that is sent.
        `claims` and `vct_values` are a request's own (`new_request`); None is the verifier's.

        An mso_mdoc query (OpenID4VP 1.0 B.2.3, B.2.4) names its docType in `meta` and marks every
        element `intent_to_retain` false. It is always the verifier's own: `new_request` takes no
        claims or types for one."""
        if self.credential_format == MDOC_FORMAT:
            return {"credentials": [{
                "id": self.query_id,
                "format": MDOC_FORMAT,
                "meta": {"doctype_value": self.doctype_value},
                "claims": [dict({"path": list(path)}, **({"values": list(values)} if values else {}),
                                intent_to_retain=False)
                           for path, values in self.claims],
            }]}
        claims = self.claims if claims is None else claims
        return {"credentials": [{
            "id": self.query_id,
            "format": "dc+sd-jwt",
            "meta": {"vct_values": self.vct_values if vct_values is None else vct_values},
            "claims": [dict({"path": list(path)}, **({"values": list(values)} if values else {}))
                       for path, values in claims],
        }]}

    def authorization_request_params(self, session):
        """What goes in the query string the wallet is launched with.

        `request_uri_method=post` is advertised because it is strictly better for the wallet:
        it lets the wallet contribute a nonce to the request object. It is also the parameter
        a conformance module looks for before it will run at all, and a module that SKIPS is
        not a module that passed, which is a distinction worth one line of query string.
        """
        return {"client_id": self.client_id,
                "request_uri": "%s?state=%s" % (self.request_uri, session.state),
                "request_uri_method": "post"}

    # ----------------------------------------------------------------- the response

    def _read_vp_token(self, member):
        """The payload's vp_token member, as the object the rules below judge.

        A member sent as a JSON string is read only while the verifier's
        accept_vp_token_as_json_string is True (built so, or set so; not merely truthy): once,
        under the depth bound, size limit and finite rule the payload around it was read under.
        What it holds is then held to every rule the object form is, so a string inside a
        string, a list or a number is refused like any other; a string that is not JSON gives
        None, which is refused too. Any other member is returned as it came.
        """
        if isinstance(member, str) and self.accept_vp_token_as_json_string is True:
            self._vp_token_read.from_string = True
            try:
                return _loads_depth_bounded(member, "vp_token", limit=MAX_RESPONSE_BYTES,
                                            finite=True)
            except ValueError:
                return None
        return member

    @_says_how_the_vp_token_came
    def handle_direct_post(self, form):
        """Judge one `direct_post.jwt` response. Returns (http_status, body_dict, verdict).

        200 with only a `redirect_uri` when the presentation is authentic, 400 with an OAuth
        error otherwise. Nothing returns 500: every way this can go wrong is the response
        being unacceptable, and a 5xx would tell the wallet to retry something that will
        never work.

        One exception to the 400: a wallet's Authorization Error Response (OpenID4VP 1.0
        section 8.5) naming an outstanding request is processed, and section 8.2 answers a
        processed one "with an HTTP status code of 200 with Content-Type of application/json and
        a JSON object in the response body". The object is `{}`: no `redirect_uri`, because the
        page it leads to says the presentation is complete. The verdict is never authentic and
        carries no claims; its code is `wallet_error`, and `verdict.wallet_error` holds what the
        response said. So a 200 is not an acceptance. `verdict.authentic` is. Neither form of
        it, encrypted or in the clear, closes the request: anyone who saw the request could
        have sent either.

        Only a presentation this verifier accepts closes the request: authentic
        (`verify_presentation` found it signed by a trusted issuer and bound to this request's
        nonce by the holder's key), disclosing the claims the request asked for and none it did
        not select, and not revoked by its issuer's status list. Any other response is refused
        and leaves the request open until it expires.
        """
        # An error response sent in the clear: `error` and `state` as form parameters, where a
        # wallet that can encrypt sends `response` (section 8.3.1).
        if _form_values(form, "error"):
            return self._error_in_the_clear(form)
        token = (form.get("response") or [""])[0] if isinstance(form.get("response"), list) \
            else form.get("response") or ""
        if not token:
            return self._error("invalid_request", "no 'response' parameter was posted")

        session, body = None, None
        # The response is encrypted to a PER-REQUEST key, so finding the session means
        # finding the key that opens it. Trying each outstanding one is deliberate: the
        # `state` that would let us look it up directly is INSIDE the ciphertext, and
        # trusting an unauthenticated state parameter to pick a decryption key is how a
        # verifier gets steered onto the wrong session. Its length is checked once, first, so a
        # token too long to be a response is refused before anything is decoded. It is then read
        # once, and only what depends on the key (the key agreement and the tag) is tried per
        # open request.
        try:
            check_compact_length(token)
        except JweError as exc:
            return self._error("invalid_request", str(exc))
        with self._lock:
            self._expire_locked()
            candidates = list(self._sessions.values())
        compact = None
        if candidates:
            try:
                compact = _read_compact(token)
            except JweError:
                candidates = []
        for candidate in candidates:
            try:
                body = _open_response(compact, candidate.enc_key)
            except JweError:
                continue
            session = candidate
            break
        if session is None:
            return self._error("invalid_request",
                               "the response did not decrypt under any outstanding "
                               "request's key: it was encrypted to somebody else, altered, "
                               "or it answers a request that has expired")

        if body.get("state") != session.state:
            return self._error("invalid_request",
                               "the response's state does not match the request its "
                               "encryption key belongs to")
        self._attributed.state = session.state

        # An error response encrypted to this request's key is answered as the same response in
        # the clear is: 200, recorded, and the request left open, before anything below can
        # close it. The key is in the request object, which anyone who saw the request can
        # fetch, so encryption says nothing about who sent it. Beside a vp_token it is neither
        # an error nor a presentation, and it is refused, the request again left open: nothing
        # that carries an error is accepted. JSON null is no value, as a blank one is in a form.
        if body.get("error") is not None:
            if body.get("vp_token") is not None:
                return self._error("invalid_request", "the response carries both an error and "
                                                      "a vp_token")
            # The sweep above ran before the decryption, and the request's lifetime may have
            # ended since. So the age is tested again here, as the closes test it, under the lock.
            with self._lock:
                if session.created < time.time() - self.request_ttl_seconds:
                    return self._error("invalid_request", "this request's lifetime ended while "
                                                          "this response was decrypted")
            return self._wallet_error(session, body["error"], body.get("error_description"),
                                      encrypted=True)

        # The request is NOT closed here. Everything up to this point, a state and a body encrypted
        # to the request's key, anyone who saw the request can produce: the key and the state are
        # in the request object, which is served to whoever asks. Until 2026-10-15 the request was
        # closed at this line, before the presentation was judged, so an onlooker's `{"state": s}`
        # or garbage vp_token was refused AND used up the request, and the holder's genuine
        # presentation, arriving second, was refused as a replay. It closes below, once
        # verify_presentation has found the presentation authentic: only the holder of the
        # credential and its key can get that far, so only the holder can close it.
        presentation = self._single_presentation(self._read_vp_token(body.get("vp_token")))
        if self.credential_format == MDOC_FORMAT:
            verdict = self._judge_mdoc(session, presentation)
            if not verdict.authentic:
                return self._refused(verdict)
            return self._close_and_answer(session, verdict)
        if presentation is None:
            return self._error("invalid_request",
                               "the vp_token is not one presentation for the one credential "
                               "the DCQL query asked for")

        # Only for a request that carried transaction_data; None leaves every claim it would
        # read unread, as before.
        binding = None
        if session.transaction_data:
            binding = TransactionDataBinding(session.transaction_data, self.query_id,
                                             scope=PER_CREDENTIAL, response_mode=RESPONSE_MODE,
                                             jti_fresh=self._jti_memory)
        verdict = verify_presentation(presentation,
                                      expected_nonce=session.nonce,
                                      expected_audience=self.client_id,
                                      issuer_jwks=self.issuer_jwks,
                                      trust_anchors=self.issuer_trust_anchors,
                                      # The type the DCQL query above actually asked for.
                                      # It was built into `meta.vct_values` and then never
                                      # passed here, so this verifier asked for one kind of
                                      # credential and accepted any kind the same issuer
                                      # signed. Measured 2026-09-17: a loyalty card's
                                      # `given_name` came back as though it were a PID's.
                                      expected_vct=(self.vct_values if session.vct_values is None
                                                    else session.vct_values),
                                      status_resolver=self.status_resolver,
                                      transaction_data=binding)
        if not verdict.authentic:
            # The reason goes to the operator through the returned verdict, and the wallet
            # gets the same constant refusal every other cause gets. The request stays open.
            return self._error(verdict.code, verdict.reason)

        # The claims the DCQL query above asked for. Every one is required (it names no
        # `claim_sets`), and a presentation that discloses fewer does not answer the request;
        # until 2026-10-01 a wallet that withheld one got the same 200 as one that did not.
        # A path is followed key by key through what was disclosed, so `age_equal_or_over.18`
        # is answered by that one statement and not by the object around it.
        disclosed = verdict.claims if isinstance(verdict.claims, dict) else {}
        missing, unaccepted = [], []
        asked = self.claims if session.claims is None else session.claims
        for path, values in asked:
            found, value = disclosed_at(disclosed, path)
            if not found:
                missing.append(path)
            elif values is not None and not value_matches(value, values):
                unaccepted.append(path)
        if missing:
            return self._error("claims", "the presentation does not disclose %s, which the "
                                         "request asked for" % ", ".join(_shown(p) for p in missing))
        # The query's `values`: a wallet SHOULD return the claim only when it matches, so one
        # that returns another value has not answered, and `age_equal_or_over.18: false` must
        # not pass where `true` was asked for.
        if unaccepted:
            return self._error("claims", "the presentation discloses %s with a value the request "
                                         "does not accept" % ", ".join(_shown(p) for p in unaccepted))
        # OpenID4VP 1.0 section 6.4: a wallet MUST NOT send selectively disclosable claims the
        # request did not select. ERICA, the German EUDI Wallet programme's verifier testing
        # tool, sends one as a negative case (OVER_DISCLOSURE); until 2026-10-04 it got 200 and
        # the operator received claims nobody asked for. What the issuer signed in clear text is
        # not a disclosure and is not judged here.
        requested = [path for path, _ in asked]
        extra = sorted((p for p in verdict.disclosed if not _selected(p, requested)), key=repr)
        if extra:
            return self._error("claims", "the presentation discloses %s, which the request did "
                                         "not select" % ", ".join(_shown(p) for p in extra[:5]))

        # The status: a checked one that is not VALID is refused, and with require_status so is
        # every state but a checked, VALID, fresh one (`_status_refusal`).
        refusal = _status_refusal(verdict.revocation, self.require_status)
        if refusal is not None:
            # The refusal keeps the resolver's answer, so the operator sees why.
            return 400, dict(self.REFUSAL_BODY), refusal
        return self._close_and_answer(session, verdict)

    def _judge_mdoc(self, session, presentation):
        """The verdict on an answer to `session`'s `mso_mdoc` request. `presentation` is the one
        `vp_token` value, a base64url DeviceResponse (OpenID4VP 1.0 B.2.5), or None when the
        `vp_token` held no single one.

        The SessionTranscript is this verifier's (B.2.6.1): the client_id the request carried,
        prefix and all, the session's nonce, the thumbprint of the session's response key and
        the response_uri. Nothing in it is read from the response, and the document is judged at
        this verifier's clock. An authentic document is then held to the query
        (`mdoc_query_refusal`); the docType the query named is `mdoc.py`'s to hold, and so is
        the size limit: the response around the value is bounded before it is decrypted.
        """
        return self._judge_device_response(presentation, lambda: mdoc.redirect_session_transcript(
            client_id=self.client_id, nonce=session.nonce, response_uri=self.response_uri,
            jwk_thumbprint=mdoc.jwk_thumbprint(self._response_jwk(session))))

    def _judge_device_response(self, presentation, make_transcript):
        """The verdict on one `vp_token` value, a base64url DeviceResponse, or None, against the
        encoded SessionTranscript that `make_transcript()` builds for the caller's own request:
        judged at this verifier's clock and, when authentic, held to the query
        (`mdoc_query_refusal`). The transcript is built only once the value has decoded, where
        `_judge_mdoc` built it before the Digital Credentials API path shared this code, so a
        value that is not one base64url DeviceResponse is refused as malformed before the
        transcript is built."""
        if presentation is None:
            return Verdict(False, "malformed", "the vp_token is not one DeviceResponse for the one "
                                               "credential the DCQL query asked for")
        try:
            device_response = b64u_decode(presentation)
        except ValueError:
            return Verdict(False, "malformed", "the vp_token value is not a base64url "
                                               "DeviceResponse (OpenID4VP 1.0 B.2.5)")
        transcript = make_transcript()
        verdict, elements = mdoc.judge_device_response(
            device_response, session_transcript=transcript, iaca_roots=self.iaca_roots,
            doctype=self.doctype_value, status_resolver=self.mdoc_status_resolver)
        if not verdict.authentic:
            return verdict
        refusal = mdoc_query_refusal(self.claims, elements)
        if refusal is not None:
            return Verdict(False, *refusal)
        # The status last: a checked one that is not VALID is refused, a reference the MSO names
        # passes only on a checked, VALID, fresh status, and with require_status so must every
        # document's (`_mdoc_status_refusal`).
        refusal = _mdoc_status_refusal(verdict.revocation, self.require_status)
        return verdict if refusal is None else refusal

    def _refused(self, verdict):
        """Refuse a judged mdoc: a status refusal keeps the verdict, whose `revocation` holds the
        resolver's answer for the operator, and any other is `_error`'s. The wire gets the one
        constant body either way."""
        if verdict.code in _STATUS_REFUSALS:
            return 400, dict(self.REFUSAL_BODY), verdict
        return self._error(verdict.code, verdict.reason)

    def _close_and_answer(self, session, verdict):
        """Close `session`'s request on the presentation it accepted, and answer the wallet."""
        # Accepted: the request closes here, after the last refusal, so a response refused for
        # its claims, its over-disclosure or its status leaves it open for the holder's own
        # (until 2026-10-30 it closed before those three, and another holder's authentic
        # credential used the request up). Under the lock, so that of two accepted responses to
        # one request (a replay racing the original) exactly one closes it and the other is
        # refused; a request that expired while this one was being judged is not answered either.
        # The age first, as in `_close_dc_api`.
        with self._lock:
            if session.created < time.time() - self.request_ttl_seconds:
                return self._error("invalid_request", "this request's lifetime ended while this "
                                                      "response was judged")
            if session.answered or self._sessions.get(session.state) is not session:
                return self._error("invalid_request",
                                   "this request has already been answered; a second "
                                   "presentation for the same nonce is a replay")
            session.answered = True
            self._sessions.pop(session.state, None)
            self._by_request.pop(session.state, None)

        # OpenID4VP 1.0 section 8.2: the redirect carries a fresh value only its receiver holds,
        # and this request's result is fetched with it, once (`redeem`). Until 2026-10-14 every
        # accepted response was sent to the same fixed URI, so in a same-device flow nothing
        # told the browser the wallet came back to from any other browser waiting on a result;
        # a request relayed to another person's wallet could complete the relayer's session
        # (section 14.2). `verdict.response_code` hands the code to the operator as well.
        if not self.redirect:
            return 200, {}, verdict
        code = secrets.token_urlsafe(RESPONSE_CODE_BYTES)
        verdict.response_code = code
        with self._lock:
            self._results[_sha256(code.encode("ascii"))] = (time.time(), session.state, verdict)
        # HAIP 5.1: 200, application/json, and ONLY a redirect_uri. The suite checks that
        # last part, so anything helpful added here fails the test.
        return 200, {"redirect_uri": _with_response_code(self.redirect_uri, code)}, verdict

    def redeem(self, response_code, state=None):
        """The verdict an accepted response left, given the `response_code` its redirect carried
        (OpenID4VP 1.0 section 8.2; section 13.3 has the reference design). Once: the second
        time, the same code gets None. None, too, for a code this verifier never issued, one
        older than the request lifetime, and, when `state` is given, one issued to another
        request: pass the state your own session holds. `serve`, which holds no session, passes
        none. A refusal, a wallet's error response and `redirect=False` issue no code.

        In a same-device flow, show a result only to the browser that presents its code. A
        cross-device flow cannot use it: the wallet's redirect lands on the wallet's device, not
        on the screen that showed the request, and section 14.2 calls that flow susceptible to
        a relayed request; its result reaches the operator through the returned verdict.
        """
        # A code this verifier issued is base64url, so ASCII. Until 2026-10-30 a lone surrogate
        # ("\ud800") raised UnicodeEncodeError here, where every other string got None.
        if not isinstance(response_code, str) or not response_code or not response_code.isascii():
            return None
        if state is not None and not isinstance(state, str):
            return None
        key = _sha256(response_code.encode("ascii"))
        with self._lock:
            self._expire_locked()
            entry = self._results.get(key)
            if entry is None:
                return None
            _, issued_to, verdict = entry
            if state is not None and issued_to != state:
                return None
            del self._results[key]
        return verdict

    #: The `id` of the one credential query in the request's DCQL, unless the verifier is given
    #: another (`credential_query_id`). OpenID4VP 1.0 section 8.1 keys `vp_token` by that id.
    #: Until 2026-09-27 the key was never compared: one presentation under any name was taken as
    #: the answer (found by mutating a genuine Credo response, lab/interop/credo/adversarial/).
    DCQL_QUERY_ID = "pid"

    #: The same for an `mso_mdoc` query.
    MDOC_QUERY_ID = "mdoc"

    def _single_presentation(self, vp_token):
        if not isinstance(vp_token, dict) or list(vp_token) != [self.query_id]:
            return None
        value = vp_token[self.query_id]
        if isinstance(value, list):
            if len(value) != 1:
                return None
            value = value[0]
        return value if isinstance(value, str) and value else None

    def _error_in_the_clear(self, form):
        """An Authorization Error Response posted without encryption, as OpenID4VP 1.0 section
        8.3.1 allows a wallet that cannot encrypt: `error`, `state` and an optional
        `error_description` as form parameters.

        It is processed only when its `state` names an outstanding request (section 14.3.2:
        "checking that the value of the received state parameter corresponds to a recent
        Authorization Request"), and processing it changes nothing: the request stays open for
        the wallet's own response. The `state` is in the request_uri a wallet is launched with,
        the QR code a person scans, so anyone who saw the request could send this. If it closed
        the request, an onlooker could cancel a presentation they could not make, or get in
        before the wallet does, and the record would say the holder declined. An error response
        encrypted to the request's key is answered the same way, for the same reason: the key
        is in the request object, which anyone who saw the request can fetch.
        """
        values = {name: _form_values(form, name)
                  for name in ("error", "error_description", "state")}
        if _form_values(form, "response") or _form_values(form, "vp_token"):
            return self._error("invalid_request", "the response carries both an error and a "
                                                  "presentation")
        # RFC 6749 section 3.1: "Request and response parameters MUST NOT be included more
        # than once."
        repeated = sorted(name for name, given in values.items() if len(given) > 1)
        if repeated:
            return self._error("invalid_request", "the error response repeats %s"
                                                  % ", ".join(repeated))
        state = values["state"][0] if values["state"] else None
        session = None
        if isinstance(state, str) and state:
            with self._lock:
                self._expire_locked()
                session = self._sessions.get(state)
        if session is None:
            return self._error("invalid_request", "the error response names no outstanding "
                                                  "request")
        description = values["error_description"][0] if values["error_description"] else None
        return self._wallet_error(session, values["error"][0], description, encrypted=False)

    def _wallet_error(self, session, error, description, *, encrypted):
        """Answer an Authorization Error Response for `session`: 200, `{}`, and a verdict that is
        never authentic. Refused instead when its `error` is not a code of the shape `_ERROR_CODE`
        holds, or its `error_description` is not a string. What the operator is shown of the
        description is `_printable`: it is the sender's free text."""
        self._attributed.state = session.state
        if not isinstance(error, str) or not _ERROR_CODE.fullmatch(error):
            return self._error("invalid_request", "the error response's error is not an error "
                                                  "code: 1 to 64 letters, digits or underscores")
        if description is not None and not isinstance(description, str):
            return self._error("invalid_request", "the error response's error_description is "
                                                  "not a string")
        shown = _printable(description) if description else None
        reason = ("%s for request %s, which anyone who saw the request could send, so it does not "
                  "close the request" % (error, session.state))
        if shown is not None:
            reason += '; error_description "%s"' % shown
        return 200, {}, Verdict(False, "wallet_error", reason, wallet_error={
            "error": error, "error_description": shown, "state": session.state,
            "encrypted": encrypted})

    # ------------------------------------------------- the Digital Credentials API (Appendix A)

    def dc_api_request(self, origin):
        """Start one presentation request over the W3C Digital Credentials API, for a page served
        from `origin`. Returns the member a page passes to `navigator.credentials.get`, in its
        `digital.requests`:

            {"protocol": "openid4vp-v1-signed", "data": {"request": JWS}}

        OpenID4VP 1.0 A.3.2.1: "All request parameters are encoded in a request object as defined
        in Section 5 and the JWS object is used as the value of the request claim in the data
        element of the API call." The request object is signed as a redirect request object is,
        with the same key and header, and carries `aud` (OpenID4VP 1.0 s5.8: "the aud claim
        MUST be "https://self-issued.me/v2", when Static Discovery metadata is used"; no wallet's
        metadata is fetched here, so its other case, "when Dynamic Discovery is performed", does
        not arise), `client_id` (this verifier's x509_hash),
        `expected_origins` (`[origin]`), `response_type` vp_token, `response_mode` dc_api.jwt,
        a fresh `nonce`, `client_metadata` (a response key of its own, and the encryption values
        and `vp_formats_supported` a redirect request object carries), the mso_mdoc
        `dcql_query`, and `verifier_info` when the verifier carries one. No `response_uri` and no
        `state`: the page receives the response, and A.2 says "since the state parameter is not
        defined for the DC API, the Verifier cannot expect it to be included in the response."

        `origin` is read as `mdoc.dc_api_origin` reads it, and the request carries it as a
        browser writes it. Raises ValueError, and no request is made, for an origin that
        `mdoc.dc_api_origin` refuses and for a verifier not built for `mso_mdoc`; raises
        DcApiRequestsFull, and keeps no request, when DC_API_MAX_OUTSTANDING requests are
        outstanding: counted before a key is made, and again under the lock that stores the
        request, since others may have been kept while this one was signed. `client_metadata`
        also carries the members of `dc_api_client_metadata`. The
        request is answerable once, through `dc_api_response`, for `request_ttl_seconds`.
        """
        if self.credential_format != MDOC_FORMAT:
            raise ValueError("a request over the Digital Credentials API asks for an %s; this verifier "
                             "asks for %s" % (MDOC_FORMAT, self.credential_format))
        written = mdoc.dc_api_origin(origin)
        # Before a key is made or anything signed, and again when the request is kept: threads
        # that all pass this test still keep no more than the cap.
        with self._lock:
            self._expire_locked()
            self._dc_api_room_locked()
        session = DcApiSession(ec.generate_private_key(ec.SECP256R1()), written)
        # The added members first and the verifier's own last, so the served jwks is this request's
        # key whatever dc_api_client_metadata, a public attribute, has become since construction.
        client_metadata = json.loads(json.dumps(self.dc_api_client_metadata or {}))
        client_metadata.update(self._client_metadata(_encryption_jwk(session.enc_key, session.kid)))
        claims = {
            "aud": WALLET_AUDIENCE,
            "client_id": self.client_id,
            "expected_origins": [written],
            "response_type": "vp_token",
            "response_mode": DC_API_RESPONSE_MODE,
            "nonce": session.nonce,
            "client_metadata": client_metadata,
            "dcql_query": self._dcql_query(),
        }
        if self.verifier_info:
            claims["verifier_info"] = self.verifier_info
        request = self._signed(claims)
        with self._lock:
            self._expire_locked()
            self._dc_api_room_locked()
            self._dc_api[session.nonce] = session
        return {"protocol": DC_API_PROTOCOL, "data": {"request": request}}

    def _dc_api_room_locked(self):
        """Raise DcApiRequestsFull when DC_API_MAX_OUTSTANDING requests over the Digital
        Credentials API are outstanding. The caller holds the lock and has just swept."""
        if len(self._dc_api) >= DC_API_MAX_OUTSTANDING:
            raise DcApiRequestsFull("%d requests over the Digital Credentials API are outstanding, the "
                                    "most this verifier keeps; one is made again when one is answered "
                                    "or expires" % DC_API_MAX_OUTSTANDING)

    def dc_api_response(self, data, *, origin):
        """Judge what a page posts after `navigator.credentials.get` answers a `dc_api_request`:
        the DigitalCredential's `data`, parsed (OpenID4VP 1.0 A.4: "the OpenID4VP Response
        parameters as defined for the Response Type are represented as an object within the data
        property"). `origin` is the origin the page was served from, as the caller is configured
        with it; nothing in `data` is read for it. Returns (http_status, body_dict, verdict), as
        `handle_direct_post` does: 200 and `{}` with an authentic verdict for an accepted
        presentation, 200 and `{}` with a `wallet_error` verdict for a wallet's error, and 400
        and REFUSAL_BODY for anything else, the reason in the verdict. Nothing it is given makes
        it raise.

        `{"response": JWE}` is decrypted under the key of the outstanding request it was
        encrypted to, found by trying each, as `handle_direct_post` finds one. That request must
        have been made for `origin` (A.4: "The security properties that are normally provided by
        the Client Identifier are achieved by binding the response to the Origin it was received
        from."). Its `vp_token`, one base64url DeviceResponse under the query's id, is judged
        against B.2.6.2's SessionTranscript built from the request's own origin, nonce and
        response key (`mdoc.dc_api_session_transcript`), at this verifier's clock, and held to
        the query. An accepted presentation closes its request, so the same response posted
        again is refused; a refused one leaves it open until it expires. An `error` inside the
        JWE is the wallet's error for that request, and closes it.

        `{"error": CODE}` is A.4's error response: "Protocol error responses are returned as an
        object within the data property. This object has a single property with the name error
        and a value containing the error response code as defined in Section 8.5." Its verdict
        names the code. It names no request, so none is closed.

        A `vp_token` in the clear, what Response Mode dc_api sends, is refused: the request asked
        for dc_api.jwt, as HAIP 1.0 section 5.2 has a Verifier do ("The Verifier MUST use the
        Response Mode dc_api.jwt.").
        """
        # The requests made here have no state: no line about this answer is to name the one
        # the last redirect call on this thread was about.
        self._attributed.state = None
        try:
            posted_at = mdoc.dc_api_origin(origin)
        except ValueError as exc:
            return self._error("misconfigured", "the origin this response was posted from is not "
                                                "one: %s" % exc)
        if not isinstance(data, dict):
            return self._error("invalid_request", "the DigitalCredential's data is not an object "
                                                  "(OpenID4VP 1.0 A.4)")
        if data.get("error") is not None:
            if data.get("response") is not None or data.get("vp_token") is not None:
                return self._error("invalid_request", "the data carries both an error and a "
                                                      "response")
            return self._dc_api_wallet_error(None, data["error"], data.get("error_description"))
        if data.get("vp_token") is not None:
            return self._error("invalid_request",
                               "the vp_token was posted in the clear, as Response Mode dc_api "
                               "sends it, and the request asked for dc_api.jwt (HAIP 1.0 section "
                               "5.2: \"The Verifier MUST use the Response Mode dc_api.jwt.\")")
        token = data.get("response")
        if not token:
            return self._error("invalid_request", "the data carries no response")
        try:
            check_compact_length(token)
        except JweError as exc:
            return self._error("invalid_request", str(exc))
        # The response names no request: the key it decrypts under does. Each outstanding one is
        # tried, the token read once, as handle_direct_post does for direct_post.jwt.
        with self._lock:
            self._expire_locked()
            candidates = list(self._dc_api.values())
        session, body, compact = None, None, None
        if candidates:
            try:
                compact = _read_compact(token)
            except JweError:
                candidates = []
        for candidate in candidates:
            try:
                body = _open_response(compact, candidate.enc_key)
            except JweError:
                continue
            session = candidate
            break
        if session is None:
            return self._error("invalid_request",
                               "the response did not decrypt under any outstanding Digital "
                               "Credentials API request's key: it was encrypted to somebody "
                               "else, altered, or it answers a request that has closed or expired")
        if session.origin != posted_at:
            return self._error("origin", "the response was posted from %s and answers a request "
                                         "made for %s" % (posted_at, session.origin))
        # An error encrypted to the request's key ends the request, where a redirect request's
        # stays open (`_error_in_the_clear`). A redirect request object is served to whoever names
        # its state, the QR code a person scans; this one was handed only to the caller of
        # `dc_api_request`, the page that asked for it, and through the browser to the wallet, and
        # is served to nobody again. So the error comes from one of the two.
        if body.get("error") is not None:
            if body.get("vp_token") is not None:
                return self._error("invalid_request", "the response carries both an error and "
                                                      "a vp_token")
            return self._dc_api_wallet_error(session, body["error"], body.get("error_description"))
        verdict = self._judge_dc_api(session, self._single_presentation(body.get("vp_token")))
        if not verdict.authentic:
            return self._refused(verdict)
        return self._close_dc_api(session, verdict)

    def _judge_dc_api(self, session, presentation):
        """The verdict on an answer to `session`'s request over the Digital Credentials API, as
        `_judge_mdoc` gives one, against B.2.6.2's SessionTranscript: the origin the request was
        made for, its nonce and the thumbprint of its response key, none of it read from the
        response."""
        return self._judge_device_response(presentation, lambda: mdoc.dc_api_session_transcript(
            origin=session.origin, nonce=session.nonce,
            jwk_thumbprint=mdoc.jwk_thumbprint(_encryption_jwk(session.enc_key, session.kid))))

    def _dc_api_wallet_error(self, session, error, description):
        """Answer a wallet's error response over the Digital Credentials API: 200, `{}`, and a
        verdict that is never authentic, coded `wallet_error`, with `wallet_error` holding what
        it said, as `_wallet_error` gives one. `session` is the request whose key it was
        encrypted to, which it closes, or None for one in the clear, which names none. Refused
        instead, the request left open, when its `error` is not a code of the shape
        `_ERROR_CODE` holds or its `error_description` is not a string."""
        if not isinstance(error, str) or not _ERROR_CODE.fullmatch(error):
            return self._error("invalid_request", "the error response's error is not an error "
                                                  "code: 1 to 64 letters, digits or underscores")
        if description is not None and not isinstance(description, str):
            return self._error("invalid_request", "the error response's error_description is "
                                                  "not a string")
        shown = _printable(description) if description else None
        if session is None:
            reason = ("%s, in the clear over the Digital Credentials API: an error object names "
                      "no request (OpenID4VP 1.0 A.4), so none is closed" % error)
        else:
            reason = ("%s, encrypted to the key of a request over the Digital Credentials API, "
                      "which it closes" % error)
        if shown is not None:
            reason += '; error_description "%s"' % shown
        verdict = Verdict(False, "wallet_error", reason, wallet_error={
            "error": error, "error_description": shown, "state": None,
            "encrypted": session is not None})
        if session is None:
            return 200, {}, verdict
        return self._close_dc_api(session, verdict)

    def _close_dc_api(self, session, verdict):
        """Close `session`'s request on the response that ends it, and answer: 200 and `{}`."""
        # Under the lock, so that of two responses ending one request (a replay racing the
        # original) exactly one closes it and the other is refused, as `_close_and_answer` does
        # for a redirect; a request that expired while this one was judged is not answered,
        # whether another call's sweep removed it or no call has swept since: the clock is read
        # here, with the comparison `_expire_locked` makes.
        # The age first: another call's sweep may have removed an expired request from the
        # table, and its lifetime, not a replay, is what refused this response.
        with self._lock:
            if session.created < time.time() - self.request_ttl_seconds:
                return self._error("invalid_request", "this request's lifetime ended while this "
                                                      "response was judged")
            if session.answered or self._dc_api.get(session.nonce) is not session:
                return self._error("invalid_request",
                                   "this request has already been answered; a second response "
                                   "for the same nonce is a replay")
            session.answered = True
            self._dc_api.pop(session.nonce, None)
        return 200, {}, verdict

    #: What every refused presentation gets back, whatever was wrong with it. One constant
    #: string, one status. Anything that varies with the CAUSE is an oracle: an attacker
    #: probes one check at a time and is told which one to work on next.
    REFUSAL_BODY = {"error": "invalid_request",
                    "error_description": "the presentation was not accepted"}

    @staticmethod
    def _error(code, description):
        """Refuse. The reason travels in the VERDICT, for the operator's log, never on the wire.

        This used to return the code and the reason in `error_description`, justified as
        debuggability for the wallet. That serves a cooperative wallet and hands an attacker
        a per-check oracle: seven distinct codes naming exactly which check failed, in the
        order they run. Worse, three of them leaked specifics. The audience refusal echoed
        this verifier's own client_id back. The freshness refusal stated the acceptance
        window in seconds, so an attacker learned it was 300 without probing for it. The
        decrypt refusal enumerated its causes, disclosing that outstanding-request state and
        an expiry exist at all.

        It returns status 400 with a copy of REFUSAL_BODY; the code and the description stay
        in the Verdict.
        """
        return 400, dict(Verifier.REFUSAL_BODY), Verdict(False, code, description)

    def _expire_locked(self):
        cutoff = time.time() - self.request_ttl_seconds
        for state in [s for s, sess in self._sessions.items() if sess.created < cutoff]:
            self._sessions.pop(state, None)
            self._by_request.pop(state, None)
        for nonce in [n for n, sess in self._dc_api.items() if sess.created < cutoff]:
            self._dc_api.pop(nonce, None)
        for key in [k for k, (when, _, _) in self._results.items() if when < cutoff]:
            self._results.pop(key, None)


def _bounded_result(out):
    """`out` with its problem and each reading's response refusal at most REASON_MAX characters,
    as a verdict's reason is: a problem names a query id, which has no length bound, or the
    members of the vp_token, which the sender chose (2026-11-19)."""
    out["problem"] = bounded_reason(out["problem"])
    out["response_refusals"] = {scope: bounded_reason(why)
                                for scope, why in out["response_refusals"].items()}
    return out


def _asked_once(resolver):
    """`resolver`, asked once per status list reference and the answer, or what it raised, given
    again after: `verify_response` judges each presentation under both transaction_data readings,
    and one status list is one fetch. It declares `takes_credential_anchor` and
    `takes_credential_key` as `resolver` does, and the anchor and signer certificates and the
    credential key it is handed are part of the reference, since an anchored or a same-key
    answer depends on them: two credentials naming one list under two keys are asked twice
    (2026-12-10)."""
    answers = {}

    def ask(*, uri, idx, issuer, **certified):
        credential_key = certified.get("credential_key")
        key = (uri, idx, issuer) + tuple(
            None if cert is None else cert.public_bytes(serialization.Encoding.DER)
            for cert in (certified.get("credential_anchor"), certified.get("credential_leaf"))) + (
            None if credential_key is None else credential_key.public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),)
        if key not in answers:
            try:
                answers[key] = (True, resolver(uri=uri, idx=idx, issuer=issuer, **certified))
            except Exception as exc:  # noqa: BLE001  given again, as raised, on the next ask
                answers[key] = (False, exc)
        answered, value = answers[key]
        if not answered:
            raise value
        return value
    if getattr(resolver, "takes_credential_anchor", False) is True:
        ask.takes_credential_anchor = True
    if getattr(resolver, "takes_credential_key", False) is True:
        ask.takes_credential_key = True
    return ask


def _status_established(revocation):
    """True only for a status a resolver checked, VALID (0), not past the bound its issuer or the
    caller set, and stated `fresh`: a list that states neither `ttl` nor `exp`, with no caller
    bound, is not (`status.decide`), and neither is an answer that does not say (2026-12-09)."""
    status = revocation.get("status")
    return (revocation.get("state") == "checked" and isinstance(status, int)
            and not isinstance(status, bool) and status == 0 and revocation.get("stale") is False
            and revocation.get("fresh") is True)


def _state_said(revocation):
    """A revocation state as a refusal names it: the state, and the check that refused a list or
    what was wrong with the certificate sent with one."""
    state = str(revocation.get("state"))
    if state == "checked":
        if revocation.get("stale") is True:
            return "checked, VALID, but stale: past the bound its issuer or the caller set"
        if revocation.get("stale") is False and revocation.get("fresh") is False:
            return ("checked, VALID, but unbounded: the list states no ttl or exp and no caller "
                    "bound applies, so its age cannot be judged")
        return "checked, VALID, with no freshness stated"
    code = revocation.get("code")
    why = signer_refused_said(revocation) or (code if code != state else "")
    return "%s (%s)" % (state, why) if why else state


#: The codes `_status_refusal` refuses with.
_STATUS_REFUSALS = ("revoked", "status_required")


def _status_refusal(revocation, require_status):
    """The refusing verdict a presentation's revocation state calls for, or None.

    A status a resolver CHECKED whose value is not VALID (0) is refused: the issuer says the
    credential is revoked or suspended, which is a fact, not a policy question (until 2026-10-01
    it got 200). The states that are not a fact (unreachable, no_authority, list_refused,
    unsupported_status, malformed_status, no_status_claim, not_evaluated) stay in the verdict
    for the relying party's own policy, unless `require_status` is that policy: then every state
    but a checked, VALID, fresh one (`_status_established`) is refused as `status_required`, its
    reason naming the state (the German PID verifier guidelines, V-20: "If the status cannot be
    determined, the PID is rejected"). The same holds for an mdoc's status (`mdoc_status.py`).
    Each refusal keeps the resolver's answer in `revocation`, so the operator sees why."""
    rev = revocation if isinstance(revocation, dict) else {}
    if rev.get("state") == "checked" and rev.get("status") != 0:
        if rev.get("mechanism") == "identifier_list":
            # An identifier list has no values: an mdoc on it is revoked (ISO/IEC 18013-5 12.3.6.4).
            return Verdict(False, "revoked", "the issuer's identifier list names this credential, "
                                             "so it is revoked, not VALID (0)", revocation=rev)
        return Verdict(False, "revoked", "the issuer's status list gives this credential the value "
                                         "%r, not VALID (0)" % (rev.get("status"),), revocation=rev)
    if require_status and not _status_established(rev):
        return Verdict(False, "status_required", "a checked, VALID, fresh status is required, and "
                                                 "the revocation state is %s" % _state_said(rev),
                       revocation=rev)
    return None


def _mdoc_status_refusal(revocation, require_status):
    """The refusing verdict an authentic mdoc's revocation state calls for, or None: what
    `_status_refusal` refuses, and, whatever `require_status` says, the rule "required when
    advertised" (2026-12-17). An MSO that names no status reference (`no_status_claim`) is not
    refused for that, unless `require_status`. One that names a reference passes only on a
    checked, VALID, fresh status (`_status_established`), and every other answer to it is refused
    as `status_required`: stale, malformed_status, unsupported_status, not_evaluated (no
    `mdoc_status_resolver` was given), no_authority, list_refused, unreachable. The issuer that
    put the reference in the MSO it signed made the document valid only while that list says so,
    and a verifier that could not read the list does not know that it is. Every entry point that
    judges an mdoc applies it: `Verifier` (direct_post and the Digital Credentials API),
    `verify_response`, and the age page."""
    refusal = _status_refusal(revocation, require_status)
    if refusal is not None:
        return refusal
    rev = revocation if isinstance(revocation, dict) else {}
    if rev.get("state") == NO_STATUS_CLAIM or _status_established(rev):
        return None
    return Verdict(False, "status_required", "the MSO names a status reference, which only a "
                                             "checked, VALID, fresh status passes, and the "
                                             "revocation state is %s" % _state_said(rev),
                   revocation=rev)


def verify_response(request, vp_token, *, transaction_data_scope=None, issuer_jwks=None,
                    trust_anchors=None, now=None, iaca_roots=None, status_resolver=None,
                    require_status=False, mdoc_status_resolver=None):
    """A verdict over a captured response: every presentation in `vp_token`, each held to the
    request it answers, and the request's transaction_data under both readings of which entries
    a key binding JWT binds.

    `request` is the authorization request's claims (the request object's payload as it was
    sent): its `nonce` and `client_id` (the key binding JWT's audience), `response_mode`,
    `dcql_query` (credential queries of format dc+sd-jwt; `meta.vct_values` is the type each asks
    for) and `transaction_data`. `vp_token` maps each credential query id to its one
    presentation (OpenID4VP 1.0 section 8.1). `now` evaluates the key binding JWTs at the instant
    they were captured, which a replayed capture needs.

    A credential query of format mso_mdoc is answered by one base64url DeviceResponse, judged by
    `mdoc.verify_device_response` under `iaca_roots` (a list of `mdoc.IacaRoot`) for the docType
    its `meta.doctype_value` names. Its SessionTranscript is built from the request as it was
    sent: `client_id`, `nonce`, `response_uri` and the one key in `client_metadata.jwks`. With
    `now`, the verdict's reason says it was judged at the supplied instant. Transaction data is
    not read for an mdoc, so a request carrying both is refused.

    `status_resolver` and `require_status` are `Verifier`'s, for the dc+sd-jwt presentations: a
    checked status that is not VALID refuses one, and with `require_status` so does every state
    but a checked, VALID, fresh one (`_status_refusal`). The resolver is asked at most once per
    status list reference, and it reads the status as it is when asked, whatever `now` says.
    `mdoc_status_resolver` (`mdoc_status.make_mdoc_resolver`'s) is the same for the mso_mdoc
    presentations, reading the MSO's status list or identifier list; `require_status` needs the
    resolver of each format the request asks for.

    Each presentation is checked as `verify_presentation` checks it; the claims it discloses are
    returned, not judged against the query. With transaction_data every presentation is
    evaluated under PER_CREDENTIAL and under ALL_ENTRIES, each reading with its own jti memory,
    and `transaction_data_scope` names the reading that decides. Unnamed, the two decide only
    when they expect the same entries of every credential; otherwise `accepted` is None and
    `problem` asks for one. Nothing is accepted under a reading nobody chose.

    Under PER_CREDENTIAL an entry naming two or more presented credentials is bound by exactly
    one of their key binding JWTs, whichever the wallet chose: OpenID4VP 1.0 section 5.1, "If
    there is more than one element in the array, the Wallet MUST use only one of the referenced
    Credentials for transaction authorization." A response binding it twice, or nowhere, is
    refused although each presentation alone may be authentic.

    Returns {"accepted": True, False or None; "scope": the reading that decided, or None;
    "problem": why it was not accepted, or None; "expected": {reading: {query id: positions of
    the entries its key binding JWT must bind}}; "either": {position: query ids}, the entries
    exactly one of those credentials binds under PER_CREDENTIAL; "verdicts": {query id: Verdict}
    as decided; "readings": {reading: {query id: Verdict}}; "response_refusals": {reading: why
    the response is refused although its presentations are authentic, or None}}. Without
    transaction_data, "expected", "either", "readings" and "response_refusals" are empty and
    "verdicts" holds the one evaluation. Raises ValueError for a request nothing can be held to.
    """
    if transaction_data_scope is not None and transaction_data_scope not in TRANSACTION_DATA_SCOPES:
        raise ValueError("the transaction_data scope is %r; it is one of %s"
                         % (transaction_data_scope, ", ".join(TRANSACTION_DATA_SCOPES)))
    if not isinstance(request, dict):
        raise ValueError("the request is a JSON object of the authorization request's claims")
    nonce, audience = request.get("nonce"), request.get("client_id")
    if not (isinstance(nonce, str) and nonce and isinstance(audience, str) and audience):
        raise ValueError("the request names no nonce or no client_id, and a key binding JWT is "
                         "checked against both")
    dcql = request.get("dcql_query")
    queries = dcql.get("credentials") if isinstance(dcql, dict) else None
    if not isinstance(queries, list) or not queries:
        raise ValueError("the request's dcql_query has no credentials")
    asked, mdocs = {}, {}
    for query in queries:
        qid = query.get("id") if isinstance(query, dict) else None
        if not isinstance(qid, str) or not _DCQL_ID.fullmatch(qid) or qid in asked:
            raise ValueError("a credential query's id is missing, malformed or repeated: %r" % (qid,))
        meta = query.get("meta") if isinstance(query.get("meta"), dict) else {}
        if query.get("format") == MDOC_FORMAT:
            doctype = meta.get("doctype_value")
            if not isinstance(doctype, str) or not doctype:
                raise ValueError("credential query %r asks for an mso_mdoc and names no "
                                 "doctype_value" % (qid,))
            mdocs[qid] = doctype
            asked[qid] = None
            continue
        if query.get("format") != SD_JWT_FORMAT:
            raise ValueError("credential query %r asks for format %r; this verifier checks "
                             "dc+sd-jwt and mso_mdoc" % (qid, query.get("format")))
        vct = meta.get("vct_values")
        asked[qid] = vct if isinstance(vct, list) else None
    if mdoc_status_resolver is not None and getattr(mdoc_status_resolver, "reads_mdoc_status", False) is not True:
        raise ValueError("mdoc_status_resolver is not an mdoc status resolver: make one with "
                         "mdoc_status.make_mdoc_resolver")
    if mdoc_status_resolver is not None and not mdocs:
        raise ValueError("mdoc_status_resolver reads an mso_mdoc's status, and the request asks for "
                         "no mso_mdoc")
    if require_status and status_resolver is None and len(mdocs) < len(asked):
        raise ValueError("require_status needs a status_resolver: without one no status is "
                         "established, and every presentation would be refused")
    if require_status and mdocs and mdoc_status_resolver is None:
        raise ValueError("require_status needs an mdoc_status_resolver for the mso_mdoc the request "
                         "asks for (%s): without one no status is established, and every "
                         "presentation would be refused" % ", ".join(sorted(mdocs)))
    transcript = None
    if mdocs:
        if request.get("transaction_data") is not None:
            raise ValueError("the request carries transaction_data and an mso_mdoc query (%s); "
                             "transaction data is not read for an mdoc" % ", ".join(sorted(mdocs)))
        response_uri = request.get("response_uri")
        if not isinstance(response_uri, str) or not response_uri:
            raise ValueError("the request asks for an mso_mdoc and names no response_uri, which "
                             "its SessionTranscript hashes")
        metadata = request.get("client_metadata")
        jwks = metadata.get("jwks") if isinstance(metadata, dict) else None
        keys = jwks.get("keys") if isinstance(jwks, dict) else None
        try:
            if not isinstance(keys, list) or len(keys) != 1:
                raise ValueError("it holds %s" % ("%d keys" % len(keys) if isinstance(keys, list)
                                                  else "no keys array"))
            thumbprint = mdoc.jwk_thumbprint(keys[0])
        except ValueError as exc:
            raise ValueError("the request asks for an mso_mdoc, and client_metadata.jwks is not the "
                             "one response key its SessionTranscript hashes: %s" % exc) from None
        transcript = mdoc.redirect_session_transcript(
            client_id=audience, nonce=nonce, response_uri=response_uri, jwk_thumbprint=thumbprint)
    entries = []
    if request.get("transaction_data") is not None:
        raw = request["transaction_data"]
        if not isinstance(raw, list) or not raw:
            raise ValueError("the request's transaction_data is not a non-empty array")
        for position, item in enumerate(raw):
            try:
                entry = TransactionDataEntry(item)
            except ValueError as exc:
                raise ValueError("transaction_data entry %d: %s" % (position, exc)) from None
            unknown = [i for i in entry.credential_ids if i not in asked]
            if unknown:
                raise ValueError("transaction_data entry %d names %s, which the request's "
                                 "dcql_query does not ask for" % (position, ", ".join(unknown)))
            entries.append(entry)
        if any(e.is_ts12 for e in entries) and not isinstance(request.get("response_mode"), str):
            raise ValueError("the request carries TS12 transaction data and names no "
                             "response_mode, which TS12 3.6 has the key binding JWT repeat")

    out = {"accepted": False, "scope": None, "problem": None, "expected": {}, "either": {},
           "verdicts": {}, "readings": {}, "response_refusals": {}}
    if entries:
        # Every query is presented, or the vp_token is refused below, so `asked` is `presented`.
        out["expected"] = {scope: {qid: list(TransactionDataBinding(
            entries, qid, scope=scope, response_mode=None, jti_fresh=None, presented=asked).expected)
            for qid in asked} for scope in TRANSACTION_DATA_SCOPES}
        out["either"] = {position: [q for q in asked if q in entry.credential_ids]
                         for position, entry in enumerate(entries)
                         if sum(q in entry.credential_ids for q in asked) > 1}
    if not isinstance(vp_token, dict) or set(vp_token) != set(asked):
        out["problem"] = ("the vp_token does not answer the request: it holds %s and the "
                          "dcql_query asks for %s"
                          % (sorted(vp_token) if isinstance(vp_token, dict) else "no object",
                             sorted(asked)))
        return _bounded_result(out)
    presented = {}
    for qid in asked:
        value = vp_token[qid]
        if isinstance(value, list) and len(value) == 1:
            value = value[0]
        if not isinstance(value, str) or not value:
            out["problem"] = "the vp_token holds no single presentation for %r" % qid
            return _bounded_result(out)
        presented[qid] = value

    def judge_mdoc(qid):
        try:
            device_response = b64u_decode(presented[qid])
        except ValueError:
            return Verdict(False, "malformed", "the vp_token value is not a base64url "
                                               "DeviceResponse (OpenID4VP 1.0 B.2.5)")
        verdict = mdoc.verify_device_response(
            device_response, session_transcript=transcript, iaca_roots=iaca_roots, doctype=mdocs[qid],
            now=now, status_resolver=mdoc_status_resolver)
        # With or without a resolver: a reference the MSO names is refused unless it was read and
        # passed (`_mdoc_status_refusal`).
        refusal = _mdoc_status_refusal(verdict.revocation, require_status) if verdict.authentic else None
        return verdict if refusal is None else refusal

    resolver = None if status_resolver is None else _asked_once(status_resolver)

    def held_to_status(verdict, asked=resolver):
        refusal = _status_refusal(verdict.revocation, require_status) if (
            asked is not None and verdict.authentic) else None
        return verdict if refusal is None else refusal

    def evaluate(scope):
        memory = JtiMemory()
        return {qid: judge_mdoc(qid) if qid in mdocs else held_to_status(verify_presentation(
            presentation, expected_nonce=nonce, expected_audience=audience,
            issuer_jwks=issuer_jwks, trust_anchors=trust_anchors, now=now,
            expected_vct=asked[qid], status_resolver=resolver,
            transaction_data=None if not entries else TransactionDataBinding(
                entries, qid, scope=scope, response_mode=request.get("response_mode"),
                jti_fresh=memory, presented=presented)))
            for qid, presentation in presented.items()}

    def bound_once(verdicts):
        """Section 5.1 across the response: each entry naming several presented credentials is
        bound by exactly one of their key binding JWTs. None when so, else why not."""
        for position, qids in sorted(out["either"].items()):
            if not all(verdicts[q].authentic for q in qids):
                continue            # a refused presentation refuses the response already
            by = [q for q in qids if position in verdicts[q].transaction_data["bound"]]
            if not by:
                return ("transaction_data_missing: entry %d names the presented credentials %s "
                        "and no key binding JWT binds it; OpenID4VP 1.0 section 5.1 has the "
                        "wallet authorize it with one of them" % (position, ", ".join(qids)))
            if len(by) > 1:
                return ("transaction_data_extra: entry %d is bound by %s; OpenID4VP 1.0 section "
                        "5.1: \"the Wallet MUST use only one of the referenced Credentials for "
                        "transaction authorization\"" % (position, " and ".join(by)))
        return None

    if not entries:
        out["verdicts"] = evaluate(None)
    else:
        out["readings"] = {scope: evaluate(scope) for scope in TRANSACTION_DATA_SCOPES}
        out["response_refusals"] = {PER_CREDENTIAL: bound_once(out["readings"][PER_CREDENTIAL]),
                                    ALL_ENTRIES: None}
        if transaction_data_scope is None and (out["expected"][PER_CREDENTIAL]
                                               != out["expected"][ALL_ENTRIES]):
            out["accepted"] = None
            out["problem"] = ("the two readings expect different entries of these credentials "
                              "(see expected); name the transaction_data scope, %s, to decide"
                              % " or ".join(TRANSACTION_DATA_SCOPES))
            return _bounded_result(out)
        out["scope"] = transaction_data_scope
        out["verdicts"] = out["readings"][transaction_data_scope or PER_CREDENTIAL]
    refused = [(qid, v) for qid, v in out["verdicts"].items() if not v.authentic]
    response_refusal = out["response_refusals"].get(out["scope"] or PER_CREDENTIAL)
    out["accepted"] = not refused and response_refusal is None
    if refused:
        qid, verdict = refused[0]
        out["problem"] = "%s: %s: %s" % (qid, verdict.code, verdict.reason)
    elif response_refusal is not None:
        out["problem"] = response_refusal
    return _bounded_result(out)


def _sha256(raw):
    import hashlib
    return hashlib.sha256(raw).digest()


def _with_response_code(uri, code):
    """`uri` with `response_code=<code>` added to its query, before any fragment, and nothing
    else of it changed. The code is URL-safe base64, so it needs no escaping."""
    base, hash_mark, fragment = uri.partition("#")
    return "%s%sresponse_code=%s%s%s" % (base, "&" if "?" in base else "?", code, hash_mark,
                                         fragment)


def _sign_es256(key, header, claims):
    header_b64 = b64u_encode(json.dumps(header, separators=(",", ":")).encode())
    claims_b64 = b64u_encode(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = (header_b64 + "." + claims_b64).encode("ascii")
    r, s = asym_utils.decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    return header_b64 + "." + claims_b64 + "." + b64u_encode(
        r.to_bytes(32, "big") + s.to_bytes(32, "big"))
