# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""mdoc_status.py -- an mdoc's MSO revocation status: ISO/IEC 18013-5 12.3.6.

An mdoc's Mobile Security Object may carry a `status` element naming one of two lists, each a
CWT the issuer publishes at a URI:

    status_list      {idx: uint, uri: tstr, ? certificate: bstr}   a Token Status List: a
                     compressed array of statuses, read at `idx` (the OAuth Token Status List
                     draft, its CWT form)
    identifier_list  {id: bstr, uri: tstr, ? certificate: bstr}    a list of identifiers; one
                     on the list is revoked

This module reads both, the way `status.py` reads a JWT Status List Token for a dc+sd-jwt
credential, and with the same five outcomes kept apart: checked (VALID, INVALID, SUSPENDED or
another value, reported by number), no_authority, unreachable, and a refusal code for a list
obtained and not usable as evidence. It opens no socket of its own: `decide_cwt` is handed the
token, `decide_cwt_by_fetching` a `fetch` callable, and `make_mdoc_resolver`'s default fetch is
`status_fetch.fetch_status_list`.

WHO MAY SIGN THE LIST. `status.py` refuses to infer who may publish status for a dc+sd-jwt
credential, because the Token Status List draft does not settle it (its section 11.3 only
recommends a shared CA). An mdoc is different in one respect this module rests on: the IACA root
the operator configured for the docType is already the trust decision for everything the issuer
signs, and the conformance suite's MSO revocation list signer certificate is profiled as one the
IACA issues (the OpenID Foundation suite's TestKeysAndCerts, which cites ISO/IEC 18013-5 Annex B
Table B.9; that table's text was not read here). So the basis is named `iaca`: the list's signer
certificate, sent in the token's protected x5chain, must chain to the same configured root the
document signer chained to, and is held to that profile:

    a key usage that states digitalSignature     it is shown to sign
    not a CA                                     a CA certificate is not a signer
    not the document signer's key, and not the   a list is not signed by the key that signs
      document signer's EKU (1.0.18013.5.1.2)    MSOs, nor by a certificate issued for that
    no trust anchor sent in the chain            trust comes from configuration only

No extended key usage is required: the profile makes it optional and the OID it would name is
not assigned. When the MSO's status element carries a `certificate`, the list's signer must be
that certificate as well; it is a constraint, never a source of trust.

THE TOKEN, in the order `status.decide` checks a JWT one: size; a COSE_Sign1 under tag 18;
alg ES256, ESP256 or ES384 (EC only, 12.3.6.3); `typ` (COSE header 16) in the protected header,
application/statuslist+cwt for a status list and application/identifierlist+cwt for an
identifier list; no `crit`; `sub` (claim 2) equal to the MSO's uri; the signer's authority
BEFORE its signature; then the signature; `exp` (4) required and not passed; `iat` (6) required
and not beyond the clock allowance; `ttl` (65534) and the caller's max_age as staleness; and the
list itself: claim 65533 {bits, lst} for a status list, claim 65530 {"identifiers": {id: {}}}
for an identifier list. A token carrying the other mechanism's claim is refused. The payload is
read with `cbor.decode_list`, which admits the byte-string identifiers an mdoc decode refuses
and is bounded by the token's own size (`status.MAX_TOKEN_BYTES`).
"""
from __future__ import annotations

import datetime
import time
import zlib

from . import cbor, cose, sdjwt, status, status_fetch
from .status import (MAX_IAT_SKEW_SECONDS, MAX_TOKEN_BYTES, UNREACHABLE, Verdict, _inflate_bounded,
                     _max_age_wrong, _refuse, status_at)

STATUS_LIST = "status_list"
IDENTIFIER_LIST = "identifier_list"
MECHANISMS = (STATUS_LIST, IDENTIFIER_LIST)

#: The verdict's revocation states this module adds to `sdjwt`'s: an element this verifier does
#: not recognize (a mechanism it does not read), and one that names a mechanism in a shape the
#: standard does not give it.
UNSUPPORTED_STATUS = sdjwt.UNSUPPORTED_STATUS
MALFORMED_STATUS = "malformed_status"

#: The media type each list is asked for and must declare in its protected `typ`.
MEDIA_TYPE = {STATUS_LIST: status_fetch.STATUS_LIST_CWT, IDENTIFIER_LIST: status_fetch.IDENTIFIER_LIST_CWT}

#: The COSE header parameter `typ` (RFC 9596) and the CWT claim keys read (RFC 8392; the Token
#: Status List draft for 65533 and 65534; 18013-5 12.3.6.3 for 65530).
LABEL_TYP = 16
CLAIM_SUB, CLAIM_EXP, CLAIM_IAT = 2, 4, 6
CLAIM_TTL, CLAIM_STATUS_LIST, CLAIM_IDENTIFIER_LIST = 65534, 65533, 65530
_LIST_CLAIM = {STATUS_LIST: CLAIM_STATUS_LIST, IDENTIFIER_LIST: CLAIM_IDENTIFIER_LIST}

#: The basis a checked verdict states: a signer under the IACA root the document signer chained to.
IACA = "iaca"

#: The code of a list obtained whose signer may not speak for this mdoc: none named in the protected
#: header, or one outside the profile above. Its state is `list_refused`, as for any list obtained and
#: not usable as evidence. `no_authority` stays for the case where no IACA root reached the decision,
#: so nothing was fetched: an mdoc's trust is configured as its root, and a list signed outside it
#: is the publisher's fault or an attack, not a statement the operator left out.
SIGNER = "signer"

#: The document signer's EKU (18013-5 Annex B): a certificate issued for signing MSOs.
MDL_DS_EKU = "1.0.18013.5.1.2"

#: The tag a status list token is sent under: COSE_Sign1 (RFC 9052).
_TAG_SIGN1 = cbor.TAG_COSE_SIGN1


# --------------------------------------------------------------------------- the MSO's element

def read_status_element(element):
    """The MSO's `status` element read: a dict {mechanism, uri, idx, identifier, certificate} for
    a recognized one, else (state, reason) with state UNSUPPORTED_STATUS (no mechanism this
    verifier reads) or MALFORMED_STATUS (a mechanism named in a shape 12.3.6.2 does not give it,
    or both named)."""
    if not isinstance(element, dict):
        return MALFORMED_STATUS, "the MSO's status element is not a map"
    named = [m for m in MECHANISMS if m in element]
    if not named:
        return UNSUPPORTED_STATUS, ("the MSO's status element names no status_list or identifier_list "
                                    "(it names %s), and this verifier reads those two"
                                    % (", ".join(sorted(repr(k) for k in element)[:4]) or "nothing"))
    if len(named) == 2:
        return MALFORMED_STATUS, "the MSO's status element names both a status_list and an identifier_list"
    mechanism = named[0]
    ref = element[mechanism]
    key = "idx" if mechanism == STATUS_LIST else "id"
    if not isinstance(ref, dict):
        return MALFORMED_STATUS, "the MSO's %s is not a map" % mechanism
    other = sorted((k for k in ref if k not in (key, "uri", "certificate")), key=repr)
    if other:
        return MALFORMED_STATUS, "the MSO's %s carries a member 12.3.6.2 does not give it (%s)" % (
            mechanism, ", ".join(repr(k) for k in other[:4]))
    uri = ref.get("uri")
    if not isinstance(uri, str) or not uri:
        return MALFORMED_STATUS, "the MSO's %s names no uri" % mechanism
    value = ref.get(key)
    if mechanism == STATUS_LIST and (type(value) is not int or value < 0):
        return MALFORMED_STATUS, "the MSO's status_list idx is %r, not an unsigned integer" % (value,)
    if mechanism == IDENTIFIER_LIST and (type(value) is not bytes or not value):
        return MALFORMED_STATUS, "the MSO's identifier_list id is not a non-empty byte string"
    certificate = ref.get("certificate")
    if certificate is not None and (type(certificate) is not bytes or not certificate):
        return MALFORMED_STATUS, "the MSO's %s certificate is not a byte string" % mechanism
    return {"mechanism": mechanism, "uri": uri,
            "idx": value if mechanism == STATUS_LIST else None,
            "identifier": value if mechanism == IDENTIFIER_LIST else None,
            "certificate": certificate}


# --------------------------------------------------------------------------- the signer

def _signer_refusal(chain, anchor, ds_leaf, certificate, now):
    """(the list signer's certificate, "") or (None, why it may not sign this list)."""
    # Deferred: mdoc imports this module when it judges a DeviceResponse.
    from . import mdoc
    if len(chain) > sdjwt.MAX_X5C_CERTS:
        return None, ("the list's x5chain carries %d certificates; at most %d are read"
                      % (len(chain), sdjwt.MAX_X5C_CERTS))
    certificates = []
    for position, raw in enumerate(chain):
        try:
            cert = sdjwt.load_der_x509_certificate(raw)
        except Exception as exc:  # noqa: BLE001  any parse failure is the same refusal
            return None, "the list's x5chain certificate %d does not parse: %s" % (position, exc)
        why = mdoc._unparsed(cert)
        if why:
            return None, "the list's x5chain certificate %d carries %s" % (position, why)
        certificates.append(cert)
    leaf, intermediates = certificates[0], certificates[1:]
    if certificate is not None and chain[0] != certificate:
        return None, "the list is not signed by the certificate the MSO's status element names"
    why = sdjwt._an_anchor_in_the_chain(intermediates, [anchor])
    if why:
        return None, "the list's x5chain carries a trust anchor: %s" % why
    why = sdjwt._not_an_issuer_leaf(leaf)
    if why:
        return None, "the list's signer: %s" % why
    why = sdjwt._chains_to(leaf, anchor, now, intermediates)
    if not isinstance(why, str):
        return None, ("the list's signer does not chain to the IACA root the document signer chained "
                      "to, so it is not entitled to say anything about this mdoc")
    if why:
        return None, "the list's signer: %s" % why
    why = sdjwt._outside_validity(anchor, datetime.datetime.fromtimestamp(now, datetime.timezone.utc),
                                  "the IACA root")
    if why:
        return None, why
    try:
        usage = leaf.extensions.get_extension_for_class(sdjwt.x509.KeyUsage).value
        signs = usage.digital_signature
    except sdjwt.x509.ExtensionNotFound:
        signs = False
    except Exception:  # noqa: BLE001  a malformed extension is not a usable statement
        return None, "the list's signer's key usage does not parse"
    if not signs:
        return None, "the list's signer states no key usage with digitalSignature, so it is not shown to sign"
    try:
        ekus = [oid.dotted_string for oid in
                leaf.extensions.get_extension_for_class(sdjwt.x509.ExtendedKeyUsage).value]
    except sdjwt.x509.ExtensionNotFound:
        ekus = []
    except Exception:  # noqa: BLE001
        return None, "the list's signer's extended key usage does not parse"
    if MDL_DS_EKU in ekus:
        return None, ("the list's signer is a document signer certificate (EKU %s): a list is not "
                      "signed with the certificate issued for signing MSOs" % MDL_DS_EKU)
    der, spki = sdjwt.serialization.Encoding.DER, sdjwt.serialization.PublicFormat.SubjectPublicKeyInfo
    if ds_leaf is None:
        return None, "no document signer certificate reached the decision to compare the signer with"
    if leaf.public_key().public_bytes(der, spki) == ds_leaf.public_key().public_bytes(der, spki):
        return None, "the list is signed with the document signer's own key"
    return leaf, ""


# --------------------------------------------------------------------------- the decision

def decide_cwt(token, *, mechanism, expected_uri, anchor, ds_leaf, now, index=None, identifier=None,
               certificate=None, max_age_seconds=None):
    """Decide one mdoc's status from a CWT status list or identifier list. Total on hostile input.

    token            the list token, bytes
    mechanism        STATUS_LIST or IDENTIFIER_LIST, from the MSO's element
    expected_uri     the element's uri; must equal the token's sub
    anchor           the configured IACA root the document signer chained to
    ds_leaf          the document signer's certificate
    now              integer POSIX seconds
    index            the element's idx (STATUS_LIST)
    identifier       the element's id (IDENTIFIER_LIST)
    certificate      the element's certificate, when it names one
    max_age_seconds  the caller's own staleness bound, on top of the token's ttl
    """
    if mechanism not in MECHANISMS:
        return _refuse("misconfigured", "the mechanism is %r, not one of %s" % (mechanism, ", ".join(MECHANISMS)))
    if not isinstance(token, (bytes, bytearray)) or not token:
        return _refuse("malformed", "the list token is not a non-empty byte string")
    if len(token) > MAX_TOKEN_BYTES:
        return _refuse("malformed", "the list token is %d bytes, over the %d byte limit" % (len(token), MAX_TOKEN_BYTES))
    if not isinstance(now, int) or isinstance(now, bool):
        return _refuse("misconfigured", "now must be an integer POSIX time")
    wrong = _max_age_wrong(max_age_seconds)
    if wrong:
        return _refuse("misconfigured", wrong)
    if not isinstance(expected_uri, str) or not expected_uri:
        return _refuse("misconfigured", "expected_uri, the uri the MSO's status element names, must be supplied")
    if mechanism == STATUS_LIST and (type(index) is not int or index < 0):
        return _refuse("misconfigured", "a status_list is read at an unsigned integer idx, not %r" % (index,))
    if mechanism == IDENTIFIER_LIST and (type(identifier) is not bytes or not identifier):
        return _refuse("misconfigured", "an identifier_list is read for a non-empty byte string id")
    if anchor is None:
        return _refuse("no_authority", "no IACA root reached the decision, so no signer is entitled")

    # THE ENVELOPE: a COSE_Sign1 under tag 18, its header and its type.
    try:
        outer = cbor.decode(bytes(token))
    except cbor.CborError as exc:
        return _refuse("malformed", "the list token is not CBOR this verifier reads: %s" % exc)
    if not isinstance(outer, cbor.Tagged) or outer.tag != _TAG_SIGN1:
        return _refuse("malformed", "the list token is not a COSE_Sign1 under tag 18")
    try:
        sign1 = cose.parse_sign1(outer)
    except cose.CoseError as exc:
        return _refuse("malformed", "the list token: %s" % exc)
    typ = sign1.protected.get(LABEL_TYP)
    if typ != MEDIA_TYPE[mechanism]:
        return _refuse("typ", "the list token declares typ %r in its protected header, and a %s must declare %r%s"
                       % (typ, mechanism, MEDIA_TYPE[mechanism],
                          " (it is in the unprotected header, which is not signed)"
                          if sign1.unprotected.get(LABEL_TYP) == MEDIA_TYPE[mechanism] else ""))
    if cose.LABEL_X5CHAIN not in sign1.protected:
        return _refuse(SIGNER, "the list token carries no x5chain in its protected header%s, so no "
                                       "signed statement names its signer"
                       % (" (one in the unprotected header is not signed and is not read)"
                          if cose.LABEL_X5CHAIN in sign1.unprotected else ""))
    if sign1.payload is None:
        return _refuse("malformed", "the list token's payload is detached")
    try:
        payload = cbor.decode_list(sign1.payload)
    except cbor.CborError as exc:
        return _refuse("malformed", "the list token's payload is not CBOR this verifier reads: %s" % exc)
    if not isinstance(payload, dict):
        return _refuse("malformed", "the list token's payload is not a map")

    # PROVENANCE: sub binds the token to the uri the MSO named.
    subject = payload.get(CLAIM_SUB)
    if not isinstance(subject, str) or not subject:
        return _refuse("sub", "the list token carries no sub, so it is bound to no URI")
    if subject != expected_uri:
        return _refuse("sub_mismatch", "the MSO points at %r and this list is published for %r"
                                       % (expected_uri, subject))

    # AUTHORITY before the signature: a valid signature by a key nobody entitled is the attack.
    try:
        chain = cose.x5chain(sign1)
    except cose.CoseError as exc:
        return _refuse(SIGNER, "the list token: %s" % exc)
    leaf, why = _signer_refusal(chain, anchor, ds_leaf, certificate, now)
    if leaf is None:
        return _refuse(SIGNER, why)
    try:
        cose.verify_sign1(sign1, leaf.public_key())
    except cose.CoseError as exc:
        return _refuse("signature", "the list token's signature does not verify under its signer: %s" % exc)

    # FRESHNESS, as status.decide reads it, with exp required (12.3.6.3).
    iat, exp, ttl = payload.get(CLAIM_IAT), payload.get(CLAIM_EXP), payload.get(CLAIM_TTL)
    for label, value in (("iat", iat), ("exp", exp), ("ttl", ttl)):
        if value is not None and type(value) is not int:
            return _refuse("time", "the list token's %s is %r, not an integer" % (label, value))
    if exp is None:
        return _refuse("exp", "the list token carries no exp, and an mdoc's list must state one")
    if iat is None:
        return _refuse("iat", "the list token carries no iat, so its answer has no age")
    if now >= exp:
        return _refuse("expired", "the list token expired at %d and it is %d" % (exp, now))
    if iat > now + MAX_IAT_SKEW_SECONDS:
        return _refuse("iat_future", "the list token is dated %d, %d seconds after the current time %d and "
                                     "beyond the %d second allowance" % (iat, iat - now, now, MAX_IAT_SKEW_SECONDS))
    if ttl is not None and ttl <= 0:
        return _refuse("time", "the list token's ttl is %d, not a positive number of seconds" % ttl)
    age = max(0, now - iat)
    bound = min([b for b in (ttl, max_age_seconds) if b is not None], default=None)
    stale = bound is not None and age > bound

    # THE LIST.
    other = IDENTIFIER_LIST if mechanism == STATUS_LIST else STATUS_LIST
    if _LIST_CLAIM[other] in payload:
        return _refuse("list", "a %s token carries the %s claim (%d)" % (mechanism, other, _LIST_CLAIM[other]))
    if mechanism == STATUS_LIST:
        value, why = _status_list_value(payload.get(CLAIM_STATUS_LIST), index)
    else:
        value, why = _identifier_list_value(payload.get(CLAIM_IDENTIFIER_LIST), identifier)
    if value is None:
        return _refuse(*why)
    return Verdict(checked=True, status=value, meaning=status._MEANING.get(value), fresh=not stale,
                   stale=stale, age_seconds=age, authority=IACA, code=None,
                   reason=("status %d (%s) published %ds ago by a signer under the IACA root%s"
                           % (value, status._MEANING.get(value, "application-specific or reserved"), age,
                              "; past the %ds bound the issuer or caller set" % bound if stale else "")))


def _status_list_value(claim, index):
    """(the status at `index`, None) or (None, (code, why))."""
    if not isinstance(claim, dict):
        return None, ("status_list", "the token carries no status list (claim 65533)")
    bits, lst = claim.get("bits"), claim.get("lst")
    if type(bits) is not int or bits not in (1, 2, 4, 8):
        return None, ("bits", "the status list declares bits=%r; 1, 2, 4 or 8 are read" % (bits,))
    if type(lst) is not bytes or not lst:
        return None, ("lst", "the status list carries no lst byte string")
    try:
        array = _inflate_bounded(lst)
    except (ValueError, zlib.error) as exc:
        return None, ("lst", "the status list does not decompress: %s" % exc)
    if not array:
        return None, ("lst", "the status list is empty, so it covers no mdoc")
    try:
        return status_at(array, index, bits), None
    except (IndexError, ValueError) as exc:
        return None, ("index", str(exc))


def _identifier_list_value(claim, identifier):
    """(INVALID when `identifier` is on the list, VALID when not, None) or (None, (code, why))."""
    if not isinstance(claim, dict):
        return None, ("identifier_list", "the token carries no identifier list (claim 65530)")
    identifiers = claim.get("identifiers")
    if not isinstance(identifiers, dict):
        return None, ("identifier_list", "the identifier list's identifiers is not a map")
    if not all(type(key) is bytes and key and isinstance(value, dict) for key, value in identifiers.items()):
        return None, ("identifier_list", "the identifier list maps something other than byte-string "
                                         "identifiers to maps")
    return (status.INVALID if identifier in identifiers else status.VALID), None


# --------------------------------------------------------------------------- fetching

def decide_cwt_by_fetching(element, *, anchor, ds_leaf, fetch, now=None, max_age_seconds=None):
    """Fetch the list `element` (a `read_status_element` dict) names and decide it, or say why not.

    fetch   callable(uri, accept) -> bytes; anything it raises becomes `unreachable`.
    now     POSIX seconds, or None to read the clock once the token is in hand.

    The fetch is made only for an mdoc whose document signer chained to a configured IACA root
    (`anchor`): the uri comes from an MSO that root's signer signed, and status_fetch refuses
    any address that is not global."""
    if anchor is None:
        return _refuse("no_authority", "no IACA root reached the decision, so nothing was fetched")
    mechanism, uri = element["mechanism"], element["uri"]
    try:
        token = fetch(uri, MEDIA_TYPE[mechanism])
    except Exception as exc:  # noqa: BLE001  a fetch that fails is not an answer
        return _refuse(UNREACHABLE, "fetching %r raised %s: %s. This is NOT evidence that the mdoc is current"
                                    % (uri, type(exc).__name__, exc))
    # A body that does not begin as a COSE_Sign1 (tagged, or the bare array) is the endpoint
    # failing to hand over a list, not the issuer publishing a broken one.
    if not isinstance(token, (bytes, bytearray)) or not token or token[0] not in (0xd2, 0x84, 0xd8):
        return _refuse(UNREACHABLE, "fetching %r returned %s, not shaped like a COSE_Sign1, so no list was "
                                    "obtained" % (uri, "nothing" if not token else "%d bytes" % len(token)))
    if now is None:
        now = int(time.time())
    return decide_cwt(bytes(token), mechanism=mechanism, expected_uri=uri, anchor=anchor, ds_leaf=ds_leaf,
                      now=now, index=element["idx"], identifier=element["identifier"],
                      certificate=element["certificate"], max_age_seconds=max_age_seconds)


def _default_fetch(uri, accept):
    return status_fetch.fetch_status_list(uri, accept=accept)


def make_mdoc_resolver(fetch=None, *, max_age_seconds=None):
    """An mdoc status resolver for `Verifier(mdoc_status_resolver=...)` and `verify_response`. It
    fetches with `fetch` (callable(uri, accept) -> bytes; `status_fetch.fetch_status_list` when
    None) and decides with `decide_cwt`. ValueError for a `max_age_seconds` that is not None or a
    whole number of seconds above 0."""
    wrong = _max_age_wrong(max_age_seconds)
    if wrong:
        raise ValueError(wrong)
    fetch = _default_fetch if fetch is None else fetch

    def resolve(*, element, anchor, ds_leaf):
        return decide_cwt_by_fetching(element, anchor=anchor, ds_leaf=ds_leaf, fetch=fetch,
                                      max_age_seconds=max_age_seconds)
    resolve.reads_mdoc_status = True
    return resolve
