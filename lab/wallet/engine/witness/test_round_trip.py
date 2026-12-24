# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The engine answers polaris-oid4vp, the verifier package in this tree, over stdio.

The verifier makes a request, the engine takes it from its URL to one sealed answer, and the
verifier judges that answer. One round trip for each format, dc+sd-jwt (W1) and mso_mdoc (W2). In
between, this file opens the answer itself, with `cryptography` and the package's CBOR reader:

- the text sealed in it has the SHA-256 the engine named beside the post, and
- every claim and element about the person that it reads there is one the holder's view showed,
  with the same value, and none is missing.

The same answer is refused where another request asked for it. Both programs are this repository's,
so an answer the verifier accepts shows that the two agree. It is not outside evidence.

Needs ENGINE_INSTALL and ENGINE_IMAGE, which run.sh sets, and Docker.
"""

import base64
import contextlib
import datetime
import hashlib
import json
import os
import sys
import urllib.parse

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "packages", "polaris-oid4vp"))
from engine_process import session  # noqa: E402
from polaris_oid4vp import cbor  # noqa: E402
from polaris_oid4vp.mdoc import IacaRoot  # noqa: E402
from polaris_oid4vp.verifier import Verifier  # noqa: E402

PID, MDL, MDL_NS = "urn:eudi:pid:1", "org.iso.18013.5.1.mDL", "org.iso.18013.5.1"
ISSUER = "https://issuer.example"
NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ----------------------------------------------------------------------- certificates and signatures

def name(cn):
    return x509.Name([x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "DE"), x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])


def certificate(cn, key, issuer_cn, issuer_key, *extensions):
    """A certificate for `key`: an authority's where `cn` is `issuer_cn`, else a signer's."""
    ca = cn == issuer_cn
    usage = dict.fromkeys(("content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
                           "encipher_only", "decipher_only"), False)
    builder = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(issuer_cn)).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(NOW - datetime.timedelta(days=1)).not_valid_after(NOW + datetime.timedelta(days=30))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.KeyUsage(digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, **usage), critical=True))
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    else:
        builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(issuer_key, hashes.SHA256())


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def pem(certificate_or_key):
    if isinstance(certificate_or_key, x509.Certificate):
        return certificate_or_key.public_bytes(serialization.Encoding.PEM)
    return certificate_or_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())


def es256(key, signed):
    r, s = decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


REQUEST_CA, REQUEST_KEY, ISSUER_CA, ISSUER_KEY = (new_key() for _ in range(4))
REQUEST_ANCHOR = certificate("Request CA", REQUEST_CA, "Request CA", REQUEST_CA)
REQUEST_LEAF = certificate("Verifier", REQUEST_KEY, "Request CA", REQUEST_CA)
ISSUER_ANCHOR = certificate("Issuer CA", ISSUER_CA, "Issuer CA", ISSUER_CA)
PID_SIGNER = certificate("PID Signer", ISSUER_KEY, "Issuer CA", ISSUER_CA, (
    x509.SubjectAlternativeName([x509.UniformResourceIdentifier(ISSUER)]), False))
# The extensions ISO/IEC 18013-5 asks of a document signer. Nothing answers at the CRL's address.
MDL_SIGNER = certificate(
    "Document Signer", ISSUER_KEY, "Issuer CA", ISSUER_CA,
    (x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.0.18013.5.1.2")]), True),
    (x509.IssuerAlternativeName([x509.UniformResourceIdentifier(ISSUER)]), False),
    (x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(ISSUER + "/crl")], None, None, None)]), False))


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


# ----------------------------------------------------------------------- the two credentials

def issue_sd_jwt(holder, key=ISSUER_KEY, signer=PID_SIGNER):
    """Three disclosures, one of an object, and one claim the credential always shows."""
    disclosures = [b64(json.dumps(["salt%d" % i, *claim]).encode()) for i, claim in enumerate((
        ("given_name", "Erika"), ("family_name", "Mustermann"), ("address", {"locality": "K\u00f6ln", "country": "DE"})))]
    header = {"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [base64.b64encode(der(signer)).decode()]}
    payload = {"iss": ISSUER, "vct": PID, "iat": int(NOW.timestamp()), "issuing_country": "DE", "_sd_alg": "sha-256",
               "_sd": [b64(hashlib.sha256(d.encode()).digest()) for d in disclosures], "cnf": {"jwk": holder}}
    signed = b64(json.dumps(header).encode()) + "." + b64(json.dumps(payload).encode())
    return "~".join([signed + "." + b64(es256(key, signed.encode())), *disclosures, ""])


ELEMENTS = {"family_name": "Mustermann", "birth_date": cbor.Tagged(1004, "1971-09-01"), "age_over_21": True,
            "portrait": bytes(range(250, 256)), "age_in_years": 55}


def issue_mdoc(holder, key=ISSUER_KEY, signer=MDL_SIGNER, elements=None):
    """An mDL with ELEMENTS, or with `elements`, base64url."""
    items = [cbor.tag24(cbor.encode({"digestID": i, "random": os.urandom(32), "elementIdentifier": element, "elementValue": value}))
             for i, (element, value) in enumerate((elements or ELEMENTS).items())]

    def moment(days):
        return cbor.Tagged(0, (NOW + datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    mso = cbor.encode({
        "version": "1.0", "digestAlgorithm": "SHA-256", "docType": MDL,
        "valueDigests": {MDL_NS: {i: hashlib.sha256(item.raw).digest() for i, item in enumerate(items)}},
        "deviceKeyInfo": {"deviceKey": {1: 2, -1: 1, -2: unb64(holder["x"]), -3: unb64(holder["y"])}},
        "validityInfo": {"signed": moment(-1), "validFrom": moment(-1), "validUntil": moment(20)}})
    protected, payload = cbor.encode({1: -7}), cbor.tag24(mso).raw
    signature = es256(key, cbor.encode(["Signature1", protected, b"", payload]))
    return b64(cbor.encode({"nameSpaces": {MDL_NS: items}, "issuerAuth": [protected, {33: der(signer)}, payload, signature]}))


# ----------------------------------------------------------------------- the witness

def opened(jwe, key):
    """The text sealed in a compact JWE under ECDH-ES (RFC 7518 section 4.6) and AES-GCM."""
    head, no_key, iv, sealed, tag = jwe.split(".")
    header = json.loads(unb64(head))
    assert (header["alg"], no_key) == ("ECDH-ES", "")
    x, y = (int.from_bytes(unb64(header["epk"][c]), "big") for c in ("x", "y"))
    secret = key.exchange(ec.ECDH(), ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key())
    bits = {"A128GCM": 128, "A256GCM": 256}[header["enc"]]
    info = b"".join(len(part).to_bytes(4, "big") + part for part in (header["enc"].encode(), b"", b"")) + bits.to_bytes(4, "big")
    secret = ConcatKDFHash(hashes.SHA256(), bits // 8, info).derive(secret)
    return AESGCM(secret).decrypt(unb64(iv), unb64(sealed) + unb64(tag), head.encode())


def shown(view):
    """Every claim and value of a view's one credential, by path, and what it lists by name only."""
    credential, = view["credentials"]
    values = {}
    for claim in credential["asked"]:
        values[tuple(claim["path"])], = claim["values"]
    for claim in credential["bundled"] + credential["always"]:
        assert values.setdefault(tuple(claim["path"]), claim["value"]) == claim["value"]
    return values, set(credential["technical"])


def leaves(value, path=()):
    if not isinstance(value, dict):
        return {path: value}
    return {at: leaf for key, member in value.items() for at, leaf in leaves(member, path + (key,)).items()}


def read_sd_jwt(presentation):
    """What a verifier can read of the person in an SD-JWT VC: the payload's claims and each disclosure."""
    issuer_jwt, *disclosures, _ = presentation.split("~")
    claims = json.loads(unb64(issuer_jwt.split(".")[1]))
    claims.update(json.loads(unb64(d))[1:] for d in disclosures)
    return leaves({key: value for key, value in claims.items() if key not in ("_sd", "_sd_alg")})


def read_mdoc(presentation):
    """What a verifier can read of the person in a DeviceResponse, values in the JSON of RFC 8949 section 6.1."""
    document, = cbor.decode(unb64(presentation))["documents"]
    values = {}
    for namespace, items in document["issuerSigned"]["nameSpaces"].items():
        for item in map(lambda one: cbor.decode(one.inner), items):
            value = item["elementValue"]
            value = value.value if isinstance(value, cbor.Tagged) else b64(value) if isinstance(value, bytes) else value
            assert values.setdefault((namespace, item["elementIdentifier"]), value) is value
    return values


# ----------------------------------------------------------------------- the round trip

ADDRESSES = {"request_uri": "https://verifier.example/request", "response_uri": "https://verifier.example/response",
             "redirect_uri": "https://verifier.example/done"}
W1 = {"format": "dc+sd-jwt", "type": PID, "issue": issue_sd_jwt, "read": read_sd_jwt, "refused": "nonce",
      "leaves": 4,  # the two asked for, address.country beside one of them, and issuing_country
      "verifier": {"issuer_trust_anchors": [ISSUER_ANCHOR], "vct_values": [PID],
                   "claims": ["given_name", ["address", "locality"]]}}
W2 = {"format": "mso_mdoc", "type": MDL, "issue": issue_mdoc, "read": read_mdoc, "leaves": 4, "refused": "device_signature",
      "verifier": {"credential_format": "mso_mdoc", "doctype_value": MDL, "iaca_roots": [IacaRoot(ISSUER_ANCHOR, [MDL])],
                   "claims": [[MDL_NS, element] for element in ("birth_date", "age_over_21", "portrait", "age_in_years")]}}


def form(event):
    return {key: value for key, (value,) in urllib.parse.parse_qs(unb64(event["body"]).decode(), strict_parsing=True).items()}


def verifier_for(w):
    return Verifier(client_cert_pem=pem(REQUEST_LEAF), client_key_pem=pem(REQUEST_KEY), **ADDRESSES, **w["verifier"])


class Exchange:
    """One request of `verifier`, taken through an engine session a stage at a time."""

    def __init__(self, w, op, event):
        self.w, self.op, self.event = w, op, event
        self.verifier = verifier_for(w)
        self.asked, _ = self.verifier.new_request()

    def bring_in(self):
        """A credential issued to a key the engine made."""
        self.op("provision-begin", format=self.w["format"], type=self.w["type"])
        made = self.event("holder-key")
        self.op("provision-finish", ref=made["ref"], credential=self.w["issue"](made["public_jwk"]))
        self.event("provisioned")

    def select(self):
        """From the URL to the holder's view."""
        self.op("unlock")
        parameters = self.verifier.authorization_request_params(self.asked)
        self.op("open", url="haip-vp://authorize?" + urllib.parse.urlencode(parameters))
        fetch = self.event("fetch")
        assert fetch["url"] == parameters["request_uri"]
        jar = self.verifier.request_object(self.asked.state, **form(fetch))
        self.op("fetched", status=200, headers=[["Content-Type", "application/oauth-authz-req+jwt"]], body=b64(jar.encode()))
        self.view = self.event("view")

    def consent(self):
        self.op("grant", digest=self.view["digest"])

    def seal(self):
        """The one form the engine posts."""
        self.post = self.event("post")
        assert (self.post["method"], self.post["url"]) == ("POST", ADDRESSES["response_uri"])
        self.answer = form(self.post)
        assert set(self.answer) == {"response"}

    def open_and_verify(self):
        """The verifier's verdict on it, and where that sends the holder."""
        status, reply, verdict = self.verifier.handle_direct_post(self.answer)
        assert status == 200 and verdict.authentic, "%s: %s" % (verdict.code, verdict.reason)
        self.op("posted", status=status, headers=[["Content-Type", "application/json"]], body=b64(json.dumps(reply).encode()))
        assert self.event("redirect")["uri"] == reply["redirect_uri"]


@contextlib.contextmanager
def exchange(w, directory):
    """An Exchange over an engine session of its own; `directory` is new and holds the request anchor."""
    (directory / "anchors.pem").write_bytes(pem(REQUEST_ANCHOR))
    with session(str(directory)) as (op, event):
        yield Exchange(w, op, event)


@pytest.mark.parametrize("w", [W1, W2], ids=["W1", "W2"])
def test_round_trip(w, tmp_path):
    with exchange(w, tmp_path) as run:
        run.bring_in()
        run.select()
        run.consent()
        run.seal()

        text = opened(run.answer["response"], run.asked.enc_key)
        assert b64(hashlib.sha256(text).digest()) == run.post["plaintext_sha256"]
        sealed = json.loads(text)
        assert (set(sealed), sealed["state"]) == ({"vp_token", "state"}, run.asked.state)
        (presentation,), = sealed["vp_token"].values()
        values, technical = shown(run.view["view"])
        assert len(values) == w["leaves"]
        assert {path: value for path, value in w["read"](presentation).items() if path[0] not in technical} == values

        # Another request of the same kind, given this one's key and state, still has its own nonce.
        # The acceptance below is of the same answer, so the nonce is what refuses it here.
        other = verifier_for(w)
        second, _ = other.new_request()
        assert other.handle_direct_post(run.answer)[0] == 400
        second.enc_key, second.state = run.asked.enc_key, run.asked.state
        status, _, refused = other.handle_direct_post(run.answer)
        assert (status, refused.code) == (400, w["refused"]), refused.reason

        run.open_and_verify()
