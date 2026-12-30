# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""cli.py -- `polaris-oid4vp keygen`, `polaris-oid4vp serve` and `polaris-oid4vp verdict`.

Installing this package used to leave you with a library and no way to run a verifier.
Standing one up meant writing the PKI, constructing a `Verifier` and calling `serve()`
yourself, and the only worked example was a 200-line drill inside the repository, which is
the thing a product boundary exists to make unnecessary.

**`keygen` is the half that is not obvious.** The High Assurance profile pins
`client_id_prefix=x509_hash`, and the conformance suite refuses two shapes of certificate
that look perfectly reasonable:

  * a SELF-SIGNED leaf. "Leaf certificate in x5c chain must not be self-signed."
  * the registered TRUST ANCHOR included in the chain. "Trust anchor certificate must not be
    included in x5c chain."

So the leaf needs an issuer, the issuer is registered out of band, and the chain carries the
leaf alone. Each of those cost a failed conformance run to discover, and a command that
produces the right shape is worth more than a paragraph saying what the right shape is. A
`client.pem` from a public authority may hold the leaf's intermediates after it: `serve` sends
them in `x5c` in that order, for a wallet that trusts only the root.

    polaris-oid4vp keygen --out ./pki --host verifier.example
    polaris-oid4vp serve --pki ./pki --port 9443

`keygen` prints the `client_id` it produced and the path to the anchor a conformance suite
wants registered. `serve` prints the two URLs a wallet is pointed at.

THE KEYS IT MAKES ARE FOR TESTING. A deployment's request-signing certificate comes from
whatever authority its ecosystem trusts, not from a subcommand.
"""
import argparse
import datetime
import ipaddress
import json
import os
import pathlib
import sys
import tempfile
import threading
import time
import urllib.parse

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    _HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    _HAVE_CRYPTO = False

from .age import AgeVerifier, answer_over, load_age_roots
from .jwe import _loads_depth_bounded
from .mdoc import IacaRoot, dc_api_origin
from .sdjwt import (TRANSACTION_DATA_SCOPES, _es256_public_key, _not_an_es256_verification_key,
                    b64u_decode)
from .serve import (AGE_PAGE_PATH, CONTROL_PATH, DC_API_PAGE_PATH, REQUEST_PATH, RESPONSE_PATH, about_request,
                    control_token_problem, cors_origins_of, serve)
from .status import signer_refused_said
from .verifier import (CREDENTIAL_FORMATS, MDOC_FORMAT, SD_JWT_FORMAT, VERIFIER_INFO_PROFILES,
                       Verifier, claim_query, dc_api_client_metadata_of, mdoc_claim_query, operator_text,
                       logged_line, transaction_data_entries, verifier_info_entries,
                       verify_response, written_reason)

#: What `keygen` writes and `serve` reads. Four files, named for what they are rather than
#: for the order somebody happened to generate them in.
FILES = {
    "anchor": "anchor.pem",          # register THIS with the conformance suite
    "client_cert": "client.pem",     # the leaf, then any intermediates: all of it goes in x5c
    "client_key": "client-key.pem",
    "tls_cert": "tls.pem",           # the listener's certificate; may be self-signed
    "tls_key": "tls-key.pem",
}

#: The schemes `serve --once` prints a launch link for, the same query behind each. `openid4vp://`
#: is OpenID4VP 1.0's own (section 9); `haip-vp://` is HAIP 1.0's (section 5.1, which leaves it a
#: MAY); `eu-eaap://` is the one ETSI TS 119 472-2 mandates (clause 6.4.1, requirement
#: OIDFVP-HAIP-REDIRECTS-03), and WE BUILD CS-02 v1.2 has a verifier support it beside
#: `openid4vp://`.
LAUNCH_SCHEMES = ("openid4vp", "haip-vp", "eu-eaap")

#: How many requests may be outstanding at once when `--control-token-file` lets a caller start them:
#: the 65th is answered 429 until one is answered or expires. Whoever holds the token cannot make
#: the verifier hold more.
CONTROL_OUTSTANDING_LIMIT = 64

#: How many finished requests (answered, or no longer outstanding without an answer) the control
#: endpoint started `GET /control/request/{n}` keeps a record of (2026-11-18): at each start the
#: oldest beyond these are dropped, and a read of one is then 404. The record of an outstanding
#: request is never dropped, and at most CONTROL_OUTSTANDING_LIMIT are outstanding.
CONTROL_FINISHED_KEPT = CONTROL_OUTSTANDING_LIMIT


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


#: The name `keygen` and `serve` use when `--host` names none: the address the listener binds by
#: default. The name localhost, the default before, is one a client may resolve to ::1 first,
#: where the listener does not listen (2026-11-19).
DEFAULT_HOST = "127.0.0.1"
IPV6_HOST = "polaris-oid4vp: --host %s is an IPv6 address; use a name or an IPv4 address such as 127.0.0.1"
#: serve's, which also names the way through a front: --public-base-url makes the origin instead.
IPV6_HOST_SERVE = IPV6_HOST + "; or, behind a proxy or tunnel, give --public-base-url"


def _ipv6_host(host):
    """Whether `host` is an IPv6 address, bracketed or not. serve's listener is IPv4 (binding
    ::1 fails), so nothing of ours answers on an IPv6 address: an origin made from one reaches
    serve only through a front, and --public-base-url names a front's origin. Unbracketed,
    https://::1:PORT has no host at all."""
    try:
        return ipaddress.ip_address(host.strip("[]")).version == 6
    except ValueError:
        return False


def _subject_alt_name(host):
    """`host` as a certificate names it: an IP address as an iPAddress, any other name as a
    dNSName (RFC 5280, 4.2.1.6). Python's ssl module, checking the name of an address it
    connects to, matches it against iPAddress entries only, so an address written as a dNSName
    names nothing it accepts (test_cli.KeygenHeldOutTests)."""
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def _dns_form(name):
    """A DNS name as it is compared: lower case, a U-label as its A-label (RFC 6125, 6.4.2). A
    final dot stays, as Python's ssl keeps it: verifier.example. and verifier.example differ."""
    try:
        return name.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return name.lower()


def certificate_names(certificate, host):
    """Whether the subjectAltName of `certificate` names `host`, compared as Python's ssl compares
    them with check_hostname on and the common-name fallback off: an IP address with the
    iPAddress entries, as an address; any other name with the dNSName entries without regard to
    case, where a `*` that is the whole leftmost label of an entry with at least two more labels
    stands for exactly one label (RFC 6125, 6.4.1 and 6.4.3). The subject's common name is not
    read; keygen writes a subjectAltName."""
    try:
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        return address in names.get_values_for_type(x509.IPAddress)
    host = _dns_form(host)
    for entry in names.get_values_for_type(x509.DNSName):
        entry = _dns_form(entry)
        if entry == host:
            return True
        first, _, rest = host.partition(".")
        if entry.startswith("*.") and "." in entry[2:] and first and rest == entry[2:]:
            return True
    return False


def _named_hosts(certificate):
    """What a certificate's subjectAltName names, for a message: its addresses and DNS names."""
    try:
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return ([str(a) for a in names.get_values_for_type(x509.IPAddress)]
            + names.get_values_for_type(x509.DNSName))


def keygen(out: pathlib.Path, host: str) -> dict:
    """A CA, a leaf it signs, and a self-signed certificate for the listener."""
    if not _HAVE_CRYPTO:
        raise RuntimeError("polaris-oid4vp requires the cryptography package")
    out.mkdir(parents=True, exist_ok=True)
    now = _now()

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "polaris-oid4vp test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True,
                                       False, False), critical=True)
          # Key identifiers, which RFC 5280 (4.2.1.1, 4.2.1.2) has every conforming CA put on
          # its own certificate and on each one it signs. Multipaz's trust manager finds a CA by
          # them and skipped this one without ("Skipping certificate without SKI"), so it refused
          # the request (lab/interop/multipaz, 2026-10-04).
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                         critical=False)
          .sign(ca_key, hashes.SHA256()))

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
            .issuer_name(ca_name)
            .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([_subject_alt_name(host)]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False,
                                         decipher_only=False), critical=True)
            # digitalSignature, because this leaf's ONLY job is signing the request
            # object. Omitted until v9.465 and nothing here noticed: the OpenID
            # Foundation conformance suite ran eleven modules clean against a leaf
            # carrying no KeyUsage at all. An unmodified walt.id Wallet API v2 refused
            # it on sight -- "Certificate does not contain client Key Usage
            # 'digitalSignature'" -- which is the first thing this package has been
            # told by an implementation that did not come from this repository.

            .sign(ca_key, hashes.SHA256()))

    tls_key = ec.generate_private_key(ec.SECP256R1())
    tls_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    tls = (x509.CertificateBuilder().subject_name(tls_name).issuer_name(tls_name)
           .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(now - datetime.timedelta(days=1))
           .not_valid_after(now + datetime.timedelta(days=90))
           .add_extension(x509.SubjectAlternativeName([_subject_alt_name(host)]), critical=False)
           # serverAuth, because Apple's TLS policy refuses a server certificate without it, even
           # one the client trusts explicitly: the EU iOS OpenID4VP library's wallet could fetch
           # the request object only by pinning this certificate around the policy
           # (lab/interop/eudi-ios, 2026-10-04).
           .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
           .sign(tls_key, hashes.SHA256()))

    def write(name, data, mode=0o644):
        # Each file is created with its mode (2026-11-18), a key 0600 from its first byte, never
        # written and then narrowed. Whatever is at the path goes first, so a re-run replaces the
        # file and a link left there is removed rather than written through (O_EXCL refuses to
        # follow one). fchmod then sets the mode exactly, whatever the umask took from it.
        path = out / FILES[name]
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "wb") as fh:
            if os.name == "posix":
                os.fchmod(fh.fileno(), mode)
            fh.write(data)
        return path

    write("anchor", ca.public_bytes(serialization.Encoding.PEM))
    write("client_cert", leaf.public_bytes(serialization.Encoding.PEM))
    write("client_key", leaf_key.private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()), 0o600)
    write("tls_cert", tls.public_bytes(serialization.Encoding.PEM))
    write("tls_key", tls_key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()), 0o600)
    return {"out": out, "host": host}


def parse_claim(text, credential_format=SD_JWT_FORMAT):
    """`--claim`: a name (`given_name`), a dotted path of object keys (`age_equal_or_over.18`)
    or a JSON array of keys (`["address","locality"]`), optionally `=VALUE` (JSON: `=true`,
    `=18`, `="DE"`; anything else is taken as a string) for the value the request accepts.
    For an mso_mdoc query the path is a namespace and an element, which only the JSON array
    can spell: a namespace has dots of its own."""
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise ValueError("--claim %s: a JSON path needs its closing ]" % text)
        path_text, rest = text[:end + 1], text[end + 1:]
        try:
            path = json.loads(path_text)
        except ValueError as exc:
            raise ValueError("--claim %s: the path is not JSON (%s)" % (text, exc)) from None
        if rest and not rest.startswith("="):
            raise ValueError("--claim %s: after the JSON path only =VALUE may follow" % text)
        value_text, has_value = rest[1:], bool(rest)
    else:
        path_text, sep, value_text = text.partition("=")
        path, has_value = path_text.split("."), bool(sep)
    claim = {"path": path}
    if has_value:
        try:
            value = json.loads(value_text)
        except ValueError:
            value = value_text
        claim["values"] = [value]
    try:
        # Refuses here what the verifier would refuse at startup.
        (mdoc_claim_query if credential_format == MDOC_FORMAT else claim_query)(claim)
    except ValueError as exc:
        raise ValueError("--claim %s: %s" % (text, exc)) from None
    return claim


def verifier_from(pki: pathlib.Path, host: str, port: int, issuer_jwks=None,
                  issuer_trust_anchors=None, public_base_url=None, claims=None,
                  vct_values=None, verifier_info=None, credential_query_id=None,
                  verifier_info_profile=None, credential_format=None, doctype_value=None,
                  iaca_roots=None, dc_api_client_metadata=None, status_resolver=None,
                  require_status=False, mdoc_status_resolver=None) -> Verifier:
    # A verifier behind a reverse proxy or a tunnel reaches wallets at a public origin that is
    # not its own host:port; the HAIP request_uri and response_uri must advertise that origin.
    base = public_base_url.rstrip("/") if public_base_url else "https://%s:%d" % (host, port)
    if credential_format == MDOC_FORMAT:
        # An mdoc's issuer is held to the IACA roots. An SD-JWT VC's issuer keys and anchors are
        # handed over only when given, and the verifier then refuses them.
        trust = {"credential_format": MDOC_FORMAT, "doctype_value": doctype_value,
                 "iaca_roots": list(iaca_roots or [])}
        trust.update({name: given for name, given in (("issuer_jwks", issuer_jwks),
                                                      ("issuer_trust_anchors", issuer_trust_anchors))
                      if given})
    else:
        trust = {"issuer_jwks": issuer_jwks or [], "issuer_trust_anchors": issuer_trust_anchors or []}
        trust.update({name: given for name, given in (("credential_format", credential_format),
                                                      ("doctype_value", doctype_value),
                                                      ("iaca_roots", iaca_roots))
                      if given is not None})
    return Verifier(
        client_cert_pem=(pki / FILES["client_cert"]).read_bytes(),
        client_key_pem=(pki / FILES["client_key"]).read_bytes(),
        request_uri=base + REQUEST_PATH,
        response_uri=base + RESPONSE_PATH,
        **trust,
        **({"claims": claims} if claims else {}),
        **({"vct_values": vct_values} if vct_values else {}),
        **({"verifier_info": verifier_info} if verifier_info is not None else {}),
        **({"credential_query_id": credential_query_id} if credential_query_id is not None else {}),
        **({"verifier_info_profile": verifier_info_profile}
           if verifier_info_profile is not None else {}),
        **({"dc_api_client_metadata": dc_api_client_metadata}
           if dc_api_client_metadata is not None else {}),
        **({"status_resolver": status_resolver} if status_resolver is not None else {}),
        **({"mdoc_status_resolver": mdoc_status_resolver} if mdoc_status_resolver is not None else {}),
        **({"require_status": True} if require_status else {}))


def _load_trust_anchors(paths):
    """Each file holds one or more PEM certificates, every one an issuer trust anchor.

    HAIP 1.0 has an SD-JWT VC issuer sign with its certificate in `x5c`, and the library has
    verified such chains against configured anchors since it was written; until 2026-09-27
    this command could not configure one, so no HAIP issuer's credential could be verified
    by `serve` (found issuing into walt.id and Credo, lab/strategy/005/)."""
    from cryptography.x509 import load_pem_x509_certificates
    anchors = []
    for path in paths or []:
        try:
            anchors.extend(load_pem_x509_certificates(pathlib.Path(path).read_bytes()))
        except (OSError, ValueError) as exc:
            raise SystemExit("polaris-oid4vp: --issuer-trust-anchor %s is not a readable PEM "
                             "certificate file: %s" % (path, exc))
    return anchors


#: The members of one `--status-anchor` entry, every one required and no other read.
STATUS_ANCHOR_MEMBERS = ("credential_anchor", "status_uri_prefix", "status_anchor", "why")


def _load_status_anchors(path):
    """`--status-anchor FILE`: a JSON array of entries, each {"credential_anchor": PEM path,
    "status_uri_prefix": https URI ending in /, "status_anchor": PEM path, "why": text}, as a
    `status.AnchoredAuthority`. A PEM path is read relative to FILE's directory and holds exactly
    one certificate. ValueError says which entry and what is wrong with it. (authority, the
    number of entries, each entry's credential anchor as the authority matches it: the SHA-256
    of its DER.)"""
    from cryptography.x509 import load_pem_x509_certificates
    from .status import AnchoredAuthority, _der_sha256
    folder = pathlib.Path(path).parent
    try:
        entries = _loads_depth_bounded(pathlib.Path(path).read_text(encoding="utf-8"),
                                       "file", finite=True)
    except (OSError, ValueError) as exc:
        raise ValueError("--status-anchor %s is not a readable JSON file: %s" % (path, exc)) from None
    if not isinstance(entries, list) or not entries:
        raise ValueError("--status-anchor %s is not a non-empty JSON array of entries" % path)
    authority = AnchoredAuthority()
    named = []
    for number, entry in enumerate(entries, start=1):
        where = "--status-anchor %s entry %d" % (path, number)
        if not isinstance(entry, dict) or set(entry) != set(STATUS_ANCHOR_MEMBERS):
            raise ValueError("%s is not an object of exactly %s" % (where, ", ".join(STATUS_ANCHOR_MEMBERS)))
        anchors = {}
        for member in ("credential_anchor", "status_anchor"):
            given = entry[member]
            if not isinstance(given, str) or not given:
                raise ValueError("%s: %s is not a file name" % (where, member))
            try:
                certificates = load_pem_x509_certificates((folder / given).read_bytes())
            except (OSError, ValueError) as exc:
                raise ValueError("%s: %s %s is not a readable PEM certificate file: %s"
                                 % (where, member, given, exc)) from None
            if len(certificates) != 1:
                raise ValueError("%s: %s %s holds %d certificates, and an anchor is one"
                                 % (where, member, given, len(certificates)))
            anchors[member] = certificates[0]
        try:
            authority.state(credential_anchor=anchors["credential_anchor"],
                            status_uri_prefix=entry["status_uri_prefix"],
                            status_anchor=anchors["status_anchor"], why=entry["why"])
        except ValueError as exc:
            raise ValueError("%s: %s" % (where, exc)) from None
        named.append(_der_sha256(anchors["credential_anchor"]))
    prefixes = [entry[1] for entry in authority._entries]
    return authority, len(entries), named, prefixes


#: What a same-key grant says it rests on, in the verdict and the startup line.
SAME_KEY_WHY = ("the operator stated this prefix with --status-same-key-prefix, and the list "
                "verifies under the exact key that verified the credential")


def _routed(same_key_authority, same_key_resolver, other_resolver):
    """One resolver over two: a status URI under the same-key prefix goes to `same_key_resolver`,
    any other to `other_resolver`. With no prefix overlapping an anchored entry's (a startup
    stop), a URI is under at most one of them, so the route decides nothing the authorities
    would not. Declares, and hands on, what each declares."""
    def resolve(*, uri, idx, issuer, credential_anchor=None, credential_leaf=None,
                credential_key=None):
        chosen = same_key_resolver if same_key_authority.covers(uri) else other_resolver
        extra = {}
        if getattr(chosen, "takes_credential_anchor", False) is True:
            extra.update(credential_anchor=credential_anchor, credential_leaf=credential_leaf)
        if getattr(chosen, "takes_credential_key", False) is True:
            extra["credential_key"] = credential_key
        return chosen(uri=uri, idx=idx, issuer=issuer, **extra)
    resolve.takes_credential_anchor = True
    resolve.takes_credential_key = True
    return resolve


def _status_max_age(given):
    """`--status-max-age` as whole seconds above 0, or None when it was not given. ValueError for
    anything else."""
    if given is None:
        return None
    if not (given.isascii() and given.isdigit() and int(given) > 0):
        raise ValueError("--status-max-age is %r; it takes a whole number of seconds above 0" % given)
    return int(given)


def _mdoc_status_options(args):
    """(mdoc_status_resolver, require_status, max_age) for serve's `--mdoc-status`,
    `--require-status` and `--status-max-age` beside `--format mso_mdoc`; (None, False, None)
    without `--mdoc-status`. The resolver is `mdoc_status.make_mdoc_resolver` with its default
    fetch, `status_fetch.fetch_status_list`: the MSO names a status list or an identifier list
    (ISO/IEC 18013-5 12.3.6), and a list counts only when its signer chains to the IACA root the
    document signer chained to. The conformance drill builds its mdoc verifier with this helper,
    so the status read it measures is the one serve builds.

    ValueError for --require-status or --status-max-age without --mdoc-status (no mdoc status is
    read, so --require-status would refuse every presentation), or a maximum age that is not a
    whole number of seconds above 0."""
    if not args.mdoc_status:
        given = [flag for flag, on in (("--require-status", args.require_status),
                                       ("--status-max-age", args.status_max_age is not None)) if on]
        if given:
            raise ValueError("%s with --format %s needs --mdoc-status: without it no mdoc status is "
                             "read%s" % (" and ".join(given), MDOC_FORMAT,
                                         ", and every presentation would be refused"
                                         if args.require_status else ""))
        return None, False, None
    from .mdoc_status import make_mdoc_resolver
    max_age = _status_max_age(args.status_max_age)
    return make_mdoc_resolver(max_age_seconds=max_age), bool(args.require_status), max_age


def _status_options(args, trust_anchors=()):
    """(status_resolver, require_status, entries, max_age, unchecked) for `--status-anchor`,
    `--status-same-key-prefix`, `--require-status` and `--status-max-age`: (None, False, 0, None,
    (0, [])) without them. `trust_anchors` are the --issuer-trust-anchor certificates.

    ValueError for a requirement nothing can meet: --require-status or --status-max-age with
    neither status flag; a same-key prefix `status.SameKeyAuthority` refuses, or one that
    overlaps an anchored entry's prefix (a list signed with the credential's own key must not
    pass around a revocation CA the operator stated there); --status-anchor beside --issuer-jwks
    with no --issuer-trust-anchor (an issuer trusted by a bare key has no anchor for an entry to
    name, so those entries would never be checked); a file none of whose entries names an
    --issuer-trust-anchor; a maximum age that is not a whole number of seconds above 0. Without
    a same-key prefix also --require-status beside --issuer-jwks, or beside an
    --issuer-trust-anchor no entry names (every presentation from such an issuer would be
    refused); with one, that issuer's status can be checked on the same-key basis.

    `unchecked` is (the entries that name no --issuer-trust-anchor, the subjects of the anchors
    no entry names, or [] with a same-key prefix), for the caller to say."""
    same_key_prefix = getattr(args, "status_same_key_prefix", None)
    if args.require_status and not (args.status_anchor or same_key_prefix):
        raise ValueError("--require-status needs --status-anchor or --status-same-key-prefix: "
                         "without one no status list is read, and every presentation would be "
                         "refused")
    if args.status_max_age is not None and not (args.status_anchor or same_key_prefix):
        raise ValueError("--status-max-age needs --status-anchor or --status-same-key-prefix: "
                         "without one no status list is read")
    if not (args.status_anchor or same_key_prefix):
        return None, False, 0, None, (0, [])
    from .status import SameKeyAuthority, _der_sha256, make_resolver, same_place
    from .status_fetch import fetch_status_list
    same_key = None
    if same_key_prefix:
        try:
            same_key = SameKeyAuthority(same_key_prefix, SAME_KEY_WHY)
        except ValueError as exc:
            raise ValueError("--status-same-key-prefix %s: %s" % (same_key_prefix, exc)) from None
    if args.status_anchor and args.issuer_jwks and not args.issuer_trust_anchor:
        raise ValueError("--status-anchor beside --issuer-jwks needs --issuer-trust-anchor: an "
                         "entry names the anchor an issuer's x5c chain ends at, and an issuer "
                         "trusted by a bare key has none, so no status would ever be checked")
    if args.issuer_jwks and args.require_status and same_key is None:
        raise ValueError("--require-status with --issuer-jwks would refuse every presentation "
                         "from an issuer trusted by a bare key: an entry names an x5c anchor, so "
                         "that issuer's status is never read. Trust it with --issuer-trust-anchor, "
                         "or leave out --require-status")
    max_age = _status_max_age(args.status_max_age)
    same_key_resolver = (None if same_key is None else
                         make_resolver(same_key, fetch_status_list, max_age_seconds=max_age,
                                       same_key=True))
    if not args.status_anchor:
        return same_key_resolver, bool(args.require_status), 0, max_age, (0, [])
    authority, entries, named, prefixes = _load_status_anchors(args.status_anchor)
    if same_key is not None:
        for number, prefix in enumerate(prefixes, start=1):
            if same_place(same_key.prefix, prefix):
                raise ValueError("--status-same-key-prefix %s overlaps the status_uri_prefix of "
                                 "--status-anchor %s entry %d: a list there must be signed under "
                                 "that entry's status anchor, and a list signed with the "
                                 "credential's own key would pass around it"
                                 % (same_key_prefix, args.status_anchor, number))
    trusted = [(_der_sha256(cert), cert) for cert in trust_anchors]
    trusted_ids = {anchor_id for anchor_id, _ in trusted}
    dead = sum(1 for anchor_id in named if anchor_id not in trusted_ids)
    if dead == len(named):
        raise ValueError("--status-anchor %s: no entry names an --issuer-trust-anchor, so no "
                         "status would ever be checked: an entry applies to an issuer whose x5c "
                         "chain ends at its credential_anchor, and that anchor must be one this "
                         "command trusts" % args.status_anchor)
    unnamed = [cert.subject.rfc4514_string() for anchor_id, cert in trusted
               if anchor_id not in set(named)] if same_key is None else []
    if unnamed and args.require_status:
        raise ValueError("--require-status would refuse every presentation from an issuer whose "
                         "chain ends at %s: no --status-anchor entry names %s. Name %s in an "
                         "entry, or leave out --require-status"
                         % ("; ".join(unnamed), "it" if len(unnamed) == 1 else "them",
                            "it" if len(unnamed) == 1 else "each"))
    anchored = make_resolver(authority, fetch_status_list, max_age_seconds=max_age)
    resolver = (anchored if same_key is None
                else _routed(same_key, same_key_resolver, anchored))
    return (resolver,
            bool(args.require_status), entries, max_age, (dead, unnamed))


def _load_iaca_roots(paths, doctypes):
    """Each file holds one or more PEM certificates, every one an IACA root trusted for
    `doctypes`. A file that does not read, or a certificate `IacaRoot` refuses (one that is not
    a CA, one carrying an extension that does not parse), stops the command."""
    from cryptography.x509 import load_pem_x509_certificates
    roots = []
    for path in paths or []:
        try:
            certificates = load_pem_x509_certificates(pathlib.Path(path).read_bytes())
        except (OSError, ValueError) as exc:
            raise SystemExit("polaris-oid4vp: --iaca-root %s is not a readable PEM certificate "
                             "file: %s" % (path, exc))
        for certificate in certificates:
            try:
                roots.append(IacaRoot(certificate, doctypes))
            except ValueError as exc:
                raise SystemExit("polaris-oid4vp: --iaca-root %s: %s" % (path, exc))
    return roots


def _load_issuer_jwks(path):
    """The keys of --issuer-jwks: a JWK Set ({"keys": [...]}), a list of JWKs, or one JWK.
    Anything else is refused before the listener starts (2026-10-01): a file that did not parse
    was a traceback, and a `keys` that is not a list was read one character at a time, so the
    verifier started with no key and said nothing."""
    try:
        doc = json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError) as exc:
        raise SystemExit("polaris-oid4vp: --issuer-jwks %s is not a readable JSON file: %s" % (path, exc))
    keys = doc.get("keys", [doc]) if isinstance(doc, dict) else doc
    if not (isinstance(keys, list) and all(isinstance(k, dict) for k in keys)):
        raise SystemExit("polaris-oid4vp: --issuer-jwks %s is not a JWK Set, a list of JWKs or "
                         "one JWK" % path)
    return keys


def _verifies_es256(jwk):
    """Whether the verifier would check an issuer signature under this configured JWK."""
    if _not_an_es256_verification_key(jwk):
        return False
    try:
        _es256_public_key(jwk)
    except ValueError:
        return False
    return True


def _cmd_keygen(args) -> int:
    if _ipv6_host(args.host):
        print(IPV6_HOST % args.host, file=sys.stderr)
        return 2
    out = pathlib.Path(args.out)
    keygen(out, args.host)
    verifier = verifier_from(out, args.host, args.port)
    print("wrote %d files to %s" % (len(FILES), out))
    print("  client_id     %s" % verifier.client_id)
    print("  trust anchor  %s" % (out / FILES["anchor"]))
    print()
    print("Register the anchor with the verifier under test, NOT the leaf: the conformance")
    print("suite refuses a chain that carries its own trust anchor, and refuses a leaf that")
    print("signed itself. These keys are for testing.")
    return 0


def _claim_names(verdict, credential_format=SD_JWT_FORMAT):
    """The names of the claims a presentation disclosed, sorted. An mdoc's are its elements, each
    as its namespace and its name, the path `--claim` asks for one by."""
    if credential_format == MDOC_FORMAT:
        return sorted([namespace, element] for namespace, elements in verdict.claims.items()
                      for element in elements)
    return sorted(verdict.claims)


#: The rule that ended a request at an answer, said in a wallet error's reason in place of the
#: verifier's "so it does not close the request", which is true only of a request under the plain
#: rule (2026-11-18).
_ENDED_BY = {
    "rearm": "under --rearm any answer about the current request ends it",
    "control": "a request the control endpoint started ends at any answer about it",
}


def _wallet_error_reason(verdict, ended_by=None, named=False):
    """The reason a wallet's error response is reported with. The verifier's own says the
    request stays open: true of the Verifier, and of a request under the plain rule, where it is
    used as it is. `ended_by`, a key of _ENDED_BY, is the rule that ended the request instead,
    and the reason says so. `named`: the line names the request itself (`about_request`), so the
    reason does not name it again."""
    if ended_by is None and not named:
        return verdict.reason
    w = verdict.wallet_error
    text = w["error"] if named else "%s for request %s" % (w["error"], w["state"])
    text += ", which anyone who saw the request could send, " + (
        "so it does not close the request" if ended_by is None
        else "and it ended the request: " + _ENDED_BY[ended_by])
    if w["error_description"] is not None:
        text += '; error_description "%s"' % w["error_description"]
    return text


#: What an accepted mso_mdoc was checked for, as the `<-` line names it (mdoc.py, WHAT
#: AUTHENTIC MEANS HERE).
_MDOC_CHECKED = "issuer signature chained to a configured root, element digests, validity window, device signature"


#: The members of a verdict's revocation state every output names (F1, 2026-12-09): the state,
#: the check that refused a list, the value and freshness of a checked one and its authority
#: basis, and a reason from `_revocation_phrase`. Not the status URI or index, which single out
#: one credential, and so not the library's reason either, which quotes both.
_REVOCATION_MEMBERS = ("state", "code", "status", "fresh", "stale", "authority")

#: What each state that is not `checked` means, as the command says it.
_REVOCATION_PHRASES = {
    "no_status_claim": "the credential names no status list",
    "not_evaluated": "the credential names a status list and none was read; whether it is "
                     "revoked is unknown",
    "unsupported_status": "the credential's status claim is in a form this verifier does not "
                          "read; whether it is revoked is unknown",
    "malformed_status": "the mdoc's status element is not in a shape ISO/IEC 18013-5 gives it; "
                        "whether it is revoked is unknown",
    "unreachable": "a status list was to be read and no answer came; whether it is revoked is "
                   "unknown",
    "no_authority": "no key is stated as entitled to publish this issuer's status, so nothing "
                    "was fetched",
    "list_refused": "a status list was obtained and failed a check, so it is not evidence",
}

#: What `list_refused` means under the codes a list need not have been obtained for: `uri` is
#: answered before any fetch, and `authority_error` before it or after.
_LIST_REFUSED_PHRASES = {
    "uri": "the credential's status claim gives no address for its list, so nothing was fetched; "
           "whether it is revoked is unknown",
    "authority_error": "who may publish this issuer's status could not be established, so no "
                       "status list is evidence",
}


def _revocation_phrase(revocation):
    """A fixed sentence for a revocation state, written here and never taken from the verdict's
    own reason: that quotes the status URI and the credential's index in the list."""
    state = revocation.get("state")
    refused = signer_refused_said(revocation)
    if refused:
        return refused
    if state == "list_refused" and revocation.get("code") in _LIST_REFUSED_PHRASES:
        return _LIST_REFUSED_PHRASES[revocation["code"]]
    if state != "checked":
        return _REVOCATION_PHRASES.get(state, "the verdict's revocation state is not one this "
                                              "command describes")
    status = revocation.get("status")
    if status != 0 or status is False:
        return "the issuer's status list gives this credential the value %r, not VALID (0)" % (
            status if isinstance(status, int) else None,)
    if revocation.get("stale") is True:
        return "the issuer's status list says VALID, and is past the bound its issuer or the " \
               "caller set"
    if revocation.get("fresh") is True:
        return "the issuer's status list was read and says VALID"
    if revocation.get("stale") is False and revocation.get("fresh") is False:
        return "the issuer's status list says VALID, and states no ttl or exp with no caller " \
               "bound, so its age is not judged"
    return "the issuer's status list says VALID, with no freshness stated"


def _revocation_said(revocation):
    """A verdict's revocation state as `--result`, the control read and `verdict` write it, or
    None for a verdict that carries none."""
    if not isinstance(revocation, dict):
        return None
    said = {member: revocation.get(member) for member in _REVOCATION_MEMBERS}
    said["reason"] = _revocation_phrase(revocation)
    return said


def _revocation_words(revocation):
    """A revocation state as `serve`'s line says it: the state, and for a checked status its value,
    its freshness and the authority it was read on; for a refused list, the check that refused it.
    A checked status that is VALID and fresh reads differently from every state that was not."""
    state = str(revocation.get("state"))
    code = revocation.get("code")
    if state != "checked":
        return state if not code or code == state else "%s (%s)" % (state, code)
    status = revocation.get("status")
    words = ["checked", "VALID" if status == 0 and status is not False else "status %r" % (status,)]
    if revocation.get("stale") is True:
        words.append("stale")
    elif revocation.get("fresh") is True:
        words.append("fresh")
    elif revocation.get("stale") is False and revocation.get("fresh") is False:
        words.append("unbounded")
    if revocation.get("authority"):
        words.append("on %s authority" % revocation["authority"])
    return ", ".join(words)


def _revocation_tail(verdict):
    """What an accepted presentation's line says after its claims: the revocation state and what
    it means (`_revocation_phrase`); "" for a verdict that carries none."""
    revocation = getattr(verdict, "revocation", None)
    if not isinstance(revocation, dict):
        return ""
    return "; revocation %s: %s" % (_revocation_words(revocation), _revocation_phrase(revocation))


def _operator_line(verdict, ended_by=None, named=False, *, credential_format=SD_JWT_FORMAT):
    """What `serve` prints after `<- STATUS` for one answer at the response URI. Only an
    authentic presentation reads `authentic`: the lab walks grep `<- 200 authentic` for an
    acceptance, and a wallet's error response is answered 200 too (OpenID4VP 1.0 section 8.2).
    An accepted mso_mdoc's line lists what was checked after `authentic`. An accepted line ends
    with the revocation state and its reason (`_revocation_tail`). A wallet's error response is
    said as _wallet_error_reason says it."""
    if verdict is None:
        return "refused"
    if verdict.authentic and credential_format == MDOC_FORMAT:
        return "authentic (%s), claims %s%s" % (_MDOC_CHECKED,
                                                _claim_names(verdict, credential_format),
                                                _revocation_tail(verdict))
    if verdict.authentic:
        return "authentic, claims %s%s" % (_claim_names(verdict, credential_format),
                                           _revocation_tail(verdict))
    if getattr(verdict, "wallet_error", None) is not None:
        return "wallet error: %s" % written_reason(_wallet_error_reason(verdict, ended_by, named))
    return "refused: %s: %s" % (operator_text(verdict.code), written_reason(verdict.reason))


def _result_of(status, verdict, ended_by=None, *, credential_format=SD_JWT_FORMAT):
    """The members `--result` writes for one answer at the response URI, decided as
    `_operator_line` decides: the HTTP status the wallet was answered, and for anything but an
    acceptance the check that refused (the verdict's code) and its reason, a wallet error's as
    _wallet_error_reason says it, `ended_by` the rule that ended the request if one did. Claim
    names only, as the line prints them; never the response_code a redirect carries, which
    redeems the result. A verdict carrying a revocation state adds it as `revocation`
    (`_revocation_said`), accepted or refused."""
    out = {"response": {"status_code": status}}
    if verdict is None:
        out.update(outcome="refused", check=None, reason=None)
    elif verdict.authentic:
        out.update(outcome="accepted", claims=_claim_names(verdict, credential_format))
    elif getattr(verdict, "wallet_error", None) is not None:
        out.update(outcome="wallet_error", check=verdict.code,
                   reason=written_reason(_wallet_error_reason(verdict, ended_by)))
    else:
        out.update(outcome="refused", check=verdict.code, reason=written_reason(verdict.reason))
    said = _revocation_said(getattr(verdict, "revocation", None))
    if said is not None:
        out["revocation"] = said
    return out


class _ResultFile:
    """`serve --once --result FILE`: what became of the request --once started, as one JSON
    object in its own file, so it never mixes with the log on stdout.

    Written whole at startup and again before each answer at either URI goes out, through a
    temporary file renamed over it, so a reader finds the last complete document and finds it
    by the time the wallet has its answer. The process is usually stopped by a signal, so
    nothing waits for an exit to write. Until a response arrives the outcome is
    `nothing_received`, which a refusal never reads as. Then it is the latest response's:
    `accepted`, `refused` or `wallet_error`, until the request closes, on its acceptance or at
    the end of its lifetime. Then it stays: a later response is counted and changes nothing
    else, so a stranger's POST after the close cannot overwrite what became of the request.

    A file that cannot be written at startup stops the command before it listens. One that
    cannot be rewritten later is removed and the failure said on stderr: a document left saying
    what it said before an answer would be read as the result, and the wallet still gets its
    answer.

    With `--rearm` or `--control-token-file` (`numbered`, 2026-11-17) the file describes the
    newest request started, and says which: `request` is 1, 2, 3 ... in start order, 0 and a
    `state` of null before the first. `state` is what it always was, the request's OAuth state
    value. A new request rewrites the whole file to its own pending form, so nothing about an
    older one is left in it; under `--rearm` the request that closed is kept, whole, as
    `previous`, in the same rename, and `previous` is absent for request 1. Plain `--once` is
    one request and its document is as it was, with no `request` and no `previous`.
    """

    def __init__(self, path, numbered=False, *, credential_format=SD_JWT_FORMAT):
        self.path = pathlib.Path(path)
        self._format = credential_format
        self._lock = threading.Lock()
        self._numbered = numbered
        self._number = 0
        self._previous = None
        self._state = None
        self._fetches = {"served": 0, "refused": 0}
        self._responses = 0
        self._latest = {"outcome": "nothing_received"}
        self._open = lambda: True
        self._write()

    def request(self, state, is_open, number=None, keep_previous=False):
        with self._lock:
            # The closed request's document, taken as it stands (the answer that closed it is in it)
            # and rewritten away in the same rename that writes this one's pending form.
            self._previous = self._document() if keep_previous and self._number else None
            self._state = state
            self._open = is_open
            self._fetches = {"served": 0, "refused": 0}
            self._responses = 0
            self._latest = {"outcome": "nothing_received"}
            if number is not None:
                self._number = number
            self._rewrite()

    def request_object(self, status):
        with self._lock:
            self._fetches["served" if status == 200 else "refused"] += 1
            self._rewrite()

    def verdict(self, status, verdict, ended_by=None):
        with self._lock:
            self._responses += 1
            # An acceptance is never judged after the close (the verifier refuses it), so one is
            # recorded even when the lifetime ends before this line runs.
            accepted = verdict is not None and verdict.authentic
            if self._latest["outcome"] != "accepted" and (accepted or self._open()):
                self._latest = _result_of(status, verdict, ended_by,
                                          credential_format=self._format)
            self._rewrite()

    def _rewrite(self):
        try:
            self._write()
        except OSError as exc:
            try:
                os.unlink(str(self.path))
            except OSError:
                pass
            print("polaris-oid4vp: --result %s could not be rewritten (%s); it was removed rather "
                  "than left stale" % (self.path, exc), file=sys.stderr, flush=True)

    def _document(self):
        doc = dict(self._latest, state=self._state, request_object=dict(self._fetches),
                   responses=self._responses)
        if self._numbered:
            doc["request"] = self._number
        return doc

    def _write(self):
        doc = self._document()
        if self._previous is not None:
            doc["previous"] = self._previous
        fd, tmp = tempfile.mkstemp(prefix=self.path.name + ".", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, indent=2)
                fh.write("\n")
            os.replace(tmp, str(self.path))
        except BaseException:
            os.unlink(tmp)
            raise


class _ControlRecord:
    """What `GET /control/request/{n}` answers for one request the control endpoint started:
    `document`, _result_of's members for the answer `--result` keeps (None until one arrives,
    then the latest until an acceptance, which stays), and `released`, the claims an accepted
    SD-JWT VC presentation disclosed, held for the one read that returns them. `withheld` says
    why `released` is gone once it is: `returned` or `expired`."""

    __slots__ = ("state", "document", "released", "answered_at", "withheld")

    def __init__(self, state):
        self.state = state
        self.document = self.released = self.answered_at = self.withheld = None


class _Started:
    """One request `_Requests.start` made: its number, its session and the launch parameters."""

    __slots__ = ("number", "session", "params", "launch")

    def __init__(self, number, session, params):
        self.number, self.session, self.params = number, session, params
        # The same query behind each scheme. The one place a launch link is made: what `--once`
        # prints, what a `--rearm` successor prints and what the control endpoint answers.
        query = urllib.parse.urlencode(params)
        self.launch = {scheme: "%s://?%s" % (scheme, query) for scheme in LAUNCH_SCHEMES}


def _announce(started):
    """What `--once` prints for a request, and what each `--rearm` successor prints: its
    authorization request parameters, then the launch links. Written in one piece, so two
    requests' lines do not interleave."""
    session = started.session
    lines = ["", "authorization request parameters:"]
    lines += ["  %-18s %s" % (key, value) for key, value in started.params.items()]
    if session.transaction_data:
        lines.append("  the request object carries %d transaction_data entr%s, which the key "
                     "binding JWT must bind" % (len(session.transaction_data),
                                                "y" if len(session.transaction_data) == 1
                                                else "ies"))
    # After the parameters, which the lab walks read: the three lines under the heading, the
    # first `x509_hash:` and the last `state=` in the log. A link's values are percent-encoded,
    # so it carries neither, and those reads find what they found before.
    lines += ["", "launch links, the same request behind each scheme:"]
    lines += ["  " + started.launch[scheme] for scheme in LAUNCH_SCHEMES]
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()


def _control_specification(spec):
    """What a control request body asks for: (claims, vct), each None for the serve command's own.
    Each claim is a string in `--claim` syntax and goes through `parse_claim`, the function that
    validates `--claim`; `--vct` is validated by nothing but its being a string, and so is this.
    Anything else raises ValueError saying which member."""
    unknown = sorted(set(spec) - {"claims", "vct"})
    if unknown:
        raise ValueError("%s is not a member of a control request; it has claims and vct only"
                         % json.dumps(unknown[0][:64]))
    claims = vct = None
    if "claims" in spec:
        texts = spec["claims"]
        if not isinstance(texts, list) or not texts:
            raise ValueError("claims is a non-empty list of strings, each as --claim takes it")
        claims = []
        for n, text in enumerate(texts):
            if not isinstance(text, str):
                raise ValueError("claims[%d] is not a string; write it as --claim takes it" % n)
            try:
                claims.append(parse_claim(text))
            except ValueError as exc:
                raise ValueError("claims[%d]: %s" % (n, exc)) from None
    if "vct" in spec:
        vct = spec["vct"]
        if not isinstance(vct, list) or not vct or not all(isinstance(v, str) and v for v in vct):
            raise ValueError("vct is a non-empty list of non-empty strings, each as --vct takes it")
    return claims, vct


class _Requests:
    """Starts the requests of one `serve` command and follows the current one.

    `start` is the one function that makes a request, tells the result file about it and
    prepares what is printed or answered: `--once` calls it, each `--rearm` successor and each
    answer of the control endpoint, so the three cannot drift apart.

    `--rearm` (2026-11-17). A request ends in one of two ways, and each calls `close` or
    `expired` with the state of the request it is about; both go through one lock and one test,
    that the request is still the current one, so a closing answer and the expiry arriving
    together start one successor and not two. The successor has the same specification, and
    `announce` prints its parameters as `--once` printed the first. The expiry is a timer
    thread started with each request, so an idle server starts and prints a new request each time
    one expires, and no wallet has to ask for it to be noticed. An answer for a request that is no
    longer the current one (the verifier no longer has it, so it is about none) is neither
    recorded nor does it end anything.

    The control endpoint (`control`) starts requests of its own, each independent of the others
    and of the current one, and each ended by an answer at the response URI, accepted,
    refused or a wallet's error response, the rule `--rearm` has for the current request, or by
    its own expiry. So a refusal frees the request's place among the 64 outstanding, and a
    second presentation to it is refused as one to a request that has closed. The request `--once`
    starts beside the endpoint is not one of these: it keeps the plain rule, that a refusal leaves
    it open. `--result` follows the newest request.
    """

    def __init__(self, verifier, result, transaction_data=None, *, rearm=False, announce=None):
        self.verifier, self.result, self.transaction_data = verifier, result, transaction_data
        self.rearm, self.announce = rearm, announce
        self._lock = threading.Lock()
        self._number = 0
        self._current = None
        self._timer = None
        self._stopped = False
        # The states of the outstanding requests the control endpoint started: each ends at an
        # answer. Pruned of the expired at each start, so it holds at most the 64 bound.
        self._ends_on_answer = set()
        # Places among the 64 held for a request not made yet: the one `--once` starts, from
        # before the listener accepts anything until it is made (`reserve`, `start`, `release`).
        self._reserved = 0
        # What `GET /control/request/{n}` reads (2026-11-18): a record for each request the control
        # endpoint started, by number in start order, and the number of each by its state. Never
        # the outstanding window: an accepted request leaves it at its answer, before any read.
        self._records = {}
        self._record_numbers = {}
        # The clock a record's lifetime is measured on: the wall clock, looked up at each call as
        # the verifier looks it up, so a test that moves time.time moves both; a test may set its own.
        self._clock = lambda: time.time()

    def current_state(self):
        with self._lock:
            return self._current

    def start(self, claims=None, vct_values=None, reserved=False):
        """Make a request, with this command's own specification or the claims and credential
        types given, and return it. Raises ValueError, making none, for one a wallet would refuse.
        `reserved`: the request takes the place `reserve` held for it, given back in the same
        critical section that makes it, whether or not the making succeeds."""
        with self._lock:
            try:
                return self._start_locked(claims, vct_values)
            finally:
                if reserved:
                    self._reserved -= 1

    def reserve(self):
        """Hold a place among the 64 for a request `start(reserved=True)` will make."""
        with self._lock:
            self._reserved += 1

    def release(self):
        """Give back a place `reserve` held, for a request that will not be made."""
        with self._lock:
            self._reserved -= 1

    def _start_locked(self, claims=None, vct_values=None, ends_on_answer=False):
        verifier = self.verifier
        session, _ = verifier.new_request(transaction_data=self.transaction_data, claims=claims,
                                          vct_values=vct_values)
        self._number += 1
        self._current = session.state
        self._ends_on_answer = {s for s in self._ends_on_answer if verifier.is_outstanding(s)}
        if ends_on_answer:
            self._ends_on_answer.add(session.state)
        if self.result is not None:
            # Open while inside its lifetime, the verifier's own test (Verifier._expire_locked).
            self.result.request(session.state,
                                lambda: time.time() - session.created <= verifier.request_ttl_seconds,
                                self._number, keep_previous=self.rearm)
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self.rearm and not self._stopped:
            self._timer = threading.Timer(verifier.request_ttl_seconds, self.expired,
                                          args=(session.state,))
            self._timer.daemon = True
            self._timer.start()
        return _Started(self._number, session, verifier.authorization_request_params(session))

    def close(self, state):
        """An answer ended the request `state`. A request the control endpoint started is closed.
        Under `--rearm`, and if it is still the current request, it is closed and its successor
        starts and is announced. Returns whether it did either."""
        return self._end(state)

    def expired(self, state):
        """The timer of the request `state` ran out: the same as `close`."""
        return self._end(state)

    def _end(self, state):
        with self._lock:
            if state in self._ends_on_answer:
                self._ends_on_answer.discard(state)
                self.verifier.close_request(state)
                return True
            if not self.rearm or self._stopped or state != self._current:
                return False
            try:
                self.verifier.close_request(state)
                started = self._start_locked()
                if self.announce is not None:
                    self.announce(started)
            except Exception as exc:  # noqa: BLE001
                print("polaris-oid4vp: --rearm could not start the next request: %s: %s"
                      % (type(exc).__name__, exc), file=sys.stderr, flush=True)
                return False
            return True

    def stop(self):
        with self._lock:
            self._stopped = True
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None

    # What the listener's hooks call when the result file or `--rearm` follows the newest request.
    # The verifier says which request an answer or a fetch was about (`attributed_request`), on
    # the thread that answered, and only the current request's are recorded.

    def answered(self, status, verdict):
        """An answer at the response URI. Recorded in the result file when it is about the
        current request. Returns (the state of the request it is about, the rule that ends it, a
        key of _ENDED_BY) when that answer ends the request (one the control endpoint started,
        the current one under `--rearm`), else None."""
        state = self.verifier.attributed_request()
        with self._lock:
            if state is None:
                return None
            current = state == self._current
            ended_by = ("control" if state in self._ends_on_answer
                        else "rearm" if current and self.rearm else None)
            if current and self.result is not None:
                self.result.verdict(status, verdict, ended_by)
            number = self._record_numbers.get(state)
            if number is not None:
                self._record_answer_locked(self._records[number], status, verdict, ended_by)
            return None if ended_by is None else (state, ended_by)

    def _record_answer_locked(self, record, status, verdict, ended_by):
        # The answer --result keeps (_ResultFile.verdict): the latest until an acceptance, which
        # stays, so the read and the file say the same of one request. A second answer reaches
        # here only when two race on one outstanding request: the control endpoint ends the
        # request at the first, and no later answer is about it.
        if record.document is not None and record.document["outcome"] == "accepted":
            return
        record.document = _result_of(status, verdict, ended_by,
                                     credential_format=self.verifier.credential_format)
        record.answered_at = self._clock()
        if (record.document["outcome"] == "accepted"
                and self.verifier.credential_format == SD_JWT_FORMAT):
            record.released = verdict.claims

    def fetched(self, status):
        """An answer at the request URI, counted for the current request only."""
        state = self.verifier.attributed_request()
        with self._lock:
            if self.result is not None and state is not None and state == self._current:
                self.result.request_object(status)

    def control(self, spec):
        """POST /control/request: (status, document). 201 with the launch parameters; 400 for a
        body or a specification refused; 429 at CONTROL_OUTSTANDING_LIMIT outstanding requests,
        a place held for the request `--once` starts counting as one. The count and the request
        are made under one lock, so no number of callers at once makes more than the limit."""
        try:
            claims, vct = _control_specification(spec)
        except ValueError as exc:
            return 400, {"error": "invalid_request", "error_description": str(exc)}
        with self._lock:
            if self.verifier.outstanding() + self._reserved >= CONTROL_OUTSTANDING_LIMIT:
                return 429, {"error": "too_many_requests",
                             "error_description": "%d requests are outstanding; one must be "
                                                  "answered or expire first"
                                                  % CONTROL_OUTSTANDING_LIMIT}
            try:
                started = self._start_locked(claims, vct, ends_on_answer=True)
            except ValueError as exc:
                return 400, {"error": "invalid_request", "error_description": str(exc)}
            self._keep_record_locked(started)
        return 201, {"request": started.number, "state": started.session.state,
                     "launch": started.launch, "request_uri": started.params["request_uri"],
                     "client_id": started.params["client_id"]}

    def _keep_record_locked(self, started):
        # Under self._lock, and is_outstanding takes the verifier's inside it: the order
        # _start_locked takes them in. Nothing takes them the other way (`answered` asks the
        # verifier which request an answer was about before it takes self._lock).
        state = started.session.state
        self._records[started.number] = _ControlRecord(state)
        self._record_numbers[state] = started.number
        now = self._clock()
        # In start order, so the oldest finished are first.
        finished = [number for number, record in self._records.items()
                    if record.document is not None or not self.verifier.is_outstanding(record.state)]
        for number in finished[:max(0, len(finished) - CONTROL_FINISHED_KEPT)]:
            del self._record_numbers[self._records.pop(number).state]
        for record in self._records.values():
            self._expire_released_locked(record, now)

    def _expire_released_locked(self, record, now):
        # The claims are held for the request lifetime, measured from the answer that carried them.
        if (record.released is not None
                and now - record.answered_at > self.verifier.request_ttl_seconds):
            record.released, record.withheld = None, "expired"

    def control_read(self, number):
        """GET /control/request/{number}: (status, document). 404 for a number the control
        endpoint did not start or no longer keeps (CONTROL_FINISHED_KEPT); the request `--once`
        starts is not one. Else 200 with `request`, `state` and, until an answer about it arrives,
        `outcome` nothing_received; after it, what `--result` records for an answer
        (_result_of's members, kept as `--result` keeps them). For an accepted SD-JWT VC
        presentation `released` is the claims it disclosed, with their values, in one read only,
        the first after the acceptance, and not after the request lifetime from the answer;
        after that `released` is null and `released_withheld` says which
        (`returned`, `expired`). Nothing else carries `released`. The read that returns the claims
        and the one that finds them gone are decided under the lock the answer is recorded under,
        so of two reads at once exactly one returns them."""
        with self._lock:
            record = self._records.get(number)
            if record is None:
                return 404, {"error": "not_found",
                             "error_description": "no request the control endpoint started has "
                                                  "that number, or its record is no longer kept"}
            document = {"request": number, "state": record.state}
            if record.document is None:
                document["outcome"] = "nothing_received"
                return 200, document
            document.update(record.document)
            if (document["outcome"] == "accepted"
                    and self.verifier.credential_format == SD_JWT_FORMAT):
                self._expire_released_locked(record, self._clock())
                if record.released is not None:
                    document["released"] = record.released
                    record.released, record.withheld = None, "returned"
                else:
                    document["released"] = None
                    document["released_withheld"] = record.withheld
            return 200, document


def _read_control_token(path):
    """The token in `--control-token-file`, stripped. ValueError says why it cannot be used, and
    never what it held.

    On POSIX systems a file with any permission for others is refused. Its owner and its group may
    have access, the group being how the image's user reaches the operator's file. The mode judged
    is the open file's (fstat on the descriptor read), not whatever the path names later."""
    try:
        fh = open(path, "rb")
    except OSError as exc:
        raise ValueError("--control-token-file %s: %s" % (path, exc.strerror or "unreadable"))
    with fh:
        if os.name == "posix":
            mode = os.fstat(fh.fileno()).st_mode & 0o7777
            if mode & 0o007:
                raise ValueError(
                    "--control-token-file %s: mode %04o gives others permission; make it "
                    "private: chmod 600 %s, or chmod 640 for its group" % (path, mode, path))
        try:
            raw = fh.read()
        except OSError as exc:
            raise ValueError("--control-token-file %s: %s" % (path, exc.strerror or "unreadable"))
    try:
        token = raw.decode("ascii").strip()
    except ValueError:
        raise ValueError("--control-token-file %s: the token is ASCII text" % path) from None
    if not token:
        raise ValueError("--control-token-file %s: the file holds no token" % path)
    problem = control_token_problem(token)
    if problem:
        raise ValueError("--control-token-file %s: %s" % (path, problem))
    return token


def _dc_api_options(args):
    """`(origin, client_metadata)` for `serve --dc-api`, or `(None, None)` without it, read before
    the PKI is: the origin as `mdoc.dc_api_origin` writes it and the metadata file as
    `dc_api_client_metadata_of` holds it. ValueError says what to change."""
    unread = [flag for flag, given in (("--dc-api-origin", args.dc_api_origin is not None),
                                       ("--dc-api-client-metadata", args.dc_api_client_metadata is not None))
              if given]
    if not args.dc_api:
        if unread:
            raise ValueError("%s belong%s to --dc-api, which this command was not given"
                             % (" and ".join(unread), "s" if len(unread) == 1 else ""))
        return None, None
    if not args.experimental:
        raise ValueError("--dc-api is experimental and off by default; add --experimental to turn it on")
    if args.format != MDOC_FORMAT:
        raise ValueError("--dc-api asks for an mdoc; add --format %s" % MDOC_FORMAT)
    if args.dc_api_origin is None:
        raise ValueError("--dc-api needs --dc-api-origin, the origin the page is opened at, such as "
                         "https://verifier.example")
    try:
        origin = dc_api_origin(args.dc_api_origin)
    except ValueError as exc:
        raise ValueError("--dc-api-origin %s" % exc) from None
    combined = [flag for flag, given in (("--once", args.once), ("--rearm", args.rearm),
                                         ("--result", args.result),
                                         ("--control-token-file", args.control_token_file)) if given]
    if combined:
        raise ValueError("--dc-api is not combined with %s: %s start%s or report%s on requests made at "
                         "the request URI, and the page makes requests of its own"
                         % (" and ".join(combined), "they" if len(combined) > 1 else "it",
                            "" if len(combined) > 1 else "s", "" if len(combined) > 1 else "s"))
    metadata = None
    if args.dc_api_client_metadata is not None:
        try:
            # Depth-bounded, so a file nested past the interpreter's limit is refused here with
            # this flag's message, never with the parser's RecursionError.
            with open(args.dc_api_client_metadata, encoding="utf-8") as fh:
                metadata = dc_api_client_metadata_of(_loads_depth_bounded(fh.read(), "file", finite=True))
        except (OSError, ValueError) as exc:
            raise ValueError("--dc-api-client-metadata %s: %s" % (args.dc_api_client_metadata, exc)) from None
    return origin, metadata


def _age_options(args):
    """`(origin, roots, client_metadata, (mdoc_status_resolver, max_age))` for `serve --age-check
    N`, or None without it, read before the PKI is: the origin as `mdoc.dc_api_origin` writes it,
    the roots as `age.load_age_roots` reads them, the metadata file as `--dc-api` reads it, and
    `--mdoc-status` with `--status-max-age` as `_mdoc_status_options` reads them for serve
    (2026-12-17), or (None, None). Every flag the age page does not read is refused rather than
    ignored, `--require-status` among them: the page answers a document whose MSO names no list.
    ValueError says what to change."""
    if args.age_check is None:
        if args.age_roots is not None:
            raise ValueError("--age-roots belongs to --age-check, which this command was not given")
        return None
    if args.age_check not in ("18", "21"):
        raise ValueError("--age-check is 18 or 21, not %r" % args.age_check)
    if not args.experimental:
        raise ValueError("--age-check is experimental and off by default; add --experimental to turn it on")
    refused = [flag for flag, given in (
        ("--claim", args.claim), ("--vct", args.vct), ("--doctype", args.doctype is not None),
        ("--iaca-root", args.iaca_root), ("--format %s" % args.format, args.format not in (None, MDOC_FORMAT)),
        ("--dc-api", args.dc_api), ("--once", args.once), ("--rearm", args.rearm), ("--result", args.result),
        ("--control-token-file", args.control_token_file), ("--cors-origin", args.cors_origin),
        ("--issuer-jwks", args.issuer_jwks), ("--issuer-trust-anchor", args.issuer_trust_anchor),
        ("--status-anchor", args.status_anchor), ("--require-status", args.require_status),
        ("--status-same-key-prefix", args.status_same_key_prefix),
        ("--verifier-info", args.verifier_info), ("--verifier-info-profile", args.verifier_info_profile),
        ("--credential-query-id", args.credential_query_id), ("--transaction-data", args.transaction_data))
               if given]
    if refused:
        raise ValueError("--age-check is not combined with %s: the age page makes its own request, from "
                         "its roots, and does not read %s" % (" and ".join(refused), "them" if len(refused) > 1 else "it"))
    if args.dc_api_origin is None:
        raise ValueError("--age-check needs --dc-api-origin, the origin the page is opened at, such as "
                         "https://verifier.example")
    try:
        origin = dc_api_origin(args.dc_api_origin)
    except ValueError as exc:
        raise ValueError("--dc-api-origin %s" % exc) from None
    if args.age_roots is None:
        raise ValueError("--age-check needs --age-roots, a JSON array of the roots the page trusts, each "
                         "{label, doctype, pem, sha256}")
    try:
        roots = load_age_roots(args.age_roots)
    except ValueError as exc:
        raise ValueError("--age-roots %s: %s" % (args.age_roots, exc)) from None
    metadata = None
    if args.dc_api_client_metadata is not None:
        try:
            with open(args.dc_api_client_metadata, encoding="utf-8") as fh:
                metadata = dc_api_client_metadata_of(_loads_depth_bounded(fh.read(), "file", finite=True))
        except (OSError, ValueError) as exc:
            raise ValueError("--dc-api-client-metadata %s: %s" % (args.dc_api_client_metadata, exc)) from None
    if args.status_max_age is not None and not args.mdoc_status:
        raise ValueError("--status-max-age with --age-check needs --mdoc-status: without it no status "
                         "list is read")
    resolver, _, max_age = _mdoc_status_options(args)
    return origin, roots, metadata, (resolver, max_age)


def _listener_names_its_host(args, pki, origin):
    """None when the listener's TLS certificate names `--host`, else what to tell the operator.
    Under TLS a wallet that checks the listener's name refuses a certificate that does not name
    the host it was sent to, and the first sign of it would be that wallet's refusal: a pki an
    earlier keygen made with no --host names localhost, the default then (2026-11-19). With
    --public-base-url a wallet meets the proxy's or the tunnel's certificate, not this one, so
    the check holds only the origin serve makes from --host and --port, and holds --host as
    given, the host that origin is made from."""
    if args.no_local_tls or args.public_base_url:
        return None
    host = args.host
    tls_cert = pki / FILES["tls_cert"]
    try:
        listener = x509.load_pem_x509_certificate(tls_cert.read_bytes())
    except (OSError, ValueError) as exc:
        return "%s is not a PEM certificate: %s" % (tls_cert, exc)
    if not certificate_names(listener, host):
        named = _named_hosts(listener)
        return ("%s names %s in its subjectAltName, not %s, the host of %s. Run "
                "`polaris-oid4vp keygen --out %s --host %s`, or give serve the --host that keygen "
                "was given."
                % (tls_cert, " and ".join(named) if named else "no host", host, origin, pki, host))
    return None


def _serve_age(args, origin, roots, metadata, mdoc_status) -> int:
    """`serve --age-check N`: the age page and its routes, and nothing else, on the listener.
    `mdoc_status` is (the resolver `--mdoc-status` builds, or None; the `--status-max-age`)."""
    mdoc_status_resolver, status_max_age = mdoc_status
    pki = pathlib.Path(args.pki)
    missing = [name for name in FILES.values() if not (pki / name).is_file()]
    if missing:
        print("polaris-oid4vp: %s is missing %s. Run `polaris-oid4vp keygen --out %s` first."
              % (pki, ", ".join(missing), pki), file=sys.stderr)
        return 2
    base = args.public_base_url.rstrip("/") if args.public_base_url else "https://%s:%d" % (args.host, args.port)
    try:
        verifier = AgeVerifier(age=int(args.age_check), roots=roots,
                               client_cert_pem=(pki / FILES["client_cert"]).read_bytes(),
                               client_key_pem=(pki / FILES["client_key"]).read_bytes(),
                               request_uri=base + REQUEST_PATH, response_uri=base + RESPONSE_PATH,
                               dc_api_client_metadata=metadata, mdoc_status_resolver=mdoc_status_resolver)
    except ValueError as exc:
        print("polaris-oid4vp: %s" % exc, file=sys.stderr)
        return 2
    why = _listener_names_its_host(args, pki, base)
    if why:
        print("polaris-oid4vp: %s" % why, file=sys.stderr)
        return 2
    httpd = serve(verifier, host=args.bind, port=args.port,
                  certfile=None if args.no_local_tls else str(pki / FILES["tls_cert"]),
                  keyfile=None if args.no_local_tls else str(pki / FILES["tls_key"]),
                  verbose=args.verbose, age_origin=origin)
    print("polaris-oid4vp serving on %s (listening on %s:%d)" % (base, args.bind, args.port))
    if args.no_local_tls:
        print("  the local listener is plain HTTP; a proxy or tunnel must provide the public HTTPS")
    print("  client_id     %s" % verifier.client_id)
    print("  age page      %s%s (asks whether the credential says %s; experimental)"
          % (origin, AGE_PAGE_PATH, answer_over(verifier.age)))
    for root in roots:
        print("  root          %s, %s, SHA-256 %s" % (operator_text(root.label), root.doctype, root.sha256))
    # The page's one connection, when --mdoc-status asks for it, named where the operator reads
    # what the page does (lab/strategy/025, "What nothing stored means").
    if mdoc_status_resolver is not None:
        print("  status lists  read with --mdoc-status: the page connects to the host each list names, "
              "once per document whose MSO names one, and sends a GET of the URI the MSO names, with "
              "no element, response bytes or device key; a document whose MSO names no list is "
              "answered, and one that names a list only on a checked, VALID, fresh status; %s"
              % ("a list older than %d s is stale" % status_max_age if status_max_age
                 else "a list is stale only past the ttl it states"))
    else:
        print("  status lists  not read (no --mdoc-status): the page makes no connection; a document "
              "whose MSO names a status list or identifier list could not be checked")
    print("\nOpen the age page in a browser to ask a wallet.")
    sys.stdout.flush()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        httpd.shutdown()
        httpd.server_close()
    return 0


def _cmd_serve(args) -> int:
    # An empty address binds every interface, which only an address that names it may do.
    if not args.bind:
        print("polaris-oid4vp: --bind is empty, which would listen on every interface; name the "
              "address: 127.0.0.1 for this machine only, 0.0.0.0 for every interface",
              file=sys.stderr)
        return 2
    # --host makes the origin serve prints and signs only without --public-base-url.
    if not args.public_base_url and _ipv6_host(args.host):
        print(IPV6_HOST_SERVE % args.host, file=sys.stderr)
        return 2
    try:
        age_options = _age_options(args)
    except ValueError as exc:
        print("polaris-oid4vp: %s" % exc, file=sys.stderr)
        return 2
    if age_options is not None:
        return _serve_age(args, *age_options)
    if args.format is None:
        args.format = SD_JWT_FORMAT
    try:
        cors_origins = cors_origins_of(args.cors_origin)
    except ValueError as exc:
        print("polaris-oid4vp: --cors-origin %s" % exc, file=sys.stderr)
        return 2
    try:
        dc_api_page_origin, dc_api_client_metadata = _dc_api_options(args)
    except ValueError as exc:
        print("polaris-oid4vp: %s" % exc, file=sys.stderr)
        return 2
    pki = pathlib.Path(args.pki)
    missing = [name for name in FILES.values() if not (pki / name).is_file()]
    if missing:
        print("polaris-oid4vp: %s is missing %s. Run `polaris-oid4vp keygen --out %s` first."
              % (pki, ", ".join(missing), pki), file=sys.stderr)
        return 2
    # What each format reads, held before anything is loaded: a flag the other format owns is
    # refused rather than ignored, and mso_mdoc starts only when it is asked for twice.
    # --require-status and --status-max-age are read by both: an mdoc's with --mdoc-status
    # (_mdoc_status_options), an SD-JWT VC's with a status anchor or same-key prefix.
    as_mdoc = args.format == MDOC_FORMAT
    if as_mdoc:
        unread = [flag for flag, given in (("--issuer-jwks", args.issuer_jwks),
                                           ("--issuer-trust-anchor", args.issuer_trust_anchor),
                                           ("--vct", args.vct),
                                           ("--transaction-data", args.transaction_data),
                                           ("--status-anchor", args.status_anchor),
                                           ("--status-same-key-prefix",
                                            args.status_same_key_prefix))
                  if given]
        why = None
        if not args.experimental:
            why = ("--format %s is experimental and off by default; add --experimental to turn it "
                   "on" % MDOC_FORMAT)
        elif unread:
            why = ("%s belong%s to --format %s and %s not read with --format %s, which takes "
                   "--doctype and --iaca-root"
                   % (" and ".join(unread), "s" if len(unread) == 1 else "", SD_JWT_FORMAT,
                      "is" if len(unread) == 1 else "are", MDOC_FORMAT))
        elif not args.doctype:
            why = ("--format %s needs --doctype, the docType to ask for, such as "
                   "org.iso.18013.5.1.mDL" % MDOC_FORMAT)
        elif not args.claim:
            why = ("--format %s needs at least one --claim, a JSON array of a namespace and an "
                   "element, such as --claim '[\"org.iso.18013.5.1\",\"age_over_21\"]=true'"
                   % MDOC_FORMAT)
    else:
        unread = [flag for flag, given in (("--doctype", args.doctype is not None),
                                           ("--iaca-root", args.iaca_root),
                                           ("--mdoc-status", args.mdoc_status)) if given]
        why = ("%s belong%s to --format %s, which this command was not given"
               % (" and ".join(unread), "s" if len(unread) == 1 else "", MDOC_FORMAT)
               if unread else None)
    if why:
        print("polaris-oid4vp: %s" % why, file=sys.stderr)
        return 2
    try:
        issuer_jwks = _load_issuer_jwks(args.issuer_jwks) if args.issuer_jwks else []
        anchors = _load_trust_anchors(args.issuer_trust_anchor)
        iaca_roots = _load_iaca_roots(args.iaca_root, [args.doctype]) if as_mdoc else None
    except SystemExit as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        claims = [parse_claim(c, args.format) for c in args.claim]
        if as_mdoc:
            mdoc_status_resolver, require_status, status_max_age = _mdoc_status_options(args)
            status_resolver, status_entries, status_unchecked = None, 0, (0, [])
        else:
            mdoc_status_resolver = None
            status_resolver, require_status, status_entries, status_max_age, status_unchecked = (
                _status_options(args, anchors))
    except ValueError as exc:
        print("polaris-oid4vp: %s" % exc, file=sys.stderr)
        return 2
    query_id = ((Verifier.MDOC_QUERY_ID if as_mdoc else Verifier.DCQL_QUERY_ID)
                if args.credential_query_id is None else args.credential_query_id)
    verifier_info = None
    if args.verifier_info:
        try:
            with open(args.verifier_info, encoding="utf-8") as fh:
                verifier_info = json.load(fh)
            # Under a profile the verifier holds it to the profile first, below, so a refusal
            # names the requirement it fails; without one it is checked here, as before.
            if args.verifier_info_profile is None:
                verifier_info = verifier_info_entries(verifier_info, (query_id,))
        except (OSError, ValueError) as exc:
            print("polaris-oid4vp: --verifier-info %s: %s" % (args.verifier_info, exc),
                  file=sys.stderr)
            return 2
    if args.rearm and not args.once:
        print("polaris-oid4vp: --rearm starts the next request when the one --once starts ends; "
              "add --once", file=sys.stderr)
        return 2
    if args.rearm and args.control_token_file:
        print("polaris-oid4vp: --rearm and --control-token-file are not combined: under --rearm "
              "the command owns which request is the current one, and the control endpoint "
              "starts requests of its own; use one", file=sys.stderr)
        return 2
    control_token = None
    if args.control_token_file:
        try:
            control_token = _read_control_token(args.control_token_file)
        except ValueError as exc:
            print("polaris-oid4vp: %s" % exc, file=sys.stderr)
            return 2
    if args.result and not (args.once or control_token):
        print("polaris-oid4vp: --result reports on the request --once starts; add --once",
              file=sys.stderr)
        return 2
    # The entries of the request --once starts, checked now so that one a wallet would refuse
    # stops the command before it listens, as a bad --verifier-info does.
    transaction_data = None
    if args.transaction_data:
        if not args.once:
            print("polaris-oid4vp: --transaction-data is carried by the request --once starts; "
                  "add --once", file=sys.stderr)
            return 2
        try:
            with open(args.transaction_data, encoding="utf-8") as fh:
                transaction_data = json.load(fh)
            transaction_data_entries(transaction_data, (query_id,))
        except (OSError, ValueError) as exc:
            print("polaris-oid4vp: --transaction-data %s: %s" % (args.transaction_data, exc),
                  file=sys.stderr)
            return 2
    # Keys named and none usable is a configuration that cannot be what was meant: every
    # credential from those issuers would be refused, with no word at startup (2026-10-01).
    if args.issuer_jwks and not any(_verifies_es256(k) for k in issuer_jwks):
        why = ("none of the %d keys in --issuer-jwks %s can verify an ES256 issuer signature: each "
               "is not a P-256 key, or its use, key_ops or alg says it is for something else"
               % (len(issuer_jwks), args.issuer_jwks))
        if not anchors:
            print("polaris-oid4vp: %s. Refusing to start a verifier that could verify nothing." % why,
                  file=sys.stderr)
            return 2
        print("polaris-oid4vp: %s; only issuers whose x5c chains to --issuer-trust-anchor can be "
              "verified." % why, file=sys.stderr)
    try:
        verifier = verifier_from(pki, args.host, args.port, issuer_jwks, anchors,
                                 public_base_url=args.public_base_url, claims=claims,
                                 vct_values=args.vct, verifier_info=verifier_info,
                                 credential_query_id=args.credential_query_id,
                                 verifier_info_profile=args.verifier_info_profile,
                                 **({"credential_format": MDOC_FORMAT, "doctype_value": args.doctype,
                                     "iaca_roots": iaca_roots,
                                     "mdoc_status_resolver": mdoc_status_resolver} if as_mdoc else {}),
                                 **({"dc_api_client_metadata": dc_api_client_metadata}
                                    if dc_api_client_metadata is not None else {}),
                                 status_resolver=status_resolver, require_status=require_status)
    except ValueError as exc:
        print("polaris-oid4vp: %s" % exc, file=sys.stderr)
        return 2
    why = _listener_names_its_host(args, pki, verifier.request_uri[:-len(REQUEST_PATH)])
    if why:
        print("polaris-oid4vp: %s" % why, file=sys.stderr)
        return 2
    if as_mdoc and not iaca_roots:
        print("polaris-oid4vp: no --iaca-root given, so no document can be verified: every "
              "presentation will be refused with `issuer_key`. That is the correct answer to an "
              "unconfigured verifier, and it is probably not what you wanted.", file=sys.stderr)
    if not as_mdoc and not issuer_jwks and not anchors:
        print("polaris-oid4vp: no --issuer-jwks or --issuer-trust-anchor given, so no "
              "credential can be verified: "
              "every presentation will be refused with `issuer_key`. That is the correct "
              "answer to an unconfigured verifier, and it is probably not what you wanted.",
              file=sys.stderr)

    # With --rearm or the control endpoint there is more than one request over the command's life,
    # so each answer and fetch is held to the request it was about and the file is numbered.
    several = bool(args.rearm or control_token)
    result = None
    if args.result:
        try:
            result = _ResultFile(args.result, numbered=several,
                                 credential_format=verifier.credential_format)
        except OSError as exc:
            print("polaris-oid4vp: --result %s: %s" % (args.result, exc), file=sys.stderr)
            return 2
    requests = _Requests(verifier, result, transaction_data, rearm=args.rearm, announce=_announce)

    def on_verdict(status, body, verdict):
        ending = None
        if several:
            ending = requests.answered(status, verdict)
        elif result is not None:
            result.verdict(status, verdict)
        # The operator sees the reason; the wallet never does. body carries the same constant
        # refusal whatever went wrong. A wallet error says what became of the request, and with
        # more than one request the line names its own, so the reason does not name it again.
        line = _operator_line(verdict, ending[1] if ending else None, named=several,
                              credential_format=verifier.credential_format)
        if several:
            # More than one request can be open, so the line names the one this answer was about,
            # by the state its launch parameters carry; --result follows the newest.
            line += about_request(verifier)
        print("  <- %d %s" % (status, logged_line(line)), flush=True)
        # Under --rearm any answer about the current request ends it, accepted, refused or a
        # wallet's error response, and the next starts before the wallet has its answer; a request
        # the control endpoint started ends at an answer the same way. With neither, a
        # refusal still leaves the request open.
        if ending is not None:
            requests.close(ending[0])

    on_request_object = None
    if result is not None:
        on_request_object = requests.fetched if several else result.request_object
    # The listener accepts from the moment serve() returns, and the request --once starts is
    # made where it is announced, below, so its lifetime, its signed request object, its --result
    # entry and its --rearm timer start there. Until it is made, the control endpoint counts a
    # place held for it, so at most 64 requests are outstanding at once with it among them.
    if args.once:
        requests.reserve()
    try:
        httpd = serve(verifier, host=args.bind, port=args.port,
                      certfile=None if args.no_local_tls else str(pki / FILES["tls_cert"]),
                      keyfile=None if args.no_local_tls else str(pki / FILES["tls_key"]),
                      verbose=args.verbose, on_verdict=on_verdict,
                      on_request_object=on_request_object,
                      cors_origins=cors_origins, control_token=control_token,
                      on_control=requests.control if control_token else None,
                      on_control_read=requests.control_read if control_token else None,
                      name_requests=several, dc_api_origin=dc_api_page_origin)
    except BaseException:
        if args.once:
            requests.release()
        raise
    print("polaris-oid4vp serving on %s (listening on %s:%d)"
          % (verifier.request_uri[:-len(REQUEST_PATH)], args.bind, args.port))
    if args.no_local_tls:
        print("  the local listener is plain HTTP; a proxy or tunnel must provide the public HTTPS")
    print("  client_id     %s" % verifier.client_id)
    print("  request_uri   %s%s" % (verifier.request_uri, ""))
    print("  response_uri  %s" % verifier.response_uri)
    print("  anchor to register: %s" % (pki / FILES["anchor"]))
    if as_mdoc:
        print("  asks for      %s, docType %s (experimental)" % (MDOC_FORMAT, verifier.doctype_value))
    if dc_api_page_origin:
        print("  dc api page   %s%s (Digital Credentials API, experimental)"
              % (dc_api_page_origin, DC_API_PAGE_PATH))
    if cors_origins:
        print("  cors origins  %s" % " ".join(cors_origins))
    if status_resolver is not None:
        sources = (["%d anchored entr%s from %s" % (status_entries, "y" if status_entries == 1
                                                    else "ies", args.status_anchor)]
                   if args.status_anchor else [])
        if args.status_same_key_prefix:
            sources.append("same_key under %s" % args.status_same_key_prefix)
        print("  status lists  %s; %s; %s"
              % (" and ".join(sources),
                 "only a checked, VALID, fresh status is accepted" if require_status
                 else "the revocation state is reported, and a checked status that is not VALID "
                      "is refused",
                 "a list older than %d s is stale" % status_max_age if status_max_age
                 else "a list is stale only past the ttl it states, and one stating neither ttl "
                      "nor exp is not fresh"))
        if args.status_same_key_prefix:
            print("  status lists  a list under %s counts only when it verifies under the exact "
                  "key that verified that credential, so one an issuer signs with a newer key "
                  "than an older credential's is list_refused" % args.status_same_key_prefix)
        if issuer_jwks and not args.status_same_key_prefix:
            print("  status lists  an issuer trusted by --issuer-jwks gets no status check: an "
                  "entry names an x5c anchor, and a bare key has none (no_authority)")
        dead, unnamed = status_unchecked
        if unnamed:
            print("  status lists  an issuer whose chain ends at %s gets no status check: no "
                  "entry names that anchor (no_authority)" % "; ".join(unnamed))
        if dead:
            print("  status lists  %d entr%s name%s no --issuer-trust-anchor and never appl%s"
                  % (dead, "y" if dead == 1 else "ies", "s" if dead == 1 else "",
                     "ies" if dead == 1 else "y"))
    if mdoc_status_resolver is not None:
        print("  status lists  the status list or identifier list an mdoc's MSO names, counted when "
              "its signer chains to the --iaca-root the document signer chained to; %s; %s"
              % ("only a checked, VALID, fresh status is accepted" if require_status
                 else "a document whose MSO names no list is accepted, and one that names a list "
                      "passes only on a checked, VALID, fresh status",
                 "a list older than %d s is stale" % status_max_age if status_max_age
                 else "a list is stale only past the ttl it states"))
    elif as_mdoc:
        print("  status lists  not read (no --mdoc-status): a document whose MSO names a status "
              "list or identifier list is refused as status_required")
    if control_token:
        print("  control       POST %s, bearer token from %s, at most %d outstanding requests"
              % (CONTROL_PATH, args.control_token_file, CONTROL_OUTSTANDING_LIMIT))
    if verifier.verifier_info_profile:
        print("  verifier_info meets %s: ETSI TS 119 472-2 V1.2.1 RO-01 to RO-16, shape and labels "
              "only (the registration certificate's signature, chain and registry are not "
              "checked)" % verifier.verifier_info_profile)
        # Claimed only when it ran: with no certificate carried there was nothing to hold to.
        print("  %s" % ("the request asks for no more than its registration certificate registers"
                        if verifier.over_asking_checked else
                        "no registration certificate carried; the over-asking check did not run"))
    if dc_api_page_origin:
        # --once, --rearm and --control-token-file are refused beside --dc-api: the page is the
        # only way a request is started.
        print("\nOpen the dc api page in a browser to start a request.")
    else:
        print("\nStart a request with --once to print the parameters a wallet is launched with.")
    if args.once:
        _announce(requests.start(reserved=True))
    # Read while it serves, and stdout is often not a terminal (a pipe, a file, a container log
    # without -t), where Python holds what was printed until the buffer fills or the process
    # exits. So the lines above go out now, and each verdict line as it is printed (2026-10-15).
    sys.stdout.flush()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        requests.stop()
        httpd.shutdown()
        httpd.server_close()
    return 0


def _read_request(path):
    """The authorization request's claims: a JSON object, or the compact request object JWS as
    served, whose payload is read as it stands. Its signature is not checked here: this is the
    caller's own request, given to say what the wallet was asked."""
    text = pathlib.Path(path).read_text(encoding="utf-8").strip()
    if text.startswith("{"):
        return _loads_depth_bounded(text, "request")
    parts = text.split(".")
    if len(parts) != 3:
        raise ValueError("%s is neither a JSON object nor a compact JWS" % path)
    return _loads_depth_bounded(b64u_decode(parts[1]), "request object payload")


def _verdict_json(verdict, credential_format=SD_JWT_FORMAT):
    out = {"authentic": verdict.authentic, "code": verdict.code,
           "reason": written_reason(verdict.reason),
           "claims": _claim_names(verdict, credential_format)}
    said = _revocation_said(getattr(verdict, "revocation", None))
    if said is not None:
        out["revocation"] = said
    if verdict.transaction_data is not None:
        out["transaction_data"] = verdict.transaction_data
    return out


def _asked(request):
    """The format each credential query of the request asks for, by query id, and the docTypes
    its mso_mdoc queries name. Read leniently, to decide which flags the request reads: what is
    malformed here is `verify_response`'s to refuse."""
    dcql = request.get("dcql_query") if isinstance(request, dict) else None
    queries = dcql.get("credentials") if isinstance(dcql, dict) else None
    formats, doctypes = {}, []
    for query in queries if isinstance(queries, list) else ():
        if not isinstance(query, dict):
            continue
        qid, asked = query.get("id"), query.get("format")
        if not (isinstance(qid, str) and isinstance(asked, str)):
            continue
        formats[qid] = asked
        meta = query.get("meta")
        doctype = meta.get("doctype_value") if isinstance(meta, dict) else None
        if asked == MDOC_FORMAT and isinstance(doctype, str) and doctype and doctype not in doctypes:
            doctypes.append(doctype)
    return formats, doctypes


def _cmd_verdict(args) -> int:
    try:
        request = _read_request(args.request)
        formats, doctypes = _asked(request)
        asked = set(formats.values())
        if MDOC_FORMAT in asked and not args.experimental:
            raise ValueError("the request asks for %s, which is experimental and off by default; "
                             "add --experimental to judge it" % MDOC_FORMAT)
        # A flag no query of the request reads is refused rather than ignored.
        if args.iaca_root and asked and MDOC_FORMAT not in asked:
            raise ValueError("--iaca-root belongs to an %s query, and the request has none"
                             % MDOC_FORMAT)
        unread = [flag for flag, given in (("--issuer-jwks", args.issuer_jwks),
                                           ("--issuer-trust-anchor", args.issuer_trust_anchor),
                                           ("--status-anchor", args.status_anchor),
                                           ("--require-status", args.require_status),
                                           ("--status-max-age", args.status_max_age is not None),
                                           ("--status-same-key-prefix",
                                            args.status_same_key_prefix))
                  if given]
        if unread and MDOC_FORMAT in asked and SD_JWT_FORMAT not in asked:
            raise ValueError("%s belong%s to a %s query, and the request has none; an mdoc's "
                             "issuer is held to --iaca-root"
                             % (" and ".join(unread), "s" if len(unread) == 1 else "", SD_JWT_FORMAT))
        token = _loads_depth_bounded(pathlib.Path(args.vp_token).read_text(encoding="utf-8"),
                                     "vp_token")
        if isinstance(token, dict) and "vp_token" in token:   # a whole direct_post body
            token = token["vp_token"]
        issuer_jwks = _load_issuer_jwks(args.issuer_jwks) if args.issuer_jwks else []
        anchors = _load_trust_anchors(args.issuer_trust_anchor)
        # Each root is trusted for the docTypes the request's mso_mdoc queries name.
        iaca_roots = _load_iaca_roots(args.iaca_root, doctypes) if doctypes else None
        status_resolver, require_status, _, _, _ = _status_options(args, anchors)
        result = verify_response(request, token, transaction_data_scope=args.transaction_data_scope,
                                 issuer_jwks=issuer_jwks, trust_anchors=anchors, now=args.now,
                                 iaca_roots=iaca_roots, status_resolver=status_resolver,
                                 require_status=require_status)
    except SystemExit as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print("polaris-oid4vp: " + logged_line(str(exc)), file=sys.stderr)
        return 2
    problem = written_reason(result["problem"])
    print(json.dumps({
        "accepted": result["accepted"], "scope": result["scope"], "problem": problem,
        "expected": result["expected"], "either": result["either"],
        "verdicts": {qid: _verdict_json(v, formats.get(qid))
                     for qid, v in result["verdicts"].items()},
        "readings": {scope: {qid: _verdict_json(v, formats.get(qid)) for qid, v in verdicts.items()}
                     for scope, verdicts in result["readings"].items()},
        "response_refusals": result["response_refusals"],
    }, indent=2))
    if result["accepted"] is None:
        print("polaris-oid4vp: %s" % problem, file=sys.stderr)
        return 2
    return 0 if result["accepted"] else 1


def _parser() -> argparse.ArgumentParser:
    """The command line's parser: `main` parses with it, and the conformance drill parses a real
    serve command line with it before building its verifier from the helpers serve calls."""
    # NOT the module docstring's first line. That reads "cli.py -- ..." and put a source
    # filename on the first screen a stranger sees after installing the command, which is
    # the sort of thing every drill in this tree does harmlessly and a shipped binary
    # must not.
    ap = argparse.ArgumentParser(
        prog="polaris-oid4vp",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="An OpenID4VP 1.0 verifier under the High Assurance Interoperability "
                    "Profile: ask a wallet for a presentation and check what comes back.",
        epilog="""two commands, in this order:

  polaris-oid4vp keygen --out ./pki --host verifier.example
      The certificates the profile requires. It pins client_id_prefix=x509_hash, and the
      conformance suite refuses both a self-signed leaf and a chain carrying its own trust
      anchor, so this makes a CA, a leaf it signs, and a certificate for the listener.
      Prints the client_id and the anchor a counterparty registers. THESE KEYS ARE FOR
      TESTING.

  polaris-oid4vp serve --pki ./pki --port 9443 --issuer-jwks issuers.json
      Serves the signed request object and the response endpoint. With no --issuer-jwks it
      trusts no issuer and refuses every presentation, which is correct and is a trap, so
      it says so on stderr.

and one that judges a response already captured:

  polaris-oid4vp verdict --request request.json --vp-token vp_token.json --issuer-jwks i.json
      Checks every presentation in the vp_token against the request, its transaction_data
      under both readings of which entries each key binding JWT binds; with more than one
      credential, --transaction-data-scope names the reading that decides. Exit 0 accepted,
      1 refused, 2 when it cannot decide.""")
    sub = ap.add_subparsers(dest="command", required=True)

    g = sub.add_parser("keygen", help="make the certificates the HAIP profile requires")
    g.add_argument("--out", default="./pki")
    g.add_argument("--host", default=DEFAULT_HOST,
                   help="the name a wallet reaches the verifier by, written into both certificates: "
                        "a name or an IPv4 address, 127.0.0.1 by default; an address is written as one")
    g.add_argument("--port", type=int, default=9443)
    g.set_defaults(func=_cmd_keygen)

    s = sub.add_parser("serve", help="run a verifier")
    s.add_argument("--pki", default="./pki",
                   help="the directory keygen wrote: its client.pem holds the request signer's leaf and then any "
                        "intermediates, all sent in x5c in that order; a self-signed certificate after the "
                        "leaf is refused")
    s.add_argument("--host", default=DEFAULT_HOST,
                   help="the name a wallet reaches this by, a name or an IPv4 address: 127.0.0.1 by "
                        "default, the address --bind listens on by default; give the name keygen was given")
    s.add_argument("--bind", default="127.0.0.1",
                   help="the address to listen on: 127.0.0.1, this machine only, by default; "
                        "0.0.0.0 for every interface, as a wallet or suite elsewhere needs; "
                        "an empty one is refused")
    s.add_argument("--port", type=int, default=9443)
    s.add_argument("--public-base-url", default=None, metavar="URL",
                   help="the HTTPS origin a wallet reaches this verifier by when it is behind a "
                        "reverse proxy or tunnel (e.g. https://verifier.example); used for the "
                        "request_uri and response_uri in place of https://host:port")
    s.add_argument("--no-local-tls", action="store_true",
                   help="serve the local listener over plain HTTP, for when a reverse proxy or "
                        "tunnel terminates TLS and provides the public HTTPS (pair with "
                        "--public-base-url); the listener still binds --bind")
    s.add_argument("--cors-origin", action="append", default=[], metavar="ORIGIN",
                   help="for a wallet that runs in a browser page: answer requests from ORIGIN "
                        "(e.g. https://wallet.example, repeatable, or * alone for every origin) "
                        "to /request.jwt and /response with Access-Control-Allow-Origin and "
                        "Vary: Origin, and their preflight OPTIONS; off by default")
    s.add_argument("--issuer-jwks", default=None,
                   help="a JSON file of issuer public JWKs to trust")
    s.add_argument("--issuer-trust-anchor", action="append", default=[], metavar="PEM",
                   help="a PEM file of CA certificates an issuer's x5c leaf must chain to "
                        "(repeatable); the HAIP way to trust an issuer")
    s.add_argument("--status-anchor", default=None, metavar="FILE",
                   help="a JSON array of anchored status entries, each {credential_anchor: PEM "
                        "file, status_uri_prefix: https URI ending in /, status_anchor: PEM file, "
                        "why}: for a credential whose x5c chain ended at credential_anchor, a "
                        "Token Status List under the prefix is fetched and believed when its "
                        "signer's x5c chains to status_anchor. PEM files are read relative to FILE")
    s.add_argument("--status-same-key-prefix", default=None, metavar="PREFIX",
                   help="an https URI ending in /: a Token Status List under it is fetched and "
                        "counted only when it verifies under the exact key that verified "
                        "that credential (the same_key basis); it may not overlap a "
                        "--status-anchor entry's prefix")
    s.add_argument("--mdoc-status", action="store_true",
                   help="with --format mso_mdoc or --age-check, read each document's revocation status: the "
                        "status list or identifier list its MSO names (ISO/IEC 18013-5 12.3.6), "
                        "fetched over https from a public address and counted only when its "
                        "signer chains to the --iaca-root the document signer chained to; a "
                        "document a list calls revoked, or an identifier list names, is refused")
    s.add_argument("--require-status", action="store_true",
                   help="refuse every presentation whose status is not checked, VALID and fresh "
                        "(needs --status-anchor or --status-same-key-prefix, or --mdoc-status "
                        "with --format mso_mdoc)")
    s.add_argument("--status-max-age", default=None, metavar="SECONDS",
                   help="a status list older than SECONDS is stale, whatever ttl it states; "
                        "without it a Token Status List that states neither ttl nor exp is never "
                        "fresh (needs --status-anchor or --status-same-key-prefix, or "
                        "--mdoc-status with --format mso_mdoc or --age-check)")
    s.add_argument("--claim", action="append", default=[], metavar="PATH[=VALUE]",
                   help="a claim to ask for (repeatable; default given_name and family_name): a "
                        "name, a dotted path of object keys such as age_equal_or_over.18, or a "
                        "JSON array of keys; =VALUE (e.g. =true) is the value it must have. With "
                        "--format mso_mdoc, a JSON array of a namespace and an element, such as "
                        "'[\"org.iso.18013.5.1\",\"age_over_21\"]=true'")
    s.add_argument("--vct", action="append", default=[], metavar="TYPE",
                   help="a credential type to accept (repeatable; default urn:eudi:pid:1)")
    s.add_argument("--format", default=None, choices=CREDENTIAL_FORMATS,
                   help="the credential format to ask for: dc+sd-jwt, the default, or mso_mdoc, "
                        "an ISO/IEC 18013-5 mdoc, which is experimental and needs --experimental")
    s.add_argument("--doctype", default=None, metavar="DOCTYPE",
                   help="with --format mso_mdoc: the docType to ask for, such as "
                        "org.iso.18013.5.1.mDL")
    s.add_argument("--iaca-root", action="append", default=[], metavar="PEM",
                   help="with --format mso_mdoc: a PEM file of IACA root certificates a "
                        "document's signer must chain to, each trusted for --doctype (repeatable)")
    s.add_argument("--experimental", action="store_true",
                   help="turn on what is off by default: --format mso_mdoc, --dc-api and --age-check")
    s.add_argument("--verifier-info", default=None, metavar="FILE",
                   help="verifier attestations to put in the request object: a JSON array "
                        "(OpenID4VP 1.0 section 5.1) or one object (as the German EUDI wallet "
                        "guide shows), e.g. [{\"format\": \"registration_cert\", \"data\": "
                        "\"<the base64url encoding of the serialized RP registration certificate>\"}] "
                        "(ETSI TS 119 472-2 V1.3.1 RO-16's words)")
    s.add_argument("--verifier-info-profile", default=None, choices=VERIFIER_INFO_PROFILES,
                   help="hold --verifier-info to a profile before listening, and exit 2 naming the "
                        "requirement it fails: etsi-119472-2, ETSI TS 119 472-2 V1.2.1's RO-01 to "
                        "RO-16 (shape and labels only; the registration certificate's signature, "
                        "chain and registry are not checked), and, when a registration "
                        "certificate is carried, a request asking for no more than it registers")
    s.add_argument("--credential-query-id", default=None, metavar="ID",
                   help="the id of the request's DCQL credential query (default pid, or mdoc with "
                        "--format mso_mdoc), which transaction_data entries name in credential_ids")
    s.add_argument("--transaction-data", default=None, metavar="FILE",
                   help="a JSON array of transaction_data entries (OpenID4VP 1.0 section 8.4) for "
                        "the request --once starts: each a base64url string, sent exactly as "
                        "given, or a JSON object, encoded here. The key binding JWT must bind "
                        "every one; a TS12 payment must satisfy TS12's schema")
    s.add_argument("--once", action="store_true",
                   help="start one authorization request at startup and print its parameters "
                        "and its launch links (openid4vp://, haip-vp://, eu-eaap://)")
    s.add_argument("--rearm", action="store_true",
                   help="with --once: when the request ends, start the next with the same "
                        "specification and print its parameters and launch links as --once "
                        "does. Under --rearm any answer at the response URI about the current "
                        "request ends it (accepted, refused, or a wallet's error response; "
                        "with neither --rearm nor --control-token-file a refusal leaves the "
                        "request open), and so does the "
                        "end of its lifetime, which a timer notices with no wallet asking: an "
                        "idle server starts and prints a new request each time one expires. "
                        "--result then describes the current request and keeps the one that "
                        "ended as previous; refused with --control-token-file")
    s.add_argument("--control-token-file", default=None, metavar="FILE",
                   help="turn on POST /control/request on this listener, same TLS mode: FILE "
                        "holds the bearer token (read at startup, never from the command line; "
                        "at least 32 printable ASCII characters); on Linux and macOS a FILE "
                        "with any permission for others is refused (0600, or 0640 for its "
                        "group). A call with "
                        "`Authorization: Bearer TOKEN` starts a request and is answered 201 "
                        "with its request number, state, launch links, request_uri and "
                        "client_id; an optional JSON body names claims (each as --claim takes "
                        "it) and vct for that request alone. A request started here ends at an "
                        "answer, accepted, refused or a wallet's error response, as under "
                        "--rearm, or when it expires. Without the header, or with a "
                        "wrong token, 401 and nothing else; at most 64 requests outstanding "
                        "(429 beyond). The path never carries CORS headers. "
                        "GET /control/request/N with the same token answers what became of "
                        "request N, and for an accepted SD-JWT VC presentation the claims it "
                        "disclosed, returned in one read only, the first after the acceptance, "
                        "and not after the request lifetime from the answer. --result follows "
                        "the newest request; "
                        "refused with --rearm")
    s.add_argument("--result", default=None, metavar="FILE",
                   help="with --once (or --control-token-file): keep FILE a JSON object saying "
                        "what became of that request, rewritten whole at startup and before "
                        "each answer goes out: outcome (nothing_received until a response "
                        "arrives, then accepted, refused or wallet_error), response.status_code "
                        "(the HTTP status the wallet was answered), check and reason (what "
                        "refused it, as the <- line says), claims (the names accepted; an "
                        "mdoc's elements each as its namespace and its name), state, "
                        "request_object (the fetches served and refused) and responses (how "
                        "many arrived). With --rearm or --control-token-file it describes the "
                        "newest request and adds request (1, 2, 3 ... in start order, 0 before "
                        "the first), and under --rearm previous (the request that ended, whole)")
    s.add_argument("--dc-api", action="store_true",
                   help="with --experimental and --format mso_mdoc: serve a page at /dc-api/ that "
                        "asks the browser for an mdoc over the Digital Credentials API (a signed "
                        "request, response mode dc_api.jwt) and posts the answer back to this "
                        "listener; needs --dc-api-origin; refused with --once, --rearm, --result "
                        "and --control-token-file")
    s.add_argument("--dc-api-origin", default=None, metavar="ORIGIN",
                   help="with --dc-api: the origin the page is opened at, as the browser writes it "
                        "(https://verifier.example, or http on localhost or 127.0.0.1); requests are "
                        "made for it and only a post from it is answered")
    s.add_argument("--dc-api-client-metadata", default=None, metavar="FILE",
                   help="with --dc-api: a JSON object whose members are added to the "
                        "client_metadata of each Digital Credentials API request, never in place "
                        "of one the verifier writes (jwks, vp_formats_supported, "
                        "encrypted_response_enc_values_supported); at most 16384 bytes written as "
                        "compact JSON")
    s.add_argument("--age-check", default=None, metavar="N",
                   help="with --experimental, --dc-api-origin and --age-roots: serve a page at /age/ "
                        "that asks a wallet over the Digital Credentials API for one element, "
                        "age_over_N (N is 18 or 21), and answers N or over, under N, or could not "
                        "check; the listener then serves that page and nothing else. Implies "
                        "--format mso_mdoc; takes --dc-api-client-metadata, and --mdoc-status with "
                        "--status-max-age; refused with every flag that makes or reads another "
                        "request")
    s.add_argument("--age-roots", default=None, metavar="FILE",
                   help="with --age-check: a JSON array of the roots the page trusts, each "
                        "{\"label\", \"doctype\", \"pem\", \"sha256\"}: the label the page shows, the one "
                        "docType the root may sign (org.iso.18013.5.1.mDL, com.google.wallet.idcard.1 "
                        "or eu.europa.ec.av.1), the PEM file's path (relative to FILE) and the "
                        "SHA-256 of that file's bytes, in hex; serve refuses to start on a mismatch")
    s.add_argument("--verbose", action="store_true")
    s.set_defaults(func=_cmd_serve)

    d = sub.add_parser("verdict", help="judge a captured response against its request")
    d.add_argument("--request", required=True, metavar="FILE",
                   help="the authorization request: its claims as a JSON object, or the request "
                        "object JWS as served (its signature is not checked here)")
    d.add_argument("--vp-token", required=True, metavar="FILE",
                   help="the vp_token as a JSON object, or the decrypted response carrying one")
    d.add_argument("--issuer-jwks", default=None,
                   help="a JSON file of issuer public JWKs to trust")
    d.add_argument("--issuer-trust-anchor", action="append", default=[], metavar="PEM",
                   help="a PEM file of CA certificates an issuer's x5c leaf must chain to")
    d.add_argument("--status-anchor", default=None, metavar="FILE",
                   help="as for serve: anchored status entries; each status list is fetched and "
                        "judged as it is now, whatever --now says")
    d.add_argument("--status-same-key-prefix", default=None, metavar="PREFIX",
                   help="as for serve: a status list under PREFIX counts only under the exact "
                        "key that verified that credential")
    d.add_argument("--require-status", action="store_true",
                   help="refuse every presentation whose status is not checked, VALID and fresh "
                        "(needs --status-anchor or --status-same-key-prefix; not for a request "
                        "that asks for mso_mdoc)")
    d.add_argument("--status-max-age", default=None, metavar="SECONDS",
                   help="as for serve: a status list older than SECONDS is stale")
    d.add_argument("--transaction-data-scope", choices=TRANSACTION_DATA_SCOPES, default=None,
                   help="which entries each key binding JWT must bind: per_credential, those "
                        "naming its credential query; all_entries, every one. Needed when the "
                        "two differ")
    d.add_argument("--iaca-root", action="append", default=[], metavar="PEM",
                   help="for an mso_mdoc query: a PEM file of IACA root certificates a document's "
                        "signer must chain to, each trusted for the docTypes the request's "
                        "mso_mdoc queries name (repeatable)")
    d.add_argument("--experimental", action="store_true",
                   help="judge a request that asks for mso_mdoc, which is experimental and off "
                        "by default")
    d.add_argument("--now", type=float, default=None, metavar="SECONDS",
                   help="judge as of this POSIX time, such as when the response was captured; an "
                        "mdoc's verdict then says it was judged at the supplied instant")
    d.set_defaults(func=_cmd_verdict)
    return ap


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
