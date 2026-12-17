#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris-oid4vp-conformance-drill.py -- run the real verifier against the real suite.

Everything else in `packages/polaris-oid4vp` is checked against material this repository
produced. This runs the actual `polaris_oid4vp.Verifier` against the OpenID Foundation
conformance suite's `oid4vp-1final-verifier-haip-test-plan`, module by module, and reports
what the suite says.

**It needs a suite.** MIT, prebuilt images, no account:

    git clone --depth 1 https://gitlab.com/openid/conformance-suite.git
    cd conformance-suite && docker compose -f docker-compose-prebuilt.yml up -d
    python3 scripts/polaris-oid4vp-conformance-drill.py --harness-status

The prebuilt suite serves a self-signed certificate for `localhost`, so a run on the shipped
status path (below) passes `--suite-ca CA.pem` in place of `--harness-status`, for a suite whose
TLS serves a certificate under that CA for the name its status URIs use (`SUITE_PUBLIC_HOST`).

It does not run in the Polaris CI workflow for that reason. The wallet canary
(`.github/workflows/wallet-canary.yml`, weekly) starts the suite's prebuilt images on a runner and
runs this against the PUBLISHED package: with POLARIS_OID4VP_INSTALLED=1 the verifier is the
installed `polaris_oid4vp`, not the tree's.

WHAT PASSING MEANS, AND WHAT IT DOES NOT. The nine negative modules are scored
automatically: the suite's wallet sends a presentation broken in one specific way and the
module passes the moment the verifier answers 4xx. Those are real, machine-checked verdicts
from somebody else's code. The five positive modules end in REVIEW instead, because the suite
wants a screenshot of a verifier displaying a successful verification, and this drill cannot
produce one and will not pretend to. The suite runs a module's end-of-test checks after that
screenshot, so they are outside this drill; the one that asks whether the verifier read the
credential's status is answered here by the verdict's own word, printed with each accepted
presentation. A run here is not a certification and is not published: see
`lab/EXTERNAL-NOUNS.md` for what would be.

TWO NEGATIVE CONTROLS, one per direction, because the two halves of this plan fail in
opposite ways and a control for one says nothing about the other.

A verifier that always answers **400** must fail happy-flow. A verifier that always answers
**200** must get the automatic pass on none of the nine negative modules, and that is the
control that matters: the negative modules pass on a 4xx and nothing else, so nine green
modules and a suite that had quietly stopped sending anything look exactly alike without it.
The run is VOID if either control goes unnoticed, and says which.

THE sd_jwt_vc STATUS LISTS ARE READ BY THE SHIPPED PATH (2026-12-17). The suite signs each
Token Status List with the credential signing JWK this drill configures (its
VP1FinalGenerateJwtStatusListToken), so the list's signer is the credential's own key: the
same-key basis. The verifier is the one `serve --issuer-jwks FILE --status-same-key-prefix
PREFIX` builds, PREFIX the https prefix the suite writes its lists under (`suite_status_prefix`):
a real serve command line, parsed by the command's parser, turned into a verifier by the helpers
serve calls (`_load_issuer_jwks`, `_status_options`, `verifier_from`). A list counts only when it
verifies under the exact key that verified that credential, and only under that prefix. Against
the local suite the drill supplies the shipped fetch's two seams, as for iso_mdl below, so it
needs `--suite-ca`; against a suite on a public name it supplies none. `--harness-status` keeps
the resolver this drill used before (`harness_status_resolver`, every line it prints saying
HARNESS) for a local suite without `--suite-ca` or a polaris_oid4vp without
`--status-same-key-prefix`; `--certification` refuses it, so a published plan is the shipped
path's.

`--credential-format iso_mdl` runs the plan's mdoc variant instead: the suite's wallet presents
an ISO/IEC 18013-5 mdoc signed under the IACA root the suite serves at `/mdoc-iaca-root.pem`,
which this reads from the suite and gives the verifier as its one trusted root. Seven modules,
four positive and three negative (`invalid-session-transcript`, `present-revoked-credential` and
`present-credential-on-identifier-list`), under the same two controls. The verifier is the one
`serve --format mso_mdoc --mdoc-status` builds: a real serve command line, parsed by the command's
parser, turned into a verifier by the helpers serve calls (`_mdoc_status_options`,
`verifier_from`). So the mdoc's MSO revocation lists ARE read by the shipped path:
`mdoc_status.make_mdoc_resolver` over `status_fetch.fetch_status_list`, decided under the suite's
IACA root. The drill supplies only the fetch's two seams, a TLS context that trusts the CA
`--suite-ca` names alone, host names checked, and a connect that reaches the suite's own loopback
address on its port and nowhere else, because the shipped connect refuses loopback addresses by
design (`status_fetch.address_refusal`).

`--only` names modules by their full name or without the `oid4vp-1final-verifier-` prefix; a
name no module has, or a selection of none, exits 2 before anything runs (a run of nothing would
print "0 of 0 modules clean" and exit 0, a gate that measured nothing).
"""
import argparse
import json
import secrets
import os
import pathlib
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
if not os.environ.get("POLARIS_OID4VP_INSTALLED"):
    sys.path.insert(0, str(ROOT / "packages" / "polaris-oid4vp"))

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from polaris_oid4vp.cli import FILES, keygen  # noqa: E402
from polaris_oid4vp.jwe import b64u_encode  # noqa: E402
from polaris_oid4vp.serve import serve  # noqa: E402
from polaris_oid4vp.verifier import Verifier  # noqa: E402

#: What the SUITE is told to fetch. Against the local suite in Docker that is
#: host.docker.internal; against the hosted one it has to be a public HTTPS name, which
#: is what POLARIS_PUBLIC_ORIGIN is for. The verifier still listens on PORT locally; the
#: origin only changes the URLs it puts in the request object.
HOST = "host.docker.internal"
PORT = 9443
PUBLIC_ORIGIN = os.environ.get("POLARIS_PUBLIC_ORIGIN", "")
#: The alias is the path segment the wallet is launched at, and the suite treats a
#: SECOND test started under an alias as a reason to interrupt the FIRST. One fixed
#: alias across eleven modules therefore had each test kill its predecessor: the seven
#: negative ones survived because a 4xx finishes them immediately, while all four
#: positive ones reached REVIEW, waited for a screenshot that never came, and were
#: INTERRUPTED the moment the next module started. The suite said so in as many words:
#: "Stopping test due to alias conflict ... you will need to rerun this test and ensure
#: you complete all steps in this test before you move onto the next test."
#: A unique alias per test is the fix the suite itself recommends.
ALIAS_BASE = "polaris-verifier"
PLAN = "oid4vp-1final-verifier-haip-test-plan"

#: The fourteen sd_jwt_vc modules this drill runs. The nine marked False are scored
#: automatically on a 4xx; the five marked True end in REVIEW and need a human screenshot.
#: The last three are named as the suite's plan names them at its commit dd82c6d92fab
#: (2026-12-09): `present-revoked-credential` also fails a verifier that never fetched the list.
MODULES = [
    ("oid4vp-1final-verifier-happy-flow", True),
    ("oid4vp-1final-verifier-minimal-cnf-jwk", True),
    ("oid4vp-1final-verifier-request-uri-method-post", True),
    ("oid4vp-1final-verifier-request-uri-fetched-twice", True),
    ("oid4vp-1final-verifier-invalid-kb-jwt-signature", False),
    ("oid4vp-1final-verifier-invalid-credential-signature", False),
    ("oid4vp-1final-verifier-invalid-sd-hash", False),
    ("oid4vp-1final-verifier-invalid-kb-jwt-nonce", False),
    ("oid4vp-1final-verifier-invalid-kb-jwt-aud", False),
    ("oid4vp-1final-verifier-kb-jwt-iat-in-past", False),
    ("oid4vp-1final-verifier-kb-jwt-iat-in-future", False),
    ("oid4vp-1final-verifier-present-credential-without-status", True),
    ("oid4vp-1final-verifier-present-revoked-credential", False),
    ("oid4vp-1final-verifier-wrong-vct", False),
]

#: The five iso_mdl modules this drill runs, named as the suite's plan names them (read at its
#: commit daca6ad2, 2026-11-13). The negative one presents an mdoc whose device signature is
#: over a session transcript built from the verifier's nonce with "INVALID" appended.
MDOC_MODULES = [
    ("oid4vp-1final-verifier-happy-flow", True),
    ("oid4vp-1final-verifier-request-uri-method-post", True),
    ("oid4vp-1final-verifier-request-uri-fetched-twice", True),
    ("oid4vp-1final-verifier-present-credential-without-status", True),
    ("oid4vp-1final-verifier-invalid-session-transcript", False),
    # The MSO names a status list (ISO/IEC 18013-5 12.3.6.3) or an identifier list (12.3.6.4)
    # that marks it revoked; the suite fails a verifier that does not fetch it (read at 62da747).
    ("oid4vp-1final-verifier-present-revoked-credential", False),
    ("oid4vp-1final-verifier-present-credential-on-identifier-list", False),
]

#: The plan's `credential_format` variant, and the modules run under each.
FORMATS = {"sd_jwt_vc": MODULES, "iso_mdl": MDOC_MODULES}

#: What the mdoc query asks for: the mDL docType and two elements the suite's wallet holds.
MDL_DOCTYPE = "org.iso.18013.5.1.mDL"
MDL_NAMESPACE = "org.iso.18013.5.1"
MDL_CLAIMS = [[MDL_NAMESPACE, "family_name"], [MDL_NAMESPACE, "given_name"]]

#: The drill's own calls to the suite's API. Unverified unless --suite-ca is given (main turns the
#: checks on then); the iso_mdl status fetch never uses this context (suite_status_fetch).
_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE

#: Each certificate error the iso_mdl status fetch met; one stops the run at the module it was in.
CERT_ERRORS = []

#: What the run saw, in order: ("fetch", uri, media type, bytes) for each status list the shipped
#: fetch returned, ("verdict", HTTP status, verdict) for each answer the listener gave. A module's
#: decisive trace is the part it added.
TRACE = []


def decisive(module, seen, credential_format="iso_mdl", basis=None):
    """(clean, lines): the decisive status trace of one module, from what it added to TRACE.
    Clean only when the one verdict is what the module is there to show and the fetches are the
    ones it rests on: a revoked credential refused 400 revoked on its list, fetched from the URI
    the credential names in that mechanism's media type and checked fresh; a current one
    accepted 200 on a checked, fresh 0 fetched the same way, or on a credential that names no
    list with nothing fetched; an iso_mdl broken session transcript refused with no list read;
    any other sd_jwt_vc negative module refused 400. For sd_jwt_vc a checked status counts only
    on `basis`, the authority the run's resolver grants (`same_key` on the shipped path,
    `HARNESS` under --harness-status), and a Token Status List is fetched as a JWT."""
    from polaris_oid4vp import status_fetch
    if credential_format == "sd_jwt_vc":
        media = {None: STATUS_LIST_JWT, "status_list": STATUS_LIST_JWT}
    else:
        media = {"status_list": status_fetch.STATUS_LIST_CWT,
                 "identifier_list": status_fetch.IDENTIFIER_LIST_CWT}
    fetches = [entry for entry in seen if entry[0] == "fetch"]
    verdicts = [entry for entry in seen if entry[0] == "verdict" and entry[2] is not None]
    lines = ["GET %s  Accept: %s  -> %d bytes" % entry[1:] for entry in fetches]
    for _, status, verdict in verdicts:
        rev = verdict.revocation if isinstance(verdict.revocation, dict) else {}
        lines.append("<- %d %s  revocation %s, %s, status %s, fresh %s, stale %s"
                     % (status, verdict.code or "authentic", rev.get("state"), rev.get("mechanism"),
                        rev.get("status"), rev.get("fresh"), rev.get("stale")))
    if len(verdicts) != 1:
        return False, lines + ["one verdict expected, %d seen" % len(verdicts)]
    _, status, verdict = verdicts[0]
    rev = verdict.revocation if isinstance(verdict.revocation, dict) else {}
    on_its_list = bool(fetches) and all(uri == rev.get("uri") and accept == media.get(rev.get("mechanism"))
                                        for _, uri, accept, _ in fetches)
    checked_fresh = (rev.get("state") == "checked" and rev.get("fresh") is True
                     and rev.get("stale") is False
                     and (credential_format != "sd_jwt_vc" or rev.get("authority") == basis))
    no_list = rev.get("state") == "no_status_claim" and not fetches
    short = module.replace(_MODULE_PREFIX, "")
    if credential_format == "sd_jwt_vc":
        lines[len(fetches):] = ["%s  authority %s" % (line, rev.get("authority"))
                                for line in lines[len(fetches):]]
        if short == "present-revoked-credential":
            clean = (status == 400 and verdict.code == "revoked" and on_its_list and checked_fresh
                     and rev.get("status") not in (None, 0))
        elif short == "present-credential-without-status":
            clean = status == 200 and verdict.authentic and no_list
        elif not dict(MODULES).get(module, True):
            clean = status == 400 and not verdict.authentic
        else:
            clean = status == 200 and verdict.authentic and (
                no_list or (on_its_list and checked_fresh and rev.get("status") == 0))
        return clean, lines
    if short == "invalid-session-transcript":
        clean = status == 400 and not verdict.authentic and not fetches
    elif short in ("present-revoked-credential", "present-credential-on-identifier-list"):
        clean = (status == 400 and verdict.code == "revoked" and on_its_list and checked_fresh
                 and rev.get("mechanism") == ("status_list" if short == "present-revoked-credential"
                                              else "identifier_list")
                 and rev.get("status") not in (None, 0))
    elif short == "present-credential-without-status":
        clean = status == 200 and verdict.authentic and no_list
    else:
        clean = status == 200 and verdict.authentic and (
            no_list or (on_its_list and checked_fresh and rev.get("status") == 0))
    return clean, lines


def _tls_failure(exc):
    """True when `exc`, or an error it wraps (urllib's `reason`, a cause or a context), is a TLS
    error: a certificate that did not verify, or a name it does not carry."""
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, ssl.SSLError) or isinstance(getattr(exc, "reason", None), ssl.SSLError):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


#: Bearer token for a HOSTED suite. The local suite runs in dev mode and authenticates
#: nobody, which is why this drill needed no credential to reach eleven modules. The
#: Foundation's hosted service at certification.openid.net does authenticate, and its
#: token comes from a page you can only see after signing in with Google or GitLab. So
#: the token is read from the environment and never from this repository.
CONFORMANCE_TOKEN = os.environ.get("CONFORMANCE_TOKEN", "")


def api(base, path, method="GET", body=None, timeout=90):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    if data:
        req.add_header("Content-Type", "application/json")
    if CONFORMANCE_TOKEN:
        req.add_header("Authorization", "Bearer " + CONFORMANCE_TOKEN)
    try:
        with urllib.request.urlopen(req, context=_CTX, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        raise SystemExit("%s %s -> %d %s" % (method, path, e.code, e.read()[:300]))
    return json.loads(raw) if raw else None


def build_pki(workdir):
    """The certificates the profile requires, from the PACKAGE rather than from here.

    This function used to carry its own copy of the CA-and-leaf construction. Two copies of
    a rule the conformance suite enforces is two places for it to drift, and the copy inside
    the drill is the one that would stay right while the shipped one rotted: the drill is
    what gets run against the suite. `polaris-oid4vp keygen` is now the single source, and
    this reads what it wrote.
    """
    keygen(workdir, HOST)
    return {
        "ca_pem": (workdir / FILES["anchor"]).read_text(),
        "leaf_pem": (workdir / FILES["client_cert"]).read_bytes(),
        "leaf_key_pem": (workdir / FILES["client_key"]).read_bytes(),
    }


def credential_signing_jwk():
    key = ec.generate_private_key(ec.SECP256R1())
    priv = key.private_numbers()
    pub = priv.public_numbers
    return {"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "suite-issuer",
            "d": b64u_encode(priv.private_value.to_bytes(32, "big")),
            "x": b64u_encode(pub.x.to_bytes(32, "big")),
            "y": b64u_encode(pub.y.to_bytes(32, "big"))}


#: The path the suite serves a test's Token Status List at: <base_url>/statuslists/<20
#: alphanumerics>, where base_url is the test's own /test/a/<alias> (its RevocationListReference).
_STATUS_PATH = re.compile(r"/test/a/[A-Za-z0-9._-]+/statuslists/[A-Za-z0-9]+\Z")

#: The host the suite names itself by in the URIs it writes (its BASE_URL in
#: docker-compose-prebuilt.yml).
SUITE_PUBLIC_HOST = "localhost.emobix.co.uk"

#: A Token Status List JWT's media type, named here rather than read from the package: the
#: weekly canary runs this drill on the published release, and `status_fetch` has a constant
#: for it only from 1.5.0.
STATUS_LIST_JWT = "application/statuslist+jwt"

#: The most the harness reads of one list: the size `status.decide` refuses above (2 MiB).
_STATUS_MAX_BYTES = 2 * 1024 * 1024

#: What each module's name starts with; `--only` takes a name with or without it.
_MODULE_PREFIX = "oid4vp-1final-verifier-"


def select_modules(all_modules, only):
    """The (module, needs_screenshot) pairs `--only` names, in the plan's order, or every one
    without it. A name is a module's full name or that name without `_MODULE_PREFIX`. ValueError
    for a name no module has, and for a selection that leaves none: a run of nothing would print
    "0 of 0 modules clean" and exit 0, a gate that measured nothing (2026-12-17)."""
    if only is None:
        return list(all_modules)
    full = {}
    for module, _ in all_modules:
        full[module] = module
        if module.startswith(_MODULE_PREFIX):
            full[module[len(_MODULE_PREFIX):]] = module
    names = [name.strip() for name in only.split(",") if name.strip()]
    unknown = [name for name in names if name not in full]
    if unknown:
        raise ValueError("--only names %s, which no module of this plan has; its modules are %s"
                         % (", ".join(unknown),
                            ", ".join(m[len(_MODULE_PREFIX):] for m, _ in all_modules)))
    wanted = {full[name] for name in names}
    selected = [pair for pair in all_modules if pair[0] in wanted]
    if not selected:
        raise ValueError("--only %r selects no module, and a run of none measures nothing" % only)
    return selected


def _on_loopback(suite):
    """True when `--suite` names this machine: localhost, or a loopback address."""
    import ipaddress
    host = urllib.parse.urlsplit(suite).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def suite_status_prefix(suite):
    """The https prefix the suite writes each test's Token Status List under, for
    `--status-same-key-prefix`: the host the suite names itself by (`SUITE_PUBLIC_HOST` when
    `--suite` is this machine, else `--suite`'s host), `--suite`'s port when it is not 443, and
    `/test/a/`, the path every test's lists sit under (`_STATUS_PATH`)."""
    where = urllib.parse.urlsplit(suite)
    host = SUITE_PUBLIC_HOST if _on_loopback(suite) else where.hostname
    port = "" if where.port in (None, 443) else ":%d" % where.port
    return "https://%s%s/test/a/" % (host, port)


def recorded_fetch():
    """The shipped `fetch_status_list`, unchanged, recording each list it returns in TRACE:
    for a suite on a public name, where the drill supplies no seam."""
    from polaris_oid4vp import status_fetch
    shipped = status_fetch.fetch_status_list

    def fetch(uri, accept=STATUS_LIST_JWT):
        body = shipped(uri, accept=accept)
        print("  status fetch (shipped, no seams) %s [%s] -> %d bytes" % (uri, accept, len(body)),
              flush=True)
        TRACE.append(("fetch", uri, accept, len(body)))
        return body

    return fetch


def harness_status_resolver(suite, issuer_jwk):
    """HARNESS, not the shipped path: a status resolver for the suite's own Token Status Lists.

    The suite signs them with the credential signing JWK this drill configured, so the one
    authority granted is that key, verified here with `cryptography` rather than with the
    package under test. The fetch goes only to the suite under test (`--suite`), only for a path
    of the form the suite serves lists at, with no redirect followed and at most 2 MiB read; the
    host the credential's URI names is not connected to, because the suite writes its own
    external name there and the drill reaches it at `--suite`. Every verdict it grants carries
    the authority basis "HARNESS"."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from polaris_oid4vp import status as S
    from polaris_oid4vp.jwe import b64u_decode

    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(b64u_decode(issuer_jwk["x"]), "big"),
        int.from_bytes(b64u_decode(issuer_jwk["y"]), "big"), ec.SECP256R1()).public_key()

    def verify(signing_input, signature, header):
        if header.get("alg") != "ES256" or len(signature) != 64:
            return False
        try:
            public.verify(encode_dss_signature(int.from_bytes(signature[:32], "big"),
                                               int.from_bytes(signature[32:], "big")),
                          bytes(signing_input), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True

    def authority(*, status_uri, **_):
        if urllib.parse.urlsplit(status_uri).scheme != "https" or \
                not _STATUS_PATH.match(urllib.parse.urlsplit(status_uri).path):
            return None
        return (verify, "HARNESS", "the suite signs its status lists with the credential "
                                   "signing JWK this drill configured")

    def fetch(uri):
        path = urllib.parse.urlsplit(uri).path
        request = urllib.request.Request(suite + path,
                                         headers={"Accept": STATUS_LIST_JWT})
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_CTX),
                                             _NoRedirect)
        with opener.open(request, timeout=30) as response:
            body = response.read(_STATUS_MAX_BYTES + 1)
        if len(body) > _STATUS_MAX_BYTES:
            raise ValueError("the list is over %d bytes" % _STATUS_MAX_BYTES)
        print("  HARNESS status fetch %s%s -> %d bytes" % (suite, path, len(body)), flush=True)
        TRACE.append(("fetch", uri, STATUS_LIST_JWT, len(body)))
        return body

    return S.make_resolver(authority, fetch)


def suite_status_fetch(suite, cafile):
    """The SHIPPED `fetch_status_list`, given the two seams it exposes for a listener on this
    machine, for the suite's MSO revocation lists: `context` trusts only the CA in `cafile`
    (--suite-ca, the CA the local suite's TLS was provisioned under), with the default checks,
    the host name the status URI names among them, and `connect` reaches the suite's port on a
    loopback address only. Nothing is read from the server to decide what to trust. Everything
    else is the product's: https only, the Accept header per mechanism, no redirect, the size and
    time limits. A certificate error is recorded in CERT_ERRORS, and the run stops at that module.
    The iso_mdl run puts what this returns in place of `status_fetch.fetch_status_list`, which the
    command's resolver looks up at each call, so the shipped function is bound here, before that."""
    import ipaddress
    import socket
    from polaris_oid4vp import status_fetch
    shipped = status_fetch.fetch_status_list

    where = urllib.parse.urlsplit(suite)
    port = where.port or 443
    context = ssl.create_default_context(cafile=cafile)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    # The suite writes its BASE_URL host into each status URI (docker-compose-prebuilt.yml's
    # default, which need not resolve on this machine); the drill reaches the suite at --suite.
    names = {where.hostname, SUITE_PUBLIC_HOST}

    def connect(address, timeout=None, source_address=None):
        host, asked = address
        if host not in names or asked != port:
            raise ValueError("DRILL connect: %s:%s is not the suite (%s, port %d)"
                             % (host, asked, " or ".join(sorted(names)), port))
        for family, kind, proto, _, sockaddr in socket.getaddrinfo(where.hostname, port,
                                                                   type=socket.SOCK_STREAM):
            if ipaddress.ip_address(sockaddr[0].split("%")[0]).is_loopback:
                sock = socket.socket(family, kind, proto)
                sock.settimeout(timeout)
                sock.connect(sockaddr)
                return sock
        raise ValueError("DRILL connect: %s resolves to no loopback address" % where.hostname)

    def fetch(uri, accept=STATUS_LIST_JWT):
        try:
            body = shipped(uri, accept=accept, context=context, connect=connect)
        except Exception as exc:
            if _tls_failure(exc):
                CERT_ERRORS.append("%s: %s" % (uri, exc))
                print("  DRILL STOP: a certificate error fetching %s: %s" % (uri, exc), flush=True)
            raise
        print("  status fetch (shipped, drill seams, TLS verified under --suite-ca) %s [%s] -> %d bytes"
              % (uri, accept, len(body)), flush=True)
        TRACE.append(("fetch", uri, accept, len(body)))
        return body

    return fetch


def suite_iaca_root(suite):
    """The IACA root the suite's wallet signs its mdocs under, as the suite itself serves it:
    its configuration form tells a verifier under test to trust this certificate."""
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_CTX))
    with opener.open(suite + "/mdoc-iaca-root.pem", timeout=60) as response:
        pem = response.read()
    if b"-----BEGIN CERTIFICATE-----" not in pem:
        raise SystemExit("%s/mdoc-iaca-root.pem did not answer with a PEM certificate, so there "
                         "is no root to hold the suite's mdocs to" % suite)
    return pem


def create_plan(suite, config, credential_format="sd_jwt_vc"):
    """One plan on the suite; returns its id."""
    variant = urllib.parse.quote(json.dumps({"credential_format": credential_format,
                                             "response_mode": "direct_post.jwt"}))
    plan = api(suite, "/api/plan?planName=%s&variant=%s" % (PLAN, variant), "POST", config)
    return (plan or {}).get("_id") or (plan or {}).get("id")


def run_module(suite, verifier, config, module, plan_id=None, credential_format="sd_jwt_vc"):
    """Create the test, drive it, and return (result, tally, failures).

    With `plan_id`, the module runs inside that existing plan under the plan's own alias,
    which is what a certification package needs: every module in ONE plan. Without it, each
    module gets a fresh plan and a unique alias, so no module can interrupt another."""
    if plan_id is None:
        alias = "%s-%s" % (ALIAS_BASE, secrets.token_hex(4))
        config = dict(config, alias=alias)
        plan_id = create_plan(suite, config, credential_format)
    else:
        alias = config["alias"]
    run = api(suite, "/api/runner?test=%s&plan=%s" % (module, plan_id), "POST") or {}
    test_id = run["id"]
    # The suite refuses an authorization request until the module is WAITING. Against the
    # suite image of 2026-10-03 its setup outlasted the request on the first modules after a
    # start: "Please wait for the test to be in WAITING state. The current status is CREATED",
    # and the module was interrupted before any presentation. So wait for WAITING first.
    wait_until_waiting(suite, test_id)

    session, _ = verifier.new_request()
    # The product's own parameters, not a hand-rolled copy. The drill building its own set
    # is how it drifts from what a caller would actually send, and it did: without
    # request_uri_method=post the request-uri-method-post module SKIPS itself, and a skipped
    # module reported as clean is the same lie as a vacuous pass.
    params = urllib.parse.urlencode(verifier.authorization_request_params(session))
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_CTX),
                                         _NoRedirect)
    try:
        opener.open("%s/test/a/%s/authorize?%s" % (suite, alias, params), timeout=120).read()
    except urllib.error.HTTPError:
        pass

    # B3 of the externalization contract: a hosted run has to be pointable at. Print
    # the identifiers the Foundation's service generated, so the result can be checked
    # by somebody who does not have this terminal.
    print("      plan %s  test %s  %s/log-detail.html?log=%s"
          % (plan_id, test_id, suite, test_id))

    # The suite writes a module's terminal entry (FINISHED, or the REVIEW placeholder a
    # positive module waits on) a moment AFTER the verifier answers. Read at once, the log
    # can end short of it and a clean happy-flow scores as "the flow did not complete":
    # measured 2026-09-23 against the local suite. So wait briefly for a terminal entry.
    import time
    for _ in range(10):
        entries = api(suite, "/api/log/" + test_id) or []
        entries = entries if isinstance(entries, list) else entries.get("data", [])
        results = {e.get("result") for e in entries}
        if results & {"REVIEW", "FINISHED", "FAILURE"}:
            break
        time.sleep(2)
    tally, failures = {}, []
    for entry in entries:
        result = entry.get("result") or "(info)"
        tally[result] = tally.get(result, 0) + 1
        if result in ("FAILURE", "WARNING"):
            failures.append("%s %s" % (result, str(entry.get("msg", ""))[:100]))
    return test_id, tally, failures


def outcome(tally, needs_screenshot):
    """What the SUITE concluded, not what this drill infers from an absence.

    The first version of this drill reported PASS whenever the log held no FAILURE entry.
    That is a proxy, and on the nine negative modules it is the wrong one: a verifier that
    ACCEPTS a forged presentation produces no FAILURE either. The suite marks the difference
    in its terminal entry, measured against a verifier patched to answer 200 to everything:

        negative module, verifier answered 4xx   FINISHED   the automatic pass
        negative module, verifier answered 200   REVIEW     waiting for a human screenshot
                                                            of the verifier's error, which
                                                            is NOT a pass
        positive module, verifier answered 200   REVIEW     waiting for a screenshot of the
                                                            successful verification
        positive module, verifier answered 4xx   FAILURE    conditions recorded against it

    So the signal is FINISHED versus REVIEW, and counting failures cannot see it.
    """
    bad = tally.get("FAILURE", 0)
    if bad:
        return "FAILURE x%d" % bad, False
    if needs_screenshot:
        return ("REVIEW (screenshot)", True) if tally.get("REVIEW") else \
            ("no REVIEW placeholder: the flow did not complete", False)
    if tally.get("FINISHED"):
        return "PASS (automatic)", True
    if tally.get("REVIEW"):
        return "REVIEW: the verifier did NOT refuse it", False
    return "no terminal entry", False


def _stop(httpd):
    httpd.shutdown()
    httpd.server_close()


def wait_until_waiting(suite, test_id, timeout=120):
    """The module's status once it is WAITING for the verifier, or has already ended, or
    whatever it was when `timeout` ran out."""
    import time
    deadline = time.time() + timeout
    status = None
    while time.time() < deadline:
        status = (api(suite, "/api/info/" + test_id) or {}).get("status")
        if status in ("WAITING", "FINISHED", "INTERRUPTED"):
            return status
        time.sleep(1)
    return status


def wait_finished(suite, test_id, needs_screenshot, timeout=900):
    """Certification mode: a module must be FINISHED before the next starts, or the next
    one's start interrupts it under the shared alias. A positive module waits for a human
    to upload the screenshot the suite asks for (OID4VP-1FINAL-8.2); this asks for it and
    waits. Returns the final (status, result)."""
    import time
    asked = False
    deadline = time.time() + timeout
    while time.time() < deadline:
        info = api(suite, "/api/info/" + test_id) or {}
        status, result = info.get("status"), info.get("result")
        if status in ("FINISHED", "INTERRUPTED"):
            return status, result
        if needs_screenshot and not asked and status in ("WAITING", "RUNNING"):
            print("\n  >>> This module wants a screenshot of the ACCEPTED box printed above.\n"
                  "  >>> 1. Take the screenshot.  2. Open %s/log-detail.html?log=%s\n"
                  "  >>> 3. Upload it where the page asks.  4. Come back and press Enter."
                  % (suite, test_id), flush=True)
            try:
                input("  >>> Press Enter once it is uploaded... ")
            except EOFError:
                print("\n  >>> no terminal to wait on: run this from an interactive shell, "
                      "or upload the screenshot and re-run.", flush=True)
                return "WAITING", None
            asked = True
        time.sleep(3)
    return "TIMEOUT", None


def install_status_fetch(suite, cafile):
    """Put the fetch the run's status read uses in place of `status_fetch.fetch_status_list`,
    which the shipped resolvers look up (mdoc, at each call) or bind (`_status_options`, when it
    runs, so this goes first): for a suite on this machine, the shipped function with the two
    seams `suite_status_fetch` supplies; for one on a public name, the shipped function as it is,
    its own trust store and public-address connect, only recorded."""
    from polaris_oid4vp import status_fetch
    status_fetch.fetch_status_list = (suite_status_fetch(suite, cafile) if _on_loopback(suite)
                                      else recorded_fetch())
    return ("the drill supplies the fetch's TLS context (the CA at %s alone, host names checked) "
            "and a loopback connect" % cafile if _on_loopback(suite)
            else "no seam: the shipped fetch's own trust store and public-address connect")


def sd_jwt_verifier(workdir, suite, issuer_jwk, cafile):
    """(verifier, command, seams): the verifier `serve --issuer-jwks FILE --status-same-key-prefix
    PREFIX` builds, from a real serve command line parsed by the command's parser and the
    functions serve calls, PREFIX `suite_status_prefix(suite)` and FILE the public half of the
    credential signing JWK; seams, what `install_status_fetch(suite, cafile)` put in place.
    ImportError, before anything is installed, for a polaris_oid4vp whose serve has no
    --status-same-key-prefix. The fetch is installed here, before the build, and not by the
    caller: `_status_options` binds `fetch_status_list` when it builds the resolver, so a fetch
    installed after it would never be called."""
    from polaris_oid4vp.cli import (_load_issuer_jwks, _parser, _status_options, parse_claim,
                                    verifier_from)
    if "status_same_key_prefix" not in vars(_parser().parse_args(["serve"])):
        raise ImportError("this polaris_oid4vp's serve has no --status-same-key-prefix")
    seams = install_status_fetch(suite, cafile)
    jwks = workdir / "issuer-jwks.json"
    jwks.write_text(json.dumps({"keys": [{k: v for k, v in issuer_jwk.items() if k != "d"}]}))
    command = ["serve", "--pki", str(workdir), "--host", HOST, "--port", str(PORT),
               "--issuer-jwks", str(jwks), "--status-same-key-prefix", suite_status_prefix(suite)]
    command += ["--public-base-url", PUBLIC_ORIGIN] if PUBLIC_ORIGIN else []
    served = _parser().parse_args(command)
    status_resolver, require_status, _, _, _ = _status_options(served, [])
    verifier = verifier_from(
        workdir, served.host, served.port, _load_issuer_jwks(served.issuer_jwks), [],
        public_base_url=served.public_base_url,
        claims=[parse_claim(c) for c in served.claim] or None,
        vct_values=served.vct or None, status_resolver=status_resolver,
        require_status=require_status)
    return verifier, command, seams


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--suite", default="https://localhost:8443")
    ap.add_argument("--workdir", default="/tmp/polaris-oid4vp-drill")
    ap.add_argument("--only", default=None, help="run only these modules (comma-separated names)")
    ap.add_argument("--credential-format", default="sd_jwt_vc", choices=sorted(FORMATS),
                    help="the plan's credential_format variant (default sd_jwt_vc)")
    ap.add_argument("--certification", action="store_true",
                    help="run every module inside ONE plan, one at a time, waiting for each to "
                         "finish (and for the screenshot on the five positive ones); no "
                         "negative controls, so the account holds only the plan to publish")
    ap.add_argument("--suite-ca", default=None, metavar="PEM",
                    help="the CA the suite's TLS certificate was provisioned under: the drill's "
                         "calls to the suite and the status fetch trust it alone, with the host "
                         "name checked (required for a suite on this machine, unless "
                         "--harness-status)")
    ap.add_argument("--harness-status", action="store_true",
                    help="sd_jwt_vc only: read the suite's Token Status Lists with the drill's "
                         "HARNESS resolver instead of serve's --status-same-key-prefix path, for a "
                         "local suite without --suite-ca or a polaris_oid4vp without that flag; "
                         "refused with --certification")
    args = ap.parse_args(argv)
    try:
        modules = select_modules(FORMATS[args.credential_format], args.only)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.harness_status and (args.credential_format != "sd_jwt_vc" or args.certification):
        print("--harness-status is for an sd_jwt_vc run outside --certification: a published plan "
              "is the shipped path's, and iso_mdl reads its lists only through serve "
              "--mdoc-status", file=sys.stderr)
        return 2
    if _on_loopback(args.suite) and not args.suite_ca and not args.harness_status:
        print("a suite on this machine needs --suite-ca: the status lists are fetched over TLS "
              "verified under the CA the suite was provisioned with, and nothing else is trusted%s"
              % ("" if args.credential_format == "iso_mdl"
                 else " (or --harness-status, the drill's own resolver, for an sd_jwt_vc run)"),
              file=sys.stderr)
        return 2
    if args.suite_ca:
        global _CTX
        _CTX = ssl.create_default_context(cafile=args.suite_ca)
        _CTX.minimum_version = ssl.TLSVersion.TLSv1_2

    workdir = pathlib.Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    import polaris_oid4vp
    where = pathlib.Path(polaris_oid4vp.__file__).resolve().parent
    if os.environ.get("POLARIS_OID4VP_INSTALLED"):
        from importlib.metadata import version
        print("verifier   polaris-oid4vp %s, installed at %s" % (version("polaris-oid4vp"), where))
    else:
        print("verifier   the tree's polaris_oid4vp at %s" % where)
    pki = build_pki(workdir)
    issuer_jwk = credential_signing_jwk()
    fmt = args.credential_format
    all_modules = FORMATS[fmt]
    negative = [m for m, needs_screenshot in all_modules if not needs_screenshot]

    if fmt == "iso_mdl":
        # The verifier `serve --format mso_mdoc --mdoc-status` builds: a real serve command line,
        # parsed by the command's own parser, turned into a verifier by the helpers serve calls.
        # The suite signs its mdocs itself; the signing JWK below is for SD-JWT VC alone.
        try:
            from polaris_oid4vp.cli import (MDOC_FORMAT, _load_iaca_roots, _mdoc_status_options,
                                            _parser, parse_claim, verifier_from)
        except ImportError:
            print("this polaris_oid4vp's serve has no --mdoc-status, so the iso_mdl modules would "
                  "not meet the path a hosted run takes", file=sys.stderr)
            return 2
        root = workdir / "suite-iaca-root.pem"
        root.write_bytes(suite_iaca_root(args.suite))
        command = ["serve", "--pki", str(workdir), "--host", HOST, "--port", str(PORT),
                   "--format", MDOC_FORMAT, "--experimental", "--doctype", MDL_DOCTYPE,
                   "--iaca-root", str(root), "--mdoc-status"]
        command += [word for claim in MDL_CLAIMS for word in ("--claim", json.dumps(claim))]
        command += ["--public-base-url", PUBLIC_ORIGIN] if PUBLIC_ORIGIN else []
        served = _parser().parse_args(command)
        # The network seams only, for a suite on this machine: the shipped fetch, which the
        # shipped resolver looks up at each call, is given a TLS context trusting --suite-ca alone
        # and a connect to its loopback port.
        seams = install_status_fetch(args.suite, args.suite_ca)
        mdoc_status_resolver, require_status, _ = _mdoc_status_options(served)
        verifier = verifier_from(
            workdir, served.host, served.port, public_base_url=served.public_base_url,
            claims=[parse_claim(c, MDOC_FORMAT) for c in served.claim],
            credential_format=MDOC_FORMAT, doctype_value=served.doctype,
            iaca_roots=_load_iaca_roots(served.iaca_root, [served.doctype]),
            mdoc_status_resolver=mdoc_status_resolver, require_status=require_status)
        print("format     iso_mdl: docType %s, trusting the root at %s/mdoc-iaca-root.pem"
              % (MDL_DOCTYPE, args.suite))
        print("command    polaris-oid4vp %s" % " ".join(command[:1] + command[3:]))
        print("status     serve --mdoc-status: the command's resolver and fetch_status_list; %s"
              % seams)
        basis = None
    elif args.harness_status:
        trust = {"issuer_jwks": [{k: v for k, v in issuer_jwk.items() if k != "d"}],
                 "status_resolver": harness_status_resolver(args.suite, issuer_jwk)}
        print("status     HARNESS resolver (--harness-status): the suite's lists, granted to the "
              "credential signing JWK, fetched from %s only; NOT the shipped "
              "--status-same-key-prefix path" % args.suite)
        verifier = Verifier(
            client_cert_pem=pki["leaf_pem"], client_key_pem=pki["leaf_key_pem"],
            request_uri=(PUBLIC_ORIGIN or "https://%s:%d" % (HOST, PORT)) + "/request.jwt",
            response_uri=(PUBLIC_ORIGIN or "https://%s:%d" % (HOST, PORT)) + "/response",
            **trust)
        basis = "HARNESS"
    else:
        # The verifier `serve --issuer-jwks FILE --status-same-key-prefix PREFIX` builds, its
        # fetch installed first (sd_jwt_verifier does both, in that order).
        try:
            verifier, command, seams = sd_jwt_verifier(workdir, args.suite, issuer_jwk,
                                                       args.suite_ca)
        except ImportError as exc:
            print("%s, so the sd_jwt_vc modules would not meet the path a hosted run takes; "
                  "--harness-status runs them on the drill's own resolver" % exc, file=sys.stderr)
            return 2
        print("command    polaris-oid4vp %s" % " ".join(command[:1] + command[3:]))
        print("status     serve --status-same-key-prefix %s: the command's resolver and "
              "fetch_status_list; %s" % (suite_status_prefix(args.suite), seams))
        basis = "same_key"
    # The five positive modules end by asking a human to "upload a screenshot showing
    # that the verifier successfully verified the presented credential (for example, a
    # page displaying the credential contents)" -- OID4VP-1FINAL-8.2. A verifier that
    # prints nothing gives the human nothing to photograph, so the verdict is displayed
    # here: the line the shipped `polaris-oid4vp serve` prints, then the claims and the
    # verdict's revocation state.
    def _show(status, body, verdict):
        TRACE.append(("verdict", status, verdict))
        if verdict and verdict.authentic:
            print("\n  ================ VERIFIER: PRESENTATION ACCEPTED ================")
            print("  <- %d authentic" % status)
            for name in sorted(verdict.claims):
                print("       %-14s %s" % (name, verdict.claims[name]))
            # What the verifier did about the credential's status, in the verdict's own word.
            revocation = verdict.revocation if isinstance(verdict.revocation, dict) else {}
            print("       %-14s %s%s" % ("revocation", revocation.get("state"),
                                         ", on %s authority" % revocation["authority"]
                                         if revocation.get("authority") else ""))
            print("  ================================================================\n",
                  flush=True)
        elif getattr(verdict, "wallet_error", None) is not None:
            # A wallet's error response, answered 200 since 1.0.0rc20 and accepted as nothing.
            print("  <- %d wallet error: %s" % (status, verdict.reason), flush=True)
        elif verdict:
            print("  <- %d refused: %s: %s" % (status, verdict.code, verdict.reason),
                  flush=True)

    # Every interface: the suite's container reaches this by host.docker.internal, which on Linux
    # is the bridge's address, not loopback.
    httpd = serve(verifier, host="0.0.0.0", port=PORT, certfile=str(workdir / FILES["tls_cert"]),
                  keyfile=str(workdir / FILES["tls_key"]), on_verdict=_show)
    print("verifier listening on https://%s:%d, client_id %s...\n"
          % (HOST, PORT, verifier.client_id[:26]))

    config = {
        "alias": ALIAS_BASE,   # replaced per test in run_module; see ALIAS_BASE
        "description": "polaris-oid4vp against the HAIP verifier plan",
        "client": {"client_id": verifier.client_id,
                   "request_object_trust_anchor_pem": pki["ca_pem"]},
        "credential": {"signing_jwk": issuer_jwk},
    }

    if args.certification:
        config = dict(config, alias="%s-cert-%s" % (ALIAS_BASE, secrets.token_hex(4)))
        plan_id = create_plan(args.suite, config, fmt)
        print("  certification plan %s  %s/plan-detail.html?plan=%s\n"
              % (plan_id, args.suite, plan_id), flush=True)
        final = []
        for module, needs_screenshot in modules:
            test_id, tally, failures = run_module(args.suite, verifier, config, module, plan_id,
                                                  credential_format=fmt)
            if CERT_ERRORS:
                print("== STOP: a status list was fetched over TLS that did not verify under "
                      "--suite-ca (%s) ==" % CERT_ERRORS[0], file=sys.stderr)
                _stop(httpd)
                return 1
            status, result = wait_finished(args.suite, test_id, needs_screenshot)
            final.append((module, status, result))
            print("  %-32s %s / %s" % (module.replace("oid4vp-1final-verifier-", ""),
                                       status, result), flush=True)
            for line in failures[:3]:
                print("      %s" % line)
        bad = [m for m, st, r in final if st != "FINISHED" or r in ("FAILED", "FAILURE", None)]
        print("\n  plan %s  %s/plan-detail.html?plan=%s" % (plan_id, args.suite, plan_id))
        print("  == %d of %d modules FINISHED without failure%s ==" % (
            len(final) - len(bad), len(final),
            "" if not bad else "; NOT READY: " + ", ".join(bad)))
        print("  Publish for certification ONLY if every module above is FINISHED and PASSED or "
              "REVIEW. Publishing cannot be undone.")
        _stop(httpd)
        return 0 if not bad else 1
    rows, not_clean = [], []
    for module, needs_screenshot in modules:
        mark = len(TRACE)
        _, tally, failures = run_module(args.suite, verifier, config, module,
                                        credential_format=fmt)
        if CERT_ERRORS:
            print("== STOP: a status list was fetched over TLS that did not verify under "
                  "--suite-ca (%s) ==" % CERT_ERRORS[0], file=sys.stderr)
            _stop(httpd)
            return 1
        verdict, clean = outcome(tally, needs_screenshot)
        # The suite's tally says what the suite saw; the trace says what the verifier did, and a
        # module is clean only when both are (sd_jwt_vc too since 2026-12-17).
        shown, trace = decisive(module, TRACE[mark:], fmt, basis)
        if not shown:
            verdict, clean = "%s; TRACE NOT DECISIVE" % verdict, False
        failures = ["trace  %s" % line for line in trace] + list(failures)
        if not clean:
            not_clean.append(module)
        rows.append((module, needs_screenshot, tally, failures))
        short = module.replace("oid4vp-1final-verifier-", "")
        print("  %-32s %-38s %s" % (short, verdict,
                                    "warn %d" % tally.get("WARNING", 0)
                                    if tally.get("WARNING") else ""))
        traced = [line for line in failures if line.startswith("trace  ")]
        for line in traced + [line for line in failures if line not in traced][:3]:
            print("      %s" % line)

    # The negative control. Without it, a suite that stopped sending anything and a verifier
    # that refuses everything both print nine green modules.
    # TWO controls, one per direction, because the two halves of this plan fail in opposite
    # ways and a control for one says nothing about the other.
    print("\n  negative controls")
    original = verifier.handle_direct_post
    controls = []

    # 1. Always 400. If the suite does not notice, the POSITIVE modules above are
    #    reporting on a harness rather than on a verifier.
    verifier.handle_direct_post = lambda form: (400, {"error": "invalid_request",
                                                      "error_description": "control"}, None)
    try:
        _, tally, _ = run_module(args.suite, verifier, config, "oid4vp-1final-verifier-happy-flow",
                                 credential_format=fmt)
    finally:
        verifier.handle_direct_post = original
    controls.append(("always 400, against happy-flow", tally.get("FAILURE", 0)))

    # 2. Always 200, which is the control that matters. The nine negative modules PASS on a
    #    4xx and nothing else, so a verifier that accepts every forgery must be denied the
    #    automatic pass on every one of them. Without this leg, nine green modules and a
    #    suite that had stopped sending anything look exactly alike, and the nine are the
    #    automatically scored half: they are the claim. The first version of this drill
    #    controlled only direction 1, which is to say it validated the half that needs a
    #    human anyway.
    verifier.handle_direct_post = lambda form: (200, {"redirect_uri": verifier.redirect_uri},
                                               None)
    accepted_everything = []
    try:
        for module in negative:
            _, tally, _ = run_module(args.suite, verifier, config, module, credential_format=fmt)
            # Not "did it record a failure": it does not. "Did it withhold the automatic
            # pass", which is the thing the nine negative modules actually grant.
            accepted_everything.append((module, 0 if tally.get("FINISHED") else 1))
    finally:
        verifier.handle_direct_post = original
    unnoticed = [m for m, noticed in accepted_everything if not noticed]
    controls.append(("always 200, against all %d negative module(s)" % len(accepted_everything),
                     len(accepted_everything) - len(unnoticed)))

    for label, noticed in controls:
        print("    %-46s %s" % (label, "NOTICED (%d)" % noticed if noticed
                                else "reported nothing"))
    for module in unnoticed:
        print("      ! %s did not notice a verifier that accepts everything"
              % module.replace("oid4vp-1final-verifier-", ""))

    print()
    if not controls[0][1]:
        print("== VOID: the suite did not notice a verifier that refuses everything, so the "
              "positive modules above are a statement about this harness and not about the "
              "verifier ==", file=sys.stderr)
        _stop(httpd)
        return 3
    if unnoticed:
        print("== VOID: %d negative module(s) passed a verifier that accepts every forgery, "
              "so their PASS above says nothing about this verifier =="
              % len(unnoticed), file=sys.stderr)
        _stop(httpd)
        return 3
    if not_clean:
        print("== %d module(s) did not come out clean: %s =="
              % (len(not_clean), ", ".join(m.replace("oid4vp-1final-verifier-", "")
                                           for m in not_clean)), file=sys.stderr)
        _stop(httpd)
        return 1
    automatic = sum(1 for m, needs, _, _ in rows if not needs)
    print("== %d of %d modules clean. The %d negative ones are scored automatically on a 4xx; "
          "the rest end in REVIEW because the suite wants a screenshot of a verifier "
          "verifying, which this drill will not fake. NOT a certification and not published. =="
          % (len(rows), len(rows), automatic))
    _stop(httpd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
