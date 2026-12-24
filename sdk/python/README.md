# polaris-sdk-python

[![PyPI](https://img.shields.io/pypi/v/polaris-sdk-python?include_prereleases&label=PyPI&color=3775a9&labelColor=0a1421&style=flat-square)](https://pypi.org/project/polaris-sdk-python/)
[![Project site: polaris-id.org](https://img.shields.io/badge/site-polaris--id.org-c9a352?labelColor=0a1421&style=flat-square)](https://polaris-id.org/)
[![CI](https://img.shields.io/github/actions/workflow/status/EgorKhaklin/polaris-id/ci.yml?branch=main&label=CI&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/actions/workflows/ci.yml)
[![GitHub stars](https://img.shields.io/github/stars/EgorKhaklin/polaris-id?label=stars&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id)
[![Discord](https://img.shields.io/badge/Discord-join_the_server-5865F2?logo=discord&logoColor=white&labelColor=0a1421&style=flat-square)](https://discord.gg/ragewuCKj)

A server-side SDK for a relying party to verify Polaris identity credentials. It
answers one narrow question about a credential a holder presented: is it authentic,
and is it authoritative right now? It never returns a person's data.

> **Naming:** this project installs the module `polaris_verify` (the library). The command-line
> verifier is the separate project `polaris-verify` (module `polaris_verify_cli`).

- **Authenticity** (offline, cacheable): the ML-DSA-65 signature over
  `SHA3-256(token_value)`, verified with `cryptography` (and liboqs as a second
  witness when present), optionally against trusted issuer anchor keys.
- **Authorization** (online, fresh): the issuer's `POST /api/v1/verify`,
  authenticating as a registered organization with OAuth2 client-credentials.

`accept` requires both; without a reachable issuer the verdict is `provisional`.
Self-contained: only `cryptography` plus the standard library.

```python
from polaris_verify import PolarisVerifier

v = PolarisVerifier(
    issuer_url="https://issuer.example",
    client_id="rp_...", client_secret="...",         # from `polaris rp-register`
    anchors=["<issuer public key hex>"],             # optional trust anchors
)
verdict = v.verify_presentation(presentation)        # a wallet presentation, or a bare pack
print(verdict.decision)                              # "accept" | "reject" | "provisional"
print(verdict.token_value)                           # the credential the decision is about
```

Read which credential was decided from `verdict.token_value`, not from the object that came in; it
is `None` when no authentic credential was found.

Offline only (no `issuer_url`) yields a `provisional` verdict from authenticity
alone. `verify_authenticity(pack, anchors)` exposes the offline check directly.

`issuer_url` must be `https`: the status check sends the client secret and a bearer token.
`allow_insecure_http=True` admits `http` for a local test issuer. No redirect is followed, so
neither secret reaches another host; configure the issuer's final URL.

A first run needs no issuer and no credential of your own: the repository publishes test
vectors. `--pre` matters: this is a release candidate, and without it pip installs 0.1.0, which
predates every fix in [SECURITY.md](https://github.com/EgorKhaklin/polaris-id/blob/main/SECURITY.md).

```bash
pip install --pre polaris-sdk-python
base=https://raw.githubusercontent.com/EgorKhaklin/polaris-id/main/vectors
curl -sO $base/ml-dsa-65-valid.json && curl -sO $base/ml-dsa-65-tampered-signature.json
python3 -c "
import json
from polaris_verify import verify_authenticity
for f in ('ml-dsa-65-valid.json', 'ml-dsa-65-tampered-signature.json'):
    print(f, verify_authenticity(json.load(open(f)), None).authentic)"
```

The first prints `True`, the second `False`. Walked on 2026-09-23 from a clean virtualenv
against the package on PyPI.

## What it verifies

Everything below is offline and self-contained. Signatures are accepted under two FIPS 204
parameter sets, ML-DSA-65 (the default) and ML-DSA-87; ML-DSA-44 and any other value are
refused (wire spec section 6).

Both SDKs, and the detached verifier, read the values they compare one way (wire spec section 1):
a key or a digest is a hex string in any case; an agency or context id is a string or an integer
of at most 2^53 - 1; a grant id, a nonce, an action or a token value is a string or such an
integer, read as text. Anything else matches nothing, so the same bytes get one answer in every
language.

- `verify_authenticity(pack, anchors)`: the authenticity pack.
- `verify_status_assertion(assertion, now)`: the short-lived signed status assertion.
- `verify_presentation(presentation, ...)`: a wallet presentation, or a bare pack.
- `verify_signed_artifact(obj, now)`: every other signed artifact of the wire spec: the epoch
  checkpoint, revocation feed, federation manifest, status bundle, transparency STH,
  timestamp, registry, exchange request, exchange receipt, mint statement, signed document
  and trust list (authenticity, and the artifact's commitment or self-consistency). Its
  `fresh` comes only from fields the artifact signs: the validity window it signs, or, for the
  holder proof, its signed `issued_at` within the format's replay window; for any other format
  it is `None`.
- `verify_id_token(tok, audience, nonce, now, anchors)`: the ID token (authenticity, audience,
  nonce, and freshness from its signed `iat` and `exp`). Whether the issuing agency is one you
  trust is `issuer_trusted`, answered only against the agency keys you pass in `anchors`;
  without them it is `None`.
- `verify_cross_authority(...)`: the federation trust decision (accept / reject) under the relying party's trust anchors; with none, no manifest is trusted. By default it accepts a trust edge the attesting agency did not sign, as version 1 manifests carry; a relying party should pass `require_signed_attestation=True` to require that agency's signature.
  Pass the `trust_list` you hold: it is read for the issuer's key and for the key of the authority
  that vouches for the issuer (below).
- `key_status_at(trust_list, public_key_hex, instant)`: what a trust list says of a key at an
  instant: `active`, `retired`, `compromised`, `unknown` for a status word outside the vocabulary,
  or `None` for a key it does not carry then. An instant the list states and that cannot be read
  counts against the key. Verify the list first.
- `verify_exchange_request(...)`, `verify_exchange_receipt(...)`, `verify_exchange_mint(...)`: an
  exchange artifact in use: whether it is by the party expected, whether the requester was
  attested in its context at a stated instant (and by whom, for a receipt), and whether the
  bodies held match the commitments.

A credential of another authority, decided with the trust list
(`GET /api/v1/trust-list/<agency_id>`) of an authority you trust. Where you trust more than one
authority, take the list from one other than the authority that vouches; with several lists, decide
with each and accept only when every decision accepts.

```python
from polaris_verify import verify_cross_authority

verdict = verify_cross_authority(credential, context_id, manifests, trusted_anchors=anchors,
                                 revocation_feed=feed, require_signed_attestation=True,
                                 trust_list=trust_list)
verdict.decision, verdict.key_status, verdict.voucher_key_status
```

A credential whose issuer key the list says is compromised is refused. A compromised key vouches for
nobody, whether it signed the manifest or the attestation in it, and another authority you trust may
vouch in its place. A list that is not authentic, in date and signed by one of your anchors, or that
has an entry whose key cannot be read, refuses too. The two fields say what the list knew of the
issuer's key and of the voucher's, on an accept as well; a key it does not carry reads `unlisted` and
is not refused. With no list both are `None`.

The SDK passes every case of the conformance suite (343 cases, measured against the repository on 2026-12-23) and every case of the frozen
version-1 set under `scripts/polaris-compat-suite.py`, which runs on every CI push.

## Conformance

This SDK is the reference implementation of the Polaris verification **conformance
suite** (`../../conformance/`). `python -m polaris_verify.conformance` implements the
language-agnostic verifier CLI the suite drives; passing the suite is the integration
contract. See [`conformance/SPEC.md`](https://github.com/EgorKhaklin/polaris-id/blob/main/conformance/SPEC.md).
