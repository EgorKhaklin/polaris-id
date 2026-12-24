# polaris-verify

[![PyPI](https://img.shields.io/pypi/v/polaris-verify?include_prereleases&label=PyPI&color=3775a9&labelColor=0a1421&style=flat-square)](https://pypi.org/project/polaris-verify/)
[![Project site: polaris-id.org](https://img.shields.io/badge/site-polaris--id.org-c9a352?labelColor=0a1421&style=flat-square)](https://polaris-id.org/)
[![CI](https://img.shields.io/github/actions/workflow/status/EgorKhaklin/polaris-id/ci.yml?branch=main&label=CI&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/actions/workflows/ci.yml)
[![GitHub stars](https://img.shields.io/github/stars/EgorKhaklin/polaris-id?label=stars&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id)
[![Discord](https://img.shields.io/badge/Discord-join_the_server-5865F2?logo=discord&logoColor=white&labelColor=0a1421&style=flat-square)](https://discord.gg/ragewuCKj)

A detached verifier for Polaris credentials and signed artifacts. It decides authenticity
on its own: no Polaris server, no database, no operator console, no network unless you ask
it to fetch status.

> **Naming:** this project installs the `polaris-verify` command (module `polaris_verify_cli`).
> The module `polaris_verify` is the library, from `polaris-sdk-python`. They install side by side.

```bash
pip install --pre "polaris-verify[cryptography]"

# cryptographic validity alone; issuer trust NOT evaluated
polaris-verify --pqc-provider auto --signature-only --pack credential.json

# validity AND whether that key is one you trust
polaris-verify --pqc-provider auto --issuer-anchor trusted-keys.json --pack credential.json
```

No credential of your own yet? The repository publishes test vectors, and a first run needs
nothing but the install above and `curl`:

```bash
base=https://raw.githubusercontent.com/EgorKhaklin/polaris-id/main/vectors
curl -sO $base/ml-dsa-65-valid.json
curl -sO $base/ml-dsa-65-tampered-signature.json
polaris-verify --pqc-provider auto --signature-only --pack ml-dsa-65-valid.json               # exit 0
polaris-verify --pqc-provider auto --signature-only --pack ml-dsa-65-tampered-signature.json  # exit 2
```

The first reports `signature_valid: True`, the second `False`. Walked on 2026-09-23 from a clean
virtualenv against the package on PyPI, with the `cryptography` backend only. What each vector
is: [vectors/README.md](https://github.com/EgorKhaklin/polaris-id/blob/main/vectors/README.md).

A genuine signature is not a trusted issuer. Without `--issuer-anchor` there is no trust root
to judge against, so the run abstains (exit 2) instead of exiting 0 on a credential that could
have been signed by anyone; `--signature-only` is how a caller says that is the question they
meant to ask.

This is release candidate 1.0.0rc10; `pip install --pre` installs the newest candidate on PyPI.

## It refuses to start until you say what cryptography it is doing

There is no default and no environment variable for this choice.

```
--pqc-provider oqs           real ML-DSA via liboqs
--pqc-provider cryptography  real ML-DSA via cryptography>=48
--pqc-provider auto          whichever real backend is installed
--dev-placeholder            NO real cryptography; development only
```

Run it with none of them and it exits 4 without reading your files. Name a backend that is
not usable on the machine and it exits 4 rather than starting and reporting a verification
failure for every credential, which reads as the credentials being bad instead of the
verifier being unable.

Under `--dev-placeholder` every verdict carries `"crypto": "DEV-PLACEHOLDER"` and a banner
goes to stderr. Development crypto is never mistaken for production crypto.

## Exit codes

What a script built on this command can rely on, measured on 2026-10-01 against 1.0.0rc7 from PyPI
(the `--zk-proof` rows through the test suite, which needs no proof a binary would accept):

| exit | meaning |
|---|---|
| 0 | accepted: the signature is genuine, and with `--issuer-anchor` the key is one you trust |
| 2 | not accepted: a signature that does not verify, a JSON file that is not an authenticity pack, or an abstention because no trust anchor was given, or no `--nonce` for a holder proof or a zero-knowledge proof |
| 3 | the check could not run: the input could not be read or is not JSON, `--selftest` without liboqs, or `--zk-proof` when the `polaris-zk` binary is missing, will not start, or does not answer within 60 seconds |
| 4 | refused to start: no cryptography declared, the declared backend is not usable here, or an argument it does not take (an unknown flag, a value of the wrong type, a flag that takes a value given twice, or a flag the chosen mode would not read); your files are not read |
| 1 | `--qr-frames` that do not decode into a presentation |

## Offline means it cannot reach a network

Not "does not today". The verifier contains no networking code at all: zero references to
`urllib`, `http.client`, `socket` or `requests`, and `check_detached_verifier` fails the build
if one appears. An air-gapped relying party is running the same code path as a connected one.

The online status path is a different thing and lives elsewhere, in the SDK and the relying
party, both of which are allowed `urllib` on purpose.

## What it verifies

The command decides authenticity packs (`--pack`, or stdin), with `--status-assertion` offline
and within a freshness window; presentations (`--presentation`) and QR frames (`--qr-frames`);
agent grants with their revocations and proofs (`--agent-grant`, with `--context` for the service's
own context, which the grant must name); and zero-knowledge inclusion
proofs across authorities (`--zk-proof`). `--verifier-scope` reports the `pairwise_handle` to key your
records by. Use the handle, like every other name in a verdict, only when `usable_offline` is true.
In an agent grant's verdict that field is `usable`. Where one holder key must always give one handle,
require the holder proof (`require_holder_proof=True` in `verify_presentation`), because a credential
shown without it gives the handle of its token value. A service that trusts more than one issuer either
requires the holder proof or keeps the issuer beside the handle, because without the holder proof the
handle is made from the credential's own name, which each issuer gives by itself. `--verify-dir`
re-verifies a directory of published vectors. `--selftest` signs its own material, so it needs liboqs
and exits 3 without it; with the `cryptography` extra alone, verify the published vectors instead. A
mode refuses a flag it would not read (exit 4), and `--pack` names any other signed artifact it is
given (exit 2).

The module `polaris_verify_cli.verifier` verifies the rest, as functions: ID tokens, epoch
checkpoints and leaves, revocation feeds, federation manifests and status bundles, trust lists
and attestations, registries, timestamps and their transparency anchors, signed documents,
exchange requests, receipts and mints, holder bindings and proofs, and cross-authority decisions.

## Trust

`--issuer-anchor` takes a JSON file of the issuer's published verification keys, and
`--trusted-anchor` takes one key hex. Without either, the verifier reports whether a
signature is genuine but leaves `issuer_trusted` unanswered, which is the honest verdict:
a genuine signature by a key you do not trust is authentic and worthless.

A trust edge between two authorities may carry no signature of the attesting agency: version 1
manifests carry such edges, and the verifier accepts one by default and reports
`attestation_signed: false`. A relying party should require that agency's signature:
`--require-signed-attestation` beside `--zk-proof`, or `require_signed_attestation=True` in
`verify_cross_authority` and `verify_cross_authority_zk`.

A credential of another authority rests on two keys: its issuer's, and the key of the authority
that vouches for the issuer. An authority publishes what it knows of every key, retired and
compromised ones included, in a signed trust list (`GET /api/v1/trust-list/<agency_id>`). Fetch the
list of an authority you trust and pass it to every such decision. Where you trust more than one
authority, take the list from one other than the authority that vouches; with several lists, decide
with each and accept only when every decision accepts.

```python
from polaris_verify_cli.verifier import verify_cross_authority

verdict = verify_cross_authority(credential, context_id, manifests, trusted_anchors=anchors,
                                 revocation_feed=feed, require_signed_attestation=True,
                                 trust_list=trust_list)
verdict["decision"], verdict["key_status"], verdict["voucher_key_status"]
```

`verify_cross_authority_via_bundle` and `verify_cross_authority_zk` take the same `trust_list`, and
`--zk-proof` takes `--trust-list FILE`; pass `--issuer-anchor` beside it, because the list's
publisher is judged by your anchors. A credential whose issuer key the list says is compromised is
refused. A compromised key vouches for nobody, whether it signed the manifest or the attestation in
it, and another authority you trust may vouch in its place. A list that is not authentic, in date and
signed by one of your anchors, or that has an entry whose key cannot be read, refuses too. The two
fields say what the list knew of the issuer's key and of the voucher's, on an accept as well:
`active`, `retired`, `compromised`, `unknown` (a status word this verifier does not recognize,
refused) or `unlisted` (not carried at that instant, not refused). With no list both are `None`
(`null` in JSON).

### Configuring a trust root

The anchor file is a JSON list of hex keys, or an object carrying one under
`public_keys_hex`, `anchors`, `public_key_hex` or `keys`. All four are accepted:

```json
["90bece7e1902ccce...the issuer's ML-DSA public key, in hex..."]
```

```bash
polaris-verify --pqc-provider auto --issuer-anchor anchors.json --pack credential.json
```

**Where the key comes from is your decision, and it is the decision that matters.** The
issuer publishes its keys in a signed registry (`GET /api/v1/registry/<agency_id>`, verified
with `verify_registry`) and in a signed federation manifest; both are themselves signed, so
each moves the question one step rather than answering it. Somewhere a key is pinned out of
band, by you. This tool does not pretend otherwise and will not fetch one for you.

What it does guarantee, and what you can script on:

| | `signature_valid` | `issuer_trusted` | exit |
|---|---|---|---|
| correct anchor | `true` | `true` | 0 |
| a different, well-formed key | `true` | **`false`** | **2** |
| empty anchor list | `true` | **`false`** | **2** |
| no anchor given | `true` | `null` | **2** (abstains; 0 only with `--signature-only`) |

A genuine signature by a key you did not anchor is reported authentic and untrusted, and
exits non-zero. The two questions stay separate because collapsing them is how a format
check gets read as a trust decision.

## Status

A release candidate. No named external implementation has exercised this command, and no operator
other than the author has run it; see
[the scoreboard](https://github.com/EgorKhaklin/polaris-id/blob/main/lab/EXTERNAL-NOUNS.md).

Apache 2.0. Part of Polaris, pre-pilot software.
