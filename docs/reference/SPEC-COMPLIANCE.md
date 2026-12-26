# Specification compliance

What Polaris implements, at what version, in what role, and how it is certified. Every line is
scoped on purpose: implementing a standard is not a certification, and a certification covers one
package version in one role, never the whole system. The evidence marks (implemented, experimental,
externally exercised) are the vocabulary of [PRODUCTION-READINESS.md](../PRODUCTION-READINESS.md);
what outside parties have actually run is [EXTERNAL-NOUNS.md](../../lab/EXTERNAL-NOUNS.md).
Each outside implementation's latest run, with its version and controls: [INTEROP.md](INTEROP.md).

[![CI](https://img.shields.io/github/actions/workflow/status/EgorKhaklin/polaris-id/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/EgorKhaklin/polaris-id?include_prereleases&label=release&color=c9a352&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-2b5797?labelColor=0a1421&style=flat-square)](../../LICENSE)
[![Wallet canary: outside wallets' newest releases against the published verifier, weekly](https://img.shields.io/github/actions/workflow/status/EgorKhaklin/polaris-id/wallet-canary.yml?branch=main&event=schedule&label=wallet%20canary&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/actions/workflows/wallet-canary.yml?query=event%3Aschedule)

[![polaris-oid4vp 1.0.0rc7 is OpenID Certified to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile for SD-JWT VC](https://img.shields.io/badge/OpenID_Certified-OpenID4VP_1.0_%2B_HAIP_1.0_verifier-c9a352?labelColor=0a1421&style=flat-square)](#openid-certified)
[![Tested against 16 outside implementations](https://img.shields.io/badge/tested_against-16_outside_implementations-2b5797?labelColor=0a1421&style=flat-square)](INTEROP.md)

[![OpenSSF Best Practices](https://img.shields.io/cii/level/15004?label=OpenSSF%20best%20practices&labelColor=0a1421&style=flat-square)](https://www.bestpractices.dev/projects/15004)
[![OpenSSF Baseline](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fwww.bestpractices.dev%2Fprojects%2F15004.json&query=%24.badge_percentage_baseline_2&prefix=level%202%3A%20&suffix=%25&label=OpenSSF%20baseline&color=2b5797&labelColor=0a1421&style=flat-square)](https://www.bestpractices.dev/projects/15004)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/EgorKhaklin/polaris-id?label=OpenSSF%20scorecard&labelColor=0a1421&style=flat-square)](https://scorecard.dev/viewer/?uri=github.com/EgorKhaklin/polaris-id)
[![Archived by Software Heritage](https://img.shields.io/badge/Software_Heritage-archived-2b5797?labelColor=0a1421&style=flat-square)](https://archive.softwareheritage.org/browse/origin/?origin_url=https://github.com/EgorKhaklin/polaris-id)

[![OpenID4VP 1.0](https://img.shields.io/badge/OpenID4VP-1.0-2b5797?labelColor=0a1421&style=flat-square)](#openid4vp-10)
[![HAIP 1.0](https://img.shields.io/badge/HAIP-1.0-2b5797?labelColor=0a1421&style=flat-square)](#haip-10)
[![OpenID4VCI 1.0](https://img.shields.io/badge/OpenID4VCI-1.0-2b5797?labelColor=0a1421&style=flat-square)](#openid4vci-10)
[![SD-JWT: RFC 9901](https://img.shields.io/badge/SD--JWT-RFC_9901-2b5797?labelColor=0a1421&style=flat-square)](#sd-jwt-rfc-9901)
[![SD-JWT VC](https://img.shields.io/badge/SD--JWT_VC-supported-2b5797?labelColor=0a1421&style=flat-square)](#sd-jwt-vc)
[![Token Status List](https://img.shields.io/badge/Token_Status_List-IETF_draft-2b5797?labelColor=0a1421&style=flat-square)](#token-status-list)
[![ML-DSA-65](https://img.shields.io/badge/ML--DSA--65-FIPS_204-5b4b8a?labelColor=0a1421&style=flat-square)](#ml-dsa-65)
[![FN-DSA: Falcon-1024](https://img.shields.io/badge/FN--DSA-Falcon--1024_(FIPS_206_in_development)-5b4b8a?labelColor=0a1421&style=flat-square)](#fn-dsa-fips-206-in-development)

[![PyPI](https://img.shields.io/badge/PyPI-polaris--verify-3775a9?labelColor=0a1421&style=flat-square)](../../packages/polaris-verify)
[![PyPI: polaris-oid4vp](https://img.shields.io/badge/PyPI-polaris--oid4vp-3775a9?labelColor=0a1421&style=flat-square)](../../packages/polaris-oid4vp)
[![npm](https://img.shields.io/npm/v/polaris-sdk-ts/next?label=npm%20polaris-sdk-ts&color=cb3837&labelColor=0a1421&style=flat-square)](../../sdk/typescript)
[![npm: polaris-negative-vectors](https://img.shields.io/npm/v/polaris-negative-vectors?label=npm%20polaris-negative-vectors&color=cb3837&labelColor=0a1421&style=flat-square)](https://www.npmjs.com/package/polaris-negative-vectors)

| Standard | Role | Where | Evidence (suite, version) | Exceptions | Run by | Date |
|---|---|---|---|---|---|---|
| OpenID4VP 1.0 + HAIP 1.0 | Verifier | `polaris-oid4vp` 1.0.0rc7 | polaris-oid4vp 1.0.0rc7: self-certification to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile (sd_jwt_vc, direct_post.jwt), approved and listed by the OpenID Foundation, 2026-09-24 (OCS-3049). The Foundation's conformance suite, hosted plan `oid4vp-1final-verifier-haip-test-plan` (7hXWngaA7f0QO): 11 of 11 modules finished without failure ([listing](https://openid.net/certification/certified-oid4vp-haip-final/), [record](../../lab/EXTERNAL-NOUNS.md#conformance-profile)) | `sd_jwt_vc` only, no mdoc; no Digital Credentials API; one DCQL credential query; no array indices or null wildcard in claim paths | self (OIDF conformance suite), listed by OIDF | 2026-09-24 |
| OpenID4VP 1.0 + HAIP 1.0 | Verifier | `polaris-oid4vp` 1.5.1 | [`test_verifier.py`](../../packages/polaris-oid4vp/test_verifier.py), 346 tests; [`test_jwe.py`](../../packages/polaris-oid4vp/test_jwe.py), 46 tests | `sd_jwt_vc`; `mso_mdoc`, the Digital Credentials API and ISO/IEC 18013-7 Annex C experimental and off by default; one DCQL credential query; no array indices or null wildcard in claim paths | self | 2026-12-26 |
| SD-JWT (RFC 9901) | Verifier | `polaris-oid4vp` 1.5.1 | [`test_sdjwt.py`](../../packages/polaris-oid4vp/test_sdjwt.py), 273 tests: sections 7.1 and 7.3, Key Binding required | compact serialization; ES256 | self | 2026-12-26 |
| SD-JWT VC (IETF draft 19) | verify + issue | `polaris-oid4vp` (verify), wallet copies (issue) | verify: [`test_sdjwt.py`](../../packages/polaris-oid4vp/test_sdjwt.py), 235 tests at polaris-oid4vp 1.0.0rc20; [lab record 018](../../lab/strategy/018-negative-vectors.md)'s [`vectors.json`](../../lab/interop/negative-vectors/vectors.json) 0.2.0, 25 of 25 verdicts as expected against polaris-oid4vp 1.0.0rc20 issue: [`test_wallet_copy.py`](../../polaris_web/test_wallet_copy.py) `CopyTests`, 3 tests on main after v1.0.0-rc.72 | `dc+sd-jwt` only (`vc+sd-jwt` refused); ES256 only | self | 2026-10-11 |
| SD-JWT VC (IETF draft 19) + Token Status List (IETF draft 21) | verify | `polaris-oid4vp` | [lab record 018](../../lab/strategy/018-negative-vectors.md)'s [`vectors.json`](../../lab/interop/negative-vectors/vectors.json) 0.3.0, 36 of 36 verdicts as expected against polaris-oid4vp 1.0.0 at ff3e7848, now=1790812800: 3 controls accepted, 33 refused with the expected code, the 7 status-list vectors under the status-required policy | the signer family is `x5c` only (no vector is graded under `--issuer-jwks`); a status-list verdict is the policy's over the revocation state polaris-oid4vp reports, not a refusal of its own | self | 2026-10-14 |
| OpenID4VCI 1.0 | Issuer | `/api/v1/oid4vci` | [`test_wallet_copy.py`](../../polaris_web/test_wallet_copy.py), 12 tests on main after v1.0.0-rc.72; [lab record 005, step 5](../../lab/strategy/005/STEP5.md): Credo 0.6.3 and walt.id Wallet API v2 1.0.0 each received a wallet copy from `polaris_web` | pre-authorized code only; not HAIP; `dc+sd-jwt` signed ES256 only | self | 2026-10-10; step 5 2026-09-28 |
| Token Status List (IETF draft) | publish + check | `polaris-oid4vp` (check), issuer (publish) | check: [`test_status.py`](../../packages/polaris-oid4vp/test_status.py), 56 tests at polaris-oid4vp 1.0.0rc20; [lab/interop/status-list](../../lab/interop/status-list/README.md): draft-ietf-oauth-status-list-21's vectors and signed example, and lists made by `@sd-jwt/jwt-status-list` 0.19.0, every status matched (5,447 decisions). publish: [`test_wallet_copy.py`](../../polaris_web/test_wallet_copy.py) `StatusListTests`, 2 tests on main after v1.0.0-rc.72, the issuer's list read by `polaris-oid4vp` | a draft, not an RFC; the verifier checks status only when given a resolver | self | 2026-10-11; status-list 2026-10-04 |
| ML-DSA-65 (FIPS 204) | issuance signer | `pqc_signing`, custody | [`vectors/kat/mldsa_65_verify.json`](../../vectors/kat/mldsa_65_verify.json), 58 vectors curated from Project Wycheproof's `mldsa_65_verify_test.json` at 613a2e44cb64: all 58 decided as Wycheproof decides under both witnesses, liboqs 0.15.0 and `cryptography` 50.0.1 ([`polaris-kat-verify.py`](../../scripts/polaris-kat-verify.py)); [`test_pqc_signing.py`](../../polaris_web/test_pqc_signing.py), 65 tests, 1 skipped, on main after v1.0.0-rc.72 (it needs liboqs with Falcon and Node with `@noble/post-quantum`) | wallet copies are ES256, not ML-DSA-65; the vectors test the primitive, not the credential protocol | self | 2026-10-10 |
| FN-DSA (FIPS 206, in development) | verify; experimental signer | `polaris-verify`, both SDKs | [`test_sdk.py`](../../sdk/python/test_sdk.py) `FnDsaFamilyTests`, 4 tests at polaris-sdk-python 1.0.0rc8 (Python SDK, liboqs 0.15.0); conformance vectors `pack-fndsa1024-*` and `pack-fndsa512-unaccepted` in [conformance/vectors](../../conformance/vectors/); signing time: [lab record 015, step 4](../../lab/strategy/015/STEP4.md) | FIPS 206 is not yet published, so the wire name is `Falcon-padded-1024`; signs only as an opt-in experimental signer, never in production; the timing test is first-order | self | 2026-10-10; step 4 2026-10-06 |

Each row names the run that shows it. A test count is the count at the package version named, or for the application on main after the
release named, on the row's date. Self means the author ran it; what outside parties have run is in
[EXTERNAL-NOUNS.md](../../lab/EXTERNAL-NOUNS.md).

## OpenID Certified

`polaris-oid4vp 1.0.0rc7` is OpenID Certified by Egor Khaklin to the OpenID4VP 1.0 + HAIP 1.0
**Verifier** profile (`sd_jwt_vc`, `direct_post.jwt`), approved and listed by the OpenID
Foundation on 24 September 2026
([listing](https://openid.net/certification/certified-oid4vp-haip-final/)). It is a
self-certification for that package version in that role, not an endorsement or an independent
verification. Certifications do not expire, and the listing names
1.0.0rc7. The newest release on PyPI runs against the OpenID Foundation's conformance suite (the
HAIP verifier plan's sd_jwt_vc modules) every week in CI. OpenID® and OpenID® Certified™ are
trademarks of the OpenID Foundation, used under its [certification terms](https://openid.net/certification/mark/).

## OpenID4VP 1.0

Polaris's standalone verifier `polaris-oid4vp` implements the OpenID for Verifiable Presentations
1.0 Verifier role (certified, above). The Wallet role is not Polaris's; outside wallets present to
the verifier, and which ones have is recorded in [EXTERNAL-NOUNS.md](../../lab/EXTERNAL-NOUNS.md).
It verifies SD-JWT VC (`dc+sd-jwt`). mdoc (ISO/IEC 18013-5, `mso_mdoc`) over
`direct_post.jwt` is experimental and off by default. Its request carries one DCQL
credential query. A claim is a name or a path of object keys, with
optional `values` the disclosed value must match in type and value (`age_equal_or_over`, `18`,
`true`: one statement of a PID after Germany's specification, not all of them); array indices and the null wildcard are not
supported. A presentation that discloses a selectively disclosable claim the query did not select,
other than the object a requested member is reached through, is refused: section 6.4 says a
wallet MUST NOT send one. A wallet may fetch the signed request object by POST (`request_uri_method=post`) with a
`wallet_nonce`, which the object then carries; when its `wallet_metadata` asks for the object
encrypted and names a P-256 key, ECDH-ES and A128GCM or A256GCM, the signed object comes back
encrypted to that key (a nested JWT, RFC 9101 section 6.1). The operator may add `verifier_info`
(section 5.1), such as a registrar's registration certificate, which the request object carries
unchanged. Under the opt-in profile `etsi-119472-2`, a `verifier_info` that does not meet ETSI TS 119 472-2
V1.2.1's requirements RO-01 to RO-16, or a request asking for more than its registration certificate
registers, is refused before it is sent (shape and labels only, not the certificate's signature, chain or
registry), and in either mode a registration certificate labelled with its own media type is
refused. A request may carry `transaction_data` (section 8.4): the key binding JWT must hash each
entry as sent (Appendix B.3.3.1) with an algorithm the entry allows, and for an EU TS12 (SCA)
entry carry TS12's `jti`, `response_mode` and `amr`. Which entries each key binding JWT binds when
a response presents several credentials is settled by the specification only for an entry naming
several of them (section 5.1: one of them binds it), so the reading is a named option.

## HAIP 1.0

The High Assurance Interoperability Profile, Verifier (certified, above): the `sd_jwt_vc` credential
format, the `direct_post.jwt` response mode with an encrypted response, and an x509 client
identifier. The normative wire details are in [WIRE-SPEC.md](WIRE-SPEC.md).

## SD-JWT (RFC 9901)

`polaris-oid4vp` verifies SD-JWT+KB presentations as RFC 9901 sections 7.1 and 7.3 set them out. Key Binding
is required on every path it serves, decided before the presentation is read (section 9.5): a presentation
without a Key Binding JWT is refused (`kb_missing`). Each of these is refused under its code: an
issuer-signed JWT whose signature fails (`issuer_signature`) or whose `aud` in the processed payload, when
present, does not hold the audience the verifier expects (section 7.1 step 6, `credential_audience`); a
disclosure the issuer never committed to, a digest seen twice and a claim name already present
(`disclosure`); and a Key Binding JWT whose signature under the credential's `cnf` key (`kb_signature`),
`typ` (`kb_typ`), `iat` (`kb_freshness`), `nonce`, `aud` (`audience`) or `sd_hash` fails its check. See
[`test_sdjwt.py`](../../packages/polaris-oid4vp/test_sdjwt.py).

## SD-JWT VC

Issuer-signed SD-JWT VCs (`dc+sd-jwt`) are verified by the verifier, which checks the issuer
signature, the certificate chain, the selective-disclosure digests and the key binding.
Disclosures are held to section 2.2.2.3 of the IETF draft (draft 19): one that supplies `iss`,
`nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` or `status`, or anything inside one, is
refused (`disclosure`); `sub` and `iat` may be disclosed. Digest structure inside one of those
claims (an `_sd` key or an array-element digest) is refused too, whether or not a disclosure
matches it (`disclosure`). An issuer
JWT typed `vc+sd-jwt` is refused (`issuer_typ`): that was the type's name before SD-JWT VC renamed
it, and it now names a W3C VC Data Model credential. Polaris issues SD-JWT VCs as wallet copies over
OpenID4VCI, typed `dc+sd-jwt` and signed ES256 under a per-agency certificate. See
[WIRE-SPEC.md](WIRE-SPEC.md).

## OpenID4VCI 1.0

Polaris issues wallet copies through OpenID for Verifiable Credential Issuance 1.0 with a
pre-authorized code: each agency holding a wallet-copy key is a credential issuer under
`/api/v1/oid4vci/<agency_id>`, with issuer metadata at the `.well-known` paths. See [API.md](API.md).

## Token Status List

Revocation is published and checked as a Token Status List
(`draft-ietf-oauth-status-list`, past working group last call, not yet an RFC). The verifier decides
VALID, INVALID, SUSPENDED or unreachable and never reports "could not reach" as "not revoked". See
[WIRE-SPEC.md](WIRE-SPEC.md).

## ML-DSA-65

The default issuance signer is ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)),
under an audited algorithm-migration path; the algorithm is a row in `CryptographicAlgorithm`, not
hardcoded, and ML-DSA-87 is accepted for migration. This names the signer. Whether Module-LWE
resists a quantum adversary is mathematics, not a property of this software; every post-quantum
sentence stands beside [PRODUCTION-READINESS.md](../PRODUCTION-READINESS.md).


## FN-DSA (FIPS 206, in development)

Since 1.0.0-rc.71: the detached verifier and both SDKs accept `Falcon-padded-1024`, round-3 Falcon-1024 with fixed-length signatures, the scheme FN-DSA (FIPS 206, in development) is derived from. The wire name is the scheme's, because the standard is not yet published. Polaris signs under it only as an experimental signer (an explicit opt-in, never in production, two-witnessed), while FIPS 206 is in development. Its signing time showed no dependence on the secret key on the two platforms measured, Apple M3 and Linux x86_64 ([lab record 015, step 4](../../lab/strategy/015/STEP4.md)); that is a first-order timing test. Conformance vectors: `pack-fndsa1024-*`, `pack-fndsa512-unaccepted`.