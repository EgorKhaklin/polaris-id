<div align="center">

<img src="site/og.png" width="100%" alt="Polaris ID. Identity token system. The Polaris card">

**Polaris ID is identity infrastructure built to be checked, not trusted.**

[![CI](https://img.shields.io/github/actions/workflow/status/EgorKhaklin/polaris-id/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/EgorKhaklin/polaris-id?include_prereleases&label=release&color=c9a352&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-2b5797?labelColor=0a1421&style=flat-square)](LICENSE)
[![Wallet canary: outside wallets' newest releases against the published verifier, weekly](https://img.shields.io/github/actions/workflow/status/EgorKhaklin/polaris-id/wallet-canary.yml?branch=main&event=schedule&label=wallet%20canary&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/actions/workflows/wallet-canary.yml?query=event%3Aschedule)<br>
[![polaris-oid4vp 1.0.0rc7 is OpenID Certified to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile for SD-JWT VC](https://img.shields.io/badge/OpenID_Certified-OpenID4VP_1.0_%2B_HAIP_1.0_verifier-c9a352?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#openid-certified)
[![Tested against 16 outside implementations](https://img.shields.io/badge/tested_against-16_outside_implementations-2b5797?labelColor=0a1421&style=flat-square)](#status)<br>
[![OpenSSF Best Practices](https://img.shields.io/cii/level/15004?label=OpenSSF%20best%20practices&labelColor=0a1421&style=flat-square)](https://www.bestpractices.dev/projects/15004)
[![OpenSSF Baseline](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fwww.bestpractices.dev%2Fprojects%2F15004.json&query=%24.badge_percentage_baseline_2&prefix=level%202%3A%20&suffix=%25&label=OpenSSF%20baseline&color=2b5797&labelColor=0a1421&style=flat-square)](https://www.bestpractices.dev/projects/15004)
[![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/EgorKhaklin/polaris-id?label=OpenSSF%20scorecard&labelColor=0a1421&style=flat-square)](https://scorecard.dev/viewer/?uri=github.com/EgorKhaklin/polaris-id)
[![Archived by Software Heritage](https://img.shields.io/badge/Software_Heritage-archived-2b5797?labelColor=0a1421&style=flat-square)](https://archive.softwareheritage.org/browse/origin/?origin_url=https://github.com/EgorKhaklin/polaris-id)

[![OpenID4VP 1.0](https://img.shields.io/badge/OpenID4VP-1.0-2b5797?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#openid4vp-10)
[![HAIP 1.0](https://img.shields.io/badge/HAIP-1.0-2b5797?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#haip-10)
[![OpenID4VCI 1.0](https://img.shields.io/badge/OpenID4VCI-1.0-2b5797?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#openid4vci-10)
[![SD-JWT: RFC 9901](https://img.shields.io/badge/SD--JWT-RFC_9901-2b5797?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#sd-jwt-rfc-9901)
[![SD-JWT VC](https://img.shields.io/badge/SD--JWT_VC-supported-2b5797?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#sd-jwt-vc)
[![Token Status List](https://img.shields.io/badge/Token_Status_List-IETF_draft-2b5797?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#token-status-list)<br>
[![ML-DSA-65](https://img.shields.io/badge/ML--DSA--65-FIPS_204-5b4b8a?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#ml-dsa-65)
[![FN-DSA: Falcon-1024](https://img.shields.io/badge/FN--DSA-Falcon--1024_(FIPS_206_in_development)-5b4b8a?labelColor=0a1421&style=flat-square)](docs/reference/SPEC-COMPLIANCE.md#fn-dsa-fips-206-in-development)

[![PyPI](https://img.shields.io/badge/PyPI-polaris--verify-3775a9?labelColor=0a1421&style=flat-square)](packages/polaris-verify)
[![PyPI: polaris-oid4vp](https://img.shields.io/badge/PyPI-polaris--oid4vp-3775a9?labelColor=0a1421&style=flat-square)](packages/polaris-oid4vp)
[![npm](https://img.shields.io/npm/v/polaris-sdk-ts/next?label=npm%20polaris-sdk-ts&color=cb3837&labelColor=0a1421&style=flat-square)](sdk/typescript)<br>
[![npm: polaris-negative-vectors](https://img.shields.io/npm/v/polaris-negative-vectors?label=npm%20polaris-negative-vectors&color=cb3837&labelColor=0a1421&style=flat-square)](https://www.npmjs.com/package/polaris-negative-vectors)
[![Discord](https://img.shields.io/badge/Discord-join_the_server-5865F2?logo=discord&logoColor=white&labelColor=0a1421&style=flat-square)](https://discord.gg/ragewuCKj)

<a href="https://polaris-id.org/"><img src="docs/assets/nav/project-site.svg" alt="Project site"></a>
<a href="#try-it"><img src="docs/assets/nav/try-it.svg" alt="Try it"></a>
<a href="#status"><img src="docs/assets/nav/status.svg" alt="Status"></a><br>
<a href="#the-ten-guarantees"><img src="docs/assets/nav/the-ten-guarantees.svg" alt="The ten guarantees"></a>
<a href="#documentation"><img src="docs/assets/nav/documentation.svg" alt="Documentation"></a>

</div>

<img src="docs/assets/rule.svg" width="100%" alt="">

## What it is

An authority issues a credential signed with **ML-DSA-65**; the person holds it; anyone checks it two ways.

- **Authenticity, offline.** A standalone verifier checks the signature against published keys, with no database and no network.
- **Authorization, fresh.** A relying-party API says whether the credential counts right now; a short-lived signed status assertion carries that answer offline.
- **The rules live in the database.** A 60-table PostgreSQL schema whose triggers, CHECK constraints and unique indexes bind every client; 398 machine-checked invariants and 40 CI jobs gate every change.
- **Wallets speak to it.** `polaris-oid4vp` is an OpenID4VP 1.0 + HAIP 1.0 verifier for SD-JWT VC, as a library or a server.
- **Verifiers can test themselves against it.** [`lab/interop/negative-vectors`](lab/interop/negative-vectors/) holds SD-JWT VC presentations and mdoc device responses, each with its expected verdict; every refusal cites the clauses or named policy it rests on.

<img src="docs/assets/rule.svg" width="100%" alt="">

## Try it

One minute, from an empty folder. An independent, OpenID Certified wallet ([eudi-dev](https://github.com/eudi-dev/eudi-dev)) presents a credential to the verifier installed from PyPI, then three tampered presentations must each be refused. Needs `python3` 3.9 or newer. Docker is optional: `run.sh` uses it when it is running, and `EUDI_NATIVE=1 bash run.sh` runs the wallet's own binary instead.

```bash
r=https://raw.githubusercontent.com/EgorKhaklin/polaris-id/main
curl -fsSLO $r/lab/interop/eudi-dev/run.sh
curl -fsSLO $r/lab/interop/waltid/issue_sdjwt_vc.py
curl -fsSLO $r/lab/interop/requirements.txt
bash run.sh
# RESULT: accepted, and all three controls refused
```

It works in a temporary directory it creates and serves the verifier on port 9443. A failure report is as useful as a success: tell us how it went in [the stranger's path report](https://github.com/EgorKhaklin/polaris-id/issues/new?template=stranger_path_report.yml).

Or verify a published credential offline, in Python or TypeScript:

```bash
pip install --pre "polaris-verify[cryptography]"
r=https://raw.githubusercontent.com/EgorKhaklin/polaris-id/main
curl -fsSLO $r/vectors/ml-dsa-65-valid.json
curl -fsSLO $r/vectors/anchors/ml-dsa-65-issuer.json
polaris-verify --pqc-provider auto --issuer-anchor ml-dsa-65-issuer.json --pack ml-dsa-65-valid.json
# signature_valid: True, issuer_trusted: True, exit 0
```

`pip install polaris-oid4vp` · `pip install --pre polaris-sdk-python` · `npm install polaris-sdk-ts@next`. The verifier refuses to start until you name its cryptography, and without a trust anchor it abstains rather than report success. Step by step, with a ten-minute version: [STRANGER-PATH.md](docs/STRANGER-PATH.md).

<img src="docs/assets/rule.svg" width="100%" alt="">

## Status

<a href="https://openid.net/certification/certified-oid4vp-haip-final/"><img src="docs/assets/openid-certified-mark-on-white.png" alt="OpenID Certified" width="150"></a>

**`polaris-oid4vp 1.0.0rc7` is OpenID® Certified™ by Egor Khaklin to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile** (`sd_jwt_vc`, `direct_post.jwt`; [listing](https://openid.net/certification/certified-oid4vp-haip-final/), 24 September 2026). It is a self-certification, not an endorsement or an independent verification. The newest release runs against the OpenID Foundation's conformance suite every week in CI. OpenID® and OpenID® Certified™ are trademarks of the OpenID Foundation, used under its [certification terms](https://openid.net/certification/mark/).

**Tested against software nobody here wrote.** Eight wallets ran unmodified: walt.id, Credo, eudi-dev, OID4VCgo, ProtocolSoup, Procivis One Core, the Yivi app (developer mode; built on irmago) and the swiyu Sandbox Wallet. Eight more libraries, services and test tools took part: the European Commission's reference OpenID4VP libraries (Kotlin and Swift) and PID issuer, vck and Multipaz through a wallet built here; Axle's Kotlin OpenID4VP client, driven by a harness written here; and SpruceID's adapter and ERICA through their own wallet harnesses. Every run carries controls that must be refused, and a [weekly canary](.github/workflows/wallet-canary.yml) re-runs them against the newest release. Every walk is driven from here except OID4VCgo's, which its own CI runs. Dated runs: [the scoreboard](lab/EXTERNAL-NOUNS.md#wallets).

**Per implementation:** the version, date, result and controls of each one's latest run, in [INTEROP.md](docs/reference/INTEROP.md).

Polaris is pre-pilot, on test data.

**Run by an outside project.** OID4VCgo's CI has run the verifier since 2026-10-11, now every day; that met the 1.0.0 condition: an operator who is not the author ([the scoreboard](lab/EXTERNAL-NOUNS.md#use)). Versions: [RELEASING.md](docs/RELEASING.md).

<img src="docs/assets/rule.svg" width="100%" alt="">

## The ten guarantees

The vocation above them: **no person can be compelled to renounce, transfer or surrender their identity against their will.** Constitutional guarantees change only by amendment ([MISSION.md](MISSION.md)); each is pinned by a check that fails the build if it stops being true.

| # | Guarantee | Tier | Enforced by |
|---|---|---|---|
| **C1** | The audit trail is append-only. | Constitutional | Triggers reject `UPDATE`/`DELETE` on audit tables |
| **C2** | A zero-knowledge verification stores no token identifier. | Constitutional | Bidirectional `CHECK` constraint |
| **C3** | One person holds at most one ACTIVE token. | Constitutional | Partial unique index |
| **C4** | Failed-login counting is atomic. | Engineering | Single-statement `UPDATE ... RETURNING` |
| **C5** | No inline scripts (`script-src 'self'`). | Engineering | HTTP response header, verified per route |
| **C6** | Disclosure level is enforced server-side. | Constitutional | Server code paired with redaction tests |
| **C7** | No hardcoded cryptography. | Engineering | Foreign key to `CryptographicAlgorithm` |
| **C8** | Every map/API aggregate is bounded. | Engineering | Route-level caps (`_ATLAS_MAX_*`) applied before the SQL sees a caller's count |
| **C9** | Concurrency is tested with real threads. | Engineering | Threaded suites against a live database |
| **C10** | Identity is not money. | Constitutional | Structural absence, pinned by a check |

Zero knowledge here means two specific things: a verification that stores no token identifier (C2), and a Merkle-membership proof.

The hard problems, and the mechanism for each: **duress** (a second code, built for a coercer who does not know it exists, yields a normal-looking verification and records a duress event in the append-only audit trail: [assessment](lab/duress/README.md)), **total loss** (a witnessed, three-channel [recovery](docs/design/recovery-ceremony.md)), and **algorithm migration** (the algorithm is a row; credentials carry old and new signatures through an audited [migration](docs/design/multi-sig-migration.md)).

<img src="docs/assets/rule.svg" width="100%" alt="">

## Cryptography

The claim is **algorithm agility under an audited migration path**: the algorithm is a row in the schema, and credentials move to a new one through an audited migration ([PQC-POSTURE.md](docs/reference/PQC-POSTURE.md)).

| Algorithm | Family | PQ | Standard | Security (bits) | Public key | Signature | Role |
|---|---|:---:|---|:---:|---:|---:|---|
| ML-DSA-65 | ML-DSA | ✓ | FIPS 204 | 192 | 1,952 B | 3,309 B | default |
| ML-DSA-87 | ML-DSA | ✓ | FIPS 204 | 256 | 2,592 B | 4,627 B | accepted; migration is a key event |
| Falcon-padded-1024 | FN-DSA | ✓ | FIPS 206 (in development) | 256 | 1,793 B | 1,280 B | verified; experimental signer |
| SLH-DSA-128s | SLH-DSA | ✓ | FIPS 205 | 128 | 32 B | 7,856 B | registered, no signer |
| SLH-DSA-256s | SLH-DSA | ✓ | FIPS 205 | 256 | 64 B | 29,792 B | registered, no signer |
| ECDSA-P256 | ECDSA | | FIPS 186-4 | 128 | 64 B | 72 B | legacy, sunset 2027 |

Two ML-DSA implementations must agree at issuance or it fails closed; the TLS edge negotiates X25519MLKEM768. The detached verifier and both SDKs also check the FN-DSA family (FIPS 206, in development): signatures 2.6 times smaller than ML-DSA-65's, with two independent implementations (liboqs, @noble/post-quantum) agreeing on its conformance vectors. Polaris signs under it as an opt-in experimental signer, two-witnessed like ML-DSA.

The migration path is tested beyond these: in the lab, one population moved through seven signature families (ML-DSA, FN-DSA, SLH-DSA, MAYO, UOV, SNOVA, CROSS) and 136 liboqs signature variants, never left without a valid signature ([CANDIDATES.md](lab/crypto-migration/CANDIDATES.md)). Lab results admit no algorithm to the product.

<img src="docs/assets/rule.svg" width="100%" alt="">

## Documentation

| If you want to | Start with |
|---|---|
| See it work on your machine | [STRANGER-PATH.md](docs/STRANGER-PATH.md) · run the whole stack: [INSTALL](docs/operator/INSTALL.md) |
| Decide if it is worth your time | [MISSION.md](MISSION.md) · [the scoreboard](lab/EXTERNAL-NOUNS.md) |
| Review the architecture | [ARCHITECTURE-OVERVIEW](docs/ARCHITECTURE-OVERVIEW.md) · [SYSTEM-MAP](docs/reference/SYSTEM-MAP.md) · [DATA-MODEL](docs/reference/DATA-MODEL.md) |
| Review security | [SECURITY.md](SECURITY.md) · [threat model](docs/design/threat-model.md) · [RED-TEAM-SCOPE](docs/RED-TEAM-SCOPE.md) · [REVIEW-PACKET](docs/REVIEW-PACKET.md) |
| Integrate | [API](docs/reference/API.md) · [SPEC-COMPLIANCE](docs/reference/SPEC-COMPLIANCE.md) · [GLOSSARY](docs/reference/GLOSSARY.md) |
| Operate an instance | [docs/operator/](docs/operator/README.md) · [Linux server](docs/operator/LINUX-SERVER.md) · [Kubernetes](docs/operator/KUBERNETES.md) · [evaluate an install](docs/operator/EVALUATE.md) · [the operability gate](docs/PRODUCTION-READINESS.md#operability-gate) |
| Read it as research | [Project report](docs/paper/polaris_project_report_v3.pdf) · [CITATION.cff](CITATION.cff) |
| Ask or contribute | [Discussions](https://github.com/EgorKhaklin/polaris-id/discussions) · [Discord](https://discord.gg/ragewuCKj) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) |

## License

[Apache License 2.0](LICENSE), for its express patent grant. Copyright 2026 Egor Khaklin. Retain [LICENSE](LICENSE) and [NOTICE](NOTICE) if you build on it.

<br>

<div align="center">

<img src="docs/assets/band.svg" width="100%" alt="">

<br>

<img src="docs/assets/seal.svg" width="76" alt="The Khaklin Technologies owl">

<sub><i>Fixus inter mutabilia</i> · fixed amid the mutable</sub>

</div>
