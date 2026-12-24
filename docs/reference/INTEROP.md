# Outside implementations, measured

Eight wallets and eight more outside implementations have presented to, or issued for,
`polaris-oid4vp`. One row each: its version, the date, what ran, the result and the controls that
had to be refused. Each row in the table is a dated run and links the evidence in this tree;
ProtocolSoup's later run, of its hosted wallet, is beneath the table. A row says what was measured on that date,
with that version, and nothing larger. As of 2026-11-21.

Eight wallets ran unmodified: walt.id, Credo, eudi-dev, OID4VCgo, ProtocolSoup, Procivis One Core, the Yivi app (developer mode; built on irmago) and the swiyu Sandbox Wallet. Eight more libraries, services and test tools took part: the European Commission's reference OpenID4VP libraries (Kotlin and Swift) and PID issuer, vck and Multipaz through a wallet built here; Axle's Kotlin OpenID4VP client, driven by a harness written here; and SpruceID's adapter and ERICA through their own wallet harnesses.
Every walk is driven from here; OID4VCgo's own CI also runs its walk.

"Wallet" is software that ran unmodified, configuration only (trust anchors, TLS roots). Where a
row names a library, a short wallet or harness written here drove it. Every run presented an SD-JWT
VC over OpenID4VP 1.0 `direct_post.jwt`, ES256, and carried controls that must each be refused,
because a verifier that accepts everything prints the same success line.

## Measured

| Implementation | Kind | Version or commit | Date | Verifier | What ran | Result | Controls, each refused | Evidence |
|---|---|---|---|---|---|---|---|---|
| walt.id Wallet API v2 | wallet | 1.1.1 (`waltid/wallet-api2:1.1.1`, by digest) | 2026-10-03 | PyPI 1.0.0rc14 | a presentation | accepted: `200 authentic` | 2: wrong issuer key under the same `kid`; the answered request again | [waltid](../../lab/interop/waltid/README.md#one-command) |
| Credo (OpenWallet Foundation) | wallet | 0.7.2, with `@credo-ts/cheqd` 0.7.2 on a local `cheqd-node` 4.2.1 ledger | 2026-10-04 | PyPI 1.0.0rc15 | an issuance under a P-256 `did:cheqd`, its status list on the ledger; a presentation | accepted: `200 authentic`; the ledger's status list read VALID | 4: a key the DID does not resolve to; the answered request again; Credo trusting an unrelated CA for the verifier (Credo refused); the credential revoked on the ledger (INVALID) | [cheqd](../../lab/interop/cheqd/README.md#result-2026-10-04) |
| eudi-dev | wallet | v2.3.7 | 2026-10-10 | PyPI 1.0.0rc16 | a presentation, kept as files | accepted | 3: an unrelated issuer CA; the answered request again; a mismatched `client_id` (the wallet refused) | [eudi-dev](../../lab/interop/eudi-dev/README.md#a-captured-presentation-2026-10-10), [capture](../../lab/interop/eudi-dev/capture/README.md) |
| OID4VCgo | wallet | v0.25.0 | 2026-10-03 | PyPI 1.0.0rc14 | a presentation | accepted: `200 authentic` | 4: an unrelated issuer CA; the answered request again; a mismatched `client_id`; an unrelated CA for the verifier (the last two refused by the wallet) | [oid4vcgo](../../lab/interop/oid4vcgo/README.md#v0250-against-the-published-verifier-2026-10-03) |
| ProtocolSoup | wallet | v4.0.0 (`97d306ca`) | 2026-10-04 | PyPI 1.0.0rc15 | a presentation | accepted: `200 authentic` | 6: an unrelated issuer CA; the answered request again; a mismatched `client_id`; an unrelated CA for the verifier; another listener certificate; a credential its `iss` does not sign for (the last four refused by the harness) | [protocolsoup](../../lab/interop/protocolsoup/README.md#result-2026-10-04) |
| Procivis One Core | wallet | v1.87.2 (`core-server`) | 2026-10-04 | PyPI 1.0.0rc15 | an issuance over its own OpenID4VCI; a presentation under each of its `OPENID4VP_FINAL1` and `OPENID4VP_FINAL1_HAIP` profiles | accepted: `200 authentic`, both profiles | 4: an unrelated issuer CA; the answered request again; a mismatched `client_id`; an unrelated TLS certificate for the listener (the last two refused by Procivis) | [procivis](../../lab/interop/procivis/README.md#result-2026-10-04) |
| the Yivi app (built on irmago) | wallet | 8.3.1 (iOS App Store build, developer mode) | 2026-10-14 | this repository at `8e6f4834` | a presentation of a credential Yivi issued, one claim asked for; to repeat it, an iPhone or Android phone with the Yivi app in developer mode, as [the walk's README](../../lab/interop/yivi/README.md#run-it-again) describes | accepted: `200 authentic`; one claim (domain) disclosed | 2: a replayed response; neither Yivi anchor trusted | [yivi](../../lab/interop/yivi/README.md#result-2026-10-14); earlier: irmago v1.4.0 under a wallet built here, 2026-10-04, [irmago](../../lab/interop/irmago/README.md#result-2026-10-04) |
| the swiyu Sandbox Wallet | wallet | 1.19.0 (iOS) | 2026-11-13 | this repository at `c5b0ba5f`, with `accept_vp_token_as_json_string` | a presentation of a Beta-ID from the Beta Credential Service, one claim asked for, through the lab verifier | accepted: `200 authentic`; the issuer's status list read VALID under its pinned key | 3, offline, by a second implementation (`@sd-jwt/sd-jwt-vc` 0.24.3): another nonce; no key; each of 17 other pinned keys | [swiyu](../../lab/interop/swiyu/README.md#result-2026-11-13) |
| EU reference OpenID4VP library, `eudi-lib-jvm-openid4vp-kt` | library | 0.16.2 | 2026-10-04 | PyPI 1.0.0rc15 | a presentation | accepted: `200 authentic` | 4: wrong issuer key under the same `kid`; the answered request again; a mismatched `client_id`; an unrelated CA for the verifier (the last two refused by the library) | [eudi-kt](../../lab/interop/eudi-kt/README.md#result-2026-10-03) |
| EU reference OpenID4VP library for iOS, `eudi-lib-ios-openid4vp-swift` | library | 0.43.2, with `eudi-lib-sdjwt-swift` 0.14.7, set as the EUDI iOS wallet kit 0.54.5 sets it (encrypted request object) | 2026-10-04 | PyPI 1.0.0rc16 | a presentation | accepted | 4: wrong issuer key under the same `kid`; the answered request again; a mismatched `client_id`; an unrelated CA for the verifier (the last two refused by the library) | [eudi-ios](../../lab/interop/eudi-ios/README.md#the-wallet-kits-own-setting-2026-10-04) |
| EU reference PID issuer, `eudi-srv-pid-issuer` | issuer | v0.11.1 (by digest) | 2026-10-04 | PyPI 1.0.0rc15 | an issuance of a PID over OpenID4VCI to a wallet on `eudi-lib-jvm-openid4vci-kt` 0.14.1; a presentation | accepted: `200 authentic` | 4: an unrelated CA in place of the issuer's; the answered request again; a mismatched `client_id`; an unrelated CA for the verifier (the last two refused by the library) | [eudi-issuer](../../lab/interop/eudi-issuer/README.md#result-2026-10-04) |
| vck (A-SIT Plus), `vck-openid-ktor` | library | 8.0.0 | 2026-10-04 | PyPI 1.0.0rc15 | an issuance by vck's own `IssuerAgent`; a presentation | accepted: `200 authentic` | 3: a different issuer key; the answered request again; an unrelated CA for the verifier (vck refused) | [vck](../../lab/interop/vck/README.md#result-2026-10-04) |
| Multipaz (OpenWallet Foundation), JVM target | library | 0.101.0 | 2026-10-04 | PyPI 1.0.0rc15 | a presentation | accepted: `200 authentic` | 3: a different issuer CA under the same name; the answered request again; an unrelated CA for the verifier (Multipaz's trust manager found no path and the wallet declined) | [multipaz](../../lab/interop/multipaz/README.md#result-2026-10-04) |
| Axle (OpenWallet Foundation Labs), Kotlin OpenID4VP client | library | `f7b8054171bb` (no releases) | 2026-10-10 | PyPI 1.0.0rc16 | a presentation | accepted: `200 authentic` | 6: an issuer CA of the same name with another key; the answered request again; a mismatched `client_id` (Axle refused); an unrelated CA for the verifier (Axle reported it untrusted, the harness declined); the issuer-signed payload altered; a credential bound to a key the wallet does not hold | [axle](../../lab/interop/axle/README.md#controls) |
| SpruceID `openid4vp`, its wallet conformance adapter | library | `e5f29b85` (the adapter's test issuer key, certificate and `vct` replaced) | 2026-10-04 | PyPI 1.0.0rc15 | a presentation | accepted: `200 authentic` | 3: an unrelated issuer CA; the answered request again; a mismatched `client_id` (the library refused) | [spruceid](../../lab/interop/spruceid/README.md#result-2026-10-04) |
| ERICA (the German EUDI Wallet programme's verifier test tool) | test tool | `2c27dc92` (its PID re-made under its own root for the run) | 2026-10-04 | this repository at `520456da` | its request checks; its negative modes; a presentation | accepted: `200 authentic`; ERICA's checks on the request: 31 of 31, and 17 of 18 parse-url checks (the access certificate is not from a German registrar) | 3: an unrelated issuer CA; the answered request again; a mismatched `client_id` (ERICA refused); and each of its negative modes that reached the verifier | [erica](../../lab/interop/erica/README.md#result-2026-10-04) |

ProtocolSoup's hosted wallet, which its maintainer runs, presented at the maintainer's invitation:

| Implementation | Kind | Version or commit | Date | Verifier | What ran | Result | Controls, each refused | Evidence |
|---|---|---|---|---|---|---|---|---|
| ProtocolSoup, its hosted wallet | wallet | `wallet.protocolsoup.com`, run by its maintainer | 2026-11-21 | this repository at main `cee2821b` (not a release) | a presentation of its issuer's `UniversityDegreeCredentialSDJWTHAIP`, the request signed under a publicly trusted chain | accepted: `200 authentic` | 1: an unrelated issuer CA | [protocolsoup](../../lab/interop/protocolsoup/README.md#the-hosted-wallet-2026-11-21) |

## Measured with mso_mdoc, experimental

Outside the count above, which is of SD-JWT VC presentations: mdoc presentations, each to a
verifier built for the run, as of 2026-12-10.

| Outside party | Date | What ran | Result | Run by | Evidence |
|---|---|---|---|---|---|
| AltID test app (Denmark's Agency for Digital Government, iOS, test environment) | 2026-11-13 | an mdoc from its test credential over `direct_post`, to the lab mdoc verifier, not the package | VERIFIED | the author | [altid](../../lab/interop/altid/README.md) |
| Multipaz Wallet (Android, its Dev flavor) | 2026-11-22 | a self-signed mDL, `mso_mdoc` over `direct_post.jwt`, to the experimental mode built from main, not a release | accepted | the author | [mdoc](../../lab/interop/mdoc/README.md#milestone-2-a-wallet-app-on-a-phone-2026-11-22) |

## Outside issuers

Credentials an outside issuer made, verified by `polaris-oid4vp`. The issuers inside the wallet
rows above (eudi-dev's PID provider, Procivis, vck, Credo, OID4VCgo) are verified in those rows.

| Outside party | Date | What ran | Result | Run by | Evidence |
|---|---|---|---|---|---|
| swiyu Beta Credential Service | 2026-11-13 | its Beta-ID, under its pinned key, and its status list | accepted; VALID | the author | [swiyu](../../lab/interop/swiyu/README.md) |

## Polaris as the issuer, checked by outside code

| Outside party | Date | What ran | Result | Run by | Evidence |
|---|---|---|---|---|---|
| walt.id Wallet API v2 and Credo | 2026-09-28 | 1.0.0 and 0.6.3 each received a wallet copy from the product over OpenID4VCI with a pre-authorized code, then presented it | each copy verified and bound to the wallet's key; status VALID, then INVALID after revocation | the author | [STEP5](../../lab/strategy/005/STEP5.md), [STEP6](../../lab/strategy/005/STEP6.md) |
| `sd-jwt`, the SD-JWT specification editor's reference library | 2026-10-02 | 0.10.4 from PyPI, in a virtual environment holding no code from this repository | it checked the issuer signature and every disclosure digest of a product wallet copy and returned its five claims; it refused a flipped signature byte and did not report the changed value | the author | [sd-jwt-ref](../../lab/interop/sd-jwt-ref/README.md) |

## Conformance suites and test corpora

| Outside party | Date | What ran | Result | Run by | Evidence |
|---|---|---|---|---|---|
| OpenID Foundation conformance suite, hosted | 2026-09-15; 2026-09-24 | plan `oid4vp-1final-verifier-haip-test-plan`, Verifier, `sd_jwt_vc`, `direct_post.jwt`, on 0.1.0 and on 1.0.0rc7 | 11 of 11 modules finished, both times | the author | [SPEC-COMPLIANCE](SPEC-COMPLIANCE.md#openid-certified), [the Foundation's listing](https://openid.net/certification/certified-oid4vp-haip-final/) |
| OpenID Foundation conformance suite, its newest images | 2026-10-04; weekly | the HAIP verifier plan's `sd_jwt_vc` modules, on this repository's runner | passed on 2026-12-08 | the author | [the wallet canary](https://github.com/EgorKhaklin/polaris-id/actions/runs/48111449610) |
| OpenID Foundation suite's wallet (Nimbus JOSE) | every test run | a `direct_post.jwt` response it built, replayed in the package's tests | decrypts and verifies; tampered copies are refused | the author | [test_conformance_capture.py](../../packages/polaris-oid4vp/test_conformance_capture.py) |
| Project Wycheproof | every push | the ML-DSA-65 verify vectors at 613a2e44cb64, under both signature implementations | 58 of 58 | the author | [the scoreboard](../../lab/EXTERNAL-NOUNS.md#outside-test-corpus) |
| IETF Token Status List draft-21, and `@sd-jwt/jwt-status-list` 0.19.0 | 2026-10-04 | the draft's vectors and signed example, and lists the library signed | every status matched | the author | [status-list](../../lab/interop/status-list/README.md) |
| SIROS `transaction_data` vectors | 2026-10-10 | the published vectors of wallet-frontend #354 and #361 | passed | the author | [transaction-data](../../lab/interop/transaction-data/README.md) |

## Outside projects that run Polaris or its negative vectors

Each row is the outside project's own CI, as of 2026-12-10.

| Outside party | Date | What ran | Result | Run by | Evidence |
|---|---|---|---|---|---|
| OID4VCgo (IDFoundry) | since 2026-10-11 | its CI builds `polaris-oid4vp` from this repository's source at a pinned commit and its wallet presents to it, with the controls, on a schedule and on its merge requests | the first run, v0.39.0 against 1.0.0rc20: accepted, 4 controls refused; the newest, 2026-12-09: accepted, and every control refused | the outside party | [their job 18788773661](https://gitlab.com/idfoundry/oid4vcgo/-/jobs/18788773661), [their comment on the first run](https://web.archive.org/web/20261107181131/https://github.com/IDFoundry/OID4VCgo/issues/312#issuecomment-6106407596) |
| OID4VCgo verifier package | since 2026-10-16 | this repository's SD-JWT VC and mdoc negative vectors, pinned by SHA-256, on each push to main | passed; newest read 2026-12-10 | the outside party | [their pipeline 3178606291](https://gitlab.com/idfoundry/oid4vcgo/-/pipelines/3178606291), jobs polaris-vectors and polaris-mdoc-vectors |
| vouchkit | since 2026-10-28 | 20 SD-JWT VC negative vectors | passed on Python 3.11, 3.12 and 3.13 | the outside party | [their run 40770905494](https://github.com/vouchkit/vouchkit/actions/runs/40770905494) |
| identity-common-ts `@sd-jwt/sd-jwt-vc` (OpenWallet Foundation Labs) | since 2026-11-13 | 25 negative vectors | passed on Node 22, 24 and 26 | the outside party | [their run 43338393333](https://github.com/openwallet-foundation-labs/identity-common-ts/actions/runs/43338393333) |
| openeudi/openid4vp | since 2026-11-15 | 54, then 55 SD-JWT VC and mdoc negative vectors | passed | the outside party | [their run 43737527166](https://github.com/openeudi/openid4vp/actions/runs/43737527166), [their run 46138123095](https://github.com/openeudi/openid4vp/actions/runs/46138123095) |
| Multipaz (OpenWallet Foundation) | since 2026-11-16 | 15 test cases made from the mdoc negative vectors, in its device response tests | passed; newest read 2026-12-17 | the outside party | [their run 50093662026](https://github.com/openwallet-foundation/multipaz/actions/runs/50093662026), [PR 2124](https://github.com/openwallet-foundation/multipaz/pull/2124) |
| id-proto-debugger | since 2026-11-17 | `polaris-oid4vp` v1.1.0's image as the verifier in its scheduled workflow | accepted, and a withholding presentation refused | the outside party | [their run 44210317909](https://github.com/rcbj/id-proto-debugger/actions/runs/44210317909) |
| cre8/eudi-pcaf | since 2026-11-22 | 16 faults made from the negative vectors | passed | the outside party | [their run 45030154195](https://github.com/cre8/rp-conformance/actions/runs/45030154195), [their run 46031235798](https://github.com/cre8/eudi-pcaf/actions/runs/46031235798) |
| credo-ts | since 2026-11-30 | 30 SD-JWT VC negative vectors | passed on Node 22, 24 and 26 | the outside party | [their run 46395519908](https://github.com/digital-credential-frameworks/credo-ts/actions/runs/46395519908) |

The vectors, for a verifier of your own: [`lab/interop/negative-vectors`](../../lab/interop/negative-vectors/) holds
SD-JWT VC presentations and mdoc device responses, each with its expected verdict; every refusal cites the clauses or
named policy it rests on.

## Weekly canary

[`wallet-canary.yml`](../../.github/workflows/wallet-canary.yml) runs the walk of every implementation in the Measured table but Axle and the swiyu Sandbox Wallet (for the Yivi app, the walk of irmago, the library under it),
at the versions it pins (for some also at their newest release), against the newest
`polaris-oid4vp` on PyPI, with the OpenID Foundation conformance suite.
Each job installs the package from PyPI, presents, then runs that walk's controls. Its latest
scheduled run, [48111449610](https://github.com/EgorKhaklin/polaris-id/actions/runs/48111449610)
on 2026-12-08, passed 22 of 22 jobs.

## Reported upstream

Defects found in a row's implementation and reported in public, with their state as read on
2026-10-11.

| Implementation | Report | State |
|---|---|---|
| OID4VCgo | [issue 312](https://web.archive.org/web/20261107181131/https://github.com/IDFoundry/OID4VCgo/issues/312): its conformance wallet did not check the verifier's TLS certificate | closed; v0.22.0 added a warning and an optional chain check ([record](../../lab/EXTERNAL-NOUNS.md#wallets)) |
| eudi-dev | [issue 21](https://github.com/eudi-dev/eudi-dev/issues/21): the wallet did not check the verifier's TLS certificate, even in strict mode | closed; v2.5.0 checks it ([record](../../lab/interop/eudi-dev/README.md#the-verifiers-tls-checked-in-strict-mode-2026-10-02)) |
| EU reference PID issuer | [issue 662](https://github.com/eu-digital-identity-wallet/eudi-srv-pid-issuer/issues/662): its docker-compose test keystore's `mso_mdoc` signing certificate lacks the ISO 18013-5 Annex B extensions | open |
| Axle | [pull request 93](https://github.com/openwallet-foundation-labs/axle/pull/93): Bouncy Castle in its Kotlin test dependencies to 1.86, as the walk lifts it | open |

Dated runs, earlier versions included, are kept in the
[scoreboard](../../lab/EXTERNAL-NOUNS.md#wallets).
