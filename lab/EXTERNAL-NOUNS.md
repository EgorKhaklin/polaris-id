# EXTERNAL-NOUNS.md: the scoreboard that decides whether this project continues

**Opened 2026-09-13** under the [operating contract](../docs/OPERATING-CONTRACT.md). The unit of
progress is NEW EXTERNAL DEPENDENCY SURVIVED; internal counts are not recorded here. A row is
filled only when a named outside party did the thing, on a date, with a result that can be
pointed at. Zero and blank are valid entries. **Invented external evidence is prohibited.**
Anything the author ran against the author's own code belongs in the last section.

| Noun | State |
|---|---|
| Wallets | 8 unmodified wallets presented to `polaris-oid4vp` and were accepted, and 8 more implementations (six libraries or services under a wallet or harness built here; an adapter and a testing tool whose test issuer was replaced); 2 received wallet copies from the product; the reference `sd-jwt` library checked a product wallet copy (run by the author, 2026-10-02); the AltID test app (iOS) presented an mdoc proof of age to the lab mdoc verifier, 2026-11-13; Multipaz Wallet (Android, its Dev flavor) presented a self-signed mDL to `polaris-oid4vp`'s experimental `mso_mdoc` mode, built from main, 2026-11-22; Google Wallet (Android, in its sandbox environment) presented its test ID pass over the Digital Credentials API to `polaris-oid4vp` 1.4.0's experimental mode, 2026-11-27 |
| Conformance profile | `polaris-oid4vp 1.0.0rc7` OpenID Certified to OID4VP 1.0 + HAIP 1.0 Verifier, 2026-09-24 |
| Outside test corpus | Wycheproof ML-DSA-65 verify vectors, 58 of 58, every push; the Token Status List draft's vectors and signed example, all decided (lab walk, 2026-10-04) |
| Public distribution | all four packages on PyPI and npm since 2026-09-15 |
| External relying party / operator | Operator, in test: IDFoundry/OID4VCgo's CI has run polaris-oid4vp since 2026-10-11, now every day; five national wallet sandboxes, 2026-11-02 to 2026-12-02 (below). |
| Use | 9 outside projects: OID4VCgo's CI runs polaris-oid4vp since 2026-10-11, and this repository's negative vectors against its own verifier since 2026-10-16; since 2026-10-28, 20 of this repository's SD-JWT VC negative vectors are externally exercised in vouchkit's CI, against its verifier; since 2026-11-13, 25 are in openwallet-foundation-labs/identity-common-ts's CI, against its `@sd-jwt/sd-jwt-vc` verifier; since 2026-11-15, 54 of this repository's negative vectors (SD-JWT VC and mdoc) are externally exercised in openeudi/openid4vp's CI, against its verifier, and 55 since 2026-11-24; since 2026-11-16, 15 test cases made from this repository's mdoc negative vectors run in openwallet-foundation/multipaz's CI, against the `verify` of its `DeviceResponse`; since 2026-11-17, Iya CyberSecurity Solutions' id-proto-debugger runs polaris-oid4vp v1.1.0's published image, copied into their own registry mirror, as the verifier in its scheduled test workflow; LimogiAI's VerySafe EUDI Verifier runs the negative vectors in its CI on every change, pinned to commit b690d210 (moved from bc00d68d on 2026-12-02; LimogiAI's written confirmation, 2026-12-02); on 2026-11-13, Neil Berkman (Xuku LLC) reported that Attesto 2.17.0 refuses all 66 negative vectors of 0.4.0, the seven status-list cases by its status-list check; since 2026-11-22, cre8/rp-conformance's relying-party test catalog carries 16 faults made from this repository's negative vectors; since 2026-11-30, 30 of this repository's SD-JWT VC negative vectors are externally exercised in credo-ts's CI, against its SD-JWT VC verifier |
| Findings from outside | 3, all fixed |

## External nouns

### Wallets

The authors of each wallet took no part in the runs, though this project has written to some of
them: two (OID4VCgo and eudi-dev) fixed a defect reported from here, and later rows re-test the
fix, as the notes below the table record. Every wallet ran unmodified unless its row says otherwise:
configuration only (trust anchors, TLS roots). Where a row names a library, a short wallet built
here drove it. Each run carries controls that must be refused, because a verifier that
accepts everything prints the same success line.

| Date | Wallet | Verifier | Result | Controls, each refused | Evidence |
|---|---|---|---|---|---|
| 2026-09-15 | walt.id Wallet API v2 1.0.0 (`waltid/wallet-api2:1.0.0`) | this repository, edeecf7 | accepted: `200 authentic` | wrong issuer key under the same kid; a replayed `state` | [lab/interop/waltid](interop/waltid/README.md) |
| 2026-09-17 to 2026-09-28 | walt.id, the same image | PyPI: 1.0.0rc1, rc3, rc7, rc8 | accepted each time | as above | [STRANGER-PATH.md](../docs/STRANGER-PATH.md), walked from the registry |
| 2026-09-27 | Credo 0.6.3 (OpenWallet Foundation, TypeScript) | PyPI 1.0.0rc7 | accepted | wrong issuer key; a `cnf` key Credo does not hold; the same response twice; Credo trusting an unrelated CA (Credo refused) | [lab/interop/credo](interop/credo/README.md) |
| 2026-09-28 | eudi-dev v2.3.7 and v2.4.3 (Go), HAIP 1.0 enforced in strict mode | PyPI 1.0.0rc7 | accepted | wrong issuer key; the answered request again; a mismatched `client_id` (the wallet refused) | [lab/interop/eudi-dev](interop/eudi-dev/README.md) |
| 2026-09-30 | eudi-dev v2.3.7 (Go), HAIP strict, presenting a PID credential its own issuer signed (`x5c`, ISO 18013-5 document signer) | PyPI 1.0.0rc11 (c8014978); 1.0.0rc10 refused it | accepted | an unrelated CA; the answered request again | [lab/interop/eudi-dev](interop/eudi-dev/README.md#an-issuer-nobody-here-wrote-2026-09-30) |
| 2026-09-28 | OID4VCgo 0.12.0 and 0.19.0 (Go), presenting a credential it issued under an x5c chain | this repository, 1156db81 | accepted; the wallet followed the `redirect_uri` into a 404, fixed | an unrelated CA; the answered request again; a mismatched `client_id` (the wallet refused) | [lab/interop/oid4vcgo](interop/oid4vcgo/README.md) |
| 2026-09-30 | OID4VCgo 0.22.0 (Go), checking the verifier's request-object chain against its CA | this repository, c655b1ea | accepted; the wallet logged that it does not verify TLS | the three above, and the wallet trusting an unrelated CA for the verifier (the wallet refused) | [lab/interop/oid4vcgo](interop/oid4vcgo/README.md#v0220-the-wallet-checks-the-verifiers-chain-2026-09-30) |
| 2026-10-01 | OID4VCgo 0.23.0 (Go), which also refuses a verifier leaf that is a CA, cannot sign, or travels with its anchor | this repository, 4e208b5a | accepted | the same four (the wallet refused) | [lab/interop/oid4vcgo](interop/oid4vcgo/README.md#v0230-the-verifiers-leaf-is-held-to-haip-2026-10-01) |
| 2026-10-01 | Pomerium 0.33.3 (identity-aware proxy, unmodified), with the lab gate as its OIDC provider and walt.id's wallet presenting | this repository, lab/strategy/007 | admitted; the released claims reached the protected app | the issuer untrusted (refused, not admitted) | [lab/strategy/007](strategy/007/README.md) |
| 2026-10-01 | Pomerium 0.33.3 (unmodified), checking an agent's bearer token on each request (`bearer_token_format: idp_identity_token`, a `claim/action` policy per route) | this repository, lab/strategy/007, with an ML-DSA-65 grant chain | admitted on each action's own route | the other action's route; no token; a token the gate never signed (Pomerium refused); the same proof twice; an action outside the grant; a revoked grant (the gate refused) | [lab/strategy/007](strategy/007/README.md#pomerium-end-to-end) |
| weekly since 2026-09-28; 22 jobs on 2026-10-13 | eudi-dev v2.3.7 (by digest, its own binary, its own issuer) and latest; walt.id 1.1.1 (by digest) and latest; Credo (the lock file's release) and latest, and Credo issuing under a did:cheqd on a local cheqd ledger; OID4VCgo v0.12.0 and latest; `eudi-lib-jvm-openid4vp-kt` 0.16.2 and the EUDI iOS OpenID4VP library; vck 8.0.0; a wallet on irmago (Yivi); a wallet on Multipaz; Procivis One Core; SpruceID's conformance adapter; ProtocolSoup's wallet harness; the EU reference PID issuer with a wallet on the EU libraries; ERICA; the OpenID Foundation suite's eleven modules | the newest PyPI release | all 22 jobs passed (run 38399849299, 2026-10-13, scheduled, on main 9253985b): 20 printed `polaris-oid4vp 1.0.0`, and the Credo jobs for the lock file's release and latest install the newest release with `--pre` and print no version; earlier, all twenty against 1.0.0rc16 the day it was published (run 37220600561); 1.0.0rc15 on 2026-10-04 (runs 37171180209, 37183058188 and 37191051451); rc7 and rc8 before. Record, 2026-10-21: the eudi-dev latest job of run 38399849299, and of every run until the lane was re-pointed, pulled `latest` under the project's old image name, which is v2.7.0 (built 2026-10-10), while v2.7.1 (2026-10-12) and every later release went out only as `ghcr.io/eudi-dev/eudi-dev`; the lane now pulls that name, and fails unless it ran the newest release | each walk's own controls | `.github/workflows/wallet-canary.yml` |
| 2026-10-02 | eudi-dev v2.5.0 (Go), strict mode now checking the verifier's TLS | this repository, PyPI 1.0.0rc13 | strict mode refused the self-signed listener (`x509: certificate signed by unknown authority`); with `--tls-verify=false` it presented, `200 authentic` | all three (in the `--tls-verify=false` run) | [eudi-dev](interop/eudi-dev/README.md#the-verifiers-tls-checked-in-strict-mode-2026-10-02) |
| 2026-10-03 | eudi-dev v2.3.7 (Go), HAIP strict, its own binary (no Docker) | this repository, PyPI 1.0.0rc14 | accepted: `200 authentic` | wrong issuer key; the answered request again; a mismatched `client_id` (the wallet refused) | [eudi-dev](interop/eudi-dev/README.md) |
| 2026-10-03 | The EU reference OpenID4VP library, `eudi-lib-jvm-openid4vp-kt` 0.16.2 (Kotlin, European Commission EUDI Wallet), under a wallet built here | PyPI 1.0.0rc14 | accepted: `200 authentic`, the library reported `Accepted` | wrong issuer key; the answered request again; a mismatched `client_id` and an unrelated CA for the verifier (both refused by the library) | [lab/interop/eudi-kt](interop/eudi-kt/README.md) |
| 2026-10-03 | walt.id Wallet API v2 1.1.1 (`waltid/wallet-api2:1.1.1`, by digest) | PyPI 1.0.0rc14 | accepted: `200 authentic` | wrong issuer key under the same kid; the answered request again | [lab/interop/waltid](interop/waltid/README.md#one-command) |
| 2026-10-03 | Credo 0.7.2 (OpenWallet Foundation, TypeScript), its issuer named by an x5c certificate, as 0.7 requires | PyPI 1.0.0rc14 | accepted: `200 authentic` | an unrelated issuer CA; a `cnf` key Credo does not hold; the same response twice; Credo trusting an unrelated CA (Credo refused) | [lab/interop/credo](interop/credo/README.md#credo-072-2026-10-03) |
| 2026-10-03 | OID4VCgo 0.25.0 (Go) | PyPI 1.0.0rc14 | accepted: `200 authentic` | an unrelated CA; the answered request again; a mismatched `client_id` and an unrelated CA for the verifier (both refused by the wallet) | [lab/interop/oid4vcgo](interop/oid4vcgo/README.md#v0250-against-the-published-verifier-2026-10-03) |
| 2026-10-03 | eudi-dev v2.5.0 and v2.5.1 (Go), HAIP strict with its TLS check on, trusting the verifier's listener certificate (`--tls-ca`) | PyPI 1.0.0rc14 | accepted: `200 authentic` | wrong issuer key; the answered request again; a mismatched `client_id` and an unrelated TLS trust (both refused by the wallet) | [eudi-dev](interop/eudi-dev/README.md#the-verifiers-tls-checked-in-strict-mode-2026-10-02) |
| 2026-10-03 | eudi-dev v2.5.0 (Go), HAIP strict with its TLS check on, through cloudflared quick tunnels, presenting a PID its own issuer signed under an intermediate CA | PyPI 1.0.0rc14, then this repository at bf3798d4 | 1.0.0rc14 refused it (`issuer_key`: the chain was read one link deep); bf3798d4 accepted: `200 authentic` | an unrelated issuer CA; the answered request again; a mismatched `client_id` (the wallet refused) | [eudi-dev](interop/eudi-dev/README.md#strict-mode-with-the-verifiers-tls-checked-through-a-tunnel-2026-10-03) |
| 2026-10-04 | eudi-dev v2.3.7 (Go), its own binary and PID provider, asked for one member of nested claims: `given_name`, `address.locality`, `place_of_birth.country=NL` | this repository at c35393ac (`serve --claim`) | accepted: `200 authentic`; the wallet disclosed exactly those three members, not the rest of `address` or `place_of_birth` | wrong issuer CA; the answered request again; a mismatched `client_id` (the wallet refused); and `place_of_birth.country=DE`, which the wallet matched to nothing | [eudi-dev](interop/eudi-dev/README.md#one-member-of-a-nested-claim-2026-10-04) |
| 2026-10-04 | eudi-dev v2.5.1 (Go), its own binary, HAIP strict with its TLS check on (`--tls-ca`), presenting a PID its own issuer signed under an intermediate CA | PyPI 1.0.0rc15, with 1.0.0rc14 as the control | 1.0.0rc15 accepted: `200 authentic`; 1.0.0rc14 refused the same presentation (`issuer_key`) | an unrelated issuer CA; the answered request again; a mismatched `client_id` and an unrelated TLS trust (both refused by the wallet) | [eudi-dev](interop/eudi-dev/README.md#from-pypi-100rc15-2026-10-04) |
| 2026-10-04 | vck 8.0.0 (`vck-openid-ktor`, A-SIT Plus, Kotlin), under a wallet built here; vck's own `IssuerAgent` issued the credential, so the verifier was the only Polaris software in the exchange | PyPI 1.0.0rc15 | accepted: `200 authentic`, vck reported `AuthenticationSuccess` | a different issuer key; the answered request again; an unrelated CA for the verifier (vck refused) | [lab/interop/vck](interop/vck/README.md) |
| 2026-10-04 | The EU reference OpenID4VP library for iOS, `eudi-lib-ios-openid4vp-swift` 0.43.2 with `eudi-lib-sdjwt-swift` 0.14.7 (Swift, European Commission EUDI Wallet; the versions the iOS wallet kit 0.54.5 pins), under a wallet built here, fetching the request object unencrypted | PyPI 1.0.0rc15 | accepted: `200 authentic`, the library reported it accepted | a different issuer key; the answered request again; a mismatched `client_id` and an unrelated CA for the verifier (both refused by the library) | [lab/interop/eudi-ios](interop/eudi-ios/README.md) |
| 2026-10-04 | The same library with the EUDI iOS wallet kit's own setting (`.encryptionOption`): on POST it asks for the request object encrypted to its key and refuses one that is not | this repository at 13d79e2b; PyPI 1.0.0rc15 as the control | 13d79e2b accepted: `200 authentic`; 1.0.0rc15 refused at the request stage (`JOSESwiftError error 5`); PyPI 1.0.0rc16 accepted (2026-10-04) | the same four (at 13d79e2b and on 1.0.0rc16) | [lab/interop/eudi-ios](interop/eudi-ios/README.md#the-wallet-kits-own-setting-2026-10-04) |
| 2026-10-04 | SpruceID `openid4vp` (Rust) at e5f29b85, its `wallet-conformance-adapter`, with the adapter's test issuer key, certificate and `vct` replaced (its certificate names no issuer; nothing else changed); over plain HTTP, as the adapter trusts only public roots | PyPI 1.0.0rc15 | accepted: `200 authentic` | an unrelated issuer CA; the answered request again; a mismatched `client_id` (the library refused) | [lab/interop/spruceid](interop/spruceid/README.md) |
| 2026-10-04 | irmago v1.4.0 (Yivi's library, Go), under a wallet built here | PyPI 1.0.0rc15 | accepted: `200 authentic`, irmago reported the session complete | an unrelated issuer CA; the answered request again; a mismatched `client_id`, an unrelated CA for the verifier and another listener certificate (all three refused by irmago) | [lab/interop/irmago](interop/irmago/README.md) |
| 2026-10-04 | Procivis One Core v1.87.2 (Rust, `core-server`, unmodified), which issued the credential over its own OpenID4VCI to its own holder and presented it, under both its `OPENID4VP_FINAL1` and `OPENID4VP_FINAL1_HAIP` profiles; the verifier was the only Polaris software in the exchange | PyPI 1.0.0rc15 | accepted: `200 authentic`, for both profiles | an unrelated issuer CA; the answered request again; a mismatched `client_id` and an unrelated TLS certificate for the verifier's listener (both refused by Procivis) | [lab/interop/procivis](interop/procivis/README.md) |
| 2026-10-04 | ProtocolSoup v4.0.0 (Go wallet harness, unmodified, configuration only), which the OpenID Foundation lists as a certified OpenID4VP 1.0 + HAIP 1.0 wallet; the commit the listing's test plan names (105282f) did not complete this flow, v4.0.0 did | PyPI 1.0.0rc15 | accepted: `200 authentic` | an unrelated issuer CA; the answered request again; a mismatched `client_id`, an unrelated CA for the verifier, another listener certificate and a credential its `iss` does not sign for (all four refused by the harness) | [lab/interop/protocolsoup](interop/protocolsoup/README.md) |
| 2026-10-04 | ERICA (the German EUDI Wallet programme's verifier testing tool, TypeScript, unmodified) at 2c27dc92, simulating the wallet with its own PID under its own root (the chain re-made under that root, HAIP-shaped: ERICA ships the root inside `x5c` and a leaf that names no issuer) | this repository at 520456da (`--vct urn:eudi:pid:de:1`, `--verifier-info`); 6df94c73; PyPI 1.0.0rc15 | accepted: `200 authentic`; ERICA's checks on the request: 31 of 31 and 17 of 18 (the access certificate is not from a German Registrar). 1.0.0rc15 refused ERICA's PID type (`vct`) | ERICA's negative modes, each refused by the check its defect names, `OVER_DISCLOSURE` only from 520456da (earlier builds answered it 200); an unrelated issuer CA; the answered request again; a mismatched `client_id` (ERICA refused) | [lab/interop/erica](interop/erica/README.md) |
| 2026-10-04 | Multipaz 0.101.0 (OpenWallet Foundation, Kotlin Multiplatform, its JVM target), under a wallet built here | PyPI 1.0.0rc15, with `keygen`'s certificates re-issued with the key identifiers RFC 5280 asks for; this repository at f290f7b6, which adds them to `keygen`, as written | accepted: `200 authentic` | a different issuer CA; the answered request again; an unrelated CA for the verifier (Multipaz's trust manager did not trust it and the wallet's consent step declined) | [lab/interop/multipaz](interop/multipaz/README.md) |
| 2026-10-04 | The EU reference PID issuer, `eudi-srv-pid-issuer` v0.11.1 (European Commission, by digest, upstream configuration unchanged), which issued a `urn:eudi:pid:1` SD-JWT VC under its own test PKI (leaf and intermediate in `x5c`) over OpenID4VCI (authorization code with PAR, PKCE, DPoP and a key attestation) to a wallet built here on `eudi-lib-jvm-openid4vci-kt` 0.14.1, which presented it with `eudi-lib-jvm-openid4vp-kt` 0.16.2 | PyPI 1.0.0rc15, trusting only the issuer's own test root | accepted: `200 authentic`, the library reported `Accepted`; the wallet disclosed only the two claims asked for | an unrelated CA in place of the issuer's (verifier); the answered request again; a mismatched `client_id` and an unrelated CA for the verifier (both refused by the library) | [lab/interop/eudi-issuer](interop/eudi-issuer/README.md) |
| 2026-10-04 | Credo 0.7.2 with `@credo-ts/cheqd` on a local cheqd ledger (`cheqd-node` 4.2.1, by digest, cheqd's own localnet recipe): Credo registered a P-256 `did:cheqd` on the ledger, issued a `urn:eudi:pid:1` SD-JWT VC under it, published its Token Status List on the ledger as a DID-Linked Resource, and a Credo holder presented it | PyPI 1.0.0rc15, with the key the walk resolved from the ledger (Polaris resolves no DIDs) | accepted: `200 authentic`; the status list read from the ledger decided VALID by `polaris_oid4vp.status` | a key the DID does not resolve to; the answered request again; Credo trusting an unrelated CA for the verifier (Credo refused); the credential revoked on the ledger (INVALID) | [lab/interop/cheqd](interop/cheqd/README.md) |
| 2026-10-10 | Axle's Kotlin OpenID4VP client, driven by a harness written here: Axle (OpenWallet Foundation Labs, Kotlin) at f7b8054171bb, which has no releases, its `openid4vp`, `trust` and `testkit` modules unchanged, built and run in `gradle:9.3.1-jdk17` by digest; the holder key made in its `SoftwareSecureArea` | PyPI 1.0.0rc16 | accepted: `200 authentic` | an issuer CA of the same name with another key; the answered request again; a mismatched `client_id` (Axle refused); an unrelated CA for the verifier (Axle reported it untrusted and the harness declined); the issuer-signed payload altered; a credential bound to a key the wallet does not hold | [lab/interop/axle](interop/axle/README.md) |
| 2026-10-14 | Yivi app 8.3.1 (iOS, App Store build; developer mode, our verifier root added) | this repository at 8e6f4834 | accepted: `200 authentic`; one claim (domain) disclosed | a replayed response; neither Yivi anchor trusted | [lab/interop/yivi](interop/yivi/README.md) |
| 2026-11-13 | the AltID test app (Denmark's Agency for Digital Government, iOS, its test environment), presenting a Proof of Age (`eu.europa.ec.av.1`) its test issuer signed, operated by the author | this repository, lab/interop/altid | accepted: `VERIFIED` | the same response posted again to its restored record (offline, at step 13: the record is one-use); a changed nonce (offline, at the device signature) | [lab/interop/altid](interop/altid/README.md); two outside mdoc verifiers agree offline: @owf/mdoc 0.9.3 and eudi-srv-verifier-endpoint v0.12.0 (with our classification input) |
| 2026-11-13 | the swiyu Sandbox Wallet 1.19.0 (iOS), presenting a Beta-ID from the Beta Credential Service, operated by the author | this repository at c5b0ba5f, lab/interop/swiyu: `polaris-oid4vp` with `accept_vp_token_as_json_string` | accepted: `200 authentic`; the issuer's status list VALID under its pinned key | offline, by a second implementation: another nonce; no key; each of 17 other pinned keys | [lab/interop/swiyu](interop/swiyu/README.md#result-2026-11-13); a second implementation agrees offline: `@sd-jwt/sd-jwt-vc` 0.24.3 (OpenWallet Foundation Labs) |
| 2026-11-21 | ProtocolSoup's hosted wallet (`wallet.protocolsoup.com`, run by its maintainer, who invited the run), driven by the author through its API, presenting its issuer's `UniversityDegreeCredentialSDJWTHAIP` (`dc+sd-jwt`) over `direct_post.jwt` to a request signed under a publicly trusted chain (`x509_hash` client_id) | this repository at main `cee2821b` (not a release) | accepted: `200 authentic` | an unrelated issuer CA | [lab/interop/protocolsoup](interop/protocolsoup/README.md#the-hosted-wallet-2026-11-21); the [result](https://github.com/ParleSec/ProtocolSoup/issues/187#issuecomment-7061654051) on ProtocolSoup's issue 187, and the maintainer's [agreement](https://github.com/ParleSec/ProtocolSoup/issues/187#issuecomment-7061887365) to this row |
| 2026-11-22 | Multipaz Wallet Dev 2026.W45.1-175-git-db6d830 (OpenWallet Foundation, Android, its Dev flavor from the publisher's download page, APK SHA-256 `6cf94531`), on a Pixel 9a, presenting a self-signed mDL (`org.iso.18013.5.1.mDL`) its Developer Mode made under the wallet's own development IACA, operated by the author | this repository at main `b82de544` (not a release): `polaris-oid4vp` built from it (wheel `8e7d39b4`), `serve --format mso_mdoc --experimental --doctype org.iso.18013.5.1.mDL`; offline, `polaris-oid4vp` 1.3.0 from PyPI (wheel `9084517c`) drew the same verdict on the answer and on each control | accepted | offline: the same answer under another response encryption key (at the device signature); one element value changed (at the digest) | [lab/interop/mdoc](interop/mdoc/README.md#milestone-2-a-wallet-app-on-a-phone-2026-11-22); two outside implementations agree offline, each on the stages its own code decides: OID4VCgo v0.85.0 and isomdl-uniffi 0.2.0-indicio.2 |
| 2026-11-27 | Google Wallet 26.45.1018379642 (Android, on a Pixel 9a), in its sandbox environment, presenting its test ID pass (`com.google.wallet.idcard.1`) under Google's sandbox IACA test root, over the browser's Digital Credentials API from Chrome 158.0.8127.42, operated by the author | PyPI: 1.4.0 (wheel `f78c0332`), `serve --dc-api --experimental --format mso_mdoc --doctype com.google.wallet.idcard.1`, with `--dc-api-origin` set to the tunnel's origin | accepted: `mso_mdoc` over `dc_api.jwt`, `200 authentic` | offline, on the answer and copies of it: another response encryption key (at the device signature); one element value changed (at the digest); one byte of the issuer signature (at the issuer signature); the Document's docType (at the docType); an unrelated root as the only anchor, and no root (at the issuer key); one day past the MSO's validUntil (at the validity window) | [lab/interop/mdoc](interop/mdoc/README.md#milestone-3-against-a-release-polaris-oid4vp-140-2026-11-27); four outside implementations agree offline, each at the stages its own code decides: @owf/mdoc 0.9.3, OID4VCgo v0.85.0, the EU reference verifier v0.12.0, isomdl-uniffi 0.2.0-indicio.2 |

eudi-dev v2.3.7, OID4VCgo 0.12.0 and ProtocolSoup are listed by the OpenID Foundation as certified
OID4VP 1.0 + HAIP 1.0 wallets.

**The issuing side, 2026-09-28.** walt.id Wallet API v2 1.0.0 and Credo 0.6.3 each received a
wallet copy from `polaris_web` itself, over OpenID4VCI 1.0 with a pre-authorized code, signed
with a TEST chain for one agency (from 6803f9f2). Each copy verified to the test anchor, was
bound to a key the wallet generated, and read VALID on the agency's status list, then INVALID
after `uc8_revoke_token`. A credential revoked between offer and redemption got no copy
(`credential_request_denied`, from the record). Each wallet then presented its copy to
`polaris-oid4vp`, which read the product's status list (from 21d545db): VALID, then INVALID after
revocation; the relying party asked for `age_over_18` and learned no name, birthdate or
jurisdiction. Credo fetched the
status list on receipt; walt.id did not. Evidence: [lab/strategy/005/STEP5.md](strategy/005/STEP5.md),
[STEP6.md](strategy/005/STEP6.md); `product/run.py` and `product/present.py` reproduce both.

**The issuing side, by the reference library, 2026-10-02.** `sd-jwt` 0.10.4 (PyPI), the
implementation maintained by the SD-JWT specification's editor, checked the issuer signature and
every disclosure digest of a wallet copy the product issued (ES256 `dc+sd-jwt`, a TEST agency
chain), in a virtual environment holding no code from this repository, and returned its five
claims. It refused a flipped signature byte and did not report the changed value. Run by the
author: [lab/interop/sd-jwt-ref](interop/sd-jwt-ref/README.md).

**OID4VCgo changed after a report from here, 2026-09-30.** Its harness accepted any verifier TLS
certificate without saying so; reported as [issue 312](https://web.archive.org/web/20261107181131/https://github.com/IDFoundry/OID4VCgo/issues/312),
its author shipped v0.22.0 the same day (PR 314):
a startup warning, an optional check of the verifier's request-object chain against configured
anchors, and a README section on what a passing run shows. Its author closed the issue as fixed on
2026-10-01 and shipped v0.23.0, which also holds the verifier's leaf to HAIP 1.0 section 5. The
last two rows are those versions, checked here on request.

**eudi-dev changed after a report from here, 2026-10-02.** It did not validate the verifier's TLS
certificate, even in `--mode strict`; reported as
[issue 21](https://github.com/eudi-dev/eudi-dev/issues/21). The maintainer fixed it in
[v2.5.0](https://github.com/eudi-dev/eudi-dev/releases/tag/v2.5.0), whose release notes say
strict mode now verifies TLS for every HTTPS destination, with `--tls-verify` and `--tls-ca`
overrides, and asked for a re-test. Checked here against the eudi-dev walk, with `polaris-oid4vp`
1.0.0rc13 as the verifier: `eudi-dev:v2.5.0 --mode strict` refuses its self-signed listener
certificate (`tls: failed to verify certificate: x509: certificate signed by unknown authority`),
where v2.3.7 presented; and `--tls-verify=false` restores presenting (accepted, all three controls
refused). The one destination checked here is that listener; every-destination is the release's
claim, not this run's. It is an outside project acting on a report. Evidence: [lab/interop/eudi-dev](interop/eudi-dev/README.md#the-verifiers-tls-checked-in-strict-mode-2026-10-02). On 2026-10-03, with each
verifier behind its own tunnel, strict mode presented with its TLS check on, and the run found a
gap on this side: v2.5.0's issuer signs under an intermediate CA, and the verifier read one link.
Fixed in bf3798d4 (row above).

**walt.id refused Polaris first, and was right.** `polaris-oid4vp keygen` issued a
request-signing leaf with no `digitalSignature` key usage; eleven conformance modules, 142
package tests and every internal check had passed over it. Fixed in v9.465 with a test. Two
findings were walt.id's own, recorded and not absorbed: its `present/resolve-request` route
ignores configured trust anchors, and `x509TrustAnchors` wants PEM although its comment says
base64 DER.

**What the wallet rows are.** Each was driven by the author: interoperability. Every wallet
presented an SD-JWT VC over OpenID4VP `direct_post.jwt`, ES256 throughout, but on 2026-11-13, when
the AltID test app presented an mdoc over OpenID4VP `direct_post` to the lab mdoc verifier, and on
2026-11-22, when Multipaz Wallet presented an mdoc over `direct_post.jwt` to `polaris-oid4vp`'s experimental
`mso_mdoc` mode, and on 2026-11-27, when Google Wallet presented an mdoc over the Digital Credentials API
(`dc_api.jwt`) to `polaris-oid4vp` 1.4.0's experimental mode. The
issuing side of 2026-09-28 (above) uses a pre-authorized code, and a wallet copy is an ES256
credential.

### Conformance profile

**Certified, 2026-09-24.** `polaris-oid4vp 1.0.0rc7` is OpenID Certified™ by Egor Khaklin to the
OpenID4VP 1.0 + HAIP 1.0 Verifier profile (`sd_jwt_vc`, `direct_post.jwt`): hosted plan
`oid4vp-1final-verifier-haip-test-plan` 7hXWngaA7f0QO, 11 of 11 modules finished without failure
against the PyPI artifact's source, keys minted for the run and discarded; published with the
signed Certification of Conformance; request OCS-3049 approved and
[listed](https://openid.net/certification/certified-oid4vp-haip-final/), read back from the page.
The fee was waived on 2026-09-23 under the Foundation's open-source policy.

It is a self-certification the OpenID Foundation approved and lists, not an endorsement and not an
independent verification (Certification Terms 3(e)). It covers that version in the verifier role
on that profile.
Measured after it, on 2026-09-30: 1.0.0rc7 refuses an issuer certificate whose extended key
usage is ISO 18013-5's document signer, as EUDI issuers' are (eudi-dev's PID Provider: its chain
check answers no), and its `serve` takes issuer keys only as a JWKS (`--issuer-jwks`), so an `x5c`
issuer can be trusted only through the library call. The tree takes the document signer.

Earlier runs, same plan: a hosted run of 0.1.0 on 2026-09-15 finished 11 of 11 with zero FAILURE
or WARNING (7 negative modules PASSED automatically, 4 positive in human REVIEW), after a first
attempt that used one alias for every module and so interrupted the positive ones, corrected
with an alias per test; and a self-hosted run of the suite on 2026-09-14, 11 of 11 clean. Both
runs carried two negative controls: a verifier patched to answer 400 to everything fails the
happy flow, and one answering 200 to everything gets the automatic pass on none of the seven
negative modules. The Foundation's signed exports were downloaded and are not committed,
because they embed the run's throwaway issuer key; their test identifiers let anyone signed
in fetch the same logs.

Weekly since 2026-10-04, the wallet canary runs the suite's newest prebuilt images on a GitHub
runner against the newest PyPI release: run 37191051451 (suite 9497248, 1.0.0rc15) finished 11 of
11 modules clean (7 negative PASSED automatically, 4 positive in REVIEW) and both controls were
noticed.

### Outside test corpus

Project Wycheproof, `testvectors_v1/mldsa_65_verify_test.json` at 613a2e44cb64: 58 of 58 under
both witnesses (liboqs and `cryptography`), on every push (CI job `pqc-real`). It tests the
cryptographic primitive, not the credential protocol, and moves no row above.

**liboqs-python changed after a report from here, 2026-10-28.** Open Quantum Safe published
[GHSA-w696-4vrr-x6x3](https://github.com/open-quantum-safe/liboqs-python/security/advisories/GHSA-w696-4vrr-x6x3)
for liboqs-python 0.16.0.1 and earlier, crediting Egor Khaklin as reporter. 0.16.0.2 is patched:
polaris-verify's `oqs` extra requires it or later, and the server's lock
(`polaris_web/requirements-pqc.txt`) pins it.

**`@sd-jwt/core` and `@sd-jwt/sd-jwt-vc` changed after a report from here, 2026-10-30.** On
2026-11-03 the OpenWallet Foundation Labs project identity-common-ts published
[GHSA-7xf4-9r27-vcr5](https://github.com/openwallet-foundation-labs/identity-common-ts/security/advisories/GHSA-7xf4-9r27-vcr5)
("SD-JWT VC verification accepts selectively disclosed protected claims and unknown `crit`
headers", severity low) for both npm packages at 0.24.0 and earlier, crediting EgorKhaklin as
reporter. 0.24.1, on npm since 2026-10-30, is patched, and the fix is upstream commit
[260114a5](https://github.com/openwallet-foundation-labs/identity-common-ts/commit/260114a597a9d585f42fc6609c8fbe4b0253dbbd),
whose author line reads Egor Khaklin.

**Authlete merged a fix from here, 2026-10-31.** Authlete's `sd-jwt` library merged
[PR 18](https://github.com/authlete/sd-jwt/pull/18), "[bugfix] The unreferenced-disclosure check
should use the hash algorithm of _sd_alg" (faa8c93c), whose author line reads Egor Khaklin, on
2026-10-31. It fixes [issue 17](https://github.com/authlete/sd-jwt/issues/17), "SDObjectDecoder
rejects valid SHA-384/SHA-512 disclosures in 1.10", and was tagged `sd-jwt-1.11` the same day.

**Multipaz changed after a report from here, 2026-11-23.** The OpenWallet Foundation's Multipaz
project published
[GHSA-7vcm-wwvf-7v9x](https://github.com/openwallet-foundation/multipaz/security/advisories/GHSA-7vcm-wwvf-7v9x)
(severity low) for `org.multipaz:multipaz` 0.102.0 and earlier, crediting EgorKhaklin as
reporter. The fix is upstream commit
[0ac2a5db](https://github.com/openwallet-foundation/multipaz/commit/0ac2a5db612b6f71b44d4d46e3bd8b9d158745fd),
merged the same day.

**Multipaz's contributor guide names the negative vectors, 2026-11-26.** The project's
[AGENTS.md](https://github.com/openwallet-foundation/multipaz/blob/0.103.0/AGENTS.md#L53) asks contributors to "check
verification changes against public negative interop suites where applicable (such as RFC 9901 SD-JWT vectors, Polaris-ID
negative vectors, and EUDI verifier negative samples)". Added in
[PR 2242](https://github.com/openwallet-foundation/multipaz/pull/2242) (cdb07925) and still there in release 0.103.0. It
names the vectors; it does not record a run of them.

**walt.id changed after a report from here, 2026-11-24.** walt.id merged
[PR 2436](https://github.com/walt-id/waltid-identity/pull/2436) (de2fc598) on 2026-11-24, and
[waltid-identity v1.3.0](https://github.com/walt-id/waltid-identity/releases/tag/v1.3.0), published
2026-11-30, carries it. Its release notes read: "Verifiers reject reserved SD-JWT VC claims supplied
as disclosures and enforce clear-text issuer validity dates. Reported by Egor Khaklin."

**cosign changed after a report from here, 2026-11-25.** On 2026-12-03 Sigstore published
[GHSA-8984-84r5-8mvx](https://github.com/sigstore/cosign/security/advisories/GHSA-8984-84r5-8mvx)
("`cosign verify` did not require an attestation with the predicate type generated by `cosign
sign`", severity medium) for `github.com/sigstore/cosign/v3` 3.1.5 and earlier, crediting
EgorKhaklin as reporter. 3.1.6, released 2026-11-25, is patched: the release workflows install
it, and the release-verification instructions ask for it or later.

**Keycloak changed after a report from here, 2026-11-27.** Keycloak's public issue
[55380](https://github.com/keycloak/keycloak/issues/55380), "org.keycloak.sdjwt 26.8.2: a JWS crit
header naming an unknown extension is accepted", opened 2026-11-19 for the experimental `OID4VC_VP`
feature, reads: "Thank you to Egor Khaklin (Khaklin Technologies) for reporting this issue." The fix,
[PR 55523](https://github.com/keycloak/keycloak/pull/55523) (068da009), was merged to main on
2026-11-27, for Keycloak 27.0.0.

**ERICA changed after a report from here, 2026-12-08.** ERICA, the German EUDI Wallet programme's
verifier testing tool, has a public issue,
[2](https://gitlab.opencode.de/bmi/eudi-wallet/erica/-/work_items/2), "SD-JWT VC x5c includes the trust
anchor, which HAIP 1.0 6.1.1 forbids". It was opened from here on 2026-10-11. Merge request
[!47](https://gitlab.opencode.de/bmi/eudi-wallet/erica/-/merge_requests/47), "fix: omit SD-JWT trust
anchor and repair test root CA", was merged to develop on 2026-12-08 (0ff0bfdf), and the issue was
closed the same day.

**sd-jwt-dotnet changed after a report from here, 2026-12-09.** The OpenWallet Foundation Labs
project sd-jwt-dotnet's public issue
[56](https://github.com/openwallet-foundation-labs/sd-jwt-dotnet/issues/56), "Lifetime check misses
an exp or nbf carried in a Disclosure; crit is not enforced", was opened from here on 2026-11-04. The
fix, [PR 63](https://github.com/openwallet-foundation-labs/sd-jwt-dotnet/pull/63) (c51d04ef), whose
author line reads Egor Khaklin, was merged to main on 2026-12-09 by thomas-tran.

**Multipaz changed after two more reports from here, 2026-12-18.** The project published
[GHSA-hgvc-cpjx-qgc7](https://github.com/openwallet-foundation/multipaz/security/advisories/GHSA-hgvc-cpjx-qgc7) and
[GHSA-3gh5-f52m-4w2p](https://github.com/openwallet-foundation/multipaz/security/advisories/GHSA-3gh5-f52m-4w2p)
(both severity medium) for `org.multipaz:multipaz` 0.103.0, the second crediting EgorKhaklin as
reporter. The fixes are pull requests
[2375](https://github.com/openwallet-foundation/multipaz/pull/2375) (279d5fb3) and
[2374](https://github.com/openwallet-foundation/multipaz/pull/2374) (d5f0a323), merged the same day;
each names its advisory.

**Tyche's evidence kit recorded a run from here, 2026-12-21.** Tyche published
[v0.2.1](https://github.com/tyche-institute/eudi-rp-assurance-evidence/releases/tag/v0.2.1) of its EUDI relying-party
evidence, which "records the first independent return of the reproducer kit": Khaklin Technologies' run of v0.2.0 on
2026-10-14, over the European Commission's verifier endpoint and walt.id. Its
[intake record](https://github.com/tyche-institute/eudi-rp-assurance-evidence/blob/v0.2.1/real-stack-adapters/independent-reproducer-v0.2-candidate/INTAKE-KHAKLIN-2026-10-14.md)
found all 12 verdicts and raw reasons equal to Tyche's own run, with independence "as declared by the controller".
The kit's README and its release check changed after the report's four notes
([issue 2](https://github.com/tyche-institute/eudi-rp-assurance-evidence/issues/2)).

**Italy's wallet specification changed after a report from here, 2026-12-21.** The Italian EUDI Wallet technical
specifications (italia/eid-wallet-it-docs) merged
[PR 1245](https://github.com/italia/eid-wallet-it-docs/pull/1245) (76d68bc5) to their current-version branch,
`versione-corrente`, on 2026-12-21. Opened and merged by peppelinux, a member of the project, it "resolves"
[issue 1242](https://github.com/italia/eid-wallet-it-docs/issues/1242), opened from here on 2026-10-14: three places
where the remote flow differed from OpenID4VP 1.0 (the encoding of `transaction_data`, the Key Binding JWT's `aud`,
and `wallet_nonce` in an example).

draft-ietf-oauth-status-list-21: the byte arrays of Section 4.2, the four Appendix C test vectors (1, 2, 4 and 8 bits, 2^20 entries) and the signed example of Section 8.2 under the example key the draft's authors publish, decided by `polaris_oid4vp.status.decide`, with tokens signed by the OpenWallet Foundation's `@sd-jwt/jwt-status-list` 0.19.0 beside them (2026-10-04, [lab/interop/status-list](interop/status-list/README.md); run by the author, not every push). Every status matched. The library's 2^20-entry list at 10% revoked was refused by 1.0.0rc15 (payload over 64 KiB); the bound is fixed in the tree.

### Public distribution

All five packages are published by trusted publishing over OIDC (no long-lived token; npm's
first 0.1.0 used a bootstrap token, revoked at once). npm publishes are staged and become
installable only when a maintainer approves them with a second factor.

| Package | First | Release candidate | Current |
|---|---|---|---|
| `polaris-verify` (PyPI) | 0.1.0, 2026-09-15 | 1.0.0rc1, 2026-09-16 | 1.0.0rc10, 2026-10-28, with `--pre` |
| `polaris-oid4vp` (PyPI) | 0.1.0, 2026-09-15 | 1.0.0rc1, 2026-09-16 | 1.1.0, 2026-10-30 (1.0.0rc7 is the certified one) |
| `polaris-sdk-python` (PyPI) | 0.1.0, 2026-09-15 | 1.0.0rc1, 2026-09-16 | 1.0.0rc10, 2026-10-28, with `--pre` |
| `polaris-id-cli` (PyPI) | 1.0.0rc1, 2026-09-30 | 1.0.0rc1, 2026-09-30 | 1.0.0rc1, 2026-09-30 |
| `polaris-sdk-ts` (npm) | 0.1.0, 2026-09-15 | 1.0.0-rc.1, 2026-09-16, under `next` | 1.0.0-rc.11, 2026-10-28, under `next` |

Every run is recorded in [docs/RELEASING.md](../docs/RELEASING.md). The Current column was
measured on 2026-10-15 by installing each package into a fresh container. Since then,
`polaris-verify` 1.0.0rc10, `polaris-sdk-python` 1.0.0rc10 and `polaris-oid4vp` 1.1.0 were
installed from the live registry into a clean environment when they were published, and
`polaris-sdk-ts` 1.0.0-rc.11 was read back from the live registry under `next`. Without `--pre`,
pip installs 0.1.0 of `polaris-verify` and `polaris-sdk-python`. Being installable is not
external use: a download count is not a person.

Listed by outside parties: eudi-dev's maintainer merged `polaris-oid4vp` into its README's
comparison of EUDI developer tools (eudi-dev/eudi-dev#22, 2026-10-04), and the IETF OAuth
working group's SD-JWT repository merged it into its implementations list
(oauth-wg/oauth-selective-disclosure-jwt#584, 2026-10-04), and best-of-digital-identity merged it
into its ranked list (jruizaranguren/best-of-digital-identity#219, 2026-10-05), and FIDES merged
Khaklin Technologies into its organization catalog and `polaris-oid4vp` into its relying-party
catalog (FIDEScommunity/fides-organization-catalog#21 and FIDEScommunity/fides-rp-catalog#15,
2026-10-06), and Open Quantum Safe merged Polaris ID into its list of external users
(open-quantum-safe/www#348, 2026-12-05). Proposed: the Token Status List implementation list,
three curated lists and Multipaz's adopters list. A listing is not use either.

### External relying party / operator

Operator, in test: IDFoundry/OID4VCgo's CI has run polaris-oid4vp since 2026-10-11, now every day (see
Use).

National wallet sandboxes. Each row is the authority's own act toward Polaris, in its written
message to the project, or a run in its sandbox that the authority agreed to have recorded, in
the words it agreed to.

| Date | Authority | Act | Evidence |
|---|---|---|---|
| 2026-11-02 | Germany's EUDI wallet sandbox | accepted Polaris's use case | a written message to the project, not public |
| 2026-11-05 | Norway's Digdir | registered Polaris as a relying party in its national wallet sandbox and issued its access certificate | the access certificate it issued, subject CN=Polaris verifier |
| 2026-11-06 | Taiwan's Ministry of Digital Affairs | opened issuer and verifier accounts for Polaris in its digital wallet sandbox | a written message to the project, not public |
| 2026-11-12 | Denmark's Agency for Digital Government | opened AltID test environment access for Polaris | [the run on its test app, 2026-11-13](interop/altid/README.md) |
| 2026-12-02 | Romania's Ministry of Internal Affairs | opened its RO Wallet Sandbox to Khaklin Technologies, to test Polaris's verifier | the sandbox's portal, access confirmed 2026-12-02, after its written invitation of 2026-11-25; not public |
| | Germany's EUDI wallet sandbox | polaris-oid4vp completed a presentation with the closed beta of the National EUDI Wallet in the sandbox, with test data | |

### Use

    Outside projects running it:   9 (IDFoundry/OID4VCgo's CI, since 2026-10-11; vouchkit/vouchkit's CI, since 2026-10-28; openwallet-foundation-labs/identity-common-ts's CI, since 2026-11-13; openeudi/openid4vp's CI, since 2026-11-15; openwallet-foundation/multipaz's CI, since 2026-11-16; rcbj/id-proto-debugger's CI, since 2026-11-17; LimogiAI's VerySafe EUDI Verifier's CI, confirmed 2026-11-21; cre8/rp-conformance's CI, since 2026-11-22; digital-credential-frameworks/credo-ts's CI, since 2026-11-30)

1. 2026-10-11: IDFoundry/OID4VCgo (maintainer osanderson) added
   [polaris-interop.yml](https://web.archive.org/web/20261107181131/https://github.com/IDFoundry/OID4VCgo/blob/main/.github/workflows/polaris-interop.yml) (an archived copy):
   with a read-only token, it builds polaris-oid4vp from this repository's source at a pinned,
   reviewed commit (`84a805ff` when added, v1.0.0's `6f2b890a` from later that day, 1.2.0's
   `6afe4e03` from 2026-11-19) and runs `lab/interop/oid4vcgo/run.sh` against its
   `conformance-wallet-vp`, scheduled daily from 2026-10-11 to 2026-12-04.
   Its first run (GitHub Actions run 38117001474): OID4VCgo v0.39.0 against polaris-oid4vp
   1.0.0rc20, the presentation accepted and all four controls refused, as
   [their comment on #312](https://web.archive.org/web/20261107181131/https://github.com/IDFoundry/OID4VCgo/issues/312#issuecomment-6106407596)
   reports. The project's home is now [gitlab.com/idfoundry/oid4vcgo](https://gitlab.com/idfoundry/oid4vcgo), where the
   same walk is the CI job `interop-polaris`, scheduled daily since 2026-12-07 and on its merge
   requests; the newest, 2026-12-23 ([job 19246670399](https://gitlab.com/idfoundry/oid4vcgo/-/jobs/19246670399)): accepted, and every control refused.
2. 2026-10-16 and 2026-10-28: OID4VCgo's CI runs this repository's negative vectors against its own
   verifier package, on each push to main and on pull requests
   ([polaris-vectors.yml](https://web.archive.org/web/20261107181131/https://github.com/IDFoundry/OID4VCgo/blob/main/.github/workflows/polaris-vectors.yml), an archived copy),
   reading each file at a pinned commit and checking its SHA-256: `vectors.json` (SD-JWT VC) since
   PR 624, merged 2026-10-16, and `mdoc-vectors.json` (mso_mdoc) since PR 745, merged 2026-10-28.
   Both were opened from here and merged by the maintainer. The maintainer's own PR 750 (merged
   2026-10-28, 8485b535) requires each control to be accepted and each mdoc refusal to carry a
   `Reason` of its vector's layer. The first run on main after it (GitHub Actions run 40735536223)
   passed both jobs. On 2026-11-23 the mdoc job moved to `mdoc-vectors.json` 0.3.0 (PR 1155, opened
   from here and merged by the maintainer, 82c264cb): all 34 vectors pass, 32 repaired twins are
   accepted and none fails. The run on that merge commit (GitHub Actions run 45157654722) passed. On
   GitLab the same jobs run on each push to main; the newest read, 2026-12-10
   ([pipeline 3178606291](https://gitlab.com/idfoundry/oid4vcgo/-/pipelines/3178606291), polaris-vectors and polaris-mdoc-vectors), passed.
3. 2026-10-28: 20 of this repository's SD-JWT VC negative vectors are externally exercised in
   vouchkit/vouchkit's CI, against its verifier, on each push to main and on pull requests;
   vouchkit's CI reads a copy of the file from a pinned commit and checks its SHA-256, since [PR 17](https://github.com/vouchkit/vouchkit/pull/17),
   opened from here and merged by the maintainer on 2026-10-28 (b587ce4a). Its CI's test count went
   from 123 to 144; the first run on main with them ([40770905494](https://github.com/vouchkit/vouchkit/actions/runs/40770905494))
   passed on Python 3.11, 3.12 and 3.13.
4. 2026-11-13: Neil Berkman (Xuku LLC) reported by email a run of this repository's negative
   vectors against the verifier of [Attesto](https://github.com/XukuLLC/attesto), not a CI job.
   In his words, at vectors 0.4.0 (commit `2a5acc4`),
   [Attesto 2.17.0](https://github.com/XukuLLC/attesto/releases/tag/v2.17.0) "refuses all 66
   negatives, including disclosure-unreferenced, and accepts every control and repaired twin. The
   seven status-list cases are refused by Attesto's status-list check, which a verifier calls
   alongside presentation verification."
5. 2026-11-13: 25 of this repository's SD-JWT VC negative vectors are externally exercised in
   openwallet-foundation-labs/identity-common-ts's CI, against the `verify` of its
   `@sd-jwt/sd-jwt-vc` package, on each push to main and on pull requests: the `Tests` job of its
   [ci.yml](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/975c3fb4e62191c61d3b2cb4f361aea1dad1d7cc/.github/workflows/ci.yml)
   runs `pnpm test` on Node 22, 24 and 26. The test reads its copy of `vectors.json` (0.3.1), taken
   from this repository at `37b013f4`, verifies the three controls and requires each of the 25 to
   be refused with its reason, since
   [PR 455](https://github.com/openwallet-foundation-labs/identity-common-ts/pull/455), opened from
   here and merged by a maintainer on 2026-11-13 (975c3fb4). The first run on main with them
   ([43338393333](https://github.com/openwallet-foundation-labs/identity-common-ts/actions/runs/43338393333))
   passed on all three.
6. 2026-11-15: 54 of this repository's negative vectors (24 SD-JWT VC, 30 mso_mdoc) are externally
   exercised in openeudi/openid4vp's CI, against its `verifyPresentation`, on each push to main and
   on pull requests: the `Test` job of its
   [ci.yml](https://github.com/openeudi/openid4vp/blob/36d66bf57e921020030d2b893dbbbfa5cd5de08a/.github/workflows/ci.yml)
   runs `npm test` on Node 22 and 24. The test reads its copies of `vectors.json` (0.5.0) and
   `mdoc-vectors.json` (0.1.0), taken from this repository at `5d0c68f6`, checks each file's
   SHA-256, accepts the four controls, and requires each of the 54 to be refused and its repaired
   twin accepted, since [PR 82](https://github.com/openeudi/openid4vp/pull/82), opened from here
   and merged by the maintainer on 2026-11-15 (36d66bf5). The first run on main with them
   ([43737527166](https://github.com/openeudi/openid4vp/actions/runs/43737527166)) passed on both. On 2026-11-24
   the files moved to `vectors.json` 0.6.0 and `mdoc-vectors.json` 0.2.0
   ([PR 84](https://github.com/openeudi/openid4vp/pull/84), opened from here and merged by the maintainer,
   c29aa911), and 55 are refused (25 SD-JWT VC, 30 mso_mdoc), each with its repaired twin accepted. The first
   run on main with them ([45462582246](https://github.com/openeudi/openid4vp/actions/runs/45462582246)) passed.
   On 2026-11-26 the maintainer opened and merged [PR 86](https://github.com/openeudi/openid4vp/pull/86)
   (1fa22eae), which refuses Disclosures inside registered claims; its text names this repository's
   `disclosed-status-sub-claim` vector (`vectors.json` 0.7.0) as what found it. On 2026-11-28 the maintainer
   merged [PR 88](https://github.com/openeudi/openid4vp/pull/88) (9f8e332e), "test: update the Polaris mdoc
   negative vectors to 0.3.1", which they had opened on 2026-11-27; the CI run on that merge commit
   ([46138123095](https://github.com/openeudi/openid4vp/actions/runs/46138123095)) passed.
7. 2026-11-16: 15 test cases made from this repository's mdoc negative vectors run in
   [Multipaz](https://github.com/openwallet-foundation/multipaz)'s CI (OpenWallet Foundation), against the `verify` of its
   `DeviceResponse`, on each push to main and on pull requests: the `Run unit tests` step of its
   [unit-test.yml](https://github.com/openwallet-foundation/multipaz/blob/092d1b511b66865f0d728f15cdf3a5e3b2904152/.github/workflows/unit-test.yml)
   runs `./gradlew check`, which ran `:multipaz:jvmTest` and both Android unit test tasks. Each case is built the way its own negative tests are,
   with no vector bytes: a valid response with one thing changed, refused with its message. Seven, in
   `simpleDocumentEcdsa()`, change the device signature, the device key, an issuer-signed item or the MSO's digests;
   eight, in `openId4VpHandovers()`,
   change one value of the OpenID4VP SessionTranscript, after a response for the redirect and for the Digital
   Credentials API transcript each verifies. They came in with
   [PR 2124](https://github.com/openwallet-foundation/multipaz/pull/2124), opened from here and merged by a maintainer
   on 2026-11-16 (409c1605), and run on main: the newest run read, 2026-12-17
   ([50093662026](https://github.com/openwallet-foundation/multipaz/actions/runs/50093662026)), passed.
8. 2026-11-17: Iya CyberSecurity Solutions'
   [id-proto-debugger](https://github.com/rcbj/id-proto-debugger) runs polaris-oid4vp v1.1.0's
   published image, copied into their own registry mirror, as the verifier in their scheduled test
   workflow (daily and on every push to develop), with their debugger as the wallet, since
   [PR 432](https://github.com/rcbj/id-proto-debugger/pull/432), merged 2026-11-17. Their run of
   2026-11-18 ([44210317909](https://github.com/rcbj/id-proto-debugger/actions/runs/44210317909))
   passed: a complete HAIP SD-JWT VC presentation accepted, one withholding a requested claim
   refused on claims, and one through their api route accepted.
9. 2026-11-21: LimogiAI's [VerySafe EUDI Verifier](https://verysafe.id) runs the negative vectors in
   its CI on every change, pinned to commit b690d210 (moved from afa39e9d to bc00d68d on 2026-11-29, and
   to b690d210 on 2026-12-02). Source: LimogiAI's written confirmations, 2026-11-29 and 2026-12-02.
10. 2026-11-22: [cre8/rp-conformance](https://github.com/cre8/rp-conformance), functional conformance tests
   for EUDI Wallet relying parties, carries 16 faults made from this repository's negative vectors, one per
   stimulus, built by its forge from a valid artifact, in the rows of its relying-party test catalogue. Its
   maintainer's [PR 66](https://github.com/cre8/rp-conformance/pull/66) (d5ad5ab4) brought
   [PR 36](https://github.com/cre8/rp-conformance/pull/36), opened from here, onto main; the CI run on that
   merge commit ([45030154195](https://github.com/cre8/rp-conformance/actions/runs/45030154195)) passed.
   On 2026-11-27, under its new name [cre8/eudi-pcaf](https://github.com/cre8/eudi-pcaf), the maintainer merged
   [PR 81](https://github.com/cre8/eudi-pcaf/pull/81) (65592637), "rows for the vectors of #10 that had none", and
   closed [issue 10](https://github.com/cre8/eudi-pcaf/issues/10) with "Closing this since the PR got merged"; both
   were opened from here. The CI run on that merge commit
   ([46031235798](https://github.com/cre8/eudi-pcaf/actions/runs/46031235798)) passed.
11. 2026-11-30: 30 of this repository's SD-JWT VC negative vectors are externally exercised in
   [credo-ts](https://github.com/digital-credential-frameworks/credo-ts)'s CI, against its SD-JWT VC
   verifier, on each push to main and on pull requests: the unit tests of its
   [continuous-integration.yml](https://github.com/digital-credential-frameworks/credo-ts/blob/ae25b18b05d11362662bea91f7eb037073d4522b/.github/workflows/continuous-integration.yml)
   run a test that reads its copy of `vectors.json` (0.6.0), taken from this repository at `727e9ee5`,
   verifies the two controls whose issuer key comes from an x5c chain and requires each of the 30 to be
   refused with its reason, since [PR 3323](https://github.com/digital-credential-frameworks/credo-ts/pull/3323),
   opened from here and merged by the maintainer on 2026-11-30 (ae25b18b). The run on that merge commit
   ([46395519908](https://github.com/digital-credential-frameworks/credo-ts/actions/runs/46395519908))
   passed on Node 22, 24 and 26.

### Findings from outside

    Bugs/ambiguities filed by non-authors:   2
    Fixed because of external findings:      3

1. walt.id declined the request-signing certificate (above): nobody filed it, but the cause was
   outside this repository. Fixed in v9.465.
2. 2026-09-17: an outside reviewer's five design-intent observations, answered in
   [docs/DESIGN-INTENT-REVIEW.md](../docs/DESIGN-INTENT-REVIEW.md). One was a defect and is the
   filed ambiguity: the README stamped the tree's version while its status line named the
   published one. Fixed the same day. The reviewer is not named, so this is not validated
   external evidence; three observations were answered "intentional" with measurements.
3. 2026-11-13: Neil Berkman (Attesto) reported that the `x5c-intermediate-not-ca` vector carried a
   second defect. In his words: "Its intermediate has cA = FALSE but also lacks keyCertSign, so a
   verifier that checks key usage first refuses it for that reason, and the BasicConstraints check
   is never isolated." Fixed in negative vectors 0.4.1
   ([PR 541](https://github.com/EgorKhaklin/polaris-id/pull/541)).

---

## Internal readiness (NOT external evidence)

Run by the author against the author's own code; none of it counts toward the 180-day line.

- **The product boundary, on every push.** `scripts/polaris-product-boundary-drill.py` builds each
  package, installs it outside the repository with `PYTHONPATH` and every `POLARIS_*` variable
  stripped, asserts the forbidden runtime surface is absent (Flask, psycopg2, the application and
  check layers), and verifies genuine and tampered ML-DSA material; each package has a negative
  control that must be caught.
- **Material this project did not make.** `packages/polaris-oid4vp/testdata/conformance-suite-capture.json`
  is a `direct_post.jwt` response built by the conformance suite's own wallet (Nimbus JOSE); it
  decrypts under this package's ECDH-ES and verifies, and is refused under another nonce, another
  audience, or with one disclosure rewritten.
- **The conformance drill.** `scripts/polaris-oid4vp-conformance-drill.py` runs the Foundation's
  plan against a local suite with both negative controls.
- **Refusals under mutation.** The SDK drill inverts 175 refusals across both SDKs and the
  detached verifier and the OID4VP drill 106; each must be caught by a test, with declared
  exceptions and a negative control.
- **The lab's three questions have answers.** [lab/linkability](linkability/README.md): no adversary
  advantage beyond the anonymity set, which is the epoch's membership. [lab/duress](duress/README.md):
  the word the evidence supports is "duress-aware".
  [lab/crypto-migration](crypto-migration/README.md): agility is real issuer-side and a software
  release verifier-side.

How each of these came to be, including the defects found building them, is in the git history
and [docs/history/](../docs/history/README.md).
