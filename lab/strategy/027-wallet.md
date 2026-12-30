# 027: a Polaris wallet engine, to the OpenID4VCI and OpenID4VP HAIP wallet profiles

**Opened 2026-12-09; adopted 2026-12-16.** STRATEGIC-BUILD under the [operating contract](../../docs/OPERATING-CONTRACT.md),
admitted by this record and only as far as it says (steps 1 to 3 below).
**State: OPEN.** Slice 1 of the engine is in [lab/wallet/engine](../wallet/engine/README.md), experimental: it signs
and verifies JWS and COSE_Sign1 under ES256 and ML-DSA-65. Importing a credential, the first stage of its end-to-end
test, is not built. The engine in an Android app is in [lab/wallet/android](../wallet/android/README.md), experimental, and
has run on the emulator only. The falsifier comes first, because everything else in this record is argued against it.
**Amended 2026-12-17:** step 3 before step 2, with an import path; Multipaz after vetting; the two
`direct_post.jwt` profiles admitted, the `dc_api.jwt` profiles pending the owner's decision on a phone app; lab
only. **Amended again 2026-12-17:** the owner's call admits an Android app for the two `dc_api.jwt` profiles,
tested on the emulator first and then on a phone, a lab provider and not a consumer wallet, published to no store without a further amendment and the owner's word.
**Amended 2026-12-30:** what opens the holder's keys, in five rules.

## The falsifier, first

Written 2026-12-09, before any wallet code; the dates were set on 2026-12-15, before any run they judge, and (d) was
added at adoption on 2026-12-16, before any vetting.

- **(a) Who needs it.** A named outside party (a holder, an issuer, a relying party or a reviewer) runs the wallet or
  its engine by 2027-02-15. If none does, the wallet stays in lab/ and is not submitted for certification.
  *Withdrawn 2026-12-24: [README](README.md#tests-withdrawn-on-2026-12-24).*
- **(b) The presentation half.** Step 3 (the OpenID4VP HAIP wallet plan) green locally by 2027-02-01, before the kill
  line of 2027-03-12.
- **(c) Crowd-out.** In any four weeks in which most development commits are wallet work and the
  [scoreboard](../EXTERNAL-NOUNS.md)'s external rows gain nothing: stop and ask the owner.
  *Withdrawn 2026-12-24: [README](README.md#tests-withdrawn-on-2026-12-24).*
- **(d) Vetting.** An outside wallet library passes section 5's vetting (licence, HAIP coverage, code) before any
  build on it; if none passes, stop and bring the owner the cost of writing the standard-format core ourselves.

An earlier criterion, "a wallet provider we cannot run honestly at notional scale", was dropped before adoption: a
provider at notional scale is a signing key Polaris runs, as it runs the issuer's, so it could never fire.

## The finding that started it

Two positions in the tree meet here. [005](005-oid4vci-issuer.md) issues Polaris credentials into wallets Polaris did
not write, and the strategy is to complement wallets, never compete with them: eight outside wallets have run
unmodified against `polaris-oid4vp` ([INTEROP](../../docs/reference/INTEROP.md)). The owner's direction (2026-12-09,
restated 2026-12-16) is certification in every OpenID role Polaris implements, in one combined round, and the wallet is
one of those roles.

- **Kept from the first:** outside wallets stay the test of every Polaris door, and nothing in this record makes them
  less useful. "Best" is a measurement (certified profiles, outside interop, an independent review, measured speed),
  never a sentence.
- **Kept from the second:** the certification the owner asked for, which no outside wallet can earn for Polaris.
- **The new position:** a wallet engine, open and embeddable, built to the Foundation's two HAIP wallet plans first,
  with the command line and the desktop as its reference holder. Phone apps wait for a named outside party or the
  owner's explicit call. Its listing names it as what it is, so a stranger who meets the listing row is not led to a
  consumer product.

## 1. What capability is being considered?

The holder's half of Polaris: an engine that receives credentials from standards-based issuers, keeps them and their
keys on the holder's device, and presents what a verifier's query asks for, with the holder's consent each time.
Certification targets (OpenID Foundation conformance suite, read at its commit `dd82c6d92fab`, 2026-12-09): the six
OpenID4VCI + HAIP wallet profiles (`sd_jwt_vc` and `mdoc`, each wallet-initiated and issuer-initiated by value and by
reference) and the four OpenID4VP + HAIP wallet profiles (`sd_jwt_vc` and `iso_mdl`, each over `direct_post.jwt` and
`dc_api.jwt`). The two `dc_api.jwt` profiles need a platform app registered with the operating system; they go in a
later round unless such apps are green locally by 2027-02-01, and the combined round does not wait past 2027-03-12
for them.

HAIP 1.0 requires of a wallet: the authorization code flow with PKCE S256, PAR, DPoP with its nonce, credential
offers same-device and cross-device, wallet attestation, and key attestation ("Wallets MUST support key
attestations", section 4.5.1). ES256 is HAIP's minimum signature algorithm; it names no EdDSA.

**Admitted by this record:**
1. The engine core: an algorithm registry (algorithms are data; the accepted-signer allowlist stays code, as in
   `pqc_signing.py`), two-witness verification of every issuer signature before a credential is stored, an encrypted
   store, an explicit cryptography mode at start with no environment downgrade, refusals in the engine. Exit: the
   mutation drill turns red for every refusal removed.
2. OpenID4VCI receipt (HAIP), from Polaris's issuer and from outside issuers. Exit: the HAIP wallet plan for
   OpenID4VCI green locally.
3. OpenID4VP presentation (HAIP), same-device and cross-device. Exit: the HAIP wallet plan for OpenID4VP green
   locally, and one outside verifier accepts.

**Not admitted here:** offline proximity presentation (ISO/IEC 18013-5), batch one-time credentials, zero-knowledge
predicates in the protocol, hybrid signatures, phone, desktop and browser apps, agent and delegation grants. Each is a
later stage that enters only by an amendment of this record, with its own exit, after step 3 is green.

## 2. What problem would it solve?

The wallet role in the combined certification, which no outside wallet can supply for Polaris. And a holder-side home
for what Polaris already proves on the issuer and verifier sides: two witnesses, algorithm agility under a tested
migration path, refusal by default.

## 3. Who would plausibly need it?

No named outside party has asked Polaris for a wallet; the owner's certification goal is the reason, and criterion
(a) turns that into the first test. Plausible outside needs, each to be named before it is written anywhere outside
this record: an issuer that wants a wallet able to hold ML-DSA-65 credentials, a relying party that wants a test
holder it can run, a reviewer who wants a holder whose refusals are tested.

## 4. What already solves it?

Many wallets. The Foundation's listings, read 2026-12-16, name 9 organisations holding OpenID4VP + HAIP wallet
certifications and 7 holding OpenID4VCI + HAIP wallet certifications. Among them are eudi-dev, OID4VCgo and
ProtocolSoup, which already run against `polaris-oid4vp`. Open wallet libraries exist as well, several of which
Polaris tests against (the European Commission's reference OpenID4VP libraries, vck, Multipaz).

What Polaris would add is a holder built on its own rules, holding Polaris-native credentials signed with ML-DSA-65
beside the standard formats. That is a difference of construction; "better" would need a survey, and none is claimed.

## 5. Can Polaris interoperate instead of rebuild?

For the standard formats, the option to try first is an existing open wallet library under the engine, vetted
(licence, HAIP coverage, code) before anything is installed, with Polaris adding only its own parts: the registry,
two-witness verification, the refusals, native credentials. Writing the standard-format core ourselves is the
fallback, reached only through criterion (d).

Polaris keeps testing every outside wallet whatever this record builds; an outside project that embeds the engine is
an external row, and Polaris's own wallet passing Polaris's own verifier never is.

## 6. What unique advantage could Polaris obtain?

- Algorithm agility on the holder's side: algorithms as registry rows, ML-DSA-65 for Polaris-native credentials and
  ES256 for the HAIP formats, and a migration that re-issues and holds both copies through the overlap. On Apple
  platforms from the 26.0 releases the Secure Enclave can hold an ML-DSA-65 key (Apple's CryptoKit documentation,
  read 2026-12-09); where a platform cannot, the key is held in software, wrapped by a hardware-held key, and the
  engine says which per platform.
- Two witnesses for every issuer signature the holder accepts.
- For Polaris-native tokens only: duress-awareness and issuer-unlinkability in zero-knowledge mode. Neither extends
  to the SD-JWT VC wallet copy ([design record](../../docs/design/oid4vci-issuer.md)), which is the format the HAIP
  plans certify.

## 7. What happens if Polaris does NOT build it?

The combined round goes without the wallet role. Polaris keeps testing against outside wallets, which is what its
verifier and issuer need; nothing that runs today breaks.

## 8. What other work would be delayed?

The round's order puts the wallet last: the verifier profiles first, then the issuer ([026](026-haip-issuer.md)). The
wallet delays whatever admitted work shares the developer after those; criterion (c) measures it.

## 9. Can the idea be tested cheaply in LAB first?

Yes, before any product code:
1. **A threat model first:** a stolen unlocked device, a malicious verifier, a phishing page, a compromised layer
   above the engine, a hostile issuer, a lost device, a downgrade attacker; each door with the test it needs.
2. **Vet the libraries** of section 5 against the HAIP wallet plans locally, and record which plan entries each
   passes.
3. **A lab holder** that receives one credential from Polaris's issuer and presents it to `polaris-oid4vp` and to
   one outside verifier, before anything enters a package.

## 10. What evidence would prove the bet wrong?

Criteria (a) to (d), at the top of this record.

## Decision (2026-12-16)

Adopted for steps 1 to 3. The threat model and the library vetting come before any engine code. Each product change
is its own pull request with its test, the mutation that shows the test detects the change's absence, the gate, and a
hostile review.

## Amendment, 2026-12-17: presentation before receipt, and the library

1. **Order.** Step 3 (OpenID4VP presentation under HAIP) comes before step 2 (OpenID4VCI receipt under HAIP). Step 2's
   exit is unchanged and follows step 3. The wallet's credentials for step 3 enter by an import path: the engine's
   custody generates the holder key, a lab issuer under an anchor made for each run binds a credential to that public
   key (the SD-JWT VC `cnf.jwk`, the mdoc MSO device key), and the engine imports it under section 1's rules (two
   issuer witnesses before anything is stored), and only when the bound key is one this store generated. The import
   path is a provisioning boundary, not receipt, and is never described as receipt.

   Why: falsifier (b) binds, and receipt gates nothing the wallet plan checks. The Foundation's OpenID4VP wallet plan
   trusts the presented credential's issuer by configuration, read in the conformance suite at commit
   `62da7473b264`, under `src/main/java/net/openid/conformance/`:
   - `vp1finalwallet/AbstractVP1FinalWalletTest.java` lines 214 to 217: under the HAIP profile the test configuration
     carries `credential.trust_anchor_pem` and `credential.status_list_trust_anchor_pem`;
   - lines 384 and 385: both are checked, and a run without them fails (HAIP 6.1);
     `condition/client/EnsureCredentialTrustAnchorConfigured.java` lines 13 to 15: "It is required for HAIP.";
   - lines 225 to 230: for `iso_mdl` the same anchor serves as the IACA anchor when no VICAL is configured;
   - the presented credential is checked against it (`condition/client/ValidateSdJwtCredentialX5cCertificateChain.java`
     line 40, `condition/client/AbstractValidateMdocDsCertificate.java` line 97).

   No module of `oid4vp-1final-wallet-haip-test-plan` issues a credential.

2. **The library (section 5).** The outside wallet libraries Polaris's lab already runs, and the Python candidates,
   were judged on six criteria: licence; holder coverage including `mso_mdoc`; the signer as an interface, so ML-DSA-65
   runs on the same path as ES256; bounded parsing; maintenance; transport and key custody as interfaces Polaris
   supplies. Two pass, so criterion (d) did not fire. The engine builds on
   [Multipaz](https://github.com/openwallet-foundation/multipaz) (OpenWallet Foundation, Apache-2.0) 0.103.0, a pinned
   dependency from Maven Central, never a fork. Multipaz has a JVM target, for a command-line reference holder for the
   two `direct_post.jwt` profiles, and an Android target, for a provider for the two `dc_api.jwt` profiles; this
   amendment admits the `direct_post.jwt` use (item 5).
   [Procivis One Core](https://github.com/procivis/one-core) is the recorded second. The second decoder, which reads
   each presentation's plaintext before it is sent, is `polaris-oid4vp`'s own verifier code, sharing no code or language with
   Multipaz, run out of process. The engine's presentation interface is Polaris's: Multipaz implements SD-JWT VC and
   mdoc behind it, and Polaris's zero-knowledge presentation is a third implementation of the same interface, with a
   round-trip test through that layer.

3. **Where it lives.** Kotlin and the JVM enter `lab/` only; the engine stays in `lab/` until falsifier (a) is met.
   Its CI is a separate job that does not block the product gate.

4. **Before the build.** First a probe in `lab/interop/multipaz`, on Multipaz 0.103.0 (the lab wallet there is at
   0.102.0): a KB-JWT and an mdoc DeviceSignature signed under ML-DSA-65 by Multipaz's software secure area, each
   verified by liboqs, with a flipped-byte negative control, beside ES256; a failure moves the build to Procivis One
   Core with nothing else spent. The threat model (section 9, item 1) was checked against Multipaz's shape on
   2026-12-17; what it requires of the engine is written as tests before the code. Target start: 2026-12-23.

5. **The `dc_api.jwt` profiles.** They need a phone app registered with the operating system, and section 1 holds
   phone apps for a named outside party or the owner's explicit call. They are pending the owner's decision on a
   phone app; this amendment admits the two `direct_post.jwt` profiles only.

Falsifiers (a) to (d) are unchanged; (b) is read against the amended order.

## Amendment, 2026-12-17 (second): the Android app for the `dc_api.jwt` profiles

The owner's explicit call (2026-12-17), which the record's opening and item 5 of the first amendment wait on: the two
`dc_api.jwt` profiles are admitted, through an Android app that registers with the operating system as a provider of
credentials for the Digital Credentials API, on Multipaz's Android target (the first amendment, item 2). The app is a
provider for the certification plans and the lab, not a consumer wallet.

1. **Where it runs.** The app is tested first on the Android emulator, on the machine the lab runs on, and then on a
   phone (a Pixel 9a). It lives in `lab/`, under item 3 of the first amendment; publishing it to the Play Store, or to
   any other store, takes a further amendment of this record and the owner's word.
2. **Order.** Unchanged: the two `direct_post.jwt` profiles come first. The first rung is lab tooling, not engine
   work in the app: the emulator, and a lab check that Chrome's Digital Credentials API, on the emulator, reaches a
   provider registered with Credential Manager. Engine code inside the app waits for step 3's exit, as section 1 says
   of every app.
3. **Exit.** The HAIP wallet plan's two `dc_api.jwt` profiles green locally. Section 1's dates hold: a later
   certification round unless they are green by 2027-02-01, and the combined round does not wait past 2027-03-12.

Falsifiers (a) to (d) are unchanged.

## Amendment, 2026-12-30: what opens the holder's keys

Rules of the lab wallet on a phone, each with the test that holds it, in
[KeyTest](../wallet/android/src/androidTest/kotlin/KeyTest.kt) and
[FingerTest](../wallet/android/src/androidTest/kotlin/FingerTest.kt):

1. **A key signs nothing without a check of the person at the phone.** `aKeySignsNothingWithoutAnUnlock`
2. **One check, one signature.** `anUnlockIsForOneSignature`
3. **The phone's PIN, pattern or password alone is the default, and it opens every ID.** A finger or a face is the holder's
   choice, and only the PIN, pattern or password turns that choice on or off. `aNewWalletsKeyOpensToThePinAlone`,
   `aNewWalletAsksForThePinAlone`, `aFingerDoesNotTurnTheSwitchOn`, `aScreenThatComesBackAsksForNothing`,
   `turnedOffItEndsForEveryId`, `turnedOnAgainItCountsForNewIdsOnly`, `thePinOpensWhereNoFingerIsEnrolled`,
   `thePinOpensAfterFiveRefusedFingers`
4. **No presentation names the method.** `theAnswerDoesNotSayWhatOpenedIt`
5. **The issuer does not learn the choice.** `whoIssuesAnIdLearnsNothingOfTheChoice`

Falsifiers (a) to (d) are unchanged.

## Amendment, 2026-12-30 (second): what the phone is told

One more rule of the lab wallet on a phone, held by [RegistryTest](../wallet/android/src/androidTest/kotlin/RegistryTest.kt):

6. **The phone's credential service hears of an ID only while the holder allows it.** The default is no. A yes taken back
   takes every entry back. `theServiceIsToldOnlyWhatThePersonAllows`, `theSwitchIsThePersons`,
   `turnedOffItEndsEvenIfTheScreenIsGone`

Falsifiers (a) to (d) are unchanged.
