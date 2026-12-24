# 026: certify the issuer to the OpenID4VCI 1.0 + HAIP 1.0 issuer profiles

**Opened 2026-12-09; adopted 2026-12-16.** STRATEGIC-BUILD under the [operating contract](../../docs/OPERATING-CONTRACT.md),
admitted by this record. It reopens stage 2 of [005](005-oid4vci-issuer.md).
**State: OPEN.** The lab baseline ran on 2026-12-09 (section 9); nothing is built.

**The round.** The owner's direction (2026-12-09, restated 2026-12-16): Polaris is certified in every OpenID role it
implements, in one combined round, once every profile is green locally, the verifier at its current release included.
The order of work: the verifier's `sd_jwt_vc` profile at the current `polaris-oid4vp`, the verifier's `iso_mdl`
profile, the issuer profiles (this record), a wallet last (a record of its own). No profile is submitted ahead of the
rest.

One certification exists: `polaris-oid4vp 1.0.0rc7` is OpenID Certified to the OpenID4VP 1.0 + HAIP 1.0 Verifier
profile (`sd_jwt_vc`, `direct_post.jwt`), a self-certification the OpenID Foundation approved and lists (2026-09-24).
A later release is certified only when it is re-tested and re-submitted, which this round does.

## The earlier decision this record has to answer

005 (2026-09-28) split the issuer bet in two. Stage 1, the wallet loop on the pre-authorized code grant, is built and
closed in walt.id and Credo; its criterion 4 fired, so it stands as a demonstration. Of stage 2, the HAIP issuer
certification, 005 said: "It is decided when a named wallet or relying party requires HAIP issuance from Polaris." No
named party has.

- **Kept:** 005's binding (the database refuses a wallet copy of a credential that is not ACTIVE), its sentence that a
  classical signature makes a classical credential, and issuance as Polaris's own, governed by the authority's
  record, never an issuer offered to others.
- **Dropped:** a named party's request as the only way stage 2 opens. The owner's direction opens it.
- **New position:** opened by direction rather than by an outside request, stage 2 carries a heavier burden than 005
  set: a measured baseline before the build, the authorization server built only as far as a measured run demands,
  an interoperating path tried before our own, a cost stop and a date (section 10).

## 1. What capability is being considered?

The issuer side of the four HAIP issuer profiles the Foundation certifies (`sd_jwt_vc` and `mdoc`, each
issuer-initiated and wallet-initiated): plan `oid4vci-1_0-issuer-haip-test-plan` of the OpenID Foundation conformance
suite, read at its commit `dd82c6d92fab` (2026-12-09). The plan runs every flow with the authorization code grant,
pushed authorization requests (PAR), DPoP and attestation-based client authentication, and adds the FAPI 2.0 Security
Profile authorization-server modules.

Required, read in the suite's plan and conditions: an authorization-server path (the authorization code grant with
PKCE S256, PAR, DPoP with nonces, attestation-based client authentication of the wallet, the `iss` authorization
response parameter); a holder sign-in at that server; an mdoc issuer for two of the four profiles. Required only when
advertised: signed issuer metadata and batch issuance (their modules skip otherwise). The notification endpoint: the
suite requires only that an issuer tolerate never receiving a notification. Not yet read in the suite: credential
response encryption, key attestation, and `issuer_state` for issuer-initiated flows.

Today's issuer (`polaris_web/oid4vci_routes.py`) offers the pre-authorized code grant. The authorization server comes
first; every other feature waits for a measured run that names it.

## 2. What problem would it solve?

One combined certification across the roles Polaris implements, which is the owner's goal. The issuer profiles cannot
be submitted without this build: the plan's flows begin at an authorization endpoint.

## 3. Who would plausibly need it?

No named outside party has asked Polaris for HAIP issuance; the owner's goal is the reason. Two plausible outside
needs, each to be established before it is written anywhere outside this record: (a) a wallet Polaris tests with that
supports only the authorization code grant; (b) a relying party or sandbox that admits only HAIP-conformant issuers.

## 4. What already solves it?

The Foundation's OpenID4VCI + HAIP listing, read 2026-12-09, names 13 organisations holding issuer certifications; two
hold all four profiles, OID4VCgo 0.12.0 and Nazo Auth Server v0.2.0. Open-source authorization servers implementing
FAPI 2.0 exist; which of them pass section 5's filter is not yet measured.

Polaris's issuer issues Polaris credentials from the authority's record. It is not offered as an issuer library or a
hosted issuer, so it takes nothing from the listed issuers; what Polaris learns from their open work is credited where
it is used.

## 5. Can Polaris interoperate instead of rebuild?

The leading option, tried first: a vetted open-source authorization server in front of the Polaris credential
endpoint, which becomes a resource server checking the DPoP-bound access token. Polaris then builds only what is its
own: the credential endpoint features a measured run names, the mdoc issuer, and the binding to the authority's
record.

The filter: a candidate must do attestation-based client authentication, DPoP with nonces, PAR, PKCE S256 and `iss`.
"FAPI 2.0-certified" alone is the wrong filter: every FAPI 2.0 module in this plan runs with client attestation, and
the plan drops `private_key_jwt`. Each candidate's licence and code are vetted before anything is installed. Our own
authorization server is the fallback, reached only through criteria (a) and (b).

Holder sign-in: notional test users at the authorization server, enough for the suite and holding no real identity
data. Signing in by presenting a Polaris credential (reusing `polaris-oid4vp`, with no password store) needs a wallet
answering inside the suite's run, so it waits for a wallet.

## 6. What unique advantage could Polaris obtain?

Small and specific: an issuer whose wallet copies are bound to the authority's record in the database (005),
certified to the same profile as every other listed issuer. HAIP's SD-JWT VC profile requires ES256, so the certified
path is classical; ML-DSA-65 stays on Polaris's own tokens. The ES256 copy key signs the wallet copies and their status
lists, and nothing else (`polaris_web/wallet_copy.py`); which keys the authorization server's tokens take is decided
at step 3 of section 9.

## 7. What happens if Polaris does NOT build it?

The combined round submits the verifier profiles, and later a wallet, without the issuer's. Nothing that runs today
breaks; the issuer role stays outside the round.

## 8. What other work would be delayed?

The round's order puts the verifier first, so this record delays no verifier module. It delays a wallet's build and
any admitted work outside the round; criterion (e) measures that.

## 9. Can the idea be tested cheaply in LAB first?

Yes, in three steps, before any product code.

1. **Baseline, run 2026-12-09.** The plan (`sd_jwt_vc`, issuer-initiated) ran on a local suite (revision `dd82c6d`,
   release-v5.3.5) against the issuer at `ae31dcd0`, on a fresh database. Of 63 entries, 60 (39 FAPI 2.0, 21
   OpenID4VCI) stopped at `CheckServerConfiguration`, because discovery names no `authorization_endpoint`; the FAPI 2.0
   discovery entry failed on nine conditions, each an authorization-server field; the issuer metadata entry passed 34
   conditions and failed on one of the nine (client attestation signing algorithms); signed metadata skipped. The
   issuer's own log: 128 well-known requests, none at the token, nonce or credential endpoint.
2. **A threat model before the build.** The doors a compromised application role, a hostile wallet or a hostile
   client could open on the authorization-server path (authorization code, PAR, DPoP, client attestation, nonces, the
   FAPI 2.0 modules), each with the test it needs, written before the code.
3. **Interoperate in lab/.** The chosen authorization server, after vetting, in front of a throwaway copy of the
   credential endpoint; the same plan runs, and criterion (c) counts the result.

## 10. What evidence would prove the bet wrong?

Written 2026-12-09, before any vetting or build. The two numbers were proposed then; they and the date were set on
2026-12-15, before any run they judge.

- **(a) Vetting.** No open-source authorization server passes section 5's filter with an acceptable licence and a
  clean vet: stop, and bring the owner the cost of our own, (b).
- **(b) Cost.** If our own authorization server is the only path and is estimated at over 3 weeks of one developer's
  time, the owner decides before any code.
- **(c) Measure.** Of the 60 entries that stop at the authorization endpoint in the baseline (39 FAPI 2.0, 21
  OpenID4VCI): a FAPI 2.0 entry clears only when it ends FINISHED with 0 FAILURE; an OpenID4VCI entry clears only
  when the issuer's own log shows the suite at its token or credential endpoint during that entry. The lab run must
  clear at least 40 of the 60; fewer: record why and return to the owner. (An earlier rule, "the first failure falls
  outside the discovery conditions", was withdrawn before any run counted: the tree met it before anything was built.)
- **(d) Date.** The four issuer profiles green locally by 2027-02-28; missed: the issuer profiles leave the combined
  round.
- **(e) Crowd-out.** In any four weeks in which most development commits are issuer work and the
  [scoreboard](../EXTERNAL-NOUNS.md)'s external rows gain nothing: stop and ask the owner.
  *Withdrawn 2026-12-24: [README](README.md#tests-withdrawn-on-2026-12-24).*
- **(f) A record, not a kill.** If no outside wallet obtains a credential from the certified issuer by the release
  after the certification, the scoreboard carries the blank, as 005's criterion 4 did.
  *Withdrawn 2026-12-24: [README](README.md#tests-withdrawn-on-2026-12-24).*

## Decision (2026-12-16)

Adopted. The baseline stands as step 1; the threat model is step 2; vetting and the lab run follow, and nothing
enters the product before criterion (c) is measured. Each product change is its own pull request with its test, the
mutation that shows the test detects the change's absence, the gate, and a hostile review.
