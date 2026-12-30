# lab/strategy/: the bets, and what would prove each one wrong

**Reader:** anyone asking why Polaris built something nobody had asked for. **Job:** hold the
fifth merge reason, [STRATEGIC-BUILD](../../docs/OPERATING-CONTRACT.md), to something a reader
can check later.

Five of the merge reasons answer to evidence that already exists: an external suite, an
external user, an external finding, a broken promise, a named adversary's demonstrated
capability. STRATEGIC-BUILD does not, and what it admits can go out in a version or a package,
which is exactly why it is the one that needs a paper trail. A capability admitted here was admitted on a prediction, and a prediction nobody wrote
down is indistinguishable afterwards from a preference.

## The ten questions

Every record answers all ten. A record that cannot is not an argument for building yet.

1. What capability is being considered?
2. What problem would it solve?
3. Who would plausibly need it?
4. What existing systems already solve it?
5. Can Polaris interoperate instead of rebuild?
6. What unique advantage could Polaris obtain?
7. What happens if Polaris does NOT build it?
8. What other work would be delayed?
9. Can the idea be tested cheaply in LAB first?
10. **What evidence would prove the bet was wrong?**

Ten is the one that matters. It is written before the work starts, not after, because a
falsifier invented later is always satisfied by whatever was built.

## How a decision is written

A record starts from a contradiction inside the tree. "The finding that started it" is the
place where something the repository says, or a decision it already recorded, stops holding
against the rest of what it says. A decision does not pick a side of that contradiction. It
says three things:
- what the earlier position got right, which is kept;
- what was false, which is dropped;
- the new position that holds both.

[005](005-oid4vci-issuer.md) is the worked case. It keeps 001's finding that issuer software is
ordinary, and it drops 001's conclusion that issuing could only duplicate that software. The
new position is not "an issuer" but a wallet copy the Polaris record governs, and it inherits
the mdoc bridge's sentence that a classical signature makes a classical credential instead of
arguing with it. A decision that only reverses the one before it has not finished.

## The records

| Record | Capability | State |
|---|---|---|
| [001-token-status-list.md](001-token-status-list.md) | Read a foreign issuer's revocation status (IETF Token Status List) | CLOSED. Both falsifiers checked and neither fired; shipped as v1.0.0-rc.4 and v1.0.0-rc.5. |
| [002-relying-party-api-compartment.md](002-relying-party-api-compartment.md) | Run the internet-facing relying-party API as its own service with its own least-privileged database login | MEASURED, NOT BUILT alone: separable (160 of 163 tests pass as the narrowed login, every operator write refused). Signing custody comes first ([003](003-signing-custody-compartment.md)); what an operator plans for is in [PRODUCTION-READINESS.md](../../docs/PRODUCTION-READINESS.md#authorization-and-operators). |
| [003-signing-custody-compartment.md](003-signing-custody-compartment.md) | A signing service outside the web process that signs only the statement formats its caller may request | KILLED on criterion 1. Answered: formats do not divide by surface. |
| [004-operator-identity-for-four-eyes.md](004-operator-identity-for-four-eyes.md) | The database, not the application, decides which operator acted in separation-of-duties rules, starting with recovery | OPEN, record only. Next: complete a recovery as the application role naming two operators (the ledger's sentence as an executable counterexample). |
| [005-oid4vci-issuer.md](005-oid4vci-issuer.md) | Issue a Polaris credential into a wallet Polaris did not write (OpenID4VCI), still governed by Polaris's issuance rules | OPEN, a demonstration: criterion 4 fired at rc.67. Answers 001's rejection of OID4VCI issuance; killed if the wallet copy can outlive or bypass the Polaris record. Step 1 ([005/WALL.md](005/WALL.md)): HAIP certification means a FAPI 2.0 authorization server, so the wallet loop (pre-authorized code) runs first. Step 2 ([005/STEP2.md](005/STEP2.md)): both wallets received with no workaround; the loop issuer, walt.id, `polaris-oid4vp` closed. Step 3 ([005/STEP3.md](005/STEP3.md)): 7 of 7, the wallet copy obeys the Polaris record while the issuing process does. The product loop is built, and S5 ([005/STEP5.md](005/STEP5.md)): walt.id and Credo each received a governed copy from `polaris_web` (VALID, then INVALID after revocation; none for a credential revoked before redemption). S6 ([005/STEP6.md](005/STEP6.md)): both presented it to `polaris-oid4vp`, which read the product's status list (VALID, then INVALID after revocation; only `age_over_18` disclosed). |
| [006-verified-result-from-one-command.md](006-verified-result-from-one-command.md) | One command that runs the production stack on the stranger's own machine under a key minted there, issues one credential and hands over what `polaris-verify` needs to check it | OPEN. One command, `lab/strategy/006/try.sh` (steps 1 to 3, 2026-09-30): from a clean checkout it builds and runs the production stack, issues one credential under a key minted on the machine, and `polaris-verify` from PyPI verifies it, in 7 minutes with a no-cache build. The README names it and a workflow runs it nightly on a clean runner. Still the author's runs. |
| [007-access-gate.md](007-access-gate.md) | A gate the relying organisation runs: a wallet presentation in, a standard OIDC ID token out with a pairwise subject, and a holder's agent grant in, a per-request token out, for the identity-aware proxies that already accept an OIDC provider | KILLED, 2026-11-12: falsifiers written first, then the gate and its tests (`lab/strategy/007/`); killed if no outsider runs the Pomerium demonstration by 2026-11-12 |
| [008-population-scale.md](008-population-scale.md) | Pages that cost the same at any size: 64-bit keys, and an operator console with exact maintained counts, capped counts and bounded plans | OPEN, 2026-10-01: falsifiers written first; step 1 (the Overview) done, 10.4 s to 0.12 s at two million persons; falsifier 4 fired twice and both estimators were replaced by exact counts. Next: forms, lists, detail pages, 64-bit keys |
| [009-atlas-athena-rework.md](009-atlas-athena-rework.md) | Rebuild the Atlas as operations that cannot track a person (counts only, its limits on the page) and Athena as the constitution checked against the running database, with a self-test of the forbidden writes | OPEN, 2026-10-02: falsifiers written first. The Atlas shows counts only, names no person and withholds any count below five. B1: Athena's board reads each mechanism from the connected database's catalog. B2: a self-test attempts six forbidden writes, rolled back, and names what refused each. Next: the Atlas on rollups and its limits panel |
| [010-dev-tunnel.md](010-dev-tunnel.md) | A dev tunnel, so a wallet can reach a local verifier: the integrator's own tunnel, with the verifier advertising its origin | OPEN, 2026-10-02: falsifiers written first; built (`scripts/polaris-dev-tunnel.sh`). eudi-dev presented through it, run by the author. Its kill criterion was withdrawn on 2026-12-24 ([below](#tests-withdrawn-on-2026-12-24)) |
| [011-slsa-build-provenance.md](011-slsa-build-provenance.md) | Build provenance, made apart from the build steps, for every package a stranger installs, and the registries receiving those same bytes | OPEN, 2026-10-02: falsifiers written first. SECURITY.md corrected: PyPI's attestation is a publish attestation, not build provenance. Build follows the database's key-registration refusal |
| [012-issuance-tunnel.md](012-issuance-tunnel.md) | An issuance tunnel: only the wallet-facing OpenID4VCI routes of a local issuer, over the integrator's own tunnel, so a wallet can receive a copy | OPEN, 2026-10-02: falsifiers written first; built (`scripts/polaris-issuance-tunnel.sh`), and the filter admits only those routes. The external-use falsifier was withdrawn on 2026-12-24 ([below](#tests-withdrawn-on-2026-12-24)) |
| [013-public-chain-anchoring.md](013-public-chain-anchoring.md) | Anchor one checkpoint over the three transparency logs' signed tree heads in Bitcoin (OpenTimestamps), with a verifier that trusts no single calendar or explorer | OPEN, 2026-10-04: falsifiers written first. Step 1 ([`013/STEP1.md`](013/STEP1.md)): a checkpoint over a test instance's three heads is in Bitcoin block 969876, 81 minutes after it was stamped with no key, account or fee; the verifier read the block from two sources and refused a changed checkpoint, a changed proof and the wrong block. Step 2 ([`013/STEP2.md`](013/STEP2.md)): the product record (`ChainAnchor`, `verify_chain_anchor`, `anchor-record`, `/api/v1/transparency/anchors`); a log rewritten after its anchor is reported. Falsifier 3 (an outsider verifies) was withdrawn on 2026-12-24 ([below](#tests-withdrawn-on-2026-12-24)) |
| [014-precession.md](014-precession.md) | Precession: re-signing a credential as often as it must move (rollback, key rotation, a compromised key, continuous migration) as append-only generations forked from its genesis signature | OPEN, 2026-10-05: falsifiers written first. Started from a property test and the quantum-event drill: migration holds, but only once per algorithm. Step 1 ([`014/STEP1.md`](014/STEP1.md)), in the lab: 2,200 credentials moved back and forth between ML-DSA-65 and ML-DSA-87 in eight passes, each under a new key, at 952 re-signings per second on one runner; after every batch each credential had a signature in force |
| [015-three-signature-standards.md](015-three-signature-standards.md) | SLH-DSA as a product signer and FN-DSA opt-in beside ML-DSA, with `@noble/post-quantum` as the second witness: the rotation away from lattices that the posture claim describes, made runnable | OPEN, 2026-10-05: falsifiers written first. In the lab, liboqs and `@noble/post-quantum` agree on FN-DSA and SLH-DSA ([STEP1](015/STEP1.md)). An experimental FN-DSA signer, off until the operator names it, ran end to end through the migration runner ([STEP3](015/STEP3.md)); a native timing test detected no secret-key dependence on two platforms ([STEP4](015/STEP4.md)) |
| [016-batch-wallet-copies.md](016-batch-wallet-copies.md) | OpenID4VCI batch issuance of wallet copies, each presented once, so verifiers cannot link one holder by holder key, status index, signature or timestamp | OPEN, 2026-10-05: falsifiers written first. Step 1, in the lab ([016/STEP1.md](016/STEP1.md)): with a batch, verifiers share only the issuer, the day and the disclosed answer |
| [017-production-operability.md](017-production-operability.md) | An operator who is not the author installs Polaris from signed artifacts, configures, upgrades, restores and diagnoses it, measured by an operability gate whose every PASS cites evidence | OPEN, 2026-10-07: falsifiers written first. Step 0: the [operability gate](../../docs/PRODUCTION-READINESS.md#operability-gate). Shipped under the record since: a production configuration check at boot, a database connection pool and Redis authentication |
| [018-negative-vectors.md](018-negative-vectors.md) | Negative test vectors for SD-JWT VC presentations that any verifier can run: each one valid presentation with one defect, the verdict a correct verifier reaches, the clauses it rests on and a `class` saying how directly they require the refusal | OPEN, 2026-10-09: falsifiers written first. The SD-JWT VC and mdoc vectors are published in [lab/interop/negative-vectors](../interop/negative-vectors/README.md), and outside projects run them in CI ([INTEROP.md](../../docs/reference/INTEROP.md#outside-projects-that-run-polaris-or-its-negative-vectors)); the six-week falsifier did not fire |
| [025-mdoc-dc-api.md](025-mdoc-dc-api.md) | Verify ISO/IEC 18013-5 mdoc presentations in `polaris-oid4vp`, over redirects and through the browser's Digital Credentials API (OpenID4VP `dc_api.jwt`; ISO/IEC 18013-7 Annex C), with an over-18/21 page that stores nothing | OPEN, 2026-10-13: plan 025 moved here and extended to the DC API; falsifiers and must-fail tests written first (1 to 4 plan 025's). Lab M1 (2026-10-11, [lab/interop/mdoc](../interop/mdoc/README.md)): one witness. M1b (2026-10-14, [results](../interop/mdoc/witness-eudi/results.md)): a second, outside witness at every stage but the mDL DS profile and the DS countryName (one-witness). M2 (2026-11-16): `mso_mdoc` over `direct_post.jwt` in `polaris-oid4vp`, experimental and off by default. No public claim of mdoc, the DC API or US IDs before two witnesses and a named external exercise (M7) |
| [026-haip-issuer.md](026-haip-issuer.md) | Certify the issuer to the OpenID4VCI 1.0 + HAIP 1.0 issuer profiles: an authorization server (authorization code, PAR, DPoP, client attestation) in front of the credential endpoint, a vetted outside one tried first | OPEN, adopted 2026-12-16: falsifiers written first (2026-12-09), reopens 005's stage 2. Step 1, the lab baseline (2026-12-09): 60 of 63 plan entries stop at discovery for want of an authorization endpoint. Nothing built |
| [027-wallet.md](027-wallet.md) | A wallet engine to the OpenID4VCI and OpenID4VP HAIP wallet profiles, admitted for its core, receipt and presentation only (steps 1 to 3) | OPEN, adopted 2026-12-16, amended 2026-12-17: presentation before receipt, Multipaz after a vetting, lab only; and an Android app for the `dc_api.jwt` profiles, a lab provider tested on the emulator first, no store without a further amendment; amended 2026-12-30: what opens the holder's keys. Slice 1 is in [lab/wallet/engine](../wallet/engine/README.md), experimental: signing and verifying under ES256 and ML-DSA-65; importing a credential is not built |
| [028-oid4vp-pq-signatures.md](028-oid4vp-pq-signatures.md) | The core's post-quantum signature set (ML-DSA-65, ML-DSA-87, Falcon-padded-1024) in `polaris-oid4vp` and the wallet engine: off by default, behind an explicit allowlist and a named provider, two witnesses for every case; what the set rests on stands in [the readiness ledger](../../docs/PRODUCTION-READINESS.md) | OPEN, 2026-12-17: falsifiers written first; nothing built |
| [030-holder-photo.md](030-holder-photo.md) | A checker that meets a photo in another issuer's credential: it is asked for in a request of its own, so a person who declines keeps the answer already given, and it is drawn under a rule. Polaris issues no photo | OPEN, adopted 2026-12-23 for step 1, in the lab: falsifiers written first; the two requests and the drawing rule run for an SD-JWT VC and an mdoc against the package's own verifier ([030/STEP1.md](030/STEP1.md)). Next: a wallet app on a phone. A counter page and a photo issued by Polaris are not admitted |

## Tests withdrawn on 2026-12-24

The owner withdrew every test in these records that was still open and asks whether somebody outside uses a thing or
asks for it. Nothing here is decided by counting who uses it. Each was withdrawn before its date, so none of them has a
result:

- [009](009-atlas-athena-rework.md), [010](010-dev-tunnel.md): the kill criterion.
- [011](011-slsa-build-provenance.md), [012](012-issuance-tunnel.md): the last one, ninety days.
- [013](013-public-chain-anchoring.md): falsifier 3.
- [014](014-precession.md): number 6. [015](015-three-signature-standards.md): number 5.
- [017](017-production-operability.md): the first.
- [025](025-mdoc-dc-api.md): falsifiers 3 and 9, and the kill criterion of the age check's status lists.
- [026](026-haip-issuer.md): (e) and (f).
- [027](027-wallet.md): (a), and the part of (c) that counts outside parties.
- [028](028-oid4vp-pq-signatures.md): number 3.
- [030](030-holder-photo.md): (d).

What such a record is judged by now: the thing works, a test shows it and fails without it, and a person can run it from
an empty folder. The tests that ask how another program answers stay, and so does every test of safety or privacy.

## Candidates generated, not admitted

Generation is not authorization. These are here so the next strategy pass starts from what was
already measured rather than re-deriving it, and so a candidate that was rejected for a reason
is not re-proposed for the same reason.

**SCITT transparency receipts (RFC 9943).** Researched 2026-09-19, not started. SCITT was
published as RFC 9943 and is explicitly content-agnostic: a Signed Statement is a COSE_Sign1
with CWT claims, a Receipt is a COSE_Sign1 carrying an RFC 9162 Merkle inclusion proof, and a
Transparency Service is an append-only non-equivocating log. Polaris already has every piece
of that shape, built independently: signed tree heads, inclusion proofs, consistency proofs,
equivocation detection and witness cosigning. ML-DSA-65 is COSE algorithm -49, so the
signature suite is expressible without compromise, which is the usual thing that kills a
format bridge here. The open question is demand rather than feasibility: SCITT's adopters
today are supply-chain tooling, and whether anything in identity consumes a SCITT receipt is
exactly what a record would have to answer before this is worth building.

**A signed algorithm-policy artifact.** Algorithm deprecation lives in `CryptographicAlgorithm`
rows, not in anything a detached verifier is handed and can check. Searched 2026-09-19 for a
standard to adopt instead of inventing one, and there is none: RFC 7696 is agility *guidance*, RFC
3125 is a 2001 ASN.1 signature-policy format with no live ecosystem, and NIST publishes deprecation
*timelines* rather than a wire format. So this means inventing a format, which drops ecosystem
momentum and raises maintenance and lock-in. It is not the credential-format mistake the mandate
warns about, since such a policy is private between an issuer and its own verifiers and asks nobody
to migrate, but the payoff estimate has to carry the invention cost honestly. Note that
`packages/polaris-oid4vp/polaris_oid4vp/status.py` now holds the freshness, staleness and rollback
machinery such an artifact needs, so the cost is lower than it was before record 001.

## What a record does not do

It does not authorize an empire. The build is the smallest version that tests the thesis, it
is attacked before it is believed, and the kill criterion applies to it from the first line. A
record whose project has outgrown its own scope is a record that has stopped being read.

A bet that fails is still worth its record: it removes a direction, and the measurement that
removed it is the useful part. Record what was learned in the file rather than deleting it.
