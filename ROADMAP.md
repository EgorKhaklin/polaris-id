# Roadmap

What Polaris has built. What it works with: [the record](lab/EXTERNAL-NOUNS.md).

## Where it stands

**Have, working, CI-proven:**

- A 62-table constraint-enforced schema (69 in a migrated deployment) with append-only audit and 404 invariant checks (v1.1.1), each with a detection test.
- A 129-route application with WebAuthn operator MFA, per-agency quotas and the Atlas, a map of activity counts that withholds any count below five; an operator CLI.
- ML-DSA-65 signing checked by two implementations, behind a custody interface (file, PKCS#11, KMS).
- A Plonky2 ZK membership proof with an independent Python second witness.
- The protocol layer: a signed registry, trust lists, the exchange gateway with receipts, a timestamp authority, document signing, an auth broker and offline wallet presentations; frozen at version 1 with a cross-version suite in CI.
- The holder layer: holder-side keys, per-scope nullifiers, pairwise presentation handles and signed, expiring agent grants.
- A physical-layer profile: card profile with vectors, a software token emulator, card-generated keys, a reference verifier device.
- Operations: a hardened five-service stack behind a post-quantum TLS edge; compose, blue-green, Linux and Helm deployments; backup, off-site restore, replication, HA failover and a DR drill measuring RPO and RTO; a retention engine; a sealed secrets store; SBOMs with provenance; CVE gates.
- Verifiers: a detached verifier, Python and TypeScript SDKs and a 344-case conformance suite; `polaris-oid4vp` 1.0.0rc7 is OpenID Certified by Egor Khaklin to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile, a self-certification, not an endorsement or an independent verification.

## Phases

| Phase | Objective | Status |
|---|---|---|
| E | The engine: offline verification, detached verifier, adversarial testing | Done |
| P0 | Foundation closure: reproducible claims, signed supply chain | Built: reproducible claims, a signed supply chain |
| P1 | One authority: issue, check, revoke, recover | Built |
| P2 | Scale architecture (1 to 10M persons, HA) | Built |
| P3 | Federation and relying parties | Built |
| P4 | Hardware token and enrollment kit | Modeled in software |
| P6 | Certification and assurance | `polaris-oid4vp` 1.0.0rc7 is OpenID Certified by Egor Khaklin to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile |
| P8 | The exchange fabric | Done, frozen at protocol version 1 |
| P9 | The holder: key, proof and grant | Done |

## Permanent non-goals

No payment rails or monetary claims (C10). No central biometric database. No population-scale
attribute filtering or analytics. No social scoring. No commercial or advertising use of
verification data. No real personal data before a consent framework exists.
