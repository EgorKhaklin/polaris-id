# 028: the core's post-quantum signature set in the OpenID4VP verifier and the wallet

**Opened 2026-12-17.** STRATEGIC-BUILD under the [operating contract](../../docs/OPERATING-CONTRACT.md), admitted by
this record. **State: OPEN.** Nothing under this record is built.

## The decision

The owner's direction (2026-12-17): the credential layer verifies and signs the same post-quantum signature set as
the core: polaris-oid4vp from its next release, and the wallet engine of [027](027-wallet.md) from its first.
polaris-oid4vp verifies the set, and the wallet engine signs with it. What the set rests on and what it does not
prove stand in [the readiness ledger](../../docs/PRODUCTION-READINESS.md). The set is what `polaris-verify` already accepts
(`packages/polaris-verify/polaris_verify_cli/verifier.py` l.53-54, its comment l.50-64):
- ML-DSA-65 and ML-DSA-87 (FIPS 204);
- Falcon-padded-1024, liboqs's round-3 Falcon-1024 with fixed-length signatures, named that way while FIPS 206 is in
  development ([015](015-three-signature-standards.md)).

The core's floor carries over unchanged. ML-DSA-44 and Falcon-512 are refused like any unknown algorithm.

**Where the allowlist applies.** polaris-oid4vp checks signatures at these places, and each takes the allowlist:
- the issuer's JWS over an SD-JWT VC (sdjwt.py l.627);
- the COSE_Sign1 of an mdoc's issuerAuth and of its DeviceAuth (cose.py l.154);
- the KB-JWT;
- the signature of a status list token (status.py l.252-254 and l.574-576, through sdjwt.py l.609-630).

Issuer and holder keys arrive by JWKS (kty `AKP`, RFC 9964) or as the subject public key of an x5c leaf;
`cryptography` 50 reads an ML-DSA subject public key from a certificate. Three things stay outside this record, by
name: signatures on the certificates of an x5c chain (sdjwt.py l.792 and l.816; verifier.py l.1068; status.py l.607) stay as 1.5.0
accepts them, so an ML-DSA-signed certificate needs a later record; the verifier's own request object stays ES256
(verifier.py l.2552); and response encryption (ECDH-ES on P-256) does not change.

- **Off by default.** A verifier that does not opt in accepts exactly what polaris-oid4vp 1.5.0 accepts: ES256 for
  SD-JWT (sdjwt.py l.73) and COSE -7, -9 and -35 (cose.py l.44-47). The HAIP 1.0 profile's behavior does not move,
  and its hosted run uses the default.
- **An explicit allowlist and a named provider.** The caller lists the algorithms it accepts and names the
  cryptography that checks them, as `polaris-verify` refuses to run until `--pqc-provider` is named. There is no
  environment-variable path.
  - ML-DSA through OpenSSL needs nothing new: `cryptography` (>=50.0.0) is already a dependency (pyproject l.26).
  - liboqs, which is ML-DSA's second witness and Falcon's provider, is an optional extra.
  - An allowlist that names an algorithm whose provider is not installed raises when the verifier is constructed.
    It never becomes a refused verdict or a silent fallback.
- **The key and the allowlist fix the algorithm.** A verdict never takes the algorithm from the header alone; the
  relabel twins pin this.
- **Identifiers.**
  - ML-DSA uses RFC 9964's registered values: JOSE `ML-DSA-65` and `ML-DSA-87`; COSE -49 and -50
    (docs/design/mdoc-bridge.md l.88-89).
  - The Falcon values are only requested in an Internet-Draft (draft-ietf-cose-falcon), so Falcon-padded-1024 takes
    a COSE value from the private-use range, -71003, outside the private-use values OpenID4VP 1.0 Table 2 assigns
    to DeviceMac (-65537 to -65545), and the JOSE name `https://polaris-id.org/alg/Falcon-padded-1024`, which the
    draft does not propose. A lab check fails if -71003 appears in OpenID4VP 1.0's Table 2 or among the tree's
    COSE algorithm identifiers. Its cases are classed `draft-identifier` and re-cut when IANA assigns values.
  - The wallet engine signs with Falcon only as an experimental signer, as the core does (polaris_web/custody.py),
    while FIPS 206 is in development.
- **Two witnesses for every case.** ML-DSA: liboqs, and OpenSSL through `cryptography`. Falcon: liboqs, and
  @noble/post-quantum bound through the vectors. A running verifier uses the one provider its caller names.
- **The tests**, in the method of [lab/interop/negative-vectors](../interop/negative-vectors/):
  - one change from a valid control, with the clause or policy it rests on;
  - twins both ways: a repaired twin that must be accepted, and a negative twin beside every accepted control;
  - a named mutant that turns each refusal red;
  - a second witness;
  - vectors.json's shape.

  Each algorithm gets a control that the allowlist accepts and `haip-strict` refuses. Its negative twins:
  - a relabel both ways;
  - prehash where pure is declared;
  - a non-empty context;
  - a key of another parameter set;
  - a parameter set below the floor;
  - mixed keys.

## Who needs it

- **The owner's bet.** The outside need named today is none. Kill criterion 3 tests whether one appears.
- **An outside producer to test against.** Multipaz 0.103.0 makes holder signatures under ML-DSA-65 (COSE -49), as
  measured in lab/interop/multipaz/probe/README.md l.1-5 and l.35-42.

## Context

CNSA 2.0 is NSA policy for National Security Systems and is reference context only (docs/reference/PQC-POSTURE.md
l.30-32). HAIP 1.0 defines no post-quantum algorithm. Which wallets, verifiers and libraries already sign or verify
these algorithms in SD-JWT VC or mdoc, each row read at the tag it names (2026-12-18):
- **Multipaz.** ML-DSA-44, -65 and -87 since 0.102.0, with COSE -48 to -50 and JOSE names equal to the algorithm
  names (`Algorithm.kt` l.311-321 at 0.102.0). 0.103.0 enables non-EC signing keys in ISO mdoc authentication
  (CHANGELOG.md l.14 at 0.103.0), and our probe measured its ML-DSA-65 holder signatures
  (lab/interop/multipaz/probe/).
- **Procivis One Core.** Its README lists ML-DSA-65 among its cryptographic suites (README.md l.492 at v1.92.0). It
  does not say which formats or which direction.
- **Bouncy Castle.** The Java library's release notes name ML-DSA, SLH-DSA and Falcon parameter sets
  (docs/releasenotes.md l.279 at r1rv87). No COSE or JOSE mapping was found.
- **wolfCOSE.** wolfSSL states ML-DSA for COSE per RFC 9964 (README.md l.14 and l.24 at v2.0.0; a vendor statement).
- **Classical algorithms only.** OID4VCgo (`signing_algorithms.go` at v0.98.0).

So producers exist, and a verifier that judges their signatures in SD-JWT VC and mdoc, under an explicit policy and
with published cases, was not found among the rows above. That gap is what this record fills.

## What would prove the bet wrong

1. In the default configuration, any outcome moves on the local conformance runs of the sd_jwt_vc and iso_mdl
   verifier profiles, on a case of vectors.json (41) or mdoc-vectors.json (34), or in the OpenID4VP mutation
   drill. The change is reverted before merge.
2. The two witnesses disagree on any case. That algorithm leaves the allowlist until the cause is named.
3. By the kill line, 2027-03-12, no outside party has run the post-quantum cases or asked in writing for
   post-quantum verification. The set then freezes where it stands, and no algorithm is added until one does.
   *Withdrawn 2026-12-24: [README](README.md#tests-withdrawn-on-2026-12-24).*
