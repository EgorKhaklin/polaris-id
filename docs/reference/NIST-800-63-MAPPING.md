# NIST SP 800-63 mapping: IAL, AAL, FAL

**Status, before anything else.** Polaris is pre-pilot software running on notional
data. **This is not a conformance claim.** A control marked MET here means the mechanism
exists in this tree and something in CI proves it still does; it does not mean an assessor
has agreed, and it does not mean a deployment inherits it.

## NIST's implementation resources

- The [SP 800-63-4 implementation hub](https://pages.nist.gov/800-63-4-Implementation-Resources/) collects NIST's guidance and tools for digital identity.
- [Account Recovery](https://pages.nist.gov/800-63-4-Implementation-Resources/account-recovery/index.html) covers saved recovery codes, issued recovery codes, recovery contacts, and repeated identity proofing.
- The [FAQs](https://pages.nist.gov/800-63-4-Implementation-Resources/faqs/) cover sources for identity proofing and changes to reauthentication requirements.
- The [Subscriber Controlled Wallets](https://pages.nist.gov/800-63-4-Implementation-Resources/scw/index.html) guide covers wallet-held credentials such as ISO/IEC 18013-5 mobile driver's licenses (mDLs) and SD-JWT credentials.
- The [Digital Identity Risk Management (DIRM) tool](https://pages.nist.gov/800-63-4-Implementation-Resources/dirm/index.html) produces a Digital Identity Acceptance Statement.
  A [sample assessment](dirm-sample/README.md) for a fictional permit office that accepts wallet credentials through `polaris-oid4vp` is in that tool's file format.
- The [SP 800-63-4 conformance criteria v0.1](https://pages.nist.gov/800-63-4-Implementation-Resources/conformance/criteria.html) are also available in OSCAL.

---

**Reader:** an assessor asking what an assurance claim rests on, or an engineer asked to close
a gap. **Job:** map what Polaris actually does onto the three assurance dimensions, cite the
artifact behind every row, and name every gap rather than rounding it away.

**Every citation is machine-checked.**
[`scripts/polaris-assurance-mapping-drill.py`](../../scripts/polaris-assurance-mapping-drill.py)
parses this file, resolves every `check:`, `test:`, `drill:` and `schema:` citation against the
tree, and fails if one does not exist or does not pass. A row cannot claim evidence that is not
there. That is the difference between this file and a compliance spreadsheet: **when the
evidence disappears, CI goes red rather than the document going quietly stale.**

---

## Reading a row

| Verdict | Meaning |
|---|---|
| `MET` | The mechanism exists and the cited artifact proves it in CI. |
| `PARTIAL` | Some of the requirement is mechanised; what is missing is named in the row. |
| `GAP` | Not built. The reason is stated and it is counted in the totals below. |
| `WAIVED` | Deliberately out of scope, with the reason. Not a silent omission. |
| `EXTERNAL` | Depends on something an authority or a certifier provides, not on this tree. |

Citations resolve as: `check:NAME` a `polaris_checks` check that must pass; `test:PATH::CLASS` a
test class that must exist; `drill:PATH` a script CI runs; `schema:NAME` a constraint, trigger
or index that must be in `polaris_sql/`.

---

## IAL, identity assurance

What was established about the person at enrollment. The mechanism is
[identity-proofing.md](../design/identity-proofing.md).

**NIST implementation resources.** [SP 800-63A-4 FAQ 5](https://pages.nist.gov/800-63-4-Implementation-Resources/faqs/)
distinguishes authoritative sources from credible sources in identity proofing.
The [Subscriber Controlled Wallets](https://pages.nist.gov/800-63-4-Implementation-Resources/scw/index.html)
guide describes how a wallet-held credential can serve as identity evidence.

| Requirement | Verdict | Evidence |
|---|---|---|
| Evidence is classified by strength | MET | `check:enrollment_proofing` |
| Evidence is validated (is the document genuine) and verified (is it this person's), and a piece failing either contributes nothing | MET | `drill:scripts/polaris-enrollment-proofing-drill.py` |
| The strength a piece contributes is capped by how it was validated and how it was verified (a visual inspection reaches FAIR, a posted code FAIR) | MET | `check:enrollment_proofing` |
| The assurance level is derived from the evidence, never entered | MET | `check:enrollment_proofing` |
| A claimed level above what the evidence supports is refused | MET | `drill:scripts/polaris-enrollment-proofing-drill.py` |
| IAL2 evidence combinations | MET | `drill:scripts/polaris-enrollment-proofing-drill.py` |
| IAL3 requires in-person or supervised-remote and a live biometric | PARTIAL | The level needs an in-person or supervised-remote session and a live biometric (`schema:ial3_needs_session_and_biometric`). SP 800-63A-4 accepts a remote agent only through a kiosk or device the authority controls, and the record does not say whose device was used. |
| A biometric that failed liveness does not raise the level | MET | `check:enrollment_proofing` |
| The proofing record is append-only | MET | `schema:trg_enrollment_proofing_append_only` |
| Minimisation: the record cannot reconstruct the applicant's documents | MET | `check:enrollment_proofing` |
| Address confirmation to a validated address | GAP | Not built. Polaris records no address at all, deliberately, so the notice-to-address step 800-63A describes has nowhere to send to. An authority that requires it performs it outside this tree and records the resulting evidence strength. |
| Trusted referee and enrollment-code flows for applicants who cannot present evidence themselves | PARTIAL | The records and their limits are built for both: a referee's vouching (`check:trusted_referee`, `drill:scripts/polaris-referee-drill.py`) and the enrollment code's lifecycle (`check:enrollment_code`, `drill:scripts/polaris-enrollment-proofing-drill.py`). The process around them is not built, and supervising the referee is the authority's. |
| The kiosk itself: a locked-down browser, supervision, physical siting | GAP | Roadmap P4.4, still open. The record and the derivation shipped; the station did not. |
| Fraud, duplicate-enrollment and identity-resolution checks | PARTIAL | C3's one-active-credential-per-person partial unique index (`check:one_active_token_index`) prevents a duplicate active credential; it does not detect one person enrolling as two identities, which is a different problem needing data this tree does not hold. |

## AAL, authenticator assurance

What the holder or operator presents to authenticate, and how hard it is to steal or replay.

**NIST implementation resources.** [SP 800-63B-4 FAQ 11](https://pages.nist.gov/800-63-4-Implementation-Resources/faqs/)
explains the changes to reauthentication requirements.
[Account Recovery](https://pages.nist.gov/800-63-4-Implementation-Resources/account-recovery/index.html)
describes the four recovery methods in SP 800-63B-4 section 4.2.1.

### The holder's credential

| Requirement | Verdict | Evidence |
|---|---|---|
| Multi-factor: something you have plus something you know | MET | `check:card_emulator` |
| The authenticator is a hardware cryptographic device whose key is generated on it and never exported | MET | `check:card_personalization` |
| Verifier-bound: a response is usable only by the verifier it was made for | MET | `check:verifier_device` |
| Replay-resistant against a different verifier | MET | `drill:scripts/polaris-card-emulator-drill.py` |
| Replay-resistant against the SAME verifier | MET | `check:verifier_device` |
| Throttled: a limited number of failed attempts, surviving a power cycle | MET | `drill:scripts/polaris-card-emulator-drill.py` |
| The authenticator is never an oracle: it signs nothing before authentication and refuses a challenge too short to be one | MET | `check:card_emulator` |
| FIPS 140 validation of the authenticator, which AAL3 requires | EXTERNAL | Roadmap P6.1 and P4.6. A validated module and certified silicon are bought, not written. Until then, **no AAL3 claim is made for the holder's credential**, whatever its design. |
| Biometric as a second factor at authentication time | GAP | The card's PIN is the knowledge factor. On-card biometric comparison needs silicon with a sensor and a template on it, which is P4.6 and is the one place a template would have to exist. |
| Reauthentication at a bounded session interval | MET | `check:session_origin_hardening` |

**Highest holder AAL claimed: AAL2**, and only for a deployment whose card meets the validation
requirement above. The design anticipates AAL3; the claim waits on certification.

### The operator's console

| Requirement | Verdict | Evidence |
|---|---|---|
| Multi-factor with a phishing-resistant second factor (WebAuthn) | PARTIAL | Built and enforced (`test:polaris_web/test_app.py::WebAuthnCeremonyTests`), but not from the first sign-in: an account that has enrolled a key must use it, and an admin or operator with no key is refused once the account's deadline has passed (`AppUser.webauthn_required_after`). Until then a password alone signs in. Both provisioning commands give a new admin a deadline 30 days out (`check:admin_mfa_deadline`); an operator has one when it is set. Auditors are asked for the factor only when they have enrolled a key. The schema owner can move or clear a deadline (webauthn_auth.py, docs/PRODUCTION-READINESS.md). |
| Hardware-only authenticators enforceable by policy | MET | `test:polaris_web/test_app.py::WebAuthnCredentialLookupTests` |
| Failed-attempt throttling that cannot be raced | MET | `check:c4_atomic_failed_login` |
| Rate limiting on the authentication endpoint | MET | `test:polaris_web/test_app.py::F03_RateLimitingTests` |
| Passwords stored one-way | MET | `test:polaris_web/test_app.py::PasswordHashingTests` |
| Session binding, idle and absolute timeouts, a server-side registry | MET | `check:session_origin_hardening` |
| Per-role network policy | MET | `test:polaris_web/test_app.py::NetworkPolicyTests` |

**Highest operator AAL claimed: none by default.** A deployment in which every admin and operator account has enrolled a key, or has a deadline that has passed, has the mechanism AAL2 asks for; the tree sets a deadline for a new admin only.

## FAL, federation assurance

What is passed between an identity provider and a relying party, and what a relying party can
check for itself.

**NIST implementation resources.** The [Subscriber Controlled Wallets](https://pages.nist.gov/800-63-4-Implementation-Resources/scw/index.html)
guide describes how a subscriber presents a wallet-held credential over a federation protocol.

| Requirement | Verdict | Evidence |
|---|---|---|
| The assertion is signed by the issuing authority | MET | `check:auth_broker` |
| The assertion is bound to a single relying party and audience | MET | `test:polaris_web/test_app.py::AuthBrokerTests` |
| The assertion has a bounded lifetime and a verifier-set ceiling on it | MET | `check:offline_verification` |
| An assertion cannot be replayed: single-use codes are consumed | MET | `check:auth_broker` |
| A relying party verifies the assertion offline, with no call back to the issuer | MET | `drill:scripts/polaris-offline-status-drill.py` |
| Pairwise subject identifiers, so two relying parties cannot correlate a holder | MET | `check:pairwise_presentation` |
| The trust list is signed and its key lifecycle is explicit | MET | `check:trust_lifecycle` |
| Federation is explicitly non-transitive | MET | `check:federation_topology` |
| Assertion encrypted to the relying party, which FAL2 requires | GAP | Assertions are signed and not encrypted. They are fetched over TLS to a registered client and carry no personal data by construction, so the confidentiality FAL2 asks of the assertion is provided by the channel rather than by the assertion. That is a different property and the row says so rather than claiming FAL2. |
| Holder-of-key assertions, which FAL3 requires | PARTIAL | The ZK presentation path (`check:scoped_nullifier`) is holder-of-key in substance: the holder proves possession of a secret, and the verifier learns a scoped nullifier rather than a bearer token. It is not an 800-63C assertion format, so the mechanism is present and the conformance is not claimed. |

**Highest FAL claimed: FAL1**, with the FAL2 confidentiality property provided by the channel
rather than the assertion, and a holder-of-key mechanism that is not in 800-63C's assertion
format.

---

## Reading MET

**NIST implementation resources.** The [DIRM tool](https://pages.nist.gov/800-63-4-Implementation-Resources/dirm/index.html)
guides the risk assessment for a deployment.

Every "MET" is a statement about this tree, checked in CI. A deployment gets a property by
deploying and operating its mechanism (it does not inherit them), and the controls that depend
on an authority's process (proofing sessions, referee flows, key ceremonies) are the
authority's. **Five** rows above are GAP or EXTERNAL; the drill counts them and prints the
number, so it cannot drift without the count changing.

## Proven by

`scripts/polaris-assurance-mapping-drill.py` on every push: every citation in this file is
resolved against the tree, every cited check is run, every GAP and WAIVED row is required to
carry a reason, and the totals are recomputed rather than read from here.
`check_assurance_mapping` pins the file's shape and the honesty of its front matter.
