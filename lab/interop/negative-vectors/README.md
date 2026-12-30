# Negative test vectors for SD-JWT VC presentations

**Reader:** anyone building or testing a verifier of SD-JWT VC presentations under OpenID4VP 1.0 and
HAIP 1.0, with or without Polaris. **What it is:** [`vectors.json`](vectors.json), 41 presentations a
verifier must judge, each with the verdict a correct verifier reaches. Each of the 38 refusals carries the
clauses it rests on and a `class` saying how directly they require the refusal.
[Lab record 018](../../strategy/018-negative-vectors.md) explains why it exists and what would end it.

The public suites test acceptance well and refusal thinly, and a protocol-level suite cannot always see a
refusal: OpenID4VP 1.0 lets a verifier answer a bad presentation with a 2xx and decide later. A vector run
against the verification function sees the verdict directly.

Requests with their expected answers, to compare two programs on, are in the
[same-answer vectors](../same-answer-vectors/README.md).

## The vectors

Two **controls** come first: valid presentations, one with the issuer key in an `x5c` chain, one given as
a JWK. A verifier that refuses them refuses everything, and its refusals below mean nothing. A third,
`accept-status-list`, opens the status-list family. Each of the other 38 is a control with exactly one thing
changed, re-signed wherever the change needs it, so the only reason to refuse it is the clause it cites:

| Group | Vectors |
|---|---|
| JOSE | `crit` in the issuer JWT and in the key binding JWT; an ES256 signature DER-encoded |
| Key binding JWT | `aud` or `nonce` missing, `aud` as an array, `aud` without the Client Identifier prefix, `typ` JWT, `alg` none, HS256 keyed with the holder's public JWK, `iat` NaN, `exp` a string |
| Disclosures | a digest committed twice (once a digest a Disclosure matches, once a decoy no Disclosure matches), a claim already in the clear, `exp` or `iss` disclosed, four elements, a claim named `_sd`, a Disclosure no digest commits to, the status claim's `idx` committed by digest inside `status` (its Disclosure presented, or withheld), an element digest inside `aka_vcts` |
| `x5c` chain | a self-signed leaf, the anchor sent in the chain, an unknown root, an expired leaf, an intermediate that is not a CA |
| The signer is not the named issuer | another issuer's valid leaf under the trusted root signs a credential whose `iss` is the trusted issuer: the leaf names that issuer's URL; names only a DNS host that is not `iss`'s; names that URL and also a host both share. Refused by a verifier that requires the leaf to name `iss` |
| Status goes dark | the Token Status List the credential names gives no answer; answers with an HTML page; has a `lst` whose ZLIB stream never ends; is signed by another issuer's key under the same root; sits at a uri no key is stated for; has expired; does not reach the credential's index |

**37 of the 38 negatives carry their repaired twin** (`repaired`): the same vector with that one defect put back,
which a correct verifier accepts. A twin that is refused means the vector's refusal measured nothing. A twin keeps every
other knob of its vector (trust mode, extra Disclosures, signer, status claim), so it can equal a control byte for
byte; where the defect is in what the status list's uri answers, the twin also carries the `status_list` it answers
with instead. One vector, `status-list-no-authority`, carries `no_twin` and its reason in place of a twin: an
accepted twin must change both the uri its credential names, to the one the settings state a key for, and the key
that signs the list there, so it would be `accept-status-list` itself.

**The signer is not the named issuer** is the class of swiyu change dossier CD-008 (2026-07-31), in which a
verifier accepted a credential signed by an attacker's key while its `iss` named a trusted issuer. Its shape
differs: there the key was a DID named by `kid` and checked against `iss`; here it is an `x5c` leaf. SD-JWT VC
draft-19 s2.5 makes the leaf's subject the issuer ("the Issuer of the Verifiable Digital Credential is the subject
of the end-entity certificate") and refuses a credential whose key cannot be validated as the Issuer's, and s7.3
requires that "the integrity of the relationship between the iss value of the SD-JWT, if present, and the public
keys of the Issuer" be kept. No sentence requires a verifier to compare `iss` with the leaf's names, and
oauth-wg/oauth-sd-jwt-vc PR #436, merged 2026-10-14, adds to s2.5: "If the `iss` claim is also present, there is
no requirement that its value directly correspond to a subject name in the end-entity certificate." So the three
are graded `policy`: refusing them is a relying party's choice where one root certifies several issuers, and the
verdict is that of a verifier that requires the leaf to name `iss`. The family
holds `x5c` cases only and targets verification whose issuer key comes from `x5c`. polaris-oid4vp refuses all
three there; no vector is graded under its `--issuer-jwks` mode, which is documented not to bind `iss` to a key
(its README: "list one issuer's keys per verifier"), and each vector's `notes` says so.

**Status goes dark** vectors carry `status_list`: the `uri` the credential names and the `response` a GET of it
returns (`null`: no answer). Each is judged under the `policy` it names, `status-required` (in the file's
`policies`): the credential is accepted only when its list is a Status List Token signed by the key
`settings.status_list_keys` states for its `iss` and that uri, not expired, covering the index, and VALID there.
draft-ietf-oauth-status-list-21 says a failed check means the credential SHOULD be rejected (s8.3: "If any of
these checks fails, no statement about the status of the Referenced Token can be made and the Referenced Token
SHOULD be rejected."); its one MUST about the credential is an index past the list's end (s8.3 step 6). So those
vectors are graded `policy`, never `spec`, and that one is `spec`. polaris-oid4vp keeps each credential authentic and reports the
revocation state (`unreachable`, `list_refused` with its code, `no_authority`, or `checked` for the control); its
`Verifier` refuses on its own only a checked status that is not VALID (`revoked`), and leaves the other states
to the relying party's policy. Each vector's `notes` names its state.

`class` says how strong the requirement is: `spec` when a sentence requires the refusal, `spec-implied`
when the sentence binds the issuer or the wallet, or a definition implies it, `policy` when no sentence requires
it and the verdict is a relying party's choice. A `policy` vector is one of two kinds: the text says the verifier
SHOULD refuse, and the verdict is the one the vector's `policy` reaches (the status-list vectors, under
`status-required`); or the text leaves the check to the verifier, and the verdict is that of a verifier that
applies it (the signer family: a verifier that requires the leaf to name `iss`). `layer` says whose job the
refusal is: `jose`, `sd-jwt` (RFC 9901), `sd-jwt-vc` (the profile), `openid4vp`, `haip-x509` (the
issuer's certificate chain), `x5c-issuer` (the binding of `iss` to that chain's leaf) or `status-list` (the
Token Status List). A library that implements only some layers is judged on those alone.

## Run them

```bash
python3 run_vectors.py vectors.json --adapter polaris-oid4vp
```

The `polaris-oid4vp` adapter uses the installed package when there is one (for a release:
`pip install polaris-oid4vp==1.0.0`), else this tree's, and prints the version and path it used. 1.0.0,
installed from PyPI into an empty venv, reached all 36 verdicts of vectors.json 0.3.0 (2026-10-15).
For it the refusal code counts too: each negative must be refused with the code `POLARIS_OID4VP_CODES` names
(for a status-list vector, the revocation state, with `list_refused`'s code after a slash). It serves each
status list from the vector, in memory: no vector opens a socket.
It runs every twin as a row `<id>+repaired`, expected accept, and the run fails when one is refused; a consumer's own
harness does the same: it judges `repaired.presentation` under the vector's trust mode and `policy`, serving
`repaired.status_list` at its `uri` where the twin has one and the vector's own list where it has not, and expects
accept.
The run fails when a control is refused or a negative accepted, and also when the file holds no vectors, no
control, or no negative the adapter judged, or when it judges a negative in a layer whose own control
(`accept-status-list` for `status-list`) it left to its caller, or under a trust mode whose own control
(`accept-x5c`, `accept-jwks`) it did not judge; a run that passes ends `done`.

An adapter is one function, `(vector, settings) -> ("accept" | "reject", reason)`. `settings` holds the
instant, nonce, audience, credential type, trust anchors (PEM) and issuer JWKs every vector assumes.
Adding a verifier means adding its function to `run_vectors.py`; it answers `n/a` for a layer it leaves to
its caller (a control included). Adapters so far: `polaris-oid4vp`; `sd-jwt-python` (the Python reference implementation of RFC 9901, run
from its own venv: `pip install sd-jwt`); and `sd-jwt-js` (the OpenWallet Foundation's `@sd-jwt/sd-jwt-vc`,
through [`adapters/sd_jwt_js.cjs`](adapters/sd_jwt_js.cjs); `SD_JWT_JS_MODULES` names the folder whose
`node_modules` holds it and `@sd-jwt/crypto-nodejs`).

## How they are made

[`make_vectors.py`](make_vectors.py) derives every key from a public seed and signs with deterministic
ECDSA (RFC 6979), so `python3 make_vectors.py > vectors.json` regenerates the file byte for byte.
**The keys and certificates are test material: never trust them.**
[`test_vectors.py`](test_vectors.py), run in CI:
- the file has not drifted from its generator;
- `polaris-oid4vp` reaches all 41 verdicts with the expected refusal codes, under the default binding, under
  another verifier's, and under the EU test harness's;
- each leaf in the signer family signs an authentic credential when `iss` is the name it gives, so the name is
  the only defect; and a leaf that names nobody is accepted with `iss` unbound;
- each status vector leaves the credential authentic with the state its `notes` names, carries the control's
  credential byte for byte where it names the control's index and uri, and is accepted by a verifier that
  checks no status;
- a run with no vectors, no control or no judged negative fails;
- the views equal the generator's output, and a view with no vectors or a missing pair file fails;
- each certificate defect is the only one, because the same chain repaired is accepted;
- every certificate in every `x5c`, and the root, carries a SubjectKeyIdentifier and an AuthorityKeyIdentifier
  (RFC 5280 4.2.1.1, 4.2.1.2), each AuthorityKeyIdentifier the SubjectKeyIdentifier of the certificate above it.
- every negative carries `repaired` or `no_twin`, never both, a control neither, and the vectors with `no_twin` are
  the pinned one; `polaris-oid4vp` accepts every twin, under the default binding, another verifier's, a Digital
  Credentials API origin and the EU test harness's, and still refuses every negative with its pinned code; no twin
  equals its negative; a file bound with `--audience`, `--nonce` and `--now` has twins accepted under its own settings;
  each negative differs from its twin, or the one without a twin from its nearest control, by its pinned paths only;
  `run_vectors.py` fails when a twin is refused; and `vectors.json` equals its generator's output, run to run.
- `mdoc-vectors.json` equals its generator's output, run to run; `verify_mdoc.py` reaches every verdict with the
  refusal check each vector names; every repaired twin is accepted; the generator reproduces the OpenID4VP 1.0 B.2.6.1
  and B.2.6.2 examples; every issuer-signed item's random is 32 bytes; a digestID the MSO lacks is refused as having
  no digest in it; every ISO clause number has a `source`; a verifier without the device-signature, key-type,
  device-data, crit, alg-curve pairing or requested-claims check accepts the vectors that check refuses; a claims
  path is two strings and a value matches in type and value; and either `claim_sets` option of
  `md-sd-claim-sets-unmet` is accepted alone, both together refused.

## Bind them to your verifier

Every Key Binding JWT names one verifier (`aud`, `nonce`) and one instant, so the published file is refused by any
verifier but the one in its `settings`, controls included. Regenerate it for yours, from this folder alone; written
to stdout, the file needs only the `cryptography` package (`pip install cryptography`):

```bash
python3 make_vectors.py --audience 'x509_san_dns:verifier.test' --nonce 'your-test-nonce' --now 1830297600 > DIR/vectors.json
```

`--out DIR` writes the same `vectors.json` and, beside it, the `views/` derived from it. The views record
polaris-oid4vp's verdict on each vector, so that form also needs polaris-oid4vp (`pip install polaris-oid4vp`, or
this repository's `packages/polaris-oid4vp`, which the generator finds by itself).

Two flags are optional: `--issuer-key FILE` and `--holder-key FILE` replace the seeded issuer and holder keys.

Your two settings:
- **the verifier:** `--audience` is your client_id, with its OpenID4VP 1.0 Client Identifier Prefix
  (`x509_san_dns:`, `x509_hash:`, `redirect_uri:`, ..., or `origin:` over the Digital Credentials API;
  `kb-aud-no-prefix` strips it, so one is required: a pre-registered client_id without one cannot be bound), and
  `--nonce` is the nonce your test request carries. `--now` (Unix seconds) is the instant your verifier judges at:
  every `iat`, `exp` and certificate validity moves with it, the expired leaf included.
- **the issuer:** your test configuration trusts the root in `DIR/vectors.json`'s `settings.trust_anchors_pem`
  (for the `x5c` vectors) and the key in `settings.issuer_jwks` (for the `jwks` ones). The root depends on `--now`
  only. `--issuer-key` signs every issuer JWT with your own key instead, still under the generated root.

`--issuer-key` and `--holder-key` are PEM files holding an unencrypted P-256 private key, PKCS#8 (`PRIVATE KEY`)
or SEC1 (`EC PRIVATE KEY`), for example from `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`.
Without binding flags, `python3 make_vectors.py > vectors.json` reproduces `vectors.json` byte for byte, and
`python3 make_vectors.py --out .` run in this directory (or `--out` naming it) reproduces `vectors.json` and
`views/` byte for byte.

## Views

[`views/`](views) holds the same vectors in layouts other suites read. They are derived from the generator
(`python3 make_vectors.py --out .`) and never edited by hand; the test fails on any difference.

- [`views/eudi/`](views/eudi): the EU reference verifier's test-resource layout. Vector N of `vectors.json`
  (from 0) is the pair `<50+N>-<id>-dcql.json` (the transaction-init body: the DCQL query for the control's
  claims, the nonce, `request_uri_method` post) and `<50+N>-<id>-vpToken.json` (`{"pid": [<presentation>]}`).
  Numbering starts at 50 so it collides with nothing there, and follows the file's order so an added vector
  never renumbers one. `INDEX.json` is the index below. Its [`README.md`](views/eudi/README.md) gives the
  binding it carries and the command and settings that bind it to the EU test harness.
- [`views/index.json`](views/index.json): one entry per vector, `id`, `spec_section` (the first clause),
  `target` (the layer), `input` (the presentation), `expected`, `hardening` (true for `spec-implied` and `policy`),
  `reference_rejected_at_mint`, `clauses`, `trust`, `profile`, `files` (its EU pair), and `policy`, `status_list` and
  `notes` where the vector has them. `profile` is `haip`
  for every vector: the KB-JWT `typ` is `kb+jwt`, as the header's `scope` says. A verifier that requires another
  KB-JWT typ (for example `kb+sd-jwt`) refuses the controls at the key-binding layer; for such a verifier only the
  issuer-signed cases apply, checked on their own. `reference_rejected_at_mint` is
  polaris-oid4vp's verdict when the views were made: the generator runs every vector through
  `run_vectors.py`'s `polaris-oid4vp` adapter with the vectors' own settings, as `test_vectors.py` does (this
  tree's package, else an installed one). Making the views therefore needs polaris-oid4vp.
- [`views/expected-failures.example.json`](views/expected-failures.example.json): where a consumer lists the
  vectors its verifier does not yet refuse. We ship it empty and list nobody's exceptions. The file is a JSON
  array; each entry is `{"test-name": <vector id>, "expected-result": <the verdict the verifier reaches today>,
  "reason": <why>, "link": <the tracking issue>}`. `test-name` and `expected-result` follow the conformance
  suite's expected-failures files; `reason` and `link` are ours.

## The mdoc vectors

[`mdoc-vectors.json`](mdoc-vectors.json) is a separate file, for a verifier of ISO/IEC 18013-5 mdoc DeviceResponses
presented over OpenID4VP 1.0. It holds **area 1**, the SessionTranscript the verifier builds from its own request and
the device authentication over it, and **area 2 in part**: the issuer signature (the IssuerAuth COSE_Sign1 and its
payload) and the MSO against the items it digests and the document it names; and **area 3**, the disclosed elements
against the claims the request asks for. Verifier side only: a vector is a DeviceResponse the verifier must judge
against its own request.

Two **controls** come first: an mDL over the redirect handover (`OpenID4VPHandover`, with a JWK thumbprint) and an mDL
over the Digital Credentials API handover (`OpenID4VPDCAPIHandover`). The other 32 are a control with one thing changed,
re-signed wherever the change needs it, each refused by a verifier that applies the clauses and policies it names, and
**each carries its repaired twin** (`repaired`): the same vector with that one defect put back, which a correct
verifier accepts. A twin that is refused means the vector's refusal
measured nothing.

| Group | Vectors |
|---|---|
| SessionTranscript (`session-transcript`) | `md-st-nonce`; `md-st-client-id-other` and `md-st-client-id-no-prefix`; `md-st-response-uri`; `md-st-thumbprint-other-key` and `md-st-thumbprint-absent`; `md-st-dcapi-handover-on-redirect`; `md-st-redirect-handover-on-dcapi`; `md-st-dcapi-origin-prefixed` and `md-st-dcapi-origin-other` |
| Device authentication (`device-auth`) | `md-devicesig-other-key`, `md-devicesig-missing`, `md-devicesig-not-detached`, `md-devicesig-doctype-other`; `md-devicekey-kty-crv`; `md-devicesigned-unauthorized-ns` |
| The request (`request`) | `md-doctype-not-requested`; `md-sd-claim-absent`, `md-sd-claim-sets-unmet`; `md-sd-value-other` |
| Issuer signature (`issuer-auth`) | `md-issuerauth-sig-flipped`, `md-issuerauth-sig-der`; `md-issuerauth-alg-curve`; `md-issuerauth-crit-unknown`, `md-issuerauth-dup-label`; `md-mso-not-tag24` |
| The MSO and its digests (`mso`) | `md-digest-value-modified`, `md-digest-reencoded-item`; `md-digest-id-absent`; `md-digest-alg-sha1`, `md-digest-length`; `md-doctype-vs-mso` |

Each case carries: `response` (the base64url DeviceResponse), `inputs` (the verifier's own request, from which it
builds the SessionTranscript: `response_mode`, `client_id` and `response_uri`, or `origin`, with the `nonce`, the
`encryption_jwk`, the DCQL `doctype_value` and `claims`, with `claim_sets` where the request has them; in every
control and twin the `claims` name each element the response discloses, as OpenID4VP 1.0 6.4 and 6.4.1 require
of a wallet), `trust_anchors_pem` (the IACA root), `at` (the instant), `expected`, `layer`, and `class` with its
`clauses`. `class` is `spec` where a normative sentence of OpenID4VP 1.0, RFC 9052 or RFC 9053 requires the refusal
(quoted); `spec-implied` where a quoted sentence binds the issuer or the wallet, or a definition implies the refusal,
or where the clause is ISO-only: the clause number is given and nothing is quoted; and
`policy` where no sentence requires the refusal, the verdict following the vector's `policy`, which the file's
`policies` states. 10 vectors are `spec-implied` and two are `policy`: `md-issuerauth-alg-curve` (`alg-curve-pairing`)
and `md-sd-value-other` (`values-checked`). Every ISO/IEC 18013-5 clause number is checked against ISO/IEC
18013-5:2021: its ref names that edition and its text the clause's heading there, not quoted. The vector's `source`
gives that number and heading, then the number each implementation gives the clause and the edition that
implementation names (OID4VCgo 0.49.0 cites the 2025-09-14 CD ballot resolution draft of the second edition;
@owf/mdoc 0.8.2 names none for these numbers), both where two number a clause differently.
`md-issuerauth-dup-label` is refused as malformed, the refusal RFC 9052 section 3 requires.

The claims vectors judge the IssuerSigned elements a document discloses against the request's `claims`: every
requested claim disclosed (`md-sd-claim-absent`) and one `claim_sets` option met (`md-sd-claim-sets-unmet`), as
OpenID4VP 1.0 8.6 directs the verifier to check that the Presentations returned satisfy the request "as described in
Section 6.4". `md-sd-value-other` is `policy`: section 6.4.1 makes value matching best-effort, and a verifier that
accepts the document and checks the value itself reads it legitimately.

The IACA and document signer certificates carry what outside mdoc verifiers check of the ISO/IEC 18013-5 Annex B
profile: the same countryName in both subjects, key usages, the document signer's id-mdl-ds extended key usage, key
identifiers, an issuer alternative name and a CRL distribution point (named, never served), serial numbers of 71
bits of CSPRNG output, each drawn once and fixed in the generator so the set stays reproducible (Tables B.1 and B.3,
shall: at least 63 bits of CSPRNG output; should: at least 71), and validities inside
the profile's: the document signer 394 days (Table B.3 allows at most 457), the IACA four years (Table B.1, at most
twenty). `make_mdoc_vectors.py --document-signer-days N` makes the set with another document signer validity, up to
457. The controls sign with ES256 (-7).

```bash
python3 make_mdoc_vectors.py > mdoc-vectors.json       # byte for byte, run to run; needs cbor2 and cryptography
python3 run_vectors.py mdoc-vectors.json --adapter verify-mdoc
```

`verify-mdoc` is [`../mdoc/verify_mdoc.py`](../mdoc/verify_mdoc.py). The runner counts a control as the vectors'
`class` `control`, runs every twin as a row `<id>+repaired`, and fails the run when a twin is refused. The keys and
certificates are test material from public seeds, as above.

## Using the set

- Serve each status-list vector's `response` at its `uri`, and hold the verifier to the vector's `policy`. The EU
  view carries neither, so a run of that view judges the credential alone.
- The signer family is for `x5c`. Its verdicts are those of a verifier that requires the leaf to name `iss` (its
  class, `policy`); the text does not require that, so a verifier that accepts the three is not wrong by the text.
  A verifier configured with several issuers' JWKs can bind `iss` to a key only by a mapping of its own.
- A run records pass or refuse. `run_vectors.py` also compares the refusal code for polaris-oid4vp and the refusal
  check for verify-mdoc; for an adapter whose refusal it does not compare, a negative's repaired twin is the check
  on the reason: a twin it refuses means its refusal of that negative measured nothing.

## Versions

- Version 0.7.1: `disclosed-status-sub-claim` and `status-sd-withheld`, whose credentials name a status list,
  carry `status_list` (the list `accept-status-list` serves) and `policy` `status-required`, as
  `status-list-index-past-end` does. Their twins take both from the vector. Under `status-required`, both twins
  are accepted and both vectors are refused, each for its digest, as before. A verifier that checks status on
  every credential can now reach those verdicts; reported by LimogiAI (VerySafe EUDI Verifier), 2026-11-29.
  Every other vector, and every presentation, is unchanged.
- Version 0.7.0: three vectors added, last in the file so that no vector is renumbered, each a digest inside a
  claim SD-JWT VC draft-19 s2.2.2.3 keeps out of Disclosures. `disclosed-status-sub-claim` presents the
  Disclosure of `status.status_list.idx`, committed inside `status_list` (class `spec-implied`, as
  `disclosed-exp`). `status-sd-withheld` and `aka-vcts-element-withheld` carry the digest and present no
  Disclosure for it; a verifier cannot tell that digest from a decoy (RFC 9901 s4.2.5) or a withheld
  Disclosure, so refusing them is a verifier's choice, and their class is `policy`. Every id, class, verdict
  and presentation of 0.6.0 is unchanged.
- Version 0.6.0: every certificate, the root included, carries a SubjectKeyIdentifier and an AuthorityKeyIdentifier
  (RFC 5280 4.2.1.1 and 4.2.1.2), so the `accept-x5c` chain passes `openssl verify -x509_strict`; its certificates,
  and the signatures over them, are new, and the other bytes of every `x5c` vector follow from that. One vector
  added, last in the file so that no vector is renumbered: `digest-twice-decoy`, a decoy digest (RFC 9901 s4.2.5)
  committed twice in the top-level `_sd` array. `digest-twice` repeats a digest a Disclosure matches, which a
  verifier reading s7.1 in order refuses at step 3.c.ii.3; no rule of step 3 fires on a decoy, so only step 4
  refuses this one. Both changes follow Spomky's review in web-token/jwt-framework#749. Every id, class and
  verdict of 0.5.0 is unchanged.
- Version 0.5.0: each negative carries `repaired`, its twin, except `status-list-no-authority`, which carries
  `no_twin` and its reason (a new field moves the minor version). Every vector's id, class, verdict and presentation
  are byte for byte those of 0.4.1, and the views differ from 0.4.1's by their version stamp alone.
- Version 0.4.1: the intermediate of `x5c-intermediate-not-ca` carries its siblings' key usage (keyCertSign,
  cRLSign), so cA FALSE is its one defect; in 0.4.0 it also had no keyCertSign. Its id and verdict are unchanged,
  and the other 36 vectors are byte for byte those of 0.4.0.
- Version 0.4.0 added `disclosure-unreferenced`: a Disclosure presented that no digest in the issuer's payload
  commits to (RFC 9901 s7.1 step 5); the 36 earlier vectors are byte for byte those of 0.3.1.
- Version 0.3.1 (0.3.0 with the signer family's three vectors graded `policy`, not `spec-implied`, since
  oauth-wg/oauth-sd-jwt-vc PR #436; their ids, verdicts and presentations are unchanged, and the `policy` class
  now also covers a check the text leaves to the verifier). 0.3.0 added the signer and status-list families
  (`settings.status_list_keys`, `policies`, the `policy` class and the vector fields `policy`, `status_list` and
  `notes`). 0.2.0 added `kb-aud-missing` and `kb-nonce-missing`. Vectors may be added, and none will change
  meaning under the same id.

## Credits

The signer family takes its class from swiyu change dossier CD-008, "VC Authorization Bypass" (published
2026-07-31; swiyu-admin-ch/swiyu-admin-ch.github.io, `_change-dossiers/CD-008-Critical-Vulnerability-Generic-Verifier.md`).

The views take their shapes from others' work: the mint-time reference verdict and the hardening flag from
goodmeta/ap2-conformance (Apache-2.0); the index fields `spec_section`, `target`, `input` and `expected` from
reallyme/openid4vp's test vectors; the pair layout from the EU reference verifier's test resources
(eudi-srv-verifier-endpoint, Apache-2.0); and the exceptions file from the OpenID Foundation conformance
suite's expected-failures files (MIT). Nothing of theirs is copied into this directory.
