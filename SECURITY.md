# Security Policy

How to report a vulnerability, what is in scope, what to expect, and how to verify a release.
Polaris ID is an open-core identity system: an authority signs an ID, a person holds it, and anyone can
check the signature offline. Version 1.1.1 is out. It runs end to end, every code change is tested, and
today it runs on test data.
Related: [security controls](docs/operator/SECURITY-CONTROLS.md) · [threat model](docs/design/threat-model.md) · [red-team scope](docs/RED-TEAM-SCOPE.md) · [review packet](docs/REVIEW-PACKET.md).

---

## Reporting a vulnerability

**Do not** open a public issue. Report privately through the repository's **Security** tab
(**Report a vulnerability**), which opens a private advisory only the maintainer can see, or
email PolarisID@protonmail.com. A fault in the software comes here, wherever you found it. A fault of one
installation, such as its settings, its keys or its host, goes to the authority that runs it: its contact is
at `/.well-known/security.txt` on its own address.

Include: the component, the version (`/api/health` or `polaris_web/__version__.py`),
reproduction steps, the impact (which of C1 to C10, if any), a suggested fix if you have one,
and whether you have published anywhere.

| | |
|---|---|
| Acknowledgement | within 5 business days |
| Severity assessment | within 10 business days |
| **Critical** (breaks C1 to C10 in a deployable configuration) | patch within 14 days |
| **High** (authentication bypass, data exposure, denial of service against the live stack) | patch within 30 days |
| **Medium** (a leak that does not violate C2, an insecure default, weakened cryptography) | patch within 90 days |
| **Low** (a defence-in-depth gap, a documentation error that could mislead a deployment) | patch within 180 days |
| Coordinated disclosure | 90 days from the report by default |

**Before you start,** read [docs/REVIEW-PACKET.md](docs/REVIEW-PACKET.md): what each subsystem
guarantees, what holds it, and the attacks the maintainer most wants attempted. Constraints,
triggers, procedures, row-level security, the
checks and the conformance suite are all mutation-tested; the conformance drill lists the 43
verdict fields the published cases do not constrain.

---

## Published packages

The current versions carry none of the defects below;
each row lists what older versions still carry.

| Package | Current | Older versions still carrying known defects |
|---|---|---|
| `polaris-oid4vp` | `1.5.2` | `1.5.1` and `1.5.0`: `serve` and `verdict` say that nothing was fetched of a status list that was fetched under `--status-anchor` and refused for the certificate sent with it, and that a list was obtained when the credential's status claim gives an empty address for it. `1.4.0` and earlier: judge a Token Status List that states neither `ttl` nor `exp` fresh at any age when the caller gives no bound, or a NaN or infinite `max_age_seconds`, so a list signed long ago and served again reads as fresh; `serve` listens with a backlog of 5, so on macOS a burst of control starts within the 64 outstanding it promises to answer loses connections with no answer; with `--experimental`, accept an mdoc whose MSO names a status list or an identifier list, reporting `unsupported_status`. `1.4.0`: `require_status` accepts such a list; compare as under an anchored status prefix a status URI holding a tab, newline or carriage return, which the URL parser drops, or whose path holds `..;/`, `..%5c`, `%252e%252e`, `%c0%ae%c0%ae` or an empty segment, though a status host may read each as another place; `serve` and `verdict` with `--status-anchor` beside `--issuer-jwks` alone, or with no entry naming an `--issuer-trust-anchor`, check no status, though `serve` reports its N anchored entries; `serve`'s line, its `--result` file and `verdict`'s JSON print the same for a presentation whose status was read VALID and one whose status was never read. `1.3.0` and earlier: accept an SD-JWT VC whose own `aud` does not name the verifier (RFC 9901 section 7.1 step 6); accept an SD-JWT VC whose issuer-signed `status`, `cnf`, `aka_vcts` or other claim that SD-JWT VC draft 19 (section 2.2.2.3) keeps out of Disclosures holds digest structure, a decoy digest there included; accept a presentation judged across the end of its request's lifetime, and answer an encrypted error response decrypted after that end; return a refusal reason at the length the sender chose from the library (a presentation's verdict, `verify_response`'s `problem` and response refusals, a status list verdict, a credential's revocation record), where only `serve` and `verdict` cut it; with no `--host`, `keygen` and `serve` name localhost, which a client may resolve to `::1`, where the listener does not listen, and they take an IPv6 `--host` and make from it an origin the listener does not answer; with `--experimental`, accept an mDL whose IACA names no countryName, whose document signer certificate does not name its IACA's countryName, or its IACA's stateOrProvinceName where the IACA carries one, or whose disclosed `issuing_country` is not its document signer's countryName, or `issuing_jurisdiction` not its document signer's stateOrProvinceName where the signer carries one. `1.2.0` and earlier: under TLS, the default of `serve` and its only mode before `1.0.0rc14`, answer no caller for as long as one connection that has sent nothing stays open (GHSA-rmmj-pwmh-jm5j); write a refusal reason that carries text the sender chose, at any length, on the lines `serve` and, from `1.0.0rc20`, `verdict` print and, from `1.1.0`, in the `--result` file, and print a disclosure that is not an array whole, its value included, in that reason (GHSA-hfvc-qh8w-chp8); `keygen` writes each private key into a file that has the mode the umask gives and narrows it to 0600 only afterwards, and writes a private key through a link that already sits at the key path, into the file the link names. `1.2.0`: `serve` starts on a `--control-token-file` that every user of the machine can read, saying nothing, while the README line for making the file leaves it so under the usual umask (GHSA-v4q3-vxp6-5jj4); the README's control call puts the token on the `curl` command line, where the same README says `ps` shows it; the README does not say that a call made on the same machine must name 127.0.0.1, and a client that tries `::1` first for `localhost` reaches whoever listens there and, under `--no-local-tls`, hands it the control token. `1.1.0` and earlier: the `Verifier` constructor builds and signs a DCQL query from an empty `claims` or `vct_values`, a `vct_values` entry that is not a non-empty string, or either given as a bare string (OpenID4VP 1.0 section 6.1). Certificate chain handling in the verifier is fixed in `1.2.0`, and so is `serve` writing the characters of a request line or a refusal into its operator log lines as they came, control characters included; from `1.2.0` those lines are printable ASCII. `1.0.0` and earlier: **answer every accepted presentation with the same fixed `redirect_uri`, so in a same-device flow a request relayed to another person's wallet completes the relayer's session** (OpenID4VP 1.0 section 8.2 requires a fresh value in the redirect; from 1.1.0 it carries `response_code`; in a same-device flow show a result only through `Verifier.redeem`, which gives the verdict once, to the holder of that code) (GHSA-c3f2-gj35-vhqx); close a request on a response it refused (any response encrypted to the request's key, which anyone who saw the request can fetch, one carrying only the `state` sufficed, or an authentic presentation refused for its claims or as revoked), so the holder's own presentation was then refused as a replay; decode an encrypted response in `Verifier.handle_direct_post` before measuring it, and parse its protected header and decrypted body there with no size bound, NaN and Infinity read; sign a request object in `Verifier.request_object` for a `wallet_nonce` of any length; accept an issuer certificate whose chain carries an unread critical extension on the leaf, and apply no name constraints a CA in the chain states (RFC 5280 section 4.2); compare an issuer certificate's DNS names without requiring ASCII; `serve` listens on every interface when `--bind` is absent or empty, while the README said localhost. `1.0.0rc18` and earlier: **answer a wallet's Authorization Error Response 400**, in the clear or encrypted, where OpenID4VP 1.0 section 8.2 requires 200 for one the Response URI processes (from 1.0.0rc20 a 200 is not an acceptance: read `verdict.authentic`). `1.0.0rc16` and earlier: **refuse a conforming SD-JWT VC that discloses `iat` or a private claim sharing a registered claim's name, and accept one that discloses `vct#integrity`, `aka_vcts` or anything inside `status` or `cnf`** (SD-JWT VC draft 19, section 2.2.2.3); refuse the EU reference PID issuer's document-signer certificates. `1.0.0rc15` and earlier: **accept a presentation that discloses claims the request did not select** (OpenID4VP 1.0 section 6.4) and hand them to the operator; refuse a Token Status List token whose payload exceeds 64 KiB, so a list the draft sizes as ordinary (2^20 entries, 10% revoked) leaves a credential's status undecided; serve the request object without `Cache-Control: no-store`. `1.0.0rc12`: ignores a `crit` on the credential, its key binding JWT and a status list token, and the key binding JWT's `exp` and `nbf`; accepts a digest committed twice and the trust anchor or a CA certificate as the issuer's `x5c` leaf; verifies an issuer signature under a configured JWK, and a key binding JWT under a `cnf.jwk`, whose `use`, `key_ops` or `alg` says it is not an ES256 signing key. `1.0.0rc11` and earlier: **answer a wallet 200 for a credential its configured status resolver found revoked**; accept a presentation that withholds a requested claim, an orphan disclosure with key binding waived, an `x5c` leaf expired at the verdict's `now`, a W3C VC Data Model credential typed `vc+sd-jwt` and a JWE marked `crit`; serve an expired request object; `status.decide` binds a list to no `uri` when none is given. `1.0.0rc10` and earlier: refuse an issuer certificate whose extended key usage is ISO 18013-5's document signer, as EUDI issuers' are. `1.0.0rc9` and earlier: `serve` accepts TLS 1.0 and 1.1 where the Python build's default allows them, as the macOS system Python 3.9 does; accept a Token Status List whose compressed data is truncated; read an issuer `kid` of `""` as no `kid`, so it matches any listed key. `1.0.0rc8` and earlier: decrypt a JWE whose tag is not 128 bits (other splits of the same bytes); read an `x5c` header that is present but empty, or not a list, as absent; verify under only the first issuer key that parses, so a rotated key fails; report the `no_authority` and `list_refused` revocation answers as `unreachable`; in `serve`, miss a truncated body that is not valid UTF-8. `1.0.0rc7` (the certified version) and earlier: with an x5c issuer, **accept an `iss` its certificate does not name** and pass it to the status resolver; accept a `vp_token` under a key the DCQL query did not use. `1.0.0rc7` (measured): **raises instead of refusing** a non-string disclosure name, `vct` or JWE `enc`, or JSON nested about 20,000 deep (`serve` answers 400; a library caller gets `TypeError` or `RecursionError`). `1.0.0rc3`: no Token Status List support. `1.0.0rc1`, `0.1.0`: **never read `exp`**; missing input bounds. |
| `polaris-verify` | `1.0.0rc11` | `1.0.0rc10` and earlier: **with a `verifier_scope`, `verify_presentation` can return another holder's handle for a presentation that carries a zero-knowledge proof** (GHSA-wv2p-hq52-8qw8); a tree head whose signed `tree_size` is `true` or `7.0` is read as 1 or 7; the other repairs are in [CHANGELOG.md](CHANGELOG.md) under v1.1.0. `1.0.0rc9` and earlier: **`verify_presentation` with no `expected_nonce` reports a holder proof made for another verifier as proved**, and `--presentation --json` without `--nonce` says `usable_offline` true (GHSA-5ppv-76vf-wrgg); with their trust anchors omitted, `verify_presentation`, `verify_stapled`, `verify_cross_authority`, `verify_cross_authority_via_bundle`, `verify_signed_document` and `verify_agent_grant` accept artifacts signed by a key nobody trusts, and `--presentation --json` with no `--issuer-anchor` says `usable_offline` true (GHSA-p38p-pf4p-35pg); with no `log_key`, `verify_timestamp_anchor` and `verify_receipt_inclusion` accept a head any key signed, and `verify_log_consistency` with no `issuer_key` accepts a stranger's newer head as an extension of the log (GHSA-hf93-q8pr-5m83); the `oqs` extra admits liboqs-python releases that GHSA-w696-4vrr-x6x3 names. `1.0.0rc8` and earlier: **`verify_mdoc` raises instead of refusing** some malformed mdoc documents (none is reported authentic; GHSA-6c49-7fh5-wjm9); **`--zk-proof`, `verify_exchange_request` and `verify_exchange_receipt` count a trust edge whose signature does not verify, or whose signing key is not an active anchor of the manifest carrying it**; the `oqs` extra, and the message for a missing ML-DSA backend, name an unrelated PyPI project, `oqs`, which is then imported as the liboqs backend, so every signature is refused (GHSA-66f9-5qx5-76xf); `verify_agent_grant` ignores the grant's signed context and accepts an agent proof dated outside the grant's window; given `trusted_anchors`, `valid_long_term` is true for a stranger's key carrying its own manifest and a trusted authority's timestamp (GHSA-mx8r-3mw7-5g3r); `check_revocation_progression` reports forward progression when an `as_of` is missing or not a timestamp; `verify_id_token` matches `"aud": true` to audience `1` and nonce `1.0` to `1`; `verify_mdoc` refuses an mdoc signed under COSE -49 as RFC 9964 defines it; `--verify-dir` reports a pack it refused before either witness ran as SKIPPED, and exits 0 when no real witness decided anything; the `cryptography` extra's floor, 48, admits releases that published advisories name. `1.0.0rc7` and earlier: **could report a signature as genuine under an empty or truncated ML-DSA public key** (one witness decided; trust acceptance stayed fail-closed). `1.0.0rc6` and earlier: **from the command line, accept a zero-knowledge proof with no trust root and no nonce**, ignoring `--issuer-anchor` there and `--status-assertion` beside `--presentation`; read only the last of a flag given twice, so a second `--issuer-anchor` replaces the first; exit 2 for an unknown flag and for a proof it could not check; read a signed anchor, registry authority or holder binding whose `status` is `false` or `""` as active; call a grant usable whose limits it does not understand; read a revocation feed's non-hex leaf by its spelling; accept an agent grant with no `grant_id`, which no revocation can name, and a signed document whose digest is not lowercase SHA3-256; read a use limit of 2.5 as 2, an instant in non-ASCII digits as valid, a missing agency id as matching a null one, `true` as context or agency 1 and as the credential or grant `"True"`, and a `null` action as the action "None". `1.0.0rc5` and earlier: **accept an agent-grant chain whose credential does not verify, or whose issuer is outside `--issuer-anchor`**; call a grant with a link missing usable; decide an agent grant or a presentation with no `--issuer-anchor` instead of abstaining; **accept a stapled status assertion signed by another trusted key than the credential's**; ignore `--nonce` and `--trusted-anchor` on a presentation; **trust a federation manifest that merely lists a trusted anchor**; count any key's signature on a trust edge as the attesting authority's; accept a holder proof made for another credential; name a receipt's responder that nothing confirmed; accept a timestamp over a SHA-1 or uppercase digest; coerce an inclusion proof's index, size and path; accept a witness threshold of 0.5 or -1 as met by no cosignature; on the presentation and grant paths, raise on an anchor file that is not a key list. `1.0.0rc4` and earlier: accept a signature or key whose hex has whitespace between bytes, which the TypeScript SDK refused; raise in `--verify-dir` on a vector that is not a JSON object; call missing revocation evidence a revocation in the long-term-validation note; read a signed grant whose `limits` is not an object as unlimited. `1.0.0rc3` and earlier: **report any authority-signed artifact re-wrapped as an authenticity pack as an authentic credential**; with **no context presented**, accept a trust edge from any context; accept an **unsigned** trust edge past, or without a readable, `valid_until`. `1.0.0rc3` also: a grant under a **revoked** holder binding reads as bound, a receipt stating no context reads as requester-authorized, and timestamp-anchor `cosignatures` that are not a list **raise** instead of refusing (measured). `1.0.0rc1`, `0.1.0`: **never read a trust attestation's `valid_until`**; no finite-number guards. |
| `polaris-sdk-python` | `1.0.0rc11` | `1.0.0rc10` and earlier: without some of the repairs in [CHANGELOG.md](CHANGELOG.md) under v1.1.0. `1.0.0rc9` and earlier: **`verify_cross_authority` accepts an artifact of another format, signed by the issuer's key, as the revocation feed, so a credential the feed lists as revoked is accepted** (GHSA-f8g8-m8p8-qmhx); **from 1.0.0rc4, `verify_cross_authority`, `verify_exchange_request` and `verify_exchange_receipt` read an artifact of another format as a federation manifest** (GHSA-6gfp-999m-hw3j); `verify_timestamp_anchor` with no `log_key` reports a head any key signed as anchored (GHSA-7g52-qw2c-4jqv); `verify_signed_artifact` takes `fresh` from fields ten formats do not sign (GHSA-fvjc-qp74-cmfh). `1.0.0rc8` and earlier: **the online status check sends the client secret and bearer to an `http` issuer URL in the clear, and re-sends them to whatever host a redirect names**; **`verify_exchange_request` and `verify_exchange_receipt` let a trust edge whose signature does not verify, or whose signing key is not an active anchor of the manifest carrying it authorize the requester**; a verify call imports an installed `oqs` that is not liboqs-python as the liboqs backend, so every signature is refused, and with liboqs-python installed but no liboqs shared library it starts liboqs-python's download and build of liboqs, raising `SystemExit` if that fails; `verify_id_token` matches `"aud": true` to audience `1` and nonce `1.0` to `1`; the `cryptography` floor, 48, admits releases that published advisories name. `1.0.0rc7` and earlier: **could report a signature as genuine under an empty or truncated ML-DSA public key** (one witness decided; trust acceptance stayed fail-closed). `1.0.0rc6` and earlier: read a signed anchor, registry authority or holder binding whose `status` is `false` or `""` as active; read a revocation feed's non-hex leaf by its spelling; accept an agent grant with no `grant_id`, which no revocation can name, and a signed document whose digest is not lowercase SHA3-256; read a use limit of 2.5 as 2, an instant in non-ASCII digits as valid, a missing agency id as matching a null one, `true` as context or agency 1 and as the credential or grant `"True"`, and a `null` action as the action "None"; read a status answer of `currently_authoritative: "false"` as current. `1.0.0rc5` and earlier: `verify_holder` with no `expected_nonce` reports a holder proof made for another verifier as proved (GHSA-7g8j-6r2m-g3mp); `grant_principal_bound` **binds a grant to a credential whose signature does not verify**; **read any artifact the timestamp log's key signed as its tree head**; **trust a federation manifest when no trust anchor is named, or one that merely lists a trusted anchor**; **prove a holder chain checked against no nonce, or with a credential whose signature does not verify**; count any key's signature on a trust edge as the attesting authority's; accept a holder proof made for another credential; count a holder binding with no window as fresh; name a receipt's responder that nothing confirmed; accept a timestamp over a SHA-1 or uppercase digest, or whose `issued_at` is not an instant; accept a revocation feed or status bundle whose signed count differs from its members; coerce an inclusion proof's index, size and path; accept a witness threshold of 0.5 or -1 as met by no cosignature; `verify_cross_authority` **raises** on a manifest set of `true` and reports no `via`. `1.0.0rc4` and earlier: pass an `issuer_url` whose scheme is not `https` or `http` to `urlopen`; accept a signature or key whose hex has whitespace between bytes; read a signed grant whose `limits` is not an object as unlimited. `1.0.0rc3` and earlier: `verify_authenticity` **accepts any authority-signed artifact re-wrapped as a pack**; `verify_cross_authority` accepts a signed or **unsigned** trust edge past, or without a readable, `valid_until`, and with **no context presented** an edge from any context. `1.0.0rc3` (measured): an artifact `format` that is not a string, `cosignatures` that are not a list, or a revocation feed that is not an object **raise** instead of refusing. `1.0.0rc1`, `0.1.0`: no finite-number guards on grant limits; cached tokens outlive a revoked client. |
| `polaris-id-cli` | `1.0.0rc3` | `1.0.0rc2` and earlier: without `registration-code`, which makes the one-time code a first holder key is registered with from v1.1.1 on, and without `rp-subject-renew`. `1.0.0rc1`: the `[user-mgmt]` extra's `werkzeug` floor, 3.0, admits releases that published advisories name. |
| `polaris-sdk-ts` (npm) | `1.0.0-rc.11` under `next` | `1.0.0-rc.10` and earlier: **`verifyCrossAuthority` accepts an artifact of another format, signed by the issuer's key, as the revocation feed, so a credential the feed lists as revoked is accepted** (GHSA-6r26-p2g7-89qr); **from 1.0.0-rc.4, `verifyCrossAuthority`, `verifyExchangeRequest` and `verifyExchangeReceipt` read an artifact of another format as a federation manifest** (GHSA-64cr-pr6p-qww3); `verifyTimestampAnchor` with no `logKey` reports a head any key signed as anchored (GHSA-xwmw-7956-v398); `verifySignedArtifact` takes `fresh` from fields ten formats do not sign (GHSA-r72f-j2c8-rg8j). `1.0.0-rc.9` and earlier: **the online status check sends the client secret and bearer to an `http` issuer URL in the clear**; **`verifyExchangeRequest` and `verifyExchangeReceipt` let a trust edge whose signature does not verify, or whose signing key is not an active anchor of the manifest carrying it authorize the requester**. `1.0.0-rc.7` and earlier: read a revocation feed's non-hex leaf by its spelling; accept an agent grant with no `grant_id`, which no revocation can name, and a signed document whose digest is not lowercase SHA3-256; read a status answer of `currently_authoritative: "false"` as current; round instants to the millisecond and read an offset of 24 hours; refuse a genuine artifact signed with a number like 1.5e-05 or a key outside the Basic Multilingual Plane; decide a presentation naming `credential: null` as the object itself; prove a holder chain whose signed nonce is `true` against the nonce "true"; bind a grant through a binding naming `true` to the credential "true"; read a grant action of `true` or `["x"]` as "true" or "x", and a signed key or digest held in a one-element list as that key or digest. `1.0.0-rc.6` and earlier: `verifyHolder` with no `expectedNonce` reports a holder proof made for another verifier as proved (GHSA-7g8j-6r2m-g3mp); `grantPrincipalBound` **binds a grant to a credential whose signature does not verify**; **read any artifact the timestamp log's key signed as its tree head**; **trust a federation manifest when no trust anchor is named, or one that merely lists a trusted anchor**; **prove a holder chain checked against no nonce, or with a credential whose signature does not verify**; count any key's signature on a trust edge as the attesting authority's; accept a holder proof made for another credential; count a holder binding with no window as fresh; name a receipt's responder that nothing confirmed; accept a timestamp over a SHA-1 or uppercase digest, or whose `issued_at` is not an instant; accept a revocation feed or status bundle whose signed count differs from its members; coerce an inclusion proof's index, size and path; accept a witness threshold of 0.5 or -1 as met by no cosignature; read a holder proof's instant with no offset in the machine's time zone; `verifyCrossAuthority` **raises** on any manifest set that is not a list. `1.0.0-rc.5` and earlier: accept a signature or key whose hex has a character that is not hex, which the other verifiers refuse; read a signed grant whose `limits` is a string or a number as unlimited. `1.0.0-rc.4` and earlier: read an artifact `format` that is a list as the string it coerces to. `1.0.0-rc.3` and earlier: `verifyAuthenticity` **accepts any authority-signed artifact re-wrapped as a pack**; `verifyCrossAuthority` accepts a signed or **unsigned** trust edge past, or without a readable, `valid_until`, and with **no context presented** an edge from any context. `0.1.0` (what `latest` resolves): canonicalisation and parsing divergences from the wire specification. |

If you installed or pinned an older version, upgrade. The Current column is checked against
[docs/RELEASING.md](docs/RELEASING.md) on every run. Use the packages with test
data today: what comes before real people's data is in
[docs/PRODUCTION-READINESS.md](docs/PRODUCTION-READINESS.md).

Every verifier accepts a version 1 trust edge the attesting agency did not sign. In a
cross-authority decision the relying party can refuse one: `require_signed_attestation`
(`requireSignedAttestation` in TypeScript) in `verify_cross_authority`, and in polaris-verify's
zero-knowledge and status-bundle paths, or `--require-signed-attestation` beside `--zk-proof`.
The exchange verifiers take no such option; their verdicts report `attestation_signed`
(`attestationSigned` in TypeScript).

---

## Supported versions

Security fixes go to the newest release of each package and to the newest release of the
tree. An older version stops receiving security updates the day a newer one is published: the
fix ships as a new version, and the table above lists what older versions still carry.
`polaris-oid4vp` 1.0.0rc7 stays the certified version and is listed with its known defects;
it is not patched in place.

---

## Scope

**In scope:** the application (`polaris_web/`), the SQL schema, procedures and triggers
(`polaris_sql/`), the ZK prover and its second witness (`polaris_zk/`), the invariant checks
(`polaris_checks/`), every script under `scripts/`, the container images, compose files, Helm
chart and Linux installer, `polaris.sh`, the migration framework, the exchange fabric,
the verify SDKs and conformance suite, the card profile and emulator (`polaris_card/`; a
missing silicon property is a documentation finding only), and documentation errors that could
lead to an insecure deployment.

**Out of scope:**

- The seed accounts and notional data (their passwords are public by design; production
  initialization disables them).
- Denial of service caused by misconfiguring your own deployment.
- Payments and transactions (excluded by C10).
- Hosted infrastructure you do not control.
- Upstream vulnerabilities in dependencies (report upstream; the dependency policy picks them up).
- **The placeholder signing default.** Without `POLARIS_USE_REAL_PQC=1` and liboqs, development
  signing writes a labelled placeholder that verifies against no key; production fails closed
  without real signing (`check_real_pqc_default_boot`). In scope: that guard failing. The
  cryptographic claim is algorithm agility under an audited migration path, not settled security
  against a quantum adversary; see [docs/PRODUCTION-READINESS.md](docs/PRODUCTION-READINESS.md).

---

## Verifying a release

Every release carries SPDX SBOMs (the Python surface and the five images) with signed, keyless
SLSA build provenance (Sigstore via GitHub OIDC), attached before the release is published, so
the immutable release holds them:

```bash
gh attestation verify sbom-python.spdx.json --repo EgorKhaklin/polaris-id
```

Each SBOM is valid SPDX 2.3 and meets the 2021 NTIA minimum elements (supplier, name, version,
unique identifier, dependency relationships, author, timestamp): the release judges every one with
the SPDX project's [NTIA conformance checker](https://github.com/spdx/ntia-conformance-checker) and
stays a draft unless each passes. Trivy, which generates them, records a supplier only for Debian
packages; the others come from each component's package URL, its distribution or the module a
binary contains ([scripts/polaris-sbom-enrich.py](scripts/polaris-sbom-enrich.py)), and a license
name the SPDX License List does not carry becomes a `LicenseRef-` that keeps the name the package
gave it. To check one yourself, with every listed component in the graph the checker judged (it
exits non-zero otherwise):

```bash
pip install 'ntia-conformance-checker>=6'
ntia-checker -r json sbom-image-app.spdx.json | jq -e '.isConformant == true
  and (.validationMessages | length) == 0
  and .graphValidation.floatingComponents.floatingComponentCount == 0
  and .graphValidation.unknownPointers.hasUnknownPointers == false'
```

The provenance bundle is attached beside the SBOMs, so the same check also runs without
GitHub's attestation store:

```bash
gh attestation verify sbom-python.spdx.json --repo EgorKhaklin/polaris-id \
  --bundle sbom-provenance.intoto.jsonl --signer-workflow EgorKhaklin/polaris-id/.github/workflows/sbom.yml
```

The attestation names the repository and the workflow run that built the artifact, so a passing
check also confirms who produced it. The packages carry less: on PyPI, a publish attestation from
trusted publishing, which binds each file to the repository, workflow and commit that published it
(its Sigstore certificate names all three); it is a publish attestation, not SLSA build provenance.
On npm, provenance made in the job that also packs the tarball. Both are shown on
the registry pages. Build provenance for the packages themselves is
[lab/strategy/011](lab/strategy/011-slsa-build-provenance.md).

The container images and the Helm chart publish to `ghcr.io/egorkhaklin` through
[release-images.yml](.github/workflows/release-images.yml), run on the release tag: each image
index is signed keyless at its digest and carries SLSA build provenance, each architecture's image
an SPDX SBOM, all attached at the registry, and the chart is pinned to those digests and signed
the same way. The verify commands are in
[docs/operator/VERIFY-RELEASE.md](docs/operator/VERIFY-RELEASE.md). v1.1.1's five images and the
chart were published there on 2026-12-26 ([the record](docs/RELEASING.md)); the deployment guide
still builds the images from source.

---

## Dependencies

A dependency is added only when the standard library or an existing dependency cannot do the
job; each published package declares a dependency budget that a check holds on every push
(`polaris-verify` has none). Dependencies come from PyPI, npm and crates.io through their package
managers. npm and Rust dependencies are fully locked (package-lock.json, Cargo.lock), and so is
every Python package the images install: each `requirements*.in` is compiled into a hash-pinned
lock that the Dockerfiles install with `--require-hashes`, and liboqs is built from its release
commit, checked, never fetched by liboqs-python at import. Container base images are pinned by digest. Dependabot alerts and weekly updates cover Python, Rust, GitHub Actions and Docker. Patch and
minor bumps are applied in batches and validated by a full CI run; majors of foundation
dependencies are planned work. The `cve-scan` and `image-cve-scan` CI jobs fail the build on a
known CVE in the runtime surface or a fixable critical in an image.

Thresholds. Dependency findings (SCA): a known vulnerability in a runtime dependency, or a fixable
critical in an image, fails the build and is fixed before anything merges; a high finding in an
image is reviewed before each release and fixed once a fixed version exists. A dependency whose
license does not allow its use in an Apache-2.0 project is not added (NOTICE lists every license). Code findings (SAST): bandit fails the build on a high-severity
finding; medium findings are reviewed before each release. CodeQL and zizmor report every push and
pull request to the Security tab, and a high or critical alert is fixed, or dismissed with its
reason written on the alert, before the next release. The functions in `polaris-oid4vp` that read what a wallet or a
status list server sends are fuzzed, coverage-guided, on every change to that package and
nightly; an input that breaks a function's documented promise fails the job. Every change is also scanned by OSV-Scanner for malicious packages (the OpenSSF Malicious Packages
data) and known vulnerabilities, in the Python sets the images install and in the npm and Rust
lockfiles; any finding blocks the merge unless it is declared, with its reason, in
`osv-scanner.toml`. Every Go binary in the images is also read by govulncheck at symbol level: the build fails on a binary without its symbol table, on a module in a binary that govulncheck does not look up, and on a vulnerable function or package in a binary that no `vex.openvex.json` statement answers for that image. No release is cut while any of these jobs fails. A finding that does not affect Polaris is declared, with the reason, in
[vex.openvex.json](vex.openvex.json) and, for the image scan, in `.trivyignore`.

---

## Repository controls

These are settings rather than files, so they are listed here; each can be read back through
the API (`gh api repos/EgorKhaklin/polaris-id/rulesets`, `.../environments`,
`.../immutable-releases`):

- `main` takes changes only through pull requests: merge commits only, the seven required checks
  [CONTRIBUTING.md](CONTRIBUTING.md) names, review conversations resolved, no force push, no
  deletion, and no bypass for anyone, the owner included.
- Version tags (`v*`) cannot be moved or deleted, and a published release's tag and assets
  cannot be changed.
- The `pypi` and `npm` environments deploy only from `main`, so only reviewed, merged workflow
  code can publish, and every publish waits for the maintainer to approve that run; an npm
  publish also waits for a maintainer's second factor.
- Secret scanning with push protection, private vulnerability reporting, and Dependabot alerts,
  malware alerts and security updates are on. Workflow tokens default to read-only, and a
  first-time contributor's workflow run waits for approval.
- Code scanning ([code-scanning.yml](.github/workflows/code-scanning.yml)): CodeQL with the
  security-extended queries over the Python, the TypeScript SDK, the Rust prover and the
  workflows, and zizmor over the workflows. OpenSSF Scorecard
  ([scorecard.yml](.github/workflows/scorecard.yml)) publishes its results.

---

## Reporting under duress

No retaliation against good-faith researchers. If you are reporting under duress, say so in
your first message and it will be handled accordingly.

## Credit

Researchers who report Critical or High findings and coordinate disclosure are credited, with
consent, in the release that ships the fix; anonymity is honoured on request. There is no bug
bounty.

---

*Maintainer: Egor Khaklin*
*Last updated: 2026-12-26 (v1.1.1)*
*Machine-readable: the live `/.well-known/security.txt` route (RFC 9116)*
