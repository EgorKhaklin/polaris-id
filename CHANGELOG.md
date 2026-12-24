# Changelog

Externally observable changes to Polaris.
Entries before v9.453 are in [docs/history/CHANGELOG-v9.md](docs/history/CHANGELOG-v9.md).
The full reasoning for each change, with its tests and measurements, is in its commit message.
Entries use the [Keep a Changelog](https://keepachangelog.com/) groups: Security, Fixed, Added, Changed.

---

## Unreleased

### Security

- `polaris-create-operator.sh`, `polaris-recover-admin.sh` and `polaris-rp-register.sh` take what a container or the database answers as data: a password hash must have the whole shape of one scrypt hash and at least werkzeug's default cost, values reach SQL as psql variables, and `polaris-create-operator.sh` reads the account back from the database before it says it was created.
- `polaris-reconcile-restore.py` takes the date of a row the application wrote as data: a row dated later than the database's clock is counted per table and neither stops nor steers the run. If such a row was written since the restore, the withdrawals are re-applied and the run ends incomplete (exit 1).
- `polaris-purge.sh` compares every row it would delete with the archive's, by id and timestamp, in the transaction that deletes them; a row the procedure would delete and the archive does not hold stops the purge, which prints the count and the first ids. `polaris-archive.sh` counts records, not lines.
- `polaris-restore.sh` restores the database's own settings when a setting a role carries in it cannot be set again, names that setting and exits 12; `polaris-backup.sh` names it when the backup is made.
- `polaris-restore.sh` keeps the application out while it replaces the database: it takes CONNECT on the target from `polaris_app` and PUBLIC, ends the application's sessions, one that is still starting included, and exits 13 when it cannot.
- `polaris-restore.sh` restores a target one run at a time: a run that finds another at work there, or what a killed one left at work, changes nothing and exits 13; one whose own session there was ended does not give CONNECT back.
- `polaris-restore.sh` gives CONNECT back as it was when it ends before `pg_restore` has begun, and after that only when every check has passed; `polaris_app` then has it also when it had none before. Otherwise it takes CONNECT again and ends the application's sessions, and the last lines say that the application stays out and print the statements that let it in; when it cannot, they say to stop the application.
- `polaris-restore.sh` acts on HUP, INT and TERM while `pg_restore` replaces the target, too: it ends its own session there and stops. It names the other sessions in the target before it replaces anything. `--help` prints its whole text.
- The queries of `polaris-restore.sh`, and `polaris-backup.sh`'s reading of the database's settings, resolve every name in PostgreSQL's own catalog (`search_path` is `pg_catalog, pg_temp`), whatever the target's public schema holds.
- `polaris-restore.sh` exits 7 when a table, view, sequence or routine of the backup was not replaced, a table's rows were not loaded, or a constraint, index or trigger of the backup is missing.
- `polaris-restore.sh` puts back the default privileges `polaris_app` set for the objects it creates itself, and says so; any other role's database-wide default privileges are refused.
- `polaris-restore.sh` ends with the look `polaris-migrate.sh` takes at the schema `public`: where something in it is not its owner's, it names it, with what to do about it and as which role, keeps the application out, exits 14 and prints the two `polaris-migrate.sh` commands that let it in after that. A complete restore says when PUBLIC or `polaris_app` may create in `public`. `--target=docker-stack` beside the name of a database other than `polaris` is refused.
- `polaris-id`, `polaris-doctor.sh` and `polaris-deploy.sh` print control characters and bidirectional marks in a value from the database or the app as escapes; JSON output is as before. The doctor reports a health answer it cannot read as a failure.
- A WebAuthn deadline set for an operator is enforced at sign-in, as it is for an admin: after it, an operator with no enrolled key is refused. Before upgrading, list the accounts it will bind: `SELECT username, webauthn_required_after FROM AppUser WHERE role = 'operator' AND webauthn_required_after IS NOT NULL`.
- The reference card reader (`polaris_card/verifier_device.py`) accepts a credential status only when it names the card that was read. Offline, it also has to be signed by a key of the authority the card names: `VerifierDevice` takes these keys as `status_keys`, and without them no offline status is accepted. Online, the answer has to carry `decision` `accept` and `currently_authoritative` `true`. Given both, both have to hold.
- The database's rules rest on the schema's own objects: every trigger function names its search path, only its owner may execute it, and one that runs as its owner fires only on the schema's own tables (migration 2026-12-23-020).
- The records of changes to agencies, operators and relying parties and the enrollment log are written by their recorders, as the owner; the application role holds no INSERT, UPDATE or DELETE on them.
- The application role creates an authority without a key: of `Agency` it may insert the name, type, jurisdiction and authorization level and no other column (migration 2026-12-24-010).
- A deploy changes the application role's rights in one transaction (`09_grants.sql`).
- Once a recovery request is decided, the accounts recorded for its biometric check and its sworn statement stay as they are.
- Neither PUBLIC nor the application role creates in the schema `public`, what stands there belongs to the owner of the tables (`console_read` alone to `polaris_console_reader`), and every trigger on the tables calls one of the owner's functions there: an upgrade and a deploy take the right to create, wait for the transactions open then (`POLARIS_MIGRATE_OPEN_TRANSACTIONS_TIMEOUT`, 60 seconds), and stop where something else stands, naming the statement that settles it; `polaris-db-init.sh` refuses such a database.
- The look at the schema `public` names a range type with its functions and its multirange type, and stops at a constraint, an index, a default, a policy, a view or a trigger that uses a type another role made. Its statement moves what it names to a schema it creates each time: `polaris_set_aside`, then `polaris_set_aside_2`, and so on.
- `polaris-migrate.sh` runs every file with the search path `public`, and `--sync-objects` writes every trigger function and trigger.
- polaris-verify derives a presentation's `pairwise_handle` from its credential: from the holder key when the holder proof is `proved`, else from the `token_value`, with or without a zero-knowledge proof beside it. An agent grant has a handle only when `principal_bound` is true, there and in both SDKs' conformance adapters (conformance case `agent-grant-use-principal-binding-of-another`).
- polaris-verify reads a relying party's trust list in every form of the foreign-credential decision (the credential, the credential with a status bundle, the zero-knowledge proof), and both SDKs in the one form they have, the credential: a credential whose issuer key the list gives as compromised is refused (WIRE-SPEC section 4, rule 4).
- In those decisions a key the list gives as compromised vouches for nobody, whether it signed the manifest or the attestation in it; another authority the relying party trusts may vouch in its place.
- Those decisions refuse on a trust list that is not authentic, fresh and signed by a trusted anchor, on one with an entry whose key cannot be read, and on a key whose status word is outside the vocabulary.
- `key_status_at` in polaris-verify reads every entry of a trust list that carries the key, in whatever order they stand, and each entry's instants, whichever word of the vocabulary `status` carries beside them; an entry with any other word gives the key as `unknown` at every instant at which it does not give it as compromised (WIRE-SPEC 3.19).
- polaris-verify and both SDKs count an instant of a listed key that is stated and cannot be read against the key: a compromise at every instant, a retirement from the registration on, and no registration (WIRE-SPEC 3.19).
- polaris-verify `verify_signed_document`, given a trust list, judges the signer's key and each timestamp authority's key as that authority uses it: a compromise counts from any entry, a retirement from the entries with exactly that authority's name in whatever order they stand, and from any entry when none has it (WIRE-SPEC 3.12).
- polaris-verify `verify_signed_document` counts each timestamp at its own instant: a document is valid long term at the earliest instant of one of its timestamps by which the quorum of different authorities, and an anchored timestamp where one is asked for, have stamped it, and at which the signer's evidence holds. `ltv.instant` is that instant and can differ from the first timestamp's; the order of the timestamps decides nothing (WIRE-SPEC 3.12).
- polaris-verify `verify_signed_document`, given a trust list, judges each timestamp authority's key at the instant its own timestamp states, and counts two keys that the list gives one authority as one voice toward `timestamp_quorum` (WIRE-SPEC 3.12).
- polaris-verify `verify_signed_document`, given a trust list, counts a timestamp under any key that the list gives to the signer's authority as the signer's own: it is neither the independent timestamp that long-term validity requires, nor the anchored one, nor a voice toward `timestamp_quorum`. Without a list the signing key alone is the signer's (WIRE-SPEC 3.12).
- polaris-verify `verify_signed_document` counts no timestamp that states an instant more than five minutes before the document's own `signed_at`, and that timestamp's entry in `ltv.timestamps` says so. A `signed_at` that is absent or states no instant is not compared (WIRE-SPEC 3.12).
- polaris-verify `verify_signed_document` gives no long-term validity on a trust list that is not authentic, fresh and signed by a trusted anchor, or that has an entry whose key cannot be read, and its note says why (WIRE-SPEC 3.12).
- The package publishing tools use docutils 0.23.1, which fixes GHSA-c3cf-rq9c-2hg9 and GHSA-v94f-35v7-v735.
- The release workflows install cosign 3.1.6, the release GHSA-8984-84r5-8mvx names as patched (`cosign verify` did not require an attestation with the predicate type `cosign sign` generates): each sigstore/cosign-installer step, still pinned to 881c63bd, passes `cosign-release: v3.1.6` (its default is 3.1.5). The verification instructions (docs/operator/VERIFY-RELEASE.md, the polaris-oid4vp image README) ask for cosign 3.1.6 or later.
- The HA profile's etcd image (`polaris-etcd`) builds etcd 3.6.18, which fixes an RBAC authorization bypass: a request whose range_end was non-nil and zero-length was treated as an open-ended range, though the user was authorized for a single key (etcd-io/etcd#22867).
- The observability overlay's probe exporter (blackbox_exporter) moves from 0.29.1 to 0.30.0, which fixes GO-2026-6888 (brotli) and GO-2026-6278 (gorilla/websocket, a weak mask key in WebSocket probes).
- Caddy, etcd, etcdctl and gosu are built with Go 1.27.5, which fixes GO-2026-7037, 7038, 7039, 7049, 7051 and 7052 in the Go standard library (media type and multipart parsing, encoding/json errors, HTTP/2 connections pooled through an HTTPS proxy, IDNA processing, reverse-proxy trailers); the etcd and gosu builds fail unless their binaries report Go 1.27.5 or later. The TLS edge image (`polaris-caddy`) raises golang.org/x/net to v0.64.0 (GO-2026-7051 and 7052) and golang.org/x/crypto to v0.60.0, the release x/net v0.64.0 requires; the etcd image links x/net v0.64.0 in etcd and etcdctl.
- vex.openvex.json states `polaris-caddy` not affected by GO-2026-6810, 6811, 6812 and 6813 (go-jose v3, which has no fixed release): no go-jose v3 code ran in the edge configurations the image ships with under a coverage build, and `scripts/test_caddy_vex_premise.py` fails when a shipped configuration gains `acme_server` or `on_demand`.
- Caddy, etcd, etcdctl and gosu are built with Go 1.27.4, which fixes CVE-2026-97054 (GO-2026-6859: an HTTP/1 server could crash when a request body limit was exceeded).
- The exchange gateway forwards only to the upstream its operator configured: it follows no redirect, and a redirect, an answer over the request size limit (refused without being read to its end) or one shorter than its declared length is the documented `502 upstream_unavailable` (rp_api.py).
- The responder-signed mint and holder-signing routes spend their per-principal rate limits (`exmint:` per authority, `sign:` per credential) only after the caller authenticates, so an unauthenticated caller can no longer fill a named authority's or credential's bucket and deny it the route until the limit resets (rp_api.py).
- pyasn1 moves to 0.6.5, which fixes four advisories against 0.6.4, each quadratic CPU use while decoding crafted BER input: schemaless containers (GHSA-fm9c-5rcf-2q5p), constructed strings and indefinite-length ANY (GHSA-9m75-vc3g-4x39), constructed BIT STRING (GHSA-2qm8-x737-gmw5) and binary REAL (GHSA-mm57-4v3p-rchx).
- OpenTelemetry moves to 1.45.2, with its instrumentations at 0.66b2: opentelemetry-api before 1.45.1 parses an inbound `tracestate` header in time quadratic in its length (GHSA-xcq7-p3pf-p88h), and every version through 1.45.1 does the same with `traceparent` (GHSA-mf5v-w3w3-f6cg). Polaris reaches those parsers only with tracing on (`POLARIS_OTEL`) behind a trusted proxy (`POLARIS_TRUST_PROXY`).
- The database image's Patroni moves dnspython to 2.9.2, which fixes GHSA-vvf4-9x63-8xvv (excessive memory and CPU use) against 2.9.1.
- The connection pooler's image moves to alpine 3.25, and with it pgbouncer from 1.25.2 to 1.26.1, which fixes CVE-2026-19888, CVE-2026-6668 and CVE-2026-6669 (fixed in 1.26.0) and CVE-2026-107348, CVE-2026-107349 and CVE-2026-107350 (fixed in 1.26.1).
- The OpenTimestamps tools in lab/strategy/013 install GitPython 3.2.1, the release GHSA-83vg-56qc-22m7 names as patched: GitPython 3.2.0 and earlier validate a submodule's `.git` path only after cloning into it, and 3.2.0 came in through opentimestamps-client. Dependabot now reads the hash-pinned requirements in lab/strategy/013, lab/strategy/007 and lab/interop/mdoc, which it did not before. lab/strategy/007's gate image moves to cryptography 50.0.2 and pycparser 3.11, the product's pins: its header said it pinned what the product does, and it had been left at 50.0.1 and 3.0. Lab only; no product change.
- The lab's Credo and cheqd walks move body-parser to 2.4.0, fast-uri to 3.1.9, undici to 6.29.1 and zod to 4.6.7 (qs follows to 6.16.1), and the publish toolchain and lab/interop's build set move setuptools to 84.1.0, and the CVE-scan job's tool set (.github/ci/audit.txt) moves filelock to 4.2.1, past the twelve advisories OSV-Scanner reports against them on main: eight against the npm packages (GHSA-27r3-jxmh-p828, GHSA-333x-w4r6-6crp, GHSA-w74x-v6f9-j3xg, GHSA-wjr9-j795-jxcr, GHSA-xhq7-xmqj-769h, GHSA-4qv8-2p9j-2685, GHSA-xjj6-f33q-929c, GHSA-mrhx-c7xc-m3w5), GHSA-xmj3-9gf7-h52w against setuptools, and GHSA-v4x8-3wr5-3wq8, GHSA-567q-5qvw-pf92 and GHSA-9vhv-jxww-xfm5 against filelock. The OSV job now also scans every file OSV-Scanner recognises in the tree, as Scorecard's Vulnerabilities check does, and audit.txt, whose name it does not recognise, so a finding in any of those files fails CI, not only the files an image installs. No product change.
- The lab's cheqd walk installs tar 8.0.2 through an npm override (its one dependent declares `^7.4.3`): the oldest release clear of the eighteen advisories published against tar 7.5.22 on 2026-12-01 and 2026-12-02.
- The ZK prover (polaris_zk) moves serde_json to 1.0.157, past the three advisories published against 1.0.154 on 2026-12-06: RUSTSEC-2026-0649 (deserializing RawValue from a map skips JSON validation) and RUSTSEC-2026-0650 (parsing a Value from untrusted input can overflow the stack), both fixed in 1.0.157, and RUSTSEC-2026-0659 (a `bool` map key can produce a non-UTF-8 error message), fixed in 1.0.156. anyhow moves to 1.0.105 in the same lockfile.
- The CVE-scan job's tool set (.github/ci/audit.txt) moves filelock to 4.3.0, past the thirty advisories OSV-Scanner reports against 4.2.1 (one fixed in 4.2.12, the rest in 4.3.0). No product change.
- polaris-sdk-python imports no module named `oqs` while a distribution named `oqs` is installed, or while no liboqs shared library loads from where liboqs-python 0.16.0 loads it (`OQS_INSTALL_PATH` or `~/_oqs`, and the system library path); an `oqs` import that exits or raises counts the same. liboqs, the optional second witness, is then absent, as when liboqs-python is not installed, and a verify call returns its verdict.
- A production deployment with real signing and no signing key configured booted and signed under a fresh keypair for each signature, which no key register, trust list or anchor file names. Production now refuses to start without a signing key that loads (the configuration contract names `POLARIS_PQC_SIGNING_KEY_FILE`), and the signer refuses a per-call key under `POLARIS_ENV=production`.
- The file custody driver refuses a signing key file that is not a regular file, that group or others can write, or that is in a directory they can write without the sticky bit (the directory holding the name and the one holding the file, which differ when the name is a symlink): whoever can write either can substitute the issuer key. In a sticky directory the name and the file must belong to root or to the app's user, since anyone who can write there can create the name before the key exists. The PKCS#11 PIN file is read under the same checks, and the wallet-copy key loader refuses a FIFO instead of waiting on it. Read bits are accepted, since the shipped modes need them (0644 inside the 0700 secrets directory under Compose, 0440 under Helm).
- polaris-verify refuses a Signed Tree Head whose `tree_size` is not a non-negative integer (`true`, `7.0`, a string, a negative number). The receipt and timestamp inclusion checks compared a proof's size with the head's by `!=`, so a head the log signed with `true` or `7.0` as its size was read as 1 or 7, and an inclusion proof was accepted under it.
- The TLS edge image (`polaris-caddy`) is built from Caddy 2.11.9, which fixes CVE-2026-55458 (GO-2026-6874: the reverse proxy passed hop-by-hop headers through), and compiles it with its builder's Go 1.27.4; the earlier builder's Go 1.26.8 standard library carries CVE-2026-56857 (CRITICAL, fixed in Go 1.26.9).
- GO-2026-6865 (klauspost/compress, a panic on two-block frames, fixed in v1.20.2): the TLS edge image raises compress to v1.20.2, and the etcd image builds etcd 3.6.18, which requires v1.20.2.
- GO-2026-6975 (go.opentelemetry.io/otel, allocation amplification in W3C baggage parsing) and GO-2026-6974 (otel/trace, otel/sdk and otel/sdk/log, an attribute value length limit bypass), both fixed in v1.47.0: the TLS edge image raises otel, otel/trace, otel/sdk and otel/sdk/log to v1.47.0, as Caddy 2.11.9 requires otel v1.46.0 and otel/sdk/log v0.22.0 and no Caddy release requires a fixed one yet, and the etcd image builds etcd 3.6.18, which requires otel v1.47.0.
- GO-2026-6278 (github.com/gorilla/websocket, a weak random source for the mask key, fixed after v1.5.3 only at upstream commit d67f41855da4): the etcd image builds etcd 3.6.18, which requires websocket at that commit, as no websocket tag carries the fix.
- Every Go binary in the images is built from pinned source: Caddy, etcd, etcdctl and gosu with Go 1.27.4. The HA profile's etcd image (`polaris-etcd`) builds etcd and etcdctl from the etcd v3.6.18 release source, which fixes CVE-2026-111943 (GO-2026-6809, crypto/x509) in the Go standard library compiled into both; it installed Alpine's etcd 3.6.11 package, built with Go 1.26.9. The etcd user keeps uid 100 and gid 101, so existing data volumes stay readable. The database image (`polaris-postgres`) replaces the base image's gosu 1.19, built with Go 1.24.6, with gosu 1.20 built from its release source, which fixes GO-2026-6686 (github.com/moby/sys/user v0.4.1) and the Go standard library vulnerabilities Trivy reported in the old binary; the two exceptions the old gosu needed, CVE-2025-68121 and CVE-2026-56857, leave `.trivyignore` and `vex.openvex.json`. The etcd and gosu sources are each checked against their release commit, and both builds fail unless their binaries report Go 1.27.4 or later. The TLS edge image (`polaris-caddy`) raises three Go modules compiled into Caddy 2.11.9 (golang.org/x/crypto, golang.org/x/net and compress) to the releases that fix the advisories against them, each a `--replace` floor in `polaris_web/Dockerfile.caddy` that only raises its module, and keeps its symbol table, so govulncheck reads the binary at symbol level.
- The image CVE scan also reads every Go binary in the five images with govulncheck v1.9.0 in binary mode, and fails on a binary without its symbol table, on a module in it that govulncheck does not look up (a replace to a directory, or a version that is not semver), and on a vulnerable function or package that no `vex.openvex.json` statement answers for that image (`scripts/polaris-govulncheck-gate.py`). A finding is answered only by a single statement with status `not_affected` and a justification allowed at the level found: `vulnerable_code_not_present` answers a vulnerable package, not a vulnerable function in the binary.
- Revocation-feed input in polaris-sdk-python and polaris-sdk-ts.
- Federation-manifest input in polaris-sdk-python and polaris-sdk-ts.
- polaris-verify `verify_cross_authority_zk` (`--zk-proof`) applies the trust-edge rule `verify_cross_authority` applies: an edge whose signature does not verify, or whose signing key is not an active anchor of the manifest carrying it, is refused (it was counted), and the verdict reports `attestation_signed`. `require_signed_attestation`, and `--require-signed-attestation` on the command line, refuse an unsigned edge; by default every verifier still accepts version 1's unsigned edges, and the plain `--zk-proof` output says when it accepted one.
- polaris-verify, polaris-sdk-python and polaris-sdk-ts: `verify_exchange_request` and `verify_exchange_receipt` (`verifyExchangeRequest`, `verifyExchangeReceipt`) apply the same trust-edge rule: a badly signed edge, or one whose signing key is not an active anchor of the manifest carrying it, no longer authorizes the requester, and the verdict reports `attestation_signed` (`attestationSigned`).
- polaris-verify `verify_agent_grant` reads two signed fields it ignored: with `expected_context` (`--context` beside `--agent-grant`) a grant naming another context is not usable (`context_matches`), and an agent proof dated outside the grant's window, or more than 60 seconds ahead of the clock, proves nothing.
- polaris-sdk-python `grant_in_context` and polaris-sdk-ts `grantInContext` read a grant's signed `context_id`: called with the service's own context, they answer false for a grant its holder scoped to another context, as polaris-verify's `expected_context` does. The conformance contract asks it of a grant in use (`expected_context`, answered as `context_matches`; 3 cases, since 1.1.0), and WIRE-SPEC 3.17 states the rule.
- Dependency floors raised to releases clear of published advisories (OSV, 2026-10-15): `cryptography>=50.0.0` in polaris-oid4vp (was 42), polaris-sdk-python and the polaris-verify `[cryptography]` extra (were 48); `werkzeug>=3.1.9` in the polaris-id-cli `[user-mgmt]` extra (was 3.0). A checked table holds each floor.
- The application and database images install certifi 2026.10.19 (was 2026.7.22), clear of GHSA-6q48-6c7w-9gw2 (PYSEC-2026-4320); the CI audit and publishing tool sets pin it too.
- polaris-verify: in every release to date the `oqs` extra named PyPI's `oqs`, an unrelated project; it now names `liboqs-python`. In polaris-verify and polaris-sdk-python, a module named `oqs` that lacks liboqs's `Signature` now counts as absent. Before, its witness voted every genuine credential invalid, `--pqc-provider oqs` started, and `auto` chose it.
- polaris-verify imports no module named `oqs` while a distribution named `oqs` is installed, or while no liboqs shared library loads from where liboqs-python 0.16.0 loads it (`OQS_INSTALL_PATH` or `~/_oqs`, and the system library path); an `oqs` import that exits counts the same. liboqs is then absent: `auto` goes on to cryptography, and `--pqc-provider oqs` refuses to start, naming the places looked or the repair (`pip uninstall oqs`, then `pip install --force-reinstall --no-deps liboqs-python`).
- polaris-oid4vp: an accepted presentation's `redirect_uri` now carries a fresh 128-bit `response_code` (OpenID4VP 1.0 section 8.2), and `Verifier.redeem` gives that request's verdict once, for that code. Before, every accepted response got the same fixed URI, so in a same-device `direct_post` flow nothing told the browser the wallet returned to from any other browser waiting on a result. Injecting a response into another request was already refused. `serve`'s `/done` page now answers only the redirect's own code, and a cross-device flow can answer `{}` with no redirect (`redirect=False`), as the check-in example now does. Upgrading to 1.1.0 is not enough on its own: a same-device integrator shows a result only through `Verifier.redeem(response_code, state=...)`, to the browser that presents the redirect's code (the package README, "Who sees the result").
- polaris-oid4vp: issuer binding compares DNS names as ASCII only, and an issuer's x5c leaf naming a non-ASCII DNS host is refused, whether or not the credential carries an `iss`.
- polaris-oid4vp: an issuer's x5c leaf carrying a critical extension the verifier does not process is refused (RFC 5280 section 4.2), as a CA certificate already was, and name constraints stated by the trust anchor or a CA in the chain are now applied to the DNS and URI names beneath them (section 4.2.1.10), in their plain spelling only (a trailing dot or a `%` escape is refused under a constraint); a CA constraining any other name form is refused.
- polaris-sdk-python and polaris-sdk-ts: the online status check requires an `https` issuer URL (`allow_insecure_http=True` / `allowInsecureHttp: true` admits `http` for a local test issuer) and follows no redirect. Before, an `http` URL sent the client secret and bearer in the clear, and the Python SDK re-sent them to whatever host a redirect named.
- polaris-oid4vp: a request now closes only on a presentation it accepts. Before, a response it refused closed it: any response encrypted to the request's key, which anyone who saw the request can fetch (one carrying only the `state` sufficed), and an authentic presentation refused for its claims or as revoked, so the holder's own presentation was then refused as a replay.
- polaris-oid4vp: `Verifier.handle_direct_post` measures an encrypted response before it decodes it: a token longer than any response within these limits is refused before a request's key is tried, each segment before it is base64url-decoded, and the protected header (64 KiB) and decrypted body (1 MiB) before they are parsed; NaN and Infinity in either are refused, as in every SD-JWT document. `serve` caps a posted body at 1 MiB before it reaches the verifier, as it did in 1.0.0.
- polaris-oid4vp: a posted `wallet_nonce` is held to 1 to 1024 printable ASCII characters before a request object is signed for it; any other gets 400 from `serve` and None from `Verifier.request_object`.
- polaris-oid4vp: a refusal's reason is at most 512 characters, its cut note included, where the library makes it: a presentation's verdict, `verify_response`'s `problem` and response refusals, a status list verdict and a credential's revocation record. `serve` and `verdict` do not cut that reason again, so its note keeps the full length.
- The operator application's record of reads (`AuditAccessLog`): pages that returned rows of the four audit-tracked tables without recording the read now record it, a read whose record cannot be written is no longer returned, and the SQL console no longer returns those rows or any count: a count cell can be one event, and counts are read on the Atlas, which withholds a small one.
- The health answers no longer name the signing key, and the shipped edges (the Caddyfile and the Helm chart's) answer `/api/health`, `/api/health/ready` and `/api/health/live` only to `POLARIS_METRICS_ALLOW` (`edge.metricsAllow`), as they do the metrics surfaces; probes and checks read them at the app's own address.
- The rate limiter's Redis persists nothing in the compose stack or the chart (no append-only file, `--save ""`, `/data` in memory). It wrote an append-only file, so a sign-in through the auth broker left the credential-hash prefix, both client IPs and the client_id on disk after the counters expired, against auth-broker.md's "no record of who authenticated where". The upgrade needs one step: delete the old Redis volume (OPERATIONS.md, "Upgrading across the Redis persistence change").
- CI pins by digest the fifteen container image references in its run steps, and in the scripts they call, that named only a tag, and `check_supply_chain_pins` now reads those steps and scripts: a workflow's copy of an image that a Dockerfile or compose file pins must carry the same digest, so a Dependabot update cannot leave it behind. The six drills' `python:3.12-alpine` and every `alpine:3.24` pin, scripts/polaris-deploy.sh's included, now name one digest each.
- Log-head verification defaults in polaris-verify, polaris-sdk-python and polaris-sdk-ts.
- Long-term validation of signed documents in polaris-verify.
- Offline presentation defaults in polaris-verify.
- Anonymity-set verification in polaris-verify and the holder wallet.
- polaris-sdk-python and polaris-sdk-ts: a fix to the generic signed-artifact check.
- polaris-verify's `oqs` extra requires liboqs-python 0.16.0.2 or later, and the server's lock (`polaris_web/requirements-pqc.txt`) pins 0.16.0.2: the release that fixes GHSA-w696-4vrr-x6x3.
- polaris-oid4vp `serve` writes its operator log lines as printable ASCII: the characters of a request line or a refusal, control characters among them, no longer reach the log as they came.
- polaris-oid4vp `serve`: under TLS, one connection that has sent nothing no longer keeps `serve` from answering every other caller (GHSA-rmmj-pwmh-jm5j).
- polaris-oid4vp `serve` and `verdict` write at most 512 characters of the reason for refusing a presentation, and its full length when it is cut, on the lines they print and in `serve`'s `--result` file (GHSA-hfvc-qh8w-chp8).
- polaris-oid4vp (`--experimental`): mdoc decoding refuses as `malformed` a DeviceResponse over 512 KiB, and each CBOR decode refuses arrays, maps and tags nested more than 32 deep, an array or map whose head states more than 1024 entries, and more than 4096 data items, under the check of the part it reads: `malformed` for the DeviceResponse itself. polaris-verify: mdoc decoding is hardened.
- polaris-oid4vp, mdoc verification (experimental and off by default): an mDL whose document signer certificate and IACA do not name the same countryName, or whose document signer does not name the IACA's stateOrProvinceName where the IACA carries one, is refused as `issuer_key`, and one whose disclosed `issuing_country` is not its document signer's countryName, or whose `issuing_jurisdiction` is not its document signer's stateOrProvinceName where the signer carries one, as `issuing_authority` (ISO/IEC 18013-5 9.3.3 and 7.2.1).
- polaris-oid4vp `serve --control-token-file`, on Linux and macOS, refuses a token file with any permission for others (0600, or 0640 for its group), and the README's recipe makes the file private (GHSA-v4q3-vxp6-5jj4).
- polaris-oid4vp `keygen` and `serve` name 127.0.0.1 when no `--host` is given, the address the listener binds by default, where they named localhost, and `keygen` writes an address into its certificates as an IP address. Under TLS and without `--public-base-url`, `serve` refuses to start (exit 2) on a listener certificate whose subjectAltName does not name the host of the origin it prints, such as one an earlier `keygen` made with no `--host`, and names the `keygen` command that makes one.
- polaris-oid4vp: an SD-JWT VC whose own `aud`, read after its disclosures, does not name the verifier (a string other than the request's audience, or anything but a list of strings holding it) is refused as `credential_audience`, as RFC 9901 section 7.1 step 6 and RFC 7519 section 4.1.3 require.
- polaris-oid4vp: a Token Status List that states neither `ttl` nor `exp`, judged with no caller bound, is not `fresh`, so `require_status` refuses it as `status_required` and names it unbounded; a list signed long ago and served again by the status host, its cache or the network was accepted as fresh. `serve` and `verdict` take `--status-max-age SECONDS`, the bound `make_resolver` passes as `max_age_seconds`, and under `require_status` a resolver's answer that does not state `fresh` true is refused.
- The verification form checks a duress code before it judges the form: a verification refused for the trust, the credential's state or date, or the use records the signal too, and is answered as it is for any other code.
- `POST /api/duress/record` is for the admin role; an operator's signal goes through the verification form.

### Fixed
- The laptop stack's database no longer archives its log to a program its image does not have, which kept every segment on the disk.
- `/api/health` records the time of its database probe in the latency histogram the database objective in docs/operator/SLOS.md reads.
- The sample data's trust attestations, device bindings and zero-knowledge epoch end in 2035; they ended in January and February 2027. A sample database loaded earlier keeps its dates until it is loaded again.
- The trace dashboard lists its traces, and docs/operator/RUNBOOKS.md sends pages to PagerDuty, Slack and Teams through Alertmanager's own blocks.
- The restore guide and `polaris-restore.sh` no longer tell you to run the SQL self-tests on the restored database: they write sample records and purge old audit records. If you ran them on a restored database, the backup still holds the purged records; restoring it again drops what was written since.
- A new database allowed verification and operator sign-in records to be purged after 730 days, not the 1825 that docs/design/retention.md gives a fresh database: a self-test in the schema load left its own rule in force. `polaris-id retention-show` shows the rule of an existing database; if nobody chose 730 days, `polaris-id retention-set --actor-user-id=ID --template=STANDARD-5Y` sets the shipped one.
- `POST /api/v1/holder-binding` signs `active` only while the holder key is live and the credential is ACTIVE and not past its expiry date, and `revoked` otherwise. WIRE-SPEC 3.15 and 3.17 say so, and that a binding counts until its window ends.
- What `POST /api/v1/holder-binding`, `/api/v1/mdoc` and `/api/v1/verifiable-credential` sign about an ACTIVE credential ends no later than 00:00Z after its last valid day, as the status assertion does. WIRE-SPEC 3.5, 3.15 and 3.17 say so for the assertion and the binding.
- `POST /api/v1/holder-binding` answers `no-store`, as the status assertion does.
- When a Redis call fails, the rate limiter's error line names the kind of counter, the part of its key before the first colon, and nothing after it. API.md and openapi.yaml say how long the limiter's counters live, and docs/design/auth-broker.md what the consumed-code register holds.
- WIRE-SPEC 3.15 and 3.17, docs/design/holder-side-keys.md, the verifier's comments and the wallet's say what the nonce in a holder proof and an agent proof does: a verifier that issued another value refuses the proof.
- WIRE-SPEC 3.17 defines an agent grant's two limits: `max_uses` is how many times the grant may be used, and `max_amount` is the largest number one action may carry, in that action's own unit.
- The reference card reader (`polaris_card/verifier_device.py`) takes a card as authentic only when every issuer signature on it was checked and verified. `decide` takes the check for the ML-DSA-65 signature as `verify_card_signature_pq`, beside `verify_card_signature` for the P-256 one, and refuses a card with a signature it was given no check for, with `require_pq` or without it. `verify_card` applies the same rule, and `personalize` takes the second check as `issuer_verify_pq`.
- When `polaris-generate-secrets.sh` makes the signing key in a container of the app's image, the container runs with Docker's log driver `none`, so the script is the only reader of what it prints.
- `polaris-reconcile-restore.py` reads `--target-time` once, as an instant: its offset counts in every comparison, and a time with no offset is UTC. It takes one form, a date, a time and an offset as in `2026-05-14 03:14:00+00`, and refuses every other with exit 2, a zone's name such as `UTC` included.
- `polaris-pilot.sh report` and `winddown` run as the owner of the schema and refuse any other role before they read or revoke anything, so the report names every table that refers to a participant.
- `polaris-id transparency-report` leaves a row whose date no quarter can hold out of every figure and says how many there are (`rows_left_out_for_their_date` in the JSON). The CLI shows a date outside the years 1 to 9999 as the nearest one inside them.
- The Helm chart named the signing key file whatever the custody driver, so with `pkcs11` or `awskms` and no key file the app refused to start, and no value could mount the token's PIN or a credentials file. With either driver set in `app.extraEnv` the chart now names and mounts no key file, and `app.extraVolumes` and `app.extraVolumeMounts` carry what the driver reads; docs/operator/KUBERNETES.md has the values for both.
- docs/operator/KUBERNETES.md gave `helm upgrade --reuse-values` with `images.app` alone, which kept every other image of the old release and ran its migrations, not the new release's. It now gives `--reset-then-reuse-values` with all four self-built images; if you upgraded the old way, run the new command.
- `polaris-id revoke` offers the reasons a revocation is published under (`COMPROMISED`, `LOST`, `STOLEN`, `SUPERSEDED`, `ADMINISTRATIVE`, `DEATH`) and ends the credential with each of them. The names the database does not know (`COMPROMISE`, `POLICY_VIOLATION`, `FRAUD_DETECTED`, `INDIVIDUAL_REQUEST`) are gone.
- The page that edits an authority hands its justification and the signed-in account to the database, so a higher level, another jurisdiction or another type is saved and recorded with them. Without a reason the page says that one is needed.
- `polaris-secrets.sh seal` seals a value before it changes the sealed store, so a sealing that fails leaves the store as it was. With `--only`, which a rotation uses, the store unseals wherever the run is stopped, to the previous value or the new one.
- Where an authority has no first line in `AgencyEvent`, `polaris-migrate.sh --sync-objects` writes one, marked `backfill`, and names the authority in a warning.
- `polaris-restore-verify.sh` compares the schema's own append-only tables over the whole window it was asked for: it waits for the transactions older than the window's end, and it fails when one stays open or when no row was read.
- `polaris-migrate.sh` runs each migration file once and reports that run: where it says that a migration or a revert failed, the database is as it was and nothing is recorded.
- `polaris-migrate.sh --down` says why it stops when the registry cannot be read for a migration, or records a name that is no migration's; it reverts nothing more.
- polaris-verify `verify_presentation`, given a `verifier_scope`, reads a zero-knowledge proof's `public_inputs` only when it is an object, and `pairwise_handle` in polaris-verify and polaris-sdk-python and `pairwiseHandle` in polaris-sdk-ts give no handle for text that has no UTF-8 encoding (an unpaired surrogate).
- polaris-verify `verify_pack`, polaris-sdk-python `verify_authenticity` and polaris-sdk-ts `verifyAuthenticity`, and every decision they make about a pack inside something else, refuse a pack that states a `format` other than `polaris-authenticity-pack/1` (WIRE-SPEC section 6); a pack that states none is read as version 1, and two conformance cases hold both.
- `POST /api/v1/verify` and the seven other routes that take a credential as possession read the `format` a body states: another major of `polaris-authenticity-pack` answers `400 unsupported_format_version` and any other value `400 invalid_request` (WIRE-SPEC section 6); a body that states none is read as version 1.
- polaris-sdk-python `verify_presentation` and polaris-sdk-ts `verifyPresentation` refuse a stated format other than `polaris-presentation/1` beside a `credential`, as polaris-verify does; one that states none is still read, which polaris-verify refuses.
- polaris-sdk-python and polaris-sdk-ts: a presentation's verdict names the credential it decided on (`token_value`, `tokenValue`).
- polaris-verify, polaris-sdk-python and polaris-sdk-ts refuse a presentation that states a `token_value` other than its credential's, or one beside no credential, with the reason `the presentation names another token_value than its credential` (WIRE-SPEC 3.18); polaris-verify reports the correlation of such a presentation as `exposed`. scripts/polaris-relying-party.py refuses the same, and a stated format other than `polaris-presentation/1`, before it asks for a status.
- docs/reference/openapi.yaml describes the request bodies `POST /api/v1/mdoc`, `/api/v1/verifiable-credential` and `/api/v1/sign/{agency_id}/holder` take, the credential's two fields with the route's own beside them, and the whole pack as a body wherever a credential is presented as possession.
- polaris-verify `--pack` and `--verify-dir` answer a pack whose `format` no artifact has, another major of the pack's included, with the library's verdict (`not a polaris-authenticity-pack/1`, exit 2), and `--verify-dir` holds it to the vector's expectation.
- The project site's header keeps its height when the pointer reaches a link, and the navigation has its own room on an upright tablet. A browser that takes the graphics away no longer moves the page under a reader or leaves the card's place empty.
- Refreshing the project site puts back what was on the screen, in the same place, without a flash of older artwork. Smoke behind the pointer drifts out through a click or a drag, and a shared link shows one preview picture.
- The algorithm registry and documentation now name FIPS 206 as in development, as NIST's standardization page does; migration 2026-12-18-001.
- The issuer design record said the wallet-copy key signs only copies; it also signs their status lists, as the code always has.
- docs/reference/DATA-MODEL.md and docs/operator/PRIVACY.md named columns the schema does not have and left out others; both now follow the schema, and the privacy page lists each stored personal field with its retention. Records of where each constraint is enforced, of the hardware-key deadline a new administrator gets, of the chart's replicas, zones and volumes, and of trusted-referee vouching now say what the code does.

- polaris-oid4vp: `serve` listens with a backlog of 128, not socketserver's 5, so a burst of control starts up to the 64 outstanding it promises to answer is answered (`201`, then `429`); on macOS a burst of 16 lost 3 to 11 to a reset connection.
- The HA profile's etcd image (`polaris-etcd`) builds again. busybox 1.37.0-r32, which its package upgrade installs, adds a `klogd` account at uid 100 and gid 101, the ids the etcd account keeps so data volumes earlier images wrote stay readable; the etcd account is now made before the upgrade, `klogd` takes the next free ids, and a base that already carries `klogd` gives those two back first.
- Negative vectors 0.7.1 (lab/interop/negative-vectors/vectors.json): `disclosed-status-sub-claim` and `status-sd-withheld`, whose credentials name a status list, now carry that list (`accept-status-list`'s) and the `status-required` policy, so a verifier that checks status on every credential accepts their repaired twins; every other vector and every presentation is unchanged. A test requires a served list wherever a credential names one. Reported by LimogiAI.
- polaris-oid4vp: a response whose request's lifetime ends while it is judged or decrypted is refused, an encrypted error response included, and the log names the lifetime rather than a replay; the answer compares the request's age with its lifetime, as the expiry sweep does.
- mdoc negative vectors 0.2.0 (lab/interop/negative-vectors/mdoc-vectors.json): the controls' document signer certificate is valid for 394 days, inside the 457 days ISO/IEC 18013-5:2021 Annex B Table B.3 allows; in 0.1.0 it was valid for 1461 days, so a verifier that holds the profile refused the controls. `make_mdoc_vectors.py --document-signer-days N` makes another validity, up to 457.
- mdoc negative vectors 0.3.0 (lab/interop/negative-vectors/mdoc-vectors.json): the IACA and document signer certificates carry serial numbers of 71 bits of CSPRNG output, each drawn once and fixed in `make_mdoc_vectors.py` so the set stays reproducible, as ISO/IEC 18013-5:2021 Annex B Tables B.1 and B.3 ask (shall: at least 63 bits of CSPRNG output; should: at least 71); in 0.2.0 they were 1 and 2.
- mdoc negative vectors 0.3.0 (lab/interop/negative-vectors/mdoc-vectors.json): each request names, in its DCQL `claims`, the elements its response discloses. In 0.2.0 both controls and 29 twins asked for no claims and disclosed family_name, given_name and birth_date, which OpenID4VP 1.0 6.4.1 reads as asking for none, so a verifier that checks 6.4, as 8.6 directs, refused them. The responses change only in their two certificates, as above.
- mdoc negative vectors 0.3.1 (lab/interop/negative-vectors/mdoc-vectors.json): every ISO/IEC 18013-5 clause a vector cites is checked against ISO/IEC 18013-5:2021, not quoted, its ref naming that edition and its text the clause's heading there. Of the twelve numbers 0.3.0 marked inferred, three stand (9.1.3, and 9.3.1 twice); 9.1.3.6, 9.1.3.4 and 9.1.2.4 number the three cited without one; 9.1.2.5 replaces 12.3.5 four times and Table 21 replaces Table 16, numbers of a draft of the second edition; and 12.8.1, that draft's number for a step of 9.3.1, is dropped. `md-devicesigned-unauthorized-ns` cites 9.1.2.4 for KeyAuthorizations, where it cited 12.3.4. Every id, class, verdict and presentation is that of 0.3.0.
- lab/interop/mdoc: the README and `verify_mdoc.py` name ISO/IEC 18013-5:2021 Annex B Table B.3, the document signer certificate, for its SubjectKeyIdentifier and id-mdl-ds extended key usage, where they named tables B.2 and B.4 (a documentation disagreement, fixed).
- polaris-oid4vp: the refusal reason for a disclosure that is not an array names its JSON kind and no longer prints its value (GHSA-hfvc-qh8w-chp8).
- polaris-oid4vp `keygen` creates each private key with mode 0600 from its first byte, and a second run replaces a key rather than writing through a link at its path.
- On Safari the site's gold headline word no longer shows before it is typed.
- On an iPhone the project site's closing scene, its line and its button stand still while the page scrolls. They moved up and down by a point or two at nearly every frame.
- Certificate chain handling in the OpenID4VP verifier (polaris-oid4vp).
- Negative vectors 0.4.1 (lab/interop/negative-vectors): the intermediate of `x5c-intermediate-not-ca` carries its siblings' key usage (keyCertSign, cRLSign), so cA FALSE is its one defect; in 0.4.0 it also had no keyCertSign, and a verifier that checks key usage first refused it for that. Reported by an outside verifier's run of the set. Its id and verdict are unchanged, and the other 36 vectors are byte for byte those of 0.4.0. A test now holds each `x5c` vector's chain to the property it names, against its control's, certificate by certificate. Lab only; no product change.
- `scripts/polaris-dev-tunnel.sh` stops its cloudflared tunnel and the verifier and deletes the tunnel's log when the verifier returns (`--once` returns after one presentation), on Ctrl-C and on a TERM, as its help says; it exits with the verifier's status. Before, the verifier ran under `exec`, the cleanup never ran and the tunnel kept running: stop any `cloudflared tunnel --url http://localhost:<port>` that an earlier run left.
- The Python SDK refuses a trust list, registry or federation manifest whose signed key collection is not a list, and `verify_cross_authority` reads a manifest whose `attestations` is not a list as naming no edge, as the TypeScript SDK does.
- Both reference SDKs answer `fresh` false, with a note, for an artifact, status assertion or ID token whose signed `issued_at` or `expires_at` (the ID token's `iat` or `exp`) is not an instant (WIRE-SPEC 2.2). `fresh` stays null for a format that signs no window and for a caller's clock that does not parse.
- `agent_proof_proves` (Python) and `agentProofProves` (TypeScript) take `now` and prove an agent only by a proof whose `issued_at` falls inside the grant's `[issued_at, expires_at)` and at most 60 seconds ahead of that clock (WIRE-SPEC 3.17). The conformance contract asks it of a grant in use (5 cases, since 1.1.0).
- Both reference SDKs verify a `polaris-exchange-mint/1` statement without `algorithm` under the accepted parameter set its public-key length identifies, as the instance's mint route and polaris-verify do (WIRE-SPEC 3.8.1).
- polaris-verify `verify_signed_document` returns a verdict on long-term evidence of any JSON shape; an `ltv.timestamps` that is no list is read as no further timestamps.
- polaris-verify and the Python SDK refuse, with a note, a signed statement that is not JSON (WIRE-SPEC section 1, RFC 8259 section 6): one holding NaN, Infinity or an integer too long to write. polaris-verify's command line reads a file holding NaN or Infinity as input that is not JSON, as it reads any file that does not parse.
- polaris-verify's text output escapes control characters and lone surrogates in echoed fields, and writes a character its output cannot encode as a backslash escape, so such a field keeps the exit code the README gives.
- `PolarisAppDown` also fires when Prometheus finds no app target for two minutes, as when DNS discovery resolves neither colour. The new branch keeps the `job` label, so Alertmanager still mutes `PolarisAppInfoAbsent` under it.
- The stranger path's `lab/interop/waltid/setup.sh` can be run again on the same walt.id container after `polaris-oid4vp keygen` made new certificates. A second run left walt.id trusting the first TLS certificate (keytool refuses an alias that exists, and the error was discarded) and made its wallet on the first run's stores, so the wallet also held the first credential (with the certificate fixed, walt.id presented that one, and the verifier refused it under the new issuer key). Each run now replaces the trusted certificate and makes its wallet on stores of its own; a keytool or store error stops the run. docs/STRANGER-PATH.md is unchanged: removing the container before a second run stays the path it gives.
- The project site scopes five sentences to the documents behind them: recovery after total loss runs through three channels, one of them a witness from a second authority (it added "never by one operator", which a holder of the application's database credential can defeat: docs/design/recovery-ceremony.md); a migration never leaves a token without an active signature (it said "exactly one active"; both stay active through the window); four of the five database rules are held by the database itself (the disclosure level is the application's, with the CHECK behind it); zero-knowledge mode proves a valid token exists without revealing identity (it said "no identifier at all"); and ProtocolSoup is listed as a wallet harness (the Foundation's listing names a commit other than the v4.0.0 tested here).
- The readiness ledger and the paper (v3, English and Russian) said nothing floors an epoch's anonymity set above one. Since 1.0.0-rc.46 an epoch below `polaris.min_epoch_anonymity_set` (20 unless set) is not closed, and a proof against a smaller one answers "privacy unavailable"; above the floor no verdict reports the set's size. Both corrections tables record it. The rebuilt PDFs, the mathematical edition included, also carry the 2026-10-21 correction of which pages return no location for a zero-knowledge event.
- ROADMAP.md named a 151-case conformance suite while `conformance/cases.json` holds 307 cases, and docs/design/wallet-protocol.md called a holder key a future credential extension after the holder key register (P9.1) had shipped. Both now say what the tree holds, and `conformance_spec_counts` holds every "N-case" count in ROADMAP.md and README.md to `conformance/cases.json`, with a detection test.
- The transparency monitor and witness take `--log timestamps` and follow the timestamp log (`polaris-timestamp-log`), as docs/design/timestamp-transparency.md and docs/reference/API.md say they do; before, each stopped at its options with exit 2 (scripts/polaris-transparency-monitor.py, scripts/polaris-transparency-witness.py).
- The weekly chaos drill keeps the shipped `prometheus.yml` discovery block and checks that the block and the drill's Alertmanager target are there (scripts/polaris-chaos-drill.sh); a dispatch on a branch runs that branch's drill and records no ledger row (.github/workflows/chaos.yml).
- The page and chaos drills run the Prometheus and Alertmanager images the observability overlay ships, and `lab/strategy/006/alerts.sh` its Prometheus. The supply-chain check holds an image pinned by digest alone to the digest a manifest Dependabot reads pins for it.
- The zone-loss drill (gate row OP-7) failed at step 5 when the leader's node started again after Kubernetes had moved its pods: the hosted runner allows 128 inotify instances per user, the kind nodes' processes all run as root on the host and share that one limit (153 inotify descriptors after the install), and containerd on the restarted node could not create an inotify instance ("too many open files"). The zone-loss workflow raises the runner's inotify limits to the values kind suggests (512 instances, 524288 watches) when they are below them, and never lowers them. The drill now keeps the leader's node down until its pods have moved, on every run, and a failure after the node starts again prints the inotify descriptors each node holds, the limits and kube-proxy's previous run (.github/workflows/zone-loss.yml, scripts/polaris-zone-loss-drill.sh).
- `PolarisAppInfoAbsent` carries `job="polaris"`, so Alertmanager's inhibit rule (`equal: ['job']`) mutes it while `PolarisAppDown` fires for the same job. A promtool test asserts the label (deploy/observability/polaris-alerts.test.yml), and the page drill posts both alerts to the shipped Alertmanager and checks that the info alert is inhibited and that one without the label is not (scripts/polaris-page-drill.sh).
- polaris-verify `verify_mdoc` digests each IssuerSignedItemBytes as received, tag and length headers included. Its CBOR decoder refuses a float, a simple value other than false, true, null and undefined, any tag but 24, a tag 24 over anything but a byte string, and, as RFC 9052 section 3 requires for header labels ("MUST be rejected"), a map that repeats a key. `verify_mdoc` returns a verdict, not authentic, for a `nameSpaces` or `valueDigests` that is not a map, a COSE signature that is not a byte string, and an algorithm name given as tag 24.
- Signed-artifact issuer trust in polaris-sdk-python and polaris-sdk-ts.
- The relying-party door (`/api/v1/verify`, the status assertion, holder signing) and the operator's `GET /api/tokens/<id>/verify` check a credential's signature under the algorithm its row records (docs/design/multi-sig-migration.md), not one read from the key's length; a row that records another algorithm than its key's no longer verifies.
- polaris-verify reads each WIRE-SPEC section 1 count, size and proof index by one of two rules. A count or size a signature covers is refused unless it is an integer from 0 to 2^53 - 1 (`true`, `1.0`, a string, null, -1 and 2^53 are refused): a tree head's `tree_size` in `verify_sth`, which accepted 2^53 + 1, a size the TypeScript SDK reads as 2^53; a witness cosignature's `tree_size`, which `verify_cosignature` did not read, so a cosignature checked alone was authentic at `true`, `1.0`, a string, null, -1, `1.5` or 2^53 and above, and one signed as `true` or `1.0` counted toward the witness threshold; `revoked_count`, `member_count` and `leaf_count`, which accepted `1.0`; and the log head's `tree_size` in `verify_publication`, which published a head of size `"1"`. An unsigned proof integer reads `1.0` as 1, as every verifier does: `verify_inclusion` and `verify_consistency` return False for `true`, a string, null, `1.5` or a negative number, where each read `true` as 1 and raised on a string, null, or an index (`verify_inclusion`) or an old size (`verify_consistency`) of `1.0` or `1.5`, and a publication receipt whose `tree_size` is `true` no longer binds a head of size 1.
- Both SDKs (polaris-sdk-python, polaris-sdk-ts) read a count or size a signature covers as an integer from 0 to 2^53 - 1, as polaris-verify reads a tree head's and a witness cosignature's `tree_size` and the three counts. Neither read a head's `tree_size` or a witness cosignature's (`verify_cosignature`, `verifyCosignature`): one signed with 2^53, 2^53 + 2, 10^20, `true`, -1, 1.5, `"1"` or `null` was authentic in both, and with 2^53 + 1 or `1.0` in the Python SDK; the Python SDK also counted a cosignature whose `tree_size` is `true` or `1.0` toward a timestamp anchor's witness threshold, and accepted `1.0` as `revoked_count`, `member_count` or `leaf_count`. The TypeScript SDK's `verifyInclusion` walks a proof's index and size exactly: with 32-bit operators it refused index 0 of a tree of 2^31 + 1, 2^32 or 2^53 - 1 leaves, which polaris-verify and the Python SDK prove, and proved index 0 of 2^32 + 1 leaves on a two-leaf tree's one-node path, which they refuse. Five conformance cases (since 1.1.0) pin the counts.
- The container image CVE gate (`.github/workflows/image-cve-scan.yml`) scans all five prod images in every run and fails once, at the end, naming each image with a fixable CRITICAL that `.trivyignore` does not cover; it stopped at the first such image.
- `polaris-deploy.sh prod` keeps postgres, pgbouncer and the edge running through a rolling deploy on a host whose Docker uses the containerd image store. Each rebuild from cache gave those images a new ID (the build's default provenance attestation changed every time), so the deploy recreated them under traffic; `scripts/polaris-image-build.sh` now builds without default attestations.
- The eudi-dev walk (lab/interop/eudi-dev/run.sh) reads each verdict from the wallet's exit status and `--json` output and from the verifier's record of the walk's own request (`serve --result` where the installed polaris-oid4vp has it, else the lines its log prints), not from either side's prose; a control the wallet refuses also needs the wallet's refusal for that control's own reason, since an exit status and no response are what any wallet that stopped early leaves. eudi-dev 3.3.1 prints `submitted: HTTP 200` where 2.x printed `Response: 200`, and the walk reported `RESULT: FAILED` for a presentation the verifier accepted, with every control refused (measured on 2026-10-21 against v3.3.1's image). Now v2.3.7 and v3.3.1, each as the image and as the release binary, end `RESULT: accepted` against polaris-oid4vp 1.0.0 from PyPI and against the package with `serve --result` (eight runs). `wallet accept` now gets `--port` with two ports the walk found free: without it, eudi-dev 2.x hands the request to a wallet server already answering on `localhost:8085` and reports that server's result as its own. lab/interop/eudi-dev/test_walk.py runs each verdict without a wallet (CI), and in the wallet canary holds such a server on 8085 and fails if the walk reaches it; against the walk before this change, all four of v2.3.7's wallet runs went to that listener and none reached the verifier.
- polaris-verify and polaris-sdk-python `verify_id_token` compare `aud` and `nonce` as the TypeScript SDK does (a string with a string, a safe integer with a safe integer); a token signed with `"aud": true` matched audience `1`, and nonce `1.0` matched `1`, in Python only.
- polaris-verify `check_revocation_progression` reports a pair of feeds as not progressing when either `as_of` is missing or not a timestamp; it reported "forward progression", so an unreadable `as_of` hid whether the newer feed moved back.
- polaris-verify `verify_signed_document`: given `trusted_anchors`, `valid_long_term` now also requires the signer trusted (its key among the anchors, or active at the instant on a trust list an anchor publishes). It was true for a stranger's key carrying its own manifest and a trusted authority's timestamp, beside `signer_trusted: false`.
- The conformance runner scores `authentic` only as a JSON boolean: a verifier answering `1`/`0` or `"true"`/`"false"` was scored by truthiness and could conform. conformance/SPEC.md restates its measured counts (307 cases enter 21 of 24 public SDK functions; 100 accounted divergences; 196,307 hostile inputs), and the spec-count check now holds every whole-suite case count to cases.json.
- `POST /api/v1/verifiable-credential` signed SHA3-256 applied twice to the credential's canonical bytes, so the VC verifier polaris-verify ships (`verify_verifiable_credential`) refused every verifiable credential the route signed with real ML-DSA-65. It now signs one SHA3-256 of those bytes, the digest the detached verifier reconstructs (docs/design/vc-format.md).
- Outward documents restated to match the tree: SECURITY.md, ROADMAP and the Kubernetes guide now say v1.0.0's images and chart are published (2026-10-11); the review packet no longer says nothing was certified beside polaris-oid4vp 1.0.0rc7's OpenID certification; the red-team scope, assurance case, threat model and evaluation guide drop lines that had gone stale; the readiness ledger gives the zero-knowledge layer as demo-scale rather than production-grade; KEY-CEREMONY.md gives the file custody key's real mode, 0644 inside the 0700 secrets directory, which the app needs to read it through Compose; SECURITY.md says the PyPI attestation names the repository, workflow and commit that published each file; and the package table in lab/EXTERNAL-NOUNS.md gives the current releases, polaris-oid4vp 1.0.0 and polaris-verify and polaris-sdk-python 1.0.0rc8, as installed from the registries on 2026-10-15.
- The stranger path's eudi-dev walk (`lab/interop/eudi-dev/run.sh`): on rootful Docker Engine, when the caller's uid was not the wallet image's (1000), as on a GitHub runner (uid 1001), the wallet could not open the 0700 work dir to read its inputs. It now reads read-only copies of only those files (the credential and the verifier's public certificates). Docker Desktop and uid-1000 Linux hosts were not affected.
- CONTRIBUTING.md and SECURITY.md said six checks are required to merge; the repository's ruleset requires seven, and CONTRIBUTING.md now names them, the product test suite's gate among them. The CI workflow's comments described a merge queue, which GitHub offers only to organization-owned repositories; this one is user-owned, so the workflow's `merge_group` trigger is unused and a push to `main` runs everything.
- The mdoc issuer signature (COSE -49) is now pure ML-DSA-65 over the raw COSE Sig_structure, as RFC 9964 defines -49. It was over SHA3-256 applied twice to that structure, so the mdoc verifier polaris-verify ships (`verify_mdoc`) refused every mdoc the route signed with real ML-DSA-65, and an ML-DSA-65 implementation (pyca/cryptography) verifying the raw structure, as RFC 9964 defines -49, refused it too. `verify_mdoc` now checks -49 only over the raw structure, under the algorithm the protected header names, and `/api/v1/mdoc` answers 503 for an authority key with no COSE algorithm instead of labelling it -49. Polaris tokens and status assertions keep SHA3-256.
- polaris-oid4vp `serve` prints its startup lines and the `--once` launch links before it waits, and each verdict line as it happens. When stdout was not a terminal (a pipe, a file, a container log), Python's buffering held them until its buffer filled or the process exited.
- docs/RED-TEAM-SCOPE.md said every read of an audit-tracked table must leave an `AuditAccessLog` row, wider than the review packet's A-8: a count over those tables (the dashboard's figures) returns no one's rows. Both now name the four tables and the rows a page returns, and name the tables holding one person's rows that are outside the record, `TokenStateEpochLeaf` (`/epochs`) among them.
- polaris-oid4vp's `serve` command and its `serve()` function listen on 127.0.0.1 by default, as the 1.0.0 README said ("localhost by default"); both listened on every interface, and a caller of `serve(verifier)` now gets this machine only. `--bind 0.0.0.0`, or `serve(..., host="0.0.0.0")`, listens on every interface; an empty `--bind`, which also listened on every interface, is refused.
- docs/operator/DEPLOYMENT.md, scripts/README.md and the CI step said an edge configuration reload drops nothing, and docs/PRODUCTION-READINESS.md that it may drop one in-flight request. The window drill now judges the reload under traffic that retries a connection closed before an answer once: it fails on a request still failed after the retry, on any failure of another class (a close after the status line among them), on more retried closes than workers times reloads, and on traffic that served fewer than 40 requests (`scripts/polaris-window-traffic.py`).
- `GET /api/v1/federation-manifest/<agency_id>` publishes each signed attestation with `attesting_agency_id` and `algorithm`, two of its signed fields (WIRE-SPEC 3.14), so polaris-verify, polaris-sdk-python and polaris-sdk-ts verify the edge; without them every signed edge the route published was refused. The long-term-validation evidence a signed document carries includes the same manifest.
- lab/EXTERNAL-NOUNS.md listed the FIDES organization and relying-party catalogs as proposed; both merged Polaris's entries on 2026-10-06 (FIDEScommunity/fides-organization-catalog#21, FIDEScommunity/fides-rp-catalog#15).
- polaris-oid4vp `Verifier` raises `ValueError` for an empty `claims` or `vct_values`, a `vct_values` entry that is not a non-empty string, and either one given as a bare string, instead of signing a DCQL query built from them (OpenID4VP 1.0 section 6.1).
- `polaris-ship.py triage` names four flakes it called unknown: a runner whose apt-get update lists no Ubuntu archive; a 429 from raw.githubusercontent.com, which the eudi-issuer walk now names with its URL; and a Pages deploy that finds its artifact not yet listed, or listed twice after a re-run, for which it prints a fresh run in place of a re-run.
- `polaris-ship.py triage` names a job whose hosted runner was lost mid-run as a known flake, with the rerun command, where it said UNKNOWN: when a finished run leaves no failed-job log, it reads the annotations of every failed job, not only of the jobs that never started, and calls the run a flake only when each failed job's own annotations name one.
- `polaris-ship.py triage` names a Gradle build stopped by `kotlin-gradle-plugins-bom` missing from the plugin portal's Maven mirror as a known flake, with the rerun command, where it said UNKNOWN.
- polaris_web/static/vendor/VENDOR.md pinned lucide/sprite.svg at 22668 bytes; scripts/polaris-vendor-icons.py run on the pinned Lucide 1.49.0 release builds the tracked file, 17996 bytes, so the pin was the wrong side and now gives that file's size and SHA-256.
- `check_vendor_files_match_their_pins` holds each row of VENDOR.md's pin table to the bytes and SHA-256 of the vendored file it names, and fails on a vendored file no row pins.
- The checks that list tracked files read `git ls-files -z`, so a tracked path whose name is not ASCII is read as its own name instead of git's quoted spelling.
- docs/reference/API-CLIENTS.md, empty since it was added, is the quickstart its links name. It generates the TypeScript types, the Python client and the explorer from openapi.yaml, then shows a verification call in TypeScript and in Python. Each command was run from an empty directory, and each type check was shown to refuse a wrong field. scripts/README.md and the generator's comments call the explorer what it is: one HTML page.
- `check_public_claims_honest` refuses "production-ready", "production ready", "ready for production" and "ready in production" on the outward surfaces and the published READMEs, with a hyphen, a dash or white space between the words and each surface read as its reader sees it, unless the word right before it takes it back ("not", "never", "nor" or a negative contraction such as "isn't", with "yet" alone between); MISSION.md's own sentence on the phrase is pinned word for word, as a sentence of its own.
- `check_mdoc_dc_api_claims_are_gated` reads the age path in its verb form too: the verb, at most two words, then "age" or "ages".
- polaris-oid4vp: `serve`'s `<-` line, its `--result` file (and so the control read) and `verdict`'s JSON name each presentation's revocation state, with a fixed sentence for it and never the status URI or the credential's index; an accepted presentation whose status was read VALID and one whose status was never read printed the same line and wrote the same file.
- polaris-oid4vp: `--status-anchor` beside `--issuer-jwks` stops `serve` and `verdict` at startup (exit 2), saying why, when no `--issuer-trust-anchor` is given (an issuer trusted by a bare key has no anchor for an entry to name, so no status was ever checked) or when `--require-status` is given (every presentation from such an issuer would be refused); with an `--issuer-trust-anchor` and without `--require-status`, `serve` starts and says that issuers trusted by `--issuer-jwks` get no status check.
- polaris-oid4vp: `serve` and `verdict` also stop at startup when no `--status-anchor` entry names an `--issuer-trust-anchor` (status reaches only an issuer whose x5c chain ends at one, so no status was ever checked), and when `--require-status` is given beside an `--issuer-trust-anchor` no entry names (every presentation from that issuer would be refused); otherwise `serve` names such an anchor and counts the entries that never apply.
- polaris-oid4vp: a status URI or an anchored status prefix holding a control character or a space (0x00 to 0x20, or 0x7f) is `no_authority` and is not fetched; the URL parser drops a tab, a newline or a carriage return, so such a URI was compared as a host or path it is not written as.
- polaris-oid4vp: a status URI or an anchored status prefix whose path holds anything but letters, digits, `-`, `.`, `_`, `~` and `/` is `no_authority` and is not fetched; `..;/`, `..%5c`, `%252e%252e` and `%c0%ae%c0%ae` passed the URI rules and compared as under a prefix, though a status host may read each as a step out of it.
- polaris-oid4vp: `status.decide` refuses a `max_age_seconds` that is not None or a whole number of seconds above 0 as `misconfigured`, and `make_resolver` raises `ValueError` for one; NaN and infinity bounded nothing, so a list stating neither `ttl` nor `exp` read as `fresh` at any age.
- README.md, ROADMAP.md, docs/RELEASING.md, docs/OPERATING-CONTRACT.md, the scoreboard, the package README and site/llms.txt said OID4VCgo's CI runs `polaris-oid4vp` on each of its releases; its CI runs it on a schedule and on its merge requests, and the text now says daily. OID4VCgo's links point at its home, gitlab.com/idfoundry/oid4vcgo, and its CI jobs there.
- README.md, ROADMAP.md, docs/RELEASING.md, the scoreboard, the package README and site/llms.txt said OID4VCgo's CI has run `polaris-oid4vp` daily since 2026-10-11; they now say since 2026-10-11, now every day, the sentence its run history supports.
- docs/reference/WIRE-SPEC.md (3.13) and docs/reference/API.md give the formula of the ID token's `sub`: `SHA3-256("polaris-pairwise/1|" || token_value || "|" || client_id)`, stable for one credential at one relying party and a different value at another.
- docs/operator/OPERATIONS.md's trigger check reads `pg_trigger` and shows whether each trigger is on; docs/operator/SECRETS.md reads Caddy's logs from the container's output; docs/reference/API.md says which routes need a session and which are versioned; docs/reference/PQC-POSTURE.md names NIST IR 8547 as final; docs/reference/NIST-800-63-MAPPING.md reads the IAL3 session against SP 800-63A-4.
- The accessibility drill (`scripts/polaris-accessibility-drill.sh`) audits the signed-out pages before signing in and the console's pages after, each in the dark and the light theme, counts a page only when it answers 200 at its own address, and fails when a GET route is neither audited nor named as not audited.

### Added

- `./polaris.sh` starts, stops and resets Polaris in Docker on your own computer, and `Polaris.command` does the same by a double-click on a Mac (docs/operator/INSTALL.md). It answers on that computer only; `POLARIS_BIND_ADDRESS` names another address.
- `lab/card/without-a-phone`: one command shows a person with an emulated card and a PIN, and no phone, being checked by a reader that has no connection. The reader goes by the office's signed list of ended IDs from its last update, and each of its refusals has its own reason. Lab only; no product code changes.
- Each entry of `ltv.timestamps` in the verdict of polaris-verify `verify_signed_document` has the timestamp's `instant` and a `note` that says why it does not count when `qualifies` is false; `independent_timestamps`, `timestamp_anchored` and `timestamp_witnessed` are about the timestamps no later than `ltv.instant`.
- polaris-verify `verify_cross_authority_via_bundle` and `verify_cross_authority_zk`, polaris-sdk-python `verify_cross_authority` and polaris-sdk-ts `verifyCrossAuthority` take the relying party's trust list, and `polaris-verify --zk-proof` takes it as `--trust-list FILE`.
- The verdict of a foreign-credential decision in polaris-verify and both SDKs, and the `--zk-proof --json` output, has two more fields, `key_status` and `voucher_key_status` (`keyStatus` and `voucherKeyStatus` in polaris-sdk-ts): what the list knew of the issuer's key and of the voucher's. Both are null without a list.
- polaris-sdk-python exports `key_status_at` and polaris-sdk-ts exports `keyStatusAt`: a key's status at an instant per a trust list.
- The conformance suite has a `cross-authority-trust-list` artifact for the rule: thirty-four conformance cases hold the credential form to it.
- The project site has a rights page that names its licenses and the source of every texture, and its footer links its 100% result in the Internet.nl website test.
- docs/reference/dirm-sample/: a sample SP 800-63-4 Digital Identity Risk Management assessment for a fictional permit office that accepts wallet credentials through `polaris-oid4vp`, in the file format of NIST's DIRM tool, which imports it and produces its Digital Identity Acceptance Statement.
- polaris-oid4vp, mdoc (experimental): an MSO's revocation status (ISO/IEC 18013-5 12.3.6) is read with `mdoc_status_resolver=mdoc_status.make_mdoc_resolver()` on `Verifier` and `verify_response`: a CWT status list or identifier list, fetched under its own media type and signed by a certificate under the IACA root the document signer chained to, refuses a revoked mdoc as `revoked`. An mdoc whose MSO names a list passes only on a checked, VALID, fresh status, and any other state is refused as `status_required`, with or without a resolver, on `Verifier`, `verify_response` and the age page alike; `require_status` also refuses an MSO that names none. A status element in neither shape is `malformed_status`.
- polaris-oid4vp `serve --experimental --format mso_mdoc --mdoc-status` reads the status list or identifier list an mdoc's MSO names, under the IACA root its document signer chained to, with `--require-status` and `--status-max-age SECONDS`; without `--mdoc-status`, a document whose MSO names a list is refused as `status_required`.
- polaris-oid4vp `serve --experimental --age-check N --mdoc-status`, with `--status-max-age SECONDS`: the experimental age page reads the list an mdoc's MSO names the same way, its one connection a GET of that list's URI; without it the page makes no connection and could not check such a document.
- polaris-oid4vp `status.AnchoredAuthority`: a Token Status List signed under a status anchor stated beside the credential's trust anchor, as an issuer signs its lists under a revocation-service CA of its own (the German PID verifier guidelines, V-19), is decided `checked` with the basis `anchored`. An entry is found by the anchor the credential's `x5c` chain ended at, so it holds for a credential whose `iss` its certificate does not bind.
- polaris-oid4vp `require_status=True` on `Verifier` and `verify_response`, and `--status-anchor FILE` with `--require-status` on `serve` and `verdict`: status lists are decided under the entries in FILE and fetched by `status_fetch.fetch_status_list` (https over TLS 1.2 or later, a public address judged on the address connected to, no redirect, a size bound, and a time bound that covers resolving the name), and a presentation whose status is not checked, VALID and fresh is refused as `status_required` (V-20).
- polaris-oid4vp `--status-same-key-prefix PREFIX` on `serve` and `verdict`, and `status.SameKeyAuthority` with `make_resolver(..., same_key=True)`: a status list under an https prefix the operator states counts only when it verifies under the exact key that verified that credential (`same_key`), for issuers trusted by `--issuer-jwks` or by `--issuer-trust-anchor`; a prefix overlapping a `--status-anchor` entry's stops the command at startup.
- `packages/polaris-negative-vectors`: the negative vectors (`vectors.json` 0.7.0, `mdoc-vectors.json` 0.3.0) as a data-only npm package with no scripts or dependencies, staged byte for byte from `lab/interop/negative-vectors` with a `manifest.json` of each file's version, size and SHA-256, and a `polaris-negative-vectors (npm)` target in `publish.yml` that stages it again and checks it before the upload.
- polaris-oid4vp: `mso_mdoc` (ISO/IEC 18013-5) over `direct_post.jwt`, an experimental format, off by default: `serve --experimental --format mso_mdoc --doctype D --iaca-root PEM` asks for it, and `verdict --experimental` judges a captured response.
- polaris-oid4vp: `mso_mdoc` over the browser's Digital Credentials API (the protocol `openid4vp-v1-signed`, response mode `dc_api.jwt`), experimental and off by default: `serve --experimental --format mso_mdoc --dc-api --dc-api-origin ORIGIN` serves a page at `/dc-api/` that asks for it under a signed request and posts the answer back to the listener.
- polaris-oid4vp `annexc`, a module a caller imports, experimental and off by default: ISO/IEC 18013-7 Annex C (`org-iso-mdoc`). `new_request` makes the DeviceRequest and EncryptionInfo a page hands the Digital Credentials API, and `open_response` opens the wallet's EncryptedResponse with HPKE (RFC 9180) under the request's key and the verifier's own transcript and judges the DeviceResponse inside.
- polaris-oid4vp `serve --experimental --age-check N --dc-api-origin ORIGIN --age-roots FILE`, experimental and off by default: a page at `/age/` asks a wallet, over the browser's Digital Credentials API, for one element of an mdoc, `age_over_18` or `age_over_21`, and shows what the credential says: N or over, under N, or that it could not check.
- polaris-oid4vp `serve --once --rearm` starts the next request, with the same specification, when the current one ends (an answer about it at the response URI, accepted, refused or a wallet's error response, or the end of its lifetime, which a timer notices) and prints its parameters as `--once` does; `--result` then describes the current request, adds `request` and keeps the one that ended as `previous`.
- polaris-oid4vp `serve --control-token-file FILE` adds `POST /control/request` on the listener: with `Authorization: Bearer <token>` it starts a request, optionally with its own `claims` and `vct`, and answers 201 with its launch links; each request it starts ends at an answer, accepted, refused or a wallet's error response, or when it expires; at most 64 requests outstanding (429 beyond), no CORS headers on the path, 401 with no body for a missing or wrong token; refused with `--rearm`.
- polaris-oid4vp `serve --control-token-file`: `GET /control/request/N` with the same token answers what became of request N, and for an accepted SD-JWT VC presentation the claims it disclosed, returned in one read only, the first after the acceptance, and not after the request lifetime from the answer; the values reach no file `serve` writes and no line it prints, and the answer carries `Cache-Control: no-store`.
- polaris-oid4vp `Verifier.new_request(claims=..., vct_values=...)`: one request asks for its own claims and credential types in place of the verifier's, and its answer is judged by them; a bare string, an empty list or a credential type that is not a non-empty string raises `ValueError` and no request is made.
- polaris-oid4vp `serve --cors-origin ORIGIN` (repeatable, or `*` alone) answers a wallet that runs in a browser page at that origin: the answers to its requests to `/request.jwt` and `/response`, refusals included, carry `Access-Control-Allow-Origin` and `Vary: Origin`, and their preflight is answered; `serve(cors_origins=...)` does the same for a caller of the library. Without it no answer changes. Asked for in rcbj/id-proto-debugger #423.
- polaris-oid4vp: the request signer's `client.pem` (or `Verifier(client_cert_pem=...)`) may hold its intermediates after the leaf, and `serve` sends them all in `x5c` in that order (RFC 7515 section 4.1.6), for a wallet that trusts only a root and fetches nothing, as ProtocolSoup's wallet harness does. A self-signed certificate after the leaf (a trust anchor, which HAIP 1.0 section 5 keeps out of `x5c`), a certificate that did not issue the one before it, or a key that is not the leaf's is refused when the verifier is made.
- polaris-oid4vp `Verifier(accept_vp_token_as_json_string=True)` reads a `vp_token` that a wallet sends in the `direct_post.jwt` payload as a JSON string holding the object (the swiyu Sandbox Wallet 1.19.0 for iOS does) as that object, once and under the payload's depth and size bounds, held to every rule the object form is; a verdict reached after that read, accepted or refused, carries `vp_token_from_string`. Off by default.
- Negative vectors 0.7.0 (41 vectors, 3 new), each a digest inside a claim SD-JWT VC draft 19 (section 2.2.2.3) keeps out of Disclosures, each expected to be refused: `disclosed-status-sub-claim` presents the Disclosure of `status.status_list.idx` (`spec-implied`); `status-sd-withheld` withholds that Disclosure and `aka-vcts-element-withheld` an element of `aka_vcts` (both `policy`). Every 0.6.0 vector, and its verdict, is unchanged.
- The scoreboard (lab/EXTERNAL-NOUNS.md) records openeudi/openid4vp PR 86, opened and merged by its maintainer on 2026-11-26, which refuses Disclosures inside registered claims; its text names the negative vector `disclosed-status-sub-claim` (0.7.0) as what found it.
- Negative vectors 0.6.0 (38 vectors, 1 new): every SD-JWT VC test certificate, the root included, carries a SubjectKeyIdentifier and an AuthorityKeyIdentifier, so `accept-x5c` passes `openssl verify -x509_strict`; `digest-twice-decoy`, a decoy digest committed twice, which only RFC 9901 s7.1 step 4 refuses; both from Spomky's review in web-token/jwt-framework#749.
- Negative vectors 0.5.0: 33 of the 34 SD-JWT VC negatives carry a repaired twin, the same presentation with its one defect put back, which a correct verifier accepts; suggested by Neil Berkman (Attesto).
- The scoreboard (lab/EXTERNAL-NOUNS.md) records GHSA-7xf4-9r27-vcr5, published 2026-11-03 with EgorKhaklin credited as reporter: `@sd-jwt/core` and `@sd-jwt/sd-jwt-vc` 0.24.0 and earlier, patched in 0.24.1 (2026-10-30), and the upstream commit that carries the fix.
- polaris-oid4vp `serve --once --result FILE` keeps FILE a JSON object, apart from the log on stdout, saying what became of the request: `nothing_received` until a response arrives, then `accepted` with the claim names, `refused` with the check and reason its `<-` line prints, or `wallet_error`; the HTTP status the wallet was answered; and the request object fetches served and refused. It is rewritten whole before each answer goes out. Once the request closes, on its acceptance or at the end of its lifetime, the outcome stays.
- The Yivi app 8.3.1 (developer mode, our verifier root added) presents a Yivi-issued SD-JWT VC to polaris-oid4vp, at 8e6f4834; it counts as an unmodified wallet in place of the irmago library row, so the count stays 15 (lab/interop/yivi). Not in the weekly canary.
- polaris-oid4vp `examples/yivi-checkin`: a door check-in on the public `Verifier`. The Yivi app discloses its email `domain` and withholds the address, and the desk checks it in when the issuer is the pinned one (`iss_bound` and `claims["iss"]`) and the domain is on an allow-list. CI runs it end to end with the stand-in wallet: an allowed domain is checked in, and refused are a domain off the list, an untrusted CA, another provider under the same CA, and a leaf that does not name the issuer. It keeps no access log, so no attendee's IP address is written. Developer mode only; not in the published package.
- Negative vectors 0.4.0 (lab/interop/negative-vectors, 37 vectors, 1 new): `disclosure-unreferenced`, a Disclosure presented that no digest in the issuer's payload commits to (RFC 9901 s7.1 step 5: "If any Disclosure was not referenced by digest value in the Issuer-signed JWT (directly or recursively via other Disclosures), the SD-JWT MUST be rejected."). The 36 earlier vectors are byte for byte those of 0.3.1. The README's "Bind them to your verifier" names the generator's one install (`pip install cryptography`).
- Negative vectors 0.3.0 (lab/interop/negative-vectors, 36 vectors, 11 new with a status-list control): "the signer is not the named issuer" (another issuer's valid leaf under the trusted root signs a credential whose `iss` is the trusted issuer; the class of swiyu change dossier CD-008, whose key was a DID named by `kid`; these are `x5c` cases only), and "status goes dark" (the Token Status List gives no answer, is malformed, expired, short of the index, or signed by a key nobody stated), each judged under a stated status-required policy and citing what draft-ietf-oauth-status-list-21 says (SHOULD, graded `policy`; MUST, graded `spec`, only for an index past the end). polaris-oid4vp refuses the 3 signer vectors in `x5c` mode, and for the 7 status vectors keeps the credential authentic and reports the state the policy refuses; its `--issuer-jwks` mode is documented not to bind `iss`. Lab only; no product change.
- polaris-oid4vp as a container image (`packages/polaris-oid4vp/image`): the released 1.2.0 wheel from PyPI, installed by hash on a base pinned by digest, run as a user that is not root, with the package's command as its entrypoint. CI builds it and has the suite's wallet present to it on every pull request, and `release-oid4vp-image.yml` publishes it to `ghcr.io/egorkhaklin/polaris-oid4vp` for amd64 and arm64, signed keyless with SLSA provenance and an SBOM per architecture, on the maintainer's approval.
- The scoreboard (lab/EXTERNAL-NOUNS.md) records the five national wallet sandboxes that accepted Polaris's use case, registered it, or opened test access for it: Germany's EUDI wallet sandbox (2026-11-02), Norway's Digdir (2026-11-05), Taiwan's Ministry of Digital Affairs (2026-11-06), Denmark's Agency for Digital Government (2026-11-12) and Romania's Ministry of Internal Affairs (2026-12-02).
- The scoreboard (lab/EXTERNAL-NOUNS.md) records ProtocolSoup's hosted wallet, run by its maintainer, presenting to polaris-oid4vp at main `cee2821b` on 2026-11-21: accepted, with an unrelated issuer CA refused; the interop page lists that run beneath its table, beside ProtocolSoup's 2026-10-04 walk.
- The scoreboard (lab/EXTERNAL-NOUNS.md) records Open Quantum Safe's list of external users, which names Polaris ID since open-quantum-safe/www#348, merged 2026-12-05.
- The scoreboard dates how OID4VCgo's CI runs `polaris-oid4vp`: scheduled daily on GitHub from 2026-10-11 to 2026-12-04, and as the GitLab job `interop-polaris`, scheduled daily since 2026-12-07 and on its merge requests.
- The scoreboard (lab/EXTERNAL-NOUNS.md) and docs/reference/INTEROP.md record Multipaz's CI running 15 test cases made from the mdoc negative vectors, since openwallet-foundation/multipaz#2124, merged 2026-11-16; site/llms.txt names the seven outside projects that have merged refusal tests taken from the negative vectors into their own CI, where it said four.
- docs/reference/INTEROP.md lists, beside the SD-JWT VC table, the mdoc presentations (experimental), the outside issuers, the outside libraries that checked a credential Polaris issued, the conformance suites and test corpora, and the outside projects whose CI runs `polaris-oid4vp` or its negative vectors.
- docs/operator/KEY-CEREMONY.md has the commands that replace an issuer signing key that lies in a file, for a planned change and for a key that may be known to somebody else. `polaris-rotate-secret.sh polaris_signing_key` does it in two steps: `--prepare` makes the new key, and the second call switches the app to it once every authority has it registered. A second call that ended with an error is run again and goes on from where it stopped.

### Changed
- `polaris_mac_launch.sh`, `polaris_web/setup.sh`, the routes `/api/heartbeat` and `/api/quit` and the setting `POLARIS_LAUNCHER_WATCH` are removed.
- The Atlas map library, MapLibre GL JS, is 5.24.2, and the monitoring overlay runs Prometheus 3.17.0.
- MISSION.md, the constitution, was amended at the owner's direction on 2026-12-24. It is shorter, says what runs today and what is still an aim, and leaves out its history. The vocation, the six rules and the table of C1 to C10 stand; articles VI and VII say what is refused and who can amend the page. The next three lines give what changed in substance, with its cost.
- The constitution refuses by name what helps to force a person to take, show or give up an ID. That takes the place of the rule that refused any feature that did not advance anti-coercion. The cost: a harmless feature is no longer refused for that reason alone, so every change to what Polaris does says who needs it or what promise it repairs, and one that helps force, track or match people is refused whoever needs it.
- The constitution says what the code does with purposes: when a check that names the ID is for a purpose the ID is not permitted for, the database refuses to record a success. That sentence takes the place of a general one about an ID used in another context. The cost: the constitution names what the database refuses, and leaves the choice of purposes at every other check to the authority and the checker.
- These statements left the constitution and stand elsewhere: the condition on calling Polaris ready for real people's data (docs/PRODUCTION-READINESS.md, The rule), the three disclosure levels (docs/reference/GLOSSARY.md), the link from a replaced ID to the one before it (docs/reference/GLOSSARY.md, Predecessor and Succession), and that every ID has an active signature, with a new one added before an old one is retired (docs/design/multi-sig-migration.md). These left and stand nowhere: that no agency holds a monopoly (rule 1 says that each issuer runs its own installation), that Polaris is not a central bank currency, that a value system would live in a separate repository, and that no feature stays only because an earlier version had it. The cost: changing any of these no longer needs an amendment.
- docs/OPERATING-CONTRACT.md is one page, How work is chosen: the seven reasons, what is refused whoever needs it, the four kinds of change that get the full review, and what a version number means. The date on which the project would have been frozen is lifted. docs/THESIS.md is withdrawn with the claim it carried, and lab/EXTERNAL-NOUNS.md is now What Polaris works with.
- docs/PRODUCTION-READINESS.md opens with the status in plain words. The gate's row on real people's data, its one FAIL, left the table; its three conditions stand in the page's status paragraph.
- The operator console has a new look, the Night Office, in a dark and a light theme, with the sun as its logo. Pages, forms and roles are the same; headings and buttons say in plain words what they are for, and outside production each page carries the mark "Test system" (docs/design/console-design.md).
- The console's forms no longer choose in advance how a biometric was taken, where a credential may be checked, the context, disclosure and outcome of a verification, the reason for a revocation, the kind of a device, or the type and level of an authority: whoever fills the form chooses. An issue form the server refuses comes back as it was typed. A credential past its date says so beside its status, and is no longer lit as active.
- The README has a new layout. Its three counts are drawings, and a check pins each drawing beside the counts it shows.
- README.md is a short front page: what Polaris is, what has been tested and certified, one install line and the way to the documents. Its badges stand at the top of docs/reference/SPEC-COMPLIANCE.md, its algorithm table in docs/reference/PQC-POSTURE.md, the names of the tested wallets and libraries and the negative vectors in docs/reference/INTEROP.md, the offline check in docs/STRANGER-PATH.md and the two SDKs in docs/INTEGRATION.md; docs/assets/nav/, rule.svg and band.svg, which only it showed, are removed.
- docs/OPERATING-CONTRACT.md has a seventh reason, BUILD, by the owner's direction of 2026-12-23: a capability the identity system needs is built on test data with one sentence of reason. It passes the full review before it goes out in a package and before any real person's data.
- MISSION.md gains six rules under the vocation, by the owner's direction of 2026-12-23. C1 to C10 are unchanged. The next six lines give each rule and its cost.
- Rule 1: one active ID per person per issuer, never per world. A person can hold an active ID from each of two installations.
- Rule 2: nobody is forced to take an ID or to show one. The authority keeps a way open for people without one.
- Rule 3: a failed check never cuts off food, care or school by itself. Somebody looks at the case first, which takes staff and time.
- Rule 4: no shared biometric database. A fingerprint or a face cannot find a person who enrolled twice.
- Rule 5: no fields for religion, race or ethnicity. No report can be split by them.
- Rule 6: canceling an ID needs a notice, a reason and an appeal. Canceling takes longer, and the authority answers the appeals.
- MISSION.md, the glossary, the data model and the architecture overview say which verifications write a `VerificationEvent`: those an operator records. A check through the API or offline writes none.
- `check_no_biometric_religion_race_fields` fails the build when a table or a column is added whose name says a biometric, a person's picture, religion, race or ethnicity (MISSION.md, rules 4 and 5).
- The project site says what Polaris is on its first screen, an identity token system, and uses shorter sentences throughout. Its film and music are gone, and the opening doors stay. The page never holds the scroll at the statue or the five windows, a visitor can turn the card by hand, and the card reader stands on the table of the scene before it. Shared links carry the same words in their title and picture.
- The project site runs as one story, from the opening doors to the pole star. One card opens under the vault, goes through the reader and rises into the night, and scenes blend into the next without dividing lines. The question the age dial answers comes right after the opening, the five national sandboxes have a scene of their own, and phones and tablets have their own layout of each scene. The first screen leads with its question.
- The project site's privacy notice names the two entries it keeps in session storage and the one attribute its verifier requests in the German EUDI Wallet sandbox.
- The site builds its scenes while the page is still, sends smaller pictures, and lets a slow device give up resolution before frames. The altar and candles of the opening hall are redrawn.
- The project site opens with a silent pair of carved doors. The card, reader simulation, page transitions and mobile layouts share the same setting. Contact, privacy, the missing page, their link previews and the site icons have been updated.
- The landing page shows the five national digital-wallet sandboxes Polaris was admitted to (Germany, Norway, Taiwan, Denmark, Romania), set like the count of outside projects above it, and its refusal-tests card names Multipaz, whose CI runs tests made from the mdoc negative vectors.
- The NIST SP 800-63 mapping links NIST's SP 800-63-4 implementation resources: the hub, account recovery, the FAQs, the Subscriber Controlled Wallets guide, the DIRM tool and the conformance criteria.
- The site's contact form sends a message (name, email address, message) to the project inbox through a Worker (worker/), the site's first server-side code: it refuses an outside origin, a body over 16 KB, a field over its limit or a control character in the name or email address, keeps no copy and logs nothing; the mail draft remains without JavaScript. The privacy notice says so.
- The site's page transition plays on every link between its pages and every jump to a section, on all four pages; reduced motion still plays none. The not-found page shows the site's mark, the sun, in place of the retired coin, whose images leave the site.
- The domain's MTA-STS policy is served where mail servers look for it, at mta-sts.polaris-id.org, in testing mode, with TLS reports requested; the site's Worker publishes no preview builds and keeps no request logs.
- The site's pages are set in a night cathedral: each section stands before a scene rendered in Blender from the project's own scene code (site/cathedral/, loaded by site/cinema.js), lit by a candle that holds still under reduced motion; the pages take a phone layout on a screen 600 pixels wide or less, and on a touch screen held sideways, under 960 pixels wide and 500 tall; the visible copy uses American spelling. The scenes are all rights reserved (LICENSES/LicenseRef-Polaris-Site-Art-All-Rights-Reserved.txt), as REUSE.toml, NOTICE and TRADEMARKS.md record.
- polaris-oid4vp, mdoc (experimental): a document whose MSO names a status list or an identifier list is refused as `status_required` unless that list was read and passed; 1.4.0 accepted it, reporting `unsupported_status`. Without `mdoc_status_resolver` its state is `not_evaluated`. `serve --format mso_mdoc` and `serve --age-check` accept one only with `--mdoc-status`.
- The site's buttons fill with pixel dust under the pointer, the contact page is redesigned with the same words, the contact, privacy and not-found pages take the landing page's type, the header and menu link reads "Contact" (was "Contact us"), and the header, menu and footer links between the landing and contact pages and to the landing page's three sections run a pixel-dust transition (a plain jump when reduced motion is set); the privacy page names the transition's session-storage mark beside the opening screen's.
- polaris-oid4vp: a status URI with an empty segment (`//`) in its path is `no_authority` and is not fetched, and a status prefix written so is refused when it is read; a status host may read `/lists//1` as another path than the one compared.
- polaris-oid4vp: a status URI whose port is written with a leading zero or is above 65535 is `no_authority` and is not fetched, and a status prefix written so is refused when it is read; a URL reader takes `:0443` as port 443, and one that wraps the port reads `:65979` as 443.
- polaris-oid4vp: a status URI whose host ends in a number is `no_authority` and is not fetched unless the host is an IPv4 address in plain dotted decimal, and a status prefix written otherwise is refused when it is read; a URL reader and `getaddrinfo` read `127.1`, `2130706433` and `0x7f.0.0.1` as `127.0.0.1`.

- The five packages name https://polaris-id.org/ as their homepage (it was the repository); each registry page shows it from the package's next release. Their source, documentation and issue links still point at the repository.
- polaris-negative-vectors moves to 0.1.1: it carries `mdoc-vectors.json` 0.3.1, whose ISO/IEC 18013-5 clause numbers are checked against the 2021 edition; `vectors.json` stays 0.7.0.
- polaris-oid4vp `keygen`, and `serve` without `--public-base-url`, refuse an IPv6 `--host` (exit 2) and name what to give: a name or an IPv4 address.
- polaris-oid4vp `serve --experimental`: the `<-` line for an accepted mdoc names what was checked.
- polaris-oid4vp `serve`: a refusal's `reason` in the `--result` file and the control read is the text its `<-` line prints, quoted the same way, as the README says.
- polaris-oid4vp refuses an SD-JWT VC whose issuer-signed `status`, `cnf`, `aka_vcts` or other claim that SD-JWT VC draft 19 (section 2.2.2.3) keeps out of Disclosures holds digest structure (an `_sd` key or an array-element digest), whether or not a disclosure matches it (code `disclosure`); a decoy digest there was accepted before.
- polaris-oid4vp's README: the control call reads its header from a private file (`curl -H @FILE`), the image reaches the operator's token file through the operator's group (`group_add`), and a call from this machine names 127.0.0.1.
- The site's recovery figure gives each line its own colour and number, with a key under it that says how each one works.
- On phones the site's scroll animations now play: the rules, the three cases, the night sky and the closing words.
- polaris-oid4vp moves to 1.1.0: the package as this block lists it, among them the `response_code` redirect with `Verifier.redeem`, the x5c critical-extension and name-constraint checks, ASCII-only DNS names and `serve` on 127.0.0.1 by default. `Verifier.redeem` and `serve --result` are new, so the version is a minor one.
- polaris-oid4vp moves to 1.2.0: the package as this block lists it since 1.1.0, among them `serve --once --rearm`, the token-guarded control endpoint (`serve --control-token-file`), a request's own `claims` and `vct_values` in `Verifier.new_request`, and the `Verifier` constructor's refusal of an empty or malformed `claims` or `vct_values`. `--rearm`, `--control-token-file` and `new_request`'s `claims` and `vct_values` are new, so the version is a minor one.
- polaris-oid4vp moves to 1.3.0: the package as this block lists it since 1.2.0, among them `GET /control/request/N` on the control endpoint, mdoc (ISO/IEC 18013-5) verification, experimental and off by default (`--experimental --format mso_mdoc`), the hardened TLS accept path, the token file's mode refusal and `keygen`'s private files. `GET /control/request/N` is new, so the version is a minor one.
- polaris-oid4vp moves to 1.4.0: the package as this block lists it since 1.3.0, among them the refusal of an SD-JWT VC whose own `aud` names another verifier, status lists decided under a stated status anchor (`require_status`, `--status-anchor`), the request signer's intermediates in `x5c`, the refusal of digest structure in the claims SD-JWT VC keeps out of Disclosures, and, experimental and off by default, `mso_mdoc` over the browser's Digital Credentials API (`serve --dc-api`), ISO/IEC 18013-7 Annex C (`annexc`), the `/age/` page (`serve --age-check`) and the mDL's issuing-authority checks. `--status-anchor` and `serve --dc-api` are new, so the version is a minor one.
- polaris-oid4vp moves to 1.5.0: the package as this block lists it since 1.4.0, among them a status list under an https prefix the operator states, counted only when it verifies under the key that verified the credential (`--status-same-key-prefix`, `status.SameKeyAuthority`), the refusal of a status URI or prefix with a control character, a space, a path character outside the unreserved set, an empty segment, a port written with a leading zero or above 65535, or a host ending in a number that is not a dotted IPv4 address, a list stating neither `ttl` nor `exp` not counted `fresh`, each presentation's revocation state named on `serve`'s lines, its `--result` file and `verdict`'s JSON, and `serve`'s listen backlog of 128. Also, experimental and off by default: an mdoc's MSO revocation status read with `mdoc_status_resolver`, `serve --mdoc-status` with `--format mso_mdoc` and with `--age-check`, and an mdoc whose MSO names a list refused as `status_required` unless that list was read and passed.
- `check_assurance_mapping` and `scripts/polaris-assurance-mapping-drill.py` require the NIST SP 800-63 mapping's first paragraph to say Polaris is pre-pilot.
- ROADMAP.md's Have list names IDFoundry/OID4VCgo's daily CI run of `polaris-oid4vp`. `check_roadmap_consistent` requires the protocol layer in that list and refuses a "Do not have" list.
- `check_accessibility` fails when README.md, ROADMAP.md, site/index.html or site/llms.txt is missing, and requires docs/design/accessibility.md to name the manual testing with assistive technology that conformance needs.
- docs/design/plonky2-to-plonky3.md lists what a move to Plonky3 checks first, and `check_plonky3_evaluation` pins that heading.
- The README links the negative vectors: SD-JWT VC presentations and mdoc device responses, each with its expected verdict; every refusal cites the clauses or named policy it rests on.
- docs/ASSURANCE-CASE.md opens with Polaris's pre-pilot status; the zero-knowledge soundness record's bottom line, the readiness ledger and docs/reference/SECURITY-DECISIONS.md are shorter.
- The pilot consent text (`polaris_web/pilot.py`, quoted in docs/operator/PILOT.md) says ending the pilot requires a second authority, one that issued none of the credentials being withdrawn and is authorised to issue and verify under their signature algorithms, to co-sign the withdrawal of every credential; that no single organisation running the pilot can revoke more than a set share of the credentials an authority has issued within a set period on its own; and that past that share a second authority must co-sign. `check_pilot_winddown` holds each of the two co-signer sentences on its own.
- docs/design/issuer-discretion.md, docs/operator/SECURITY-CONTROLS.md, docs/operator/OPERATIONS.md and docs/REVIEW-PACKET.md state the revocation bound as the share of an issuing agency's tokens that may be revoked in a window, whichever agency revokes.
- `check_supply_chain_pins` reads every shell script in the tree, not only those a workflow's run step calls, and holds each image a script pins by digest under a tag that a Dockerfile or compose file Dependabot reads also pins to that file's digest, as it already held the workflows. `scripts/polaris-deploy.sh`, which no workflow calls, re-owned the edge's volumes with alpine:3.24 at an older digest than the Dockerfiles' until 2026-10-24, and nothing saw it.
- `check_ha_automation` holds the chart's `images.haproxy` to the HA profile's haproxy image, tag and digest: a pin moved in one of the two failed no check.
- `check_supply_chain_pins` requires Dependabot to read every directory holding a `.txt` or `.in` file that pins a version with `==`, `.github` included, not only the published Python packages. Dependabot raised a high-severity alert on a pin in `lab/strategy/013`, a directory its version updates did not read.
- The README, project site, package pages, NOTICE and SECURITY.md are shorter and lead with what Polaris does; the README states the zero-knowledge property as a definition, and `check_public_claims_honest` holds a comparison or a correlation claim to its counterweight whenever one appears.
- ROADMAP.md, the review packet, the assurance case, the scoreboard and RELEASING.md are shorter; RELEASING marks the certified version once, in the licensed wording. `check_review_packet` and `check_roadmap_consistent` refuse the usual phrasings of an outside review or audit, validated cryptography, an assessed 800-63 level or accessibility conformance in the packet and ROADMAP.md; `check_accessibility` refuses an accessibility conformance claim in the README, ROADMAP.md, site/index.html and site/llms.txt.
- The edge image's build fails unless the Caddy binary it compiles reports the release its runtime base image names (`CADDY_VERSION`); an update once moved the runtime to 2.11.7 while the build stage still built 2.11.6.
- The project site is redesigned, still without script: below a new hero, one page in six parts (what others have done, the software it was tested with, how it works, the rules, the hard cases, work with us), drawn as they scroll into view (some acts only on larger screens) and held still under `prefers-reduced-motion`. The hero shows the real sky round the north celestial pole for October 2026 (the naked-eye stars and the Milky Way, credited in NOTICE, which the page's copyright line links to), turning about the emblem once in twelve minutes. The emblem is rendered as a coin, path-traced in Blender: on the page it settles as the page loads, tilts toward the pointer and casts its shadow; the not-found page and the social card show it at rest with its shadow, and the README's header carries a render of the same model. The film the old hero played is removed with the Worker that served it (`edge/`), so every path is a file served as committed, and the site's policy drops `media-src`.
- The site's title and og:title read "Polaris ID: Identity built to be checked, not trusted.", the page's headline (owner's direction, 2026-11-17), and its og:site_name "Polaris ID". `check_public_claims_honest` takes the bare name, a "pre-pilot" qualifier, or, except in og:site_name, exactly "Polaris ID: " and the page's one h1, in each name field (the title and og:title, and any og:site_name or twitter:title) and refuses "certified" there; in every field of the card, its descriptions and image alt text included, it refuses "national", "deployed", "piloted", "production-ready" and a bare "unlinkable".
- `check_site_pages_render_under_their_headers` reads every srcset and imagesrcset candidate and each preload against the site's policy, so an image candidate or a font from another origin fails it.
- The wallet canary's eudi-dev `latest` lane pulls `ghcr.io/eudi-dev/eudi-dev:latest`, the name eudi-dev publishes under now. Under the old image name `latest` is v2.7.0 (built 2026-10-10), and the lane ran it while v2.7.1 and later went out only under the new name; lab/EXTERNAL-NOUNS.md records it beside the 2026-10-13 run. A step after the walk prints the version the lane ran and fails unless it is the release GitHub marks latest for eudi-dev/eudi-dev, asked with the workflow's own token, failing closed when that answer cannot be read (run here, without a token, on 2026-10-21, it failed for the old name's `latest`, v2.7.0, and for v3.3.1, passed for v3.3.2, the release marked latest that day, and failed with the API unreachable). v2.3.7 stays pinned by digest under the old name, where it is published, and the walk downloads release binaries and the pages link to the project under the new name.
- Negative vectors 0.3.1 (lab/interop/negative-vectors): the three "signer is not the named issuer" vectors (`x5c-leaf-names-other-issuer`, `x5c-leaf-names-other-host`, `x5c-leaf-uri-beats-host`) are graded `policy`, not `spec-implied`: oauth-wg/oauth-sd-jwt-vc#436 (merged 2026-10-14) adds to the draft that `iss` need not correspond to a subject name in the leaf, so refusing them is a relying party's choice. Their ids, verdicts and presentations are unchanged. Lab only; no product change.
- polaris-oid4vp's README states what the `fetch` callable given to `status.decide_by_fetching` must enforce, since a status URI can come from the issuer: `https` only, no loopback, private or link-local address (judged on the address connected to), no redirect, a 2 MiB body cap and timeouts.
- The eudi-dev walk removes its work dir, which holds the test wallet's key and credential, after a passing run; a failed run keeps it and prints one line naming it. The wallet canary runs the walk as a stranger does and checks that the dir is gone.
- The SBOM checker moves to ntia-conformance-checker 6.0.0, and the release gate now also requires every listed component to be in the graph the checker judged (no floating component, no unknown pointer): 6.0.0 judges only what the document's root reaches.
- polaris-oid4vp's README: anchor the CA that signs issuers, not a root that also certifies relying parties (`IssuerAnchorScopeTests`); where one root certifies both roles, neither anchoring nor the package can separate them. To accept only some of an anchor's issuers, pin `claims["iss"]` where `iss_bound` is `True`.
- Current files name the maintainer as Egor Khaklin and the former organisation name nowhere; a local database user or path is written as `"$(whoami)"`, `<user>` or `<worktree>`. History and the released migrations (with the routine body in 06_triggers.sql that must match one of them) keep the old name; .mailmap shows the old commit identities under the project's commit identity.
- polaris-oid4vp's ETSI TS 119 472-2 profile refuses a `verifier_info` with two or more `registrar_dataset` elements as this package's reading of RO-02 and RO-04, which state no count, and its vector is graded spec-implied; the `--verifier-info` example in the README and `--help` gives the certificate's `data` in RO-16's words.
- CI's bandit gate fails the build on a high-severity finding at any confidence (`--confidence-level all`, was `medium`), as SECURITY.md states, and `check_sast_scanning` requires that flag on the gating run.
- The container image CVE gate (Trivy, failing on a fixable critical that `.trivyignore` does not cover) now also runs weekly on main; its steps moved to `.github/workflows/image-cve-scan.yml`, which CI's `image-cve-scan` job calls, and `check_image_cve_scanning` requires a weekly run of the workflow holding the gate.
- The Version 3 report, its evidence record and the mathematical edition in docs/paper/ are rebuilt with their revision of 28 October 2026; the evidence record's provenance appendix lists what changed in the report and the record.
- The Version 3 report, its evidence record and the mathematical edition in docs/paper/ are rebuilt with their revision of 2 November 2026; the evidence record's provenance appendix lists what changed.
- `POLARIS_PQC_TRUST_ANCHORS_FILE` is removed. No route of the running application read it: a rotation goes through the key register, and the relying-party door and the operator's verify route check each stored signature under the public key stored with it (KEY-CEREMONY.md). `pqc_signing.verify_token_signature` now checks under the configured key only. A deployment that still sets the variable starts as before.
- WIRE-SPEC 3.5 states what a status assertion does not bind: no relying party and no challenge, so until `expires_at` a copy passes its checks at any verifier that trusts the issuer, and its `max_window_seconds` is unsigned; a verifier that needs the presenter to hold the bound holder key requires a holder proof (3.15).
- docs/design/anchoring.md states what a batch proof binds: the verify route recomputes the leaf from the anchor's row, so a proof it accepts is bound to that row; outside verification goes through the transparency log, which binds each batch root.
- `check_claims_manifest` holds the OpenID certification wording on every page that states it: the certification sentence in each of the site's `description` and `og:description` tags, each tag read alone (a surface written `PATH#meta:NAME`).
- docs/design/wallet-protocol.md names the clients of the protocol under its own heading, and `check_wallet_presentation` holds that section: it fails unless the section names both the browser bridge and native clients.
- CI: a pull request whose every path is a page, style, image, font, text, host rule or key file under `site/`, other than the emblem an example serves and any file named as a dependency manifest or lockfile, or one of the two files a site change carries (`CHANGELOG.md`, `docs/reference/claims.json`), skips the product suite's core part, the coverage shards, the TypeScript SDK, the CVE scan and the mdoc drill. The required gate, or the coverage gate for the shards, passes each of those skips only when the changes job's `beyond_site` output is exactly "false", and the invariant checks job, which every change runs, now runs the link check. `check_ci_skips_are_gated` requires the new output, and `check_ci_changes_allowlist_measured` requires that no code those jobs run, other than the checks the invariant checks job also runs, reads one of those files.
- The site is rebuilt around the Polaris card reference design (PC-0001): a render of the card that shows its surface or its inside under a lens and comes apart into its layers as the page scrolls, then why now, what Polaris does, what it is built for and how a check works, with a contact page at `/contact`. The landing page runs three scripts of its own and the contact page one, under `script-src 'self'`, and both read complete without them. The landing page carries structured data and a web manifest and serves the card's pictures 1600, 2560 and 3840 pixels wide. The pictures of the card are all rights reserved (LICENSES/LicenseRef-Polaris-Card-All-Rights-Reserved.txt); REUSE.toml declares the terms of every new image, and NOTICE and TRADEMARKS.md name what the Apache License does not cover. The OpenID Certified mark links to the Foundation's listing and its text alternative reads "polaris-oid4vp 1.0.0rc7 is OpenID Certified to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile for SD-JWT VC", as TRADEMARKS.md and LICENSES/LicenseRef-OpenID-Certified-Mark.txt now say; the page's description fields say nothing of the certification, and `check_public_claims_honest` holds one that says "certified" to that whole sentence at its opening. site/llms.txt names OID4VCgo's daily run and the outside projects that merged refusal tests taken from the negative vectors; docs/reference/claims.json lists the sentences the page states with their evidence, and `check_claims_manifest` fails if one leaves the page. `check_site_pages_render_under_their_headers` reads a JSON-LD data block as no script and holds every other script type, and `check_site_tokens_match_app` lets a sheet keep names of its own on `:root` while no sheet redeclares a name of the palette.
- The site's footer and its privacy notice name Khaklin Technologies LLC, the footer credits the sky (NASA/Goddard Space Flight Center Scientific Visualization Studio; Gaia DR2: ESA/Gaia/DPAC; CC BY-SA 3.0 IGO) with a link to NOTICE, and every link on the privacy notice and the 404 page is a 44 px target.
- site/sitemap.xml lists the site's two pages, and robots.txt names it; the page carries Google Search Console's verification tag.
- `check_public_claims_honest` holds a site h1 or h2 named by an aria-label to exactly its own text, and `check_interop_page_matches_the_count` fails when the site says "outside projects" anywhere it does not read the count (a "tested against N outside projects" sentence or the tally).
- site/ drops the earlier page's files that no page loads: 90 images and stylesheets (the coin's other poses, the sky, the acts' renders, the portrait and two logo sizes), with their entries in NOTICE, REUSE.toml and TRADEMARKS.md.
- REUSE.toml records the licence and copyright of the fonts, MapLibre GL JS (its stylesheet, and its script with the 17 packages it bundles), Lucide, Lenis and the Code of Conduct, with each licence's text in LICENSES/. NOTICE, TRADEMARKS.md and the four package NOTICEs say the Code of Conduct keeps its own licence, and the package NOTICEs carry the root NOTICE's sentence on what the Apache License covers.
- README.md shows the card (site/og.png) as its banner; docs/assets/hero.svg, the October sky only it showed, is removed.
- `check_mdoc_dc_api_claims_are_gated` lets a surface call the Digital Credentials API path and ISO/IEC 18013-7 Annex C experimental, each while a gate of its own holds (`--dc-api`'s refusal without `--experimental` and its test; no module of polaris-oid4vp but `annexc.py` naming `annexc`), holds the mdoc path to the refusals of `serve --format` and `verdict` and the tests of each, and reads "Annex C" and `annexc` as Annex C.
- The polaris-oid4vp container image installs polaris-oid4vp 1.5.0 from PyPI, by hash (it installed 1.2.0), so its next tag is v1.5.0.
- The OpenID4VP conformance drill (`scripts/polaris-oid4vp-conformance-drill.py`) runs fourteen modules of the HAIP verifier plan, adding present-credential-without-status, present-revoked-credential and wrong-vct, and reads the suite's status lists the way `serve --issuer-jwks FILE --status-same-key-prefix PREFIX` does (`--suite-ca CA.pem` for a suite on this machine), or with a resolver it labels HARNESS under `--harness-status`, which the weekly canary passes; an `--only` that selects no module exits 2; `ci.yml`, `lab/benchmark/README.md` and `lab/interop/README.md` give its counts (nine negative modules, five positive).
- `check_public_claims_honest`, `check_duress_claims_are_aware` and `check_post_quantum_claims_are_agility` read docs/reference/INTEROP.md and docs/reference/SPEC-COMPLIANCE.md, the two docs pages that point at the certification.
- docs/reference/WIRE-SPEC.md 2.2 says that an instant written with no offset is UTC, which is how polaris-verify and both SDKs read it.

## v1.0.0 — 2026-10-11 (an operator who is not the author runs the verifier)

1.0.0 is the contract milestone docs/RELEASING.md set: "That operator makes 1.0.0." IDFoundry/OID4VCgo's CI runs polaris-oid4vp, built from this repository's source at a commit it reviewed, daily and on each of its releases, since 2026-10-11. Polaris has never held real identity data and has had no independent security review; what a deployment on real data still needs is listed in [PRODUCTION-READINESS](docs/PRODUCTION-READINESS.md). polaris-oid4vp is 1.0.0, the verifier that was used; polaris-verify, polaris-sdk-python, polaris-id-cli and polaris-sdk-ts keep their release candidates, since no outside operator has used them. The OpenID certification stays polaris-oid4vp 1.0.0rc7 (certifications do not expire); the newest release runs against the OpenID Foundation's conformance suite every week in CI.

### Fixed

- `polaris-verify --verify-dir` reported a pack it refused before either witness ran (a public key of the wrong length, hex that does not decode) as SKIPPED, so a vector set holding such a negative could not pass on a correct verifier; every pack's verdict is now held to its expectation. Only a file that is not a pack is skipped (another artifact, whose row names the flag that checks it, or an object with none of a pack's fields), and a pack no backend can verify. A directory in which no real witness decided anything, such as the placeholder alone, exited 0, as did a genuine pack beside an object with no pack field expecting invalid; both now exit 2. A run that does not pass ends with "N of M as expected" and a line naming each cause, where it printed "verified with the app's real witnesses" beside a skipped or mismatched vector. The application's signing self-checks (issuance, status assertions, migration) refuse a key or signature of the wrong size with that reason instead of reporting a two-witness failure.
- `polaris-oid4vp` answered a wallet's Authorization Error Response with 400, encrypted or in the clear, where OpenID4VP 1.0 section 8.2 requires 200 for one the Response URI processes. One naming an outstanding request is now answered 200 with `{}` and no `redirect_uri`, and reported in `verdict.wallet_error` (never authentic, no claims). Neither form, encrypted or in the clear (section 8.3.1), closes the request: the key and the state are in the request, so anyone who saw it could send one. An unknown or expired `state`, a malformed `error` or an error beside a presentation still gets the constant 400.

### Added

- polaris-oid4vp checks OpenID4VP 1.0 `transaction_data`, opt-in per request: the key-binding JWT must hash each entry's string as sent, with an offered algorithm, and for an EU TS12 (SCA) entry carry a fresh `jti`, the request's `response_mode` and two `amr` categories; which entries each credential binds is a named option, and `polaris-oid4vp verdict` judges a captured response under both.
- polaris-oid4vp `verifier_info_profile="etsi-119472-2"` (`serve --verifier-info-profile etsi-119472-2`) refuses to start a request whose `verifier_info` does not meet ETSI TS 119 472-2 V1.2.1's OIDFVP-HAIP-COMMON-REQ-RO-01 to -16, naming the requirement, or whose DCQL query asks for more than its registration certificate registers; it checks shape and labels, not the certificate's signature, chain or registry. In either mode a registration certificate labelled with its own media type (`rc-wrp+jwt`, `rc-wrp+cwt`) instead of `registration_cert` is refused.
- `polaris-oid4vp serve --once` prints the request it starts as three launch links, `openid4vp://?`, `haip-vp://?` and `eu-eaap://?` (ETSI TS 119 472-2, which WE BUILD CS-02 v1.2 requires beside `openid4vp://`), one query behind each, after the parameters it printed before.
- `lab/interop/oid4vcgo/run.sh` takes a prebuilt wallet (`OID4VCGO_BIN`) or a source checkout (`OID4VCGO_SRC`) besides a released version, so a wallet project can run it on its pull requests.
- docs/reference/INTEROP.md: each outside implementation, what ran against the verifier, and its evidence.
- `release-images.yml` never moves a published release tag: before the publish job joins an image's index under the tag, `scripts/polaris-release-tag-guard.py` reads it at the registry, and only an absent tag or an index of the run's own two digests proceeds; a dry run reports what a publish would meet ([RELEASING](docs/RELEASING.md)).

### Changed

- `polaris-oid4vp`: a 200 from `Verifier.handle_direct_post` no longer means an accepted presentation, since a wallet's error response is answered 200 too. Acceptance is `verdict.authentic`; `serve` prints `<- 200 authentic` for an accepted presentation only.
- The scoreboard names its first outside operator, in test: IDFoundry/OID4VCgo's CI runs `lab/interop/oid4vcgo/run.sh` against the verifier (lab/EXTERNAL-NOUNS.md).

## v1.0.0-rc.72 — 2026-10-10 (an ML-DSA key or signature of the wrong size is refused, and a PostgreSQL major-version upgrade runs as written)

polaris-verify, the Python SDK and the application refuse an ML-DSA public key or signature that is not its parameter set's exact size before either witness runs; before this, a missing or truncated key could be reported genuine. Trust acceptance stayed fail-closed throughout. The application role's password reaches the database at first start only as a SCRAM verifier; a PostgreSQL major-version upgrade and its rollback are drilled as OPERATIONS.md writes them, and a deploy refuses a PostgreSQL image of another major than its cluster's; the deploy's secret pre-flight reads the stack as Compose resolves it; a managed PostgreSQL is initialised by one script. polaris-oid4vp keeps SD-JWT VC draft 19's never-disclosed claims by position, not by name, and accepts the EU reference PID issuer's document-signer certificates. The full list follows: 2 security, 13 fixed, 4 added and 1 changed entries.

### Security

- polaris-verify, the Python SDK and the application's verify with an explicit algorithm could report a signature as genuine under an empty or truncated ML-DSA public key (one witness decided); every verify site now refuses a key or signature that is not its parameter set's exact size before either witness runs. Trust acceptance stayed fail-closed: a short key never matches an anchor, and the anchor is what binds a key to an issuer.
- The application role's password reached the database as plain text on psql's command line at first start; the server now receives a SCRAM verifier.

### Fixed

- `polaris-oid4vp` judges the claims SD-JWT VC draft 19 keeps out of disclosures (section 2.2.2.3) by where a disclosure lands rather than by its name: it refused a disclosed `iat`, which the draft permits, and private claims that share a name (`degree.status`, `vehicle.exp`), and accepted a disclosed `vct#integrity` or `aka_vcts` and a disclosed sub-claim of `status` or `cnf`. An x5c leaf or CA certificate outside its validity, and a leaf whose key usage forbids signing, are named in the refusal instead of "does not chain".
- `polaris-oid4vp` accepts the EU reference PID issuer's document-signer certificates (extended key usage 1.3.130.2.0.0.1.2, no subjectAltName), which it refused; with no subjectAltName the `iss` is reported as unbound and kept out of `claims` and the status resolver, and a refused extended key usage is named in the reason.
- Athena's Authority, Proof policy and Trust graph tabs each drew the whole constitution board above their own view; each tab now shows its own view alone.
- A deploy whose PostgreSQL image was another major than its cluster's (a FROM line moved and deployed, as a dependency bump proposes) recreated the database on a cluster that server refuses, and it stayed down until the line went back. `polaris-deploy.sh` now refuses before building, either way, and names the documented upgrade; a Helm upgrade does not check.
- After the documented major-version upgrade, and after its rollback, pgBackRest's stanza still named the other cluster, so WAL archiving failed (error [028]) until an operator found the stanza upgrade. Both now upgrade the stanza and take a full backup, asking the stack whether it archives; the deploy prints pgBackRest's error and, on [028], the two commands.
- A managed PostgreSQL, whose owner is not a superuser, could not load the schema as ENCRYPTION-AT-REST.md said; `scripts/polaris-db-init.sh` initialises one after a single grant.
- A weak application-role password stopped the database's first start after the schema had loaded; it now stops before anything is written.
- The application role briefly had the public development password while the schema loaded, and kept it if a migration failed; it now gets its own before the load, and an empty one is refused in production.
- Under pipefail, a pipe into `head`, `grep -q`, `grep -m` or `grep -l`, or an `awk` that exits, failed when the writer outlived the match (SIGPIPE, exit 141), so a check such as the edge-limits drill's "the upstream served the slow body" could pass without firing; 101 such pipes in 40 shell files now read to the end, and `check_shell_pipes_read_to_the_end` refuses a new one.
- The deploy's secret pre-flight read one compose file and a list kept in the script, so the HA and DR profiles' secrets and the TLS certificates went unchecked, and a deploy that pulled checked the release it started from. It now reads the stack as `docker compose config` resolves it, with its overlays, requires every file the stack mounts from the secrets directory, refuses a setting that names a secret its service does not mount, and checks again after its own `git pull`.
- OPERATIONS.md's PostgreSQL major-version upgrade read the compose project with `config --no-interpolate`, which Compose 2.38 refuses on the production file's secret binds, so steps 4 and 6 and the rollback stopped before they began; they read it as the deploy does, with polaris.env loaded.
- The patronictl shorthand in OPERATIONS.md and FAILOVER.md loaded the HA overlay without the blue-green file it extends, so Compose refused it ("app-green has neither an image nor a build context") on the first HA command; it loads the blue-green file before the HA one, as LINUX-SERVER.md and DEPLOYMENT.md do.
- A restore whose backup's database settings could not be applied or read back exited 12 before it checked the application role's privileges, so a privilege the backup did not hold went unreported; it now checks the privileges first and, when both fail, prints both and exits 11.

### Added

- Axle's Kotlin OpenID4VP client (OpenWallet Foundation Labs), driven by a harness written here, presents to the published verifier, 1.0.0rc16; the README's count of outside implementations is 15. Not in the weekly canary.
- `scripts/polaris-pg-upgrade-drill.sh` runs OPERATIONS.md's PostgreSQL major-version upgrade (16 to 17) and its rollback as written, and requires every table's rows, the sequences, the catalogue, roles and grants, a credential issued before and pgBackRest's health to be the same on each side; its control must name one audit row changed on the new major. CI runs both nightly and on pull requests that change what they run.
- The release SBOM build runs before a release: read-only and with no signing identity, on pull requests that change how the SBOMs are made and weekly on main, holding the six SBOMs to SPDX 2.3 and the NTIA minimum elements; only a release run attests and publishes them, and only the files whose digests the build reported.
- CI parses every `docker compose -f` file set the documents, scripts and workflows name, with the flags each call uses, under the runner's Compose (nothing starts), and fails on a set that does not parse, naming each document and line that uses it; `check_documented_compose_files_resolve` requires every file a call names to exist.

### Changed

- The operability gate in PRODUCTION-READINESS has 29 criteria, 22 PASS: OP-29, a PostgreSQL major-version upgrade drilled there and back as OPERATIONS.md writes it, passes.

## v1.0.0-rc.71 — 2026-10-10 (the application's database role keeps only what it is granted, through restores, deploys and upgrades)

A restore and a deploy no longer give the application's database role back what the schema revokes, and the role reads an event partition only through its parent; an upgrade raises a production database's anonymity floor of one to twenty; an offsite bucket is an encrypted second repository (breaking), and ZK proofs from earlier binaries no longer verify (breaking). The full list follows: 25 security, 89 fixed, 75 added and 42 changed entries.

### Security

- The chart mounted every key of its Secret into the app's pod, the superuser's and the replicator's passwords, both servers' TLS keys and the backup repository's credentials among them; each pod now mounts only the keys it reads, at 0440 (lab record 017).
- The HA and DR profiles' etcd authenticates its clients, and Patroni's REST API refuses unauthenticated writes; both accepted any container on their networks (lab record 017).
- **Breaking**: ZK proofs are built with Plonky2's zero-knowledge configuration; earlier binaries built sound but non-hiding proofs, which no longer verify.
- A production database kept the notional sample's anonymity floor of one and closed epochs of two members; it now restores twenty.
- The access log records method, path and protocol, no longer the query string or the referrer (lab record 017).
- A restore to an earlier point no longer revives what was withdrawn after it, nor reissues identifiers already issued (lab record 017).
- The rate limiter's Redis authenticates: an ACL user per role, the default user off, the password from a file; production refuses Redis without one (lab record 017).
- Behind a load balancer or NAT the edge served /metrics and /api/metrics, which carry the duress counter, to every client; unset, it now serves them to no one.
- Behind a load balancer every client shared one rate-limit bucket; the edge now trusts the balancer the operator names and refuses forged X-Forwarded-For.
- The edge, app, pooler and Redis containers run on read-only roots; pgbouncer writes its generated config, which holds the database password, to memory rather than the container's disk layer.
- A client sending its request slowly held one of the app's synchronous workers until it finished; the edge now reads each body whole (up to 1 MiB) before the app sees it, and ends slow clients.
- A recovery requested by an authority with no standing over the person must be witnessed by the person's original issuer (UC-9).
- Werkzeug 3.1.9 (GHSA-g6x2-hccm-hh4m: safe_join accepted Windows device names; Polaris runs on Linux and calls it only through Flask's static files).
- A holder key rotation or revocation is refused unless its signer is still the live key under the per-token lock, closing a read-before-lock race a stolen-but-live key could ride.
- The Atlas answered a refused parameter with the exception's text, which could carry the request back; it states a fixed sentence.
- An operator bound to one authority could be served other authorities' Atlas counts from its response cache.
- The database refuses a successful verification of a dead credential, outside its permitted contexts, or across an untrusted edge.
- An operator bound to one authority can no longer activate a reserve another authority issued (UC-4).
- The Atlas no longer returns events naming their holders; the access check reads every SQL source.
- Under real signing, possession routes accept a signature only under a key its authority had registered; a planted signature row vouches for nothing.
- The application role can no longer insert, update or delete a credential's signatures; `polaris migrate-population` runs as the schema owner.
- By setting only its session's timezone, the application role could date signatures, audit rows and revocations up to fourteen hours off and approve a recovery before its cool-down ended; every routine, column default and view that reads the clock now reads UTC.
- A restore into an initialised database, as the recovery runbook and the major-version upgrade do it, gave the application role back what the schema revokes: writes to the append-only tables, the counts and the registers, UPDATE on every column of AppUser, and the owner-only retention routines. The recreated objects took the database's default privileges. `polaris-restore.sh` now restores the backup's privileges as they were and checks them against the dump (exit 11 otherwise); DR.md no longer reloads one table from a dump, which also dropped its triggers and policies.
- Every deploy gave the application role back DELETE on EnrollmentCode, which migration 2026-09-11-017 revoked: `--sync-objects` re-runs `09_grants.sql`, which grants every table and revokes only what it names. The code's one-way-door trigger guards UPDATE only, so an issued or redeemed code could be erased and reissued with no attempts counted. `09_grants.sql` now revokes it, and a test requires one sync to change nothing a migrated database holds: views and their options, triggers, routines, every role's privileges, default privileges and database settings.
- The application's database role can no longer read an event partition directly, only through its parent, whose privileges, and on VerificationEvent and TokenLifecycleEvent the authority policies, apply; no product path read one. The partition lock and the detach revoke every privilege on a partition.

### Fixed

- An upgraded production database kept the notional sample's anonymity floor of one, so `uc11_close_epoch` could close epochs smaller than twenty: the production init sets twenty only when a cluster is first initialised, and no migration or object sync set it. Measured on 2026-10-10: an rc.70 production database upgraded to the tree before this fix read 1 where a fresh install read 20. `polaris-migrate.sh --sync-objects`, which `polaris-deploy.sh`, the Linux installer and the chart's migration Job now run with `POLARIS_ENV=production`, raises exactly that one to twenty, reads it back and stops the upgrade otherwise; a floor the authority set to another value stays, with a warning below twenty, and a database that is not production is not touched. Tested with a stand-in database client; no installation outside this project's own tests exists.
- The Linux installer went on to its health check when a migration or the object sync failed, and past a Docker service that did not start, a failed image build or a failed secrets generation: each ran inside an `&&` list, which `set -e` does not stop. It now stops at the step that failed and names the command to re-run.
- A restore lost the database's own settings: `pg_restore` applies `ALTER DATABASE ... SET` and `ALTER ROLE ... IN DATABASE ... SET` only with `--create`, which `polaris-restore.sh` does not use. Restored into a new database, the revocation bound, its window and the anonymity floor fell back to the procedures' defaults and the clock to the server's (on the shipped images the values `09_grants.sql` sets, so only an operator's own values were lost); restored into an initialised one, the target kept its own, a notional-sample floor of one included. `polaris-backup.sh` now records them in the backup under its manifest, and the restore replaces the target's with them, reads them back and exits 12 when they differ or cannot be applied. Backups taken earlier restore as before and say so. The round trip is tested against PostgreSQL in CI, and the format, the quoting and every refusal without a database. No installation outside this project's own tests exists.
- The documented upgrade (OPERATIONS.md, LINUX-SERVER.md and the release notes) restarted the old images or ran the deploy alone; it now checks out the release, creates any missing secret files and runs the deploy, which re-applies the database objects. An install made at v1.0.0-rc.70 or earlier lacks three files `docker-compose.prod.yml` mounts (`polaris_secret_key_fallbacks`, `polaris_redis_password` and `redis_users.acl`), six with the HA/DR overlays; `polaris-generate-secrets.sh` writes all six. `polaris-deploy.sh` refuses to start while a secret file `docker-compose.prod.yml` mounts and the production configuration validates is missing, and `polaris-generate-secrets.sh` refuses a directory where a secret file belongs (Docker Compose creates one at a missing bind-mounted file, and before 2.30 at a missing secret file) instead of reporting the secret present.
- `polaris-restore.sh --verify-schema-version` reported every migration missing on every good restore: it read a column `schema_version` does not have and discarded the error. It now judges each migration by its latest event, as `polaris-migrate.sh` does, and fails closed when it cannot read the table.
- The documented PostgreSQL major-version upgrade deleted the live database volume before the restore was verified, chosen by a name match that could pick another stack's volume. It now keeps the old cluster as a copy until the restore verifies, finds the volume by its compose labels, refuses a second run, and documents a rollback.
- The README said all eight outside libraries and tools presented through a wallet built here; SpruceID's adapter and ERICA ran their own wallet harnesses. Its OpenID Certified badge now names the certified version, 1.0.0rc7.
- Under real signing, the relying-party route refused a credential with no issuance record: every credential a recovery issued, and every credential once the audit purge reached its record (five years under either retention template; credentials are valid for ten). Its key check dated by that record; it now dates such a credential by its first signature, written in the transaction that made it.
- A revocation past the rate bound showed "An internal database error occurred"; the console now asks for a co-signing authority.
- Run with `sudo` on a systemd host, the documented upgrade, rotation and first-operator commands failed for want of `POLARIS_DOMAIN`; the scripts now read `polaris.env` as the unit does.
- A sealed secret store set up as SECRETS.md said left `polaris.service` reading the shredded plaintext directory at its next start; an empty `POLARIS_SECRETS_DIR` is now refused.
- SECRETS.md said a sealed store's key is not on its disk; an age identity kept on the host is. The doctor and every start now say when the secrets are plaintext on disk.
- DEPLOYMENT.md's first-operator command omitted the `--reason` the script requires.
- The install guides did not say to register the signing key, without which every relying-party verification is refused; the doctor now fails when an active credential signed for real is under a key its authority had not registered when it was signed, names the key, and warns to re-issue what no registration can fix.
- The scaling documents no longer present the signature check's rate per core as the verification route's capacity, nor unmeasured worker, replica and host scaling as measured.
- A caught-up replica of an idle HA cluster no longer reads as lagging; reads stayed on the primary (lab record 017).
- SECRETS.md still said Redis runs without a password.
- The production compose file passes `POLARIS_TRUSTED_PROXIES` and `POLARIS_METRICS_ALLOW` to the edge; both were documented and never arrived.
- A host install archives WAL by default, as a Compose stack does; its env template turned archiving off.
- `polaris-migrate.sh` read a schema registry it could not read as nothing applied and planned every migration; it now stops.
- The observability overlay's Prometheus scraped the app through the public edge, which refuses `/metrics` by default; it now finds the app on the stack's network by name, blue-green included.
- DR.md's point-in-time restore brought the app back without the revocations, key events and other withdrawals made after the target; it now re-applies them first.
- A duress record still being written when a worker stopped was abandoned with its daemon thread; the worker now waits for it (a killed worker can still lose one in flight). Kubernetes pods pause before draining.
- OPERATIONS described pgbouncer in transaction mode; it runs in session mode, which keeps each operator's row-level-security scope to its own connection.
- On Kubernetes, a worker that started before Redis counted rate limits alone for its whole life, reported healthy; it now moves to Redis once Redis answers.
- KEY-CEREMONY.md rotated keys with a trust-anchors file the running app never reads; it now rotates through the key register.
- The enrolment-fold concurrency test's control changes an enrolled person's jurisdiction for real, so earlier tests cannot leave it with nothing to fold.
- deploy/README described a single-PostgreSQL Helm chart and OPERATIONS an unrestricted metrics edge; both now match the code.
- On Kubernetes each edge replica kept its own TLS state: a restart ordered its certificate again and two replicas served different roots; the chart keeps one internal root, serves and reloads a cert-manager Secret (`edge.tls=secret`), and runs ACME on one replica's kept volume.
- PQC-POSTURE no longer says Falcon signing time depends on the message: measured natively (record 015, step 4), it does not; the signer stays experimental while FIPS 206 is a draft.
- A population migration counts a credential as migrated only when its target signature has no deprecation date; one already set to lapse is refused with the re-issue instruction instead of the database's error.
- The rolling-deploy drill, backup and restore read compose's output whole before matching it; under pipefail an early grep -q exit could SIGPIPE compose and fail a check that had passed.
- The internal-hop key-exchange drill retries a TLS probe that returned nothing and names one that never ran, instead of reporting an empty measurement.
- The trigger mutation drill credits a mutation only when the tests that failed fail again, so a flaky test can no longer hide an untested refusal.
- The failover drills compare acknowledged inserts by identity: two totals read while writes continued once reported a landed write lost in CI and could hide a real loss; the Kubernetes drill now fails on any loss under synchronous replication.
- Every documented install reaches the current candidate; a bare `pip install` gets 0.1.0, which predates every fix in SECURITY.md.
- The plug-and-play matrix tests the SDKs' current candidates on a genuine and a tampered credential, not npm's `latest`.
- The EU-library lab wallet's lockfile carried nine OSV advisories (Bouncy Castle 1.83, Kotlin 2.2.21); it pins fixed releases.
- polaris-sdk-ts requires Node >= 20.19.0 for its post-quantum dependencies; rc.8 declared >= 18 but does not load there.
- polaris-oid4vp decides status lists the draft sizes as ordinary; a 2^20-entry list with 10% revoked was refused as malformed.
- polaris-oid4vp keygen marks the listener certificate for server authentication; Apple's TLS policy refused it.
- polaris-oid4vp refuses a presentation disclosing claims the request did not select, which OpenID4VP 1.0 section 6.4 forbids; it accepted one.
- polaris-oid4vp keygen gives its CA and leaf the key identifiers RFC 5280 asks for; Multipaz's trust manager skipped the CA without them.
- The checks layer skips other checkouts nested in the tree (agent worktrees); four checks failed on their stale copies.
- polaris-oid4vp serves the request object with `Cache-Control: no-store`, as the German EUDI wallet guide's request_uri response does.
- The record 007 Pomerium demo maps `*.localhost.pomerium.io` to loopback itself; public DNS stopped resolving it.
- CI's coverage floors are enforced again: since 2026-09-30 a failed coverage export left them comparing nothing, and passing.
- A fresh install named no step to register its signing key, so relying parties refused its credentials; `polaris-key-event.sh register <agency> --current` registers it from its first signature, so credentials issued before it verify too, and the installer, a deploy and the doctor name it.
- `polaris-key-event.sh` never registers a retired or compromised key again, and one authority's key events run one at a time.
- The trigger refusal drill no longer reports a refusal untested when the test that caught it failed inside a subtest beside a flaky one.
- Two C1 privilege-boundary tests no longer fail when a trigger's random fold runs inside them.
- The README's OpenID Certified badge now names what it covers: the polaris-oid4vp verifier, not Polaris.
- The SQL console runs one statement per query; a second statement could lift its five-second limit.
- SECURITY.md called PyPI's publish attestation the same kind of provenance as build provenance; it says what each is.
- A credential's page and both investigation pages read its verifications through an index, not a full scan.
- Release SBOMs failed the NTIA minimum elements and four were invalid SPDX; the release checks both before publishing.
- The advisory-lock check reads locks taken in functions; the holder key register's lock gains contention tests.
- The migration page and API.md no longer say a migration always writes a placeholder; it signs with the signing module in force.
- A migration's signature was dated by the credential's issuance, so its key read unauthorized; each is dated by its own.
- A holder's pack was refused at the relying-party door once a migration added signatures; any in force verifies.
- Closing a migration window cut superseded signatures off at once, whatever its grace; they verify until the date.
- Under the placeholder profile a population migration wrote a signature no verify path accepted; now issuance's.
- A population migration onto a set nothing here signs with (SLH-DSA) is refused before it starts.
- The warrant audit page no longer says zero-knowledge events come back redacted; they are never returned.
- The Atlas marked every withheld count "<5", false for one withheld for its whole's sake; it shows a neutral mark.
- A person's investigation page takes its colours from the theme; a credential value read at 3.48:1 in light.
- A credential's investigation page found its successor by scanning every credential: 904 ms at 3.6 million.
- A credential's page read its device bindings and revocations by scanning those tables.
- Record pages' tables scroll at phone width, and their hard-coded pill colours (3.49:1) take the theme.
- The public walkthrough said post-quantum signing protects against coercion; it now marks where each rule is enforced.
- An Atlas series could carry one bucket more than asked, and its authority filter took non-ASCII digits.
- The simulator stamped events on the host's clock, so on a host off UTC the Atlas's hour windows missed them.
- The UI drill and the performance baseline refuse a port another server holds; the drill's app no longer outlives it.
- A failed deploy did not roll back on Docker's containerd image store (Engine 29's default) or on a stack whose app is not `polaris-app`.
- In the Atlas, a hovered tab keeps its label and a lone interval is drawn; a stacked chart no longer reads a withheld value as zero.
- Public pages: no empty band above the first line, a visible secondary action, a four-column feature grid.
- Every page showing the OpenID® Certified™ mark names the OpenID Foundation as its owner, as its trademark policy (2.2) asks.
- SPEC-COMPLIANCE.md said `vc+sd-jwt` credentials are verified; the verifier refuses them (`issuer_typ`), as its README says.
- The EU-library lab walk failed its dependency check on a clean machine: its verification metadata missed one BOM a cold cache fetches.
- The duress wording check passed the noun "compulsion resistance"; API.md and DATA-MODEL.md named the mechanism with it.
- API.md pointed at `app.py` for the federation check; it is in `verification_routes.py`.
- The signals queue said "N of M active" while counting every credential with a duress code, in 923 ms.
- Delete buttons for a person, a credential and an authority, which the database always refuses, are gone.
- A credential issued by recovery carried a placeholder for a signature and verified under nothing; approval now signs it.
- Issuance and migration recorded the algorithm a request named, not the one that signed; now the signing key's set.
- The readiness ledger said a Module-LWE break needs no verification code; the hash-based fallback has no signer or verifier.
- A status change to a number that is no credential reported success.
- A refused deep page number now says what to do instead and offers the list back.
- The population recount's lock test passed with the lock deleted; it now holds a fold that touches no row.

### Added

- The plug-and-play matrix runs site/llms.txt's command block as written against the published polaris-verify, on every operating system and interpreter it covers and on any pull request that edits the file, and holds the exit codes the file states.
- `docs/reference/claims.json` maps every README badge and the listed status sentences of the README, the site, `site/llms.txt` and the scoreboard to where each is published, its evidence and how to reproduce it; `check_claims_manifest` fails when a badge has no entry, a listed badge or sentence is gone from its surface, evidence does not resolve, or a stated count of outside implementations differs from the implementations named, each counted once on its own dated scoreboard rows.
- `scripts/polaris-throughput-measure.sh` measures online verifications a second through the production path, per app vCPU and across two replicas, weekly; SCALING.md sizes a deployment from it.
- `scripts/polaris-zone-loss-drill.sh` kills the database leader's node, then Redis's, on a three-zone kind cluster.
- The edge reads a client's address from a PROXY protocol header sent by an L4 balancer the operator names.
- `lab/strategy/006/alerts.sh` fires the certificate, backup and archive alerts on their real conditions and clears them on repair; CI runs it after try.sh.
- `/metrics` reports this instance's clock against the database's (`polaris_clock_skew_seconds`); PolarisClockSkew pages when they disagree by more than 2 s for 10 minutes.
- `/metrics` reports the database's WAL archiving as `pg_stat_archiver` sees it; PolarisArchiveFailing pages when the newest attempt failed and none succeeded since.
- `/metrics` reports a configured read replica's lag against the deployment's staleness limit; PolarisReplicaBehind pages when it stays beyond it, or unreachable, for 10 minutes.
- `/metrics` reports the size and free space of the state directory's filesystem, the database's on a single host; PolarisDiskFilling pages above 90% used for 10 minutes.
- The observability overlay reads the certificate the edge serves under the deployment's domain; PolarisCertificateExpiring pages under 14 days, PolarisEdgeProbeFailing when it stops answering.
- `BackupEvent` records each completed backup and verified dump; `/metrics` reports the newest per kind, and PolarisBackupStale pages when none has completed for 26 hours.
- A point-in-time restore drill: a restore to a chosen moment brings back exactly what was committed by then, and nothing after.
- `scripts/polaris-reconcile-restore.py` re-applies withdrawals made after a restore point through their own paths; `RestoreRecord` records each run.
- `polaris-pitr-drill.sh --reconcile` withdraws trust on both sides of a restore point and requires nothing looser afterwards.
- `scripts/polaris-restore-verify.sh` restores the newest backup into a scratch copy and proves it against the live database.
- A weekly timer and the first deploy verify a restore; `PolarisRestoreUnverified` pages when none is 8 days old.
- WAL archiving is on by default to a local pgBackRest repository; the deploy takes the first full backup, `polaris-backup.sh` the scheduled ones.
- A Helm upgrade runs the pending migrations in a pre-upgrade Job; `polaris-helm-upgrade-drill.sh` upgrades the previous release's chart on kind.
- `/api/health` compares this instance's clock with the database's and reports `clock` degraded beyond 2 s of skew.
- A per-process database connection pool (`POLARIS_DB_POOL_SIZE`, 1 in the production compose file and the Helm chart): each checkout resets the session and the pool is keyed on the exact connection settings; verification went from about 300 to at least 800 requests/s on one host (lab record 017).
- The transparency logs can be anchored in Bitcoin: `ChainAnchor` records each checkpoint, published at `/api/v1/transparency/anchors`.
- polaris-verify `verify_chain_anchor` decides an anchor against block headers it reads itself, from a node or two agreeing sources.
- `polaris-chain-anchor.py` builds, verifies and checks anchors; `polaris-id anchor-record` records one as the schema owner.
- Production boot validates every POLARIS_* setting against a declared schema and refuses to start, naming each wrong one: an unreadable secret file, the development database password, a placeholder security contact (lab record 017). docs/operator/CONFIG.md is generated from it.
- An operability gate in PRODUCTION-READINESS: 28 criteria for running Polaris without its author, each PASS citing evidence a check resolves (lab record 017).
- A signed release path for the server: from a tag, with PUBLISH and the maintainer's approval, the five images and the chart go to ghcr.io signed keyless with provenance and SBOMs; none is published yet.
- Supply-chain pins: the Caddy plugin at its release, etcd to the 3.6 series, the Calico manifest by SHA-256, CI images and Trivy by digest; Dependabot reads the compose files, npm lockfiles and published packages.
- Rotating the session key logs nobody out: the retired key verifies what it signed and signs nothing; --drop-old ends every session.
- A drill rotates the issuer key on the try.sh stack and then declares the old one compromised; CI runs it after try.sh.
- scripts/polaris-key-event.sh registers, retires or declares compromised an authority key on the Docker stack, as the schema owner.
- scripts/polaris-doctor.sh judges every component of the Docker stack and names the failing ones; a drill breaks four and requires each named.
- scripts/polaris-evaluate.sh judges an install and writes a report that says what it does not establish; CI breaks a rule and the edge under it.
- An experimental FN-DSA signer: Falcon-padded-1024 keys sign only under POLARIS_EXPERIMENTAL_SIGNERS, never in production, two-witnessed (liboqs, then @noble/post-quantum under Node); migration 2026-10-06-001.
- A population migrates onto the FN-DSA family where its opt-in holds: 2,000 credentials re-signed at 604/s against ML-DSA-87's 319/s, nobody dark (quantum-event drill, POLARIS_QE_TARGET).
- A lab step puts a checkpoint of the three transparency logs into Bitcoin block 969876 through OpenTimestamps; its verifier reads the block from two sources.
- The FN-DSA family (draft FIPS 206) is verified, optionally: the detached verifier and both SDKs accept Falcon-padded-1024 and refuse Falcon-512; conformance runs its genuine case for a verifier that declares it.
- Algorithm migration is tested through arbitrary sequences, and in the lab through seven signature families.
- polaris-oid4vp asks for a nested claim and its value (`--claim age_equal_or_over.18=true`): one statement of an EUDI PID, not all of them.
- polaris-oid4vp verifies an issuer `x5c` through the intermediate CAs it carries, link by link in order, as eudi-dev v2.5.0's PID Provider sends.
- An issuance tunnel serves only the wallet's OpenID4VCI endpoints over your own tunnel, so a wallet can be issued a demo copy.
- A one-command helper mints an OpenID4VCI wallet-copy offer through the operator route, for the issuance-tunnel demo.
- A README badge for the pre-pilot status; the outside implementations are listed under Tested against.
- A Discord server for questions and conversation, linked from the README, CONTRIBUTING, SUPPORT.md and the issue chooser.
- Exact credential and live-signature counts by authority, kept by triggers that only append (`PopulationCount`).
- Indexes for expiring credentials, credentials by status, issuance in a window and one credential's verifications.
- Find a credential by number, token value or card serial, or a person by name and date of birth; the text stays out of URLs.
- An index for finding a person by date of birth and the beginning of the name.
- A credential's page offers the operations its state admits; a person's page offers recovery and the warrant audit.
- The verification log filters by credential, and a credential's page links its every verification there.
- An index on every foreign key between tables that grow with the population, and a test that reads the catalogue for one missing.
- Exact enrolment counts by jurisdiction and status (`EnrollmentCount`), kept by triggers; the application role cannot read the per-person row.
- An index for counting the active credentials that carry a duress code.
- Hourly and daily activity counts by authority, context and outcome, kept by triggers; no person, place or minute.
- The Atlas Overview shows the latest state epoch and anchor batch, and the Athena board's verdict on the database.
- Atlas breakdowns and cross-tabs compare with the window before; a change shows only where both counts do.
- polaris-oid4vp runs behind a proxy or tunnel: `--public-base-url` sets the wallet-facing HTTPS origin, `--no-local-tls` serves plain HTTP.
- The README and polaris-oid4vp's page list every outside implementation the verifier is walked against: maintainer, language, last walk.
- The wallet canary walks the EU reference OpenID4VP library too, so all five implementations are re-run weekly.
- A sixth implementation, vck (A-SIT Plus, Kotlin), presents to the published verifier a credential it issued; re-run weekly.
- A lab walk decides outside status lists: the draft's test vectors, its signed example and the OpenWallet Foundation's tokens.
- The wallet canary runs the OpenID Foundation's conformance suite weekly against the published verifier, with both controls.
- Four more walks against the published verifier, re-run weekly: the EU iOS OpenID4VP library, irmago (Yivi), SpruceID's adapter and Procivis One Core.
- ProtocolSoup v4.0.0, a wallet the OpenID Foundation lists as certified, presents to the published verifier; re-run weekly.
- ERICA, the German EUDI Wallet programme's verifier testing tool, presents and runs its negative modes; it passes 48 of 49 request checks.
- Multipaz 0.101.0 (OpenWallet Foundation) presents to the published verifier; re-run weekly.
- The EU reference PID issuer issues a PID that the published verifier accepts, trusting only the issuer's test root; re-run weekly.
- A credential issued under a `did:cheqd` on a local cheqd ledger, its status list on the ledger, is accepted and its status decided; re-run weekly.
- The weekly canary also runs ERICA, and the EU iOS library with the wallet kit's own request-object encryption.
- polaris-oid4vp encrypts the request object to the wallet's key when its `wallet_metadata` asks, as the EU iOS wallet kit requires.
- polaris-oid4vp `serve --verifier-info` adds attestations such as a registration certificate to the request, as the German wallet requires.
- A check that the product suite's parallel CI parts share one setup and that its required job gates on each.
- `scripts/polaris-rp-register.sh` registers a relying party on the Docker stack, where `polaris rp-register` could not reach the database.
- CI walks a fresh host to a credential a relying party verifies online, counting the operator's inputs and reporting the time.
- The doctor warns when continuous archiving is off or the backup repository is on the host it protects.

### Changed

- **Breaking**: an offsite bucket (`POLARIS_PGBACKREST_S3_BUCKET`) is a second pgBackRest repository, repo2, beside the local one it used to replace, encrypted by pgBackRest (aes-256-cbc). An install with a bucket must, before upgrading, rename `repo1-s3-key` and `repo1-s3-key-secret` to `repo2-s3-key` and `repo2-s3-key-secret` in `pgbackrest_repo_creds.conf`, add a `repo2-cipher-pass` of 32 characters or more there, and point a bucket that was written unencrypted at a new `POLARIS_PGBACKREST_S3_PATH` (DR.md, section 5, migration). The postgres container refuses to start with a bucket and no passphrase, with a passphrase in its environment, or with any repository off the host (an operator-mounted `repo.conf` included) that has no cipher, and `polaris-deploy.sh` refuses the same before it starts anything. Scheduled and first backups go to both repositories, and the weekly restore check verifies the newest offsite backup.
- The stack, the chart and CI run Redis 8 (was 7.4) and HAProxy 3.4, a long-term-support release (was 3.1, no longer maintained). Redis 8 is offered under AGPLv3 as well as the RSALv2 and SSPLv1 of 7.4.
- The chart spreads its replicated pods across nodes and zones, runs two edge, router and pgbouncer pods, and moves Redis.
- The HA profile and the chart replicate synchronously by default; a failover loses no acknowledged write (lab record 017).
- Dependabot groups each directory's minor and patch updates into one pull request per run.
- CI runs the product suite as three parallel jobs behind its one required check, so the slowest part alone sets the wait.
- `/api/health/ready` answers for one instance (custody, the second witness, local disk) and leaves the shared database to `/api/health`; the edge and the Helm readiness probe route on it, so a database failover no longer takes every instance out of rotation (lab record 017).
- security.txt's contact defaults to security@ the deployment's domain when none is set.
- The scoreboard records the IETF SD-JWT repository listing polaris-oid4vp among its implementations.
- The README's badges return in three rows, with a tested-against badge; each package README gets a badge row; the site links Discord.
- The README is a front page: what it is, a one-minute check, outside evidence, the guarantees and limits; detail moved to the docs.
- The project site is rebuilt: one claim, the one-minute check, outside evidence first, and the limits; still no script.
- MISSION.md's second item reads "ML-DSA-65 by default", not "Post-quantum by default", by the owner's direction (2026-10-03).
- The Khaklin Technologies lockup carries the trademark sign (™) on the site, its social card, the README hero and the console; the mark is applied for at the USPTO.
- The site's sky turns visibly around the pole star, two star layers at different speeds, and the glow behind it breathes; CSS only, and still under prefers-reduced-motion.
- The operator console is rethought around what Polaris is now: grouped, role-gated navigation; new sign-in, landing and Overview.
- The Atlas shows counts only: its map points, event feed, records grid and person focus are withdrawn.
- The Atlas reads hourly and daily totals, never an event: the page from 6.7 s to 31 ms at ten million verifications.
- The Atlas withholds every count below five and any figure that would give one back; a narrow question is logged.
- The Atlas map draws counts per jurisdiction only; its cluster, hexagon and timeline layers are withdrawn.
- An Atlas filter takes one context and one authority at a time, and every Atlas figure counts any non-success as a failure.
- No event coordinate is indexed or written: five indexes go, and the optional PostGIS path is withdrawn.
- The token export carries no coordinate, as no page shows one; its events name their fields.
- Athena's Constitution tab reads each mechanism from the connected database's catalogue when opened.
- Athena's self-test attempts six forbidden writes, rolled back, and shows on each rule what refused it.
- The Overview costs the same at any population: 10.4 s to 0.12 s at two million persons.
- Console counts read to thirteen digits and beyond; a capped count says "or more".
- The seven operation forms start from one record found by lookup instead of listing every credential or person.
- Lists page by key by default; an old page number answers while its offset stays within 10,000 rows.
- A filtered verification log reads at most 20,000 events for a page and says how far it looked.
- A credential's page and the investigation pages show the latest rows and cap their lifetime counts.
- The wording checks read the three pages served without sign-in: landing, sign-in and walkthrough.
- The enrolment summary reads the maintained counts: 7.2 s to 14.5 ms at two million people, in 64-bit counts.
- The credential page is rebuilt: facts beside proofs, one table per kind of row, empty kinds in one line.
- On a phone, each list keeps a row's identifier, state and holder; the rest is on the record's page.
- A status change is offered only where the database makes it; revocation keeps its own operation.
- The SQL console shows at most 500 rows of a query, read from a server-side cursor, and says when there are more.
- A web request's statements end two seconds before its worker's timeout, so no query outlives its request.
- The landing emblem has no ring; a soft gold halo sits behind it.
- `polaris-id migrate-algorithm` signs as the route does; `--signature-hex` and `--signature-file` are withdrawn.
- CI runs the product suite's app-role suite and ZK steps, and Real PQC's web suite, as jobs of their own.
- The coverage step stops re-running suites the product suite's other steps run.

## v1.0.0-rc.70 — 2026-10-01 (the three verifiers read every input alike)

The three verifiers read instants, ids, keys, grant actions and status answers alike, and `polaris-verify` refuses a flag its mode would not read; `polaris-oid4vp` verifies only under keys meant for ES256 signatures; the application's database role no longer writes the holder key register directly. 10 security changes, 12 fixes.

### Security

- The application's database role no longer writes the holder key register directly; the route has recorded events only through its routine since rc.69.
- All three verifiers read one instant grammar: ASCII digits, no surrounding whitespace, offsets below 24 hours, years 1 to 99 as written.
- An agency or context id matches only the same string or integer in all three verifiers; Python's `==` read `true` as 1 and a missing id as a null one.
- Both SDKs read only the JSON `true` as currently authoritative; both read a status answer of `"false"` as current.
- All three verifiers refuse an agent grant whose `grant_id` is not text; it is the grant's only revocation handle (WIRE-SPEC 3.17).
- All three verifiers read a key or a digest only as a hex string; the TypeScript SDK read a signed `[K]` as K, and two missing keys matched in Python.
- `polaris-oid4vp` verifies an issuer signature or a key binding JWT only under a JWK meant for ES256 signatures; an encryption key verified either.
- `polaris-verify --zk-proof` reads `--issuer-anchor` and abstains without a trust root or a `--nonce`; it accepted with neither.
- `polaris-verify` refuses a flag the chosen mode would not read; `--presentation` ignored `--status-assertion`.
- `polaris-verify` refuses a value flag given twice; a second `--issuer-anchor` replaced the first.

### Fixed

- The TypeScript SDK writes a small number and orders keys as the signer does, so a genuine artifact with `1.5e-05` or an emoji key verifies.
- All three verifiers read the ids, nonces, actions and credentials that grants, proofs, bindings and revocations name as text; a value with none matches nothing.
- An id, nonce or action beyond 2**53 is not one any verifier reads; JavaScript reads the nearest double there.
- All three verifiers trim only ASCII whitespace from a pairwise handle or nullifier; other Unicode spaces split the SDKs.
- The TypeScript SDK refuses a credential that is not an object instead of throwing, and checks each grant limit and the use count alone.
- The Python SDK reports no nonce match for a holder proof it cannot check, as the TypeScript SDK does.
- A trusted anchor, witness or log key that is not text matches nothing in all three verifiers; each raised on it.
- `polaris-wallet grant --max-amount 100` signs 100, not 100.0, which the TypeScript SDK could not verify.
- `polaris-oid4vp serve` refuses an `--issuer-jwks` file it cannot read or use; one raised, and one with no usable key started silently.
- `polaris-verify --json` prints `abstain` for a zero-knowledge or stapled accept that exits 2; it printed `accept`.
- `polaris-verify` reads zero-knowledge public inputs as `polaris-zk` does: integers below 2**64 and a 64-digit nullifier; it read `"7"` and `true`.
- Both SDKs' conformance adapters report no pairwise handle for an object that is not a holder binding, as the detached verifier and the contract do.

### Added

- Ten conformance cases pin where the two SDKs disagreed on signed bytes.
- Twenty-two more pin nonces, contexts, agencies, grant ids, actions and ids beyond 2**53, from three reviews of that fix.
- Six conformance cases pin keys and digests as hex text; the suite has 281 cases.
- `scripts/polaris-hostile-agreement-drill.py` has all three verifiers decide every published case with each presenter-supplied node retyped or deleted, 184,331 inputs from 281 cases; CI runs a third.
- `lab/interop/oid4vcgo` runs OID4VCgo v0.23.0, which holds the verifier's leaf to HAIP; accepted, and all four controls refused.

### Changed

- Published: `polaris-oid4vp` 1.0.0rc12 on PyPI (not certified; 1.0.0rc7 is), built before #157 and #168; 1.0.0rc13 carries them.
- `polaris-verify` exits 4 on an unknown flag or a mistyped value, and 3 without `polaris-zk`; each exited 2.
- `polaris-verify --pack` names another signed artifact as such, and its README separates the command from the library.
- Lab and drill scripts install their dependencies by hash or lockfile, as CI already did.
## v1.0.0-rc.69 — 2026-10-01 (a holder's key changes only by its own signature)

A holder key changes only with the live key's signature, and the route records its events through a routine that keeps them in order; the application's database role no longer runs the retention routines; the three verifiers read a signed status, a leaf and a document digest alike; `polaris-oid4vp` in this tree holds to RFC 7515, RFC 7516, RFC 9901 and HAIP 1.0 where it did not. 19 security changes, 4 fixes.

- **Breaking**: `polaris-oid4vp`'s `Verifier` answers 400 to a credential its resolver checked as not VALID, and to one missing a requested claim.
- **Breaking**: `polaris_oid4vp.status.decide` requires `expected_uri`.
- **Breaking**: `POST /api/v1/holder-key` answers 409 to a binding over a live key, and 401 to a rotation or revocation without `change_proof` signed by the live key.

### Security

- `polaris-oid4vp` refuses a credential its configured status resolver checked as revoked or suspended; it answered the wallet 200.
- `polaris-oid4vp` refuses a presentation that withholds a claim the request asked for.
- `polaris-oid4vp` refuses an orphan disclosure with key binding waived; only the key-binding path refused it.
- `polaris-oid4vp` judges an `x5c` leaf's validity at the verdict's `now`, not at the wall clock.
- `polaris-oid4vp` refuses a JWE response whose `crit` names any extension, as RFC 7516 requires.
- `polaris-oid4vp`'s `status.decide` binds a list to the credential's own `uri` always; with none it skipped the check.
- `polaris-oid4vp serve` stops serving a request object past its lifetime; a wallet nonce re-signed an expired one.
- `polaris-oid4vp` refuses an issuer JWT typed `vc+sd-jwt`, a W3C VC Data Model credential whose `validUntil` and `credentialStatus` it does not read; it accepted one.
- `polaris-oid4vp` refuses a credential, key binding JWT or status list token whose `crit` names an extension, as RFC 7515 requires.
- `polaris-oid4vp` refuses a key binding JWT past its `exp` or before its `nbf` (RFC 9901 7.3); both were ignored.
- `polaris-oid4vp` refuses a credential that commits to a digest twice (RFC 9901 7.1); one disclosure could stand in two places.
- `polaris-oid4vp` refuses an `x5c` leaf that is self-signed or a CA (HAIP 1.0 6.1.1); the trust anchor itself verified as an issuer.
- All three verifiers read a signed `status` that is present and not `active` as not active; the Python SDK and `polaris-verify` read `false` and `""` as active.
- `polaris-verify` calls an agent grant usable only when it understands its limits; one signed with an unknown limit or a non-finite `max_amount` was usable.
- All three verifiers refuse a revocation feed or epoch leaf set whose leaves are not 64 hex digits; a `null` leaf split Python from TypeScript.
- All three verifiers refuse a signed document whose digest is not lowercase SHA3-256, as WIRE-SPEC 3.12 requires.
- The application's database role can no longer run the retention and archive-purge routines; naming any admin, it could set retention or purge audit rows past the floor.
- A holder key changes only with the live key's signature; presenting the credential, which any relying party that took a full presentation can do, could rebind, rotate or revoke it.
- The holder key route records events through a routine that sets their instant and keeps them in order; the application role's own INSERT goes in a later release, under the expand-contract policy.

### Fixed

- The TypeScript SDK reads a presentation that names a credential and supplies none as having none; it decided the object itself.
- The TypeScript SDK reads an instant to the microsecond, as both Python verifiers do; it rounded to the millisecond.
- Both Python verifiers refuse a fractional use limit or use count, as the TypeScript SDK does; `int()` truncated it.
- The rc.68 notes list only what rc.68 released; a merge after the cut had filed the `polaris-oid4vp` 1.0.0rc12 lines there.

### Added

- Thirteen conformance cases pin the status rule for manifests, registries, holder chains, grants in use and trust edges.
- Eleven conformance cases pin WIRE-SPEC 3.3, 3.16, 3.12 and 2.2 for leaves, signed documents and instants; the suite has 243 cases.

### Changed

- `polaris-wallet holder-keygen --rotate` signs the change with the live key and keeps that key until the issuer accepts the new one.
- Published: `polaris-verify` and `polaris-sdk-python` 1.0.0rc6 on PyPI, each approved at the environment gate, and `polaris-sdk-ts` 1.0.0-rc.7 on npm under `next`, approved by the maintainer with a second factor.

## v1.0.0-rc.68 — 2026-10-01 (trust enters only where the relying party puts it)

The verifiers and SDKs trust a manifest, a tree head or a receipt's responder only through keys the relying party trusts; a login signs only a context the credential is permitted in; a verification record claims a success only when its rules allow it; every Python package the images install is hash-pinned. 19 security changes, 19 fixes.

- **Breaking**: `/api/v1/auth/authorize` answers 400 to a `required_enrollment` outside `PENDING_ENROLLMENT`, `ENROLLED` and `EXEMPT` or a `require_zk` that is not a boolean, and 403 to a `context_id` the credential is not permitted in; each was accepted before.

### Security

- All three verifiers trust a federation manifest only when a trusted key signed it; one that merely listed a trusted anchor was trusted.
- All three verifiers require a signed trust edge's key to be one of the attesting authority's anchors; any key's signature counted.
- All three verifiers require a holder proof to name the credential presented; a proof made for another credential passed.
- `polaris-verify` holds a presentation's holder proof to `--nonce` and abstains without one; `--trusted-anchor` is a trust root on every path.
- The TypeScript SDK reads a holder proof's age in UTC; an instant with no offset was read in the machine's time zone.
- `polaris-verify` refuses an agent-grant chain whose credential does not verify or whose issuer is outside `--issuer-anchor`.
- `polaris-verify` calls an agent grant usable only when all five links were supplied and checked; a bare grant was usable.
- `polaris-verify` abstains on an agent grant or a presentation with no `--issuer-anchor`, as it already did for a pack.
- `polaris-verify` binds a stapled status assertion to the credential's own key; another trusted authority's assertion was accepted.
- Both SDKs verify a credential's own signature before binding an agent grant to it.
- Every Python package the images install is hash-pinned, and liboqs builds from a checked commit; liboqs-python was unpinned and fetched it.
- A login signs only a context the credential is permitted in; `/api/v1/auth/authorize` signed any `context_id`, even one that does not exist.
- Both SDKs take a timestamp anchor's head only as a signed tree head; any artifact the log key signed was read as one.
- Both SDKs trust no federation manifest when the relying party names no trust anchor; a manifest's own signature decided.
- Both SDKs prove a holder chain only with the verifier's nonce and a credential whose signature verifies.
- All three verifiers name a receipt's responder only once `responder_key` confirms the signer; a stranger's receipt named its victim.
- Both SDKs count a holder binding only when it is checked fresh; one with no window counted as fresh.
- The conformance contract asks whether a grant in use is inside its window; an expired grant came back in scope.
- The relying-party script asks about a credential by its signed serial and verifies the answer; it asked by an id the holder could edit.

### Fixed

- All three verifiers require a timestamp's digest to be lowercase SHA3-256, as WIRE-SPEC 3.9 says; SHA-1 and uppercase were accepted.
- Both SDKs refuse a timestamp whose `issued_at` is not an instant, and a revocation feed whose `revoked_count` differs from its leaves.
- A witness threshold is a whole number of at least 1 in all three verifiers; 0.5 and -1 were met by no cosignature.
- The Python SDK reports the authority a cross-authority decision was made under; `via` was always empty.
- A NUL character in a path, query, form field or JSON string is refused as bad input; it escaped as a 500.
- Installed as a package, `polaris-id` refuses the four commands that need a clone and says which; `--version` printed `unknown`.
- Both SDKs refuse a status bundle whose signed `member_count` differs from its members, as WIRE-SPEC 3.4 requires.
- The three verifiers read an inclusion proof's index and size as JSON integers and its path as a list; each coerced differently.
- Both SDKs return a verdict for a manifest set that is not a list; the Python SDK raised on `true`, the TypeScript SDK on any.
- `polaris-verify` exits 3 on an anchor file that is not a key list; the presentation and grant paths raised.

### Changed

- **Breaking**: `polaris-verify` abstains (exit 2) on a presentation carrying a holder proof when no `--nonce` is given.
- **Breaking**: a manifest that lists a trusted anchor but is signed by another key is no longer trusted, in all three verifiers.
- **Breaking**: both SDKs' cross-authority decision trusts no manifest without `trusted_anchors`; pass the anchors you trust.
- **Breaking**: both SDKs' holder chain proves only with `expected_nonce` and a credential whose signature verifies.
- **Breaking**: an exchange receipt's `responder` is null until `responder_key` confirms the signer, in all three verifiers.
- **Breaking**: the agent-grant-use verdict carries `fresh`; a verifier implementing the contract must report it.
- **Breaking**: both SDKs bind a grant only under a holder binding checked fresh; one with no window binds nothing.
- **Breaking**: the relying-party script hands its status checker the credential, not `token_id`, and asks by possession.
- CI installs every Python dependency with `--require-hashes` from a lock; `pip-audit` and `bandit` have one of their own.
- Published: `polaris-oid4vp` 1.0.0rc11 (not certified; 1.0.0rc7 is) and the first `polaris-id-cli`, 1.0.0rc1, on PyPI, each approved at the environment gate.
- `publish.yml` can publish `polaris-id-cli`, gated on its wheel installing and behaving alone; every publish now waits for the maintainer to approve the run.
- Published: `polaris-sdk-ts` 1.0.0-rc.6 on npm under `next`, approved by the maintainer with a second factor.
- `polaris-id-cli` is packaged as 1.0.0rc1 for PyPI: metadata, README and links for a package page, built with setuptools alone.
- The project report and evidence record, in both editions, record the corrections of 2026-09-28 to 2026-09-30.

### Fixed

- `polaris-ship.py triage` names a job GitHub never gave a runner, from its annotation, instead of calling the finished run unknown.
- Two image checks read each Dockerfile's instructions, not its comments, and require a hash-checked install in every image; a comment could pass for one.
- A login's requested enrollment status applies alongside the registered one, and a malformed requirement is refused; the registered status replaced the request's.
- An operator cannot record a SUCCESS in a context the credential is not permitted in; UNAUTHORIZED records that presentation.
- An operator's SELECTIVE success names its credential; one naming none passed every success rule unchecked.
- The sample data's trust graph explains every sample verification; two cross-agency successes had no attestation.
- SECURITY-CONTROLS and the threat model say what the definer routines bound: their rules, not their caller. The threat model said none existed.
- A non-numeric acting agency on a token's status change is refused; it escaped as a 500.
- `polaris-oid4vp` accepts an issuer certificate whose extended key usage is ISO 18013-5's document signer, as EUDI issuers' are; it refused eudi-dev's PID Provider.

### Added

- `lab/interop/oid4vcgo` runs OID4VCgo v0.22.0, which checks the verifier's request-object chain after our report, with a fourth control.
- `lab/interop/eudi-dev/run.sh` with `EUDI_ISSUER=1` has eudi-dev's own issuer sign the credential; the wallet canary runs it weekly.
- Six conformance cases, each a published vector with one hostile field, pin these rules.
- Six more, three attacks and their controls, pin who signed a manifest or a trust edge and which credential a holder proof names.
- Nine more pin the timestamp, revocation-feed and manifest-signer rules of WIRE-SPEC 3.9, 3.3 and 3.1.
- Eleven more pin what a tree head, a holder chain, a receipt and a grant in use are trusted on; the suite has 219 cases.

## v1.0.0-rc.67 — 2026-09-30 (one command to a verified result)

From a clone, one command runs the production stack and has published polaris-verify verify an ML-DSA-65 credential it issued; code scanning and fuzzing, releases sealed with SBOMs and provenance; 11 security changes, 40 fixes.

### Security

- `polaris-oid4vp` refuses an x5c credential whose `iss` its certificate does not name.
- A wallet-copy offer is recorded under the operator's account before it is returned; nothing recorded who made one.
- Every GitHub Action is pinned to a full commit SHA, checkouts drop the workflow token, and Dependabot waits seven days on a new release.
- `publish.yml` builds with a hash-pinned toolchain and no build isolation, and installs one npm checked against its integrity.
- `polaris-oid4vp serve` refuses TLS below 1.2; on Python 3.9 builds that default lower, 1.0.0rc9 accepted TLS 1.0 and 1.1.
- The three verifiers refuse a grant whose `limits` is present but not an object; the Python ones read it as unlimited.
- The Python SDK refuses an `issuer_url` whose scheme is not `https` or `http` before `urlopen`. (thanks @DYNOSuprovo)
- WebAuthn registration no longer answers with an internal fault's text; the audit log keeps it.
- The app no longer makes its development state directory world-writable; the macOS launcher trusts only a secret file the user owns.
- The `pypi` and `npm` environments deploy only from `main`, and a published release's tag and assets cannot be changed.
- Workflow tokens are read-only at every workflow's top level; the jobs that write ask for it themselves.

### Fixed

- `polaris-oid4vp serve` answers `/done`, where it sends an accepted wallet, with a page instead of 404.
- `polaris-oid4vp` status checks allow a list dated up to 300 s ahead and read the clock after the fetch.
- The OpenID4VCI credential endpoint refuses a proof whose `iat` is NaN, which passed the five-minute window.
- The OpenID4VCI credential endpoint answers `400 invalid_proof`, not 500, to a proof over 16 KB or nested past the parser.
- A JSON request body nested past the parser's depth is refused as malformed, not answered with a 500.
- **Breaking**: `polaris-verify` exits 2, not 1, for a presentation or ZK decision it does not accept, as its exit table says.
- The Python SDK refuses, instead of raising on, a non-string artifact `format`, non-list `cosignatures` or a non-object revocation feed.
- `polaris-verify` refuses, instead of raising on, timestamp-anchor `cosignatures` that are not a list.
- The TypeScript SDK treats an artifact `format` that is not a string, or names a prototype member, as unknown, as the Python SDK does.
- The TypeScript SDK refuses a signature or key whose hex has a character that is not hex; it read `eg` as `0e`.
- The Python SDK and `polaris-verify` refuse hex with whitespace between bytes, which `bytes.fromhex` skipped.
- `/api/v1/verify`, the possession routes and the exchange gateway read hex that way too; whitespace is refused.
- The exchange gateway answers 502, not 500, when its upstream returns JSON nested past the parser.
- A second `polaris-ship.py run` on the same database server is refused; two runs dropped each other's databases.
- `polaris issue` signs what it issues; it stored a placeholder that verifies under nothing.
- `polaris key-register`, `key-retire` and `key-compromise` work as the schema owner; each failed reading its new row.
- `polaris bulk-enroll` signs under the issuing agency's own key and refuses another, as the issuing route does.
- `polaris-create-operator.sh`, `polaris-generate-recovery-code.sh` and `polaris-recover-admin.sh` work with `--target=docker-stack`; each handed psql a host file.
- The CLI README installs from a clone; it named a package that is not published.
- `polaris-verify --verify-dir` reports a vector that is not a JSON object instead of raising.
- `polaris-verify` no longer calls missing revocation evidence a revocation in its long-term-validation note.
- NOTICE names psycopg 3 and certifi, which are not permissive, and drops files the tree no longer ships.
- SECURITY-CONTROLS.md says Polaris is built for national-scale identity data and holds notional data; it said it stored such data.
- `polaris-oid4vp` tries every configured issuer key, not only the first that parses, so a rotated key verifies.
- `polaris-oid4vp` refuses an `x5c` header that is present but empty or not a list, instead of reading it as absent.
- **Breaking**: `polaris-oid4vp` reports the `no_authority` and `list_refused` revocation states it called `unreachable`.
- `polaris-oid4vp` refuses a JWE whose tag is not 128 bits; other splits of the same bytes decrypted.
- `polaris-oid4vp` refuses a status list whose compressed stream never ends; a truncated one was accepted.
- `polaris-oid4vp` refuses an issuer `kid` that is present but empty or not a string; `""` matched any listed key.
- The TypeScript SDK trims an issuer URL's trailing slashes in linear time; its regular expression took 30 s on 200 KB of slashes.
- `polaris-oid4vp serve` counts a body's raw bytes against Content-Length; invalid UTF-8 hid a truncated body.
- CITATION.cff says duress-aware, not duress-resistant; the vocabulary check now refuses the duress forms it missed.
- `polaris-relying-party.py` rejects, instead of crashing, when the issuer refuses its OAuth client.
- `polaris-relying-party.py` exits 3, instead of crashing, on a presentation that is not an object or an anchor it cannot read.
- The exchange gateway answers 502, not a non-JSON reply, when its upstream answers NaN, Infinity or 1e400.
- The Athena routes answer 400, not 500, to an id outside INTEGER's range; the agency facet, to a negative `limit`.
- The trust-anchors loader refuses a key of no accepted length; signature checks refuse, not raise, on a non-string.
- `polaris-create-operator.sh --target=docker-stack` hashes the password in the app container; the host needs no werkzeug.
- The eudi-dev and OID4VCgo interop records no longer say the wallet trusts the verifier's TLS listener; measured, neither validates it.
- The SBOM workflow attaches the SBOMs to a draft release, then publishes it; an immutable release refuses them afterwards.

### Added

- `check_container_psql_reads_sql_from_stdin`: no script hands a host file to a psql that runs in a container.
- 3 conformance cases (184 in all): a third party's field of the wrong type is refused, not a crash.
- 3 conformance cases (187 in all): a hex field with a character that is not hex, or a space, is refused.
- `vectors/anchors/ml-dsa-65-issuer.json`, the sample issuer's key, to try `polaris-verify` from PyPI without a clone.
- `TRADEMARKS.md`: the license covers the files, not the Polaris, owl, Khaklin Technologies or OpenID Certified marks.
- Discussions forms for questions, needs and interop results; `.github/SUPPORT.md` says where each kind of message goes.
- Coverage-guided fuzzing (atheris) of `polaris-oid4vp`'s hostile-input functions, on each change to the package and nightly.
- Code scanning: CodeQL (security-extended) over the Python, TypeScript, Rust and workflows, zizmor over the workflows, and OpenSSF Scorecard.
- `lab/strategy/006/try.sh`: from a clone, one command to a credential that PyPI's polaris-verify verifies under a key minted on the machine.
- A workflow runs `try.sh` from clean images nightly and on main; the README's Run it section names it.
- Each release carries its SBOMs' provenance bundle, so `gh attestation verify --bundle` checks them without GitHub's attestation store.

### Changed

- Polaris describes itself as pre-pilot, not a reference implementation, in MISSION.md and on every outward surface (owner's direction).
- CONTRIBUTING.md says how pull requests are handled and credited and names all six required checks; the PR template no longer asks for a version bump.
- NOTICE and the macOS launcher drop the course reference; the privacy page names no vendor.
- The three Python packages link their documentation, changelog, issues and source for PyPI.
- The site, README, citation and package summaries name the project Polaris ID, as its repository does (owner's direction).
- The review packet's drill table names the CI run behind each number, restated from the 2026-09-30 runs.
- Published: `polaris-verify` and `polaris-sdk-python` 1.0.0rc4 and `polaris-oid4vp` 1.0.0rc8 (not certified; 1.0.0rc7 is) on PyPI, `polaris-sdk-ts` 1.0.0-rc.4, then 1.0.0-rc.5 with the TypeScript format fix, on npm under `next`.
- Published: `polaris-oid4vp` 1.0.0rc9 on PyPI, with the review fixes above (not certified; 1.0.0rc7 is).
- Published: `polaris-verify` and `polaris-sdk-python` 1.0.0rc5 and `polaris-oid4vp` 1.0.0rc10 (not certified; 1.0.0rc7 is) on PyPI.
- The stranger's one-minute script runs without Docker, on the wallet's own binary checked against a pinned SHA-256.

## v1.0.0-rc.66 — 2026-09-28 (a Polaris credential in a wallet Polaris did not write)

OpenID4VCI issuance of wallet copies, received by walt.id and Credo; one security fix and three fixes.

### Security

- **Breaking**: `polaris-verify` and both SDKs refuse an unsigned trust edge past its `valid_until` or with an unreadable one.
- Until fixed packages are published, pass `require_signed_attestation=True`; [SECURITY.md](SECURITY.md) lists what each version lacks.

### Fixed

- **Breaking**: a wrong method on `/api/*` is a JSON `405` with its `Allow` header, not the HTML page.
- `polaris-oid4vp` refuses a disclosure name or `vct` that is not a string, instead of raising `TypeError`.
- `polaris-oid4vp` refuses a response JWE with a non-string `enc` or over 64 levels of nesting, instead of raising.

### Added

- OpenID4VCI 1.0 issuance of SD-JWT VC wallet copies of an ACTIVE credential; classical ES256, not ML-DSA-65 ([API](docs/reference/API.md#openid4vci-issuance-wallet-copies), [design](docs/design/oid4vci-issuer.md)).
- `CredentialCopy` record (migrations 2026-09-28-001, -002): the database copies only ACTIVE credentials and computes each status list.
- Per-agency ES256 wallet-copy keys (`POLARIS_CREDENTIAL_COPY_KEYS_DIR`), checked at load and every use; refused under the HSM-sole-signer profile.
- `polaris-oid4vp serve --issuer-trust-anchor PEM` trusts issuers that sign with an `x5c` certificate, as HAIP issuers do.
- 26 conformance cases (181 in all) for checks a verifier could skip; a case may set `require_signed_attestation`.

## v1.0.0-rc.65 — 2026-09-27 (verifiers refuse what they were never asked to accept)

Four fixes to promises the verifiers already made.

### Fixed

- **Breaking**: framework errors on `/api/*` (failure, unknown path, oversized body, rate limit) are JSON, not the HTML page.
- **Breaking**: both SDKs refuse a signed trust edge past its `valid_until` or with an unreadable one.
- **Breaking**: every verifier rejects a cross-authority decision with no presented context.
- **Breaking**: `polaris-oid4vp` refuses a `vp_token` not keyed by the DCQL query id it asked for.

## v1.0.0-rc.64 — 2026-09-27 (a credential's signature cannot be borrowed from any other artifact)

Two verifier fixes and conformance cases for exchanges.

### Security

- **Breaking**: issuance, the database and every verifier require `token_value` to be a credential serial, so no other signed artifact passes as one.

### Fixed

- `polaris-verify`: an exchange receipt that states no context no longer matches an attestation from any context.

### Added

- `exchange-use` conformance cases; both SDKs gain `verify_exchange_request`, `verify_exchange_receipt` and `verify_exchange_mint`.
- `polaris-verify`: `verify_exchange_request` takes `now`, as `verify_exchange_receipt` does.

## v1.0.0-rc.63 — 2026-09-27 (the pooler keeps each operator's scope; the application role writes less)

Security fixes from attacking the deployment as a compromised application.

### Security

- **Breaking**: the pooler runs in session mode only; in transaction mode a request could inherit another operator's scope.
- **Breaking**: `quota-set`, `discretion-set`, `user-{create,passwd,deactivate}`, `key-{register,retire,compromise}`, `rp-register` and `rp-policy` run as the schema owner.
- The application role can no longer write vouchings, proofing records, quotas, revocation bounds, operator accounts, authority keys, card personalizations, retention policies or relying parties.
- A referee's level derives from their proofing, co-signers must be proofed, and the database bounds vouching.

### Fixed

- `polaris-verify` no longer reports a grant signed under a revoked holder binding as bound.
- `polaris-id --help` examples for `revoke` and `quota-show` parse.

### Added

- `agent-grant-use` conformance cases; both SDKs gain `agent_proof_proves` and `grant_principal_bound`.

### Changed

- The trigger refusal and constitution mutation drills run on every push, the application mutation drill weekly.

## v1.0.0-rc.62 — 2026-09-26 (fifty-nine fixes, one release)

rc.4 to rc.62 were cut per fix and released together; from here a version moves only when a release is cut.

### Security

- (rc.62) The application role can no longer write `schema_version`, so it cannot mark a pending migration as applied.
- (rc.61) The application role can no longer rewrite the constitution rows the `/athena` console shows.
- (rc.59) The application role can no longer write `VerificationContext`, so it cannot lower a published proof policy.
- (rc.58) The application role can no longer revive a deprecated algorithm or grant an authority rights to one.
- (rc.57) An authority's signing key can change only to a key registered, and not retired or compromised, in `AuthorityKeyEvent`.
- (rc.56) A plain UPDATE of `IdentityToken` can change only `status`, not holder, expiry, value, issuer or duress code.
- (rc.55) The application role can no longer update or delete token permissions, device bindings or revocation-list entries.
- (rc.54) The application role can no longer record all three recovery channels itself or re-open an issued bulk batch.
- (rc.53) The application role can no longer create credentials, permissions, revocations, device bindings or recoveries outside their procedures.
- (rc.52) The application role can no longer fabricate duress events, archive checkpoints or erasure records.
- (rc.51) Anchor batches and anchors are written only by `close_anchor_batch`; the application role cannot move or rewrite them.
- (rc.50) Federation trust edges are recorded and revoked only through the admin-gated `uc10` procedures.
- (rc.49) Epochs are written only by `uc11_close_epoch`, so a direct insert cannot bypass the anonymity floor.
- (rc.46) An epoch below the minimum anonymity set (twenty by default) is refused, and CI fails on a skipped security test.
- (rc.44) Binding, moving or unbinding an operator's authority now ends their live session (`agency_changed`).
- (rc.43) Token routes refuse (403) a bound operator acting on a credential that row-level security hides from them.
- (rc.42) Seven rule-enforcing routines run as the owner, so recovery and revocation rules also hold for bound operators.
- (rc.41) Every view is `security_invoker`, so a bound operator sees no more through a view than through its tables.
- (rc.40) The application role holds only SELECT on audit-table partitions and can no longer append lifecycle events.
- (rc.39) The application role can no longer set a person's enrollment status by inserting `EnrollmentStatusEvent` rows.
- (rc.38) Change-record tables accept only rows from their recording triggers, with `db_role` set to the real session user.
- (rc.35) A zero-knowledge epoch commits only credentials that stay unexpired through the epoch's `valid_until`.
- (rc.33) `/uc8/revoke` and `/uc4/activate-reserve` check the token's issuer, not only the actor the request names.
- (rc.32) `/tokens/<id>/transition` checks the operator's binding against the token's issuer even when no actor is given.
- (rc.31) Agency edit, agency delete and token delete refuse an admin bound to another authority.
- (rc.30) Recovery decisions, device binding and algorithm migration refuse an account bound to another authority.
- (rc.24) An expired credential can no longer sign in, authorize holder signing or bind a holder key, and is attested `EXPIRED`.
- (rc.19) Only the revocation procedures can move a token to `REVOKED`, and a session cannot loosen the default revocation bound.
- (rc.18) `/sql` refuses (403) an account bound to one authority, because a query could clear its own scope.
- (rc.16) Five admin-gated procedures, including `uc_archive_purge`, now refuse a deactivated admin.
- (rc.15) Nine routes refuse (403) an operator bound to one authority acting as another.
- (rc.10) `polaris-secrets.sh unseal` refuses a store whose manifest names a path outside its destination.
- (rc.7) `polaris-oid4vp` status-list parsing bounds size, nesting depth and non-finite constants instead of raising `RecursionError`.

### Fixed

- (rc.60) Recovery channels can be recorded through the product again: new procedure, `POST /uc9/record-channel/<id>` and CLI command.
- (rc.48) The application, CLI and simulator open every database session in UTC whatever `PGTZ` says.
- (rc.47) Expiry and validity decisions in SQL use the UTC date (`polaris_utc_date()`) whatever the session timezone.
- (rc.45) `polaris retention-set` and the Atlas simulation tick now work when connected as the application role.
- (rc.37) Reporting a credential lost no longer activates a reserve past its expiration date.
- (rc.36) A device can no longer be bound to an expired credential.
- (rc.34) The per-minute rates in `/api/metrics` describe the present, not the last minute in which an event occurred.
- (rc.29) On an app host outside UTC, expired zero-knowledge epochs are refused and Atlas time windows cover their stated span.
- (rc.28) The database timezone is set to UTC, so attestation validity is judged on the UTC date.
- (rc.27) Credential expiry follows the UTC date on servers whose local timezone is not UTC.
- (rc.26) A federation attestation and its signature commit together; a failed signing records nothing.
- (rc.25) Card personalization refuses a credential past its expiration date.
- (rc.23) `/verifications/new` refuses a `SUCCESS` against an expired credential that still reads `ACTIVE`.
- (rc.22) `/verifications/new` refuses to record a `SUCCESS` against a credential that is not `ACTIVE`.
- (rc.21) Population algorithm migration re-signs and deprecates `RESERVE` credentials as well as `ACTIVE` ones.
- (rc.20) A pilot wind-down revokes the pilot's `RESERVE` credentials and counts them in the co-signer check.
- (rc.17) Visually inspected documents cap at `FAIR` evidence and physical-feature checks at `STRONG`, following NIST SP 800-63A.
- (rc.14) Three 32-bit id sequences that would run out inside the 25-year capacity horizon are widened to `BIGSERIAL`.
- (rc.13) A role change ends the operator's live session instead of raising a server error.
- (rc.12) A scoped pilot wind-down no longer pseudonymizes a person another authority still serves.
- (rc.11) Atlas `/clusters` and `/hexbin` answer 400 to a NaN or infinite `grid` or `size`.
- (rc.9) `polaris migrate-population` names the credentials it cannot re-sign instead of stopping silently.
- (rc.8) The signed status assertion reports an expired credential as `EXPIRED` and never outlives the credential.
- (rc.6) The `polaris-oid4vp` `Verifier` class now accepts `status_resolver` and passes it to verification.

### Added

- Mutation drills now delete each refusal inside trigger functions and weaken each row-level security policy; sixteen refusals and two policies that no test noticed are now covered.
- (rc.5) `polaris-oid4vp` can check a Token Status List through an opt-in `status_resolver`, reporting `unreachable` apart from `not_evaluated`.
- (rc.4) `polaris-oid4vp` verdicts carry a `revocation` field: `no_status_claim`, `not_evaluated` or `unsupported_status`.

## v1.0.0-rc.3 — 2026-09-17 (issuer trust and current-key status reported separately)

### Changed

- `polaris-verify` with no `--issuer-anchor` abstains with exit 2; `--signature-only` asks for signature validity alone.
- The `polaris-verify` verdict gains `trust_evaluated`, so abstained, trusted and untrusted runs differ in JSON and exit code.
- `issuer_authentic` in `/verify` and the relying-party API is replaced by `issuer_authorized_at_signing` and `issuer_key_current`.

### Security

- The signing instant is read from the append-only `ISSUED` lifecycle event, not the editable `IdentityToken.issued_date`.
- Not defended: `AuthorityKeyEvent.effective_at` is operator-supplied, so an authority writing its own key history can backdate it.

## v1.0.0-rc.2 — 2026-09-17 (defects found in rc.1)

### Security

- `polaris-oid4vp`: fifteen defects fixed, including accepting expired credentials, a NaN key-binding `iat`, and four denial-of-service paths.
- `polaris-verify`: sixteen defects fixed, including trust attestations that never expired and an ignored agent-grant algorithm.
- The two reference SDKs: thirteen defects fixed, including a cached bearer token that outlived the client's standing.
- Application: expired credentials stayed usable, a bound operator could make another authority sign, and eleven authentication refusals were missing.

### Changed

- NaN and Infinity are refused at one JSON provider, and a non-object JSON body no longer raises.
- `SECURITY.md` tells anyone who installed rc.1 from a registry which checks their copy lacks.
- The Flask application joined the mutation drills; 31 of its 37 refusals had survived being switched off.

## v1.0.0-rc.1 — 2026-09-15 (version scheme moves from ship counts to 1.0.0-rc.1)

### Changed

- The tree moves from 9.467 to 1.0.0-rc.1 and the four packages from 0.1.0 to 1.0.0-rc.1; PyPI classifier Beta.
- Installing the candidate needs `pip install --pre`; the npm SDK is published under the `next` tag.
- The 295 v9 tags and 294 GitHub releases were removed; [docs/history/RELEASES-v9.md](docs/history/RELEASES-v9.md) maps each to its commit.
- Document version stamps must equal the tree version exactly; the README was rewritten and its test counts re-measured.

### Fixed

- `check_roadmap_consistent` fails when it cannot parse the version, instead of skipping the comparison.
- Reloading sample data resets `RelyingPartyEvent`, so a new relying party no longer inherits an old party's history.

## v9.467 — 2026-09-15 (application-log privacy promise enforced)

### Added

- `check_logs_exclude_pii` fails if a logging call names a request body, cookie, credential or holder attribute.
- The same check fails if `docs/operator/PRIVACY.md` stops stating that promise; a repository audit found no committed secrets.

## v9.466 — 2026-09-15 (four packages published)

### Added

- Published at 0.1.0: `polaris-verify`, `polaris-oid4vp` and `polaris-sdk-python` on PyPI, `polaris-sdk-ts` on npm.
- [docs/STRANGER-PATH.md](docs/STRANGER-PATH.md) reaches an accepted external-wallet presentation from a clean machine without cloning.
- The OpenID Foundation hosted suite (`oid4vp-1final-verifier-haip-test-plan`) ran: 7 PASSED, 4 REVIEW, no failures; not a certification.

### Security

- PyPI publishing uses trusted publishing over OIDC; the single npm token was revoked within the hour.

## v9.465 — 2026-09-15 (first presentation from an unmodified external wallet)

### Added

- An unmodified walt.id Wallet API v2 presented an SD-JWT VC to `polaris-oid4vp` over OpenID4VP 1.0 and was accepted.
- Negative controls: a different trusted issuer key and a replayed `state` are both refused.
- Scope: one wallet, one credential format, one presentation path, ES256; no general interoperability claim.

### Fixed

- `polaris-oid4vp keygen` gives the request-signing certificate the `digitalSignature` key usage the wallet required.

## v9.464 — 2026-09-14 (concurrency design record corrected)

### Changed

- `docs/design/concurrency.md` corrects three passages and records which of the six locks the suite can observe.

## v9.463 — 2026-09-14 (redundant row locks measured and documented)

### Changed

- Comments beside two `FOR UPDATE` clauses record that each, or its advisory lock, suffices, and dropping both fails the suite.
- No behaviour changed.

## v9.462 — 2026-09-14 (concurrent attest and revoke tested)

### Added

- A test drives `uc10_revoke_attestation` against `uc10_attest_trust` and fails if the lock key uses the wrong agency column.
- `check_advisory_locks_have_a_contention_test` requires every procedure that takes a lock to be exercised.

## v9.461 — 2026-09-14 (local test runner collects the whole file)

### Fixed

- `scripts/polaris-test.sh app` ran 566 of 704 tests locally because the runner block sat mid-file; CI was unaffected.

### Added

- `check_test_runners_are_last_in_their_file` holds the runner block at the end of four test files.

## v9.460 — 2026-09-14 (lock-serialization tests exercise the procedures' own locks)

### Fixed

- Two serialization tests took the advisory lock themselves; `assertContends` now proves four procedures take their own lock.

### Changed

- The locks in `uc9_complete_recovery` and `close_anchor_batch` are declared unobservable from outside, with reasons.
- `check_advisory_locks_have_a_contention_test` refuses tests that take the lock by hand.

## v9.459 — 2026-09-14 (concurrency tests measure lock contention, not elapsed time)

### Fixed

- Five parallelism tests passed with lock keys that ignored their entity; they now use `lock_timeout` and assert each effect.

### Added

- `check_advisory_locks_have_a_contention_test` requires a contention test for every parameterised advisory-lock domain.

### Changed

- The `_assertRanInParallel` timing helper is removed.

## v9.458 — 2026-09-13 (Apache-2.0 license kept and pinned)

### Changed

- The license stays Apache-2.0 for its patent grant; `NOTICE` names psycopg2's LGPL 3 terms.
- `NOTICE` now describes the project as a reference implementation on notional data and is covered by the wording checks.

### Added

- `check_license_is_pinned` holds every package manifest, `LICENSE`, `NOTICE` and the README to one license identifier.

## v9.457 — 2026-09-13 (CI job installs the Node dependencies its drill runs)

### Fixed

- The `pqc-real` CI job sets up Node 24 and installs the TypeScript SDK before the SDK mutation drill.

### Added

- `check_ci_jobs_install_what_they_run` fails a job that reaches the TypeScript suite without installing it.

## v9.456 — 2026-09-13 (TypeScript SDK refusals mutation-tested)

### Fixed

- Nine of fourteen refusals in the TypeScript SDK could be inverted unnoticed, including `sameBytes`'s length guard; six tests close them.

### Changed

- The SDK mutation drill covers both SDKs (32 refusals, 4 declared survivors) with a per-SDK negative control.
- An unusable timing measurement is reported as such, and `polaris-ship.py triage` recognises it.

## v9.455 — 2026-09-13 (Python SDK refusals mutation-tested)

### Fixed

- All eighteen refusals in the Python reference verifier could be inverted with tests green; eighteen tests close them.

### Changed

- The drill inverts `return False` to `return True` rather than deleting it, and a check refuses a deleting drill.

## v9.454 — 2026-09-13 (quantum wording rule applied to the system as a whole)

### Changed

- `check_post_quantum_claims_are_agility` refuses quantum-safety wording applied to the system, engine or platform; naming algorithms stays permitted.

### Fixed

- `site/index.html` no longer opens with a quantum-safety claim about the system.

## v9.453 — 2026-09-12 (citations to a removed document replaced)

### Fixed

- 46 references in 24 files to a removed document, including one operator-facing error message, now state the rule directly.
- `01_schema.sql` no longer counts a removed table among the audit-of-record tables.

### Added

- `check_no_citations_to_deleted_apparatus` refuses new citations to the removed document.

### Changed

- `SECURITY.md` describes the development placeholder signer; `CONTRIBUTING.md` says `polaris-test.sh` runs four of CI's eighteen suites.
- The headline on every surface says the system is signed with ML-DSA-65 under an audited algorithm-migration path.
