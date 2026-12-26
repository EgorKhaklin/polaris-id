# scripts/: every shell tool, and who runs it

**Reader:** an operator running a deployment, a contributor before a commit, or
anyone reading a CI job and wondering what it just invoked.
**Job:** one index, with the reader and the caller of every script, so nothing
here has to be opened to find out who it is for.

One naming rule: `polaris-<verb>.sh` for shell tools, `polaris_<name>.py` for
the Python helpers a shell script shells out to. The reader is stated here and
in each script's header, not encoded in its name. Every script's first comment
block after the shebang is its documentation, and `--help` prints it.

## Operator: run against a real deployment

| Script | What it does | Called by |
|---|---|---|
| `polaris-deploy.sh` | Idempotent production deploy of the compose stack | An operator; `deploy/linux/install.sh` |
| `polaris-env.sh` | Sourced, never run: reads the `polaris.env` that `polaris.service` runs with, so a script run by hand with `sudo` has the same configuration; refuses a sealed store with no `POLARIS_SECRETS_DIR` | Every operator script above that drives the production stack; `test_operator_env.py` |
| `polaris-generate-secrets.sh` | Mints the secret material, including the ML-DSA-65 signing key | An operator, once, before the first deploy |
| `polaris-secrets.sh` | The sealed secret store: put, get, list, seal | An operator; `polaris_web/secretstore.py` documents the format |
| `polaris-rotate-secret.sh` | Rotates one secret in place, without a redeploy; the issuer's signing key in two steps, `--prepare` and the switch, with the registration between them (KEY-CEREMONY.md) | An operator |
| `polaris-backup.sh` | Atomic full-system backup, encrypted, with a manifest | An operator; the cron wiring |
| `polaris-restore-verify.sh` | Restores the newest pgBackRest backup and the archive after it into a scratch copy that never archives or listens, proves it against the live database, and records a verified restore; `--keep`, `--compare-only`, `--discard` | An operator; `polaris-restore-verify.timer`; `polaris-deploy.sh` after the first full backup |
| `polaris-restore-check.sh` | What `polaris-restore-verify.sh` runs inside a one-off container of the postgres image, which carries it at `/opt/polaris/scripts` | `polaris-restore-verify.sh` |
| `polaris_shown.py` | A value from the database or the application as a terminal may print it: control characters and bidirectional marks escaped. `polaris-env.sh`'s `polaris_shown` calls it for the shell scripts, and polaris_cli carries the same function | `polaris-doctor.sh`, `polaris-restore.sh`, `polaris-deploy.sh`, `polaris-reconcile-restore.py`, `polaris_db_settings.py`; `test_operator_data.py` |
| `polaris_archive_rows.py` | Reads an audit archive's CSV files record by record: their count, and each row's id and timestamp | `polaris-archive.sh`, `polaris-purge.sh` |
| `polaris-reconcile-restore.py` | After a restore to an earlier point, re-applies through their own paths the withdrawals made after it, retires the identifiers the archive's end issued, and records the run in RestoreRecord | An operator (DR.md 4.3); `polaris-pitr-drill.sh --reconcile` |
| `polaris-restore.sh` | Recovery from a backup, verifying the manifest first | An operator, under `DR.md` |
| `polaris-archive.sh` | Selective export of audit rows to cold storage; `--from-policy` takes a cutoff per retention class | `polaris-rotate-logs.sh` |
| `polaris-purge.sh` | Archive-then-delete for aged audit rows; verifies the archive against its manifest, honors per-class cutoffs, and deletes only when every row to be deleted is in the archive, by id and timestamp | `polaris-rotate-logs.sh` |
| `polaris-rotate-logs.sh` | The yearly archive-and-purge wrapper | `polaris-cron-install.sh` |
| `polaris-cron-install.sh` | Installs the operator crontab wiring | An operator, once |
| `polaris-create-operator.sh` | Onboards an operator account | An operator; `polaris_web/docker-init.sh` bootstraps the first admin |
| `polaris-key-event.sh` | Registers, retires or declares compromised an authority signing key on the Docker stack, as the schema owner; `register <agency> --current` registers the key the running app signs with as the authority's first key, from its first signature, and never rotates | An operator after the install and during a key ceremony (KEY-CEREMONY.md); `lab/strategy/006/rotate.sh`; the CI fresh-host drill |
| `polaris-rp-register.sh` | Registers a relying party for `/api/v1` on the Docker stack, as the schema owner: `polaris rp-register`'s statements through the postgres container; prints the client secret once | An operator onboarding a relying party (DEPLOYMENT.md); the CI fresh-host drill |
| `polaris-doctor.sh` | Judges every component of the Docker stack and names the failing ones, first one first | An operator, first, when something is wrong; `lab/strategy/006/doctor.sh` |
| `polaris-key-register-check.sql` | Names the authorities whose credentials signed for real are refused for their key, judged as every relying-party route judges it (`polaris_web/test_app.py` `KeyRegisterScriptTests` holds it to that) | `polaris-doctor.sh`, `polaris-deploy.sh` |
| `polaris-recover-admin.sh` | Emergency password-only login for a locked-out admin | An operator, under `RUNBOOKS.md` |
| `polaris-generate-recovery-code.sh` | Mints a printed-mnemonic recovery code | An operator, at enrolment |
| `polaris-set-webauthn-deadline.sh` | Sets `webauthn_required_after` for an account | An operator, during the MFA rollout |
| `polaris-pseudonymize-individual.sh` | The right-to-erasure wrapper over `uc_pseudonymize_individual` | An operator, under a recorded policy |
| `polaris-db-init.sh` | Initialises a PostgreSQL Polaris does not ship (a managed service) as a production database, as its owner, which need not be a superuser; refuses before writing when a precondition is missing | An operator (ENCRYPTION-AT-REST.md, Option B); CI's `managed-postgres` job |
| `polaris-migrate.sh` | Applies or reverts migrations under lock and statement timeouts | An operator; `deploy/linux/install.sh` |
| `polaris-ct-monitor.sh` | Certificate Transparency monitor for the deployment domain | The cron wiring |
| `polaris-pqc-status.sh` | Reports whether real post-quantum signing is available here | An operator, diagnosing a signing failure |

## CI: run on every push, and by an operator reproducing a claim

| Script | What it proves | Called by |
|---|---|---|
| `polaris-image-build.sh` | Builds one image, or the four-image set, retried and version-stamped | Every image build in both workflows |
| `polaris-coverage.sh` | Runs the suites under coverage and gates statements and branches, each on its floor. In CI as three shards (`--shard I/3`, each a third of the suites) and a job that combines their data and applies the floors (`--combine DIR --of 3`), which fails on a missing, empty or mismatched shard | `ci.yml` |
| `polaris-ci-changes.py` | Which jobs a pull request can skip (a push runs everything): every changed path must be on an allowlist of paths the skippable jobs were measured not to read, or everything runs (an unknown path, an empty diff and an unreadable base included); a change made only of files the site serves under `site/`, `CHANGELOG.md` and `docs/reference/claims.json` also skips the jobs in `SITE_SKIPPED_JOBS` (`beyond_site`), whose code, polaris_checks aside (the invariant checks job runs it on every change), names none of those files. `--audit` repeats both measurements over the tree; `--measure` prints it | `ci.yml`'s `changes` job; `polaris_checks` (the audit) |
| `polaris-ci-gate.py` | A gate over the jobs it needs: a part passes when it succeeded, or when it was skipped and the changes output governing it says "false"; any other skip, a failure, a cancellation or results it cannot read fail it | `ci.yml`'s required gate and the two gates over sharded parts |
| `polaris-link-check.sh` | Every cross-reference, HTML attribute and repository link resolves | `ci.yml`, `pages.yml`, `polaris-preflight.sh`, pre-commit |
| `polaris-cli-package-check.sh` | The `polaris-id-cli` wheel, installed alone outside the repository, reports its own version and refuses (exit 2, naming the clone) the commands that need the application | `publish.yml`, before an upload |
| `polaris-verifier-differential.py` | The detached verifier and the Python SDK answer the same hostile battery: 340 comparisons over 10 shared functions, and any input where they give a different KIND of answer is a finding. A note may differ; a verdict may not | by hand, after touching either |
| `polaris-check-inventory.py` | Which invariant checks read which source path, and whether each can conclude from zero targets. Run `--path <file>` before moving anything: a check bound to a path that loses its targets does not fail, it passes over an empty set | by hand, before a refactor |
| `polaris-unread-signed-fields.py` | Which fields the verifier canonicalises (and so signs over) are compared to nothing. A signed field nothing reads is a promise the signature carries and the verifier ignores: this found `agent_algorithm` on 2026-09-17, the same shape as `valid_until`. Exits non-zero on a field nobody has declared a reason for, and on a declared reason that has gone stale; the eleven known ones are split into bound-by-a-stronger-sibling and signed-but-not-surfaced, each with its reason | by hand, after adding a signed field |
| `polaris-app-mutation-drill.py` | Is each refusal the Flask application makes tested? Every `if` answering 4xx has its condition replaced by `False` one at a time, and a refusal nothing turns red is a survivor. `--probe` then asks the route what it ANSWERS with the refusal off, so a survivor splits into masked (something else refuses the same input) and a hole (it now ACCEPTS). Two controls: the tests must be GREEN unmutated and RED with the control refusal off. Needs the suite environment (see its docstring); rewrites app.py in place and prints its own repair line | by hand, after touching a route; 253 s default, ~40 min with --all --probe |
| `polaris-constitution-mutation-drill.py` | Delete each of C1-C10's enforcement in turn and require that constraint's OWN named check to go red. The other drills ask this of a mechanism; this asks it of the ten claims the mechanisms serve. First run, 2026-09-17: nine held, C8 did not. Refuses a dirty tree and a tree already failing | by hand, after touching an enforcement surface; about 20s |
| `polaris-coverage-mutation-drill.py` | The mirror of every other mutation drill. They DELETE a mechanism and require a check to go red; this ADDS a member to a surface that lacks it, because the defect this tree keeps finding is a check whose "every" reaches only what it was handed (duress on four pages of many, C6 on one half, C8's regex, C1's fourteen tables against thirty-four). Seventeen surfaces, each asserted by its own check's name; surfaces closed by construction are declared and the construction verified, so the excuse cannot outlive it. Refuses a dirty tree and a tree already failing | in CI on every push; about 20s |
| `polaris-move-mutation-drill.py` | The third question. The other drills hold a mechanism's FILE fixed: one deletes it in place, one adds a bad member beside it. This writes a violation that IS caught in app.py into a new sibling module and requires the same check to catch it there. Measured before the widening: 3 of 3 went blind, because 77 checks named app.py by path. The instrument that makes decomposing app.py a refactor rather than a bet | in CI on every push; about 20s |
| `polaris-dr-drill.sh` | Kills a primary, restores from the WAL archive, measures RPO and RTO | `ci.yml`, `dr-drill.yml`, the monthly timer |
| `polaris-offsite-drill.sh` | The S3 backup and restore path, end to end | `ci.yml` |
| `polaris-rolling-drill.sh` | A rolling deploy drops zero requests | `ci.yml` |
| `polaris-window-drill.sh` | An edge configuration reload is applied live, with no failure for a client that retries once; edge and database recreation windows measured against ceilings | `ci.yml` |
| `polaris-window-traffic.py` | The window drill's traffic: each failure recorded with its class, phase, reason chain and duration; a connection closed before an answer retried once around a reload; and the reload judge | `polaris-window-drill.sh` |
| `polaris-failover-drill.sh` | The HA profile under induced failures: the leader crashed, cut off from the lease store, switched over, an etcd member crashed, each measured under a live write stream against a ceiling | `ci.yml` |
| `polaris-partition-drill.sh` | The event tables' partitioning: a future row lands in a monthly partition, append-only holds across a partition/attach/detach, a populated table converts in place, retention routes across partitions | `ci.yml`, on every push |
| `polaris-partition-maintenance.sh` | Premake the event tables' monthly partitions ahead of time on the running stack | `polaris-partition-maintenance.timer`, monthly |
| `polaris-helm-drill.sh` | The Kubernetes profile boots healthy with policies enforced | `ci.yml` |
| `polaris-page-drill.sh` | A duress event reaches the pager webhook | `ci.yml` |
| `polaris-metrics-edge-drill.sh` | The shipped edge rules refuse the duress-carrying metrics surfaces and the health answers in-network and through an SNAT hop unless the monitoring network is named | `ci.yml` |
| `polaris-client-ip-drill.sh` | Behind an appending load balancer the app is told the client's own address only when the balancer is named, and no forged X-Forwarded-For gets through | `ci.yml` |
| `polaris-edge-limits-drill.sh` | In front of an upstream that serves one request at a time, the shipped edge keeps a trickled body off it, ends the slow client, refuses a 2 MiB body and cuts off trickled headers | `ci.yml` |
| `polaris-upgrade-drill.sh` | The previous release's own try.sh stack, upgraded to this commit as OPERATIONS.md says: no migration pending, every image rebuilt, a credential issued before the upgrade still verifies | `upgrade.yml` |
| `polaris-helm-upgrade-drill.sh` | The previous release's chart on kind (Calico, restricted PSS), upgraded to this commit with `helm upgrade`: the pre-upgrade Job migrates, nothing pending, data from before intact, the edge healthy | `helm-upgrade.yml` |
| `polaris-pitr-drill.sh` | A restore to a moment read off the database's clock brings back exactly what was committed by then and nothing after; `--prove-control` restores to the archive's end and must be told apart; `--reconcile` withdraws trust on either side of the moment and requires the reconciliation to leave nothing looser than the archive's end | `ci.yml` |
| `polaris-chaos-drill.sh` | Induced failures against the booted stack under traffic: one colour killed, both stopped until the outage pages, redis and postgres killed, pgbouncer partitioned, every recovery measured against a ceiling | `chaos.yml`, weekly and on demand |
| `polaris-abuse-drill.sh` | The per-agency quotas refuse writes under real load | `ci.yml` |
| `polaris-retention-drill.sh` | The archive and purge chain, per retention class, end to end | `ci.yml` |
| `polaris-trace-drill.sh` | Tracing joins logs to spans, and the dashboards load | `ci.yml` |
| `polaris-perf-baseline.sh` | The published latency baseline, re-measured in smoke mode | `ci.yml` |
| `polaris-throughput-measure.sh` | Online verifications a second through the production path, per app vCPU and across two replicas | `throughput.yml` |
| `polaris-custody-pkcs11-drill.sh` | ML-DSA-65 signing inside a PKCS#11 token | `ci.yml`'s custody job |
| `polaris-oid4vp-image-drill.py` | The polaris-oid4vp image (`packages/polaris-oid4vp/image`), built and presented to over TLS by the package suite's wallet: it runs as a user that is not root and holds the version its requirements pin, a valid presentation is accepted and one bound to the wrong nonce is refused. `--image REF` drills an image already built | `ci.yml`'s product-boundary job, `release-oid4vp-image.yml` |
| `polaris-oid4vp-dc-page-drill.py` | The page `polaris-oid4vp serve --dc-api` answers (experimental), served by `serve()` on 127.0.0.1 and driven in headless Chromium: its policy header and a refused inline script, the browser feature test, one presentation through a stubbed `navigator.credentials.get` posted back and answered, and the page's lines for a chooser closed, a presentation refused and a verifier at its cap of outstanding requests | `ci.yml`'s UI drill job |
| `polaris-verify.py` | The detached verifier: an ML-DSA-65 authenticity pack verifies offline with only a standard ML-DSA library, no Polaris code and no database. `--status-assertion` (P3.6) additionally decides AUTHORIZATION offline against a short-lived signed status assertion (fresh + bound + ACTIVE, window-bounded). `--selftest` and `--verify-dir vectors` run in pqc-real | `ci.yml`, and any relying party with no Polaris installed |
| `polaris-make-vectors.py` | Generates a set of authenticity vectors of the published kind, with fresh keys, preferring liboqs and falling back to an independent FIPS-204 implementation. The set in `vectors/` is fixed: name another folder with `--out` | A contributor who needs a set of their own |
| `polaris-federation-drill.py` | Two issuers on one box with distinct ML-DSA-65 roots plus a third outsider; proves via the detached verifier that each relying party accepts its own issuer and rejects a foreign one (PE.3), red if the boundary breaks | `ci.yml`'s pqc-real job |
| `polaris-federation-manifest-drill.py` | Inter-authority protocol (P3.2) run end to end: two authorities with distinct real ML-DSA-65 roots publish signed federation manifests, and a relying party accepts a FOREIGN credential offline iff a trusted authority attests to its key in the presented context (wrong-context/un-attested/untrusted/stranger-signed/expired/forged all reject). Red on any wrong decision | `ci.yml`'s pqc-real job |
| `polaris-epoch-revocation-drill.py` | Epoch alignment and revocation propagation (P3.2b) run end to end: two authorities publish signed epoch checkpoints and revocation feeds, and the detached verifier catches a FORK (two roots at one epoch number), catches a ROLLBACK (a feed that drops a revocation), and rejects a REVOKED foreign credential offline with no issuer contact. Red on any wrong decision; no database | `ci.yml`'s pqc-real job |
| `polaris-federation-instances-drill.py` | Federation across the DEPLOYMENT boundary (P3.10): boots two independent instances (gunicorn), each its own database and real ML-DSA-65 root, and drives the cross-authority matrix OVER HTTP -- cross-verification from a fetched manifest, attestation revocation, and anchor cross-checks (epoch checkpoint + revocation feed). Needs two loaded databases; launches and tears down the instances itself. Red on any wrong decision | `ci.yml`'s federation-two-instances job |
| `polaris-transparency-monitor.py` | The independent transparency-log monitor (P3.3): follows a Polaris log over HTTP, verifies each Signed Tree Head against a trust anchor, and proves append-only consistency from the last head it saw; ALERTs (non-zero exit) on a rewrite, fork, shrink, or wrong-key head. Standalone (stdlib + the detached verifier), read-only | Anyone auditing a log; exercised by the transparency drill |
| `polaris-transparency-drill.py` | The transparency log and its monitor under attack (P3.3): proves the detection engine (`verify_log_consistency` accepts an append-only extension, rejects rewrite/fork/shrink/wrong-key) AND runs the actual monitor daemon over HTTP against a live log that is then tampered, asserting it exits 0 while the log only appends and ALERTs the moment it is rewritten. Real ML-DSA; no database | `ci.yml`'s pqc-real job |
| `polaris-transparency-witness.py` | A transparency-log witness (P3.3b), the split-view defence: follows a log, COSIGNS a consistent head with its own key (so a relying party can require K independent cosignatures), refuses a fork, gossips the head it saw into a shared pool, and ALERTs with a written equivocation proof on a rewrite or a gossip-detected split view | Anyone witnessing a log; exercised by the gossip drill |
| `polaris-transparency-gossip-drill.py` | Witnesses and the split-view attack (P3.3b): three witnesses cosign a head to a relying party's threshold, then a fork is caught two ways -- a witness refuses a second head at a size it already cosigned, and a fresh witness catches the split view by gossip -- each producing a non-repudiable equivocation proof. Real ML-DSA; no database | `ci.yml`'s pqc-real job |
| `polaris-transparency-ledger.py` | An external publication ledger (P3.3c): a file-backed APPEND-ONLY bulletin (`POLARIS_LEDGER_BACKEND=file`; `algorand-pq`/`hyperledger-indy` declared) that records a log head (`append --sth`) and emits an inclusion RECEIPT -- its own signed tree head plus a proof the head is a leaf in it. A ledger is itself an append-only log, so it reuses the transparency Merkle machinery | A log publishing its heads to an independent pin; exercised by the publication drill |
| `polaris-transparency-publication-drill.py` | External-ledger publication under attack (P3.3c): the actual ledger records a log's heads and the verifier confirms each receipt; a forged, wrong-key, or unrecorded-head receipt is rejected; and the ledger dropping a head it recorded is caught. Real ML-DSA; no database | `ci.yml`'s pqc-real job |
| `polaris-wallet.py` | The holder's wallet (PE.7), the first non-operator surface: hold a credential as a file, verify it offline, present it (a duress presentation is indistinguishable from a normal one), and prove membership in zero knowledge. Standalone — no server code, no database | A holder; `test_wallet.py` in CI |
| `polaris-relying-party.py` | The other end of the flow: takes a holder's presentation and decides ACCEPT or REJECT by combining OFFLINE authenticity (the detached verifier, optionally against an issuer anchor) with ONLINE status. Accept needs both; offline it is only PROVISIONAL. `--oauth-client-id/--oauth-client-secret` (P3.4) authenticate to the issuer's `/api/v1` as a registered organization instead of borrowing an operator login. Standalone — only stdlib and the verifier | A relying party (a bank, a kiosk); `test_relying_party.py` under the coverage gate |
| `polaris-e2e-drill.py` | The whole holder-to-verifier flow run end to end: a real ML-DSA-65 credential is presented and the relying party is driven through the decision matrix (active accepted, revoked/tampered/foreign rejected, offline provisional, duress indistinguishable). Red if any decision is wrong | `ci.yml`'s pqc-real job |
| `polaris-offline-status-drill.py` | Offline verification (P3.6) run end to end: signs a credential and status assertions with one real ML-DSA-65 key and drives the detached verifier through the offline accept/reject matrix (active/revoked/expired/over-long-window/tampered/misbound/untrusted). Red on any wrong decision; no database | `ci.yml`'s pqc-real job |
| `polaris-dyno.py` | Real numbers from the box (PE.8): single-core ML-DSA-65 sign/verify (single- and two-witness) and ZK prove/verify at the tree depth, printed with the box spec and version; measured, not extrapolated ([DYNO.md](../docs/reference/DYNO.md)) | `ci.yml` (pqc-real: ML-DSA; test: ZK), and anyone on their own box |
| `polaris-kat-verify.py` | ML-DSA-65 conformance: verifies the committed Wycheproof known-answer vectors (`vectors/kat/`) under both production witnesses and asserts each matches Wycheproof's valid/invalid verdict | `ci.yml`'s pqc-real job |
| `polaris-fetch-kat.py` | Regenerates `vectors/kat/mldsa_65_verify.json` from Project Wycheproof at a pinned commit (at most five empty-context tests per flag set, plus every context-string test) | A contributor refreshing the KAT set |

## Contributor: run before a commit

| Script | What it does | Called by |
|---|---|---|
| `polaris-preflight.sh` | The pre-ship gate: the invariant layer plus the link check | A contributor, before every commit |
| `polaris-tree-gate.py` | Runs the heavy pre-commit stages on a `git archive` export of the staged tree and, when all pass, writes a receipt for that tree id in the common git dir; the hooks skip a stage only on a recorded export pass for the identical tree, command, interpreter, pytest, ruff and installed distributions; a hook run records nothing (CONTRIBUTING.md, Tree receipts) | A contributor, before a commit; the four heavy pre-commit hooks |
| `polaris-test.sh` | One-shot runner for the database-backed suites, with the env set | A contributor; `polaris-coverage.sh` |
| `polaris-release-notes.sh` | Renders a release body from the CHANGELOG entry | A contributor, at release time |
| `polaris-authz-audit.sh` | The who-can-do-what report across all four authorization surfaces | A contributor or an assessor; `RED-TEAM-SCOPE.md` points here |
| `polaris-chaos-test.sh` | Fault injection, asserting the system fails safe rather than open | `ci.yml`, on every push |
| `polaris-load-test.sh` | HTTP load generation against a running instance | A contributor, by hand |
| `polaris-atlas-benchmark.sh` | The Atlas endpoints against a multi-million-event log | A contributor, reproducing `SCALING.md` |
| `polaris-credential-copy-test-pki.py` | A TEST certificate chain for one agency's wallet copies: the ES256 key (0600), the leaf alone as the chain, and the test CA to register with a wallet; never overwrites a key | A contributor or the lab; `test_credential_copy_keys.py` in CI |
| `polaris-gen-api-clients.sh` | Generate typed API clients and an interactive explorer, one HTML page, from `docs/reference/openapi.yaml` | A contributor or integrator, by hand |
| `polaris-dev-tunnel.sh` | Make a local notional OID4VP verifier reachable by a wallet via your own cloudflared tunnel (dev/eval only; refuses production) | A contributor or evaluator, by hand |

## Python helpers

| Script | What it does | Called by |
|---|---|---|
| `polaris_authz_audit.py` | The report itself; the shell wrapper handles arguments and output | `polaris-authz-audit.sh` |
| `polaris_changed_base.py` | The commit a ship is measured from: the one CI names (where the push started), else the upstream when HEAD is ahead of it, else HEAD~1; `None` when it cannot be reached, so callers refuse | `polaris-procedure-mutation-drill.py --changed`, `polaris-sdk-mutation-drill.py --changed`, `polaris-ship.py` |
| `polaris_bounded_run.py` | A drill's suite run inside a time bound (30 min, or `POLARIS_DRILL_SUITE_TIMEOUT` seconds): the suite gets a session of its own and the bound kills all of it; a run that hits the bound comes back as exit 124, counted as not passing, and the drill's last lines name it | The app, constitution, constraint, coverage, procedure, trigger and ZK mutation drills |
| `polaris_load_gen.py` | Async load generator, standard library only | `polaris-load-test.sh`, `polaris-abuse-drill.sh` |

Several of these are pinned by `polaris_checks`: a check asserts the script
exists and still does what a document claims it does, and its detection test
fails on a broken fixture. Renaming one means updating its check in the same
commit.
