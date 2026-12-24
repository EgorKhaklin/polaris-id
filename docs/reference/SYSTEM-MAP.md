# SYSTEM-MAP: the shape of the repository

**Reader:** anyone opening the repository for the first time. **Job:** every
directory's role, every package's purpose, every CI job, and who reads what.
Naming and structural conventions are in [../CONVENTIONS.md](../CONVENTIONS.md).

The tree below and the CI job list are recomputed on every push by
`check_system_map_covers_the_tree`: a tracked top-level path this document
omits, a path it lists that no longer exists, or a job name that has drifted
from the workflow all fail the build. The prose descriptions are not
generated, so they are as current as the last reader who corrected them.

---

## At a glance

```
polaris/
│
├── README.md                     ← the front page
├── MISSION.md                    ← the constitution (the vocation, the six rules and C1-C10)
├── ROADMAP.md                    ← the inventory of what is built and the map of what would have to happen, P0 to P9, under docs/OPERATING-CONTRACT.md
├── CHANGELOG.md                  ← every ship, never edited retroactively
├── CONTRIBUTING.md / SECURITY.md ← contributor guide; vulnerability disclosure
├── CODE_OF_CONDUCT.md            ← the community standard, Contributor Covenant 3.0
├── GOVERNANCE.md                 ← how decisions are made, the roles, and continuity
├── CITATION.cff                  ← how to cite this work, and the shipped version
├── codemeta.json                 ← the citation metadata in CodeMeta 3.0, for archives and software indexes
├── LICENSE / NOTICE              ← Apache 2.0; provenance and third-party notices
├── TRADEMARKS.md                 ← the names and marks the license does not cover
│
├── polaris.sh                    ← starts, stops and resets Polaris on your own computer
├── Polaris.command               ← the same start by double-click (macOS)
│
├── polaris_web/        ← the Flask application
│   ├── app.py / security.py / webauthn_auth.py / custody.py / pqc_signing.py
│   ├── rp_api.py / atlas_routes.py / operator_routes.py / use_case_routes.py
│   ├── status_routes.py / transparency_routes.py / auth_routes.py
│   ├── verification_routes.py / federation_routes.py / sql_console.py
│   │      the ten route modules split out of app.py (2026-09-18); each registers
│   │      by import at the end of app.py, which aliases itself into sys.modules
│   │      first so `python3 app.py` does not load the entry point twice
│   ├── oid4vci_routes.py / wallet_copy.py / credential_copy_keys.py
│   │      OpenID4VCI issuance of wallet copies (2026-09-28): the routes, the SD-JWT VC
│   │      and status list, and the per-agency ES256 keys; registered the same way
│   ├── templates/ static/                         ← Jinja2 templates; external-only JS and CSS
│   ├── Dockerfile / docker-compose.yml            ← dev image and dev stack
│   ├── Dockerfile.prod / docker-compose.prod.yml  ← prod image and the five-service stack
│   ├── docker-compose.bluegreen.yml               ← the zero-downtime profile
│   ├── docker-compose.ha.yml                      ← the HA profile: Patroni, etcd, HAProxy (patroni-entrypoint.sh, Dockerfile.etcd, haproxy-pg.cfg)
│   ├── Dockerfile.caddy / Caddyfile               ← self-built TLS edge (rate_limit compiled in)
│   ├── Dockerfile.pgbouncer / pgbouncer-entrypoint.sh ← self-built connection pooler (config generated at start)
│   ├── Dockerfile.postgres / pgbackrest.conf      ← database image with WAL archiving
│   └── gunicorn.conf.py                           ← prod WSGI config
├── polaris_sql/        ← schema, procedures, triggers, atlas functions, migrations/
├── polaris_zk/         ← Plonky2 ZK-SNARK Rust crate; witness2/ is the independent second witness
├── polaris_cli/        ← the operator CLI
├── polaris_checks/     ← the flat invariant layer that gates CI (README.md indexes it)
├── polaris_sim/        ← the national simulation and benchmark harness (a synthetic USA through the real pipeline)
├── polaris_card/       ← the physical token: the card profile as a normative encoding, its dependency-free reference codec, the software token emulator (ISO 7816-4 APDUs), and the published vectors an applet and a reader are written against
├── packages/           ← the PRODUCT artifacts, versioned independently of the tree (polaris-oid4vp at 1.5.0, the rest release candidates; docs/RELEASING.md has each version)
│   ├── polaris-verify/ ← the primary external door: `pip install --pre polaris-verify`, a console command that
│   │                     refuses to start until the run declares --pqc-provider or --dev-placeholder.
│   │                     Canonical home of the detached verifier; scripts/polaris-verify.py is a shim onto it
│   └── polaris-oid4vp/ ← the OpenID4VP 1.0 verifier under HAIP for wallets Polaris has never met: the package
│                         the walt.id wallet presented to and the hosted conformance suite ran against
├── lab/                ← research that falsifies Polaris's own claims, and EXTERNAL-NOUNS.md, the scoreboard
│                         of what has happened OUTSIDE this repository (zeros are valid entries)
├── sdk/                ← the verify SDKs a relying party installs: python/ (polaris-sdk-python, the reference) and typescript/ (polaris-sdk-ts); offline authenticity plus the OAuth2 /api/v1 online check, both held to conformance/
├── conformance/        ← the verification conformance suite: SPEC.md, cases.json, a language-agnostic runner, vectors/, the frozen version-1 set (frozen/v1/); passing it is the integration contract
├── vectors/            ← the published authenticity vectors: real ML-DSA-65 packs, made by an independent implementation, that a relying party re-verifies offline with polaris-verify (README.md explains the format)
├── attacks/            ← adversaries that MUST fail (forge, tamper, revoked-token); run_attacks.py runs every release and goes red if any SUCCEEDS
│
├── deploy/             ← the three substrates, with README.md naming each one's limit
│   ├── helm/polaris/   ← the Kubernetes reference profile (plus kind-config.yaml for CI)
│   ├── linux/          ← install.sh and the systemd units and timers
│   └── observability/  ← Prometheus, Alertmanager, alert rules and their tests, Grafana dashboards, Tempo
├── docs/
│   ├── OPERATING-CONTRACT.md, PRODUCTION-READINESS.md, ARCHITECTURE-OVERVIEW.md, REVIEW-PACKET.md, RED-TEAM-SCOPE.md, THESIS.md, SEED_DATA.md, STRANGER-PATH.md, RELEASING.md, CONVENTIONS.md
│   ├── operator/       ← the runbooks and ledgers (twenty documents and an index)
│   ├── reference/      ← this directory
│   ├── design/         ← why it is built this way: the threat model, the mechanisms, the substrate
│   ├── history/        ← the changelog archive: entries older than the root CHANGELOG keeps, by major
│   ├── paper/          ← the report, its evidence record and the mathematical edition (PDF)
│   └── timestamps/     ← two RFC 3161 timestamps over the paper PDFs' and the v1.0.0 assets' hashes
├── DEVNOTES/           ← the contributor's working notes: gotchas, house style, the project record
├── meta/               ← structural records (redaction proof, structural architecture, the TLA+ model)
├── scripts/            ← every shell tool (polaris-*): deploys, drills, gates, checks; the detached verifier polaris-verify.py, its vector generator, and the holder wallet polaris-wallet.py live here too
├── site/               ← the published project page (Cloudflare, wrangler.jsonc) and its logo
├── worker/             ← the site's contact form and its tests
│
├── .github/workflows/  ← ci.yml (40 jobs), dr-drill.yml (monthly), chaos.yml (weekly), procedure-sweep.yml and trigger-sweep.yml (the exhaustive mutation sweeps, on their own schedules), sbom.yml (per release), publish.yml (manual dispatch: the four packages to PyPI and npm), pages.yml (the old GitHub Pages address, now a redirect to the site)
├── .github/dependabot.yml, .pre-commit-config.yaml, .gitignore, .coveragerc, .trivyignore, ruff.toml
├── osv-scanner.toml   ← declared exceptions for the malicious-package and vulnerability scan (none today)
├── vex.openvex.json   ← scanner findings that do not affect Polaris, and why (OpenVEX)
├── REUSE.toml         ← license and copyright of the files that cannot carry a header: the pinned files, the brand files, the OpenID Certified mark
├── LICENSES/          ← the note on the OpenID Certified mark, which the project does not license
├── wrangler.jsonc     ← how Cloudflare publishes site/: the directory, site/404.html for unknown paths, and the Worker for /api/*
├── .mailmap           ← names the author of the commits a test fixture identity signed on 2026-09-28
```

**CI jobs** ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)):

- `changes`: which parts of CI a change needs (`scripts/polaris-ci-changes.py`). A pull request whose every changed path is on the measured allowlist (documentation, the site, `lab/` and the like) skips the jobs that cannot read them; one whose every path is a page, style, image, font, text, host rule or key file under `site/` (less the emblem an example serves and any file named as a dependency manifest or lockfile), `CHANGELOG.md` or `docs/reference/claims.json` also skips `test-core`, the coverage shards, `sdk-typescript`, `cve-scan` and `test-mdoc-drill`; anything else, and every push, runs everything.
- `test`: the required product-suite check; it needs every job the `changes` outputs can skip, and passes only when each part succeeded or was skipped with its output saying the change does not need it (`scripts/polaris-ci-gate.py`).
- `test-core`: the product suite against Postgres 16 and Redis; the checks layer, the constraint drill, the encrypted backup and restore round trip, the abuse drill, the performance smoke.
- `test-coverage-shard`: the DB suites under coverage as a matrix of three shards, each keeping its coverage data.
- `test-coverage`: combines the three shards' data and applies the floor gate; it fails on a missing, empty or mismatched shard.
- `test-trigger-drill`: the trigger mutation drill (each trigger dropped), on its own database.
- `test-trigger-refusals`: the trigger refusal drill (each refusal inside a trigger function deleted), on its own database.
- `test-procedures`: the procedure mutation drill's part of the product suite; it passes only when all six shards did.
- `test-procedures-shard`: the procedure mutation drill (the procedures a change touches) as a matrix of six shards, each mutating every sixth refusal.
- `test-app-role`: the web suite and the CLI suite again, with the application connected as `polaris_app`.
- `test-zk`: the ZK crate's tests, its coverage floor, the prove-verify round trip with the second witness, and the ZK mutation drill.
- `docker-image`: builds and smoke-boots the dev and prod images; PgBouncer, verify-ca pinning, streaming replication and pgBackRest round trips, including the off-site S3 drill.
- `caddy-edge`: builds the self-built Caddy image, validates the real prod Caddyfile, proves the X25519MLKEM768 post-quantum hybrid KEX.
- `page-drill`: the duress page path, Prometheus rules through Alertmanager to the pager webhook.
- `trace-drill`: the tracing wire drill and dashboards-as-code validation.
- `dr-drill`: kills the primary, restores from the WAL archive, measures RPO and RTO against the targets in DR.md.
- `linux-install`: the Linux server install, systemd on the runner plus Debian 12 and Rocky 9 package stages.
- `custody-pkcs11`: key custody through PKCS#11 (Kryoptic token, ML-DSA-65 in-token, two-witness verified).
- `rolling-deploy`: a rolling deploy under traffic drops zero requests (blue-green profile and control).
- `ha-failover`: the HA profile (Patroni, etcd, HAProxy) under a leader loss, a lease partition, a switchover and an etcd crash, measured under a live write stream.
- `region-evacuation`: the SECOND region (a Patroni standby cluster with its own lease store, streaming asynchronously) after region A goes dark entirely, promoted with the recovery time and the recovery point MEASURED rather than asserted, and divergence asserted absent.
- `helm-kind`: the Kubernetes reference profile boots to healthy on kind with Calico-enforced policies and restricted PSS.
- `pqc-real`: real ML-DSA-65 sign and verify (liboqs), cross-checked by the cryptography second witness.
- `test-sdk-drill`: the SDK mutation drill (every refusal in both reference SDKs and the detached verifier, inverted) as four shards, when a change touches an SDK, its suites or the drill, in Real PQC's environment.
- `pqc-real-web`: the web suite (`test_app`, the whole module) under real ML-DSA-65.
- `federation-two-instances`: boots two independent instances, each its own database and real ML-DSA-65 root, and drives cross-authority federation over HTTP; a relying party accepts a foreign credential from a manifest, epoch checkpoint and revocation feed pulled over the wire, and the decision flips as attestations and revocations change (P3.10). The first job with both a database and real liboqs.
- `product-boundary`: the required install test, as a stranger runs it. Builds a wheel from
  `packages/polaris-verify/`, installs it into a throwaway venv, and verifies real signed
  material from a directory that is not the repository, with none of Polaris importable.
  Carries a negative control: a verifier that drags `psycopg2` in with it must be caught.
- `test-oid4vp-drill`: the OpenID4VP mutation drill (every refusal in `packages/polaris-oid4vp`, inverted) as eight shards, when a change touches the package, the drill, its requirements or the workflow, and on every push to `main`.
- `test-mdoc-drill`: the mdoc verifier mutation drill (each refusal of `lab/interop/mdoc/verify_mdoc.py`'s CBOR, COSE_Sign1, MSO, device-authentication and request checks, switched off) as two shards, on every change but a site-only one (see `changes`).
- `test-oid4vp-py39`: the OpenID4VP package's nine suites under Python 3.9, the oldest it declares, on Ubuntu 24.04 with `cryptography` from the hashed set in `lab/interop/requirements.txt` and `cbor2` 5.9.0 from `packages/polaris-oid4vp/py39/requirements.txt`, on every change.
- `test-wallet-engine`: the lab wallet engine (`lab/wallet/engine/`): its JVM tests, the out-of-process witnesses, the end-to-end test and the zero-knowledge contract test against this tree's prover and verifier, when a change touches the engine or what the contract test rests on (see `changes`).
- `sdk-typescript`: the TypeScript verify SDK (`sdk/typescript/`) type-checked, unit-tested, and driven through the language-agnostic conformance runner (`@noble/post-quantum` ML-DSA-65 agreeing with liboqs and OpenSSL).
- `invariants`: the invariant layer, every check's detection test and the link check, with no database, in minutes, on every change; the required check that keeps a failing invariant from merging.
- `dco`: on a pull request, every commit a person made carries a Developer Certificate of Origin sign-off.
- `osv-scan`: malicious packages and known vulnerabilities (OSV-Scanner) in each image's installed Python set and the npm and Rust lockfiles.
- `cve-scan`: dependency CVE audit (pip-audit) plus SAST (bandit).
- `image-cve-scan`: Trivy scan of the self-built prod images; gates on fixable CRITICALs.
- `prod-stack-boot`: boots the full prod compose end to end and asserts the TLS edge serves a public route and answers the three health paths 404 from outside, and `/api/health` is healthy at the app's own address.
- `managed-postgres`: initialises a PostgreSQL Polaris does not ship, owned by a role that is not a superuser, with `scripts/polaris-db-init.sh`: refused before any write without the parameter grant, a production database with it.
- `ui-drill`: drives the Atlas live-simulation mode in a headless Chromium (Playwright) and asserts the console actually streams: the sim counter climbs and the Overview aggregate grows: uploading the screenshots.

`dr-drill.yml` runs the same drill monthly and commits the measured row to
[`docs/operator/DR-DRILLS.md`](../operator/DR-DRILLS.md). `chaos.yml` boots the
blue-green stack weekly, crashes one colour, stops both until `PolarisAppDown`
reaches a webhook, crashes redis and postgres, partitions pgbouncer, and commits
every recovery time to [`docs/operator/CHAOS-DRILLS.md`](../operator/CHAOS-DRILLS.md). `sbom.yml` attaches
SPDX bills of materials with SLSA provenance to every release. `pages.yml`
publishes `site/`.

---

## The three layers

### Layer 1: the product

| Directory | What |
|---|---|
| [`polaris_sql/`](../../polaris_sql/) | The schema (60 tables, 67 in a migrated deployment), procedures, triggers, atlas functions, migrations. The security boundary. |
| [`polaris_web/`](../../polaris_web/) | The Flask application: every route, the security layer, WebAuthn, custody and signing, tracing, the Atlas. |
| [`polaris_zk/`](../../polaris_zk/) | The Plonky2 Merkle-inclusion prover and verifier in Rust, and `witness2/`, the independent Python re-derivation. |
| [`polaris_cli/`](../../polaris_cli/) | The operator CLI: the same operations without a browser. |

### The protocol layer (P8, v9.320 to v9.331)

The authority layer's institutional protocol, built on the product and verified outside it. Every artifact below is a signed statement specified in [WIRE-SPEC.md](WIRE-SPEC.md), verified offline by [`scripts/polaris-verify.py`](../../scripts/polaris-verify.py) and both SDKs, certified by the conformance suite, and fuzzed for totality.

| Subsystem | Where | Record |
|---|---|---|
| The exchange gateway and its receipts (evidence without retention), service-to-service minting, the receipt transparency log | `POST /api/v1/exchange/<id>`, the mint and receipt-log routes in `rp_api.py`; `verify_exchange_receipt`, `verify_exchange_mint`, `exchange_evidence` | [exchange-gateway.md](../design/exchange-gateway.md) |
| The signed registry: discovery over the authority layer (services, authorities and their key registers, contexts, trust, protocol formats and versions, accepted algorithms) | `GET /api/v1/registry/<id>`; `verify_registry`, `registry_service`, `registry_authority`, `registry_key_status`, `registry_speaks` | [registry.md](../design/registry.md) |
| The timestamp authority (digest-only, unlogged time evidence) | `POST /api/v1/timestamp/<id>`; `verify_timestamp`, `timestamp_binds` | [timestamp-authority.md](../design/timestamp-authority.md) |
| Document signing with long-term validation | the signing routes; `verify_signed_document`, `attach_ltv` | [document-signing.md](../design/document-signing.md) |
| The auth broker: log in with a credential, no login record (code + PKCE, a credential-bound ID token) | the broker routes; `verify_id_token` | [auth-broker.md](../design/auth-broker.md) |
| The wallet protocol surface: offline presentations and QR framing | `verify_presentation`, `encode_presentation_frames`; `verify_presentation` in both SDKs | [wallet-protocol.md](../design/wallet-protocol.md) |
| The trust-service lifecycle: the append-only key register, honest statuses, the signed trust list, compromise recovery | `AuthorityKeyEvent` / `AuthorityKeyCurrent`; `GET /api/v1/trust-list/<id>`; `verify_trust_list`, `key_status_at` | [trust-lifecycle.md](../design/trust-lifecycle.md) |
| Algorithm agility and migration (ML-DSA-65 and ML-DSA-87 accepted everywhere, ML-DSA-44 refused, the key decides each body's algorithm) | `custody.ACCEPTED_ALGORITHMS`, `pqc_signing.algorithm_name`, `_signing_algorithm` | [algorithm-migration.md](../design/algorithm-migration.md) |
| Protocol versioning, negotiation and the frozen version-1 set with the cross-version suite | `_format_check`, `instance.protocol.versions`; `conformance/frozen/v1/`, `scripts/polaris-compat-suite.py` | [protocol-versioning.md](../design/protocol-versioning.md) |

### Layer 2: enforcement and tooling

| Directory | What |
|---|---|
| [`polaris_checks/`](../../polaris_checks/) | The flat invariant layer: plain `check_*(repo_root)` functions with detection tests; `python3 -m polaris_checks.run` gates CI. [`polaris_checks/README.md`](../../polaris_checks/README.md) maps C1-C10 to the checks that assert them. |
| [`scripts/`](../../scripts/) | Every shell tool, all `polaris-*`: deploy, backup, restore, the drills, migrations, secrets, recovery, and the contributor gates (preflight, link check, tests, coverage). [`scripts/README.md`](../../scripts/README.md) names the reader and the caller of each. |
| [`deploy/`](../../deploy/) | The three substrates: the Linux host under systemd (supported), the Kubernetes reference profile (two PostgreSQL members under Patroni), and the observability configuration. [`deploy/README.md`](../../deploy/README.md) states each one's limit. |
| [`meta/`](../../meta/) | Structural records: the redaction proof, the structural-architecture note, the TLA+ model of C3. |

### Layer 3: documentation

| Directory | What |
|---|---|
| [`docs/operator/`](../operator/README.md) | INSTALL, DEPLOYMENT, LINUX-SERVER, KUBERNETES, HARDENING, OPERATIONS, SECRETS, KEY-CEREMONY, SECURITY-CONTROLS, PRIVACY, DR, DR-DRILLS (ledger), CHAOS-DRILLS (ledger), FAILOVER, ENCRYPTION-AT-REST, SLOS, RUNBOOKS, PILOT, QUANTUM-EVENT, WEBAUTHN-ROLLOUT |
| [`docs/reference/`](README.md) | API, DATA-MODEL, WIRE-SPEC (the normative protocol), PQC-POSTURE, PERFORMANCE-BASELINE, SCALING, GLOSSARY, this map |
| [`docs/`](../README.md) | OPERATING-CONTRACT (what work may exist), PRODUCTION-READINESS (the bound on every claim), ARCHITECTURE-OVERVIEW, REVIEW-PACKET, RED-TEAM-SCOPE, THESIS, SEED_DATA, STRANGER-PATH, RELEASING, CONVENTIONS |
| [`docs/paper/`](../paper/) | The academic report |
| [`docs/history/`](../history/README.md) | The changelog archive, split by major version |
| [`DEVNOTES/`](../../DEVNOTES/) | The contributor's working notes: the gotcha list, the house style, the project record, and the plan of the pass in progress. The design set moved to [`docs/design/`](../design/README.md) at v9.224. |

---

## The constitutional spine

```
MISSION.md                         the constitution: the vocation, the six rules and C1-C10
polaris_checks/checks.py           the machine-checkable enforcement, gating CI
docs/PRODUCTION-READINESS.md       the bound on every claim
ROADMAP.md                         what comes next, phase by phase
CHANGELOG.md                       every ship, never edited retroactively
```

---

## Where do I look for X?

| Question | Look here |
|---|---|
| What is Polaris? What is it not? | [`MISSION.md`](../../MISSION.md) |
| Can it hold real identity data yet? | [`docs/PRODUCTION-READINESS.md`](../PRODUCTION-READINESS.md) |
| What is next? | [`ROADMAP.md`](../../ROADMAP.md) |
| What just shipped? | [`CHANGELOG.md`](../../CHANGELOG.md) (top entry is the latest) |
| How do I work on it? | [`CONTRIBUTING.md`](../../CONTRIBUTING.md) |
| How is it built, layer by layer? | [`docs/ARCHITECTURE-OVERVIEW.md`](../ARCHITECTURE-OVERVIEW.md) |
| A cross-cutting design question (audit of record, concurrency, threat model) | [`docs/design/`](../design/README.md) |
| How does one mechanism work (duress codes, federation, the ZK proof)? | [`docs/design/`](../design/README.md) |
| A contributor's working note (gotchas, house style, the project record) | [`DEVNOTES/`](../../DEVNOTES/README.md) |
| Naming and structural conventions | [`docs/CONVENTIONS.md`](../CONVENTIONS.md) |
| The checks | [`polaris_checks/checks.py`](../../polaris_checks/checks.py) |
| **Where is revocation enforced? authorization decided? proof verification done? which reads need the primary?** | [`docs/reference/SECURITY-DECISIONS.md`](SECURITY-DECISIONS.md) |

---

## Who reads what

| Reader | Order |
|---|---|
| An operator deploying Polaris | [INSTALL.md](../operator/INSTALL.md) or [LINUX-SERVER.md](../operator/LINUX-SERVER.md) or [KUBERNETES.md](../operator/KUBERNETES.md), then [OPERATIONS.md](../operator/OPERATIONS.md), [SECRETS.md](../operator/SECRETS.md), [DR.md](../operator/DR.md) |
| An assessor | [PRODUCTION-READINESS.md](../PRODUCTION-READINESS.md), [SECURITY.md](../operator/SECURITY-CONTROLS.md), [PRIVACY.md](../operator/PRIVACY.md), [PQC-POSTURE.md](PQC-POSTURE.md), [RED-TEAM-SCOPE.md](../RED-TEAM-SCOPE.md) |
| An integrator | [API.md](API.md), then [DATA-MODEL.md](DATA-MODEL.md) |
| A contributor | [CONTRIBUTING.md](../../CONTRIBUTING.md), [MISSION.md](../../MISSION.md), then `python3 -m polaris_checks.run` |
| An academic reviewer | [the report](../paper/README.md), then [THESIS.md](../THESIS.md) |

Last regenerated: 2026-09-16 (1.0.0-rc.1).
