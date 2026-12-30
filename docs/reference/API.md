# API.md: endpoint reference

**Reader:** an integrator or operator calling Polaris over HTTP, and the
assessor checking what each endpoint exposes. **Job:** the contract of
every `/api/*` route, the health and metrics surfaces, the rate limits,
and the error shape. `check_api_routes_documented` fails the build when
a route exists that this file does not describe, or this file describes a
route that does not exist.

Polaris exposes two surfaces: the HTML routes (the server-rendered
operator UI, listed in [ARCHITECTURE-OVERVIEW.md §XII](../ARCHITECTURE-OVERVIEW.md))
and the JSON API under `/api/`. The relying-party, holder and federation
routes are under `/api/v1/`, and each one's section names its own
authentication. Every other `/api/*` endpoint requires the session
cookie established by `POST /login` except the health probes
(`/api/health`, `/api/health/live`, `/api/health/ready`) and the two
metrics surfaces (`/api/metrics`, `/metrics`). The probes and the metrics surfaces are
for an operator-internal network. The shipped TLS edges (the Caddyfile
and the Helm chart's) answer these five with 404
unless the client address is in `POLARIS_METRICS_ALLOW`
(`edge.metricsAllow` in Helm), which unset names no client; the probes
and scrapers reach the app's own address. No health answer names the
signing key.

**Machine-readable contract.** An OpenAPI 3.1 description of every `/api/v1` and OpenID4VCI route is at [`openapi.yaml`](openapi.yaml); [`API-CLIENTS.md`](API-CLIENTS.md) shows how to generate a typed client in any language from it.

---

## Authentication

### `POST /login`

Form-encoded:

| field | type | required |
|---|---|---|
| `username` | string | yes |
| `password` | string | yes |
| `csrf_token` | string | yes (in form) |

On success: 302 to `/`. On failure: 200 with the form re-rendered;
`failed_login_count` increments atomically (constraint C4).

After 5 failed attempts in a sliding window the account is locked
for 15 minutes. To unlock administratively:

```sql
UPDATE AppUser
SET locked_until = NULL, failed_login_count = 0
WHERE username = '...';
```

### `POST /logout`

Invalidates the session.

---

## Health

### `GET /api/health`

**No authentication required; the shipped edge restricts it** (see
above). The roll-up for the operator's monitoring, read at the app's own
address (`docker exec polaris-app curl -s http://localhost:8000/api/health`,
or a `kubectl exec` into the app pod). A check from outside that the
edge serves asks a public route, such as `/.well-known/security.txt`.

Structured JSON contract:

```json
{
  "status": "healthy",
  "version": "<the shipped version>",
  "uptime_seconds": 3600,
  "checks": {
    "database": {"status": "healthy", "latency_ms": 4, "table_count": 29},
    "redis":    {"status": "healthy", "backend": "redis", "latency_ms": 1},
    "zk_binary": {"status": "healthy", "path": "/opt/polaris/zk", "version": "0.2.0"},
    "disk":     {"status": "healthy", "free_gb": 42.7, "used_pct": 23.1},
    "atlas_cache": {"status": "healthy", "entries": 8, "hits": 142, "misses": 23},
    "custody": {"status": "healthy", "driver": "file", "public_key_fingerprint": "..."}
  },
  "timestamp": "2026-05-14T12:34:56.789Z"
}
```

**Top-level fields:**

| Field | Type | Meaning |
|---|---|---|
| `status` | string | Overall = worst per-component status. One of `healthy` / `degraded` / `unhealthy` |
| `version` | string | The shipped version, from `polaris_web/__version__.py` |
| `uptime_seconds` | int | Seconds since the Python module was imported |
| `checks` | object | Per-component status reports (see below) |
| `timestamp` | string | ISO 8601 UTC with millisecond precision and `Z` suffix |

**Per-component checks:**

| Component | Healthy means | Degraded means | Unhealthy means |
|---|---|---|---|
| `database` | round-trip <500ms; ≥20 tables found | round-trip >500ms or 1-19 tables | unreachable or 0 tables |
| `redis` | rate-limiter backend reachable; or in-memory backend (always healthy) | Redis backend unreachable (allow() fails closed) | (not used today; redis failure is degraded) |
| `zk_binary` | binary exists, executable, `--version` returns within 2s | binary missing, not executable, or `--version` timed out | (not used today; ZK absence is degraded) |
| `disk` | <85% used AND >5GB free | <85% used but <5GB free, OR >85% used | <500MB free |
| `atlas_cache` | always healthy (informational only) | n/a | n/a |
| `custody` | real PQC off (custody not required), or real PQC on and the custody driver loaded (the driver and the public key's fingerprint reported, never the key id) | real PQC on with no persistent key (ephemeral signing) | the custody backend failed to load; issuance would fail |

`atlas_cache` does NOT contribute to the overall status: it's
preserved for backwards compatibility with operational
dashboards that were built against the v7.5 contract.

**Status codes:**

- `200`: overall status is `healthy` or `degraded`
- `503`: overall status is `unhealthy` (at least one critical
  check is unhealthy)

**Tested by:** the health-endpoint tests in
`polaris_web/test_app.py`.

**Operator guidance:** the shipped alert rules are in
[`deploy/observability/polaris-alerts.yml`](../../deploy/observability/polaris-alerts.yml),
with one runbook per alert in [RUNBOOKS.md](../operator/RUNBOOKS.md).

### `GET /api/health/live`

**No authentication required.** The liveness probe: is this process
alive and answering? It touches no external dependency, so a database
blip cannot trigger a restart storm. Always `200` with
`{"status": "alive", "version": ..., "uptime_seconds": ...}` unless the
worker is wedged, in which case it does not answer at all, which is
what an orchestrator should act on. The container `HEALTHCHECK` and the
Kubernetes liveness probe use this route, at the app's own port; the
shipped edge restricts it as it does `/api/health`.

### `GET /api/health/ready`

**No authentication required.** The readiness probe: can this instance
serve traffic now? It judges what is particular to the instance, its
custody, its second ML-DSA witness and its local disk, and returns `503`
when one of those is unhealthy, so the edge or an orchestrator stops routing
to it without restarting it. The shared database and redis are not part of
it: they fail for every replica at once, and they are reported by
`/api/health`. The payload carries `"scope": "instance"` and the same
`custody` component as `/api/health`. The TLS edge's upstream check and
the Kubernetes readiness probe route on this route, at the app's own
port; the shipped edge restricts it from outside as it does `/api/health`.

---

## Observability

### `GET /metrics`

**No authentication required; restrict at the edge.** The Prometheus
text-format exposition: request counts by route, method and status,
latency histograms, per-agency issuance and verification counters, quota
refusals, the `polaris_duress_events_total` counter that pages, and
`polaris_app_info` with the version. Aggregated across every gunicorn
worker. This is the surface the shipped alert rules scrape.

### `GET /api/metrics`

**No authentication required; restrict at the edge.** The same
in-process counters as JSON for `curl | jq`: `request_rate_per_minute`,
`error_rate_per_minute`, `auth_failures_per_minute`,
`duress_events_total`, `uptime_seconds`. Prometheus scrapes `/metrics`;
this route exists for an operator at a shell.

---

## Atlas API

The Atlas API (`/api/atlas/*`) feeds the `/atlas` console: what the system is doing, never
who. Every endpoint returns counts per window, bucket, category or jurisdiction, read from the
activity rollups (hourly and daily totals kept by triggers on the event tables), so it costs
the same at any population. None returns an event row, names a person or a credential, or
carries a coordinate ([lab/strategy/009](../../lab/strategy/009-atlas-athena-rework.md)). A
single event is read on the verification log, which writes an `AuditAccessLog` row, and one
person's history only through the warrant audit.

Withdrawn, answering 404: the point, event-feed, records and subject endpoints (step A0), and
the cluster, hexagon and timeline layers (step 4: at street zoom a bin of one is a point).

**Login required; replica-routed** for every endpoint below.

### The common parameters

| param | values | default | notes |
|---|---|---|---|
| `window` | `1h` \| `24h` \| `7d` \| `30d` \| `all` | `24h` | see Windows |
| `kind` | `verification` \| `lifecycle` | `verification` | the stream counted |
| `outcomes` | CSV of `SUCCESS`, `FAILURE`, `EXPIRED`, `UNAUTHORIZED`, or `anomalies` | all | `anomalies` is every outcome but `SUCCESS` |
| `disclosure` | CSV of `ZERO_KNOWLEDGE`, `SELECTIVE`, `FULL` | all | |
| `contexts` | ONE of `BANKING`, `EMPLOYMENT`, `HEALTHCARE`, `TRAVEL`, `VOTING`, `MOTOR_VEHICLE`, `GOVERNMENT_BENEFITS` | all | a list is `400 one context at a time` |
| `agencies` | ONE authority id, ASCII digits | all | a list is `400 one authority at a time` |

One context and one authority at a time: with a set, the answer for all but one would
subtract from the answer for all. Anything malformed is `400` with an `error` saying what.

### Windows

A window starts at the top of the hour (`1h`, `24h`, `7d`) or the day (`30d`, `all`) that
holds its nominal start, measured on the database's clock, so `24h` read at 10:20 starts at
10:00 yesterday. Every response says where: `window`, `grain` (`hour` or `day`), `since` (an
ISO timestamp, or `null` for `all`) and `min_cell`.

### Small cells are withheld

A count below `min_cell` (5) is `null`, and the page shows it as "fewer than 5". Every count
is a part of its scope (the window under the request's filters), and a part is withheld when it
or the rest of its scope is below the minimum, so a category of 98 in a scope of 100 does not
give the other 2 back. A share is withheld when its count is. A dimension with fixed values
(an outcome, a disclosure level, an event type, a context, an hour of the week, a bucket of a
series) lists every value, a zero withheld like a small count. An open list (authorities,
jurisdictions, algorithms) folds its categories below the minimum into one row,
`Fewer than 5 each` with `"folded": true`, so it does not say which of them had activity.

A question whose scope holds fewer than 50 events is answered, withheld as any, and written to
the application log with the user, the route, the window and the filters, never a count or a
person; a cached answer is logged too. Subtraction across responses can still recover a small
cell: the record says so and names complementary suppression as the stronger fix it defers.

Answers are cached for `POLARIS_ATLAS_CACHE_TTL` seconds (30), keyed by the question, its
window's start and the authority the signed-in operator is bound to.

### `GET /api/atlas/stats`

The headline figures: the window's verifications, those not successful, full disclosures, the
zero-knowledge share, the share made with a credential under a quantum-resistant algorithm,
and lifecycle events, with the population's active credentials. Honours `window` and
`agencies` only.

```json
{"window": "all", "grain": "day", "since": null, "min_cell": 5,
 "n_active_tokens": 1932451, "n_verifs": 1942000, "n_failures": 1453, "n_full": 7,
 "zk_pct": 11, "pq_pct": 99, "n_lifecycles": 17234}
```

### `GET /api/atlas/series`

Volume over the window: `{ts, n_total, n_failure, n_zk}` for every bucket from the window's
start to now, at most `?buckets=` (default 60, `(0, 240]`) of them, each whole hours or days
wide. `totals` are the window's own counts, withheld as its parts are, never a sum of the
points. A failure is every outcome but `SUCCESS` (for the lifecycle, `REVOKED` or `LOST`), in
every Atlas figure.

```json
{"window": "7d", "grain": "hour", "since": "2026-09-25T10:00:00", "min_cell": 5,
 "kind": "verification", "buckets": 43, "bucket_seconds": 14400, "until": "2026-10-02T10:20:31",
 "totals": {"n_total": 288611, "n_failure": 23110, "n_zk": 114800},
 "points": [{"ts": "2026-09-25T10:00:00", "n_total": 6912, "n_failure": 551, "n_zk": 2761}]}
```

### `GET /api/atlas/breakdown`

The window's counts by one dimension, `{label, n_total, n_failure}` ordered by volume and
capped at `_ATLAS_MAX_CATEGORIES` (50; `?limit=` lowers it). Verification:
`agency|context|outcome|disclosure|algorithm|jurisdiction`; lifecycle: `agency|event_type`.
`?search=` filters labels (case-insensitive, 60 characters); `truncated` is true when the cap
was reached.

`?compare=previous` adds the window of the same nominal length immediately before
(`previous: {since, until, incomplete}`, refused for `all`, which has nothing before it). Each
listed category also carries `prev_total` and `prev_failure`, withheld against that window's
own scope; `change`, only when both counts are shown, since a change computed from a withheld
count would give it back; and `failure_rose`, true when the failure share at least doubled with
ten or more extra failures, `null` unless all four counts are shown. The `Fewer than 5 each`
row is not compared: its members change from one window to the next. When a purge has taken
the hourly rollup the window before would read, `incomplete` says so and nothing is compared.
A question is logged as narrow when either window is.

```json
{"kind": "verification", "dimension": "agency", "limit": 40, "search": null,
 "truncated": false, "count": 3, "window": "7d", "grain": "hour", "since": "...", "min_cell": 5,
 "categories": [{"label": "US National Identity Service", "n_total": 18420, "n_failure": 210},
                {"label": "First National Bank", "n_total": 9310, "n_failure": null},
                {"label": "Fewer than 5 each", "n_total": null, "n_failure": null, "folded": true}]}
```

### `GET /api/atlas/crosstab`

`?row=` by `?col=`: the top rows by volume (capped at `_ATLAS_MAX_CATEGORIES`), every column
value for each. Verification rows `agency|context|jurisdiction|algorithm`, columns
`outcome|disclosure`; lifecycle rows `agency|event_type`, column `event_type`. A row's total is
withheld when the cells withheld beneath it sum to less than the minimum, so it cannot be
subtracted back into them; `truncated` as for the breakdown. `?compare=previous` adds the
window before as for the breakdown: each listed row's `prev_total` and each of its cells'
`prev`, withheld by the same rules against that window's scope, and `change` where both are
shown.

```json
{"kind": "verification", "row": "agency", "col": "outcome", "limit": 20, "truncated": false,
 "rows": [{"label": "First National Bank", "total": 18420, "folded": false}],
 "cols": ["SUCCESS", "FAILURE", "EXPIRED", "UNAUTHORIZED"],
 "cells": [{"row": "First National Bank", "col": "SUCCESS", "n": 18210},
           {"row": "First National Bank", "col": "EXPIRED", "n": null}]}
```

### `GET /api/atlas/facet/agencies`

The authority typeahead for the filter bar: every authority matching `?q=` (name or
jurisdiction), in name order, with `(agency_id, name, n_total)` under the other filters but
not the authority selection, at most `?limit=` (default 20, capped at 50). Every match is
listed, active or not, and in name order rather than by volume, so the list does not say which
small authorities had activity.

### `GET /api/atlas/geo/jurisdictions`

The map's one layer: the window's counts by the requesting authority's jurisdiction (the
acting authority's for the lifecycle, `(system)` when none acted), top-K by volume
(`_ATLAS_MAX_REGIONS`, 500). A region is placed from reference data about its jurisdiction
(`static/atlas-regions.json`), never from where anyone was verified; a zero-knowledge
verification is counted in `n_zk` and located nowhere. A jurisdiction with fewer than 5 is not
drawn and joins `elsewhere`; one the reference data cannot place is listed under `unplaced`.
`truncated` is true at the cap.

```json
{"kind": "verification", "count": 2, "elsewhere": null, "truncated": false, "unplaced": [],
 "regions": [{"jurisdiction": "US-PA", "name": "Pennsylvania", "lat": 40.9, "lon": -77.8,
              "n_total": 4210, "n_failure": 51, "n_zk": 1380}]}
```

### `GET /api/atlas/heatmap`

The window's counts by ISO weekday (1 Monday to 7 Sunday) and hour of day: all 168 cells,
`{dow, hour, n, n_failure}`. Always the hourly rollup; for `all` that is every hour still kept,
and `since` says where those hours begin, since a purge takes old hours while the daily
rollup keeps its days.

### `GET /api/atlas/stacked`

Volume over the window broken out by one dimension (verification
`context|outcome|disclosure|agency|jurisdiction`; lifecycle `agency|event_type`): ordered
`labels`, the top six by volume with `Other` last, and `points: [{ts, values: {label: n}}]` for
every bucket (`?buckets=`, default 48, `(0, 240]`). A category below the minimum over the whole
window joins `Other`, so the bands do not name small categories.

### `GET /api/atlas/integrity`

The system's integrity beside its activity, not windowed: the latest state epoch and anchor
batch, read by their keys, and the Athena board's verdict on the database the application is
connected to (rules in force, not in force, and held by repository checks only). Header rows
only: an epoch's leaves name credentials and are not read, nor is the operator who closed it.
`committed` and `size` are counts, withheld below 5. `null` when there is none yet; `chain` and
`tx` are `null` until a batch is committed to one.

```json
{"min_cell": 5,
 "epoch": {"id": 41, "closed_at": "2026-10-02T14:00:00", "valid_from": "2026-10-02T14:00:00",
           "valid_until": "2026-10-03T14:00:00", "committed": 2210},
 "anchor": {"id": 17, "created_at": "2026-10-02T13:00:00", "size": null, "chain": null, "tx": null},
 "board": {"rules": 11, "in_force": 10, "not_in_force": 0, "repository": 1,
           "verified_at": "2026-10-02T16:04:11"}}
```

### `GET /api/atlas/cache-stats`

Cache observability: hit, miss, expired and evicted counters and the current size.

```json
{"ttl_seconds": 30.0, "max_entries": 256, "current_entries": 12, "hits": 142,
 "misses": 23, "expired": 4, "evicted": 0, "hit_ratio": 0.860}
```

---

## Athena (authority and constitution)

The read-only surface for the Athena layer (`polaris_sql/16_athena.sql`), behind
the `/athena` operator console. Every endpoint is login-gated, replica-routed,
and reads only the person-free authority tables.

### `GET /api/athena/authority-chain`

**Login required; replica-routed.** Why may an agency issue under an algorithm?
Params: `agency`, `algorithm` (both integer ids; 400 otherwise). Returns
`{agency_id, algorithm_id, steps: [{step, relation, detail, source}], authorized}`
— the resolved chain; `authorized` is false and the `may_issue` step is absent
when no issuance grant exists.

### `GET /api/athena/affected-by-algorithm`

**Login required; replica-routed.** The blast radius of deprecating an algorithm.
Param: `algorithm` (integer id; 400 otherwise). Returns `{algorithm_id, impacts}`
where `impacts` groups by kind: `authorized_agency`, `served_context`,
`successor_algorithm`. Authority-only — no token, signature, or event data.

### `GET /api/athena/explain-proof`

**Login required; replica-routed.** What proof and disclosure policy bounds a
verification context? Param: `context` (integer id; 400 otherwise). Returns
`{context_id, found, context_type, min_security_level, requires_biometric,
disclosures: [{level, note}]}` — the three C6-enforced disclosure levels.

## Live simulation (dev/demo only)

### `POST /api/sim/tick`

**Login required; CSRF-protected. Present only when `POLARIS_SIM_MODE` is on;
`404` otherwise, and NEVER available under `POLARIS_ENV=production`.** The Atlas
live-simulation control (roadmap P2.14 S4) calls this on a cadence and refreshes
the console, so an operator watches a synthetic nation's activity stream in and
the map light up. Each call streams ONE bounded batch of NOTIONAL verification
events (and optionally a revocation) through the SAME `polaris_sim` path the
benchmark uses, which writes through the real INSERT / `uc8_revoke_token`
procedures — so the events are counted by the Atlas exactly like real ones, a
zero-knowledge row carries no location (C6), and nothing is written behind the
procedures' backs.

| field | type | notes |
|---|---|---|
| `count` | int | events this batch; clamped to `1..200` |
| `lifecycle` | `'1'` | if set, also revoke one token via `uc8_revoke_token` |
| `csrf_token` | string | required |

Returns `{streamed, revocations, total_events, by_disclosure}`. `409` with a
`hint` if there is no substrate yet (run `python3 -m polaris_sim build` first).
Three gates keep it out of production: `SIM_MODE` is force-off under
`POLARIS_ENV=production`, the route `404`s when `SIM_MODE` is off, and
`polaris_sim.assert_expendable()` refuses production on the writer itself. Sim
events, like all events, are append-only (C1): there is no delete, so this runs
against an expendable database.

---

## Token export

### `GET /api/tokens/<id>/export`

**Login required; audit-logged.** Downloads everything the operator may
already see on the token-detail page as one JSON file: the token, its
holder, its lifecycle events, its verification events and its signature
rows. It is an export of an existing view, not new access: the duress
hash is reduced to a boolean, signature and key bytes are dropped, and the
events carry no coordinate, which no page shows. ZERO_KNOWLEDGE
verifications carry no `token_id`, so a token's export never contains one.

---

## Token verification

### `GET /api/tokens/<id>/verify`

**Login required; replica-routed.** Cryptographically verifies each of the token's
signatures in force *at use* (during a migration's grace, the superseded one too)
and reports whether it is authentic and whether the
token is currently usable. This is the throughput-oriented verification path: it
checks **single-witness** (liboqs alone), because issuance already established
two-witness validity and refused to persist a signature both implementations did
not accept (see
[verification-scaling.md](../design/verification-scaling.md)). A tampered or
forged signature still fails here; only the redundant second implementation is
dropped at use. Single-witness runs ~10x the two-witness rate (~7,800/s vs
~740/s per core), and because verification needs only the public key it fans out
cleanly across workers and HA replicas.

Returns JSON:

| field | type | notes |
|---|---|---|
| `token_id` | int | echoes the path |
| `signature_valid` | bool | authenticity: every signature in force verifies. Immutable material, replica-safe, and safe for a relying party to cache |
| `signature_cacheable` | bool | always `true` — the authenticity verdict may be cached; the authorization verdict below may NOT |
| `issuer_authorized_at_signing` | bool \| null | Was the signing key authorized for this authority **at the instant it signed**? Read from the append-only `AuthorityKeyEvent` register against that signature's own `signed_at`, never earlier than the `ISSUED` row in `TokenLifecycleEvent` (where there is none, as after retention purges it or for a credential a recovery issued, the credential's first signature, written in the transaction that made it), so a migration's signature is dated by the migration. Survives an ordinary key rotation. `null` when it cannot be established: no key history, or no real signing key. With several signatures in force, each entry in `signatures` carries its own, and this is the weakest of them: `false` if any is, `null` if any is unknown |
| `issuer_key_current` | bool \| null | Is that key still **active** for the authority today (not retired, not compromised)? A rotation makes this `false`, which is a fact about the key and not a verdict on the credential. `null` when undecidable. Per signature in `signatures`, and the weakest of them here |
| `status` | string | the token's current lifecycle status, read from the PRIMARY |
| `status_source` | string | always `primary` — the authorization verdict is made on fresh state, never a stale replica |
| `currently_authoritative` | bool | the "usable right now" authorization verdict: `status` is `ACTIVE` **and** `expiration_date` has not passed, read fresh from the primary. Until 2026-09-17 this was `status` alone, and a credential a decade past its stated end answered `true` |
| `expired` | bool \| null | the credential's own `expiration_date` has passed. `null` when the token does not exist. A NULL expiry never expires |
| `as_of` | string | ISO-8601 timestamp (primary clock) at which the authorization state was read |
| `max_staleness_seconds` | int | the freshness bound the authorization verdict guarantees: `0` = primary-backed, no replica lag |
| `usable` | bool | back-compat convenience: `signature_valid` AND `currently_authoritative` |
| `witnesses` | string | always `single` for this endpoint |
| `signatures` | array | per-signature `{algorithm, valid, real_signature}` |

`404` if the token does not exist or has no active signature. The strict
two-witness check remains on the `/tokens/<id>` display page, which verifies one
signature per view.

---

### `GET /api/tokens/<id>/authenticity-pack`

**Login required; replica-routed.** Exports the token's active signature as a
self-contained **authenticity pack**: the material a relying party needs to
verify the ML-DSA-65 signature OFFLINE, with no Polaris server, no database and
no Polaris code, using only a standard ML-DSA-65 library and
[`scripts/polaris-verify.py`](../../scripts/polaris-verify.py). It is the
deliberate opposite of `/export`, which strips the signature and key bytes: this
route is a verifiable credential, that route is an operator's view-of-record.

The pack carries exactly the immutable authenticity material and nothing about
authorization — whether the token is usable *right now* is the freshness-critical
question `/verify` answers online. A `null` `public_key_hex` means the token
carries the deterministic dev/CI placeholder (a SHA3 binding, not a signature),
and the pack says so rather than let it be mistaken for genuine.

Returns JSON:

| field | type | notes |
|---|---|---|
| `format` | string | `polaris-authenticity-pack/1` |
| `token_id` | int | echoes the path |
| `token_value` | string | the signed message |
| `algorithm` | string | `ML-DSA-65`, or the placeholder label when unsigned |
| `signature_hex` | string | the ML-DSA-65 signature (hex) |
| `public_key_hex` | string \| null | the issuer public key the signature verifies against; `null` for a placeholder |
| `real_signature` | bool | `false` for the dev/CI placeholder |
| `issuer` | string | the issuing agency name |
| `issued_at` / `signed_at` | string | ISO-8601 timestamps |
| `digest_construction` | string | `SHA3-256(token_value.encode("utf-8"))` — how to reconstruct the signed message with any FIPS-204 verifier |
| `verify_with` | string | the exact command to check the pack offline |

`404` if the token does not exist or has no active signature. Verify a pack with
`python3 scripts/polaris-verify.py --issuer-anchor trusted-keys.json --pack pack.json`; the published test vectors
under [`vectors/`](../../vectors/) are re-verified under the app's real witnesses
(liboqs + cryptography/OpenSSL) on every CI run.

---

## Relying-party API (v1)

The stable, versioned surface a third-party organization (a bank, a border
kiosk, an online service) calls to confirm a credential a holder presented to it
is authentic and currently authoritative. It is the online counterpart to the
holder wallet and the detached verifier, and the online status source for
[`scripts/polaris-relying-party.py`](../../scripts/polaris-relying-party.py).

It is **API-access authentication only**. A relying party authenticates *as
itself* with an OAuth2 client-credential; the identity system never becomes a
login product, and no endpoint here returns a person's attributes. The verdict
is authenticity plus authorization, never identity. Register a relying party with
`polaris rp-register "<org name>"`, which prints a `client_id` and a
`client_secret` once (only the scrypt hash is stored).

Two of these routes ask for an operator's login: `POST /api/v1/sign/<agency_id>` and
`POST /api/v1/exchange-receipt/<agency_id>`. On every other one an operator's session cookie that comes with
the request is not read, renewed or cleared, and the answer is the one given without it.

### `POST /api/v1/oauth/token`

OAuth2 client-credentials grant ([RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749#section-4.4)).
Present `client_id` and `client_secret` by HTTP Basic (preferred) or form body,
with `grant_type=client_credentials`. Returns a short-lived, signed, verify-scoped
bearer token:

```json
{ "access_token": "…", "token_type": "Bearer", "expires_in": 300, "scope": "verify" }
```

`400 unsupported_grant_type` for any other grant; `401 invalid_client` on an
unknown `client_id`, a wrong secret, or a disabled relying party (verified in
constant time, so the endpoint is not a client-id oracle). The token is stateless
and signed with a salt distinct from the operator session cookie; it grants
verification and nothing else (an operator surface presented this bearer denies
it — it establishes no session).

### `POST /api/v1/verify`

**Bearer required (verify scope).** The relying party submits the credential the
holder presented to it — the `token_value` and the issued `signature_hex` from the
authenticity pack — and receives the verdict. Never any personal data.

```json
{ "token_value": "…", "signature_hex": "…" }
```

| field | type | notes |
|---|---|---|
| `api_version` | string | `v1` |
| `authentic` | bool | the presented signature is a genuine issued signature over `SHA3-256(token_value)` still in force: during a migration window, either the old or the new one |
| `issuer_authorized_at_signing` | bool \| null | the key that made the presented signature was authorized for this authority when it signed (a migration's signature is dated by the migration); survives rotation; `null` when undecidable |
| `issuer_key_current` | bool \| null | the key is still active for that authority today; `false` after a rotation, which says nothing about the credential; `null` when undecidable |
| `currently_authoritative` | bool | the token is `ACTIVE` **and** not past its `expiration_date`, read fresh from the primary. The same predicate the operator endpoint uses, so the two cannot disagree |
| `status` | string \| null | the lifecycle status; `null` when not verifiable |
| `as_of` | string \| null | ISO-8601 primary-clock time of the authorization read |
| `usable` | bool | `authentic` AND `currently_authoritative` |
| `decision` | string | `accept` or `reject` |
| `reason` | string \| null | why, on a reject |

**No enumeration, no existence oracle.** The caller must present a genuine
issued signature: a not-found `token_value` or a signature that matches none of the
credential's signatures in force returns the same uniform `{ "authentic": false, "decision": "reject",
"reason": "not a verifiable presentation" }`, so a relying party cannot walk token
ids or values to survey the population. `signature_hex` is hex digits and nothing else, as
the published verifiers read it: the genuine signature with whitespace in it gets the same
reject. `token_id` (a sequential serial) is never accepted here for exactly that reason.
Per-relying-party rate limited; no who-verified-whom record is kept (such a log would be a
surveillance store).

**The pack as it was received is a valid body.** This route and the seven others that take
`token_value` and `signature_hex` as possession (`/holder-key`, `/holder-binding`,
`/verifiable-credential`, `/mdoc`, `/status-assertion`, `/sign/<agency_id>/holder`,
`/auth/authorize`) read the `format` a body states: another major of
`polaris-authenticity-pack` answers `400 unsupported_format_version` with the versions
`supported`, and any other value answers `400 invalid_request`. A body that states none is read
as version 1 (WIRE-SPEC 3.7 and 6). The answer is the same for a credential that does not exist.

### `GET /api/v1/epoch/<epoch_id>/leaves`

P9.2. Publish an epoch's leaf set, signed, as `polaris-epoch-leaves/1`. This is what lets a
holder prove membership on their OWN device: the set is the anonymity set, and a set only the
issuer holds is not one.

Public and unauthenticated by design. A set a holder had to authenticate to fetch would tell
the issuer who was about to prove; every requester receives identical bytes, and each entry is an
opaque SHA3-256 that only the holder of the matching credential can recognize. The database keeps
no record of who asked.

`all_leaves_hex` rides outside the signed statement, committed to by `leaves_root_hex`
(SHA3-256 over the sorted set), so any verifier checks the set without the proving library.
Bounded at ten thousand members (C8); `413` above that, `404` for an unknown epoch.

### `POST /api/v1/holder-key`

P9.1. Bind, rotate or revoke the HOLDER's own key for a credential. Every call presents the
genuine credential (`token_value` + `signature_hex`), exactly as the status assertion does. No
session, no bearer, no operator, and the holder's PRIVATE key is never sent or asked for.

Possession changes nothing by itself: it is what every relying party that took a full
presentation has seen. A binding also carries `registration`, made on the device with the
one-time code its holder was handed in person: the exact text of a
`polaris-holder-registration/1` statement (WIRE-SPEC 3.21), which names the key, and its
HMAC-SHA256. The code itself is never sent. Once a key is bound, `rotated` and `revoked` carry
`change_proof`, the live key's signature over `polaris-holder-key-change/1` (WIRE-SPEC 3.15),
made within 300 seconds.

Request: `{ token_value, signature_hex, event?, registration? { statement, mac_hex },
holder_public_key_hex?, holder_algorithm?, change_proof? { issued_at, signature_hex } }` where
`event` is `bound` (default), `rotated` or `revoked`. `holder_public_key_hex` and
`holder_algorithm` name the new key of a rotation; a binding's key is named in its statement and
nowhere else.
Response: the issuer-signed `polaris-holder-binding/1` now in force.

Refusals: `400 not_verifiable` when the presented credential is not genuine, `409 not_active`
when the credential is not ACTIVE, `401 registration_code_required` when a binding carries no
registration, `400 invalid_request` when the registration is not of the format (its `leaves` must
be empty), `403 registration_refused` when its code does not count: wrong, used, replaced, expired
or for another credential, one answer for all; `409 no_holder_key` when rotating or revoking with
nothing bound, `401 change_proof_required`, `401 stale` and `401 invalid_change_proof` for a
missing, old or unverifiable change proof, `429 rate_limited`. A key registered with a code is not
replaced by another code; a key bound without one is. The register behind it is
append-only, so a binding is never rewritten; a rotation is a new event and the previous key stops
being current.

### `POST /api/v1/holder-binding`

P9.1. Fetch the current issuer-signed `polaris-holder-binding/1` for a credential, proved by
possession. A holder staples it to a presentation so a relying party can decide the holder
proof offline without contacting the issuer. Its `status` is `active` while the key is live and
the credential is ACTIVE and not past its expiry date, and `revoked` otherwise. The answer is
`no-store`. `404 no_holder_key` when nothing is bound.

### `POST /api/v1/verifiable-credential`

Returns this credential's verification RESULT as a W3C Verifiable Credential (P3.8). A format,
not a trust model.

**What it attests:** not "this person is X" but "at this instant, presented against this
credential, the issuing authority's answer was this". The subject vocabulary is closed
(`verificationResult`, `credentialStatus`, `context`, `assuranceLevel`, `verifiedAt`) and
refuses identity fields and `token_value` by name.

**What a general VC verifier can do:** parse the document, read `validFrom`/`validUntil`, read
the subject, find the `DataIntegrityProof`. **What it cannot do:** verify the proof. The
cryptosuite is `polaris-mldsa-jcs-2026`, because every registered Data Integrity suite is
classical. A document naming a registered suite while carrying an ML-DSA signature would assert
something false about how its proof was made, so that is not done and such a document is
refused by the verifier rather than accepted.

Canonicalisation is JCS (RFC 8785) over the document minus its proof, not RDF Dataset
Canonicalization, because `-rdfc-` needs a JSON-LD processor and the detached verifier stays
import-standalone.

Request body: `token_value`, `signature_hex`, and an optional `verifier_scope`. With a scope
the subject `id` is the P9.4 pairwise handle; without one there is no `id`, which VC 2.0 permits
and which is more honest than minting a stable identifier. Possession-authenticated, rate
limited, `no-store`. See [../design/vc-format.md](../design/vc-format.md).

### `POST /api/v1/mdoc`

Renders this credential in the ISO/IEC 18013-5 mdoc structure (P3.7). Read-only and derived:
no new trust semantics and no new mutation path. A served request leaves no row in the database.
Possession-authenticated exactly like the status assertion, so a holder renders their own
credential without being a registered relying party.

**A format bridge, not a trust bridge.** A reader that speaks 18013-5 parses the document and
verifies every disclosed element's digest against the signed Mobile Security Object, which is
the standard's whole selective-disclosure mechanism. It **cannot** verify the issuer signature:
that is ML-DSA (COSE -49), and the standard mandates ES256, ES384, ES512 or EdDSA. The response
says so in `reader_interop`. Signing with an algorithm a conforming reader knows would trade
the post-quantum property for the appearance of interoperability, so it is not done. The
signature is what RFC 9964 defines -49 as, pure ML-DSA-65 over the COSE `Sig_structure` itself
(-50 for an ML-DSA-87 key), so a verifier that implements RFC 9964 can check it with the
issuer's key.

**This is not an mDL.** The `docType` is `id.polaris.credential.1` and the namespace is
`id.polaris.1`, never `org.iso.18013.5.1`: a Polaris credential holds no name, date of birth,
portrait or driving privileges, and claiming that docType would be a false statement in a
machine-readable format.

Request body: `token_value`, `signature_hex`, and an optional `elements` list for selective
disclosure. The element vocabulary is closed (`issuing_authority`, `context`,
`assurance_level`, `enrollment_status`, `credential_status`); an unknown element is refused.
`token_value` is never emitted as an element, because it is the correlation handle the
presentation layer bounds and an mdoc is not a way around it.

Returns `document_hex` (the CBOR document), the element list, and `reader_interop`. Rate
limited per credential. `no-store`, because the document names one credential's facts. An
authority whose signing key is of a parameter set with no COSE algorithm (an experimental
signer, outside production) answers `503 unavailable`, since that is a fact about the
authority's key and not the request: RFC 9964 registers -49 for ML-DSA-65 and -50 for
ML-DSA-87, and nothing else is labelled as them. See
[../design/mdoc-bridge.md](../design/mdoc-bridge.md).

### `POST /api/v1/status-assertion`

**Possession-authenticated (no bearer).** Mints a short-lived, issuer-signed
**status assertion** so authorization can be checked with **no connectivity**
(roadmap P3.6). A holder fetches it when connected — presenting the genuine
credential (`token_value` + `signature_hex`, the same possession proof as
`/verify`, and the same uniform `not_verifiable` on a bad/unknown one) — staples it
to a presentation, and a relying party verifies it fully offline. No bearer is
required, so a holder refreshes its own status without being a registered relying
party. The assertion carries no personal data, and a served request leaves no row in the
database.

```json
{ "token_value": "…", "signature_hex": "…" }
```

Returns the signed assertion — the issuer's ML-DSA-65 signature over
`SHA3-256(canonical statement)`, where the canonical statement is the sorted-keys
compact JSON of `{format, token_value, status, issued_at, expires_at}`:

| field | notes |
|---|---|
| `format` | `polaris-status-assertion/1` |
| `token_value` | binds the assertion to the credential |
| `status` | the token's **current** lifecycle status (a revoked token gets a `REVOKED` assertion). A credential past its `expiration_date` is asserted `EXPIRED` even while its stored status is still `ACTIVE`, the same rule `/verify` applies to `currently_authoritative`, because nothing moves a credential to `EXPIRED` when the date passes |
| `issued_at` / `expires_at` | the validity window; short-lived (`POLARIS_STATUS_ASSERTION_TTL`, default 3600s), and for an `ACTIVE` assertion never later than the end of the credential's expiration date (00:00Z the day after it) |
| `algorithm` / `signature_hex` / `public_key_hex` | the issuer's ML-DSA-65 signature and key (`public_key_hex` is null for the dev placeholder) |
| `max_window_seconds` | the issuer's declared window |
| `digest_construction` | how to reconstruct the signed bytes |

**Offline verification** (the reference verifier, no server): a relying party
accepts iff the credential is authentic **and** the assertion is authentic, bound to
that credential, `ACTIVE`, and fresh — `now` within `[issued_at, expires_at)` and the
window no longer than a ceiling it accepts. A revoked token's stale `ACTIVE`
assertion is usable only until it expires, so the freshness window bounds staleness;
an expired assertion, an over-long window, a wrong binding, or a non-`ACTIVE` status
is rejected.

```bash
python3 scripts/polaris-verify.py --pqc-provider auto --issuer-anchor trusted-keys.json --pack pack.json --status-assertion assertion.json --max-window 86400
```

Because verification touches no issuer, the issuer never learns that a verification
happened — offline verification is *more* private than the online `/verify`.

### `GET /api/v1/federation-manifest/<agency_id>`

**Public; no auth.** An authority's signed **federation manifest** (roadmap P3.2): its
own anchors (trust roots) and the attestations it has made (who it accepts, per
context), so another authority or a relying party can decide cross-authority trust
offline. Signed with the agency's own key over `SHA3-256(canonical)`, short-lived
(`POLARIS_FEDERATION_MANIFEST_TTL`, default one day). Carries no personal data. `404`
if the agency does not exist or is not federated (no registered signing key).

```jsonc
{ "format": "polaris-federation-manifest/1",
  "authority": { "agency_id": 1, "name": "..." },
  "anchors": [ { "public_key_hex": "...", "algorithm": "ML-DSA-65", "status": "active" } ],
  "attestations": [ { "attesting_agency_id": 1, "attested_agency_id": 2, "attested_public_key_hex": "...",
                      "context_id": 3, "attested_date": "...", "valid_until": "...",
                      "format": "polaris-trust-attestation/1", "algorithm": "ML-DSA-65",
                      "signature_hex": "...", "public_key_hex": "..." } ],
  "epoch": { "number": 12, "root_hex": "..." }, "revocation": { "as_of": "..." },
  "issued_at": "...", "expires_at": "...", "algorithm": "ML-DSA-65", "signature_hex": "...", "public_key_hex": "..." }
```

A relying party verifies it offline with `scripts/polaris-verify.py`
(`verify_manifest`, `verify_cross_authority`) and accepts a foreign credential iff a
trusted authority attests to its key in the presented context. Each attestation is signed
by the agency that made it (`polaris-trust-attestation/1`, WIRE-SPEC 3.14). The protocol is
specified in [inter-authority-protocol.md](../design/inter-authority-protocol.md).

### `GET /api/v1/epoch-checkpoint/<agency_id>`

**Public; no auth.** An authority's signed **epoch checkpoint** (roadmap P3.2b): its
commitment to the latest point on its append-only `TokenStateEpoch` chain, the epoch
number and Merkle root, and the prior epoch it extends. Signed with the agency's own
key over `SHA3-256(canonical)`, short-lived (`POLARIS_EPOCH_CHECKPOINT_TTL`, default one
day). Carries no personal data. `404` if the agency does not exist, is not federated, or
has no closed epoch.

```jsonc
{ "format": "polaris-epoch-checkpoint/1",
  "authority": { "agency_id": 1, "name": "..." },
  "epoch": { "number": 12, "root_hex": "...", "committed_count": 3, "valid_until": "..." },
  "prev": { "number": 11, "root_hex": "..." },
  "as_of": "...", "issued_at": "...", "expires_at": "...",
  "algorithm": "ML-DSA-65", "signature_hex": "...", "public_key_hex": "..." }
```

Two checkpoints let a consumer prove **monotonicity** and catch a **fork**: two
different roots signed at one epoch number is cryptographic proof the authority
equivocated. Verified offline with `scripts/polaris-verify.py`
(`verify_epoch_checkpoint`, `check_epoch_chain`, `epoch_aligned`).

### `GET /api/v1/revocation-feed/<agency_id>`

**Public; no auth.** An authority's signed **revocation feed** (roadmap P3.2b): the
sorted set of revoked-credential leaves (`SHA3-256(token_value)`) for the credentials it
issued that are now revoked, plus a commitment over them. Signed with the agency's own
key over `SHA3-256(canonical)`, short-lived (`POLARIS_REVOCATION_FEED_TTL`, default one
day). It is a CRL of revoked leaves, **not the active population**: a leaf is computed
from the credential's `token_value`, which the feed does not carry. `404` if the agency
does not exist or is not federated; `503`, `no-store` and with nothing signed, if the
authority's whole list was not read.

```jsonc
{ "format": "polaris-revocation-feed/1",
  "authority": { "agency_id": 1, "name": "..." },
  "epoch_number": 12, "as_of": "...",
  "revoked_root_hex": "...", "revoked_count": 2, "revoked_leaves": [ "<sha3-256 hex>", "..." ],
  "issued_at": "...", "expires_at": "...", "algorithm": "ML-DSA-65", "signature_hex": "...", "public_key_hex": "..." }
```

A relying party checks a foreign credential's non-revocation against it offline with
`scripts/polaris-verify.py` (`verify_revocation_feed`, `is_revoked`), with no issuer
contact. Because `RevocationList` is append-only the feed is monotone: a newer feed that drops a
published revocation is a **rollback**, and `check_revocation_progression` does not accept it as the
continuation of the older one. The protocol is specified in
[inter-authority-protocol.md](../design/inter-authority-protocol.md).

### `GET /api/v1/federation-status-bundle/<agency_id>`

**Public; no auth.** An authority's **status bundle** (roadmap P3.2c): one signed artifact whose one
member is the publisher itself, with its revocation feed and epoch checkpoint, so a relying party
fetches both at once and checks the authority's credentials offline. The format holds any number of
members, each under its own authority's signature. Signed with the publisher's own key over
`SHA3-256(canonical)`, short-lived
(`POLARIS_STATUS_BUNDLE_TTL`, default one hour). `404` if the agency does not exist or is
not federated; `503` as for the feed.

```jsonc
{ "format": "polaris-federation-status-bundle/1",
  "publisher": { "agency_id": 1, "name": "..." },
  "members": [ { "authority_id": 1,
                 "revocation_feed": { "format": "polaris-revocation-feed/1", "...": "..." },
                 "epoch_checkpoint": { "format": "polaris-epoch-checkpoint/1", "...": "..." } } ],
  "members_root_hex": "<commitment over the member set>", "member_count": 1,
  "issued_at": "...", "expires_at": "...", "algorithm": "ML-DSA-65",
  "signature_hex": "...", "public_key_hex": "..." }
```

The publisher is **untrusted for correctness**: each member feed is embedded verbatim under
that member's own signature, so the bundle cannot forge a status; its own signature is only
a freshness and set-integrity envelope, and the member set is committed by
`members_root_hex`. A relying party decides a foreign credential against it offline with
`scripts/polaris-verify.py` (`verify_status_bundle`, `verify_cross_authority_via_bundle`):
an omitted authority is **fail-closed** (not verifiable), a stale bundle proves nothing, and
the decision equals what the issuer's own feed would give. Specified in
[federation-status-bundle.md](../design/federation-status-bundle.md).

### `POST /api/v1/exchange-receipt/<agency_id>`

**Operator auth (login + CSRF); the service-to-service variant is `/signed`, below (P8.2b).** Mint an **exchange
receipt** (roadmap P8.2): signed evidence that this authority (the responder) served an
authenticated, authorized request from another party, WITHOUT retaining the payload. The
caller submits only the SHA3-256 of the request and of the response, the requester's public
key, and the context; the body itself is never sent.

```jsonc
// request
{ "requester_public_key_hex": "<hex>", "context_id": 1,
  "request_hash": "<sha3-256 hex>", "response_hash": "<sha3-256 hex>" }
// response: a polaris-exchange-receipt/1 signed by the responder
{ "format": "polaris-exchange-receipt/1", "requester": {...}, "responder": {...},
  "context_id": 1, "request_hash": "...", "response_hash": "...",
  "authorized_via": {...}, "occurred_at": "...", "algorithm": "ML-DSA-65",
  "signature_hex": "...", "public_key_hex": "..." }
```

The responder mints a receipt only if it has itself attested the requester's key in the
context (its own valid `AgencyTrustAttestation`; an attestation by another agency on the same
instance authorizes nothing here, trust being explicit, directional and non-transitive); `403`
otherwise. A third party later proves, from the receipt alone, the responder's signed attestation
that an authorized exchange occurred, and with the requester-signed envelope beside it proves
both sides, with no personal data, verifying offline with `scripts/polaris-verify.py`
(`verify_exchange_receipt`, `exchange_evidence`).
Specified in [exchange-receipt.md](../design/exchange-receipt.md).

### `POST /api/v1/exchange-receipt/<agency_id>/signed`

**Service-to-service; no session (P8.2b).** The same receipt, minted by the responder's OWN
service: the caller authenticates by SIGNING a `polaris-exchange-mint/1` statement under the
responder agency's registered ML-DSA-65 key. No operator session, no shared secret, no
server-side nonce store. Requires real ML-DSA-65 on the instance (`503` otherwise: a
placeholder signature is not authentication).

```jsonc
// request
{ "mint": { "format": "polaris-exchange-mint/1", "requester_public_key_hex": "<hex>",
            "context_id": 1, "request_hash": "<sha3-256 hex>", "response_hash": "<sha3-256 hex>",
            "responder_agency_id": <agency_id>, "occurred_at": "2026-09-09T12:00:00Z" },
  "signature_hex": "<ML-DSA-65 over SHA3-256(canonical(mint))>" }
// response: the polaris-exchange-receipt/1, whose occurred_at is the SIGNED time
```

`mint.responder_agency_id` must equal the URL agency (`400`); `mint.occurred_at` must lie within
a 300-second freshness window (`401 stale`), so a captured request can only re-mint an identical
receipt, never re-time the exchange; the signature must verify two-witness under the registered
key (`401 invalid_signature`); the requester must be attested in the context (`403`); a
per-responder rate bound applies (`429`). The statement bytes are the sorted-keys compact JSON
of the seven `mint` fields (wire spec section 3.8.1); `scripts/polaris-verify.py`
`_exchange_mint_canonical` builds them for a client. Proven over HTTP, with no session, by the
two-instance federation drill.

### `POST /api/v1/auth/authorize`

**Possession-authenticated; no session (P8.4, the holder side).** Body `{client_id, nonce,
code_challenge, code_challenge_method: "S256", context_id, disclosure_level, token_value,
signature_hex, presented_code?, require_holder_key?, login_proof?: {issued_at, signature_hex},
required_enrollment?}`. The relying party must hold the `authenticate` scope (uniform `401
invalid_client` otherwise); a `context_id` that does not exist is `400 invalid_request`, one answer
whatever credential, proof or code is beside it, none of which is read; the credential must be
ACTIVE and permitted in that context, the one the ID token names (`403 forbidden`); a wrong or unknown
credential is the uniform `400 not_verifiable`; an unmet step-up is `403
insufficient_assurance`, answered before the credential's state, its contexts and the enrollment
are judged; a duress code beside a proved login (the genuine credential, and `login_proof` where
one is asked for or sent), the credential ACTIVE or not, is served identically and recorded
silently. The relying
party's REGISTERED policy binds: its `require_holder_key`, `required_enrollment` and
`required_context_id` apply whatever the request says, a request may only add a requirement,
and a context other than the registered one is `403 policy_violation`. What a request adds is
a boolean `require_holder_key` and a `required_enrollment` of `PENDING_ENROLLMENT`, `ENROLLED` or
`EXEMPT` (`400 invalid_request` otherwise). Enrollment statuses are exclusive, so a registered
status and a different requested one both apply and cannot both be met (`403
insufficient_enrollment`). Returns
`{code, expires_in, acr}`, where `acr` is `polaris:possession`, or `polaris:possession+key` for a
stepped-up login. The step-up is `login_proof`: the signature of the holder's registered key over
the `polaris-login-proof/1` statement of this request (WIRE-SPEC 3.21), made within 300 seconds;
one that is sent is checked whether or not it was asked for. It is accepted from a key registered
with a one-time code, or rotated from one. `zk` and `require_zk` in a
request are `400 invalid_request` naming these fields. The code is an encrypted, opaque, stateless, 60-second authorization code bound to
the PKCE challenge. The rate limiter's counters, keyed by the credential-hash prefix and the client IP, live in Redis memory until 61 seconds after the last request each counts ([auth-broker.md](../design/auth-broker.md)). The wallet's `login` command drives this route.

### `POST /api/v1/auth/token`

**Client credentials (HTTP Basic or form) (P8.4, the relying-party side).** Form
`grant_type=authorization_code`, `code`, `code_verifier`. The code must be this instance's,
unexpired, issued to this client, bound to the verifier (S256), and unused -- its hash is
consumed in the append-only `AuthCodeConsumed` register, so a replay is `400 invalid_grant`.
Returns `{id_token, token_type: "polaris-id-token", expires_in, previous_id_token?}`: a
`polaris-id-token/1` signed by the holder's issuing agency (`iss, sub, aud, nonce, context_id,
disclosure_level, acr, enrollment, auth_time, iat, exp`). `sub` is what this relying party knows the
credential by: stable for one credential at one relying party, and a different value at another. It is
not a person identifier, and a relying party compares it and does not compute it. `previous_id_token`
is there only during the overlap of a renewed subject: a second `polaris-id-token/1`, alike but for
`sub`, which is the subject being replaced. Verify both; look up the new `sub`, and if no account has
it, look up the old one and write the new one into that account.
Verified offline with `verify_id_token` (audience, nonce, freshness, issuer trust). Specified in
[auth-broker.md](../design/auth-broker.md); wire spec section 3.13.

### `POST /api/v1/sign/<agency_id>`

**Operator auth (login + CSRF) (P8.5).** The institution signs a document under its registered
key. Body `{digest_hex, digest_algorithm?, media_type?, name?, purpose?, timestamp_agency_id?, anchor_timestamp?}` --
the SHA3-256 of the document, never the document. Returns a `polaris-signed-document/1` with
long-term-validation evidence attached (`ltv`: a timestamp over the statement and signature by
this signer, or by the other federated agency `timestamp_agency_id` names (v9.334: a signer's
own timestamp is convenience evidence; long-term validity needs a trusted authority distinct
from the signer), the signer's manifest, epoch checkpoint and revocation feed at the instant). `503` as for the
feed: without it no document is signed. Verified offline with
`verify_signed_document`. Specified in [document-signing.md](../design/document-signing.md);
wire spec section 3.12.

### `POST /api/v1/sign/<agency_id>/holder`

**Possession-authenticated; no session (P8.5c).** The issuing authority signs a document on
behalf of a holder: body `{token_value, signature_hex}` (the presented credential, as for a
status assertion) plus the digest fields above. The credential must have been issued by this
authority and be ACTIVE (`403` otherwise); a wrong or unknown credential gets the uniform
`400 not_verifiable`. `503` as for the feed. The container records the holder as `on_behalf_of.credential_hash`
(SHA3-256 of the token value) and never the token. The wallet's `sign` command drives this
route with the document hashed locally.

### `POST /api/v1/exchange/<target_agency_id>`

**Service-to-service; no session (P8.2d).** The **exchange gateway**: a requesting institution
posts `{envelope, body}` -- a `polaris-exchange-request/1` signed under its registered
ML-DSA-65 key (binding the SHA3-256 of the body's canonical JSON, the target agency and
service kind, the context, a never-reused nonce, and the time) plus the JSON body -- and
receives `{receipt, response_body}`. In order: real ML-DSA required (`503`); target
federated (`404`); envelope well-formed and bound to this target (`400`); the kind is one this
instance forwards to (`404`); fresh within 300 s (`401 stale`); `request_hash` binds the body
(`400`); format at a major this instance speaks (`400 unsupported_format_version`, listing `supported`
and where versions are advertised); requester key known here (`401 unknown_requester`); signature two-witness (`401
invalid_signature`); rate bound (`429`); requester authorized in the context by the trust graph
(`403`) **before** forwarding; nonce consumed (`409 replay`); forwarded to the operator-configured
upstream (`502` if it does not answer, or answers JSON it cannot parse; an upstream redirect
is not followed, an answer over the request size limit is refused without being read to its end,
and an answer shorter than its declared length is not used: each is the same `502`; the nonce
stays consumed); receipt minted with the
envelope's signed time and logged. No body is ever persisted. Verified offline with
`verify_exchange_request` + `verify_exchange_receipt` + `exchange_evidence`. Specified in
[exchange-gateway.md](../design/exchange-gateway.md); wire spec section 3.11.

### `GET /api/v1/trust-list/<agency_id>`

**Public; no auth (P8.7b).** The **signed trust list**: every authority key this instance knows
-- its own and its federated peers' -- with `status` (`active` / `retired` / `compromised`) and
the instants each took effect, from the append-only key register; signed by the publishing
authority, which must list itself active. A verifier decides a key's status at an instant with
`key_status_at`; given a trust list, every form of the foreign-credential decision
(`verify_cross_authority`, `verify_cross_authority_via_bundle`, `verify_cross_authority_zk`, and
the same decision in both SDKs) refuses a credential whose issuer key is compromised, or that is
vouched for only with a compromised key, and reports what the list knew of both keys
(`key_status`, `voucher_key_status`); `verify_signed_document` requires the signer key active at the
evidence's instant per the list, as the agency with the signer's name uses it. A key several agencies
sign with is carried once for each.
Recorded with the CLI's `key-register`, `key-retire`, `key-compromise`. Specified in [trust-lifecycle.md](../design/trust-lifecycle.md); wire spec
sections 3.12, 3.19 and 4.

### `GET /api/v1/registry/<agency_id>`

**Public; no auth (P8.3).** The **signed registry**: what this instance offers and trusts, as one
machine-readable `polaris-registry/1` signed by the publishing authority -- protocol formats,
the accepted algorithms and the publisher's own signing algorithm, services (kind, path template, method, auth), transparency logs, the
federated authorities it knows with their keys, the verification contexts and the proof each
requires, the in-context trust graph, and the relying parties it serves (organization and
scope only). Derived from Athena's views; institutional data only. Short-lived.

```jsonc
{ "format": "polaris-registry/1", "publisher": {...},
  "instance": { "protocol": { "formats": { "polaris-timestamp": 1, ... }, "versions": { "polaris-timestamp": "1.0", "polaris-registry": "1.3", ... }, "algorithms": ["ML-DSA-65", "ML-DSA-87"], "signing_algorithm": "ML-DSA-65", ... },
                "services": [ { "kind": "timestamp", "path": "/api/v1/timestamp/{agency_id}", "auth": "none", "method": "POST" }, ... ],
                "transparency_logs": [...], "disclosure_levels": [...] },
  "authorities": [ { "agency_id": 1, "name": "...", "public_key_hex": "...", "status": "active", ... } ],
  "contexts": [ { "context_id": 1, "context_type": "BANKING", "requires_biometric": false, "min_security_level": 128 } ],
  "trust": [ { "attesting_agency_id": 1, "attested_agency_id": 2, "attested_public_key_hex": "...", "context_id": 1, "valid_until": "..." } ],
  "relying_parties": [ { "org_name": "...", "scope": "verify" } ],
  "issued_at": "...", "expires_at": "...", "algorithm": "ML-DSA-65", "signature_hex": "...", "public_key_hex": "..." }
```

Verified offline with `scripts/polaris-verify.py` (`verify_registry`: signature, self-consistency --
signed by the key it lists for its own publisher -- freshness, anchor trust), then read for
discovery (`registry_service`, `registry_authority`, `registry_trusts`). Specified in
[registry.md](../design/registry.md); wire spec section 3.10.

### `POST /api/v1/timestamp/<agency_id>`

**Public; no session (P8.7a).** A **timestamp authority**: bind an arbitrary SHA3-256 digest to
an instant under this agency's registered key. The caller sends only the digest (the content
itself is never sent) and an optional nonce of its own; the authority keeps no per-request
record unless the caller asks for an anchor. With `"anchor": true` (P8.5b, v9.341) the
timestamp's SHA3-256 joins the append-only **timestamp transparency log** and the answer
carries an unsigned `anchor` (`log_id`, `timestamp_hash`, the RFC-6962 inclusion `proof`, the
signed head `sth`), which the detached verifier checks offline
(`verify_timestamp_anchor(timestamp, log_key)`, with `log_key` the instance's own key that signs
the log's heads, read where its [key ceremony](../operator/KEY-CEREMONY.md#the-ceremony)
published it and never from the head) and which is what survives this authority's key being
stolen later; that is the one record the authority then keeps, one digest and one instant, by
the caller's choice. Rate-bounded per authority.

```jsonc
// request
{ "digest_hex": "<sha3-256 hex of the data>", "nonce": "req-7f3a" }
// response: a polaris-timestamp/1 signed by the authority
{ "format": "polaris-timestamp/1", "authority": {...}, "digest_hex": "...",
  "digest_algorithm": "SHA3-256", "nonce": "req-7f3a", "issued_at": "...",
  "algorithm": "ML-DSA-65", "signature_hex": "...", "public_key_hex": "..." }
```

Verified offline with `scripts/polaris-verify.py` (`verify_timestamp`; `timestamp_binds(ts,
data)` checks the binding against data the verifier holds). Timestamp an exchange receipt's
canonical bytes here and the receipt gains time evidence independent of its responder.
Specified in [timestamp-authority.md](../design/timestamp-authority.md); wire spec section 3.9.

### `GET /api/v1/exchange-receipt/inclusion/<receipt_hash>`

**Public; no auth (P8.2c).** Inclusion evidence that a receipt is in this instance's
append-only **receipt transparency log**: `{log_id, proof, sth}` -- the RFC-6962 inclusion
proof for the receipt's SHA3-256 (its canonical statement's hash) plus the current signed
head of the receipt log. A third party verifies offline with `scripts/polaris-verify.py`
(`verify_receipt_inclusion(receipt, proof, sth, log_key)`) that the receipt it holds was
minted here and cannot have been quietly dropped. The caller already holds the receipt (it
computes the hash), so nothing is disclosed to one who does not; an unknown hash is `404`.
Every minted receipt carries `log_id` and `log_index` (advisory, unsigned).

### `GET /api/v1/timestamp/inclusion/<timestamp_hash>`

**Public; no auth (P8.5b).** Inclusion evidence that an anchored timestamp is in this instance's
append-only **timestamp transparency log**: `{log_id, proof, sth}`, the RFC-6962 inclusion proof
for the timestamp's SHA3-256 (its canonical statement's hash) plus the current signed head. A
third party verifies offline with `scripts/polaris-verify.py`
(`verify_timestamp_anchor(timestamp, log_key)`, with the instance's own key as `log_key`, read
where its [key ceremony](../operator/KEY-CEREMONY.md#the-ceremony) published it) that the
timestamp it holds was anchored here and cannot have been quietly dropped. The caller already
holds the timestamp (it computes the hash); an unknown hash is `404`. Unanchored timestamps are
never in the log.

### `GET /api/v1/transparency/timestamps/sth`

**Public; no auth (P8.5b).** The **timestamp log's** Signed Tree Head (`log_id`
`polaris-timestamp-log`), same shape as the anchor log's head below, over the append-only
sequence of anchored-timestamp hashes. The monitor and witness daemons watch it with
`--log timestamps`. No timestamp is retained; the entries are hashes.

### `GET /api/v1/transparency/timestamps/consistency/<m>/<n>`

**Public; no auth (P8.5b).** An RFC-6962 consistency proof between two sizes of the timestamp
log, same shape as the anchor log's.

### `GET /api/v1/transparency/timestamps/proof/<index>`

**Public; no auth (P8.5b).** An RFC-6962 inclusion proof for the timestamp-log entry at `index`,
same shape as the anchor log's.

### `GET /api/v1/transparency/timestamps/entries`

**Public; no auth (P8.5b).** The timestamp-log entries (timestamp hashes) in `[start, end)` for a
monitor or mirror to replicate; C8-bounded like the anchor log's.

### `GET /api/v1/transparency/receipts/sth`

**Public; no auth (P8.2c).** The **receipt log's** Signed Tree Head: the receipt set as a second
RFC-6962 transparency log (`log_id` `polaris-exchange-receipt-log`), same shape as the anchor
log's head below, over the append-only sequence of receipt hashes. The independent monitor and
witness daemons watch it with `--log receipts`. No receipt is retained anywhere; the entries
are hashes.

### `GET /api/v1/transparency/receipts/consistency/<m>/<n>`

**Public; no auth (P8.2c).** An RFC-6962 consistency proof between two sizes of the receipt
log: the append-only evidence, same shape as the anchor log's.

### `GET /api/v1/transparency/receipts/proof/<index>`

**Public; no auth (P8.2c).** An RFC-6962 inclusion proof for the receipt-log entry at `index`,
same shape as the anchor log's.

### `GET /api/v1/transparency/receipts/entries`

**Public; no auth (P8.2c).** The receipt-log entries (receipt hashes) in `[start, end)` for a
monitor or mirror to replicate; C8-bounded like the anchor log's.

### `GET /api/v1/transparency/sth`

**Public; no auth.** The transparency log's **Signed Tree Head** (roadmap P3.3): the log's
commitment to its entire history at a size, over the append-only `AnchorBatch` root
sequence. `{format: polaris-transparency-sth/1, log_id, tree_size, root_hash_hex,
timestamp}`, signed with the instance's own key over `SHA3-256(canonical)`. A monitor
caches this and later proves each newer head is an append-only extension. No personal data.

### `GET /api/v1/transparency/consistency/<m>/<n>`

**Public; no auth.** An RFC-6962 **consistency proof** that the size-`m` tree is a prefix
of the size-`n` tree: `{first_size, second_size, first_root_hex, second_root_hex,
proof_hex}`. This is the append-only evidence; a monitor verifies it with
`scripts/polaris-verify.py` (`verify_log_consistency(old_sth, new_sth, proof, issuer_key)`, with
the instance's own key as `issuer_key`). `400` if the range is invalid.

### `GET /api/v1/transparency/proof/<index>`

**Public; no auth.** An RFC-6962 **inclusion proof** that the entry at `index` is in the
current log: `{index, tree_size, entry_hex, leaf_hash_hex, proof_hex, root_hash_hex}`,
verifiable with `verify_inclusion`. `400` if the index is out of range.

### `GET /api/v1/transparency/entries`

**Public; no auth.** The log entries (anchor roots) in `[start, end)` for a monitor or
mirror to replicate and recompute independently. Bounded result set (C8): at most
`POLARIS_TRANSPARENCY_ENTRIES_CAP` per call. The append-only guarantee and the monitor are
specified in [transparency-log.md](../design/transparency-log.md).

### `GET /api/v1/transparency/anchors`

**Public; no auth.** The checkpoints of the three logs committed to Bitcoin (decision 013):
`{count, start, end, anchors}`, each anchor a `polaris-chain-anchor/1` `{anchor_id, chain,
method, checkpoint, checkpoint_sha256, proof_hex, block_height, block_header_hex, recorded_at}`.
The checkpoint is the canonical JSON of the logs' signed tree heads at one moment, and the
OpenTimestamps proof commits its SHA-256 to a block. `polaris-verify`'s `verify_chain_anchor`
decides an anchor against block headers the verifier reads from its own node or from two
sources that must agree, never against the recorded block. Positions `[start, end)` in the
order recorded; bounded result set (C8): at most `POLARIS_CHAIN_ANCHORS_CAP` (50) per call.

## OpenID4VCI issuance (wallet copies)

An agency that holds a wallet-copy key ([key ceremony](../operator/KEY-CEREMONY.md#wallet-copy-keys-es256))
is an OpenID4VCI 1.0 credential issuer for the pre-authorized code grant, and issues a wallet
copy of an ACTIVE credential: an SD-JWT VC signed ES256 under the agency's certificate (wire spec
section 3.20). The design, and what the copy is and is not, is
[oid4vci-issuer.md](../design/oid4vci-issuer.md). The credential issuer identifier is
`https://HOST/api/v1/oid4vci/<agency_id>`, read from the leaf certificate's URI subjectAltName
rather than configured. An agency with no key answers `404 not_found` on every route below; a key
that fails its checks, or a certificate that names no issuer for the agency, answers
`503 server_error`. Every answer is `Cache-Control: no-store`.

The code, the access token and the nonce are stateless: each is encrypted under a key derived
from the instance secret and a salt of its own, so a value of one kind never opens as another,
and each is spent in the append-only `AuthCodeConsumed` register, so a second use is refused on
every worker.

The operator starts it with `POST /tokens/<id>/wallet-offer` (login, `admin` or `operator`,
CSRF; an operator bound to another authority gets `403`). It answers `{offer, offer_uri,
expires_in}`: the credential offer by value and its `openid-credential-offer://` URI, whose
pre-authorized code names the credential and lives ten minutes. A credential that is not ACTIVE
is `409`. The offer is recorded in `AuthAuditLog` as `WALLET_COPY_OFFERED` under the operator's
account, with the SHA3-256 of its code, before it is answered; if it cannot be recorded the answer
is `503` and no offer is made. The copy itself is recorded when a wallet redeems it. The issuer metadata is also served
at `GET /.well-known/openid-credential-issuer/api/v1/oid4vci/<agency_id>`, and the authorization
server metadata at `GET /.well-known/oauth-authorization-server/api/v1/oid4vci/<agency_id>`.

### `GET /api/v1/oid4vci/<agency_id>/.well-known/openid-credential-issuer`

**Public.** The credential issuer metadata (OpenID4VCI 1.0 section 12.2), identical to the
inserted well-known path above: `credential_issuer`, `credential_endpoint`, `nonce_endpoint`, and
one configuration, `polaris_wallet_copy`: format `dc+sd-jwt`, vct `urn:polaris:wallet-copy:1`,
`jwk` binding, ES256 for the credential and the proof.

### `GET /api/v1/oid4vci/<agency_id>/.well-known/oauth-authorization-server`

**Public.** The authorization server metadata (RFC 8414): the issuer is its own authorization
server, `token_endpoint` only, grant `urn:ietf:params:oauth:grant-type:pre-authorized_code`.

### `POST /api/v1/oid4vci/<agency_id>/token`

**Public; the pre-authorized code is the credential.** Form `grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code`,
`pre-authorized_code`. Any other grant is `400 unsupported_grant_type`; a `tx_code` is `400
invalid_request` (none is offered); a code that is not this agency's, has expired or was already
used is `400 invalid_grant`. Returns `{access_token, token_type: "Bearer", expires_in: 300}`. The
token endpoint does not decide whether a copy may be made; the record decides at the credential
endpoint.

### `POST /api/v1/oid4vci/<agency_id>/nonce`

**Public.** Returns `{c_nonce}`, valid five minutes and spent by the proof that carries it.

### `POST /api/v1/oid4vci/<agency_id>/credential`

**Bearer access token.** Body `{credential_configuration_id: "polaris_wallet_copy", proofs:
{jwt: [proof]}}`, exactly one proof: an `openid4vci-proof+jwt` signed ES256 by the P-256 key in
its `jwk` header, with `aud` this issuer, `iat` within the last five minutes and a `nonce` from
the nonce endpoint. An access token that is not this agency's, has expired or was already used is
`401 invalid_token`; a request for another configuration is `400 invalid_credential_request`; a
proof that fails is `400 invalid_proof` with the reason; a nonce that was not issued here, has
expired or was already used is `400 invalid_nonce`. The copy is then recorded by
`uc_issue_credential_copy`, which refuses unless the credential is ACTIVE at that instant
(`400 credential_request_denied`), and only then signed. Returns `{credentials: [{credential}]}`,
the SD-JWT VC bound to the proof's key. One access token buys one copy.

### `GET /api/v1/oid4vci/<agency_id>/status/<day>/<list_no>`

**Public.** One Token Status List (`application/statuslist+jwt`), computed from the record at the
fetch: bit 0 only for a copy whose credential is ACTIVE now and whose own window is open, bit 1
for every other slot, assigned or not. `day` is the ISO date the copy's `status.status_list.uri`
names; anything else is `404`.

## Verification API (use cases UC-1 through UC-8)

Each use case is reachable through the operator UI (HTML form) AND
through a corresponding stored procedure callable via the
`/verifications/new` POST endpoint.

### `POST /verifications/new`

Records a verification event. Form-encoded:

| field | type | required | notes |
|---|---|---|---|
| `token_id` | int | conditional | required for SELECTIVE/FULL; MUST be empty for ZERO_KNOWLEDGE |
| `requesting_agency_id` | int | yes | |
| `context_id` | int | yes | |
| `disclosure_level` | enum | yes | `ZERO_KNOWLEDGE` \| `SELECTIVE` \| `FULL` |
| `outcome` | enum | yes | `SUCCESS` \| `FAILURE` \| `EXPIRED` \| `UNAUTHORIZED` |
| `latitude`, `longitude` | float | optional | |
| `csrf_token` | string | yes | |

The form coerces `token_id` to NULL when `disclosure_level=ZERO_KNOWLEDGE`
(constraint C2 client-side); the CHECK constraint enforces it
server-side regardless.

### Stored procedures (see `polaris_sql/05_procedures.sql`)

| Procedure | Purpose |
|---|---|
| `uc1_issue_and_activate` | Issue a token and activate it, writing its signature row |
| `uc4_activate_reserve` | Activate a RESERVE token; the partial unique index holds mid-transaction |
| `uc5_bind_device` | Bind a hardware device to a token |
| `uc6_migrate_algorithm` | Add a signature under a new algorithm before retiring the old one |
| `uc7_warrant_audit` | Warrant-scoped audit read; FULL rows return complete records |
| `uc8_revoke_token` | Bounded revocation (see below) |
| `uc9_initiate_recovery`, `uc9_complete_recovery` | The two-phase recovery ceremony after catastrophic loss |
| `uc9_record_recovery_channel` | Record one out-of-band channel of a pending recovery, attributed (1.0.0-rc.60) |
| `close_anchor_batch` | Close a Merkle anchor batch |
| `uc10_attest_trust`, `uc10_revoke_attestation` | The federation trust graph |
| `uc11_close_epoch` | Close a token-state epoch for the ZK prover |
| `uc12_record_duress` | Record a duress signal silently |
| `uc_archive_purge` | The only DELETE path on audit tables, bounded by an archive checkpoint |
| `uc_pseudonymize_individual` | Right-to-erasure pseudonymization, logged in `IndividualErasureEvent` |

Procedures run as the caller (`SECURITY INVOKER`), except the definer routines that must pass
a gate the application role cannot; those pin their `search_path`, and `09_grants.sql` lends
each to the application role alone. Every trigger function names its `search_path` too, whoever it
runs as, and only the owner may execute one; it fires on every role's writes. The audit trigger on `IdentityToken` reads the
`polaris.actor_agency_id` and `polaris.reason_code` GUCs; procedures set them via `SET LOCAL`.
The lifecycle rows it writes carry no location (lab/strategy/009, step 4c).

**The algorithm a signature row records** is the one that made the signature, in the routes and
the CLI alike. Issuance, an approved recovery and bulk enrolment sign through
`pqc_signing.credential_signature`: the issuing authority's key, under the set it signs with (its
custodied key's, else the configured default), and a request that names another is refused with
400 before anything is signed; the authority must still hold a grant for it
(`AgencyAlgorithmAuth`). A migration names its target and signs through
`pqc_signing.migration_signature`: the authority's own key when that key is under the target,
otherwise the key provisioned for the migration, as the population path signs
([QUANTUM-EVENT.md](../operator/QUANTUM-EVENT.md)). A target nothing here signs with (SLH-DSA) is
refused with 400, and one no key is provisioned for is refused, unsigned. The development
placeholder stands in for the set and carries no key. Until 2026-10-02 each of these recorded the
algorithm the request named, whatever made the bytes.

### `POST /uc8/revoke` (UC-8)

The single sanctioned revocation path. Wraps `uc8_revoke_token`:
serializes per-issuing-agency via `pg_advisory_xact_lock`, enforces
the rolling-window N%/W-day cap, validates the optional co-signer,
transitions the token to `REVOKED`, and inserts into
`RevocationList` in the same transaction.

| field | type | required | notes |
|---|---|---|---|
| `token_id` | int | yes | must be in a non-terminal state |
| `actor_agency_id` | int | yes | the agency performing the revocation |
| `reason_code` | enum | yes | `COMPROMISED`/`LOST`/`STOLEN`/`SUPERSEDED`/`ADMINISTRATIVE`/`DEATH` |
| `published_location` | string | yes | URL where the CRL entry will be reachable (max 300 chars) |
| `cosigner_agency_id` | int | conditional | required when the rate would exceed the bound; must differ from actor; must hold `BOTH` on the token's algorithm |
| `csrf_token` | string | yes | |

Errors (PostgreSQL SQLSTATE):

- `23514` `check_violation`: rate exceeds bound, no co-signer.
- `42501` `insufficient_privilege`: raw UPDATE that bypassed the
  procedure (caught by the belt-and-suspenders trigger).
- Free-form RAISE EXCEPTION: invalid co-signer, already-terminal
  token, missing authorization.

See `docs/design/issuer-discretion.md` for the policy choices (N=5.00%,
W=30 days defaults; per-agency overrides via
`IssuerDiscretionPolicy`).

### `GET /individuals/enrollment`

Civic enrollment summary. Returns per-jurisdiction × status counts of
individuals in each enrollment state. Implements the PDF §9
*Population coverage* "civic queries can answer 'is this person known'
without requiring an active token" requirement at the aggregate level.

| query param | type | required | notes |
|---|---|---|---|
| `jurisdiction` | string | optional | ISO 3166-2 jurisdiction filter (e.g., `US-PA`); omit for all jurisdictions |

The page renders a pivot table (jurisdiction down the side, status
across the top) plus the five-status vocabulary glossary. The counts are
maintained (`EnrollmentCount`, lab/strategy/008), so the page costs the same at
any population; the filter offers the jurisdictions that have people in them.
Per-individual enumeration of `NOT_ENROLLED` is deliberately NOT
exposed as a route: an admin who needs it writes the join against
`IndividualCurrentEnrollment` directly, which leaves an
`AuthAuditLog` trace.

See `docs/design/tiered-enrollment.md` for the asymmetric-design
rationale.

### UC-9 routes

Two-phase out-of-band recovery ceremony for catastrophic loss
(PDF §9.1). Implements the third leg of the "schema doesn't
weaponize itself against the holder" triad.

#### `POST /uc9/initiate-recovery`

Phase 1. Operator or admin role required. INSERT a PENDING
RecoveryRequest. Rejects if the individual has an ACTIVE token
(UC-4 is the right path) or already has a PENDING recovery.

| field | type | required | notes |
|---|---|---|---|
| `individual_id` | int | yes | claimant; must have no ACTIVE token |
| `requesting_agency_id` | int | yes | agency initiating the recovery |
| `csrf_token` | string | yes | |

The requesting `user_id` is taken from the session (the
authenticated operator).

#### `GET /uc9/queue`

Read-only queue of all recovery requests (PENDING first, then
terminal states). Any authenticated role can view; only admin can
act on PENDING rows. Renders the three OOB channels (Biometric /
Sworn statement / Witness agency) as compact tick indicators.

#### `POST /uc9/record-channel/<recovery_id>`

Between the phases (1.0.0-rc.60). Operator or admin role required. Records one of the three
out-of-band channels on a PENDING request through `uc9_record_recovery_channel`, attributed to the
signed-in user. A bound operator records the biometric check and the sworn statement only for its
own authority's requests; the witness co-signs as themselves and must be bound to another authority.

| field | type | required | notes |
|---|---|---|---|
| `channel` | enum | yes | `BIOMETRIC` \| `SWORN` \| `WITNESS` |
| `sworn_statement_hash` | hex | for `SWORN` | SHA-256 of the statement, 64 hex characters |
| `csrf_token` | string | yes | |

Errors:

- `42501` `insufficient_privilege`: not an active operator or admin; the requester recording their
  own request's channel; a witness not bound to another authority; a bound operator acting for
  another authority (403 at the route).
- `23514` `check_violation`: the request is not PENDING; the channel is already recorded; a sworn
  statement that is not a SHA-256.

#### `POST /uc9/decide/<recovery_id>`

Phase 2. **Admin role required.** Belt-and-suspenders: enforced at
the Flask route AND inside `uc9_complete_recovery` via RAISE
EXCEPTION on non-admin.

| field | type | required | notes |
|---|---|---|---|
| `decision` | enum | yes | `APPROVED` \| `REJECTED` |
| `reason` | text | optional | free-text justification |
| `new_token_value`, `new_serial`, `biometric_binding`, `liveness_check`, `published_location` | various | required if APPROVED | new-token specification |
| `algorithm_id` | int | optional | the requesting authority's signer's algorithm, derived when omitted; another is refused with 400 |
| `csrf_token` | string | yes | |

Errors:

- `42501` `insufficient_privilege`: deciding user lacks admin role.
- `23514` `check_violation`: cool-down not expired, three channels
  not present, or approved/cool-down arithmetic violation.
- Free-form RAISE EXCEPTION: recovery not PENDING (already
  decided), approver = requester, missing new-token parameters on
  APPROVED.

An approval issues the new credential under the requesting authority, signed like any other:
the route signs the new token value by that authority's key and passes the signature to
`uc9_complete_recovery`, which refuses an approval without one. Until 2026-10-02 the procedure
stored a placeholder string as the signature, and the recovered credential verified under
nothing.

See `docs/design/recovery-ceremony.md` for the full adversary walk and
mechanism design.

### `POST /uc6/migrate`

Algorithm migration via the multi-signature scheme. Adds a new
`TokenSignature` row under the algorithm named, made by a key under it;
optionally deprecates existing active signatures on the same token. Closes
the cryptographic-diversity leg of the PDF §9 issuer-trust-concentration
triad. Implements PDF §9.4.

| field | type | required | notes |
|---|---|---|---|
| `token_id` | int | yes | must be RESERVE or ACTIVE |
| `new_algorithm` | int | optional | the target; the issuing authority's own algorithm when omitted; one nothing here signs with is refused with 400; must not already be present on this token (UNIQUE blocks dupes) or deprecated |
| `deprecate_old` | bool | optional | when checked, sets `deprecation_date` on every other active signature for this token |
| `csrf_token` | string | yes | |

The signature is over the token's value: an ML-DSA signature when real
signing is configured (`POLARIS_USE_REAL_PQC=1` with liboqs), otherwise the
named development placeholder, which is not a signature. Under real signing
the key is the issuing authority's own when that key signs under the target,
and a signature by a key other than the one the authority registered is then
refused (the PE.3b binding, as at issuance). For any other target it is the
key provisioned for the migration (`POLARIS_MIGRATION_SIGNING_KEY_FILE`, see
[QUANTUM-EVENT.md](../operator/QUANTUM-EVENT.md)), and with none the
migration is refused and nothing is recorded; the page says what to
provision. Until 2026-10-02 a migration signed with the instance's key,
whatever its set, and recorded the algorithm the request named.

Errors:

- `23505` `unique_violation`: token already has an active signature
  under the requested algorithm.
- Free-form RAISE EXCEPTION: token does not exist, algorithm does
  not exist or is itself deprecated.
- `42501` `insufficient_privilege`: direct UPDATE/DELETE on
  `TokenSignature` that bypasses the procedure.

See `docs/design/multi-sig-migration.md` for the verification
consistency model and the no-auto-derivation argument.

---

## Token routes (HTML)

### `GET /tokens`, `GET /tokens/<id>`, `POST /tokens/<id>/transition`, `POST /tokens/<id>/delete`

The token list and detail pages, the state transition form, and delete.
The detail page shows the credential's lifecycle and the verifications of
it, and records each of the two reads in `AuditAccessLog`, as
`/investigate/token/<id>` does. There is no free-form edit: every status change goes through the
state-machine trigger (`enforce_token_state_machine`), which rejects
illegal transitions, and issuance goes through UC-1. Individuals and
agencies have the usual `/new`, `/<id>/edit` and `/<id>/delete` forms.

DELETE is allowed only for RESERVE and DORMANT tokens that have no
TokenLifecycleEvent rows referencing them (no audit trail to
preserve). Tokens with audit history cannot be deleted; mark them
REVOKED instead.

---

## Anchor batch API

Three endpoints back the DID-anchoring Merkle batch layer. The Polaris
schema is the off-chain audit-of-record; an external PQ-capable
ledger is an optional operator-discretion destination for the
committed Merkle root. See `docs/design/anchoring.md` for the design
write-up.

### `POST /api/anchor/batch` (admin)

Closes a Merkle batch for the pending `BlockchainAnchor` rows of a
given signature algorithm. The Python helper `polaris_web/anchoring.py`
computes the root + per-leaf proofs; the SQL procedure
`close_anchor_batch` holds a per-algorithm advisory lock for the
transaction, inserts the `AnchorBatch` row, and fills `batch_id +
merkle_proof` on every matched anchor.

Request:

```json
{"algorithm_id": 1}
```

Response:

```json
{
  "batch_id": 3,
  "merkle_root": "c0c80566eb6e53e48717eb10de4e742a2c79795a093d9877c80243578a15cd1f",
  "batch_size": 1
}
```

Errors: `400` if `algorithm_id` is missing or not an int; `404` if
no pending anchors exist for that algorithm; `400` with a sanitized
message for any constraint or procedure-level rejection (unknown
algorithm, deprecated algorithm, 10,000-leaf cap exceeded).

### `GET /api/anchor/<token_id>`

Returns the `BlockchainAnchor` row plus its `AnchorBatch` (if
batched) for the given token. Useful when a client needs the root +
proof to verify off-line.

Response (batched anchor):

```json
{
  "anchor_id": 1,
  "token_id": 2,
  "did": "did:polaris:algopq:1z9f...",
  "commitment_hash": "0x3f8a...",
  "ledger_network": "ALGORAND_PQ",
  "anchored_date": "2026-01-23T11:00:00",
  "status": "ACTIVE",
  "batch_id": 1,
  "merkle_proof": [],
  "merkle_root": "1944806ae3e8a2aa72659d909f7e43fe043714a920491eff05ba0a33e30bc5c8",
  "batch_algorithm_id": 1,
  "committed_to_chain": false,
  "external_chain": null,
  "external_chain_tx": null
}
```

Returns `404` if the token has no `BlockchainAnchor` row.

### `GET /api/anchor/verify/<token_id>`

Server-side proof verification: reconstructs the Merkle root from
the stored leaf + proof and compares it to the claimed root on the
`AnchorBatch` row. A tampered log (e.g., somebody flipped a byte in
`BlockchainAnchor.commitment_hash` post-batch) fails verification.

Response (success):

```json
{
  "verified": true,
  "anchor_id": 1,
  "batch_id": 1,
  "merkle_root": "1944806a...",
  "leaf": "1944806a..."
}
```

Response (pending: not yet batched):

```json
{
  "verified": false,
  "status": "PENDING",
  "anchor_id": 7
}
```

Returns `404` if the token has no `BlockchainAnchor` row.

---

## Federation API

Two endpoints manage the federation trust graph (`AgencyTrustAttestation`).
Both are admin-only and CSRF-protected. The federation flow is described in
`docs/design/federation.md`.

### CSRF for JSON callers

v8.22 added `X-CSRFToken` header support to `validate_csrf`
(`security.py`). JSON / AJAX callers should:

1. Issue an authenticated GET to any page rendering a CSRF-protected
   form (e.g., `/verifications/new`) to populate the session's
   `csrf_token`.
2. Read the value from a form input or from the session.
3. POST to `/api/federation/*` with the JSON body, setting the
   request header `X-CSRFToken: <the token>`.

Form fields still work the same way: include `csrf_token` in form-data
and the standard validation path picks it up.

### `POST /api/federation/attest` (admin)

Records a federation trust edge: "Agency V (attesting) accepts Agency
I (attested) for context C, valid until D." Wraps `uc10_attest_trust`,
which holds a per-attesting-agency advisory lock (5th catalog entry).

Request body:

```json
{
  "attesting_agency_id": 4,
  "attested_agency_id":  1,
  "context_id":          4,
  "valid_until":         "2035-01-15"
}
```

Response:

```json
{"attestation_id": 7, "status": "active"}
```

Errors:
- `400`: required fields missing / unknown agencies or context / signer not admin / zero-or-negative-duration validity / duplicate active attestation for this triple
- `401`: session missing user_id (should not happen if `login_required` decorator ran)
- `403`: operator role lacks federation-attestation privilege

### `POST /api/federation/revoke` (admin)

Revokes an active attestation. The revocation is forward-looking
(C1-aligned): past `VerificationEvent` rows that occurred while the
attestation was active are NOT retroactively invalidated.

Request body:

```json
{
  "attestation_id":    7,
  "revocation_reason": "ALGORITHM_COMPROMISE"
}
```

Note: `revocation_reason` must be ≥ 8 characters (enforced by the
`attestation_revocation_consistency` CHECK constraint). A shorter
reason returns `400`.

Response:

```json
{"attestation_id": 7, "status": "revoked"}
```

Errors:
- `400`: required fields missing / attestation already revoked / reason too short
- `403`: operator role lacks federation-revocation privilege
- `404`: attestation_id does not exist

### Federation check at verification time

The `POST /verifications/new` endpoint silently consults the
attestation graph for SUCCESS outcomes (admin / operator). A token
whose issuing agency is not trusted by the verifying agency for the
given context is rejected with a flash message; the operator must
either record outcome=UNAUTHORIZED (which proceeds normally) or create
the missing attestation. See the federation check helper
`_federation_trust_holds()` in `verification_routes.py`. NO transitive trust: the
helper inspects exactly one row in `AgencyTrustAttestation`. Since 2026-10-02 the database
refuses the same rows whoever writes them (`trg_verification_success_rules`): a SUCCESS naming
a credential that is not live, not permitted in the context, or not trusted by the verifying
agency, from every session but the table owner's.

---

## Duress code API

Duress-aware, per PDF §9.5. The `DuressEvent` table is the
8th audit-of-record. See `docs/design/duress-codes.md` for the full
write-up.

The main interaction is implicit: when the holder types a duress
code into `POST /verifications/new`'s optional `duress_code` field,
the system silently records a DuressEvent if the code matches the
token's enrolled `duress_code_hash` (Werkzeug constant-time
comparison), also when it refuses the verification for the trust, the
credential's state or date, or the use. The
coercer-visible response is identical to a normal
verification (R2 audit refinement: identical observable behavior).

### `GET /api/duress/events` (admin/auditor)

Returns up to 200 recent duress events, and records the read in
`AuditAccessLog` as the `/duress` dashboard does. **NOT** accessible to the
operator role, R6 anti-revealing posture means only admins and
auditors can see the duress dashboard. An account bound to an authority
gets the events on its credentials and on its own verifications;
`holder_name` is null where another authority issued the credential.

Response:

```json
{
  "count": 1,
  "events": [{
    "event_id": 1,
    "token_id": 2,
    "holder_name": "Maria Santos",
    "context_type": "BANKING",
    "verifying_agency": "First National Bank",
    "event_timestamp": "2026-05-11 12:34:56",
    "oob_channel": "AUDIT_TABLE",
    "oob_notified_at": null,
    "acknowledged": false
  }]
}
```

### `POST /api/duress/record` (admin)

Direct-call recording endpoint, used by tests and automation.
The normal flow is for `verifications_new` to call this silently on
duress-code match; this route exists for explicit-record use cases.

Request body:

```json
{
  "token_id": 2,
  "context_id": 1,
  "requesting_agency_id": 5
}
```

Response:

```json
{"event_id": 1}
```

Errors:
- `400`: required fields missing or token has no enrolled duress code
- `403`: any role but admin

### Duress flow at the verification path

When `POST /verifications/new` is called with an optional `duress_code`
field set:

1. If `token_id` is set AND the token has a non-NULL
   `duress_code_hash` AND `werkzeug.security.check_password_hash`
   matches: `uc12_record_duress` is invoked, writing a row to
   `DuressEvent`.
2. The verification path runs normally (federation check, SUCCESS
   gating, etc.): completely identical to a non-duress call, and it
   accepts or refuses the verification as it would without the code.
3. The user-visible response is that of step 2: same flash,
   same redirect, same `VerificationEvent` row, or the same refusal.

The duress mechanism is purely additive: the coercer cannot
distinguish a duress signal from a normal verification.

---

## ZK-SNARK API

Plonky2-backed Merkle-inclusion proofs over `TokenStateEpoch`
snapshots. The Rust prover lives in `polaris_zk/`; this layer is the
schema + route bridge. See `docs/design/zk-snark.md` for the full
write-up.

### `POST /api/zk/epoch/close` (admin)

Closes a ZK epoch: snapshots currently-valid `ACTIVE` tokens with
their `TokenPermission` for the given context, derives per-token
leaf commitments (`Poseidon(secret || context_id)`, which the circuit
opens; see `docs/design/zk-snark.md`), computes the Merkle root via
the Rust prover, and
calls `uc11_close_epoch` (per-procedure advisory lock: 6th catalog
entry; v8.23).

An epoch is closed over the credentials of every authority. An `admin`
account bound to one authority is answered `403` and nothing is written;
an `admin` account that is not bound to one closes the epoch.

Request body:

```json
{
  "context_id": 42,
  "valid_until": "2026-06-30 23:59:59"
}
```

Response:

```json
{
  "epoch_id": 17,
  "merkle_root": "a1b2c3...",
  "committed_count": 142
}
```

Errors: `400` on missing/invalid fields or DB constraint violation;
`403` for an account bound to one authority; `404` if no eligible tokens
for the given context; `401` if session is missing `user_id`.

### `GET /api/zk/epoch/<epoch_id>`

Returns the `TokenStateEpoch` row for inspection (no witness data
disclosed). Used by the operator UI to show epoch state and check
`valid_until`.

Response:

```json
{
  "epoch_id": 17,
  "merkle_root": "a1b2c3...",
  "valid_from": "2026-05-13 14:00:00",
  "valid_until": "2026-06-30 23:59:59",
  "committed_count": 142,
  "closed_at": "2026-05-13 14:01:23",
  "closed_by_user_id": 1
}
```

### `POST /api/zk/verify`

Verifies a ZK-SNARK proof bundle against a specified
`(epoch_id, context_id, nonce)`. The caller supplies the proof
bundle from a prover; the verifier (1) loads the epoch's
`merkle_root` from `TokenStateEpoch`, (2) checks
`valid_until >= now()` (R4 epoch-boundary), and (3) invokes the
Rust verifier via `zk.verify_proof_against_epoch`.

Request body:

```json
{
  "epoch_id": 17,
  "context_id": 42,
  "nonce": 1234567890,
  "proof": { ... }
}
```

Response: `{"valid": true}` or `{"valid": false, "reason": "..."}`.
CSRF-protected.

---

## Error semantics

All `/api/*` JSON endpoints return errors as:

```json
{"error": "human-readable message"}
```

Error messages are sanitized through `db_error_to_message()` in
`security.py`; raw psycopg2 errors are never surfaced (threat I-I3 in
[the threat model](../design/threat-model.md)).

Status codes:
- `200`: success
- `400`: bad input (validation failure)
- `401`: not authenticated
- `403`: authenticated but insufficient role
- `429`: rate limited
- `500`: server error (sanitized)

The pages and APIs that record their reads in `AuditAccessLog` answer `503`, without the rows,
when that record cannot be written.

A NUL character in the path, the query or a form field is `400` on every route: PostgreSQL text
cannot hold one. A JSON body with a NUL in any string or key, a non-finite number (`NaN`,
`Infinity`, `1e400`) or nesting past the parser's depth is malformed, and each route answers it as
it answers any malformed body.

---

## Rate limits

| Route pattern | Limit (defaults) | Override |
|---|---|---|
| `POST /login` | 10 per 60 s per client IP | `POLARIS_RATE_LIMIT_LOGIN_MAX` |
| Every `POST`, `PUT`, `PATCH`, `DELETE` (one shared bucket per client IP) | 60 per 60 s | `POLARIS_RATE_LIMIT_WRITE_MAX`, `POLARIS_RATE_LIMIT_WRITE_WINDOW` |
| `POST /api/v1/oid4vci/<agency_id>/token`, `/nonce`, `/credential` | 30 per 60 s per agency and client IP, inside the write bucket above | none |
| `GET` routes, including `/api/health` and `/api/atlas/*` | not rate-limited by the application; the Caddy edge carries its own `rate_limit` directive | the Caddyfile |

A refused request is answered `429` and audited as `RATE_LIMITED`. The
backend is selected by `POLARIS_RATE_LIMIT_BACKEND` (`auto`, `memory`,
`redis`); the production compose sets the Redis URL, so limits are
shared across every gunicorn worker. The client IP is the peer address
unless `POLARIS_TRUST_PROXY` is set, in which case the edge's
`X-Forwarded-For` is honoured.

---

## Versioning

The relying-party, holder and federation routes are versioned under
`/api/v1/`. The other `/api/*` routes serve the operator UI,
probes and scrapers, and carry no version.

---

## Updating this document

When a `/api/*` route is added, removed, or changes shape, update this
file in the same change. `check_api_routes_documented` in
`polaris_checks` compares the `@app.route('/api/...')` decorators in
`app.py` with the route headings here and fails CI in both directions.
