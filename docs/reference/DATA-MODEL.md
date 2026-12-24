# DATA-MODEL.md: schema reference

> **Event-table partitioning (v9.245, roadmap P2.1).** The four append-only event tables — TokenLifecycleEvent, VerificationEvent, EnrollmentStatusEvent, AuthAuditLog — are monthly range-partitioned on `event_timestamp` with a composite primary key `(id, event_timestamp)` and a DEFAULT catch-all partition. This is transparent to every query; see [../design/partitioning.md](../design/partitioning.md).

**Reader:** an integrator or reviewer who needs to know what each table
holds and which invariant guards it. **Job:** every table in the schema
and its migrations, grouped, with the constraint that makes each
guarantee true.

The Polaris schema is **60 tables** in `01_schema.sql` (v9.443; the 46th, CredentialCopy, 2026-09-28; the 47th
and 48th, PopulationCount and PopulationCountDelta, 2026-10-01; the 49th to 51st, EnrollmentCurrent,
EnrollmentCount and EnrollmentCountDelta, 2026-10-02; the 52nd to 57th, the activity rollups,
2026-10-02; the 58th, ChainAnchor, 2026-10-04; the 59th, BackupEvent, 2026-10-07; the 60th,
RestoreRecord, 2026-10-07), organized
into six functional groups. A migrated deployment holds **67 tables**: those,
the `schema_version` migration registry that `00_migrations_table.sql`
creates, the three tables the migrations under `polaris_sql/migrations/`
add to a running database (`OperatorWebauthnCredential`, `OperatorSession`,
`AuditAccessLog`), and the three Athena curated tables that
`16_athena.sql` object-syncs (`athena_constitutional_rule`,
`athena_rule_enforcement`, `athena_key_custody`).

- **Entities** (Individual, Agency, CryptographicAlgorithm,
  VerificationContext, AppUser): the things that exist in the world,
  and the operator accounts that act on them.
- **Tokens and signatures** (IdentityToken, TokenSignature,
  RevocationList, TokenPermission): the canonical state-bearing
  objects. TokenSignature carries one or more signatures per token
  so an algorithm rotation is a new row, not a rewrite (C7).
- **Audit of record** (TokenLifecycleEvent, VerificationEvent,
  EnrollmentStatusEvent, DuressEvent, IndividualErasureEvent,
  AuthAuditLog): append-only history, rejected on UPDATE and DELETE
  by trigger. Constraint C1.
- **Anchoring and epochs** (BlockchainAnchor, AnchorBatch,
  TokenStateEpoch, TokenStateEpochLeaf, ZkVerificationNonce): Merkle
  commitments over token state, the epoch roots the ZK prover proves
  membership in, and the single-use nonces that stop proof replay.
- **Bindings** (DeviceBinding): a device commitment recorded
  alongside a token.
- **Policy, federation and operations** (AgencyAlgorithmAuth,
  IssuerDiscretionPolicy, AgencyQuota, AgencyTrustAttestation,
  RecoveryRequest, LifecycleArchiveCheckpoint, BulkEnrollmentBatch,
  BulkEnrollmentStaging): which agency may sign under which algorithm,
  per-agency issuance and verification ceilings, cross-agency trust,
  the two-phase holder recovery ceremony after catastrophic loss
  (UC-9), the audit-of-record row each archive purge appends, and the
  staging tables that issue a whole population set-based (P2.4).

Schema is in `polaris_sql/01_schema.sql`. Indexes in
`polaris_sql/02_indexes.sql`. Triggers (state machine, append-only,
audit) in `polaris_sql/06_triggers.sql`.

---

## Entity tables

### `Individual`

The natural person to whom an identity token may be issued.

| column | type | notes |
|---|---|---|
| `individual_id` | SERIAL PK | |
| `legal_name` | VARCHAR(120) NOT NULL | full name as on supporting documents |
| `dob` | DATE NOT NULL | date of birth |
| `country_code` | CHAR(2) | ISO 3166-1 alpha-2 |
| `external_ref` | VARCHAR(64) UNIQUE | optional cross-reference to upstream system |

Soft-delete not supported: an individual cannot be deleted if any
IdentityToken references them, by FK.

### `Agency`

A government body or authorized organization that may issue,
deactivate, or verify tokens.

| column | type | notes |
|---|---|---|
| `agency_id` | SERIAL PK | |
| `agency_name` | VARCHAR(120) NOT NULL | |
| `agency_type` | VARCHAR(40) NOT NULL | `ISSUING` \| `VERIFYING` \| `DEPLOYMENT` etc. |
| `country_code` | CHAR(2) | |
| `accreditation_status` | VARCHAR(20) | |

### `CryptographicAlgorithm`

Algorithm metadata; constraint C7 says algorithm choice flows
through this table, never hardcoded in app code.

| column | type | notes |
|---|---|---|
| `algorithm_id` | SERIAL PK | |
| `name` | VARCHAR(40) NOT NULL UNIQUE | e.g. `ML-DSA-65`, `SLH-DSA-128` |
| `family` | VARCHAR(20) NOT NULL | e.g. `LATTICE`, `HASH-BASED`, `RSA`, `ECDSA` |
| `is_post_quantum` | BOOLEAN NOT NULL | default `FALSE` |
| `key_size` | INTEGER NOT NULL | bits |
| `is_active` | BOOLEAN NOT NULL | when FALSE, no new tokens may be issued under this algorithm |

### `VerificationContext`

Defines a permitted purpose for verification (HEALTHCARE, BANKING,
TRAVEL, etc.). The context determines which disclosure levels are
permitted for that purpose.

| column | type | notes |
|---|---|---|
| `context_id` | SERIAL PK | |
| `context_type` | VARCHAR(40) NOT NULL UNIQUE | |
| `description` | TEXT | |
| `permitted_disclosure` | VARCHAR(20)[] | which disclosure levels are allowed |

### `AppUser`

Operator credentials for the web app. NOT the same as Individual:
this is who logs in to use the system, not who holds tokens.

| column | type | notes |
|---|---|---|
| `user_id` | SERIAL PK | What procedures and the audit rows record as the actor |
| `username` | VARCHAR(50) NOT NULL UNIQUE | |
| `password_hash` | VARCHAR(255) NOT NULL | scrypt, via Werkzeug (`security.hash_password`) |
| `role` | VARCHAR(20) NOT NULL | `admin` \| `operator` \| `auditor` |
| `is_active` | BOOLEAN NOT NULL | Deactivation is a flag, so the account's audit trail survives |
| `created_at` | TIMESTAMP NOT NULL | |
| `last_login_at` | TIMESTAMP | |
| `failed_login_count` | INTEGER NOT NULL DEFAULT 0 | atomic increment via `col = col + 1 RETURNING ...`; constraint C4 |
| `locked_until` | TIMESTAMP | |
| `webauthn_required_after` | TIMESTAMPTZ | The enforcement date once a credential is registered ([webauthn.md](../design/webauthn.md)) |
| `recovery_code_hash` | VARCHAR(64) | The emergency password-login authorization, hashed |

(Corrected at v9.237: the row set had described `username` as the key, an
`agency_id` column that does not exist, and argon2id where the code uses
scrypt.)

---

## Identity token tables

### `IdentityToken`

The core state-bearing object.

| column | type | notes |
|---|---|---|
| `token_id` | SERIAL PK | |
| `token_value` | VARCHAR(128) NOT NULL UNIQUE | canonical token serial; `chk_token_value_is_a_serial` |
| `physical_serial` | VARCHAR(64) NOT NULL UNIQUE | hardware serial |
| `hardware_model` | VARCHAR(50) | |
| `biometric_binding_type` | VARCHAR(20) NOT NULL | `NONE` \| `FINGERPRINT` \| `FACE` \| `IRIS` |
| `individual_id` | INTEGER NOT NULL FK | the holder |
| `issuing_agency_id` | INTEGER NOT NULL FK | |
| `algorithm_id` | INTEGER NOT NULL FK | constraint C7 |
| `predecessor_token_id` | INTEGER FK self | succession; `NULL` for first token |
| `activation_sequence` | INTEGER NOT NULL DEFAULT 1 | |
| `status` | VARCHAR(20) NOT NULL DEFAULT 'RESERVE' | state machine in `06_triggers.sql` |
| `issued_date` | TIMESTAMP NOT NULL DEFAULT now() | |
| `activated_date` | TIMESTAMP | required if status=ACTIVE (trigger) |

**CHECK constraint** `chk_token_value_is_a_serial` (2026-09-27): the token value is a
credential serial, non-empty, at most 128 bytes of UTF-8, not beginning with `{`, and with no
control character. Issuance signs `SHA3-256(token_value)` with no domain and every other
signed artifact is a JSON statement beginning with `{`, so this keeps a credential's signature
from being interchangeable with an artifact's (WIRE-SPEC 3.7).

**Indexes:**

- `uq_one_active_per_person`: partial unique on `(individual_id)
  WHERE status = 'ACTIVE'`. Constraint C3.
- `idx_token_individual_status`: composite on
  `(individual_id, status)` for per-holder status lookups.
- `idx_token_status`: single-column for global status filtering.

**Triggers:**

- `trg_token_state_machine` (BEFORE UPDATE OF status): rejects
  illegal transitions; legal set is in `06_triggers.sql`.
- `trg_token_audit` (AFTER UPDATE): emits a TokenLifecycleEvent for
  every status change, automatically.

### `RevocationList`

Records revocations distinct from the token's own status, used for
external-facing revocation publication.

| column | type | notes |
|---|---|---|
| `revocation_id` | SERIAL PK | |
| `revoked_token_id` | INTEGER NOT NULL FK | must reference a token whose status is REVOKED, LOST, or EXPIRED (constraint enforced in `01_schema.sql`) |
| `revocation_reason` | VARCHAR(40) NOT NULL | |
| `effective_date` | TIMESTAMP NOT NULL | |
| `published_at` | TIMESTAMP | NULL means not yet published |

---

## Audit tables (constraint C1: append-only)

### `TokenLifecycleEvent`

Every state transition of an IdentityToken.

| column | type | notes |
|---|---|---|
| `event_id` | SERIAL PK | |
| `token_id` | INTEGER NOT NULL FK | |
| `actor_agency_id` | INTEGER FK | nullable (device events have no agency) |
| `event_type` | VARCHAR(20) NOT NULL | `ISSUED` \| `ACTIVATED` \| `DEACTIVATED` \| `DEVICE_BOUND` \| `DEVICE_REVOKED` \| `REVOKED` \| `LOST` \| `EXPIRED` \| `REPLACED` |
| `event_timestamp` | TIMESTAMP NOT NULL DEFAULT now() | |
| `reason_code` | VARCHAR(60) | |
| `latitude`, `longitude` | DOUBLE PRECISION | nullable |

**Trigger:** `trg_lifecycle_append_only` (BEFORE UPDATE OR DELETE)
raises `insufficient_privilege`. Constraint C1.

Written only by `uc1_issue_and_activate`, `uc5_bind_device`, `uc_bulk_issue` and the `audit_token_state_change` trigger, all `SECURITY DEFINER`; the application role holds `SELECT` only, on the parent and on every partition (1.0.0-rc.40).

### `VerificationEvent`

Every verification attempt.

| column | type | notes |
|---|---|---|
| `event_id` | SERIAL PK | |
| `token_id` | INTEGER FK | **NULLABLE**: must be NULL for ZERO_KNOWLEDGE; constraint C2 |
| `requesting_agency_id` | INTEGER NOT NULL FK | |
| `context_id` | INTEGER NOT NULL FK | |
| `event_timestamp` | TIMESTAMP NOT NULL DEFAULT now() | |
| `outcome` | VARCHAR(20) NOT NULL | `SUCCESS` \| `FAILURE` \| `EXPIRED` \| `UNAUTHORIZED` |
| `disclosure_level` | VARCHAR(20) NOT NULL | `ZERO_KNOWLEDGE` \| `SELECTIVE` \| `FULL` |
| `proof_commitment` | VARCHAR(128) | ZK commitment hash |
| `requestor_location` | VARCHAR(200) | |
| `latitude`, `longitude` | DOUBLE PRECISION | nullable |

**CHECK constraint** `chk_disclosure_token_consistency`:
- `ZERO_KNOWLEDGE` → `token_id IS NULL`
- `FULL` → `token_id IS NOT NULL`
- `SELECTIVE`: either is permitted

**Trigger:** `trg_verification_append_only` (BEFORE UPDATE OR DELETE)
raises `insufficient_privilege`. Constraint C1.

**Trigger:** `trg_verification_success_rules` (BEFORE INSERT, 2026-10-02) refuses a `SUCCESS`
naming a credential unless the credential is `ACTIVE` and not past its expiration date, is
permitted in the context (`TokenPermission`), and the requesting agency is its issuer or holds
a live attestation toward the issuer for the context. Every session but the table owner's.

---

### `ExchangeReceiptLog` (constraint C1: append-only; roadmap P8.2c)

The exchange-receipt transparency log. A receipt itself is never retained
(evidence without retention); at mint time only its SHA3-256, a commitment
that reveals nothing, is appended here (`seq`, `receipt_hash`, `minted_at`;
`chk_receipt_log_hash` admits nothing but a 64-hex digest). The app publishes
the sequence as a second RFC-6962 log (`/api/v1/transparency/receipts/*`) with
per-receipt inclusion evidence (`/api/v1/exchange-receipt/inclusion/<hash>`), so
the SET of receipts is provably append-only and independently monitorable.
Strictly append-only by trigger (`trg_receipt_log_append_only`, no carve-out)
and by privilege (`polaris_app` may INSERT, never UPDATE or DELETE).

### `HolderKeyEvent`

P9.1 (v9.349, migration 010). The append-only register of HOLDER key events: which holder
public key is bound to which credential, from which instant, as `bound`, `rotated` or
`revoked`. `HolderKeyCurrent` derives the key in force per credential.

Polaris was issuer-centric until this version: a holder held a credential, not a key pair, so
presenting the file was the whole of the proof. This register is the missing primitive, and it
holds a PUBLIC key and an instant only. The private key lives on the holder's device and never
reaches the database. The first binding is authenticated by POSSESSION of the credential; a
rotation or revocation by the live key's signature over `polaris-holder-key-change/1`
(WIRE-SPEC 3.15). The register is written only through `uc_record_holder_key_event`, which
sets each event's instant and keeps `bound`, `rotated` and `revoked` in order for a live
credential.

Append-only by `trg_holder_key_append_only` and by privilege: a binding that could be updated
or deleted would let an operator replace the holder. A rotation is a new event; the previous
key simply stops being current. A hash index serves the key lookup, since an ML-DSA-65 public
key is 3904 hex characters and exceeds a btree row.

Constitutional note: a key the holder controls is also a key the holder can be compelled to
use. The holder proof signed with this key covers the credential, the context, the verifier's
nonce and the instant, and deliberately NOT the presented code, so a coerced presentation stays
byte-indistinguishable from a consenting one.

`chk_holder_key_algorithm` confines `algorithm` to `ML-DSA-65` and `ML-DSA-87` (2026-09-24); the route's allowlist had been the only guard, and with it removed the issuer signed a binding naming a classical algorithm.

### `TimestampLog` (constraint C1: append-only; roadmap P8.5b)

The timestamp transparency log (v9.341). `seq BIGSERIAL PRIMARY KEY`, `timestamp_hash CHAR(64)
UNIQUE` (CHECK-constrained to lowercase SHA3-256 hex), `anchored_at TIMESTAMP`. One row per
ANCHORED timestamp, and only when the caller asked for the anchor: the timestamp authority keeps
no per-request record otherwise. The row holds only the timestamp's SHA3-256 (the timestamp is
never retained; no document, no requester). Published as an RFC-6962 log
(`/api/v1/transparency/timestamps/*`), strictly append-only by trigger and by privilege, so a
timestamp backdated under a stolen authority key is one absent from every witnessed head of its
claimed era. Migration 007.

### `ChainAnchor` (constraint C1: append-only; decision 013)

The record of each checkpoint of the transparency logs committed to a public chain (2026-10-04).
`anchor_id SERIAL PRIMARY KEY`, `checkpoint BYTEA` (the canonical JSON of the three logs' signed
tree heads, exactly the bytes hashed), `checkpoint_sha256 CHAR(64) UNIQUE` (derived by
`chk_chain_anchor_digest`, never asserted), `chain` (`BITCOIN`) and `method` (`OPENTIMESTAMPS`),
`proof BYTEA` (the OpenTimestamps proof), `block_height`, `block_header_hex` (the raw 80-byte
header), `recorded_at`, `recorded_by`. Written only by the schema owner (`polaris-id
anchor-record`, after the proof verifies); the application role reads it and publishes it at
`/api/v1/transparency/anchors`. The row is not the evidence: a verifier rereads the proof against
block headers it reads itself. No personal data. Migration 2026-10-04-001.

### `BackupEvent` (constraint C1: append-only; lab record 017)

The record of backups that completed and of dumps whose contents were verified (2026-10-07). `event_id
BIGSERIAL PRIMARY KEY`, `kind` (`dump`: a pg_dump tarball from `polaris-backup.sh`; `pgbackrest`: a
pgBackRest backup; `dump-verified`: `polaris-backup.sh --verify-latest` extracted the newest dump and
checked it against its manifest), `completed_at`, `location` (where it went, a path or a repository label, never a credential),
`detail`, `recorded_by`. Written by the schema owner from the backup scripts, after the backup
itself succeeded; the application role reads the newest per kind for `/metrics`, where
PolarisBackupStale pages when no backup has completed for 26 hours. No personal data. Migration
2026-10-07-001.

### `RestoreRecord` (constraint C1: append-only; lab record 017)

Each reconciliation after a restore to an earlier point (2026-10-07). `restore_id BIGSERIAL PRIMARY
KEY`, `target_time` (the point restored to), `archive_end` (the newest change the copy of the archive's
end held; later than `target_time` by CHECK), `recorded_at`, `operator`, `outcome` (`reconciled`:
nothing its registry calls a withdrawal is looser than at the archive's end, apart from what was
excluded; `incomplete`: something still is), `report` (JSONB: the identifiers retired, the withdrawals
re-applied, excluded with the reason, or still open with their remedy, the grants not re-made, the
records lost per table), `recorded_by`. Written by the schema owner from
`scripts/polaris-reconcile-restore.py`; the application role reads it and cannot write it. No personal
data. Migration 2026-10-07-002.

### `ExchangeNonce` (constraint C1: append-only; roadmap P8.2d)

The exchange gateway's replay register. Before forwarding a signed exchange
envelope, the gateway consumes `(requester_key_hash, nonce)` here -- the
SHA3-256 of the requester's key and the nonce the envelope carries -- so an
identical envelope replayed to any worker hits the primary key and is refused
(`409`), and a request is never delivered twice. No body, no person. Strictly
append-only by trigger (`trg_exchange_nonce_append_only`: a consumed nonce must
never be un-consumed) and by privilege, exactly like `ZkVerificationNonce`.

### `AuthCodeConsumed` (constraint C1: append-only; roadmap P8.4)

The single-use register for one-time values. The auth broker's authorization
codes and, since 2026-09-28, the OpenID4VCI pre-authorized codes, access tokens
and nonces (domain-separated by kind) are stateless encrypted blobs; each is spent
here as its SHA3-256 before it is honoured, so a value is single-use across every
worker (a replay hits the primary key: `invalid_grant`, `invalid_token` or
`invalid_nonce`). Only the hash and the instant it was spent (`consumed_at`) are
kept -- no subject, no relying party -- so the register holds no record of who
authenticated, or received a wallet copy, where. Until 2026-09-28 this page said
no instant was kept; the table has always kept `consumed_at`, and the auth-broker
check allows the hash and the instant only. Strictly append-only by trigger
(`trg_auth_code_append_only`) and by privilege.

The relying party's registered auth-broker policy (v9.336, migration 006) lives on
`RelyingParty` as `require_zk`, `required_enrollment` (CHECK-constrained to the enrollment
vocabulary) and `required_context_id` (a foreign key to `VerificationContext`): the authorize
route applies it and lets a holder-side request add a requirement, never remove one.

### `CredentialCopy` (constraint C1: append-only; lab/strategy/005)

The wallet copy record ([oid4vci-issuer.md](../design/oid4vci-issuer.md)). A wallet copy
is an SD-JWT VC of a credential, issued over OpenID4VCI and signed ES256 under the issuing
agency's certificate: a classical credential, governed by this record. One row per copy,
written only by `uc_issue_credential_copy`, a SECURITY DEFINER function that refuses a
credential that is not ACTIVE, or one another agency issued, and caps a copy's life at
thirty days. The application role reads the table and cannot write, edit or remove a row.

A copy's place in a Token Status List is `(agency_id, list_day, list_no, status_index)`:
one list per agency per day per list number, 2^20 slots, with `list_no = copy_id / 2^19` so
no list is more than half full. The index is random, never the credential id.
`credential_copy_valid_indexes` returns the indexes of one list that read VALID (credential
ACTIVE, copy unexpired); every other index is published as revoked. No holder key is kept.
`copy_id` is 64-bit because the capacity model's monthly-renewal case would exhaust a 32-bit
id in about six months. Strictly append-only by trigger (`trg_credential_copy_append_only`)
and by privilege.

### `AuthorityKeyEvent` (constraint C1: append-only; roadmap P8.7b)

The authority key register. Every event in an authority key's life is an
append-only row: `registered`, `retired` (an orderly rotation), `compromised`
(untrusted from an `effective_at` that may predate the discovery). The view
`AuthorityKeyCurrent` derives each key's status (compromised over retired over
active) with the instants each took effect; the signed trust list
(`/api/v1/trust-list/<id>`) publishes it, and the federation manifest and the
registry report real statuses from it. Transitions are one-way by construction;
append-only by trigger (`trg_authority_key_event_append_only`) and by privilege.

`chk_authority_key_algorithm` confines `algorithm` to `ML-DSA-65` and `ML-DSA-87` (2026-09-24), the value the trust list publishes for relying parties to verify under.

## Operational tables

### `AuthAuditLog`

| column | type |
|---|---|
| `auth_id` | SERIAL PK |
| `username` | VARCHAR(64) NOT NULL FK |
| `event_type` | VARCHAR(20) NOT NULL: `LOGIN_SUCCESS` \| `LOGIN_FAIL` \| `LOGOUT` |
| `ip_address` | INET |
| `event_timestamp` | TIMESTAMP NOT NULL DEFAULT now() |
| `extra` | JSONB |

### `OperatorSession`

The server-side registry of operator web sessions, added by migration
`2026-09-01-001-operator-session`. One row per login; consulted on every
authenticated request by `security.validate_session`. Working state, not
audit-of-record: it is updated in place and purged 30 days after last
activity, while every eviction, expiry, and policy denial it causes is
written to `AuthAuditLog`.

| column | type | notes |
|---|---|---|
| `session_id` | VARCHAR(64) PK | 32 random bytes as hex; carried in the signed cookie as `sid` |
| `user_id` | INTEGER NOT NULL FK AppUser | ON DELETE NO ACTION |
| `role` | VARCHAR(20) NOT NULL | `admin` \| `operator` \| `auditor` at login |
| `client_ip` | VARCHAR(45) | proxy-aware client address at login |
| `created_at` / `last_seen_at` | TIMESTAMPTZ NOT NULL | `last_seen_at` touched at most once a minute |
| `revoked_at` / `revoke_reason` | TIMESTAMPTZ / VARCHAR(20) | co-NULL; reason in `logout`, `evicted`, `idle`, `deactivated`, `network_policy`, `password_changed`, `operator`, `role_changed` (1.0.0-rc.13), `agency_changed` (1.0.0-rc.44: the account's authority binding changed while the session was live) |

---

### `OperatorWebauthnCredential` (migration-added)

One row per WebAuthn credential enrolled by an operator account
(`user_id` references `AppUser`). Holds the credential id, the public
key, the signature counter (checked non-negative, so a cloned
authenticator that replays an old counter is detected), the transports,
the attestation format and AAGUID the attestation policy evaluated at
enrollment, a device label, and the enrollment and last-use timestamps.
Added by migration `2026-05-14-002-operator-webauthn`.

### `AuditAccessLog` (migration-added; constraint C1: append-only)

The meta-audit: who read which audit table, with what filter, and how
many rows came back. `accessed_table` is CHECKed to the four audit
surfaces (`TokenLifecycleEvent`, `VerificationEvent`, `AuthAuditLog`,
`DuressEvent`). Append-only by trigger (`trg_audit_access_append_only`).
Added by migration `2026-05-15-003-audit-access-log`.

### `IndividualErasureEvent` (constraint C1: append-only)

One row per right-to-erasure pseudonymization performed through
`uc_pseudonymize_individual`: the individual, the pseudonym assigned,
the operator who did it, a non-empty reason, and the timestamp. It
records who, when and why, never the prior name. Append-only by trigger
(`trg_erasure_append_only`).

### `ZkVerificationNonce`

The single-use nonce store behind `/api/zk/verify`. A verified proof
consumes `(epoch_id, context_id, nonce)`; a replay of the same bundle
hits the primary key and is rejected. Holds no token or holder data.

### `PopulationCount` (lab/strategy/008)

Exact counts by issuing authority, for pages that must cost the same at any
population: credentials by status (`facet` `credential_status`, `item` a
status) and live signatures on active credentials by algorithm (`facet`
`live_signature`, `item` an algorithm id). One row per authority and item,
whatever the population. Folded from `PopulationCountDelta` by
`uc_fold_population_counts()`; a reader sums both, so a count is exact
whether or not the latest changes are folded. `uc_rebuild_population_counts()`
recounts from the tables under a SHARE lock, owner-only. Row-level security
scopes it by authority like `IdentityToken`; the application role reads it and
writes neither table.

### `PopulationCountDelta` (lab/strategy/008)

The signed changes to `PopulationCount` not yet folded in. Statement triggers on
`IdentityToken` and `TokenSignature` append each statement's net change (the
rows it removed counted negative, the rows it left positive), so writers only
append and never wait on, or deadlock over, a counter row. A fold deletes what
it moves into the totals.

### `EnrollmentCurrent` (lab/strategy/008, step 4)

Each person's latest enrolment status beside their jurisdiction: the row
`IndividualCurrentEnrollment` derives from every event, kept instead of derived. A trigger
on `EnrollmentStatusEvent` applies each event that is newer, in the view's order
`(event_timestamp, event_id)`, so an event recorded late with an earlier stamp does not
displace a later one; a trigger on `Individual` follows a change of jurisdiction. A person's
row is made by their first event, in the transaction that creates them. Written only by the
owner's triggers and `uc_rebuild_enrollment_counts()`. The application role cannot read it: the
summary needs only the totals, and the per-person status stays behind the view, as
[tiered enrollment](../design/tiered-enrollment.md) means it to.

### `EnrollmentCount` (lab/strategy/008, step 4)

People by jurisdiction and enrolment status, exact at any population, for the enrolment
summary (`civic_enrollment_summary`). Folded from `EnrollmentCountDelta` by
`uc_fold_enrollment_counts()`; a reader sums both. `uc_rebuild_enrollment_counts()` rebuilds
it and `EnrollmentCurrent` from `Individual` and the events under a SHARE lock, owner-only.
Persons belong to no authority, so it carries no row-level security.

### `EnrollmentCountDelta` (lab/strategy/008, step 4)

The signed changes to `EnrollmentCount` not yet folded in, appended by a row trigger on
`EnrollmentCurrent`: one for a person's first row, two for a change of status or
jurisdiction.

### `VerificationRollup` (lab/strategy/009, step 4)

Verifications by hour, requesting authority, context, outcome, disclosure level and the
verified credential's algorithm (`algorithm_id`, read when the verification is recorded; 0 when
it named none), with a count. What the Atlas reads, at a cost that follows the hours a window
spans and the authorities and contexts active in them, never the population. No column names a
person, a credential or a place, and none holds a coordinate: a cell counting one event, with
the sum of its latitudes, would give back where it happened. The finest time it records is the
hour. Folded from `VerificationRollupDelta` by `uc_fold_activity_rollups()`; a reader sums both.
`uc_archive_purge` folds and then deletes the hours wholly before its verification cutoff.
`uc_rebuild_activity_rollups()` recounts from the events under a SHARE lock, owner-only, keeping
the hours and days a recorded purge cut through. Row-level security scopes it by requesting
authority like `VerificationEvent`; the application role reads it and writes none of the six.

### `VerificationRollupDaily` (lab/strategy/009, step 4)

`VerificationRollup` by day, for windows longer than a week. Kept after a purge, as the
system's statistics: they say nothing finer than a day.

### `VerificationRollupDelta` (lab/strategy/009, step 4)

The verification counts not yet folded in. A statement trigger on `VerificationEvent` appends
one row per hour and cell each statement touches, so recording a verification appends one row
and a writer never waits on a counter row. A fold deletes what it moves into both totals.

### `LifecycleRollup`, `LifecycleRollupDaily`, `LifecycleRollupDelta` (lab/strategy/009, step 4)

The same for `TokenLifecycleEvent`: transitions by hour (and by day), acting authority and
event type. `actor_agency_id` 0 is a transition no authority made (the system's or the holder's
device), which the event table records as NULL and a primary key cannot hold; row-level
security leaves those visible to every operator, as the event table's policy does.

### `BulkEnrollmentBatch` (roadmap P2.4)

One row per population import: the issuing agency, the algorithm, an
optional note, and (once issued) `issued_at` and `rows_issued`. A batch
is one agency under one algorithm, which is what lets `uc_bulk_issue`
authorize the whole import once. A batch whose `issued_at` is set is
refused a second issue.

### `BulkEnrollmentStaging` (roadmap P2.4)

One row per person to enroll, carrying the same fields a single
issuance takes plus scratch columns (`individual_id`, `token_id`) the
procedure fills in. `COPY` loads it; `uc_bulk_issue` reads it and
issues the batch set-based through the full constraint set. `batch_id`
references the batch but does not cascade (staging is cleaned
explicitly, never swept by a parent delete). A staged `individual_id`
left NULL is a new person; set, it correlates a re-card to an existing
one, which is what makes C3 reachable across a batch.

## Records & substrate tables

### `DeviceBinding`

Hardware-token binding records (UC-5). One row per device bound to
a token, phone, watch, tablet, with `binding_method` ∈
{SECURE_ENCLAVE, TITAN_SECURITY, TRUSTED_PLATFORM_MODULE}.

### `BlockchainAnchor`

Optional anchoring of tokens with per-token DID + commitment hash.
`ledger_network` enum restricted to chains with credible post-quantum
migration paths (ALGORAND_PQ, HYPERLEDGER_INDY, CUSTOM_LATTICE). One
row per anchored token. As of v8.21 / R10-2 / M2-2, extended with
`batch_id` (FK to `AnchorBatch`) and `merkle_proof` (JSONB), with a
co-NULL CHECK constraint: pending anchors carry NULL, batched
anchors carry both.

### `AnchorBatch`

Per-batch Merkle commitment of `BlockchainAnchor` leaves. One row per
`close_anchor_batch` invocation. The Polaris schema is the off-chain
audit-of-record (see `docs/design/audit-of-record.md`); append-only via
`trg_anchor_batch_append_only`. `committed_to_chain` /
`external_chain` / `external_chain_tx` are operator-set future-fields
for the eventual external-PQ-ledger integration. See
`docs/design/anchoring.md`.

### `DuressEvent`

Duress audit-of-record (PDF §9.5). Each row is a
detected duress signal: the holder typed their secondary duress code (a Werkzeug scrypt
hash stored in `IdentityToken.duress_code_hash`) under coercion,
and the verification flow silently fired this alert while the
coercer-visible response page proceeded identically. Append-only
via `reject_audit_modification` trigger.

The `oob_channel` field is the v1/v2 future-field: v1 ships with
`'AUDIT_TABLE'` only; v2 production would integrate SMS/Slack/SIEM.
The `oob_notified_at` field stays NULL until a responder
acknowledges the alert.

R6 anti-revealing posture: the `/verifications` operator dashboard
does NOT join to `DuressEvent`. Only admins/auditors with explicit
access (via `/duress` or `/api/duress/events`, each recording the read
in `AuditAccessLog`) can see duress events; the SQL console cannot read
the table. See `docs/design/duress-codes.md`.

### `TokenStateEpoch`

Per-epoch Merkle commitment over the active-token set. Append-only via
`enforce_epoch_immutability`: once an epoch is closed, its
`merkle_root` cannot change because every ZK proof issued against it
depends on its immutability. The `valid_until` field bounds proof
validity; the verifier checks this before accepting a proof. The
Merkle root is a Poseidon hash (not SHA3-256, because Poseidon is
SNARK-friendly for the Plonky2 circuit). See `docs/design/zk-snark.md`.

### `TokenStateEpochLeaf`

Per-token witness within an epoch. Each row stores the
(epoch_id, token_id, leaf_hash, proof_path) tuple: the prover
reads its row to generate a ZK proof. Append-only (inherits
`reject_audit_modification`). Unique on (epoch_id, token_id): one
witness per token per epoch. v1 stores `proof_path` in plaintext;
v2 would encrypt under the holder's key. See `docs/design/zk-snark.md`.

### `AgencyTrustAttestation`

Federation trust graph: directional edges of the form "verifying
agency V accepts issuing agency I for context C, valid until D." The
verification flow consults this table when V ≠ I; same-agency
verification is implicit and requires no row. NO transitive trust:
the lookup is single-row, not transitive-closure (R1 audit
refinement).

An audit-of-record: append-only via
`enforce_attestation_immutability`, with bounded mutation limited to
the `(revocation_date, revocation_reason)` pair (set together
one-way, never un-set). Three CHECK constraints:
- `attestation_no_self_attestation`: same-agency rows rejected
- `attestation_validity_floor`: `valid_until > attested_date::DATE`
- `attestation_revocation_consistency`: fields move together;
  revocation_reason ≥ 8 chars

A partial unique index on `(attesting, attested, context_id) WHERE
revocation_date IS NULL` enforces "at most one active attestation per
triple" and serves the read path. Revoked rows fall out of the index
and the audit trail accumulates. v1 ships with operator-logged
attestations (`signed_by AppUser`); v2 path is cryptographic
agency-signed attestations (left out of v8.22 by design: see
`docs/design/federation.md`'s "v1 vs v2 split").

### `IssuerDiscretionPolicy`

Per-agency overrides for the rolling-window revocation rate cap
enforced by `uc8_revoke_token`. Absence of a row for an agency
inherits the system-wide defaults (5.00% / 30 days), set as
`ALTER DATABASE` GUCs in `09_grants.sql`. Three CHECK constraints:
`max_revoke_percent` in (0, 100], `window_days` in [1, 365], and
a `justification` length floor of 20 characters so any loosening
is auditable from the row alone. Implements the PDF §9
*"constitutional limits on issuer discretion"* leg of the
issuer-trust-concentration triad. See `docs/design/issuer-discretion.md`.

Since v9.426 the table keeps its history: `policy_id` is the primary key,
`superseded_at` marks a bound that has been replaced, and
`uq_effective_discretion_policy` (a partial unique index `WHERE superseded_at
IS NULL`) allows exactly one bound in force per agency, which is the row
`uc8_revoke_token` reads. Changing a bound supersedes the live row and appends
a new one; `trg_discretion_policy_immutable` refuses an UPDATE of any decided
field and refuses DELETE outright, and superseding is one-way. Before that,
`agency_id` was the primary key, so raising an agency's ceiling from 5% to 80%
destroyed the baseline, who set it, when, and the stated reason, while this page
and `SECURITY-CONTROLS.md` both said any loosening was auditable. Set with
`polaris-id discretion-set`, read with `discretion-show --history`; migration
`2026-09-12-001-discretion-policy-history`.

### `RelyingPartyEvent`

Append-only record of every decision about an outside relying party (v9.425):
`REGISTERED`, `POLICY_CHANGED`, `ENABLED`, `DISABLED`, `RATE_LIMIT_CHANGED`,
`SECRET_ROTATED`, `RENAMED`, `SCOPE_CHANGED`. One row per changed field, with the
before and after as text so the row reads without joining back to a table whose
current value is by definition no longer what it was.

Written by the `trg_relying_party_audited` trigger from the row diff, not by the
caller: a change made in psql is recorded on the same terms as one made through
`polaris rp-policy`. `_rp_weakens` holds one rule per field and is asked both per
field, to stamp `weakened`, and per statement, to decide whether a justification is
required.

`weakened` is three-valued since v9.448, on the terms `AgencyEvent.widened` set in
v9.440. TRUE: the change reduced what the party must satisfy, or gave it a capability
it did not hold. FALSE: it granted nothing. NULL: the change moved the party's reach
SIDEWAYS and no ordering ranks the two positions. The assessor's filter is therefore
`weakened IS NOT FALSE`, which is what `polaris rp-history --weakened-only` runs.

Three corrections went in together, all found by running them against a loaded
database rather than by reading the rule:

- **`scope` was ranked by string length.** Measured: `'authenticate'` to `'verify'`
  gives the party the verify capability it did not hold and the length goes *down*, so
  a widening was recorded as harmless and needed no reason. Scope is rankable, by set
  containment: the question is whether the new set holds anything the old did not.
- **`required_enrollment` and `required_context_id` were FALSE on a swap.**
  `/api/v1/auth/authorize` compares `enrollment != required` exactly, so each value
  names one mutually exclusive population; contexts are likewise unordered. Neither
  FALSE nor TRUE is true of a swap, so it is NULL.
- **The gate asked a bare truth test.** `NULL AND TRUE` is NULL, not TRUE, so once the
  predicate could return NULL an unrankable change passed with no reason at all, and so
  did the `ELSE NULL` case that exists precisely so a field nobody classified cannot
  default to harmless. The gate asks `IS NOT FALSE`. A weakening with no stated reason of at
least 20 characters is refused by the database, the same floor `AgencyQuota` has
held since v9.190; a tightening needs none.

`actor` is whatever the application declared for the transaction and may be absent;
`db_role` defaults to `session_user` and never is, so no event is anonymous.
`client_id` is denormalised here and immutable on `RelyingParty`, because editing it
would silently re-attribute every event recorded against that credential.
`last_used_at` is deliberately not recorded: the app writes it on every API call.

Deliberately **not** a foreign key to `RelyingParty`. A contract ends and the party
row goes; the record of what was decided about it has to outlive it, which a
restrictive key would forbid and a cascading one would erase. Before v9.425,
registering a party, turning off its zero-knowledge step-up, and disabling it all
wrote nothing anywhere. Pinned by `check_relying_party_decisions_cannot_be_silent`
and `TestRelyingPartyDecisionsAreRecorded`; migration
`2026-09-11-018-relying-party-events`.

A direct `INSERT` is refused, the owner's included, and `db_role` is always the session's own. The recorder runs as the table's owner, and the application role holds no `INSERT`, `UPDATE` or `DELETE` on this table (migration `2026-12-23-020-rules-rest-on-the-schemas-own-objects`).

### `AgencyEvent`

Append-only record of every decision about an issuing authority (v9.440):
`CREATED`, `RENAMED`, `LEVEL_CHANGED`, `TYPE_CHANGED`,
`JURISDICTION_CHANGED`, `SIGNING_KEY_CHANGED`. One row per changed field, with the before and after as
text, on the same terms as `RelyingPartyEvent`: the row reads without joining
back to a table whose current value is by definition no longer what it was.

Written by the `trg_agency_audited` trigger from the row diff, not by the caller.
`name` is denormalised onto the event so a renamed authority's history still reads
as what it was called at the time.

`widened` is three-valued, and that is the point of it. TRUE means the change
strictly increased what the authority may do: creation where there was none, or a
rise in `authorization_level`. FALSE means it granted nothing, which is a rename or
a fall in level. NULL means the change moved the authority's SCOPE, its
`jurisdiction` or its `agency_type`, and the database will not guess which way.
`authorization_level` is an integer and can be compared; `jurisdiction` is free
text, and no comparison SQL has makes `'US'` greater than `'US-ZZ'`.

So the assessor's filter is `widened IS NOT FALSE`, which is what
`polaris-id agency-history --widened-only` runs. Recording a rescope as FALSE would
let a county office become a national issuer without appearing in the list of
changes that gave an authority more reach. Recording it TRUE would put a claim in
the record that nothing checked, and would flag a genuine correction as a grant.

A creation, a rise in level and a rescope each need a stated reason of at least 20
characters or the database refuses the statement, the floor `AgencyQuota` has held
since v9.190 and `RelyingParty` since v9.425. A rename or a fall in level needs
none.

DELETE on `Agency` is refused outright rather than recorded. An authority with
issued tokens behind it cannot be made never to have existed, and a
`ON DELETE`-recorded row would be an epitaph for a hierarchy that is still
standing in the token table.

Deliberately **not** a foreign key to `Agency`, for the reason `RelyingPartyEvent`
is not one to `RelyingParty`. Before v9.440, `Agency` carried no trigger at all:
creating an authority wrote nothing anywhere, and an authority could be renamed
and have its `authorization_level` raised from 3 to 5 in silence, while
`polaris-id` had no command for the row at the root of the hierarchy. Pinned by
`check_authority_creation_is_recorded` and `TestAuthorityChangesAreRecorded`;
migration `2026-09-12-002-agency-events`.

A direct `INSERT` is refused, the owner's included, and `db_role` is always the session's own. The recorder runs as the table's owner, and the application role holds no `INSERT`, `UPDATE` or `DELETE` on this table (migration `2026-12-23-020-rules-rest-on-the-schemas-own-objects`).

### `AppUserEvent`

Append-only record of every decision about an operator account (v9.443):
`CREATED`, `DELETED`, `RENAMED`, `ROLE_CHANGED`, `ACTIVATED`, `DEACTIVATED`,
`WEBAUTHN_DEADLINE_CHANGED`, `AGENCY_CHANGED`, `PASSWORD_CHANGED`,
`RECOVERY_CODE_CHANGED`. Written by the `trg_app_user_audited` trigger from the
row diff, never by the caller.

`AuthAuditLog` made this look covered and did not cover it. It records
`LOGIN_SUCCESS`, `ACCOUNT_CREATED`, `PASSWORD_CHANGED` and eighteen other events,
but every row there is written by the APPLICATION and only when the application
chooses to. An UPDATE in psql promoting an auditor to admin, reactivating a
disabled account, or pushing the WebAuthn deadline out by a year wrote nothing
anywhere, and the table afterwards was indistinguishable from one where it never
happened.

**It holds no secret.** A password or recovery-code change is recorded as the
FACT that it changed, with `old_value` and `new_value` left NULL.
`chk_app_user_event_no_secret` holds that at the table rather than leaving it to
the trigger, so a caller writing a row directly cannot put a hash here either: a
record of the account table is not a place to accumulate old password hashes for
somebody to attack offline.

`widened` is three-valued on the terms `AgencyEvent` set in v9.440. TRUE: the
change gave this account more than it had, which is creation, a rise in role
(auditor, operator, admin), reactivation, or a hardware-key deadline moved further
away or cleared. NULL: the account moved between authorities, which
[per-authority isolation](../design/per-authority-isolation.md) makes the boundary
on what an operator can see, and which the database cannot rank because no
ordering puts one authority above another. FALSE: it granted nothing. The
assessor's filter is `widened IS NOT FALSE`, which is what `polaris-id
user-history --widened-only` runs.

Each of those widenings needs a stated reason of at least 20 characters or the
database refuses the statement, the floor `AgencyQuota` has held since v9.190. A
demotion, a deactivation, a rename or a password change needs none.

Four columns are deliberately **not** recorded: `last_login_at`,
`failed_login_count`, `locked_until` and `created_at`. The first three are written
on every sign-in and every failed attempt, so recording them would put a row per
request into this table and bury the decisions among them. They are live state;
`AuthAuditLog` is where the sign-ins belong.

DELETE is **recorded rather than refused**, which is the deliberate difference
from `AgencyEvent`. An authority that issued credentials cannot be made never to
have existed, so `Agency` refuses deletion outright; an operator account created
by mistake before it ever acted can go. An operator who did act is already held by
the ten foreign keys that point at `AppUser`, so the database refuses that
deletion on its own without needing a rule of its own.

The recorder is an **AFTER** trigger and the gate a separate **BEFORE** one, which
is load-bearing rather than tidy. `INSERT ... ON CONFLICT DO UPDATE` fires a BEFORE
INSERT trigger SPECULATIVELY: the trigger runs, the conflict is then detected, and
the row is updated instead, but the trigger's write is not rolled back. A single
BEFORE recorder therefore logs a `CREATED` event for a row that already existed.
Five callers in this tree use that form, so this was not hypothetical: it was
measured, two `CREATED` rows for one account, before the split. `trg_app_user_guarded`
(BEFORE) refuses, `trg_app_user_audited` (AFTER) records, and both ask the same
`_app_user_widens` predicate so they cannot drift apart.

Deliberately **not** a foreign key to `AppUser`, for the reason `AgencyEvent` is
not one to `Agency`. Pinned by `check_operator_accounts_are_recorded` and
`TestAppUserChangesAreRecorded`; migration `2026-09-12-003-app-user-events`.

A direct `INSERT` is refused, the owner's included, and `db_role` is always the session's own. The recorder runs as the table's owner, and the application role holds no `INSERT`, `UPDATE` or `DELETE` on this table (migration `2026-12-23-020-rules-rest-on-the-schemas-own-objects`).

### `AgencyQuota`

Opt-in per-agency caps enforced by the `enforce_agency_quota` trigger on
every write path: `issue_per_day` (IdentityToken inserts by
`issuing_agency_id`, rolling day), `revoke_per_day` (transitions into
`REVOKED` of that agency's tokens, rolling day), `verify_per_hour`
(VerificationEvent inserts by `requesting_agency_id`, rolling hour). NULL
means no cap of that kind and no row means no caps, so an unconfigured
database behaves exactly as before. A capped write is serialized per
(kind, agency) by a transaction-scoped advisory lock, so the cap is exact
under concurrency; the (cap + 1)th write is refused with
`quota exceeded: ...` (`check_violation`), which the app answers as HTTP
429. `justification` has a 20-character floor, as for
`IssuerDiscretionPolicy`, so the row explains itself.

Since v9.424 the table keeps its history: `quota_id` is the primary key,
`superseded_at` marks a decision that has been replaced, and
`uq_effective_agency_quota` (a partial unique index `WHERE superseded_at IS
NULL`) allows exactly one cap in force per agency, which is the row
`enforce_agency_quota` reads. Changing a cap supersedes the live row and appends
a new one; `trg_agency_quota_immutable` refuses an UPDATE of any decided field
and refuses DELETE outright, and superseding is one-way. Before that the CLI
wrote `ON CONFLICT (agency_id) DO UPDATE`, so each change destroyed the previous
cap, who set it, when, and why, while this page and the table's own COMMENT both
said a cap was auditable from the row alone. Raising an agency's ceiling is
precisely the act an audit needs to see. Set with `polaris-id quota-set`, read
with `polaris-id quota-show --history`; migrations `2026-09-01-002-agency-quota`
and `2026-09-11-001-agency-quota-history`. The sibling of
`IssuerDiscretionPolicy` in what it bounds and of `RetentionPolicy` in how it
records the bound: an agency's own power, never a person's.

### `EnrollmentStatusEvent`

Append-only log of enrollment-state transitions per `Individual`.
Five-status CHECK enum (`NOT_ENROLLED`, `PENDING_ENROLLMENT`,
`ENROLLED`, `EXEMPT`, `LAPSED`). The seed trigger
`trg_seed_default_enrollment_status` emits a `NOT_ENROLLED` event
for every new `Individual` row so the default state is materialized
rather than inferred. The append-only invariant is enforced by the
extension of `reject_audit_modification` to this table. State-machine
sequencing is NOT trigger-enforced: application policy enforces
order where it matters. Implements the PDF §9 *Population coverage*
open problem; see `docs/design/tiered-enrollment.md` for the asymmetric
design rationale (EXEMPT frictionless, mass-NOT_ENROLLED enumeration
deliberate).

The companion view `IndividualCurrentEnrollment` (defined in
`03_view.sql`) returns the latest event per individual with a
`COALESCE` fallback to `NOT_ENROLLED`. The companion function
`civic_enrollment_summary(jurisdiction)` (in `07_queries.sql`)
returns per-jurisdiction × status counts only: per-individual
enumeration of `NOT_ENROLLED` is deliberately not first-class.

A direct `INSERT` is refused unless it comes from the seeding trigger or the table's owner: a person's enrollment status is the latest row. The seeding trigger runs as the owner, and the application role holds no `INSERT` on this table (migration `2026-12-23-020-rules-rest-on-the-schemas-own-objects`).

### `RecoveryRequest`

Two-phase out-of-band recovery ceremony for catastrophic token loss
(PDF §9.1). Four CHECK constraints encode the mechanism: cool-down ≥
48h (`cooldown_window_minimum`), three OOB channels required for
APPROVED (`approved_requires_three_channels`), decided_at after
cool-down (`approved_after_cooldown`), approver ≠ requester
(`approver_differs_from_requester`). The partial unique index
`uq_one_pending_recovery_per_individual` (in `02_indexes.sql`)
enforces at most one PENDING per individual at a time.

Implements PDF §9.1; the third leg of the *"schema doesn't
weaponize itself against the holder"* triad alongside R11-4 (entry)
and R11-6 (exit). The procedure `uc9_complete_recovery` enforces
admin-only completion (operator initiates, admin decides) and uses
`pg_advisory_xact_lock` on `claimed_individual_id` for C9
correctness. See `docs/design/recovery-ceremony.md` for the adversary
walk and the administrative window.

### `TokenSignature`

M:N resolution of `IdentityToken → signature`. A token can carry
signatures from multiple algorithms during a cryptographic-migration
window. `IdentityToken.algorithm_id` is preserved as "originally
issued under" audit metadata; verification reads from
`TokenSignature`. Two triggers enforce the invariants:
`enforce_token_has_active_signature` (every token has ≥ 1
non-deprecated signature at all times) and
`enforce_token_signature_immutability` (write-once except for
one-way `deprecation_date`: NULL → timestamp allowed; un-set or
backdate forbidden).

UNIQUE composite key `(token_id, algorithm_id)` blocks
duplicate-algorithm migrations on a token. The
`uc6_migrate_algorithm` procedure is the single sanctioned path;
it serializes per-token via `pg_advisory_xact_lock`. The partial
index `idx_token_signature_active (token_id) WHERE
deprecation_date IS NULL` keeps verification O(1) effectively even
as the deprecated-history accumulates indefinitely.

Implements PDF §9.4 multi-signature transitional state. Closes the
cryptographic-diversity leg of the issuer-trust-concentration triad
(alongside R11-6 = constitutional limits ✅ and M2-8 = federation,
open). See `docs/design/multi-sig-migration.md` for the adversary
walk and the verification consistency model.

---

## Junction tables

### `AgencyAlgorithmAuth`

Resolves the M:N AUTHORIZED relationship between Agency and
CryptographicAlgorithm. Composite PK (`agency_id`, `algorithm_id`).
`authorization_type` ∈ {ISSUE, VERIFY, BOTH}.

### `TokenPermission`

Resolves the M:N relationship between IdentityToken and
VerificationContext. Composite PK (`token_id`, `context_id`).
Controls which contexts a token is permitted in: a context's ZK epoch
snapshots only its permitted tokens, `/api/v1/auth/authorize` signs only a
permitted context, and the operator's verification form records a
`SUCCESS` only in one (a presentation outside them is `UNAUTHORIZED`).
`permission_level` is recorded and shown; no rule reads it.

---

## Database functions (`11_atlas.sql`)

These are STABLE functions (no side effects) that drive the Atlas API. Each sums the
activity rollups (`VerificationRollup`, `LifecycleRollup` and their daily and delta tables) and
none reads an event table, so each costs the hours a window spans at any population
([lab/strategy/009](../../lab/strategy/009-atlas-athena-rework.md), step 4). Constraint C8: the
routes cap every caller-chosen count before it reaches them.

| function | returns | purpose |
|---|---|---|
| `atlas_verification_cells`, `atlas_lifecycle_cells` | TABLE | a window's rollup rows, hourly or daily, with the counts not yet folded |
| `atlas_verification_matching`, `atlas_lifecycle_matching` | TABLE | those cells under the filters |
| `atlas_verification_combos`, `atlas_lifecycle_combos` | TABLE | the window summed over its hours, names joined |
| `atlas_stats(...)` | row | the headline counts |
| `atlas_volume_series(...)` | TABLE | volume per bucket |
| `atlas_breakdown(...)` | TABLE | counts by one dimension |
| `atlas_crosstab(...)` | TABLE | a dimension by a fixed one |
| `atlas_heatmap(...)` | TABLE | weekday by hour |
| `atlas_series_stacked(...)` | TABLE | volume per bucket by the top six categories |
| `atlas_agency_facet(...)` | TABLE | authorities by name, with counts |
| `atlas_geo_jurisdictions(...)` | TABLE | counts per jurisdiction |
| `atlas_bucket(...)` | timestamp | the start of a series bucket |

The readers take the window's start, whether it reads days, and the filters (`outcomes`,
`disclosure`, one context, one authority); the routes withhold every count below five.

---

## Archive audit tables

### `LifecycleArchiveCheckpoint`

Audit-of-record for archive-then-delete purges (the
constitutional carve-out for deleting audit rows from hot storage
once archived). Every successful `uc_archive_purge()` invocation
appends exactly one row here.

```
checkpoint_id              BIGSERIAL PRIMARY KEY
purged_at                  TIMESTAMPTZ  NOT NULL DEFAULT now()
cutoff_timestamp           TIMESTAMPTZ  NOT NULL  -- older-than threshold for the purge
archive_uri                VARCHAR(512) NOT NULL  -- operator-set; opaque to the schema
archive_sha256             VARCHAR(64)  NOT NULL  -- 64-char hex; CHECK-enforced
actor_user_id              INTEGER      NOT NULL  -- AppUser.user_id (must have role='admin')
rows_purged_lifecycle      INTEGER      NOT NULL DEFAULT 0
rows_purged_verification   INTEGER      NOT NULL DEFAULT 0
rows_purged_enrollment     INTEGER      NOT NULL DEFAULT 0
rows_purged_authaudit      INTEGER      NOT NULL DEFAULT 0
rows_purged_anchorbatch    INTEGER      NOT NULL DEFAULT 0    -- always 0 in v8.87 (Phase 2c)
rows_purged_attestation    INTEGER      NOT NULL DEFAULT 0    -- always 0 in v8.87 (Phase 2c)
rows_purged_duress         INTEGER      NOT NULL DEFAULT 0    -- always 0 in v8.87 (Phase 2c)
rows_purged_total          INTEGER      NOT NULL DEFAULT 0
cutoff_source              VARCHAR(6)   NOT NULL DEFAULT 'FLAG'   -- FLAG | POLICY (v9.235)
jurisdiction               VARCHAR(10)                            -- the policy set used
cutoff_lifecycle           TIMESTAMPTZ                            -- what actually applied,
cutoff_verification        TIMESTAMPTZ                            -- per class; NULL on rows
cutoff_enrollment          TIMESTAMPTZ                            -- written before v9.235,
cutoff_authaudit           TIMESTAMPTZ                            -- where the scalar was all

CHECK (cutoff_source IN ('FLAG','POLICY'))     -- cutoff_source_known
CHECK (archive_sha256 ~ '^[0-9a-fA-F]{64}$')   -- archive_sha256_is_hex
CHECK (cutoff_timestamp <= now())              -- cutoff_in_past
CHECK (rows_purged_total >= 0)                 -- rows_purged_total_nonneg
```

**Append-only at full strictness (G30).** The trigger
`trg_checkpoint_append_only` (function:
`reject_checkpoint_modification`) rejects every UPDATE and
DELETE unconditionally: no GUC carve-out applies at this layer
because the checkpoint chain IS the audit-of-record for the
deletion carve-out.

**Privacy claim preserved** (`docs/operator/PRIVACY.md` §
Append-only audit): any purge produces an append-only checkpoint
row, so attempted tidying still leaves a permanent record.

**Per-class cutoffs (v9.235).** A retention schedule that keeps the
civic record longer than operational history produces a purge with
more than one horizon, and one scalar cannot describe it. `POLICY`
rows carry the four cutoffs that applied; `FLAG` rows are a single
cutoff applied to every class. See
[design/retention.md](../design/retention.md).

### `RetentionPolicy` (constraint C1: append-only)

The retention decision, as data. One effective row per
(`table_class`, `jurisdiction`); a NULL jurisdiction is the deployment
default. Before v9.234 the retention window was whatever the operator
typed at the purge, and nothing recorded who decided it or why.

```
policy_id        BIGSERIAL   PRIMARY KEY
table_class      VARCHAR(24) NOT NULL   -- TOKEN_LIFECYCLE | VERIFICATION | ENROLLMENT | AUTH_AUDIT
jurisdiction     VARCHAR(10)            -- NULL is the deployment default
retention_days   INTEGER     NOT NULL
justification    TEXT        NOT NULL
set_by_user_id   INTEGER     NOT NULL   -- AppUser.user_id
effective_from   TIMESTAMPTZ NOT NULL DEFAULT now()
superseded_at    TIMESTAMPTZ            -- NULL while the decision is in force

CHECK (retention_days >= 365)           -- retention_floor
CHECK (length(justification) >= 20)     -- retention_justified
CHECK (superseded_at IS NULL OR superseded_at >= effective_from)
UNIQUE (table_class, COALESCE(jurisdiction, '')) WHERE superseded_at IS NULL
```

**The floor is a schema constraint, not a setting.** `retention_days >= 365`
means no configuration can purge an audit row younger than a year. Shortening
that is a schema change, and a vocation question, rather than a policy edit.

**Append-only with one-way supersession.** `trg_retention_policy_immutable`
refuses DELETE, permits only `superseded_at` to change, and refuses to un-set
or backdate it. Changing a retention decision appends a row and marks the old
one superseded, so what was decided when survives.

**Read by the purge.** `retention_days_for(class, jurisdiction)` resolves the
jurisdiction-scoped policy, then the deployment default, then the 365-day
floor, so there is always an answer. `uc_archive_purge` refuses any cutoff
inside the window of a class it would delete from, rather than narrowing the
cutoff silently.

---

---

A single decision is recorded through `uc_set_retention_policy` (1.0.0-rc.45), `SECURITY DEFINER` like `uc_apply_retention_template`; the application role is refused `UPDATE` here, so superseding a decision always goes through a procedure that checks the actor.

## Stored procedures (`05_procedures.sql`)

The state-changing operations of the system. Each maps to a use case.
Each sets the `polaris.*` GUCs before its UPDATE so the audit trigger
captures the actor and reason.

See `API.md` for the use case → procedure mapping.

---

## Operational support (not tables)

Some operator concerns map to columns or views rather than
dedicated tables. This section names the affordances explicitly
so operators don't go looking for the wrong shape.

- **Biometric enrollment** is *not* a separate table. The
  binding *type* (FINGERPRINT, FACE, IRIS) lives as a column on
  the relevant token / device-binding rows; the template itself
  never enters Polaris (lives on-device). See
  `docs/operator/PRIVACY.md` § "About holders (Individuals)".
- **Operator-lockout state** is *not* a separate table. The
  brute-force-defense counters live as columns on `AppUser`
  (`failed_login_count`, `locked_until`). Cleared on successful
  auth or admin reset.
- **Per-issuance provenance** is recorded via
  `TokenLifecycleEvent` (with `event_type = 'ISSUED'`) plus
  `IdentityToken.issuing_agency_id` + `algorithm_id`. There is
  no separate issuance-record table; the lifecycle stream is
  authoritative for birth context.
- **Substrate dependencies** (M2-3 / v8.5) live in the
  `SystemDependency` **view** (not table), defined in
  `polaris_sql/13_substrate.sql`. Queryable via `SELECT * FROM
  SystemDependency`; mirrors `docs/design/substrate.md`.

---

## The migration registry

### `schema_version`

Created by `00_migrations_table.sql`, outside `01_schema.sql`. One row
per migration event, `applied` or `reverted`, with the migration name
(CHECKed to the dated naming pattern), the actor, the timestamp, and
the SHA-256 of the file that was applied. Append-only by trigger
(`trg_schema_version_append_only`): a revert appends a row rather than
deleting the apply row, so "currently applied" is the last event per
name. It records deployments, not identity operations, and is therefore
not counted among the audit-of-record surfaces.

## Migration policy

There are no `up`/`down` migration scripts yet (BACKLOG schema
section). Schema reload is via `polaris_sql/00_load_all.sql` which
runs `DROP TABLE … CASCADE` and reloads from scratch: destructive.
Production deployments that need non-destructive migrations should
introduce versioned migrations (Alembic-style) before going live.

The test database (`polaris_test`) is reloaded fresh on every test
run via `_test_reload_sample_data()`.
