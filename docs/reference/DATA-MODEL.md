# DATA-MODEL.md: schema reference

> **Event-table partitioning (v9.245, roadmap P2.1).** The four append-only event tables — TokenLifecycleEvent, VerificationEvent, EnrollmentStatusEvent, AuthAuditLog — are monthly range-partitioned on `event_timestamp` with a composite primary key `(id, event_timestamp)` and a DEFAULT catch-all partition. This is transparent to every query; see [../design/partitioning.md](../design/partitioning.md).

**Reader:** an integrator or reviewer who needs to know what each table
holds and which invariant guards it. **Job:** every table in the schema
and its migrations, grouped, with the constraint that makes each
guarantee true.

The Polaris schema is **62 tables** in `01_schema.sql` (v9.443; the 46th, CredentialCopy, 2026-09-28; the 47th
and 48th, PopulationCount and PopulationCountDelta, 2026-10-01; the 49th to 51st, EnrollmentCurrent,
EnrollmentCount and EnrollmentCountDelta, 2026-10-02; the 52nd to 57th, the activity rollups,
2026-10-02; the 58th, ChainAnchor, 2026-10-04; the 59th, BackupEvent, 2026-10-07; the 60th,
RestoreRecord, 2026-10-07; the 61st and 62nd, HolderRegistrationCode and
RelyingPartySubjectKey, 2026-12-24), organized into six functional groups; the list below names the
main tables of each. A migrated deployment holds **69 tables**: those,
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
| `legal_name` | VARCHAR(200) NOT NULL | full name as on supporting documents, or the pseudonym that replaced it (`IndividualErasureEvent`) |
| `date_of_birth` | DATE NOT NULL | |
| `jurisdiction` | VARCHAR(10) NOT NULL | ISO 3166-2, e.g. `US-PA`; a bare country code is also admitted |
| `enrollment_date` | TIMESTAMP NOT NULL | defaults to the time of the insert, in UTC |

Soft-delete not supported: an individual cannot be deleted while a row
references them, by FK, in IdentityToken, EnrollmentStatusEvent,
EnrollmentCurrent, EnrollmentCode, EnrollmentProofing, RefereeVouching,
RecoveryRequest or IndividualErasureEvent.

### `Agency`

A government body or authorized organization that may issue,
deactivate, or verify tokens.

| column | type | notes |
|---|---|---|
| `agency_id` | SERIAL PK | |
| `name` | VARCHAR(200) NOT NULL | |
| `agency_type` | VARCHAR(40) NOT NULL | `FEDERAL` \| `STATE` \| `COUNTY` \| `PRIVATE` \| `MUNICIPAL` |
| `jurisdiction` | VARCHAR(10) NOT NULL | same format as `Individual.jurisdiction` |
| `authorization_level` | INTEGER NOT NULL DEFAULT 1 | 1 to 5 |
| `signing_public_key_hex` | TEXT | the authority's registered signing key; NULL means it is not federated |

### `CryptographicAlgorithm`

Algorithm metadata; constraint C7 says algorithm choice flows
through this table, never hardcoded in app code.

| column | type | notes |
|---|---|---|
| `algorithm_id` | SERIAL PK | |
| `name` | VARCHAR(60) NOT NULL UNIQUE | e.g. `ML-DSA-65`, `SLH-DSA-128s` |
| `family` | VARCHAR(40) NOT NULL | e.g. `ML-DSA`, `SLH-DSA`, `ECDSA` |
| `quantum_resistant` | BOOLEAN NOT NULL | the registry's classification; no default |
| `nist_standard` | VARCHAR(40) | e.g. `FIPS 204` |
| `security_level_bits` | INTEGER NOT NULL | 80 to 256 |
| `public_key_size`, `signature_size` | INTEGER | bytes |
| `deprecation_date` | DATE | the date the algorithm is retired |

### `VerificationContext`

Defines a permitted purpose for verification. Which credentials are
permitted in a context is `TokenPermission`.

| column | type | notes |
|---|---|---|
| `context_id` | SERIAL PK | |
| `context_type` | VARCHAR(40) NOT NULL UNIQUE | `BANKING` \| `EMPLOYMENT` \| `HEALTHCARE` \| `TRAVEL` \| `VOTING` \| `MOTOR_VEHICLE` \| `GOVERNMENT_BENEFITS` |
| `description` | TEXT | |
| `requires_biometric` | BOOLEAN NOT NULL DEFAULT FALSE | proof policy an authority signs into its institutional registry |
| `min_security_level` | INTEGER NOT NULL DEFAULT 128 | the same; at least 128 |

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
| `last_failed_login_at` | TIMESTAMP | |
| `locked_until` | TIMESTAMP | |
| `webauthn_required_after` | TIMESTAMPTZ | The date after which an admin or operator with no registered credential is refused sign-in; NULL sets none ([webauthn.md](../design/webauthn.md)) |
| `recovery_code_hash` | VARCHAR(64) | The emergency password-login authorization, hashed |
| `agency_id` | INTEGER FK Agency | The authority the account is bound to; NULL is an instance-wide account ([per-authority-isolation.md](../design/per-authority-isolation.md)) |

(Corrected at v9.237: the row set had described `username` as the key and
argon2id where the code uses scrypt.)

### `RelyingParty`

An outside organization registered to call the relying-party API
(`/api/v1`) with OAuth2 client credentials. Registration and policy are the
operator's CLI; the web application may write `last_used_at` only. No table
records which credential a relying party verified. Changes are recorded in
`RelyingPartyEvent`.

| column | type | notes |
|---|---|---|
| `rp_id` | SERIAL PK | |
| `client_id` | VARCHAR(64) NOT NULL UNIQUE | `rp_` and at least 16 characters |
| `client_secret_hash` | VARCHAR(255) NOT NULL | scrypt; the secret is not stored |
| `org_name` | VARCHAR(200) NOT NULL | |
| `scope` | VARCHAR(40) NOT NULL DEFAULT 'verify' | `verify` \| `authenticate` \| `verify authenticate` |
| `enabled` | BOOLEAN NOT NULL DEFAULT TRUE | |
| `created_at` | TIMESTAMP NOT NULL | |
| `last_used_at` | TIMESTAMP | |
| `rate_limit_per_min` | INTEGER NOT NULL DEFAULT 120 | |
| `require_zk`, `required_enrollment`, `required_context_id` | BOOLEAN, VARCHAR(20), INTEGER FK | the auth-broker policy, described under `AuthCodeConsumed` |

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
| `biometric_enrolled_date` | TIMESTAMP | |
| `enrollment_witness_agency_id` | INTEGER FK | |
| `liveness_check_type` | VARCHAR(20) | `PASSIVE` \| `ACTIVE_CHALLENGE` \| `MULTI_MODAL` |
| `individual_id` | INTEGER NOT NULL FK | the holder |
| `issuing_agency_id` | INTEGER NOT NULL FK | |
| `algorithm_id` | INTEGER NOT NULL FK | constraint C7 |
| `predecessor_token_id` | INTEGER FK self | succession; `NULL` for first token |
| `activation_sequence` | INTEGER NOT NULL DEFAULT 1 | |
| `status` | VARCHAR(20) NOT NULL DEFAULT 'RESERVE' | state machine in `06_triggers.sql` |
| `issued_date` | TIMESTAMP NOT NULL | defaults to the time of the insert, in UTC |
| `activated_date` | TIMESTAMP | required to move to ACTIVE (trigger) |
| `expiration_date` | DATE | |
| `duress_code_hash` | VARCHAR(255) | scrypt hash of the holder's duress code; NULL when none is enrolled |

**CHECK constraint** `chk_token_value_is_a_serial` (2026-09-27): the token value is a
credential serial, non-empty, at most 128 bytes of UTF-8, not beginning with `{`, and with no
control character. Issuance signs `SHA3-256(token_value)` with no domain and every other
signed artifact is a JSON statement beginning with `{`, so this keeps a credential's signature
from being interchangeable with an artifact's (WIRE-SPEC 3.7).

**Indexes:**

- `uq_one_active_per_person`: partial unique on `(individual_id)
  WHERE status = 'ACTIVE'`. Constraint C3.
- `idx_identitytoken_individual`: on `(individual_id)`, for per-holder
  lookups.
- `idx_identitytoken_status`: on `(status)`, for global status filtering.

The others are in `02_indexes.sql`.

**Triggers:**

- `trg_token_state_machine` (BEFORE UPDATE OF status): rejects
  illegal transitions; legal set is in `06_triggers.sql`.
- `trg_token_audit_state_change` (AFTER UPDATE OF status): emits a
  TokenLifecycleEvent for every status change, automatically.
- `trg_token_binding_owner_only` (BEFORE UPDATE): any role but the table's
  owner may change `status` and `activated_date` only.
- `trg_enforce_revocation_velocity` (BEFORE UPDATE OF status): refuses a move
  to `REVOKED` made outside the procedures that revoke
  (`uc4_activate_reserve`, `uc8_revoke_token`, `uc9_complete_recovery`).
  `uc8_revoke_token` applies the agency's velocity bound
  (`IssuerDiscretionPolicy`) before it revokes.
- `trg_predecessor_same_individual` (BEFORE INSERT OR UPDATE OF
  predecessor_token_id, in `12_v7_constraints.sql`): a predecessor must exist
  and belong to the same person.
- `trg_quota_issue` (BEFORE INSERT) and `trg_quota_revoke` (BEFORE UPDATE OF
  status): refuse an issuance or a revocation past the issuing agency's live
  cap for the day (`AgencyQuota`).

The other four keep the population counts (`PopulationCountDelta`).

### `RevocationList`

Records revocations distinct from the token's own status, used for
external-facing revocation publication.

| column | type | notes |
|---|---|---|
| `revocation_id` | SERIAL PK | |
| `token_id` | INTEGER NOT NULL FK | the credential withdrawn |
| `revoked_by_agency_id` | INTEGER NOT NULL FK | |
| `revocation_timestamp` | TIMESTAMP NOT NULL | defaults to the time of the insert, in UTC |
| `effective_date` | DATE NOT NULL | |
| `reason_code` | VARCHAR(40) NOT NULL | `COMPROMISED` \| `LOST` \| `STOLEN` \| `SUPERSEDED` \| `ADMINISTRATIVE` \| `DEATH` |
| `published_location` | VARCHAR(300) | the revocation list's URL, when one was given |

Written only by `uc4_activate_reserve`, `uc8_revoke_token` and
`uc9_complete_recovery`, each `SECURITY DEFINER`, which move the credential to
its terminal status in the same transaction. `trg_revocation_status` (BEFORE
INSERT OR UPDATE OF token_id, in `12_v7_constraints.sql`) refuses a row unless
the credential's status is `REVOKED`, `LOST` or `EXPIRED`. The application role
holds `SELECT` only.

---

## Audit tables (constraint C1: append-only)

### `TokenLifecycleEvent`

Every state transition of an IdentityToken.

| column | type | notes |
|---|---|---|
| `event_id` | BIGSERIAL | primary key with `event_timestamp` |
| `token_id` | INTEGER NOT NULL FK | |
| `actor_agency_id` | INTEGER FK | nullable (device events have no agency) |
| `event_type` | VARCHAR(20) NOT NULL | `ISSUED` \| `ACTIVATED` \| `DEACTIVATED` \| `DEVICE_BOUND` \| `DEVICE_REVOKED` \| `REVOKED` \| `LOST` \| `EXPIRED` \| `REPLACED` |
| `event_timestamp` | TIMESTAMP NOT NULL | defaults to the time of the insert, in UTC |
| `reason_code` | VARCHAR(60) | |
| `latitude`, `longitude` | DOUBLE PRECISION | nullable |

**Trigger:** `trg_lifecycle_append_only` (BEFORE UPDATE OR DELETE)
raises `insufficient_privilege`. Constraint C1.

Written only by `uc1_issue_and_activate`, `uc5_bind_device`, `uc_bulk_issue` and the `audit_token_state_change` trigger, all `SECURITY DEFINER`; the application role holds `SELECT` only, on the parent and on every partition (1.0.0-rc.40).

### `VerificationEvent`

Every verification an operator records with the verification form. A check through the API or offline writes no row.

| column | type | notes |
|---|---|---|
| `event_id` | BIGSERIAL | primary key with `event_timestamp` |
| `token_id` | INTEGER FK | **NULLABLE**: must be NULL for ZERO_KNOWLEDGE; constraint C2 |
| `requesting_agency_id` | INTEGER NOT NULL FK | |
| `context_id` | INTEGER NOT NULL FK | |
| `event_timestamp` | TIMESTAMP NOT NULL | defaults to the time of the insert, in UTC |
| `outcome` | VARCHAR(20) NOT NULL | `SUCCESS` \| `FAILURE` \| `EXPIRED` \| `UNAUTHORIZED` |
| `disclosure_level` | VARCHAR(20) NOT NULL | `ZERO_KNOWLEDGE` \| `SELECTIVE` \| `FULL` |
| `proof_commitment` | VARCHAR(128) | ZK commitment hash |
| `requestor_location` | VARCHAR(200) | |
| `latitude`, `longitude` | DOUBLE PRECISION | nullable |
| `requesting_purpose_text` | VARCHAR(280) | the operator's stated reason; optional at every disclosure level |

**CHECK constraint** `chk_disclosure_token_consistency`:
- `ZERO_KNOWLEDGE` → `token_id IS NULL`
- `FULL` → `token_id IS NOT NULL`
- `SELECTIVE`: either is permitted

**CHECK constraint** `chk_purpose_text_length`: `requesting_purpose_text`, when
given, is 1 to 280 characters without its leading and trailing spaces.

**Trigger:** `trg_verification_append_only` (BEFORE UPDATE OR DELETE)
raises `insufficient_privilege`. Constraint C1.

**Trigger:** `trg_quota_verify` (BEFORE INSERT) refuses a verification past the
requesting agency's live cap for the hour (`AgencyQuota`).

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
`revoked`. `HolderKeyCurrent` derives the key in force per credential, and
`holder_key_by_code(token_id)` returns it when it was registered with a code, or rotated from a
key that was: the only key the login step-up accepts.

Polaris was issuer-centric until this version: a holder held a credential, not a key pair, so
presenting the file was the whole of the proof. This register is the missing primitive, and it
holds a PUBLIC key and an instant only. The private key lives on the holder's device and never
reaches the database. The first binding is authenticated by a one-time registration code
(WIRE-SPEC 3.21), recorded as `code_id`, which is unique, and empty on a key bound
without one; a rotation or revocation by the live key's signature over `polaris-holder-key-change/1`
(WIRE-SPEC 3.15). The register is written only through `uc_register_holder`, for a binding, and
`uc_record_holder_key_event`, for a change. Both set the event's instant and keep `bound`,
`rotated` and `revoked` in order for a live credential.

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
(`/api/v1/transparency/timestamps/*`), strictly append-only by trigger and by privilege. For a
verifier that names witnesses a stolen authority key alone cannot anchor a timestamp: its hash has
to be in this log. Migration 007.

### `ChainAnchor` (constraint C1: append-only; decision 013)

The record of each checkpoint of the transparency logs committed to a public chain (2026-10-04).
`anchor_id SERIAL PRIMARY KEY`, `checkpoint BYTEA` (the canonical JSON of the three logs' signed
tree heads, exactly the bytes hashed), `checkpoint_sha256 CHAR(64) UNIQUE` (derived by
`chk_chain_anchor_digest`, never asserted), `chain` (`BITCOIN`) and `method` (`OPENTIMESTAMPS`),
`proof BYTEA` (the OpenTimestamps proof), `block_height`, `block_header_hex` (the raw 80-byte
header), `recorded_at`, `recorded_by`. Written only by the schema owner (`polaris-id
anchor-record`, after the proof verifies); the application role reads it and publishes it at
`/api/v1/transparency/anchors`. The row is not the evidence: a verifier rereads the proof against
block headers it reads itself. It names no holder. Migration 2026-10-04-001.

### `BackupEvent` (constraint C1: append-only; lab record 017)

The record of backups that completed and of dumps whose contents were verified (2026-10-07). `event_id
BIGSERIAL PRIMARY KEY`, `kind` (`dump`: a pg_dump tarball from `polaris-backup.sh`; `pgbackrest`: a
pgBackRest backup; `dump-verified`: `polaris-backup.sh --verify-latest` extracted the newest dump and
checked it against its manifest; `restore-verified`: `polaris-restore-check.sh` restored the newest
pgBackRest backup into a scratch instance and compared it with the live database), `completed_at`,
`location` (where it went, a path or a repository label, never a credential), `detail`,
`recorded_by` (the database login that wrote the row). Written by the schema owner from the backup
scripts, after the backup itself succeeded; the application role reads the newest per kind for
`/metrics`, where PolarisBackupStale pages when no backup has completed for 26 hours. It names no
holder. Migration 2026-10-07-001; the kind `restore-verified` came with migration 2026-10-07-003.

### `RestoreRecord` (constraint C1: append-only; lab record 017)

Each reconciliation after a restore to an earlier point (2026-10-07). `restore_id BIGSERIAL PRIMARY
KEY`, `target_time` (the point restored to), `archive_end` (the newest change the copy of the archive's
end held; later than `target_time` by CHECK), `recorded_at`, `operator`, `outcome` (`reconciled`:
nothing its registry calls a withdrawal is looser than at the archive's end, apart from what was
excluded; `incomplete`: something still is), `report` (JSONB: the identifiers retired, the withdrawals
re-applied, excluded with the reason, or still open with their remedy, the grants not re-made, the
records lost per table, and the rows dated later than the database's clock, already there at the
target, or written since the restore, per table), `recorded_by` (the database login that wrote the row). Written by the schema owner from
`scripts/polaris-reconcile-restore.py`; the application role reads it and cannot write it. The report
names people and credentials by id and operator accounts by username. Migration 2026-10-07-002.

### `ExchangeNonce` (constraint C1: append-only; roadmap P8.2d)

The exchange gateway's replay register. Before forwarding a signed exchange
envelope, the gateway consumes `(requester_key_hash, nonce)` here -- the
SHA3-256 of the requester's key and the nonce the envelope carries -- so an
identical envelope replayed to any worker hits the primary key and is refused
(`409`), and a request is never delivered twice. No body, no person. Strictly
append-only by trigger (`trg_exchange_nonce_append_only`: a consumed nonce must
never be un-consumed) and by privilege.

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
`RelyingParty` as `require_holder_key`, `required_enrollment` (CHECKed to `PENDING_ENROLLMENT`,
`ENROLLED` and `EXEMPT`) and `required_context_id` (a foreign key to `VerificationContext`): the authorize
route applies it and lets a holder-side request add a requirement, never remove one. `require_zk` is
a second name of `require_holder_key`, for a process of the previous release during a rolling
upgrade or a rollback; `trg_relying_party_step_up_mirror` keeps the two equal. A statement that clears
`require_zk` clears the step-up, one that names both columns too.

### `HolderRegistrationCode`

Migration `2026-12-24-015`. The one-time codes that register a first holder key, each handed over
in person ([holder-side-keys.md](../design/holder-side-keys.md)). The code is never stored. A row
holds the credential, the key derived from the code (`mac_key`), when and by which database login
it was made, when it runs out (90 days at most, `chk_registration_code_life`) and when it was used
or replaced. The key is erased in the statement that uses or replaces the code
(`chk_registration_code_key_erased`), and `uq_one_live_registration_code` keeps one live code per
credential.

Written only by `uc_create_registration_code`, which the login `polaris_registrar` runs, and
`uc_register_holder`, which the application runs with a statement and its HMAC. The application role
reads every column but `mac_key` and `created_by`, and the view `HolderRegistrationCodeStatus` shows
each code as issued, used, replaced or expired. Not an audit of record: a row changes once, when its
code is used or replaced, and `trg_registration_code_ends_once` refuses any other change. The record
of the binding is `HolderKeyEvent`.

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

`chk_authority_key_algorithm` confines `algorithm`, the value the trust list publishes for relying parties to verify under, to `ML-DSA-65` and `ML-DSA-87` (2026-09-24) and the experimental `Falcon-padded-1024` (migration `2026-10-06-001`).

### `CardPersonalization` (constraint C1: append-only)

One row for each credential put on a card, held by the unique index
`idx_card_personalization_one_per_token`: the credential (`token_id`), the
issuing agency, `credential_ref` (32 bytes), `profile_version`, the public key the
card object names (`normal_public_key`), the authority's public reading key the
card was loaded with (`duress_public_key`), the SHA3-256 of the card object, when
it was personalized, and the operator who did it (`personalized_by`, which may be
empty). No private key is recorded. Every card is loaded with a reading key
(`duress_public_key` is NOT NULL, and `card_slots_differ` holds the two keys
apart), so a row does not say whether the holder enrolled a duress PIN. In a row
of profile version 1, `duress_public_key` is the card's second key. Written
by the schema owner; append-only by trigger
(`trg_card_personalization_append_only`) and by privilege.

## Operational tables

### `AuthAuditLog`

Sign-ins and the other security events of operator accounts. Append-only by
trigger (`trg_authaudit_append_only`).

| column | type | notes |
|---|---|---|
| `audit_id` | BIGSERIAL | primary key with `event_timestamp` |
| `event_timestamp` | TIMESTAMP NOT NULL | defaults to the time of the insert, in UTC |
| `event_type` | VARCHAR(40) NOT NULL | 23 values, listed in `chk_authaudit_event_type` |
| `username` | VARCHAR(50) | not a foreign key; a failed sign-in records the name typed |
| `user_id` | INTEGER | not a foreign key |
| `ip_address` | VARCHAR(45) | |
| `user_agent` | VARCHAR(255) | |
| `detail` | VARCHAR(500) | |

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
key, the signature counter, the transports, the attestation format and
AAGUID the attestation policy evaluated at enrollment, a device label,
and the enrollment and last-use timestamps. A CHECK keeps the counter
non-negative; at sign-in the application passes the stored counter to the
verifier library, which compares it with the authenticator's.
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
Append-only by privilege: the application role holds neither `UPDATE` nor
`DELETE`.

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
procedure fills in, and the signature made for each token
(`signature_bytes`, `signing_public_key_hex`). `COPY` loads it;
`uc_bulk_issue` reads it and issues the batch set-based through the full constraint set. `batch_id`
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
`trg_anchor_batch_append_only`. `committed_to_chain`, `external_chain`
and `external_chain_tx` move together by CHECK
(`batch_chain_consistency`); a batch closes with the first FALSE and the
other two NULL. A checkpoint committed to a public chain is recorded in
`ChainAnchor`. See `docs/design/anchoring.md`.

### `DuressEvent`

Duress audit-of-record (PDF §9.5). Each row is a
detected duress signal: the holder typed their secondary duress code (a Werkzeug scrypt
hash stored in `IdentityToken.duress_code_hash`) under coercion,
and the verification flow silently fired this alert while the
coercer-visible response page proceeded identically. Append-only
via `reject_audit_modification` trigger.

`oob_channel` records the alert's channel; the value written today is
`AUDIT_TABLE`. `oob_notified_at` is a nullable timestamp for a
notification.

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

Per-token leaf within an epoch: `epoch_id`, `token_id` and `leaf_hash`.
Append-only (inherits `reject_audit_modification`). Unique on
(epoch_id, token_id): one leaf per token per epoch. `proof_path` is
nullable and not written since v9.357: the holder derives their own
inclusion path from the published leaves on their own device. Rows closed
before that keep the paths they recorded. See `docs/design/zk-snark.md`.

### `AgencyTrustAttestation`

Federation trust graph: directional edges of the form "verifying
agency V accepts issuing agency I for context C, valid until D." The
verification flow consults this table when V ≠ I; same-agency
verification is implicit and requires no row. NO transitive trust:
the lookup is single-row, not transitive-closure (R1 audit
refinement).

An audit-of-record: append-only via
`enforce_attestation_immutability`, with two bounded mutations: the
`(revocation_date, revocation_reason)` pair, set together one-way, never
un-set, and only through `uc10_revoke_attestation`; and the three
signature columns, set when the attestation is signed. Four CHECK
constraints:
- `attestation_no_self_attestation`: same-agency rows rejected
- `attestation_validity_floor`: `valid_until > attested_date::DATE`
- `attestation_revocation_consistency`: fields move together;
  revocation_reason ≥ 8 chars
- `attestation_signature_complete`: the three signature columns are
  all set or all NULL

A partial unique index on `(attesting, attested, context_id) WHERE
revocation_date IS NULL` enforces "at most one active attestation per
triple" and serves the read path. Revoked rows fall out of the index
and the audit trail accumulates. `signed_by` is the operator who
recorded the attestation. The attesting agency's own signature is in
`attestation_format`, `attestation_signature_hex` and
`attestation_public_key_hex` (v9.348), NULL on a row that carries
none. See `docs/design/federation.md`.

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

### `RelyingPartySubjectKey`

Migration `2026-12-24-015`. The key each relying party's login subjects are made with
([auth-broker.md](../design/auth-broker.md)): `rp_id`, `version`, `key` (32 random bytes the
database makes itself) and `ends_at`, empty on the current one (`uq_rp_subject_key_current`).
`trg_relying_party_subject_key` writes version 1 with the relying party's own row, so every way of
registering one gives it a key. A relying party that was there before the table has an empty key,
allowed in version 1 alone (`chk_rp_subject_key_present`): its subject is the unkeyed
`polaris-pairwise/1` one until its owner renews it.

`uc_renew_login_subject`, the owner's (`polaris-id rp-subject-renew`), adds the next version and dates
the end of the one before it, 0 to 366 days on; `trg_login_subject_renewed` refuses a renewal without a
20-character justification and records it in `RelyingPartyEvent` as `SECRET_ROTATED` on
`login_subject_key`, by its versions and that date. The application role holds no right on the table.
It runs `uc_login_subjects`, which answers with the finished subjects of one credential at one relying
party. The planner keeps no sample of the keys.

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
registering a party, turning off its step-up, and disabling it all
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
rise in `authorization_level`. FALSE means it granted nothing, which is a rename, a
change of signing key or a fall in level. NULL means the change moved the authority's SCOPE, its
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
`LOGIN_SUCCESS`, `ACCOUNT_CREATED`, `PASSWORD_CHANGED` and twenty other events,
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

Five columns are deliberately **not** recorded: `last_login_at`,
`failed_login_count`, `last_failed_login_at`, `locked_until` and `created_at`. The
first four are written as sign-ins succeed and fail, so recording them would put a row
per attempt into this table and bury the decisions among them. They are live state;
`AuthAuditLog` is where the sign-ins belong.

DELETE is **recorded rather than refused**, which is the deliberate difference
from `AgencyEvent`. An authority that issued credentials cannot be made never to
have existed, so `Agency` refuses deletion outright; an operator account created
by mistake before it ever acted can go. An operator who did act is already held by
the foreign keys that point at `AppUser`, so the database refuses that
deletion on its own without needing a rule of its own.

The recorder is an **AFTER** trigger and the gate a separate **BEFORE** one, which
is load-bearing rather than tidy. `INSERT ... ON CONFLICT DO UPDATE` fires a BEFORE
INSERT trigger SPECULATIVELY: the trigger runs, the conflict is then detected, and
the row is updated instead, but the trigger's write is not rolled back. A single
BEFORE recorder therefore logs a `CREATED` event for a row that already existed.
Callers in this tree use that form, so this was not hypothetical: it was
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
extension of `reject_audit_modification` to this table. `status` is a
recorded value: the CHECK admits the five words, and the schema and the
application hold no rule about the order in which one follows another.
Implements the PDF §9 *Population coverage*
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

### `EnrollmentProofing` and `EnrollmentEvidence` (constraint C1: append-only)

The identity proofing behind an enrollment. `EnrollmentProofing` holds one row
per session: the person, the recording agency, `presence`
(`REMOTE_UNSUPERVISED`, `REMOTE_SUPERVISED`, `IN_PERSON`), a biometric's
modality, quality score and liveness result when one was taken, and
`derived_ial`, the assurance level `polaris_web/proofing.py` derives from the
evidence. `EnrollmentEvidence` holds one row per piece of evidence: its type,
strength, validation and verification methods, the name of the document's
issuer, and whether it was validated and verified. Neither table has a column
for a document number, a scan or a biometric template. Two CHECK constraints
bound the session: a named biometric carries its quality score and its liveness
result (`biometric_recorded_whole`), and IAL3 needs a supervised or in-person
session with liveness passed (`ial3_needs_session_and_biometric`). The
application role holds `SELECT` only.

### `RefereeVouching` (constraint C1: append-only)

A referee's vouching for an applicant who cannot present the usual evidence:
the proofing session it belongs to, the referee, the applicant, an optional
co-signer, the relationship (a closed list), and the referee's and the vouched
level. CHECK constraints hold that the referee is at IAL2 or IAL3, that the
three are different people, that a referee does not vouch above their own level,
and that a vouching never reaches IAL3. `trg_vouching_rules` (BEFORE INSERT)
holds the referee's level to their latest proofing, requires a co-signer to be
proofed at IAL2 or above, and requires a co-signer once the referee has vouched
25 times in 30 days. Nothing here reaches `IdentityToken`. The application role
holds `SELECT` only.

### `EnrollmentCode`

A code sent to an applicant to show they control a channel (`POSTAL`, `SMS`,
`EMAIL`, `IN_PERSON_HANDOVER`). The row holds the code's SHA-256, never the
code or the address it went to, with its issuance, expiry (at most 30 days),
redemption, attempts (at most 5) and the proofing session it was redeemed in
(`proofing_id`). A CHECK (`a_redeemed_code_names_its_proofing`) holds that a
redeemed code names its session and no other code does. Live state, not an audit table:
`trg_enrollment_code_one_way_door` lets a code be redeemed once and never lets the
attempt count fall. The application role cannot delete a row.

### `RecoveryRequest`

Two-phase out-of-band recovery ceremony for catastrophic token loss
(PDF §9.1). Five CHECK constraints encode the mechanism: cool-down ≥
48h (`cooldown_window_minimum`), three OOB channels required for
APPROVED (`approved_requires_three_channels`), decided_at after
cool-down (`approved_after_cooldown`), approver ≠ requester
(`approver_differs_from_requester`), witness ≠ requester or approver
(`witness_differs_from_parties`). The partial unique index
`uq_one_pending_recovery_per_individual` (in `02_indexes.sql`)
enforces at most one PENDING per individual at a time.

`trg_recovery_request_immutable` (BEFORE UPDATE OR DELETE) refuses a
DELETE, keeps the request's own fields fixed, admits the out-of-band
channels only while the request is PENDING, lets `status` leave PENDING
once, and lets the decision be written once.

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
(alongside R11-6 = constitutional limits and M2-8 = federation). See
`docs/design/multi-sig-migration.md` for the adversary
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
`permission_level` is a recorded value, CHECKed to `READ`, `VERIFY` or
`FULL`: it is written at issuance and shown on the credential's page, and
no rule reads it.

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
CHECK (each per-class cutoff, when set, <= now())  -- per_class_cutoffs_in_past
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

The state-changing operations of the system. A procedure that changes
`IdentityToken.status` sets the `polaris.*` settings first, so the audit
trigger records the actor and the reason.

See `API.md` for the use case → procedure mapping.

---

## Operational support (not tables)

Some operator concerns map to columns or views rather than
dedicated tables. This section names the affordances explicitly
so operators don't go looking for the wrong shape.

- **Biometric enrollment** is *not* a separate table. The
  binding *type* (FINGERPRINT, FACE, IRIS) lives as a column on
  `IdentityToken`, and a proofing session's modality, quality score
  and liveness result on `EnrollmentProofing`; the template itself
  never enters Polaris (lives on-device). See
  `docs/operator/PRIVACY.md` § "About holders (Individuals)".
- **Operator-lockout state** is *not* a separate table. The
  brute-force-defense counters live as columns on `AppUser`
  (`failed_login_count`, `last_failed_login_at`, `locked_until`). A
  successful sign-in clears them; an admin reset clears the count and
  the lock.
- **Per-issuance provenance** is `IdentityToken.issuing_agency_id`,
  `algorithm_id` and `issued_date`. Until the retention purge, the
  lifecycle stream records the birth too: `ISSUED` for a credential issued
  singly or in a batch, and an activation tagged
  `RECOVERY_ISSUED [RECOVERY:<id>]` for one issued by a recovery. There is
  no separate issuance-record table.
- **Substrate dependencies** (M2-3 / v8.5) live in the
  `SystemDependency` **view** (not table), defined in
  `polaris_sql/13_substrate.sql`. Queryable via `SELECT * FROM
  SystemDependency`; mirrors `docs/design/substrate.md`.

---

## Athena tables (`16_athena.sql`)

Reference rows behind the `/athena` page. They describe the constraints and
enforce nothing. The schema owner writes them, by loading or object-syncing
`16_athena.sql`; the application role holds `SELECT` only. No personal data.

### `athena_constitutional_rule`

One row for each of C1 to C10 and one for the Vocation: `rule_code` (the
primary key), `title`, `statement`, `kind` (`CONSTRAINT` or `VOCATION`),
`layer` (the tier `MISSION.md` gives the rule) and `source_ref` (where the
rule is written).

### `athena_rule_enforcement`

The mechanisms each rule names: `rule_code` (a foreign key to
`athena_constitutional_rule`), `mechanism_kind` (`TRIGGER`, `INDEX`,
`CHECK_CONSTRAINT`, `CHECK_FUNCTION` or `PROCEDURE`), `mechanism_name` and an
optional `note`. The first three are the primary key.
`check_athena_rule_enforcement_resolves` fails when a name is not in the tree.

### `athena_key_custody`

The signing-key custody drivers: `driver` (the primary key: `file`, `pkcs11`
or `awskms`), `label`, `is_hardware` and `source_ref`. No key material.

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

Each schema change is an `.up.sql` and `.down.sql` pair in
`polaris_sql/migrations/`, applied by `scripts/polaris-migrate.sh` and recorded
in `schema_version`
([OPERATIONS.md](../operator/OPERATIONS.md#schema-migrations)). A fresh load is
`polaris_sql/00_load_all.sql`, which runs `DROP TABLE … CASCADE` and reloads
from scratch: destructive.

The test database (`polaris_test`) is reloaded fresh on every test
run via `reload_sample_data()` (`polaris_web/test_app.py`).
