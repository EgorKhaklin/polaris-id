-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Egor Khaklin and the Polaris contributors
-- ============================================================================
-- AI-context: schema DDL. The partial unique index uq_one_active_per_person
--   is load-bearing for concurrency safety. Read:
--     ../docs/design/concurrency.md  (partial unique index section)
--   DROP TABLE CASCADE means data is wiped on reload. After any edit, also
--   rerun: 02_indexes.sql, 09_grants.sql.
-- ============================================================================

-- ============================================================================
-- POLARIS — IDENTITY TOKEN SYSTEM
-- 01_schema.sql : Schema definition (DDL)
--
-- Author      : Egor Khaklin
-- Target      : PostgreSQL 14 or later
-- Dependencies: none (this is the first file to load)
--
-- This file defines twelve tables, eighteen foreign keys, fourteen CHECK
-- constraints, and one partial unique index. The schema is in BCNF (proof:
-- report §6.5).
--
-- Load order:
--   01_schema.sql        -- this file: DDL
--   02_indexes.sql       -- secondary indexes (Appendix B)
--   03_view.sql          -- ActiveTokens view
--   04_data.sql          -- sample data (73 rows across 12 tables)
--   05_procedures.sql    -- stored procedures wrapping UC-1, UC-4, UC-5, UC-7
--   06_triggers.sql      -- state-machine enforcement trigger (Appendix A)
--   07_queries.sql       -- the six relational-algebra queries as SELECT statements
--   08_tests.sql         -- pgTAP-style assertions exercising every constraint
-- ============================================================================

-- Idempotent: drop in reverse FK-dependency order so reloading the schema is
-- a single command. Order matters; PostgreSQL refuses to drop a table that
-- another table's FK references.
--
-- v9.02: extended to include:
--   - LifecycleArchiveCheckpoint (baseline-added v8.87; missed top-of-file)
--   - OperatorWebauthnCredential (migration-added v8.97 via
--     2026-05-14-002-operator-webauthn.up.sql; lives outside this
--     file but must be dropped here so a 00_load_all.sql re-run
--     doesn't leave it stale-with-no-FK-target after AppUser is
--     recreated. The migration --up will recreate it when
--     polaris-migrate.sh --up runs after the load.)
--   - OperatorSession (migration-added v9.189 via
--     2026-09-01-001-operator-session.up.sql; the server-side session
--     registry, same treatment as OperatorWebauthnCredential: it
--     references AppUser, so it is dropped here and recreated by the
--     migration.)
-- Pre-v9.02 these were missing, so 00_load_all.sql wasn't fully
-- idempotent against a non-empty polaris_test — operators had to
-- dropdb+createdb before re-running. Filed against v8.99 → v8.100
-- → v9.01; closed v9.02.
-- v9.189: ZkVerificationNonce (baseline-added at R2, also created by migration
-- 2026-06-04-001) was missing here, so a 00_load_all.sql re-run on a non-empty
-- database stopped at its plain CREATE TABLE. check_schema_reload_idempotent pins
-- the list against every CREATE TABLE below.
DROP TABLE IF EXISTS EnrollmentEvidence    CASCADE;
DROP TABLE IF EXISTS EnrollmentCode        CASCADE;
DROP TABLE IF EXISTS RefereeVouching       CASCADE;
DROP TABLE IF EXISTS EnrollmentProofing    CASCADE;
DROP TABLE IF EXISTS CardPersonalization   CASCADE;
DROP TABLE IF EXISTS ZkVerificationNonce    CASCADE;
DROP TABLE IF EXISTS PopulationCountDelta   CASCADE;
DROP TABLE IF EXISTS PopulationCount        CASCADE;
DROP TABLE IF EXISTS EnrollmentCountDelta   CASCADE;
DROP TABLE IF EXISTS EnrollmentCount        CASCADE;
DROP TABLE IF EXISTS EnrollmentCurrent      CASCADE;
DROP TABLE IF EXISTS VerificationRollupDelta CASCADE;
DROP TABLE IF EXISTS VerificationRollup      CASCADE;
DROP TABLE IF EXISTS VerificationRollupDaily CASCADE;
DROP TABLE IF EXISTS LifecycleRollupDelta    CASCADE;
DROP TABLE IF EXISTS LifecycleRollup         CASCADE;
DROP TABLE IF EXISTS LifecycleRollupDaily    CASCADE;
DROP TABLE IF EXISTS BulkEnrollmentStaging   CASCADE;
DROP TABLE IF EXISTS BulkEnrollmentBatch     CASCADE;
-- v9.189: AuditAccessLog (migration-added 2026-05-15-003, plain CREATE TABLE)
-- was missing too, so `polaris-migrate.sh --up` after a reload (which resets
-- schema_version and re-applies every migration) failed on it.
DROP TABLE IF EXISTS AuditAccessLog         CASCADE;
DROP TABLE IF EXISTS IndividualErasureEvent CASCADE;
DROP TABLE IF EXISTS OperatorSession         CASCADE;
DROP TABLE IF EXISTS OperatorWebauthnCredential CASCADE;
DROP TABLE IF EXISTS RetentionPolicy        CASCADE;
DROP TABLE IF EXISTS LifecycleArchiveCheckpoint CASCADE;
DROP TABLE IF EXISTS DuressEvent            CASCADE;
DROP TABLE IF EXISTS TokenStateEpochLeaf    CASCADE;
DROP TABLE IF EXISTS TokenStateEpoch        CASCADE;
DROP TABLE IF EXISTS AgencyTrustAttestation CASCADE;
DROP TABLE IF EXISTS AnchorBatch            CASCADE;
DROP TABLE IF EXISTS TokenSignature         CASCADE;
DROP TABLE IF EXISTS RecoveryRequest       CASCADE;
DROP TABLE IF EXISTS EnrollmentStatusEvent  CASCADE;
DROP TABLE IF EXISTS AgencyQuota            CASCADE;
DROP TABLE IF EXISTS IssuerDiscretionPolicy CASCADE;
DROP TABLE IF EXISTS TokenPermission        CASCADE;
DROP TABLE IF EXISTS AgencyAlgorithmAuth    CASCADE;
DROP TABLE IF EXISTS RevocationList         CASCADE;
DROP TABLE IF EXISTS BlockchainAnchor       CASCADE;
DROP TABLE IF EXISTS DeviceBinding          CASCADE;
DROP TABLE IF EXISTS VerificationEvent      CASCADE;
DROP TABLE IF EXISTS TokenLifecycleEvent    CASCADE;
DROP TABLE IF EXISTS IdentityToken          CASCADE;
DROP TABLE IF EXISTS AuthAuditLog           CASCADE;
DROP TABLE IF EXISTS AgencyEvent            CASCADE;
DROP TABLE IF EXISTS AppUserEvent           CASCADE;
DROP TABLE IF EXISTS RelyingPartyEvent      CASCADE;
DROP TABLE IF EXISTS RelyingPartySubjectKey CASCADE;
DROP TABLE IF EXISTS RelyingParty           CASCADE;
DROP TABLE IF EXISTS ExchangeReceiptLog     CASCADE;
DROP TABLE IF EXISTS CredentialCopy         CASCADE;
DROP TABLE IF EXISTS HolderKeyEvent CASCADE;
DROP TABLE IF EXISTS HolderRegistrationCode CASCADE;
DROP TABLE IF EXISTS TimestampLog           CASCADE;
DROP TABLE IF EXISTS ChainAnchor            CASCADE;
DROP TABLE IF EXISTS BackupEvent            CASCADE;
DROP TABLE IF EXISTS RestoreRecord          CASCADE;
DROP TABLE IF EXISTS ExchangeNonce          CASCADE;
DROP TABLE IF EXISTS AuthCodeConsumed       CASCADE;
DROP TABLE IF EXISTS AuthorityKeyEvent      CASCADE;
DROP TABLE IF EXISTS AppUser                CASCADE;
DROP TABLE IF EXISTS VerificationContext    CASCADE;
DROP TABLE IF EXISTS CryptographicAlgorithm CASCADE;
DROP TABLE IF EXISTS Agency                 CASCADE;
DROP TABLE IF EXISTS Individual             CASCADE;

-- 2026-10-09 (THREAT-MODEL). An instant column here is TIMESTAMP without a zone, and a bare
-- CURRENT_TIMESTAMP stored into one is the wall clock of the SESSION's TimeZone, which any role
-- may SET. So every default below reads (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'), and every
-- routine that reads the clock pins SET timezone = 'UTC': an instant the database records or
-- compares is on the UTC clock whatever zone the caller chose.
-- check_database_instants_read_the_utc_clock holds both.

-- ============================================================================
-- PRINCIPAL ENTITIES
-- The four principal entities (Individual, Agency, CryptographicAlgorithm,
-- VerificationContext) carry no foreign keys; they are the schema's roots.
-- ============================================================================

-- coverage:exempt — C3 root; appuser FK + uq_one_active_per_person hold; mutations gated by uc_register_individual
CREATE TABLE Individual (
    individual_id   SERIAL       PRIMARY KEY,
    legal_name      VARCHAR(200) NOT NULL
        CHECK (char_length(trim(legal_name)) >= 1),
    date_of_birth   DATE         NOT NULL,
    jurisdiction    VARCHAR(10)  NOT NULL                 -- ISO 3166-2 (e.g. 'US-PA')
        CHECK (jurisdiction ~ '^[A-Z]{2}(-[A-Z0-9]{1,3})?$'),
    enrollment_date TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
);

COMMENT ON TABLE Individual IS
  'Natural persons enrolled in the system. The token credentials this entity.';

-- coverage:exempt — configuration table; drift detected via schema_watcher's information_schema check
CREATE TABLE Agency (
    agency_id           SERIAL       PRIMARY KEY,
    name                VARCHAR(200) NOT NULL
        CHECK (char_length(trim(name)) >= 1),
    agency_type         VARCHAR(40)  NOT NULL
        CHECK (agency_type IN ('FEDERAL','STATE','COUNTY','PRIVATE','MUNICIPAL')),
    jurisdiction        VARCHAR(10)  NOT NULL
        CHECK (jurisdiction ~ '^[A-Z]{2}(-[A-Z0-9]{1,3})?$'),
    authorization_level INTEGER      NOT NULL DEFAULT 1
        CHECK (authorization_level BETWEEN 1 AND 5),
    -- PE.3b (v9.286): the agency's registered ML-DSA-65 verification key (hex).
    -- When set, the agency's tokens must be signed by this key and /verify reports
    -- issuer_authentic against it. NULL = not federated / single global key.
    signing_public_key_hex TEXT
);

COMMENT ON TABLE Agency IS
  'Federal, state, county, or private authority that issues or verifies tokens. '
  'Plays dual roles distinguished by which FK column references it: '
  'issuing_agency_id, requesting_agency_id, actor_agency_id, etc.';

-- coverage:exempt: C7 algorithm registry; polaris_app may not write it (09_grants.sql REVOKE, 2026-09-25-017); the owner's migrations change it
CREATE TABLE CryptographicAlgorithm (
    algorithm_id         SERIAL       PRIMARY KEY,
    name                 VARCHAR(60)  NOT NULL UNIQUE,
    family               VARCHAR(40)  NOT NULL,
    quantum_resistant    BOOLEAN      NOT NULL,
    nist_standard        VARCHAR(40),                -- 'FIPS 204', 'FIPS 205', etc.
    security_level_bits  INTEGER      NOT NULL
        CHECK (security_level_bits BETWEEN 80 AND 256),
    public_key_size      INTEGER,                    -- bytes
    signature_size       INTEGER,                    -- bytes
    deprecation_date     DATE                        -- NULL = not deprecated
);

COMMENT ON TABLE CryptographicAlgorithm IS
  'First-class entity (not enum) so deprecation_date and quantum_resistant '
  'are queryable. Supports UC-6 (algorithm migration audit).';

-- coverage:exempt — verification context registry; static data; mutations rare; not a runtime drift surface
CREATE TABLE VerificationContext (
    context_id          SERIAL       PRIMARY KEY,
    context_type        VARCHAR(40)  NOT NULL UNIQUE
        CHECK (context_type IN ('BANKING','EMPLOYMENT','HEALTHCARE','TRAVEL',
                                'VOTING','MOTOR_VEHICLE','GOVERNMENT_BENEFITS')),
    description         TEXT,
    requires_biometric  BOOLEAN      NOT NULL DEFAULT FALSE,
    min_security_level  INTEGER      NOT NULL DEFAULT 128
        CHECK (min_security_level >= 128)
);

COMMENT ON TABLE VerificationContext IS
  'Seven fixed verification contexts. Modeled as entity (not enum) so '
  'per-context biometric/security requirements can be queried and joined.';

-- ----------------------------------------------------------------------------
-- AppUser + AuthAuditLog. Originally lived in 10_auth.sql but were promoted
-- here in v8.24-fix so that downstream tables (RecoveryRequest from M2-7,
-- AgencyTrustAttestation from M2-8, TokenStateEpoch from M2-1) can FK to
-- AppUser without forward-reference failure on a fresh-DB initial load.
-- Seed data still lives in 10_auth.sql.
--
-- Design notes:
-- - We DO NOT use PostgreSQL's role/login system for application users. The
--   polaris_app PG role is the sole DB connection identity; application users
--   are rows in AppUser, with passwords hashed via Werkzeug's scrypt.
-- - Three roles: 'admin', 'operator', 'auditor'. Authorization is enforced
--   in the application layer via the @require_role decorator.
-- - AuthAuditLog is append-only by trigger (06_triggers.sql).
-- ----------------------------------------------------------------------------

-- coverage:exempt — C4 atomic failed-login enforced in the application, by the single-statement
-- UPDATE ... RETURNING in security.py::authenticate(), and pinned by check_c4_atomic_failed_login.
-- This line used to name sp_atomic_failed_login, tg_appuser_failed_login_atomic and
-- security_watcher: none of the three was ever defined, so it claimed a database-level guarantee
-- the schema does not make. C4 is an engineering invariant enforced where the table above says.
CREATE TABLE AppUser (
    user_id              SERIAL  PRIMARY KEY,
    username             VARCHAR(50)  NOT NULL UNIQUE,
    password_hash        VARCHAR(255) NOT NULL,
    role                 VARCHAR(20)  NOT NULL,
    is_active            BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at           TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    last_login_at        TIMESTAMP,
    failed_login_count   INTEGER      NOT NULL DEFAULT 0,
    -- When the most recent failure was recorded (migration 2026-09-17-001). The counter
    -- RESTARTS rather than incrementing when a new failure arrives more than
    -- LOGIN_FAILURE_WINDOW_MIN after this instant. That window was documented as part of the
    -- control and compared nowhere until this column existed: failures a fortnight apart
    -- accumulated toward one lockout.
    last_failed_login_at TIMESTAMP,
    locked_until         TIMESTAMP,
    -- WebAuthn MFA deadline (migration 2026-05-14-002): NULL = no requirement;
    -- a future TIMESTAMPTZ is the deadline the login flow checks against now().
    webauthn_required_after  TIMESTAMPTZ,
    -- SHA-256 of the operator's recovery code (migration 2026-05-14-003). NULL
    -- until a code is enrolled. Defined here so the canonical schema is complete;
    -- the matching migrations add these idempotently to deployed databases.
    recovery_code_hash       VARCHAR(64),
    -- P3.9 (migration 012): the authority this operator acts for. NULL means unscoped,
    -- which is correct for a single-authority instance and is the default. When set,
    -- the application puts it in polaris.operator_agency_id and the row-level policies
    -- at the end of this file filter on it. See docs/design/per-authority-isolation.md.
    agency_id                INTEGER REFERENCES Agency(agency_id),

    CONSTRAINT chk_appuser_role
        CHECK (role IN ('admin', 'operator', 'auditor')),
    CONSTRAINT chk_appuser_username_format
        CHECK (username ~ '^[a-z0-9._-]{3,50}$'),
    CONSTRAINT chk_appuser_failed_count_nonneg
        CHECK (failed_login_count >= 0),
    CONSTRAINT chk_recovery_code_hash_format
        CHECK (recovery_code_hash IS NULL OR recovery_code_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX idx_appuser_username ON AppUser(username);

COMMENT ON TABLE AppUser IS
  'Application user accounts. Distinct from PostgreSQL roles — the app '
  'connects as polaris_app regardless of which AppUser is logged in. '
  'Passwords are hashed by Werkzeug''s scrypt before storage.';

-- P3.4 (v9.288): a registered relying-party organization that calls the
-- versioned verification API (/api/v1) as itself, via OAuth2 client-credentials.
-- API-access auth ONLY: scope is constrained to 'verify' at the schema level, so
-- the identity system never becomes a login RECORD (the vocation). A relying
-- party can confirm a credential is authentic and currently authoritative, and
-- nothing else. No who-verified-whom row is kept (such a log would be a
-- surveillance store); bounding is rate limit + aggregate metrics + a coarse
-- last_used_at.
CREATE TABLE RelyingParty (
    rp_id              SERIAL       PRIMARY KEY,
    client_id          VARCHAR(64)  NOT NULL UNIQUE
        CONSTRAINT chk_rp_client_id_format CHECK (client_id ~ '^rp_[A-Za-z0-9_-]{16,}$'),
    client_secret_hash VARCHAR(255) NOT NULL,
    org_name           VARCHAR(200) NOT NULL
        CONSTRAINT chk_rp_org_name CHECK (char_length(trim(org_name)) >= 1),
    scope              VARCHAR(40)  NOT NULL DEFAULT 'verify'
        -- P8.4 (v9.326): 'authenticate' lets a relying party use the auth broker. The
        -- guard that mattered stays: no PII beyond the context's disclosure, and no
        -- record of who authenticated where (the broker keeps only consumed code hashes).
        CONSTRAINT chk_rp_scope CHECK (scope IN ('verify', 'authenticate', 'verify authenticate')),
    enabled            BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at         TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    last_used_at       TIMESTAMP,
    rate_limit_per_min INTEGER      NOT NULL DEFAULT 120
        CONSTRAINT chk_rp_rate_limit CHECK (rate_limit_per_min > 0),
    -- P8.4b (v9.336): the relying party's REGISTERED policy for the auth broker. A holder's
    -- authorize request may add a requirement, never remove one: the stored policy binds.
    -- require_holder_key asks each login for a proof signed by the holder's own registered key
    -- (polaris-login-proof/1). require_zk is the previous release's name for the step-up, kept
    -- equal to it by trg_relying_party_step_up_mirror while that release's processes may still
    -- run beside this one, and read by nothing here. A statement that clears it clears the
    -- step-up, one that names both columns too: it goes by a migration, not by an UPDATE.
    require_zk          BOOLEAN      NOT NULL DEFAULT FALSE,
    required_enrollment VARCHAR(20)
        CONSTRAINT chk_rp_required_enrollment CHECK (required_enrollment IS NULL OR required_enrollment IN ('PENDING_ENROLLMENT', 'ENROLLED', 'EXEMPT')),
    required_context_id INTEGER      REFERENCES VerificationContext(context_id),
    require_holder_key  BOOLEAN      NOT NULL DEFAULT FALSE
);

COMMENT ON TABLE RelyingParty IS
  'P3.4 relying-party organization for the /api/v1 verification API. API-access '
  'auth only: scope is CHECK-constrained to ''verify'' so identity never becomes '
  'a login record (the vocation). client_secret_hash is scrypt (never the '
  'secret). No who-verified-whom log is kept; bounding is rate limit + metrics.';

CREATE INDEX idx_relyingparty_client_id ON RelyingParty(client_id);

-- The key a relying party's login subjects are made with (docs/design/auth-broker.md): `sub` is an
-- HMAC under it, so the value one relying party knows a holder by is one no other can compute. The
-- row is written with the relying party's own (trg_relying_party_subject_key), so a backup holds
-- both or neither and no way of registering a party can leave it out. uc_renew_login_subject adds
-- the next version and says until when the one before it is answered too (ends_at). An empty key is
-- the unkeyed subject of a party registered before the keys: its subjects stay as they are until
-- its owner renews them. The application role holds no right here.
CREATE TABLE RelyingPartySubjectKey (
    rp_id       INTEGER    NOT NULL REFERENCES RelyingParty(rp_id),
    version     INTEGER    NOT NULL
        CONSTRAINT chk_rp_subject_key_version CHECK (version >= 1),
    -- 366 random bits from the server's own strong source, folded into the 32 bytes of the key.
    key         BYTEA      DEFAULT sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())
                                          || uuid_send(gen_random_uuid()))
        CONSTRAINT chk_rp_subject_key_length CHECK (octet_length(key) = 32),
    ends_at     TIMESTAMP,
    PRIMARY KEY (rp_id, version),
    CONSTRAINT chk_rp_subject_key_present CHECK (key IS NOT NULL OR version = 1)
);

-- One current key per relying party.
CREATE UNIQUE INDEX uq_rp_subject_key_current ON RelyingPartySubjectKey (rp_id) WHERE ends_at IS NULL;

-- The planner keeps no sample of the keys: ANALYZE passes this column over.
ALTER TABLE RelyingPartySubjectKey ALTER COLUMN key SET STATISTICS 0;

COMMENT ON TABLE RelyingPartySubjectKey IS
  'The key each relying party''s login subjects are made with, by version; ends_at is empty on the '
  'current one. An empty key (version 1 only) stands for the unkeyed subject. The owner''s table: '
  'the application asks uc_login_subjects for the finished values.';

-- v9.440: every decision about an AUTHORITY, recorded. Creating one wrote nothing:
-- verified by running the insert /agencies/new makes, with every audit table unchanged
-- and zero triggers on the table. An Agency issues credentials, holds keys, receives
-- quotas and federation trust, and thirty-five foreign keys point at it; it is the
-- decision underneath the ones AgencyQuota, RelyingParty and IssuerDiscretionPolicy
-- each record. See migration 2026-09-12-002-agency-events.
CREATE TABLE AgencyEvent (
    event_id      SERIAL PRIMARY KEY,
    -- Deliberately NOT a foreign key, for the reason RelyingPartyEvent is not one
    -- (v9.425): the record of what an authority was must outlive the row. `name` is
    -- denormalised here so an event reads on its own afterwards.
    agency_id     INTEGER NOT NULL,
    name          VARCHAR(200) NOT NULL,
    event_type    VARCHAR(30) NOT NULL,
    field         VARCHAR(40),
    old_value     TEXT,
    new_value     TEXT,
    -- Three-valued on purpose. TRUE: the change strictly increases what this authority
    -- MAY DO, which is creation where there was none, or a rise in authorization_level.
    -- NULL: the change moved the authority's SCOPE (its jurisdiction or its type) and the
    -- database cannot tell which way, because jurisdiction is free text and 'US' is not
    -- comparable to 'Pilot County' by any ordering SQL has. FALSE: it granted nothing,
    -- which is a rename or a fall in level.
    --
    -- The assessor's filter is therefore `widened IS NOT FALSE`, not `widened`. Marking a
    -- rescope FALSE would let a county authority become a national one without appearing
    -- in the list of changes that gave an authority more reach; marking it TRUE would put
    -- a claim in the record that nothing checked. NULL says what is true, which is that
    -- someone has to look.
    widened       BOOLEAN DEFAULT FALSE,
    actor         VARCHAR(100),
    db_role       VARCHAR(100) NOT NULL DEFAULT session_user,
    justification VARCHAR(500),
    recorded_at   TIMESTAMP NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    CONSTRAINT chk_agency_event_type CHECK (event_type IN (
        'CREATED', 'RENAMED', 'LEVEL_CHANGED', 'TYPE_CHANGED',
        'JURISDICTION_CHANGED', 'SIGNING_KEY_CHANGED')),
    CONSTRAINT chk_agency_event_field CHECK (
        (event_type = 'CREATED' AND field IS NULL) OR
        (event_type <> 'CREATED' AND field IS NOT NULL))
);

COMMENT ON TABLE AgencyEvent IS
  'Append-only record of every decision about an authority (v9.440): its creation, '
  'its renaming, and any change to the level, type, jurisdiction or signing key it '
  'operates under. Written by trg_agency_audited from the row diff rather than by the '
  'caller, so a change made in psql is recorded on the same terms as one made through '
  'the console. `widened` marks a change that increases what the authority may do -- '
  'creation, or a raised authorization_level -- which is what an assessor filters for.';

CREATE INDEX idx_agency_event_agency ON AgencyEvent (agency_id, recorded_at DESC);
CREATE INDEX idx_agency_event_widened ON AgencyEvent (recorded_at DESC)
    WHERE widened IS NOT FALSE;  -- matches the filter agency-history --widened-only runs

CREATE TABLE AppUserEvent (
    event_id      SERIAL PRIMARY KEY,
    -- Deliberately NOT a foreign key, for the reason AgencyEvent is not one (v9.440):
    -- an account is removable and the record of what it was given has to outlive it.
    user_id       INTEGER NOT NULL,
    username      VARCHAR(60) NOT NULL,
    event_type    VARCHAR(30) NOT NULL,
    field         VARCHAR(40),
    -- NEVER a secret. password_hash and recovery_code_hash are recorded as the FACT
    -- that they changed and never as a value, held by chk_app_user_event_no_secret
    -- below rather than by the trigger alone: a record of the account table is not a
    -- place to accumulate old password hashes to attack offline.
    old_value     TEXT,
    new_value     TEXT,
    -- Three-valued, for the reason AgencyEvent.widened is (v9.440). TRUE: the change
    -- gave this account more than it had -- it was created, its role rose, it was
    -- reactivated, or its hardware-key deadline moved further away. FALSE: it granted
    -- nothing. NULL: the account moved between authorities, which P3.9 makes a real
    -- boundary and which the database cannot rank, since neither agency is above the
    -- other. The assessor's filter is `widened IS NOT FALSE`.
    widened       BOOLEAN DEFAULT FALSE,
    actor         VARCHAR(100),
    db_role       VARCHAR(100) NOT NULL DEFAULT session_user,
    justification VARCHAR(500),
    recorded_at   TIMESTAMP NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    CONSTRAINT chk_app_user_event_type CHECK (event_type IN (
        'CREATED', 'DELETED', 'RENAMED', 'ROLE_CHANGED', 'ACTIVATED', 'DEACTIVATED',
        'WEBAUTHN_DEADLINE_CHANGED', 'AGENCY_CHANGED', 'PASSWORD_CHANGED',
        'RECOVERY_CODE_CHANGED')),
    CONSTRAINT chk_app_user_event_field CHECK (
        (event_type IN ('CREATED', 'DELETED') AND field IS NULL) OR
        (event_type NOT IN ('CREATED', 'DELETED') AND field IS NOT NULL)),
    CONSTRAINT chk_app_user_event_no_secret CHECK (
        event_type NOT IN ('PASSWORD_CHANGED', 'RECOVERY_CODE_CHANGED')
        OR (old_value IS NULL AND new_value IS NULL))
);

COMMENT ON TABLE AppUserEvent IS
    'Append-only record of every decision about an operator account (v9.443). Written '
    'by trg_app_user_audited from the row diff, never by the caller. Holds no secret: '
    'a password or recovery-code change is recorded as the fact and never as a value.';

CREATE INDEX idx_appuserevent_user ON AppUserEvent (user_id, event_id);
CREATE INDEX idx_appuserevent_widened ON AppUserEvent (recorded_at)
    WHERE widened IS NOT FALSE;

-- v9.425: every decision about an outside relying party, recorded. Registering one,
-- turning its step-up off, disabling it: all three used to write
-- nothing anywhere, verified by running them. RelyingParty cannot become append-only
-- the way AgencyQuota did in v9.424 -- the row is live and the app writes last_used_at
-- on every call -- so this is the AuthorityKeyEvent shape: an append-only event table
-- beside a live subject, written by trg_relying_party_audited from the row diff rather
-- than by the caller, so a change made in psql is recorded on the same terms as one
-- made through the CLI. See migration 2026-09-11-018-relying-party-events.
CREATE TABLE RelyingPartyEvent (
    event_id        SERIAL PRIMARY KEY,
    -- Deliberately NOT a foreign key to RelyingParty. A relying party is an outside
    -- organisation and a contract ends; the party row gets deleted. The record of what
    -- was decided about it must outlive it, which a restrictive FK would forbid and a
    -- cascading one would erase. client_id is denormalised here for the same reason, so
    -- an event reads on its own after its subject is gone. The only writer is the
    -- trigger, which takes both from NEW, so there is no integrity to lose.
    rp_id           INTEGER NOT NULL,
    client_id       VARCHAR(64) NOT NULL,
    event_type      VARCHAR(30) NOT NULL,
    -- What changed, as text, so the row reads on its own without joining back to
    -- a table whose current value is by definition no longer what it was.
    field           VARCHAR(40),
    old_value       TEXT,
    new_value       TEXT,
    -- TRUE when the change REDUCED what the relying party must satisfy before it
    -- learns something about a person: the step-up turned off, a
    -- required enrollment status dropped, the context restriction lifted, the
    -- credential enabled, the rate limit raised. This is the column an assessor
    -- filters on, and the reason the table is worth more than a diff log.
    -- Three-valued since v9.448, for the reason AgencyEvent.widened is. TRUE: the change
    -- reduced what the party must satisfy, or gave it a capability it did not hold. FALSE:
    -- it granted nothing. NULL: the change moved the party's reach sideways -- a different
    -- enrollment population, a different context -- and no ordering puts one above the
    -- other. The assessor's filter is `weakened IS NOT FALSE`.
    weakened        BOOLEAN DEFAULT FALSE,
    -- Who. `actor` is what the application declared for this transaction and may
    -- be absent; `db_role` is session_user and never is, so no event is anonymous.
    actor           VARCHAR(100),
    db_role         VARCHAR(100) NOT NULL DEFAULT session_user,
    justification   VARCHAR(500),
    recorded_at     TIMESTAMP NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    CONSTRAINT chk_rp_event_type CHECK (event_type IN (
        'REGISTERED', 'POLICY_CHANGED', 'ENABLED', 'DISABLED',
        'RATE_LIMIT_CHANGED', 'SECRET_ROTATED', 'RENAMED', 'SCOPE_CHANGED')),
    -- A change event names the field it changed; a registration does not.
    CONSTRAINT chk_rp_event_field CHECK (
        (event_type = 'REGISTERED' AND field IS NULL) OR
        (event_type <> 'REGISTERED' AND field IS NOT NULL))
);

COMMENT ON TABLE RelyingPartyEvent IS
  'Append-only record of every decision about an outside relying party (v9.425): '
  'registration, policy change, enable/disable, secret rotation, rename. Written by '
  'the trg_relying_party_audited trigger from the row diff, not by the caller, so a '
  'change made in psql is recorded on the same terms as one made through the CLI. '
  '`weakened` marks a change that reduced what the party must satisfy before it '
  'learns something about a person -- the step-up turned off is the '
  'case this table exists for.';

CREATE INDEX idx_rp_event_rp ON RelyingPartyEvent (rp_id, recorded_at DESC);
CREATE INDEX idx_rp_event_weakened ON RelyingPartyEvent (recorded_at DESC)
    WHERE weakened IS NOT FALSE;  -- matches the filter rp-history --weakened-only runs

-- P8.2c (v9.322): the exchange-receipt TRANSPARENCY LOG. A receipt itself is never
-- retained (evidence without retention); only its SHA3-256 -- a commitment that
-- reveals nothing -- joins this append-only sequence, which the app publishes as a
-- second RFC-6962 log (/api/v1/transparency/receipts/*). The SET of receipts is
-- therefore provably append-only and independently monitorable while no receipt
-- is stored. Strictly append-only (trg_receipt_log_append_only, no carve-out) and
-- polaris_app holds INSERT but not UPDATE/DELETE (09_grants.sql).
CREATE TABLE ExchangeReceiptLog (
    seq            BIGSERIAL    PRIMARY KEY,
    receipt_hash   CHAR(64)     NOT NULL UNIQUE
        CONSTRAINT chk_receipt_log_hash CHECK (receipt_hash ~ '^[0-9a-f]{64}$'),
    minted_at      TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
);

COMMENT ON TABLE ExchangeReceiptLog IS
  'P8.2c append-only transparency log over exchange receipts: one row per minted '
  'receipt holding ONLY its SHA3-256 (the receipt is never retained). Published as '
  'an RFC-6962 log; strictly append-only by trigger and by privilege.';

-- P8.5b (v9.341): the TIMESTAMP TRANSPARENCY LOG. The timestamp authority keeps no
-- per-request record; when a caller asks for an ANCHORED timestamp (its own choice,
-- for evidence that must survive the authority's key being stolen later), only the
-- timestamp's SHA3-256 joins this append-only sequence, published as an RFC-6962 log
-- with signed heads: for a verifier that names witnesses, a stolen key alone cannot
-- anchor a timestamp, since its hash has to be in this log. One digest and one instant
-- per anchored timestamp; no document, no requester, no unanchored request is ever
-- recorded here.
CREATE TABLE TimestampLog (
    seq             BIGSERIAL    PRIMARY KEY,
    timestamp_hash  CHAR(64)     NOT NULL UNIQUE
        CONSTRAINT chk_timestamp_log_hash CHECK (timestamp_hash ~ '^[0-9a-f]{64}$'),
    anchored_at     TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
);

COMMENT ON TABLE TimestampLog IS
  'P8.5b append-only transparency log over ANCHORED timestamps (the caller opts in): '
  'one row per anchored timestamp holding ONLY its SHA3-256 (the timestamp is never '
  'retained; unanchored timestamps leave no row). Published as an RFC-6962 log; '
  'strictly append-only by trigger and by privilege.';

-- 013 (2026-10-04): the logs' public-chain anchors (lab/strategy/013, docs/design/transparency-log.md).
-- At the operator's cadence one checkpoint, the canonical JSON of the three logs' signed tree
-- heads, is committed to Bitcoin through OpenTimestamps, and a row records it once the proof
-- reaches a block: the checkpoint's exact bytes, the proof, and the block's height and raw
-- header. The row is not the evidence; a verifier rereads the proof against block headers it
-- reads itself. It is what the instance publishes beside its heads, so it is append-only and
-- only the schema owner writes it. No personal data: the heads are already public.
CREATE TABLE ChainAnchor (
    anchor_id          SERIAL       PRIMARY KEY,
    checkpoint         BYTEA        NOT NULL
        CONSTRAINT chk_chain_anchor_checkpoint_size CHECK (octet_length(checkpoint) BETWEEN 2 AND 262144),
    checkpoint_sha256  CHAR(64)     NOT NULL UNIQUE
        CONSTRAINT chk_chain_anchor_digest CHECK (checkpoint_sha256 = encode(sha256(checkpoint), 'hex')),
    chain              VARCHAR(20)  NOT NULL
        CONSTRAINT chk_chain_anchor_chain CHECK (chain = 'BITCOIN'),
    method             VARCHAR(20)  NOT NULL
        CONSTRAINT chk_chain_anchor_method CHECK (method = 'OPENTIMESTAMPS'),
    proof              BYTEA        NOT NULL
        CONSTRAINT chk_chain_anchor_proof_size CHECK (octet_length(proof) BETWEEN 1 AND 65536),
    block_height       INTEGER      NOT NULL
        CONSTRAINT chk_chain_anchor_height CHECK (block_height >= 0),
    block_header_hex   CHAR(160)    NOT NULL
        CONSTRAINT chk_chain_anchor_header CHECK (block_header_hex ~ '^[0-9a-f]{160}$'),
    recorded_at        TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    recorded_by        VARCHAR(50)  NOT NULL
);

COMMENT ON TABLE ChainAnchor IS
  '013: each checkpoint of the transparency logs committed to a public chain (Bitcoin, through '
  'OpenTimestamps): the checkpoint bytes, whose SHA-256 the database derives, the proof and the '
  'block. Published at /api/v1/transparency/anchors; verified by polaris-verify against block '
  'headers the verifier reads itself, never against this row. Append-only by trigger; written '
  'only by the schema owner (polaris anchor-record).';

-- Lab record 017 (gate row OP-15, 2026-10-07): the record of backups that completed and dumps
-- whose contents were verified, so the application can say how old the newest one is and page when it is too
-- old. Written by the schema owner from the backup scripts, after the backup itself succeeded.
CREATE TABLE BackupEvent (
    event_id       BIGSERIAL    PRIMARY KEY,
    kind           VARCHAR(20)  NOT NULL
        CONSTRAINT chk_backup_event_kind CHECK (kind IN ('dump', 'pgbackrest', 'dump-verified', 'restore-verified')),
    completed_at   TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    location       VARCHAR(300) NOT NULL
        CONSTRAINT chk_backup_event_location CHECK (length(btrim(location)) BETWEEN 1 AND 300),
    detail         VARCHAR(300),
    recorded_by    VARCHAR(100) NOT NULL DEFAULT session_user
);

COMMENT ON TABLE BackupEvent IS
  'Lab record 017 (gate rows OP-15, OP-11): each backup that completed, and each that was verified: '
  'a pg_dump tarball (polaris-backup.sh), a pgBackRest backup, a dump extracted and checked against '
  'its manifest (polaris-backup.sh --verify-latest), a pgBackRest backup restored and the copy proven '
  'against the live database (polaris-restore-check.sh). Recorded by the schema owner '
  'after the backup itself succeeded; where it went, never a credential. The application reads '
  'the newest time per kind for /metrics (PolarisBackupStale). Append-only by trigger.';

-- Lab record 017 (gate row OP-13, 2026-10-07): each reconciliation after a restore to an earlier
-- point. A restore to T loses every change made after T, including the ones that withdrew trust or
-- access; scripts/polaris-reconcile-restore.py re-applies those from a copy of the archive's end,
-- through the procedures that made them, and records here what it did and what it could not.
-- Written by the schema owner from that script.
CREATE TABLE RestoreRecord (
    restore_id     BIGSERIAL    PRIMARY KEY,
    target_time    TIMESTAMPTZ  NOT NULL,
    archive_end    TIMESTAMPTZ  NOT NULL,
    recorded_at    TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    operator       VARCHAR(100) NOT NULL
        CONSTRAINT chk_restore_record_operator CHECK (length(btrim(operator)) BETWEEN 1 AND 100),
    outcome        VARCHAR(20)  NOT NULL
        CONSTRAINT chk_restore_record_outcome CHECK (outcome IN ('reconciled', 'incomplete')),
    report         JSONB        NOT NULL,
    recorded_by    VARCHAR(100) NOT NULL DEFAULT session_user,
    CONSTRAINT chk_restore_record_window CHECK (archive_end > target_time)
);

COMMENT ON TABLE RestoreRecord IS
  'Lab record 017 (gate row OP-13): each reconciliation after a restore to an earlier point: the '
  'point restored to, the archive''s end it was reconciled against, the withdrawals re-applied, '
  'the ones excluded or still open and why, the grants and records not re-made. Written by the '
  'schema owner (scripts/polaris-reconcile-restore.py). Append-only by trigger.';

-- P8.2d (v9.324): the exchange gateway's REPLAY REGISTER. A requester's signed exchange
-- envelope carries a nonce; the gateway consumes (requester key, nonce) here BEFORE
-- forwarding, so an identical envelope replayed to any worker is refused (409) and a
-- request is never delivered twice. Institutional identity (a key hash) and a nonce only:
-- no body, no person. Append-only (a consumed nonce must never be un-consumed) by trigger
-- and by privilege, exactly like ZkVerificationNonce.
CREATE TABLE ExchangeNonce (
    requester_key_hash CHAR(64)     NOT NULL
        CONSTRAINT chk_exchange_nonce_key CHECK (requester_key_hash ~ '^[0-9a-f]{64}$'),
    nonce              VARCHAR(64)  NOT NULL
        CONSTRAINT chk_exchange_nonce_len CHECK (char_length(nonce) BETWEEN 1 AND 64),
    consumed_at        TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    PRIMARY KEY (requester_key_hash, nonce)
);

COMMENT ON TABLE ExchangeNonce IS
  'P8.2d exchange-gateway replay register: (SHA3-256 of the requester key, nonce) consumed '
  'before an exchange is forwarded; a replay hits the primary key and is refused. No body, '
  'no person. Append-only by trigger and by privilege.';

-- P8.4 (v9.326): the auth broker's CONSUMED-CODE register. An authorization code is a
-- stateless signed blob; consuming its SHA3-256 here makes it single-use across every
-- worker (a replay hits the primary key). ONLY the code hash is kept: no subject, no
-- relying party, no instant of login -- the broker holds no record of who authenticated
-- where. Append-only by trigger and by privilege.
CREATE TABLE AuthCodeConsumed (
    code_hash    CHAR(64)   PRIMARY KEY
        CONSTRAINT chk_auth_code_hash CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    consumed_at  TIMESTAMP  NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
);

COMMENT ON TABLE AuthCodeConsumed IS
  'Spent one-time values: the P8.4 auth broker''s authorization codes, and the OpenID4VCI '
  'pre-authorized codes, access tokens and nonces (SHA3-256 of the value only; no subject, '
  'no relying party): single use across workers. Append-only by trigger and by privilege.';

-- P8.7b (v9.328): the AUTHORITY KEY REGISTER. Every event in an authority key's life --
-- registered, retired (an orderly rotation), compromised (untrusted from an instant that
-- may predate the discovery) -- is an append-only row; the current status of each key is
-- the view AuthorityKeyCurrent over these rows. The signed trust list (polaris-trust-list/1)
-- publishes it, and manifests and the registry report real statuses from it. Transitions
-- are one-way by construction: a later row never revives a key. No token, no person.
CREATE TABLE AuthorityKeyEvent (
    event_id        SERIAL       PRIMARY KEY,
    agency_id       INTEGER      NOT NULL REFERENCES Agency(agency_id),
    public_key_hex  TEXT         NOT NULL
        CONSTRAINT chk_authority_key_hex CHECK (public_key_hex ~ '^[0-9a-f]{64,}$'),
    algorithm       VARCHAR(40)  NOT NULL DEFAULT 'ML-DSA-65'
        CONSTRAINT chk_authority_key_algorithm CHECK (algorithm IN ('ML-DSA-65', 'ML-DSA-87', 'Falcon-padded-1024')),
    event           VARCHAR(20)  NOT NULL
        CONSTRAINT chk_authority_key_event CHECK (event IN ('registered', 'retired', 'compromised')),
    effective_at    TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    recorded_at     TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    note            VARCHAR(200)
);

COMMENT ON TABLE AuthorityKeyEvent IS
  'P8.7b append-only register of authority key events (registered / retired / compromised, '
  'effective from an instant). AuthorityKeyCurrent derives each key''s status; the signed '
  'trust list publishes it. One-way by construction; append-only by trigger and privilege.';

-- A hash index: an ML-DSA-65 public key is 3904 hex characters, beyond a btree's row limit;
-- a hash index stores the hash and serves the equality lookups the view and the app make.
CREATE INDEX idx_authority_key_event_key ON AuthorityKeyEvent USING hash (public_key_hex);

-- coverage:exempt — C1 AoR enforced by tg_authauditlog_append_only; schema_watcher verifies the trigger exists
CREATE TABLE AuthAuditLog (
    audit_id       BIGSERIAL,
    event_timestamp    TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    event_type         VARCHAR(40)  NOT NULL,
    username           VARCHAR(50),
    user_id            INTEGER,
    ip_address         VARCHAR(45),
    user_agent         VARCHAR(255),
    detail             VARCHAR(500),

    -- v9.450: the ten below were added by migration 2026-09-01-001-operator-session and
    -- never came back to this file, so a database built from the schema files alone --
    -- which is what a bare load gives you -- REFUSED them. Measured: an insert of
    -- WEBAUTHN_REGISTERED failed the CHECK on a load-only build. This file is meant to be
    -- the complete schema on its own; a migration widening a vocabulary has to be
    -- reflected here or the two describe different databases.
    CONSTRAINT chk_authaudit_event_type
        CHECK (event_type IN (
            'LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_LOCKED',
            -- 2026-09-17: what `authenticate` actually establishes. LOGIN_SUCCESS
            -- is written when a login COMPLETES; this is written when a password is
            -- verified, which is a different event whenever a second factor is owed.
            'PASSWORD_VERIFIED',
            'LOGOUT',
            'PASSWORD_CHANGED', 'ACCOUNT_CREATED', 'ACCOUNT_DEACTIVATED',
            'CSRF_REJECTED', 'AUTH_REQUIRED', 'AUTHZ_DENIED',
            'RATE_LIMITED',
            'WEBAUTHN_REGISTERED', 'WEBAUTHN_ASSERTED', 'WEBAUTHN_ASSERTION_FAILED',
            'WEBAUTHN_DEREGISTERED', 'WEBAUTHN_REGISTRATION_REFUSED',
            'EMERGENCY_PASSWORD_LOGIN_AUTHORIZED', 'NETWORK_POLICY_DENIED',
            'SESSION_EVICTED', 'SESSION_EXPIRED', 'SESSION_REVOKED',
            -- 2026-09-28: an operator offered a wallet copy of a credential (OpenID4VCI).
            'WALLET_COPY_OFFERED'
        )),
    -- v9.245 (roadmap P2.1): the partition key must be part of the primary key.
    PRIMARY KEY (audit_id, event_timestamp)
)
PARTITION BY RANGE (event_timestamp);
-- The DEFAULT partition catches historical / out-of-window rows (the seed
-- data's fixed 2026 timestamps, and any month the manager has not premade).
-- uc_ensure_event_partitions() premakes the monthly partitions new rows land in.
CREATE TABLE AuthAuditLog_default PARTITION OF AuthAuditLog DEFAULT;

CREATE INDEX idx_authaudit_timestamp ON AuthAuditLog(event_timestamp DESC);
CREATE INDEX idx_authaudit_user      ON AuthAuditLog(user_id);
CREATE INDEX idx_authaudit_event     ON AuthAuditLog(event_type);

COMMENT ON TABLE AuthAuditLog IS
  'Append-only log of authentication and authorization events. '
  'Captures successes, failures, lockouts, CSRF rejections, and authz denials.';

-- ============================================================================
-- CENTRAL ARTIFACT
-- IdentityToken is the schema''s hub. Six FKs (one self-referential), the
-- partial unique constraint, and CHECK constraints on three enumerated columns.
-- ============================================================================

-- coverage:exempt — C3 enforced by uq_one_active_per_person partial unique index; C2 ZK constraint at engine; cognitive-layer redundancy would dilute trigger-layer responsibility
CREATE TABLE IdentityToken (
    token_id                     SERIAL       PRIMARY KEY,
    token_value                  VARCHAR(128) NOT NULL UNIQUE,    -- canonical token serial
    physical_serial              VARCHAR(64)  NOT NULL UNIQUE,    -- hardware serial
    hardware_model               VARCHAR(50),
    biometric_binding_type       VARCHAR(20)  NOT NULL
        CHECK (biometric_binding_type IN ('NONE','FINGERPRINT','FACE','IRIS')),
    biometric_enrolled_date      TIMESTAMP,
    enrollment_witness_agency_id INTEGER REFERENCES Agency(agency_id),
    liveness_check_type          VARCHAR(20)
        CHECK (liveness_check_type IN ('PASSIVE','ACTIVE_CHALLENGE','MULTI_MODAL')),
    individual_id                INTEGER NOT NULL REFERENCES Individual(individual_id),
    issuing_agency_id            INTEGER NOT NULL REFERENCES Agency(agency_id),
    algorithm_id                 INTEGER NOT NULL REFERENCES CryptographicAlgorithm(algorithm_id),
    predecessor_token_id         INTEGER REFERENCES IdentityToken(token_id),  -- self-referential, nullable
    activation_sequence          INTEGER NOT NULL DEFAULT 1
        CHECK (activation_sequence >= 1),
    status                       VARCHAR(20) NOT NULL DEFAULT 'RESERVE'
        CHECK (status IN ('ACTIVE','RESERVE','DORMANT','REVOKED','LOST','EXPIRED')),
    issued_date                  TIMESTAMP   NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    activated_date               TIMESTAMP,
    expiration_date              DATE,
    -- v8.24 / R11-5 / M2-10: optional duress-code commitment (Werkzeug scrypt hash).
    -- NULL = no duress code enrolled. When set, the verification flow checks the
    -- holder's typed duress_code against this hash with constant-time comparison.
    -- A match silently writes a DuressEvent row and the user-visible verification
    -- proceeds as normal (R2 audit refinement — identical observable behavior).
    duress_code_hash             VARCHAR(255),
    -- Temporal sanity: activated_date and expiration_date must come after issued_date.
    CONSTRAINT chk_token_time_order CHECK (
        (activated_date  IS NULL OR activated_date  >= issued_date) AND
        (expiration_date IS NULL OR expiration_date >= issued_date::date)
    ),
    -- 2026-09-27 (WIRE-SPEC 3.7): a token value is a credential serial. Issuance signs
    -- SHA3-256(token_value) with no domain and every other artifact signs SHA3-256 of a JSON
    -- statement, which begins with '{'; a token value that could be one would make an issued
    -- credential's signature interchangeable with an artifact's. Non-empty, at most 128 bytes
    -- of UTF-8 (the column counts characters), first character not '{', and no control
    -- character (U+0001-U+001F, U+007F-U+009F; PostgreSQL cannot store U+0000).
    CONSTRAINT chk_token_value_is_a_serial CHECK (
        token_value <> ''
        AND octet_length(token_value) <= 128
        AND left(token_value, 1) <> '{'
        AND token_value !~ '[\u0001-\u001f\u007f-\u009f]'
    ),
    -- A non-NULL duress_code_hash must be a Werkzeug scrypt hash (length ≥ 20 chars
    -- is a generous floor; a real scrypt hash is ~150 chars).
    CONSTRAINT chk_duress_hash_well_formed CHECK (
        duress_code_hash IS NULL OR char_length(duress_code_hash) >= 20
    )
    -- One-active-per-person invariant is enforced via a partial unique INDEX
    -- (created in 02_indexes.sql), not a CONSTRAINT, because the application
    -- requires the uniqueness to apply only to status='ACTIVE'. PostgreSQL
    -- supports partial uniqueness through CREATE UNIQUE INDEX ... WHERE,
    -- which is the standard idiom for this pattern.
    --
    -- UC-4 (reserve activation after loss) avoids any need for deferred-
    -- constraint semantics by ordering the swap: the lost token transitions
    -- to its terminal status first (releasing it from the partial-index
    -- predicate), then the reserve is promoted to ACTIVE. See
    -- uc4_activate_reserve in 05_procedures.sql.
);

COMMENT ON TABLE IdentityToken IS
  'The credential. Schema''s central hub: every other relationship either '
  'originates from or terminates at this entity. Six FKs (one self-referential).';

COMMENT ON COLUMN IdentityToken.predecessor_token_id IS
  'Self-referential FK capturing token succession. NULL for the first token '
  'in any holder''s sequence. Walked recursively to reconstruct lineage.';

-- ============================================================================
-- RECORD ENTITIES
-- These attach to IdentityToken via mandatory FKs (token_id) and capture
-- events or state derived from the central artifact.
-- ============================================================================

-- coverage:exempt — C1 AoR enforced by tg_tokenlifecycleevent_append_only; schema_watcher verifies via EXPECTED_AOR_TABLES
CREATE TABLE TokenLifecycleEvent (
    event_id    BIGSERIAL,
    token_id        INTEGER   NOT NULL REFERENCES IdentityToken(token_id),
    actor_agency_id INTEGER            REFERENCES Agency(agency_id),  -- nullable: device events have no agency actor
    event_type      VARCHAR(20) NOT NULL
        CHECK (event_type IN ('ISSUED','ACTIVATED','DEACTIVATED',
                              'DEVICE_BOUND','DEVICE_REVOKED',
                              'REVOKED','LOST','EXPIRED','REPLACED')),
    event_timestamp TIMESTAMP   NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    reason_code     VARCHAR(60),
    -- Geographic coordinates of the event. Nullable so legacy events without
    -- recorded location remain valid; cluster aggregation IS NULL-tolerant.
    latitude        DOUBLE PRECISION CHECK (latitude  IS NULL OR (latitude  BETWEEN  -90 AND  90)),
    longitude       DOUBLE PRECISION CHECK (longitude IS NULL OR (longitude BETWEEN -180 AND 180)),
    -- v9.245 (roadmap P2.1): the partition key must be part of the primary key.
    PRIMARY KEY (event_id, event_timestamp)
)
PARTITION BY RANGE (event_timestamp);
-- The DEFAULT partition catches historical / out-of-window rows (the seed
-- data's fixed 2026 timestamps, and any month the manager has not premade).
-- uc_ensure_event_partitions() premakes the monthly partitions new rows land in.
CREATE TABLE TokenLifecycleEvent_default PARTITION OF TokenLifecycleEvent DEFAULT;

COMMENT ON TABLE TokenLifecycleEvent IS
  'Append-only audit trail. actor_agency_id is the agency that performed the '
  'specific transition (may differ from issuing_agency_id; nullable for '
  'device-binding events with no human agency actor). The append-only invariant '
  'is enforced by convention and tooling (see 06_triggers.sql), not storage engine.';

CREATE TABLE VerificationEvent (
    event_id         BIGSERIAL,
    token_id             INTEGER            REFERENCES IdentityToken(token_id),  -- NULLABLE: ZERO_KNOWLEDGE
    requesting_agency_id INTEGER   NOT NULL REFERENCES Agency(agency_id),
    context_id           INTEGER   NOT NULL REFERENCES VerificationContext(context_id),
    event_timestamp      TIMESTAMP NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    outcome              VARCHAR(20) NOT NULL
        CHECK (outcome IN ('SUCCESS','FAILURE','EXPIRED','UNAUTHORIZED')),
    disclosure_level     VARCHAR(20) NOT NULL
        CHECK (disclosure_level IN ('ZERO_KNOWLEDGE','SELECTIVE','FULL')),
    proof_commitment     VARCHAR(128),                              -- ZK commitment hash
    requestor_location   VARCHAR(200),
    -- Geographic coordinates of where the verification was attempted. Used by
    -- the operational atlas's spatial aggregation. Nullable for legacy rows;
    -- new rows must populate from agency / requestor location lookup.
    latitude             DOUBLE PRECISION CHECK (latitude  IS NULL OR (latitude  BETWEEN  -90 AND  90)),
    longitude            DOUBLE PRECISION CHECK (longitude IS NULL OR (longitude BETWEEN -180 AND 180)),
    -- v9.20 / migration 2026-05-14..15. Operator-supplied free-text reason for
    -- THIS verification. NULL = no purpose supplied. Defined here so the
    -- canonical schema is complete on its own; the matching migration adds it
    -- idempotently to already-deployed databases.
    --
    -- Anti-coercion-direct (the Vocation): a coerced verification leaves a
    -- stated-purpose trail — the coercer's stated context becomes part of the
    -- permanent evidentiary chain. So, UNLIKE requestor_location (which
    -- uc7_warrant_audit and the /verifications + /atlas read paths redact to
    -- NULL for ZERO_KNOWLEDGE rows, C6), this column is RETAINED verbatim on
    -- every disclosure level, ZERO_KNOWLEDGE included. Redacting it would
    -- destroy the evidence trail it exists to create — do NOT add a ZK-redaction
    -- CASE here (polaris_checks.check_coercion_evidence_retained guards this).
    -- It does not weaken C2: a ZERO_KNOWLEDGE row still carries no token_id
    -- (chk_disclosure_token_consistency), so the holder is not derivable from it.
    requesting_purpose_text VARCHAR(280),
    -- Disclosure-level integrity: ZERO_KNOWLEDGE events MUST NOT carry token_id;
    -- FULL events MUST carry token_id. SELECTIVE may go either way depending on
    -- which attributes are disclosed.
    CONSTRAINT chk_disclosure_token_consistency CHECK (
        (disclosure_level = 'ZERO_KNOWLEDGE' AND token_id IS NULL) OR
        (disclosure_level = 'FULL'           AND token_id IS NOT NULL) OR
        (disclosure_level = 'SELECTIVE')
    ),
    CONSTRAINT chk_purpose_text_length CHECK (
        requesting_purpose_text IS NULL
        OR char_length(TRIM(BOTH FROM requesting_purpose_text)) BETWEEN 1 AND 280
    ),
    -- v9.245 (roadmap P2.1): the partition key must be part of the primary key.
    PRIMARY KEY (event_id, event_timestamp)
)
PARTITION BY RANGE (event_timestamp);
-- The DEFAULT partition catches historical / out-of-window rows (the seed
-- data's fixed 2026 timestamps, and any month the manager has not premade).
-- uc_ensure_event_partitions() premakes the monthly partitions new rows land in.
CREATE TABLE VerificationEvent_default PARTITION OF VerificationEvent DEFAULT;

COMMENT ON TABLE VerificationEvent IS
  'High-volume transactional table. token_id is nullable so ZERO_KNOWLEDGE '
  'verifications produce no token-identifying record. The disclosure_level '
  'column is the schema''s architectural protection against the verification '
  'log functioning as a surveillance database.';

-- coverage:exempt — M2-5 device-binding via webauthn_auth.py + uc_bind_device
CREATE TABLE DeviceBinding (
    binding_id         SERIAL      PRIMARY KEY,
    token_id           INTEGER     NOT NULL REFERENCES IdentityToken(token_id),
    device_type        VARCHAR(20) NOT NULL
        CHECK (device_type IN ('PHONE','TABLET','WATCH')),
    device_fingerprint VARCHAR(128) NOT NULL UNIQUE,                 -- secure-enclave-attested
    binding_method     VARCHAR(40) NOT NULL
        CHECK (binding_method IN ('SECURE_ENCLAVE','TITAN_SECURITY','TRUSTED_PLATFORM_MODULE')),
    authorized_date    TIMESTAMP   NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    expires_date       TIMESTAMP,
    status             VARCHAR(20) NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE','REVOKED')),
    revocation_reason  VARCHAR(60)
);

COMMENT ON TABLE DeviceBinding IS
  'Digital projection of physical token to a personal device''s secure enclave. '
  'No backup credential is ever stored on a server; this table records only '
  'binding metadata.';

-- coverage:exempt — anchoring lifecycle in anchoring.py + uc_anchor_record; structural tests in test_app.py::AnchoringTests
CREATE TABLE BlockchainAnchor (
    anchor_id        SERIAL      PRIMARY KEY,
    token_id         INTEGER     NOT NULL REFERENCES IdentityToken(token_id),
    did              VARCHAR(200) NOT NULL UNIQUE,                   -- W3C Decentralized Identifier
    commitment_hash  VARCHAR(128) NOT NULL
        -- v8.46: hex CHECK, optionally `0x`-prefixed as the seed values carry.
        CHECK (commitment_hash ~ '^(0x)?[0-9a-fA-F]+$'),
    ledger_network   VARCHAR(40) NOT NULL
        CHECK (ledger_network IN ('ALGORAND_PQ','HYPERLEDGER_INDY','CUSTOM_LATTICE')),
    anchor_tx_hash   VARCHAR(128),                                    -- ledger transaction id
    anchored_date    TIMESTAMP   NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    status           VARCHAR(20) NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE','SUPERSEDED','REVOKED')),

    -- v8.21 / R10-2 / M2-2: Merkle-log commitment fields.
    -- batch_id NULL = pending (not yet batched); NOT NULL = committed.
    -- merkle_proof is the JSON inclusion path for the leaf hashed from
    -- (token_id, commitment_hash). See close_anchor_batch + anchoring.py.
    -- The FK to AnchorBatch(batch_id) is added via ALTER TABLE later
    -- in this file because AnchorBatch is defined after BlockchainAnchor
    -- (topological constraint: AnchorBatch references CryptographicAlgorithm,
    -- which appears earlier in the file, so AnchorBatch can sit near
    -- TokenSignature / IssuerDiscretionPolicy at the bottom).
    batch_id         INTEGER,
    merkle_proof     JSONB,
    CONSTRAINT anchor_proof_with_batch CHECK (
        (batch_id IS NULL AND merkle_proof IS NULL) OR
        (batch_id IS NOT NULL AND merkle_proof IS NOT NULL)
    )
);

COMMENT ON TABLE BlockchainAnchor IS
  'Optional ledger-anchored DID commitment. Holds commitments and references '
  'only, never personal or biometric data. 1:1 with token in ACTIVE status; '
  'additional anchors permitted in SUPERSEDED or REVOKED status. v8.21 / '
  'R10-2 / M2-2: extended with batch_id + merkle_proof to support the '
  'internal Merkle-log commitment device — see AnchorBatch and '
  'close_anchor_batch.';

-- coverage:exempt — C8 atlas-cap protection on /api/atlas/*; mutations rare; drift surfaces via performance_watcher latency probe
CREATE TABLE RevocationList (
    revocation_id        SERIAL    PRIMARY KEY,
    token_id             INTEGER   NOT NULL REFERENCES IdentityToken(token_id),
    revoked_by_agency_id INTEGER   NOT NULL REFERENCES Agency(agency_id),
    revocation_timestamp TIMESTAMP NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    effective_date       DATE      NOT NULL,
    reason_code          VARCHAR(40) NOT NULL
        CHECK (reason_code IN ('COMPROMISED','LOST','STOLEN','SUPERSEDED',
                               'ADMINISTRATIVE','DEATH')),
    published_location   VARCHAR(300)                                  -- CRL distribution URL
);

COMMENT ON TABLE RevocationList IS
  'Verifier-facing historical revocation registry. Separates revocation '
  'publication from the token''s own status field, supporting audit-accurate '
  'historical freshness checks.';

-- ============================================================================
-- JUNCTION TABLES
-- Resolve the two M:N relationships from the ER model. Composite primary keys.
-- ============================================================================

-- coverage:exempt — agency-policy table; mutations gated by uc_set_agency_algorithm_auth procedure
CREATE TABLE AgencyAlgorithmAuth (
    agency_id          INTEGER     NOT NULL REFERENCES Agency(agency_id),
    algorithm_id       INTEGER     NOT NULL REFERENCES CryptographicAlgorithm(algorithm_id),
    authorization_type VARCHAR(20) NOT NULL
        CHECK (authorization_type IN ('ISSUE','VERIFY','BOTH')),
    authorized_date    TIMESTAMP   NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    PRIMARY KEY (agency_id, algorithm_id)
);

COMMENT ON TABLE AgencyAlgorithmAuth IS
  'Junction resolving the M:N AUTHORIZED relationship between Agency and '
  'CryptographicAlgorithm. Carries authorization_type (ISSUE / VERIFY / BOTH).';

-- coverage:exempt — C6 server-side disclosure-level enforcement; gated by uc6_migrate; rate-limited
CREATE TABLE TokenPermission (
    token_id         INTEGER     NOT NULL REFERENCES IdentityToken(token_id),
    context_id       INTEGER     NOT NULL REFERENCES VerificationContext(context_id),
    permission_level VARCHAR(20) NOT NULL
        CHECK (permission_level IN ('READ','VERIFY','FULL')),
    granted_date     TIMESTAMP   NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    PRIMARY KEY (token_id, context_id)
);

COMMENT ON TABLE TokenPermission IS
  'Junction resolving the M:N PERMITTED relationship between IdentityToken '
  'and VerificationContext. Carries permission_level (READ / VERIFY / FULL).';

-- ----------------------------------------------------------------------------
-- IssuerDiscretionPolicy: per-agency overrides for the rolling-window
-- revocation rate bound enforced by uc8_revoke_token (R11-6 / M2-11).
--
-- The system-wide defaults live in cluster-level GUCs set in 09_grants.sql
-- (polaris.default_max_revoke_percent / polaris.default_window_days). Absence
-- of a row here means an agency inherits the system default. A row tightens
-- or loosens the bound for that agency only and requires a justification
-- string at least 20 characters long so any loosening is auditable.
--
-- Implements the PDF §9 "constitutional limits on issuer discretion" leg of
-- the issuer-trust-concentration triad (alongside cryptographic diversity
-- and federation).
-- ----------------------------------------------------------------------------
-- coverage:exempt — M2-11 issuer-discretion bounds enforced by tg_issuerdiscretionpolicy_enforce_bounds; tested in test_app.py::IssuerDiscretionBoundsTests
CREATE TABLE IssuerDiscretionPolicy (
    -- v9.426: policy_id, not agency_id, so the table keeps its history. agency_id
    -- was the primary key, which made a change an in-place overwrite: raising an
    -- agency's bound from 5% to 80% destroyed the baseline, who set it, when, and
    -- why, while the COMMENT below claimed any loosening was auditable.
    policy_id           SERIAL      PRIMARY KEY,
    agency_id           INTEGER     NOT NULL
                        REFERENCES Agency(agency_id),
    max_revoke_percent  NUMERIC(5,2) NOT NULL
                        CHECK (max_revoke_percent > 0
                               AND max_revoke_percent <= 100),
    window_days         INTEGER     NOT NULL
                        CHECK (window_days BETWEEN 1 AND 365),
    set_by_admin        VARCHAR(50) NOT NULL,
    set_at              TIMESTAMP   NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    justification       TEXT        NOT NULL
                        CHECK (length(justification) >= 20),
    -- Set when a later decision replaces this one. NULL = in force, and
    -- uq_effective_discretion_policy allows exactly one such row per agency.
    superseded_at       TIMESTAMP
);

COMMENT ON TABLE IssuerDiscretionPolicy IS
  'Per-agency overrides to the system-wide N% / W-day bound on revocation '
  'velocity (R11-6 / M2-11). Absence of a row in force means the system default '
  '(see polaris.default_max_revoke_percent GUC) applies. justification >= 20 '
  'chars, and since v9.426 the row survives the next change: setting a bound '
  'supersedes the row in force and appends a new one, and '
  'trg_discretion_policy_immutable refuses any other edit. So a LOOSENING is '
  'auditable in fact and not only in intent -- who raised the bound, from what, '
  'when, and the reason they gave all survive. Set with polaris-id '
  'discretion-set; read with discretion-show --history.';

-- ----------------------------------------------------------------------------
-- AgencyQuota (v9.190 / roadmap P1.8): opt-in per-agency caps on how much an
-- agency may DO in a rolling window, enforced by enforce_agency_quota() in
-- 06_triggers.sql at the row level (BEFORE INSERT on IdentityToken = issue,
-- BEFORE UPDATE to REVOKED on IdentityToken = revoke, BEFORE INSERT on
-- VerificationEvent = verify), so every path (the procedures, the SQL
-- console, a bulk loader) meets the same bound. NULL = no cap of that kind;
-- no row = no caps. A sibling of IssuerDiscretionPolicy: a bound on agency
-- behaviour, never on a person (the vocation line). Also created
-- idempotently by migration 2026-09-01-002-agency-quota.up.sql.
-- ----------------------------------------------------------------------------
CREATE TABLE AgencyQuota (
    -- v9.424: quota_id is the key so an agency may hold its whole history.
    -- One LIVE row per agency is enforced by uq_effective_agency_quota, a
    -- partial unique index in 02_indexes.sql, the same way RetentionPolicy
    -- keeps exactly one effective policy per class.
    quota_id           SERIAL       PRIMARY KEY,
    agency_id          INTEGER      NOT NULL
                       REFERENCES Agency(agency_id),
    issue_per_day      INTEGER      CHECK (issue_per_day   IS NULL OR issue_per_day   > 0),
    revoke_per_day     INTEGER      CHECK (revoke_per_day  IS NULL OR revoke_per_day  > 0),
    verify_per_hour    INTEGER      CHECK (verify_per_hour IS NULL OR verify_per_hour > 0),
    set_by_admin       VARCHAR(50)  NOT NULL,
    set_at             TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    justification      TEXT         NOT NULL
                       CHECK (length(justification) >= 20),
    superseded_at      TIMESTAMP
);

COMMENT ON TABLE AgencyQuota IS
  'Opt-in per-agency caps (v9.190 / P1.8): issuances per rolling day, '
  'revocations per rolling day, verifications per rolling hour. Enforced by '
  'the enforce_agency_quota trigger on every write path. NULL = no cap of '
  'that kind; no live row = no caps. justification >= 20 chars so any cap '
  'is auditable from the row alone -- and since v9.424 the row survives the '
  'next change: setting a cap supersedes the live row and appends a new one, '
  'the table is immutable apart from that, and uq_effective_agency_quota '
  'keeps exactly one live row per agency. Set with `polaris quota-set`.';

-- ----------------------------------------------------------------------------
-- EnrollmentStatusEvent: append-only log of enrollment-state transitions per
-- Individual (R11-4 / M2-9). Records civic enrollment vocabulary without
-- making the schema the gatekeeper of who counts.
--
-- Five states with carefully-chosen semantics:
--   NOT_ENROLLED        — default; the absence of enrollment. Seeded
--                         automatically for every new Individual row by the
--                         trg_seed_default_enrollment_status trigger.
--   PENDING_ENROLLMENT  — enrollment process initiated; biometrics or
--                         documentation in progress.
--   ENROLLED            — has at least one non-terminal IdentityToken.
--                         Recorded as a policy event, NOT auto-derived from
--                         token state — see docs/design/tiered-enrollment.md
--                         for the auto-derivation-is-wrong argument.
--   EXEMPT              — civic-policy recognition of non-token participation
--                         (biometric incompatibility, religious exemption,
--                         conscientious objection). The positive vocabulary
--                         the PDF §9 "accepted path without tokens" names.
--   LAPSED              — was ENROLLED, now isn't, by policy event. Distinct
--                         from NOT_ENROLLED (never enrolled) by design.
--
-- Append-only invariant enforced by extending reject_audit_modification
-- (see 06_triggers.sql). State-machine sequencing is NOT trigger-enforced —
-- application policy enforces it where it matters. Mirrors the
-- TokenLifecycleEvent posture: the schema records what policy claims.
--
-- Implements PDF §9 Population coverage open problem.
-- ----------------------------------------------------------------------------
-- coverage:exempt — C1 AoR enforced by tg_enrollmentstatusevent_append_only; tested in test_app.py::TieredEnrollmentTests
CREATE TABLE EnrollmentStatusEvent (
    event_id              BIGSERIAL,
    individual_id         INTEGER   NOT NULL REFERENCES Individual(individual_id),
    status                VARCHAR(20) NOT NULL
        CHECK (status IN ('NOT_ENROLLED',
                          'PENDING_ENROLLMENT',
                          'ENROLLED',
                          'EXEMPT',
                          'LAPSED')),
    transition_reason     VARCHAR(60) NOT NULL,
    recorded_by_agency_id INTEGER REFERENCES Agency(agency_id),  -- nullable: SYSTEM seed events
    event_timestamp       TIMESTAMP NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    notes                 TEXT,
    -- v9.245 (roadmap P2.1): the partition key must be part of the primary key.
    PRIMARY KEY (event_id, event_timestamp)
)
PARTITION BY RANGE (event_timestamp);
-- The DEFAULT partition catches historical / out-of-window rows (the seed
-- data's fixed 2026 timestamps, and any month the manager has not premade).
-- uc_ensure_event_partitions() premakes the monthly partitions new rows land in.
CREATE TABLE EnrollmentStatusEvent_default PARTITION OF EnrollmentStatusEvent DEFAULT;

COMMENT ON TABLE EnrollmentStatusEvent IS
  'Append-only log of enrollment-state transitions per Individual '
  '(R11-4 / M2-9). Five states: NOT_ENROLLED (default), '
  'PENDING_ENROLLMENT, ENROLLED, EXEMPT, LAPSED. State transitions are '
  'policy events recorded here; the schema does not enforce sequencing. '
  'Implements PDF §9 population-coverage open problem; see '
  'docs/design/tiered-enrollment.md for the asymmetric-design rationale '
  '(EXEMPT frictionless, NOT_ENROLLED-enumeration deliberate).';

-- ----------------------------------------------------------------------------
-- IndividualErasureEvent: append-only log of right-to-erasure pseudonymizations
-- (v9.125 / PRODUCTION-READINESS Wave 3, docs/operator/PRIVACY.md "Right to
-- erasure (limited)"). Polaris CANNOT delete a holder (C1 is non-negotiable);
-- the supported erasure is to pseudonymize Individual.legal_name (the row stays,
-- the name is replaced). The pseudonymization is itself an auditable act, so it
-- is recorded here. This table deliberately stores NEITHER the prior name nor a
-- hash of it: the record is THAT erasure happened (who, when, why), not WHAT was
-- erased — storing the prior value (or a brute-forceable hash) would defeat the
-- erasure. Append-only invariant enforced by extending reject_audit_modification
-- (see 06_triggers.sql); polaris_app loses UPDATE/DELETE (09_grants.sql). The
-- only writer is uc_pseudonymize_individual (05_procedures.sql).
-- coverage:exempt — C1 AoR enforced by trg_erasure_append_only; tested in test_app.py::ErasureTests
CREATE TABLE IndividualErasureEvent (
    erasure_id          SERIAL       PRIMARY KEY,
    individual_id       INTEGER      NOT NULL REFERENCES Individual(individual_id),
    pseudonym_assigned  VARCHAR(200) NOT NULL,
    erased_by_user_id   INTEGER      NOT NULL REFERENCES AppUser(user_id),
    reason              VARCHAR(200) NOT NULL
        CHECK (char_length(trim(reason)) >= 1),
    event_timestamp     TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
);

CREATE INDEX idx_erasure_individual ON IndividualErasureEvent(individual_id);

COMMENT ON TABLE IndividualErasureEvent IS
  'Append-only log of right-to-erasure pseudonymizations (v9.125). One row per '
  'time an operator pseudonymizes an Individual.legal_name via '
  'uc_pseudonymize_individual. Records who/when/why, NOT the prior name or a '
  'hash of it (storing either would defeat the erasure). The append-only '
  'invariant is enforced by reject_audit_modification; see PRIVACY.md.';

-- ----------------------------------------------------------------------------
-- RecoveryRequest: out-of-band recovery ceremony for catastrophic-loss
-- scenarios (R11-2 / M2-7). When a holder loses ALL of their tokens AND
-- devices simultaneously (the case PDF §9.1 names), this table records the
-- two-phase recovery ceremony.
--
-- Phase 1 (uc9_initiate_recovery): INSERT a PENDING row. No token issued.
-- Phase 2 (uc9_complete_recovery): a DIFFERENT AppUser with admin role
-- transitions to APPROVED or REJECTED. APPROVED requires:
--   - cool-down expired (CHECK cooldown_window_minimum + approved_after_cooldown)
--   - all three OOB channels verified (CHECK approved_requires_three_channels)
--   - approver ≠ requester (CHECK approver_differs_from_requester)
--
-- The four CHECK constraints encode the entire mechanism design:
-- an attacker cannot bypass the cool-down, cannot self-approve, cannot
-- skip the three-channel verification. The database refuses.
--
-- See docs/design/recovery-ceremony.md for the adversary walk and what
-- breaks if any CHECK is removed. The advisory-lock on
-- claimed_individual_id (in uc9_complete_recovery) provides C9
-- concurrency correctness; cross-individual recoveries remain parallel.
--
-- Implements PDF §9.1 catastrophic-loss-risk open problem. The third leg
-- of the "schema doesn't weaponize itself against the holder" triad
-- alongside R11-4 (entry) and R11-6 (exit).
-- ----------------------------------------------------------------------------
-- coverage:exempt — UC-9 catastrophic-loss recovery; lifecycle in uc_initiate_recovery + uc_complete_recovery; tested in test_app.py::RecoveryTests
CREATE TABLE RecoveryRequest (
    recovery_id              SERIAL       PRIMARY KEY,
    claimed_individual_id    INTEGER      NOT NULL
                             REFERENCES Individual(individual_id),
    requested_at             TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    requesting_agency_id     INTEGER      NOT NULL REFERENCES Agency(agency_id),
    requesting_user_id       INTEGER      NOT NULL REFERENCES AppUser(user_id),

    status                   VARCHAR(20)  NOT NULL DEFAULT 'PENDING'
                             CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED')),

    -- Three independent OOB channels. Each NULL/FALSE until verified.
    biometric_verified       BOOLEAN      NOT NULL DEFAULT FALSE,
    sworn_statement_hash     VARCHAR(128),
    witness_agency_id        INTEGER      REFERENCES Agency(agency_id),
    witness_co_sign_user_id  INTEGER      REFERENCES AppUser(user_id),
    -- 1.0.0-rc.60: who recorded the biometric check and the sworn statement (the witness is
    -- attributed by witness_co_sign_user_id). Set once, by uc9_record_recovery_channel.
    biometric_recorded_by    INTEGER      REFERENCES AppUser(user_id),
    sworn_recorded_by        INTEGER      REFERENCES AppUser(user_id),

    -- Approval ceremony
    decided_at               TIMESTAMP,
    decided_by_user_id       INTEGER      REFERENCES AppUser(user_id),
    decision_reason          TEXT,
    resulting_token_id       INTEGER      REFERENCES IdentityToken(token_id),

    -- Cool-down enforcement (≥ 48h between request and decision).
    -- This is the administrative window per PDF §9.1 "defined grace
    -- period"; the operational grace credential (TemporaryAttestation)
    -- is a follow-up — see docs/design/recovery-ceremony.md.
    cooldown_expires_at      TIMESTAMP    NOT NULL,

    CONSTRAINT cooldown_window_minimum CHECK (
        cooldown_expires_at >= requested_at + INTERVAL '48 hours'
    ),

    CONSTRAINT approved_requires_three_channels CHECK (
        status <> 'APPROVED' OR (
            biometric_verified = TRUE AND
            sworn_statement_hash IS NOT NULL AND
            witness_agency_id IS NOT NULL AND
            witness_co_sign_user_id IS NOT NULL
        )
    ),

    CONSTRAINT approved_after_cooldown CHECK (
        status <> 'APPROVED' OR decided_at >= cooldown_expires_at
    ),

    CONSTRAINT approver_differs_from_requester CHECK (
        decided_by_user_id IS NULL OR
        decided_by_user_id <> requesting_user_id
    ),

    -- Separation of duties for the third (witness) channel: the witness
    -- co-signer cannot be the requester or the approver, or the "three
    -- independent channels" collapse to a single actor who self-witnesses and
    -- self-approves. Mirrors approver_differs_from_requester; also enforced in
    -- uc9_complete_recovery with a clearer error.
    CONSTRAINT witness_differs_from_parties CHECK (
        witness_co_sign_user_id IS NULL OR (
            witness_co_sign_user_id <> requesting_user_id AND
            (decided_by_user_id IS NULL OR
             witness_co_sign_user_id <> decided_by_user_id)
        )
    )
);

COMMENT ON TABLE RecoveryRequest IS
  'Two-phase out-of-band recovery ceremony for catastrophic loss '
  '(R11-2 / M2-7). Four CHECK constraints encode the mechanism: '
  'cool-down ≥ 48h, three-channel OOB verification, approver ≠ '
  'requester, status enum. Implements PDF §9.1; the third leg of the '
  '"schema doesn''t weaponize itself against the holder" triad '
  '(entry: R11-4, exit: R11-6, recovery: this).';

-- ----------------------------------------------------------------------------
-- TokenSignature: M:N resolution of IdentityToken → signature (R11-1 / M2-6).
--
-- A token can carry signatures from multiple algorithms during a cryptographic
-- migration window. IdentityToken.algorithm_id is preserved as "originally
-- issued under" metadata for audit; verification reads from TokenSignature.
--
-- TokenSignature is the audit-of-record for migrations. Two triggers
-- (in 06_triggers.sql) enforce the invariants:
--   * enforce_token_has_active_signature — every token must have ≥ 1 active
--     (non-deprecated) signature at all times.
--   * enforce_token_signature_immutability — DELETE is forbidden; UPDATE is
--     confined to setting deprecation_date one-way (NULL → timestamp;
--     cannot un-set or move earlier).
--
-- Closes the cryptographic-diversity leg of the PDF §9 issuer-trust-
-- concentration triad (alongside R11-6 = constitutional limits ✅ and
-- M2-8 = federation, open).
-- ----------------------------------------------------------------------------
-- coverage:exempt: C7 algorithm metadata. UNIQUE (token_id, algorithm_id) allows
-- one signature per algorithm during a migration window; idx_token_signature_active
-- indexes the non-deprecated rows; enforce_token_has_active_signature and
-- enforce_token_signature_immutability hold the invariants. See
-- docs/design/token-signature.md
CREATE TABLE TokenSignature (
    signature_id   BIGSERIAL       PRIMARY KEY,
    token_id           INTEGER      NOT NULL
                       REFERENCES IdentityToken(token_id),
    algorithm_id       INTEGER      NOT NULL
                       REFERENCES CryptographicAlgorithm(algorithm_id),
    signature_bytes    BYTEA        NOT NULL,
    signing_public_key_hex TEXT,
        -- v9.117: the issuer public key (hex) that produced signature_bytes,
        -- stored WITH the signature so verify-at-use is self-contained (no live
        -- key-file lookup, survives key rotation). NULL = a deterministic
        -- placeholder signature (SHA3-256, no key); non-NULL = a real ML-DSA-65
        -- signature verifiable against this key. Write-once (immutability trigger).
    signed_at          TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    deprecation_date   TIMESTAMP,
        -- NULL = currently active; non-NULL = no longer accepted
        -- after this timestamp. One-way: cannot un-set or move earlier
        -- once recorded (enforced by enforce_token_signature_immutability).

    CONSTRAINT one_signature_per_algorithm_per_token
        UNIQUE (token_id, algorithm_id),

    CONSTRAINT deprecation_after_signed CHECK (
        deprecation_date IS NULL OR deprecation_date > signed_at
    )
);

COMMENT ON TABLE TokenSignature IS
  'M:N resolution of IdentityToken → signature (R11-1 / M2-6). A token '
  'can carry signatures from multiple algorithms during a cryptographic '
  'migration window. Per-token append-only: row is written-once with '
  'one-way deprecation_date. Enforced by triggers '
  'enforce_token_has_active_signature + enforce_token_signature_immutability. '
  'TokenSignature is the audit-of-record for migrations.';

-- ----------------------------------------------------------------------------
-- AnchorBatch: per-batch Merkle commitment of BlockchainAnchor leaves
-- (R10-2 / M2-2). One row per close_anchor_batch invocation. Holds the
-- Merkle root, the hash algorithm used, and (optionally) the external-chain
-- transaction reference once the batch has been pushed to a PQ-capable
-- distributed ledger.
--
-- AnchorBatch is an audit-of-record instance in Polaris;
-- see docs/design/audit-of-record.md. The append-only invariant is enforced by
-- extending the reject_audit_modification trigger to this table (in
-- 06_triggers.sql).
--
-- Implements PDF §9 "Centralized trust assumption" — the off-chain audit
-- layer that the relational schema retains under the DID-anchoring direction.
-- Closes the Substrate-D arc to 4/5 done; M2-1 ZK-SNARK remains.
-- ----------------------------------------------------------------------------
-- coverage:exempt — blockchain anchoring queue; AoR (C1) trigger + anchoring.py integration tests cover it
CREATE TABLE AnchorBatch (
    batch_id            SERIAL       PRIMARY KEY,
    merkle_root         VARCHAR(128) NOT NULL,
    algorithm_id        INTEGER      NOT NULL
                        REFERENCES CryptographicAlgorithm(algorithm_id),
    batch_size          INTEGER      NOT NULL CHECK (batch_size > 0),
    created_at          TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    committed_to_chain  BOOLEAN      NOT NULL DEFAULT FALSE,
    external_chain      VARCHAR(40)
                        CHECK (external_chain IS NULL OR
                               external_chain IN ('ALGORAND_PQ','HYPERLEDGER_INDY','CUSTOM_LATTICE')),
    external_chain_tx   VARCHAR(128),

    CONSTRAINT batch_root_is_hex CHECK (merkle_root ~ '^[0-9a-fA-F]+$'),

    CONSTRAINT batch_chain_consistency CHECK (
        (committed_to_chain = FALSE AND external_chain IS NULL AND external_chain_tx IS NULL) OR
        (committed_to_chain = TRUE  AND external_chain IS NOT NULL)
    )
);

COMMENT ON TABLE AnchorBatch IS
  'Per-batch Merkle commitment of BlockchainAnchor leaves (R10-2 / M2-2). '
  'Audit-of-record for batch-time cryptographic commitments. Append-only via '
  'reject_audit_modification trigger. committed_to_chain + external_chain '
  'are operator-set when (and only when) the batch is actually pushed to a '
  'PQ-capable distributed ledger; NOT auto-derived. Implements PDF §9 '
  '"Centralized trust assumption" — the off-chain audit layer under '
  'DID-anchoring. See docs/design/anchoring.md and docs/design/audit-of-record.md.';

-- Now that AnchorBatch exists, add the FK from BlockchainAnchor.batch_id.
ALTER TABLE BlockchainAnchor
    ADD CONSTRAINT fk_blockchainanchor_batch
    FOREIGN KEY (batch_id) REFERENCES AnchorBatch(batch_id);

-- ----------------------------------------------------------------------------
-- AgencyTrustAttestation: federation trust graph (R11-3 / M2-8 / v8.22)
--
-- Cross-agency mutual recognition. An attestation from Agency V toward
-- Agency I for context C means "V accepts I's tokens in context C."
-- Verification of a token issued by I, presented at V, succeeds iff
-- (V == I) OR an active attestation V→I→C exists. NO TRANSITIVE TRUST:
-- the verification query looks for exactly one row; it never recurses.
--
-- AgencyTrustAttestation is an audit-of-record instance in
-- Polaris (alongside TokenLifecycleEvent, RecoveryRequest, TokenSignature
-- and AnchorBatch). Bounded
-- mutation: (revocation_date, revocation_reason) move together once,
-- one-way. Enforced by enforce_attestation_immutability trigger.
--
-- Implements PDF §9.2 "Issuer trust concentration." Closes the
-- issuer-trust-concentration triad to 3/3 (after R11-1 cryptographic
-- diversity + R11-6 constitutional limits).
--
-- v1 ships operator-logged attestations (signed_by AppUser).
-- v2 path: add attestation_signature BYTEA + algorithm_id FK for
-- cryptographically-signed attestations. Column scaffold left out of
-- v1 intentionally — the append-only invariant means existing rows
-- survive a future ALTER TABLE ADD COLUMN cleanly.
-- ----------------------------------------------------------------------------
DROP TABLE IF EXISTS AgencyTrustAttestation CASCADE;
-- coverage:exempt — AoR (C1) enforced by tg_*append_only; federation policy tested in test_app.py
-- P9.1 (v9.349): the HOLDER KEY REGISTER. Polaris is issuer-centric: a holder holds a
-- credential, not a key pair, and that single absence is the common cause under four
-- separate limitations (document signing is notarial, login is by possession, no agent can
-- be delegated to, and a presentation carries a value stable across the verifiers it is
-- shown to). This register is the missing primitive: an append-only record of which holder
-- public key is bound to which credential, from which instant.
--
-- It holds a public key and an instant. No private key, no biometric, no person: the key
-- lives on the holder's device and this table never sees it. A first binding is proved by a
-- one-time registration code handed over in person (HolderRegistrationCode, below), which a
-- relying party that was shown the whole credential does not have. A key bound without a code
-- carries no code_id: it keeps working where a holder proof is asked, and it does not step a
-- login up.
--
-- Append-only: a binding, a rotation and a revocation are all events, and the current key is
-- derived. A key that could be un-bound would let an operator replace the holder.

-- The one-time codes that bind a first holder key (docs/design/holder-side-keys.md). A code is
-- made at the counter, shown there once and never stored: a row holds the key derived from it,
-- which the database needs to check the device's HMAC, and that key is erased in the statement
-- that uses or replaces the code. A code that runs out registers nothing from then on, and its
-- key is erased when a new code replaces it. The application role reads the dates and nothing
-- else, and writes nothing here. Not an audit of record: a row changes at most once, which
-- trg_registration_code_ends_once holds.
CREATE TABLE HolderRegistrationCode (
    code_id      BIGSERIAL     PRIMARY KEY,
    token_id     INTEGER       NOT NULL REFERENCES IdentityToken(token_id),
    mac_key      BYTEA
        CONSTRAINT chk_registration_code_key_length CHECK (octet_length(mac_key) = 32),
    created_at   TIMESTAMP     NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    created_by   VARCHAR(100)  NOT NULL DEFAULT session_user,
    expires_at   TIMESTAMP     NOT NULL,
    spent_at     TIMESTAMP,
    replaced_at  TIMESTAMP,
    CONSTRAINT chk_registration_code_life
        CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '90 days'),
    CONSTRAINT chk_registration_code_one_end CHECK (spent_at IS NULL OR replaced_at IS NULL),
    CONSTRAINT chk_registration_code_key_erased
        CHECK ((mac_key IS NULL) = (spent_at IS NOT NULL OR replaced_at IS NOT NULL))
);

-- The planner keeps no sample of the keys: ANALYZE passes this column over.
ALTER TABLE HolderRegistrationCode ALTER COLUMN mac_key SET STATISTICS 0;

COMMENT ON TABLE HolderRegistrationCode IS
  'One-time codes that bind a first holder key, handed over in person. The code is never '
  'stored: mac_key is derived from it and is erased when the code is used or replaced. '
  'Written only by uc_create_registration_code and uc_register_holder.';

-- One live code per credential: a new one replaces the one before it.
CREATE UNIQUE INDEX uq_one_live_registration_code ON HolderRegistrationCode (token_id)
    WHERE spent_at IS NULL AND replaced_at IS NULL;
-- Every code of a credential, ended ones included: the key to IdentityToken reads through it.
CREATE INDEX idx_registration_code_token ON HolderRegistrationCode (token_id);

-- What anyone but the owner may know of a code: that it was issued, and how it ended.
CREATE OR REPLACE VIEW HolderRegistrationCodeStatus WITH (security_invoker = true) AS
SELECT code_id, token_id, created_at, expires_at, spent_at, replaced_at,
       CASE WHEN spent_at IS NOT NULL THEN 'used'
            WHEN replaced_at IS NOT NULL THEN 'replaced'
            WHEN expires_at <= (CURRENT_TIMESTAMP AT TIME ZONE 'UTC') THEN 'expired'
            ELSE 'issued' END AS status
  FROM HolderRegistrationCode;

COMMENT ON VIEW HolderRegistrationCodeStatus IS
  'Each registration code as issued, used, replaced or expired, with its dates and without the '
  'key derived from it.';

CREATE TABLE HolderKeyEvent (
    event_id        BIGSERIAL    PRIMARY KEY,
    token_id        INTEGER      NOT NULL REFERENCES IdentityToken(token_id),
    public_key_hex  TEXT         NOT NULL
        CONSTRAINT chk_holder_key_hex CHECK (public_key_hex ~ '^[0-9a-f]{64,}$'),
    algorithm       VARCHAR(40)  NOT NULL DEFAULT 'ML-DSA-65'
        CONSTRAINT chk_holder_key_algorithm CHECK (algorithm IN ('ML-DSA-65', 'ML-DSA-87')),
    event           VARCHAR(20)  NOT NULL
        CONSTRAINT chk_holder_key_event CHECK (event IN ('bound', 'rotated', 'revoked')),
    effective_at    TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    recorded_at     TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    note            VARCHAR(200),
    code_id         BIGINT       REFERENCES HolderRegistrationCode(code_id)
        CONSTRAINT uq_holder_key_event_code UNIQUE,
    CONSTRAINT chk_holder_key_code_on_bound CHECK (code_id IS NULL OR event = 'bound')
);

COMMENT ON TABLE HolderKeyEvent IS
  'P9.1 append-only register of holder key events (bound / rotated / revoked, effective from '
  'an instant). The holder''s PUBLIC key only; the private key never leaves their device. '
  'A binding is proved by a one-time registration code (code_id; empty on a key bound without '
  'one), a rotation or revocation by the live key''s signature. Written only through '
  'uc_register_holder and uc_record_holder_key_event, which keep events in order. Append-only '
  'by trigger and by privilege.';

-- 2026-09-28 (lab/strategy/005, docs/design/oid4vci-issuer.md): the WALLET COPY RECORD. A
-- wallet copy is an SD-JWT VC of a credential, issued over OpenID4VCI into a wallet Polaris
-- did not write and signed ES256 under the issuing agency's certificate: a classical
-- credential, governed by this record. One row per copy, written ONLY by
-- uc_issue_credential_copy, which refuses a credential that is not ACTIVE. The table is not
-- called a wallet anything: C10 reads a wallet as money, and identity is not money.
--
-- A copy's place in a Token Status List is (agency_id, list_day, list_no, status_index): one
-- list per agency per day per list number, 2^20 slots each. list_no is copy_id / 2^19, so no
-- list is ever more than half full and a random draw finds a free slot at once, at any scale.
-- The index is random, never the credential id, so a list does not reveal issuance order.
-- No holder key is kept, so the record says a copy was issued and when, not where it went.
-- Append-only by trigger and by privilege.
CREATE TABLE CredentialCopy (
    copy_id       BIGSERIAL    PRIMARY KEY,
    token_id      INTEGER      NOT NULL REFERENCES IdentityToken(token_id),
    agency_id     INTEGER      NOT NULL REFERENCES Agency(agency_id),
    list_day      DATE         NOT NULL,
    list_no       INTEGER      NOT NULL,
    status_index  INTEGER      NOT NULL
        CONSTRAINT chk_credential_copy_status_index CHECK (status_index >= 0 AND status_index < 1048576),
    format        VARCHAR(20)  NOT NULL
        CONSTRAINT chk_credential_copy_format CHECK (format = 'dc+sd-jwt'),
    issued_at     TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    expires_at    TIMESTAMP    NOT NULL,
    CONSTRAINT chk_credential_copy_window CHECK (expires_at > issued_at),
    CONSTRAINT chk_credential_copy_list_day CHECK (list_day = issued_at::DATE),
    CONSTRAINT chk_credential_copy_list_no CHECK (list_no = copy_id / 524288),
    CONSTRAINT uq_credential_copy_status_index UNIQUE (agency_id, list_day, list_no, status_index)
);

COMMENT ON TABLE CredentialCopy IS
  'Wallet copies issued over OpenID4VCI (docs/design/oid4vci-issuer.md): one row per copy, '
  'written only by uc_issue_credential_copy, which refuses a credential that is not ACTIVE. '
  '(agency_id, list_day, list_no, status_index) is the copy''s Token Status List position, '
  'the index random and never the credential id. No holder key is stored. Append-only by '
  'trigger and by privilege.';

-- An ML-DSA-65 public key is 3904 hex characters, beyond a btree's row limit; a hash index
-- serves the equality lookups the current-key view makes.
CREATE INDEX idx_holder_key_event_key ON HolderKeyEvent USING hash (public_key_hex);
CREATE INDEX idx_holder_key_event_token ON HolderKeyEvent (token_id, effective_at DESC);

-- The current holder key per credential: the latest event, with revocation showing as such.
CREATE OR REPLACE VIEW HolderKeyCurrent WITH (security_invoker = true) AS
SELECT DISTINCT ON (hke.token_id)
       hke.token_id,
       hke.public_key_hex,
       hke.algorithm,
       hke.event,
       hke.effective_at
  FROM HolderKeyEvent hke
 WHERE hke.effective_at <= (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
 ORDER BY hke.token_id, hke.effective_at DESC, hke.event_id DESC;

COMMENT ON VIEW HolderKeyCurrent IS
  'P9.1: the holder key in force for each credential right now. event = ''revoked'' means the '
  'holder has no usable key until a new one is bound.';


CREATE TABLE AgencyTrustAttestation (
    attestation_id        SERIAL       PRIMARY KEY,
    attesting_agency_id   INTEGER      NOT NULL
                          REFERENCES Agency(agency_id),
    attested_agency_id    INTEGER      NOT NULL
                          REFERENCES Agency(agency_id),
    context_id            INTEGER      NOT NULL
                          REFERENCES VerificationContext(context_id),
    attested_date         TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    valid_until           DATE         NOT NULL,
    signed_by             INTEGER      NOT NULL
                          REFERENCES AppUser(user_id),
    revocation_date       TIMESTAMP,
    revocation_reason     VARCHAR(80),

    -- P9.5 (v9.348): the attesting agency's own signature over the canonical
    -- polaris-trust-attestation/1 statement, so the trust graph rests on a signature
    -- rather than on an operator's word. Nullable: rows recorded before v9.348 stay
    -- verifiable as unsigned legacy for one major.
    attestation_format         VARCHAR(64),
    attestation_signature_hex  TEXT,
    attestation_public_key_hex TEXT,

    CONSTRAINT attestation_signature_complete CHECK (
        (attestation_format IS NULL AND attestation_signature_hex IS NULL
         AND attestation_public_key_hex IS NULL)
        OR
        (attestation_format IS NOT NULL AND attestation_signature_hex IS NOT NULL
         AND attestation_public_key_hex IS NOT NULL)
    ),

    CONSTRAINT attestation_no_self_attestation CHECK (
        attesting_agency_id <> attested_agency_id
    ),

    CONSTRAINT attestation_validity_floor CHECK (
        valid_until > attested_date::DATE
    ),

    CONSTRAINT attestation_revocation_consistency CHECK (
        (revocation_date IS NULL  AND revocation_reason IS NULL) OR
        (revocation_date IS NOT NULL AND revocation_reason IS NOT NULL
         AND char_length(revocation_reason) >= 8)
    )
);

COMMENT ON TABLE AgencyTrustAttestation IS
  'Federation trust graph: directional cross-agency attestations '
  '(R11-3 / M2-8 / v8.22). An audit-of-record instance in Polaris. '
  'Append-only via enforce_attestation_immutability trigger; bounded '
  'mutation is the one-way revocation pair (revocation_date, reason). '
  'NO transitive trust — verification reads exactly one row per check. '
  'v1 = operator-logged; v2 path = agency-signed signatures (deferred). '
  'See docs/design/federation.md.';

-- ----------------------------------------------------------------------------
-- TokenStateEpoch + TokenStateEpochLeaf: ZK-SNARK epoch infrastructure
-- (R10-1 / M2-1 / v8.23). The hybrid-Merkle circuit (B3) commits the
-- valid-token set per epoch to a Merkle root; the SNARK proves
-- membership in this root.
--
-- TokenStateEpoch is an audit-of-record instance in Polaris.
-- Append-only via enforce_epoch_immutability trigger. Once an epoch is
-- closed, its merkle_root and committed_count cannot change — every
-- proof issued against the root depends on its immutability.
--
-- TokenStateEpochLeaf is the per-token witness within an epoch. Each
-- row is the leaf hash + proof path for a single token at the
-- snapshot moment. The prover (conceptually, the holder's device)
-- reads its row from this table when generating a ZK proof.
--
-- The merkle_root field uses SHA3-256 hex (operator policy mirroring
-- R10-2). Plonky2 internally uses Poseidon for its circuit hashes,
-- but the schema-level commitment is SHA3-256 for consistency with
-- AnchorBatch. The Rust verifier reconciles these two hash families
-- in the polaris_zk crate.
--
-- Implements PDF §9 ZK-SNARK requirement — closes Substrate-D arc to
-- 5/5. See docs/design/zk-snark.md.
-- ----------------------------------------------------------------------------
-- coverage:exempt — epoch-state Merkle structure; mutations gated by tg_tokenstateepoch_append_only; tested via epoch invariants
CREATE TABLE TokenStateEpoch (
    epoch_id           SERIAL       PRIMARY KEY,
    merkle_root        VARCHAR(128) NOT NULL,
    valid_from         TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    valid_until        TIMESTAMP    NOT NULL,
    committed_count    INTEGER      NOT NULL CHECK (committed_count > 0),
    closed_at          TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    closed_by_user_id  INTEGER      NOT NULL REFERENCES AppUser(user_id),

    CONSTRAINT epoch_root_is_hex CHECK (merkle_root ~ '^[0-9a-fA-F]+$'),

    CONSTRAINT epoch_validity_floor CHECK (valid_until > valid_from),

    CONSTRAINT epoch_committed_count_cap CHECK (committed_count <= 10000)
);

COMMENT ON TABLE TokenStateEpoch IS
  'Per-epoch Merkle commitment over the active-token set (R10-1 / M2-1 / v8.23). '
  'An audit-of-record instance in Polaris. Append-only via '
  'enforce_epoch_immutability trigger. The SNARK proves membership in '
  'merkle_root; verifiers consult this row to check epoch boundary '
  '(valid_until). See docs/design/zk-snark.md.';

-- coverage:exempt — epoch-leaf table; FK to tokenstateepoch; same append-only discipline
CREATE TABLE TokenStateEpochLeaf (
    leaf_id        BIGSERIAL       PRIMARY KEY,
    epoch_id           INTEGER      NOT NULL REFERENCES TokenStateEpoch(epoch_id),
    token_id           INTEGER      NOT NULL REFERENCES IdentityToken(token_id),
    leaf_hash          VARCHAR(128) NOT NULL,
    -- OPTIONAL since v9.357 (P2.5): nothing reads it. The holder derives their own
    -- inclusion path from the published leaf set on their own device (P9.2), so a
    -- stored path was 1.7 KB of plaintext per member that no query selected.
    proof_path         JSONB,

    CONSTRAINT leaf_hash_is_hex CHECK (leaf_hash ~ '^[0-9a-fA-F]+$'),

    CONSTRAINT uq_one_leaf_per_token_per_epoch
        UNIQUE (epoch_id, token_id)
);

COMMENT ON TABLE TokenStateEpochLeaf IS
  'Per-token witness within an epoch (R10-1 / M2-1 / v8.23). Each row is the leaf hash for a '
  'token at the epoch snapshot. Since v9.357 (P2.5) proof_path is OPTIONAL and is not written: '
  'the holder derives their own inclusion path from the published leaf set on their own device '
  '(P9.2), so storing one path per member cost 1.7 KB of plaintext each and was read by '
  'nothing. Rows closed before v9.357 keep the paths they recorded. See '
  'docs/design/epoch-cadence.md.';

-- ----------------------------------------------------------------------------
-- ZkVerificationNonce: single-use nonce store for ZK-proof anti-replay (R2).
--
-- /api/zk/verify binds a proof to (epoch_id, context_id, nonce). The binding
-- prevents proof SUBSTITUTION, but on its own it does not prevent REPLAY: the
-- identical bundle, captured off the wire, verifies again. This table makes the
-- nonce single-use — a verified result consumes (epoch_id, context_id, nonce)
-- here, and a second submission of the same tuple hits the PK and is rejected
-- as a replay. Closes threat-model T-T2.
--
-- Vocation: this row holds ONLY the anti-replay tuple plus the consume time. No
-- holder, no token_id, no location, no identity of any kind — it cannot be used
-- to track WHO verified, only that THIS (epoch, context, nonce) was spent. It is
-- append-only at the privilege layer (09_grants revokes UPDATE/DELETE from
-- polaris_app): a consumed nonce must never be un-consumed, which would re-open
-- the replay window.
-- ----------------------------------------------------------------------------
CREATE TABLE ZkVerificationNonce (
    epoch_id     INTEGER     NOT NULL REFERENCES TokenStateEpoch(epoch_id),
    context_id   BIGINT      NOT NULL,
    nonce        BIGINT      NOT NULL,
    consumed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT pk_zk_verification_nonce PRIMARY KEY (epoch_id, context_id, nonce)
);

COMMENT ON TABLE ZkVerificationNonce IS
  'Single-use nonce store for ZK-proof anti-replay (R2 / threat-model T-T2 / '
  'v9.89). A verified /api/zk/verify result consumes (epoch_id, context_id, '
  'nonce); a replay of the same bundle hits the PK and is rejected. Holds no '
  'identity — only the spent tuple + consume time. Append-only at the privilege '
  'layer (09_grants revokes UPDATE/DELETE from polaris_app).';

-- ----------------------------------------------------------------------------
-- DuressEvent: compulsion-resistance audit-of-record (R11-5 / M2-10 / v8.24)
--
-- Records a detected duress signal — the holder typed their duress code
-- under coercion, and the verifier silently flagged it. The 8th audit-
-- of-record instance. Append-only via reject_audit_modification trigger.
--
-- The coercer-visible side of the verification flow proceeds normally
-- (a VerificationEvent row with outcome=SUCCESS is written). The
-- DuressEvent row is the OUT-OF-BAND alert: visible only to admins/
-- auditors monitoring this table. The operator-visible /verifications
-- list does NOT join to DuressEvent (R6 audit refinement — anti-
-- revealing).
--
-- oob_channel is the v1 reference scope (always 'AUDIT_TABLE'). v2
-- production would add SMS/Slack/SIEM webhook integrations; the schema
-- is ready for them via the CHECK enumeration. oob_notified_at is NULL
-- until a responder acknowledges the alert.
--
-- Implements PDF §9.5 compulsion resistance. The v2 mission-closer.
-- ----------------------------------------------------------------------------
-- coverage:exempt — C1 AoR enforced by tg_duressevent_append_only; UC-10 procedure tested in test_app.py::DuressTests; vocation-critical per MISSION §9.5
CREATE TABLE DuressEvent (
    event_id              SERIAL       PRIMARY KEY,
    token_id              INTEGER      NOT NULL REFERENCES IdentityToken(token_id),
    context_id            INTEGER      NOT NULL REFERENCES VerificationContext(context_id),
    requesting_agency_id  INTEGER      NOT NULL REFERENCES Agency(agency_id),
    event_timestamp       TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    oob_channel           VARCHAR(40)  NOT NULL DEFAULT 'AUDIT_TABLE'
        CHECK (oob_channel IN ('AUDIT_TABLE','STDERR_LOG','SMS_PLACEHOLDER',
                               'SLACK_PLACEHOLDER','SIEM_PLACEHOLDER')),
    oob_notified_at       TIMESTAMP
);

CREATE INDEX idx_duress_event_timestamp ON DuressEvent (event_timestamp DESC);
CREATE INDEX idx_duress_event_unacknowledged ON DuressEvent (event_id)
    WHERE oob_notified_at IS NULL;

COMMENT ON TABLE DuressEvent IS
  'Compulsion-resistance audit-of-record (R11-5 / M2-10 / v8.24). '
  'An audit-of-record instance — append-only via '
  'reject_audit_modification trigger. The OOB alert channel for '
  'detected duress signals. NOT joined into the operator-visible '
  '/verifications list (R6 audit refinement — anti-revealing posture). '
  'See docs/design/duress-codes.md.';


-- ----------------------------------------------------------------------------
-- EnrollmentProofing and EnrollmentEvidence are audit-of-record instances (P4.4).
--
-- Polaris could issue a credential and had no way to say how the person was proven to be who
-- they claimed. EnrollmentStatusEvent recorded THAT enrollment happened; nothing recorded what
-- it rested on. Both are audit-of-record instances, append-only by trigger.
--
-- THE LEVEL IS DERIVED, NEVER ASSERTED. derived_ial is written by the application from the
-- evidence rows beside it (polaris_web/proofing.py), and recording a level the evidence does
-- not support is refused there. An assurance level an operator can type in is a label, and
-- every relying party downstream would be trusting the label rather than the proofing.
--
-- THE RECORD SAYS WHAT WAS ESTABLISHED, NEVER WHAT WAS PRESENTED. Note what has no column
-- here: no document number, no scan, no expiry date, no biometric template, no date of birth.
-- A row says a STRONG piece of evidence of type PASSPORT was validated one way and bound to
-- the applicant another way. That is enough to justify a level and not enough to reconstruct
-- somebody's documents, which is the difference between an enrollment archive and a second
-- identity database sitting behind the first.
--
-- The biometric columns record a MODALITY, a quality score and a liveness result. A template
-- is a different system with different retention, a different threat model and a different
-- legal posture; binding a credential to a modality does not require becoming one.

CREATE TABLE IF NOT EXISTS EnrollmentProofing (
    proofing_id               SERIAL       PRIMARY KEY,
    individual_id             INTEGER      NOT NULL REFERENCES Individual(individual_id),
    recorded_by_agency_id     INTEGER      NOT NULL REFERENCES Agency(agency_id),
    -- Where the applicant was. IAL3 needs in-person or supervised remote, and the distinction
    -- is not a formality: an unsupervised remote session is one an attacker can run against a
    -- coerced or absent applicant.
    presence                  VARCHAR(24)  NOT NULL
        CHECK (presence IN ('REMOTE_UNSUPERVISED', 'REMOTE_SUPERVISED', 'IN_PERSON')),
    biometric_modality        VARCHAR(16)
        CHECK (biometric_modality IS NULL
               OR biometric_modality IN ('FINGERPRINT', 'FACE', 'IRIS')),
    biometric_quality         NUMERIC(5,2)
        CHECK (biometric_quality IS NULL OR (biometric_quality >= 0 AND biometric_quality <= 100)),
    biometric_liveness_passed BOOLEAN,
    derived_ial               VARCHAR(6)   NOT NULL
        CHECK (derived_ial IN ('IAL1', 'IAL2', 'IAL3')),
    recorded_at               TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    -- A named biometric carries its quality score and its liveness result: a modality with no
    -- liveness result would let an enrollment count a photograph of a face, which scores
    -- excellently.
    CONSTRAINT biometric_recorded_whole CHECK (
        biometric_modality IS NULL
        OR (biometric_quality IS NOT NULL AND biometric_liveness_passed IS NOT NULL)
    ),
    -- IAL3 requires the session and the biometric. The application derives the level; this is
    -- the floor under it, so a direct INSERT cannot record an IAL3 the session never had.
    CONSTRAINT ial3_needs_session_and_biometric CHECK (
        derived_ial <> 'IAL3'
        OR (presence IN ('IN_PERSON', 'REMOTE_SUPERVISED')
            AND biometric_liveness_passed IS TRUE)
    )
);

CREATE TABLE IF NOT EXISTS EnrollmentEvidence (
    evidence_id            BIGSERIAL    PRIMARY KEY,
    proofing_id            INTEGER      NOT NULL
        REFERENCES EnrollmentProofing(proofing_id),
    -- A classification, never an identifier: no digits, so no document number rides in here.
    evidence_type          VARCHAR(40)  NOT NULL
        CONSTRAINT chk_evidence_type_shape CHECK (evidence_type ~ '^[A-Z][A-Z_]{1,39}$'),
    strength               VARCHAR(12)  NOT NULL
        CHECK (strength IN ('UNACCEPTABLE', 'WEAK', 'FAIR', 'STRONG', 'SUPERIOR')),
    -- How it was checked to be genuine, and how it was bound to the person in front of you.
    -- Two different questions: a genuine passport belonging to somebody else passes the first
    -- and fails the second.
    validation_method      VARCHAR(40)  NOT NULL
        CHECK (validation_method IN ('NONE', 'VISUAL_INSPECTION', 'PHYSICAL_SECURITY_FEATURES',
                                     'DIGITAL_SIGNATURE_CHECK', 'ISSUING_SOURCE_CONFIRMATION')),
    verification_method    VARCHAR(40)  NOT NULL
        CHECK (verification_method IN ('NONE', 'PHYSICAL_COMPARISON', 'BIOMETRIC_COMPARISON',
                                       'ENROLLMENT_CODE', 'KNOWLEDGE_BASED')),
    -- The DOCUMENT's issuer by name, never a number that identifies the document.
    issuing_authority_name VARCHAR(120)
        CONSTRAINT chk_evidence_issuer_not_a_number CHECK (issuing_authority_name !~ '[0-9]{4,}'),
    validated              BOOLEAN      NOT NULL,
    verified               BOOLEAN      NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_enrollment_proofing_individual
    ON EnrollmentProofing (individual_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_enrollment_evidence_proofing
    ON EnrollmentEvidence (proofing_id);

-- ----------------------------------------------------------------------------
-- RefereeVouching is an audit-of-record instance (P4.4, v9.394): how
-- somebody who CANNOT present the usual evidence still gets a credential.
--
-- This is the anti-exclusion mechanism in the enrollment path and the most obvious
-- forgery channel in it, and they are the same table. A person with no documents
-- fails every 800-63A combination and would otherwise be unenrollable; a referee
-- who can vouch without limit is a credential factory. So the limits are here,
-- under the application, where a direct INSERT meets them too.
--
-- NOTHING HERE REACHES IdentityToken. A credential carries neither the enrollment's
-- assurance level nor the circumstances its holder was in when they got it. The authority
-- keeps the record; the holder carries a credential that looks like everybody else's.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS RefereeVouching (
    vouching_id             BIGSERIAL    PRIMARY KEY,
    proofing_id             INTEGER      NOT NULL
                            REFERENCES EnrollmentProofing(proofing_id),
    referee_individual_id   INTEGER      NOT NULL
                            REFERENCES Individual(individual_id),
    applicant_individual_id INTEGER      NOT NULL
                            REFERENCES Individual(individual_id),
    -- Copied, not joined: a referee re-proofed downward later must not silently
    -- rewrite what this vouching was worth when it was made.
    referee_ial             VARCHAR(6)   NOT NULL
        CHECK (referee_ial IN ('IAL2', 'IAL3')),
    -- A closed vocabulary, because "knows the applicant" covers a social worker
    -- and a stranger paid fifty pounds, and the difference is the whole control.
    relationship            VARCHAR(32)  NOT NULL
        CHECK (relationship IN ('LEGAL_GUARDIAN', 'SOCIAL_WORKER', 'MEDICAL_PROFESSIONAL',
                                'NOTARY', 'EDUCATIONAL_INSTITUTION', 'SHELTER_OR_REFUGE',
                                'RELIGIOUS_INSTITUTION', 'EMPLOYER', 'COMMUNITY_LEADER')),
    vouched_ial             VARCHAR(6)   NOT NULL
        CHECK (vouched_ial IN ('IAL1', 'IAL2', 'IAL3')),
    co_signer_individual_id INTEGER
                            REFERENCES Individual(individual_id),
    vouched_at              TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),

    CONSTRAINT referee_is_not_the_applicant
        CHECK (referee_individual_id <> applicant_individual_id),
    CONSTRAINT co_signer_is_a_third_person
        CHECK (co_signer_individual_id IS NULL
               OR (co_signer_individual_id <> referee_individual_id
                   AND co_signer_individual_id <> applicant_individual_id)),
    -- You cannot give what you do not have. 'IAL1' < 'IAL2' < 'IAL3' lexically.
    CONSTRAINT cannot_vouch_above_own_level
        CHECK (vouched_ial <= referee_ial),
    -- A referee can attest to who somebody is. A referee cannot be that person's
    -- face, and IAL3 needs the APPLICANT's live biometric in a supervised session.
    CONSTRAINT vouching_never_reaches_ial3
        CHECK (vouched_ial <> 'IAL3')
);

-- The compromise query: every enrollment one referee touched, in one index scan.
-- A referee found to have vouched falsely makes every credential they touched a
-- question, and an authority that cannot enumerate them cannot answer it.
CREATE INDEX IF NOT EXISTS idx_vouching_by_referee
    ON RefereeVouching (referee_individual_id, vouched_at DESC);
CREATE INDEX IF NOT EXISTS idx_vouching_by_proofing
    ON RefereeVouching (proofing_id);

-- ----------------------------------------------------------------------------
-- EnrollmentCode (P4.4, v9.396): the secret an authority sends to a channel so
-- the applicant can prove they control it. Which is ALL it proves -- not that
-- they are the applicant -- which is why ENROLLMENT_CODE verification is capped
-- at FAIR (v9.395). This table is the lifecycle under that cap.
--
-- NOT an audit-of-record table. A code is live state: it gets redeemed and its
-- attempts counted, so an append-only rule would make redemption impossible.
-- What it has is a ONE-WAY DOOR (see enrollment_code_one_way_door in
-- 06_triggers.sql): the hash, channel, holder, issuance and expiry are immutable,
-- redeemed_at moves from NULL exactly once, and attempts only climbs.
--
-- There is NO COLUMN for the code itself. A leaked enrollment database should not
-- be a pile of usable codes, and a column that could hold a plaintext code is a
-- column somebody eventually writes one into.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS EnrollmentCode (
    code_id             BIGSERIAL    PRIMARY KEY,
    individual_id       INTEGER      NOT NULL REFERENCES Individual(individual_id),
    issued_by_agency_id INTEGER      NOT NULL REFERENCES Agency(agency_id),
    code_hash           VARCHAR(64)  NOT NULL,
    channel             VARCHAR(24)  NOT NULL
        CHECK (channel IN ('POSTAL', 'SMS', 'EMAIL', 'IN_PERSON_HANDOVER')),
    issued_at           TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    expires_at          TIMESTAMP    NOT NULL,
    redeemed_at         TIMESTAMP,
    attempts            INTEGER      NOT NULL DEFAULT 0,
    proofing_id         INTEGER      REFERENCES EnrollmentProofing(proofing_id),

    CONSTRAINT code_hash_is_sha256_hex
        CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT expires_after_it_is_issued
        CHECK (expires_at > issued_at),
    -- A code valid for a year is a permanent credential in a mailbox, and the
    -- mailbox may not be the applicant's.
    CONSTRAINT validity_is_bounded
        CHECK (expires_at <= issued_at + INTERVAL '30 days'),
    CONSTRAINT redeemed_inside_its_validity
        CHECK (redeemed_at IS NULL OR redeemed_at <= expires_at),
    CONSTRAINT attempts_are_not_negative
        CHECK (attempts >= 0),
    CONSTRAINT attempts_are_bounded
        CHECK (attempts <= 5),
    CONSTRAINT a_redeemed_code_names_its_proofing
        CHECK ((redeemed_at IS NULL) = (proofing_id IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_enrollment_code_hash
    ON EnrollmentCode (code_hash);
CREATE INDEX IF NOT EXISTS idx_enrollment_code_individual
    ON EnrollmentCode (individual_id, issued_at DESC);

COMMENT ON TABLE EnrollmentProofing IS
  'P4.4: one identity-proofing event per row, and the assurance level its evidence supports. '
  'An audit-of-record instance, append-only via reject_audit_modification. derived_ial '
  'is DERIVED by polaris_web/proofing.py from the EnrollmentEvidence rows beside it, never '
  'typed: an assurance level an operator can enter is a label, and relying parties downstream '
  'would be trusting the label. See docs/design/identity-proofing.md.';
COMMENT ON TABLE EnrollmentEvidence IS
  'P4.4: the evidence one proofing event rested on, classified. The 17th audit-of-record '
  'instance. Note what has NO column here: no document number, no scan, no expiry, no '
  'biometric template, no date of birth. The record says what was ESTABLISHED, never what was '
  'presented, which is the difference between an enrollment archive and a second identity '
  'database behind the first.';
COMMENT ON COLUMN EnrollmentProofing.biometric_modality IS
  'A modality, with a quality score and a liveness result beside it. Never a template: '
  'matching later is a different system with different retention and a different threat '
  'model, and binding a credential to a modality does not require becoming one.';
COMMENT ON COLUMN EnrollmentEvidence.strength IS
  'The NOMINAL strength. Evidence that was not validated AND verified contributes nothing to '
  'the derived level, because a genuine document belonging to somebody else is exactly the '
  'attack the verification step exists to stop.';


-- ----------------------------------------------------------------------------
-- CardPersonalization is an audit-of-record instance in Polaris (P4.3).
--
-- Personalization is the moment a database record becomes an object in somebody's pocket. It
-- is the only step where the authority's signature is applied to something that then leaves
-- its control, so it is the step that most needs to be un-editable afterwards. This table is
-- an audit-of-record instance and is append-only by trigger, like the others.
--
-- WHAT IS RECORDED AND WHY. Two public keys, in full rather than as fingerprints. The key the
-- card object names (normal_public_key): the authority has to VERIFY a presentation later, and
-- a fingerprint cannot do that. And the authority's reading key the card was loaded with
-- (duress_public_key): the authority is precisely who must be able to tell a duress
-- presentation from an ordinary one, and reads it with the private half of that key.
--
-- WHY THAT IS NOT A DISCLOSURE. Every card is loaded with a reading key, whether or not the
-- holder ever enrolls a duress PIN. If one were only recorded when a duress PIN was wanted,
-- its presence in this table would be a fact about the holder. Because every card has one,
-- the row says nothing about anybody, and the constraint below enforces it: a personalization
-- with no reading key is refused.
--
-- WHAT IS NOT RECORDED: no private key, ever, in any form. The card generates its own
-- keypair and exports only the public half, so there is no private key at this layer to
-- record, log, or promise to have deleted.

CREATE TABLE IF NOT EXISTS CardPersonalization (
    personalization_id    SERIAL       PRIMARY KEY,
    token_id              INTEGER      NOT NULL REFERENCES IdentityToken(token_id),
    issuing_agency_id     INTEGER      NOT NULL REFERENCES Agency(agency_id),
    credential_ref        BYTEA        NOT NULL
        CHECK (octet_length(credential_ref) = 32),
    profile_version       SMALLINT     NOT NULL CHECK (profile_version >= 1),
    normal_public_key     BYTEA        NOT NULL
        CHECK (octet_length(normal_public_key) BETWEEN 32 AND 4096),
    duress_public_key     BYTEA        NOT NULL
        CHECK (octet_length(duress_public_key) BETWEEN 32 AND 4096),
    card_object_sha3_256  BYTEA        NOT NULL
        CHECK (octet_length(card_object_sha3_256) = 32),
    personalized_by       INTEGER      REFERENCES AppUser(user_id),
    personalized_at       TIMESTAMP    NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    -- The two keys must differ. One key in both columns is a card that was not loaded with a
    -- reading key, and its duress PIN would be the same as its normal one for the AUTHORITY too,
    -- which is the one party that has to be able to tell.
    CONSTRAINT card_slots_differ CHECK (normal_public_key <> duress_public_key)
);

-- One personalization per credential. A second card for the same credential is a SUCCESSION
-- (a new IdentityToken with its own activation_sequence), not a second row here: two live
-- cards answering for one credential is the failure mode this refuses.
CREATE UNIQUE INDEX IF NOT EXISTS idx_card_personalization_one_per_token
    ON CardPersonalization (token_id);
CREATE INDEX IF NOT EXISTS idx_card_personalization_ref
    ON CardPersonalization (credential_ref);
CREATE INDEX IF NOT EXISTS idx_card_personalization_at
    ON CardPersonalization (personalized_at DESC);

COMMENT ON TABLE CardPersonalization IS
  'P4.3: the audit-of-record for personalization, the moment a record becomes an object in '
  'somebody''s pocket. An audit-of-record instance, append-only via '
  'reject_audit_modification. Holds two PUBLIC keys in full: the key the card object names, '
  'because the authority must verify a later presentation and a fingerprint cannot, and the '
  'authority''s reading key the card was loaded with, because the authority reads with its '
  'private half which PIN an answer was made with. No private key is recorded in any '
  'form, because the card generates its own and exports only the public halves. '
  'See docs/design/card-profile.md.';
COMMENT ON COLUMN CardPersonalization.normal_public_key IS
  'The key the card object names. From profile version 2 the card signs with it in identified '
  'mode, under either PIN; in key mode it signs with a key made for the reader''s scope. In a '
  'version 1 row, the card signed with it under the normal PIN only.';
COMMENT ON COLUMN CardPersonalization.duress_public_key IS
  'From profile version 2, the authority''s public reading key this card was loaded with: every '
  'answer the card makes seals which PIN was used to it. EVERY card has one, whether or not the '
  'holder enrolls a duress PIN, so it says nothing about the holder. In a version 1 row, the '
  'card''s second key.';
COMMENT ON COLUMN CardPersonalization.credential_ref IS
  'SHA3-256("polaris-card-ref/1" || token_value): what the card carries instead of the token '
  'value, so a read of a card yields nothing the relying-party API accepts.';

-- ============================================================================
-- END OF 01_schema.sql
-- Twenty-three tables: 4 principals + 1 central artifact + 14 records + 3 junctions
--                      + 1 policy.
-- (IssuerDiscretionPolicy was added in v8.15 / R11-6 / M2-11;
-- EnrollmentStatusEvent in v8.16 / R11-4 / M2-9;
-- RecoveryRequest in v8.17 / R11-2 / M2-7;
-- TokenSignature in v8.18 / R11-1 / M2-6;
-- AnchorBatch in v8.21 / R10-2 / M2-2;
-- AgencyTrustAttestation in v8.22 / R11-3 / M2-8;
-- TokenStateEpoch + TokenStateEpochLeaf in v8.23 / R10-1 / M2-1;
-- DuressEvent in v8.24 / R11-5 / M2-10 — the v2 mission-closer.)
-- Twenty-eight foreign keys: 5 on IdentityToken (incl. self-referential), 2 on
-- TokenLifecycleEvent, 3 on VerificationEvent, 1 on DeviceBinding, 1 on
-- BlockchainAnchor, 2 on RevocationList, 2 on each
-- junction table, 1 on IssuerDiscretionPolicy, 2 on EnrollmentStatusEvent,
-- 5 on RecoveryRequest (individual + 2 agencies + 3 AppUser refs +
-- resulting_token; counted with self).
-- Twenty CHECK constraints across enumerated fields, plus two structural
-- CHECK constraints on VerificationEvent (chk_token_time_order,
-- chk_disclosure_token_consistency), three on IssuerDiscretionPolicy
-- (max_revoke_percent range, window_days range, justification length floor),
-- one on EnrollmentStatusEvent (status enum), and four on RecoveryRequest
-- (cooldown_window_minimum, approved_requires_three_channels,
-- approved_after_cooldown, approver_differs_from_requester).
-- The one-active-per-person uniqueness is enforced via a partial unique
-- index defined in 02_indexes.sql.
-- ============================================================================


-- ============================================================================
-- LifecycleArchiveCheckpoint — Arc B Phase 2b · audit-of-record for purges
--
-- v8.87 / closes the deletion-from-hot constitutional carve-out per
-- a recorded decision (Position B, DECIDED).
--
-- When `uc_archive_purge` runs, it appends one row here recording:
--   - the cutoff timestamp (older-than threshold for the purge)
--   - the SHA-256 of the verified archive tarball
--   - the operator user_id who authorized
--   - the row count purged from each audit table
--
-- The checkpoint row IS the audit-of-record for the purge. Combined with
-- the archive tarball at the recorded SHA, it preserves non-repudiation
-- across the deletion boundary: anyone asking "did event X happen?" can
-- consult the checkpoint chain to determine which archive holds it.
--
-- This table is itself append-only (the v8.87 trigger applies).
-- ============================================================================

-- coverage:exempt — v8.87 deletion-from-hot framework; G32 append-only at trigger layer; polaris-archive/purge integration
CREATE TABLE LifecycleArchiveCheckpoint (
    checkpoint_id          BIGSERIAL PRIMARY KEY,
    purged_at              TIMESTAMPTZ  NOT NULL DEFAULT now(),
    cutoff_timestamp       TIMESTAMPTZ  NOT NULL,
    archive_uri            VARCHAR(512) NOT NULL,
    archive_sha256         VARCHAR(64)  NOT NULL,
    actor_user_id          INTEGER      NOT NULL,
    rows_purged_lifecycle      INTEGER  NOT NULL DEFAULT 0,
    rows_purged_verification   INTEGER  NOT NULL DEFAULT 0,
    rows_purged_enrollment     INTEGER  NOT NULL DEFAULT 0,
    rows_purged_authaudit      INTEGER  NOT NULL DEFAULT 0,
    rows_purged_anchorbatch    INTEGER  NOT NULL DEFAULT 0,
    rows_purged_attestation    INTEGER  NOT NULL DEFAULT 0,
    rows_purged_duress         INTEGER  NOT NULL DEFAULT 0,
    rows_purged_total          INTEGER  NOT NULL DEFAULT 0,

    -- v9.235 (P1.11): what the cutoff actually was, per class. Under a
    -- per-class retention schedule one scalar cannot describe the purge:
    -- verification history can be purgeable at two years while the token
    -- lifecycle is held for five. FLAG means the operator's single cutoff
    -- applied to every class; POLICY means each class was purged at its own
    -- retention cutoff, bounded by what the archive covers. Rows written
    -- before v9.235 carry FLAG and NULL per-class cutoffs, which is accurate:
    -- policy mode did not exist, and cutoff_timestamp was the whole story.
    cutoff_source          VARCHAR(6)   NOT NULL DEFAULT 'FLAG',
    jurisdiction           VARCHAR(10),
    cutoff_lifecycle       TIMESTAMPTZ,
    cutoff_verification    TIMESTAMPTZ,
    cutoff_enrollment      TIMESTAMPTZ,
    cutoff_authaudit       TIMESTAMPTZ,

    -- The actor must exist as an AppUser (admin role required at the
    -- procedure layer; not enforced via FK to avoid blocking AppUser
    -- deletions, which are themselves rare and audited).
    CONSTRAINT cutoff_source_known CHECK (
        cutoff_source IN ('FLAG', 'POLICY')
    ),
    CONSTRAINT per_class_cutoffs_in_past CHECK (
        (cutoff_lifecycle    IS NULL OR cutoff_lifecycle    <= now()) AND
        (cutoff_verification IS NULL OR cutoff_verification <= now()) AND
        (cutoff_enrollment   IS NULL OR cutoff_enrollment   <= now()) AND
        (cutoff_authaudit    IS NULL OR cutoff_authaudit    <= now())
    ),
    CONSTRAINT archive_sha256_is_hex CHECK (
        archive_sha256 ~ '^[0-9a-fA-F]{64}$'
    ),
    CONSTRAINT cutoff_in_past CHECK (
        cutoff_timestamp <= now()
    ),
    CONSTRAINT rows_purged_total_nonneg CHECK (
        rows_purged_total >= 0
    )
);
COMMENT ON TABLE LifecycleArchiveCheckpoint IS
    'Audit-of-record for Phase 2b archive-then-delete purges. Append-only. '
    'Each row records the cutoff + archive SHA-256 + operator. Combined with '
    'the offline archive tarball, preserves non-repudiation across the '
    'deletion boundary. Constitutional carve-out: a recorded decision.';

-- ----------------------------------------------------------------------------
-- RetentionPolicy: how long each class of audit row is kept, as data.
--
-- Before this table the retention decision lived in whichever number an
-- operator typed into polaris-archive.sh, and nothing recorded it, justified
-- it or bounded it. A purge at "older than one week" was accepted by the
-- database as readily as one at five years. That is the wrong shape for the
-- one operation permitted to delete audit rows.
--
-- One row per (table class, jurisdiction). A NULL jurisdiction is the
-- deployment default; a jurisdiction-scoped row overrides it for a deployment
-- serving that jurisdiction. Jurisdiction here selects WHICH POLICY APPLIES TO
-- THIS DEPLOYMENT; it is not a per-row classification of the audit data, which
-- carries no jurisdiction column.
--
-- Append-only with a one-way supersession, like TokenSignature: a retention
-- decision is exactly the kind of thing that must not be quietly edited, so
-- changing it appends a new row and marks the old one superseded. The history
-- of what an operator decided, and when, survives.
--
-- retention_days >= 365 is a hard floor in the schema. No configuration can
-- purge an audit row younger than a year; shortening that is a schema change,
-- which is a much louder act than a policy edit. The shipped default is five
-- years for every class (uc_apply_retention_template 'STANDARD-5Y'), which is
-- the floor the operator runbook has always documented.
-- ----------------------------------------------------------------------------
CREATE TABLE RetentionPolicy (
    policy_id        BIGSERIAL    PRIMARY KEY,

    -- The class of audit row this policy governs. Named for what the rows
    -- hold rather than for a table, so a future table joining a class does
    -- not need a new class.
    table_class      VARCHAR(24)  NOT NULL
        CHECK (table_class IN ('TOKEN_LIFECYCLE',   -- TokenLifecycleEvent
                               'VERIFICATION',      -- VerificationEvent
                               'ENROLLMENT',        -- EnrollmentStatusEvent
                               'AUTH_AUDIT')),      -- AuthAuditLog

    -- NULL = the deployment default. A jurisdiction code selects a policy set
    -- for a deployment serving that jurisdiction.
    jurisdiction     VARCHAR(10),

    retention_days   INTEGER      NOT NULL,

    -- Why this number. Read by whoever inherits the deployment.
    justification    TEXT         NOT NULL,

    set_by_user_id   INTEGER      NOT NULL,
    effective_from   TIMESTAMPTZ  NOT NULL DEFAULT now(),

    -- NULL while this policy is the effective one. Set once, one way, when a
    -- later policy supersedes it.
    superseded_at    TIMESTAMPTZ,

    CONSTRAINT retention_floor CHECK (retention_days >= 365),
    CONSTRAINT retention_justified CHECK (length(justification) >= 20),
    CONSTRAINT superseded_after_effective CHECK (
        superseded_at IS NULL OR superseded_at >= effective_from
    )
);

COMMENT ON TABLE RetentionPolicy IS
    'Per-table-class retention, as data (roadmap P1.11). One effective row per '
    '(table_class, jurisdiction); a NULL jurisdiction is the deployment '
    'default. Append-only with one-way supersession: changing a retention '
    'decision appends a row and marks the old one superseded, so the history '
    'of the decision survives. retention_days >= 365 is a hard floor: no '
    'configuration can purge an audit row younger than a year. Read by '
    'retention_cutoff() and enforced by uc_archive_purge, which refuses a '
    'cutoff younger than any affected class allows.';

-- ============================================================================
-- Bulk enrollment pipeline (roadmap P2.4, v9.247)
--
-- Onboarding an authority's existing population is millions of one-at-a-time
-- issuances through uc1_issue_and_activate. The bulk path stages the records
-- with COPY, then issues them SET-BASED in one transaction: every row still
-- runs through the full constraint set (the C3 partial unique index, the M:N
-- signature invariant, the append-only lifecycle events, the state machine,
-- the FKs and CHECKs), and a single violating row rolls back the whole batch
-- (all rows are issued, or none are). One batch is one authority under one
-- algorithm, the shape of a real migration.
-- ============================================================================
CREATE TABLE IF NOT EXISTS BulkEnrollmentBatch (
    batch_id          SERIAL PRIMARY KEY,
    issuing_agency_id INTEGER NOT NULL REFERENCES Agency(agency_id),
    algorithm_id      INTEGER NOT NULL REFERENCES CryptographicAlgorithm(algorithm_id),
    note              VARCHAR(200),
    created_at        TIMESTAMP NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    issued_at         TIMESTAMP,
    rows_issued       INTEGER
);

CREATE TABLE IF NOT EXISTS BulkEnrollmentStaging (
    staging_id             BIGSERIAL PRIMARY KEY,
    batch_id               INTEGER NOT NULL REFERENCES BulkEnrollmentBatch(batch_id),  -- no cascade (audit rule); clean staging explicitly
    legal_name             VARCHAR(200) NOT NULL,
    date_of_birth          DATE NOT NULL,
    jurisdiction           VARCHAR(10) NOT NULL,
    biometric_binding_type VARCHAR(20) NOT NULL,
    witness_agency_id      INTEGER,
    liveness_check_type    VARCHAR(20),
    token_value            VARCHAR(128) NOT NULL,
    physical_serial        VARCHAR(64) NOT NULL,
    hardware_model         VARCHAR(50),
    permitted_contexts     INTEGER[] NOT NULL DEFAULT '{}',
    individual_id          INTEGER,   -- COPY leaves NULL = new person; set it to correlate a re-card to an existing individual
    token_id               INTEGER,
    -- v9.257: the caller SIGNS each token_value (through the pqc_signing module,
    -- the same path single issuance uses) and stages the result here, so
    -- uc_bulk_issue stores a REAL, verifiable signature instead of a placeholder.
    -- signing_public_key_hex is NULL only for the deterministic placeholder
    -- (POLARIS_USE_REAL_PQC unset); a real ML-DSA-65 signature carries its key.
    signature_bytes        BYTEA,
    signing_public_key_hex TEXT
);
CREATE INDEX IF NOT EXISTS idx_bulkstaging_batch ON BulkEnrollmentStaging(batch_id);

-- ============================================================================
-- Population counts (lab/strategy/008)
--
-- How many credentials an authority holds in each status, and how many live signatures under
-- each algorithm its active credentials carry, at any population and exactly. A count over
-- IdentityToken costs in proportion to the table; these cost the same at eight billion rows as
-- at eight. They are maintained by statement triggers on IdentityToken and TokenSignature
-- (06_triggers.sql), which only APPEND signed changes to PopulationCountDelta, so a writer never
-- waits on another writer's counter row and two writers cannot deadlock over one.
-- uc_fold_population_counts() moves the changes into PopulationCount; a reader sums both tables,
-- so a count is exact whether or not the last changes have been folded.
--
-- The application role reads them and writes neither: a count it could write is a count a
-- compromised application could forge (09_grants.sql).
-- ============================================================================
CREATE TABLE PopulationCount (
    facet       VARCHAR(20) NOT NULL
        CHECK (facet IN ('credential_status', 'live_signature')),
    agency_id   INTEGER     NOT NULL REFERENCES Agency(agency_id),
    -- credential_status: a status; live_signature: an algorithm id, as text.
    item        VARCHAR(40) NOT NULL,
    n           BIGINT      NOT NULL CHECK (n >= 0),
    PRIMARY KEY (facet, agency_id, item)
);

CREATE TABLE PopulationCountDelta (
    delta_id    BIGSERIAL   PRIMARY KEY,
    facet       VARCHAR(20) NOT NULL
        CHECK (facet IN ('credential_status', 'live_signature')),
    agency_id   INTEGER     NOT NULL REFERENCES Agency(agency_id),
    item        VARCHAR(40) NOT NULL,
    n           BIGINT      NOT NULL CHECK (n <> 0)
);

COMMENT ON TABLE PopulationCount IS
  'Exact population counts by authority (lab/strategy/008): credentials by status and live '
  'signatures on active credentials by algorithm. Folded from PopulationCountDelta by '
  'uc_fold_population_counts(); a reader sums both. Written only by the owner''s routines.';
COMMENT ON TABLE PopulationCountDelta IS
  'Signed changes to PopulationCount not yet folded in, appended by the statement triggers on '
  'IdentityToken and TokenSignature. Append-only for writers, so counting never serialises them.';

-- ============================================================================
-- Enrolment counts (lab/strategy/008, step 4)
--
-- A person's enrolment status is their latest EnrollmentStatusEvent (IndividualCurrentEnrollment),
-- and counting people by jurisdiction and status found that latest event for everyone: 6.4
-- seconds at two million people, in proportion to the events beyond. EnrollmentCurrent keeps each
-- person's latest status beside their jurisdiction, and the triggers that keep it append signed
-- changes to EnrollmentCountDelta, folded into EnrollmentCount as PopulationCount's are. A reader
-- sums both, so a count is exact whether or not the last changes have been folded.
--
-- "Latest" is the view's order, (event_timestamp, event_id), so an event recorded late with an
-- earlier timestamp does not displace a later one. A person with no event at all is NOT_ENROLLED,
-- as the view says, kept with the earliest possible stamp so any event displaces it.
--
-- Written only by the owner's triggers and routines. The application role reads the counts and
-- not EnrollmentCurrent (09_grants.sql). Persons belong to no authority, so none carries
-- row-level security.
-- ============================================================================
CREATE TABLE EnrollmentCurrent (
    individual_id   INTEGER     PRIMARY KEY REFERENCES Individual(individual_id),
    jurisdiction    VARCHAR(10) NOT NULL,
    status          VARCHAR(20) NOT NULL
        CHECK (status IN ('NOT_ENROLLED', 'PENDING_ENROLLMENT', 'ENROLLED', 'EXEMPT', 'LAPSED')),
    event_timestamp TIMESTAMP   NOT NULL,
    event_id        BIGINT      NOT NULL
);

CREATE TABLE EnrollmentCount (
    jurisdiction VARCHAR(10) NOT NULL,
    status       VARCHAR(20) NOT NULL,
    n            BIGINT      NOT NULL CHECK (n >= 0),
    PRIMARY KEY (jurisdiction, status)
);

CREATE TABLE EnrollmentCountDelta (
    delta_id     BIGSERIAL   PRIMARY KEY,
    jurisdiction VARCHAR(10) NOT NULL,
    status       VARCHAR(20) NOT NULL,
    n            BIGINT      NOT NULL CHECK (n <> 0)
);

COMMENT ON TABLE EnrollmentCurrent IS
  'Each person''s latest enrolment status and jurisdiction (lab/strategy/008): the row '
  'IndividualCurrentEnrollment derives from every event, kept by triggers on EnrollmentStatusEvent '
  'and Individual. Written only by the owner''s triggers and routines; the application role '
  'cannot read it (the summary needs only the totals).';
COMMENT ON TABLE EnrollmentCount IS
  'People by jurisdiction and enrolment status, exact at any population. Folded from '
  'EnrollmentCountDelta by uc_fold_enrollment_counts(); a reader sums both.';
COMMENT ON TABLE EnrollmentCountDelta IS
  'Signed changes to EnrollmentCount not yet folded in, appended by the triggers on '
  'EnrollmentCurrent. Append-only for writers.';

-- ============================================================================
-- Activity rollups (lab/strategy/009, step 4)
--
-- What the Atlas counts: verifications by hour, requesting authority, context, outcome,
-- disclosure level and the verified credential's algorithm, and lifecycle events by hour, acting
-- authority and type. A count over the event tables costs in proportion to the events; these cost
-- in proportion to the hours a window spans and the authorities and contexts active in them,
-- whatever the population. They are kept the way PopulationCount is: statement triggers on the two
-- event tables (06_triggers.sql) APPEND each statement's counts to a delta table,
-- uc_fold_activity_rollups() moves them into the hourly and the daily totals, and a reader sums
-- totals and deltas, so a count is exact whether or not the last changes have been folded.
--
-- No rollup holds a person, a credential or a place. No column names one, and none holds a
-- coordinate: a cell counting one event, with the sum of its latitudes, would give back where that
-- event happened. The finest time a rollup records is the hour.
--
-- Rollups count what happened, not what is kept. uc_archive_purge folds them and then deletes the
-- hourly rows of the hours wholly before its cutoff; the daily rows stay, as the system's
-- statistics, and say nothing finer than a day. algorithm_id is the verified credential's
-- algorithm when the verification was recorded, 0 when it named none; actor_agency_id 0 is a
-- transition no authority made (the system's or the holder's device), which the event table
-- records as NULL and a primary key cannot hold.
--
-- The application role reads them and writes none (09_grants.sql), and each carries the row-level
-- security of the event table it counts.
-- ============================================================================
CREATE TABLE VerificationRollup (
    bucket               TIMESTAMP   NOT NULL,
    requesting_agency_id INTEGER     NOT NULL REFERENCES Agency(agency_id),
    context_id           INTEGER     NOT NULL REFERENCES VerificationContext(context_id),
    outcome              VARCHAR(20) NOT NULL,
    disclosure_level     VARCHAR(20) NOT NULL,
    algorithm_id         INTEGER     NOT NULL CHECK (algorithm_id >= 0),
    n                    BIGINT      NOT NULL CHECK (n > 0),
    PRIMARY KEY (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id)
);

CREATE TABLE VerificationRollupDaily (
    bucket               TIMESTAMP   NOT NULL,
    requesting_agency_id INTEGER     NOT NULL REFERENCES Agency(agency_id),
    context_id           INTEGER     NOT NULL REFERENCES VerificationContext(context_id),
    outcome              VARCHAR(20) NOT NULL,
    disclosure_level     VARCHAR(20) NOT NULL,
    algorithm_id         INTEGER     NOT NULL CHECK (algorithm_id >= 0),
    n                    BIGINT      NOT NULL CHECK (n > 0),
    PRIMARY KEY (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id)
);

CREATE TABLE VerificationRollupDelta (
    delta_id             BIGSERIAL   PRIMARY KEY,
    bucket               TIMESTAMP   NOT NULL,
    requesting_agency_id INTEGER     NOT NULL,
    context_id           INTEGER     NOT NULL,
    outcome              VARCHAR(20) NOT NULL,
    disclosure_level     VARCHAR(20) NOT NULL,
    algorithm_id         INTEGER     NOT NULL CHECK (algorithm_id >= 0),
    n                    BIGINT      NOT NULL CHECK (n > 0)
);

CREATE TABLE LifecycleRollup (
    bucket          TIMESTAMP   NOT NULL,
    actor_agency_id INTEGER     NOT NULL CHECK (actor_agency_id >= 0),
    event_type      VARCHAR(20) NOT NULL,
    n               BIGINT      NOT NULL CHECK (n > 0),
    PRIMARY KEY (bucket, actor_agency_id, event_type)
);

CREATE TABLE LifecycleRollupDaily (
    bucket          TIMESTAMP   NOT NULL,
    actor_agency_id INTEGER     NOT NULL CHECK (actor_agency_id >= 0),
    event_type      VARCHAR(20) NOT NULL,
    n               BIGINT      NOT NULL CHECK (n > 0),
    PRIMARY KEY (bucket, actor_agency_id, event_type)
);

CREATE TABLE LifecycleRollupDelta (
    delta_id        BIGSERIAL   PRIMARY KEY,
    bucket          TIMESTAMP   NOT NULL,
    actor_agency_id INTEGER     NOT NULL,
    event_type      VARCHAR(20) NOT NULL,
    n               BIGINT      NOT NULL CHECK (n > 0)
);

COMMENT ON TABLE VerificationRollup IS
  'Verifications by hour, requesting authority, context, outcome, disclosure level and the '
  'verified credential''s algorithm (lab/strategy/009, step 4). No person, credential or place. '
  'Folded from VerificationRollupDelta; a reader sums both. Hours wholly before a purge''s cutoff '
  'go with the purge.';
COMMENT ON TABLE VerificationRollupDaily IS
  'VerificationRollup by day, for windows longer than a week. Kept after a purge, as statistics.';
COMMENT ON TABLE VerificationRollupDelta IS
  'Verification counts not yet folded in, one row per statement and cell, appended by the '
  'statement trigger on VerificationEvent. Append-only for writers.';
COMMENT ON TABLE LifecycleRollup IS
  'Lifecycle events by hour, acting authority (0: none acted) and type (lab/strategy/009, '
  'step 4). Folded from LifecycleRollupDelta; a reader sums both. Hours wholly before a purge''s '
  'cutoff go with the purge.';
COMMENT ON TABLE LifecycleRollupDaily IS
  'LifecycleRollup by day, for windows longer than a week. Kept after a purge, as statistics.';
COMMENT ON TABLE LifecycleRollupDelta IS
  'Lifecycle counts not yet folded in, one row per statement and cell, appended by the '
  'statement trigger on TokenLifecycleEvent. Append-only for writers.';

-- ============================================================================
-- Event-table partition manager + bootstrap (roadmap P2.1, v9.245)
-- Defined here, at the end of the schema, so the initial monthly partitions
-- exist before ANY row is inserted (04_data's seed and the enrollment trigger
-- that fires during it), so runtime events land in a monthly partition and the
-- DEFAULT partition holds only out-of-window history.
-- ============================================================================
-- ============================================================================
-- Event-table partition manager (roadmap P2.1, v9.245)
--
-- The four event tables (TokenLifecycleEvent, VerificationEvent,
-- EnrollmentStatusEvent, AuthAuditLog) are monthly range-partitioned on
-- event_timestamp. New rows land in a monthly partition; anything outside the
-- premade window (the seed data's fixed timestamps, a late arrival) lands in
-- the DEFAULT partition. These two procedures are the lifecycle tooling.
--
--   uc_ensure_event_partitions(months_ahead)  premake current..+months_ahead
--   uc_detach_event_partitions_before(cutoff)  detach whole months < cutoff
--
-- Append-only (C1) is enforced by the trigger on the partitioned PARENT, which
-- PostgreSQL propagates to every partition, DEFAULT included; attach and detach
-- do not open a hole (polaris-partition-drill.sh proves it).
-- ============================================================================
-- 1.0.0-rc.40. The append-only guarantee on the four event tables was a trigger AND a
-- privilege boundary (09_grants.sql revokes UPDATE and DELETE), but the revoke named only the
-- PARENTS. Every partition kept the blanket grant, so polaris_app could DELETE from
-- tokenlifecycleevent_2026_09 directly, and with the purge carve-out's setting (which any role
-- can set) the trigger let it: measured, every row of all four tables deleted. A row is always
-- routed through the parent, whose privileges are the ones checked, so the application needs
-- nothing on a partition. Until 2026-10-10 it kept SELECT; the authority policies on
-- TokenLifecycleEvent and VerificationEvent live on those parents, and a partition read directly
-- carries none. No product path reads a partition, so the
-- application role now keeps no privilege on one at all (least privilege). This strips every
-- privilege, on every partition that exists; the partition manager and 09_grants.sql call it after
-- they create or grant. The parents are the schema's own four tables (2026-12-23): the catalog lists
-- every session's temporary tables too, and one may carry any name.
CREATE OR REPLACE FUNCTION polaris_lock_event_partitions()
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_part TEXT;
    v_n    INTEGER := 0;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
        RETURN 0;
    END IF;
    FOR v_part IN
        SELECT c.relname
          FROM pg_inherits i
          JOIN pg_class c ON c.oid = i.inhrelid
          JOIN pg_class p ON p.oid = i.inhparent
         WHERE p.relnamespace = 'public'::regnamespace
           AND p.relname IN ('tokenlifecycleevent', 'verificationevent',
                             'enrollmentstatusevent', 'authauditlog')
    LOOP
        EXECUTE format('REVOKE ALL ON %I FROM polaris_app', v_part);
        v_n := v_n + 1;
    END LOOP;
    RETURN v_n;
END;
$$;

CREATE OR REPLACE PROCEDURE uc_ensure_event_partitions(p_months_ahead integer DEFAULT 3)
LANGUAGE plpgsql
SET timezone = 'UTC'
AS $$
DECLARE
    v_tables text[] := ARRAY['tokenlifecycleevent','verificationevent','enrollmentstatusevent','authauditlog'];
    v_tbl text; v_from date; v_to date; v_part text; i integer;
BEGIN
    IF p_months_ahead < 0 OR p_months_ahead > 60 THEN
        RAISE EXCEPTION 'uc_ensure_event_partitions: p_months_ahead must be between 0 and 60 (got %)', p_months_ahead;
    END IF;
    FOREACH v_tbl IN ARRAY v_tables LOOP
        FOR i IN 0..p_months_ahead LOOP
            v_from := (date_trunc('month', now()) + make_interval(months => i))::date;
            v_to   := (v_from + interval '1 month')::date;
            v_part := format('%s_%s', v_tbl, to_char(v_from, 'YYYY_MM'));
            CONTINUE WHEN to_regclass(v_part) IS NOT NULL;
            BEGIN
                EXECUTE format('CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)', v_part, v_tbl, v_from, v_to);
            EXCEPTION WHEN others THEN
                -- The DEFAULT partition already holds rows for this month (the
                -- manager fell behind, or the seed spans it): leave them there,
                -- purged by retention. A missing monthly partition is a
                -- monitored condition, never silent data loss.
                RAISE WARNING 'uc_ensure_event_partitions: could not create % (%); rows for that month stay in %_default',
                    v_part, SQLERRM, v_tbl;
            END;
        END LOOP;
    END LOOP;
    -- 1.0.0-rc.40: a new partition inherits the blanket grant; take it back at once.
    PERFORM polaris_lock_event_partitions();
END $$;
COMMENT ON PROCEDURE uc_ensure_event_partitions(integer) IS
  'Roadmap P2.1: premake monthly partitions for the four event tables from the '
  'current month through +months_ahead, idempotently. Run at init and monthly.';

CREATE OR REPLACE PROCEDURE uc_detach_event_partitions_before(
    p_cutoff timestamptz,
    INOUT p_detached text[] DEFAULT '{}'
)
LANGUAGE plpgsql AS $$
DECLARE
    v_rec record; v_upper text;
BEGIN
    p_detached := ARRAY[]::text[];
    FOR v_rec IN
        SELECT child.relname AS part, parent.relname AS tbl,
               pg_get_expr(child.relpartbound, child.oid) AS bound
        FROM pg_inherits i
        JOIN pg_class child  ON child.oid  = i.inhrelid
        JOIN pg_class parent ON parent.oid = i.inhparent
        WHERE parent.relnamespace = 'public'::regnamespace
          AND parent.relname IN ('tokenlifecycleevent','verificationevent','enrollmentstatusevent','authauditlog')
          AND pg_get_expr(child.relpartbound, child.oid) <> 'DEFAULT'
    LOOP
        -- The upper bound of a monthly range partition: TO ('YYYY-MM-DD ...').
        -- Detach only when the whole range is at or below the cutoff, so no live
        -- row is ever detached. The DEFAULT partition is never detached here.
        v_upper := substring(v_rec.bound from 'TO \(''([^'']+)''\)');
        IF v_upper IS NOT NULL AND v_upper::timestamptz <= p_cutoff THEN
            EXECUTE format('ALTER TABLE %I DETACH PARTITION %I', v_rec.tbl, v_rec.part);
            -- C1 across detach: a detached partition loses the parent-propagated
            -- append-only trigger, so re-create it on the standalone table. It
            -- stays immutable until the caller archives then drops it.
            EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION reject_audit_modification()',
                           left(v_rec.part, 55) || '_ao', v_rec.part);
            -- Least privilege across detach: the application role keeps nothing on the standalone
            -- table, as it kept nothing on the partition (polaris_lock_event_partitions).
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
                EXECUTE format('REVOKE ALL ON %I FROM polaris_app', v_rec.part);
            END IF;
            p_detached := array_append(p_detached, v_rec.part);
        END IF;
    END LOOP;
END $$;
COMMENT ON PROCEDURE uc_detach_event_partitions_before(timestamptz, text[]) IS
  'Roadmap P2.1: detach every monthly event partition whose entire range is at '
  'or below the cutoff, leaving each as a standalone table for the caller to '
  'archive then drop. Never touches the DEFAULT partition or a live row.';

-- Bootstrap the initial window (current month + 3) for a fresh database.
CALL uc_ensure_event_partitions();

-- ----------------------------------------------------------------------------
-- P3.9 (v9.364, migration 012) — per-authority operator isolation.
--
-- An instance can hold many agencies: the schema permits it and the seed shows six. An
-- operator was global, with no binding on AppUser and no scoping on any of the 74 operator
-- routes; sixteen read credential or holder data with no issuing-agency filter. In the
-- topology the ADR chose each authority runs its own instance, which makes a global operator
-- correct, but nothing enforced that assumption.
--
-- Patching sixteen query bodies would be the application-level policy this schema exists to
-- refuse, so the isolation is a database guarantee: a session setting the application sets
-- per request, and policies that filter on it. A policy the database enforces cannot be
-- forgotten by the seventeenth route.
--
-- WHERE IT IS WELL-DEFINED, AND WHERE IT IS NOT. A credential belongs to the authority that
-- issued it and an event to the authority that acted, so those isolate cleanly. An INDIVIDUAL
-- does not belong to an authority: a person is a person, and two authorities may both have
-- issued to them over time. There is no honest per-authority policy for Individual, and
-- inventing one would assert an ownership the model does not have. So in a shared instance
-- these policies BOUND what an operator sees and do not achieve isolation, which is why the
-- one-authority-per-instance topology is load-bearing rather than stylistic.
-- docs/design/per-authority-isolation.md carries the review.
--
-- The setting is UNSET by default and every policy is permissive when it is empty, so a
-- single-authority deployment, the unauthenticated API paths and the test suites are
-- unaffected.
-- ----------------------------------------------------------------------------
ALTER TABLE IdentityToken ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS token_authority_isolation ON IdentityToken;
CREATE POLICY token_authority_isolation ON IdentityToken
    USING (
        -- The cast must never see an empty string. An OR does not guarantee short-circuit
        -- evaluation in Postgres, so a guard of the form `setting = '' OR col = setting::int`
        -- still evaluates the cast and raises on an unscoped session. NULLIF turns the empty
        -- or missing setting into NULL, and the coalesce then compares the column with itself,
        -- which is true for every row. The isolation drill caught this before it shipped.
        issuing_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            issuing_agency_id)
    );

ALTER TABLE VerificationEvent ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS verification_authority_isolation ON VerificationEvent;
CREATE POLICY verification_authority_isolation ON VerificationEvent
    USING (
        requesting_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            requesting_agency_id)
    );

-- A lifecycle event's authority column is actor_agency_id: who ACTED, not who issued, and it
-- is nullable because some transitions have no agency actor. A NULL actor stays visible to
-- every operator rather than to none: hiding a transition nobody is recorded as having made
-- would make the audit trail read as if it never happened, which is the opposite of what an
-- append-only audit of record is for.
ALTER TABLE TokenLifecycleEvent ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS lifecycle_authority_isolation ON TokenLifecycleEvent;
CREATE POLICY lifecycle_authority_isolation ON TokenLifecycleEvent
    USING (
        actor_agency_id IS NULL
        OR actor_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            actor_agency_id)
    );

-- The population counts are an authority's figures (lab/strategy/008): scoped the same way, so an
-- operator bound to one authority reads that authority's counts and no other's.
ALTER TABLE PopulationCount ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS population_count_authority_isolation ON PopulationCount;
CREATE POLICY population_count_authority_isolation ON PopulationCount
    USING (
        agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            agency_id)
    );
ALTER TABLE PopulationCountDelta ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS population_count_delta_authority_isolation ON PopulationCountDelta;
CREATE POLICY population_count_delta_authority_isolation ON PopulationCountDelta
    USING (
        agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            agency_id)
    );

-- The activity rollups (lab/strategy/009, step 4) carry the scope of the event table each one
-- counts: an operator bound to one authority reads its own verifications, and the lifecycle
-- transitions it made or that no authority made (actor 0, the event table's NULL).
ALTER TABLE VerificationRollup ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS verificationrollup_authority_isolation ON VerificationRollup;
CREATE POLICY verificationrollup_authority_isolation ON VerificationRollup
    USING (
        requesting_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            requesting_agency_id)
    );
ALTER TABLE VerificationRollupDaily ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS verificationrollupdaily_authority_isolation ON VerificationRollupDaily;
CREATE POLICY verificationrollupdaily_authority_isolation ON VerificationRollupDaily
    USING (
        requesting_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            requesting_agency_id)
    );
ALTER TABLE VerificationRollupDelta ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS verificationrollupdelta_authority_isolation ON VerificationRollupDelta;
CREATE POLICY verificationrollupdelta_authority_isolation ON VerificationRollupDelta
    USING (
        requesting_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            requesting_agency_id)
    );
ALTER TABLE LifecycleRollup ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS lifecyclerollup_authority_isolation ON LifecycleRollup;
CREATE POLICY lifecyclerollup_authority_isolation ON LifecycleRollup
    USING (
        actor_agency_id = 0
        OR actor_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            actor_agency_id)
    );
ALTER TABLE LifecycleRollupDaily ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS lifecyclerollupdaily_authority_isolation ON LifecycleRollupDaily;
CREATE POLICY lifecyclerollupdaily_authority_isolation ON LifecycleRollupDaily
    USING (
        actor_agency_id = 0
        OR actor_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            actor_agency_id)
    );
ALTER TABLE LifecycleRollupDelta ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS lifecyclerollupdelta_authority_isolation ON LifecycleRollupDelta;
CREATE POLICY lifecyclerollupdelta_authority_isolation ON LifecycleRollupDelta
    USING (
        actor_agency_id = 0
        OR actor_agency_id = coalesce(
            NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
            actor_agency_id)
    );
