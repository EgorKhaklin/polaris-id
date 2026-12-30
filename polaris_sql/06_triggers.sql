-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Egor Khaklin and the Polaris contributors
-- Append-only enforcement, the audit trigger, and the lifecycle events it emits. The audit trigger reads
-- the settings polaris.actor_agency_id and polaris.reason_code. See docs/design/concurrency.md.
-- ============================================================================
-- POLARIS — IDENTITY TOKEN SYSTEM
-- 06_triggers.sql : State-machine enforcement triggers
--
-- Implements the legal-transition set from Appendix A's state machine as a
-- BEFORE UPDATE trigger on IdentityToken. This is the "database triggers"
-- enforcement option from the report's "Production Enforcement of the State
-- Machine" subsection — the strongest option because it guarantees
-- enforcement regardless of which client connects to the database.
--
-- Also implements the append-only invariant on TokenLifecycleEvent and
-- VerificationEvent: UPDATE and DELETE on these tables are rejected,
-- realizing NFR-4 ("the lifecycle table is append-only by convention and
-- tooling, not by storage engine") at the tooling layer.
-- ============================================================================
--
-- EVERY TRIGGER FUNCTION NAMES ITS PATH (2026-12-23): SET search_path = public, pg_temp in its CREATE
-- text, whether or not it reads a table today. pg_catalog is then searched first, the schema second
-- and the session's temporary tables last, so a rule reads the schema's own tables. The line belongs
-- in the text, not only in an ALTER FUNCTION: every deploy applies this file again, and CREATE OR
-- REPLACE keeps no setting the text does not name. check_trigger_functions_name_their_path holds
-- every file and migration to it, and TestRulesReadTheDeclaredTables reads the catalog.
--
-- WHO A RULE ADMITS, AND WHO SETS IT TO WORK (2026-12-23). A rule that admits the schema owner's
-- routines compares current_user with the owner of the table the trigger fires on, which it finds by
-- TG_RELID, never by looking a table or a routine up by name. A SECURITY DEFINER trigger function asks
-- the same as its first statement, in the same words in all nineteen, and refuses where the table is not
-- its owner's: it works for the schema's own tables and for no other. For a row, TG_RELID is the
-- partition it lands in, so a partition belongs to its table's owner (09_grants.sql stops where one does
-- not). check_definer_triggers_ask_for_the_table holds the files and the migrations to it. Every trigger
-- function is executable by its owner alone (09_grants.sql): PostgreSQL asks for EXECUTE when a trigger
-- is created, not when it fires, so every role's writes still meet the rules, and only the owner attaches
-- one to a table. A recorder (record_*_change, seed_default_enrollment_status) is SECURITY DEFINER, so
-- its record accepts a row only from the table's owner. check_aor_privilege_boundary holds the files to
-- it, and TestRulesAskForTheTableOwner and TestARuleFiresOnlyOnTheSchemasOwnTables read the catalog.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- State-machine enforcement on IdentityToken.status
-- Legal transitions (from Figure 3, Appendix A):
--    *      → RESERVE   (issuance — INSERT, not handled by this trigger)
--    RESERVE → ACTIVE   (activation)
--    ACTIVE  → DORMANT  (deactivation through reserve promotion)
--    ACTIVE  → REVOKED  (terminal, dashed in figure)
--    ACTIVE  → LOST     (terminal)
--    ACTIVE  → EXPIRED  (terminal)
--    RESERVE → REVOKED  (administrative, NOT shown in figure but legal —
--                        this is the David case in the sample data, where
--                        a paperwork error voids a never-activated token)
-- All other transitions are illegal.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION enforce_token_state_machine()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    -- No status change: nothing to validate.
    IF OLD.status = NEW.status THEN
        RETURN NEW;
    END IF;

    -- Validate the (OLD.status, NEW.status) transition pair against the legal set.
    IF NOT (
           (OLD.status = 'RESERVE' AND NEW.status = 'ACTIVE')
        OR (OLD.status = 'RESERVE' AND NEW.status = 'REVOKED')
        OR (OLD.status = 'ACTIVE'  AND NEW.status = 'DORMANT')
        OR (OLD.status = 'ACTIVE'  AND NEW.status = 'REVOKED')
        OR (OLD.status = 'ACTIVE'  AND NEW.status = 'LOST')
        OR (OLD.status = 'ACTIVE'  AND NEW.status = 'EXPIRED')
    ) THEN
        RAISE EXCEPTION 'Illegal token state transition: % → %. Legal transitions are listed in Appendix A.',
            OLD.status, NEW.status
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Activation invariant: ACTIVE tokens must have an activated_date.
    IF NEW.status = 'ACTIVE' AND NEW.activated_date IS NULL THEN
        RAISE EXCEPTION 'Cannot transition to ACTIVE without setting activated_date'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- 1.0.0-rc.37: nothing becomes ACTIVE past its expiration_date. Nothing moves ACTIVE to
    -- EXPIRED when the date passes, so a credential activated already expired would read
    -- ACTIVE in the table while every verifier refuses it; uc4_activate_reserve did exactly
    -- that. Asked here, the one door into ACTIVE, so no route or procedure has to remember.
    IF NEW.status = 'ACTIVE' AND NEW.expiration_date < polaris_utc_date() THEN
        RAISE EXCEPTION 'Cannot activate token %: it expired on %', NEW.token_id, NEW.expiration_date
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_token_state_machine ON IdentityToken;
CREATE TRIGGER trg_token_state_machine
    BEFORE UPDATE OF status ON IdentityToken
    FOR EACH ROW
    EXECUTE FUNCTION enforce_token_state_machine();

COMMENT ON FUNCTION enforce_token_state_machine IS
  'Enforces the legal-transition set from Appendix A. Rejects (OLD.status, '
  'NEW.status) pairs not in the legal set; also requires activated_date '
  'whenever a token transitions to ACTIVE.';

-- ----------------------------------------------------------------------------
-- enforce_token_binding_owner_only (BEFORE UPDATE on IdentityToken), 1.0.0-rc.56.
-- The state machine above guards status and nothing else, and the application role holds UPDATE
-- on the whole row. Measured on 2026-09-25 as polaris_app: one UPDATE moved an ACTIVE credential
-- to another person (individual_id), another extended it to 2099 (expiration_date), and others
-- rewrote its value, its issuer and its duress code. Every relying-party answer about who holds a
-- credential, who issued it and until when is read from these columns.
-- The application's only writes are status changes (operator_routes, the CLI), with
-- activated_date alongside a move to ACTIVE. Everything else is written by the issuance and
-- recovery procedures, which run as the owner (SECURITY DEFINER), by migrations and by the seed.
-- So for any other role, a change to any column but those two is refused, and activated_date may
-- change only together with status. The owner is not bound: it can disable this trigger, and
-- the only defence against it is evidence held outside the database.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_token_binding_owner_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user = (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
        RETURN NEW;
    END IF;
    IF (to_jsonb(NEW) - 'status' - 'activated_date') IS DISTINCT FROM
       (to_jsonb(OLD) - 'status' - 'activated_date') THEN
        RAISE EXCEPTION
            'token %: only its status may be changed outside the issuance and recovery procedures',
            OLD.token_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.activated_date IS DISTINCT FROM OLD.activated_date
       AND NEW.status IS NOT DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION
            'token %: activated_date changes only with a change of status', OLD.token_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_token_binding_owner_only ON IdentityToken;
CREATE TRIGGER trg_token_binding_owner_only
    BEFORE UPDATE ON IdentityToken
    FOR EACH ROW
    EXECUTE FUNCTION enforce_token_binding_owner_only();

COMMENT ON FUNCTION enforce_token_binding_owner_only IS
  '1.0.0-rc.56. For every role but the table owner, an UPDATE of IdentityToken may change only '
  'status, and activated_date together with it: the holder, issuer, value, expiry and duress '
  'code are written only by the owner-run procedures.';

-- ----------------------------------------------------------------------------
-- enforce_agency_key_registered (BEFORE UPDATE OF signing_public_key_hex on Agency),
-- 1.0.0-rc.57. Agency.signing_public_key_hex is the key the trust list and the registry serve
-- as the authority's active key, the key issuer_authentic compares a signature against, and the
-- key the exchange gateway authenticates a requesting institution by. Its one product writer,
-- `polaris key-register`, appends the key to AuthorityKeyEvent in the same
-- transaction. Measured on 2026-09-25 as polaris_app: a plain UPDATE replaced an authority's key
-- with one the register had never seen, and nothing recorded it. So for every role but the
-- table owner, the new key must be one this agency registered and has not since retired or
-- declared compromised. The owner is not bound (a ceremony run in psql as the owner, and the
-- migrations); against the owner the defence is evidence outside the database.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_agency_key_registered()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.signing_public_key_hex IS NOT DISTINCT FROM OLD.signing_public_key_hex
       OR current_user = (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
        RETURN NEW;
    END IF;
    IF NEW.signing_public_key_hex IS NULL
       OR NOT EXISTS (SELECT 1 FROM AuthorityKeyEvent e
                       WHERE e.agency_id = NEW.agency_id
                         AND e.public_key_hex = lower(NEW.signing_public_key_hex)
                         AND e.event = 'registered')
       OR EXISTS (SELECT 1 FROM AuthorityKeyEvent e
                   WHERE e.agency_id = NEW.agency_id
                     AND e.public_key_hex = lower(NEW.signing_public_key_hex)
                     AND e.event IN ('retired', 'compromised')) THEN
        RAISE EXCEPTION
            'agency %: its signing key changes only to a key registered in AuthorityKeyEvent and not retired or compromised',
            NEW.agency_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_agency_key_registered ON Agency;
CREATE TRIGGER trg_agency_key_registered
    BEFORE UPDATE OF signing_public_key_hex ON Agency
    FOR EACH ROW
    EXECUTE FUNCTION enforce_agency_key_registered();

COMMENT ON FUNCTION enforce_agency_key_registered IS
  '1.0.0-rc.57. For every role but the table owner, Agency.signing_public_key_hex may change only '
  'to a key this agency registered in AuthorityKeyEvent and has not retired or declared compromised.';

-- ----------------------------------------------------------------------------
-- Append-only enforcement on TokenLifecycleEvent.
-- The audit trail is the schema's repudiation defense (STRIDE Repudiation
-- mitigation in Appendix D); allowing UPDATE or DELETE would break the
-- non-repudiation property.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION reject_audit_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
DECLARE
    v_purge_in_progress TEXT;
BEGIN
    -- Arc B Phase 2b (v8.87) constitutional carve-out (Position B,
    -- DECIDED in a recorded decision):
    -- the uc_archive_purge() procedure sets a transaction-scoped GUC
    -- before issuing DELETE; this function honors that single carve-out.
    --
    -- Carve-out semantics:
    --   - Applies ONLY to DELETE (TG_OP = 'DELETE'). UPDATE still rejects.
    --   - The GUC is `polaris.purge_in_progress`. SET LOCAL means it
    --     evaporates at the transaction boundary; it cannot leak out of
    --     the procedure.
    --   - The procedure also writes a LifecycleArchiveCheckpoint row in
    --     the same transaction. If the row is missing for a DELETE that
    --     was committed, the audit chain is broken, but with the
    --     append-only checkpoint trigger + the v8.87 deferred-constraint
    --     setup, this is observable.
    --
    -- Outside the procedure, DELETE and UPDATE both fail with
    -- insufficient_privilege. The append-only contract still holds at
    -- the table-as-such level; the procedure is the only legitimate
    -- path through.
    IF TG_OP = 'DELETE' THEN
        v_purge_in_progress := current_setting('polaris.purge_in_progress', true);
        -- The setting is a statement, not a permission: any role can set a custom setting. The
        -- carve-out also requires the current role to own the table the trigger fires on
        -- (TG_RELID, the partition where there is one), which is what uc_archive_purge runs as
        -- (SECURITY DEFINER). A role holding DELETE by mistake, now or on a table added later,
        -- still cannot delete here.
        IF v_purge_in_progress = 'TRUE'
           AND current_user = (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
            RETURN OLD;
        END IF;
    END IF;

    RAISE EXCEPTION
        '% on % is forbidden: this table is append-only (audit invariant). '
        'For Phase 2b archive-then-delete, route through uc_archive_purge().',
        TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

-- WHY THERE IS NO `BEFORE TRUNCATE` TRIGGER HERE, asked and answered 2026-09-20.
--
-- The triggers below are FOR EACH ROW, and PostgreSQL row-level triggers do not fire on
-- TRUNCATE. Demonstrated, not assumed: with these triggers installed, `DELETE FROM
-- TokenLifecycleEvent` is refused and `TRUNCATE TokenLifecycleEvent CASCADE` empties it
-- silently. So the append-only guarantee for that one path is a PRIVILEGE boundary rather
-- than a trigger, and that is deliberate:
--
--   * 09_grants.sql grants polaris_app SELECT, INSERT, UPDATE, DELETE and never TRUNCATE,
--     and polaris_app does not own these tables. The application role therefore cannot take
--     this path at all, which is the threat that matters: a compromised app, or injection.
--
--   * The schema OWNER legitimately needs it. 04_data.sql and 10_auth.sql TRUNCATE audit
--     tables to seed, which is what makes `reload_sample_data()` idempotent and what the
--     whole database-backed suite rests on.
--
-- A statement-level TRUNCATE trigger was built and tested against this schema. It works --
-- it refuses the parent of a partitioned table, a partition directly, and a plain table --
-- and it breaks seeding. Making it seed-aware would need a carve-out GUC, and
-- check_aor_privilege_boundary already records why that is weak: ANY role can SET a custom
-- GUC, which is precisely why the grant model had to back the DELETE carve-out.
--
-- So: do not add one. The reasoning lived only in a comment in scripts/polaris-test.sh,
-- where nobody auditing the trigger layer would find it, which is why it is restated here.

DROP TRIGGER IF EXISTS trg_lifecycle_append_only ON TokenLifecycleEvent;
CREATE TRIGGER trg_lifecycle_append_only
    BEFORE UPDATE OR DELETE ON TokenLifecycleEvent
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

DROP TRIGGER IF EXISTS trg_verification_append_only ON VerificationEvent;
CREATE TRIGGER trg_verification_append_only
    BEFORE UPDATE OR DELETE ON VerificationEvent
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- v8.16 / R11-4 / M2-9 — extend the append-only invariant to
-- EnrollmentStatusEvent. The enrollment-state log is policy audit; once
-- written, it cannot be retroactively edited or removed.
DROP TRIGGER IF EXISTS trg_enrollment_event_append_only ON EnrollmentStatusEvent;
CREATE TRIGGER trg_enrollment_event_append_only
    BEFORE UPDATE OR DELETE ON EnrollmentStatusEvent
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- v9.125 — extend the append-only invariant to IndividualErasureEvent. The
-- record that a holder's name was pseudonymized is itself audit-of-record: if
-- an erasure row could be edited or removed, the erasure log could be made to
-- lie about whether (and by whom) an erasure happened. Once written, it stands.
DROP TRIGGER IF EXISTS trg_erasure_append_only ON IndividualErasureEvent;
CREATE TRIGGER trg_erasure_append_only
    BEFORE UPDATE OR DELETE ON IndividualErasureEvent
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- v8.21 / R10-2 / M2-2 — extend the append-only invariant to AnchorBatch.
-- The Merkle-log commitment is by definition immutable: rewriting the
-- merkle_root would break every inclusion proof issued against it.
-- AnchorBatch joins the four-table append-only set as the audit-of-record
-- for batch-time cryptographic commitments.
--
-- Note: committed_to_chain / external_chain / external_chain_tx are
-- legitimately mutable (operator sets them when the batch is pushed to
-- an external chain). Future hardening could split this into a narrower
-- trigger (immutable on merkle_root / algorithm_id / batch_size, mutable
-- on the chain-commit fields) — analogous to the
-- enforce_token_signature_immutability shape. For v1, the full append-only
-- trigger applies, and operators record external-chain commits via a
-- dedicated procedure (close_anchor_batch_chain — deferred per the
-- proposal's "What this is NOT").
DROP TRIGGER IF EXISTS trg_anchor_batch_append_only ON AnchorBatch;
CREATE TRIGGER trg_anchor_batch_append_only
    BEFORE UPDATE OR DELETE ON AnchorBatch
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- v8.87 / Arc B Phase 2b — LifecycleArchiveCheckpoint is the audit-of-record
-- for archive-then-delete purges. It must itself be append-only at full
-- strictness (the carve-out in reject_audit_modification only applies
-- when the procedure-set GUC is TRUE; checkpoint rows are written
-- INSIDE that procedure, so deletes against checkpoints would fall
-- through the same carve-out — but a separate, strict trigger ensures
-- the checkpoint chain is never broken even by a misconfigured procedure).
CREATE OR REPLACE FUNCTION reject_checkpoint_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    -- No carve-out. Checkpoints are the audit-of-record for the carve-out
    -- itself; if checkpoints could be deleted, the chain would not be
    -- self-consistent. G30 (v8.87) enforces this structurally.
    RAISE EXCEPTION
        '% on LifecycleArchiveCheckpoint is forbidden: '
        'the checkpoint chain is the audit-of-record for archive purges and must remain whole.',
        TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS trg_checkpoint_append_only ON LifecycleArchiveCheckpoint;
CREATE TRIGGER trg_checkpoint_append_only
    BEFORE UPDATE OR DELETE ON LifecycleArchiveCheckpoint
    FOR EACH ROW
    EXECUTE FUNCTION reject_checkpoint_modification();

COMMENT ON FUNCTION reject_checkpoint_modification IS
    'Strict append-only enforcement for LifecycleArchiveCheckpoint. '
    'No GUC carve-out (G30 / v8.87): the checkpoint chain must remain '
    'whole even when uc_archive_purge() has its purge-in-progress GUC '
    'set, because the checkpoint chain IS the audit-of-record for the '
    'carve-out itself.';

-- schema_version, the registry of migrations (00_migrations_table.sql), is append-only at full strictness
-- too: it takes no part in the archive-purge cycle, so its rule is one of its own, with no carve-out.
CREATE OR REPLACE FUNCTION reject_schema_version_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    -- No carve-out. Migration audit trail must be complete.
    RAISE EXCEPTION
        '% on schema_version is forbidden: '
        'this table is the audit-of-record for schema migrations '
        '(v8.95); rows accumulate forever, revert events '
        'append rather than mutate.',
        TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS trg_schema_version_append_only ON schema_version;
CREATE TRIGGER trg_schema_version_append_only
    BEFORE UPDATE OR DELETE ON schema_version
    FOR EACH ROW
    EXECUTE FUNCTION reject_schema_version_modification();

COMMENT ON FUNCTION reject_schema_version_modification IS
    'Strict append-only enforcement for schema_version. G32 (v8.95): '
    'the migration audit-of-record cannot lose entries. No carve-out.';

-- P8.2c (v9.322): the exchange-receipt transparency log is strictly append-only.
-- No GUC carve-out: a transparency log that can be rewritten is not a
-- transparency log. The monitor and witnesses would detect a rewrite; the
-- trigger makes it impossible from inside the database as well.
CREATE OR REPLACE FUNCTION reject_receipt_log_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION
        '% on ExchangeReceiptLog is forbidden: '
        'the receipt log is an append-only transparency log and must never be rewritten.',
        TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS trg_receipt_log_append_only ON ExchangeReceiptLog;
CREATE TRIGGER trg_receipt_log_append_only
    BEFORE UPDATE OR DELETE ON ExchangeReceiptLog
    FOR EACH ROW
    EXECUTE FUNCTION reject_receipt_log_modification();

COMMENT ON FUNCTION reject_receipt_log_modification IS
    'Strict append-only enforcement for ExchangeReceiptLog (P8.2c). No carve-out: '
    'the receipt log is published as an RFC-6962 transparency log and a rewrite '
    'would be a fork the monitor and witnesses alert on; the trigger forbids it at '
    'the database as well.';

-- P8.2d (v9.324): a consumed exchange nonce must never be un-consumed (deleting one
-- re-opens the replay window), so the replay register is strictly append-only.
CREATE OR REPLACE FUNCTION reject_exchange_nonce_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION
        '% on ExchangeNonce is forbidden: a consumed nonce must never be un-consumed.',
        TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS trg_exchange_nonce_append_only ON ExchangeNonce;
CREATE TRIGGER trg_exchange_nonce_append_only
    BEFORE UPDATE OR DELETE ON ExchangeNonce
    FOR EACH ROW
    EXECUTE FUNCTION reject_exchange_nonce_modification();

-- P8.4 (v9.326): a consumed authorization code must never be un-consumed.
CREATE OR REPLACE FUNCTION reject_auth_code_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION
        '% on AuthCodeConsumed is forbidden: a consumed authorization code must never be un-consumed.',
        TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS trg_auth_code_append_only ON AuthCodeConsumed;
CREATE TRIGGER trg_auth_code_append_only
    BEFORE UPDATE OR DELETE ON AuthCodeConsumed
    FOR EACH ROW
    EXECUTE FUNCTION reject_auth_code_modification();

-- 2026-09-28: the wallet copy record is audit of record (C1). A copy once recorded was issued;
-- editing the row would move its status index onto another copy, and deleting it would make a
-- live copy read as revoked or hide that it was ever issued.
DROP TRIGGER IF EXISTS trg_credential_copy_append_only ON CredentialCopy;
CREATE TRIGGER trg_credential_copy_append_only
    BEFORE UPDATE OR DELETE ON CredentialCopy
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- 013 (2026-10-04): a recorded chain anchor is history. Editing one would point the published
-- record at another block or proof; deleting one would hide that a checkpoint was ever committed.
DROP TRIGGER IF EXISTS trg_chain_anchor_append_only ON ChainAnchor;
CREATE TRIGGER trg_chain_anchor_append_only
    BEFORE UPDATE OR DELETE ON ChainAnchor
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- Lab record 017 (2026-10-07): a recorded backup is history. Editing one would make a stale backup
-- read as fresh; deleting one would hide that a backup the operator relies on ever ran.
DROP TRIGGER IF EXISTS trg_backup_event_append_only ON BackupEvent;
CREATE TRIGGER trg_backup_event_append_only
    BEFORE UPDATE OR DELETE ON BackupEvent
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- Lab record 017 (2026-10-07): a reconciliation after a restore is history. Editing one would
-- hide a withdrawal it could not re-apply; deleting one would hide that the database was rewound.
DROP TRIGGER IF EXISTS trg_restore_record_append_only ON RestoreRecord;
CREATE TRIGGER trg_restore_record_append_only
    BEFORE UPDATE OR DELETE ON RestoreRecord
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- P8.7b (v9.328): a key event is history; it is never edited or removed.
CREATE OR REPLACE FUNCTION reject_authority_key_event_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION
        '% on AuthorityKeyEvent is forbidden: an authority key''s history is append-only.',
        TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS trg_authority_key_event_append_only ON AuthorityKeyEvent;
CREATE TRIGGER trg_authority_key_event_append_only
    BEFORE UPDATE OR DELETE ON AuthorityKeyEvent
    FOR EACH ROW
    EXECUTE FUNCTION reject_authority_key_event_modification();

COMMENT ON FUNCTION reject_audit_modification IS
  'Blocks UPDATE and DELETE on append-only audit tables (TokenLifecycleEvent, '
  'VerificationEvent, EnrollmentStatusEvent, AnchorBatch). Realizes NFR-4 at '
  'the tooling layer. AnchorBatch joined the set in v8.21 / R10-2; the '
  'instances are enumerated in docs/design/audit-of-record.md.';

-- ----------------------------------------------------------------------------
-- AUTOMATIC LIFECYCLE AUDIT on IdentityToken status changes.
--
-- Architectural improvement: rather than rely on the application layer to
-- INSERT a TokenLifecycleEvent after every UPDATE on IdentityToken.status
-- (which the report calls out as the operational responsibility for NFR-4),
-- this AFTER UPDATE trigger writes the audit row automatically. This
-- eliminates the class of bugs where a status change commits but the audit
-- row is missing (e.g., the application crashes between the two statements,
-- or a future developer forgets the second statement).
--
-- The trigger reads two optional session settings:
--   polaris.actor_agency_id  — the agency performing the change (NULL ok)
--   polaris.reason_code      — a free-text reason for the audit row
-- These are set via SET LOCAL polaris.actor_agency_id = '...' inside the
-- transaction. Stored procedures (UC-1, UC-4, UC-5) set these explicitly;
-- direct UPDATEs from the web layer set them via the helper in app.py.
--
-- The trigger maps status transitions to event_type values per Appendix A.
-- ----------------------------------------------------------------------------

-- 1.0.0-rc.40: SECURITY DEFINER. TokenLifecycleEvent is written by this and three other
-- routines only, and polaris_app no longer holds INSERT on it, so the application role cannot
-- append a lifecycle event nothing did. Running as the owner bypasses row-level security: the
-- routes that call this ask the operator's binding themselves (check 323 holds them to it).
CREATE OR REPLACE FUNCTION audit_token_state_change()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_event_type    VARCHAR(40);
    v_actor         INTEGER;
    v_reason        VARCHAR(60);
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- No status change: nothing to audit.
    IF OLD.status = NEW.status THEN
        RETURN NEW;
    END IF;

    -- Map (OLD,NEW) to the event_type column on TokenLifecycleEvent.
    v_event_type := CASE NEW.status
        WHEN 'ACTIVE'  THEN 'ACTIVATED'
        WHEN 'DORMANT' THEN 'DEACTIVATED'
        WHEN 'REVOKED' THEN 'REVOKED'
        WHEN 'LOST'    THEN 'LOST'
        WHEN 'EXPIRED' THEN 'EXPIRED'
        ELSE 'STATUS_CHANGED'
    END;

    -- Optional session-level actor and reason. current_setting returns '' when the GUC is
    -- unset (with missing_ok = true). The row carries no location: the polaris.event_lat and
    -- event_lon settings it once read were set by nothing, and since lab/strategy/009 step 4c
    -- nothing shows a coordinate, so a session can no longer start a location trail here.
    v_actor  := NULLIF(current_setting('polaris.actor_agency_id', true), '')::INTEGER;
    v_reason := NULLIF(current_setting('polaris.reason_code',     true), '');

    -- If the application has ALREADY inserted a matching event in this
    -- transaction (the legacy pattern from before this trigger existed,
    -- still used by some stored procedures during the migration window),
    -- skip duplicating. We detect this by looking for a matching event
    -- created within the last 100ms.
    IF EXISTS (
        SELECT 1 FROM TokenLifecycleEvent
        WHERE token_id = NEW.token_id
          AND event_type = v_event_type
          AND event_timestamp >= CURRENT_TIMESTAMP - INTERVAL '100 milliseconds'
    ) THEN
        RETURN NEW;
    END IF;

    -- Append the audit row. The append-only trigger will not block this
    -- because it only fires on UPDATE or DELETE.
    INSERT INTO TokenLifecycleEvent (
        token_id, actor_agency_id, event_type, reason_code, event_timestamp
    )
    VALUES (
        NEW.token_id, v_actor, v_event_type,
        COALESCE(v_reason, 'AUTO_AUDIT_TRIGGER'),
        CURRENT_TIMESTAMP
    );

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_token_audit_state_change ON IdentityToken;
CREATE TRIGGER trg_token_audit_state_change
    AFTER UPDATE OF status ON IdentityToken
    FOR EACH ROW
    EXECUTE FUNCTION audit_token_state_change();

COMMENT ON FUNCTION audit_token_state_change IS
  'Automatically writes a TokenLifecycleEvent row whenever IdentityToken.status '
  'changes. Reads polaris.actor_agency_id and polaris.reason_code session GUCs '
  'for context. Eliminates the application-discipline dependency for NFR-4 '
  '(audit completeness): the database guarantees an event row exists for every '
  'state change, regardless of which client connects.';

-- ----------------------------------------------------------------------------
-- v8.15 / R11-6 / M2-11 — Belt-and-suspenders trigger for the bounded
-- revocation path. The procedure uc8_revoke_token is the *only* sanctioned
-- way to revoke a token; this trigger refuses raw UPDATEs that try to flip
-- status to 'REVOKED' without going through it.
--
-- Mechanism: the procedure sets polaris.revoke_check_done='1' for the
-- duration of the transaction. The trigger reads that GUC and only allows
-- the transition if it is set. A direct UPDATE from psql, the SQL console,
-- or app code that bypassed uc8_revoke_token will not have set the GUC
-- and will be rejected.
--
-- This does NOT re-do the rate math — the procedure already did it within
-- the same transaction. The trigger's job is to ensure the procedure is
-- the only entry point.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_revocation_velocity_bound()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    -- Only fire on NEW transitions INTO 'REVOKED'.
    IF NEW.status <> 'REVOKED' OR OLD.status = 'REVOKED' THEN
        RETURN NEW;
    END IF;

    -- Procedure path sets this GUC. If absent, the UPDATE bypassed
    -- uc8_revoke_token and the bound has not been checked.
    --
    -- The GUC alone is not a gate, because any session can set it. It is honored only
    -- when the CURRENT ROLE owns the table the trigger fires on (TG_RELID), which is true
    -- inside the SECURITY DEFINER procedures and for the schema owner (who could drop this
    -- trigger anyway), and never for the application role.
    IF current_setting('polaris.revoke_check_done', true) = '1'
       AND current_user = (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION
        'Direct UPDATE to status=REVOKED is not allowed. Use uc8_revoke_token().'
        USING ERRCODE = 'insufficient_privilege';
END$$;

DROP TRIGGER IF EXISTS trg_enforce_revocation_velocity ON IdentityToken;
CREATE TRIGGER trg_enforce_revocation_velocity
    BEFORE UPDATE OF status ON IdentityToken
    FOR EACH ROW
    EXECUTE FUNCTION enforce_revocation_velocity_bound();

COMMENT ON FUNCTION enforce_revocation_velocity_bound IS
  'Belt-and-suspenders trigger for R11-6 / M2-11. Refuses raw UPDATEs to '
  'IdentityToken.status=REVOKED that bypass the uc8_revoke_token procedure. '
  'The procedure sets the polaris.revoke_check_done session GUC for the '
  'duration of the transaction; absence of the GUC at the moment of the '
  'UPDATE means the rate-limit bound has not been checked, so the trigger '
  'refuses the transition.';

-- ----------------------------------------------------------------------------
-- v8.16 / R11-4 / M2-9 — Seed default enrollment status.
--
-- Every new Individual row gets an explicit NOT_ENROLLED event at the
-- moment of insertion, so the absence is materialized rather than inferred.
-- This makes the "person exists, no enrollment recorded" state distinct
-- from the "person doesn't exist" state in the EnrollmentStatusEvent log.
--
-- The trigger runs AFTER INSERT so individual_id is populated (it's a
-- SERIAL column; BEFORE INSERT would see NULL).
--
-- recorded_by_agency_id is NULL because this is a SYSTEM event, not an
-- agency-driven transition. transition_reason 'INDIVIDUAL_ROW_CREATED'
-- documents the provenance.
--
-- SECURITY DEFINER (2026-12-23): it writes the event as the table's owner, the one role
-- EnrollmentStatusEvent accepts, so the role that adds a person needs no INSERT there.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION seed_default_enrollment_status()
RETURNS TRIGGER LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO EnrollmentStatusEvent
        (individual_id, status, transition_reason, recorded_by_agency_id)
    VALUES
        (NEW.individual_id, 'NOT_ENROLLED', 'INDIVIDUAL_ROW_CREATED', NULL);
    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_seed_default_enrollment_status ON Individual;
CREATE TRIGGER trg_seed_default_enrollment_status
    AFTER INSERT ON Individual
    FOR EACH ROW
    EXECUTE FUNCTION seed_default_enrollment_status();

COMMENT ON FUNCTION seed_default_enrollment_status IS
  'R11-4 / M2-9. Emits a NOT_ENROLLED EnrollmentStatusEvent for every new '
  'Individual row so the default state is materialized rather than inferred. '
  'recorded_by_agency_id is NULL to indicate this is a SYSTEM event.';

-- ----------------------------------------------------------------------------
-- v8.18 / R11-1 / M2-6 — TokenSignature invariant triggers.
--
-- enforce_token_has_active_signature (AFTER trigger):
--   Every token must have ≥ 1 non-deprecated signature at all times.
--   Fires after every TokenSignature INSERT/UPDATE/DELETE and re-checks
--   the count for the affected token. If zero active, RAISE.
--
-- enforce_token_signature_immutability (BEFORE trigger):
--   TokenSignature is the audit-of-record for migrations. The row is
--   write-once and deprecation_date is one-way:
--     - DELETE forbidden outright.
--     - UPDATE confined to deprecation_date only.
--     - deprecation_date can transition NULL → timestamp (allowed once).
--     - deprecation_date can NOT transition timestamp → NULL (un-set
--       forbidden — would erase a deprecation record).
--     - deprecation_date can NOT move earlier than its existing value
--       (backdating forbidden).
--
-- Together these enforce: signatures are immutable except for their
-- deprecation_date marker, and tokens never end up signature-less.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_token_has_active_signature()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
DECLARE
    v_token_id INTEGER;
    n_active   INTEGER;
BEGIN
    v_token_id := COALESCE(NEW.token_id, OLD.token_id);

    SELECT count(*) INTO n_active
    FROM TokenSignature
    WHERE token_id = v_token_id
      AND deprecation_date IS NULL;

    IF n_active = 0 THEN
        RAISE EXCEPTION 'Token % has zero active signatures', v_token_id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN COALESCE(NEW, OLD);
END$$;

DROP TRIGGER IF EXISTS trg_token_must_have_active_signature ON TokenSignature;
CREATE TRIGGER trg_token_must_have_active_signature
    AFTER INSERT OR UPDATE OR DELETE ON TokenSignature
    FOR EACH ROW EXECUTE FUNCTION enforce_token_has_active_signature();

COMMENT ON FUNCTION enforce_token_has_active_signature IS
  'R11-1 / M2-6. Re-checks after every TokenSignature mutation: every '
  'token must have ≥ 1 non-deprecated signature. Mirrors the partial '
  'unique index pattern used for one-ACTIVE-per-individual (C3).';

-- ----------------------------------------------------------------------------
-- C-NEW-1: predecessor must reference a token of the same individual.
-- A foreign key alone only guarantees the predecessor exists; this trigger
-- guarantees succession is per-holder, not cross-individual.
-- ----------------------------------------------------------------------------

-- 1.0.0-rc.42: SECURITY DEFINER. This routine enforces a rule by READING a table that row-level
-- security filters for an operator bound to one authority, and under that binding the rows
-- it had to see were invisible to it: the rule held only for unbound operators. As the owner
-- it sees every row; the routes that reach it ask the operator's binding themselves.
CREATE OR REPLACE FUNCTION enforce_predecessor_same_individual()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_predecessor_individual INTEGER;
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.predecessor_token_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT individual_id INTO v_predecessor_individual
    FROM IdentityToken WHERE token_id = NEW.predecessor_token_id;
    IF v_predecessor_individual IS NULL THEN
        RAISE EXCEPTION 'predecessor_token_id % does not exist', NEW.predecessor_token_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF v_predecessor_individual != NEW.individual_id THEN
        RAISE EXCEPTION
            'predecessor_token_id % belongs to individual % but new token is for individual %; '
            'succession must be per-holder',
            NEW.predecessor_token_id, v_predecessor_individual, NEW.individual_id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_predecessor_same_individual ON IdentityToken;
CREATE TRIGGER trg_predecessor_same_individual
    BEFORE INSERT OR UPDATE OF predecessor_token_id ON IdentityToken
    FOR EACH ROW
    EXECUTE FUNCTION enforce_predecessor_same_individual();

COMMENT ON FUNCTION enforce_predecessor_same_individual IS
  'Enforces that predecessor_token_id references a token belonging to the '
  'same individual_id. Closes a loophole in the FK-only constraint.';

-- ----------------------------------------------------------------------------
-- C-NEW-2: A token cannot be added to RevocationList unless its status is
-- REVOKED, LOST, or EXPIRED. Prevents an active token from appearing on
-- the public revocation registry.
-- ----------------------------------------------------------------------------

-- 1.0.0-rc.42: SECURITY DEFINER. This routine enforces a rule by READING a table that row-level
-- security filters for an operator bound to one authority, and under that binding the rows
-- it had to see were invisible to it: the rule held only for unbound operators. As the owner
-- it sees every row; the routes that reach it ask the operator's binding themselves.
CREATE OR REPLACE FUNCTION enforce_revocation_status()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_status VARCHAR(20);
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT status INTO v_status FROM IdentityToken WHERE token_id = NEW.token_id;
    -- NULL (no such token) is refused too: `NULL NOT IN (...)` is NULL, which an IF reads as
    -- false, and that is how a hidden row passed this check.
    IF v_status IS NULL OR v_status NOT IN ('REVOKED', 'LOST', 'EXPIRED') THEN
        RAISE EXCEPTION
            'Cannot add token % to RevocationList: status is % (must be REVOKED, LOST, or EXPIRED)',
            NEW.token_id, COALESCE(v_status, 'NULL')
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_revocation_status ON RevocationList;
CREATE TRIGGER trg_revocation_status
    BEFORE INSERT OR UPDATE OF token_id ON RevocationList
    FOR EACH ROW
    EXECUTE FUNCTION enforce_revocation_status();

COMMENT ON FUNCTION enforce_revocation_status IS
  'Prevents an ACTIVE/RESERVE/DORMANT token from appearing in the public '
  'revocation registry. Verifiers consuming the CRL trust this invariant.';

-- DELETE is forbidden outright: it would erase the migration record. On UPDATE only deprecation_date
-- may change, and only one way; signing_public_key_hex (v9.117) is nullable, so it is compared with IS
-- DISTINCT FROM (a plain <> with NULL yields NULL, not TRUE, and would let a change through). The body
-- is byte for byte what the migrations install, so a deploy's --sync-objects rewrites nothing.
CREATE OR REPLACE FUNCTION enforce_token_signature_immutability()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'DELETE on TokenSignature is forbidden (audit-of-record for migrations)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NEW.signature_id      <> OLD.signature_id
       OR NEW.token_id        <> OLD.token_id
       OR NEW.algorithm_id    <> OLD.algorithm_id
       OR NEW.signature_bytes <> OLD.signature_bytes
       OR NEW.signing_public_key_hex IS DISTINCT FROM OLD.signing_public_key_hex
       OR NEW.signed_at       <> OLD.signed_at THEN
        RAISE EXCEPTION
            'TokenSignature is append-only except for deprecation_date'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF OLD.deprecation_date IS NOT NULL THEN
        IF NEW.deprecation_date IS NULL THEN
            RAISE EXCEPTION
                'deprecation_date cannot be un-set once recorded'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.deprecation_date < OLD.deprecation_date THEN
            RAISE EXCEPTION
                'deprecation_date cannot be moved earlier once recorded'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_token_signature_immutable ON TokenSignature;
CREATE TRIGGER trg_token_signature_immutable
    BEFORE UPDATE OR DELETE ON TokenSignature
    FOR EACH ROW EXECUTE FUNCTION enforce_token_signature_immutability();

COMMENT ON FUNCTION enforce_token_signature_immutability IS
  'R11-1 / M2-6. TokenSignature is the audit-of-record for migrations. '
  'Rejects DELETE outright; rejects UPDATEs to any column other than '
  'deprecation_date; rejects deprecation_date un-setting or backdating. '
  'Narrower than reject_audit_modification because deprecation_date is '
  'legitimately mutable-once.';

-- ----------------------------------------------------------------------------
-- enforce_attestation_immutability (BEFORE trigger):
-- AgencyTrustAttestation is the 6th audit-of-record. Append-only with
-- bounded mutation: only (revocation_date, revocation_reason) may change,
-- and that pair moves together one-way (NULL → values; never back).
-- Mirrors enforce_token_signature_immutability shape. R11-3 / M2-8.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_attestation_immutability()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'DELETE on AgencyTrustAttestation is forbidden (audit-of-record for federation)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Identity + content fields are immutable.
    IF NEW.attestation_id        <> OLD.attestation_id
       OR NEW.attesting_agency_id <> OLD.attesting_agency_id
       OR NEW.attested_agency_id  <> OLD.attested_agency_id
       OR NEW.context_id          <> OLD.context_id
       OR NEW.attested_date       <> OLD.attested_date
       OR NEW.valid_until         <> OLD.valid_until
       OR NEW.signed_by           <> OLD.signed_by THEN
        RAISE EXCEPTION
            'AgencyTrustAttestation is append-only except for (revocation_date, revocation_reason)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- P9.5 (v9.348): the attesting agency's signature is written once, by the attestation
    -- ceremony, and is immutable after that. A signature that could be replaced would prove
    -- nothing the operator's word did not already prove.
    IF OLD.attestation_signature_hex IS NOT NULL
       AND (NEW.attestation_signature_hex  IS DISTINCT FROM OLD.attestation_signature_hex
            OR NEW.attestation_public_key_hex IS DISTINCT FROM OLD.attestation_public_key_hex
            OR NEW.attestation_format         IS DISTINCT FROM OLD.attestation_format) THEN
        RAISE EXCEPTION
            'an attestation signature cannot be replaced once recorded'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Revocation is one-way: once set, cannot un-set or move earlier.
    IF OLD.revocation_date IS NOT NULL THEN
        IF NEW.revocation_date IS NULL THEN
            RAISE EXCEPTION
                'revocation_date cannot be un-set once recorded'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.revocation_date < OLD.revocation_date THEN
            RAISE EXCEPTION
                'revocation_date cannot be moved earlier once recorded'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    -- 2026-09-25: revoking a trust edge is uc10_revoke_attestation's, which checks the signer is
    -- an active admin. The application role keeps UPDATE to attach the edge's signature, and
    -- with it could set revocation_date itself; so a change to the revocation columns is
    -- admitted only when the current role owns the table (TG_RELID), which is what that
    -- procedure runs as (SECURITY DEFINER), as for token revocation.
    IF (NEW.revocation_date IS DISTINCT FROM OLD.revocation_date
        OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason)
       AND current_user IS DISTINCT FROM
           (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION
            'a trust attestation is revoked only through uc10_revoke_attestation'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_attestation_immutable ON AgencyTrustAttestation;
CREATE TRIGGER trg_attestation_immutable
    BEFORE UPDATE OR DELETE ON AgencyTrustAttestation
    FOR EACH ROW EXECUTE FUNCTION enforce_attestation_immutability();

COMMENT ON FUNCTION enforce_attestation_immutability IS
  'R11-3 / M2-8. AgencyTrustAttestation is the 6th audit-of-record (federation '
  'trust graph). Rejects DELETE outright; rejects UPDATE to any column other '
  'than (revocation_date, revocation_reason); enforces one-way revocation '
  '(cannot un-set or backdate once recorded).';

-- ----------------------------------------------------------------------------
-- enforce_epoch_immutability (BEFORE trigger):
-- TokenStateEpoch is the 7th audit-of-record. Fully append-only — once
-- the epoch is closed, the merkle_root is the cryptographic commitment
-- against which proofs are generated. Mutating the root would invalidate
-- every proof issued against it. Mutating committed_count or valid_until
-- would change the verifier's behavior toward existing proofs.
-- R10-1 / M2-1.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_epoch_immutability()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'DELETE on TokenStateEpoch is forbidden (audit-of-record for ZK epoch)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- All fields immutable after closure.
    RAISE EXCEPTION
        'TokenStateEpoch is fully append-only after closure (audit-of-record for SNARK)'
        USING ERRCODE = 'insufficient_privilege';
END$$;

DROP TRIGGER IF EXISTS trg_epoch_immutable ON TokenStateEpoch;
CREATE TRIGGER trg_epoch_immutable
    BEFORE UPDATE OR DELETE ON TokenStateEpoch
    FOR EACH ROW EXECUTE FUNCTION enforce_epoch_immutability();

COMMENT ON FUNCTION enforce_epoch_immutability IS
  'R10-1 / M2-1. TokenStateEpoch is the 7th audit-of-record (ZK-SNARK epoch '
  'commitment). Fully append-only after closure — every proof generated '
  'against the merkle_root depends on its immutability. Rejects all UPDATE '
  'and DELETE operations.';

-- ----------------------------------------------------------------------------
-- TokenStateEpochLeaf is also append-only. We extend reject_audit_modification
-- to cover it (the 5th protected table — joining TokenLifecycleEvent,
-- VerificationEvent, EnrollmentStatusEvent, and AnchorBatch).
-- ----------------------------------------------------------------------------
DROP TRIGGER IF EXISTS trg_epoch_leaf_append_only ON TokenStateEpochLeaf;
CREATE TRIGGER trg_epoch_leaf_append_only
    BEFORE UPDATE OR DELETE ON TokenStateEpochLeaf
    FOR EACH ROW EXECUTE FUNCTION reject_audit_modification();

-- ----------------------------------------------------------------------------
-- DuressEvent append-only trigger (R11-5 / M2-10 / v8.24).
-- DuressEvent is an audit-of-record instance. The compulsion-resistance
-- signal is meaningful only if its history is immutable — an attacker who
-- could modify or delete duress events would defeat the whole mechanism.
-- Reuses reject_audit_modification.
-- ----------------------------------------------------------------------------
DROP TRIGGER IF EXISTS trg_duress_event_append_only ON DuressEvent;
CREATE TRIGGER trg_duress_event_append_only
    BEFORE UPDATE OR DELETE ON DuressEvent
    FOR EACH ROW EXECUTE FUNCTION reject_audit_modification();

-- ----------------------------------------------------------------------------
-- AuthAuditLog append-only trigger. The table was promoted to 01_schema.sql
-- in v8.24-fix (so RecoveryRequest etc. can FK to AppUser on fresh load),
-- but reject_audit_modification is defined here, so the trigger creation
-- belongs in this file.
-- ----------------------------------------------------------------------------
DROP TRIGGER IF EXISTS trg_authaudit_append_only ON AuthAuditLog;
CREATE TRIGGER trg_authaudit_append_only
    BEFORE UPDATE OR DELETE ON AuthAuditLog
    FOR EACH ROW EXECUTE FUNCTION reject_audit_modification();

-- ----------------------------------------------------------------------------
-- v9.190 / roadmap P1.8 — per-agency quotas. One function, three triggers:
--
--   trg_quota_issue   BEFORE INSERT ON IdentityToken       (issuing_agency_id, 1 day)
--   trg_quota_revoke  BEFORE UPDATE OF status ON IdentityToken, into REVOKED
--                                                          (issuing_agency_id, 1 day)
--   trg_quota_verify  BEFORE INSERT ON VerificationEvent   (requesting_agency_id, 1 hour)
--
-- The cap comes from AgencyQuota (NULL / no row = unlimited, and the function
-- returns before taking any lock or counting anything, so an uncapped agency
-- pays one primary-key lookup per write). A capped write takes a per-(kind,
-- agency) transaction-scoped advisory lock, counts the window from the
-- audit-of-record tables, and refuses the (cap + 1)th with a message the app
-- maps to HTTP 429 and a polaris_quota_refusals_total increment. The lock is
-- what makes the cap exact under concurrent writers (C9): the loser of the
-- race sees the winner's committed row when its count runs.
--
-- Unlike enforce_revocation_velocity_bound there is NO opt-out GUC: a quota
-- is a bound on what an agency may do, and a sanctioned procedure is still
-- the agency doing it. The count-based cap and the percentage bound compose;
-- whichever trips first refuses.
-- ----------------------------------------------------------------------------
-- 1.0.0-rc.42: SECURITY DEFINER. This routine enforces a rule by READING a table that row-level
-- security filters for an operator bound to one authority, and under that binding the rows
-- it had to see were invisible to it: the rule held only for unbound operators. As the owner
-- it sees every row; the routes that reach it ask the operator's binding themselves.
CREATE OR REPLACE FUNCTION enforce_agency_quota()
RETURNS TRIGGER LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_kind      TEXT := TG_ARGV[0];      -- 'issue' | 'revoke' | 'verify'
    v_agency_id INTEGER;
    v_cap       INTEGER;
    v_window    INTERVAL;
    v_count     INTEGER;
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF v_kind = 'verify' THEN
        v_agency_id := NEW.requesting_agency_id;
    ELSE
        v_agency_id := NEW.issuing_agency_id;
    END IF;

    -- Only a NEW transition into REVOKED is a revocation. Nested on purpose:
    -- PL/pgSQL compiles the whole condition, and VerificationEvent rows have
    -- no status column, so a flat `v_kind = 'revoke' AND NEW.status ...`
    -- raised "record new has no field status" on every verification.
    IF v_kind = 'revoke' THEN
        IF NEW.status <> 'REVOKED' OR OLD.status = 'REVOKED' THEN
            RETURN NEW;
        END IF;
    END IF;

    -- Cheap exit: no quota row, or no cap of this kind.
    SELECT CASE v_kind
               WHEN 'issue'  THEN issue_per_day
               WHEN 'revoke' THEN revoke_per_day
               ELSE               verify_per_hour
           END
      INTO v_cap
      FROM AgencyQuota
     WHERE agency_id = v_agency_id
       AND superseded_at IS NULL;   -- v9.424: a superseded cap does not bind
    IF v_cap IS NULL THEN
        RETURN NEW;
    END IF;

    v_window := CASE v_kind WHEN 'verify' THEN INTERVAL '1 hour' ELSE INTERVAL '1 day' END;

    -- C9: serialize the count-then-write per (kind, agency).
    PERFORM pg_advisory_xact_lock(
        hashtext('polaris.quota.' || v_kind || '.' || v_agency_id::TEXT));

    IF v_kind = 'issue' THEN
        SELECT count(*) INTO v_count
          FROM IdentityToken
         WHERE issuing_agency_id = v_agency_id
           AND issued_date > CURRENT_TIMESTAMP - v_window;
    ELSIF v_kind = 'revoke' THEN
        SELECT count(*) INTO v_count
          FROM TokenLifecycleEvent e
          JOIN IdentityToken t ON t.token_id = e.token_id
         WHERE t.issuing_agency_id = v_agency_id
           AND e.event_type = 'REVOKED'
           AND e.event_timestamp > CURRENT_TIMESTAMP - v_window;
    ELSE
        SELECT count(*) INTO v_count
          FROM VerificationEvent
         WHERE requesting_agency_id = v_agency_id
           AND event_timestamp > CURRENT_TIMESTAMP - v_window;
    END IF;

    IF v_count + 1 > v_cap THEN
        RAISE EXCEPTION
            'quota exceeded: agency % has reached its % quota of % per % (AgencyQuota)',
            v_agency_id, v_kind, v_cap,
            CASE v_kind WHEN 'verify' THEN 'hour' ELSE 'day' END
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_quota_issue ON IdentityToken;
CREATE TRIGGER trg_quota_issue
    BEFORE INSERT ON IdentityToken
    FOR EACH ROW
    EXECUTE FUNCTION enforce_agency_quota('issue');

DROP TRIGGER IF EXISTS trg_quota_revoke ON IdentityToken;
CREATE TRIGGER trg_quota_revoke
    BEFORE UPDATE OF status ON IdentityToken
    FOR EACH ROW
    EXECUTE FUNCTION enforce_agency_quota('revoke');

DROP TRIGGER IF EXISTS trg_quota_verify ON VerificationEvent;
CREATE TRIGGER trg_quota_verify
    BEFORE INSERT ON VerificationEvent
    FOR EACH ROW
    EXECUTE FUNCTION enforce_agency_quota('verify');

COMMENT ON FUNCTION enforce_agency_quota IS
  'v9.190 / P1.8 per-agency quota enforcement. Reads AgencyQuota (NULL or no '
  'row = unlimited, returned before any lock), serializes per (kind, agency) '
  'with a transaction-scoped advisory lock, counts the rolling window from '
  'the audit-of-record tables, and refuses the (cap + 1)th write with '
  '"quota exceeded: ..." (check_violation), which the app maps to HTTP 429.';

-- ----------------------------------------------------------------------------
-- 2026-10-02 (THREAT-MODEL). A SUCCESS that names a credential says three things held when it
-- was recorded: the credential was live (ACTIVE, not past its expiration date), it was permitted
-- in the context, and the verifying authority was its issuer or held a live attestation toward
-- the issuer for the context (one hop, never transitive). The console's verification form
-- refuses each of the three otherwise (1.0.0-rc.22, rc.23, 2026-09-30, the federation gate), but
-- polaris_app holds INSERT on VerificationEvent. Measured on 2026-10-02 as polaris_app: a SUCCESS
-- for a REVOKED credential and a SUCCESS in a context the credential is not permitted in were
-- both accepted, and C1 keeps such a row for good. The database now refuses all three, for every
-- session but the table owner's (the seed and the SQL self-tests write as the owner, who could
-- drop this trigger anyway; the defence against the owner is evidence held outside the database).
-- It reads as the owner, so an operator bound to one authority is held to the rules about a
-- credential that row-level security hides from it; being a trigger, it is no callable oracle
-- for what that security hides. ZERO_KNOWLEDGE rows name no credential and are not its concern.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_verification_success_rules()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_status   VARCHAR(20);
    v_expires  DATE;
    v_issuer   INTEGER;
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.outcome IS DISTINCT FROM 'SUCCESS' OR NEW.token_id IS NULL THEN
        RETURN NEW;
    END IF;
    IF session_user::name = (SELECT pg_get_userbyid(relowner) FROM pg_class
                              WHERE oid = 'VerificationEvent'::regclass) THEN
        RETURN NEW;
    END IF;
    SELECT status, expiration_date, issuing_agency_id INTO v_status, v_expires, v_issuer
      FROM IdentityToken WHERE token_id = NEW.token_id;
    IF NOT FOUND THEN
        RETURN NEW;   -- the foreign key refuses it, with its own message
    END IF;
    IF v_status <> 'ACTIVE' OR (v_expires IS NOT NULL AND v_expires < polaris_utc_date()) THEN
        RAISE EXCEPTION 'credential %: a verification of it cannot have succeeded, it is %',
            NEW.token_id,
            CASE WHEN v_status <> 'ACTIVE' THEN v_status ELSE 'past its expiration date' END
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM TokenPermission
                    WHERE token_id = NEW.token_id AND context_id = NEW.context_id) THEN
        RAISE EXCEPTION 'credential %: not permitted in context %, so a verification there cannot have succeeded',
            NEW.token_id, NEW.context_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.requesting_agency_id <> v_issuer AND NOT EXISTS (
           SELECT 1 FROM AgencyTrustAttestation
            WHERE attesting_agency_id = NEW.requesting_agency_id
              AND attested_agency_id  = v_issuer
              AND context_id          = NEW.context_id
              AND revocation_date IS NULL
              AND valid_until >= polaris_utc_date()) THEN
        RAISE EXCEPTION 'authority % holds no live attestation toward authority % for context %, so its verification cannot have succeeded',
            NEW.requesting_agency_id, v_issuer, NEW.context_id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_verification_success_rules ON VerificationEvent;
CREATE TRIGGER trg_verification_success_rules
    BEFORE INSERT ON VerificationEvent
    FOR EACH ROW EXECUTE FUNCTION enforce_verification_success_rules();

COMMENT ON FUNCTION enforce_verification_success_rules IS
  '2026-10-02 (THREAT-MODEL). Refuses a SUCCESS naming a credential that is not live, not '
  'permitted in the context, or not trusted by the verifying authority (one hop), for every '
  'session but the table owner''s. The verification form checks the same three first.';

-- ============================================================================
-- END OF 06_triggers.sql
-- 17 triggers, 10 trigger functions:
--   1.  enforce_token_state_machine            (BEFORE UPDATE) — rejects illegal transitions
--   2.  audit_token_state_change               (AFTER UPDATE)  — auto-writes audit row
--   3.  reject_audit_modification              (BEFORE UPDATE/DELETE on TokenLifecycleEvent)
--   4.  reject_audit_modification              (BEFORE UPDATE/DELETE on VerificationEvent)
--   5.  reject_audit_modification              (BEFORE UPDATE/DELETE on EnrollmentStatusEvent)
--   6.  enforce_revocation_velocity_bound      (BEFORE UPDATE) — refuses raw REVOKED UPDATEs
--   7.  seed_default_enrollment_status         (AFTER INSERT on Individual) — emits NOT_ENROLLED
--   8.  enforce_token_has_active_signature     (AFTER on TokenSignature) — ≥ 1 active sig per token
--   9.  enforce_token_signature_immutability   (BEFORE on TokenSignature) — write-once + one-way deprecation
--   10. reject_audit_modification              (BEFORE UPDATE/DELETE on AnchorBatch — v8.21 / R10-2)
--   11. enforce_attestation_immutability       (BEFORE on AgencyTrustAttestation — v8.22 / R11-3)
--   12. enforce_epoch_immutability             (BEFORE on TokenStateEpoch — v8.23 / R10-1)
--   13. reject_audit_modification              (BEFORE on TokenStateEpochLeaf — v8.23 / R10-1)
--   14. reject_audit_modification              (BEFORE on DuressEvent — v8.24 / R11-5)
--   15. enforce_agency_quota('issue')          (BEFORE INSERT on IdentityToken — v9.190 / P1.8)
--   16. enforce_agency_quota('revoke')         (BEFORE UPDATE OF status on IdentityToken — v9.190 / P1.8)
--   17. enforce_agency_quota('verify')         (BEFORE INSERT on VerificationEvent — v9.190 / P1.8)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- enforce_agency_quota_immutability (v9.424)
--
-- The sibling of enforce_retention_policy_immutability, and for the same
-- reason: a decision about how much an authority may do is an audit of record,
-- and editing it in place erases the thing it exists to prove.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_agency_quota_immutability()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'AgencyQuota is append-only: DELETE is refused. A quota is a bound '
            'on an agency''s own power and its history is an audit of record; '
            'supersede it instead.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NEW.quota_id      IS DISTINCT FROM OLD.quota_id
       OR NEW.agency_id     IS DISTINCT FROM OLD.agency_id
       OR NEW.issue_per_day   IS DISTINCT FROM OLD.issue_per_day
       OR NEW.revoke_per_day  IS DISTINCT FROM OLD.revoke_per_day
       OR NEW.verify_per_hour IS DISTINCT FROM OLD.verify_per_hour
       OR NEW.set_by_admin    IS DISTINCT FROM OLD.set_by_admin
       OR NEW.set_at          IS DISTINCT FROM OLD.set_at
       OR NEW.justification   IS DISTINCT FROM OLD.justification THEN
        RAISE EXCEPTION
            'AgencyQuota is append-only: only superseded_at may be updated. '
            'Changing a cap appends a row; it does not rewrite the old one.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF OLD.superseded_at IS NOT NULL
       AND NEW.superseded_at IS DISTINCT FROM OLD.superseded_at THEN
        RAISE EXCEPTION
            'AgencyQuota row % was superseded at %; that cannot be moved or undone.',
            OLD.quota_id, OLD.superseded_at
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_agency_quota_immutable ON AgencyQuota;
CREATE TRIGGER trg_agency_quota_immutable
    BEFORE UPDATE OR DELETE ON AgencyQuota
    FOR EACH ROW EXECUTE FUNCTION enforce_agency_quota_immutability();


-- ----------------------------------------------------------------------------
-- _rp_weakens: does this change reduce what the relying party must satisfy before
-- it learns something about a person?
--
-- One rule per field, in one place, asked two ways: per field to stamp the
-- `weakened` column on that field's event row, and with p_field = NULL to decide
-- whether the whole statement needs a justification. Two copies of the rule would
-- drift and the drift would be silent: a row marked weakened that needed no reason,
-- or a reason demanded for a row that says it strengthened.
--
-- Registration counts: it grants standing where there was none, the widest weakening
-- available. A rate-limit increase counts: how much an outside party may ask is part
-- of what it must satisfy. A secret rotation and a rename do not: neither changes
-- what the party can learn.
--
-- It names its path (2026-12-23) because a recorder that runs as the owner calls it. plpgsql
-- resolves the types a routine declares at its first call in a session, under the path in force
-- at that call, and any role may be the one that calls it first.
-- check_definer_routines_pin_search_path holds every plpgsql routine a rule calls to it.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION _rp_weakens(p_field TEXT, p_old RelyingParty, p_new RelyingParty)
RETURNS BOOLEAN LANGUAGE plpgsql IMMUTABLE
SET search_path = public, pg_temp
AS $$
BEGIN
    IF p_old IS NULL THEN                       -- an INSERT: standing where there was none
        RETURN TRUE;
    END IF;
    IF p_field IS NULL THEN                     -- the statement as a whole
        RETURN _rp_weakens('require_holder_key', p_old, p_new)
            OR _rp_weakens('require_zk', p_old, p_new)
            OR _rp_weakens('required_enrollment', p_old, p_new)
            OR _rp_weakens('required_context_id', p_old, p_new)
            OR _rp_weakens('scope', p_old, p_new)
            OR _rp_weakens('enabled', p_old, p_new)
            OR _rp_weakens('rate_limit_per_min', p_old, p_new);
    END IF;
    RETURN CASE p_field
        WHEN 'require_holder_key'  THEN p_old.require_holder_key AND NOT p_new.require_holder_key
        -- The previous release's name for the same step-up, kept equal to it by
        -- trg_relying_party_step_up_mirror.
        WHEN 'require_zk'          THEN p_old.require_zk AND NOT p_new.require_zk
        -- v9.448: three-valued, for the reason AgencyEvent.widened is (v9.440). Removing
        -- the filter is a definite weakening: the party stops being restricted to one
        -- enrollment status and starts answering about every holder. Swapping ENROLLED
        -- for EXEMPT is NOT: the app compares `enrollment != required` exactly, so each
        -- value names one mutually exclusive population and no ordering puts one above
        -- another. Recording that FALSE dropped it out of the assessor's list; recording
        -- it TRUE would assert a ranking nothing performed.
        WHEN 'required_enrollment' THEN CASE
            WHEN p_old.required_enrollment IS NOT DISTINCT FROM p_new.required_enrollment
                THEN FALSE
            WHEN p_new.required_enrollment IS NULL THEN TRUE
            WHEN p_old.required_enrollment IS NULL THEN FALSE
            ELSE NULL
        END
        -- The same shape. Contexts are not ordered: TRAVEL is neither above nor below
        -- BANKING, so a swap is a change of reach the database will not rank.
        WHEN 'required_context_id' THEN CASE
            WHEN p_old.required_context_id IS NOT DISTINCT FROM p_new.required_context_id
                THEN FALSE
            WHEN p_new.required_context_id IS NULL THEN TRUE
            WHEN p_old.required_context_id IS NULL THEN FALSE
            ELSE NULL
        END
        -- v9.448: set containment, not string length. Scope IS rankable -- a party that
        -- holds a capability it did not hold before has more reach -- but `length(new) >
        -- length(old)` is not that test. Measured: 'authenticate' -> 'verify' gains the
        -- verify capability and the length goes DOWN, so the old rule called a widening
        -- harmless. The question is whether the new set contains anything the old did not.
        WHEN 'scope'               THEN NOT (string_to_array(p_new.scope, ' ')
                                             <@ string_to_array(p_old.scope, ' '))
        WHEN 'enabled'             THEN p_new.enabled AND NOT p_old.enabled
        WHEN 'rate_limit_per_min'  THEN p_new.rate_limit_per_min > p_old.rate_limit_per_min
        WHEN 'client_secret_hash'  THEN FALSE
        WHEN 'org_name'            THEN FALSE
        -- A field nobody classified must not default to "harmless". The check layer
        -- keeps this reachable only by adding a column without extending this rule.
        ELSE NULL
    END;
END;
$$;

-- ----------------------------------------------------------------------------
-- record_relying_party_change: the writer.
--
-- AFTER INSERT OR UPDATE, one event row per field that actually changed. The
-- caller cannot skip it and cannot choose what it says.
--
-- last_used_at is deliberately not audited: the application writes it on every
-- API call, it is not a decision anybody made, and recording it would bury the
-- five rows a year that matter under a million that do not.
--
-- SECURITY DEFINER (2026-12-23): it writes as the table's owner, the one role
-- RelyingPartyEvent accepts. db_role stays the session's own (session_user).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION record_relying_party_change() RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_actor  VARCHAR(100) := NULLIF(current_setting('polaris.actor', true), '');
    v_why    VARCHAR(500) := NULLIF(current_setting('polaris.justification', true), '');
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- A weakening must say why, through whichever door it comes.
    --
    -- This is the half that makes the record worth keeping. An event row saying
    -- `require_holder_key true -> false` by `vanta` at 04:12 tells an assessor what happened
    -- and nothing about whether it should have. `polaris quota-set` has demanded a
    -- 20-character justification since v9.190 for the same reason, and enforcing it
    -- in the CLI alone would make it a convention the next caller can skip.
    --
    -- _rp_weakens() decides what counts, so the rule and the `weakened` column on the
    -- rows below cannot drift apart.
    -- v9.448: IS NOT FALSE, not a bare truth test. _rp_weakens is three-valued now, and
    -- `NULL AND TRUE` is NULL rather than TRUE, so an unrankable change -- and the ELSE
    -- NULL case, a field nobody classified -- would pass the gate without a reason. The
    -- ELSE NULL exists precisely so nobody defaults to harmless; a gate that ignores it
    -- undoes that.
    IF _rp_weakens(NULL, CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE OLD END, NEW) IS NOT FALSE
       AND (v_why IS NULL OR length(trim(v_why)) < 20) THEN
        RAISE EXCEPTION
            'a change that reduces what a relying party must satisfy needs a '
            'justification of at least 20 characters: set polaris.justification '
            '(polaris rp-policy --justification, rp-register --justification)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF TG_OP = 'INSERT' THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, weakened, actor,
                                       justification, new_value)
        VALUES (NEW.rp_id, NEW.client_id, 'REGISTERED',
                -- Registration grants standing where there was none, which is the
                -- widest weakening in the table. Asked of the predicate rather than
                -- written as TRUE, so the gate above and this column cannot disagree.
                _rp_weakens(NULL, NULL, NEW), v_actor, v_why,
                format('org_name=%s scope=%s require_holder_key=%s required_enrollment=%s '
                       'required_context_id=%s rate_limit_per_min=%s enabled=%s',
                       NEW.org_name, NEW.scope, NEW.require_holder_key,
                       coalesce(NEW.required_enrollment, 'none'),
                       coalesce(NEW.required_context_id::TEXT, 'none'),
                       NEW.rate_limit_per_min, NEW.enabled));
        RETURN NEW;
    END IF;

    IF NEW.require_holder_key IS DISTINCT FROM OLD.require_holder_key THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id, 'POLICY_CHANGED', 'require_holder_key',
                OLD.require_holder_key::TEXT, NEW.require_holder_key::TEXT,
                -- TRUE -> FALSE: a login no longer needs the holder's own key.
                _rp_weakens('require_holder_key', OLD, NEW), v_actor, v_why);
    END IF;

    IF NEW.required_enrollment IS DISTINCT FROM OLD.required_enrollment THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id, 'POLICY_CHANGED', 'required_enrollment',
                coalesce(OLD.required_enrollment, 'none'),
                coalesce(NEW.required_enrollment, 'none'),
                _rp_weakens('required_enrollment', OLD, NEW), v_actor, v_why);
    END IF;

    IF NEW.required_context_id IS DISTINCT FROM OLD.required_context_id THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id, 'POLICY_CHANGED', 'required_context_id',
                coalesce(OLD.required_context_id::TEXT, 'none'),
                coalesce(NEW.required_context_id::TEXT, 'none'),
                _rp_weakens('required_context_id', OLD, NEW), v_actor, v_why);
    END IF;

    IF NEW.scope IS DISTINCT FROM OLD.scope THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id, 'SCOPE_CHANGED', 'scope', OLD.scope, NEW.scope,
                -- Gaining 'authenticate' lets the party use the auth broker, which is
                -- strictly more than verifying: a wider scope is a weakening.
                _rp_weakens('scope', OLD, NEW), v_actor, v_why);
    END IF;

    IF NEW.enabled IS DISTINCT FROM OLD.enabled THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id,
                CASE WHEN NEW.enabled THEN 'ENABLED' ELSE 'DISABLED' END, 'enabled',
                OLD.enabled::TEXT, NEW.enabled::TEXT,
                _rp_weakens('enabled', OLD, NEW), v_actor, v_why);
    END IF;

    IF NEW.rate_limit_per_min IS DISTINCT FROM OLD.rate_limit_per_min THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id, 'RATE_LIMIT_CHANGED', 'rate_limit_per_min',
                OLD.rate_limit_per_min::TEXT, NEW.rate_limit_per_min::TEXT,
                _rp_weakens('rate_limit_per_min', OLD, NEW), v_actor, v_why);
    END IF;

    IF NEW.client_secret_hash IS DISTINCT FROM OLD.client_secret_hash THEN
        -- The hash itself is never recorded; that it changed is the fact.
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id, 'SECRET_ROTATED', 'client_secret_hash',
                '(redacted)', '(redacted)',
                _rp_weakens('client_secret_hash', OLD, NEW), v_actor, v_why);
    END IF;

    IF NEW.org_name IS DISTINCT FROM OLD.org_name THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id, 'RENAMED', 'org_name', OLD.org_name,
                NEW.org_name, _rp_weakens('org_name', OLD, NEW), v_actor, v_why);
    END IF;

    IF NEW.client_id IS DISTINCT FROM OLD.client_id THEN
        -- The credential's identity is not a field anybody edits; changing it would
        -- silently re-point every event row above at a party that no longer exists.
        RAISE EXCEPTION 'RelyingParty.client_id is immutable: retire the credential '
                        'and register a new one'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END;
$$;

-- The step-up has two names while the previous release's processes may run beside this one: they
-- read and write require_zk. Whichever a writer sets, both say the same, so a rolling deploy
-- neither drops a step-up a relying party asked for nor hides one from the older code.
CREATE OR REPLACE FUNCTION mirror_relying_party_step_up() RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.require_holder_key := NEW.require_holder_key OR NEW.require_zk;
    ELSIF NEW.require_holder_key IS NOT DISTINCT FROM OLD.require_holder_key THEN
        NEW.require_holder_key := NEW.require_zk;
    END IF;
    NEW.require_zk := NEW.require_holder_key;
    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_relying_party_step_up_mirror ON RelyingParty;
CREATE TRIGGER trg_relying_party_step_up_mirror
    BEFORE INSERT OR UPDATE OF require_zk, require_holder_key ON RelyingParty
    FOR EACH ROW EXECUTE FUNCTION mirror_relying_party_step_up();

DROP TRIGGER IF EXISTS trg_relying_party_audited ON RelyingParty;
CREATE TRIGGER trg_relying_party_audited
    AFTER INSERT OR UPDATE ON RelyingParty
    FOR EACH ROW EXECUTE FUNCTION record_relying_party_change();

-- Whatever registers a relying party, it has the key of its login subjects from that statement on. As
-- the owner, like the recorder above, because no other role holds a right on the keys.
CREATE OR REPLACE FUNCTION give_relying_party_a_subject_key() RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO RelyingPartySubjectKey (rp_id, version) VALUES (NEW.rp_id, 1);
    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_relying_party_subject_key ON RelyingParty;
CREATE TRIGGER trg_relying_party_subject_key
    AFTER INSERT ON RelyingParty
    FOR EACH ROW EXECUTE FUNCTION give_relying_party_a_subject_key();

-- A renewed login subject is a decision about the relying party: it says why, and stands in the same
-- record, by its versions and its end date, never by a key.
CREATE OR REPLACE FUNCTION record_login_subject_renewal() RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_why  VARCHAR(500) := NULLIF(current_setting('polaris.justification', true), '');
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF v_why IS NULL OR length(trim(v_why)) < 20 THEN
        RAISE EXCEPTION 'renewing a login subject needs a justification of at least 20 characters: set '
                        'polaris.justification (polaris rp-subject-renew --justification)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value, new_value,
                                   weakened, actor, justification)
    SELECT r.rp_id, r.client_id, 'SECRET_ROTATED', 'login_subject_key',
           format('version %s, answered until %s', k.version, to_char(k.ends_at, 'YYYY-MM-DD HH24:MI')),
           format('version %s', NEW.version), FALSE,
           NULLIF(current_setting('polaris.actor', true), ''), v_why
      FROM RelyingParty r JOIN RelyingPartySubjectKey k ON k.rp_id = r.rp_id AND k.version = NEW.version - 1
     WHERE r.rp_id = NEW.rp_id;
    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_login_subject_renewed ON RelyingPartySubjectKey;
CREATE TRIGGER trg_login_subject_renewed
    AFTER INSERT ON RelyingPartySubjectKey
    FOR EACH ROW WHEN (NEW.version > 1) EXECUTE FUNCTION record_login_subject_renewal();

-- The record itself is an audit of record.
DROP TRIGGER IF EXISTS trg_rp_event_append_only ON RelyingPartyEvent;
CREATE TRIGGER trg_rp_event_append_only
    BEFORE UPDATE OR DELETE ON RelyingPartyEvent
    FOR EACH ROW EXECUTE FUNCTION reject_audit_modification();


-- ----------------------------------------------------------------------------
-- enforce_discretion_policy_immutability (v9.426)
--
-- The third instance of the same guard, for the same reason: a decision about how
-- much an authority may do is an audit of record, and editing it in place erases
-- the thing it exists to prove.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_discretion_policy_immutability() RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'IssuerDiscretionPolicy is append-only: DELETE is refused. A revocation '
            'bound is what stands between one authority and mass revocation of the '
            'credentials it issued; supersede it instead.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NEW.policy_id          IS DISTINCT FROM OLD.policy_id
       OR NEW.agency_id          IS DISTINCT FROM OLD.agency_id
       OR NEW.max_revoke_percent IS DISTINCT FROM OLD.max_revoke_percent
       OR NEW.window_days        IS DISTINCT FROM OLD.window_days
       OR NEW.set_by_admin       IS DISTINCT FROM OLD.set_by_admin
       OR NEW.set_at             IS DISTINCT FROM OLD.set_at
       OR NEW.justification      IS DISTINCT FROM OLD.justification THEN
        RAISE EXCEPTION
            'IssuerDiscretionPolicy is append-only: only superseded_at may be '
            'updated. Changing a bound appends a row; it does not rewrite the old one.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF OLD.superseded_at IS NOT NULL
       AND NEW.superseded_at IS DISTINCT FROM OLD.superseded_at THEN
        RAISE EXCEPTION
            'IssuerDiscretionPolicy row % was superseded at %; that cannot be moved '
            'or undone.', OLD.policy_id, OLD.superseded_at
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_discretion_policy_immutable ON IssuerDiscretionPolicy;
CREATE TRIGGER trg_discretion_policy_immutable
    BEFORE UPDATE OR DELETE ON IssuerDiscretionPolicy
    FOR EACH ROW EXECUTE FUNCTION enforce_discretion_policy_immutability();


-- ----------------------------------------------------------------------------
-- record_agency_change: the writer, and the DELETE refusal.
--
-- SECURITY DEFINER (2026-12-23): it writes as the table's owner, the one role AgencyEvent
-- accepts. db_role stays the session's own (session_user).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION record_agency_change() RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_actor VARCHAR(100) := NULLIF(current_setting('polaris.actor', true), '');
    v_why   VARCHAR(500) := NULLIF(current_setting('polaris.justification', true), '');
    v_wide  BOOLEAN;
    v_scope BOOLEAN;
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'Agency is append-only: DELETE is refused. An authority that existed is '
            'part of the record even if it issued nothing; thirty-five tables point at '
            'it, and the ones that do not are the ones that would forget it.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_wide := (TG_OP = 'INSERT')
              OR (NEW.authorization_level > OLD.authorization_level);
    -- A move of SCOPE rather than of level: the jurisdiction this authority operates in,
    -- or what kind of authority it is. The database cannot rank these, so it does not
    -- claim to: it refuses them without a reason and records them as widened = NULL.
    -- Otherwise a county office becomes a national issuer in one UPDATE, silently, and
    -- the list of changes that gave an authority more reach does not contain it.
    v_scope := (TG_OP = 'UPDATE')
               AND (NEW.jurisdiction IS DISTINCT FROM OLD.jurisdiction
                    OR NEW.agency_type IS DISTINCT FROM OLD.agency_type);
    -- Creating an authority, widening one, or rescoping one must say why. The same
    -- 20-character floor AgencyQuota has held since v9.190 and RelyingParty since
    -- v9.425: an authority is the thing all of those bound, so it is not a lighter act.
    IF (v_wide OR v_scope) AND (v_why IS NULL OR length(trim(v_why)) < 20) THEN
        RAISE EXCEPTION
            'creating an authority, raising the level it operates at, or changing the '
            'jurisdiction or type it operates as, needs a justification of at least 20 '
            'characters: set polaris.justification (polaris agency-create '
            '--justification)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF TG_OP = 'INSERT' THEN
        INSERT INTO AgencyEvent (agency_id, name, event_type, widened, actor,
                                 justification, new_value)
        VALUES (NEW.agency_id, NEW.name, 'CREATED', TRUE, v_actor, v_why,
                format('type=%s jurisdiction=%s authorization_level=%s',
                       NEW.agency_type, NEW.jurisdiction, NEW.authorization_level));
        RETURN NEW;
    END IF;

    IF NEW.agency_id IS DISTINCT FROM OLD.agency_id THEN
        RAISE EXCEPTION
            'Agency.agency_id is immutable: thirty-five tables reference it, and '
            'changing it would silently re-point every one of them.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NEW.name IS DISTINCT FROM OLD.name THEN
        INSERT INTO AgencyEvent (agency_id, name, event_type, field, old_value,
                                 new_value, widened, actor, justification)
        VALUES (NEW.agency_id, NEW.name, 'RENAMED', 'name', OLD.name, NEW.name,
                FALSE, v_actor, v_why);
    END IF;
    IF NEW.authorization_level IS DISTINCT FROM OLD.authorization_level THEN
        INSERT INTO AgencyEvent (agency_id, name, event_type, field, old_value,
                                 new_value, widened, actor, justification)
        VALUES (NEW.agency_id, NEW.name, 'LEVEL_CHANGED', 'authorization_level',
                OLD.authorization_level::TEXT, NEW.authorization_level::TEXT,
                NEW.authorization_level > OLD.authorization_level, v_actor, v_why);
    END IF;
    IF NEW.agency_type IS DISTINCT FROM OLD.agency_type THEN
        INSERT INTO AgencyEvent (agency_id, name, event_type, field, old_value,
                                 new_value, widened, actor, justification)
        VALUES (NEW.agency_id, NEW.name, 'TYPE_CHANGED', 'agency_type',
                OLD.agency_type, NEW.agency_type, NULL, v_actor, v_why);
    END IF;
    IF NEW.jurisdiction IS DISTINCT FROM OLD.jurisdiction THEN
        INSERT INTO AgencyEvent (agency_id, name, event_type, field, old_value,
                                 new_value, widened, actor, justification)
        VALUES (NEW.agency_id, NEW.name, 'JURISDICTION_CHANGED', 'jurisdiction',
                OLD.jurisdiction, NEW.jurisdiction, NULL, v_actor, v_why);
    END IF;
    IF NEW.signing_public_key_hex IS DISTINCT FROM OLD.signing_public_key_hex THEN
        -- The key itself is in AuthorityKeyEvent; that it changed on the agency row
        -- belongs here, so the two records can be read against each other.
        INSERT INTO AgencyEvent (agency_id, name, event_type, field, old_value,
                                 new_value, widened, actor, justification)
        VALUES (NEW.agency_id, NEW.name, 'SIGNING_KEY_CHANGED', 'signing_public_key_hex',
                left(coalesce(OLD.signing_public_key_hex, '(none)'), 16),
                left(coalesce(NEW.signing_public_key_hex, '(none)'), 16),
                FALSE, v_actor, v_why);
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_agency_audited ON Agency;
CREATE TRIGGER trg_agency_audited
    BEFORE INSERT OR UPDATE OR DELETE ON Agency
    FOR EACH ROW EXECUTE FUNCTION record_agency_change();

-- Every authority has a first line in AgencyEvent, and where one has none this writes it. On a first load
-- 04_data.sql inserts the sample authorities before the recorder above exists, so the lines are what it
-- would have written, saying plainly that it was the sample load and not an operator: an empty record next
-- to six agencies reads as a broken recorder, and a fabricated operator would be worse than either. On a
-- database that has been running the line says that a deploy wrote it, from the authority's row as it
-- stands, and the run says so. The rules on who writes AgencyEvent (below) then stand already, and are set
-- aside for this one statement, in its own transaction.
DO $$
DECLARE
    v_without TEXT := (SELECT string_agg(a.agency_id::text, ', ' ORDER BY a.agency_id) FROM Agency a
                        WHERE NOT EXISTS (SELECT 1 FROM AgencyEvent e
                                           WHERE e.agency_id = a.agency_id AND e.event_type = 'CREATED'));
    v_running BOOLEAN := EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'AgencyEvent'::regclass
                                                            AND tgname = 'trg_agency_event_by_recorder');
BEGIN
    IF v_without IS NULL THEN
        RETURN;
    END IF;
    ALTER TABLE AgencyEvent DISABLE TRIGGER USER;
    INSERT INTO AgencyEvent (agency_id, name, event_type, widened, actor, justification,
                             new_value)
    SELECT a.agency_id, a.name, 'CREATED', TRUE,
           CASE WHEN v_running THEN 'backfill' ELSE 'sample-data' END,
           CASE WHEN v_running THEN 'the record held no first line for this authority; a deploy wrote this one '
                                    'from the row as it stands'
                ELSE 'notional sample authority, shipped with the demonstration data' END,
           format('type=%s jurisdiction=%s authorization_level=%s',
                  a.agency_type, a.jurisdiction, a.authorization_level)
      FROM Agency a
     WHERE NOT EXISTS (SELECT 1 FROM AgencyEvent e
                        WHERE e.agency_id = a.agency_id AND e.event_type = 'CREATED');
    ALTER TABLE AgencyEvent ENABLE TRIGGER USER;
    IF v_running THEN
        RAISE WARNING 'AgencyEvent held no first line for agency %; each has one now, marked backfill', v_without;
    END IF;
END$$;

DROP TRIGGER IF EXISTS trg_agency_event_append_only ON AgencyEvent;
CREATE TRIGGER trg_agency_event_append_only
    BEFORE UPDATE OR DELETE ON AgencyEvent
    FOR EACH ROW EXECUTE FUNCTION reject_audit_modification();


-- ----------------------------------------------------------------------------
-- enforce_retention_policy_immutability (roadmap P1.11)
--
-- RetentionPolicy is an audit of record: it holds what an operator decided
-- about how long audit history is kept, and when. Editing that decision in
-- place would erase the thing it exists to prove.
--
--   DELETE forbidden outright.
--   UPDATE confined to superseded_at.
--   superseded_at moves NULL -> timestamp once. It cannot return to NULL (that
--   would resurrect a superseded policy silently) and it cannot move earlier
--   (that would backdate when a decision stopped applying).
--
-- Changing a retention decision therefore appends a row, which is what
-- uc_apply_retention_template does.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_retention_policy_immutability()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'RetentionPolicy is append-only: DELETE is refused. A retention '
            'decision is an audit of record; supersede it instead.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NEW.policy_id      IS DISTINCT FROM OLD.policy_id
       OR NEW.table_class    IS DISTINCT FROM OLD.table_class
       OR NEW.jurisdiction   IS DISTINCT FROM OLD.jurisdiction
       OR NEW.retention_days IS DISTINCT FROM OLD.retention_days
       OR NEW.justification  IS DISTINCT FROM OLD.justification
       OR NEW.set_by_user_id IS DISTINCT FROM OLD.set_by_user_id
       OR NEW.effective_from IS DISTINCT FROM OLD.effective_from THEN
        RAISE EXCEPTION
            'RetentionPolicy is append-only: only superseded_at may change. '
            'Append a new policy row instead of editing this one.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF OLD.superseded_at IS NOT NULL THEN
        IF NEW.superseded_at IS NULL THEN
            RAISE EXCEPTION
                'RetentionPolicy: superseded_at cannot be un-set; a superseded '
                'policy stays superseded.'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.superseded_at < OLD.superseded_at THEN
            RAISE EXCEPTION
                'RetentionPolicy: superseded_at cannot move earlier (% -> %); '
                'backdating when a decision stopped applying is refused.',
                OLD.superseded_at, NEW.superseded_at
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_retention_policy_immutable ON RetentionPolicy;
CREATE TRIGGER trg_retention_policy_immutable
    BEFORE UPDATE OR DELETE ON RetentionPolicy
    FOR EACH ROW EXECUTE FUNCTION enforce_retention_policy_immutability();

COMMENT ON FUNCTION enforce_retention_policy_immutability IS
    'RetentionPolicy is append-only with one-way supersession (P1.11): no '
    'DELETE, no UPDATE except superseded_at, and superseded_at moves NULL to a '
    'timestamp once, never back and never earlier.';

-- ---------------------------------------------------------------------------
-- P8.5b (v9.341): TimestampLog is an append-only transparency log. No carve-out.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION reject_timestamp_log_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION
        '% on TimestampLog is forbidden: '
        'the timestamp log is an append-only transparency log and must never be rewritten.',
        TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

DROP TRIGGER IF EXISTS trg_timestamp_log_append_only ON TimestampLog;
CREATE TRIGGER trg_timestamp_log_append_only
    BEFORE UPDATE OR DELETE ON TimestampLog
    FOR EACH ROW
    EXECUTE FUNCTION reject_timestamp_log_modification();

COMMENT ON TRIGGER trg_timestamp_log_append_only ON TimestampLog IS
    'Strict append-only enforcement for TimestampLog (P8.5b). No carve-out: a '
    'transparency log that can be rewritten is not one.';

-- ----------------------------------------------------------------------------
-- enforce_recovery_request_immutability (BEFORE trigger), P9.7 (v9.347):
-- RecoveryRequest is the 14th audit-of-record and was the ONE instance that
-- rested on procedure discipline rather than on the schema. uc9_complete_recovery
-- was the only sanctioned writer, but a raw UPDATE from a database session was
-- not refused, so the strongest statement the project could make about the
-- recovery ceremony was weaker than the one it makes about every other audit of
-- record. This closes it, in the shape of enforce_attestation_immutability.
--
-- Bounded mutation, all of it one way:
--   - identity and request fields never change;
--   - status leaves PENDING exactly once, to a terminal value, and a terminal
--     value never moves again;
--   - the four decision fields are written once, never rewritten, never un-set;
--   - the three out-of-band channels may be recorded while the request is
--     PENDING, and biometric_verified never goes back to FALSE;
--   - DELETE is refused outright.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_recovery_request_immutability()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'DELETE on RecoveryRequest is forbidden (audit-of-record for the recovery ceremony)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Identity and request fields are immutable.
    IF NEW.recovery_id            <> OLD.recovery_id
       OR NEW.claimed_individual_id <> OLD.claimed_individual_id
       OR NEW.requested_at          <> OLD.requested_at
       OR NEW.requesting_agency_id  <> OLD.requesting_agency_id
       OR NEW.requesting_user_id    <> OLD.requesting_user_id
       OR NEW.cooldown_expires_at   <> OLD.cooldown_expires_at THEN
        RAISE EXCEPTION
            'RecoveryRequest is append-only except for the out-of-band channels and the decision'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Status is one way out of PENDING, and terminal is terminal.
    IF NEW.status <> OLD.status THEN
        IF OLD.status <> 'PENDING' THEN
            RAISE EXCEPTION
                'RecoveryRequest.status is terminal at % and cannot be changed', OLD.status
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.status NOT IN ('APPROVED','REJECTED','EXPIRED') THEN
            RAISE EXCEPTION
                'RecoveryRequest.status may leave PENDING only for APPROVED, REJECTED or EXPIRED'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    -- The out-of-band channels, and who recorded each, are written before a decision, never after
    -- it, and a verified biometric channel never becomes unverified.
    IF OLD.status <> 'PENDING' THEN
        IF NEW.biometric_verified      IS DISTINCT FROM OLD.biometric_verified
           OR NEW.sworn_statement_hash    IS DISTINCT FROM OLD.sworn_statement_hash
           OR NEW.witness_agency_id       IS DISTINCT FROM OLD.witness_agency_id
           OR NEW.witness_co_sign_user_id IS DISTINCT FROM OLD.witness_co_sign_user_id
           OR NEW.biometric_recorded_by   IS DISTINCT FROM OLD.biometric_recorded_by
           OR NEW.sworn_recorded_by       IS DISTINCT FROM OLD.sworn_recorded_by THEN
            RAISE EXCEPTION
                'the out-of-band channels cannot be rewritten after a decision is recorded'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    IF OLD.biometric_verified AND NOT NEW.biometric_verified THEN
        RAISE EXCEPTION
            'biometric_verified cannot be un-set once recorded'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- The decision is written once. Never rewritten, never withdrawn.
    IF OLD.decided_at IS NOT NULL THEN
        IF NEW.decided_at          IS DISTINCT FROM OLD.decided_at
           OR NEW.decided_by_user_id IS DISTINCT FROM OLD.decided_by_user_id
           OR NEW.decision_reason    IS DISTINCT FROM OLD.decision_reason
           OR NEW.resulting_token_id IS DISTINCT FROM OLD.resulting_token_id THEN
            RAISE EXCEPTION
                'a recorded recovery decision cannot be rewritten or withdrawn'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    RETURN NEW;
END$$;

DROP TRIGGER IF EXISTS trg_recovery_request_immutable ON RecoveryRequest;
CREATE TRIGGER trg_recovery_request_immutable
    BEFORE UPDATE OR DELETE ON RecoveryRequest
    FOR EACH ROW EXECUTE FUNCTION enforce_recovery_request_immutability();

-- P9.1 (v9.349): the holder key register is strictly append-only. A binding that could be
-- updated or deleted would let an operator replace the holder's key, which is the whole
-- thing the register exists to prevent.
DROP TRIGGER IF EXISTS trg_holder_key_append_only ON HolderKeyEvent;
CREATE TRIGGER trg_holder_key_append_only
    BEFORE UPDATE OR DELETE ON HolderKeyEvent
    FOR EACH ROW EXECUTE FUNCTION reject_audit_modification();

-- A registration code changes once: live to used, or live to replaced, its key erased with it.
CREATE OR REPLACE FUNCTION enforce_registration_code_end() RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'a registration code is never deleted' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.spent_at IS NOT NULL OR OLD.replaced_at IS NOT NULL THEN
        RAISE EXCEPTION 'this registration code has ended' USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.code_id, NEW.token_id, NEW.created_at, NEW.created_by, NEW.expires_at)
       IS DISTINCT FROM (OLD.code_id, OLD.token_id, OLD.created_at, OLD.created_by, OLD.expires_at)
       OR NEW.mac_key IS NOT NULL THEN
        RAISE EXCEPTION 'a live registration code is only used or replaced, and its key erased'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;                    -- chk_registration_code_key_erased: an erased key means an end
END$$;

DROP TRIGGER IF EXISTS trg_registration_code_ends_once ON HolderRegistrationCode;
CREATE TRIGGER trg_registration_code_ends_once
    BEFORE UPDATE OR DELETE ON HolderRegistrationCode
    FOR EACH ROW EXECUTE FUNCTION enforce_registration_code_end();

-- ----------------------------------------------------------------------------
-- CardPersonalization is an audit-of-record instance (P4.3). Personalization
-- is the moment a database record becomes an object in somebody's pocket, and the
-- only step where the authority's signature is applied to something that then
-- leaves its control. That is exactly the record that must not be editable after
-- the fact.
-- ----------------------------------------------------------------------------
-- ----------------------------------------------------------------------------
-- EnrollmentProofing and EnrollmentEvidence are the 16th and 17th audit-of-record
-- instances (P4.4). An assurance level rests on the evidence recorded beside it;
-- a record of that evidence which can be edited afterwards is not evidence.
-- ----------------------------------------------------------------------------
DROP TRIGGER IF EXISTS trg_enrollment_proofing_append_only ON EnrollmentProofing;
CREATE TRIGGER trg_enrollment_proofing_append_only
    BEFORE UPDATE OR DELETE ON EnrollmentProofing
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

DROP TRIGGER IF EXISTS trg_enrollment_evidence_append_only ON EnrollmentEvidence;
CREATE TRIGGER trg_enrollment_evidence_append_only
    BEFORE UPDATE OR DELETE ON EnrollmentEvidence
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- ----------------------------------------------------------------------------
-- RefereeVouching is an audit-of-record instance (P4.4, v9.394). A vouching
-- is the record that an assurance level rests on a named person's word. An
-- authority that could delete one could unmake the accountability for every
-- credential that referee touched, and the credentials would outlive the record.
-- ----------------------------------------------------------------------------
DROP TRIGGER IF EXISTS trg_referee_vouching_append_only ON RefereeVouching;
CREATE TRIGGER trg_referee_vouching_append_only
    BEFORE UPDATE OR DELETE ON RefereeVouching
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- 2026-09-26. docs/design/trusted-referee.md: "Every limit is a database constraint, not only a
-- module check." Three were not. `referee_ial` was whatever the writer claimed, so a referee
-- with no proofing at all could vouch as IAL2; the bound (past 25 vouchings in 30 days, a
-- co-signer) lived only in referee.record_vouching; and the co-signer, "a third proofed person",
-- was checked for being a third person but not for being proofed. Measured as polaris_app: 26 vouchings by an
-- unproofed referee, no co-signer. The rules below hold for every writer.
--
-- The level is the referee's CURRENT proofed level (the latest EnrollmentProofing row),
-- copied at vouching time so a later downgrade does not rewrite what the vouching was worth.
-- The bound is counted under a per-referee transaction lock, so two concurrent vouchings
-- cannot both read a count below it. VOUCHING_BOUND and VOUCHING_WINDOW_DAYS in referee.py
-- must equal the two literals here (check_trusted_referee compares them).
CREATE OR REPLACE FUNCTION enforce_vouching_rules()
RETURNS TRIGGER
LANGUAGE plpgsql
SET timezone = 'UTC'
SET search_path = public, pg_temp
AS $$
DECLARE
    v_referee_level  VARCHAR(6);
    v_cosigner_level VARCHAR(6);
    v_seen           INTEGER;
BEGIN
    SELECT derived_ial INTO v_referee_level
      FROM EnrollmentProofing
     WHERE individual_id = NEW.referee_individual_id
     ORDER BY recorded_at DESC, proofing_id DESC
     LIMIT 1;
    IF v_referee_level IS NULL THEN
        RAISE EXCEPTION 'referee % has no proofing record; a referee lends an assurance they must hold',
            NEW.referee_individual_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.referee_ial IS DISTINCT FROM v_referee_level THEN
        RAISE EXCEPTION 'referee_ial is %, but referee % is proofed at %; the level is derived, never chosen',
            NEW.referee_ial, NEW.referee_individual_id, v_referee_level
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.co_signer_individual_id IS NOT NULL THEN
        SELECT derived_ial INTO v_cosigner_level
          FROM EnrollmentProofing
         WHERE individual_id = NEW.co_signer_individual_id
         ORDER BY recorded_at DESC, proofing_id DESC
         LIMIT 1;
        IF v_cosigner_level IS NULL OR v_cosigner_level < 'IAL2' THEN
            RAISE EXCEPTION 'co-signer % is not proofed at IAL2 or above; a co-signer is a second proofed person',
                NEW.co_signer_individual_id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext('polaris.referee_vouching'), NEW.referee_individual_id);
    SELECT count(*) INTO v_seen
      FROM RefereeVouching
     WHERE referee_individual_id = NEW.referee_individual_id
       AND vouched_at >= CURRENT_TIMESTAMP - interval '30 days';
    IF v_seen >= 25 AND NEW.co_signer_individual_id IS NULL THEN
        RAISE EXCEPTION 'referee % has vouched % time(s) in the last 30 days, at or past the bound of 25; this vouching needs a co-signer',
            NEW.referee_individual_id, v_seen
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_vouching_rules ON RefereeVouching;
CREATE TRIGGER trg_vouching_rules
    BEFORE INSERT ON RefereeVouching
    FOR EACH ROW
    EXECUTE FUNCTION enforce_vouching_rules();

-- ----------------------------------------------------------------------------
-- EnrollmentCode is NOT an audit-of-record table, and the difference is the
-- point (P4.4, v9.396). A code is live state: it gets redeemed and its attempts
-- get counted, so an append-only rule would make redemption impossible.
--
-- What it has instead is a ONE-WAY DOOR. A code has exactly three legal
-- transitions and this refuses everything else, including the ones that look
-- administrative: re-pointing a code at a different person, extending an expiry
-- that has passed, or quietly resetting an attempt counter that is about to lock.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enrollment_code_one_way_door()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF NEW.code_hash IS DISTINCT FROM OLD.code_hash
       OR NEW.individual_id IS DISTINCT FROM OLD.individual_id
       OR NEW.issued_by_agency_id IS DISTINCT FROM OLD.issued_by_agency_id
       OR NEW.channel IS DISTINCT FROM OLD.channel
       OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION
            'an enrollment code is fixed once issued: its hash, channel, holder, '
            'issuing agency, issuance and expiry cannot be changed. Issue a new code.'
            USING ERRCODE = 'check_violation';
    END IF;

    -- Redeemed exactly once, and never un-redeemed.
    IF OLD.redeemed_at IS NOT NULL
       AND NEW.redeemed_at IS DISTINCT FROM OLD.redeemed_at THEN
        RAISE EXCEPTION
            'this enrollment code was already redeemed at %; a code is single use'
            , OLD.redeemed_at
            USING ERRCODE = 'check_violation';
    END IF;

    -- The attempt counter only climbs. Resetting it is how a brute-force bound
    -- stops being one.
    IF NEW.attempts < OLD.attempts THEN
        RAISE EXCEPTION
            'the attempt count on an enrollment code cannot be lowered (% -> %)'
            , OLD.attempts, NEW.attempts
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_enrollment_code_one_way_door ON EnrollmentCode;
CREATE TRIGGER trg_enrollment_code_one_way_door
    BEFORE UPDATE ON EnrollmentCode
    FOR EACH ROW
    EXECUTE FUNCTION enrollment_code_one_way_door();

DROP TRIGGER IF EXISTS trg_card_personalization_append_only ON CardPersonalization;
CREATE TRIGGER trg_card_personalization_append_only
    BEFORE UPDATE OR DELETE ON CardPersonalization
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_modification();

-- ---------------------------------------------------------------------------
-- The recorder. BEFORE INSERT OR UPDATE OR DELETE, so a change made in psql is
-- recorded on the same terms as one made through the console or the CLI.
--
-- Four columns are deliberately NOT recorded: last_login_at, failed_login_count,
-- locked_until and created_at. The first three are written on every sign-in and
-- every failed attempt, so recording them would put a row per request into the
-- table and bury the decisions among them. They are live state, not decisions.
-- AuthAuditLog is where the sign-ins live.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION _app_user_role_rank(p_role TEXT) RETURNS INTEGER
LANGUAGE sql IMMUTABLE
SET search_path = public, pg_temp
AS $$
    -- The one place the role ladder is written down. An auditor reads, an operator
    -- acts, an admin changes who may do either.
    SELECT CASE p_role WHEN 'auditor' THEN 1 WHEN 'operator' THEN 2
                       WHEN 'admin' THEN 3 ELSE 0 END;
$$;

-- TRUE when the change gives this account more than it had. Taken as a whole row, so
-- the gate and the recorder cannot drift apart: both ask this one function. The shape
-- _rp_weakens established in v9.425.
CREATE OR REPLACE FUNCTION _app_user_widens(p_op TEXT, p_old AppUser, p_new AppUser)
RETURNS BOOLEAN LANGUAGE sql IMMUTABLE
SET search_path = public, pg_temp
AS $$
    SELECT p_op = 'INSERT'
           OR _app_user_role_rank(p_new.role) > _app_user_role_rank(p_old.role)
           OR (p_new.is_active AND NOT p_old.is_active)
           -- A deadline that moves further away, or disappears, gives this account
           -- longer without a hardware key. NULL is the most permissive value it has.
           OR (p_new.webauthn_required_after IS DISTINCT FROM p_old.webauthn_required_after
               AND (p_new.webauthn_required_after IS NULL
                    OR (p_old.webauthn_required_after IS NOT NULL
                        AND p_new.webauthn_required_after > p_old.webauthn_required_after)));
$$;

-- Moving an operator between authorities. P3.9 made the agency boundary the thing that
-- bounds what an operator can see, and no ordering puts one authority above another, so
-- the database refuses it without a reason and records it as NULL rather than guessing.
CREATE OR REPLACE FUNCTION _app_user_rescopes(p_op TEXT, p_old AppUser, p_new AppUser)
RETURNS BOOLEAN LANGUAGE sql IMMUTABLE
SET search_path = public, pg_temp
AS $$
    SELECT p_op = 'UPDATE' AND p_new.agency_id IS DISTINCT FROM p_old.agency_id;
$$;

-- The gate. BEFORE, because a refusal has to happen before the write.
CREATE OR REPLACE FUNCTION guard_app_user_change() RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
DECLARE
    v_why VARCHAR(500) := NULLIF(current_setting('polaris.justification', true), '');
BEGIN
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.user_id IS DISTINCT FROM OLD.user_id THEN
        RAISE EXCEPTION
            'AppUser.user_id is immutable: ten foreign keys reference it, and changing '
            'it would silently re-attribute every action recorded against this operator.'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (_app_user_widens(TG_OP, OLD, NEW) OR _app_user_rescopes(TG_OP, OLD, NEW))
       AND (v_why IS NULL OR length(trim(v_why)) < 20) THEN
        RAISE EXCEPTION
            'creating an operator account, raising its role, reactivating it, moving '
            'its hardware-key deadline further away, or moving it to another authority '
            'needs a justification of at least 20 characters: set polaris.justification '
            '(polaris user-create --justification)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

-- The recorder. AFTER, and that is load-bearing rather than stylistic.
--
-- `INSERT ... ON CONFLICT DO UPDATE` fires a BEFORE INSERT trigger SPECULATIVELY: the
-- trigger runs, the conflict is then detected, and the row is updated instead. A BEFORE
-- recorder therefore writes a CREATED event for a row that already existed, and its
-- write is not rolled back. Five callers in this tree use that form. AFTER INSERT fires
-- only when an insert actually happened, so the record says what occurred.
--
-- SECURITY DEFINER (2026-12-23): it writes as the table's owner, the one role AppUserEvent
-- accepts. db_role stays the session's own (session_user).
CREATE OR REPLACE FUNCTION record_app_user_change() RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_actor VARCHAR(100) := NULLIF(current_setting('polaris.actor', true), '');
    v_why   VARCHAR(500) := NULLIF(current_setting('polaris.justification', true), '');
    v_dead  BOOLEAN;
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'DELETE' THEN
        -- Recorded, not refused, which is the deliberate difference from Agency
        -- (v9.440). An authority that issued credentials cannot be unmade; an account
        -- created by mistake before it ever acted can be. An operator who DID act is
        -- already held by the ten foreign keys that point here, so the database
        -- refuses that deletion on its own and does not need a rule of its own.
        INSERT INTO AppUserEvent (user_id, username, event_type, widened, actor,
                                  justification, old_value)
        VALUES (OLD.user_id, OLD.username, 'DELETED', FALSE, v_actor, v_why,
                format('role=%s active=%s agency_id=%s',
                       OLD.role, OLD.is_active, coalesce(OLD.agency_id::TEXT, 'none')));
        RETURN NULL;
    END IF;

    IF TG_OP = 'INSERT' THEN
        INSERT INTO AppUserEvent (user_id, username, event_type, widened, actor,
                                  justification, new_value)
        VALUES (NEW.user_id, NEW.username, 'CREATED', TRUE, v_actor, v_why,
                format('role=%s active=%s agency_id=%s webauthn_required_after=%s',
                       NEW.role, NEW.is_active, coalesce(NEW.agency_id::TEXT, 'none'),
                       coalesce(NEW.webauthn_required_after::TEXT, 'none')));
        RETURN NULL;
    END IF;

    v_dead := _app_user_widens('UPDATE', OLD, NEW)
              AND (NEW.webauthn_required_after IS DISTINCT FROM OLD.webauthn_required_after)
              AND NEW.role = OLD.role AND NEW.is_active = OLD.is_active;

    IF NEW.username IS DISTINCT FROM OLD.username THEN
        INSERT INTO AppUserEvent (user_id, username, event_type, field, old_value,
                                  new_value, widened, actor, justification)
        VALUES (NEW.user_id, NEW.username, 'RENAMED', 'username', OLD.username,
                NEW.username, FALSE, v_actor, v_why);
    END IF;
    IF NEW.role IS DISTINCT FROM OLD.role THEN
        INSERT INTO AppUserEvent (user_id, username, event_type, field, old_value,
                                  new_value, widened, actor, justification)
        VALUES (NEW.user_id, NEW.username, 'ROLE_CHANGED', 'role', OLD.role, NEW.role,
                _app_user_role_rank(NEW.role) > _app_user_role_rank(OLD.role),
                v_actor, v_why);
    END IF;
    IF NEW.is_active IS DISTINCT FROM OLD.is_active THEN
        INSERT INTO AppUserEvent (user_id, username, event_type, field, old_value,
                                  new_value, widened, actor, justification)
        VALUES (NEW.user_id, NEW.username,
                CASE WHEN NEW.is_active THEN 'ACTIVATED' ELSE 'DEACTIVATED' END,
                'is_active', OLD.is_active::TEXT, NEW.is_active::TEXT,
                NEW.is_active AND NOT OLD.is_active, v_actor, v_why);
    END IF;
    IF NEW.webauthn_required_after IS DISTINCT FROM OLD.webauthn_required_after THEN
        INSERT INTO AppUserEvent (user_id, username, event_type, field, old_value,
                                  new_value, widened, actor, justification)
        VALUES (NEW.user_id, NEW.username, 'WEBAUTHN_DEADLINE_CHANGED',
                'webauthn_required_after',
                coalesce(OLD.webauthn_required_after::TEXT, 'none'),
                coalesce(NEW.webauthn_required_after::TEXT, 'none'),
                NEW.webauthn_required_after IS NULL
                OR (OLD.webauthn_required_after IS NOT NULL
                    AND NEW.webauthn_required_after > OLD.webauthn_required_after),
                v_actor, v_why);
    END IF;
    IF NEW.agency_id IS DISTINCT FROM OLD.agency_id THEN
        INSERT INTO AppUserEvent (user_id, username, event_type, field, old_value,
                                  new_value, widened, actor, justification)
        VALUES (NEW.user_id, NEW.username, 'AGENCY_CHANGED', 'agency_id',
                coalesce(OLD.agency_id::TEXT, 'none'), coalesce(NEW.agency_id::TEXT, 'none'),
                NULL, v_actor, v_why);
    END IF;
    -- The fact, never the value. chk_app_user_event_no_secret holds the same line at
    -- the table, so a future caller cannot put a hash here by writing a row directly.
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash THEN
        INSERT INTO AppUserEvent (user_id, username, event_type, field, widened, actor,
                                  justification)
        VALUES (NEW.user_id, NEW.username, 'PASSWORD_CHANGED', 'password_hash', FALSE,
                v_actor, v_why);
    END IF;
    IF NEW.recovery_code_hash IS DISTINCT FROM OLD.recovery_code_hash THEN
        INSERT INTO AppUserEvent (user_id, username, event_type, field, widened, actor,
                                  justification)
        VALUES (NEW.user_id, NEW.username, 'RECOVERY_CODE_CHANGED', 'recovery_code_hash',
                FALSE, v_actor, v_why);
    END IF;

    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_app_user_guarded ON AppUser;
CREATE TRIGGER trg_app_user_guarded
    BEFORE INSERT OR UPDATE OR DELETE ON AppUser
    FOR EACH ROW EXECUTE FUNCTION guard_app_user_change();

DROP TRIGGER IF EXISTS trg_app_user_audited ON AppUser;
CREATE TRIGGER trg_app_user_audited
    AFTER INSERT OR UPDATE OR DELETE ON AppUser
    FOR EACH ROW EXECUTE FUNCTION record_app_user_change();

-- No backfill here, unlike AgencyEvent above. The load order is 06_triggers.sql then
-- 10_auth.sql, so this recorder is already installed when the seed accounts are created
-- and writes their CREATED rows itself. The backfill that an EXISTING database needs
-- lives in migration 2026-09-12-003-app-user-events, which is where that case arises.
DROP TRIGGER IF EXISTS trg_app_user_event_append_only ON AppUserEvent;
CREATE TRIGGER trg_app_user_event_append_only
    BEFORE UPDATE OR DELETE ON AppUserEvent
    FOR EACH ROW EXECUTE FUNCTION reject_audit_modification();

-- ----------------------------------------------------------------------------
-- The three change records, AgencyEvent, AppUserEvent and RelyingPartyEvent, are written by
-- their recording triggers and by nothing else. A record of changes that accepts invented
-- ones is not a record, and a compromised application is exactly the threat this layer
-- exists for. The application role holds no INSERT on them (09_grants.sql), and the tables
-- ask for themselves, so a grant made by mistake opens nothing.
--
-- Three rules, in a BEFORE INSERT trigger on each table. The row must arrive as the table's
-- owner (TG_RELID), which is what a recorder runs as (SECURITY DEFINER). It must arrive from
-- inside a trigger (pg_trigger_depth() >= 2: this guard is one level, the recorder that fired
-- it the other), so a direct INSERT is refused to the owner too. And db_role is the session's
-- own, whatever the INSERT said, so attribution cannot be chosen by the writer. A backfill writes
-- only where a first event is missing (NOT EXISTS): the migrations' before this guard is installed,
-- and AgencyEvent's above, on a database that holds it, with the table's triggers disabled for that
-- one statement, which only the table's owner can do.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_event_written_by_its_recorder()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF pg_trigger_depth() < 2
       OR current_user IS DISTINCT FROM
          (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION '% is written only by the trigger that records the change; a direct '
                        'INSERT would put an event in the record that nothing did', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.db_role := session_user;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_agency_event_by_recorder ON AgencyEvent;
CREATE TRIGGER trg_agency_event_by_recorder
    BEFORE INSERT ON AgencyEvent
    FOR EACH ROW EXECUTE FUNCTION enforce_event_written_by_its_recorder();
DROP TRIGGER IF EXISTS trg_app_user_event_by_recorder ON AppUserEvent;
CREATE TRIGGER trg_app_user_event_by_recorder
    BEFORE INSERT ON AppUserEvent
    FOR EACH ROW EXECUTE FUNCTION enforce_event_written_by_its_recorder();
DROP TRIGGER IF EXISTS trg_relying_party_event_by_recorder ON RelyingPartyEvent;
CREATE TRIGGER trg_relying_party_event_by_recorder
    BEFORE INSERT ON RelyingPartyEvent
    FOR EACH ROW EXECUTE FUNCTION enforce_event_written_by_its_recorder();

-- ----------------------------------------------------------------------------
-- A person's enrollment status is the latest EnrollmentStatusEvent, and a relying party's
-- required_enrollment is decided on it at sign-in. Nothing in the product writes one except
-- seed_default_enrollment_status (NOT_ENROLLED, when a person is created); the sample data is
-- loaded by the owner. The application role holds no INSERT (09_grants.sql), and the table asks
-- for itself: the row must arrive as the table's owner (TG_RELID, the partition where there is
-- one), which is what the seeding trigger runs as (SECURITY DEFINER), and from inside a trigger
-- unless the session is the owner's own (the sample load, an operator at the console). The rule
-- is on the partitioned parent, so a partition written directly obeys it.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enforce_enrollment_status_written_by_its_recorder()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
          (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID)
       OR (pg_trigger_depth() < 2
           AND session_user::name <> (SELECT pg_get_userbyid(relowner) FROM pg_class
                                       WHERE oid = 'EnrollmentStatusEvent'::regclass)) THEN
        RAISE EXCEPTION 'EnrollmentStatusEvent is written only by the trigger that records an '
                        'enrollment, or by the owner; a direct INSERT would set a person''s '
                        'enrollment status that nothing established'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_enrollment_event_by_recorder ON EnrollmentStatusEvent;
CREATE TRIGGER trg_enrollment_event_by_recorder
    BEFORE INSERT ON EnrollmentStatusEvent
    FOR EACH ROW EXECUTE FUNCTION enforce_enrollment_status_written_by_its_recorder();

-- ----------------------------------------------------------------------------
-- Population counts (lab/strategy/008). Statement triggers on IdentityToken and TokenSignature
-- append each statement's net change to PopulationCountDelta: the rows it removed, counted
-- negative, and the rows it left, counted positive, grouped by key. A change that moves nothing
-- counted (a field other than status, say) nets to zero and appends nothing. No row identity is
-- needed, and a bulk statement costs one pass. Writers only append, so no writer waits on another
-- writer's counter row. Now and then a writer folds the changes in, so they stay few when
-- nobody reads.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION population_count_tokens()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- Each branch names only the transition tables its event has.
    IF TG_OP = 'INSERT' THEN
        INSERT INTO PopulationCountDelta (facet, agency_id, item, n)
        SELECT 'credential_status', issuing_agency_id, status, count(*)
          FROM new_rows GROUP BY issuing_agency_id, status;
        -- A credential has no signature when it is inserted: the signature's insert counts it.
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO PopulationCountDelta (facet, agency_id, item, n)
        SELECT 'credential_status', issuing_agency_id, status, -count(*)
          FROM old_rows GROUP BY issuing_agency_id, status;
        INSERT INTO PopulationCountDelta (facet, agency_id, item, n)
        SELECT 'live_signature', o.issuing_agency_id, s.algorithm_id::TEXT, -count(*)
          FROM old_rows o
          JOIN TokenSignature s ON s.token_id = o.token_id AND s.deprecation_date IS NULL
         WHERE o.status = 'ACTIVE'
         GROUP BY o.issuing_agency_id, s.algorithm_id;
    ELSE
        INSERT INTO PopulationCountDelta (facet, agency_id, item, n)
        SELECT 'credential_status', agency_id, status, sum(d)
          FROM (SELECT issuing_agency_id AS agency_id, status, -1 AS d FROM old_rows
                UNION ALL
                SELECT issuing_agency_id, status, 1 FROM new_rows) c
         GROUP BY agency_id, status
        HAVING sum(d) <> 0;
        INSERT INTO PopulationCountDelta (facet, agency_id, item, n)
        SELECT 'live_signature', agency_id, algorithm_id::TEXT, sum(d)
          FROM (SELECT o.issuing_agency_id AS agency_id, s.algorithm_id, -1 AS d
                  FROM old_rows o
                  JOIN TokenSignature s ON s.token_id = o.token_id AND s.deprecation_date IS NULL
                 WHERE o.status = 'ACTIVE'
                UNION ALL
                SELECT n.issuing_agency_id, s.algorithm_id, 1
                  FROM new_rows n
                  JOIN TokenSignature s ON s.token_id = n.token_id AND s.deprecation_date IS NULL
                 WHERE n.status = 'ACTIVE') c
         GROUP BY agency_id, algorithm_id
        HAVING sum(d) <> 0;
    END IF;
    -- Now and then fold, so the changes stay few when nobody reads. A count must never stop a
    -- credential write: should the fold fail, the changes stay unfolded (a reader still sums
    -- them) and the write goes on.
    IF random() < 0.002 THEN
        BEGIN
            PERFORM uc_fold_population_counts();
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'population counts not folded: %', SQLERRM;
        END;
    END IF;
    RETURN NULL;
END$$;

CREATE OR REPLACE FUNCTION population_count_signatures()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- A live signature (no deprecation date) on an ACTIVE credential, by the credential's
    -- authority and the signature's algorithm.
    IF TG_OP = 'INSERT' THEN
        INSERT INTO PopulationCountDelta (facet, agency_id, item, n)
        SELECT 'live_signature', t.issuing_agency_id, n.algorithm_id::TEXT, count(*)
          FROM new_rows n JOIN IdentityToken t ON t.token_id = n.token_id
         WHERE n.deprecation_date IS NULL AND t.status = 'ACTIVE'
         GROUP BY t.issuing_agency_id, n.algorithm_id;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO PopulationCountDelta (facet, agency_id, item, n)
        SELECT 'live_signature', t.issuing_agency_id, o.algorithm_id::TEXT, -count(*)
          FROM old_rows o JOIN IdentityToken t ON t.token_id = o.token_id
         WHERE o.deprecation_date IS NULL AND t.status = 'ACTIVE'
         GROUP BY t.issuing_agency_id, o.algorithm_id;
    ELSE
        INSERT INTO PopulationCountDelta (facet, agency_id, item, n)
        SELECT 'live_signature', agency_id, algorithm_id::TEXT, sum(d)
          FROM (SELECT t.issuing_agency_id AS agency_id, o.algorithm_id, -1 AS d
                  FROM old_rows o JOIN IdentityToken t ON t.token_id = o.token_id
                 WHERE o.deprecation_date IS NULL AND t.status = 'ACTIVE'
                UNION ALL
                SELECT t.issuing_agency_id, n.algorithm_id, 1
                  FROM new_rows n JOIN IdentityToken t ON t.token_id = n.token_id
                 WHERE n.deprecation_date IS NULL AND t.status = 'ACTIVE') c
         GROUP BY agency_id, algorithm_id
        HAVING sum(d) <> 0;
    END IF;
    -- Now and then fold, so the changes stay few when nobody reads. A count must never stop a
    -- credential write: should the fold fail, the changes stay unfolded (a reader still sums
    -- them) and the write goes on.
    IF random() < 0.002 THEN
        BEGIN
            PERFORM uc_fold_population_counts();
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'population counts not folded: %', SQLERRM;
        END;
    END IF;
    RETURN NULL;
END$$;

-- TRUNCATE fires no row or statement-row events, so it clears what it invalidates: every count
-- for IdentityToken (both facets read it), the live-signature counts for TokenSignature.
CREATE OR REPLACE FUNCTION population_count_truncated()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_TABLE_NAME = 'identitytoken' THEN
        DELETE FROM PopulationCountDelta;
        DELETE FROM PopulationCount;
    ELSE
        DELETE FROM PopulationCountDelta WHERE facet = 'live_signature';
        DELETE FROM PopulationCount WHERE facet = 'live_signature';
    END IF;
    RETURN NULL;
END$$;

DROP TRIGGER IF EXISTS trg_population_count_token_insert ON IdentityToken;
CREATE TRIGGER trg_population_count_token_insert
    AFTER INSERT ON IdentityToken REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION population_count_tokens();
DROP TRIGGER IF EXISTS trg_population_count_token_update ON IdentityToken;
CREATE TRIGGER trg_population_count_token_update
    AFTER UPDATE ON IdentityToken REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION population_count_tokens();
DROP TRIGGER IF EXISTS trg_population_count_token_delete ON IdentityToken;
CREATE TRIGGER trg_population_count_token_delete
    AFTER DELETE ON IdentityToken REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION population_count_tokens();
DROP TRIGGER IF EXISTS trg_population_count_token_truncate ON IdentityToken;
CREATE TRIGGER trg_population_count_token_truncate
    AFTER TRUNCATE ON IdentityToken
    FOR EACH STATEMENT EXECUTE FUNCTION population_count_truncated();

DROP TRIGGER IF EXISTS trg_population_count_signature_insert ON TokenSignature;
CREATE TRIGGER trg_population_count_signature_insert
    AFTER INSERT ON TokenSignature REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION population_count_signatures();
DROP TRIGGER IF EXISTS trg_population_count_signature_update ON TokenSignature;
CREATE TRIGGER trg_population_count_signature_update
    AFTER UPDATE ON TokenSignature REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION population_count_signatures();
DROP TRIGGER IF EXISTS trg_population_count_signature_delete ON TokenSignature;
CREATE TRIGGER trg_population_count_signature_delete
    AFTER DELETE ON TokenSignature REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION population_count_signatures();
DROP TRIGGER IF EXISTS trg_population_count_signature_truncate ON TokenSignature;
CREATE TRIGGER trg_population_count_signature_truncate
    AFTER TRUNCATE ON TokenSignature
    FOR EACH STATEMENT EXECUTE FUNCTION population_count_truncated();

-- The seed (04_data.sql) is loaded before these triggers exist, and a reload runs this file
-- again: recount from the tables, so the counts start exact.
SELECT uc_rebuild_population_counts();

-- ----------------------------------------------------------------------------
-- Enrolment counts (lab/strategy/008, step 4). EnrollmentCurrent follows each person's latest
-- EnrollmentStatusEvent and their jurisdiction; its own row triggers append the signed change to
-- EnrollmentCountDelta. A person's row is made by their first event, in the transaction that
-- creates them (seed_default_enrollment_status), which no other transaction can see; every later
-- write is an UPDATE of that row under its row lock, which re-reads the committed row it waited
-- for. So a status change and a jurisdiction change racing for one person queue on that row and
-- are counted in one order or the other, never both from a stale read.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION enrollment_current_follow_event()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- The latest event wins, in the view's order: a late arrival with an earlier stamp is history,
    -- not the person's status. The jurisdiction is read only for a person's first row; after that
    -- the jurisdiction trigger keeps it.
    INSERT INTO EnrollmentCurrent AS c (individual_id, jurisdiction, status, event_timestamp, event_id)
    SELECT NEW.individual_id, i.jurisdiction, NEW.status, NEW.event_timestamp, NEW.event_id
      FROM Individual i WHERE i.individual_id = NEW.individual_id
    ON CONFLICT (individual_id) DO UPDATE
       SET status = EXCLUDED.status,
           event_timestamp = EXCLUDED.event_timestamp,
           event_id = EXCLUDED.event_id
     WHERE (c.event_timestamp, c.event_id) < (EXCLUDED.event_timestamp, EXCLUDED.event_id);
    RETURN NULL;
END$$;

DROP TRIGGER IF EXISTS trg_enrollment_current_follow_event ON EnrollmentStatusEvent;
CREATE TRIGGER trg_enrollment_current_follow_event
    AFTER INSERT ON EnrollmentStatusEvent
    FOR EACH ROW EXECUTE FUNCTION enrollment_current_follow_event();

CREATE OR REPLACE FUNCTION enrollment_current_follow_jurisdiction()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    UPDATE EnrollmentCurrent SET jurisdiction = NEW.jurisdiction
     WHERE individual_id = NEW.individual_id;
    RETURN NULL;
END$$;

DROP TRIGGER IF EXISTS trg_enrollment_current_follow_jurisdiction ON Individual;
CREATE TRIGGER trg_enrollment_current_follow_jurisdiction
    AFTER UPDATE OF jurisdiction ON Individual
    FOR EACH ROW WHEN (OLD.jurisdiction IS DISTINCT FROM NEW.jurisdiction)
    EXECUTE FUNCTION enrollment_current_follow_jurisdiction();

-- Each change to a person's (jurisdiction, status) as a signed change to the totals. A person is
-- never deleted (their first event refers to them), so a row leaves EnrollmentCurrent only by the
-- owner's hand; the rebuild does it with this trigger off, and any other delete is counted here.
CREATE OR REPLACE FUNCTION enrollment_count_follow_current()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        INSERT INTO EnrollmentCountDelta (jurisdiction, status, n)
        VALUES (NEW.jurisdiction, NEW.status, 1);
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO EnrollmentCountDelta (jurisdiction, status, n)
        VALUES (OLD.jurisdiction, OLD.status, -1);
    ELSIF (OLD.jurisdiction, OLD.status) IS DISTINCT FROM (NEW.jurisdiction, NEW.status) THEN
        INSERT INTO EnrollmentCountDelta (jurisdiction, status, n)
        VALUES (OLD.jurisdiction, OLD.status, -1), (NEW.jurisdiction, NEW.status, 1);
    END IF;
    -- Now and then fold, so the changes stay few when nobody reads. A count must never stop a
    -- person's write: should the fold fail, the changes stay unfolded and the write goes on.
    IF random() < 0.002 THEN
        BEGIN
            PERFORM uc_fold_enrollment_counts();
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'enrollment counts not folded: %', SQLERRM;
        END;
    END IF;
    RETURN NULL;
END$$;

DROP TRIGGER IF EXISTS trg_enrollment_count_follow_current ON EnrollmentCurrent;
CREATE TRIGGER trg_enrollment_count_follow_current
    AFTER INSERT OR UPDATE OR DELETE ON EnrollmentCurrent
    FOR EACH ROW EXECUTE FUNCTION enrollment_count_follow_current();

-- TRUNCATE fires no row events, so it clears the totals it invalidates.
CREATE OR REPLACE FUNCTION enrollment_count_truncated()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    DELETE FROM EnrollmentCountDelta;
    DELETE FROM EnrollmentCount;
    RETURN NULL;
END$$;

DROP TRIGGER IF EXISTS trg_enrollment_count_truncate ON EnrollmentCurrent;
CREATE TRIGGER trg_enrollment_count_truncate
    AFTER TRUNCATE ON EnrollmentCurrent
    FOR EACH STATEMENT EXECUTE FUNCTION enrollment_count_truncated();

-- As with the population counts: the seed is loaded before these triggers exist.
SELECT uc_rebuild_enrollment_counts();

-- ----------------------------------------------------------------------------
-- Activity rollups (lab/strategy/009, step 4). A statement trigger on each event table appends
-- the statement's counts to its rollup's delta table, one row per hour and cell: recording one
-- verification appends one row, a bulk load one pass. The event tables are append-only (C1), so
-- a new row is the only change to count; the one path that deletes from them, uc_archive_purge,
-- takes the hourly rollup rows of the hours it empties (05_procedures.sql). Writers only append,
-- and now and then one folds the changes in.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION activity_rollup_verifications()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- The credential's algorithm as the verification is recorded; one that named no credential
    -- (zero-knowledge) counts under 0. No other property of the credential is read.
    INSERT INTO VerificationRollupDelta
           (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id, n)
    SELECT date_trunc('hour', e.event_timestamp), e.requesting_agency_id, e.context_id,
           e.outcome, e.disclosure_level, COALESCE(t.algorithm_id, 0), count(*)
      FROM new_rows e
      LEFT JOIN IdentityToken t ON t.token_id = e.token_id
     GROUP BY date_trunc('hour', e.event_timestamp), e.requesting_agency_id, e.context_id,
              e.outcome, e.disclosure_level, COALESCE(t.algorithm_id, 0);
    -- Now and then fold, so the changes stay few when nobody reads. A count must never stop a
    -- verification from being recorded: should the fold fail, the changes stay unfolded (a
    -- reader still sums them) and the insert goes on.
    IF random() < 0.002 THEN
        BEGIN
            PERFORM uc_fold_activity_rollups();
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'activity rollups not folded: %', SQLERRM;
        END;
    END IF;
    RETURN NULL;
END$$;

CREATE OR REPLACE FUNCTION activity_rollup_lifecycles()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- A transition no authority made (NULL actor: the system's, or the holder's device) counts
    -- under 0, which no authority is.
    INSERT INTO LifecycleRollupDelta (bucket, actor_agency_id, event_type, n)
    SELECT date_trunc('hour', e.event_timestamp), COALESCE(e.actor_agency_id, 0), e.event_type,
           count(*)
      FROM new_rows e
     GROUP BY date_trunc('hour', e.event_timestamp), COALESCE(e.actor_agency_id, 0), e.event_type;
    IF random() < 0.002 THEN
        BEGIN
            PERFORM uc_fold_activity_rollups();
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'activity rollups not folded: %', SQLERRM;
        END;
    END IF;
    RETURN NULL;
END$$;

-- TRUNCATE fires no row events, so it clears the rollups of the table it empties.
CREATE OR REPLACE FUNCTION activity_rollup_truncated()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_TABLE_NAME = 'verificationevent' THEN
        DELETE FROM VerificationRollupDelta;
        DELETE FROM VerificationRollup;
        DELETE FROM VerificationRollupDaily;
    ELSE
        DELETE FROM LifecycleRollupDelta;
        DELETE FROM LifecycleRollup;
        DELETE FROM LifecycleRollupDaily;
    END IF;
    RETURN NULL;
END$$;

DROP TRIGGER IF EXISTS trg_activity_rollup_verification_insert ON VerificationEvent;
CREATE TRIGGER trg_activity_rollup_verification_insert
    AFTER INSERT ON VerificationEvent REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION activity_rollup_verifications();
DROP TRIGGER IF EXISTS trg_activity_rollup_verification_truncate ON VerificationEvent;
CREATE TRIGGER trg_activity_rollup_verification_truncate
    AFTER TRUNCATE ON VerificationEvent
    FOR EACH STATEMENT EXECUTE FUNCTION activity_rollup_truncated();
DROP TRIGGER IF EXISTS trg_activity_rollup_lifecycle_insert ON TokenLifecycleEvent;
CREATE TRIGGER trg_activity_rollup_lifecycle_insert
    AFTER INSERT ON TokenLifecycleEvent REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION activity_rollup_lifecycles();
DROP TRIGGER IF EXISTS trg_activity_rollup_lifecycle_truncate ON TokenLifecycleEvent;
CREATE TRIGGER trg_activity_rollup_lifecycle_truncate
    AFTER TRUNCATE ON TokenLifecycleEvent
    FOR EACH STATEMENT EXECUTE FUNCTION activity_rollup_truncated();

-- As with the counts above: the seed is loaded before these triggers exist.
SELECT uc_rebuild_activity_rollups();

-- ----------------------------------------------------------------------------
-- AuditAccessLog, who read which audit surface, is append-only like the other records. Migration
-- 2026-05-15-003 makes the table and this trigger, so on a first load there is no table yet.
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF to_regclass('public.auditaccesslog') IS NOT NULL THEN
        DROP TRIGGER IF EXISTS trg_audit_access_append_only ON AuditAccessLog;
        CREATE TRIGGER trg_audit_access_append_only
            BEFORE UPDATE OR DELETE ON AuditAccessLog
            FOR EACH ROW EXECUTE FUNCTION reject_audit_modification();
    END IF;
END$$;
