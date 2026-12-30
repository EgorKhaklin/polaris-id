-- Reverts 2026-12-23-020. The twenty-nine trigger functions and the six routines they call name no
-- search_path again (enforce_vouching_rules keeps its timezone). The three rules, the two rules on who
-- writes a record, the rule on a decided recovery request and the two partition routines have their
-- previous bodies. The nineteen that run as their owner lose their first statement, and four of them, the
-- recorders, run as the caller again, so polaris_app holds INSERT on their records again, with UPDATE and
-- DELETE on AgencyEvent, AppUserEvent and RelyingPartyEvent. EXECUTE on the trigger functions goes back to
-- polaris_app, and to PUBLIC where the function runs as its caller.
-- CREATE on the schema public is not given back to PUBLIC: a new database never had it.

CREATE OR REPLACE FUNCTION reject_audit_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_purge_in_progress TEXT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        v_purge_in_progress := current_setting('polaris.purge_in_progress', true);
        IF v_purge_in_progress = 'TRUE'
           AND current_user = (SELECT pg_get_userbyid(p.proowner) FROM pg_proc p
                                WHERE p.proname = 'uc_archive_purge' LIMIT 1) THEN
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

CREATE OR REPLACE FUNCTION enforce_revocation_velocity_bound()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status <> 'REVOKED' OR OLD.status = 'REVOKED' THEN
        RETURN NEW;
    END IF;

    IF current_setting('polaris.revoke_check_done', true) = '1'
       AND current_user = (SELECT pg_get_userbyid(p.proowner) FROM pg_proc p
                            WHERE p.proname = 'uc8_revoke_token' LIMIT 1) THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION
        'Direct UPDATE to status=REVOKED is not allowed. Use uc8_revoke_token().'
        USING ERRCODE = 'insufficient_privilege';
END$$;

CREATE OR REPLACE FUNCTION enforce_attestation_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION
            'DELETE on AgencyTrustAttestation is forbidden (audit-of-record for federation)'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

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

    IF OLD.attestation_signature_hex IS NOT NULL
       AND (NEW.attestation_signature_hex  IS DISTINCT FROM OLD.attestation_signature_hex
            OR NEW.attestation_public_key_hex IS DISTINCT FROM OLD.attestation_public_key_hex
            OR NEW.attestation_format         IS DISTINCT FROM OLD.attestation_format) THEN
        RAISE EXCEPTION
            'an attestation signature cannot be replaced once recorded'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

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

    IF (NEW.revocation_date IS DISTINCT FROM OLD.revocation_date
        OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason)
       AND current_user <> (SELECT pg_get_userbyid(p.proowner) FROM pg_proc p
                             WHERE p.proname = 'uc10_revoke_attestation' LIMIT 1) THEN
        RAISE EXCEPTION
            'a trust attestation is revoked only through uc10_revoke_attestation'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END$$;

CREATE OR REPLACE FUNCTION enforce_event_written_by_its_recorder()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF pg_trigger_depth() < 2 THEN
        RAISE EXCEPTION '% is written only by the trigger that records the change; a direct '
                        'INSERT would put an event in the record that nothing did', TG_TABLE_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.db_role := session_user;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION enforce_enrollment_status_written_by_its_recorder()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF pg_trigger_depth() < 2
       AND session_user::name <> (SELECT pg_get_userbyid(relowner) FROM pg_class
                                   WHERE oid = 'EnrollmentStatusEvent'::regclass) THEN
        RAISE EXCEPTION 'EnrollmentStatusEvent is written only by the trigger that records an '
                        'enrollment, or by the owner; a direct INSERT would set a person''s '
                        'enrollment status that nothing established'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

DO $down$
DECLARE
    v_asks CONSTANT TEXT := $asks$    IF current_user IS DISTINCT FROM
       (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
        RAISE EXCEPTION 'this rule fires only on the schema''s own tables'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
$asks$;
    v_def TEXT;
BEGIN
    FOR v_def IN
        SELECT pg_get_functiondef(p.oid)
          FROM pg_proc p
         WHERE p.pronamespace = 'public'::regnamespace AND p.prorettype = 'trigger'::regtype AND p.prosecdef
           AND strpos(p.prosrc, v_asks) > 0
    LOOP
        EXECUTE replace(v_def, v_asks, '');
    END LOOP;
END$down$;

ALTER FUNCTION record_agency_change() SECURITY INVOKER;
ALTER FUNCTION record_app_user_change() SECURITY INVOKER;
ALTER FUNCTION record_relying_party_change() SECURITY INVOKER;
ALTER FUNCTION seed_default_enrollment_status() SECURITY INVOKER;

ALTER FUNCTION _rp_weakens(text, RelyingParty, RelyingParty) RESET search_path;
ALTER FUNCTION _app_user_rescopes(TEXT, AppUser, AppUser) RESET search_path;
ALTER FUNCTION _app_user_role_rank(TEXT) RESET search_path;
ALTER FUNCTION _app_user_widens(TEXT, AppUser, AppUser) RESET search_path;
ALTER FUNCTION retention_cutoff(VARCHAR, VARCHAR) RESET search_path;
ALTER FUNCTION retention_days_for(VARCHAR, VARCHAR) RESET search_path;
ALTER FUNCTION enforce_agency_key_registered() RESET search_path;
ALTER FUNCTION enforce_agency_quota_immutability() RESET search_path;
ALTER FUNCTION enforce_discretion_policy_immutability() RESET search_path;
ALTER FUNCTION enforce_epoch_immutability() RESET search_path;
ALTER FUNCTION enforce_retention_policy_immutability() RESET search_path;
ALTER FUNCTION enforce_token_binding_owner_only() RESET search_path;
ALTER FUNCTION enforce_token_has_active_signature() RESET search_path;
ALTER FUNCTION enforce_token_signature_immutability() RESET search_path;
ALTER FUNCTION enforce_token_state_machine() RESET search_path;
ALTER FUNCTION enforce_vouching_rules() RESET search_path;
ALTER FUNCTION enrollment_code_one_way_door() RESET search_path;
ALTER FUNCTION guard_app_user_change() RESET search_path;
ALTER FUNCTION record_agency_change() RESET search_path;
ALTER FUNCTION record_app_user_change() RESET search_path;
ALTER FUNCTION record_relying_party_change() RESET search_path;
ALTER FUNCTION reject_auth_code_modification() RESET search_path;
ALTER FUNCTION reject_authority_key_event_modification() RESET search_path;
ALTER FUNCTION reject_checkpoint_modification() RESET search_path;
ALTER FUNCTION reject_exchange_nonce_modification() RESET search_path;
ALTER FUNCTION reject_receipt_log_modification() RESET search_path;
ALTER FUNCTION reject_schema_version_modification() RESET search_path;
ALTER FUNCTION reject_timestamp_log_modification() RESET search_path;
ALTER FUNCTION seed_default_enrollment_status() RESET search_path;

CREATE OR REPLACE FUNCTION enforce_recovery_request_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

    -- The out-of-band channels are recorded before a decision, never after it,
    -- and a verified biometric channel never becomes unverified.
    IF OLD.status <> 'PENDING' THEN
        IF NEW.biometric_verified      IS DISTINCT FROM OLD.biometric_verified
           OR NEW.sworn_statement_hash    IS DISTINCT FROM OLD.sworn_statement_hash
           OR NEW.witness_agency_id       IS DISTINCT FROM OLD.witness_agency_id
           OR NEW.witness_co_sign_user_id IS DISTINCT FROM OLD.witness_co_sign_user_id THEN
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
         WHERE p.relname IN ('tokenlifecycleevent', 'verificationevent',
                             'enrollmentstatusevent', 'authauditlog')
    LOOP
        EXECUTE format('REVOKE ALL ON %I FROM polaris_app', v_part);
        v_n := v_n + 1;
    END LOOP;
    RETURN v_n;
END;
$$;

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
        WHERE parent.relname IN ('tokenlifecycleevent','verificationevent','enrollmentstatusevent','authauditlog')
          AND pg_get_expr(child.relpartbound, child.oid) <> 'DEFAULT'
    LOOP
        v_upper := substring(v_rec.bound from 'TO \(''([^'']+)''\)');
        IF v_upper IS NOT NULL AND v_upper::timestamptz <= p_cutoff THEN
            EXECUTE format('ALTER TABLE %I DETACH PARTITION %I', v_rec.tbl, v_rec.part);
            EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION reject_audit_modification()',
                           left(v_rec.part, 55) || '_ao', v_rec.part);
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
                EXECUTE format('REVOKE ALL ON %I FROM polaris_app', v_rec.part);
            END IF;
            p_detached := array_append(p_detached, v_rec.part);
        END IF;
    END LOOP;
END $$;

DO $$
DECLARE
    v_fn RECORD;
    v_app BOOLEAN := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app');
BEGIN
    FOR v_fn IN
        SELECT p.oid::regprocedure::text AS sig, p.prosecdef
          FROM pg_proc p
         WHERE p.pronamespace = 'public'::regnamespace AND p.prorettype = 'trigger'::regtype
    LOOP
        IF NOT v_fn.prosecdef THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO PUBLIC', v_fn.sig);
        END IF;
        IF v_app THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO polaris_app', v_fn.sig);
        END IF;
    END LOOP;
    IF v_app THEN
        GRANT INSERT, UPDATE, DELETE ON AgencyEvent, AppUserEvent, RelyingPartyEvent TO polaris_app;
        GRANT INSERT ON EnrollmentStatusEvent TO polaris_app;
    END IF;
END$$;
