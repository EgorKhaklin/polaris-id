-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Egor Khaklin and the Polaris contributors
-- ============================================================================
-- AI-context: stored procedures with concurrency hazards. Read before editing:
--     ../docs/design/concurrency.md             ← hazard inventory + protections
-- After editing, RELOAD: psql -d $DB -f polaris_sql/05_procedures.sql
-- ============================================================================

-- ============================================================================
-- POLARIS — IDENTITY TOKEN SYSTEM
-- 05_procedures.sql : Stored procedures for the use cases
--
-- Stored procedures wrap the four UCs that perform multi-statement state
-- transitions, providing the production enforcement mechanism described in
-- the report's "Production Enforcement of the State Machine" subsection
-- (Appendix A). Each procedure is the named, logged, atomic operation that
-- application code should call rather than issuing direct UPDATE/INSERT.
--
-- UC-2 and UC-3 (verification) are not wrapped because they involve only a
-- single INSERT into VerificationEvent; the integrity is enforced by the
-- disclosure-consistency CHECK constraint, not by procedural logic.
-- UC-6 (algorithm migration audit) is read-only; expressed as a query in
-- 07_queries.sql instead of a procedure.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- polaris_utc_date (2026-09-25): the UTC calendar date, whatever timezone the SESSION set.
-- 1.0.0-rc.28 pinned the database's timezone to UTC so that CURRENT_DATE would be the UTC date,
-- but that is only a DEFAULT: a client that sets PGTZ, a pooler, or a SET timezone overrides it
-- for its own session, and every expiry and validity decision written with CURRENT_DATE then
-- answered in that client's zone while _not_expired, the signed status assertion and the
-- standalone verifiers answered in UTC. Measured: with PGTZ at UTC+14, an expired credential
-- signed in. The same reason polaris_database_setting exists: a bound the caller can move is
-- not a bound. Every product decision reads this instead; check_no_session_date_in_sql
-- refuses CURRENT_DATE in the product's SQL.
--
-- 2026-10-09 (THREAT-MODEL): the same holds one level down. The instant columns are TIMESTAMP
-- without a zone, so a bare CURRENT_TIMESTAMP stored into one, or compared with one, is read in
-- the caller's zone: polaris_app set Etc/GMT-14 and uc1 dated a signature fourteen hours ahead,
-- and uc9_complete_recovery approved before the cool-down ended. Every routine in this file that
-- reads the clock therefore carries SET timezone = 'UTC'; a CREATE OR REPLACE without it would
-- reset the pin, so check_database_instants_read_the_utc_clock refuses one.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION polaris_utc_date()
RETURNS DATE
LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
SET timezone = 'UTC'
AS $$
    SELECT (now() AT TIME ZONE 'UTC')::date
$$;

-- ----------------------------------------------------------------------------
-- UC-1: New Token Issuance and Initial Activation
--   Argument flow:
--     p_legal_name, p_dob, p_jurisdiction      -- individual identification
--     p_issuing_agency_id                      -- the agency performing issuance
--     p_algorithm_id                           -- the signing algorithm
--     p_biometric_binding_type                 -- enrollment biometric method
--     p_witness_agency_id                      -- enrollment witness
--     p_liveness_check_type                    -- enrollment liveness method
--     p_token_value, p_physical_serial         -- canonical and hardware serials
--     p_permitted_contexts                     -- ARRAY of context_ids to grant VERIFY on
--   Returns: token_id of the new ACTIVE token.
--
--   Validates that issuing agency holds ISSUE or BOTH on the chosen algorithm
--   before any writes (UC-1 step 1). Enforces the full transaction in one
--   procedure so partial-state issuance is impossible.
-- ----------------------------------------------------------------------------

-- v9.58: the signature stored in TokenSignature.signature_bytes now comes from
-- the app's signing module (polaris_web/pqc_signing.py) via the new trailing
-- p_signature_bytes parameter. DROP first: adding a parameter changes the
-- function signature, so CREATE OR REPLACE alone would create an overload
-- rather than replace the 12-argument version. DEFAULT NULL keeps every
-- existing caller working unchanged.
DROP FUNCTION IF EXISTS uc1_issue_and_activate(
    varchar, date, varchar, integer, integer, varchar, integer, varchar,
    varchar, varchar, varchar, integer[]);
-- 1.0.0-rc.40: SECURITY DEFINER. TokenLifecycleEvent is written by this and three other
-- routines only, and polaris_app no longer holds INSERT on it, so the application role cannot
-- append a lifecycle event nothing did. Running as the owner bypasses row-level security: the
-- routes that call this ask the operator's binding themselves (check 323 holds them to it).
CREATE OR REPLACE FUNCTION uc1_issue_and_activate(
    p_legal_name              VARCHAR(200),
    p_dob                     DATE,
    p_jurisdiction            VARCHAR(10),
    p_issuing_agency_id       INTEGER,
    p_algorithm_id            INTEGER,
    p_biometric_binding_type  VARCHAR(20),
    p_witness_agency_id       INTEGER,
    p_liveness_check_type     VARCHAR(20),
    p_token_value             VARCHAR(128),
    p_physical_serial         VARCHAR(64),
    p_hardware_model          VARCHAR(50),
    p_permitted_contexts      INTEGER[],
    p_signature_bytes         BYTEA   DEFAULT NULL,
    p_signing_public_key_hex  TEXT    DEFAULT NULL
) RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_individual_id  INTEGER;
    v_token_id       INTEGER;
    v_auth_type      VARCHAR(20);
    v_context_id     INTEGER;
BEGIN
    -- Step 1: validate the issuing agency's authorization (UC-1 step 1).
    SELECT authorization_type INTO v_auth_type
    FROM AgencyAlgorithmAuth
    WHERE agency_id    = p_issuing_agency_id
      AND algorithm_id = p_algorithm_id;
    IF NOT FOUND OR v_auth_type NOT IN ('ISSUE','BOTH') THEN
        RAISE EXCEPTION 'Agency % is not authorized to issue under algorithm %',
            p_issuing_agency_id, p_algorithm_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Step 1b: refuse issuance under a deprecated algorithm. uc6_migrate_algorithm
    -- already refuses to migrate a token TO a deprecated algorithm; uc1 must not
    -- mint a brand-new ACTIVE token under one either (it would be a live token
    -- signed with an algorithm the system already considers retired/weakened:
    -- exactly what the algorithm-as-data, post-quantum-migration design prevents).
    PERFORM 1 FROM CryptographicAlgorithm
     WHERE algorithm_id = p_algorithm_id
       AND (deprecation_date IS NULL OR deprecation_date > CURRENT_TIMESTAMP);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Algorithm % is deprecated; cannot issue a new token under it',
            p_algorithm_id
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Step 2: insert Individual if no existing record (UC-1 step 2).
    --   The application normally checks for an existing individual first;
    --   this procedure simplifies by always inserting a new individual,
    --   matching the UC-1 sample transaction in the report.
    INSERT INTO Individual (legal_name, date_of_birth, jurisdiction)
    VALUES (p_legal_name, p_dob, p_jurisdiction)
    RETURNING individual_id INTO v_individual_id;

    -- Step 3-4: insert IdentityToken in RESERVE + lifecycle ISSUED (UC-1 steps 3-4).
    INSERT INTO IdentityToken
        (token_value, physical_serial, hardware_model,
         biometric_binding_type, individual_id, issuing_agency_id, algorithm_id,
         status, issued_date, expiration_date)
    VALUES
        (p_token_value, p_physical_serial, p_hardware_model,
         p_biometric_binding_type, v_individual_id, p_issuing_agency_id, p_algorithm_id,
         'RESERVE', CURRENT_TIMESTAMP, (polaris_utc_date() + INTERVAL '10 years')::date)
    RETURNING token_id INTO v_token_id;

    -- R11-1 / M2-6: issue a TokenSignature row alongside the IdentityToken
    -- so the M:N invariant (every token has >= 1 active signature) is
    -- satisfied from the moment the token exists. v9.58: the signature bytes
    -- now come from the app's signing module (polaris_web/pqc_signing.py) via
    -- p_signature_bytes: a real ML-DSA-65 signature when POLARIS_USE_REAL_PQC=1
    -- and liboqs are present, a deterministic SHA3-256 binding of token_value
    -- otherwise. Direct SQL callers that pass NULL fall back to the legacy
    -- deterministic string, so existing tooling and tests are unaffected.
    -- v9.117: store the issuer public key (hex) alongside the signature so
    -- verify-at-use is self-contained. NULL for the placeholder path (no key).
    INSERT INTO TokenSignature (token_id, algorithm_id, signature_bytes, signing_public_key_hex)
    VALUES (v_token_id, p_algorithm_id,
            COALESCE(p_signature_bytes,
                     ('UC1_ISSUE_PLACEHOLDER_' || v_token_id::TEXT)::BYTEA),
            p_signing_public_key_hex);

    INSERT INTO TokenLifecycleEvent
        (token_id, actor_agency_id, event_type, reason_code)
    VALUES
        (v_token_id, p_issuing_agency_id, 'ISSUED', 'INITIAL_ENROLLMENT');

    -- Step 5: hardware-binding ceremony (UC-1 step 5).
    --   Update biometric metadata fields and witness reference.
    UPDATE IdentityToken
       SET biometric_enrolled_date      = CURRENT_TIMESTAMP,
           enrollment_witness_agency_id = p_witness_agency_id,
           liveness_check_type          = p_liveness_check_type
     WHERE token_id = v_token_id;

    -- Step 6-7: activate (UC-1 steps 6-7). Set the audit-trigger context GUCs
    -- so the AFTER UPDATE trigger writes a properly-attributed lifecycle event.
    -- This replaces the explicit INSERT INTO TokenLifecycleEvent that used to
    -- live here: the database now guarantees the audit row.
    PERFORM set_config('polaris.actor_agency_id', p_issuing_agency_id::TEXT, true);
    PERFORM set_config('polaris.reason_code',     'POST_BIOMETRIC_ENROLLMENT', true);

    UPDATE IdentityToken
       SET status         = 'ACTIVE',
           activated_date = CURRENT_TIMESTAMP
     WHERE token_id = v_token_id;

    -- Step 8: insert default permissions (UC-1 step 8).
    FOREACH v_context_id IN ARRAY p_permitted_contexts LOOP
        INSERT INTO TokenPermission (token_id, context_id, permission_level)
        VALUES (v_token_id, v_context_id, 'VERIFY');
    END LOOP;

    RETURN v_token_id;
END;
$$;

COMMENT ON FUNCTION uc1_issue_and_activate IS
  'UC-1: New Token Issuance and Initial Activation. Atomic over Individual '
  'insert, IdentityToken creation, biometric binding, activation, and '
  'permission grants. Validates agency authorization before any writes.';

-- ----------------------------------------------------------------------------
-- UC-4: Reserve Token Activation After Loss
--   Argument flow:
--     p_lost_token_id        -- the active token being lost
--     p_actor_agency_id      -- the agency performing the action
--     p_reason_code          -- LOST, STOLEN, COMPROMISED, etc.
--     p_reserve_token_id     -- the reserve to promote
--     p_published_location   -- CRL distribution URL
--   Returns: token_id of the newly active token (same as p_reserve_token_id).
--
--   Order of operations: transition lost token to terminal status FIRST
--   (releasing it from the partial unique index), then promote the reserve.
--   This avoids needing DEFERRABLE constraint semantics; the partial unique
--   index on status='ACTIVE' is never violated mid-transaction.
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION uc4_activate_reserve(
    p_lost_token_id      INTEGER,
    p_actor_agency_id    INTEGER,
    p_reason_code        VARCHAR(40),
    p_reserve_token_id   INTEGER,
    p_published_location VARCHAR(300)
) RETURNS INTEGER
LANGUAGE plpgsql
-- SECURITY DEFINER (1.0.0-rc.19): this procedure moves a token into REVOKED, and
-- trg_enforce_revocation_velocity admits that transition only when the current role owns
-- the revocation procedures. Before rc.19 the trigger admitted it whenever the session had
-- set polaris.revoke_check_done, which any session holding polaris_app could set for itself
-- and then revoke with a plain UPDATE, skipping the rate bound and the co-signer rule. The
-- actor is authenticated by parameter, never by current_user, so running as the owner does
-- not weaken any gate; search_path is pinned so the elevated body cannot be redirected.
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_lost_individual_id     INTEGER;
    v_reserve_individual_id  INTEGER;
    v_lost_status            VARCHAR(20);
    v_reserve_status         VARCHAR(20);
    v_terminal_status        VARCHAR(20);
    v_lifecycle_event_type   VARCHAR(20);
BEGIN
    -- Validate: lost token is currently ACTIVE.
    SELECT individual_id, status INTO v_lost_individual_id, v_lost_status
    FROM IdentityToken WHERE token_id = p_lost_token_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Lost token % does not exist', p_lost_token_id
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_lost_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'Token % is not ACTIVE (current status: %)',
            p_lost_token_id, v_lost_status
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Validate: reserve token is currently RESERVE and belongs to same individual.
    SELECT individual_id, status INTO v_reserve_individual_id, v_reserve_status
    FROM IdentityToken WHERE token_id = p_reserve_token_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Reserve token % does not exist', p_reserve_token_id
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_reserve_status <> 'RESERVE' THEN
        RAISE EXCEPTION 'Token % is not in RESERVE state (current status: %)',
            p_reserve_token_id, v_reserve_status
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF v_reserve_individual_id <> v_lost_individual_id THEN
        RAISE EXCEPTION 'Reserve token % belongs to a different individual than lost token %',
            p_reserve_token_id, p_lost_token_id
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Map reason_code to terminal status and lifecycle event_type.
    v_terminal_status := CASE p_reason_code
        WHEN 'LOST'         THEN 'LOST'
        WHEN 'STOLEN'       THEN 'LOST'
        WHEN 'COMPROMISED'  THEN 'REVOKED'
        WHEN 'SUPERSEDED'   THEN 'REVOKED'
        WHEN 'ADMINISTRATIVE' THEN 'REVOKED'
        ELSE 'REVOKED'
    END;
    v_lifecycle_event_type := CASE v_terminal_status
        WHEN 'LOST'    THEN 'LOST'
        WHEN 'REVOKED' THEN 'REVOKED'
    END;

    -- Concurrency hardening: serialize all UC-4 activations for the same
    -- holder by acquiring a row lock on the Individual record. Two operators
    -- running this procedure simultaneously for the same holder will queue;
    -- the second one observes the post-T1 state and either succeeds or fails
    -- cleanly with a domain error rather than producing inconsistent data.
    PERFORM 1
       FROM Individual
      WHERE individual_id = v_lost_individual_id
      FOR UPDATE;

    -- Re-validate the token statuses UNDER the lock, with the token rows
    -- themselves locked. The status reads at the top of this procedure happened
    -- BEFORE the lock above, so a concurrent UC-4 for the same holder could have
    -- transitioned these tokens in between; acting on the stale pre-lock snapshot
    -- let a second caller re-revoke the already-LOST token and write a duplicate
    -- RevocationList row. Re-reading the now-locked rows makes a stale second
    -- caller fail cleanly here with a domain error instead.
    SELECT status INTO v_lost_status FROM IdentityToken
        WHERE token_id = p_lost_token_id FOR UPDATE;
    IF v_lost_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'Token % is not ACTIVE (current status: %)',
            p_lost_token_id, v_lost_status
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    SELECT status INTO v_reserve_status FROM IdentityToken
        WHERE token_id = p_reserve_token_id FOR UPDATE;
    IF v_reserve_status <> 'RESERVE' THEN
        RAISE EXCEPTION 'Token % is not in RESERVE state (current status: %)',
            p_reserve_token_id, v_reserve_status
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- Compute the next activation sequence atomically inside the locked
    -- region. The previous code hardcoded `activation_sequence = 2`, which
    -- was wrong for any holder past their second active token AND raced
    -- if two procedures read the table at the same time. Now we read the
    -- max under the row lock above, eliminating both bugs.
    DECLARE v_next_seq INTEGER; BEGIN
    SELECT COALESCE(MAX(activation_sequence), 0) + 1
      INTO v_next_seq
      FROM IdentityToken
     WHERE individual_id = v_lost_individual_id;

    -- Step 1: transition the lost token to its terminal status FIRST.
    -- This releases the partial unique index on status='ACTIVE' for this individual.
    -- Set audit-trigger GUCs so the AFTER UPDATE trigger writes a properly-
    -- attributed lifecycle event automatically.
    PERFORM set_config('polaris.actor_agency_id', p_actor_agency_id::TEXT, true);
    PERFORM set_config('polaris.reason_code',     'HOLDER_REPORTED_' || p_reason_code, true);

    -- uc4 is a sanctioned 1-for-1 reserve swap, not a mass revocation. The
    -- COMPROMISED / SUPERSEDED / ADMINISTRATIVE reason codes map the lost token
    -- to terminal status REVOKED (see the CASE above), which trips
    -- enforce_revocation_velocity_bound() unless this GUC is set. The bound
    -- exists to refuse raw out-of-procedure UPDATEs, not the sanctioned swap
    -- this procedure performs, so opt out the same way uc8_revoke_token does.
    -- Without this the procedure aborts and three of its five reason codes are
    -- unusable.
    IF v_terminal_status = 'REVOKED' THEN
        PERFORM set_config('polaris.revoke_check_done', '1', true);
    END IF;

    UPDATE IdentityToken
       SET status = v_terminal_status
     WHERE token_id = p_lost_token_id;

    -- Step 2: publish to revocation list.
    INSERT INTO RevocationList
        (token_id, revoked_by_agency_id, effective_date, reason_code, published_location)
    VALUES
        (p_lost_token_id, p_actor_agency_id, polaris_utc_date(),
         p_reason_code, p_published_location);

    -- Step 3: promote the reserve to ACTIVE with predecessor pointer.
    -- Update the GUC reason for this transition; agency stays the same.
    PERFORM set_config('polaris.reason_code', 'RESERVE_PROMOTION', true);

    UPDATE IdentityToken
       SET status                 = 'ACTIVE',
           predecessor_token_id   = p_lost_token_id,
           activation_sequence    = v_next_seq,
           activated_date         = CURRENT_TIMESTAMP
     WHERE token_id = p_reserve_token_id;

    RETURN p_reserve_token_id;
    END;
END;
$$;

COMMENT ON FUNCTION uc4_activate_reserve IS
  'UC-4: Reserve Token Activation After Loss. Transitions the lost token to '
  'its terminal status, publishes to RevocationList, and promotes the reserve '
  'to ACTIVE with predecessor_token_id pointing to the lost token. The order '
  '(transition lost first, then promote reserve) avoids the need for '
  'DEFERRABLE constraint semantics.';

-- ----------------------------------------------------------------------------
-- UC-5: Device Binding (Digital Projection to a Personal Device)
--   Argument flow:
--     p_token_id              -- the token to bind to
--     p_device_type           -- PHONE, TABLET, WATCH
--     p_device_fingerprint    -- secure-enclave-attested fingerprint
--     p_binding_method        -- enclave technology
--     p_validity_months       -- binding lifetime in months
--   Returns: binding_id.
-- ----------------------------------------------------------------------------

-- 1.0.0-rc.40: SECURITY DEFINER. TokenLifecycleEvent is written by this and three other
-- routines only, and polaris_app no longer holds INSERT on it, so the application role cannot
-- append a lifecycle event nothing did. Running as the owner bypasses row-level security: the
-- routes that call this ask the operator's binding themselves (check 323 holds them to it).
CREATE OR REPLACE FUNCTION uc5_bind_device(
    p_token_id           INTEGER,
    p_device_type        VARCHAR(20),
    p_device_fingerprint VARCHAR(128),
    p_binding_method     VARCHAR(40),
    p_validity_months    INTEGER DEFAULT 12
) RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_token_status VARCHAR(20);
    v_expiration   DATE;
    v_binding_id   INTEGER;
BEGIN
    -- Validate: token is ACTIVE.
    SELECT status, expiration_date INTO v_token_status, v_expiration
    FROM IdentityToken WHERE token_id = p_token_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Token % does not exist', p_token_id
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_token_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'Token % is not ACTIVE (current status: %); cannot bind device',
            p_token_id, v_token_status
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    -- 1.0.0-rc.36: nor past its expiration date. Nothing moves ACTIVE to EXPIRED when the
    -- date passes, so the status above still reads ACTIVE for a credential that has run out;
    -- the relying-party holder-key binding refused one since rc.24, this path did not.
    -- polaris_utc_date(), not CURRENT_DATE: rc.28 made UTC the default, which a session can override.
    IF v_expiration IS NOT NULL AND v_expiration < polaris_utc_date() THEN
        RAISE EXCEPTION 'Token % expired on %; cannot bind device', p_token_id, v_expiration
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    INSERT INTO DeviceBinding
        (token_id, device_type, device_fingerprint, binding_method,
         authorized_date, expires_date, status)
    VALUES
        (p_token_id, p_device_type, p_device_fingerprint, p_binding_method,
         CURRENT_TIMESTAMP,
         CURRENT_TIMESTAMP + (p_validity_months || ' months')::INTERVAL,
         'ACTIVE')
    RETURNING binding_id INTO v_binding_id;

    INSERT INTO TokenLifecycleEvent
        (token_id, actor_agency_id, event_type, reason_code)
    VALUES
        (p_token_id, NULL, 'DEVICE_BOUND',
         'DEVICE_TYPE_' || p_device_type);

    RETURN v_binding_id;
END;
$$;

COMMENT ON FUNCTION uc5_bind_device IS
  'UC-5: Device Binding. Validates token is ACTIVE before creating the '
  'DeviceBinding record. Lifecycle event records the binding with no agency '
  'actor (the holder, not an agency, initiates the binding).';

-- ----------------------------------------------------------------------------
-- UC-7: Warrant-Authorized Verification History Review
--   Returns a SETOF rows from VerificationEvent restricted to the warrant's
--   parameters. The disclosure model is enforced by the SELECT itself:
--     ZERO_KNOWLEDGE rows are aggregated to a count (returned with token_id
--                     NULL, no token-identifying data)
--     SELECTIVE rows return their disclosed attributes
--     FULL rows return complete records
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION uc7_warrant_audit(
    p_individual_id      INTEGER,
    p_window_start       TIMESTAMP DEFAULT '1970-01-01',
    p_window_end         TIMESTAMP DEFAULT 'infinity',
    p_context_filter     VARCHAR(40) DEFAULT NULL  -- if non-null, restrict to one context
) RETURNS TABLE (
    event_id          BIGINT,
    event_timestamp    TIMESTAMP,
    context_type       VARCHAR(40),
    requesting_agency  VARCHAR(200),
    outcome            VARCHAR(20),
    disclosure_level   VARCHAR(20),
    requestor_location VARCHAR(200),
    token_id           INTEGER,
    legal_name         VARCHAR(200)
)
LANGUAGE plpgsql
AS $$
BEGIN
    -- Identifying disclosure: SELECTIVE and FULL events return the named columns.
    -- ZERO_KNOWLEDGE events are returned with token_id and legal_name NULL.
    RETURN QUERY
    SELECT  ve.event_id,
            ve.event_timestamp,
            vc.context_type,
            ag.name                                           AS requesting_agency,
            ve.outcome,
            ve.disclosure_level,
            CASE WHEN ve.disclosure_level = 'ZERO_KNOWLEDGE'
                 THEN NULL ELSE ve.requestor_location END     AS requestor_location,
            CASE WHEN ve.disclosure_level = 'ZERO_KNOWLEDGE'
                 THEN NULL ELSE ve.token_id END               AS token_id,
            CASE WHEN ve.disclosure_level = 'ZERO_KNOWLEDGE'
                 THEN NULL ELSE ind.legal_name END            AS legal_name
    FROM    VerificationEvent ve
    JOIN    VerificationContext vc ON ve.context_id = vc.context_id
    JOIN    Agency              ag ON ve.requesting_agency_id = ag.agency_id
    LEFT JOIN IdentityToken     it  ON ve.token_id = it.token_id
    LEFT JOIN Individual        ind ON it.individual_id = ind.individual_id
    WHERE   (it.individual_id = p_individual_id)
      AND   ve.event_timestamp BETWEEN p_window_start AND p_window_end
      AND   (p_context_filter IS NULL OR vc.context_type = p_context_filter);
END;
$$;

COMMENT ON FUNCTION uc7_warrant_audit IS
  'UC-7: Warrant-Authorized Verification History Review. Returns identifying '
  'data only for SELECTIVE and FULL disclosure events; ZERO_KNOWLEDGE events '
  'are matched to the warrant''s individual via the join (which fails for '
  'NULL token_id rows) but never return token-identifying data. The schema '
  'permits the warrant query; the disclosure level governs what it returns.';

-- ----------------------------------------------------------------------------
-- polaris_database_setting (1.0.0-rc.19): a setting as the DATABASE holds it (ALTER
-- DATABASE ... SET), ignoring any value the current session set for itself. A bound read
-- through current_setting() is a bound the caller can move; this is the value an operator
-- configured for everyone.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION polaris_database_setting(p_name TEXT)
RETURNS TEXT
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT o.option_value
      FROM pg_db_role_setting s
      JOIN pg_database d ON d.oid = s.setdatabase
     CROSS JOIN LATERAL pg_options_to_table(s.setconfig) o
     WHERE d.datname = current_database()
       AND s.setrole = 0
       AND o.option_name = p_name
$$;

-- ----------------------------------------------------------------------------
-- UC-8: Bounded Revocation (R11-6 / M2-11)
--
--   The single sanctioned revocation path. Enforces the rolling-window
--   N% / W-day rate against the issuing agency. If the bound would be
--   exceeded, a co-signer is required; the co-signer must hold BOTH
--   authorization on the token's algorithm and must differ from the actor.
--   Mirrors the UC-4 pattern: transitions the token to REVOKED AND
--   publishes to RevocationList in the same transaction.
--
--   C9: serialized per-agency via pg_advisory_xact_lock so the
--   read-then-write rate check is atomic across concurrent calls.
--   Cross-agency revocations don't conflict — the lock key is agency-scoped.
--
--   Implements the PDF §9 "constitutional limits on issuer discretion" leg
--   of the issuer-trust-concentration triad (alongside cryptographic
--   diversity in R11-1 and federation in R11-8/M2-8).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE uc8_revoke_token(
    p_token_id            INTEGER,
    p_actor_agency_id     INTEGER,
    p_reason_code         VARCHAR(40),
    p_published_location  VARCHAR(300),
    p_cosigner_agency_id  INTEGER DEFAULT NULL
)
LANGUAGE plpgsql
-- SECURITY DEFINER (1.0.0-rc.19): this procedure moves a token into REVOKED, and
-- trg_enforce_revocation_velocity admits that transition only when the current role owns
-- the revocation procedures. Before rc.19 the trigger admitted it whenever the session had
-- set polaris.revoke_check_done, which any session holding polaris_app could set for itself
-- and then revoke with a plain UPDATE, skipping the rate bound and the co-signer rule. The
-- actor is authenticated by parameter, never by current_user, so running as the owner does
-- not weaken any gate; search_path is pinned so the elevated body cannot be redirected.
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_issuing_agency_id INTEGER;
    v_current_status    VARCHAR(20);
    v_outstanding       INTEGER;
    v_recent_revokes    INTEGER;
    v_max_percent       NUMERIC(5,2);
    v_window_days       INTEGER;
    v_observed_percent  NUMERIC(8,4);
    v_cosigner_auth     VARCHAR(20);
BEGIN
    -- C9: serialize concurrent revocations by the SAME agency so the
    -- read-then-write rate check is atomic. Two threads racing the
    -- (N+1)th call against the same agency block each other on this
    -- lock; the loser sees the winner's row when its rate read runs.
    -- Transaction-scoped — released at COMMIT/ROLLBACK automatically.
    PERFORM pg_advisory_xact_lock(
        hashtext('polaris.revoke.' ||
            (SELECT issuing_agency_id::TEXT
             FROM IdentityToken WHERE token_id = p_token_id)));

    -- Resolve token state. The bound applies to the *issuing* agency
    -- (not necessarily the actor). Reject already-terminal tokens so
    -- a token cannot be double-revoked or revoked-after-LOST.
    SELECT issuing_agency_id, status
      INTO v_issuing_agency_id, v_current_status
    FROM IdentityToken WHERE token_id = p_token_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Token % does not exist', p_token_id;
    END IF;
    IF v_current_status IN ('REVOKED','LOST','EXPIRED') THEN
        RAISE EXCEPTION 'Token % is already terminal (%); cannot revoke',
            p_token_id, v_current_status;
    END IF;

    -- Resolve effective policy (per-agency override or system default).
    -- current_setting(..., true) returns NULL for missing GUCs; COALESCE
    -- to hardcoded 5.00 / 30 so a missing GUC degrades to defaults.
    SELECT max_revoke_percent, window_days
      INTO v_max_percent, v_window_days
    FROM IssuerDiscretionPolicy
    WHERE agency_id = v_issuing_agency_id
      AND superseded_at IS NULL;   -- v9.426: a superseded bound does not bind
    IF NOT FOUND THEN
        -- The DATABASE's setting, not the session's (1.0.0-rc.19). ALTER DATABASE sets the
        -- default, and any session can override a setting for itself, so reading
        -- current_setting() let the caller choose the bound it was about to be held to.
        v_max_percent := COALESCE(
            NULLIF(polaris_database_setting('polaris.default_max_revoke_percent'), '')::NUMERIC,
            5.00);
        v_window_days := COALESCE(
            NULLIF(polaris_database_setting('polaris.default_window_days'), '')::INTEGER,
            30);
    END IF;

    -- Outstanding = ever-issued by this agency (lifetime denominator).
    SELECT count(*) INTO v_outstanding
    FROM IdentityToken
    WHERE issuing_agency_id = v_issuing_agency_id;

    -- Numerator = revocations in window, INCLUDING this one.
    SELECT count(*) + 1 INTO v_recent_revokes
    FROM TokenLifecycleEvent e
    JOIN IdentityToken t ON t.token_id = e.token_id
    WHERE t.issuing_agency_id = v_issuing_agency_id
      AND e.event_type = 'REVOKED'
      AND e.event_timestamp > CURRENT_TIMESTAMP - (v_window_days || ' days')::INTERVAL;

    v_observed_percent := CASE
        WHEN v_outstanding = 0 THEN 100  -- empty agency: any revocation trips bound
        ELSE (v_recent_revokes::NUMERIC / v_outstanding) * 100
    END;

    IF v_observed_percent > v_max_percent THEN
        IF p_cosigner_agency_id IS NULL THEN
            RAISE EXCEPTION
                'Revocation rate for agency % would reach % percent in % day window (bound: % percent); co-signer required',
                v_issuing_agency_id, v_observed_percent,
                v_window_days, v_max_percent
                USING ERRCODE = 'check_violation';
        END IF;

        -- Co-signer must be a *different* agency.
        IF p_cosigner_agency_id = p_actor_agency_id THEN
            RAISE EXCEPTION 'Co-signer must differ from actor';
        END IF;

        -- Co-signer must hold BOTH on the token's algorithm.
        SELECT aa.authorization_type INTO v_cosigner_auth
        FROM AgencyAlgorithmAuth aa
        JOIN IdentityToken      t ON t.algorithm_id = aa.algorithm_id
        WHERE aa.agency_id = p_cosigner_agency_id
          AND t.token_id    = p_token_id;
        IF NOT FOUND OR v_cosigner_auth <> 'BOTH' THEN
            RAISE EXCEPTION
                'Co-signer agency % lacks BOTH authorization on the relevant algorithm',
                p_cosigner_agency_id;
        END IF;
    END IF;

    -- Step 1: transition the token to REVOKED. Set audit-trigger GUCs
    -- so the AFTER UPDATE trigger writes a properly-attributed lifecycle
    -- event automatically (same pattern as UC-4). The co-signer tag
    -- lives in the lifecycle event reason_code (VARCHAR(60), not domain-
    -- checked), keeping the verifier-facing RevocationList row in the
    -- canonical reason-code vocabulary.
    PERFORM set_config('polaris.actor_agency_id', p_actor_agency_id::TEXT, true);
    PERFORM set_config('polaris.reason_code',
        CASE WHEN p_cosigner_agency_id IS NULL
             THEN p_reason_code
             ELSE p_reason_code || ' [COSIGN:' || p_cosigner_agency_id::TEXT || ']'
        END,
        true);
    -- Signal to the belt-and-suspenders trigger that the bound has
    -- been checked under this transaction (see 06_triggers.sql).
    PERFORM set_config('polaris.revoke_check_done', '1', true);

    UPDATE IdentityToken
       SET status = 'REVOKED'
     WHERE token_id = p_token_id;

    -- Step 2: publish to the verifier-facing revocation list (UC-4
    -- pattern). Without this, the token state would diverge from
    -- the published CRL.
    INSERT INTO RevocationList
        (token_id, revoked_by_agency_id, effective_date,
         reason_code, published_location)
    VALUES
        (p_token_id, p_actor_agency_id, polaris_utc_date(),
         p_reason_code, p_published_location);
END$$;

COMMENT ON PROCEDURE uc8_revoke_token(INTEGER, INTEGER, VARCHAR, VARCHAR, INTEGER) IS
  'UC-8: Bounded Revocation. The single sanctioned revocation path. '
  'Enforces a rolling N%/W-day cap on revocations per issuing agency '
  '(R11-6/M2-11); above the bound a co-signer is required who holds '
  'BOTH on the algorithm and differs from the actor. Mirrors UC-4: '
  'updates IdentityToken.status to REVOKED and inserts into '
  'RevocationList in the same transaction. Serializes per-agency via '
  'pg_advisory_xact_lock for C9 correctness under concurrency.';

-- ============================================================================
-- UC-9: Catastrophic-Loss Recovery (R11-2 / M2-7)
--
-- Two-phase out-of-band recovery ceremony for the case PDF §9.1 names:
-- a holder loses ALL of their tokens and devices simultaneously.
--
-- Phase 1 — uc9_initiate_recovery:
--   Operator submits a recovery request. INSERT a PENDING RecoveryRequest
--   row. Rejects if the individual already has an ACTIVE token (UC-4 is
--   the right path then) or already has a PENDING recovery (the partial
--   unique index uq_one_pending_recovery_per_individual would also catch
--   this, but the procedure rejects first with a clearer error).
--
-- Phase 2 — uc9_complete_recovery:
--   Admin user transitions PENDING to APPROVED or REJECTED.
--   - pg_advisory_xact_lock keyed on claimed_individual_id (C9)
--   - admin role required (RAISE EXCEPTION if not)
--   - cool-down expired
--   - approver ≠ requester (also schema CHECK)
--   - if APPROVED: three channels verified, then transition non-terminal
--     tokens to LOST + publish to RevocationList (UC-4 pattern) + issue
--     new ACTIVE token with predecessor_token_id=NULL (chain was lost) +
--     audit rows tagged [RECOVERY:<id>]
--   - if REJECTED: just status update, no token issuance
--
-- Implements PDF §9.1 catastrophic-loss-risk open problem. The third
-- leg of the "schema doesn't weaponize itself against the holder"
-- triad (entry: R11-4, exit: R11-6, recovery: this).
-- ----------------------------------------------------------------------------

-- 1.0.0-rc.42: SECURITY DEFINER. This routine enforces a rule by READING a table that row-level
-- security filters for an operator bound to one authority, and under that binding the rows
-- it had to see were invisible to it: the rule held only for unbound operators. As the owner
-- it sees every row; the routes that reach it ask the operator's binding themselves.
CREATE OR REPLACE PROCEDURE uc9_initiate_recovery(
    p_individual_id      INTEGER,
    p_requesting_agency  INTEGER,
    p_requesting_user    INTEGER,
    p_cooldown_hours     INTEGER DEFAULT 48
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_active_count   INTEGER;
    v_pending_count  INTEGER;
    v_new_id         INTEGER;
BEGIN
    -- Reject if an ACTIVE token already exists — UC-4 is the right path.
    SELECT count(*) INTO v_active_count
    FROM IdentityToken
    WHERE individual_id = p_individual_id AND status = 'ACTIVE';
    IF v_active_count > 0 THEN
        RAISE EXCEPTION
            'Individual % has an ACTIVE token; use UC-4 reserve activation, not UC-9 recovery',
            p_individual_id
            USING ERRCODE = 'check_violation';
    END IF;

    -- Reject if a PENDING recovery already exists for this individual.
    SELECT count(*) INTO v_pending_count
    FROM RecoveryRequest
    WHERE claimed_individual_id = p_individual_id AND status = 'PENDING';
    IF v_pending_count > 0 THEN
        RAISE EXCEPTION
            'A PENDING recovery already exists for individual %',
            p_individual_id
            USING ERRCODE = 'unique_violation';
    END IF;

    INSERT INTO RecoveryRequest
        (claimed_individual_id, requesting_agency_id, requesting_user_id,
         cooldown_expires_at)
    VALUES
        (p_individual_id, p_requesting_agency, p_requesting_user,
         CURRENT_TIMESTAMP + (p_cooldown_hours || ' hours')::INTERVAL)
    RETURNING recovery_id INTO v_new_id;

    -- Surface the new id via NOTICE so callers without RETURNING can see it.
    RAISE NOTICE 'Created RecoveryRequest #%', v_new_id;
END$$;

COMMENT ON PROCEDURE uc9_initiate_recovery(INTEGER, INTEGER, INTEGER, INTEGER) IS
  'UC-9 phase 1: initiate a catastrophic-loss recovery ceremony. Rejects '
  'if the individual already has an ACTIVE token (UC-4 is the right path) '
  'or already has a PENDING recovery. Returns the new recovery_id via '
  'NOTICE; callers wanting the id directly should use the function '
  'variant or read currval(''RecoveryRequest_recovery_id_seq'').';


-- ----------------------------------------------------------------------------
-- uc9_record_recovery_channel, 1.0.0-rc.60. Records one of the recovery ceremony's three
-- out-of-band channels on a PENDING request, attributed to the user who records it.
-- Since rc.54 the application role cannot UPDATE RecoveryRequest, which closed the door through
-- which one role could set all three channels at once; it also left no path in the product to
-- record them, so no recovery could reach APPROVED without the schema owner at a psql prompt.
-- This is that path, gated per channel:
--   BIOMETRIC  an active operator or admin, not the requester, attests the biometric check;
--   SWORN      an active operator or admin, not the requester, records the statement's SHA-256;
--   WITNESS    the witness co-signs as themselves: an active operator or admin bound to an
--              authority other than the requesting one (the independent institution). Since
--              2026-10-05, when the requester has no STANDING over the person, the witness must
--              be bound to the person's ORIGINAL ISSUER (the issuer of their most recent
--              credential). Standing: that original issuer, or a public authority whose
--              jurisdiction is the person's or the person's country. Without it, any two
--              authorities could recover a credential for a person neither had a tie to.
-- Each channel is recorded once. uc9_complete_recovery still requires all three, the cool-down,
-- and an admin approver who is neither the requester nor the witness.
-- SECURITY DEFINER because the application role holds no UPDATE on RecoveryRequest; the actor is
-- authenticated by parameter, never by current_user, and search_path is pinned.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE uc9_record_recovery_channel(
    p_recovery_id    INTEGER,
    p_recording_user INTEGER,
    p_channel        VARCHAR,
    p_sworn_hash     VARCHAR DEFAULT NULL
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_req      RecoveryRequest%ROWTYPE;
    v_role     VARCHAR(20);
    v_active   BOOLEAN;
    v_agency   INTEGER;
    v_original INTEGER;
    v_standing BOOLEAN;
BEGIN
    SELECT role, is_active, agency_id INTO v_role, v_active, v_agency
      FROM AppUser WHERE user_id = p_recording_user;
    IF NOT FOUND OR v_active IS NOT TRUE OR v_role NOT IN ('admin', 'operator') THEN
        RAISE EXCEPTION 'Recording a recovery channel requires an active operator or admin (user %)',
            p_recording_user USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT * INTO v_req FROM RecoveryRequest WHERE recovery_id = p_recovery_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Recovery request % does not exist', p_recovery_id;
    END IF;
    IF v_req.status <> 'PENDING' THEN
        RAISE EXCEPTION 'Recovery request % is % (channels are recorded only while PENDING)',
            p_recovery_id, v_req.status USING ERRCODE = 'check_violation';
    END IF;
    IF p_recording_user = v_req.requesting_user_id THEN
        RAISE EXCEPTION 'The requester (user %) cannot record a channel of their own request',
            p_recording_user USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF p_channel = 'BIOMETRIC' THEN
        IF v_req.biometric_verified THEN
            RAISE EXCEPTION 'The biometric channel of request % is already recorded', p_recovery_id
                USING ERRCODE = 'check_violation';
        END IF;
        UPDATE RecoveryRequest
           SET biometric_verified = TRUE, biometric_recorded_by = p_recording_user
         WHERE recovery_id = p_recovery_id;
    ELSIF p_channel = 'SWORN' THEN
        IF v_req.sworn_statement_hash IS NOT NULL THEN
            RAISE EXCEPTION 'The sworn-statement channel of request % is already recorded', p_recovery_id
                USING ERRCODE = 'check_violation';
        END IF;
        IF p_sworn_hash IS NULL OR p_sworn_hash !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'A sworn statement is recorded as the SHA-256 of the document, 64 lowercase hex characters'
                USING ERRCODE = 'check_violation';
        END IF;
        UPDATE RecoveryRequest
           SET sworn_statement_hash = p_sworn_hash, sworn_recorded_by = p_recording_user
         WHERE recovery_id = p_recovery_id;
    ELSIF p_channel = 'WITNESS' THEN
        IF v_req.witness_agency_id IS NOT NULL THEN
            RAISE EXCEPTION 'The witness channel of request % is already recorded', p_recovery_id
                USING ERRCODE = 'check_violation';
        END IF;
        IF v_agency IS NULL OR v_agency = v_req.requesting_agency_id THEN
            RAISE EXCEPTION 'A witness co-signs for an authority other than the requesting one (user % is bound to %)',
                p_recording_user, COALESCE(v_agency::TEXT, 'no authority')
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        SELECT t.issuing_agency_id INTO v_original
          FROM IdentityToken t
         WHERE t.individual_id = v_req.claimed_individual_id
         ORDER BY t.issued_date DESC, t.token_id DESC
         LIMIT 1;
        SELECT v_req.requesting_agency_id = v_original
               OR (a.agency_type <> 'PRIVATE'
                   AND (a.jurisdiction = i.jurisdiction
                        OR a.jurisdiction = split_part(i.jurisdiction, '-', 1)))
          INTO v_standing
          FROM Agency a, Individual i
         WHERE a.agency_id = v_req.requesting_agency_id
           AND i.individual_id = v_req.claimed_individual_id;
        IF v_standing IS NOT TRUE AND v_agency IS DISTINCT FROM v_original THEN
            RAISE EXCEPTION 'Authority % has no standing over individual %, so the witness must be bound to the original issuer (%), not %',
                v_req.requesting_agency_id, v_req.claimed_individual_id,
                COALESCE(v_original::TEXT, 'none: no credential was ever issued'), v_agency
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        UPDATE RecoveryRequest
           SET witness_agency_id = v_agency, witness_co_sign_user_id = p_recording_user
         WHERE recovery_id = p_recovery_id;
    ELSE
        RAISE EXCEPTION 'Channel must be BIOMETRIC, SWORN or WITNESS, got %', p_channel;
    END IF;
END;
$$;

-- 2026-10-02: the recovered credential's signature comes from the caller, made by the signing
-- module over p_new_token_value. The signature without it goes first: left beside the new one, a
-- call without the two trailing arguments would match both.
DROP PROCEDURE IF EXISTS uc9_complete_recovery(INTEGER, INTEGER, VARCHAR, TEXT,
    VARCHAR, VARCHAR, INTEGER, VARCHAR, VARCHAR, VARCHAR);

CREATE OR REPLACE PROCEDURE uc9_complete_recovery(
    p_recovery_id        INTEGER,
    p_deciding_user      INTEGER,
    p_decision           VARCHAR,   -- 'APPROVED' or 'REJECTED'
    p_reason             TEXT,
    p_new_token_value    VARCHAR DEFAULT NULL,
    p_new_serial         VARCHAR DEFAULT NULL,
    p_algorithm_id       INTEGER DEFAULT NULL,
    p_biometric_binding  VARCHAR DEFAULT NULL,
    p_liveness_check     VARCHAR DEFAULT NULL,
    p_published_location VARCHAR DEFAULT NULL,
    p_signature_bytes    BYTEA DEFAULT NULL,
    p_signing_public_key_hex VARCHAR DEFAULT NULL
)
LANGUAGE plpgsql
-- SECURITY DEFINER (1.0.0-rc.19): this procedure moves a token into REVOKED, and
-- trg_enforce_revocation_velocity admits that transition only when the current role owns
-- the revocation procedures. Before rc.19 the trigger admitted it whenever the session had
-- set polaris.revoke_check_done, which any session holding polaris_app could set for itself
-- and then revoke with a plain UPDATE, skipping the rate bound and the co-signer rule. The
-- actor is authenticated by parameter, never by current_user, so running as the owner does
-- not weaken any gate; search_path is pinned so the elevated body cannot be redirected.
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_individual_id     INTEGER;
    v_requesting_agency INTEGER;
    v_requesting_user   INTEGER;
    v_status            VARCHAR(20);
    v_cooldown_at       TIMESTAMP;
    v_biometric         BOOLEAN;
    v_sworn             VARCHAR(128);
    v_witness_agency    INTEGER;
    v_witness_user      INTEGER;
    v_role              VARCHAR(20);
    v_active_flag       BOOLEAN;
    v_lost_token        RECORD;
    v_new_token_id      INTEGER;
BEGIN
    -- C9: serialize concurrent completions of the same recovery (and any
    -- other recoveries for the same individual). Two threads racing this
    -- procedure for the same recovery_id would each pass the cool-down +
    -- three-channel CHECKs and both attempt the UPDATE+INSERT chain; the
    -- per-individual advisory lock makes them wait for each other so the
    -- second sees the post-commit APPROVED state and aborts cleanly.
    PERFORM pg_advisory_xact_lock(
        hashtext('polaris.recovery.' ||
            (SELECT claimed_individual_id::TEXT
             FROM RecoveryRequest WHERE recovery_id = p_recovery_id)));

    -- Belt-and-suspenders: deciding user must hold admin role.
    SELECT role, is_active INTO v_role, v_active_flag
    FROM AppUser WHERE user_id = p_deciding_user;
    IF NOT FOUND OR v_role <> 'admin' OR v_active_flag <> TRUE THEN
        RAISE EXCEPTION
            'Recovery decision requires admin role (user % has role=%)',
            p_deciding_user, COALESCE(v_role, 'NONE')
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- SECOND of two sufficient mechanisms, and measured as such on 2026-09-14:
    -- dropping this clause leaves all 866 tests green, dropping the advisory lock
    -- above leaves all 866 green, dropping BOTH turns the suite red. The advisory
    -- lock on claimed_individual_id already serializes every caller that could
    -- collide here, because uq_one_pending_recovery_per_individual allows one
    -- PENDING recovery per individual. Keep both: a green suite after removing
    -- either one says the other covered it, not that the clause was dead.
    -- Load the recovery request with FOR UPDATE so we observe the
    -- post-lock state if another thread already mutated it.
    SELECT claimed_individual_id, requesting_agency_id, requesting_user_id,
           status, cooldown_expires_at, biometric_verified,
           sworn_statement_hash, witness_agency_id, witness_co_sign_user_id
      INTO v_individual_id, v_requesting_agency, v_requesting_user,
           v_status, v_cooldown_at, v_biometric,
           v_sworn, v_witness_agency, v_witness_user
    FROM RecoveryRequest
    WHERE recovery_id = p_recovery_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Recovery request % does not exist', p_recovery_id;
    END IF;
    IF v_status <> 'PENDING' THEN
        RAISE EXCEPTION
            'Recovery request % is already in status % (not PENDING)',
            p_recovery_id, v_status;
    END IF;

    -- Approver ≠ requester (also CHECK on the table, but procedure errors
    -- earlier with a clearer message).
    IF p_deciding_user = v_requesting_user THEN
        RAISE EXCEPTION
            'Approver (user %) must differ from requester (user %)',
            p_deciding_user, v_requesting_user;
    END IF;

    -- Validate decision argument.
    IF p_decision NOT IN ('APPROVED', 'REJECTED') THEN
        RAISE EXCEPTION 'Decision must be APPROVED or REJECTED, got %',
            p_decision;
    END IF;

    IF p_decision = 'APPROVED' THEN
        -- Cool-down check (also enforced by approved_after_cooldown CHECK).
        IF CURRENT_TIMESTAMP < v_cooldown_at THEN
            RAISE EXCEPTION
                'Cool-down has not expired (until %); cannot approve yet',
                v_cooldown_at
                USING ERRCODE = 'check_violation';
        END IF;

        -- Three-channel check (also enforced by approved_requires_three_channels CHECK).
        IF v_biometric IS NOT TRUE OR v_sworn IS NULL
           OR v_witness_agency IS NULL OR v_witness_user IS NULL THEN
            RAISE EXCEPTION
                'APPROVED requires all three OOB channels (biometric, sworn statement, witness agency co-sign)'
                USING ERRCODE = 'check_violation';
        END IF;

        -- Separation of duties: the witness co-signer is the third independent
        -- channel, so it cannot be the approver or the requester. Without this,
        -- one compromised admin can self-witness AND self-approve, collapsing
        -- the "three independent channels" multiplicative cost to a single
        -- actor. uc8_revoke_token enforces the same co-signer-must-differ rule
        -- on the exit (revocation) leg; this is the entry leg. Also backed by
        -- the witness_differs_from_parties CHECK on RecoveryRequest.
        IF v_witness_user = p_deciding_user OR v_witness_user = v_requesting_user THEN
            RAISE EXCEPTION
                'Witness co-signer (user %) must differ from both the approver (%) and the requester (%)',
                v_witness_user, p_deciding_user, v_requesting_user
                USING ERRCODE = 'check_violation';
        END IF;

        -- Validate the new-token parameters.
        IF p_new_token_value IS NULL OR p_new_serial IS NULL
           OR p_algorithm_id IS NULL OR p_biometric_binding IS NULL
           OR p_liveness_check IS NULL OR p_published_location IS NULL THEN
            RAISE EXCEPTION
                'APPROVED recovery requires new token parameters '
                '(p_new_token_value, p_new_serial, p_algorithm_id, '
                'p_biometric_binding, p_liveness_check, p_published_location)';
        END IF;
        -- The recovered credential is signed like any other: by the signing module, over its
        -- token value, by the requesting authority's key. Until 2026-10-02 this procedure wrote
        -- 'UC9_RECOVERY_PLACEHOLDER_...' as the signature, bytes no algorithm made, so the
        -- credential a recovery handed back verified under nothing.
        IF p_signature_bytes IS NULL THEN
            RAISE EXCEPTION
                'APPROVED recovery requires the new credential''s signature (p_signature_bytes), '
                'made by the signing module over p_new_token_value'
                USING ERRCODE = 'check_violation';
        END IF;

        -- Step 1: invalidate all of the holder's existing non-terminal tokens
        -- and publish each to RevocationList. ACTIVE tokens go to LOST (lost by
        -- recovery); RESERVE tokens go to REVOKED — the ONLY legal terminal edge
        -- from RESERVE (RESERVE->LOST is not a legal transition, so the prior
        -- blanket ->LOST aborted the whole recovery for any holder whose only
        -- surviving token was a reserve, which is exactly the catastrophic-loss
        -- case UC-9 exists to serve). DORMANT is not produced by any procedure,
        -- so it is out of scope. The RESERVE->REVOKED edge trips
        -- enforce_revocation_velocity_bound unless this sanctioned path opts out
        -- the way uc4/uc8 do.
        PERFORM set_config('polaris.actor_agency_id', v_requesting_agency::TEXT, true);
        PERFORM set_config('polaris.reason_code',
            'LOST_BY_RECOVERY [RECOVERY:' || p_recovery_id::TEXT || ']', true);

        FOR v_lost_token IN
            SELECT token_id, status FROM IdentityToken
            WHERE individual_id = v_individual_id
              AND status IN ('ACTIVE','RESERVE')
        LOOP
            IF v_lost_token.status = 'RESERVE' THEN
                PERFORM set_config('polaris.revoke_check_done', '1', true);
                UPDATE IdentityToken
                   SET status = 'REVOKED'
                 WHERE token_id = v_lost_token.token_id;

                INSERT INTO RevocationList
                    (token_id, revoked_by_agency_id, effective_date,
                     reason_code, published_location)
                VALUES
                    (v_lost_token.token_id, v_requesting_agency, polaris_utc_date(),
                     'SUPERSEDED', p_published_location);
            ELSE
                UPDATE IdentityToken
                   SET status = 'LOST'
                 WHERE token_id = v_lost_token.token_id;

                INSERT INTO RevocationList
                    (token_id, revoked_by_agency_id, effective_date,
                     reason_code, published_location)
                VALUES
                    (v_lost_token.token_id, v_requesting_agency, polaris_utc_date(),
                     'LOST', p_published_location);
            END IF;
        END LOOP;

        -- Step 2: insert the new IdentityToken. predecessor_token_id is
        -- NULL because the prior chain was lost (distinct from UC-4's
        -- reserve activation, which DOES set predecessor). The auto-audit
        -- trigger will emit a lifecycle row with the recovery tag once
        -- we set reason_code below and UPDATE the new token's status.
        INSERT INTO IdentityToken
            (token_value, physical_serial, hardware_model,
             biometric_binding_type, individual_id, issuing_agency_id,
             algorithm_id, status, issued_date, expiration_date,
             liveness_check_type)
        VALUES
            (p_new_token_value, p_new_serial, 'TitanQ-3',
             p_biometric_binding, v_individual_id, v_requesting_agency,
             p_algorithm_id, 'RESERVE', CURRENT_TIMESTAMP,
             (polaris_utc_date() + INTERVAL '10 years')::DATE,
             p_liveness_check)
        RETURNING token_id INTO v_new_token_id;

        -- R11-1 / M2-6: the new credential's TokenSignature row, as issuance stores one: the
        -- caller's signature and the key it was made by (NULL for the placeholder, which has
        -- none). The lifecycle row this procedure writes below tags the recovery.
        INSERT INTO TokenSignature (token_id, algorithm_id, signature_bytes, signing_public_key_hex)
        VALUES (v_new_token_id, p_algorithm_id, p_signature_bytes, p_signing_public_key_hex);

        -- Step 3: promote the new token to ACTIVE with the recovery tag.
        PERFORM set_config('polaris.reason_code',
            'RECOVERY_ISSUED [RECOVERY:' || p_recovery_id::TEXT || ']', true);
        UPDATE IdentityToken
           SET status = 'ACTIVE',
               activated_date = CURRENT_TIMESTAMP,
               biometric_enrolled_date = CURRENT_TIMESTAMP,
               enrollment_witness_agency_id = v_witness_agency
         WHERE token_id = v_new_token_id;

        -- Step 4: close out the RecoveryRequest.
        UPDATE RecoveryRequest
           SET status = 'APPROVED',
               decided_at = CURRENT_TIMESTAMP,
               decided_by_user_id = p_deciding_user,
               decision_reason = p_reason,
               resulting_token_id = v_new_token_id
         WHERE recovery_id = p_recovery_id;

        RAISE NOTICE 'Recovery #% APPROVED; new ACTIVE token #%',
            p_recovery_id, v_new_token_id;

    ELSE  -- REJECTED
        UPDATE RecoveryRequest
           SET status = 'REJECTED',
               decided_at = CURRENT_TIMESTAMP,
               decided_by_user_id = p_deciding_user,
               decision_reason = p_reason
         WHERE recovery_id = p_recovery_id;

        RAISE NOTICE 'Recovery #% REJECTED', p_recovery_id;
    END IF;
END$$;

COMMENT ON PROCEDURE uc9_complete_recovery(INTEGER, INTEGER, VARCHAR, TEXT,
    VARCHAR, VARCHAR, INTEGER, VARCHAR, VARCHAR, VARCHAR, BYTEA, VARCHAR) IS
  'UC-9 phase 2: transition a PENDING RecoveryRequest to APPROVED or '
  'REJECTED. APPROVED requires admin role, expired cool-down, three OOB '
  'channels, full new-token parameters and the new credential''s signature, '
  'made by the signing module. Old non-terminal tokens '
  'transition to LOST and publish to RevocationList (UC-4 pattern). '
  'Serializes per-individual via pg_advisory_xact_lock (C9 correctness).';

-- ----------------------------------------------------------------------------
-- UC-6: Algorithm Migration (R11-1 / M2-6)
--
-- Migrate a token to a new cryptographic algorithm by adding a new
-- TokenSignature row under the new algorithm. Optionally deprecate the
-- old signature(s). The old signature continues to verify until its
-- deprecation_date passes — this is the migration window.
--
-- Concurrency (C9): opens with pg_advisory_xact_lock keyed on token_id
-- so two threads racing the migration of the same token serialize
-- cleanly. Cross-token migrations remain parallel.
--
-- Audit: TokenSignature row IS the audit-of-record for migrations. No
-- TokenLifecycleEvent row is written — the procedure does not change
-- IdentityToken.status. The TokenSignature row's signed_at and the
-- append-only invariant together constitute the migration record.
--
-- Implements PDF §9.4 multi-signature transitional state — the
-- cryptographic-diversity leg of the issuer-trust-concentration triad
-- (alongside R11-6 = constitutional limits ✅ and M2-8 = federation, open).
-- ----------------------------------------------------------------------------

-- 1.0.0-rc.42: SECURITY DEFINER. This routine enforces a rule by READING a table that row-level
-- security filters for an operator bound to one authority, and under that binding the rows
-- it had to see were invisible to it: the rule held only for unbound operators. As the owner
-- it sees every row; the routes that reach it ask the operator's binding themselves.
CREATE OR REPLACE PROCEDURE uc6_migrate_algorithm(
    p_token_id        INTEGER,
    p_new_algorithm   INTEGER,
    p_new_signature   BYTEA,
    p_deprecate_old   BOOLEAN DEFAULT FALSE,
    p_signing_public_key_hex TEXT DEFAULT NULL
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_token_exists  INTEGER;
    v_alg_exists    INTEGER;
    v_new_sig_id    INTEGER;
    v_old_count     INTEGER;
BEGIN
    -- C9: per-token serialization. Two threads racing on the same token
    -- block each other on this lock; the loser sees the winner's row
    -- when its checks re-run.
    PERFORM pg_advisory_xact_lock(
        hashtext('polaris.migrate.' || p_token_id::TEXT));

    -- Validate the token exists.
    SELECT count(*) INTO v_token_exists
    FROM IdentityToken WHERE token_id = p_token_id;
    IF v_token_exists = 0 THEN
        RAISE EXCEPTION 'Token % does not exist', p_token_id;
    END IF;

    -- Validate the new algorithm exists and is not deprecated.
    SELECT count(*) INTO v_alg_exists
    FROM CryptographicAlgorithm
    WHERE algorithm_id = p_new_algorithm
      AND (deprecation_date IS NULL OR deprecation_date > CURRENT_TIMESTAMP);
    IF v_alg_exists = 0 THEN
        RAISE EXCEPTION
            'Algorithm % does not exist or is itself deprecated',
            p_new_algorithm;
    END IF;

    -- Insert the new TokenSignature row. The UNIQUE constraint
    -- (token_id, algorithm_id) rejects duplicate-algorithm migrations.
    -- v9.119: store the issuer public key with the migration signature, like
    -- uc1, so verify-at-use is self-contained. NULL for the placeholder path.
    INSERT INTO TokenSignature
        (token_id, algorithm_id, signature_bytes, signing_public_key_hex)
    VALUES
        (p_token_id, p_new_algorithm, p_new_signature, p_signing_public_key_hex)
    RETURNING signature_id INTO v_new_sig_id;

    -- Optionally deprecate the OLD signatures (every active sig other
    -- than the one just inserted). Setting deprecation_date is the
    -- one-way operation enforced by enforce_token_signature_immutability.
    IF p_deprecate_old THEN
        UPDATE TokenSignature
           SET deprecation_date = CURRENT_TIMESTAMP + INTERVAL '1 second'
         WHERE token_id = p_token_id
           AND signature_id <> v_new_sig_id
           AND deprecation_date IS NULL;
        -- The +1 second is required to satisfy the deprecation_after_signed
        -- CHECK; an instantaneous "deprecated at creation" doesn't make
        -- sense and the constraint refuses it.
    END IF;

    -- The enforce_token_has_active_signature trigger fired on the INSERT
    -- and the optional UPDATE; if either left the token with zero active
    -- signatures, the procedure would have already aborted. We're safe.

    RAISE NOTICE 'UC-6 migrated token %: new signature_id=% under algorithm %',
        p_token_id, v_new_sig_id, p_new_algorithm;
END$$;

COMMENT ON PROCEDURE uc6_migrate_algorithm(INTEGER, INTEGER, BYTEA, BOOLEAN, TEXT) IS
  'UC-6 / R11-1 / M2-6: migrate a token to a new algorithm. Adds a new '
  'TokenSignature row; optionally deprecates the old signature(s). The '
  'old signature continues to verify until its deprecation_date passes — '
  'this is the migration window. Per-token serialization via '
  'pg_advisory_xact_lock (C9). TokenSignature row is the audit-of-record.';

-- ----------------------------------------------------------------------------
-- close_anchor_batch (R10-2 / M2-2)
--
-- Closes a Merkle batch for the pending BlockchainAnchor rows of a given
-- algorithm. The Merkle root is computed by the Python helper
-- (polaris_web/anchoring.py) and passed in as p_merkle_root — keeping the
-- procedure portable (no plpython3u dependency).
--
-- C9: per-algorithm advisory-lock. Same-algorithm batch-closes serialize
-- to prevent phantom AnchorBatch rows; cross-algorithm batch-closes
-- parallelize. Per-algorithm scope is natural: different algorithms have
-- disjoint leaf sets.
--
-- AnchorBatch is an audit-of-record instance in Polaris — append-only,
-- once created the merkle_root cannot be rewritten (every inclusion proof
-- issued against it depends on its immutability). See
-- docs/design/audit-of-record.md.
--
-- Implements PDF §9 "Centralized trust assumption" leg — the relational
-- schema as the off-chain commitment-record layer.
-- ----------------------------------------------------------------------------
-- 1.0.0-rc.42: SECURITY DEFINER. This routine enforces a rule by READING a table that row-level
-- security filters for an operator bound to one authority, and under that binding the rows
-- it had to see were invisible to it: the rule held only for unbound operators. As the owner
-- it sees every row; the routes that reach it ask the operator's binding themselves.
CREATE OR REPLACE PROCEDURE close_anchor_batch(
    p_algorithm_id  INTEGER,
    p_merkle_root   VARCHAR(128),
    -- proofs is a JSON object: { "<anchor_id>": <proof_json>, ... }
    -- pre-computed by anchoring.py in the same call.
    p_proofs        JSONB
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_pending_count   INTEGER;
    v_new_batch_id    INTEGER;
    v_alg_exists      INTEGER;
BEGIN
    -- C9: per-algorithm advisory lock. See docs/design/concurrency.md
    -- ("Per-algorithm advisory-lock") for the rationale.
    PERFORM pg_advisory_xact_lock(
        hashtext('polaris.anchor.close-batch.' || p_algorithm_id::TEXT));

    -- Validate algorithm exists and is not deprecated.
    SELECT count(*) INTO v_alg_exists
    FROM CryptographicAlgorithm
    WHERE algorithm_id = p_algorithm_id
      AND (deprecation_date IS NULL OR deprecation_date > CURRENT_TIMESTAMP);
    IF v_alg_exists = 0 THEN
        RAISE EXCEPTION
            'Algorithm % does not exist or is deprecated; cannot close batch',
            p_algorithm_id;
    END IF;

    -- Count pending anchors for this algorithm. The leaf set is the
    -- BlockchainAnchor rows whose underlying token was signed under
    -- algorithm p_algorithm_id (via IdentityToken.algorithm_id) AND
    -- which are not yet batched.
    SELECT count(*) INTO v_pending_count
    FROM BlockchainAnchor a
    JOIN IdentityToken    t ON a.token_id = t.token_id
    WHERE a.batch_id IS NULL
      AND t.algorithm_id = p_algorithm_id;

    IF v_pending_count = 0 THEN
        RAISE EXCEPTION
            'No pending BlockchainAnchor rows for algorithm %; nothing to batch',
            p_algorithm_id
            USING ERRCODE = 'no_data_found';
    END IF;

    -- Hard cap per the proposal: 10,000 leaves per batch.
    IF v_pending_count > 10000 THEN
        RAISE EXCEPTION
            'Pending anchors (%) exceeds batch-size cap of 10000; close in multiple batches',
            v_pending_count;
    END IF;

    -- Create the AnchorBatch row. The append-only trigger on AnchorBatch
    -- will prevent any future UPDATE to merkle_root or DELETE.
    INSERT INTO AnchorBatch (merkle_root, algorithm_id, batch_size)
    VALUES (p_merkle_root, p_algorithm_id, v_pending_count)
    RETURNING batch_id INTO v_new_batch_id;

    -- Assign batch_id + per-leaf merkle_proof to every pending anchor of
    -- this algorithm. Deterministic leaf order (sort by anchor_id) defeats
    -- the publish-then-fork attack; the Python helper uses the same order
    -- when computing the proofs.
    UPDATE BlockchainAnchor a
       SET batch_id = v_new_batch_id,
           merkle_proof = (p_proofs ->> a.anchor_id::TEXT)::JSONB
      FROM IdentityToken t
     WHERE a.token_id = t.token_id
       AND a.batch_id IS NULL
       AND t.algorithm_id = p_algorithm_id;

    RAISE NOTICE 'close_anchor_batch: created batch_id=%, % leaves under algorithm %',
        v_new_batch_id, v_pending_count, p_algorithm_id;
END$$;

COMMENT ON PROCEDURE close_anchor_batch(INTEGER, VARCHAR, JSONB) IS
  'R10-2 / M2-2. Closes a Merkle batch for pending BlockchainAnchor rows '
  'of a given algorithm. Uses pg_advisory_xact_lock per algorithm_id for C9 '
  'correctness. The merkle_root and per-leaf proofs are pre-computed in '
  'polaris_web/anchoring.py and passed in. Hard batch-size cap: 10000.';

-- ----------------------------------------------------------------------------
-- uc10_attest_trust (R11-3 / M2-8)
--
-- Creates a new attestation in the federation trust graph. Per-attesting-
-- agency advisory lock (the 5th catalog entry) prevents same-agency
-- parallel attest/revoke races; cross-agency operations parallelize.
--
-- Constraints validated:
--   - both agencies and the context exist
--   - signing user has admin role (federation is an admin decision)
--   - valid_until is strictly in the future (DATE > today)
--   - schema-layer self-attestation rejection takes care of A==A
--   - schema-layer unique-active index takes care of duplicate active
--     attestation (raises unique_violation; we surface a readable message)
--
-- NO transitive trust: this procedure creates exactly one edge in the
-- graph. The verification flow looks up exactly one row. R1 audit
-- refinement; see docs/design/federation.md.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE uc10_attest_trust(
    p_attesting_id  INTEGER,
    p_attested_id   INTEGER,
    p_context_id    INTEGER,
    p_valid_until   DATE,
    p_signed_by     INTEGER
)
LANGUAGE plpgsql
-- SECURITY DEFINER (2026-09-25): the one door into AgencyTrustAttestation. The application role
-- held INSERT, so it could record a trust edge no admin signed, backdated and for any window, and
-- the signing pass would then sign it with the attesting authority's real key. The role loses
-- INSERT (09_grants.sql); the actor is authenticated by parameter; search_path is pinned.
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_user_role TEXT;
BEGIN
    -- C9: per-attesting-agency advisory lock. The 5th catalog entry.
    -- Cross-attesting-agency operations run in parallel; same-attesting-
    -- agency operations serialize.
    PERFORM pg_advisory_xact_lock(
        hashtext('polaris.federation.attest.' || p_attesting_id::TEXT));

    -- Validate admin role on signer.
    SELECT role INTO v_user_role FROM AppUser WHERE user_id = p_signed_by;
    IF v_user_role IS NULL THEN
        RAISE EXCEPTION 'AppUser % not found', p_signed_by
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_user_role <> 'admin' THEN
        RAISE EXCEPTION
            'Federation attestation requires admin role (signer % has role %)',
            p_signed_by, v_user_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- 2026-09-24: an admin whose account is DEACTIVATED held this authority as fully as a
    -- live one. uc9_complete_recovery and uc_pseudonymize_individual refused a deactivated
    -- actor; the five procedures below checked the role alone.
    IF NOT (SELECT is_active FROM AppUser WHERE user_id = p_signed_by) THEN
        RAISE EXCEPTION 'uc10_attest_trust: user % is not an active account', p_signed_by
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Validate valid_until is in the future.
    IF p_valid_until <= polaris_utc_date() THEN
        RAISE EXCEPTION
            'valid_until must be strictly in the future; got %', p_valid_until;
    END IF;

    -- Insert. The schema's three CHECK constraints and the partial unique
    -- index handle the rest:
    --   - attestation_no_self_attestation (CHECK)  → if A==A
    --   - attestation_validity_floor (CHECK)       → if validity is zero/neg
    --   - attestation_revocation_consistency (CHECK) → not triggered on INSERT
    --   - uq_active_attestation (partial unique)   → if duplicate active row
    BEGIN
        INSERT INTO AgencyTrustAttestation
            (attesting_agency_id, attested_agency_id, context_id,
             valid_until, signed_by)
        VALUES
            (p_attesting_id, p_attested_id, p_context_id,
             p_valid_until, p_signed_by);
    EXCEPTION
        WHEN unique_violation THEN
            RAISE EXCEPTION
                'An active attestation already exists for (attesting=%, attested=%, context=%); revoke it before re-attesting',
                p_attesting_id, p_attested_id, p_context_id
                USING ERRCODE = 'unique_violation';
    END;

    RAISE NOTICE 'uc10_attest_trust: %→% for context % until %',
        p_attesting_id, p_attested_id, p_context_id, p_valid_until;
END$$;

COMMENT ON PROCEDURE uc10_attest_trust(INTEGER, INTEGER, INTEGER, DATE, INTEGER) IS
  'R11-3 / M2-8. Records a federation trust edge (attesting → attested for '
  'context, valid until date). Per-attesting-agency advisory lock for C9. '
  'Admin role required. NO transitive trust — single-row insert; verification '
  'reads single row. See docs/design/federation.md.';

-- ----------------------------------------------------------------------------
-- uc10_revoke_attestation (R11-3 / M2-8)
--
-- Sets revocation_date + revocation_reason on an existing active attestation.
-- One-way mutation enforced by enforce_attestation_immutability trigger.
-- Per-attesting-agency advisory lock (same as uc10_attest_trust) prevents
-- concurrent attest+revoke races on the same agency.
--
-- "Schema records, agencies decide" framing (R2 audit refinement):
-- the revocation is forward-looking. Past VerificationEvent rows are
-- NOT retroactively invalidated — they remain in the append-only audit
-- log as the historical record of "this verification happened at time T."
-- New verifications after revocation see the revoked state.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE uc10_revoke_attestation(
    p_attestation_id    INTEGER,
    p_revocation_reason VARCHAR(80),
    p_signed_by         INTEGER
)
LANGUAGE plpgsql
-- SECURITY DEFINER (2026-09-25): trg_attestation_immutable admits a change to the revocation
-- columns only when the current role owns this procedure, so revoking a trust edge goes through
-- the admin gate below and not through a plain UPDATE by the application role.
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_attesting_id  INTEGER;
    v_already_rev   TIMESTAMP;
    v_user_role     TEXT;
BEGIN
    -- Read the attesting agency for the lock key + existence check. Existence is
    -- stable (attestations are not deleted); the mutable revocation_date is
    -- re-read under the lock below, NOT here.
    SELECT attesting_agency_id
      INTO v_attesting_id
      FROM AgencyTrustAttestation
     WHERE attestation_id = p_attestation_id;

    IF v_attesting_id IS NULL THEN
        RAISE EXCEPTION
            'Attestation % does not exist', p_attestation_id
            USING ERRCODE = 'no_data_found';
    END IF;

    -- C9: per-attesting-agency advisory lock FIRST (same key as
    -- uc10_attest_trust, so attest+revoke on the same agency serialize). The
    -- already-revoked guard MUST be checked after the lock: if it ran before,
    -- two concurrent revokes would both pass a pre-lock read and the second
    -- would silently overwrite the first's reason and timestamp.
    -- uc8_revoke_token uses the same lock-first ordering.
    PERFORM pg_advisory_xact_lock(
        hashtext('polaris.federation.attest.' || v_attesting_id::TEXT));

    -- Re-read the revocation state under the lock (row-locked) and reject a
    -- double-revoke. A second caller that waited on the lock now sees the
    -- first's committed revocation_date and fails cleanly.
    --
    -- FOR UPDATE here is the SECOND of two sufficient mechanisms, measured on
    -- 2026-09-14: dropping it leaves all 866 tests green, dropping the advisory
    -- lock above leaves all 866 green, dropping BOTH turns the suite red. The
    -- advisory lock on the attesting agency already serializes every caller that
    -- could collide on this row. Keep both: a green suite after removing either
    -- one says the other covered it, not that the clause was dead.
    SELECT revocation_date INTO v_already_rev
      FROM AgencyTrustAttestation
     WHERE attestation_id = p_attestation_id
       FOR UPDATE;
    IF v_already_rev IS NOT NULL THEN
        RAISE EXCEPTION
            'Attestation % is already revoked at %', p_attestation_id, v_already_rev;
    END IF;

    -- Validate admin role on signer.
    SELECT role INTO v_user_role FROM AppUser WHERE user_id = p_signed_by;
    IF v_user_role IS NULL THEN
        RAISE EXCEPTION 'AppUser % not found', p_signed_by
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_user_role <> 'admin' THEN
        RAISE EXCEPTION
            'Federation revocation requires admin role (signer % has role %)',
            p_signed_by, v_user_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- 2026-09-24: an admin whose account is DEACTIVATED held this authority as fully as a
    -- live one. uc9_complete_recovery and uc_pseudonymize_individual refused a deactivated
    -- actor; the five procedures below checked the role alone.
    IF NOT (SELECT is_active FROM AppUser WHERE user_id = p_signed_by) THEN
        RAISE EXCEPTION 'uc10_revoke_attestation: user % is not an active account', p_signed_by
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- The schema's revocation_consistency CHECK enforces the 8-char
    -- reason floor; we let the constraint surface the readable error.
    UPDATE AgencyTrustAttestation
       SET revocation_date   = CURRENT_TIMESTAMP,
           revocation_reason = p_revocation_reason
     WHERE attestation_id = p_attestation_id;

    RAISE NOTICE 'uc10_revoke_attestation: revoked attestation %', p_attestation_id;
END$$;

COMMENT ON PROCEDURE uc10_revoke_attestation(INTEGER, VARCHAR, INTEGER) IS
  'R11-3 / M2-8. Revokes an active federation attestation. Per-attesting-agency '
  'advisory lock for C9. Admin role required. One-way revocation enforced by '
  'enforce_attestation_immutability trigger. Forward-looking — past '
  'VerificationEvent rows survive. See docs/design/federation.md.';

-- ----------------------------------------------------------------------------
-- uc11_close_epoch (R10-1 / M2-1)
--
-- Closes a ZK-SNARK epoch: snapshots the active-token set, computes
-- per-token leaf hashes, builds a Merkle commitment, writes
-- TokenStateEpoch + TokenStateEpochLeaf rows. The Merkle root is the
-- cryptographic commitment that subsequent ZK proofs prove membership
-- in. Once written, the epoch is immutable (enforce_epoch_immutability
-- trigger); future verification reads the merkle_root and consults
-- valid_until for boundary check.
--
-- C9: per-epoch-id advisory lock (6th catalog entry). Conceptually the
-- "epoch_id" is the next-to-be-created SERIAL, so we lock on a known
-- key tied to admin operations on the table. We use the table name as
-- the lock domain since concurrent epoch-closures would race on the
-- INSERT and produce gapped epoch_id values.
--
-- The actual Merkle root and per-leaf inclusion paths are pre-computed
-- by the Python helper polaris_web/zk.py (which itself shells out to
-- the polaris_zk Rust binary or computes them directly using SHA3-256
-- for the schema-level commitment). They are passed in as arguments —
-- same posture as close_anchor_batch.
--
-- v1 scope: validity predicates (ACTIVE status, has-context-permission,
-- not-revoked) are checked at epoch-commitment time by the caller. The
-- procedure does NOT re-validate; it trusts the caller's filtered token
-- list. This is the B3 hybrid contract.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE uc11_close_epoch(
    p_merkle_root      VARCHAR(128),
    p_valid_until      TIMESTAMP,
    p_closed_by        INTEGER,
    -- token_leaves: JSON array of objects [{"token_id": int, "leaf_hash": hex, "proof_path": [...]}, ...]
    p_token_leaves     JSONB
)
LANGUAGE plpgsql
-- SECURITY DEFINER (2026-09-25): the one door into TokenStateEpoch and TokenStateEpochLeaf.
-- The application role held INSERT on both, so it could write an epoch this procedure would
-- refuse (below the anonymity floor, signed by a non-admin, or claiming a committed_count its
-- leaves do not have) and the verifier would read that count as the anonymity set. The role
-- loses INSERT (09_grants.sql) and this runs with the owner's rights. The actor is
-- authenticated by parameter, never by current_user; search_path is pinned.
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_floor           INTEGER;
    v_new_epoch_id  INTEGER;
    v_count         INTEGER;
    v_user_role     TEXT;
    v_leaf          JSONB;
BEGIN
    -- C9: per-procedure advisory lock — serializes epoch closures (otherwise
    -- two concurrent calls would race on the INSERT).
    PERFORM pg_advisory_xact_lock(
        hashtext('polaris.zk.close-epoch'));

    -- Validate admin role.
    SELECT role INTO v_user_role FROM AppUser WHERE user_id = p_closed_by;
    IF v_user_role IS NULL THEN
        RAISE EXCEPTION 'AppUser % not found', p_closed_by
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_user_role <> 'admin' THEN
        RAISE EXCEPTION
            'Epoch closure requires admin role (signer % has role %)',
            p_closed_by, v_user_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- 2026-09-24: an admin whose account is DEACTIVATED held this authority as fully as a
    -- live one. uc9_complete_recovery and uc_pseudonymize_individual refused a deactivated
    -- actor; the five procedures below checked the role alone.
    IF NOT (SELECT is_active FROM AppUser WHERE user_id = p_closed_by) THEN
        RAISE EXCEPTION 'uc11_close_epoch: user % is not an active account', p_closed_by
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Count leaves.
    SELECT jsonb_array_length(p_token_leaves) INTO v_count;
    IF v_count IS NULL OR v_count = 0 THEN
        RAISE EXCEPTION
            'Cannot close an empty epoch (zero valid tokens to commit)'
            USING ERRCODE = 'no_data_found';
    END IF;
    IF v_count > 10000 THEN
        RAISE EXCEPTION
            'Epoch size (%) exceeds cap of 10000; split into multiple epochs', v_count;
    END IF;

    -- 2026-09-25: the minimum anonymity set. A membership proof hides which member of the epoch
    -- is proving, so an epoch of k members hides a holder among k, and an epoch of one hides
    -- nobody: the "bounded" presentation collapses to an identified one while still being called
    -- private. Until this line an epoch of one closed. Below the floor the epoch is REFUSED, not
    -- closed smaller: the authority waits for members or lengthens its cadence
    -- (docs/design/epoch-cadence.md). Epochs are not merged. The floor is the database setting
    -- polaris.min_epoch_anonymity_set, 20 when unset; the notional sample data sets 1 and says so.
    v_floor := COALESCE(NULLIF(polaris_database_setting('polaris.min_epoch_anonymity_set'), '')::INTEGER, 20);
    IF v_count < v_floor THEN
        RAISE EXCEPTION
            'uc11_close_epoch: % member(s) is below the minimum anonymity set of %: an epoch this small identifies its members by elimination. Wait for more members or lengthen the cadence.',
            v_count, v_floor
            USING ERRCODE = 'check_violation';
    END IF;

    -- Create the epoch row. The CHECK constraints enforce hex format,
    -- valid_until > valid_from, count cap.
    INSERT INTO TokenStateEpoch
        (merkle_root, valid_until, committed_count, closed_by_user_id)
    VALUES (p_merkle_root, p_valid_until, v_count, p_closed_by)
    RETURNING epoch_id INTO v_new_epoch_id;

    -- Write per-leaf rows. Iterate over the JSON array.
    FOR v_leaf IN SELECT * FROM jsonb_array_elements(p_token_leaves)
    LOOP
        INSERT INTO TokenStateEpochLeaf
            (epoch_id, token_id, leaf_hash, proof_path)
        VALUES (
            v_new_epoch_id,
            (v_leaf ->> 'token_id')::INTEGER,
            v_leaf ->> 'leaf_hash',
            v_leaf -> 'proof_path'
        );
    END LOOP;

    RAISE NOTICE 'uc11_close_epoch: created epoch_id=%, % leaves, valid_until=%',
        v_new_epoch_id, v_count, p_valid_until;
END$$;

COMMENT ON PROCEDURE uc11_close_epoch(VARCHAR, TIMESTAMP, INTEGER, JSONB) IS
  'R10-1 / M2-1. Closes a ZK-SNARK epoch with pre-computed Merkle root + '
  'per-leaf proof paths. Admin-only. Per-procedure advisory lock (6th catalog '
  'entry) prevents concurrent epoch closures. Hard cap: 10000 leaves. '
  'See docs/design/zk-snark.md.';

-- ----------------------------------------------------------------------------
-- uc12_record_duress (R11-5 / M2-10 / v8.24)
--
-- Records a detected duress event. Called from the verification flow
-- (verifications_new in app.py) after constant-time hash comparison of
-- the holder's typed duress code against IdentityToken.duress_code_hash
-- has matched. The actual hash comparison happens in Python via
-- werkzeug.security.check_password_hash; this procedure is just the
-- audit-of-record write.
--
-- No advisory lock — DuressEvent rows do not contend (each row is
-- independent, append-only, no per-entity coordination needed).
--
-- The coercer-visible verification flow continues normally; this
-- procedure writes the SILENT alert that operators/auditors see via
-- the /duress dashboard or direct SQL queries against DuressEvent.
-- R6 audit refinement: the operator-visible /verifications list does
-- NOT join to DuressEvent — only auditors with explicit access see
-- duress events.
-- ----------------------------------------------------------------------------
-- 1.0.0-rc.42: SECURITY DEFINER. This routine enforces a rule by READING a table that row-level
-- security filters for an operator bound to one authority, and under that binding the rows
-- it had to see were invisible to it: the rule held only for unbound operators. As the owner
-- it sees every row; the routes that reach it ask the operator's binding themselves.
CREATE OR REPLACE PROCEDURE uc12_record_duress(
    p_token_id              INTEGER,
    p_context_id            INTEGER,
    p_requesting_agency_id  INTEGER,
    p_oob_channel           VARCHAR(40) DEFAULT 'AUDIT_TABLE'
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    -- Validate that the token actually has a duress_code_hash enrolled.
    -- If the caller invoked this procedure for a token that hasn't enrolled
    -- duress, that's a programming error — fail loudly rather than write a
    -- nonsensical row.
    IF NOT EXISTS (
        SELECT 1 FROM IdentityToken
         WHERE token_id = p_token_id
           AND duress_code_hash IS NOT NULL
    ) THEN
        RAISE EXCEPTION
            'Token % has no duress code enrolled; cannot record duress event',
            p_token_id
            USING ERRCODE = 'no_data_found';
    END IF;

    INSERT INTO DuressEvent
        (token_id, context_id, requesting_agency_id, oob_channel)
    VALUES
        (p_token_id, p_context_id, p_requesting_agency_id, p_oob_channel);

    -- Server-side log (the operator's stderr is one of the v1 OOB channels;
    -- production would wire SMS/Slack/SIEM via oob_channel dispatching).
    RAISE NOTICE 'DURESS DETECTED: token_id=%, context_id=%, requesting_agency=%, channel=%',
        p_token_id, p_context_id, p_requesting_agency_id, p_oob_channel;
END$$;

COMMENT ON PROCEDURE uc12_record_duress(INTEGER, INTEGER, INTEGER, VARCHAR) IS
  'R11-5 / M2-10. Records a detected duress event in DuressEvent (8th audit-of-'
  'record). Called by verifications_new after constant-time hash match. NO '
  'advisory lock — DuressEvent rows do not contend. The coercer-visible flow '
  'proceeds normally; this is the silent OOB alert. See docs/design/duress-codes.md.';

-- ============================================================================
-- END OF 05_procedures.sql
-- 13 stored procedures: uc1_issue_and_activate, uc4_activate_reserve,
-- uc5_bind_device, uc6_migrate_algorithm, uc7_warrant_audit,
-- uc8_revoke_token, uc9_initiate_recovery, uc9_complete_recovery,
-- close_anchor_batch, uc10_attest_trust, uc10_revoke_attestation,
-- uc11_close_epoch, uc12_record_duress.
-- UC-2, UC-3 are expressed as queries in 07_queries.sql (no
-- procedural state changes required).
-- ============================================================================


-- ============================================================================
-- uc_archive_purge — Arc B Phase 2b · constitutional carve-out for archive-
--                    then-delete (v8.87)
--
-- Closes the deletion-from-hot question open at
-- a recorded decision (Position B, DECIDED).
--
-- This procedure is THE ONLY legitimate path through which DELETE may
-- issue against the four audit tables (TokenLifecycleEvent,
-- VerificationEvent, EnrollmentStatusEvent, AnchorBatch). The
-- reject_audit_modification() trigger checks `polaris.purge_in_progress`
-- and only honors DELETE when that GUC is set to 'TRUE' inside this
-- procedure's transaction.
--
-- Parameters:
--   p_cutoff_timestamp   — older-than threshold for the purge. Rows
--                          older than this are eligible.
--   p_archive_uri        — operator-set URI of the archive tarball that
--                          contains the rows being purged (filesystem
--                          path, S3 URL, etc.). Stored verbatim in the
--                          checkpoint.
--   p_archive_sha256     — 64-char hex SHA-256 of the archive tarball.
--                          Operator computes this from the file before
--                          calling this procedure. The trigger constraint
--                          on the checkpoint table enforces format.
--   p_actor_user_id      — AppUser.user_id of the operator authorizing.
--                          Must be present in AppUser (validated below).
--
-- Returns: the new checkpoint_id.
--
-- Pre-conditions enforced by this procedure:
--   1. Cutoff must be in the past.
--   2. SHA-256 must look like a 64-char hex string.
--   3. The actor must exist and have role='admin'.
--
-- Post-conditions guaranteed:
--   4. Rows older than the cutoff are DELETEd from the 4 audit tables.
--   5. A LifecycleArchiveCheckpoint row is appended in the SAME
--      transaction, recording the cutoff + SHA-256 + actor + per-table
--      row counts. If the procedure rolls back, both the deletions and
--      the checkpoint roll back atomically.
--   6. The `polaris.purge_in_progress` GUC is set LOCAL (transaction-
--      scoped); it cannot leak past the procedure boundary.
--
-- Constitutional note: this procedure is the audit-of-record discipline
-- (v8.20) applied to the deletion boundary. The checkpoint row IS the
-- record; the offline archive tarball at the recorded SHA-256 IS the
-- materialized referent.
-- ============================================================================

-- P1.11: p_jurisdiction is a new parameter, so the previous five-argument
-- signature must be dropped rather than replaced. CREATE OR REPLACE alone
-- would leave both versions installed, and a named-argument call would then be
-- ambiguous. DEFAULT NULL keeps every existing caller working unchanged.
DROP PROCEDURE IF EXISTS uc_archive_purge(
    timestamptz, varchar, varchar, integer, bigint);
DROP PROCEDURE IF EXISTS uc_archive_purge(
    timestamptz, varchar, varchar, integer, varchar, bigint);
DROP PROCEDURE IF EXISTS uc_archive_purge(
    timestamptz, varchar, varchar, integer, varchar, boolean, bigint);
CREATE OR REPLACE PROCEDURE uc_archive_purge(
    p_cutoff_timestamp  TIMESTAMPTZ,
    p_archive_uri       VARCHAR(512),
    p_archive_sha256    VARCHAR(64),
    p_actor_user_id     INTEGER,
    p_jurisdiction      VARCHAR(10) DEFAULT NULL,
    p_class_cutoffs     TIMESTAMPTZ[] DEFAULT NULL,
    INOUT  checkpoint_id_out  BIGINT DEFAULT NULL
)
LANGUAGE plpgsql
-- SECURITY DEFINER (v9.85): this is the ONLY legitimate DELETE path against the
-- append-only audit tables, and polaris_app no longer holds UPDATE/DELETE on
-- them (09_grants.sql). The deletes must therefore run with the procedure
-- owner's rights, not the caller's. Safe to elevate because the actor is
-- authenticated by the p_actor_user_id PARAMETER checked against AppUser.role
-- below — never via current_user/session_user — so running as the owner does
-- not weaken the admin gate. search_path is pinned so the elevated body cannot
-- be redirected to attacker-controlled objects.
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_actor_role         VARCHAR(64);
    v_lifecycle_purged   INTEGER := 0;
    v_verification_purged INTEGER := 0;
    v_enrollment_purged  INTEGER := 0;
    v_authaudit_purged   INTEGER := 0;
    v_anchorbatch_purged INTEGER := 0;
    v_attestation_purged INTEGER := 0;
    v_duress_purged      INTEGER := 0;
    v_total_purged       INTEGER := 0;
    v_class              VARCHAR(24);
    v_class_cutoff       TIMESTAMPTZ;
    -- The cutoff that actually applies to each class. In flag mode all four
    -- equal p_cutoff_timestamp; in policy mode each is the class's own
    -- retention cutoff, bounded by the archive's coverage.
    v_cut_lifecycle      TIMESTAMPTZ;
    v_cut_verification   TIMESTAMPTZ;
    v_cut_enrollment     TIMESTAMPTZ;
    v_cut_authaudit      TIMESTAMPTZ;
    v_cutoff_source      VARCHAR(6);
BEGIN
    -- 1. Validate cutoff is in the past.
    IF p_cutoff_timestamp > now() THEN
        RAISE EXCEPTION 'uc_archive_purge: cutoff_timestamp (%) is in the future; refusing.',
            p_cutoff_timestamp
            USING ERRCODE = 'check_violation';
    END IF;

    -- 1b. Reconcile the requested cutoff with the retention policy (P1.11).
    --
    -- FLAG MODE (p_class_cutoffs IS NULL, the default): one cutoff for every
    -- class. Each class this procedure deletes from has an effective
    -- retention, and a cutoff younger than any of them would delete rows still
    -- inside their window, so the procedure refuses. It refuses rather than
    -- narrowing: a purge that silently deleted less than the operator asked
    -- for is the worse failure. Absent any configured policy the resolver
    -- returns the 365-day schema floor, so this refuses a recent-history purge
    -- even on a deployment that has recorded no decision.
    --
    -- POLICY MODE (v9.235): the caller supplies one cutoff per class, in the
    -- order TOKEN_LIFECYCLE, VERIFICATION, ENROLLMENT, AUTH_AUDIT. That is
    -- what a per-class retention schedule actually means: under MINIMIZED,
    -- verification history older than two years is purgeable while the token
    -- lifecycle is held for five, and one cutoff can express only one of
    -- those. The supplied cutoffs come from the archive's manifest, so they
    -- describe rows the archive demonstrably holds, and each is still checked
    -- against the class's own retention: a cutoff inside a window is refused
    -- here exactly as in flag mode. The procedure does NOT resolve the cutoffs
    -- itself, because retention_cutoff() advances with now() and would drift
    -- past the archive between the archive run and the purge.
    --
    -- The reconciliation runs BEFORE the carve-out opens.
    IF p_class_cutoffs IS NULL THEN
        v_cutoff_source := 'FLAG';
        FOR v_class, v_class_cutoff IN
            SELECT c, retention_cutoff(c, p_jurisdiction)
              FROM unnest(ARRAY['TOKEN_LIFECYCLE','VERIFICATION',
                                'ENROLLMENT','AUTH_AUDIT']::VARCHAR(24)[]) AS c
        LOOP
            IF p_cutoff_timestamp > v_class_cutoff THEN
                RAISE EXCEPTION
                    'uc_archive_purge: cutoff % is inside the retention window for % '
                    '(% days, purgeable only before %). Set a shorter retention with '
                    'uc_apply_retention_template, purge at an older cutoff, or purge '
                    'from an archive taken with --from-policy.',
                    p_cutoff_timestamp, v_class,
                    retention_days_for(v_class, p_jurisdiction), v_class_cutoff
                    USING ERRCODE = 'check_violation';
            END IF;
        END LOOP;
        v_cut_lifecycle    := p_cutoff_timestamp;
        v_cut_verification := p_cutoff_timestamp;
        v_cut_enrollment   := p_cutoff_timestamp;
        v_cut_authaudit    := p_cutoff_timestamp;
    ELSE
        v_cutoff_source := 'POLICY';
        IF array_length(p_class_cutoffs, 1) IS DISTINCT FROM 4
           OR array_position(p_class_cutoffs, NULL) IS NOT NULL THEN
            RAISE EXCEPTION
                'uc_archive_purge: p_class_cutoffs must hold exactly four non-null '
                'timestamps, ordered TOKEN_LIFECYCLE, VERIFICATION, ENROLLMENT, '
                'AUTH_AUDIT; got %.', p_class_cutoffs
                USING ERRCODE = 'check_violation';
        END IF;

        v_cut_lifecycle    := p_class_cutoffs[1];
        v_cut_verification := p_class_cutoffs[2];
        v_cut_enrollment   := p_class_cutoffs[3];
        v_cut_authaudit    := p_class_cutoffs[4];

        FOR v_class, v_class_cutoff IN
            SELECT c.class, c.cut FROM (VALUES
                ('TOKEN_LIFECYCLE'::VARCHAR(24), v_cut_lifecycle),
                ('VERIFICATION',                 v_cut_verification),
                ('ENROLLMENT',                   v_cut_enrollment),
                ('AUTH_AUDIT',                   v_cut_authaudit)
            ) AS c(class, cut)
        LOOP
            IF v_class_cutoff > now() THEN
                RAISE EXCEPTION
                    'uc_archive_purge: the cutoff for % (%) is in the future; refusing.',
                    v_class, v_class_cutoff
                    USING ERRCODE = 'check_violation';
            END IF;
            IF v_class_cutoff > retention_cutoff(v_class, p_jurisdiction) THEN
                RAISE EXCEPTION
                    'uc_archive_purge: the cutoff for % (%) is inside its retention '
                    'window (% days, purgeable only before %). The archive was taken '
                    'against a longer-lived policy than the one in force; re-archive '
                    'and purge from that.',
                    v_class, v_class_cutoff,
                    retention_days_for(v_class, p_jurisdiction),
                    retention_cutoff(v_class, p_jurisdiction)
                    USING ERRCODE = 'check_violation';
            END IF;
            IF p_cutoff_timestamp > v_class_cutoff THEN
                RAISE EXCEPTION
                    'uc_archive_purge: the scalar cutoff % is newer than the cutoff for '
                    '% (%). The manifest scalar must be the oldest of the per-class '
                    'cutoffs, so that a reader ignoring them cannot over-delete.',
                    p_cutoff_timestamp, v_class, v_class_cutoff
                    USING ERRCODE = 'check_violation';
            END IF;
        END LOOP;
    END IF;

    -- 2. Validate SHA-256 format.
    IF p_archive_sha256 IS NULL OR length(p_archive_sha256) <> 64
       OR p_archive_sha256 !~ '^[0-9a-fA-F]{64}$' THEN
        RAISE EXCEPTION 'uc_archive_purge: archive_sha256 must be 64 hex chars; got %',
            p_archive_sha256
            USING ERRCODE = 'check_violation';
    END IF;

    -- 3. Validate actor is admin (the procedure is admin-only).
    SELECT role INTO v_actor_role FROM AppUser WHERE user_id = p_actor_user_id;
    IF v_actor_role IS NULL THEN
        RAISE EXCEPTION 'uc_archive_purge: actor_user_id (%) does not exist.',
            p_actor_user_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF v_actor_role <> 'admin' THEN
        RAISE EXCEPTION 'uc_archive_purge: actor_user_id (%) has role %, must be admin.',
            p_actor_user_id, v_actor_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- 2026-09-24: an admin whose account is DEACTIVATED held this authority as fully as a
    -- live one. uc9_complete_recovery and uc_pseudonymize_individual refused a deactivated
    -- actor; the five procedures below checked the role alone.
    IF NOT (SELECT is_active FROM AppUser WHERE user_id = p_actor_user_id) THEN
        RAISE EXCEPTION 'uc_archive_purge: user % is not an active account', p_actor_user_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- 4. Open the carve-out. SET LOCAL is transaction-scoped; it
    --    cannot leak past COMMIT/ROLLBACK.
    SET LOCAL polaris.purge_in_progress = 'TRUE';

    -- 5. Issue the deletes. ORDER MATTERS for referential integrity:
    --    delete leaves before epochs (if Phase 2.5 ever extends purge
    --    to TokenStateEpoch); delete event tables in any order since
    --    they reference IdentityToken which is not purged.

    DELETE FROM TokenLifecycleEvent
        WHERE event_timestamp < v_cut_lifecycle;
    GET DIAGNOSTICS v_lifecycle_purged = ROW_COUNT;

    DELETE FROM VerificationEvent
        WHERE event_timestamp < v_cut_verification;
    GET DIAGNOSTICS v_verification_purged = ROW_COUNT;

    DELETE FROM EnrollmentStatusEvent
        WHERE event_timestamp < v_cut_enrollment;
    GET DIAGNOSTICS v_enrollment_purged = ROW_COUNT;

    DELETE FROM AuthAuditLog
        WHERE event_timestamp < v_cut_authaudit;
    GET DIAGNOSTICS v_authaudit_purged = ROW_COUNT;

    -- The hourly activity rollups go with the hours they count (lab/strategy/009, step 4): what
    -- is pending is folded first, then the hours wholly before each cutoff are deleted. The daily
    -- rollups stay: they are the system's statistics, and say nothing finer than a day.
    PERFORM pg_advisory_xact_lock(hashtext('polaris.activity.fold'));
    PERFORM uc_fold_activity_rollups();
    DELETE FROM VerificationRollup WHERE bucket < date_trunc('hour', v_cut_verification);
    DELETE FROM LifecycleRollup    WHERE bucket < date_trunc('hour', v_cut_lifecycle);

    -- AnchorBatch is intentionally excluded from v8.87 Phase 2b
    -- because BlockchainAnchor.batch_id holds an FK reference;
    -- cleanly handling the cascade requires either NULLing the
    -- per-token anchor's batch_id (preserving the row but
    -- disconnecting the batch reference) or purging both together.
    -- Phase 2c will resolve this. AnchorBatch is low-volume (one
    -- row per algorithm-batch, not per token) so the storage
    -- pressure that motivated Phase 2b doesn't accrue here in any
    -- case. The checkpoint column is preserved for forward-compat.
    v_anchorbatch_purged := 0;

    -- AgencyTrustAttestation has its own enforce_attestation_immutability
    -- trigger (separate from reject_audit_modification); DuressEvent has
    -- its own enforce_duress_event_immutability. Both are deliberately
    -- strict and the v8.87 GUC carve-out does NOT apply to them. They
    -- stay out of Phase 2b's purge surface; Phase 2c can extend the
    -- carve-out pattern to their triggers if/when needed. For now,
    -- federation attestations and duress events stay in hot forever
    -- (operationally fine — both are low-volume audit-class).
    v_attestation_purged := 0;
    v_duress_purged := 0;

    v_total_purged := v_lifecycle_purged + v_verification_purged
                    + v_enrollment_purged + v_authaudit_purged
                    + v_anchorbatch_purged + v_attestation_purged
                    + v_duress_purged;

    -- 6. Write the checkpoint row. SAME transaction, so atomic
    --    with the deletes.
    INSERT INTO LifecycleArchiveCheckpoint (
        cutoff_timestamp,
        archive_uri,
        archive_sha256,
        actor_user_id,
        rows_purged_lifecycle,
        rows_purged_verification,
        rows_purged_enrollment,
        rows_purged_authaudit,
        rows_purged_anchorbatch,
        rows_purged_attestation,
        rows_purged_duress,
        rows_purged_total,
        cutoff_source,
        jurisdiction,
        cutoff_lifecycle,
        cutoff_verification,
        cutoff_enrollment,
        cutoff_authaudit
    ) VALUES (
        p_cutoff_timestamp,
        p_archive_uri,
        lower(p_archive_sha256),
        p_actor_user_id,
        v_lifecycle_purged,
        v_verification_purged,
        v_enrollment_purged,
        v_authaudit_purged,
        v_anchorbatch_purged,
        v_attestation_purged,
        v_duress_purged,
        v_total_purged,
        v_cutoff_source,
        p_jurisdiction,
        v_cut_lifecycle,
        v_cut_verification,
        v_cut_enrollment,
        v_cut_authaudit
    )
    RETURNING checkpoint_id INTO checkpoint_id_out;

    -- The GUC evaporates at transaction end; no explicit reset needed.
END;
$$;

COMMENT ON PROCEDURE uc_archive_purge IS
    'Arc B Phase 2b constitutional carve-out (v8.87). The ONLY legitimate '
    'path for DELETE against audit tables. Enforces: cutoff-in-past + '
    'SHA-256 format + admin-role actor. Writes LifecycleArchiveCheckpoint '
    'in the same transaction. Reference: a recorded decision.';


-- ============================================================================
-- uc_pseudonymize_individual (v9.125): the right-to-erasure mechanism.
--
-- Polaris cannot DELETE a holder (C1 is non-negotiable; see PRIVACY.md "Right
-- to erasure (limited)"). The supported erasure is to pseudonymize the holder's
-- legal_name: the Individual row stays (so the audit trail and token bindings
-- that reference individual_id remain whole and non-repudiable), the plaintext
-- name is replaced by a deterministic 'PSEUDONYMIZED-<id>' marker, and the act
-- is recorded in the append-only IndividualErasureEvent.
--
-- This is NOT SECURITY DEFINER: polaris_app legitimately holds UPDATE on the
-- mutable Individual table and INSERT on the append-only event table, so no
-- elevation is needed (unlike uc_archive_purge, which DELETEs append-only rows
-- polaris_app cannot touch). The actor is still authenticated by parameter and
-- must be an admin, as defense in depth. The procedure issues NO DELETE — it
-- cannot be a covert deletion path.
-- ============================================================================
-- In order: (1) the individual must exist; (2) the actor must exist, be an admin, AND be active
-- (a deactivated admin account must not be able to erase); (3) a non-empty reason is required
-- (the legal or policy basis); (4) refuse to double-erase by the AUTHORITATIVE log, not the current
-- name: legal_name has no format constraint beyond non-empty, so a holder whose real name equals the
-- pseudonym template must not be refused a first, legitimate erasure; (5) pseudonymize the name (a
-- legitimate UPDATE on the mutable Individual); (6) record the act in the append-only erasure log
-- (who, when and why, NOT what), with no RAISE NOTICE, which would write id, actor and reason to a
-- less-controlled sink. The body is byte for byte what the migrations install, so a deploy's
-- --sync-objects rewrites nothing (scripts/test_sync_objects_parity.py).
CREATE OR REPLACE PROCEDURE uc_pseudonymize_individual(
    p_individual_id   INTEGER,
    p_actor_user_id   INTEGER,
    p_reason          VARCHAR(200)
)
LANGUAGE plpgsql
-- SECURITY DEFINER (2026-09-25): the one door into IndividualErasureEvent. With INSERT the
-- application role could record an erasure that never happened, naming any actor, in a log that
-- cannot be corrected (append-only). Individual carries no row-level security, so running as the
-- owner widens nothing this procedure reads; the actor is authenticated by parameter.
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_actor_role   VARCHAR(64);
    v_actor_active BOOLEAN;
    v_current_name VARCHAR(200);
    v_already      INTEGER;
    v_pseudonym    VARCHAR(200) := 'PSEUDONYMIZED-' || p_individual_id;
BEGIN
    SELECT legal_name INTO v_current_name
        FROM Individual WHERE individual_id = p_individual_id;
    IF v_current_name IS NULL THEN
        RAISE EXCEPTION 'uc_pseudonymize_individual: individual_id (%) does not exist.',
            p_individual_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    SELECT role, is_active INTO v_actor_role, v_actor_active
        FROM AppUser WHERE user_id = p_actor_user_id;
    IF v_actor_role IS NULL THEN
        RAISE EXCEPTION 'uc_pseudonymize_individual: actor_user_id (%) does not exist.',
            p_actor_user_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF v_actor_role <> 'admin' THEN
        RAISE EXCEPTION 'uc_pseudonymize_individual: actor_user_id (%) has role %, must be admin.',
            p_actor_user_id, v_actor_role
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF v_actor_active IS NOT TRUE THEN
        RAISE EXCEPTION 'uc_pseudonymize_individual: actor_user_id (%) is not an active account.',
            p_actor_user_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF p_reason IS NULL OR char_length(trim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'uc_pseudonymize_individual: a non-empty reason is required.'
            USING ERRCODE = 'check_violation';
    END IF;

    -- Refuse to double-erase by consulting the AUTHORITATIVE log, not the name
    -- (legal_name has no format constraint beyond non-empty).
    SELECT count(*) INTO v_already
        FROM IndividualErasureEvent WHERE individual_id = p_individual_id;
    IF v_already > 0 THEN
        RAISE EXCEPTION 'uc_pseudonymize_individual: individual_id (%) is already pseudonymized (% prior record(s)).',
            p_individual_id, v_already
            USING ERRCODE = 'check_violation';
    END IF;

    UPDATE Individual
        SET legal_name = v_pseudonym
        WHERE individual_id = p_individual_id;

    -- No RAISE NOTICE: the IndividualErasureEvent row is the authoritative
    -- record; re-emitting it to the server log is an uncontrolled sink.
    INSERT INTO IndividualErasureEvent
        (individual_id, pseudonym_assigned, erased_by_user_id, reason)
    VALUES
        (p_individual_id, v_pseudonym, p_actor_user_id, trim(p_reason));
END$$;

COMMENT ON PROCEDURE uc_pseudonymize_individual IS
    'v9.125 right-to-erasure mechanism (PRIVACY.md). Pseudonymizes '
    'Individual.legal_name to PSEUDONYMIZED-<id> and records the act in the '
    'append-only IndividualErasureEvent. Admin-gated by parameter; issues no '
    'DELETE; the row and all audit/token references survive (non-repudiation).';

-- ============================================================================
-- Retention engine (roadmap P1.11)
--
-- retention_cutoff() answers one question: what is the newest timestamp whose
-- rows this deployment is permitted to purge, for a given class? Everything
-- else in the chain reads that answer. polaris-archive.sh uses it to choose a
-- cutoff, and uc_archive_purge refuses any cutoff younger than it.
--
-- Resolution order: the jurisdiction-scoped effective policy, then the
-- deployment default (jurisdiction IS NULL), then the schema floor. There is
-- always an answer, and the answer is never younger than 365 days, so a
-- deployment that has recorded no decision at all still cannot purge a recent
-- audit row.
-- ============================================================================
-- The final 365 is the schema floor, when nothing is configured at all. The body is byte for byte what
-- the migrations install, so a deploy's --sync-objects rewrites nothing.
CREATE OR REPLACE FUNCTION retention_days_for(
    p_table_class  VARCHAR(24),
    p_jurisdiction VARCHAR(10) DEFAULT NULL
)
RETURNS INTEGER
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT COALESCE(
        (SELECT rp.retention_days
           FROM RetentionPolicy rp
          WHERE rp.table_class = p_table_class
            AND rp.jurisdiction IS NOT DISTINCT FROM p_jurisdiction
            AND rp.superseded_at IS NULL
          ORDER BY rp.effective_from DESC
          LIMIT 1),
        (SELECT rp.retention_days
           FROM RetentionPolicy rp
          WHERE rp.table_class = p_table_class
            AND rp.jurisdiction IS NULL
            AND rp.superseded_at IS NULL
          ORDER BY rp.effective_from DESC
          LIMIT 1),
        365
    );
$$;

COMMENT ON FUNCTION retention_days_for IS
    'How many days rows of this class are kept: the jurisdiction-scoped '
    'effective policy, else the deployment default, else the 365-day schema '
    'floor. Never returns NULL and never returns below the floor.';

CREATE OR REPLACE FUNCTION retention_cutoff(
    p_table_class  VARCHAR(24),
    p_jurisdiction VARCHAR(10) DEFAULT NULL
)
RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE
SET timezone = 'UTC'
SET search_path = public, pg_temp
AS $$
    SELECT now() - make_interval(days => retention_days_for(p_table_class, p_jurisdiction));
$$;

COMMENT ON FUNCTION retention_cutoff IS
    'The newest timestamp whose rows may be purged for this class: now() minus '
    'the effective retention. A row younger than this is inside the retention '
    'window and uc_archive_purge refuses to delete it.';

-- ----------------------------------------------------------------------------
-- uc_apply_retention_template — adopt a named profile for a jurisdiction.
--
-- Two profiles ship. Both are ENGINEERING DEFAULTS, not legal determinations:
-- what a jurisdiction actually requires comes from its counsel, and choosing
-- it is one of the operator decisions in docs/PRODUCTION-READINESS.md. The
-- templates exist so that a deployment starts from a stated, justified number
-- rather than from whatever someone types into a script.
--
--   STANDARD-5Y  five years for every class. The floor the operator runbook
--                has documented since the archive chain shipped, applied
--                uniformly. The shipped default.
--   MINIMIZED    five years for the civic record (token lifecycle, enrolment)
--                and two for the two classes that are both highest-volume and
--                most privacy-sensitive (verification events, operator
--                authentication). Data minimisation where it costs the least.
--
-- Applying a template supersedes the current effective rows for that
-- jurisdiction and appends new ones. Nothing is edited or deleted.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE uc_apply_retention_template(
    p_template       VARCHAR(24),
    p_jurisdiction   VARCHAR(10),
    p_actor_user_id  INTEGER
)
LANGUAGE plpgsql
-- SECURITY DEFINER for the same reason uc_archive_purge is: superseding a
-- policy is an UPDATE on an append-only table, and polaris_app is revoked
-- UPDATE there (09_grants.sql). The admin gate is the p_actor_user_id
-- parameter checked against AppUser.role below, never current_user, so
-- running as the owner does not weaken it. search_path is pinned so the
-- elevated body cannot be redirected.
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_role      VARCHAR(20);
    v_class     VARCHAR(24);
    v_days      INTEGER;
    v_reason    TEXT;
    v_applied   INTEGER := 0;
BEGIN
    IF p_template NOT IN ('STANDARD-5Y', 'MINIMIZED') THEN
        RAISE EXCEPTION 'uc_apply_retention_template: unknown template %; expected STANDARD-5Y or MINIMIZED',
            p_template USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT role INTO v_role FROM AppUser WHERE user_id = p_actor_user_id;
    IF v_role IS NULL THEN
        RAISE EXCEPTION 'uc_apply_retention_template: actor_user_id (%) does not exist.',
            p_actor_user_id USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF v_role <> 'admin' THEN
        RAISE EXCEPTION 'uc_apply_retention_template: actor_user_id (%) has role %, must be admin.',
            p_actor_user_id, v_role USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- 2026-09-24: an admin whose account is DEACTIVATED held this authority as fully as a
    -- live one. uc9_complete_recovery and uc_pseudonymize_individual refused a deactivated
    -- actor; the five procedures below checked the role alone.
    IF NOT (SELECT is_active FROM AppUser WHERE user_id = p_actor_user_id) THEN
        RAISE EXCEPTION 'uc_apply_retention_template: user % is not an active account', p_actor_user_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Supersede whatever is effective for this jurisdiction, then append.
    FOR v_class, v_days, v_reason IN
        SELECT t.class, t.days, t.reason
          FROM (VALUES
            ('TOKEN_LIFECYCLE', CASE WHEN p_template = 'MINIMIZED' THEN 1825 ELSE 1825 END,
             'Template ' || p_template || ': the token''s own history is the civic record and is kept five years.'),
            ('ENROLLMENT',      CASE WHEN p_template = 'MINIMIZED' THEN 1825 ELSE 1825 END,
             'Template ' || p_template || ': enrolment status is the civic record and is kept five years.'),
            ('VERIFICATION',    CASE WHEN p_template = 'MINIMIZED' THEN 730  ELSE 1825 END,
             'Template ' || p_template || ': verification events are the most privacy-sensitive class; this is an engineering default, not a legal determination.'),
            ('AUTH_AUDIT',      CASE WHEN p_template = 'MINIMIZED' THEN 730  ELSE 1825 END,
             'Template ' || p_template || ': operator authentication events; this is an engineering default, not a legal determination.')
          ) AS t(class, days, reason)
    LOOP
        UPDATE RetentionPolicy
           SET superseded_at = now()
         WHERE table_class = v_class
           AND jurisdiction IS NOT DISTINCT FROM p_jurisdiction
           AND superseded_at IS NULL;

        INSERT INTO RetentionPolicy
            (table_class, jurisdiction, retention_days, justification, set_by_user_id)
        VALUES
            (v_class, p_jurisdiction, v_days, v_reason, p_actor_user_id);

        v_applied := v_applied + 1;
    END LOOP;

    RAISE NOTICE 'uc_apply_retention_template: % applied to % class(es) for jurisdiction %',
        p_template, v_applied, COALESCE(p_jurisdiction, '(deployment default)');
END;
$$;

-- 2026-09-25. The single-decision half of `polaris retention-set`, as a procedure. The CLI
-- superseded the current decision with a direct UPDATE, and the application role is refused
-- UPDATE on RetentionPolicy on purpose (09_grants.sql: superseding without the record of who
-- did it is what the grant exists to stop). The CLI connects as polaris_app, so the command
-- failed with "permission denied" in every deployment and passed its tests, which connect as
-- the owner. This does the supersede and the insert as the owner, after the same actor checks
-- the template procedure makes.
CREATE OR REPLACE PROCEDURE uc_set_retention_policy(
    p_table_class    VARCHAR(24),
    p_jurisdiction   VARCHAR(10),
    p_days           INTEGER,
    p_justification  TEXT,
    p_actor_user_id  INTEGER,
    INOUT p_policy_id INTEGER DEFAULT NULL,
    INOUT p_superseded INTEGER DEFAULT NULL
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_role    VARCHAR(20);
    v_active  BOOLEAN;
BEGIN
    SELECT role, is_active INTO v_role, v_active FROM AppUser WHERE user_id = p_actor_user_id;
    IF v_role IS NULL THEN
        RAISE EXCEPTION 'uc_set_retention_policy: actor_user_id (%) does not exist.',
            p_actor_user_id USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF v_role <> 'admin' THEN
        RAISE EXCEPTION 'uc_set_retention_policy: actor_user_id (%) has role %, must be admin.',
            p_actor_user_id, v_role USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT v_active THEN
        RAISE EXCEPTION 'uc_set_retention_policy: user % is not an active account', p_actor_user_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    UPDATE RetentionPolicy
       SET superseded_at = now()
     WHERE table_class = p_table_class
       AND jurisdiction IS NOT DISTINCT FROM p_jurisdiction
       AND superseded_at IS NULL;
    GET DIAGNOSTICS p_superseded = ROW_COUNT;

    INSERT INTO RetentionPolicy (table_class, jurisdiction, retention_days, justification, set_by_user_id)
    VALUES (p_table_class, p_jurisdiction, p_days, p_justification, p_actor_user_id)
    RETURNING policy_id INTO p_policy_id;
END $$;


COMMENT ON PROCEDURE uc_apply_retention_template IS
    'Adopt a named retention profile (STANDARD-5Y or MINIMIZED) for a '
    'jurisdiction, or for the deployment default when the jurisdiction is '
    'NULL. Admin only. Supersedes the current effective rows and appends new '
    'ones; nothing is edited or deleted. Both templates are engineering '
    'defaults, not legal determinations.';

-- 1.0.0-rc.40: SECURITY DEFINER. TokenLifecycleEvent is written by this and three other
-- routines only, and polaris_app no longer holds INSERT on it, so the application role cannot
-- append a lifecycle event nothing did. Running as the owner bypasses row-level security: the
-- routes that call this ask the operator's binding themselves (check 323 holds them to it).
CREATE OR REPLACE PROCEDURE uc_bulk_issue(p_batch_id INTEGER, INOUT p_rows_issued INTEGER DEFAULT NULL)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_agency INTEGER; v_algo INTEGER; v_auth VARCHAR(20); v_n INTEGER;
BEGIN
    SELECT issuing_agency_id, algorithm_id INTO v_agency, v_algo
      FROM BulkEnrollmentBatch WHERE batch_id = p_batch_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'uc_bulk_issue: batch % does not exist', p_batch_id; END IF;
    IF EXISTS (SELECT 1 FROM BulkEnrollmentBatch WHERE batch_id = p_batch_id AND issued_at IS NOT NULL) THEN
        RAISE EXCEPTION 'uc_bulk_issue: batch % was already issued', p_batch_id USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- the same authorization uc1 checks, once for the batch (one agency, one algorithm)
    SELECT authorization_type INTO v_auth FROM AgencyAlgorithmAuth
     WHERE agency_id = v_agency AND algorithm_id = v_algo;
    IF NOT FOUND OR v_auth NOT IN ('ISSUE','BOTH') THEN
        RAISE EXCEPTION 'uc_bulk_issue: agency % is not authorized to issue under algorithm %', v_agency, v_algo
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM 1 FROM CryptographicAlgorithm WHERE algorithm_id = v_algo
       AND (deprecation_date IS NULL OR deprecation_date > CURRENT_TIMESTAMP);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'uc_bulk_issue: algorithm % is deprecated; cannot issue under it', v_algo
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT count(*) INTO v_n FROM BulkEnrollmentStaging WHERE batch_id = p_batch_id;
    IF v_n = 0 THEN RAISE EXCEPTION 'uc_bulk_issue: batch % has no staged rows', p_batch_id; END IF;

    -- Pre-assign the primary keys so the multi-table inserts correlate set-based.
    -- A staged individual_id LEFT NULL is a new person (first enrollment): it gets
    -- a fresh id and a new Individual row. A staged individual_id SET correlates the
    -- row to an existing person (a re-card of someone whose prior token is no longer
    -- active): it keeps its id and inserts no duplicate Individual. C3
    -- (uq_one_active_per_person) is what enforces "no longer active" -- a re-card of
    -- someone who still holds an active token fails at activation and rolls the batch
    -- back, exactly as two staged rows for one person do.
    UPDATE BulkEnrollmentStaging
       SET individual_id = COALESCE(individual_id, nextval(pg_get_serial_sequence('individual','individual_id')))
     WHERE batch_id = p_batch_id;
    INSERT INTO Individual (individual_id, legal_name, date_of_birth, jurisdiction)
      SELECT individual_id, legal_name, date_of_birth, jurisdiction FROM BulkEnrollmentStaging s
       WHERE batch_id = p_batch_id
         AND NOT EXISTS (SELECT 1 FROM Individual i WHERE i.individual_id = s.individual_id);
    -- (the AFTER-INSERT trigger seeds a NOT_ENROLLED EnrollmentStatusEvent per NEW row;
    --  correlated rows keep the existing person's enrollment history untouched)

    UPDATE BulkEnrollmentStaging SET token_id = nextval(pg_get_serial_sequence('identitytoken','token_id'))
     WHERE batch_id = p_batch_id;
    INSERT INTO IdentityToken (token_id, token_value, physical_serial, hardware_model, biometric_binding_type,
                               individual_id, issuing_agency_id, algorithm_id, status, issued_date, expiration_date,
                               biometric_enrolled_date, enrollment_witness_agency_id, liveness_check_type)
      SELECT token_id, token_value, physical_serial, hardware_model, biometric_binding_type,
             individual_id, v_agency, v_algo, 'RESERVE', CURRENT_TIMESTAMP, (polaris_utc_date() + INTERVAL '10 years')::date,
             CURRENT_TIMESTAMP, witness_agency_id, liveness_check_type
        FROM BulkEnrollmentStaging WHERE batch_id = p_batch_id;
    -- (FKs, CHECKs, and the token_value/physical_serial UNIQUE constraints hold per row)

    -- v9.257: bulk issuance stores the REAL signature the caller staged (signed
    -- through the pqc_signing module, exactly like single issuance). It no longer
    -- fabricates a placeholder literal keyed on the token id: an unsigned staged
    -- row is REFUSED, so a mass-issued token can never claim a signature it does
    -- not have. (The deterministic-placeholder mode still stages a verifiable
    -- sha3-256 of token_value with a NULL key; only real ML-DSA-65 carries a key.)
    IF EXISTS (SELECT 1 FROM BulkEnrollmentStaging
               WHERE batch_id = p_batch_id AND signature_bytes IS NULL) THEN
        RAISE EXCEPTION 'bulk issuance requires a signature for every staged token: a row has '
                        'signature_bytes NULL. Sign each token_value through the signing module '
                        'before staging (pqc_signing.signature_with_key_for_token).'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    INSERT INTO TokenSignature (token_id, algorithm_id, signature_bytes, signing_public_key_hex)
      SELECT token_id, v_algo, signature_bytes, signing_public_key_hex
        FROM BulkEnrollmentStaging WHERE batch_id = p_batch_id;
    -- (enforce_token_has_active_signature is satisfied: every token gets a signature)

    INSERT INTO TokenLifecycleEvent (token_id, actor_agency_id, event_type, reason_code)
      SELECT token_id, v_agency, 'ISSUED', 'BULK_ENROLLMENT' FROM BulkEnrollmentStaging WHERE batch_id = p_batch_id;

    -- Activate. The audit trigger writes an ACTIVATED lifecycle row per token from
    -- the batch's agency (one agency per batch), and the state-machine trigger
    -- validates RESERVE -> ACTIVE per row.
    PERFORM set_config('polaris.actor_agency_id', v_agency::TEXT, true);
    PERFORM set_config('polaris.reason_code', 'BULK_POST_ENROLLMENT', true);
    UPDATE IdentityToken t SET status = 'ACTIVE', activated_date = CURRENT_TIMESTAMP
      FROM BulkEnrollmentStaging s WHERE t.token_id = s.token_id AND s.batch_id = p_batch_id;
    -- (uq_one_active_per_person, C3, holds across the batch: two active tokens for
    --  one person fail here and roll back every row)

    INSERT INTO TokenPermission (token_id, context_id, permission_level)
      SELECT token_id, unnest(permitted_contexts), 'VERIFY' FROM BulkEnrollmentStaging WHERE batch_id = p_batch_id;

    UPDATE BulkEnrollmentBatch SET issued_at = CURRENT_TIMESTAMP, rows_issued = v_n WHERE batch_id = p_batch_id;
    p_rows_issued := v_n;
END $$;
COMMENT ON PROCEDURE uc_bulk_issue(INTEGER, INTEGER) IS
  'Roadmap P2.4: issue a whole staged batch set-based in one transaction. Every '
  'row runs through the full constraint set; a single violation rolls the batch '
  'back. One batch is one agency under one algorithm.';

-- ============================================================================
-- 2026-09-28: the wallet copy (lab/strategy/005, docs/design/oid4vci-issuer.md).
--
-- uc_issue_credential_copy records one wallet copy of a credential and returns what the copy
-- carries. It is the only writer of CredentialCopy, and the rule the lab could only hold in
-- the issuer's code is held here: a credential that is not ACTIVE gets no copy record,
-- whatever the application asks. The copy id is drawn first, so the list it belongs to
-- (copy_id / 2^19) is known before the index is chosen; the index comes from
-- gen_random_uuid(), a strong source, and a collision in a list at most half full retries.
--
-- The claims are returned from here rather than read by the caller because the OpenID4VCI
-- credential endpoint has no operator session: a wallet redeeming an access token is not an
-- operator, and per-authority isolation scopes reads to one. This path is narrow on purpose:
-- one credential, named by value, of the agency that issued it, ACTIVE, and only by writing
-- the record of the copy.
-- ============================================================================
CREATE OR REPLACE FUNCTION uc_issue_credential_copy(
    p_token_value  VARCHAR(128),
    p_agency_id    INTEGER,
    p_valid_for    INTERVAL DEFAULT INTERVAL '30 days'
) RETURNS TABLE (copy_id BIGINT, list_day DATE, list_no INTEGER, status_index INTEGER,
                 expires_at TIMESTAMP, legal_name VARCHAR(200), date_of_birth DATE,
                 jurisdiction VARCHAR(10))
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_token_id    INTEGER;
    v_status      VARCHAR(20);
    v_agency      INTEGER;
    v_individual  INTEGER;
    v_expiration  DATE;
    -- The UTC wall clock, not the session's: list_day, issued_at and expires_at are all
    -- read from this, and a session's timezone must move none of them (2026-09-28).
    v_now         TIMESTAMP := (CURRENT_TIMESTAMP AT TIME ZONE 'UTC');
    v_exp         TIMESTAMP;
    v_copy        BIGINT;
    v_list_no     INTEGER;
    v_index       INTEGER;
    v_tries       INTEGER := 0;
BEGIN
    IF p_valid_for IS NULL OR p_valid_for <= INTERVAL '0' OR p_valid_for > INTERVAL '30 days' THEN
        RAISE EXCEPTION 'a wallet copy lives more than nothing and at most thirty days, not %', p_valid_for
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    -- FOR SHARE: a revocation in flight waits for this record, or this waits for it, so a copy
    -- is never recorded against a credential whose revocation has already committed.
    SELECT t.token_id, t.status, t.issuing_agency_id, t.individual_id, t.expiration_date
      INTO v_token_id, v_status, v_agency, v_individual, v_expiration
      FROM IdentityToken t
     WHERE t.token_value = p_token_value
       FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no credential has that value' USING ERRCODE = 'no_data_found';
    END IF;
    IF v_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'a wallet copy is issued only for an ACTIVE credential; this one is %', v_status
            USING ERRCODE = 'check_violation';
    END IF;
    IF v_agency <> p_agency_id THEN
        RAISE EXCEPTION 'the credential was issued by agency %, not %', v_agency, p_agency_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_exp := date_trunc('second', v_now + p_valid_for);
    IF v_expiration IS NOT NULL AND v_expiration::TIMESTAMP < v_exp THEN
        v_exp := v_expiration::TIMESTAMP;
    END IF;
    IF v_exp <= v_now THEN
        RAISE EXCEPTION 'the credential expires before a copy could be valid'
            USING ERRCODE = 'check_violation';
    END IF;

    v_copy := nextval(pg_get_serial_sequence('credentialcopy', 'copy_id'));
    v_list_no := (v_copy / 524288)::INTEGER;
    LOOP
        v_tries := v_tries + 1;
        v_index := (('x' || substr(replace(gen_random_uuid()::TEXT, '-', ''), 1, 8))::BIT(32)::INTEGER
                    & 1048575);
        BEGIN
            INSERT INTO CredentialCopy (copy_id, token_id, agency_id, list_day, list_no,
                                        status_index, format, issued_at, expires_at)
            VALUES (v_copy, v_token_id, p_agency_id, v_now::DATE, v_list_no,
                    v_index, 'dc+sd-jwt', v_now, v_exp);
            EXIT;
        EXCEPTION WHEN unique_violation THEN
            IF v_tries >= 64 THEN
                RAISE EXCEPTION 'no free status index after 64 draws in a list at most half full'
                    USING ERRCODE = 'program_limit_exceeded';
            END IF;
        END;
    END LOOP;

    RETURN QUERY
        SELECT v_copy, v_now::DATE, v_list_no, v_index, v_exp,
               i.legal_name, i.date_of_birth, i.jurisdiction
          FROM Individual i
         WHERE i.individual_id = v_individual;
END $$;
COMMENT ON FUNCTION uc_issue_credential_copy(VARCHAR, INTEGER, INTERVAL) IS
  'Record one wallet copy (docs/design/oid4vci-issuer.md) and return its status-list position, '
  'its expiry and the claims it carries. Refuses a credential that is not ACTIVE, or that '
  'another agency issued. The only writer of CredentialCopy.';

-- The indexes of one status list that read VALID: a copy whose credential is ACTIVE now and
-- whose own window is open. Every other index, assigned or not, is published as 1, so a copy
-- this record does not hold reads as revoked to any verifier that asks.
CREATE OR REPLACE FUNCTION credential_copy_valid_indexes(p_agency_id INTEGER, p_list_day DATE,
                                                         p_list_no INTEGER)
RETURNS TABLE (status_index INTEGER)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
    SELECT c.status_index
      FROM CredentialCopy c
      JOIN IdentityToken t ON t.token_id = c.token_id
     WHERE c.agency_id = p_agency_id
       AND c.list_day = p_list_day
       AND c.list_no = p_list_no
       AND t.status = 'ACTIVE'
       AND c.expires_at > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')
$$;
COMMENT ON FUNCTION credential_copy_valid_indexes(INTEGER, DATE, INTEGER) IS
  'The indexes of one status list that read VALID now; every other index is published as 1.';

-- ============================================================================
-- The registration code of a first holder key (docs/design/holder-side-keys.md): one routine makes
-- it, for the counter's login, and one spends it, for the application.
-- ============================================================================

-- The key that counts for the login step-up: the live one, when its chain began with a code. A
-- rotation carries that on, because each is signed by the key before it. One row or none. It reads
-- the latest event as it stands, not as of the transaction's start, so a routine that waited for
-- the register's lock sees the change it waited for. A function and not a column of
-- HolderKeyCurrent, because every fresh install replays the released migrations that define that
-- view and retype the columns under it.
CREATE OR REPLACE FUNCTION holder_key_by_code(p_token_id INTEGER)
RETURNS TABLE (public_key_hex TEXT, algorithm VARCHAR(40))
LANGUAGE sql STABLE
SET search_path = public, pg_temp
AS $$
    SELECT k.public_key_hex, k.algorithm
      FROM (SELECT e.public_key_hex, e.algorithm, e.event FROM HolderKeyEvent e
             WHERE e.token_id = p_token_id
             ORDER BY e.effective_at DESC, e.event_id DESC LIMIT 1) k
     WHERE k.event <> 'revoked'
       AND (SELECT b.code_id FROM HolderKeyEvent b
             WHERE b.token_id = p_token_id AND b.event = 'bound'
             ORDER BY b.effective_at DESC, b.event_id DESC LIMIT 1) IS NOT NULL
$$;
COMMENT ON FUNCTION holder_key_by_code(INTEGER) IS
  'The credential''s live holder key if it was registered with a one-time code, or rotated from one '
  'that was: the only key the login step-up accepts.';

-- HMAC-SHA256 (RFC 2104) from the server's own sha256, so no extension is needed.
CREATE OR REPLACE FUNCTION polaris_hmac_sha256(p_key BYTEA, p_message BYTEA) RETURNS BYTEA
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = public, pg_temp
AS $$
DECLARE
    v_block  BYTEA := CASE WHEN octet_length(p_key) > 64 THEN sha256(p_key) ELSE p_key END;
    v_inner  BYTEA;
    v_outer  BYTEA;
BEGIN
    v_block := v_block || decode(repeat('00', 64 - octet_length(v_block)), 'hex');
    v_inner := v_block;
    v_outer := v_block;
    FOR i IN 0..63 LOOP
        v_inner := set_byte(v_inner, i, get_byte(v_block, i) # 54);   -- 0x36
        v_outer := set_byte(v_outer, i, get_byte(v_block, i) # 92);   -- 0x5c
    END LOOP;
    RETURN sha256(v_outer || sha256(v_inner || p_message));
END$$;
COMMENT ON FUNCTION polaris_hmac_sha256(BYTEA, BYTEA) IS
  'HMAC-SHA256 over the server''s own sha256; held to the published vectors by test.';

-- Make a code for a credential: called at the counter, where the person is. The caller made the
-- code and sends the key derived from it, never the code. A live code made before is replaced at
-- once. Refused for a credential that is not live, and while the live key was itself registered
-- with a code: that key changes by its own signature, and after the holder revokes it a new code
-- can be made. EXECUTE belongs to polaris_registrar (09_grants.sql).
CREATE OR REPLACE FUNCTION uc_create_registration_code(
    p_token_value  TEXT,
    p_mac_key      BYTEA,
    p_days         INTEGER DEFAULT 30
) RETURNS TIMESTAMP
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_token_id  INTEGER;
    v_now       TIMESTAMP := CURRENT_TIMESTAMP AT TIME ZONE 'UTC';
    v_until     TIMESTAMP;
BEGIN
    IF p_days IS NULL OR p_days NOT BETWEEN 1 AND 90 THEN
        RAISE EXCEPTION 'a registration code lives from 1 to 90 days' USING ERRCODE = 'check_violation';
    END IF;
    SELECT token_id INTO v_token_id FROM IdentityToken WHERE token_value = p_token_value;
    -- The register's own lock, so a code is never made against a key that is changing.
    PERFORM pg_advisory_xact_lock(hashtext('polaris.holder_key'), v_token_id);
    IF NOT EXISTS (SELECT 1 FROM IdentityToken
                    WHERE token_id = v_token_id AND status = 'ACTIVE'
                      AND (expiration_date IS NULL OR expiration_date >= polaris_utc_date())) THEN
        RAISE EXCEPTION 'a registration code is made only for a live credential' USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM holder_key_by_code(v_token_id)) THEN
        RAISE EXCEPTION 'the holder''s live key was registered with a code; it is rotated or revoked '
                        'by its own signature' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE HolderRegistrationCode SET replaced_at = v_now, mac_key = NULL
     WHERE token_id = v_token_id AND spent_at IS NULL AND replaced_at IS NULL;
    INSERT INTO HolderRegistrationCode (token_id, mac_key, created_at, expires_at)
    VALUES (v_token_id, p_mac_key, v_now, v_now + make_interval(days => p_days))
    RETURNING expires_at INTO v_until;
    RETURN v_until;
END$$;
COMMENT ON FUNCTION uc_create_registration_code(TEXT, BYTEA, INTEGER) IS
  'Records a one-time registration code for a live credential, by the key derived from it, and '
  'returns when it runs out (30 days, 90 at most). Replaces an unused one. The counter''s login '
  'polaris_registrar runs it; the application role cannot.';

-- Register a holder key with a code. The statement (polaris-holder-registration/1) is the text the
-- device sent, passed through unread by the application, and p_mac its HMAC-SHA256 under the key
-- derived from the code, so nothing between the device and here can change the key it names. One
-- refusal for a code that is missing, wrong, used, replaced or expired, and for a credential that
-- cannot be registered: the answer says nothing about which. A key bound without a code is revoked
-- and replaced in the same transaction; one registered with a code never is. Returns the
-- credential's id.
--
-- The caller's session may have the server print the plans it makes, with their constants, so the
-- routine prints none of its own, and the code's key is compared in an assignment, outside any
-- query whose plan could hold it.
CREATE OR REPLACE FUNCTION uc_register_holder(p_statement TEXT, p_mac BYTEA) RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
SET debug_print_parse = off
SET debug_print_rewritten = off
SET debug_print_plan = off
AS $$
DECLARE
    v_fields     JSONB;
    v_key        TEXT;
    v_algorithm  TEXT;
    v_token_id   INTEGER;
    v_code       RECORD;
    v_live       RECORD;
    v_now        TIMESTAMP;
    v_mac_holds  BOOLEAN;
BEGIN
    -- The format first: a malformed statement is the sender's mistake and costs the code nothing.
    BEGIN
        IF octet_length(p_mac) IS DISTINCT FROM 32 OR octet_length(p_statement) > 16384
           OR (SELECT array_agg(k ORDER BY k) FROM json_object_keys(p_statement::json) k)
              IS DISTINCT FROM ARRAY['format', 'holder_algorithm', 'holder_public_key_hex', 'leaves', 'token_value'] THEN
            RAISE EXCEPTION USING ERRCODE = 'invalid_parameter_value';
        END IF;
        v_fields := p_statement::jsonb;
        IF v_fields -> 'format' IS DISTINCT FROM '"polaris-holder-registration/1"'::jsonb
           OR v_fields -> 'leaves' IS DISTINCT FROM '{}'::jsonb          -- reserved: empty
           OR jsonb_typeof(v_fields -> 'token_value') <> 'string'
           OR jsonb_typeof(v_fields -> 'holder_public_key_hex') <> 'string'
           OR jsonb_typeof(v_fields -> 'holder_algorithm') <> 'string' THEN
            RAISE EXCEPTION USING ERRCODE = 'invalid_parameter_value';
        END IF;
        v_key := v_fields ->> 'holder_public_key_hex';
        v_algorithm := v_fields ->> 'holder_algorithm';
        IF v_key !~ '^[0-9a-f]{64,}$' OR v_algorithm NOT IN ('ML-DSA-65', 'ML-DSA-87') THEN
            RAISE EXCEPTION USING ERRCODE = 'invalid_parameter_value';
        END IF;
    EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION 'the registration statement is not a polaris-holder-registration/1 statement '
                        'with empty leaves' USING ERRCODE = 'invalid_parameter_value';
    END;

    SELECT token_id INTO v_token_id FROM IdentityToken WHERE token_value = v_fields ->> 'token_value';
    PERFORM pg_advisory_xact_lock(hashtext('polaris.holder_key'), v_token_id);
    SELECT code_id, mac_key, expires_at INTO v_code FROM HolderRegistrationCode
     WHERE token_id = v_token_id AND spent_at IS NULL AND replaced_at IS NULL FOR UPDATE;
    -- The latest event under the lock, not HolderKeyCurrent: that view reads this transaction's
    -- start, and a change that won the lock can be dated after it.
    SELECT public_key_hex, algorithm, event, effective_at INTO v_live FROM HolderKeyEvent
     WHERE token_id = v_token_id ORDER BY effective_at DESC, event_id DESC LIMIT 1;
    v_now := GREATEST(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', v_live.effective_at);
    -- Digests of the two values, so the comparison's time says nothing about either. Its own
    -- statement, and FALSE where there is no code.
    v_mac_holds := sha256(polaris_hmac_sha256(v_code.mac_key, convert_to(p_statement, 'UTF8')))
                   IS NOT DISTINCT FROM sha256(p_mac);
    IF v_code.code_id IS NULL
       OR v_code.expires_at <= v_now
       OR NOT v_mac_holds
       OR NOT EXISTS (SELECT 1 FROM IdentityToken
                       WHERE token_id = v_token_id AND status = 'ACTIVE'
                         AND (expiration_date IS NULL OR expiration_date >= polaris_utc_date()))
       OR EXISTS (SELECT 1 FROM holder_key_by_code(v_token_id)) THEN
        RAISE EXCEPTION 'the registration is refused' USING ERRCODE = 'insufficient_privilege';
    END IF;

    UPDATE HolderRegistrationCode SET spent_at = v_now, mac_key = NULL WHERE code_id = v_code.code_id;
    IF v_live.event <> 'revoked' THEN
        INSERT INTO HolderKeyEvent (token_id, public_key_hex, algorithm, event, effective_at)
        VALUES (v_token_id, v_live.public_key_hex, v_live.algorithm, 'revoked', v_now);
    END IF;
    INSERT INTO HolderKeyEvent (token_id, public_key_hex, algorithm, event, effective_at, code_id)
    VALUES (v_token_id, v_key, v_algorithm, 'bound', v_now, v_code.code_id);
    RETURN v_token_id;
END$$;
COMMENT ON FUNCTION uc_register_holder(TEXT, BYTEA) IS
  'Registers the holder key a polaris-holder-registration/1 statement names, if p_mac is its '
  'HMAC-SHA256 under the credential''s live code. Checks and spends the code under one lock, erases '
  'its key, revokes a live key bound without a code, and gives one refusal whatever the reason.';

-- ============================================================================
-- The login subject (docs/design/auth-broker.md): what a relying party knows a holder by.
-- ============================================================================

-- The finished subjects of one credential at one relying party, for the application, which cannot
-- read a key. The current one first; during a renewal's overlap the one it ends comes second. An
-- empty key gives NULL: that party's subject is `polaris-pairwise/1`, a SHA3-256, which this server
-- has no function for and which needs no key, so the caller computes it. A client id nobody has gives
-- no row. As in uc_register_holder, no plan is printed and the key is used in an assignment, outside
-- any query.
CREATE OR REPLACE FUNCTION uc_login_subjects(p_client_id TEXT, p_token_value TEXT)
RETURNS TABLE (version INTEGER, subject TEXT)
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
SET timezone = 'UTC'
SET debug_print_parse = off
SET debug_print_rewritten = off
SET debug_print_plan = off
AS $$
DECLARE
    v_key  RECORD;
BEGIN
    IF p_token_value IS NULL THEN
        RAISE EXCEPTION 'a login subject needs a credential' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    FOR v_key IN
        SELECT k.version, k.key
          FROM RelyingPartySubjectKey k JOIN RelyingParty r ON r.rp_id = k.rp_id
         WHERE r.client_id = p_client_id
           AND (k.ends_at IS NULL OR k.ends_at > (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'))
         ORDER BY k.version DESC
    LOOP
        version := v_key.version;
        subject := encode(polaris_hmac_sha256(v_key.key, convert_to(
            'polaris-login-subject/2|' || p_token_value || '|' || p_client_id, 'UTF8')), 'hex');
        RETURN NEXT;
    END LOOP;
END$$;
COMMENT ON FUNCTION uc_login_subjects(TEXT, TEXT) IS
  'What one relying party knows a credential by: HMAC-SHA256 under that party''s own key, the current '
  'one first, then the one a renewal is ending while its overlap lasts. NULL for an empty key. The '
  'application role runs it and cannot read a key.';

-- The next key for a relying party, at its request: an account it wrote down under the old subject is
-- found again only while both are answered, so the party picks the length. The owner's act, with a
-- reason (polaris.justification).
CREATE OR REPLACE FUNCTION uc_renew_login_subject(p_client_id TEXT, p_overlap_days INTEGER)
RETURNS TABLE (version INTEGER, previous_until TIMESTAMP)
LANGUAGE plpgsql
SET search_path = public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    v_rp_id  INTEGER;
    v_now    TIMESTAMP := CURRENT_TIMESTAMP AT TIME ZONE 'UTC';
BEGIN
    IF p_overlap_days IS NULL OR p_overlap_days NOT BETWEEN 0 AND 366 THEN
        RAISE EXCEPTION 'the overlap is 0 to 366 days' USING ERRCODE = 'check_violation';
    END IF;
    -- One renewal at a time: a second one waits here, and then sees the overlap the first one began.
    SELECT r.rp_id INTO v_rp_id FROM RelyingParty r WHERE r.client_id = p_client_id FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no relying party has that client id' USING ERRCODE = 'no_data_found';
    END IF;
    IF EXISTS (SELECT 1 FROM RelyingPartySubjectKey k WHERE k.rp_id = v_rp_id AND k.ends_at > v_now) THEN
        RAISE EXCEPTION 'the overlap of the last renewal is still running' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE RelyingPartySubjectKey k SET ends_at = v_now + make_interval(days => p_overlap_days)
     WHERE k.rp_id = v_rp_id AND k.ends_at IS NULL
    RETURNING k.version + 1, k.ends_at INTO version, previous_until;
    INSERT INTO RelyingPartySubjectKey (rp_id, version) VALUES (v_rp_id, uc_renew_login_subject.version);
    RETURN NEXT;
END$$;
COMMENT ON FUNCTION uc_renew_login_subject(TEXT, INTEGER) IS
  'Gives a relying party a new subject key, and answers the subject under the one before it too for '
  '0 to 366 days. One renewal at a time. The owner''s; trg_login_subject_renewed records it.';

-- ============================================================================
-- uc_record_holder_key_event (2026-10-01, review S2): the holder key register's writer for a
-- rotation and a revocation. A first binding is uc_register_holder's (above).
--
-- polaris_app held INSERT on HolderKeyEvent, so it could record any key for any credential:
-- bind over a live key, rotate or revoke a key that was never bound, and date an event to
-- any instant, effective_at being the inserter's to set. This routine sets the instant and
-- holds the register's order: no 'bound', which takes a registration code, 'rotated' and
-- 'revoked' only while a key is live, a revocation names
-- the live key, and the credential is live (ACTIVE, not past its UTC expiry date, the test
-- the application's _not_expired applies). Whether the HOLDER agreed to a rotation or a
-- revocation, a signature by the live key, is checked by the caller, which can verify
-- ML-DSA; a database routine cannot, and says so here rather than imply it.
-- ============================================================================
CREATE OR REPLACE FUNCTION uc_record_holder_key_event(
    p_token_id        INTEGER,
    p_public_key_hex  TEXT,
    p_algorithm       VARCHAR(40),
    p_event           VARCHAR(20),
    p_signer_public_key_hex TEXT DEFAULT NULL  -- the key whose change_proof the caller verified (review S1)
) RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_live  RECORD;
    v_id    BIGINT;
BEGIN
    -- One change at a time per credential: two concurrent rotations must not both read the
    -- same live key and both append.
    PERFORM pg_advisory_xact_lock(hashtext('polaris.holder_key'), p_token_id);
    IF NOT EXISTS (SELECT 1 FROM IdentityToken
                    WHERE token_id = p_token_id AND status = 'ACTIVE'
                      AND (expiration_date IS NULL OR expiration_date >= polaris_utc_date())) THEN
        RAISE EXCEPTION 'a holder key binds only to a live credential' USING ERRCODE = 'check_violation';
    END IF;
    SELECT public_key_hex, algorithm, event INTO v_live
      FROM HolderKeyCurrent WHERE token_id = p_token_id;
    -- Any other event, or none, is refused at the INSERT by the column's CHECK and NOT NULL.
    IF p_event = 'bound' THEN
        RAISE EXCEPTION 'a holder key is bound with a registration code: uc_register_holder'
            USING ERRCODE = 'check_violation';
    ELSIF p_event IN ('rotated', 'revoked') THEN
        IF NOT FOUND OR v_live.event = 'revoked' THEN
            RAISE EXCEPTION 'no holder key is bound to this credential' USING ERRCODE = 'check_violation';
        END IF;
        -- review S1 (2026-10-02, High): the change must be signed by the key that is live UNDER THIS
        -- LOCK, not the one the caller read before taking it. The caller verifies change_proof against
        -- the key it read; here, atomically, that signer must still be the live key, or a concurrent
        -- rotation or revocation won the lock first and this one would append a second change over a
        -- stale key (a stolen-but-still-live key racing the holder's own rotation).
        IF p_signer_public_key_hex IS DISTINCT FROM v_live.public_key_hex THEN
            RAISE EXCEPTION 'The holder key changed under a concurrent event; re-read it and retry'
                USING ERRCODE = 'check_violation';
        END IF;
        IF p_event = 'revoked' AND (p_public_key_hex IS DISTINCT FROM v_live.public_key_hex
                                    OR p_algorithm IS DISTINCT FROM v_live.algorithm) THEN
            RAISE EXCEPTION 'a revocation names the live holder key' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    INSERT INTO HolderKeyEvent (token_id, public_key_hex, algorithm, event)
    VALUES (p_token_id, p_public_key_hex, p_algorithm, p_event)
    RETURNING event_id INTO v_id;
    RETURN v_id;
END$$;
COMMENT ON FUNCTION uc_record_holder_key_event(INTEGER, TEXT, VARCHAR, VARCHAR, TEXT) IS
  'Writes a rotation or a revocation to HolderKeyEvent: sets the instant and holds the order for a '
  'live credential; a binding is uc_register_holder''s. The caller verifies the holder''s consent (a change_proof signed by the live '
  'key); p_signer_public_key_hex is that key, and a rotation or revocation is refused unless it is still '
  'the live key under the per-token lock, which closes the read-before-lock rotation race (review S1).';

-- ----------------------------------------------------------------------------
-- Population counts (lab/strategy/008). PopulationCount holds folded totals and
-- PopulationCountDelta the signed changes the triggers append; a reader sums both.
-- ----------------------------------------------------------------------------

-- Move every visible change into the totals. Safe to call at any time and from any session:
-- a change committed after this statement's snapshot is left for the next fold, and a caller
-- that finds a fold already running returns at once rather than waiting for it. The Overview
-- calls it before reading; the triggers call it now and then, so the changes stay few even when
-- nobody reads.
CREATE OR REPLACE FUNCTION uc_fold_population_counts()
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_folded BIGINT := 0;
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtext('polaris.population.fold')) THEN
        RETURN 0;
    END IF;
    -- An existing total is updated and a new one inserted, in two statements of one: INSERT ...
    -- ON CONFLICT DO UPDATE checks the proposed row's CHECK (n >= 0) before it finds the
    -- conflict, so a decrement of an existing total would be refused as a negative new row.
    -- One fold runs at a time (the lock above), so the two never race for a new key.
    WITH moved AS (
        DELETE FROM PopulationCountDelta
        RETURNING facet, agency_id, item, n
    ), summed AS (
        SELECT facet, agency_id, item, sum(n) AS n, count(*) AS deltas
          FROM moved
         GROUP BY facet, agency_id, item
    ), updated AS (
        UPDATE PopulationCount c SET n = c.n + s.n
          FROM summed s
         WHERE c.facet = s.facet AND c.agency_id = s.agency_id AND c.item = s.item AND s.n <> 0
        RETURNING 1
    ), inserted AS (
        INSERT INTO PopulationCount (facet, agency_id, item, n)
        SELECT s.facet, s.agency_id, s.item, s.n
          FROM summed s
         WHERE s.n <> 0
           AND NOT EXISTS (SELECT 1 FROM PopulationCount c
                            WHERE c.facet = s.facet AND c.agency_id = s.agency_id AND c.item = s.item)
        RETURNING 1
    )
    SELECT COALESCE(sum(deltas), 0) INTO v_folded FROM summed;
    RETURN v_folded;
END$$;

COMMENT ON FUNCTION uc_fold_population_counts() IS
  'Folds PopulationCountDelta into PopulationCount (lab/strategy/008). Idempotent and '
  'non-blocking: one fold at a time, and a caller that finds one running returns 0.';

-- Recount from the tables themselves: the load scripts call it after the seed, the bench after a
-- bulk load with triggers off, and an operator to reconcile. It SHARE-locks IdentityToken and
-- TokenSignature, so every writer waits until it commits and the recount is exact in any
-- isolation level; on a large population that is a maintenance window, so the application role
-- may not run it (09_grants.sql).
CREATE OR REPLACE FUNCTION uc_rebuild_population_counts()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('polaris.population.fold'));
    LOCK TABLE IdentityToken, TokenSignature IN SHARE MODE;
    DELETE FROM PopulationCountDelta;
    DELETE FROM PopulationCount;
    INSERT INTO PopulationCount (facet, agency_id, item, n)
    SELECT 'credential_status', issuing_agency_id, status, count(*)
      FROM IdentityToken
     GROUP BY issuing_agency_id, status;
    INSERT INTO PopulationCount (facet, agency_id, item, n)
    SELECT 'live_signature', t.issuing_agency_id, s.algorithm_id::TEXT, count(*)
      FROM TokenSignature s
      JOIN IdentityToken t ON t.token_id = s.token_id
     WHERE s.deprecation_date IS NULL AND t.status = 'ACTIVE'
     GROUP BY t.issuing_agency_id, s.algorithm_id;
END$$;

COMMENT ON FUNCTION uc_rebuild_population_counts() IS
  'Recounts PopulationCount from IdentityToken and TokenSignature under a SHARE lock '
  '(lab/strategy/008). Owner-only: a full count of the population is a maintenance act.';

-- ----------------------------------------------------------------------------
-- Enrolment counts (lab/strategy/008, step 4). EnrollmentCount holds folded totals and
-- EnrollmentCountDelta the signed changes the triggers on EnrollmentCurrent append; a reader sums
-- both. The same shape as the population counts above, keyed by jurisdiction and status.
-- ----------------------------------------------------------------------------

-- Move every visible change into the totals; one fold at a time, and a caller that finds one
-- running returns at once. The triggers call it now and then, so the changes stay few; a reader
-- sums the totals and the changes, so it need not.
CREATE OR REPLACE FUNCTION uc_fold_enrollment_counts()
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_folded BIGINT := 0;
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtext('polaris.enrollment.fold')) THEN
        RETURN 0;
    END IF;
    -- Update, then insert, as uc_fold_population_counts does: an upsert would check a decrement
    -- of an existing total against CHECK (n >= 0) as if it were a new row.
    WITH moved AS (
        DELETE FROM EnrollmentCountDelta
        RETURNING jurisdiction, status, n
    ), summed AS (
        SELECT jurisdiction, status, sum(n) AS n, count(*) AS deltas
          FROM moved
         GROUP BY jurisdiction, status
    ), updated AS (
        UPDATE EnrollmentCount c SET n = c.n + s.n
          FROM summed s
         WHERE c.jurisdiction = s.jurisdiction AND c.status = s.status AND s.n <> 0
        RETURNING 1
    ), inserted AS (
        INSERT INTO EnrollmentCount (jurisdiction, status, n)
        SELECT s.jurisdiction, s.status, s.n
          FROM summed s
         WHERE s.n <> 0
           AND NOT EXISTS (SELECT 1 FROM EnrollmentCount c
                            WHERE c.jurisdiction = s.jurisdiction AND c.status = s.status)
        RETURNING 1
    )
    SELECT COALESCE(sum(deltas), 0) INTO v_folded FROM summed;
    RETURN v_folded;
END$$;

COMMENT ON FUNCTION uc_fold_enrollment_counts() IS
  'Folds EnrollmentCountDelta into EnrollmentCount (lab/strategy/008). Idempotent and '
  'non-blocking: one fold at a time, and a caller that finds one running returns 0.';

-- Rebuild every person's latest status and the totals from Individual and EnrollmentStatusEvent:
-- the load scripts call it after the seed, the migration that adds the tables to fill them, and an
-- operator to reconcile. It SHARE-locks both tables, so writers wait until it commits; on a large
-- population that is a maintenance window, so the application role may not run it (09_grants.sql).
-- The per-row count trigger is off while EnrollmentCurrent is refilled, since the totals are
-- recounted from it in one pass; the ALTER TABLE is transactional, so a failed rebuild leaves the
-- trigger as it was.
CREATE OR REPLACE FUNCTION uc_rebuild_enrollment_counts()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('polaris.enrollment.fold'));
    LOCK TABLE Individual, EnrollmentStatusEvent IN SHARE MODE;
    ALTER TABLE EnrollmentCurrent DISABLE TRIGGER trg_enrollment_count_follow_current;
    DELETE FROM EnrollmentCurrent;
    INSERT INTO EnrollmentCurrent (individual_id, jurisdiction, status, event_timestamp, event_id)
    SELECT i.individual_id, i.jurisdiction,
           COALESCE(l.status, 'NOT_ENROLLED'),
           COALESCE(l.event_timestamp, '-infinity'::TIMESTAMP),
           COALESCE(l.event_id, 0)
      FROM Individual i
      LEFT JOIN (SELECT DISTINCT ON (individual_id) individual_id, status, event_timestamp, event_id
                   FROM EnrollmentStatusEvent
                  ORDER BY individual_id, event_timestamp DESC, event_id DESC) l
             USING (individual_id);
    ALTER TABLE EnrollmentCurrent ENABLE TRIGGER trg_enrollment_count_follow_current;
    DELETE FROM EnrollmentCountDelta;
    DELETE FROM EnrollmentCount;
    INSERT INTO EnrollmentCount (jurisdiction, status, n)
    SELECT jurisdiction, status, count(*)
      FROM EnrollmentCurrent
     GROUP BY jurisdiction, status;
END$$;

COMMENT ON FUNCTION uc_rebuild_enrollment_counts() IS
  'Rebuilds EnrollmentCurrent and EnrollmentCount from Individual and EnrollmentStatusEvent under '
  'a SHARE lock (lab/strategy/008). Owner-only: a full pass over the population is a maintenance act.';

-- ----------------------------------------------------------------------------
-- Activity rollups (lab/strategy/009, step 4). VerificationRollup and LifecycleRollup hold folded
-- hourly totals, their Daily twins the same by day, and the Delta tables the counts the statement
-- triggers on the event tables append; a reader sums totals and deltas. An event is counted once,
-- when it is recorded, so a change only ever adds.
-- ----------------------------------------------------------------------------

-- Move every visible change into the hourly and the daily totals; one fold at a time, and a caller
-- that finds one running returns at once. The triggers call it now and then, so the changes stay
-- few; a reader sums the totals and the changes, so it need not.
CREATE OR REPLACE FUNCTION uc_fold_activity_rollups()
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_verifications BIGINT := 0;
    v_lifecycles    BIGINT := 0;
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtext('polaris.activity.fold')) THEN
        RETURN 0;
    END IF;
    -- Additions only, so an upsert is safe here: the proposed row's CHECK (n > 0) holds for every
    -- change, unlike the population fold's decrements. One fold runs at a time (the lock above).
    WITH moved AS (
        DELETE FROM VerificationRollupDelta
        RETURNING bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id, n
    ), hourly AS (
        INSERT INTO VerificationRollup AS r
               (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id, n)
        SELECT bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id, sum(n)
          FROM moved
         GROUP BY bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id
        ON CONFLICT (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id)
        DO UPDATE SET n = r.n + EXCLUDED.n
        RETURNING 1
    ), daily AS (
        INSERT INTO VerificationRollupDaily AS r
               (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id, n)
        SELECT date_trunc('day', bucket), requesting_agency_id, context_id, outcome, disclosure_level,
               algorithm_id, sum(n)
          FROM moved
         GROUP BY date_trunc('day', bucket), requesting_agency_id, context_id, outcome,
                  disclosure_level, algorithm_id
        ON CONFLICT (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id)
        DO UPDATE SET n = r.n + EXCLUDED.n
        RETURNING 1
    )
    SELECT count(*) INTO v_verifications FROM moved;

    WITH moved AS (
        DELETE FROM LifecycleRollupDelta
        RETURNING bucket, actor_agency_id, event_type, n
    ), hourly AS (
        INSERT INTO LifecycleRollup AS r (bucket, actor_agency_id, event_type, n)
        SELECT bucket, actor_agency_id, event_type, sum(n)
          FROM moved
         GROUP BY bucket, actor_agency_id, event_type
        ON CONFLICT (bucket, actor_agency_id, event_type) DO UPDATE SET n = r.n + EXCLUDED.n
        RETURNING 1
    ), daily AS (
        INSERT INTO LifecycleRollupDaily AS r (bucket, actor_agency_id, event_type, n)
        SELECT date_trunc('day', bucket), actor_agency_id, event_type, sum(n)
          FROM moved
         GROUP BY date_trunc('day', bucket), actor_agency_id, event_type
        ON CONFLICT (bucket, actor_agency_id, event_type) DO UPDATE SET n = r.n + EXCLUDED.n
        RETURNING 1
    )
    SELECT count(*) INTO v_lifecycles FROM moved;
    RETURN v_verifications + v_lifecycles;
END$$;

COMMENT ON FUNCTION uc_fold_activity_rollups() IS
  'Folds the activity rollup deltas into the hourly and daily totals (lab/strategy/009, step 4). '
  'Idempotent and non-blocking: one fold at a time, and a caller that finds one running returns 0.';

-- Recount the rollups from the event tables: the load scripts call it after the seed, the bench
-- after a bulk load with triggers off, and an operator to reconcile. It SHARE-locks both event
-- tables, so every writer waits until it commits; on a large deployment that is a maintenance
-- window, so the application role may not run it (09_grants.sql).
--
-- A recorded purge cut through the hour and the day of its cutoff, and deleted the hours before
-- it. Those keep the counts the fold gave them: their events are partly or wholly gone, and a
-- recount would undercount them. Everything after them is recounted; a database never purged is
-- recounted whole.
CREATE OR REPLACE FUNCTION uc_rebuild_activity_rollups()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_cut_verification TIMESTAMPTZ;
    v_cut_lifecycle    TIMESTAMPTZ;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('polaris.activity.fold'));
    LOCK TABLE VerificationEvent, TokenLifecycleEvent IN SHARE MODE;
    PERFORM uc_fold_activity_rollups();
    SELECT max(COALESCE(cutoff_verification, cutoff_timestamp)),
           max(COALESCE(cutoff_lifecycle, cutoff_timestamp))
      INTO v_cut_verification, v_cut_lifecycle
      FROM LifecycleArchiveCheckpoint;

    DELETE FROM VerificationRollup
     WHERE v_cut_verification IS NULL
        OR bucket >= date_trunc('hour', v_cut_verification) + INTERVAL '1 hour';
    INSERT INTO VerificationRollup
           (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id, n)
    SELECT date_trunc('hour', ve.event_timestamp), ve.requesting_agency_id, ve.context_id,
           ve.outcome, ve.disclosure_level, COALESCE(t.algorithm_id, 0), count(*)
      FROM VerificationEvent ve
      LEFT JOIN IdentityToken t ON t.token_id = ve.token_id
     WHERE v_cut_verification IS NULL
        OR ve.event_timestamp >= date_trunc('hour', v_cut_verification) + INTERVAL '1 hour'
     GROUP BY date_trunc('hour', ve.event_timestamp), ve.requesting_agency_id, ve.context_id,
              ve.outcome, ve.disclosure_level, COALESCE(t.algorithm_id, 0);
    DELETE FROM VerificationRollupDaily
     WHERE v_cut_verification IS NULL
        OR bucket >= date_trunc('day', v_cut_verification) + INTERVAL '1 day';
    INSERT INTO VerificationRollupDaily
           (bucket, requesting_agency_id, context_id, outcome, disclosure_level, algorithm_id, n)
    SELECT date_trunc('day', bucket), requesting_agency_id, context_id, outcome, disclosure_level,
           algorithm_id, sum(n)
      FROM VerificationRollup
     WHERE v_cut_verification IS NULL
        OR bucket >= date_trunc('day', v_cut_verification) + INTERVAL '1 day'
     GROUP BY date_trunc('day', bucket), requesting_agency_id, context_id, outcome,
              disclosure_level, algorithm_id;

    DELETE FROM LifecycleRollup
     WHERE v_cut_lifecycle IS NULL
        OR bucket >= date_trunc('hour', v_cut_lifecycle) + INTERVAL '1 hour';
    INSERT INTO LifecycleRollup (bucket, actor_agency_id, event_type, n)
    SELECT date_trunc('hour', event_timestamp), COALESCE(actor_agency_id, 0), event_type, count(*)
      FROM TokenLifecycleEvent
     WHERE v_cut_lifecycle IS NULL
        OR event_timestamp >= date_trunc('hour', v_cut_lifecycle) + INTERVAL '1 hour'
     GROUP BY date_trunc('hour', event_timestamp), COALESCE(actor_agency_id, 0), event_type;
    DELETE FROM LifecycleRollupDaily
     WHERE v_cut_lifecycle IS NULL
        OR bucket >= date_trunc('day', v_cut_lifecycle) + INTERVAL '1 day';
    INSERT INTO LifecycleRollupDaily (bucket, actor_agency_id, event_type, n)
    SELECT date_trunc('day', bucket), actor_agency_id, event_type, sum(n)
      FROM LifecycleRollup
     WHERE v_cut_lifecycle IS NULL
        OR bucket >= date_trunc('day', v_cut_lifecycle) + INTERVAL '1 day'
     GROUP BY date_trunc('day', bucket), actor_agency_id, event_type;
END$$;

COMMENT ON FUNCTION uc_rebuild_activity_rollups() IS
  'Recounts the activity rollups from VerificationEvent and TokenLifecycleEvent under a SHARE lock '
  '(lab/strategy/009, step 4), keeping the hours and days a recorded purge cut through. '
  'Owner-only: a full pass over the events is a maintenance act.';

-- Lab record 017 (gate row OP-6): whether this server is a replica with nothing complete left to
-- replay. The application's replica-lag check compares received and replayed WAL, and an idle
-- primary can leave its newest WAL page partly unwritten: the replica then holds the page up to its
-- boundary and cannot replay the record that straddles it, so the two differ while every commit is
-- applied. The startup process says which: waiting for WAL, it has replayed everything complete it
-- received. Only pg_read_all_stats sees that process, so the function runs as its owner and answers
-- only this.
CREATE OR REPLACE FUNCTION replica_replay_caught_up() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT pg_is_in_recovery()
       AND coalesce(bool_or(wait_event IN ('RecoveryWalStream', 'RecoveryRetrieveRetryInterval')), false)
      FROM pg_stat_activity
     WHERE backend_type = 'startup'
$$;

COMMENT ON FUNCTION replica_replay_caught_up() IS
  'True on a replica whose startup process waits for WAL: it has replayed every complete record it '
  'received (lab record 017, gate row OP-6). The application asks when received and replayed WAL '
  'differ. False on a primary.';

-- 2026-10-21. The SQL console's text, read as polaris_console_reader. polaris_web/sql_console.py
-- hands the caller's text to this function and to nothing else; 09_grants.sql creates the reader,
-- gives it this function and names the tables it may read, and the function runs as its owner.
-- Inside a definer function PostgreSQL refuses SET ROLE, SET SESSION AUTHORIZATION and
-- set_config() of either, so the text cannot climb back to the role that called it. The text runs
-- only as a subquery of one SELECT, which the parser refuses to hold a second statement, a
-- data-modifying WITH or a utility command; the function refuses a transaction that is not READ
-- ONLY, and refuses to run as any role but the reader, so a copy left owned by the loader runs
-- nothing. migrations/2026-10-21-002-console-reads-as-its-own-role.up.sql carries the same.
CREATE OR REPLACE FUNCTION console_read(p_sql TEXT, p_max_rows INTEGER, p_explain BOOLEAN)
RETURNS SETOF TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_row RECORD;
    v_n   INTEGER := 0;
BEGIN
    IF current_user <> 'polaris_console_reader' THEN
        RAISE EXCEPTION 'console_read runs only as polaris_console_reader, not as %', current_user
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    IF NOT current_setting('transaction_read_only')::BOOLEAN THEN
        RAISE EXCEPTION 'console_read runs only in a READ ONLY transaction'
            USING ERRCODE = 'read_only_sql_transaction';
    END IF;
    IF p_max_rows IS NULL OR p_max_rows < 1 THEN
        RAISE EXCEPTION 'console_read needs a positive row bound';
    END IF;
    IF p_explain THEN
        FOR v_row IN EXECUTE 'EXPLAIN ANALYZE SELECT * FROM (' || chr(10) || p_sql || chr(10)
                             || ') AS console_query' LOOP
            RETURN NEXT v_row."QUERY PLAN";
        END LOOP;
        RETURN;
    END IF;
    FOR v_row IN EXECUTE 'SELECT row_to_json(console_query)::TEXT AS j FROM (' || chr(10) || p_sql
                         || chr(10) || ') AS console_query' LOOP
        RETURN NEXT v_row.j;
        v_n := v_n + 1;
        EXIT WHEN v_n >= p_max_rows;
    END LOOP;
    RETURN;
END;
$$;
