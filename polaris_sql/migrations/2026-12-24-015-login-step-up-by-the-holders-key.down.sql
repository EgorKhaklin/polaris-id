-- Reverts 2026-12-24-015: a first holder key is again bound by possession of the credential, and the
-- register keeps every event recorded meanwhile, without the code that bound it. The registration
-- codes are dropped with their table. RelyingParty.require_zk holds each relying party's step-up as
-- it stands. The subject keys are dropped with their table: a relying party whose key is empty keeps
-- its subjects, and one with a key knows every holder by another subject from then on, so keep a copy
-- of RelyingPartySubjectKey where one has a key. polaris_registrar goes where no other database on the server still holds a privilege
-- of it and the role that runs this may drop it. Put the previous release back first, then run this: on the reverted database this
-- release's code answers every login with an error and registers no key, because the columns and
-- the routine it calls are gone.

DROP TRIGGER IF EXISTS trg_relying_party_subject_key ON RelyingParty;
DROP FUNCTION IF EXISTS give_relying_party_a_subject_key();
DROP FUNCTION IF EXISTS uc_login_subjects(TEXT, TEXT);
DROP FUNCTION IF EXISTS uc_renew_login_subject(TEXT, INTEGER);
DROP TABLE IF EXISTS RelyingPartySubjectKey;
DROP FUNCTION IF EXISTS record_login_subject_renewal();

DROP TRIGGER IF EXISTS trg_relying_party_step_up_mirror ON RelyingParty;
DROP FUNCTION IF EXISTS mirror_relying_party_step_up();

CREATE OR REPLACE FUNCTION _rp_weakens(p_field TEXT, p_old RelyingParty, p_new RelyingParty)
RETURNS BOOLEAN LANGUAGE plpgsql IMMUTABLE
SET search_path = public, pg_temp
AS $$
BEGIN
    IF p_old IS NULL THEN                       -- an INSERT: standing where there was none
        RETURN TRUE;
    END IF;
    IF p_field IS NULL THEN                     -- the statement as a whole
        RETURN _rp_weakens('require_zk', p_old, p_new)
            OR _rp_weakens('required_enrollment', p_old, p_new)
            OR _rp_weakens('required_context_id', p_old, p_new)
            OR _rp_weakens('scope', p_old, p_new)
            OR _rp_weakens('enabled', p_old, p_new)
            OR _rp_weakens('rate_limit_per_min', p_old, p_new);
    END IF;
    RETURN CASE p_field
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
    -- `require_zk true -> false` by `vanta` at 04:12 tells an assessor what happened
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
                format('org_name=%s scope=%s require_zk=%s required_enrollment=%s '
                       'required_context_id=%s rate_limit_per_min=%s enabled=%s',
                       NEW.org_name, NEW.scope, NEW.require_zk,
                       coalesce(NEW.required_enrollment, 'none'),
                       coalesce(NEW.required_context_id::TEXT, 'none'),
                       NEW.rate_limit_per_min, NEW.enabled));
        RETURN NEW;
    END IF;

    IF NEW.require_zk IS DISTINCT FROM OLD.require_zk THEN
        INSERT INTO RelyingPartyEvent (rp_id, client_id, event_type, field, old_value,
                                       new_value, weakened, actor, justification)
        VALUES (NEW.rp_id, NEW.client_id, 'POLICY_CHANGED', 'require_zk',
                OLD.require_zk::TEXT, NEW.require_zk::TEXT,
                -- TRUE -> FALSE drops the holder from ACR zk to ACR possession.
                _rp_weakens('require_zk', OLD, NEW), v_actor, v_why);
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

ALTER TABLE RelyingParty DROP COLUMN IF EXISTS require_holder_key;
COMMENT ON TABLE RelyingPartyEvent IS
  'Append-only record of every decision about an outside relying party (v9.425): '
  'registration, policy change, enable/disable, secret rotation, rename. Written by '
  'the trg_relying_party_audited trigger from the row diff, not by the caller, so a '
  'change made in psql is recorded on the same terms as one made through the CLI. '
  '`weakened` marks a change that reduced what the party must satisfy before it '
  'learns something about a person -- the zero-knowledge step-up turned off is the '
  'case this table exists for.';

DROP FUNCTION IF EXISTS uc_create_registration_code(TEXT, BYTEA, INTEGER);
DROP FUNCTION IF EXISTS uc_register_holder(TEXT, BYTEA);
DROP FUNCTION IF EXISTS polaris_hmac_sha256(BYTEA, BYTEA);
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
        IF FOUND AND v_live.event <> 'revoked' THEN
            RAISE EXCEPTION 'a holder key is already bound to this credential; rotate it'
                USING ERRCODE = 'check_violation';
        END IF;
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
  'The only writer of HolderKeyEvent: sets the instant and holds bound / rotated / revoked in order '
  'for a live credential. The caller verifies the holder''s consent (a change_proof signed by the live '
  'key); p_signer_public_key_hex is that key, and a rotation or revocation is refused unless it is still '
  'the live key under the per-token lock, which closes the read-before-lock rotation race (review S1).';

DROP FUNCTION IF EXISTS holder_key_by_code(INTEGER);
ALTER TABLE HolderKeyEvent DROP COLUMN IF EXISTS code_id;
COMMENT ON TABLE HolderKeyEvent IS
  'P9.1 append-only register of holder key events (bound / rotated / revoked, effective from '
  'an instant). The holder''s PUBLIC key only; the private key never leaves their device. '
  'The first binding is proved by possession of the credential; a rotation or revocation by '
  'the live key''s signature. Written only through uc_record_holder_key_event, which keeps '
  'events in order. Append-only by trigger and by privilege.';

DROP VIEW IF EXISTS HolderRegistrationCodeStatus;
DROP TABLE IF EXISTS HolderRegistrationCode;
DROP FUNCTION IF EXISTS enforce_registration_code_end();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_registrar') THEN
        REVOKE USAGE ON SCHEMA public FROM polaris_registrar;
        EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM polaris_registrar', current_database());
        BEGIN
            DROP ROLE polaris_registrar;
        EXCEPTION WHEN dependent_objects_still_exist THEN
            RAISE NOTICE 'polaris_registrar is kept: another database still holds a privilege of it';
        WHEN insufficient_privilege THEN
            RAISE NOTICE 'polaris_registrar is kept: % may not drop a role', current_user;
        END;
    END IF;
END$$;
