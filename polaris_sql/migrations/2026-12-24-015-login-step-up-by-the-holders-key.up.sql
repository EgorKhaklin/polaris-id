-- 2026-12-24-015: a login is stepped up by the holder's own key, and a first
-- holder key is bound with a one-time code handed over in person.
--
-- CORE-BUG: docs/design/auth-broker.md promises that the step-up makes the holder present a proof.
-- The step-up is a statement the holder's registered key signs for one relying party, one nonce
-- and one PKCE challenge (polaris-login-proof/1), and only a key whose chain began with a
-- registration code counts.
--
--   RelyingParty.require_holder_key   the registered step-up, TRUE wherever require_zk was TRUE.
--                                     require_zk stays, kept equal both ways by a trigger, for the
--                                     previous release's processes and commands; a later contract
--                                     migration drops it.
--   HolderRegistrationCode            the codes, by the key derived from each, erased when the code
--                                     is used or replaced. Its status view shows dates only.
--   HolderKeyEvent.code_id            the code that bound a key; empty on a key bound without one.
--   holder_key_by_code                the live key, when its chain began with a code.
--   uc_create_registration_code       makes a code: polaris_registrar, a login of its own.
--   uc_register_holder                binds a key with a code: the application role.
--   uc_record_holder_key_event        refuses 'bound'; rotations and revocations as before.
--   RelyingPartySubjectKey            the key each relying party's login subjects are made with,
--                                     given by the statement that registers the party. A party this
--                                     migration finds gets an empty one: its subjects stay as they
--                                     are until its owner renews them.
--   uc_login_subjects                 the finished subjects: the application role.
--   uc_renew_login_subject            the next key, with an overlap: the owner.
--
-- After it: a key bound before it keeps working where a holder proof is asked, and steps no login
-- up until its holder registers with a code. A migrating role that is not a superuser needs
-- CREATEROLE, or polaris_registrar made before; if it may not set the logging of polaris_registrar,
-- it says so and goes on (docs/operator/SECRETS.md has the statement for the server's superuser).
--
-- phase: expand. REVERSIBLE: the .down.sql drops the codes and the column that names them, and
-- require_zk still holds every relying party's step-up. It drops the subject keys too, and says
-- what that means for a party whose key is not empty. Idempotent.

-- The tables, routines and rules below are made as the owner of the tables, so they are that role's when
-- a superuser runs this too: a routine that runs as its owner, and a rule that asks for the table's
-- owner, stop the next migration and the next deploy where they belong to another role.
DO $$
BEGIN
    PERFORM set_config('role', pg_get_userbyid(c.relowner), false)
       FROM pg_class c WHERE c.oid = 'public.identitytoken'::regclass;
END$$;

ALTER TABLE RelyingParty ADD COLUMN IF NOT EXISTS require_holder_key BOOLEAN NOT NULL DEFAULT FALSE;
-- Before the new trigger functions: carrying the policy over is not a decision about it, so the
-- functions in place, which know nothing of this column, record none.
UPDATE RelyingParty SET require_holder_key = TRUE WHERE require_zk AND NOT require_holder_key;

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

COMMENT ON TABLE RelyingPartyEvent IS
  'Append-only record of every decision about an outside relying party (v9.425): '
  'registration, policy change, enable/disable, secret rotation, rename. Written by '
  'the trg_relying_party_audited trigger from the row diff, not by the caller, so a '
  'change made in psql is recorded on the same terms as one made through the CLI. '
  '`weakened` marks a change that reduced what the party must satisfy before it '
  'learns something about a person -- the step-up turned off is the '
  'case this table exists for.';

CREATE TABLE IF NOT EXISTS HolderRegistrationCode (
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_one_live_registration_code ON HolderRegistrationCode (token_id)
    WHERE spent_at IS NULL AND replaced_at IS NULL;
-- Every code of a credential, ended ones included: the key to IdentityToken reads through it.
CREATE INDEX IF NOT EXISTS idx_registration_code_token ON HolderRegistrationCode (token_id);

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

ALTER TABLE HolderKeyEvent ADD COLUMN IF NOT EXISTS code_id BIGINT
    REFERENCES HolderRegistrationCode(code_id) CONSTRAINT uq_holder_key_event_code UNIQUE;
ALTER TABLE HolderKeyEvent DROP CONSTRAINT IF EXISTS chk_holder_key_code_on_bound;
ALTER TABLE HolderKeyEvent ADD CONSTRAINT chk_holder_key_code_on_bound
    CHECK (code_id IS NULL OR event = 'bound');
COMMENT ON TABLE HolderKeyEvent IS
  'P9.1 append-only register of holder key events (bound / rotated / revoked, effective from '
  'an instant). The holder''s PUBLIC key only; the private key never leaves their device. '
  'A binding is proved by a one-time registration code (code_id; empty on a key bound without '
  'one), a rotation or revocation by the live key''s signature. Written only through '
  'uc_register_holder and uc_record_holder_key_event, which keep events in order. Append-only '
  'by trigger and by privilege.';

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

CREATE TABLE IF NOT EXISTS RelyingPartySubjectKey (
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
CREATE UNIQUE INDEX IF NOT EXISTS uq_rp_subject_key_current ON RelyingPartySubjectKey (rp_id) WHERE ends_at IS NULL;

-- The planner keeps no sample of the keys: ANALYZE passes this column over.
ALTER TABLE RelyingPartySubjectKey ALTER COLUMN key SET STATISTICS 0;

COMMENT ON TABLE RelyingPartySubjectKey IS
  'The key each relying party''s login subjects are made with, by version; ends_at is empty on the '
  'current one. An empty key (version 1 only) stands for the unkeyed subject. The owner''s table: '
  'the application asks uc_login_subjects for the finished values.';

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

-- The parties registered before the keys, after the trigger above holds the table: none is missed.
INSERT INTO RelyingPartySubjectKey (rp_id, version, key)
SELECT r.rp_id, 1, NULL FROM RelyingParty r
 WHERE NOT EXISTS (SELECT 1 FROM RelyingPartySubjectKey k WHERE k.rp_id = r.rp_id);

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

-- The application role is given every new table and function by default privilege; the rest of this
-- file is what it, and the counter's login, may do.
REVOKE ALL ON HolderRegistrationCode, HolderRegistrationCodeStatus FROM PUBLIC, polaris_app;
REVOKE ALL ON SEQUENCE holderregistrationcode_code_id_seq FROM PUBLIC, polaris_app;
GRANT SELECT (code_id, token_id, created_at, expires_at, spent_at, replaced_at)
    ON HolderRegistrationCode TO polaris_app;
GRANT SELECT ON HolderRegistrationCodeStatus TO polaris_app;
REVOKE ALL ON FUNCTION uc_create_registration_code(TEXT, BYTEA, INTEGER) FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION polaris_hmac_sha256(BYTEA, BYTEA) FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION mirror_relying_party_step_up(), enforce_registration_code_end() FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION uc_register_holder(TEXT, BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION uc_register_holder(TEXT, BYTEA) TO polaris_app;
REVOKE ALL ON RelyingPartySubjectKey FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION uc_renew_login_subject(TEXT, INTEGER) FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION uc_login_subjects(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION uc_login_subjects(TEXT, TEXT) TO polaris_app;
REVOKE ALL ON FUNCTION give_relying_party_a_subject_key(), record_login_subject_renewal() FROM PUBLIC, polaris_app;

-- A role is the server's: the role that runs this makes it.
RESET ROLE;
DO $$
DECLARE
    v RECORD;
BEGIN
    -- Its right to log in is the operator's to give, so a role that has it keeps it.
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_registrar') THEN
        CREATE ROLE polaris_registrar NOLOGIN NOINHERIT;
    ELSIF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_registrar' AND rolinherit) THEN
        ALTER ROLE polaris_registrar NOINHERIT;
    END IF;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO polaris_registrar', current_database());

    -- What it sends is as good as the code until the code is used, so no statement of this login
    -- is written to the server's log, itself or in a printed plan, or shown in pg_stat_activity. A
    -- block of its own: the role stays when the settings are refused.
    BEGIN
        FOR v IN SELECT * FROM (VALUES ('log_statement', 'none'), ('log_min_duration_statement', '-1'),
                                       ('log_min_duration_sample', '-1'), ('log_transaction_sample_rate', '0'),
                                       ('log_min_error_statement', 'panic'), ('track_activities', 'off'),
                                       ('debug_print_parse', 'off'), ('debug_print_rewritten', 'off'),
                                       ('debug_print_plan', 'off')) s(name, value)
        LOOP
            IF NOT EXISTS (SELECT 1 FROM pg_db_role_setting
                            WHERE setdatabase = 0 AND setrole = 'polaris_registrar'::regrole
                              AND v.name || '=' || v.value = ANY (setconfig)) THEN
                EXECUTE format('ALTER ROLE polaris_registrar SET %I = %L', v.name, v.value);
            END IF;
        END LOOP;
    EXCEPTION WHEN insufficient_privilege THEN
        -- A managed server keeps these settings to its superuser. polaris-id registration-code
        -- reads them on its own connection and makes no code while its statements would be logged.
        RAISE NOTICE 'statement logging for polaris_registrar was not set by this role: %', SQLERRM;
    END;
END$$;

GRANT USAGE ON SCHEMA public TO polaris_registrar;
GRANT EXECUTE ON FUNCTION uc_create_registration_code(TEXT, BYTEA, INTEGER) TO polaris_registrar;
