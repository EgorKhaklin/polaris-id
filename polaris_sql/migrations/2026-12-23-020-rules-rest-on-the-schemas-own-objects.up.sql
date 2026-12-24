-- 2026-12-23-020: the rules of the database rest on the schema's own objects.
--
-- A session may hold tables, routines and triggers of its own in its temporary schema. None of them
-- answers a rule, and none sets one to work:
--   - every trigger function names the path `public, pg_temp`. pg_catalog is searched first, the
--     schema second and the session's temporary tables last;
--   - a rule that admits the schema owner's routines compares current_user with the owner of the
--     table the trigger fires on (TG_RELID): the purge's exception to append-only, the revocation of
--     a credential, the end of a trust attestation;
--   - a trigger function that runs as its owner (SECURITY DEFINER, nineteen of them) asks the same first,
--     and refuses on a table that is not its owner's: it fires only on the schema's own tables;
--   - a trigger function is executable by its owner alone. PostgreSQL asks for EXECUTE when a trigger
--     is created, not when it fires, so every role's writes meet the rules as before;
--   - AgencyEvent, AppUserEvent, RelyingPartyEvent and EnrollmentStatusEvent accept a row only from
--     the table's owner. Their four recorders become SECURITY DEFINER, and the application role's
--     INSERT goes, with its UPDATE and DELETE on the first three. db_role stays the session's own.
--     The six routines the rules and the owner-run routines call name the path as their callers do;
--   - the routines that lock and detach the event partitions act on the schema's own four tables;
--   - once a recovery request is decided, who recorded its biometric check and its sworn statement stays
--     as it is, like the channels themselves (enforce_recovery_request_immutability);
--   - neither PUBLIC nor polaris_app creates in the schema public, and an object another role made there
--     stops the migration (a superuser's only where a rule compares its owner).
--
-- How: 0. nothing, where an object in the schema or a partition of its tables has another owner, or a
-- trigger on them calls a function that is not the owner's in the schema, or a constraint, an index, a default, a
-- policy, a view or a trigger of theirs calls what another role made: the migration stops and says what settles it; 1. all forty-four trigger functions and the six
-- routines they call are written with the canonical text of 05_procedures.sql and 06_triggers.sql
-- (check_migrations_do_not_revert_canonical_objects and test_sync_objects_parity.py hold this copy to it);
-- 2. the two partition routines are re-created with the text of 01_schema.sql; 3. the privileges. The
-- migration stops there too, where the right to create in the schema is not the migrating role's to take away.
--
-- phase: expand. No table or column changes, and no code of the previous release uses a privilege
-- this takes away: the recorders write the four records, and they now do it as the owner. A write in
-- flight while this commits may be refused once; it is rolled back whole. The canonical copies live
-- in 01_schema.sql, 05_procedures.sql, 06_triggers.sql and 09_grants.sql.
-- REVERSIBLE: the .down.sql says what it puts back. Idempotent.

-- ---------------------------------------------------------------------------------------------
-- 0. One owner. The routines and the rules name the path public, pg_temp, so what stands in public is
-- what a name in them may resolve to. A row meets the rules of the partition it lands in, and they
-- compare the current role with that partition's owner; and only a trigger function's owner attaches it
-- to the next partition. So what stands in the schema belongs to the owner of the tables or to an
-- extension, and so does every partition of the tables, and every trigger on them calls a function of the
-- owner's in the schema. The block lists what does not (a superuser's views and plain routines apart), as
-- 09_grants.sql does on every deploy, and stops before anything has changed. scripts/polaris-migrate.sh has
-- run it before, and has waited for the transactions that were open (09_grants.sql, CLOSE and WAIT).
-- ---------------------------------------------------------------------------------------------
-- LOOK: begin
DO $$
DECLARE
    v_path   TEXT;
    v_schema NAME;
    v_owner  OID;
    v_others TEXT;
    v_moves  TEXT;
    v_rules  TEXT;
    v_aside  BOOLEAN;
    v_to     TEXT;
    v_held   TEXT;
BEGIN
    v_path := pg_catalog.current_setting('search_path');
    v_schema := pg_catalog.current_schema();
    SET LOCAL search_path TO pg_catalog, pg_temp;
    IF v_schema IS DISTINCT FROM 'public' THEN
        RAISE EXCEPTION 'the names this session leaves unqualified go to the schema %, not to public',
            coalesce(regexp_replace(v_schema, '[^A-Za-z0-9_]', '?', 'g'), '(none)')
            USING ERRCODE = 'invalid_schema_name',
                  HINT = 'Run it with PGOPTIONS=-csearch_path=public in the environment of psql.';
    END IF;
    v_owner := coalesce((SELECT relowner FROM pg_class WHERE oid = to_regclass('public.identitytoken')),
                        (SELECT oid FROM pg_roles WHERE rolname = current_user));
    v_to := (SELECT s.free FROM (SELECT n, 'polaris_set_aside' || CASE WHEN n > 1 THEN '_' || n ELSE '' END AS free
                                   FROM generate_series(1, (SELECT count(*) + 1 FROM pg_namespace)) n) s
              WHERE NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = s.free) ORDER BY s.n LIMIT 1);
    WITH made(classid, objid, schema, owner, kind) AS (
        SELECT 'pg_class'::regclass::oid, oid, relnamespace, relowner,
               CASE relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'S' THEN 'SEQUENCE'
                            WHEN 'f' THEN 'FOREIGN TABLE' ELSE 'TABLE' END
          FROM pg_class WHERE relkind NOT IN ('i', 'I', 't', 'c')
        UNION ALL
        SELECT 'pg_proc'::regclass, oid, pronamespace, proowner, 'ROUTINE' FROM pg_proc
        UNION ALL
        SELECT 'pg_proc'::regclass, p.oid, p.pronamespace, t.typowner, 'ROUTINE'
          FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner AND r.rolsuper
          JOIN pg_depend d ON d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'i'
          JOIN pg_type t ON d.refclassid = 'pg_type'::regclass AND t.oid = d.refobjid
        UNION ALL
        SELECT 'pg_operator'::regclass, oid, oprnamespace, oprowner, 'OPERATOR' FROM pg_operator
        UNION ALL
        SELECT 'pg_type'::regclass, oid, typnamespace, typowner, 'TYPE' FROM pg_type
        UNION ALL
        SELECT 'pg_opclass'::regclass, oid, opcnamespace, opcowner, 'OPERATOR CLASS' FROM pg_opclass
        UNION ALL
        SELECT 'pg_opfamily'::regclass, oid, opfnamespace, opfowner, 'OPERATOR FAMILY' FROM pg_opfamily
        UNION ALL
        SELECT 'pg_collation'::regclass, oid, collnamespace, collowner, 'COLLATION' FROM pg_collation
        UNION ALL
        SELECT 'pg_conversion'::regclass, oid, connamespace, conowner, 'CONVERSION' FROM pg_conversion
        UNION ALL
        SELECT 'pg_statistic_ext'::regclass, oid, stxnamespace, stxowner, 'STATISTICS' FROM pg_statistic_ext
        UNION ALL
        SELECT 'pg_ts_config'::regclass, oid, cfgnamespace, cfgowner, 'TEXT SEARCH CONFIGURATION' FROM pg_ts_config
        UNION ALL
        SELECT 'pg_ts_dict'::regclass, oid, dictnamespace, dictowner, 'TEXT SEARCH DICTIONARY' FROM pg_ts_dict
    ), parts(objid) AS (
        SELECT i.inhrelid FROM pg_inherits i JOIN pg_class p ON p.oid = i.inhparent
         WHERE p.relkind = 'p' AND p.relnamespace = 'public'::regnamespace AND p.relowner = v_owner
    ), rules(objid, fn, cloned) AS (
        SELECT t.oid, t.tgfoid, t.tgparentid <> 0
          FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
         WHERE NOT t.tgisinternal AND (c.oid IN (SELECT objid FROM parts)
                                       OR (c.relnamespace = 'public'::regnamespace AND c.relowner = v_owner))
    ), others AS (
        SELECT m.classid, m.objid, m.kind, m.owner,
               CASE WHEN r.rolsuper OR (m.classid = 'pg_class'::regclass AND m.objid IN (SELECT objid FROM parts)) THEN 'given'
                    WHEN m.classid = 'pg_proc'::regclass AND m.objid IN (SELECT fn FROM rules) THEN 'written'
                    ELSE 'aside' END AS how
          FROM made m
          JOIN pg_roles r ON r.oid = m.owner
         CROSS JOIN LATERAL (SELECT (m.classid = 'pg_class'::regclass AND m.objid IN (SELECT objid FROM parts))
                                 OR (m.classid = 'pg_proc'::regclass AND m.objid IN (SELECT fn FROM rules)) AS compared) o
         WHERE m.owner <> v_owner
           AND (m.schema = 'public'::regnamespace OR (m.classid = 'pg_class'::regclass AND o.compared))
           AND (NOT r.rolsuper OR o.compared
                OR (m.kind = 'ROUTINE' AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid = m.objid AND p.prosecdef)))
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = m.classid AND d.objid = m.objid AND d.objsubid = 0
                              AND (d.deptype = 'e' OR (d.deptype IN ('a', 'i') AND m.kind = 'SEQUENCE')
                                   OR (d.deptype = 'i' AND m.kind = 'TYPE'
                                       AND NOT EXISTS (SELECT 1 FROM pg_range g WHERE g.rngmultitypid = m.objid))))
           AND NOT (m.kind = 'ROUTINE' AND r.rolname = 'polaris_console_reader'
                    AND m.objid IS NOT DISTINCT FROM to_regprocedure('public.console_read(text, integer, boolean)'))
        UNION ALL
        SELECT 'pg_trigger'::regclass, t.objid, 'TRIGGER', p.proowner, 'dropped'
          FROM rules t JOIN pg_proc p ON p.oid = t.fn
         WHERE NOT t.cloned AND (p.pronamespace <> 'public'::regnamespace OR p.proowner <> v_owner)
    ), listed AS (
        SELECT o.*, i.identity, i.identity !~ '[^A-Za-z0-9_.,()\[\] ]' AS plain, pg_get_userbyid(o.owner) AS role,
               CASE o.how WHEN 'given' THEN format('ALTER %s %%s OWNER TO %s', o.kind,
                                                   replace(quote_ident(pg_get_userbyid(v_owner)), '%', '%%'))
                          WHEN 'aside' THEN format('ALTER %s %%s SET SCHEMA %s', o.kind, v_to)
                          WHEN 'dropped' THEN 'DROP TRIGGER %s' END AS settled
          FROM others o CROSS JOIN LATERAL pg_identify_object(o.classid, o.objid, 0) i
         WHERE NOT (o.how = 'dropped' AND EXISTS (SELECT 1 FROM others f JOIN rules t ON t.fn = f.objid
                                                   WHERE f.classid = 'pg_proc'::regclass AND t.objid = o.objid))
    )
    SELECT string_agg(format('%s %s (%s)', lower(kind), regexp_replace(identity, '[^A-Za-z0-9_.,()\[\] ]', '?', 'g'),
                             regexp_replace(role, '[^ -~]', '?', 'g')), ', ' ORDER BY kind, identity),
           string_agg(CASE WHEN plain THEN format(settled, identity) || ';'
                           ELSE format('DO $do$ BEGIN EXECUTE (SELECT pg_catalog.format(%L, o.identity) FROM '
                                       'pg_catalog.pg_identify_object(%s, %s, 0) o); END $do$;', settled, classid, objid) END,
                      ' ' ORDER BY kind NOT IN ('OPERATOR', 'ROUTINE'), kind, identity) FILTER (WHERE how <> 'written'),
           string_agg(quote_literal(CASE WHEN plain THEN identity ELSE objid::text END), ', ' ORDER BY identity)
                      FILTER (WHERE how = 'written'),
           bool_or(how = 'aside')
      INTO v_others, v_moves, v_rules, v_aside
      FROM listed;
    IF v_rules IS NOT NULL THEN
        v_moves := concat_ws(' ', v_moves, replace(replace(regexp_replace($settle$
            DO $do$ DECLARE f regprocedure; BEGIN
              SET LOCAL search_path TO pg_catalog, pg_temp;
              FOREACH f IN ARRAY ARRAY[<rules>]::regprocedure[] LOOP
                RAISE LOG 'the text of % until it was given to its owner: %', f, pg_get_functiondef(f);
                EXECUTE format('ALTER FUNCTION %s OWNER TO %I', f, <owner>);
                EXECUTE format('CREATE OR REPLACE FUNCTION %s RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
                                SET search_path = pg_catalog, pg_temp SET polaris.rule_unwritten = yes AS %L', f,
                  'BEGIN IF NOT pg_has_role(session_user, (SELECT relowner FROM pg_class WHERE oid = TG_RELID), ''MEMBER'')
                    THEN RAISE EXCEPTION ''a rule of % waits for scripts/polaris-migrate.sh --up and --sync-objects'',
                    TG_TABLE_NAME; END IF;
                    IF TG_OP = ''DELETE'' THEN RETURN OLD; END IF; RETURN NEW; END');
                EXECUTE (SELECT format('REVOKE ALL ON FUNCTION %s FROM PUBLIC%s CASCADE', f, string_agg(', ' || g.role, ''))
                           FROM (SELECT DISTINCT a.grantee::regrole AS role FROM pg_proc p, aclexplode(p.proacl) a
                                  WHERE p.oid = f AND a.grantee NOT IN (0, p.proowner)) g);
              END LOOP;
            END $do$;$settle$, '\s+', ' ', 'g'),
            '<rules>', v_rules), '<owner>', quote_literal(pg_get_userbyid(v_owner))));
    END IF;
    IF v_others IS NOT NULL THEN
        RAISE EXCEPTION 'every object in the schema public belongs to the owner of its tables, %, and so does every function '
                        'their triggers call; these do not: %', pg_get_userbyid(v_owner), v_others
            USING ERRCODE = 'object_not_in_prerequisite_state',
                  HINT = format('As a superuser, in this database: %s%s Then run this again.',
                                CASE WHEN v_aside THEN 'CREATE SCHEMA ' || v_to || '; ' END, trim(v_moves));
    END IF;
    WITH types(oid) AS (
        SELECT t.oid FROM pg_type t JOIN pg_roles r ON r.oid = t.typowner LEFT JOIN pg_type e ON e.typarray = t.oid
         WHERE t.typowner <> v_owner AND NOT r.rolsuper
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_type'::regclass AND d.objid = coalesce(e.oid, t.oid) AND d.deptype = 'e')
    ), fns(oid) AS (
        SELECT p.oid FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
         WHERE p.proowner <> v_owner AND NOT r.rolsuper
           AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
        UNION
        SELECT d.objid FROM pg_depend d JOIN types t ON d.refclassid = 'pg_type'::regclass AND t.oid = d.refobjid
         WHERE d.classid = 'pg_proc'::regclass AND d.deptype = 'i'
    ), made(classid, objid) AS (
        SELECT 'pg_type'::regclass::oid, oid FROM types
        UNION ALL
        SELECT 'pg_proc'::regclass, oid FROM fns
        UNION ALL
        SELECT 'pg_operator'::regclass, o.oid FROM pg_operator o WHERE o.oprcode IN (SELECT oid FROM fns)
    ), held AS MATERIALIZED (
        SELECT DISTINCT CASE d.classid WHEN 'pg_rewrite'::regclass THEN 'pg_class'::regclass::oid ELSE d.classid END AS classid,
                        CASE d.classid WHEN 'pg_rewrite'::regclass THEN c.oid ELSE d.objid END AS objid
          FROM pg_depend d JOIN made m ON m.classid = d.refclassid AND m.objid = d.refobjid
          JOIN pg_class c ON (c.relowner = v_owner OR (c.relnamespace = 'public'::regnamespace
                                                       AND c.relowner IN (SELECT oid FROM pg_roles WHERE rolsuper)))
                         AND c.oid = CASE d.classid
               WHEN 'pg_class'::regclass THEN (SELECT oid FROM pg_class WHERE oid = d.objid AND NOT (relkind = 'i' AND relispartition))
               WHEN 'pg_constraint'::regclass THEN (SELECT conrelid FROM pg_constraint WHERE oid = d.objid AND conislocal)
               WHEN 'pg_attrdef'::regclass THEN (SELECT adrelid FROM pg_attrdef WHERE oid = d.objid)
               WHEN 'pg_policy'::regclass THEN (SELECT polrelid FROM pg_policy WHERE oid = d.objid)
               WHEN 'pg_trigger'::regclass THEN (SELECT tgrelid FROM pg_trigger WHERE oid = d.objid AND tgparentid = 0)
               WHEN 'pg_rewrite'::regclass THEN (SELECT ev_class FROM pg_rewrite WHERE oid = d.objid) END
    )
    SELECT string_agg(format('%s %s', i.type, regexp_replace(i.identity, '[^A-Za-z0-9_.,()\[\] ]', '?', 'g')), ', '
                      ORDER BY i.type, i.identity)
      INTO v_held
      FROM held CROSS JOIN LATERAL pg_identify_object(classid, objid, 0) i;
    IF v_held IS NOT NULL THEN
        RAISE EXCEPTION 'nothing of the owner''s uses a function, an operator or a type another role made; these do: %', v_held
            USING ERRCODE = 'object_not_in_prerequisite_state',
                  HINT = 'As its owner, make each again from its text in the release this database was last deployed from, as '
                         'docs/operator/OPERATIONS.md says under "One owner". Then run this again.';
    END IF;
    PERFORM set_config('search_path', v_path, true);
END$$;
-- LOOK: end

-- ---------------------------------------------------------------------------------------------
-- 1. The trigger functions, and the routines they call, as 05_procedures.sql and 06_triggers.sql define them.
-- ---------------------------------------------------------------------------------------------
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

-- The LANGUAGE sql routines the rules and the owner-run routines call, with the path in their own text.
CREATE OR REPLACE FUNCTION _app_user_role_rank(p_role TEXT) RETURNS INTEGER
LANGUAGE sql IMMUTABLE
SET search_path = public, pg_temp
AS $$
    -- The one place the role ladder is written down. An auditor reads, an operator
    -- acts, an admin changes who may do either.
    SELECT CASE p_role WHEN 'auditor' THEN 1 WHEN 'operator' THEN 2
                       WHEN 'admin' THEN 3 ELSE 0 END;
$$;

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

CREATE OR REPLACE FUNCTION _app_user_rescopes(p_op TEXT, p_old AppUser, p_new AppUser)
RETURNS BOOLEAN LANGUAGE sql IMMUTABLE
SET search_path = public, pg_temp
AS $$
    SELECT p_op = 'UPDATE' AND p_new.agency_id IS DISTINCT FROM p_old.agency_id;
$$;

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

-- ---------------------------------------------------------------------------------------------
-- 2. The partition routines, as 01_schema.sql defines them.
-- ---------------------------------------------------------------------------------------------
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

-- ---------------------------------------------------------------------------------------------
-- 3. The privileges, as 09_grants.sql leaves them.
-- ---------------------------------------------------------------------------------------------
DO $$
DECLARE
    v_sig   TEXT;
    v_app   BOOLEAN := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app');
    v_owner NAME := (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public.identitytoken'::regclass);
BEGIN
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    IF v_app THEN
        REVOKE CREATE ON SCHEMA public FROM polaris_app;
    END IF;
    IF has_schema_privilege('public', 'public', 'CREATE')
       OR (CASE WHEN v_app THEN has_schema_privilege('polaris_app', 'public', 'CREATE') ELSE FALSE END)
       OR NOT has_schema_privilege(v_owner, 'public', 'CREATE') THEN
        RAISE EXCEPTION 'only % may create in the schema public, and % cannot settle that: the schema belongs to %',
            v_owner, current_user, (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'public')
            USING ERRCODE = 'insufficient_privilege',
                  HINT = format('As a superuser, in this database: ALTER SCHEMA public OWNER TO %I; Then run this again.',
                                v_owner);
    END IF;
    FOR v_sig IN
        SELECT p.oid::regprocedure::text
          FROM pg_proc p
         WHERE p.pronamespace = 'public'::regnamespace AND p.prorettype = 'trigger'::regtype
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', v_sig);
        IF v_app THEN
            EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM polaris_app', v_sig);
        END IF;
    END LOOP;
    IF v_app THEN
        REVOKE UPDATE, DELETE ON AgencyEvent, AppUserEvent, RelyingPartyEvent FROM polaris_app;
        REVOKE INSERT ON AgencyEvent, AppUserEvent, RelyingPartyEvent, EnrollmentStatusEvent FROM polaris_app;
    END IF;
END$$;
