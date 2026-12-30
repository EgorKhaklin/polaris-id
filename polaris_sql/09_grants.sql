-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Egor Khaklin and the Polaris contributors
-- ============================================================================
-- POLARIS — IDENTITY TOKEN SYSTEM
-- 09_grants.sql : Application-role privileges
--
-- Creates the polaris_app database role used by the Flask web app and the
-- polaris-cli tool, with the minimum privilege set needed:
--   - CONNECT on the database
--   - USAGE on the public schema
--   - SELECT, INSERT, UPDATE, DELETE on tables
--   - USAGE, SELECT on sequences (for SERIAL/IDENTITY columns)
--   - EXECUTE on functions (for the UC stored procedures)
--
-- Notably absent: any DDL privileges (CREATE/DROP/ALTER). This is intentional
-- defense-in-depth for the SQL console: even if the application-layer
-- whitelist were bypassed, DROP TABLE would still be rejected by Postgres.
--
-- Default privileges are also configured so future objects added to the public
-- schema (e.g. by future migrations) inherit the same grant pattern.
-- ============================================================================

-- 2026-12-23. This file begins with three steps, and nothing else of it runs before the third has passed.
-- scripts/polaris-migrate.sh runs the three, between their marks, before anything else it does as the owner
-- (--up, --down, --sync-objects), and scripts/polaris-db-init.sh the last two before it loads a database. Each
-- names its search path before it calls anything: pg_catalog alone, so nothing the schema public holds is called.
--
-- 1. CLOSE. Neither PUBLIC nor polaris_app creates in the schema. A server initialized as PostgreSQL 15 or later
-- gives neither the right; one initialized before that and upgraded keeps PUBLIC's CREATE, and a dump carries it
-- into the database it is restored in. Where the schema belongs to another role and the one running this file is no
-- superuser, PostgreSQL answers the REVOKE with a warning and keeps the right. So the block reads the right back:
-- where PUBLIC or polaris_app keeps it, or the owner of the tables, who makes the partitions, would lose it, the
-- file stops and names the statement a superuser runs. Then it commits, which is why this file runs outside a
-- transaction block.
-- CLOSE: begin
DO $$
DECLARE
    v_owner NAME;
    v_app   BOOLEAN;
BEGIN
    SET LOCAL search_path TO pg_catalog, pg_temp;
    IF transaction_timestamp() <> statement_timestamp() THEN
        RAISE EXCEPTION '09_grants.sql commits its first step before it takes the next: run it outside a transaction block'
            USING ERRCODE = 'active_sql_transaction';
    END IF;
    v_owner := coalesce((SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass('public.identitytoken')),
                        current_user);
    v_app := to_regrole('polaris_app') IS NOT NULL;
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
    COMMIT;
END$$;
-- CLOSE: end

-- 2. WAIT. A transaction that was open when the first step committed may still commit an object it made before.
-- So the block takes the list of the transactions open in this database now and waits until each has ended, 60
-- seconds at most (polaris.open_transactions_timeout, an interval, sets another limit); where one stays open, or
-- is prepared, it stops and names the process. pg_locks shows every role the lock each open transaction holds on
-- its own number, where pg_stat_activity shows another role's start time to a superuser alone.
-- WAIT: begin
DO $$
DECLARE
    v_open  TEXT[];
    v_left  TEXT;
    v_until TIMESTAMPTZ;
BEGIN
    SET LOCAL search_path TO pg_catalog, pg_temp;
    v_open := ARRAY(SELECT l.virtualtransaction
                      FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
                     WHERE l.locktype = 'virtualxid' AND l.virtualxid = l.virtualtransaction
                       AND a.datname = current_database() AND a.usesysid IS NOT NULL AND l.pid <> pg_backend_pid());
    v_until := clock_timestamp() + coalesce(nullif(current_setting('polaris.open_transactions_timeout', true), ''),
                                            '60 seconds')::interval;
    LOOP
        v_left := (SELECT string_agg('process ' || l.pid, ', ' ORDER BY l.pid) FROM pg_locks l
                    WHERE l.locktype = 'virtualxid' AND l.virtualxid = l.virtualtransaction
                      AND l.virtualtransaction = ANY (v_open));
        IF v_left IS NULL THEN
            v_left := (SELECT string_agg('the prepared transaction ' || transaction, ', ') FROM pg_prepared_xacts
                        WHERE database = current_database());
        END IF;
        EXIT WHEN v_left IS NULL;
        IF clock_timestamp() >= v_until THEN
            RAISE EXCEPTION 'a transaction is still open from before the right to create in the schema public was taken: %', v_left
                USING ERRCODE = 'object_in_use',
                      HINT = 'Let it finish or end it (pg_terminate_backend, ROLLBACK PREPARED). Then run this again.';
        END IF;
        PERFORM pg_sleep(0.1);
    END LOOP;
END$$;
-- WAIT: end

-- 3. LOOK. What stands in the schema is its owner's. The routines name the path public, pg_temp, so a relation, a
-- routine, an operator or a type in public is what a name in them may resolve to. The block lists each object there
-- that belongs neither to the owner of the tables nor to an extension, each partition of the tables that belongs to
-- another role, and each trigger on the tables that calls a function which is not the owner's or not in public (a
-- trigger holds its function by number, wherever that function is moved); the console reader's own console_read
-- (below) is left out. A range type's functions, which the server gives to its superuser, count as the type's owner's;
-- what hangs on another object is left out where it moves with it (an array type, a row type, a table's sequence).
-- A superuser that deploys to another owner's schema owns the views and routines the files make
-- anew, so an object of a superuser is listed only where a rule compares its owner: a partition, a trigger function
-- that fires on the tables, a routine that runs as its owner. Where the list is not empty the file stops, and names
-- the statement a superuser runs. A partition and an object of a superuser are given to the owner. A trigger
-- function of the tables that another role owns is given to the owner without that role's text, which goes to the
-- server's log: in one transaction it becomes the owner's, runs as its caller with no EXECUTE for anybody else, and
-- holds a few lines that refuse the application's writes to the table until a deploy has written the rule (every
-- trigger function is written by 05_procedures.sql or 06_triggers.sql, and by migration 2026-12-23-020). A trigger
-- whose function stands elsewhere is dropped, and 06_triggers.sql makes those of Polaris again. Any other object is
-- moved, as it is and with the owner it has, to a new schema, which nothing searches: polaris_set_aside, or where that
-- exists polaris_set_aside_2, and so on. So the statement runs also where an object of the same name was moved before.
-- A name is shown, and put in the statement, only as far as it consists of letters, digits, blanks and
-- `_ . , ( ) [ ]`: any other character is shown as `?`, and the statement finds that object by its number. Operators and
-- routines are moved first: they are named by types that move after them. The block refuses as well where the
-- session would make its own objects in a schema other than public, and, once the list is empty, where a constraint,
-- an index, a default, a policy, a view or a trigger of the tables uses a function, an operator or a type another role
-- made (a cast to a domain runs the domain's check): each holds it by number, wherever it was moved. (What a partition
-- has from its table goes with the table's.)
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

-- A rule given to the owner has been written since, by the files that ran before this one or by a migration. One
-- that no file writes is no rule of Polaris: the file names the statement that drops it with its triggers.
DO $$
DECLARE
    v_rules TEXT;
    v_drops TEXT;
BEGIN
    SELECT string_agg(regexp_replace(p.oid::regprocedure::text, '[^A-Za-z0-9_.,()\[\] ]', '?', 'g'), ', ' ORDER BY p.oid),
           string_agg(format('EXECUTE ''DROP FUNCTION '' || %s::regprocedure || '' CASCADE'';', p.oid), ' ' ORDER BY p.oid)
      INTO v_rules, v_drops
      FROM pg_proc p
     WHERE p.pronamespace = 'public'::regnamespace AND 'polaris.rule_unwritten=yes' = ANY (p.proconfig);
    IF v_rules IS NOT NULL THEN
        RAISE EXCEPTION 'nothing has written these trigger functions since they were given to their owner: %', v_rules
            USING ERRCODE = 'object_not_in_prerequisite_state',
                  HINT = format('scripts/polaris-migrate.sh --sync-objects writes the rules of Polaris. Where it leaves one, as '
                                'its owner: DO $do$ BEGIN %s END $do$; Then run this again.', v_drops);
    END IF;
END$$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
        CREATE ROLE polaris_app WITH LOGIN PASSWORD 'polaris_dev_password';
    END IF;
END$$;

-- 2026-12-24. From here to its last line the file is one transaction. The grants on all tables and all functions are
-- wider than what polaris_app keeps, polaris_console_reader is lent CREATE on the schema, and a deploy runs this file on
-- a database in use: until the COMMIT every other session sees the rights as they were. Where a statement fails, they
-- stay so.
BEGIN;

-- Grant CONNECT on the CURRENT database, not a hardcoded name. This file loads
-- into whatever DB it runs against: 'polaris_test' in dev/CI, 'polaris' in the
-- prod compose. Hardcoding 'polaris_test' made prod init ERROR ("database
-- polaris_test does not exist") under ON_ERROR_STOP, aborting docker-init.sh
-- before it enabled TLS — so the prod stack never came up (found v9.140). Use
-- current_database() dynamically, the same pattern this file already uses for
-- the ALTER DATABASE GUC settings below.
DO $$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO polaris_app', current_database());
END$$;
GRANT USAGE ON SCHEMA public TO polaris_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO polaris_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO polaris_app;

-- 2026-12-24. An authority is created without a key. The application role inserts the four columns of Agency the
-- product writes when it creates one (operator_routes.py, polaris agency-create) and no other: agency_id comes
-- from its sequence, and signing_public_key_hex is set on an authority that stands, by the owner or by an UPDATE
-- that enforce_agency_key_registered (06_triggers.sql) holds to the key register. A column Agency gains later is
-- the role's to insert only once it is named here. A REVOKE on the table takes its columns' grants too, so a
-- second run ends where the first did.
REVOKE INSERT ON Agency FROM polaris_app;
GRANT INSERT (name, agency_type, jurisdiction, authorization_level) ON Agency TO polaris_app;

-- Default privileges for any future objects in the public schema.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO polaris_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO polaris_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT EXECUTE ON FUNCTIONS TO polaris_app;

-- ----------------------------------------------------------------------------
-- 2026-12-23. EXECUTE on every function, and on no trigger function. PostgreSQL asks for EXECUTE
-- on a trigger function when a trigger is created, not when it fires: without it the application's
-- writes meet every rule as before, and only the owner attaches a rule or a recorder to a table.
-- The list is the catalog's, so a trigger function a later migration adds, which the default
-- privileges above hand to polaris_app and PostgreSQL to PUBLIC, is taken back when a deploy runs
-- this file. The grant and the REVOKE are one statement, so no other session sees one without the
-- other. The loop over the definer routines below leaves the trigger functions alone.
-- ----------------------------------------------------------------------------
DO $$
DECLARE
    v_sig TEXT;
BEGIN
    GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO polaris_app;
    FOR v_sig IN
        SELECT p.oid::regprocedure::text
          FROM pg_proc p
         WHERE p.pronamespace = 'public'::regnamespace AND p.prorettype = 'trigger'::regtype
    LOOP
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC, polaris_app', v_sig);
    END LOOP;
END$$;

-- ----------------------------------------------------------------------------
-- v9.85 / C1 append-only as a privilege boundary, not only a trigger.
--
-- The append-only audit-of-record tables are guarded by the
-- reject_audit_modification() trigger, which has a GUC carve-out: it permits
-- UPDATE/DELETE when polaris.purge_in_progress = 'TRUE'. That GUC is a custom
-- setting any role can SET — including polaris_app — so the trigger alone did
-- NOT stop the application role from deleting an audit row:
--
--     SET LOCAL polaris.purge_in_progress = 'TRUE';
--     DELETE FROM TokenLifecycleEvent WHERE event_id = ...;   -- succeeded
--
-- C1 is the thesis (audit-of-record, enforced at the database level), so the
-- trigger must not be the only thing standing between the app role and a
-- forged audit history. The grant model now backs it: polaris_app keeps
-- SELECT + INSERT (append-only IS insert-allowed) but loses UPDATE/DELETE on
-- every append-only table. The sole legitimate DELETE path, uc_archive_purge,
-- is SECURITY DEFINER (owned by a privileged role) and runs the deletes with
-- the owner's rights, inside the admin-gated, checkpoint-writing transaction.
-- Now even a role that sets the GUC is refused at the ACL layer before the
-- trigger ever fires.
--
-- to_regclass guards each name so this block is robust to load order:
-- AuditAccessLog is created by a later migration, which carries its own
-- matching REVOKE (2026-05-15-003-audit-access-log.up.sql); the loop simply
-- skips any table not yet present.
DO $$
DECLARE
    v_tbl TEXT;
    -- Lowercased on purpose: these tables were created with unquoted
    -- identifiers, so Postgres folded their names to lower case. %I would
    -- quote a MixedCase literal into a case-sensitive name that matches
    -- nothing, so to_regclass would return NULL and every REVOKE would be
    -- silently skipped.
    v_append_only_tables TEXT[] := ARRAY[
        'tokenlifecycleevent',
        'verificationevent',
        'enrollmentstatusevent',
        'anchorbatch',
        'tokenstateepochleaf',
        'duressevent',
        'authauditlog',
        'auditaccesslog',
        -- v9.89: a consumed ZK anti-replay nonce must never be un-consumed
        -- (deleting it re-opens the replay window). polaris_app INSERTs to
        -- consume; it must not UPDATE/DELETE.
        'zkverificationnonce',
        -- v9.125: the right-to-erasure log. uc_pseudonymize_individual INSERTs an erasure
        -- record (as the owner since 2026-09-25); polaris_app must not edit or remove
        -- one, or the erasure log could be made to lie about what happened.
        'individualerasureevent',
        -- P1.11: the retention policy. Superseding one is an UPDATE and belongs to
        -- uc_apply_retention_template, which is SECURITY DEFINER and admin-gated. A
        -- role that could UPDATE this table directly could retire a retention
        -- decision without recording who did it. INSERT is revoked too (2026-09-27).
        'retentionpolicy',
        -- P8.2c: the exchange-receipt transparency log. polaris_app appends a
        -- receipt's hash at mint time; a role that could UPDATE/DELETE could
        -- rewrite the log, which the trigger also forbids.
        'exchangereceiptlog',
        -- P8.2d: the exchange gateway's replay register. polaris_app consumes a
        -- nonce (INSERT); un-consuming one (UPDATE/DELETE) would re-open replay.
        'exchangenonce',
        -- P8.4: the auth broker's consumed-code register (code hashes only).
        'authcodeconsumed',
        -- P8.7b: the authority key register (history is never edited).
        'authoritykeyevent',
        'timestamplog',
        'holderkeyevent',
        -- 2026-09-28: the wallet copy record (docs/design/oid4vci-issuer.md).
        'credentialcopy',
        -- 013 (2026-10-04): the logs' public-chain anchors.
        'chainanchor',
        -- Lab record 017 (2026-10-07): the backup record and the record of reconciliations after
        -- a restore. Their migrations revoked UPDATE and DELETE; a fresh load now does too.
        'backupevent',
        'restorerecord',
        -- 2026-12-23: the records of changes to authorities, operator accounts and relying
        -- parties. Nothing that runs as polaris_app changes or deletes a row in them, or
        -- inserts one (the REVOKE INSERT is below, with the other records').
        'agencyevent',
        'appuserevent',
        'relyingpartyevent'
    ];
BEGIN
    FOREACH v_tbl IN ARRAY v_append_only_tables LOOP
        IF to_regclass(format('public.%I', v_tbl)) IS NOT NULL THEN
            EXECUTE format('REVOKE UPDATE, DELETE ON %I FROM polaris_app', v_tbl);
        END IF;
    END LOOP;
END$$;

-- 1.0.0-rc.40. The loop above names the partitioned PARENTS, and the blanket grant at the top
-- of this file reached every PARTITION too, where it stayed: polaris_app could delete audit
-- rows from a partition directly. polaris_lock_event_partitions (01_schema.sql) strips a
-- partition to SELECT for the application role; the partition manager calls it after each
-- partition it creates.
SELECT polaris_lock_event_partitions();

-- 1.0.0-rc.40. TokenLifecycleEvent is written only by uc1_issue_and_activate, uc5_bind_device,
-- uc_bulk_issue and the audit_token_state_change trigger, all SECURITY DEFINER now. The
-- application role keeps SELECT and loses INSERT, so it cannot append a lifecycle event
-- nothing did.
REVOKE INSERT ON TokenLifecycleEvent FROM polaris_app;

-- 2026-09-25. An epoch is written only by uc11_close_epoch, SECURITY DEFINER now. With INSERT
-- the application role could write an epoch below the anonymity floor, or one whose
-- committed_count (what the verifier reads as the anonymity set) its leaves do not bear out.
REVOKE INSERT, UPDATE, DELETE ON TokenStateEpoch FROM polaris_app;
REVOKE INSERT ON TokenStateEpochLeaf FROM polaris_app;

-- 2026-09-25. A federation trust edge is recorded only by uc10_attest_trust (SECURITY DEFINER,
-- admin-gated). With INSERT the application role could record one no admin signed, and the
-- signing pass would sign it. UPDATE stays, for attaching the signature; the trigger admits a
-- revocation only from uc10_revoke_attestation.
REVOKE INSERT ON AgencyTrustAttestation FROM polaris_app;

-- 2026-10-01 (review S2). The holder key register is written only by uc_record_holder_key_event
-- (SECURITY DEFINER), which sets the instant and holds bound / rotated / revoked in order. Since
-- 1.0.0-rc.69 the route records every event through it, so the INSERT goes in the contract step
-- (migration 2026-10-01-003).
REVOKE INSERT ON HolderKeyEvent FROM polaris_app;

-- 2026-10-04 (THREAT-MODEL). A credential's signatures are written only by the issuance,
-- recovery, bulk and migration procedures (SECURITY DEFINER) and by the population migration,
-- which is the schema owner's (polaris migrate-population). With INSERT the application role
-- could plant a signature row for a credential, keyless or under a key of its own; with UPDATE
-- it could move a deprecation date. Possession under real signing already refuses a key the
-- authority never registered; this closes the write itself.
REVOKE INSERT, UPDATE, DELETE ON TokenSignature FROM polaris_app;

-- 2026-09-25. The anchoring layer is written only by close_anchor_batch (SECURITY DEFINER) and by
-- the sample data. With INSERT on AnchorBatch the application role could record a batch whose
-- size no leaves bear out, or under a deprecated algorithm; with UPDATE on BlockchainAnchor,
-- which has no trigger, it could move an anchor into another batch or rewrite its Merkle proof
-- after the batch closed. The application writes neither table.
REVOKE INSERT ON AnchorBatch FROM polaris_app;
REVOKE INSERT, UPDATE, DELETE ON BlockchainAnchor FROM polaris_app;

-- 2026-09-25. Three append-only records the application never writes directly, each written by a
-- SECURITY DEFINER procedure that refuses what a direct INSERT would not: a duress event for a
-- credential with no duress code enrolled (uc12_record_duress), an archive checkpoint for a purge
-- that did not run (uc_archive_purge), an erasure that did not happen (uc_pseudonymize_individual).
-- Append-only means a fabricated row in any of them is permanent.
REVOKE INSERT ON DuressEvent FROM polaris_app;
REVOKE INSERT ON LifecycleArchiveCheckpoint FROM polaris_app;
REVOKE INSERT ON IndividualErasureEvent FROM polaris_app;

-- 2026-12-23. The four records their triggers write: the changes to authorities, operator accounts
-- and relying parties, and a person's enrollment status. Each recorder (record_agency_change,
-- record_app_user_change, record_relying_party_change, seed_default_enrollment_status) is SECURITY
-- DEFINER, so the role whose write it records needs no INSERT on the record.
REVOKE INSERT ON AgencyEvent, AppUserEvent, RelyingPartyEvent, EnrollmentStatusEvent FROM polaris_app;

-- 2026-09-28. A wallet copy is recorded only by uc_issue_credential_copy (SECURITY DEFINER), which
-- refuses a credential that is not ACTIVE. With INSERT the application role could record a copy
-- the procedure would refuse, and the status list, computed from these rows, would publish it as
-- VALID for as long as its credential stayed ACTIVE. The application reads the record; it does
-- not write it.
REVOKE INSERT ON CredentialCopy FROM polaris_app;

-- 013 (2026-10-04). A chain anchor is recorded by the operator, as the schema owner, after its
-- proof verifies (`polaris anchor-record`). The application publishes the record; with INSERT it
-- could publish an anchor no one verified beside the heads.
REVOKE INSERT ON ChainAnchor FROM polaris_app;

-- Lab record 017 (2026-10-07). A backup is recorded by the backup scripts, as the schema owner,
-- after it completed. The application reads the newest per kind for /metrics; with INSERT it could
-- record a backup that never ran and silence PolarisBackupStale.
REVOKE INSERT ON BackupEvent FROM polaris_app;

-- Lab record 017 (2026-10-07). A reconciliation after a restore is recorded by
-- scripts/polaris-reconcile-restore.py, as the schema owner. With INSERT the application could
-- record a restore as reconciled that never was.
REVOKE INSERT ON RestoreRecord FROM polaris_app;

-- 2026-09-25. The credential tables. A credential, its permissions, a revocation-list entry, a
-- device binding and a recovery request are each created only by a use-case procedure, all
-- SECURITY DEFINER: uc1_issue_and_activate and uc_bulk_issue (issuance: two-witness signing, the
-- algorithm authorization, the enrolment evidence), uc4/uc8/uc9 (the revocation list), uc5 (device
-- binding), uc9_initiate_recovery (recovery). The application inserts none of them directly; with
-- INSERT its role could create a credential that never passed issuance.
REVOKE INSERT ON IdentityToken FROM polaris_app;
REVOKE INSERT ON TokenPermission FROM polaris_app;
REVOKE INSERT ON RevocationList FROM polaris_app;
REVOKE INSERT ON DeviceBinding FROM polaris_app;
REVOKE INSERT ON RecoveryRequest FROM polaris_app;

-- 2026-09-25. The UPDATE doors. uc9_complete_recovery approves only when the request shows all
-- three out-of-band channels (biometric, sworn statement, witness co-sign), and the application
-- role could set all three itself with a plain UPDATE, so "three independent channels" was one
-- role's word. The bulk-issuance batch could have issued_at reset, re-opening uc_bulk_issue's
-- "already issued" refusal. The application updates none of these; their procedures are SECURITY
-- DEFINER. Since 1.0.0-rc.60 the channels are recorded through uc9_record_recovery_channel
-- (SECURITY DEFINER), gated per channel and attributed; see docs/design/recovery-ceremony.md.
REVOKE UPDATE, DELETE ON RecoveryRequest FROM polaris_app;
REVOKE UPDATE, DELETE ON BulkEnrollmentBatch FROM polaris_app;
REVOKE UPDATE, DELETE ON BulkEnrollmentStaging FROM polaris_app;

-- 2026-09-25. A credential's permissions, its device bindings and its revocation-list entries
-- carry no trigger (the revocation list only on status), and the application role held UPDATE and
-- DELETE on all three without using either. It could widen the contexts a credential is valid in,
-- revive a revoked device binding or extend it, and delete or re-date a revocation so the
-- verifiers' feeds stop listing a revoked token. The procedures that write them are SECURITY DEFINER.
REVOKE UPDATE, DELETE ON TokenPermission FROM polaris_app;
REVOKE UPDATE, DELETE ON DeviceBinding FROM polaris_app;
REVOKE UPDATE, DELETE ON RevocationList FROM polaris_app;

-- 1.0.0-rc.58: the algorithm registry and each authority's algorithm authorizations are written
-- by nothing the application runs. Deprecating an algorithm is an operator ceremony in psql
-- (docs/operator/OPERATIONS.md), and uc1, uc8 and uc_bulk_issue read AgencyAlgorithmAuth to
-- decide who may issue and who may co-sign a revocation. With write access the application role
-- un-deprecated ECDSA-P256, relabelled it quantum_resistant, and could grant any authority BOTH.
REVOKE INSERT, UPDATE, DELETE ON CryptographicAlgorithm FROM polaris_app;
REVOKE INSERT, UPDATE, DELETE ON AgencyAlgorithmAuth FROM polaris_app;
-- 1.0.0-rc.59: the verification contexts carry the proof policy (requires_biometric,
-- min_security_level) an authority signs into its institutional registry. Nothing the
-- application runs writes them; with write access its role lowered a context's policy and the
-- next registry would have carried the weaker one under the authority's signature.
REVOKE INSERT, UPDATE, DELETE ON VerificationContext FROM polaris_app;
-- 1.0.0-rc.62: the migration registry. polaris-migrate.sh treats a migration as applied when the
-- last event schema_version holds for it says so; with INSERT the application role appended an
-- 'applied' row for a pending migration (its file's SHA-256 is public) and the next upgrade
-- skipped it. The migrator runs as the owner; the application only reads the registry.
REVOKE INSERT, UPDATE, DELETE ON schema_version FROM polaris_app;
-- 2026-09-27 (owner-directed): operator accounts. The web application writes only its lockout
-- bookkeeping; creating accounts, changing a role or a password, and deactivating are the
-- operator's CLI, run as the owner. With table-wide INSERT and UPDATE the application role could
-- create an admin, raise its own account to admin, or reset the admin's password.
REVOKE INSERT, UPDATE, DELETE ON AppUser FROM polaris_app;
GRANT UPDATE (failed_login_count, locked_until, last_failed_login_at, last_login_at)
    ON AppUser TO polaris_app;
-- 2026-09-26: the bounds on an authority's own power. docs/design/issuer-discretion.md: "a caller
-- must not choose the bound it is about to be held to". Nothing the application runs writes these
-- (quota-set and discretion-set are the operator's CLI); with UPDATE and INSERT the application
-- role superseded authority 1's revocation bound and set it to 100% a day, under which uc8 never
-- asks for a co-signer. Those two commands now run as the schema owner.
REVOKE INSERT, UPDATE, DELETE ON IssuerDiscretionPolicy FROM polaris_app;
-- 2026-09-27: three registers nothing the web application writes. As polaris_app: a 'registered'
-- AuthorityKeyEvent for an attacker's key, then Agency.signing_public_key_hex set to it (the
-- rc.57 guard only asks that the register hold the key); a CardPersonalization row binding an
-- attacker's normal and duress keys to an ACTIVE credential, which the append-only table then
-- keeps and which refuses the real card; a RetentionPolicy attributed to an operator, around
-- uc_set_retention_policy's admin check (that procedure is SECURITY DEFINER and needs no grant).
-- Key events are the operator's CLI and card personalization is a bench station, both run as
-- the schema owner.
REVOKE INSERT, UPDATE, DELETE ON AuthorityKeyEvent FROM polaris_app;
REVOKE INSERT, UPDATE, DELETE ON CardPersonalization FROM polaris_app;
REVOKE INSERT, UPDATE, DELETE ON RetentionPolicy FROM polaris_app;
-- 2026-09-27: relying parties. Registration and policy are the operator's CLI (rp-register,
-- rp-policy); the web application only stamps last_used_at. As polaris_app, writing its own
-- justification, a zero-knowledge-only party was turned into a full-disclosure one and its client
-- secret replaced with one the attacker knew.
REVOKE INSERT, UPDATE, DELETE ON RelyingParty FROM polaris_app;
GRANT UPDATE (last_used_at) ON RelyingParty TO polaris_app;
REVOKE INSERT, UPDATE, DELETE ON AgencyQuota FROM polaris_app;
-- 2026-09-26: the identity-proofing records. "The level is derived, never asserted" (01_schema.sql),
-- and nothing the application runs writes them (proofing.record_proofing has no route); with INSERT
-- the application role recorded an IAL2 proofing, remote and unsupervised, resting on no evidence.
REVOKE INSERT, UPDATE, DELETE ON EnrollmentProofing FROM polaris_app;
REVOKE INSERT, UPDATE, DELETE ON EnrollmentEvidence FROM polaris_app;
-- An enrollment code is live state behind a one-way-door trigger (hash, channel, issuance and expiry
-- immutable, redemption once, attempts only up), which guards UPDATE only. Migration 2026-09-11-017
-- revoked DELETE, so a code that was issued or redeemed cannot be erased and reissued with no attempts
-- counted; until 2026-10-10 this file did not, and every deploy's --sync-objects granted it back.
REVOKE DELETE ON EnrollmentCode FROM polaris_app;
-- 2026-09-26: the referee vouchings, where an assurance level is minted from somebody's word.
-- Nothing the application runs writes them (referee.record_vouching has no route); with INSERT the
-- application role recorded 26 vouchings by an unproofed referee with no co-signer.
-- trg_vouching_rules now holds the rules for every writer as well.
REVOKE INSERT, UPDATE, DELETE ON RefereeVouching FROM polaris_app;
-- 1.0.0-rc.61: the Athena constitution the /athena console shows (which mechanism enforces
-- each of C1-C10, and the key custody). 16_athena.sql writes it as the owner and revokes these
-- rights itself on a fresh load, where it runs after this file; the object sync runs this file
-- AFTER 16_athena.sql and re-grants every table above, so the revoke is repeated here, for
-- tables that exist.
DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['athena_constitutional_rule', 'athena_rule_enforcement',
                             'athena_key_custody'] LOOP
        IF to_regclass(t) IS NOT NULL THEN
            EXECUTE format('REVOKE INSERT, UPDATE, DELETE ON %I FROM polaris_app', t);
        END IF;
    END LOOP;
END$$;

-- ----------------------------------------------------------------------------
-- v8.15 / R11-6 / M2-11 — System-default GUCs for the issuer-discretion
-- bound enforced by uc8_revoke_token.
--
-- polaris.default_max_revoke_percent — N (percent of agency's outstanding
--                                       tokens) above which a co-signer is
--                                       required.
-- polaris.default_window_days         — W (rolling window) over which
--                                       revocations are counted.
--
-- Per-agency overrides live in IssuerDiscretionPolicy; absence of a row
-- there inherits these defaults. The procedure reads them via
-- current_setting('polaris.default_*', true) and COALESCEs against a
-- hardcoded numeric fallback so a missing GUC degrades to defaults rather
-- than erroring.
--
-- ALTER DATABASE binds the setting to whichever database this file loads
-- into. format(%I) is the safe-identifier path; current_database() picks
-- the live DB name so this works for polaris, polaris_test, or any other
-- deployment target.
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    EXECUTE format(
        'ALTER DATABASE %I SET polaris.default_max_revoke_percent = 5.00',
        current_database());
    EXECUTE format(
        'ALTER DATABASE %I SET polaris.default_window_days = 30',
        current_database());
END$$;

-- ----------------------------------------------------------------------------
-- 1.0.0-rc.28 — the database's clock is UTC.
--
-- CURRENT_DATE and CURRENT_TIMESTAMP answer in the SESSION's timezone, which defaults to
-- whatever the server was initialised with. Trust decisions compare attestation validity with
-- CURRENT_DATE, while _not_expired, the signed status assertion and the standalone verifiers
-- read the UTC date (rc.27). A database initialised outside UTC therefore judged one date and
-- signed another for hours of every day. Pinned here, for every session of this database, so
-- no connection has to remember to ask. The shipped containers already run UTC; this makes
-- that a property of the schema rather than of the image.
--
-- 2026-09-25: a DEFAULT, which a client's PGTZ or SET timezone overrides for its own session.
-- Decisions therefore read polaris_utc_date() (05_procedures.sql), not CURRENT_DATE; this pin
-- remains so that timestamps a session prints and truncates are UTC by default.
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    EXECUTE format('ALTER DATABASE %I SET timezone = %L', current_database(), 'UTC');
END$$;

-- ============================================================================
-- END OF 09_grants.sql
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 2026-09-25. EXECUTE on a SECURITY DEFINER routine is the owner's rights, lent. PostgreSQL
-- grants EXECUTE to PUBLIC on every new routine, and these authenticate their actor by a
-- PARAMETER, so any role that can connect (a replication role given LOGIN, a monitoring
-- account, a pooler's auth user) could run uc8_revoke_token or uc_archive_purge as the owner by
-- naming an agency or an admin. Measured: a role holding no grant at all entered
-- uc8_revoke_token and was stopped only by its business rules. Each definer routine is
-- executable by the application role and nobody else. Looped over the catalog, not listed, so
-- a definer routine added later is covered when this file runs; a migration that adds one
-- carries its own REVOKE (check_definer_routines_pin_search_path holds both). A trigger function
-- is not one of them: the block after the default privileges leaves those to their owner.
-- ----------------------------------------------------------------------------
DO $$
DECLARE
    v_sig TEXT;
BEGIN
    FOR v_sig IN
        SELECT p.oid::regprocedure::text
          FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'public' AND p.prosecdef AND p.prorettype <> 'trigger'::regtype
    LOOP
        EXECUTE format('REVOKE EXECUTE ON ROUTINE %s FROM PUBLIC', v_sig);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
            EXECUTE format('GRANT EXECUTE ON ROUTINE %s TO polaris_app', v_sig);
        END IF;
    END LOOP;
END$$;

-- 2026-10-01 (review F2). The loop above lends every definer routine to the application role,
-- and the retention routines take the acting admin as a PARAMETER, which that role can name at
-- will: as polaris_app, uc_set_retention_policy recorded a policy under an admin it was not, and
-- uc_archive_purge could delete audit rows past the floor. No route calls them; the CLI and
-- scripts/polaris-purge.sh run them as the schema owner. So the application role keeps none of
-- the three. By name, every overload, after the loop that would otherwise lend them again.
DO $$
DECLARE
    v_sig TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
        FOR v_sig IN
            SELECT p.oid::regprocedure::text
              FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'public'
               AND p.proname IN ('uc_archive_purge', 'uc_set_retention_policy', 'uc_apply_retention_template')
        LOOP
            EXECUTE format('REVOKE EXECUTE ON ROUTINE %s FROM polaris_app', v_sig);
        END LOOP;
    END IF;
END$$;

-- 2026-10-01 (lab/strategy/008). The population counts are written only by the owner's routines
-- and triggers: a count the application role could write is a count a compromised application
-- could forge. It reads them, and may fold changes in, which only moves counted changes into the
-- totals. Recounting the whole population SHARE-locks the credential tables, a maintenance act
-- for the owner (the loop above would otherwise lend it).
REVOKE INSERT, UPDATE, DELETE ON PopulationCount, PopulationCountDelta FROM polaris_app;
DO $$
DECLARE
    v_sig TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
        FOR v_sig IN
            SELECT p.oid::regprocedure::text
              FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'public' AND p.proname = 'uc_rebuild_population_counts'
        LOOP
            EXECUTE format('REVOKE EXECUTE ON ROUTINE %s FROM polaris_app', v_sig);
        END LOOP;
    END IF;
END$$;

-- 2026-10-02 (lab/strategy/008, step 4). The enrolment counts, likewise: written only by the
-- owner's triggers and routines; the application role reads them and may fold. EnrollmentCurrent,
-- each person's status behind them, it may not even read: the summary needs only the totals, and
-- a per-person status table would make the list of everyone NOT_ENROLLED cheaper to pull than
-- docs/design/tiered-enrollment.md means it to be (it stays where it was, behind the view). Nor may
-- it write one: that would set a person's enrolment without an event, which the recorder rule on
-- EnrollmentStatusEvent refuses (1.0.0-rc.39). The full rebuild SHARE-locks Individual and the
-- event table, and is the owner's.
REVOKE SELECT, INSERT, UPDATE, DELETE ON EnrollmentCurrent FROM polaris_app;
REVOKE INSERT, UPDATE, DELETE ON EnrollmentCount, EnrollmentCountDelta FROM polaris_app;
DO $$
DECLARE
    v_sig TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
        FOR v_sig IN
            SELECT p.oid::regprocedure::text
              FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'public' AND p.proname = 'uc_rebuild_enrollment_counts'
        LOOP
            EXECUTE format('REVOKE EXECUTE ON ROUTINE %s FROM polaris_app', v_sig);
        END LOOP;
    END IF;
END$$;

-- ----------------------------------------------------------------------------
-- 2026-12-24. The registration codes, and the login that makes them.
--
-- A first holder key is bound with a one-time code handed over in person
-- (docs/design/holder-side-keys.md). The application role must not be able to make one, or the
-- code would prove nothing about the application: it registers a key with a code, through
-- uc_register_holder, and reads a code's dates through HolderRegistrationCodeStatus. The key
-- derived from a code is in no column it may read. The codes are made by polaris_registrar, a
-- login of its own for the counter, which runs that one routine and holds no right on any table.
-- It is created without the right to log in; the operator gives it a password
-- (docs/operator/SECRETS.md), and that secret is never mounted into the application's container.
-- migrations/2026-12-24-015-login-step-up-by-the-holders-key.up.sql carries the same.
-- ----------------------------------------------------------------------------
REVOKE ALL ON HolderRegistrationCode, HolderRegistrationCodeStatus FROM PUBLIC, polaris_app;
REVOKE ALL ON SEQUENCE holderregistrationcode_code_id_seq FROM PUBLIC, polaris_app;
GRANT SELECT (code_id, token_id, created_at, expires_at, spent_at, replaced_at)
    ON HolderRegistrationCode TO polaris_app;
GRANT SELECT ON HolderRegistrationCodeStatus TO polaris_app;
REVOKE ALL ON FUNCTION uc_create_registration_code(TEXT, BYTEA, INTEGER) FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION polaris_hmac_sha256(BYTEA, BYTEA) FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION uc_register_holder(TEXT, BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION uc_register_holder(TEXT, BYTEA) TO polaris_app;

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

-- 2026-12-24. The keys of the login subjects (docs/design/auth-broker.md) are the owner's: the
-- application role asks uc_login_subjects for one credential's finished subjects at one relying
-- party, and neither reads, writes nor renews a key.
REVOKE ALL ON RelyingPartySubjectKey FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION uc_renew_login_subject(TEXT, INTEGER) FROM PUBLIC, polaris_app;
REVOKE ALL ON FUNCTION uc_login_subjects(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION uc_login_subjects(TEXT, TEXT) TO polaris_app;

-- 2026-10-02 (lab/strategy/009, step 4). The activity rollups the Atlas reads, likewise: written only
-- by the owner's triggers and routines; the application role reads them and may fold. Recounting
-- them SHARE-locks both event tables, and is the owner's.
REVOKE INSERT, UPDATE, DELETE ON VerificationRollup, VerificationRollupDaily, VerificationRollupDelta,
    LifecycleRollup, LifecycleRollupDaily, LifecycleRollupDelta FROM polaris_app;
DO $$
DECLARE
    v_sig TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
        FOR v_sig IN
            SELECT p.oid::regprocedure::text
              FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'public' AND p.proname = 'uc_rebuild_activity_rollups'
        LOOP
            EXECUTE format('REVOKE EXECUTE ON ROUTINE %s FROM polaris_app', v_sig);
        END LOOP;
    END IF;
END$$;

-- 2026-09-25: the minimum anonymity set for a zero-knowledge epoch, 20 unless something already
-- set it (the notional sample data sets 1, and says why). uc11_close_epoch refuses to close an
-- epoch below it and the verifier refuses a proof against one.
DO $$
BEGIN
    IF polaris_database_setting('polaris.min_epoch_anonymity_set') IS NULL THEN
        EXECUTE format('ALTER DATABASE %I SET polaris.min_epoch_anonymity_set = 20', current_database());
    END IF;
END$$;

-- ----------------------------------------------------------------------------
-- 2026-10-21. The SQL console reads as a role of its own.
--
-- AuditAccessLog records a read of the four tracked tables (TokenLifecycleEvent,
-- VerificationEvent, AuthAuditLog, DuressEvent) when the route that returns their rows writes
-- the record. The console's SQL is its caller's, so no route can write it for them: an admin's or
-- an auditor's SELECT returned those rows, as polaris_app, and left no record. The console now
-- runs the caller's text inside console_read() (05_procedures.sql, which says what it refuses),
-- a SECURITY DEFINER function this file gives to polaris_console_reader. That role cannot log in,
-- is a member of no role, and holds SELECT on the tables named below and on nothing else:
-- reference data. It holds none of the four, none of the tables whose rows belong to one person
-- or one credential, and no count table: a count cell can be one event, which the Atlas withholds
-- and the console, recording no read, would return.
--
-- The loop above takes PUBLIC's EXECUTE off every definer routine, so the reader runs none of
-- them, and every view runs as its caller, so a view over a tracked table reads nothing for it.
-- migrations/2026-10-21-002-console-reads-as-its-own-role.up.sql carries the same.
-- ----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_console_reader') THEN
        CREATE ROLE polaris_console_reader NOLOGIN NOINHERIT;
    ELSIF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_console_reader'
                     AND (rolcanlogin OR rolinherit)) THEN
        ALTER ROLE polaris_console_reader NOLOGIN NOINHERIT;
    END IF;
    -- A loader that is not a superuser (scripts/polaris-db-init.sh on a managed server) gives the
    -- function to the reader, which takes SET ROLE to it, and replaces it on the next run, which
    -- takes the reader's privileges. Creating the role left it ADMIN on it and neither of those.
    -- The loader stays a member of the reader, WITH INHERIT and SET, after this block, as the next
    -- run needs both; the reader is a member of no role, so the membership runs one way only.
    IF NOT (pg_has_role(current_user, 'polaris_console_reader', 'USAGE')
            AND pg_has_role(current_user, 'polaris_console_reader', 'SET')) THEN
        EXECUTE format('GRANT polaris_console_reader TO %I WITH INHERIT TRUE, SET TRUE', current_user);
    END IF;
END$$;

-- The new owner of a routine needs CREATE on its schema unless a superuser moves it; the reader
-- is lent it for this statement, and the loan never commits.
GRANT CREATE ON SCHEMA public TO polaris_console_reader;
ALTER FUNCTION console_read(TEXT, INTEGER, BOOLEAN) OWNER TO polaris_console_reader;
REVOKE CREATE ON SCHEMA public FROM polaris_console_reader;
REVOKE EXECUTE ON FUNCTION console_read(TEXT, INTEGER, BOOLEAN) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION console_read(TEXT, INTEGER, BOOLEAN) TO polaris_app;

-- The reader's tables, named one by one. Left out, among others: the four tracked tables and
-- their partitions; every table keyed to a person or a credential (Individual, IdentityToken and
-- the tables beside them, EnrollmentStatusEvent, HolderKeyEvent, RecoveryRequest,
-- TokenStateEpochLeaf); the operator accounts and the tables naming the operator who acted; the
-- replay registers and logs; and the count tables (PopulationCount, EnrollmentCount, the
-- verification and lifecycle roll-ups, each with its deltas), which the Atlas reads with small
-- cells withheld. A table added later is the reader's only when it is named here.
GRANT USAGE ON SCHEMA public TO polaris_console_reader;
GRANT SELECT ON Agency, AgencyAlgorithmAuth, CryptographicAlgorithm, VerificationContext
    TO polaris_console_reader;

-- Nothing stands after this line: a right given or taken there would be a step of its own.
COMMIT;
