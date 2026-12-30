#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# ============================================================================
# polaris-restore.sh — recovery-from-backup with manifest verification
#
# v8.81 / Arc B Phase 1.5 (completes the v8.77 backup/restore loop).
# Inverse of polaris-backup.sh. Reads a timestamped tarball produced by
# polaris-backup.sh, verifies every component's SHA-256 hash against
# the in-band MANIFEST.json, then restores:
#
#   - PostgreSQL database (pg_restore from the custom-format dump)
#
# Refuses to clobber a non-empty database without --force.
#
# Usage:
#   ./scripts/polaris-restore.sh BACKUP_FILE [options]
#
# Options:
#   --target=<db_name>      Target database to restore into (default: polaris)
#   --target=docker-stack   Restore via the running docker-compose.prod.yml
#                           Postgres container instead of a host-level DB: its
#                           database polaris, so beside another name it is refused
#   --force                 Allow restore over a non-empty DB (DANGEROUS)
#   --dry-run               Verify manifest + list what would be restored,
#                           but make no changes
#   --skip-db               Skip database restore (FS-AoR only)
#   --verify-schema-version Cross-check schema_version table against
#                           migrations/*.up.sql on disk after restore.
#                           Exits EXIT_SCHEMA_MISMATCH=10 if divergent or unreadable
#                           (prevents serving half-restored DB). v9.23.
#
# Every database restore keeps the backup's privileges: the target's schema default privileges are
# cleared before pg_restore (the dump restores its own), and afterwards every table, column, routine
# and sequence the dump holds, the public schema and the default privileges must carry the ACLs the
# same dump gives a new database. Otherwise EXIT_PRIVILEGE_MISMATCH=11.
#
# And the backup's database settings (database-settings.json: ALTER DATABASE ... SET and ALTER ROLE
# ... IN DATABASE ... SET, which pg_restore applies only with --create): the target's are replaced by
# them and read back. A role's setting that cannot be set again is left out by itself and named; the
# database's own are restored all the same. A file that cannot be read or applied, that records none,
# or settings that read back otherwise, one left out included, exit EXIT_SETTINGS_MISMATCH=12. A
# backup taken before they were recorded leaves the target's as they are. The privileges are decided
# first: when both fail, the restore prints both and exits 11.
#
# The application is kept out while the target is replaced: CONNECT on it is taken from polaris_app and
# PUBLIC and the application's sessions are ended, before anything changes; a session that cannot be ended
# is EXIT_CONNECTIONS=13. So is another restore of the target: one at a time, from a run's first step in
# the target to its end, and a run that finds another there changes nothing. A run whose own session there
# was ended cannot know that it is alone, and does not give CONNECT back. A run that fails or is stopped
# before pg_restore has begun gives CONNECT back as it was. Once pg_restore has begun, CONNECT is given
# back only when every check has passed, and polaris_app then has it also when it had none before.
# Otherwise it is taken again and the application's sessions are ended, and the last lines say that the
# application stays out and print the statements that give CONNECT; if that cannot be done, they say so,
# and to stop the application. An object of the backup that pg_restore did not replace, rows it did not
# load, or a constraint, index or trigger it did not restore is EXIT_DB_RESTORE_FAIL=7.
#
# The last check is the look polaris-migrate.sh takes: everything in the schema public belongs to the owner of
# its tables. pg_restore replaces what the backup holds and leaves the rest of the target as it was, so what
# another role had made in public is still there. It is named, with what to do about it and as which role, and the
# restore is not complete: EXIT_NOT_THE_OWNERS=14. After that, polaris-migrate.sh --up and --sync-objects
# look again and give polaris_app CONNECT; the last lines print both. What the owner made and the backup does not
# hold stops nothing. A complete restore ends with a line when PUBLIC or polaris_app may create in public.
#
# Examples:
#   ./scripts/polaris-restore.sh /var/backups/polaris-20260514T030000Z.tar.gz
#   ./scripts/polaris-restore.sh polaris-backup.tar.gz --target=polaris_restored
#   ./scripts/polaris-restore.sh latest.tar.gz --target=docker-stack
#   ./scripts/polaris-restore.sh latest.tar.gz --dry-run
#
# Pattern: every step prints a "[step N/M] ..." line; on any failure
# the script exits non-zero with a numbered exit code (see EXIT_*).
# ============================================================================

set -euo pipefail

# Exit codes (greppable in incident response).
EXIT_OK=0
EXIT_USAGE=2
EXIT_BACKUP_MISSING=3
EXIT_MANIFEST_MISSING=4
EXIT_MANIFEST_VERIFY_FAIL=5
EXIT_NON_EMPTY_DB=6
EXIT_DB_RESTORE_FAIL=7
EXIT_FS_RESTORE_FAIL=8
EXIT_DOCKER_MISSING=9
EXIT_SCHEMA_MISMATCH=10   # v9.23 — schema_version table vs migrations/ diverged
EXIT_PRIVILEGE_MISMATCH=11   # the restored privileges are not the backup's, or cannot be read or made so
EXIT_SETTINGS_MISMATCH=12    # the restored database settings are not the backup's, or cannot be read or applied
EXIT_CONNECTIONS=13          # the application, or another run, could not be kept out (nothing was restored), or CONNECT was not given back
EXIT_NOT_THE_OWNERS=14       # something in the restored schema public is not its owner's, or that could not be looked for

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
POLARIS_ROOT="$(cd -- "${SCRIPT_DIR}/.." &> /dev/null && pwd)"
# Run by hand (sudo resets the environment), read the configuration polaris.service runs with.
source "${SCRIPT_DIR}/polaris-env.sh"
COMPOSE_FILE="${POLARIS_ROOT}/polaris_web/docker-compose.prod.yml"

# Defaults.
TARGET_DB="polaris"
USE_DOCKER_STACK=0
DRY_RUN=0
FORCE=0
SKIP_FS=0
SKIP_DB=0
VERIFY_SCHEMA=0   # v9.23 — opt-in schema_version cross-check after restore
BACKUP_FILE=""

usage() {  # the comment this file begins with, whole
    awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"
    exit "${EXIT_USAGE}"
}

# Parse args.
for arg in "$@"; do
    case "${arg}" in
        --target=docker-stack) USE_DOCKER_STACK=1 ;;
        --target=*)            TARGET_DB="${arg#--target=}" ;;
        --force)               FORCE=1 ;;
        --dry-run)             DRY_RUN=1 ;;
        --skip-fs)             SKIP_FS=1 ;;
        --skip-db)             SKIP_DB=1 ;;
        --verify-schema-version) VERIFY_SCHEMA=1 ;;   # v9.23
        --help|-h)             usage ;;
        -*)                    echo "error: unknown option ${arg}" >&2; usage ;;
        *)
            if [[ -z "${BACKUP_FILE}" ]]; then
                BACKUP_FILE="${arg}"
            else
                echo "error: only one backup file may be specified" >&2
                usage
            fi
            ;;
    esac
done

if [[ -z "${BACKUP_FILE}" ]]; then
    echo "error: backup file is required" >&2
    usage
fi
if [[ ! -f "${BACKUP_FILE}" ]]; then
    echo "error: backup file not found: ${BACKUP_FILE}" >&2
    exit "${EXIT_BACKUP_MISSING}"
fi
if [[ "${USE_DOCKER_STACK}" -eq 1 && "${TARGET_DB}" != "polaris" ]]; then
    echo "error: --target=docker-stack restores the stack's own database, polaris, and --target=${TARGET_DB} beside it names another." >&2
    echo "       polaris-migrate.sh, which after a restore looks at who owns what and lets the application in, knows no other" >&2
    echo "       database in the stack. Nothing was restored." >&2
    exit "${EXIT_USAGE}"
fi

BACKUP_FILE="$(cd "$(dirname "${BACKUP_FILE}")" && pwd)/$(basename "${BACKUP_FILE}")"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

step() { echo "  [${1}] ${2}"; }

# What this run's own sessions are called in the target, so that a stop ends pg_restore's and no other.
export PGAPPNAME="polaris-restore-$$-${RANDOM}"

run_pg_restore() {
    local dump="$1"
    if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
        docker compose -f "${COMPOSE_FILE}" exec -T -e PGAPPNAME="${PGAPPNAME}" postgres \
            pg_restore -U postgres -d "${TARGET_DB}" --clean --if-exists < "${dump}"
    else
        LC_ALL=C pg_restore -U "${PGUSER:-postgres}" -d "${TARGET_DB}" --clean --if-exists "${dump}"
    fi
}

# What a program said, its first N lines, each as a terminal may print it.
said() {  # said [N] < TEXT
    sed -n "1,${1:-5}p" | python3 "${SCRIPT_DIR}/polaris_shown.py" --lines | sed 's/^/      /'
}

# psql on one database, its status psql's own, columns tab-separated. The SQL goes in on standard input:
# the system limits the length of a program's argument, and a setting's value has no such limit. The path
# goes before it: the target may hold objects a role created in public, and this session has every right.
# So every query of this script runs through here, and names a table of Polaris public.NAME.
db_sql() {  # db_sql DB SQL
    if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
        docker compose -f "${COMPOSE_FILE}" exec -T -e PGAPPNAME="${PGAPPNAME}" postgres psql -U postgres -d "$1" -X -qAt -v ON_ERROR_STOP=1 -F $'\t' <<< "${POLARIS_SQL_PATH} $2"
    else
        psql -U "${PGUSER:-postgres}" -d "$1" -X -qAt -v ON_ERROR_STOP=1 -F $'\t' <<< "${POLARIS_SQL_PATH} $2"
    fi
}

# The dump's schema alone, into a new database: the privileges it gives a database that has no
# default privileges of its own.
scratch_schema_restore() {  # scratch_schema_restore DB DUMP
    if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
        docker compose -f "${COMPOSE_FILE}" exec -T postgres \
            pg_restore -U postgres -d "$1" --schema-only < "$2"
    else
        pg_restore -U "${PGUSER:-postgres}" -d "$1" --schema-only "$2"
    fi
}

# The dump's table of contents (pg_restore -l reads no database).
dump_contents() {  # dump_contents DUMP
    if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
        docker compose -f "${COMPOSE_FILE}" exec -T postgres pg_restore -U postgres -l < "$1"
    else
        pg_restore -U "${PGUSER:-postgres}" -l "$1"
    fi
}

# The target's default privileges, set aside before pg_restore. pg_restore --clean recreates every
# table, sequence and routine of the dump, and a new object takes the database's default privileges:
# 09_grants.sql's give polaris_app SELECT, INSERT, UPDATE and DELETE on new tables and EXECUTE on new
# routines. pg_dump writes each object's grants as a difference from PostgreSQL's built-in default,
# so the revokes that narrowed polaris_app were never replayed: until 2026-10-10 a restore into an
# initialised database (the stack's, after its first start) gave it back write access to the
# append-only tables, the counts and the owner-only routines, and UPDATE on every column of AppUser.
# The dump restores its own default privileges, with its grants, at the end. Database-wide ones
# (ALTER DEFAULT PRIVILEGES without IN SCHEMA) change what every new object starts with, and they are
# an administrator's to remove, so they are refused. The application's role is the exception: any role
# may set them for the objects it creates itself, so polaris_app's own are data, and data does not
# decide whether a restore runs. They are put back to PostgreSQL's built-in default, and said.
CLEAR_DEFAULT_PRIVILEGES=$(cat <<'SQL'
DO $clear$
DECLARE
    r record;
    entry record;
    app CONSTANT oid := (SELECT oid FROM pg_roles WHERE rolname = 'polaris_app');
BEGIN
    IF EXISTS (SELECT 1 FROM pg_default_acl WHERE defaclnamespace = 0 AND defaclrole IS DISTINCT FROM app) THEN
        RAISE EXCEPTION 'database-wide default privileges are set for %: remove them, or restore into a new database (--target=NAME)',
            (SELECT string_agg(DISTINCT defaclrole::regrole::text, ', ') FROM pg_default_acl
              WHERE defaclnamespace = 0 AND defaclrole IS DISTINCT FROM app);
    END IF;
    -- An entry goes away when it equals the built-in default: everyone out, then that default granted.
    FOR r IN
        SELECT d.defaclrole::regrole::text AS owner, d.defaclacl AS acl,
               acldefault((CASE d.defaclobjtype WHEN 'S' THEN 's' ELSE d.defaclobjtype END)::"char", d.defaclrole) AS builtin,
               CASE d.defaclobjtype WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES' WHEN 'f' THEN 'FUNCTIONS'
                                    WHEN 'T' THEN 'TYPES' WHEN 'n' THEN 'SCHEMAS' WHEN 'L' THEN 'LARGE OBJECTS' END AS kind
          FROM pg_default_acl d WHERE d.defaclnamespace = 0
    LOOP
        FOR entry IN SELECT DISTINCT CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE x.grantee::regrole::text END AS grantee
                   FROM aclexplode(r.acl) x
        LOOP
            EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %s REVOKE ALL ON %s FROM %s', r.owner, r.kind, entry.grantee);
        END LOOP;
        FOR entry IN SELECT CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE x.grantee::regrole::text END AS grantee,
                        string_agg(x.privilege_type, ', ') AS privileges
                   FROM aclexplode(r.builtin) x GROUP BY 1
        LOOP
            EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %s GRANT %s ON %s TO %s', r.owner, entry.privileges, r.kind, entry.grantee);
        END LOOP;
        RAISE NOTICE 'cleared the default privileges % had set for the % it creates', r.owner, lower(r.kind);
    END LOOP;
    FOR r IN
        SELECT DISTINCT d.defaclrole::regrole::text AS owner, n.nspname AS nsp,
               CASE d.defaclobjtype WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES'
                                    WHEN 'f' THEN 'FUNCTIONS' WHEN 'T' THEN 'TYPES' END AS kind,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END AS grantee
          FROM pg_default_acl d JOIN pg_namespace n ON n.oid = d.defaclnamespace
          CROSS JOIN LATERAL aclexplode(d.defaclacl) a
    LOOP
        EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %s IN SCHEMA %I REVOKE ALL ON %s FROM %s',
                       r.owner, r.nsp, r.kind, r.grantee);
    END LOOP;
    IF EXISTS (SELECT 1 FROM pg_default_acl) THEN
        RAISE EXCEPTION 'default privileges remain after they were cleared';
    END IF;
END
$clear$;
SQL
)

# What the privilege check reads in either database: the ACL as stored of every table, view, sequence
# and routine of the public schema and of every column with grants of its own, each keyed by the
# object it belongs to; and the public schema's and the default privileges, which are always compared.
# Everything named is of the public schema, so its name is written without it, as in OBJECT_OIDS.
PRIVILEGE_FACTS=$(cat <<'SQL'
SELECT 'relation ' || quote_ident(c.relname), 'relation ' || quote_ident(c.relname), coalesce(c.relacl::text, '-')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
UNION ALL
SELECT 'relation ' || quote_ident(c.relname), 'column ' || quote_ident(c.relname) || '.' || quote_ident(a.attname), a.attacl::text
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
UNION ALL
SELECT 'routine ' || replace(p.oid::regprocedure::text, 'public.', ''), 'routine ' || replace(p.oid::regprocedure::text, 'public.', ''),
       coalesce(p.proacl::text, '-')
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'
UNION ALL
SELECT '*', 'schema public', coalesce(nspacl::text, '-') FROM pg_namespace WHERE nspname = 'public'
UNION ALL
SELECT '*', 'default privileges of ' || d.defaclrole::regrole::text || ' in ' || coalesce(n.nspname, 'every schema')
       || ' on ' || d.defaclobjtype::text, d.defaclacl::text
  FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
 ORDER BY 2
SQL
)
# The tables, views, sequences and routines of the public schema, each with its oid. pg_restore --clean
# drops and creates again each one the dump holds: one that keeps its oid was not replaced.
TABLE_COUNT="SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'"
OBJECT_OIDS="SELECT 'relation ' || quote_ident(c.relname), c.oid FROM pg_class c
 WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
UNION ALL SELECT 'routine ' || replace(p.oid::regprocedure::text, 'public.', ''), p.oid FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace"

# The names of those the dump holds, from its table of contents, as OBJECT_OIDS and PRIVILEGE_FACTS write
# them (it lists routines with ", " between their arguments, whose types carry their schema, public's included).
dump_objects_of() {  # dump_objects_of < TABLE-OF-CONTENTS
    sed -n -E 's/^[0-9]+; [0-9]+ [0-9]+ (TABLE|SEQUENCE|VIEW|MATERIALIZED VIEW|FOREIGN TABLE) public ([^ ]+) [^ ]+$/relation \2/p; s/^[0-9]+; [0-9]+ [0-9]+ (FUNCTION|PROCEDURE|AGGREGATE) public (.+) [^ ]+$/routine \2/p' \
        | sed -E '/^routine /{s/, /,/g; s/public\.//g;}' | LC_ALL=C sort -u
}

# What stands on the tables: every constraint, index and trigger, with its definition. A partition's copies
# of its parent's are left out: the server makes them and names them.
TABLE_PARTS=$(cat <<'SQL'
SELECT 'constraint ' || c.conname || ' on ' || c.conrelid::regclass::text || ': ' || pg_get_constraintdef(c.oid)
  FROM pg_constraint c WHERE c.connamespace = 'public'::regnamespace AND c.conrelid <> 0 AND c.conparentid = 0
UNION ALL
SELECT 'index: ' || pg_get_indexdef(i.indexrelid) || CASE WHEN i.indisvalid THEN '' ELSE ' (not valid)' END
  FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
 WHERE c.relnamespace = 'public'::regnamespace AND NOT c.relispartition
UNION ALL
SELECT 'trigger: ' || pg_get_triggerdef(t.oid) || ' (' || t.tgenabled::text || ')'
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
 WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal AND t.tgparentid = 0
SQL
)

# Who may connect to the target, as four digits: whether PUBLIC and polaris_app hold CONNECT, polaris_app the
# right to grant it, and whether the server has that role; then the database's whole ACL, to compare.
CONNECT_FACTS=$(cat <<'SQL'
SELECT concat(coalesce(bool_or(x.grantee = 0), false)::int,
              coalesce(bool_or(x.grantee = to_regrole('polaris_app')), false)::int,
              coalesce(bool_or(x.grantee = to_regrole('polaris_app') AND x.is_grantable), false)::int,
              (to_regrole('polaris_app') IS NOT NULL)::int),
       (SELECT string_agg(concat_ws(' ', a.grantor, a.grantee, a.privilege_type, a.is_grantable), ',' ORDER BY a.grantor, a.grantee, a.privilege_type)
          FROM pg_database d CROSS JOIN LATERAL aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
         WHERE d.datname = current_database())
  FROM pg_database d CROSS JOIN LATERAL aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) x
 WHERE d.datname = current_database() AND x.privilege_type = 'CONNECT'
SQL
)
TAKE_CONNECT=$(cat <<'SQL'
DO $take$
BEGIN
    EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', current_database());
    IF to_regrole('polaris_app') IS NOT NULL THEN
        EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM polaris_app', current_database());
        IF has_database_privilege('polaris_app', current_database(), 'CONNECT') THEN
            RAISE EXCEPTION 'polaris_app may connect all the same: as a superuser, as a member of another role, or by a grant of another role';
        END IF;
    END IF;
END
$take$;
SQL
)
# The application's sessions in the target. The server lists a session in pg_stat_activity only once it has
# started, and any role may make its own start slowly (post_auth_delay). Until it is listed, from before
# CONNECT is looked at, it holds a lock on the database's own row: a process that holds one and is not listed
# is ended too. Whose it is cannot be read; a client that is not the application's connects again.
END_SESSIONS=$(cat <<'SQL'
SELECT count(pg_terminate_backend(s.pid)) FROM (
    SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND usename = 'polaris_app'
    UNION
    SELECT l.pid FROM pg_locks l
     WHERE l.locktype = 'object' AND l.classid = 'pg_database'::regclass AND l.pid <> pg_backend_pid()
       AND l.objid = (SELECT oid FROM pg_database WHERE datname = current_database())
       AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.pid = l.pid)) s
SQL
)
END_PG_RESTORE="SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
 WHERE datname = current_database() AND application_name = '${PGAPPNAME}' AND pid <> pg_backend_pid()"
# This run's session that stays (stay_in_the_target), and the sessions of other runs. The application's are left out of
# both: they are not ended yet when this is asked, and any of them can take a name.
OWN_STAY="SELECT count(*) FROM pg_stat_activity
 WHERE datname = current_database() AND usename = current_user AND application_name = '${PGAPPNAME}-stays'"
OTHER_RUNS="SELECT count(*) FROM pg_stat_activity
 WHERE datname = current_database() AND usename <> 'polaris_app' AND application_name LIKE 'polaris-restore-%'
   AND application_name NOT IN ('${PGAPPNAME}', '${PGAPPNAME}-stays')"
# Everybody else's sessions in the target, on one line, those with a transaction open first.
OTHER_SESSIONS="SELECT string_agg(who, '; ' ORDER BY n) FILTER (WHERE n <= 10) || CASE WHEN count(*) > 10 THEN format('; and %s more', count(*) - 10) ELSE '' END
  FROM (SELECT row_number() OVER (ORDER BY xact_start, backend_start) AS n,
               format('%s (%s) since %s', usename, application_name, to_char(backend_start AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS \"UTC\"'))
               || coalesce(to_char(xact_start AT TIME ZONE 'UTC', '\", in a transaction since\" YYYY-MM-DD HH24:MI:SS \"UTC\"'), '') AS who
          FROM pg_stat_activity
         WHERE datname = current_database() AND backend_type = 'client backend'
           AND application_name NOT IN ('${PGAPPNAME}', '${PGAPPNAME}-stays')) s"

CONNECT_WAS=""           # CONNECT_FACTS as read before CONNECT was taken
CONNECT_TAKEN=0          # 1 while who may connect is this script's to settle
PG_RESTORE_BEGAN=0       # 1 from just before the dump goes in: the target is no longer what it was
PG_RESTORE_PID=""
EVERY_CHECK_PASSED=0     # 1 when the last check of this script has passed

# Whether CONNECT may be given back: here and nowhere else. pg_restore creates each routine with EXECUTE for
# everybody and takes that back at its end, and the triggers come after the rows, so a database it did not
# finish is not one for the application. Nor is one whose session that stays was ended while this script went on:
# another restore of the target may have begun since.
may_connect_again() {
    if unfinished; then return 1; fi
    for _ in 1 2 3; do
        if [[ "$(db_sql "${TARGET_DB}" "${OWN_STAY}" 2>"${WORK}/connect.err")" == 1 ]]; then return 0; fi
    done
    return 1
}
unfinished() { [[ "${PG_RESTORE_BEGAN}" -eq 1 && "${EVERY_CHECK_PASSED}" -eq 0 ]]; }

# One restore of a target at a time. Between its queries a run has no session in the target, so one that only
# waits stays there from before the first look for another run until this script ends: of two runs, at whatever
# step, the later to look sees the other. The pipe on descriptor 4 keeps it open, and nothing is written to it.
# When this script is killed, the pg_restore it leaves at work holds the pipe, and the session with it. The server
# does not end it for being idle, and sends a keepalive after a minute: a network may cut a silent connection.
stay_in_the_target() {
    mkfifo "${WORK}/stay"
    set -m    # in a process group of its own: a Ctrl-C, or a terminal that is closed, does not end it before this script
    if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
        docker compose -f "${COMPOSE_FILE}" exec -T -e PGAPPNAME="${PGAPPNAME}-stays" postgres \
            psql -U postgres -d "${TARGET_DB}" -X -qAt -c "SET idle_session_timeout = 0; SET tcp_keepalives_idle = 60" -f - < "${WORK}/stay" > /dev/null 2>&1 3>&- &
    else
        PGAPPNAME="${PGAPPNAME}-stays" \
            psql -U "${PGUSER:-postgres}" -d "${TARGET_DB}" -X -qAt -c "SET idle_session_timeout = 0; SET tcp_keepalives_idle = 60" -f - < "${WORK}/stay" > /dev/null 2>&1 3>&- &
    fi
    set +m
    exec 4> "${WORK}/stay"
}

connect_grants() {  # connect_grants NAME [app]: the statements that give back what CONNECT_WAS says was held; with app, polaris_app's in any case
    case "${CONNECT_WAS}" in 1*) echo "GRANT CONNECT ON DATABASE $1 TO PUBLIC;" ;; esac
    case "${CONNECT_WAS}${2:+ app}" in
        ?10*)      echo "GRANT CONNECT ON DATABASE $1 TO polaris_app;" ;;
        ?11*)      echo "GRANT CONNECT ON DATABASE $1 TO polaris_app WITH GRANT OPTION;" ;;
        0001*" app") echo "GRANT CONNECT ON DATABASE $1 TO polaris_app;" ;;
    esac
}

# Of PUBLIC and polaris_app, who may create in the schema public.
MAY_CREATE="SELECT string_agg(w.who, ' and ' ORDER BY w.who) FROM (SELECT 'PUBLIC' AS who WHERE has_schema_privilege('public', 'public', 'CREATE')
    UNION ALL SELECT rolname::text FROM pg_roles WHERE rolname = 'polaris_app' AND has_schema_privilege(oid, 'public', 'CREATE')) w"

say_grants() { connect_grants "\"${TARGET_DB}\"" app | sed 's/^/      /'; }

say_public_had_none() {  # nothing when PUBLIC had CONNECT
    case "${CONNECT_WAS}" in 0*)
        echo "  • PUBLIC could not connect to '${TARGET_DB}' before this restore, and cannot now; a restore that was stopped leaves it so."
        echo "    If a role of yours connects through PUBLIC, as the owner: GRANT CONNECT ON DATABASE \"${TARGET_DB}\" TO PUBLIC;" ;;
    esac
}

# A session of the application that uses a table keeps pg_restore from replacing it, and one that writes
# writes into a database that is half the backup's. So before anything is replaced nobody new gets in, and
# whoever is in is ended. Two readings in a row must find no session: one that is changing from the one list
# to the other while they are read shows in the next. Listed sessions of other roles are an operator's own and stay.
# Status 1 when it cannot; NOT_OUT then says what it could not do.
shut_out() {
    local left=0 quiet=0 try
    ENDED=0 NOT_OUT="the application cannot be kept from connecting to '${TARGET_DB}'"
    db_sql "${TARGET_DB}" "${TAKE_CONNECT}" > /dev/null 2>"${WORK}/connect.err" || return 1
    for (( try = 0; try < 20; try++ )); do
        NOT_OUT="the application's sessions in '${TARGET_DB}' cannot be ended"
        left=$(db_sql "${TARGET_DB}" "${END_SESSIONS}" 2>"${WORK}/connect.err") && [[ "${left}" =~ ^[0-9]+$ ]] || return 1
        if [[ "${left}" -eq 0 ]]; then quiet=$((quiet + 1)); else quiet=0; fi
        if [[ "${left}" -gt "${ENDED}" ]]; then ENDED="${left}"; fi
        if [[ "${quiet}" -eq 2 ]]; then return 0; fi
        sleep 0.5
    done
    NOT_OUT="${left} of the application's sessions in '${TARGET_DB}' could not be ended"
    return 1
}

# Before pg_restore: no other run is at work in the target, who may connect is read, and the application is shut out.
keep_the_application_out() {
    local was left=0 try facts=$'^[01][01][01][01]\t'
    refuse() {
        echo "  ✗ $1; nothing was restored" >&2
        said < "${WORK}/connect.err" >&2
        exit "${EXIT_CONNECTIONS}"
    }
    # Before who may connect is read or taken, so that a run that stops here has nothing to give back. What ends
    # just now is gone in a moment.
    stay_in_the_target
    for (( try = 0; try < 40; try++ )); do
        left=$(db_sql "${TARGET_DB}" "${OWN_STAY}" 2>"${WORK}/connect.err") || left=unread
        if [[ "${left}" == 1 ]]; then break; fi
        sleep 0.1
    done
    if [[ "${left}" != 1 ]]; then
        refuse "this run cannot keep a session of its own in '${TARGET_DB}'"
    fi
    for (( try = 0; try < 6; try++ )); do
        left=$(db_sql "${TARGET_DB}" "${OTHER_RUNS}" 2>"${WORK}/connect.err") || left=unread
        if [[ "${left}" == 0 ]]; then break; fi
        sleep 0.5
    done
    if [[ "${left}" != 0 ]]; then
        echo "  ✗ another run of this script is at work in '${TARGET_DB}' (sessions called polaris-restore-...: ${left}). One restore of a" >&2
        echo "    target at a time; two that start together may both stop here. Run this again when no such session is left." >&2
        refuse "another restore of '${TARGET_DB}' could not be ruled out"
    fi
    was=$(db_sql "${TARGET_DB}" "${CONNECT_FACTS}" 2>"${WORK}/connect.err") && [[ "${was}" =~ ${facts} ]] \
        || refuse "cannot read who may connect to '${TARGET_DB}'"
    CONNECT_WAS="${was}"
    case "${was}" in 0001*) echo "  • polaris_app could not connect to '${TARGET_DB}' before this restore; it gets CONNECT when every check has passed" ;; esac
    CONNECT_TAKEN=1
    if ! shut_out; then
        if [[ "${ENDED}" -gt 0 ]]; then NOT_OUT="${NOT_OUT} (stop the application, then run this again)"; fi
        refuse "${NOT_OUT}"
    fi
    echo "  ✓ polaris_app and PUBLIC may not connect until every check has passed; sessions of the application ended: ${ENDED}"
    if [[ -n "$(connect_grants x app)" ]]; then
        echo "    If this script is killed (SIGKILL), run it again, with --force. To let them in without that, as the owner of '${TARGET_DB}':"
        say_grants
    fi
}

# pg_restore's session in the target. A stop ends this script, and with it neither what runs inside the
# container nor a statement the server is at. Status 0 when it is gone: no session in two readings in a row,
# and no process of this script's that could still open one.
end_pg_restore() {
    local left quiet=0 try
    for (( try = 0; try < 20; try++ )); do
        left=$(db_sql "${TARGET_DB}" "${END_PG_RESTORE}" 2>"${WORK}/connect.err") || left=unread
        if [[ "${left}" == 0 ]] && ! kill -0 "${PG_RESTORE_PID}" 2>/dev/null; then quiet=$((quiet + 1)); else quiet=0; fi
        if [[ "${quiet}" -eq 2 ]]; then return 0; fi
        sleep 0.5
    done
    return 1
}

# Status 0 when who may connect is again as it was; after every check has passed, polaris_app gets CONNECT also
# when it had none, since 09_grants.sql gives it in every Polaris database. Three tries: a signal can end one.
give_connect_back() {
    local now app=""
    if [[ "${EVERY_CHECK_PASSED}" -eq 1 ]]; then app=app; fi
    for _ in 1 2 3; do
        now=$(db_sql "${TARGET_DB}" "BEGIN; $(connect_grants ':"DBNAME"' ${app}) COMMIT; ${CONNECT_FACTS}" 2>"${WORK}/connect.err") || continue
        case "${app}:${CONNECT_WAS}" in
            app:0001*) [[ "${now}" == 0101* ]] || continue ;;
            *)         [[ "${now}" == "${CONNECT_WAS}" ]] || continue ;;
        esac
        CONNECT_TAKEN=0
        return 0
    done
    return 1
}

say_not_given() {
    echo "  ✗ CONNECT on '${TARGET_DB}' could not be given back, so the application may be locked out. As its owner:"
    say_grants
    said < "${WORK}/connect.err"
}

say_kept_out() {
    echo "  ✗ pg_restore had begun, and not every check has passed: '${TARGET_DB}' may be part what it was and part the backup."
    echo "    The application stays out: polaris_app and PUBLIC may not connect. Run the restore again, with --force; when every"
    echo "    check has passed, polaris_app may connect. To let them in without that, as the owner of '${TARGET_DB}':"
    say_grants
    say_public_had_none
}

# polaris-migrate.sh with STEP, for the target. On the host it reads names of its own for the server and the role, so
# the line gives both as this script had them, each value quoted for the shell.
migrate_command() {  # migrate_command STEP
    if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
        echo "./scripts/polaris-migrate.sh --target=docker-stack $1"
    else
        printf 'POLARIS_DB_HOST=%q POLARIS_DB_USER=%q POLARIS_DB_NAME=%q ./scripts/polaris-migrate.sh %s\n' \
            "${PGHOST:-localhost}" "${PGUSER:-postgres}" "${TARGET_DB}" "$1"
    fi
}

say_left_to_the_look() {
    echo "  ✗ The application stays out of '${TARGET_DB}': polaris_app and PUBLIC may not connect. Do what the look says after HINT,"
    echo "    as the role it names; where it printed none, it could not be read. Then run these two; each looks again before it runs"
    echo "    a migration or an object file, and the second lets polaris_app connect:"
    echo "      $(migrate_command --up)"
    echo "      $(migrate_command --sync-objects)"
    case "${CONNECT_WAS}" in 1*)
        echo "    PUBLIC could connect before this restore, and cannot after them: give CONNECT to each role of yours that needs it." ;;
    esac
}

say_not_kept_out() {
    echo "  ✗ pg_restore had begun, and not every check has passed: '${TARGET_DB}' may be part what it was and part the backup."
    echo "    Stop the application: it may be at work there. This script tried to keep it out again, but ${NOT_OUT}."
    said < "${WORK}/connect.err"
    echo "    Then run the restore again, with --force; when every check has passed, polaris_app may connect."
}

say_not_alone() {
    echo "  ✗ this run's session in '${TARGET_DB}', which keeps another restore of it from beginning, ended before the run did, or"
    echo "    cannot be read. So this run does not give CONNECT back: another may be at work there."
    said < "${WORK}/connect.err"
    echo "    When none is, and polaris_app cannot connect, run the restore again, with --force. To let them in without that, as the"
    echo "    owner of '${TARGET_DB}':"
    say_grants
    say_public_had_none
}

SCRATCH_DB=""
SETTINGS_HELPER="${SCRIPT_DIR}/polaris_db_settings.py"

cat <<BANNER

  Polaris — restore from backup
  ─────────────────────────────
  Backup:      ${BACKUP_FILE}
  Target DB:   ${TARGET_DB}$([[ "${USE_DOCKER_STACK}" -eq 1 ]] && echo " (via docker compose stack)" || echo "")
  Dry run:     $([[ "${DRY_RUN}" -eq 1 ]] && echo yes || echo no)
  Force:       $([[ "${FORCE}" -eq 1 ]] && echo yes || echo no)
  Skip DB:     $([[ "${SKIP_DB}" -eq 1 ]] && echo yes || echo no)

BANNER

# ---------------------------------------------------------------------------
# Step 1: Extract + verify manifest
# ---------------------------------------------------------------------------
WORK=$(mktemp -d)
cleanup() {
    local status=$? gone=1
    set +e
    trap '' HUP INT TERM PIPE    # another signal does not end this half way
    exec 2>&3                    # not the file a command's errors were going to
    echo > /dev/null             # bash 3.2 keeps a text it could not print, and would put it into the next command's
    if unfinished; then end_pg_restore || gone=0; fi
    if [[ "${CONNECT_TAKEN}" -eq 1 ]]; then
        if ! may_connect_again; then
            if [[ "${status}" -eq 0 ]]; then status="${EXIT_CONNECTIONS}"; fi
            if [[ "${gone}" -eq 0 ]]; then
                echo "  ✗ pg_restore may still be at work in '${TARGET_DB}': its session (${PGAPPNAME}) could not be ended" >&2
            fi
            # Taken again before it is said: CONNECT can have been given since. Three tries: a signal can end one.
            if ! unfinished; then
                say_not_alone >&2
            elif shut_out || shut_out || shut_out; then
                # Every other check has passed when the last one did not.
                if [[ "${status}" -eq "${EXIT_NOT_THE_OWNERS}" ]]; then say_left_to_the_look >&2; else say_kept_out >&2; fi
            else
                say_not_kept_out >&2
            fi
        elif give_connect_back; then
            echo "  • who may connect to '${TARGET_DB}' is as it was before the restore" >&2
            case "${EVERY_CHECK_PASSED}${CONNECT_WAS}" in
                00001*) echo "    polaris_app could not connect then. Run the restore again; when every check has passed, it may." >&2 ;;
                10001*) echo "    but for polaris_app, which could not connect then: it has CONNECT now, since every check has passed" >&2 ;;
            esac
            say_public_had_none >&2
        else
            if [[ "${status}" -eq 0 ]]; then status="${EXIT_CONNECTIONS}"; fi
            say_not_given >&2
        fi
    fi
    if [[ -n "${SCRATCH_DB}" ]]; then
        db_sql postgres "DROP DATABASE IF EXISTS \"${SCRATCH_DB}\"" > /dev/null 2>&1
    fi
    rm -rf "${WORK}"
    exit "${status}"
}
exec 3>&2 4>/dev/null
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 141' PIPE

step "1/6" "extracting ${BACKUP_FILE} → ${WORK}…"
# Encrypted backups (.enc, produced when POLARIS_BACKUP_KEY_FILE was set at
# backup time) must be decrypted before extraction. Decrypt to a temp tarball
# using the same key; the MANIFEST SHA-256 check below then catches any tamper.
EXTRACT_SRC="${BACKUP_FILE}"
if [[ "${BACKUP_FILE}" == *.enc ]]; then
    KEY_FILE="${POLARIS_BACKUP_KEY_FILE:-}"
    if [[ -z "${KEY_FILE}" || ! -r "${KEY_FILE}" ]]; then
        echo "  ✗ ${BACKUP_FILE} is encrypted but POLARIS_BACKUP_KEY_FILE is unset/unreadable" >&2
        exit "${EXIT_MANIFEST_MISSING}"
    fi
    EXTRACT_SRC="${WORK}/decrypted.tar.gz"
    if ! openssl enc -d -aes-256-cbc -pbkdf2 \
            -in "${BACKUP_FILE}" -out "${EXTRACT_SRC}" -pass "file:${KEY_FILE}"; then
        echo "  ✗ decryption failed — wrong key, or the backup is corrupt/tampered" >&2
        exit "${EXIT_MANIFEST_MISSING}"
    fi
    echo "  ✓ decrypted encrypted backup"
fi
tar -xzf "${EXTRACT_SRC}" -C "${WORK}"

# Find the extracted polaris-<ts>/ directory.
EXTRACTED=$(find "${WORK}" -maxdepth 1 -mindepth 1 -type d -name 'polaris-*' | sed -n 1p)
if [[ -z "${EXTRACTED}" || ! -d "${EXTRACTED}" ]]; then
    echo "  ✗ extracted backup does not contain a polaris-*/ directory" >&2
    exit "${EXIT_MANIFEST_MISSING}"
fi

step "2/6" "verifying MANIFEST.json (SHA-256 hashes)…"
if [[ ! -f "${EXTRACTED}/MANIFEST.json" ]]; then
    echo "  ✗ MANIFEST.json missing — backup is malformed" >&2
    exit "${EXIT_MANIFEST_MISSING}"
fi

# Use the same verifier Python embeds in polaris-backup.sh.
if ! python3 - "${EXTRACTED}" <<'PY'
import json, hashlib, os, sys
base = sys.argv[1]
with open(os.path.join(base, "MANIFEST.json")) as f:
    m = json.load(f)
ok = True
for name, expected in m.get("sha256", {}).items():
    p = os.path.join(base, name)
    if not os.path.exists(p):
        print(f"  ✗ {name} missing from archive")
        ok = False
        continue
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    got = h.hexdigest()
    if got != expected:
        print(f"  ✗ {name} hash mismatch  expected={expected[:16]}  got={got[:16]}")
        ok = False
    else:
        print(f"  ✓ {name}  ({m.get('size_bytes', {}).get(name, '?')} bytes)")
# The settings the restore replays must be the ones the backup hashed, not a file put beside them.
if os.path.exists(os.path.join(base, "database-settings.json")) and "database-settings.json" not in m.get("sha256", {}):
    print("  ✗ database-settings.json is not covered by the manifest")
    ok = False
print()
print(f"  manifest declares Polaris version: {m.get('polaris_version', 'unknown')}")
print(f"  manifest timestamp:                {m.get('timestamp_utc',  'unknown')}")
if not ok:
    sys.exit(1)
PY
then
    echo "  ✗ manifest verification failed — refusing to proceed" >&2
    exit "${EXIT_MANIFEST_VERIFY_FAIL}"
fi

# ---------------------------------------------------------------------------
# Step 3: Dry-run summary or proceed
# ---------------------------------------------------------------------------
if [[ "${DRY_RUN}" -eq 1 ]]; then
    step "3/6" "dry-run — listing what would be restored…"
    echo
    echo "  Would restore the following components:"
    [[ "${SKIP_DB}" -eq 0 ]] && \
        echo "    • PostgreSQL dump  →  database '${TARGET_DB}'"
    if [[ "${SKIP_DB}" -eq 0 && -f "${EXTRACTED}/database-settings.json" ]]; then
        echo "    • database settings (database-settings.json)  →  database '${TARGET_DB}', replacing its own"
    elif [[ "${SKIP_DB}" -eq 0 ]]; then
        echo "    • no database settings recorded (an older backup): '${TARGET_DB}' keeps its own"
    fi
    echo
    echo "  Dry-run complete. Re-run without --dry-run to apply."
    exit "${EXIT_OK}"
fi

# ---------------------------------------------------------------------------
# Step 4: DB pre-flight (non-empty check)
# ---------------------------------------------------------------------------
if [[ "${SKIP_DB}" -eq 0 ]]; then
    if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
        if ! command -v docker >/dev/null 2>&1; then
            echo "  ✗ docker not on PATH (required for --target=docker-stack)" >&2
            exit "${EXIT_DOCKER_MISSING}"
        fi
        # Capture before matching: under pipefail a grep -q that leaves early can SIGPIPE compose.
        RUNNING_IDS="$(docker compose -f "${COMPOSE_FILE}" ps --status running --quiet 2>/dev/null || true)"
        if [[ -z "$RUNNING_IDS" ]]; then
            echo "  ✗ docker stack not running (start with polaris-deploy.sh prod)" >&2
            exit "${EXIT_DOCKER_MISSING}"
        fi
    fi

    step "3/6" "pre-flight: checking target DB state…"
    # Count tables in the public schema; >0 means non-empty.
    if ! table_count=$(db_sql "${TARGET_DB}" "${TABLE_COUNT}" 2>"${WORK}/target.err") || ! [[ "${table_count}" =~ ^[0-9]+$ ]]; then
        echo "  ✗ cannot read what '${TARGET_DB}' holds; nothing was restored:" >&2
        said < "${WORK}/target.err" >&2
        exit "${EXIT_DB_RESTORE_FAIL}"
    fi

    if [[ "${table_count}" != "0" ]] && [[ "${FORCE}" -eq 0 ]]; then
        echo "  ✗ target DB '${TARGET_DB}' has ${table_count} tables in public schema."
        echo "     Refusing to clobber. Either:"
        echo "       (a) drop + recreate the target DB before restore:"
        echo "             dropdb ${TARGET_DB} && createdb ${TARGET_DB}"
        echo "       (b) restore into a fresh DB:"
        echo "             $(basename "$0") <backup> --target=polaris_restored"
        echo "       (c) pass --force to overwrite (DANGEROUS)"
        exit "${EXIT_NON_EMPTY_DB}"
    fi

    if [[ "${table_count}" != "0" ]]; then
        echo "  ⚠  target DB has ${table_count} tables; --force is in effect"
    else
        echo "  ✓ target DB is empty"
    fi
else
    step "3/6" "DB restore skipped (--skip-db)"
fi

# ---------------------------------------------------------------------------
# Step 5: Restore PostgreSQL
# ---------------------------------------------------------------------------
if [[ "${SKIP_DB}" -eq 0 ]]; then
    # The last check of this script, read before anything changes: the step between the LOOK marks of 09_grants.sql,
    # from that file, as polaris-migrate.sh takes it.
    THE_LOOK="$(sed -n '/^-- LOOK: begin$/,/^-- LOOK: end$/p' "${POLARIS_ROOT}/polaris_sql/09_grants.sql" 2>/dev/null)" || THE_LOOK=""
    if [[ "$(grep -cE '^-- LOOK: (begin|end)$' <<< "${THE_LOOK}")" != 2 || "${THE_LOOK}" != *"RAISE EXCEPTION"* ]]; then
        echo "  ✗ ${POLARIS_ROOT}/polaris_sql/09_grants.sql does not hold the look at the schema public between its marks; nothing was restored" >&2
        exit "${EXIT_NOT_THE_OWNERS}"
    fi

    step "3.5/6" "connections: the application is kept out of '${TARGET_DB}'…"
    keep_the_application_out

    step "4/6" "restoring PostgreSQL → '${TARGET_DB}'…"
    # pg_restore returns non-zero for BENIGN reasons, not just real failures:
    # the --clean --if-exists DROPs of objects that do not exist yet, and
    # version-specific SET directives a newer pg_dump emits that an older target
    # rejects (e.g. `SET transaction_timeout` from a PG17+ dump restored into
    # PG16). pg_restore ignores those ("errors ignored on restore: N") and the
    # DATA still lands. Treating that exit code as failure made a SUCCESSFUL
    # restore report "✗ pg_restore failed — DB state may be partial" and abort —
    # exactly the false alarm a DR tool must not raise. So we capture the code
    # but judge success by VERIFYING THE OUTCOME: the core schema must be present, every object of
    # the dump must be a new one, with its rows loaded, and (4.5) what stands on the tables the dump's.
    clear_err=""
    if ! clear_err=$(db_sql "${TARGET_DB}" "${CLEAR_DEFAULT_PRIVILEGES}" 2>&1); then
        echo "  ✗ cannot set aside ${TARGET_DB}'s default privileges, so the restore would not keep the backup's; nothing was restored:" >&2
        printf '%s\n' "${clear_err}" | sed -n '1,5p' | sed 's/^/      /' >&2
        exit "${EXIT_PRIVILEGE_MISMATCH}"
    fi
    printf '%s\n' "${clear_err}" | sed -n 's/^NOTICE:  \(cleared the default privileges .*\)$/  • \1/p'
    if ! objects_before=$(db_sql "${TARGET_DB}" "${OBJECT_OIDS}" 2>"${WORK}/objects.err"); then
        echo "  ✗ cannot read what '${TARGET_DB}' holds; nothing was restored:" >&2
        said < "${WORK}/objects.err" >&2
        exit "${EXIT_DB_RESTORE_FAIL}"
    fi
    others=$(db_sql "${TARGET_DB}" "${OTHER_SESSIONS}" 2>/dev/null) || others="they cannot be read"
    if [[ -n "${others}" ]]; then
        echo "  • other sessions in '${TARGET_DB}', not ended by this script; a transaction open in one can make the restore wait: $(polaris_shown "${others}")"
    fi
    # In the background, and waited for: a signal then stops this script while pg_restore is at work, not when it has ended.
    pg_restore_rc=0
    PG_RESTORE_BEGAN=1
    run_pg_restore "${EXTRACTED}/polaris.dump" 2>"${WORK}/pg_restore.err" 3>&- &
    PG_RESTORE_PID=$!
    wait "${PG_RESTORE_PID}" || pg_restore_rc=$?
    PG_RESTORE_PID=""
    # Its errors can quote a row of the backup, line breaks included: each line is shown, and marked as not ours.
    python3 "${SCRIPT_DIR}/polaris_shown.py" --lines < "${WORK}/pg_restore.err" | sed 's/^/    | /' >&2

    restored_tables=$(db_sql "${TARGET_DB}" "${TABLE_COUNT}" 2>/dev/null) || restored_tables="an unknown number of"
    core_present=$(db_sql "${TARGET_DB}" "SELECT to_regclass('public.identitytoken') IS NOT NULL" 2>/dev/null) || core_present=""
    if [[ "${core_present}" != "t" ]]; then
        echo "  ✗ restore FAILED — core table 'identitytoken' is absent after pg_restore" >&2
        echo "    (pg_restore exit=${pg_restore_rc}, ${restored_tables} tables in public schema)" >&2
        exit "${EXIT_DB_RESTORE_FAIL}"
    fi
    # What the dump holds and pg_restore did not replace (the same oid before and after) or did not load. When
    # the dump's contents cannot be listed, every object that was not replaced counts as one of them.
    if ! objects_after=$(db_sql "${TARGET_DB}" "${OBJECT_OIDS}" 2>"${WORK}/objects.err"); then
        echo "  ✗ cannot read what '${TARGET_DB}' holds after pg_restore, so the restore is unverified:" >&2
        said < "${WORK}/objects.err" >&2
        exit "${EXIT_DB_RESTORE_FAIL}"
    fi
    not_restored=$(LC_ALL=C comm -12 <(printf '%s\n' "${objects_before}" | LC_ALL=C sort) \
                       <(printf '%s\n' "${objects_after}" | LC_ALL=C sort) | cut -f1 | LC_ALL=C sort -u | sed '/^$/d')
    if [[ -n "${not_restored}" ]] && dump_toc=$(dump_contents "${EXTRACTED}/polaris.dump" 2>/dev/null); then
        not_restored=$(LC_ALL=C comm -12 <(printf '%s\n' "${not_restored}") <(printf '%s\n' "${dump_toc}" | dump_objects_of))
    fi
    not_loaded=$(sed -n 's/^pg_restore: error: COPY failed for table "\([^"]*\)".*/the rows of \1/p' "${WORK}/pg_restore.err")
    not_restored=$(printf '%s\n' "${not_restored}" "${not_loaded}" | sed '/^$/d')
    if [[ -n "${not_restored}" ]]; then
        echo "  ✗ restore FAILED: '${TARGET_DB}' is not the backup. pg_restore (exit ${pg_restore_rc}) did not replace or load:" >&2
        printf '%s\n' "${not_restored}" | said 20 >&2
        echo "    ($(printf '%s\n' "${not_restored}" | grep -c .) in all; its errors above say why.) End what uses them, then run the restore again." >&2
        exit "${EXIT_DB_RESTORE_FAIL}"
    fi
    echo "  • pg_restore has ended (exit ${pg_restore_rc}, ${restored_tables} tables in public schema); the comparison with the backup follows"

    # The backup's database settings. pg_restore applies them only with --create, so until 2026-10-10
    # a restore into a new database lost them, and one into an initialised database kept that
    # database's own. The target's are reset and the backup's set in one transaction, then read back
    # and compared both ways. A file that cannot be read, or a setting of the database's own that cannot
    # be applied, changes nothing. A role sets its own settings, so each role's is applied by itself: one
    # that cannot be is named and left out, the database's own stand, and the restore still exits 12.
    step "4.2/6" "database settings: the backup's, on '${TARGET_DB}'…"
    settings_file="${EXTRACTED}/database-settings.json"
    # A failure here is reported now and decided after the privileges: when both fail the restore exits 11,
    # since a privilege the backup did not hold is the security defect (OPERATIONS.md's exit table says so).
    settings_failed=0
    # Called under ||, so set -e is off here: every step checks its own status.
    restore_settings() {
        if [[ ! -e "${settings_file}" ]]; then
            echo "  • this backup records no database settings (taken before 2026-10-10): '${TARGET_DB}' keeps its own"
        else
            if ! settings_sql=$(python3 "${SETTINGS_HELPER}" replay "${settings_file}" "${TARGET_DB}" 2>"${WORK}/settings.err") \
               || ! settings_query=$(python3 "${SETTINGS_HELPER}" query 2>>"${WORK}/settings.err"); then
                echo "  ✗ the backup's database settings cannot be read, so they were not restored:" >&2
                sed -n '1,5p' "${WORK}/settings.err" | sed 's/^/      /' >&2
                return 1
            fi
            # Every Polaris database carries 09_grants.sql's settings, so a record of none is a reading
            # that saw nothing: replayed, it would reset the target's to none.
            settings_count=$(python3 "${SETTINGS_HELPER}" count "${settings_file}" 2>/dev/null || echo 0)
            if ! [[ "${settings_count}" =~ ^[0-9]+$ ]] || (( settings_count < 1 )); then
                echo "  ✗ the backup records no database settings, so the target's would be reset to none; '${TARGET_DB}' keeps its own" >&2
                return 1
            fi
            if ! settings_err=$(db_sql "${TARGET_DB}" "${settings_sql}" 2>&1); then
                echo "  ✗ the backup's database settings could not be applied to '${TARGET_DB}', which keeps its own:" >&2
                printf '%s\n' "${settings_err}" | said >&2
                return 1
            fi
            # What was left out is named by the comparison below, never by the server's text, which can
            # quote a role's value.
            if ! restored_settings=$(db_sql "${TARGET_DB}" "${settings_query}" 2>"${WORK}/settings.err"); then
                echo "  ✗ cannot read '${TARGET_DB}'s database settings, so the restore is unverified:" >&2
                sed -n '1,5p' "${WORK}/settings.err" | sed 's/^/      /' >&2
                return 1
            fi
            if ! settings_mismatch=$(printf '%s\n' "${restored_settings}" | python3 "${SETTINGS_HELPER}" compare "${settings_file}" 2>&1); then
                echo "  ✗ the restored database settings are not the backup's:" >&2
                printf '%s\n' "${settings_mismatch}" | sed -n '1,40p' | sed 's/^/      /' >&2
                if [[ $'\n'"${settings_mismatch}" != *$'\n'"the database's "* ]]; then
                    echo "    the database's own settings are the backup's; only the role settings named here are not" >&2
                fi
                return 1
            fi
            echo "  ✓ the backup's database settings, restored: ${settings_count}"
        fi
    }
    restore_settings || settings_failed=1

    # The privileges, against what the same dump gives a new database with no default privileges
    # (template0). Every object the backup holds must carry its ACL; objects it does not hold are not
    # this restore's, but the public schema's and the default privileges are compared both ways. A
    # check that cannot run is an unverified restore, never a passed one.
    step "4.5/6" "privileges: the restored database's against the backup's…"
    stop_with() {   # exit CODE; when the database settings failed too, say so: CODE is reported first
        if [[ "${settings_failed}" -eq 1 ]]; then
            echo "    the backup's database settings did not restore either (above); exit $1 is reported first" >&2
        fi
        exit "$1"
    }
    privileges_fail() { stop_with "${EXIT_PRIVILEGE_MISMATCH}"; }
    # A scratch database a killed run left behind (only SIGKILL skips the trap). A run beside this one
    # keeps its own: its DROP fails while that run is connected, and at worst that run ends unverified (exit 7 or 11).
    for stale in $(db_sql postgres "SELECT datname FROM pg_database WHERE datname LIKE 'polaris\\_restore\\_privileges\\_%'" 2>/dev/null); do
        db_sql postgres "DROP DATABASE IF EXISTS \"${stale}\"" > /dev/null 2>&1 || true
    done
    # No connection but a superuser's: what another role changed in it would read as the backup's.
    SCRATCH_DB="polaris_restore_privileges_$$"
    if ! scratch_err=$(db_sql postgres "CREATE DATABASE \"${SCRATCH_DB}\" TEMPLATE template0 CONNECTION LIMIT 0" 2>&1); then
        SCRATCH_DB=""
        echo "  ✗ cannot create a scratch database to read the backup's privileges, so the restore is unverified:" >&2
        printf '%s\n' "${scratch_err}" | sed -n '1,5p' | sed 's/^/      /' >&2
        privileges_fail
    fi
    scratch_schema_restore "${SCRATCH_DB}" "${EXTRACTED}/polaris.dump" > /dev/null 2>&1 || true   # benign errors, as above
    # The scratch database holds the dump's schema, so it also says what must stand on the tables.
    if ! want_parts=$(db_sql "${SCRATCH_DB}" "${TABLE_PARTS}" 2>"${WORK}/parts.err") || [[ -z "${want_parts}" ]] \
            || ! restored_parts=$(db_sql "${TARGET_DB}" "${TABLE_PARTS}" 2>>"${WORK}/parts.err"); then
        echo "  ✗ cannot read the constraints, indexes and triggers of the backup or of '${TARGET_DB}', so the restore is unverified:" >&2
        said < "${WORK}/parts.err" >&2
        stop_with "${EXIT_DB_RESTORE_FAIL}"
    fi
    missing_parts=$(LC_ALL=C comm -23 <(printf '%s\n' "${want_parts}" | LC_ALL=C sort) <(printf '%s\n' "${restored_parts}" | LC_ALL=C sort))
    if [[ -n "${missing_parts}" ]]; then
        echo "  ✗ restore FAILED: '${TARGET_DB}' lacks constraints, indexes or triggers of the backup ($(printf '%s\n' "${missing_parts}" | grep -c .)):" >&2
        printf '%s\n' "${missing_parts}" | said 20 >&2
        stop_with "${EXIT_DB_RESTORE_FAIL}"
    fi
    if ! want_privileges=$(db_sql "${SCRATCH_DB}" "${PRIVILEGE_FACTS}" 2>"${WORK}/privileges.err"); then
        echo "  ✗ cannot read the backup's privileges from a scratch database, so the restore is unverified:" >&2
        sed -n '1,5p' "${WORK}/privileges.err" | sed 's/^/      /' >&2
        privileges_fail
    fi
    # The reference must hold every table, sequence, view and routine the dump holds: an object that did
    # not restore into the scratch database would go uncompared, and the check would pass where it could
    # not read. The dump's own table of contents names them.
    if ! dump_toc=$(dump_contents "${EXTRACTED}/polaris.dump" 2>"${WORK}/privileges.err"); then
        echo "  ✗ cannot list the backup's contents, so the restore is unverified:" >&2
        sed -n '1,5p' "${WORK}/privileges.err" | sed 's/^/      /' >&2
        privileges_fail
    fi
    dump_objects=$(printf '%s\n' "${dump_toc}" | dump_objects_of) || dump_objects=""
    listed=$(grep -c -E '^[0-9]+; [0-9]+ [0-9]+ (TABLE|SEQUENCE|VIEW|MATERIALIZED VIEW|FOREIGN TABLE|FUNCTION|PROCEDURE|AGGREGATE) public ' \
                 <<< "${dump_toc}" || true)
    if ! grep -qx 'relation identitytoken' <<< "${dump_objects}" \
            || [[ "$(printf '%s\n' "${dump_objects}" | grep -c . || true)" != "${listed}" ]]; then
        echo "  ✗ the backup's contents could not all be read (${listed} tables, sequences, views and routines listed), so the restore is unverified" >&2
        privileges_fail
    fi
    unreferenced=$(LC_ALL=C comm -23 <(printf '%s\n' "${dump_objects}") \
                       <(printf '%s\n' "${want_privileges}" | cut -f2 | LC_ALL=C sort -u)) || {
        echo "  ✗ cannot compare the backup's contents with its restored schema, so the restore is unverified" >&2
        privileges_fail
    }
    if [[ -n "${unreferenced}" ]]; then
        echo "  ✗ $(printf '%s\n' "${unreferenced}" | grep -c .) of the backup's $(printf '%s\n' "${dump_objects}" | grep -c .) tables, sequences, views and routines are missing from its restored schema, so their privileges are unverified:" >&2
        printf '%s\n' "${unreferenced}" | sed -n '1,12p' | sed 's/^/      /' >&2
        privileges_fail
    fi
    if ! restored_privileges=$(db_sql "${TARGET_DB}" "${PRIVILEGE_FACTS}" 2>"${WORK}/privileges.err"); then
        echo "  ✗ cannot read ${TARGET_DB}'s privileges, so the restore is unverified:" >&2
        sed -n '1,5p' "${WORK}/privileges.err" | sed 's/^/      /' >&2
        privileges_fail
    fi
    privilege_mismatch=$(awk -F'\t' '
        NR == FNR { want[$2] = $3; root[$1] = 1; next }
        $1 == "*" || ($1 in root) { got[$2] = $3 }
        END {
            for (k in want)
                if (!(k in got)) print k ": missing after the restore (the backup: " want[k] ")"
                else if (got[k] != want[k]) print k ": restored " got[k] ", the backup " want[k]
            for (k in got) if (!(k in want)) print k ": restored " got[k] ", the backup none"
        }' <(printf '%s\n' "${want_privileges}") <(printf '%s\n' "${restored_privileges}") | sort) || {
        echo "  ✗ cannot compare the restored privileges with the backup's, so the restore is unverified" >&2
        privileges_fail
    }
    if [[ -n "${privilege_mismatch}" ]]; then
        echo "  ✗ the restored privileges are not the backup's ($(printf '%s\n' "${privilege_mismatch}" | grep -c .) differ):" >&2
        printf '%s\n' "${privilege_mismatch}" | sed -n '1,100p' | sed 's/^/      /' >&2
        privileges_fail
    fi
    # The comparison names an object of the backup that is not there, so only now can this be said.
    echo "  ✓ pg_restore replaced and loaded every table, view, sequence and routine of the backup"
    if [[ "${pg_restore_rc}" -ne 0 ]]; then
        echo "    Note: pg_restore exited ${pg_restore_rc} on the errors above. None of them kept an object of the backup"
        echo "    from being replaced or its rows from being loaded."
    fi
    echo "  ✓ the backup's privileges, restored: $(printf '%s\n' "${want_privileges}" | grep -c .) tables, columns, routines, sequences and defaults"
    if [[ "${settings_failed}" -eq 1 ]]; then
        echo "  ✗ the privileges are the backup's, but its database settings are not (above)" >&2
        exit "${EXIT_SETTINGS_MISMATCH}"
    fi
else
    step "4/6" "DB restore skipped"
fi

# ---------------------------------------------------------------------------
# Step 6.5 (v9.23): schema-version cross-check.
# Opt-in via --verify-schema-version. Compares schema_version rows in
# the restored DB to the migrations/*.up.sql files on disk. If they
# diverge, exits EXIT_SCHEMA_MISMATCH so a half-restored DB does not
# silently start serving traffic.
# ---------------------------------------------------------------------------
if [[ "${VERIFY_SCHEMA}" -eq 1 && "${SKIP_DB}" -eq 0 ]]; then
    step "6.5/6" "schema-version cross-check"
    migrations_dir="${POLARIS_ROOT}/polaris_sql/migrations"
    if [[ ! -d "${migrations_dir}" ]]; then
        echo "  • migrations/ directory absent; skipping cross-check"
    else
        expected_versions=$(find "${migrations_dir}" -maxdepth 1 -name '*.up.sql' \
            -exec basename {} .up.sql \; 2>/dev/null | sort -u)
        # A migration is applied when its latest event says so: the rule polaris-migrate.sh's
        # is_currently_applied() keeps, since schema_version is an append-only event log and a
        # revert is a new row. A read that fails is a failed check, never an empty list. Until
        # 2026-10-10 this selected a column the table does not have and discarded the error, so
        # every good restore exited 10 with every migration reported missing.
        applied_sql="SELECT name FROM (SELECT DISTINCT ON (name) name, event_type FROM public.schema_version"
        applied_sql+=" ORDER BY name, occurred_at DESC, event_id DESC) latest"
        applied_sql+=" WHERE event_type = 'applied' ORDER BY name"
        sv_err=$(mktemp)
        if ! actual_raw=$(db_sql "${TARGET_DB}" "${applied_sql}" 2>"${sv_err}"); then
            echo "  ✗ cannot read schema_version in ${TARGET_DB}, so the restore is unverified:"
            sed 's/^/      /' "${sv_err}" | sed -n 1,5p
            rm -f "${sv_err}"
            exit "${EXIT_SCHEMA_MISMATCH}"
        fi
        rm -f "${sv_err}"
        actual_versions=$(printf '%s\n' "${actual_raw}" | sed '/^$/d' | sort -u)

        missing_in_db=$(comm -23 <(echo "${expected_versions}") <(echo "${actual_versions}") 2>/dev/null || true)
        extra_in_db=$(comm -13 <(echo "${expected_versions}") <(echo "${actual_versions}") 2>/dev/null || true)

        if [[ -n "${missing_in_db}" ]]; then
            echo "  ✗ schema mismatch — migrations on disk but NOT in restored DB:"
            echo "${missing_in_db}" | sed 's/^/      /'
            echo "      either run polaris-migrate.sh --up to apply, or restore"
            echo "      an older codebase matching the backup's vintage."
            exit "${EXIT_SCHEMA_MISMATCH}"
        fi
        if [[ -n "${extra_in_db}" ]]; then
            echo "  ✗ schema mismatch — migrations in restored DB but NOT on disk:"
            echo "${extra_in_db}" | sed 's/^/      /'
            echo "      the backup is from a NEWER codebase than this checkout."
            exit "${EXIT_SCHEMA_MISMATCH}"
        fi
        echo "  ✓ schema_version table matches migrations/ on disk"
    fi
fi

# ---------------------------------------------------------------------------
# Step 7: Final summary
# ---------------------------------------------------------------------------
if [[ "${SKIP_DB}" -eq 0 ]]; then
    # What another role had made in the target's public schema is not the backup's, and pg_restore left it there.
    step "4.7/6" "owners: everything in the schema public against the owner of its tables…"
    if ! looked=$(db_sql "${TARGET_DB}" "${POLARIS_LOOK_PATH} ${THE_LOOK}" 2>&1); then
        echo "  ✗ the restore is not complete: the schema public of '${TARGET_DB}' is not its owner's alone, or could not be read:" >&2
        printf '%s\n' "${looked}" | said 20 >&2
        echo "    Every other check has passed. (docs/operator/OPERATIONS.md, \"When the schema is not its owner's alone\")" >&2
        exit "${EXIT_NOT_THE_OWNERS}"
    fi
    echo "  ✓ everything in the schema public belongs to the owner of its tables"
    EVERY_CHECK_PASSED=1
    step "5/6" "connections: every check has passed…"
    if ! may_connect_again; then
        CONNECT_TAKEN=0
        say_not_alone >&2
        exit "${EXIT_CONNECTIONS}"
    fi
    if ! give_connect_back; then
        CONNECT_TAKEN=0
        say_not_given >&2
        exit "${EXIT_CONNECTIONS}"
    fi
    case "${CONNECT_WAS}" in
        0001*) echo "  ✓ polaris_app may connect" ;;
        *)     echo "  ✓ who may connect is as it was" ;;
    esac
fi
step "6/6" "restore complete."
cat <<DONE

  Recommended next steps:
    1. Smoke the restored stack:
         curl -fsS http://localhost:8000/api/health | jq .
    2. Count what the restored database holds (this only reads):
         psql -d ${TARGET_DB} -c "SELECT count(*) FROM IdentityToken;"
    3. If this was a real recovery, rotate every secret next (--drop-old ends
       every session the old session key signed):
         ./scripts/polaris-rotate-secret.sh polaris_secret_key --drop-old
         ./scripts/polaris-rotate-secret.sh polaris_db_password
         ./scripts/polaris-rotate-secret.sh polaris_db_root_password

  Operator runbook:  docs/operator/OPERATIONS.md § Backup & restore

DONE
if [[ "${SKIP_DB}" -eq 0 ]]; then
    case "${CONNECT_WAS}" in 0001*)
        echo "  • polaris_app could not connect to '${TARGET_DB}' before this restore. This script gave it CONNECT, as 09_grants.sql does." ;;
    esac
    say_public_had_none
    creates=$(db_sql "${TARGET_DB}" "${MAY_CREATE}" 2>/dev/null) || creates="it cannot be read whether PUBLIC or polaris_app"
    if [[ -n "${creates}" ]]; then
        echo "  • ${creates} may create in the schema public of '${TARGET_DB}'. This takes the right: $(migrate_command --sync-objects)"
    fi
fi
exit "${EXIT_OK}"
