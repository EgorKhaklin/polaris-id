#!/usr/bin/env bash
# Copyright 2026 Egor Khaklin and the Polaris contributors
# SPDX-License-Identifier: Apache-2.0
# ============================================================================
# polaris-restore-check.sh - restore the newest pgBackRest backup and the WAL archive after it into
# a scratch instance, prove the copy against the live database, and record the result (lab record
# 017, gate row OP-11).
#
# It runs INSIDE the postgres image, which carries it at /opt/polaris/scripts, as root so it can
# hand pgBackRest and PostgreSQL to the postgres user. scripts/polaris-restore-verify.sh starts it
# in a one-off container of the Compose service, which brings the repository, its configuration and
# the secrets; it reaches the live database over the service's network, as postgres.
#
# What a run proves, in order (the first that fails ends the run, and nothing is recorded):
#   1. the newest backup and the WAL that makes it consistent are intact (`pgbackrest verify --set`);
#      damage elsewhere in the repository is reported and noted, not fatal. With an offsite bucket
#      configured (repo2 in the rendered conf.d/repo.conf), the newest repo2 backup and its WAL
#      verify as well, which reads them from the bucket and decrypts them with the passphrase:
#      the deployment's own proof that the offsite copy is readable;
#   2. the archive is current: the live database switches WAL, and the file it completes is
#      archived within --archive-timeout;
#   3. the newest backup and the archive after it restore, and PostgreSQL starts on them and
#      finishes recovery, with archiving OFF (a copy must never push WAL into the repository) and
#      no TCP listener;
#   4. the copy is this cluster (system identifier), its replay reached the switch, it carries the
#      live schema_version history, and pg_amcheck finds its tables and B-tree indexes sound;
#   5. every append-only table of the schema (a reject_*_modification trigger refuses its UPDATE and
#      DELETE) with a server-assigned time holds the same rows in the copy as in the live database,
#      counted and hashed, over the window from --window-days before the run to --margin-minutes before
#      it. The run waits --archive-timeout for the client transactions older than the window's end; one
#      that stays open fails it, so the window compared is the one asked for. A window with no row in it
#      is widened to the beginning, and no row at all fails the run. --full compares from the beginning.
# Then it records a BackupEvent of kind 'restore-verified' on the live database
# (PolarisRestoreUnverified pages when the newest is 8 days old).
#
# Usage (inside the container):
#   polaris-restore-check.sh [--keep] [--full] [--window-days N] [--margin-minutes N]
#                            [--archive-timeout S] [--recovery-timeout S]
#   polaris-restore-check.sh --compare-only     # steps 4-5 again, against a copy a --keep run left up
# Environment: POLARIS_LIVE_HOST (postgres), POLARIS_LIVE_PORT (5432), POLARIS_LIVE_DB (polaris),
#   POLARIS_LIVE_PASSWORD_FILE (/run/secrets/polaris_db_root_password), POLARIS_RESTORE_DIR
#   (/var/lib/postgresql/restore-verify), POLARIS_PGBACKREST_STANZA (polaris).
# Exit: 0 verified and recorded; 1 a check failed; 2 usage; 3 nothing to verify here (no archiving,
#   no backup, no room for the copy).
# ============================================================================
set -euo pipefail

STANZA="${POLARIS_PGBACKREST_STANZA:-polaris}"
LIVE_HOST="${POLARIS_LIVE_HOST:-postgres}"
LIVE_PORT="${POLARIS_LIVE_PORT:-5432}"
DB="${POLARIS_LIVE_DB:-polaris}"
PWFILE="${POLARIS_LIVE_PASSWORD_FILE:-/run/secrets/polaris_db_root_password}"
DIR="${POLARIS_RESTORE_DIR:-/var/lib/postgresql/restore-verify}"
SOCKDIR=/var/run/postgresql
STATE="${DIR}.state"
LOG="${DIR}.log"
KEEP=0; COMPARE_ONLY=0; FULL=0
WINDOW_DAYS=8; MARGIN_MIN=15; ARCHIVE_TIMEOUT=300; RECOVERY_TIMEOUT=14400

usage() { sed -n '/^# Usage/,/^# Exit/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keep) KEEP=1 ;;
        --compare-only) COMPARE_ONLY=1 ;;
        --full) FULL=1 ;;
        --window-days) WINDOW_DAYS="${2:?}"; shift ;;
        --margin-minutes) MARGIN_MIN="${2:?}"; shift ;;
        --archive-timeout) ARCHIVE_TIMEOUT="${2:?}"; shift ;;
        --recovery-timeout) RECOVERY_TIMEOUT="${2:?}"; shift ;;
        -h|--help) usage ;;
        *) echo "restore-check: unknown argument $1" >&2; usage ;;
    esac
    shift
done
for n in "$WINDOW_DAYS" "$MARGIN_MIN" "$ARCHIVE_TIMEOUT" "$RECOVERY_TIMEOUT"; do
    [[ "$n" =~ ^(0|[1-9][0-9]{0,8})$ ]] || { echo "restore-check: $n is not a whole number" >&2; exit 2; }
done
if [[ "$FULL" == 0 ]] && (( WINDOW_DAYS * 1440 <= MARGIN_MIN )); then
    echo "restore-check: the window is empty: it ends $MARGIN_MIN minutes before the run and begins $WINDOW_DAYS days before it" >&2; exit 2
fi

say() { printf 'restore-check: %s\n' "$*"; }
fail() {
    printf 'restore-check: FAILED: %s\n' "$*" >&2
    # --keep keeps a copy that failed too, so the operator can look at it.
    if [[ "$KEEP" == 1 && "$COMPARE_ONLY" == 0 ]] && copy_up; then
        printf 'failed: %s\n' "$*" > "${DIR}.verdict"
        trap - EXIT
        while :; do sleep 3600; done
    fi
    exit 1
}
na() { printf 'restore-check: nothing to verify: %s\n' "$*" >&2; exit 3; }
if command -v gosu >/dev/null 2>&1; then AS_PG=(gosu postgres); else AS_PG=(su-exec postgres); fi
[[ "$(id -u)" == 0 ]] || { echo "restore-check: run as root (it hands pgBackRest and PostgreSQL to postgres)" >&2; exit 2; }
[[ -r "$PWFILE" ]] || na "no password file for the live database at $PWFILE"
PGPASSWORD="$(cat "$PWFILE")"; export PGPASSWORD
# Both sides render rows the same way, whatever the server's defaults, and every name here is the
# catalog's unless it says otherwise: a query of the superuser's calls nothing the schema public holds.
export PGOPTIONS="-c search_path=pg_catalog -c TimeZone=UTC -c DateStyle=ISO,YMD -c IntervalStyle=postgres -c extra_float_digits=1 -c bytea_output=hex"

# live SQL [-v NAME=VALUE...], and the copy the same. psql writes the value, quoted, where the SQL has :'NAME', or a
# name of the catalog where it has :"NAME"; it does so in what it reads, not in a -c.
live() { local sql="$1"; shift; psql -X -qtA -v ON_ERROR_STOP=1 -h "$LIVE_HOST" -p "$LIVE_PORT" -U postgres -d "$DB" "$@" <<< "$sql"; }
copy() { local sql="$1"; shift; "${AS_PG[@]}" psql -X -qtA -v ON_ERROR_STOP=1 -h "$SOCKDIR" -p 5432 -U postgres -d "$DB" "$@" <<< "$sql"; }
copy_up() { "${AS_PG[@]}" pg_ctl -D "$DIR" status >/dev/null 2>&1; }

# --- 4 and 5: what the copy must be ----------------------------------------------------------
prove_copy() {
    # shellcheck disable=SC1090
    . "$STATE"   # SWITCH_LSN, LO, HI (written when the probe was taken)
    local sid_live sid_copy replayed hist_live hist_copy history
    sid_live="$(live "SELECT system_identifier FROM pg_control_system()")"
    sid_copy="$(copy "SELECT system_identifier FROM pg_control_system()")"
    [[ -n "$sid_live" && "$sid_live" == "$sid_copy" ]] \
        || fail "the copy is another cluster (system identifier $sid_copy, live $sid_live)"
    replayed="$(copy "SELECT pg_last_wal_replay_lsn()")"
    if [[ "$(copy "SELECT coalesce(pg_last_wal_replay_lsn() >= '$SWITCH_LSN'::pg_lsn, false)")" != t ]]; then
        grep -E 'archive-get|invalid|unable|ERROR|FATAL|WARN' "$LOG" 2>/dev/null | tail -5 >&2 || true
        fail "the copy's replay stopped at $replayed, before the WAL switch at $SWITCH_LSN: WAL the live database wrote is missing from the archive or unreadable"
    fi
    history="SELECT count(*) || ' ' || md5(coalesce(string_agg(event_id || ':' || name || ':' || event_type || ':' || file_sha256, ',' ORDER BY event_id), '')) FROM public.schema_version"
    hist_live="$(live "$history")"
    hist_copy="$(copy "$history")"
    [[ "$hist_live" == "$hist_copy" ]] || fail "schema_version differs: live ${hist_live%% *} events, copy ${hist_copy%% *}"
    say "the copy is this cluster ($sid_live), replayed to $replayed (the switch was $SWITCH_LSN), schema history equal (${hist_live%% *} events)"

    if ! "${AS_PG[@]}" pg_amcheck -h "$SOCKDIR" -p 5432 -U postgres -d "$DB" --install-missing --heapallindexed > "${DIR}.amcheck" 2>&1; then
        tail -20 "${DIR}.amcheck" >&2
        fail "pg_amcheck found the copy's tables or indexes unsound"
    fi
    say "pg_amcheck: every table and B-tree index of the copy is sound"

    same_rows
}

# --- 5: the append-only tables ----------------------------------------------------------------
# The tables are the schema's own: in public, and of the role that owns IdentityToken. A table another
# role made, a session's temporary one among them, may carry a trigger of the same name and code that
# runs when its rows are read, so none is read here. The list is numbers alone, an object id and a
# column number (0: no such column), and a name is asked for by number when its rows are.
APPEND_ONLY="SELECT DISTINCT c.oid || ' ' || coalesce(d.attnum, 0)
               FROM pg_trigger tg
               JOIN pg_proc p ON p.oid = tg.tgfoid AND p.proname ~ '^reject_.*_modification$'
               JOIN pg_class c ON c.oid = tg.tgrelid AND c.relkind IN ('r', 'p') AND NOT c.relispartition
                              AND c.relowner = (SELECT relowner FROM pg_class WHERE oid = 'public.identitytoken'::regclass)
               JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
               LEFT JOIN LATERAL (
                   SELECT a.attnum FROM pg_attribute a
                     JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
                    WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                      AND a.atttypid IN ('timestamp'::regtype, 'timestamptz'::regtype)
                      AND pg_get_expr(ad.adbin, ad.adrelid) ~* '(current_timestamp|localtimestamp|now\\(\\)|statement_timestamp\\(\\)|transaction_timestamp\\(\\)|clock_timestamp\\(\\))'
                    ORDER BY a.attnum LIMIT 1) d ON true
              ORDER BY 1"

# One table's rows made from one time to another: how many, and a hash of them.
ROWS_OF="SELECT count(*) || ' ' || coalesce(sum(('x' || substr(md5(t::text), 1, 15))::bit(60)::bigint::numeric), 0)
           FROM public.:\"rel\" t WHERE t.:\"made\" >= :'from'::timestamptz AND t.:\"made\" <= :'hi'::timestamptz"

compare_rows() {  # compare_rows FROM -> COMPARED, ROWS, SKIPPED, DIFFER: the rows from FROM to HI, both sides
    local tables line oid col rel at tbl a b
    COMPARED=0; ROWS=0; SKIPPED=(); DIFFER=()
    tables="$(live "$APPEND_ONLY")" || fail "the append-only tables could not be listed"
    [[ -n "$tables" ]] || fail "the live database has no append-only table; this is not a Polaris schema"
    while IFS= read -r line; do
        [[ "$line" =~ ^([0-9]+)\ ([0-9]+)$ ]] || fail "the list of append-only tables is not two numbers a line"
        oid="${BASH_REMATCH[1]}"; col="${BASH_REMATCH[2]}"
        # Each name with a / after it, taken off again: $( ) drops the line breaks a name may end with.
        rel="$(live "SELECT relname || '/' FROM pg_class WHERE oid = $oid")" || fail "the append-only table $oid could not be named"
        rel="${rel%/}"; tbl="public.${rel//[^[:print:]]/?}"
        if [[ "$col" == 0 ]]; then SKIPPED+=("$tbl"); continue; fi
        at="$(live "SELECT attname || '/' FROM pg_attribute WHERE attrelid = $oid AND attnum = $col")" \
            || fail "column $col of the append-only table $oid could not be named"
        a="$(live "$ROWS_OF" -v rel="$rel" -v made="${at%/}" -v from="$1" -v hi="$HI")" \
            && b="$(copy "$ROWS_OF" -v rel="$rel" -v made="${at%/}" -v from="$1" -v hi="$HI")" \
            || fail "$tbl could not be read on both sides"
        # Two whole numbers, a count and a hash, or nothing is made of them.
        [[ "$a" =~ ^[0-9]+\ [0-9]+$ && "$b" =~ ^[0-9]+\ [0-9]+$ ]] || fail "$tbl was not answered with a count and a hash"
        if [[ "$a" != "$b" ]]; then
            DIFFER+=("$tbl (live ${a%% *} rows, copy ${b%% *})")
        fi
        COMPARED=$((COMPARED + 1)); ROWS=$((ROWS + ${a%% *}))
    done <<< "$tables"
}

same_rows() {
    local from="$LO"
    compare_rows "$from"
    if [[ "$ROWS" == 0 && ${#DIFFER[@]} == 0 && "$from" != -infinity ]]; then
        say "no append-only row is dated between $LO and $HI: comparing from the beginning"
        from=-infinity
        compare_rows "$from"
    fi
    if [[ ${#DIFFER[@]} -gt 0 ]]; then
        fail "the copy differs from the live database in ${#DIFFER[@]} append-only table(s) between $from and $HI: ${DIFFER[*]}"
    fi
    [[ "$ROWS" != 0 ]] || fail "no append-only row is dated before $HI, so there is nothing to compare, and that proves nothing; run again with a smaller --margin-minutes"
    say "$COMPARED append-only tables hold the same $ROWS rows in the copy and the live database, $from to $HI"
    if [[ ${#SKIPPED[@]} -gt 0 ]]; then
        say "not compared (no server-assigned time to bound them by): ${SKIPPED[*]}"
    fi
}

if [[ "$COMPARE_ONLY" == 1 ]]; then
    [[ -r "$STATE" ]] && copy_up || { echo "restore-check: no copy is up here; start one with --keep" >&2; exit 2; }
    prove_copy
    say "verified again (not recorded: a comparison is not a restore)"
    exit 0
fi

# --- preconditions ----------------------------------------------------------------------------
[[ ! -e "$DIR" ]] || { echo "restore-check: $DIR already exists (a kept copy?); remove it first" >&2; exit 2; }
live "SELECT 1" >/dev/null || fail "cannot reach the live database at $LIVE_HOST:$LIVE_PORT"
[[ "$(live "SHOW archive_mode")" != off ]] || na "WAL archiving is off on the live database (POLARIS_PGBACKREST_ENABLED)"
# repo1, the local repository, throughout: with an offsite bucket configured it is repo2, and a label
# read across both repos could name a backup that verify and restore (repo1) do not hold.
info="$("${AS_PG[@]}" pgbackrest --stanza="$STANZA" --repo=1 --output=json info 2>/dev/null)" || na "pgBackRest has no readable repository for stanza $STANZA"
# The image has no Python: the labels, oldest first, straight from pgBackRest's compact JSON.
label="$(printf '%s' "$info" | grep -o '"label":"[^"]*"' | tail -1 | cut -d'"' -f4 || true)"
[[ -n "$label" ]] || na "the repository holds no backup yet"
# What comes back from a database is matched against digits before it is counted with.
need="$(live "SELECT sum(pg_database_size(oid)) FROM pg_database")"
[[ "$need" =~ ^[0-9]+$ ]] || fail "the live database did not give its size"
need_kb=$(( need / 1024 ))
parent="$(dirname "$DIR")"
free_kb="$(df -Pk "$parent" | awk 'NR==2 {print $4}')"
(( free_kb > need_kb + need_kb / 5 )) \
    || na "the copy needs about $((need_kb / 1024)) MiB and $parent has $((free_kb / 1024)) MiB free (POLARIS_RESTORE_DIR)"

# --- 1. the repository ------------------------------------------------------------------------
# verify reports what it found and exits 0 either way (2.58: "status: error", "checksum invalid: 1",
# "completed successfully"), so its status line is the verdict, not its exit code; and without
# --verbose it prints no report at all for a clean repository. The newest backup
# and the WAL that makes it consistent must verify: that is what this run restores. Damage elsewhere
# in the repository (an older backup, or a gap a past archiving failure left) costs the restore
# points it covers, not this one, so it is reported and noted in the record, and does not fail it.
t0=$(date +%s)
verify() {  # verify <repo> [--set=LABEL] -> the report; returns 1 unless its status line says ok
    local repo="$1"; shift
    VERIFY_REPORT="$("${AS_PG[@]}" pgbackrest --stanza="$STANZA" --repo="$repo" --output=text --verbose=y --log-level-console=warn "$@" verify 2>&1)" \
        || fail "pgbackrest verify (repo$repo) could not run: $(printf '%s' "$VERIFY_REPORT" | tail -3)"
    grep -Eq '^status: ok$' <<< "$VERIFY_REPORT"
}
if ! verify 1 --set="$label" || ! grep -Fq "backup: $label, status: valid" <<< "$VERIFY_REPORT"; then
    printf '%s\n' "$VERIFY_REPORT" >&2
    fail "pgbackrest verify found the newest backup ($label) or the WAL it needs damaged"
fi
OLDER_DAMAGE=""
if ! verify 1; then
    OLDER_DAMAGE="$(grep -E 'invalid|missing|error' <<< "$VERIFY_REPORT" | tr -s ' ' | sed -n 1,3p | paste -sd ';' -)"
    printf '%s\n' "$VERIFY_REPORT" >&2
    say "WARNING: the repository holds damage outside the newest backup (restore points it covers are lost): $OLDER_DAMAGE"
fi
say "the newest backup ($label) and the WAL it needs verify"
# The offsite copy (repo2, encrypted): its newest backup and the WAL it needs, read from the bucket
# and decrypted. A bucket that cannot be read, or holds no backup, fails the run: the restore points
# it is there for would be lost with this host.
OFFSITE=""
if grep -Eq '^repo2-' /etc/pgbackrest/conf.d/repo.conf 2>/dev/null; then
    info2="$("${AS_PG[@]}" pgbackrest --stanza="$STANZA" --repo=2 --output=json info 2>&1)" \
        || fail "the offsite repository (repo2) cannot be read: $(printf '%s' "$info2" | tail -3)"
    label2="$(printf '%s' "$info2" | grep -o '"label":"[^"]*"' | tail -1 | cut -d'"' -f4 || true)"
    [[ -n "$label2" ]] || fail "the offsite repository (repo2) holds no backup"
    if ! verify 2 --set="$label2" || ! grep -Fq "backup: $label2, status: valid" <<< "$VERIFY_REPORT"; then
        printf '%s\n' "$VERIFY_REPORT" >&2
        fail "pgbackrest verify found the newest offsite backup ($label2, repo2) or the WAL it needs unreadable or damaged"
    fi
    OFFSITE="offsite repo2 backup $label2 verified (decrypted)"
    say "the newest offsite backup ($label2, repo2) and the WAL it needs verify"
fi

# --- 2. the archive is current ----------------------------------------------------------------
# The window is fixed first, and it is the one that was asked for. A row carries the time its transaction
# began, so the run waits until no client's transaction in this database is as old as the window's end, and
# switches WAL after that: every row of the window is then committed and in WAL before the switch, and a copy
# that replays past the switch holds it. A transaction that stays open fails the run: a shorter window would
# leave the rows after it unread, and an empty one would leave all of them.
fix_window() {  # -> LO, HI
    local ts='[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z' window open deadline
    window="$(live "SELECT
        CASE WHEN $FULL = 1 THEN '-infinity' ELSE to_char((now() - make_interval(days => $WINDOW_DAYS)) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US') || 'Z' END
        || ' ' || to_char((now() - make_interval(mins => $MARGIN_MIN)) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US') || 'Z'")" \
        || fail "the live database gave no window to compare"
    [[ "$window" =~ ^(-infinity|$ts)\ $ts$ ]] || fail "the live database gave no window to compare"
    LO="${window%% *}"; HI="${window##* }"
    deadline=$(( $(date +%s) + ARCHIVE_TIMEOUT ))
    while :; do
        open="$(live "SELECT pid || ', open since ' || to_char(xact_start AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
                        FROM pg_stat_activity
                       WHERE backend_type = 'client backend' AND datname = current_database()
                         AND xact_start <= :'hi'::timestamptz AND pid <> pg_backend_pid()
                       ORDER BY xact_start LIMIT 1" -v hi="$HI")" || fail "the open transactions could not be read"
        [[ -n "$open" ]] || return 0
        if (( $(date +%s) > deadline )); then
            fail "the window asked for, $LO to $HI, cannot be compared: a transaction (process $open) may still commit rows of it, and did not end within ${ARCHIVE_TIMEOUT}s. Let it finish or end it, then run this again"
        fi
        sleep 1
    done
}
fix_window
probe="$(live "SELECT pg_switch_wal()")"
[[ "$probe" =~ ^[0-9A-F]+/[0-9A-F]+$ ]] || fail "the live database did not switch WAL"
target="$(live "SELECT pg_walfile_name(:'probe'::pg_lsn - 1)" -v probe="$probe")"
[[ "$target" =~ ^[0-9A-F]{24}$ ]] || fail "the live database did not name the WAL file it completed"
deadline=$(( $(date +%s) + ARCHIVE_TIMEOUT ))
until [[ "$(live "SELECT coalesce(last_archived_wal, '') COLLATE \"C\" >= :'target' COLLATE \"C\" FROM pg_stat_archiver" -v target="$target")" == t ]]; do
    if (( $(date +%s) > deadline )); then
        fail "the archive is not current: $target was not archived within ${ARCHIVE_TIMEOUT}s ($(live "SELECT 'last archived ' || coalesce(last_archived_wal, 'none') || ', last failed ' || coalesce(last_failed_wal, 'none') FROM pg_stat_archiver"))"
    fi
    sleep 2
done
say "the archive is current: the WAL switch at $probe completed $target, and it is archived"

# --- 3. restore, and recover ------------------------------------------------------------------
cleanup() {
    if [[ "$KEEP" != 1 ]]; then
        copy_up && "${AS_PG[@]}" pg_ctl -D "$DIR" -m immediate stop >/dev/null 2>&1 || true
        rm -rf "$DIR" "$STATE" "$LOG" "${DIR}.amcheck" 2>/dev/null || true
    fi
}
trap cleanup EXIT
install -d -o postgres -g postgres -m 0700 "$DIR"
printf 'SWITCH_LSN=%q\nLO=%q\nHI=%q\n' "$probe" "$LO" "$HI" > "$STATE"
"${AS_PG[@]}" pgbackrest --stanza="$STANZA" --repo=1 --pg1-path="$DIR" --archive-mode=off --log-level-console=warn restore \
    || fail "pgBackRest could not restore $label"
# The command line wins over the restored configuration: no archiving (pgBackRest set it off too),
# no TCP, and the socket where this script looks.
# pg_ctl -w returns once the copy accepts connections (a hot standby does before recovery ends) and
# fails if it dies first; a long recovery may outlast its wait while the server keeps going.
if ! "${AS_PG[@]}" pg_ctl -D "$DIR" -l "$LOG" -w -t 300 start \
        -o "-c archive_mode=off -c listen_addresses='' -c unix_socket_directories=$SOCKDIR -c port=5432" >/dev/null; then
    copy_up || { tail -20 "$LOG" >&2; fail "PostgreSQL would not start on the restored files"; }
fi
deadline=$(( $(date +%s) + RECOVERY_TIMEOUT ))
until [[ "$(copy "SELECT pg_is_in_recovery()" 2>/dev/null || true)" == f ]]; do
    copy_up || { tail -20 "$LOG" >&2; fail "PostgreSQL stopped while recovering the restored files"; }
    (( $(date +%s) <= deadline )) || { tail -20 "$LOG" >&2; fail "recovery did not finish within ${RECOVERY_TIMEOUT}s"; }
    sleep 2
done
restored_s=$(( $(date +%s) - t0 ))
say "restored $label and the archive after it, and recovery finished, in ${restored_s}s"

# --- 4 and 5 ----------------------------------------------------------------------------------
prove_copy

# --- record -----------------------------------------------------------------------------------
detail="restored and replayed past the switch at $probe in ${restored_s}s; system id, schema history and pg_amcheck clean; $COMPARED append-only tables equal ($ROWS rows) from $LO to $HI"
# First, so the 300-character record keeps it.
detail="${OFFSITE:+$OFFSITE; }$detail"
[[ -z "$OLDER_DAMAGE" ]] || detail="$detail; older damage in the repository: $OLDER_DAMAGE"
psql -X -q -v ON_ERROR_STOP=1 -h "$LIVE_HOST" -p "$LIVE_PORT" -U postgres -d "$DB" \
     -v location="pgBackRest stanza $STANZA, backup $label" -v detail="${detail:0:300}" \
     <<< "INSERT INTO public.BackupEvent (kind, location, detail) VALUES ('restore-verified', :'location', :'detail');" \
    || fail "verified, but the result could not be recorded in BackupEvent"
say "verified, and recorded in BackupEvent (restore-verified)"

if [[ "$KEEP" == 1 ]]; then
    echo verified > "${DIR}.verdict"
    say "the copy stays up in this container (--keep): compare again with --compare-only; remove the container when done"
    trap - EXIT
    while :; do sleep 3600; done
fi
