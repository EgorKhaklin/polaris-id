#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# ============================================================================
# polaris-purge.sh — archive-then-delete operator wrapper
#
# v8.87 / Arc B Phase 2b — closes the deletion-from-hot constitutional
# carve-out per a recorded decision
# (Position B, DECIDED).
#
# The ONLY legitimate path for DELETE against audit-class tables. This
# script:
#   1. Requires a previously-produced polaris-archive.sh tarball
#   2. Computes the tarball's SHA-256
#   3. Reads the manifest to confirm the cutoff_iso the archive covers
#   4. Compares, row by row, what would be deleted with what the archive holds
#   5. Calls uc_archive_purge() with the verified SHA-256, in the same transaction,
#      and commits only when it deleted exactly the archive's rows
#   6. Prints the resulting LifecycleArchiveCheckpoint row
#
# Outside this script, direct DELETE against audit tables fails with
# insufficient_privilege (per reject_audit_modification trigger). The
# carve-out is procedure-only.
#
# CONSTITUTIONAL CARVE-OUT NOTE
# ─────────────────────────────
# This script issues DELETE against audit tables. C1 (append-only) is
# preserved at the constitutional level by the archive + checkpoint
# chain: the LifecycleArchiveCheckpoint row + the offline archive
# tarball together reconstitute every purged row. Non-repudiation
# survives the deletion IF the archive remains durable. Operator-set
# archive custody is the load-bearing operational concern (see
# docs/operator/OPERATIONS.md § Backup & restore).
#
# Usage:
#   ./scripts/polaris-purge.sh \
#       --archive=PATH \
#       --actor-user-id=N \
#       [--target=docker-stack] \
#       [--dry-run]
#
#   --archive       path to the polaris-archive-*.tar.gz to purge against
#   --actor-user-id AppUser.user_id of the operator (must be admin)
#   --target=docker-stack  use the running docker-compose Postgres
#                          instead of local psql
#   --dry-run       verify archive + manifest; print intent; do NOT call
#                   uc_archive_purge
#
# Exit codes:
#   0  purge complete
#   2  usage error
#   3  archive missing or malformed, or not holding every row to be deleted
#   4  archive SHA-256 mismatch with declared manifest
#   5  procedure call failed
# ============================================================================

set -euo pipefail

EXIT_OK=0
EXIT_USAGE=2
EXIT_ARCHIVE=3
EXIT_SHA=4
EXIT_PROC=5

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
POLARIS_ROOT="$(cd -- "${SCRIPT_DIR}/.." &> /dev/null && pwd)"
# Run by hand (sudo resets the environment), read the configuration polaris.service runs with.
source "${SCRIPT_DIR}/polaris-env.sh"
COMPOSE_FILE="${POLARIS_ROOT}/polaris_web/docker-compose.prod.yml"

ARCHIVE=""
ACTOR_USER_ID=""
USE_DOCKER_STACK=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --archive=*)       ARCHIVE="${1#--archive=}" ;;
        --archive)         shift; ARCHIVE="${1:-}" ;;
        --actor-user-id=*) ACTOR_USER_ID="${1#--actor-user-id=}" ;;
        --actor-user-id)   shift; ACTOR_USER_ID="${1:-}" ;;
        --target=docker-stack) USE_DOCKER_STACK=1 ;;
        --dry-run)         DRY_RUN=1 ;;
        --help|-h)
            sed -n '2,54p' "$0" | sed 's/^# \{0,1\}//'
            exit "${EXIT_USAGE}"
            ;;
        *) echo "warn: unknown arg $1" >&2 ;;
    esac
    shift
done

if [[ -z "${ARCHIVE}" || -z "${ACTOR_USER_ID}" ]]; then
    echo "error: --archive and --actor-user-id are required" >&2
    exit "${EXIT_USAGE}"
fi
# --actor-user-id is recorded as the account that ordered the deletion: a number, or nothing runs.
if ! [[ "${ACTOR_USER_ID}" =~ ^[0-9]+$ ]]; then
    echo "error: --actor-user-id must be a numeric AppUser.user_id" >&2
    exit "${EXIT_USAGE}"
fi
if [[ ! -f "${ARCHIVE}" ]]; then
    echo "error: archive file not found: ${ARCHIVE}" >&2
    exit "${EXIT_ARCHIVE}"
fi

# Resolve to absolute path.
ARCHIVE="$(cd "$(dirname "${ARCHIVE}")" && pwd)/$(basename "${ARCHIVE}")"

# Compute SHA-256.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

run_psql() {
    if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
        docker compose -f "${COMPOSE_FILE}" exec -T postgres \
            psql -U postgres -d polaris -tA "$@"
    else
        psql -h "${POLARIS_DB_HOST:-localhost}" \
             -U "${POLARIS_DB_USER:-postgres}" \
             -d "${POLARIS_DB_NAME:-polaris}" \
             -tA "$@"
    fi
}

ARCHIVE_SHA=$(sha256_of "${ARCHIVE}")
echo
echo "  Polaris — archive-then-delete (Phase 2b constitutional carve-out)"
echo "  ────────────────────────────────────────────────────────────────"
echo "  Archive:       ${ARCHIVE}"
echo "  Archive SHA:   ${ARCHIVE_SHA}"
echo "  Actor user_id: ${ACTOR_USER_ID}"
echo "  Mode:          $([[ "${USE_DOCKER_STACK}" -eq 1 ]] && echo 'docker-stack' || echo 'local-psql')"
echo "  Dry-run:       $([[ "${DRY_RUN}" -eq 1 ]] && echo yes || echo no)"
echo

# Extract manifest to read the cutoff timestamp it covers.
TMP=$(mktemp -d)
trap 'rm -rf "${TMP}"' EXIT
tar -xzf "${ARCHIVE}" -C "${TMP}"
EXTRACTED=$(find "${TMP}" -maxdepth 1 -mindepth 1 -type d -name 'polaris-archive-*' | sed -n 1p)
if [[ -z "${EXTRACTED}" || ! -f "${EXTRACTED}/MANIFEST.json" ]]; then
    echo "  ✗ archive manifest not found; refusing to purge" >&2
    exit "${EXIT_ARCHIVE}"
fi

CUTOFF_ISO=$(python3 -c "
import json, sys
with open('${EXTRACTED}/MANIFEST.json') as f:
    m = json.load(f)
print(m.get('cutoff_iso', ''))
")
if [[ -z "${CUTOFF_ISO}" ]]; then
    echo "  ✗ manifest missing cutoff_iso; refusing" >&2
    exit "${EXIT_ARCHIVE}"
fi
DELETION_FROM_HOT=$(python3 -c "
import json
with open('${EXTRACTED}/MANIFEST.json') as f:
    m = json.load(f)
print(m.get('deletion_from_hot', False))
")
# v9.235 (P1.11): an archive taken with --from-policy carries a cutoff per
# retention class, because a schedule that holds the civic record for five
# years and operational history for two cannot be described by one timestamp.
# An older archive has no cutoff_by_class; every class then takes cutoff_iso,
# which is exactly the pre-v9.235 behavior.
CUTOFF_SOURCE=$(python3 -c "
import json
with open('${EXTRACTED}/MANIFEST.json') as f:
    m = json.load(f)
print(m.get('cutoff_source', 'flag'))
")
MF_JURISDICTION=$(python3 -c "
import json
with open('${EXTRACTED}/MANIFEST.json') as f:
    m = json.load(f)
print(m.get('jurisdiction') or '')
")
if [[ -n "${MF_JURISDICTION}" ]] && ! [[ "${MF_JURISDICTION}" =~ ^[A-Za-z0-9_-]{1,10}$ ]]; then
    echo "  ✗ manifest jurisdiction ${MF_JURISDICTION} is not a valid label; refusing" >&2
    exit "${EXIT_ARCHIVE}"
fi
# Plain variables plus ${!name} indirection: macOS ships bash 3.2, with no
# declare -A, and an operator runs this from wherever they are.
for cls in TOKEN_LIFECYCLE VERIFICATION ENROLLMENT AUTH_AUDIT; do
    iso=$(python3 -c "
import json
with open('${EXTRACTED}/MANIFEST.json') as f:
    m = json.load(f)
print((m.get('cutoff_by_class') or {}).get('${cls}', ''))
")
    eval "CUT_${cls}=\"\${iso:-\${CUTOFF_ISO}}\""
done

echo "  Manifest cutoff_iso: ${CUTOFF_ISO}"
echo "  Manifest cutoff source: ${CUTOFF_SOURCE}${MF_JURISDICTION:+ (jurisdiction ${MF_JURISDICTION})}"
if [[ "${CUTOFF_SOURCE}" == "policy" ]]; then
    for cls in TOKEN_LIFECYCLE VERIFICATION ENROLLMENT AUTH_AUDIT; do
        cls_var="CUT_${cls}"
        printf "    %-16s %s\n" "${cls}" "${!cls_var}"
    done
fi
echo "  Manifest deletion_from_hot flag: ${DELETION_FROM_HOT}  (informational; this script issues the deletion)"
echo

# ---------------------------------------------------------------------------
# Component integrity (v9.235). The carve-out's whole justification is that the
# archive reconstitutes every purged row. Until now this script hashed the
# tarball for the checkpoint but never checked what was inside it against the
# manifest: an archive whose CSVs had been edited was accepted, and the rows it
# no longer held were deleted anyway. polaris-archive.sh --verify-latest did
# this check; the step that actually deletes did not.
#
# Limit worth stating: the manifest is not signed, so an edit to both the CSVs
# and their recorded hashes passes here. What still catches that is the
# coverage check below, which compares the archive's rows with the live
# database's, and the checkpoint, which records the tarball hash in an
# append-only row.
# ---------------------------------------------------------------------------
COMPONENT_BAD=$(python3 - "${EXTRACTED}" <<'PY'
import hashlib, json, os, sys
base = sys.argv[1]
with open(os.path.join(base, "MANIFEST.json")) as fh:
    m = json.load(fh)
recorded = m.get("sha256") or {}
if not recorded:
    print("manifest records no component hashes")
    raise SystemExit(0)
problems = []
for name, want in sorted(recorded.items()):
    path = os.path.join(base, name)
    if not os.path.isfile(path):
        problems.append(f"{name}: listed in the manifest but missing from the archive")
        continue
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    if h.hexdigest() != want:
        problems.append(f"{name}: sha256 {h.hexdigest()[:16]}… does not match the manifest's {want[:16]}…")
for name in sorted(os.listdir(base)):
    if name != "MANIFEST.json" and name not in recorded and os.path.isfile(os.path.join(base, name)):
        problems.append(f"{name}: present in the archive but absent from the manifest")
print("; ".join(problems))
PY
)
if [[ -n "${COMPONENT_BAD}" ]]; then
    echo "  ✗ archive integrity check failed; refusing to purge." >&2
    echo "    ${COMPONENT_BAD}" >&2
    echo "    The archive does not match its own manifest, so it cannot be trusted to" >&2
    echo "    reconstitute the rows this purge would delete. Re-archive and purge from that." >&2
    exit "${EXIT_ARCHIVE}"
fi
echo "  Component integrity: every file matches the manifest  ✓"

# ---------------------------------------------------------------------------
# Archive/target binding. The carve-out's constitutional justification is that
# the archive reconstitutes every purged row. An archive taken from a DIFFERENT
# database satisfies the SHA-256 check and the cutoff check while covering none
# of the rows about to be deleted, so the chain breaks silently. Bind the
# archive to its source cluster and refuse any mismatch.
# ---------------------------------------------------------------------------
MF_DB=$(python3 -c "
import json
with open('${EXTRACTED}/MANIFEST.json') as f:
    m = json.load(f)
print(m.get('source_database') or '')
")
MF_SYSID=$(python3 -c "
import json
with open('${EXTRACTED}/MANIFEST.json') as f:
    m = json.load(f)
print(m.get('source_system_identifier') or '')
")

if [[ -z "${MF_DB}" ]]; then
    echo "  ✗ manifest has no source_database (archive predates the binding fix)." >&2
    echo "    Refusing: this archive cannot be proven to describe this database." >&2
    echo "    Re-run polaris-archive.sh against this database and purge with that." >&2
    exit "${EXIT_ARCHIVE}"
fi

TGT_DB=$(run_psql -c "SELECT current_database()" 2>/dev/null | tr -d '[:space:]')
TGT_SYSID=$(run_psql -c "SELECT system_identifier::text FROM pg_control_system()" 2>/dev/null | tr -d '[:space:]' || true)

if [[ "${MF_DB}" != "${TGT_DB}" ]]; then
    echo "  ✗ archive/target database mismatch; refusing to purge." >&2
    echo "      archive source_database = ${MF_DB}" >&2
    echo "      target  current_database = ${TGT_DB}" >&2
    exit "${EXIT_ARCHIVE}"
fi
if [[ -n "${MF_SYSID}" && -n "${TGT_SYSID}" && "${MF_SYSID}" != "${TGT_SYSID}" ]]; then
    echo "  ✗ archive/target cluster mismatch (same database name, different cluster);" >&2
    echo "    refusing to purge." >&2
    echo "      archive source_system_identifier = ${MF_SYSID}" >&2
    echo "      target  system_identifier        = ${TGT_SYSID}" >&2
    exit "${EXIT_ARCHIVE}"
fi
echo "  Archive/target binding: ${TGT_DB} (system_identifier ${TGT_SYSID:-unavailable})  ✓"

# ---------------------------------------------------------------------------
# Coverage. The rows uc_archive_purge would delete (it deletes from these four
# tables only) must be the rows the archive holds: the same ids with the same
# timestamps, never only as many of them. The application writes these tables
# and names the date of what it writes, so a row dated before the cutoff can
# arrive after the archive was taken; it stops the purge, and its id is printed. The
# comparison and the deletion are one transaction, committed only when the
# procedure deleted exactly as many rows from each table as were compared: rows
# leave these tables no other way, so as many is the same ones.
# ---------------------------------------------------------------------------
KEYS="${TMP}/archived-keys"
: > "${KEYS}"
for pair in \
    "TokenLifecycleEvent|lifecycle.csv|event_id" \
    "VerificationEvent|verifications.csv|event_id" \
    "EnrollmentStatusEvent|enrollment_events.csv|event_id" \
    "AuthAuditLog|auth_audit.csv|audit_id"; do
    IFS='|' read -r ptable pfile pid <<< "${pair}"
    if ! python3 "${SCRIPT_DIR}/polaris_archive_rows.py" keys "${EXTRACTED}/${pfile}" "${pid}" "${ptable}" >> "${KEYS}"; then
        echo "  ✗ the archive's ${pfile} cannot be read row by row; refusing to purge" >&2
        exit "${EXIT_ARCHIVE}"
    fi
done

purge_session() {  # the whole transaction, on psql's stdin: the archive's rows travel inside it
    cat <<'SQL'
BEGIN;
\if :purge
LOCK TABLE public.LifecycleArchiveCheckpoint IN SHARE ROW EXCLUSIVE MODE;   -- one purge at a time
\endif
CREATE TEMPORARY TABLE archived (source text NOT NULL, id bigint NOT NULL, at timestamp NOT NULL) ON COMMIT DROP;
COPY archived FROM STDIN;
SQL
    cat "${KEYS}"
    printf '%s\n' '\.'
    cat <<'SQL'
CREATE TEMPORARY TABLE hot ON COMMIT DROP AS
SELECT 'TokenLifecycleEvent'::text AS source, event_id::bigint AS id, event_timestamp AS at
  FROM public.TokenLifecycleEvent WHERE event_timestamp < :'cut_lifecycle'::timestamptz
UNION ALL
SELECT 'VerificationEvent', event_id, event_timestamp
  FROM public.VerificationEvent WHERE event_timestamp < :'cut_verification'::timestamptz
UNION ALL
SELECT 'EnrollmentStatusEvent', event_id, event_timestamp
  FROM public.EnrollmentStatusEvent WHERE event_timestamp < :'cut_enrollment'::timestamptz
UNION ALL
SELECT 'AuthAuditLog', audit_id, event_timestamp
  FROM public.AuthAuditLog WHERE event_timestamp < :'cut_authaudit'::timestamptz;
CREATE TEMPORARY TABLE coverage ON COMMIT DROP AS
SELECT s.source, s.cutoff,
       (SELECT count(*) FROM hot h WHERE h.source = s.source) AS hot_rows,
       (SELECT count(*) FROM archived a WHERE a.source = s.source) AS archived_rows,
       u.unarchived, u.ids,
       (SELECT count(*) FROM (SELECT id, at FROM archived WHERE source = s.source
                              EXCEPT SELECT id, at FROM hot WHERE source = s.source) g) AS gone
  FROM (VALUES ('TokenLifecycleEvent', :'cut_lifecycle'), ('VerificationEvent', :'cut_verification'),
               ('EnrollmentStatusEvent', :'cut_enrollment'), ('AuthAuditLog', :'cut_authaudit')) s(source, cutoff)
 CROSS JOIN LATERAL (
       SELECT count(*) AS unarchived, string_agg(x.id::text, ', ' ORDER BY x.id) FILTER (WHERE x.n <= 10) AS ids
         FROM (SELECT e.id, row_number() OVER (ORDER BY e.id) AS n
                 FROM (SELECT id, at FROM hot WHERE source = s.source
                       EXCEPT SELECT id, at FROM archived WHERE source = s.source) e) x) u;
SELECT 'mismatch|' || format('coverage mismatch on %s at %s: would delete %s, archive holds %s', source, cutoff, hot_rows, archived_rows)
       || CASE WHEN unarchived > 0 THEN format('; %s not in the archive (id %s%s)', unarchived, ids,
                                               CASE WHEN unarchived > 10 THEN ', ...' ELSE '' END) ELSE '' END
       || CASE WHEN gone > 0 THEN format('; %s of the archive''s no longer in the table', gone) ELSE '' END
  FROM coverage WHERE unarchived > 0 OR gone > 0 OR hot_rows <> archived_rows ORDER BY source;
SELECT count(*) > 0 AS uncovered FROM coverage WHERE unarchived > 0 OR gone > 0 OR hot_rows <> archived_rows \gset
\if :uncovered
ROLLBACK;
\elif :purge
\if :policy
CALL public.uc_archive_purge(
    p_cutoff_timestamp := :'cutoff'::timestamptz,
    p_archive_uri      := :'uri',
    p_archive_sha256   := :'sha',
    p_actor_user_id    := :'actor'::integer,
    p_jurisdiction     := NULLIF(:'jurisdiction', ''),
    p_class_cutoffs    := ARRAY[:'cut_lifecycle', :'cut_verification', :'cut_enrollment', :'cut_authaudit']::timestamptz[]
) \gset
\else
CALL public.uc_archive_purge(
    p_cutoff_timestamp := :'cutoff'::timestamptz,
    p_archive_uri      := :'uri',
    p_archive_sha256   := :'sha',
    p_actor_user_id    := :'actor'::integer
) \gset
\endif
SELECT c.source, c.hot_rows, d.deleted, d.deleted <> c.hot_rows AS other
  INTO TEMPORARY TABLE outcome
  FROM coverage c JOIN (SELECT v.source, v.deleted FROM public.LifecycleArchiveCheckpoint k
                         CROSS JOIN LATERAL (VALUES ('TokenLifecycleEvent', k.rows_purged_lifecycle),
                                                    ('VerificationEvent', k.rows_purged_verification),
                                                    ('EnrollmentStatusEvent', k.rows_purged_enrollment),
                                                    ('AuthAuditLog', k.rows_purged_authaudit)) v(source, deleted)
                         WHERE k.checkpoint_id = :'checkpoint_id_out'::bigint) d USING (source);
SELECT 'mismatch|' || format('coverage mismatch on %s: the deletion met %s rows and the archive holds %s, so nothing was deleted', source, deleted, hot_rows)
  FROM outcome WHERE other ORDER BY source;
SELECT count(*) = 4 AND NOT bool_or(other) AS same FROM outcome \gset
\if :same
COMMIT;
\echo purged|:checkpoint_id_out
\else
ROLLBACK;
\echo mismatch|
\endif
\else
ROLLBACK;
\echo covered|
\endif
SQL
}

run_session() {  # run_session true|false: compare and purge, or compare only
    local policy=false
    [[ "${CUTOFF_SOURCE}" == "policy" ]] && policy=true
    # Every value travels as a psql variable and is quoted by psql (:'name'), never spliced into SQL.
    purge_session | run_psql -X -q -v ON_ERROR_STOP=1 -v purge="$1" -v policy="${policy}" \
        -v cutoff="${CUTOFF_ISO}" -v uri="file://${ARCHIVE}" -v sha="${ARCHIVE_SHA}" -v actor="${ACTOR_USER_ID}" \
        -v jurisdiction="${MF_JURISDICTION}" \
        -v cut_lifecycle="${CUT_TOKEN_LIFECYCLE}" -v cut_verification="${CUT_VERIFICATION}" \
        -v cut_enrollment="${CUT_ENROLLMENT}" -v cut_authaudit="${CUT_AUTH_AUDIT}" 2> "${TMP}/session.err"
}

refuse_uncovered() {  # refuse_uncovered SESSION-OUTPUT: exits when the session found the two apart
    grep '^mismatch|' > /dev/null <<< "$1" || return 0
    sed -n 's/^mismatch|\(..*\)$/  ✗ \1/p' <<< "$1" >&2
    echo "  ✗ refusing to purge: what would be deleted is not what the archive holds, so the" >&2
    echo "    deleted rows could not be reconstituted, and nothing was deleted. Re-archive at" >&2
    echo "    this cutoff against this database, then purge with the new archive. If rows dated before the" >&2
    echo "    cutoff keep arriving, stop the application until the purge is done." >&2
    exit "${EXIT_ARCHIVE}"
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
    COMPARED=$(run_session false) || {
        echo "  ✗ the archive's rows could not be compared with the database's:" >&2
        cat "${TMP}/session.err" >&2
        exit "${EXIT_PROC}"
    }
    refuse_uncovered "${COMPARED}"
    [[ "${COMPARED}" == "covered|" ]] || { echo "  ✗ the comparison gave no answer; refusing" >&2; exit "${EXIT_PROC}"; }
    echo "  Coverage pre-check: archive covers every row to be deleted  ✓"
    echo
    echo "  [dry-run] would call uc_archive_purge with:"
    echo "    cutoff_timestamp = ${CUTOFF_ISO}"
    echo "    archive_uri      = file://${ARCHIVE}"
    echo "    archive_sha256   = ${ARCHIVE_SHA}"
    echo "    actor_user_id    = ${ACTOR_USER_ID}"
    if [[ "${CUTOFF_SOURCE}" == "policy" ]]; then
        echo "    jurisdiction     = ${MF_JURISDICTION:-(deployment default)}"
        echo "    class_cutoffs    = ${CUT_TOKEN_LIFECYCLE} (lifecycle)"
        echo "                       ${CUT_VERIFICATION} (verification)"
        echo "                       ${CUT_ENROLLMENT} (enrollment)"
        echo "                       ${CUT_AUTH_AUDIT} (auth audit)"
    fi
    echo "  [dry-run] no DELETE issued."
    exit "${EXIT_OK}"
fi

# Issue the procedure call. In policy mode the per-class cutoffs come from the
# archive's manifest, not from a fresh resolution: retention_cutoff() advances
# with now(), so re-resolving here would drift past what the archive holds. The
# procedure still checks each supplied cutoff against its class's retention
# window, so a manifest from a longer-lived policy is refused rather than
# honored.
echo "  → comparing every row, then calling uc_archive_purge()…"
PURGE_OUT=$(run_session true) || {
    echo "  ✗ procedure call failed; nothing was deleted:" >&2
    cat "${TMP}/session.err" >&2
    exit "${EXIT_PROC}"
}
refuse_uncovered "${PURGE_OUT}"
CHECKPOINT_ID=$(sed -n 's/^purged|\([0-9][0-9]*\)$/\1/p' <<< "${PURGE_OUT}")
if [[ -z "${CHECKPOINT_ID}" ]]; then
    echo "  ✗ the purge gave no answer that says it committed; read LifecycleArchiveCheckpoint before running it again:" >&2
    cat "${TMP}/session.err" >&2
    exit "${EXIT_PROC}"
fi
echo "  Coverage pre-check: archive covers every row to be deleted  ✓"

# Read back the checkpoint we just wrote.
CHECKPOINT=$(run_psql -v id="${CHECKPOINT_ID}" <<'SQL'
SELECT checkpoint_id || ' | rows=' || rows_purged_total
       || ' | cutoff=' || cutoff_timestamp::text
       || ' | sha=' || left(archive_sha256, 16) || '…'
FROM LifecycleArchiveCheckpoint
WHERE checkpoint_id = :'id'::bigint;
SQL
)

cat <<DONE
  ✓ purge complete.

  Checkpoint: ${CHECKPOINT}

  Non-repudiation chain:
    LifecycleArchiveCheckpoint row written      ✓
    Archive tarball at recorded SHA-256          ${ARCHIVE_SHA}
    Cutoff covered                               ${CUTOFF_ISO}

  Verification: the archive must remain accessible at the recorded URI
  for non-repudiation. If the archive moves, update the checkpoint's
  archive_uri via a NEW checkpoint row (the table is append-only — no
  UPDATE — so the move is itself audit-of-record).

  Operator runbook: docs/operator/OPERATIONS.md § Backup & restore
  Constitutional record: a recorded decision
DONE
exit "${EXIT_OK}"
