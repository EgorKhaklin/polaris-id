#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# ============================================================================
# polaris-backup.sh — atomic full-system backup
#
# Arc B Phase 1 (v8.77). Produces a single timestamped tarball containing
# the database dump plus a manifest with SHA-256 hashes:
#
#   pg_dump (custom format)                 the database
#   database-settings.json                  its own settings (ALTER DATABASE ... SET and
#                                           ALTER ROLE ... IN DATABASE ... SET), which
#                                           polaris-restore.sh replays (scripts/polaris_db_settings.py)
#   MANIFEST.json                           timestamps + SHA-256 hashes
#
# Exits 5 when the dump was taken and its database's settings could not be recorded: a backup
# without them would restore without them, so none is written.
# Usage:
#     ./scripts/polaris-backup.sh                       # writes /var/backups/polaris-<ts>.tar.gz
#     ./scripts/polaris-backup.sh --dest /path/to/dir   # custom destination
#     ./scripts/polaris-backup.sh --verify-latest       # extract + verify newest backup
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
POLARIS_ROOT="$(cd -- "${SCRIPT_DIR}/.." &> /dev/null && pwd)"
# Run by hand (sudo resets the environment), read the configuration polaris.service runs with.
source "${SCRIPT_DIR}/polaris-env.sh"
COMPOSE_FILE="${POLARIS_ROOT}/polaris_web/docker-compose.prod.yml"
DEFAULT_DEST="/var/backups"

DEST="${DEFAULT_DEST}"
VERIFY_LATEST=0
# How many backups of a kind the database has on record (BackupEvent); empty when it cannot say.
count_backups() {  # count_backups <kind>
    local sql="SELECT count(*) FROM BackupEvent WHERE kind = :'kind';"
    docker compose -f "${COMPOSE_FILE}" exec -T postgres psql -X -q -t -A -v ON_ERROR_STOP=1 -U postgres \
        -d polaris -v kind="$1" <<<"${sql}" 2>/dev/null | tr -d '[:space:]'
}
# Lab record 017 (gate row OP-15): the database's record that a backup completed (BackupEvent,
# append-only, written as the schema owner), from which /metrics reports its age and
# PolarisBackupStale pages. Values go in as psql variables, quoted by psql. Returns non-zero when
# nothing could be recorded; the caller says so and the backup itself stands.
record_backup() {  # record_backup <kind> <location> <detail>
    local sql="INSERT INTO BackupEvent (kind, location, detail) VALUES (:'kind', :'location', :'detail');"
    local services
    services="$(docker compose -f "${COMPOSE_FILE}" ps --services 2>/dev/null || true)"
    if grep -qx postgres <<<"${services}"; then
        docker compose -f "${COMPOSE_FILE}" exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U postgres \
            -d polaris -v kind="$1" -v location="$2" -v detail="$3" <<<"${sql}"
    elif command -v psql >/dev/null 2>&1; then
        psql -X -q -v ON_ERROR_STOP=1 -h "${POLARIS_DB_HOST:-localhost}" -U "${POLARIS_DB_USER:-postgres}" \
            -d "${POLARIS_DB_NAME:-polaris}" -v kind="$1" -v location="$2" -v detail="$3" <<<"${sql}"
    else
        return 1
    fi
}

# while-loop form: supports both `--dest=/path` and `--dest /path`.
# (Pre-v8.82 used `for arg in "$@"; do shift; done` which couldn't
# advance the iterator and only handled the `--dest=` form correctly.)
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dest=*)         DEST="${1#--dest=}" ;;
        --dest)           shift; DEST="${1:-${DEFAULT_DEST}}" ;;
        --verify-latest)  VERIFY_LATEST=1 ;;
        *) ;;
    esac
    shift
done

mkdir -p "${DEST}"

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

# ---------------------------------------------------------------------------
# Verify mode
# ---------------------------------------------------------------------------
if [[ "${VERIFY_LATEST}" -eq 1 ]]; then
    # Newest backup, plaintext or encrypted: when POLARIS_BACKUP_KEY_FILE is set
    # the plaintext tarball is deleted after encryption, so only the .enc
    # remains and the glob must see it. Verified before v9.199, this glob
    # matched *.tar.gz only and reported "no backups found" on every
    # encrypted deployment.
    LATEST=$(ls -1t "${DEST}"/polaris-*.tar.gz "${DEST}"/polaris-*.tar.gz.enc 2>/dev/null | sed -n 1p || true)
    if [[ -z "${LATEST}" ]]; then
        echo "  ✗ no backups found under ${DEST}" >&2
        exit 1
    fi
    echo "  → verifying: ${LATEST}"
    TMP=$(mktemp -d)
    trap 'rm -rf "${TMP}"' EXIT
    VERIFY_SRC="${LATEST}"
    if [[ "${LATEST}" == *.enc ]]; then
        VKEY="${POLARIS_BACKUP_KEY_FILE:-}"
        if [[ -z "${VKEY}" || ! -r "${VKEY}" ]]; then
            echo "  ✗ ${LATEST} is encrypted but POLARIS_BACKUP_KEY_FILE is unset/unreadable" >&2
            exit 1
        fi
        VERIFY_SRC="${TMP}/decrypted.tar.gz"
        if ! openssl enc -d -aes-256-cbc -pbkdf2 \
                -in "${LATEST}" -out "${VERIFY_SRC}" -pass "file:${VKEY}"; then
            echo "  ✗ decryption failed: wrong key, or the backup is corrupt or tampered" >&2
            exit 1
        fi
        echo "  ✓ decrypted encrypted backup"
    fi
    tar -tzf "${VERIFY_SRC}" >/dev/null
    tar -xzf "${VERIFY_SRC}" -C "${TMP}"

    # The backup-side staging path is ${WORK}/polaris-${TS}/<files>, so
    # the tarball extracts into ${TMP}/polaris-<ts>/<files>. Descend one
    # level to find MANIFEST.json. (Pre-v8.82 looked at ${TMP}/MANIFEST.json
    # and would always report 'malformed' even on healthy backups — bug
    # surfaced during the v8.81 polaris-restore.sh drill.)
    EXTRACTED=$(find "${TMP}" -maxdepth 1 -mindepth 1 -type d -name 'polaris-*' | sed -n 1p)
    if [[ -z "${EXTRACTED}" || ! -d "${EXTRACTED}" ]]; then
        # Fall back to the flat layout for hand-rolled tarballs.
        EXTRACTED="${TMP}"
    fi
    if [[ ! -f "${EXTRACTED}/MANIFEST.json" ]]; then
        echo "  ✗ MANIFEST.json missing — backup is malformed" >&2
        exit 1
    fi
    python3 - "${EXTRACTED}" <<'PY'
import json, hashlib, os, sys
base = sys.argv[1]
with open(os.path.join(base, "MANIFEST.json")) as f:
    m = json.load(f)
ok = True
for name, expected in m["sha256"].items():
    p = os.path.join(base, name)
    if not os.path.exists(p):
        print(f"  ✗ {name} missing from archive")
        ok = False
        continue
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1<<16), b""):
            h.update(chunk)
    got = h.hexdigest()
    if got != expected:
        print(f"  ✗ {name} hash mismatch  expected={expected[:16]}  got={got[:16]}")
        ok = False
    else:
        print(f"  ✓ {name}")
# A settings file the manifest does not cover could have been put there; the restore refuses it too.
if os.path.exists(os.path.join(base, "database-settings.json")) and "database-settings.json" not in m["sha256"]:
    print("  ✗ database-settings.json is not covered by the manifest")
    ok = False
if not ok:
    sys.exit(1)
print("  ✓ MANIFEST verified")
PY
    # Recorded only when the verified tarball holds a database dump (not the zero-byte sentinel).
    DUMP_BYTES=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["size_bytes"].get("polaris.dump", 0))' \
                 "${EXTRACTED}/MANIFEST.json" 2>/dev/null || echo 0)
    if [[ "${DUMP_BYTES}" -gt 0 ]]; then
        record_backup dump-verified "${LATEST}" "the dump (${DUMP_BYTES} bytes) matched its manifest" > /dev/null \
            && echo "  → recorded in BackupEvent (dump-verified)" \
            || echo "  ! verified, but not recorded in BackupEvent: PolarisBackupUnverified will not see it" >&2
    fi
    exit 0
fi

# ---------------------------------------------------------------------------
# Backup mode
# ---------------------------------------------------------------------------
TS=$(date -u +%Y%m%dT%H%M%SZ)
WORK=$(mktemp -d)
trap 'rm -rf "${WORK}"' EXIT
STAGE="${WORK}/polaris-${TS}"
mkdir -p "${STAGE}"

echo "  → Polaris backup ${TS}"
echo "  → staging at ${STAGE}"

# 1. pg_dump
echo "  [1/3] pg_dump…"
# Capture before matching: under pipefail a grep -q that leaves early can SIGPIPE compose.
RUNNING_SERVICES="$(docker compose -f "${COMPOSE_FILE}" ps --services 2>/dev/null || true)"
if grep -qx postgres <<<"$RUNNING_SERVICES"; then
    # Production stack is up — dump via compose exec
    docker compose -f "${COMPOSE_FILE}" exec -T postgres \
        pg_dump -Fc -U postgres polaris > "${STAGE}/polaris.dump"
elif command -v pg_dump >/dev/null 2>&1; then
    # Local pg available
    pg_dump -Fc \
        -h "${POLARIS_DB_HOST:-localhost}" \
        -U "${POLARIS_DB_USER:-postgres}" \
        "${POLARIS_DB_NAME:-polaris}" \
        > "${STAGE}/polaris.dump"
else
    echo "  ! pg_dump unavailable and stack not running; skipping DB"
    : > "${STAGE}/polaris.dump"   # zero-byte sentinel
fi

# 2. The database's own settings (pg_db_role_setting). pg_restore applies them only with --create,
#    which polaris-restore.sh does not use, so they travel beside the dump and the restore replays
#    them. Read where the dump was taken, as the role that took it; none for the zero-byte sentinel.
echo "  [2/3] database settings…"
if [[ -s "${STAGE}/polaris.dump" ]]; then
    SETTINGS_QUERY=$(python3 "${SCRIPT_DIR}/polaris_db_settings.py" query)
    if grep -qx postgres <<<"$RUNNING_SERVICES"; then
        read_settings() {
            docker compose -f "${COMPOSE_FILE}" exec -T postgres psql -X -qAt -v ON_ERROR_STOP=1 -U postgres -d polaris -c "${POLARIS_SQL_PATH}" -c "${SETTINGS_QUERY}"
        }
    else
        read_settings() {
            psql -X -qAt -v ON_ERROR_STOP=1 -h "${POLARIS_DB_HOST:-localhost}" -U "${POLARIS_DB_USER:-postgres}" \
                -d "${POLARIS_DB_NAME:-polaris}" -c "${POLARIS_SQL_PATH}" -c "${SETTINGS_QUERY}"
        }
    fi
    if ! settings_raw=$(read_settings 2>"${WORK}/settings.err") \
       || ! printf '%s\n' "${settings_raw}" | python3 "${SCRIPT_DIR}/polaris_db_settings.py" record \
                > "${STAGE}/database-settings.json" 2>>"${WORK}/settings.err"; then
        echo "  ✗ the database's own settings could not be recorded, so a restore of this backup would lose them; no backup was written:" >&2
        sed -n '1,5p' "${WORK}/settings.err" | sed 's/^/      /' >&2
        exit 5
    fi
    # Every Polaris database carries 09_grants.sql's settings (the clock, the revocation bound and its
    # window, the floor): none means a reading that saw nothing, which a restore would replay as none.
    settings_count=$(python3 "${SCRIPT_DIR}/polaris_db_settings.py" count "${STAGE}/database-settings.json" 2>/dev/null || echo 0)
    if ! [[ "${settings_count}" =~ ^[0-9]+$ ]] || (( settings_count < 1 )); then
        echo "  ✗ the database records no settings of its own (09_grants.sql sets four); no backup was written" >&2
        exit 5
    fi
    echo "  ✓ ${settings_count} database settings recorded"
    # A role sets its own settings, the application's role included, and one that SET cannot write again
    # would first be noticed by the restore. It is named now, while the database it came from is running.
    if ! left_out=$(python3 "${SCRIPT_DIR}/polaris_db_settings.py" unreplayable "${STAGE}/database-settings.json" 2>&1); then
        echo "  ! a restore of this backup cannot set these again: it restores the rest, names them and exits 12:" >&2
        printf '%s\n' "${left_out}" | sed 's/^/      /' >&2
        echo "      To clear one: ALTER ROLE ... IN DATABASE ... RESET ..., or set it again in quotes; then back up again." >&2
    fi
fi

# 3. Manifest with hashes
echo "  [3/3] manifest…"
python3 - "${STAGE}" "${TS}" <<'PY' > "${STAGE}/MANIFEST.json"
import json, hashlib, os, sys, time
stage = sys.argv[1]
ts = sys.argv[2]
files = sorted(f for f in os.listdir(stage) if f != "MANIFEST.json")
out = {
    "timestamp_utc": ts,
    "generated_at": time.time(),
    "polaris_version": "8.77",
    "sha256": {},
    "size_bytes": {},
}
for name in files:
    p = os.path.join(stage, name)
    if not os.path.isfile(p):
        continue
    h = hashlib.sha256()
    sz = 0
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1<<16), b""):
            h.update(chunk)
            sz += len(chunk)
    out["sha256"][name] = h.hexdigest()
    out["size_bytes"][name] = sz
print(json.dumps(out, indent=2))
PY

# Bundle into a single tarball
OUT="${DEST}/polaris-${TS}.tar.gz"
tar -czf "${OUT}" -C "${WORK}" "polaris-${TS}"
chmod 0600 "${OUT}"

# At-rest encryption of the backup. These tarballs are a full pg_dump of the
# (would-be) national-identity database; in production they MUST NOT sit in
# plaintext. Set POLARIS_BACKUP_KEY_FILE to a key/passphrase file (mode 0600) and
# the tarball is encrypted with AES-256-CBC (PBKDF2) and the plaintext removed.
# Integrity is covered by the SHA-256 MANIFEST inside, which the restore verifies
# after decryption — tampered ciphertext fails that check. (age/gpg to a real
# recipient key are stronger; openssl is used here for universal availability.)
KEY_FILE="${POLARIS_BACKUP_KEY_FILE:-}"
if [ -n "${KEY_FILE}" ]; then
    if [ ! -r "${KEY_FILE}" ]; then
        echo "  ✗ POLARIS_BACKUP_KEY_FILE=${KEY_FILE} is not readable" >&2
        exit 3
    fi
    ENC="${OUT}.enc"
    if ! openssl enc -aes-256-cbc -pbkdf2 -salt \
            -in "${OUT}" -out "${ENC}" -pass "file:${KEY_FILE}"; then
        echo "  ✗ backup encryption failed (openssl)" >&2
        rm -f "${ENC}"
        exit 3
    fi
    rm -f "${OUT}"
    chmod 0600 "${ENC}"
    OUT="${ENC}"
    echo "  → encrypted at rest (AES-256-CBC/PBKDF2): ${OUT}"
else
    echo "  ! WARNING: this backup is UNENCRYPTED plaintext. For production, set"
    echo "    POLARIS_BACKUP_KEY_FILE to a key file so the dump is encrypted at rest."
fi

SIZE=$(du -h "${OUT}" | awk '{print $1}')
echo
echo "  ✓ backup complete:  ${OUT}  (${SIZE})"
echo "  → verify with:       $(basename "$0") --verify-latest --dest ${DEST}"
# The record PolarisBackupStale reads: only for a backup that holds a database dump. A tarball with
# the zero-byte sentinel (no stack, no pg_dump) is not a backup of the database and is not recorded.
if [[ -s "${STAGE}/polaris.dump" ]]; then
    MANIFEST_SHA=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' \
                   "${STAGE}/MANIFEST.json")
    if record_backup dump "${OUT}" "${SIZE}; manifest sha256 ${MANIFEST_SHA}" > /dev/null; then
        echo "  → recorded in BackupEvent (dump), the age /metrics reports"
        # Lab record 017 (gate row OP-11): the first dump on record is verified now. The weekly
        # verification may be days away, and until one is recorded PolarisBackupUnverified reads the
        # newest as never, so a fresh install would page an hour after its first dump.
        if [[ "$(count_backups dump-verified)" == 0 ]]; then
            if "$0" --verify-latest --dest "${DEST}" > /dev/null 2>&1; then
                echo "  ✓ the first dump on record is verified (dump-verified)"
            else
                echo "  ! the first dump on record did not verify: $(basename "$0") --verify-latest --dest ${DEST}" >&2
            fi
        fi
    else
        echo "  ! the backup is complete but was not recorded in BackupEvent: PolarisBackupStale will not see it" >&2
    fi
else
    echo "  ! this tarball holds no database dump; it is not recorded as a backup" >&2
fi

# 4. A pgBackRest base backup, when the database archives its WAL (on by default since lab record 017,
#    gate row OP-14). A point-in-time restore starts from one of these, and taking them is also what
#    expires old WAL: the repository keeps two fulls and the archive they need (pgbackrest.conf). A
#    full when the newest is a week old or there is none, a differential otherwise; each recorded in
#    BackupEvent as kind pgbackrest, the age PolarisBackupStale reads.
#    One per repository: archive-push writes WAL to every repo, but a backup goes to one (repo1
#    unless --repo names another). With an offsite bucket the local repo is repo1 and the bucket an
#    encrypted repo2 (pgbackrest-conf.sh); backing up repo1 alone would leave the bucket WAL with
#    no base backup to replay it onto. The repos are the ones the rendered conf.d/repo.conf names.
if grep -qx postgres <<<"$RUNNING_SERVICES" \
   && [[ "$(docker compose -f "${COMPOSE_FILE}" exec -T postgres psql -X -t -A -U postgres -d polaris \
            -c 'SHOW archive_mode' 2>/dev/null | tr -d '[:space:]')" == "on" ]]; then
    PGBR_REPOS="$(docker compose -f "${COMPOSE_FILE}" exec -T postgres cat /etc/pgbackrest/conf.d/repo.conf 2>/dev/null \
                  | sed -nE 's/^repo([0-9]+)-(path|type)=.*/\1/p' | sort -un)" || PGBR_REPOS=""
    PGBR_FAILED=""
    PGBR_RECORDED_REPO1=0
    if [[ -z "${PGBR_REPOS}" ]]; then
        # Never a silent repo1: repo1 (local) is backed up, and with a bucket set the offsite repo2
        # is counted as failed, so the run exits 4 and says why.
        PGBR_BUCKET="$(docker compose -f "${COMPOSE_FILE}" exec -T postgres printenv POLARIS_PGBACKREST_S3_BUCKET 2>/dev/null \
                       | tr -d '\r')" || PGBR_BUCKET=""
        echo "  ! could not read the rendered /etc/pgbackrest/conf.d/repo.conf: backing up repo1 (local) only" >&2
        if [[ -n "${PGBR_BUCKET}" ]]; then
            PGBR_FAILED=" repo2 (bucket ${PGBR_BUCKET} set, repo.conf unreadable: not backed up)"
        fi
        PGBR_REPOS=1
    fi
    for repo in ${PGBR_REPOS}; do
        FULL_AGE=$(docker compose -f "${COMPOSE_FILE}" exec -T -u postgres postgres \
                       pgbackrest --stanza=polaris --repo="${repo}" --output=json info 2>/dev/null \
                   | python3 -c 'import json, sys, time
stops = [b["timestamp"]["stop"] for s in json.load(sys.stdin) for b in s.get("backup", []) if b.get("type") == "full"]
print(int(time.time() - max(stops)) if stops else -1)' 2>/dev/null || echo -1)
        PGBR_TYPE=diff
        if [[ "${FULL_AGE}" -lt 0 || "${FULL_AGE}" -gt 604800 ]]; then PGBR_TYPE=full; fi
        echo "  → pgBackRest ${PGBR_TYPE} backup to repo${repo} (WAL archiving is on)…"
        if docker compose -f "${COMPOSE_FILE}" exec -T -u postgres postgres \
                pgbackrest --stanza=polaris --repo="${repo}" --type="${PGBR_TYPE}" backup > /dev/null; then
            if record_backup pgbackrest "pgBackRest repo${repo}, stanza polaris" "${PGBR_TYPE}" > /dev/null; then
                if [[ "${repo}" == 1 ]]; then PGBR_RECORDED_REPO1=1; fi
                echo "  ✓ pgBackRest ${PGBR_TYPE} backup to repo${repo} complete; recorded in BackupEvent (pgbackrest)"
            else
                echo "  ! the pgBackRest backup to repo${repo} is complete but was not recorded in BackupEvent" >&2
            fi
        else
            echo "  ✗ the pgBackRest ${PGBR_TYPE} backup to repo${repo} FAILED: a point-in-time restore from it starts from its last good one" >&2
            PGBR_FAILED="${PGBR_FAILED} repo${repo}"
        fi
    done
    # Gate row OP-11: likewise the first restore. A host install takes its first pgBackRest
    # backup here, not in polaris-deploy.sh, and its weekly restore check may be days away. That
    # check restores repo1 (and verifies the newest repo2 backup), so it follows a repo1 backup.
    if [[ "${PGBR_RECORDED_REPO1}" == 1 && "$(count_backups restore-verified)" == 0 ]]; then
        if "${SCRIPT_DIR}/polaris-restore-verify.sh" > /dev/null 2>&1; then
            echo "  ✓ the first pgBackRest backup restores: a scratch copy was proven (restore-verified)"
        else
            echo "  ! the first pgBackRest backup did not verify: scripts/polaris-restore-verify.sh says why" >&2
        fi
    fi
    if [[ -n "${PGBR_FAILED}" ]]; then
        echo "  ✗ pgBackRest backup FAILED for:${PGBR_FAILED}" >&2
        exit 4
    fi
fi
