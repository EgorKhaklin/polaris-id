#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# ============================================================================
# polaris-rotate-secret.sh — rotate a single secret in place
#
# Arc B Phase 1 (v8.77). Replaces a secret file under polaris_web/secrets/,
# archives the previous version under polaris_web/secrets/.archive/ (mode
# 0600 so an operator can investigate if a rotation breaks production), and
# bumps the affected component(s).
#
# Usage:
#     ./scripts/polaris-rotate-secret.sh polaris_secret_key [--drop-old]
#     ./scripts/polaris-rotate-secret.sh polaris_db_password
#     ./scripts/polaris-rotate-secret.sh polaris_db_root_password
#     ./scripts/polaris-rotate-secret.sh polaris_redis_password
#     ./scripts/polaris-rotate-secret.sh polaris_registrar_password
#     ./scripts/polaris-rotate-secret.sh polaris_signing_key --prepare
#     ./scripts/polaris-rotate-secret.sh polaris_signing_key
#
# Effects per secret:
#   polaris_secret_key           — keeps the retired key in polaris_secret_key_fallbacks, so
#                                  sessions and tokens it signed still verify, then recreates
#                                  the app; --drop-old (a suspected leak) keeps no old key and
#                                  every session ends
#   polaris_db_password          — rotates polaris_app password in DB, recreates pgbouncer then app
#   polaris_db_root_password     — rotates postgres superuser password, recreates postgres
#   polaris_redis_password       — rewrites redis_users.acl to accept old and new, recreates
#                                  redis, then the app, then drops the old (no refused moment)
#   polaris_registrar_password   : sets polaris_registrar's password in DB and lets it log in: an
#                                  install where that login has no password yet runs it once. No
#                                  service presents it, so none is recreated
#   polaris_signing_key          : two steps, because the new key is registered between them:
#                                  --prepare mints it into <secrets dir>/.next and writes both
#                                  public halves there, and the running stack keeps the old one;
#                                  then, without --prepare, the prepared key takes the old one's
#                                  place, the app is recreated, and the script requires every app
#                                  container to report the new key. The prepared key stays in
#                                  .next until they all have, so after an error the same command
#                                  goes on from where it stopped. The whole procedure:
#                                  docs/operator/KEY-CEREMONY.md
#
# Cadence + threat model: docs/operator/SECRETS.md
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
POLARIS_ROOT="$(cd -- "${SCRIPT_DIR}/.." &> /dev/null && pwd)"
# Run by hand (sudo resets the environment), read the configuration polaris.service runs with.
source "${SCRIPT_DIR}/polaris-env.sh"
# v9.180 (P1.3) — rotate the MATERIALIZED secret (a tmpfs when a sealed store
# is in use, named by POLARIS_SECRETS_DIR, which a sealed store requires) and write
# it through to the sealed store below.
SECRETS_DIR=$(polaris_secrets_dir) || exit 1
ARCHIVE_DIR="${SECRETS_DIR}/.archive"
DROP_OLD=0
PREPARE=0
if [[ $# -eq 2 && "$1" == polaris_secret_key && "$2" == --drop-old ]]; then
    DROP_OLD=1
    set -- "$1"
elif [[ $# -eq 2 && "$1" == polaris_signing_key && "$2" == --prepare ]]; then
    PREPARE=1
    set -- "$1"
fi
if [[ $# -ne 1 ]]; then
    echo "usage: $(basename "$0") <secret-name>   (polaris_secret_key also takes --drop-old, polaris_signing_key --prepare)" >&2
    echo "       valid names: polaris_secret_key | polaris_db_password | polaris_db_root_password | polaris_redis_password" >&2
    echo "                    polaris_registrar_password | polaris_signing_key" >&2
    exit 2
fi
SECRET="$1"

case "${SECRET}" in
    polaris_secret_key|polaris_db_password|polaris_db_root_password|polaris_redis_password|polaris_registrar_password|polaris_signing_key) ;;
    *)
        echo "error: unknown secret '${SECRET}'" >&2
        exit 2
        ;;
esac

case "${SECRET}" in
    polaris_db_password|polaris_db_root_password|polaris_registrar_password)
        command -v python3 > /dev/null || {
            echo "error: python3 computes the password's SCRAM verifier and is not on PATH. Nothing was changed." >&2
            exit 1
        }
        ;;
esac

# It recreates services from the host's image tags (building one if missing): not while a deploy or build runs.
source "${SCRIPT_DIR}/polaris-host-lock.sh"
polaris_host_lock "the rotation of ${SECRET}"

# v9.183 (P1.4) — honour the same overlays as deploy (blue-green, CI edge), and
# recreate every app colour one at a time so rotation is zero-downtime too.
read -r -a COMPOSE_EXTRA <<< "${POLARIS_COMPOSE_EXTRA:-}"
# From polaris_web, as polaris.service runs it: an overlay polaris.env names is relative to that
# directory. (The guarded array form: an empty array under set -u is an error in bash before 4.4.)
compose() { (cd "${POLARIS_ROOT}/polaris_web" && docker compose -f docker-compose.prod.yml ${COMPOSE_EXTRA[@]+"${COMPOSE_EXTRA[@]}"} "$@"); }
app_services() { compose config --services 2>/dev/null | grep -E '^app(-green)?$' | sort -r; }
recreate_apps() {
    local svc cid
    for svc in $(app_services); do
        compose up -d --no-deps --force-recreate "${svc}"
        for _ in $(seq 1 60); do
            cid=$(compose ps -q "${svc}" 2>/dev/null | sed -n 1p)
            [[ -n "${cid}" ]] && [[ "$(docker inspect --format '{{.State.Health.Status}}' "${cid}" 2>/dev/null)" == "healthy" ]] && break
            sleep 2
        done
    done
}

TARGET="${SECRETS_DIR}/${SECRET}"
if [[ ! -f "${TARGET}" ]]; then
    echo "error: ${TARGET} does not exist; run polaris-generate-secrets.sh first" >&2
    exit 1
fi

# The issuer's signing key, in two steps (the header says which): the next key waits in .next, a
# directory the sealed store neither seals nor clears.
NEXT_DIR="${SECRETS_DIR}/.next"
public_half() {  # FILE: the public half of a signing key file, as hex
    python3 -I -c 'import json, re, sys
key = json.load(open(sys.argv[1]))
public = key["public_key_hex"].lower()
assert key["algorithm"] == "ML-DSA-65" and key["secret_key_hex"] and re.fullmatch("[0-9a-f]{3904}", public)
print(public)' "$1" 2>/dev/null || { echo "error: $1 is not an ML-DSA-65 signing key file" >&2; return 1; }
}
app_signs_with() {  # SERVICE: the public half of the key that app container signs with, as hex
    compose exec -T "$1" python custody.py public-key < /dev/null 2>/dev/null | tail -n 1 | tr 'A-F' 'a-f'
}
IN_PLACE=0       # 1: an earlier run put the prepared key in place and did not come to its end
if [[ "${SECRET}" == polaris_signing_key ]]; then
    FILE_PUBLIC=$(public_half "${TARGET}")
    NEW_PUBLIC=""
    [[ ! -s "${NEXT_DIR}/${SECRET}" ]] || NEW_PUBLIC=$(public_half "${NEXT_DIR}/${SECRET}")
    [[ "${NEW_PUBLIC}" != "${FILE_PUBLIC}" ]] || IN_PLACE=1
    if [[ "${PREPARE}" == 1 ]]; then
        if [[ "${IN_PLACE}" == 1 ]]; then
            echo "error: the prepared key is in place already, and the switch to it has not come to its end. Run" >&2
            echo "       $(basename "$0") ${SECRET} to finish it. Nothing was changed." >&2
            exit 1
        fi
        OLD_PUBLIC="${FILE_PUBLIC}"
        if [[ "$(app_signs_with app)" != "${OLD_PUBLIC}" ]]; then
            echo "error: the running app does not report the key in ${TARGET}. Either the stack is not running, or" >&2
            echo "       the key it signs with is in a PKCS#11 token or a KMS (docs/operator/KEY-CEREMONY.md)." >&2
            echo "       Nothing was changed." >&2
            exit 1
        fi
        "${SCRIPT_DIR}/polaris-generate-secrets.sh" --signing-key-only "${NEXT_DIR}"
        [[ -s "${NEXT_DIR}/${SECRET}" ]] || { echo "error: no new key was made; nothing was changed" >&2; exit 1; }
        NEW_PUBLIC=$(public_half "${NEXT_DIR}/${SECRET}")
        printf '%s\n' "${OLD_PUBLIC}" > "${NEXT_DIR}/old-public-key.hex"
        printf '%s\n' "${NEW_PUBLIC}" > "${NEXT_DIR}/new-public-key.hex"
        echo "  ✓ the next signing key is ready (${NEW_PUBLIC:0:16}...); the app still signs with ${OLD_PUBLIC:0:16}..."
        echo "    Both public halves: ${NEXT_DIR}/old-public-key.hex and new-public-key.hex"
        echo "    Next: register the new one (docs/operator/KEY-CEREMONY.md), then run this again without --prepare"
        exit 0
    fi
    if [[ -z "${NEW_PUBLIC}" ]]; then
        echo "error: no new signing key is prepared. Run $(basename "$0") ${SECRET} --prepare, register its public" >&2
        echo "       half, then run this again (docs/operator/KEY-CEREMONY.md). Nothing was changed." >&2
        exit 1
    fi
    # From --prepare's record: once the switch has begun, the key file holds the new key.
    OLD_PUBLIC=$(grep -xE '[0-9a-f]+' "${NEXT_DIR}/old-public-key.hex") || OLD_PUBLIC=""
    if [[ "${IN_PLACE}" != 1 && "${FILE_PUBLIC}" != "${OLD_PUBLIC}" ]]; then
        echo "error: ${TARGET} holds neither the prepared key nor the one it held when that was prepared." >&2
        echo "       Run $(basename "$0") ${SECRET} --prepare again: it keeps the prepared key. Nothing was changed." >&2
        exit 1
    fi
fi

mkdir -p "${ARCHIVE_DIR}"
chmod 0700 "${ARCHIVE_DIR}"

TS=$(date -u +%Y%m%dT%H%M%SZ)
ARCHIVE_PATH="${ARCHIVE_DIR}/${SECRET}.${TS}"

# Archive the prior secret (mode 0600). A switch that goes on has done it already.
if [[ "${IN_PLACE}" != 1 ]]; then
    cp "${TARGET}" "${ARCHIVE_PATH}"
    chmod 0600 "${ARCHIVE_PATH}"
else
    ARCHIVE_PATH="${ARCHIVE_DIR}/${SECRET}.*"
fi

# Generate replacement (32 random bytes -> 64 hex chars).
gen_hex() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    else
        python3 -c "import secrets; print(secrets.token_hex(32))"
    fi
}
NEW_VALUE=$(gen_hex)
[[ "${SECRET}" == polaris_signing_key ]] && NEW_VALUE=$(< "${NEXT_DIR}/${SECRET}")

# The SCRAM-SHA-256 verifier of the password on stdin, which is all a server keeps of one: the same
# as docker-init.sh makes.
scram_verifier() {
    python3 -c '
import base64, hashlib, hmac, os, sys
pw = sys.stdin.buffer.read(); salt = os.urandom(16); n = 4096
salted = hashlib.pbkdf2_hmac("sha256", pw, salt, n)
ck = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
sk = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
b64 = lambda x: base64.b64encode(x).decode()
print("SCRAM-SHA-256$%d:%s$%s:%s" % (n, b64(salt), b64(hashlib.sha256(ck).digest()), b64(sk)))'
}

# Is the stack up? Asked BEFORE anything changes, and asked more than once: on 2026-09-23
# `compose ps` answered empty seconds after the stack had served a request (CI run
# 35885214888), the script took the stack for stopped, rotated polaris_db_password in the
# FILE only, and exited 0. The next app restart read the new password against a database
# still holding the old one, and every connection failed SASL authentication.
stack_running() {
    command -v docker >/dev/null 2>&1 || return 1
    local _
    for _ in 1 2 3 4 5; do
        compose ps --status running --quiet 2>/dev/null | grep . >/dev/null && return 0
        sleep 2
    done
    return 1
}
RUNNING=0
stack_running && RUNNING=1

not_confirmed() {  # ROLE: the answer can be lost before the change and after it, so this does not say which
    rm -f "${ARCHIVE_PATH}"
    echo "error: the database did not confirm the new password; ${TARGET} keeps the old one." >&2
    echo "       If the old one no longer signs in, set it back: open psql as postgres in the postgres container," >&2
    echo "       and give \password $1 the value in that file. Then run this again." >&2
    exit 1
}

# A database password lives in two places, the secret file and the database, and they must
# change together. So for those secrets the stack must be running, and the database
# learns the new value FIRST: if that fails, nothing has changed and the old password still
# works everywhere. "Takes effect on the next deploy" was never true for them: the database
# volume survives a stop, and the next deploy would present a password it had never been told.
case "${SECRET}" in
    polaris_registrar_password|polaris_db_password|polaris_db_root_password)
        if [[ "${RUNNING}" != 1 ]]; then
            rm -f "${ARCHIVE_PATH}"
            echo "error: ${SECRET} is held by the database as well as by ${TARGET}, and the stack is" >&2
            echo "       not running, so the database cannot learn the new value in the same step." >&2
            echo "       Nothing was changed. Start the stack and run this again." >&2
            exit 1
        fi
        # Every one as its verifier, on stdin: the server's log and a command line never hold the password.
        # psql that is given nothing exits 0 as well, so only the server's own ALTER ROLE counts.
        VERIFIER=$(printf '%s' "${NEW_VALUE}" | scram_verifier)
        if [[ "${SECRET}" == polaris_db_password ]]; then
            echo "  → updating polaris_app password in DB…"
            printf "ALTER USER polaris_app WITH PASSWORD '%s';\n" "${VERIFIER}" \
                | compose exec -T postgres psql -U postgres -d polaris -v ON_ERROR_STOP=1 | grep -x 'ALTER ROLE' || not_confirmed polaris_app
        elif [[ "${SECRET}" == polaris_registrar_password ]]; then
            echo "  → updating polaris_registrar password in DB…"
            printf "ALTER USER polaris_registrar WITH PASSWORD '%s' LOGIN;\n" "${VERIFIER}" \
                | compose exec -T postgres psql -U postgres -d polaris -v ON_ERROR_STOP=1 | grep -x 'ALTER ROLE' || not_confirmed polaris_registrar
        else
            echo "  → updating postgres superuser password…"
            printf "ALTER USER postgres WITH PASSWORD '%s';\n" "${VERIFIER}" \
                | compose exec -T postgres psql -U postgres -d polaris -v ON_ERROR_STOP=1 | grep -x 'ALTER ROLE' || not_confirmed postgres
        fi
        ;;
    polaris_signing_key)
        # Issuance for an authority refuses a signature by any key but its current one, so the new
        # key is registered first, for every authority the old one is current for. The answer is
        # "<how many authorities hold the new key>|<the ones still on the old key>".
        REGISTERED=$(compose exec -T postgres psql -U postgres -d polaris -v ON_ERROR_STOP=1 -qtA -c "
            SELECT count(*) FILTER (WHERE lower(signing_public_key_hex) = '${NEW_PUBLIC}') || '|' ||
                   coalesce(string_agg(agency_id::text, ' ' ORDER BY agency_id)
                            FILTER (WHERE lower(signing_public_key_hex) = '${OLD_PUBLIC}'), '')
              FROM Agency" < /dev/null) || REGISTERED=""
        if [[ "${RUNNING}" != 1 || ! "${REGISTERED}" =~ ^[1-9][0-9]*\|$ ]]; then
            [[ "${IN_PLACE}" == 1 ]] || rm -f "${ARCHIVE_PATH}"
            echo "error: the stack has to be running, and the new key has to be the current key of every authority" >&2
            echo "       the old one signs for. Authorities still on the old key: ${REGISTERED#*|}" >&2
            echo "       Register it first (docs/operator/KEY-CEREMONY.md). Nothing was changed." >&2
            exit 1
        fi
        ;;
esac

# Write replacement atomically, PRESERVING the existing file's mode. The
# original hardcoded 0600, which silently regressed the perms that
# polaris-generate-secrets.sh sets deliberately: polaris_db_password (and the
# session/replicator/signing secrets) are 0644-inside-a-0700-dir so the
# NON-ROOT app/pgbouncer containers can read the bind-mount on Linux (the
# v9.140 fix; a host-owned 0600 file is unreadable by a uid-1000 container).
# A rotation that forced 0600 would crash-loop the prod stack on next deploy,
# exactly the failure v9.140 shipped to prevent. Capture the current mode and
# reapply it to the replacement.
# GNU stat treats -f as "file-system status" and EXITS 0 with a multi-line
# report, so `stat -f ... || stat -c ...` never fell through on Linux and chmod
# got garbage (found by the first CI run of the rotation drill, v9.181). Pick
# the dialect by capability instead.
# Lab record 017, phase 4a: Redis knows the app's password only as a SHA-256 in
# redis_users.acl (the same rules as polaris-generate-secrets.sh). While the stack
# runs, the ACL accepts the old and the new password until the app has moved.
REDIS_ACL_POLARIS_RULES='~polaris:rl:* resetchannels -@all +ping +client|setinfo +script|load +evalsha +zremrangebyscore +zcard +zadd +pexpire +scan +del'
redis_hash() { printf '%s' "$1" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1; }
write_redis_acl() {  # write_redis_acl <hash> [<another hash>]
    local h; for h in "$@"; do [[ "${h}" =~ ^[0-9a-f]{64}$ ]] || {
        echo "  ✗ redis_users.acl  (a password hash is not a SHA-256; nothing written)" >&2; exit 1; }; done
    local acl="${SECRETS_DIR}/redis_users.acl" hashes="#$1"
    [[ $# -gt 1 ]] && hashes="${hashes} #$2"
    ( umask 0133 && printf 'user default off resetkeys resetchannels -@all\nuser health on nopass resetkeys resetchannels -@all +ping\nuser polaris on %s %s\n' \
        "${hashes}" "${REDIS_ACL_POLARIS_RULES}" > "${acl}.new" )
    chmod 0644 "${acl}.new"
    mv "${acl}.new" "${acl}"
    if [[ "${POLARIS_SECRETS_BACKEND:-file}" != "file" ]]; then
        POLARIS_SECRETS_PLAIN_DIR="${SECRETS_DIR}" "${SCRIPT_DIR}/polaris-secrets.sh" seal --only redis_users.acl >/dev/null
    fi
}
if [[ "${SECRET}" == polaris_redis_password ]]; then
    OLD_HASH=$(redis_hash "$(tr -d '\r\n ' < "${TARGET}")")
    NEW_HASH=$(redis_hash "${NEW_VALUE}")
    [[ -f "${SECRETS_DIR}/redis_users.acl" ]] && cp "${SECRETS_DIR}/redis_users.acl" "${ARCHIVE_DIR}/redis_users.acl.${TS}" && chmod 0600 "${ARCHIVE_DIR}/redis_users.acl.${TS}"
    if [[ "${RUNNING}" == 1 ]]; then
        write_redis_acl "${NEW_HASH}" "${OLD_HASH}"
        echo "  → recreating redis (accepts the old and the new password)…"
        compose up -d --no-deps --force-recreate redis
    else
        write_redis_acl "${NEW_HASH}"
    fi
fi

# Lab record 017, phase 4b: the retired session key goes to polaris_secret_key_fallbacks before
# the new one is written, so what it signed (sessions, relying-party tokens, codes) still
# verifies after the app restarts, and nothing new is signed with it. Only the key retired last
# is kept: a session older than two rotations ends. --drop-old, for a key that may have leaked,
# keeps a random key that never signed anything instead, and every session ends.
if [[ "${SECRET}" == polaris_secret_key ]]; then
    FALLBACKS="${SECRETS_DIR}/polaris_secret_key_fallbacks"
    if [[ "${DROP_OLD}" == 1 ]]; then
        ( umask 0133 && gen_hex > "${FALLBACKS}.new" )
        echo "  • --drop-old: the retired key is not kept; every session ends"
    else
        ( umask 0133 && tr -d '\r\n ' < "${TARGET}" > "${FALLBACKS}.new" && echo >> "${FALLBACKS}.new" )
    fi
    chmod 0644 "${FALLBACKS}.new"
    mv "${FALLBACKS}.new" "${FALLBACKS}"
    if [[ "${POLARIS_SECRETS_BACKEND:-file}" != "file" ]]; then
        POLARIS_SECRETS_PLAIN_DIR="${SECRETS_DIR}" "${SCRIPT_DIR}/polaris-secrets.sh" seal --only polaris_secret_key_fallbacks >/dev/null
    fi
fi

if [[ "${IN_PLACE}" == 1 ]]; then
    echo "  • the new key is in place since an earlier run; going on from there"
else
    if stat --version >/dev/null 2>&1; then
        CUR_MODE=$(stat -c '%a' "${TARGET}")          # GNU coreutils
    else
        CUR_MODE=$(stat -f '%Lp' "${TARGET}")         # BSD / macOS
    fi
    [[ "${CUR_MODE}" =~ ^[0-7]{3,4}$ ]] || { echo "error: could not read the mode of ${TARGET} (got '${CUR_MODE}')" >&2; exit 1; }
    ( umask 0177 && printf '%s\n' "${NEW_VALUE}" > "${TARGET}.new" )
    chmod "0${CUR_MODE#0}" "${TARGET}.new"
    mv "${TARGET}.new" "${TARGET}"
    echo "  ✓ rotated ${SECRET} (previous archived at ${ARCHIVE_PATH})"
fi
if [[ "${POLARIS_SECRETS_BACKEND:-file}" != "file" ]]; then
    # Write-through: the sealed store is the source of truth and must never
    # lag the running stack (a reboot would resurrect the old secret).
    if ! POLARIS_SECRETS_PLAIN_DIR="${SECRETS_DIR}" "${SCRIPT_DIR}/polaris-secrets.sh" seal --only "${SECRET}" >/dev/null; then
        echo "error: sealing the new ${SECRET} into the store failed." >&2
        [[ "${SECRET}" != polaris_signing_key ]] ||
            echo "       Do not end the old key yet: fix the cause, then run this again. It goes on from here." >&2
        exit 1
    fi
    echo "  ✓ sealed store updated (${POLARIS_SECRETS_BACKEND}); previous blob kept as .prev"
fi

# Apply the rotation to the running stack.
if [[ "${RUNNING}" != 1 ]]; then
    # Only polaris_secret_key and polaris_redis_password reach here: no database holds them.
    echo "  • stack not running; ${SECRET} takes effect when the stack next starts"
    exit 0
fi


case "${SECRET}" in
    polaris_secret_key)
        if [[ "${DROP_OLD}" == 1 ]]; then
            echo "  → recreating app container (every session ends)…"
        else
            echo "  → recreating app container (sessions continue under the retired key)…"
        fi
        recreate_apps
        ;;

    polaris_db_password)
        # The database already has the new value (above, before the file was written).
        # pgbouncer (v8.83+) authenticates to postgres as polaris_app with a
        # userlist.txt it generates from the secret AT CONTAINER START, so it
        # must be recreated too, and BEFORE the app, or every app connection
        # fails with "SASL authentication failed" (found by the first live
        # rotation drill in CI, v9.182; this script predates pgbouncer).
        echo "  → recreating pgbouncer (regenerates its userlist from the new secret)…"
        compose up -d --no-deps --force-recreate pgbouncer
        echo "  → recreating app container…"
        recreate_apps
        ;;

    polaris_db_root_password)
        # The database already has the new value (above, before the file was written).
        echo "  → recreating postgres container…"
        compose up -d --no-deps --force-recreate postgres
        ;;

    polaris_redis_password)
        # Redis already accepts both (above); the app moves to the new password, then
        # the ACL forgets the old one.
        echo "  → recreating app container (the new Redis password)…"
        recreate_apps
        write_redis_acl "${NEW_HASH}"
        echo "  → recreating redis (the new password only)…"
        compose up -d --no-deps --force-recreate redis
        ;;

    polaris_registrar_password)
        # The database already has the new value, and no service presents this one.
        ;;

    polaris_signing_key)
        echo "  → recreating app container (the new signing key)…"
        recreate_apps
        # Retiring the old key cannot be taken back, so the operator does it only once every app
        # container reports the new one.
        APPS=$(app_services) || APPS=""
        [[ -n "${APPS}" ]] || { echo "error: could not list the app containers. Do not end the old key yet: run this again" >&2; exit 1; }
        for svc in ${APPS}; do
            if [[ "$(app_signs_with "${svc}")" != "${NEW_PUBLIC}" ]]; then
                echo "error: ${svc} does not report the new signing key. Do not end the old key yet: look at the" >&2
                echo "       app's log, fix the cause, then run this again: it goes on from here." >&2
                echo "       The previous key file is at ${ARCHIVE_PATH}" >&2
                exit 1
            fi
            echo "  ✓ ${svc} signs with the new key (${NEW_PUBLIC:0:16}...)"
        done
        # Every app has it from its place, and the sealed store holds it if there is one: one copy is enough.
        rm -f "${NEXT_DIR}/${SECRET}"
        echo "    Next: retire the old key, or declare it compromised (docs/operator/KEY-CEREMONY.md)"
        ;;
esac

cat <<EOF

  Rotation complete.

  Verify:
    docker exec polaris-app curl -fsS http://localhost:8000/api/health | jq .checks

  If the stack misbehaves, the prior secret is at:
    ${ARCHIVE_PATH}

  Threat model + cadence:  docs/operator/SECRETS.md
EOF
