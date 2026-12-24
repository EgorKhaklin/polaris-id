#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# ============================================================================
# polaris-create-operator.sh — onboard a new operator account
#
# v8.93 / Phase 2 closing-list item. Closes the gap surfaced by the
# v8.92 deployability checklist: creating an AppUser was previously
# manual SQL (fragile + error-prone + bypassed the audit log).
#
# What it does:
#   1. Validates the requested username + role
#   2. Refuses to overwrite an existing account (idempotency)
#   3. Reads the password from stdin or --password-file (never argv)
#   4. Computes the werkzeug scrypt hash (matches security.py:hash_password)
#      and refuses an answer that is not exactly one such hash
#   5. INSERTs into AppUser with the hash + role + is_active=TRUE
#   6. Writes an ACCOUNT_CREATED entry to AuthAuditLog
#   7. Reads the account back (role, active, the hash it computed) before it says "created"
#
# Usage:
#   ./scripts/polaris-create-operator.sh --username NAME --role ROLE [options]
#
#   --username NAME            lowercase, 3-50 chars, [a-z0-9._-]
#   --role admin|operator|auditor
#   --reason TEXT              why this person is being given an account (>=20 chars;
#                              the database refuses the creation without it)
#   --by NAME                  who is doing this (defaults to $USER)
#   --password-file PATH       read password from file (preferred)
#   --target=docker-stack      use the running docker compose Postgres
#   --dry-run                  validate + report; no INSERT issued
#
# If --password-file is omitted, the script prompts on stdin (no echo).
#
# Exit codes:
#   0  account created
#   2  usage error
#   3  validation error (username format / role enum)
#   4  account already exists (refuse to clobber)
#   5  database call failed
# ============================================================================

set -euo pipefail

EXIT_OK=0
EXIT_USAGE=2
EXIT_VALIDATION=3
EXIT_EXISTS=4
EXIT_DB=5

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
POLARIS_ROOT="$(cd -- "${SCRIPT_DIR}/.." &> /dev/null && pwd)"
# Run by hand (sudo resets the environment), read the configuration polaris.service runs with.
source "${SCRIPT_DIR}/polaris-env.sh"
COMPOSE_FILE="${POLARIS_ROOT}/polaris_web/docker-compose.prod.yml"

USERNAME=""
ROLE=""
REASON=""
BY_USER="${USER:-polaris-create-operator.sh}"
PASSWORD_FILE=""
USE_DOCKER_STACK=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --username=*)       USERNAME="${1#--username=}" ;;
        --username)         shift; USERNAME="${1:-}" ;;
        --role=*)           ROLE="${1#--role=}" ;;
        --role)             shift; ROLE="${1:-}" ;;
        --reason=*)         REASON="${1#--reason=}" ;;
        --reason)           shift; REASON="${1:-}" ;;
        --by=*)             BY_USER="${1#--by=}" ;;
        --by)               shift; BY_USER="${1:-}" ;;
        --password-file=*)  PASSWORD_FILE="${1#--password-file=}" ;;
        --password-file)    shift; PASSWORD_FILE="${1:-}" ;;
        --target=docker-stack) USE_DOCKER_STACK=1 ;;
        --dry-run)          DRY_RUN=1 ;;
        --help|-h)
            sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'
            exit "${EXIT_USAGE}"
            ;;
        *) echo "warn: unknown arg $1" >&2 ;;
    esac
    shift
done

# Validate username + role per the schema constraints
# (chk_appuser_username_format: ^[a-z0-9._-]{3,50}$; chk_appuser_role).
if [[ -z "${USERNAME}" || -z "${ROLE}" ]]; then
    echo "error: --username and --role are required" >&2
    exit "${EXIT_USAGE}"
fi
# v9.443: the database refuses an account with no stated reason. Checked here too, so
# the operator is told before being asked for a password.
if [[ "${#REASON}" -lt 20 ]]; then
    echo "error: --reason is required and must be at least 20 characters: an account is" >&2
    echo "       the grant of access to the system, and the record has to say why this" >&2
    echo "       person was given one" >&2
    exit "${EXIT_USAGE}"
fi
if ! [[ "${USERNAME}" =~ ^[a-z0-9._-]{3,50}$ ]]; then
    echo "error: username must match ^[a-z0-9._-]{3,50}$ (lowercase, alphanumeric + . _ -)" >&2
    exit "${EXIT_VALIDATION}"
fi
case "${ROLE}" in
    admin|operator|auditor) ;;
    *)
        echo "error: --role must be one of: admin, operator, auditor" >&2
        exit "${EXIT_VALIDATION}"
        ;;
esac

# Read password
if [[ -n "${PASSWORD_FILE}" ]]; then
    if [[ ! -f "${PASSWORD_FILE}" ]]; then
        echo "error: password-file not found: ${PASSWORD_FILE}" >&2
        exit "${EXIT_USAGE}"
    fi
    PASSWORD="$(cat "${PASSWORD_FILE}" | tr -d '\n\r')"
elif [[ -t 0 ]]; then
    # Interactive terminal — prompt with no echo.
    printf "Password for %s: " "${USERNAME}" >&2
    stty -echo
    IFS= read -r PASSWORD
    stty echo
    printf "\n" >&2
    printf "Confirm: " >&2
    stty -echo
    IFS= read -r PASSWORD_CONFIRM
    stty echo
    printf "\n" >&2
    if [[ "${PASSWORD}" != "${PASSWORD_CONFIRM}" ]]; then
        echo "error: passwords do not match" >&2
        exit "${EXIT_VALIDATION}"
    fi
else
    # Non-interactive (CI / cron) — require --password-file
    echo "error: stdin is not a tty; pass --password-file PATH" >&2
    exit "${EXIT_USAGE}"
fi

if [[ ${#PASSWORD} -lt 8 ]]; then
    echo "error: password must be ≥ 8 characters" >&2
    exit "${EXIT_VALIDATION}"
fi

# psql wrapper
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

# Connectivity preflight. Without this, the idempotency check below fails under
# `set -e` inside a command substitution and the script dies SILENTLY carrying
# psql's own exit 2 — which collides with this script's documented EXIT_USAGE,
# so an operator (or CI) reads a connectivity fault as a usage error and gets no
# diagnostic at all, because `2>/dev/null` swallows psql's message.
if ! run_psql -c "SELECT 1" >/dev/null 2>&1; then
    echo "error: cannot reach database '${POLARIS_DB_NAME:-polaris}' as user" \
         "'${POLARIS_DB_USER:-postgres}' on host '${POLARIS_DB_HOST:-localhost}'." >&2
    echo "       Check POLARIS_DB_HOST / POLARIS_DB_USER / POLARIS_DB_NAME," >&2
    echo "       or pass --target=docker-stack to use the running prod stack." >&2
    exit "${EXIT_DB}"
fi

# Idempotency check
EXISTS=$(run_psql -c "SELECT 1 FROM AppUser WHERE username='${USERNAME}'" 2>/dev/null | tr -d '[:space:]')
if [[ "${EXISTS}" == "1" ]]; then
    echo "error: username '${USERNAME}' already exists. Use the web UI or a SQL ALTER to update an existing account; this script refuses to clobber." >&2
    exit "${EXIT_EXISTS}"
fi

cat <<BANNER

  Polaris — create operator account
  ─────────────────────────────────
  Username:     ${USERNAME}
  Role:         ${ROLE}
  Mode:         $([[ "${USE_DOCKER_STACK}" -eq 1 ]] && echo 'docker-stack' || echo 'local-psql')
  Dry-run:      $([[ "${DRY_RUN}" -eq 1 ]] && echo yes || echo no)

BANNER

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  [dry-run] validation passed; account would be created."
    echo "  [dry-run] AppUser INSERT + AuthAuditLog ACCOUNT_CREATED would issue."
    exit "${EXIT_OK}"
fi

# Compute werkzeug scrypt hash (matches security.py:hash_password). Under --target=docker-stack
# the running app container computes it: that is the werkzeug that will check the hash, and the
# host needs nothing installed (a stock python3 has no werkzeug; 2026-09-30). The password goes on
# stdin, never into an environment or an argument.
HASH_PY="
import sys
try:
    from werkzeug.security import generate_password_hash
except ImportError:
    sys.stderr.write('error: werkzeug not on PYTHONPATH; install it or use --target=docker-stack\n')
    sys.exit(1)
print(generate_password_hash(sys.stdin.read(), method='scrypt'))
"
if [[ "${USE_DOCKER_STACK}" -eq 1 ]]; then
    HASH=$(printf '%s' "${PASSWORD}" | docker compose -f "${COMPOSE_FILE}" exec -T app python -c "${HASH_PY}")
else
    HASH=$(printf '%s' "${PASSWORD}" | python3 -c "${HASH_PY}")
fi
if [[ -z "${HASH}" ]]; then
    echo "error: hash computation failed" >&2
    exit "${EXIT_DB}"
fi
# The hash comes from another program (the app container's, under --target=docker-stack), so it is
# data: exactly one scrypt hash as werkzeug writes it, from its first character to its last, or
# nothing is created; and never one that costs less to guess than werkzeug's own (N 32768, r 8).
# LC_ALL=C: the ranges are ASCII's, whatever the operator's locale.
SCRYPT_HASH_RE='^scrypt:([1-9][0-9]{0,8}):([1-9][0-9]{0,8}):[1-9][0-9]{0,8}[$][A-Za-z0-9]{16,64}[$][0-9a-f]{128}$'
is_scrypt_hash() { local LC_ALL=C; [[ "$1" =~ ${SCRYPT_HASH_RE} ]] && (( BASH_REMATCH[1] >= 32768 && BASH_REMATCH[2] >= 8 )); }
if ! is_scrypt_hash "${HASH}"; then
    echo "error: the hash step did not answer with one scrypt hash (${#HASH} characters came back); no account was created" >&2
    exit "${EXIT_DB}"
fi
unset PASSWORD PASSWORD_CONFIRM POLARIS_PASSWORD

# v8.97 / Position B: new admin accounts get a 30-day WebAuthn
# enrollment deadline (architect's §IV.4 recommendation). Operator and
# auditor roles get NULL (per §IV.1: operator optional, auditor exempt).
# A deployment that wants to enforce MFA on operators too can flip this
# below to apply to the operator role as well, or set
# webauthn_required_after manually post-create.
# WEBAUTHN_DEADLINE_SQL is a SQL *expression*, one of the two constants written here, and
# the only variable the statement below takes unquoted (:deadline). The audit text has its
# own description.
if [[ "${ROLE}" == "admin" ]]; then
    WEBAUTHN_DEADLINE_SQL="now() + interval '30 days'"
    WEBAUTHN_DEADLINE_DESC="now+30days"
else
    WEBAUTHN_DEADLINE_SQL="NULL"
    WEBAUTHN_DEADLINE_DESC="none"
fi

# Execute ONCE, capturing output; then judge by the OUTCOME, not by the exit
# status or by scraping psql's chatter.
#
# The previous form was:
#     if ! run_psql -f "${SQL_TMP}" 2>&1 | grep -qE 'INSERT|COMMIT'; then
# which had two runtime faults, both invisible to a static read:
#   1. `grep -q` exits at its FIRST match, closing the pipe. psql is then killed
#      by SIGPIPE partway through writing its output, so COMMIT never executes
#      and the transaction rolls back. Under `set -o pipefail` the pipeline
#      returns 141, the branch fires, and the script exits 141 (not even one of
#      its documented codes). It is a race, so it fails intermittently.
#   2. The error arm re-ran the SAME SQL to "capture the error", executing the
#      INSERT a second time. That second run is what actually created the
#      account, so the operator saw "database insert failed" for an account
#      that now exists.
# Same lesson as the v9.100 DR-restore fix: verify the outcome, not the exit
# code. ON_ERROR_STOP makes psql abort on the first SQL error rather than
# continuing and returning 0.
#
# The SQL goes to psql on stdin, not as -f: under --target=docker-stack psql runs INSIDE the
# postgres container, where the host's temp file does not exist ("No such file or
# directory"), so that mode could never create an account (found 2026-09-30, strategy 006).
#
# The values travel as psql variables and are quoted by psql (:'name'), never spliced into SQL.
# v9.443: creating an account is refused without a stated reason; it is declared in the same
# transaction as the INSERT so it reaches trg_app_user_audited.
INSERT_OUT=$(run_psql -v ON_ERROR_STOP=1 -v username="${USERNAME}" -v role="${ROLE}" -v hash="${HASH}" \
        -v actor="${BY_USER}" -v reason="${REASON}" -v deadline="${WEBAUTHN_DEADLINE_SQL}" \
        -v detail="role=${ROLE} created_by=polaris-create-operator.sh webauthn_deadline=${WEBAUTHN_DEADLINE_DESC}" \
        2>&1 <<'SQL'
BEGIN;
SELECT set_config('polaris.actor', :'actor', true),
       set_config('polaris.justification', :'reason', true);
INSERT INTO AppUser (username, password_hash, role, is_active, webauthn_required_after)
VALUES (:'username', :'hash', :'role', TRUE, :deadline);
INSERT INTO AuthAuditLog (event_type, username, detail)
VALUES ('ACCOUNT_CREATED', :'username', :'detail');
COMMIT;
SQL
) || true

# What the database now holds, not what was sent: the account under this name, with the role that
# was asked for, active, and the hash computed above.
READ_BACK=$(run_psql -v ON_ERROR_STOP=1 -v username="${USERNAME}" -v role="${ROLE}" -v hash="${HASH}" 2>/dev/null <<'SQL'
SELECT 'account=' || (role = :'role' AND is_active AND password_hash = :'hash')::text
  FROM AppUser WHERE username = :'username';
SQL
) || READ_BACK=""
if [[ -z "${READ_BACK}" ]]; then
    echo "error: database insert failed:" >&2
    echo "${INSERT_OUT}" >&2
    exit "${EXIT_DB}"
fi
if [[ "${READ_BACK}" != "account=true" ]]; then
    echo "error: an account '${USERNAME}' is in the database, but not the one asked for (role '${ROLE}'," >&2
    echo "       active, with the password given here). Look at it before anyone signs in with it:" >&2
    echo "       SELECT user_id, role, is_active, created_at FROM AppUser WHERE username = '${USERNAME}';" >&2
    exit "${EXIT_DB}"
fi

echo "  ✓ account '${USERNAME}' created with role '${ROLE}'."
echo "  ✓ AuthAuditLog ACCOUNT_CREATED entry written."
echo
echo "  Next: operator should log in via /login and change the password"
echo "        via /admin/users/<id>/edit on first session."
if [[ "${ROLE}" == "admin" ]]; then
    echo
    echo "  v8.97 / WebAuthn-MFA: admin accounts have a 30-day WebAuthn"
    echo "  enrollment deadline. After deadline + no enrolled credential,"
    echo "  login is refused. Enroll a credential at /settings/webauthn"
    echo "  promptly."
fi

exit "${EXIT_OK}"
