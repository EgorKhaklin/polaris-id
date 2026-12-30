#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# ============================================================================
# polaris-registration-code.sh: make the one-time code a holder registers their key with, on the
# Docker stack, as the login polaris_registrar.
#
# `polaris-id registration-code` does this where the database can be reached. On the Docker stack it
# answers only on the stack's own network, so this makes the same call through the postgres
# container. The code is made here and printed ONCE, for the person at the counter; the database is
# given only the key derived from it, on stdin and never on a command line.
#
# An install from before this login existed gives it a password first:
#   polaris-generate-secrets.sh, then polaris-rotate-secret.sh polaris_registrar_password
#
# Usage:
#   polaris-registration-code.sh CREDENTIAL [--days N]     (30 by default, at most 90)
#
# Honors COMPOSE_PROJECT_NAME and POLARIS_COMPOSE_EXTRA like the other stack scripts.
# Exit: 0 made; 1 the stack or the database refused it; 2 usage.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
POLARIS_ROOT="$(cd -- "${SCRIPT_DIR}/.." &> /dev/null && pwd)"
# Run by hand (sudo resets the environment), read the configuration polaris.service runs with.
source "${SCRIPT_DIR}/polaris-env.sh"
read -r -a COMPOSE_EXTRA <<< "${POLARIS_COMPOSE_EXTRA:-}"
# From polaris_web, as polaris.service runs it: an overlay polaris.env names is relative to that
# directory. (The guarded array form: an empty array under set -u is an error in bash before 4.4.)
compose() { (cd "${POLARIS_ROOT}/polaris_web" && docker compose -f docker-compose.prod.yml ${COMPOSE_EXTRA[@]+"${COMPOSE_EXTRA[@]}"} "$@"); }

usage() {
    echo "usage: $(basename "$0") CREDENTIAL [--days N]     (30 by default, at most 90)" >&2
    exit 2
}

[[ $# -ge 1 && -n "$1" && "$1" != --* ]] || usage
CREDENTIAL="$1"
shift
DAYS=30
while [[ $# -gt 0 ]]; do
    case "$1" in
        --days) [[ $# -ge 2 && "$2" =~ ^[0-9]{1,4}$ ]] || usage; DAYS="$2"; shift 2 ;;
        *)      usage ;;
    esac
done

# 128 random bits and the check character the wallet accepts; the wallet's own function derives the key.
PAIR=$(python3 -B - "${SCRIPT_DIR}/polaris-wallet.py" <<'PY'
import importlib.util
import secrets
import sys
spec = importlib.util.spec_from_file_location("polaris_wallet", sys.argv[1])
wallet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wallet)
bits = secrets.randbits(128)
body = "".join(wallet._CODE_ALPHABET[(bits >> (5 * i)) & 31] for i in reversed(range(26)))
for check in wallet._CODE_ALPHABET:
    try:
        key = wallet._registration_code_key(body + check)
    except ValueError:
        continue
    code = body + check
    print("-".join(code[i:i + 4] for i in range(0, 27, 4)), key.hex())
    break
PY
)
CODE="${PAIR%% *}"
MAC_KEY="${PAIR##* }"
[[ "${CODE}" =~ ^[0-9A-Z-]{33}$ && "${MAC_KEY}" =~ ^[0-9a-f]{64}$ ]] \
    || { echo "error: could not make a code" >&2; exit 1; }

# The settings are read before the key is sent: a server that would write this login's statements to
# its log is given nothing. A printed query plan holds the key too, and any login may turn that off for
# itself, so this one does.
if ! UNTIL=$(compose exec -T postgres psql -X -U polaris_registrar -d polaris -v ON_ERROR_STOP=1 -qtA \
        -v credential="${CREDENTIAL}" -v days="${DAYS}" <<SQL
SET debug_print_parse = off;
SET debug_print_rewritten = off;
SET debug_print_plan = off;
SELECT (current_setting('log_statement') = 'all'
        OR current_setting('log_min_duration_statement') <> '-1'
        OR current_setting('log_min_duration_sample') <> '-1'
        OR current_setting('log_transaction_sample_rate')::numeric > 0)::int AS logged \gset
\if :logged
\echo logged
\else
SELECT to_char(uc_create_registration_code(:'credential', decode('${MAC_KEY}', 'hex'), :'days'::int),
               'YYYY-MM-DD HH24:MI');
\endif
SQL
); then
    echo "error: the database refused the code (see above). If the login polaris_registrar cannot connect," >&2
    echo "       give it a password first: ./scripts/polaris-rotate-secret.sh polaris_registrar_password" >&2
    exit 1
fi
if [[ ! "${UNTIL}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}$ ]]; then
    echo "error: no code was made: the server would write this login's statements to its log. Turn" >&2
    echo "       statement logging off for polaris_registrar (docs/operator/SECRETS.md) and run it again." >&2
    exit 1
fi
echo "registration code, shown once:"
echo
echo "    ${CODE}"
echo
echo "  Works once, until ${UNTIL} UTC. An earlier unused code no longer works."
echo "  Hand it to the person in person. Their wallet asks for it: holder-keygen."
