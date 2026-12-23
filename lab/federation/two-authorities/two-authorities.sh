#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
#
# lab/federation/two-authorities/two-authorities.sh: two authorities on one machine, each with its own
# signing key and its own database, and a checker with no network who trusts one of them and is shown
# a credential from the other. README.md beside this file says what it shows and what it prints.
#
#   bash lab/federation/two-authorities/two-authorities.sh "NAME OF A" "NAME OF B"
#   bash lab/federation/two-authorities/two-authorities.sh --check    run only the checker again, on the
#                                                                     files in out/checker/ as they are
#   bash lab/federation/two-authorities/two-authorities.sh --down     stop both and delete their data
#
# Every change to an authority goes through an operator script (scripts/) or a route of the operator
# console (console.py); nothing here writes a database. The logs are in out/, and the checker's own
# program is in out/polaris-verify/, beside the files it is given and not among them.
#
# Exit codes: 0 every answer and its reason were the expected ones; 1 a step failed, or the checker could
# not read a file; 2 a prerequisite is missing or a name cannot be used; 3 an answer or its reason was not
# the expected one. After an authority was started, every ending but 0 prints the --down command.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
HERE="${ROOT}/lab/federation/two-authorities"
OUT="${HERE}/out"
DOWN=$(printf 'bash %q --down' "${HERE}/two-authorities.sh")

# The checker's software: polaris-verify by version and hash. What it needs beside itself comes from
# the hash-pinned list the polaris-oid4vp image installs from.
VERIFY_VERSION=1.0.0rc10
VERIFY_SHA256=61d77aebaeae35a1329c8073330f4bae3ac0e435db44155dc12742291c1bab50
LOCKED="${ROOT}/packages/polaris-oid4vp/image/requirements.txt"
PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

export POLARIS_DOMAIN=localhost WEB_CONCURRENCY=2

port() { [[ "$1" == a ]] && echo 9441 || echo 9442; }
label() { [[ "$1" == a ]] && printf '%s\n' "${NAME_A}" || printf '%s\n' "${NAME_B}"; }

# as a|b COMMAND...: run a command with the settings of that authority's own stack, and with none of an
# installation's on this machine (with POLARIS_ENV_FILE empty, the operator scripts read no polaris.env)
as() {
    local who=$1
    shift
    COMPOSE_PROJECT_NAME="two-auth-${who}" TWO_AUTH_PORT="$(port "${who}")" \
        POLARIS_ENV_FILE="" POLARIS_COMPOSE_EXTRA="" \
        POLARIS_SECRETS_DIR="${OUT}/${who}/polaris_web/secrets" "$@"
}
stack() {
    local who=$1
    shift
    as "${who}" docker compose -f "${ROOT}/polaris_web/docker-compose.prod.yml" \
        -f "${ROOT}/polaris_web/docker-compose.citest.yml" -f "${ROOT}/lab/strategy/006/names.yml" \
        -f "${HERE}/stack.yml" "$@"
}
console() {
    local who=$1
    shift
    python3 "${HERE}/console.py" "${OUT}/${who}" "$(port "${who}")" "$@"
}

# The checker, once per direction: no network, a read-only file system, and the files it is given.
run_checker() {
    local folder code rc=0
    for folder in b-trusts-a a-trusts-b; do
        echo
        code=0
        docker run --rm --name two-auth-checker --network none --read-only --cap-drop ALL --user "$(id -u):$(id -g)" \
            -e PYTHONPATH=/site -e PYTHONDONTWRITEBYTECODE=1 -v "${OUT}/polaris-verify/site:/site:ro" \
            -v "${HERE}/check.py:/check.py:ro" -v "${OUT}/checker/${folder}:/files:ro" \
            "${PYTHON_IMAGE}" python /check.py /files || code=$?
        if [[ "${code}" -eq 3 ]]; then
            if [[ "${rc}" -eq 0 ]]; then rc=3; fi
        elif [[ "${code}" -ne 0 ]]; then
            echo "The checker could not finish on out/checker/${folder}/ (above)." >&2
            rc=1
        fi
    done
    echo
    if [[ "${rc}" -eq 3 ]]; then
        echo "An answer or its reason was not the expected one (marked NOT EXPECTED above)." >&2
    elif [[ "${rc}" -eq 0 ]]; then
        echo "In each direction the checker accepted one case and refused six, each for the expected reason."
    fi
    return "${rc}"
}

if [[ $# -eq 1 && "$1" == "--check" ]]; then
    if [[ ! -d "${OUT}/polaris-verify/site/polaris_verify_cli" || ! -d "${OUT}/checker/a-trusts-b" ]]; then
        echo "there are no files to check yet; run the demonstration first: bash $0 \"NAME OF A\" \"NAME OF B\"" >&2
        exit 2
    fi
    run_checker || exit $?
    exit 0
fi

# --down deletes out/ and what is in it. Of a link it would delete the link alone, and the keys and passwords it
# leads to would stay, so neither --down nor a run goes on with a link in place of out/ or anywhere inside it.
refuse_a_link() {
    local found
    found=$(find "${OUT}" -type l 2>/dev/null) || true
    if [[ -n "${found}" ]]; then
        echo "${found%%$'\n'*} is a link, and --down would leave the files it leads to. Put the files themselves there, or remove the link, and run this again." >&2
        exit 2
    fi
}

if [[ "${1:-}" == "--down" ]]; then
    refuse_a_link
    for who in a b; do stack "${who}" down --volumes; done
    (cd "${HERE}" && rm -rf ./out)
    echo "Both authorities are stopped. Their databases, keys and passwords are deleted."
    exit 0
fi

NAME_A="${1:-}"
NAME_B="${2:-}"
if [[ $# -ne 2 ]]; then
    echo "usage: bash $0 \"NAME OF A\" \"NAME OF B\"   (two different names, yours to choose)" >&2
    echo "       bash $0 --check   (run only the checker again)" >&2
    echo "       bash $0 --down    (stop both and delete their data)" >&2
    exit 2
fi
need() { command -v "$1" >/dev/null 2>&1 || { echo "needs $1: $2" >&2; exit 2; }; }
need docker "https://docs.docker.com/get-docker/"
need python3 "Python 3.9 or later"
need curl "to wait for the two stacks"
need openssl "to make each stack's internal certificates"

# Both names, before anything is built: what an authority's database takes (1 to 200 characters, not all
# blank), and no character that is not seen when it is printed (check.py holds the same rule and says what is
# in it). The two may not look the same as the checker prints them: runs of spaces as one, 60 characters. An
# accented letter and the same letter with a separate accent count as one; letters of two alphabets that
# resemble each other do not.
names_can_be_used() {
    python3 - "${NAME_A}" "${NAME_B}" <<'EOF'
import os
import re
import sys
import unicodedata

UNSEEN = (r"[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u2800\u3164\ufe00-\ufe0f\uffa0\ufff0-\ufff8"
          r"\U00013441\U00013442\U00016fe4\U0001d159\U000e0000-\U000e0fff]")


def unseen(character):
    return unicodedata.category(character) in ("Cc", "Cf", "Cs", "Zl", "Zp") or re.match(UNSEEN, character) is not None


both = [os.fsencode(name).decode("utf-8", "surrogateescape") for name in sys.argv[1:]]
for which, name in zip(("first", "second"), both):
    if not name.strip():
        sys.exit("the %s name is blank; choose a name" % which)
    for character in filter(unseen, name):
        sys.exit("the %s name holds a character that is not seen (U+%04X); choose a name without it" % (which, ord(character)))
    if len(name) > 200:
        sys.exit("the %s name has %d characters; a name has at most 200" % (which, len(name)))
first, second = (unicodedata.normalize("NFC", " ".join(name.split())[:60]) for name in both)
if first == second:
    sys.exit("the two names look the same in their first 60 characters; choose two different names")
EOF
}
names_can_be_used || exit 2
refuse_a_link
docker info >/dev/null 2>&1 || { echo "Docker is installed but not running; start it and run this again." >&2; exit 2; }
if [[ -e "${OUT}" || -n "$(docker ps -aq --filter 'name=^two-auth-')" ]]; then
    echo "an earlier run is still here; stop it and delete its data first: ${DOWN}" >&2
    exit 2
fi
for who in a b; do
    if python3 -c 'import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(("127.0.0.1", int(sys.argv[1]))) != 0)' "$(port "${who}")"; then
        echo "port $(port "${who}") is taken by something else; free it and run this again." >&2
        exit 2
    fi
done

mkdir -p "${OUT}/checker"
chmod 700 "${OUT}"
T0=$(date +%s)
step() { printf '\n[%3ds] %s\n' "$(( $(date +%s) - T0 ))" "$1"; }
fail() { echo "failed: $1 (log: $2)" >&2; tail -20 "$2" >&2; exit 1; }

# After the first start, a run that does not end as expected says how to stop what it started:
# the containers come back with Docker until they are taken down. Set before the lock below, which keeps
# this trap and runs it first. It writes to the run's own error output (3), because a signal can arrive
# inside a command whose output goes to a log.
STARTED=0
FINISHED=0
exec 3>&2
say_how_to_stop() {
    if [[ "${STARTED}" == 1 && "${FINISHED}" == 0 ]]; then
        echo "This run did not end as expected. To stop what it started and delete its data: ${DOWN}" >&3
    fi
}
trap say_how_to_stop EXIT

# The images are the host's (polaris-app:prod and its siblings), which any Polaris build or deploy on
# this machine uses too: one of them at a time (scripts/polaris-host-lock.sh).
source "${ROOT}/scripts/polaris-host-lock.sh"
polaris_host_lock "two-authorities.sh"

step "1/6 build the production images (the first build compiles for minutes; a later one is quick)"
build() { bash "${ROOT}/scripts/polaris-image-build.sh" "$@" >> "${OUT}/build.log" 2>&1 || fail "building $2" "${OUT}/build.log"; }
build polaris_web/Dockerfile.prod      polaris-app:prod       .
build polaris_web/Dockerfile.caddy     polaris-caddy:prod     polaris_web
build polaris_web/Dockerfile.pgbouncer polaris-pgbouncer:prod polaris_web
build polaris_web/Dockerfile.postgres  polaris-postgres:prod  .

step "2/6 start two authorities, each with a signing key minted here and its own database"
for who in a b; do
    # The generator writes beside itself, so each authority has a copy of it and its own secrets.
    mkdir -p "${OUT}/${who}/scripts"
    cp "${ROOT}/scripts/polaris-generate-secrets.sh" "${OUT}/${who}/scripts/"
    PYTHONPATH="${ROOT}/polaris_web" bash "${OUT}/${who}/scripts/polaris-generate-secrets.sh" \
        > "${OUT}/${who}/secrets.log" 2>&1 || fail "generating the secrets" "${OUT}/${who}/secrets.log"
    STARTED=1
    stack "${who}" up -d --no-build > "${OUT}/${who}/up.log" 2>&1 || fail "starting the stack" "${OUT}/${who}/up.log"
done
for who in a b; do
    ready=0
    for _ in $(seq 1 90); do
        if stack "${who}" exec -T caddy cat /data/caddy/pki/authorities/local/root.crt \
               > "${OUT}/${who}/caddy-root.crt" 2>/dev/null && \
           [[ "$(curl -s --cacert "${OUT}/${who}/caddy-root.crt" -o /dev/null -w '%{http_code}' \
                 "https://localhost:$(port "${who}")/.well-known/security.txt")" == "200" ]]; then
            ready=1
            break
        fi
        sleep 2
    done
    [[ "${ready}" == 1 ]] || { stack "${who}" ps -a >> "${OUT}/${who}/up.log" 2>&1; fail "waiting for the stack" "${OUT}/${who}/up.log"; }
    echo "  $(label "${who}"): https://localhost:$(port "${who}")"
done
polaris_host_release

step "3/6 each operator sets up their own authority"
for who in a b; do
    (umask 077 && python3 -c 'import secrets; print("Two-" + secrets.token_urlsafe(24))' > "${OUT}/${who}/admin-password")
    as "${who}" bash "${ROOT}/scripts/polaris-create-operator.sh" --username administrator --role admin \
        --reason "the administrator of a test authority (lab/federation/two-authorities)" \
        --password-file "${OUT}/${who}/admin-password" --target=docker-stack > "${OUT}/${who}/operator.log" 2>&1 \
        || fail "creating the administrator" "${OUT}/${who}/operator.log"
    console "${who}" login
    console "${who}" name "$(label "${who}")"
    as "${who}" bash "${ROOT}/scripts/polaris-key-event.sh" register 1 --current > "${OUT}/${who}/key.log" 2>&1 \
        || fail "registering the authority's own key" "${OUT}/${who}/key.log"
    # The public half, as a file to hand to anyone.
    stack "${who}" exec -T app python custody.py public-key --agency 1 < /dev/null | tail -n 1 > "${OUT}/${who}/public-key.hex"
    echo "  $(label "${who}"): administrator created, authority named, its own key registered"
done

# one_way ISSUER VOUCHER: ISSUER issues a credential, VOUCHER decides to trust ISSUER, and a checker who
# trusts VOUCHER alone gets a folder of files.
one_way() {
    local i=$1 v=$2 I V files peer credential theirs ours until signed
    I=$(label "${i}")
    V=$(label "${v}")
    files="${OUT}/checker/${v}-trusts-${i}"
    mkdir -p "${files}"

    credential=$(console "${i}" issue)
    console "${i}" save "/api/tokens/${credential}/authenticity-pack" "${files}/credential.json"
    echo "  ${I} issued test credential #${credential}; no biometric type recorded"

    cp "${OUT}/${i}/public-key.hex" "${OUT}/${v}/received-key.hex"
    theirs=$(stack "${i}" exec -T app python custody.py describe < /dev/null \
             | sed -n 's/.*"public_key_fingerprint": "\([0-9a-f]*\)".*/\1/p')
    ours=$(python3 -c 'import hashlib,sys; print(hashlib.sha3_256(bytes.fromhex(open(sys.argv[1]).read().strip())).hexdigest()[:16])' \
           "${OUT}/${v}/received-key.hex")
    echo "  ${V} received ${I}'s public key as a file. Compare the two fingerprints:"
    echo "      read out by ${I}, from its own key store:   ${theirs}"
    echo "      computed by ${V}, from the file it received: ${ours}"
    [[ -n "${theirs}" && "${theirs}" == "${ours}" ]] || { echo "failed: the fingerprints differ; ${V} records nothing" >&2; exit 1; }

    peer=$(console "${v}" add-peer "${I}")
    as "${v}" bash "${ROOT}/scripts/polaris-key-event.sh" register "${peer}" "$(cat "${OUT}/${v}/received-key.hex")" \
        --note "fingerprint ${theirs} matches the one the issuer read out" >> "${OUT}/${v}/key.log" 2>&1 \
        || fail "recording the peer's key" "${OUT}/${v}/key.log"
    until=$(python3 -c 'import datetime; print(datetime.date.today() + datetime.timedelta(days=90))')
    signed=$(console "${v}" attest "${peer}" 1 "${until}")
    echo "  ${V} recorded the key and signed: we trust ${I} in BANKING until ${until} (${signed})"

    cp "${OUT}/${v}/public-key.hex" "${files}/trusted-key.hex"
    console "${v}" save /api/v1/federation-manifest/1 "${files}/statement.json"
    console "${v}" save /api/v1/trust-list/1 "${files}/trust-list.json"
    console "${i}" save /api/v1/revocation-feed/1 "${files}/revocations.json"

    # Then two things change. One revocation among so few credentials needs a co-signing authority; #2 is
    # one of the sample authorities every new database holds.
    console "${i}" revoke "${credential}" 2
    console "${i}" save /api/v1/revocation-feed/1 "${files}/revocations-after.json"
    echo "  Later, ${I} revoked the credential and published its signed list of revocations again"
    as "${v}" bash "${ROOT}/scripts/polaris-key-event.sh" compromise "${peer}" "$(cat "${OUT}/${v}/received-key.hex")" \
        --note "a rehearsal: the key was not really compromised" >> "${OUT}/${v}/key.log" 2>&1 \
        || fail "marking the peer's key compromised" "${OUT}/${v}/key.log"
    console "${v}" save /api/v1/trust-list/1 "${files}/trust-list-after.json"
    echo "  Later, ${V} marked ${I}'s key compromised, as a rehearsal, and published its signed trust list again"
}

step "4/6 ${NAME_B} decides to trust ${NAME_A}"
one_way a b
step "5/6 the other way round: ${NAME_A} decides to trust ${NAME_B}"
one_way b a

step "6/6 a checker with no network, who trusts one authority and is shown the other's credential"
PROGRAM="${OUT}/polaris-verify"
mkdir -p "${PROGRAM}/site"
{ awk '/^[a-z]/ { keep = !/^polaris-oid4vp==/ } keep' "${LOCKED}"
  echo "polaris-verify==${VERIFY_VERSION} --hash=sha256:${VERIFY_SHA256}"; } > "${PROGRAM}/requirements.lock"
docker run --rm --name two-auth-install --user "$(id -u):$(id -g)" -e HOME=/tmp -v "${PROGRAM}:/program" \
    "${PYTHON_IMAGE}" pip install --quiet --disable-pip-version-check --no-cache-dir --require-hashes \
    --only-binary :all: --target /program/site -r /program/requirements.lock > "${PROGRAM}/pip.log" 2>&1 \
    || fail "installing polaris-verify" "${PROGRAM}/pip.log"
run_checker || exit $?
FINISHED=1

cat <<EOF
Done in $(( $(date +%s) - T0 )) s.

  Both consoles are up; sign in as administrator (the browser warns about the local certificate):
    ${NAME_A}: https://localhost:9441, password in lab/federation/two-authorities/out/a/admin-password
    ${NAME_B}: https://localhost:9442, password in lab/federation/two-authorities/out/b/admin-password
  Change a file in lab/federation/two-authorities/out/checker/ and run only the checker again:
    bash lab/federation/two-authorities/two-authorities.sh --check
  Stop both and delete their data:
    bash lab/federation/two-authorities/two-authorities.sh --down
EOF
