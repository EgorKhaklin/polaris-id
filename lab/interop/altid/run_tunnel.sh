#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
#
# run_tunnel.sh -- the lab AVP verifier (serve.py) behind the integrator's own cloudflared quick tunnel, for a test
# flow with a phone. Modelled on scripts/polaris-dev-tunnel.sh: its production refusal, its cloudflared check, and
# its quick tunnel with no account, whose https URL it reads back. Lab only: it refuses POLARIS_ENV=production.
#
#   lab/interop/altid/run_tunnel.sh [--port 8765] [-- COMMAND ...]
#
# With a COMMAND after --, it runs that in place of serve.py, each argument {url} replaced by the tunnel's https URL
# (lab/interop/mdoc/README.md runs polaris-oid4vp serve through capture_shim.py so); it listens on the port given.
#
#   AVP_PYTHON  the interpreter for serve.py, with cbor2 and cryptography (default python3)
#   AVP_QR_LIB  a directory holding segno, passed to serve.py --qr-lib (optional; without it the links show as text)
#   AVP_RUNS    where the captures go (default runs/ beside this script)
#
# cloudflared's log goes to a temporary file outside runs/ and is read only for the URL. On Ctrl-C and on a TERM, both
# processes are stopped by their recorded PIDs, so no listener is left, and the log is deleted.
# serve.py runs under `wait`, not exec, so the exit trap stays this shell's. The last line is "done".
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PORT=8765
CMD=()
while [ $# -gt 0 ]; do
    case "$1" in
        --port) PORT="$2"; shift 2 ;;
        --) shift; CMD=("$@"); break ;;
        -h|--help) sed -n '5,20p' "$0"; exit 0 ;;
        *) echo "run_tunnel: unknown argument $1" >&2; exit 2 ;;
    esac
done
if [ "$(printf '%s' "${POLARIS_ENV:-}" | tr '[:upper:]' '[:lower:]')" = "production" ]; then
    echo "run_tunnel: refusing to run under POLARIS_ENV=production; this is a lab tool." >&2
    exit 2
fi
if ! command -v cloudflared >/dev/null 2>&1; then
    echo "run_tunnel: cloudflared is not on PATH. It is the tunnel you run; install it yourself, then re-run." >&2
    exit 2
fi
PY="${AVP_PYTHON:-python3}"
RUNS="${AVP_RUNS:-$HERE/runs}"

CF_LOG="$(mktemp "${TMPDIR:-/tmp}/avp-cf.XXXXXX")"  # an explicit template: BSD mktemp -t ignores TMPDIR
CF_PID=""
SV_PID=""
STOP_GRACE_TENTHS=50  # how long a child has to end after its TERM, in tenths of a second, before it is sent KILL
stop_child() {  # $1 a PID this script started: TERM, then KILL if it still runs after the grace, then reap it.
    # A TERM can be lost (bash 3.2 drops one that lands while it is still forking the child), and a wait on a child
    # that never ends never returns: the KILL bounds the stop.
    local pid=$1 n=0
    kill "$pid" 2>/dev/null || true
    while kill -0 "$pid" 2>/dev/null && [ "$n" -lt "$STOP_GRACE_TENTHS" ]; do sleep 0.1; n=$((n + 1)); done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
} 2>/dev/null  # also the notice bash prints of a child it reaped itself while the loop polled
cleanup() {
    trap - EXIT INT TERM
    if [ -n "$SV_PID" ]; then stop_child "$SV_PID"; fi
    if [ -n "$CF_PID" ]; then stop_child "$CF_PID"; fi
    rm -f "$CF_LOG"
    echo "done"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo ">> starting a cloudflared quick tunnel to http://127.0.0.1:$PORT"
cloudflared tunnel --no-autoupdate --url "http://127.0.0.1:$PORT" >"$CF_LOG" 2>&1 &
CF_PID=$!
URL=""
for _ in $(seq 1 40); do
    URL="$({ grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$CF_LOG" || true; } | sed -n 1p)"
    [ -n "$URL" ] && break
    kill -0 "$CF_PID" 2>/dev/null || break
    sleep 1
done
if [ -z "$URL" ]; then
    echo "run_tunnel: the tunnel gave no URL in 40 s" >&2
    exit 1
fi
echo ">> public URL: $URL"

if [ ${#CMD[@]} -gt 0 ]; then
    ARGS=()
    for a in "${CMD[@]}"; do ARGS+=("${a//\{url\}/$URL}"); done
    "${ARGS[@]}" &
    SV_PID=$!
    echo ">> the given command runs behind $URL; Ctrl-C stops it and the tunnel."
    wait "$SV_PID"
    exit $?
fi

QR=()
if [ -n "${AVP_QR_LIB:-}" ]; then QR=(--qr-lib "$AVP_QR_LIB"); fi
"$PY" -I "$HERE/serve.py" --public-url "$URL" --trust "$HERE/trust/dktb-test.pem" --pins "$HERE/trust/PINS" \
    --port "$PORT" --runs "$RUNS" ${QR[@]+"${QR[@]}"} &
SV_PID=$!
echo ">> cross-device: open $URL/ on a computer and scan a QR with the phone"
echo ">> same device:  open $URL/?flow=link on the phone"
echo ">> Ctrl-C stops the verifier and the tunnel."
wait "$SV_PID"
