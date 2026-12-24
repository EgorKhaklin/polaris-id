#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
#
# polaris.sh: Polaris on your own computer, in Docker.
#
#   ./polaris.sh          start Polaris and open it in the browser
#   ./polaris.sh stop     stop it; the data stays
#   ./polaris.sh reset    remove it from Docker, data included, after asking
#   ./polaris.sh logs     show what Polaris and its database write
#   ./polaris.sh help     show these commands
#
# It answers on http://localhost:2222, on this computer only.
#   POLARIS_HOST_PORT=5050 ./polaris.sh               another port
#   POLARIS_BIND_ADDRESS=192.0.2.10 ./polaris.sh      another address of this computer
#
# It installs nothing. It writes to Docker and to the folder polaris-state beside this file: the
# key that signs sign-in cookies, and the log. The guide is docs/operator/INSTALL.md.
set -u

# Docker Desktop installed for one person keeps its program here, outside PATH.
PATH="$PATH:${HOME:-}/.docker/bin"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
STATE="${POLARIS_STATE_DIR:-$ROOT/polaris-state}"
LOG="$STATE/polaris.log"
PORT="${POLARIS_HOST_PORT:-2222}"
ADDRESS="${POLARIS_BIND_ADDRESS:-127.0.0.1}"
case "$ADDRESS" in
    127.0.0.1|0.0.0.0) URL="http://localhost:$PORT" ;;
    *)                 URL="http://$ADDRESS:$PORT" ;;
esac

# ---- what the person sees ---------------------------------------------------
LIVE=""; GOLD=""; PLAIN=""
if [ -t 1 ] && [ "${TERM:-dumb}" != dumb ]; then LIVE=1; fi
if [ -n "$LIVE" ] && [ -z "${NO_COLOR:-}" ]; then
    GOLD=$'\033[38;5;186m'; PLAIN=$'\033[0m'
    case "${COLORTERM:-}" in truecolor|24bit) GOLD=$'\033[38;2;221;202;155m' ;; esac
fi

say()   { printf '  %s\n' "$*"; }
ready() { printf '  %-10s ready\n' "$1"; }
title() { printf '\n  %sPOLARIS ID%s\n  Identity token system\n\n' "$GOLD" "$PLAIN"; }

# fail WHAT_IS_WRONG WHAT_TO_DO
fail() {
    printf '\n  %s\n  %s\n  Log: %s\n\n' "$1" "$2" "$LOG" >&2
    exit 1
}

usage() { title; sed -n '7,15s/^# \{0,1\}/  /p' "$ROOT/polaris.sh"; echo; }

# step LABEL COMMAND...: run the command with its output in the log, show the time while it
# works, and say "ready" when it is done. Ctrl+C ends the command too.
JOB=""
step() {
    local label="$1" began=$SECONDS passed code; shift
    set -m; "$@" >> "$LOG" 2>&1 < /dev/null & JOB=$!; set +m
    while kill -0 "$JOB" 2>/dev/null; do
        passed=$((SECONDS - began))
        [ -z "$LIVE" ] || printf '\r  %-10s working, %d:%02d' "$label" $((passed / 60)) $((passed % 60))
        sleep 1
    done
    wait "$JOB"; code=$?; JOB=""
    [ -z "$LIVE" ] || printf '\r\033[K'
    [ "$code" -ne 0 ] || ready "$label"
    return "$code"
}

interrupted() {
    [ -z "$JOB" ] || kill -- "-$JOB" 2>/dev/null
    printf '\n  Interrupted. Run ./polaris.sh to start again.\n\n'
    exit 130
}

# ---- Docker -----------------------------------------------------------------
compose() { docker compose -f "$ROOT/polaris_web/docker-compose.yml" "$@"; }

# The name Docker Compose files this stack's containers, volume and image under.
project() { compose config 2>/dev/null | sed -n 's/^name: *//p'; }

need_docker() {
    local app="" tries=0
    if [ -d "/Applications/Docker.app" ] || [ -d "$HOME/Applications/Docker.app" ]; then app=1; fi
    if ! command -v docker > /dev/null 2>&1; then
        [ -z "$app" ] || fail "Docker Desktop is installed, but it has not been opened yet." \
            "Open it once, accept its terms, and run ./polaris.sh again."
        fail "Polaris runs in Docker, and Docker is not installed." \
            "Install it from https://docs.docker.com/get-started/get-docker/ and run ./polaris.sh again."
    fi
    docker compose version >> "$LOG" 2>&1 || fail "Docker is installed without Docker Compose." \
        "Install Compose from https://docs.docker.com/compose/install/ and run ./polaris.sh again."
    if ! docker info >> "$LOG" 2>&1; then
        if tail -n 3 "$LOG" | grep -i 'permission denied' > /dev/null; then
            fail "Docker is installed, but this account may not use it." \
                "Follow https://docs.docker.com/engine/install/linux-postinstall/ and run ./polaris.sh again."
        fi
        if [ -z "$app" ] || ! open -a Docker >> "$LOG" 2>&1; then
            fail "Docker is installed, but it is not running." "Start it, and run ./polaris.sh again."
        fi
        say "Docker Desktop is starting."
        until docker info >> "$LOG" 2>&1; do
            tries=$((tries + 1))
            [ "$tries" -le 30 ] || fail "Docker Desktop was not ready after 90 seconds." \
                "Open it, accept its terms if it asks, wait until it says it is running, and run ./polaris.sh again."
            sleep 3
        done
    fi
    ready Docker
}

# A server's stack goes by the same project and the same container name for the application.
need_no_server() {
    [ -z "$(docker ps -aq --filter 'name=^polaris-postgres$' 2>/dev/null)" ] || fail \
        "This computer holds the Polaris server, and ./polaris.sh is not for it." \
        "The server's guide is docs/operator/DEPLOYMENT.md."
}

need_port() {
    local holder
    case "$PORT" in ''|*[!0-9]*) fail "POLARIS_HOST_PORT is '$PORT', which is not a port number." \
        "Give it a number, such as 5050." ;; esac
    # Polaris itself holds the port when it already runs.
    case "$(compose port app 5000 2>/dev/null)" in *":$PORT") return 0 ;; esac
    # Whether another address is free, Docker finds out: 127.0.0.1 says nothing about it.
    case "$ADDRESS" in 127.0.0.1|0.0.0.0) ;; *) return 0 ;; esac
    if (exec 3<> "/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
        holder="$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -Fc 2>/dev/null | sed -n 's/^c//p' | sed -n 1p)"
        fail "Port $PORT is in use by ${holder:-another program}." \
            "Choose another port: POLARIS_HOST_PORT=5050 ./polaris.sh"
    fi
}

# ---- starting ---------------------------------------------------------------
# The key that signs sign-in cookies, in a file only this user can read, so that a sign-in lasts
# across starts. Delete the file to end every session. A POLARIS_SECRET_KEY already set wins.
session_secret() {
    local secret_file="$STATE/secret_key"
    if [ -z "${POLARIS_SECRET_KEY:-}" ]; then
        if [ -L "$secret_file" ] || { [ -e "$secret_file" ] && { [ ! -f "$secret_file" ] || [ ! -O "$secret_file" ]; }; }; then
            fail "$secret_file is not a file this account made." "Remove it, and run ./polaris.sh again."
        fi
        if [ ! -s "$secret_file" ]; then
            rm -f "$secret_file"
            ( umask 077; set -C; od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$secret_file" ) && [ -s "$secret_file" ] \
                || fail "The session key could not be written to $secret_file." "Check that the disk has room."
        fi
        chmod 600 "$secret_file"
        POLARIS_SECRET_KEY="$(cat "$secret_file")"
    fi
    export POLARIS_SECRET_KEY
}

bring_up() { compose up -d --build || { compose logs --tail 60; return 1; }; }

# The database keeps its data from start to start; its tables and functions follow this folder.
sync_database() {
    bash "$ROOT/scripts/polaris-migrate.sh" --target=dev-stack --up \
        && bash "$ROOT/scripts/polaris-migrate.sh" --target=dev-stack --sync-objects
}

page_answers() {
    local tries=0
    until curl -fsS --noproxy '*' --max-time 2 -o /dev/null "$URL/login"; do
        tries=$((tries + 1))
        [ "$tries" -lt 45 ] || { compose logs --tail 60; return 1; }
        sleep 2
    done
}

open_browser() {
    if [ "$(uname)" = Darwin ]; then open "$URL"
    elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then xdg-open "$URL"
    fi > /dev/null 2>&1
    return 0
}

start() {
    trap interrupted INT TERM HUP
    title
    need_docker
    need_no_server
    command -v curl > /dev/null 2>&1 || fail "The program curl is missing." "Install it, and run ./polaris.sh again."
    need_port
    session_secret
    export POLARIS_HOST_PORT="$PORT" POLARIS_BIND_ADDRESS="$ADDRESS"
    docker image inspect "$(project)-app" > /dev/null 2>&1 \
        || say "The first start downloads and builds Polaris. It takes several minutes."
    step Polaris bring_up || fail "Docker could not build or start Polaris." \
        "Check that this computer is online and has free disk space, and run ./polaris.sh again."
    step Database sync_database || fail "The database could not be brought up to date." \
        "Run ./polaris.sh again; to start over with a fresh database, run ./polaris.sh reset first."
    step Page page_answers || fail "Polaris started, but $URL does not answer." \
        "Run ./polaris.sh again; the end of the log holds Polaris's own words."
    printf '\n  %s%s%s\n\n' "$GOLD" "$URL" "$PLAIN"
    say "Test accounts"
    say "admin      Admin@123!      everything"
    say "operator   Operator@123!   issue and manage credentials"
    say "auditor    Auditor@123!    read and audit"
    printf '\n  Polaris runs until you stop it: ./polaris.sh stop\n\n'
    open_browser
}

# ---- the other commands -----------------------------------------------------
started() { docker info > /dev/null 2>&1 && [ -n "$(compose ps -aq 2>/dev/null)" ]; }

stop() {
    need_no_server
    started || { say "Polaris is not running."; return 0; }
    compose down >> "$LOG" 2>&1 || fail "Docker could not stop Polaris." "Run ./polaris.sh stop again."
    say "Polaris is stopped. The data stays; ./polaris.sh starts it again."
}

reset() {
    local answer=""
    need_docker
    need_no_server
    printf '\n  This removes the Docker Compose project "%s" from this computer:\n' "$(project)"
    printf '  its containers, its built image, and its database with everything entered in it.\n'
    printf '  Type yes to remove them: '
    read -r answer
    [ "$answer" = yes ] || { printf '\n  Nothing was removed.\n'; return 0; }
    compose down --volumes --rmi local >> "$LOG" 2>&1 \
        || fail "Docker could not remove everything." "Run ./polaris.sh reset again."
    printf '\n  Removed. ./polaris.sh starts over with a fresh database.\n'
}

logs() {
    started || { say "Polaris is not running."; return 0; }
    if [ -n "$LIVE" ]; then compose logs --tail 100 --follow; else compose logs --tail 100; fi
}

COMMAND="${1:-start}"
case "$COMMAND" in
    help|-h|--help) usage; exit 0 ;;
    start|stop|reset|logs) ;;
    *) usage >&2; say "There is no command '$COMMAND'." >&2; exit 2 ;;
esac
[ "$COMMAND" != start ] || rm -f "$LOG"
( umask 077; mkdir -p "$STATE" && printf '\n== %s: %s\n' "$(date)" "$COMMAND" >> "$LOG" ) \
    || { say "The folder $STATE cannot be written to." >&2; exit 1; }
"$COMMAND"
