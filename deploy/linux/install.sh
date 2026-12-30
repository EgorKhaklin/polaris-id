#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# ============================================================================
# deploy/linux/install.sh: a fresh Linux server to a healthy Polaris production
# stack, from this script alone (roadmap P1.1).
#
#   sudo POLARIS_DOMAIN=polaris.example.org deploy/linux/install.sh
#
# Supported hosts: Debian 12+, Ubuntu 22.04+, RHEL 9 family (Rocky, Alma, RHEL).
# Stages (all by default; --stage selects one, and each is idempotent):
#
#   packages  Docker Engine + the compose plugin + git, from Docker's OFFICIAL
#             apt/dnf repositories with the signing key's fingerprint verified.
#             Never `curl | sh`. Skipped when `docker compose` already works.
#   app       The repository at /opt/polaris (POLARIS_INSTALL_DIR), the prod
#             images built, /etc/polaris/polaris.env written (if missing),
#             secrets generated (scripts/polaris-generate-secrets.sh, if-missing),
#             the systemd units installed and enabled, the stack started, migrations
#             + DB objects synced, the TLS edge asserted to serve a public route,
#             and /api/health asserted healthy at the app's own address (the edge
#             refuses it from outside POLARIS_METRICS_ALLOW). --no-start stops
#             after installing the units. Before its first step it stops when the
#             folder already holds a signing key or a session key and the server
#             has no such polaris.env, as after copying a folder from another
#             server; and when the domain given here is the example's or not the
#             one in that file.
#
# Options / env:
#   --domain <fqdn>        or POLARIS_DOMAIN (required for the app stage)
#   --source <dir|git-url> or POLARIS_SOURCE (default: the checkout this script
#                          is in, else https://github.com/EgorKhaklin/polaris-id.git)
#   --stage packages|app|all (default all)
#   --no-start             install units, do not start the stack
#   --skip-build           do not build the prod images (they must exist)
#   POLARIS_INSTALL_DIR    default /opt/polaris
#   POLARIS_ENV_FILE       default /etc/polaris/polaris.env
#   POLARIS_SYSTEMD_DIR    default /etc/systemd/system
#   POLARIS_COMPOSE_EXTRA  extra compose -f args written into polaris.env
#                          (empty on a real server; CI: -f docker-compose.citest.yml)
#
# How this is tested: CI runs the packages stage for real inside Debian 12 and
# Rocky Linux 9 containers, and the full install on its Ubuntu host with real
# systemd (see .github/workflows/ci.yml, job linux-install). The one thing CI
# cannot exercise is ACME against a public domain; it uses the internal-CA edge.
# ============================================================================
set -euo pipefail

STAGE=all; NO_START=0; SKIP_BUILD=0
DOMAIN="${POLARIS_DOMAIN:-}"; SOURCE="${POLARIS_SOURCE:-}"
INSTALL_DIR="${POLARIS_INSTALL_DIR:-/opt/polaris}"
ENV_FILE="${POLARIS_ENV_FILE:-/etc/polaris/polaris.env}"
SYSTEMD_DIR="${POLARIS_SYSTEMD_DIR:-/etc/systemd/system}"
COMPOSE_EXTRA="${POLARIS_COMPOSE_EXTRA:-}"
GIT_URL=https://github.com/EgorKhaklin/polaris-id.git
# Docker signs its deb and rpm repositories with DIFFERENT keys (the Rocky 9
# run of this script refused the rpm key against the deb fingerprint, which
# is exactly what verification is for). Both fingerprints are from Docker's docs.
DOCKER_KEY_FPR_DEB=9DC858229FC7DD38854AE2D88D81803C0EBFCD88   # Docker Release (CE deb)
DOCKER_KEY_FPR_RPM=060A61C51B558A7F742B77AAC52FEB6B621E9F35   # Docker Release (CE rpm)

while [ $# -gt 0 ]; do
    case "$1" in
        --domain) DOMAIN="$2"; shift 2 ;;
        --domain=*) DOMAIN="${1#*=}"; shift ;;
        --source) SOURCE="$2"; shift 2 ;;
        --source=*) SOURCE="${1#*=}"; shift ;;
        --stage) STAGE="$2"; shift 2 ;;
        --stage=*) STAGE="${1#*=}"; shift ;;
        --no-start) NO_START=1; shift ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        -h|--help) sed -n '2,45p' "$0"; exit 0 ;;
        *) echo "install: unknown option $1" >&2; exit 2 ;;
    esac
done
case "$STAGE" in packages|app|all) ;; *) echo "install: --stage must be packages|app|all" >&2; exit 2 ;; esac

log()  { printf '\n== %s ==\n' "$*"; }
ok()   { printf '  ok   %s\n' "$*"; }
skip() { printf '  skip %s\n' "$*"; }
die()  { echo "install: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
SELF_ROOT="$(cd -- "${SCRIPT_DIR}/../.." &> /dev/null && pwd)"

# ---------------------------------------------------------------------------
# packages
# ---------------------------------------------------------------------------
detect_family() {
    [ -r /etc/os-release ] || die "cannot read /etc/os-release"
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_ID="${ID:-}"; OS_LIKE="${ID_LIKE:-}"; OS_CODENAME="${VERSION_CODENAME:-}"
    case " $OS_ID $OS_LIKE " in
        *" debian "*|*" ubuntu "*) FAMILY=debian ;;
        *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel ;;
        *) die "unsupported distribution: ID=$OS_ID ID_LIKE=$OS_LIKE (Debian/Ubuntu or RHEL 9 family)" ;;
    esac
}

# A single network fetch is a single point of failure in a stage that otherwise takes
# minutes. 2026-09-20: `curl: (35) OpenSSL SSL_connect: Connection reset by peer in
# connection to download.docker.com:443` failed the Rocky Linux package stage, and the CI job
# with it, on a commit that touched neither this file nor anything that stage runs.
# polaris_web/Dockerfile.caddy and scripts/polaris-tla-drill.sh both retry their fetches for
# the same reason; this one did not.
#
# It weakens nothing. verify_docker_key runs on whatever this returns, so a key fetched on
# the fourth attempt is held to the same pinned fingerprint as one fetched on the first, and
# an empty or partial file fails the -s test and is retried rather than verified.
fetch_retry() {  # $1 = url, $2 = destination; 0 on success, 1 when every attempt failed
    local attempt
    for attempt in 1 2 3 4; do
        rm -f "$2"
        if curl -fsSL --connect-timeout 15 --max-time 120 "$1" -o "$2" && [ -s "$2" ]; then
            return 0
        fi
        rm -f "$2"
        [ "$attempt" = 4 ] && return 1
        echo "  fetch of $1 failed (attempt $attempt); retrying in $((attempt * 5))s" >&2
        sleep $((attempt * 5))
    done
}

verify_docker_key() {  # $1 = armored key file, $2 = expected fingerprint
    have gpg || die "gpg is required to verify Docker's signing key"
    local fpr
    fpr=$(gpg --show-keys --with-colons --with-fingerprint "$1" 2>/dev/null | awk -F: '$1=="fpr" && !seen++ {print $10}')
    [ "$fpr" = "$2" ] || die "Docker signing key fingerprint mismatch: got ${fpr:-<none>}, want $2"
    ok "Docker signing key fingerprint verified ($2)"
}

stage_packages() {
    log "packages"
    if have docker && docker compose version >/dev/null 2>&1; then
        skip "docker + compose plugin already present ($(docker --version | cut -d, -f1))"
    else
        detect_family
        case "$FAMILY" in
            debian)
                export DEBIAN_FRONTEND=noninteractive
                apt-get update -qq
                apt-get install -y -qq ca-certificates curl gnupg git >/dev/null
                install -m 0755 -d /etc/apt/keyrings
                local repo_os="$OS_ID"; [ "$OS_ID" = ubuntu ] || repo_os=debian
                fetch_retry "https://download.docker.com/linux/${repo_os}/gpg" /tmp/docker.asc \
                    || die "could not fetch Docker's signing key for ${repo_os}"
                verify_docker_key /tmp/docker.asc "$DOCKER_KEY_FPR_DEB"
                gpg --dearmor < /tmp/docker.asc > /etc/apt/keyrings/docker.gpg; rm -f /tmp/docker.asc
                chmod a+r /etc/apt/keyrings/docker.gpg
                echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${repo_os} ${OS_CODENAME} stable" \
                    > /etc/apt/sources.list.d/docker.list
                apt-get update -qq
                apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null
                ;;
            rhel)
                # RHEL 9 ships curl-minimal, which conflicts with the full curl
                # package (found by running this in a Rocky 9 container); it
                # already provides the curl binary, so install curl only if absent.
                dnf -y -q install gnupg2 git >/dev/null
                have curl || dnf -y -q install --allowerasing curl >/dev/null
                fetch_retry https://download.docker.com/linux/centos/gpg /tmp/docker.asc \
                    || die "could not fetch Docker's signing key for centos"
                verify_docker_key /tmp/docker.asc "$DOCKER_KEY_FPR_RPM"
                rpm --import /tmp/docker.asc; rm -f /tmp/docker.asc
                cat > /etc/yum.repos.d/docker-ce.repo <<'REPO'
[docker-ce-stable]
name=Docker CE Stable - $basearch
baseurl=https://download.docker.com/linux/centos/$releasever/$basearch/stable
enabled=1
gpgcheck=1
gpgkey=https://download.docker.com/linux/centos/gpg
REPO
                dnf -y -q install docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null
                ;;
        esac
        ok "docker-ce + compose plugin installed from Docker's official repository"
    fi
    if have systemctl && [ -d /run/systemd/system ]; then
        systemctl enable --now docker >/dev/null 2>&1 \
            || die "docker.service could not be enabled and started (systemctl enable --now docker; journalctl -u docker)"
        ok "docker.service enabled and running"
    else
        skip "no systemd here (container?): docker.service not enabled"
    fi
    have git || die "git is required"
    docker compose version >/dev/null 2>&1 || die "docker compose plugin not working after install"
}

# The migrations, then the database objects, against the stack's database; either failing stops the
# install. Until 2026-10-10 both ran inside an && list, which set -e does not stop, so a migration that
# failed went on to the health check and could end in "healthy". The stack's database is initialised
# as production (docker-compose.prod.yml sets POLARIS_ENV=production on postgres), so the object sync
# also raises the notional sample's anonymity floor of one there (scripts/polaris-migrate.sh).
migrate_stack() {
    ( cd "$INSTALL_DIR" && POLARIS_ENV=production bash scripts/polaris-migrate.sh --up --target=docker-stack >/dev/null ) \
        || die "the migrations did not apply (cd $INSTALL_DIR && scripts/polaris-migrate.sh --up --target=docker-stack)"
    ( cd "$INSTALL_DIR" && POLARIS_ENV=production bash scripts/polaris-migrate.sh --sync-objects --target=docker-stack >/dev/null ) \
        || die "the database objects did not sync (cd $INSTALL_DIR && scripts/polaris-migrate.sh --sync-objects --target=docker-stack)"
    ok "migrations applied + DB objects synced"
}

# ---------------------------------------------------------------------------
# app
# ---------------------------------------------------------------------------
# Where the repository comes from when INSTALL_DIR does not hold it yet.
app_source() {
    local src="$SOURCE"
    if [ -z "$src" ] && [ -f "$SELF_ROOT/polaris_web/docker-compose.prod.yml" ]; then src="$SELF_ROOT"; fi
    printf '%s\n' "${src:-$GIT_URL}"
}

stop() { die "stopped, nothing was changed: $*"; }

# What must be so before the first step. ENV_FILE is how a server that has an installation is known: it lies
# outside the folder, so a copy of the folder does not bring it; and stage_app writes it right before the
# secrets, so without it there is no key that this script made, also when a run stops there.
check_before_start() {
    must_see "$ENV_FILE"
    if [ -f "$ENV_FILE" ]; then check_domain; else refuse_copied_secrets; fi
    if [ "$DOMAIN" = "$EXAMPLE_DOMAIN" ]; then
        stop "this run was given $DOMAIN, the example's domain
  Give this server's own domain (POLARIS_DOMAIN or --domain), then run this again."
    fi
}

# What lies in a folder this user may not look into reads as missing: then nothing is concluded from it.
must_see() {  # PATH
    local above
    above=$(dirname "$1")
    while [ ! -e "$above" ]; do above=$(dirname "$above"); done
    [ -x "$above" ] || stop "this user may not look into $above, so it is not known whether $1 is there. Run this again with sudo."
}

# ENV_FILE is not overwritten, so the stack runs with the domain in it, whatever this run was given. It is read
# as systemd reads it: the last line counts, without the blanks around the name and the value and the quotes.
EXAMPLE_DOMAIN=polaris.example.org
check_domain() {
    local has
    [ -r "$ENV_FILE" ] || stop "this user may not read $ENV_FILE. Run this again with sudo."
    has=$(sed -n 's/^[[:space:]]*POLARIS_DOMAIN[[:space:]]*=//p' "$ENV_FILE" | tail -n 1 | sed -e 's/^[[:space:]]*//' \
        -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/")
    if [ "$has" = "$EXAMPLE_DOMAIN" ]; then
        has="has POLARIS_DOMAIN=$has, the example's,"
    elif [ -z "$DOMAIN" ] || [ "$has" = "$DOMAIN" ]; then
        return 0
    elif [ -n "$has" ]; then
        has="has POLARIS_DOMAIN=$has,"
    else
        has="has no POLARIS_DOMAIN,"
    fi
    stop "$ENV_FILE $has and this run was given ${DOMAIN:-none}
  Both must be this server's own domain. Correct the file (sudo -e $ENV_FILE) or the domain you give, then run this again."
}

# The signing key and the session key are one authority's, and a copied folder brings them along:
# polaris-generate-secrets.sh keeps each secret it finds. Only these two names count, also sealed, archived or
# prepared: an operator may put the backup fragment (docs/operator/DR.md) or an old database password
# (docs/operator/OPERATIONS.md) in place first. A clone brings none: git ignores these folders.
refuse_copied_secrets() {
    local folder="$INSTALL_DIR" stores=() name found aside n=1 make way
    must_see "$INSTALL_DIR/polaris_web"
    if [ ! -d "$INSTALL_DIR/polaris_web" ]; then
        folder=$(app_source)
        case "$folder" in *://*) ;; *) must_see "$folder" ;; esac
        if [ ! -d "$folder" ] || [ -d "$folder/.git" ]; then return 0; fi
    fi
    must_see "$folder/polaris_web/secrets"
    for name in secrets secrets.sealed secrets.sealed.prev; do
        if [ -e "$folder/polaris_web/$name" ]; then stores+=("$folder/polaris_web/$name"); fi
    done
    if [ "${#stores[@]}" = 0 ]; then return 0; fi
    found=$(find -L "${stores[@]}" \( -name 'polaris_signing_key*' -o -name 'polaris_secret_key*' \) -type f -size +0c) \
        || stop "the secrets in $folder/polaris_web could not all be looked at; the line above says where. Run this again with sudo."
    if [ -z "$found" ]; then return 0; fi
    found=$(printf '%s\n' "$found" | LC_ALL=C sort)

    way="Start the installer of a clean copy of the source, one without polaris_web/secrets, in place of $folder."
    if [ "$folder" = "$INSTALL_DIR" ]; then
        aside="${INSTALL_DIR%/}.copied"
        while [ -e "$aside" ] || [ -L "$aside" ]; do n=$((n + 1)); aside="${INSTALL_DIR%/}.copied-$n"; done
        printf -v way 'First move this folder away. Do not delete it:\n      sudo mv %q %q\n    %s' "${INSTALL_DIR%/}" "$aside" \
            "Then start the installer of a clean copy of the source, one without polaris_web/secrets."
    fi
    printf -v make 'sudo install -D -m 0600 %q %q' "$folder/deploy/linux/polaris.env.example" "$ENV_FILE"
    stop "this server has no $ENV_FILE, and $folder already holds secrets of an installation, among them ${found%%$'\n'*}
  A new authority makes secrets of its own. $way
  Only if these secrets are this authority's own: put its polaris.env at $ENV_FILE. If it never had that file, make it:
      $make
    Then set POLARIS_DOMAIN and this authority's other settings in it (sudo -e $ENV_FILE), and run this again."
}

stage_app() {
    log "app"
    [ -n "$DOMAIN" ] || die "POLARIS_DOMAIN (or --domain) is required for the app stage"
    have docker && docker compose version >/dev/null 2>&1 || die "docker compose is required (run --stage packages)"

    # 1. The repository at INSTALL_DIR.
    if [ -d "$INSTALL_DIR/polaris_web" ]; then
        skip "$INSTALL_DIR already holds Polaris (upgrades: docs/operator/LINUX-SERVER.md, Upgrade)"
    else
        local src
        src=$(app_source)
        mkdir -p "$(dirname "$INSTALL_DIR")"
        if [ -d "$src" ]; then
            if [ -d "$src/.git" ]; then git clone -q "$src" "$INSTALL_DIR"; else cp -a "$src" "$INSTALL_DIR"; fi
        else
            git clone -q "$src" "$INSTALL_DIR"
        fi
        ok "Polaris installed at $INSTALL_DIR (from $src)"
    fi
    chmod 0755 "$INSTALL_DIR"

    # 2. Prod images (the signing-key generator below uses the built app image).
    if [ "$SKIP_BUILD" = 1 ]; then
        skip "image build (--skip-build)"
    else
        # The host's image tags, which every Polaris build and deploy here shares: one at a time.
        source "$INSTALL_DIR/scripts/polaris-host-lock.sh"
        polaris_host_lock "install.sh"
        ( cd "$INSTALL_DIR/polaris_web" && docker compose -f docker-compose.prod.yml build -q ) \
            || die "the production images did not build (cd $INSTALL_DIR/polaris_web && docker compose -f docker-compose.prod.yml build)"
        ok "production images built"
    fi

    # 3. The EnvironmentFile, before a key is made (check_before_start) and not earlier: it is never overwritten,
    # so a run that stops at the images leaves the domain to the next one.
    if [ -f "$ENV_FILE" ]; then
        skip "$ENV_FILE exists (not overwriting)"
    else
        install -m 0700 -d "$(dirname "$ENV_FILE")"
        ( umask 0077 && sed -e "s|^POLARIS_DOMAIN=.*|POLARIS_DOMAIN=${DOMAIN}|" \
              -e "s|^POLARIS_COMPOSE_EXTRA=.*|POLARIS_COMPOSE_EXTRA=${COMPOSE_EXTRA}|" \
              "$INSTALL_DIR/deploy/linux/polaris.env.example" > "$ENV_FILE" )
        ok "$ENV_FILE written (POLARIS_DOMAIN=$DOMAIN)"
    fi

    # 4. Secrets (if-missing; 0700 dir, file modes chosen by the generator). Each step here stops the
    # install when it fails: inside an && list, as until 2026-10-10, set -e does not.
    local key_note="the signing key was made now"
    if [ -s "$INSTALL_DIR/polaris_web/secrets/polaris_signing_key" ]; then
        key_note="the signing key was found there, not made now"
    fi
    ( cd "$INSTALL_DIR" && bash scripts/polaris-generate-secrets.sh >/dev/null ) \
        || die "the secrets were not generated (cd $INSTALL_DIR && bash scripts/polaris-generate-secrets.sh)"
    [ -s "$INSTALL_DIR/polaris_web/secrets/polaris_signing_key" ] || key_note="there is no signing key there yet"
    ok "secrets present under polaris_web/secrets/; $key_note"

    # 5. systemd units, rendered with the real paths.
    install -m 0755 -d "$SYSTEMD_DIR"
    local u
    for u in polaris.service polaris-backup.service polaris-backup.timer polaris-backup-verify.service polaris-backup-verify.timer polaris-restore-verify.service polaris-restore-verify.timer polaris-dr-drill.service polaris-dr-drill.timer polaris-partition-maintenance.service polaris-partition-maintenance.timer; do
        sed -e "s|__INSTALL_DIR__|${INSTALL_DIR}|g" -e "s|__ENV_FILE__|${ENV_FILE}|g" \
            "$INSTALL_DIR/deploy/linux/$u" > "$SYSTEMD_DIR/$u"
        chmod 0644 "$SYSTEMD_DIR/$u"
    done
    install -m 0750 -d /var/backups/polaris 2>/dev/null || true
    ok "units installed in $SYSTEMD_DIR (polaris, polaris-backup daily, polaris-backup-verify and polaris-restore-verify weekly, polaris-dr-drill and polaris-partition-maintenance monthly)"
    if have systemctl && [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        systemctl enable polaris.service polaris-backup.timer polaris-backup-verify.timer polaris-restore-verify.timer polaris-dr-drill.timer polaris-partition-maintenance.timer >/dev/null 2>&1
        systemctl start polaris-backup.timer polaris-backup-verify.timer polaris-restore-verify.timer polaris-dr-drill.timer polaris-partition-maintenance.timer
        ok "polaris.service enabled at boot; backup, verification, DR-drill and partition-maintenance timers running"
    else
        skip "no systemd here: units rendered, not enabled"
        [ "$NO_START" = 1 ] || die "cannot start the stack without systemd (use --no-start to render only)"
    fi
    [ "$NO_START" = 1 ] && { skip "stack start (--no-start)"; return 0; }

    # 6. Start, migrate/sync, and prove the TLS edge serves and the app is healthy. The unit takes the host's image lock in a
    # process of its own, so this run gives back the one it built under first.
    if declare -F polaris_host_release >/dev/null; then polaris_host_release; fi
    if ! systemctl start polaris.service; then
        # The one line systemd prints is never the cause; show the journal and the
        # compose state so a CI failure is diagnosable from the log (v9.184).
        echo "== journalctl -u polaris.service (last 60 lines) ==" >&2
        journalctl -u polaris.service -n 60 --no-pager >&2 || true
        echo "== docker compose ps -a ==" >&2
        ( cd "$INSTALL_DIR/polaris_web" && docker compose -f docker-compose.prod.yml $COMPOSE_EXTRA ps -a ) >&2 || true
        for c in $(docker ps -aq --filter "name=polaris-" 2>/dev/null); do
            echo "== docker logs $(docker inspect --format '{{.Name}}' "$c") (tail) ==" >&2
            docker logs --tail 25 "$c" >&2 2>&1 || true
        done
        die "polaris.service failed to start"
    fi
    ok "polaris.service started (compose up)"
    migrate_stack
    # The edge refuses the health answers to a client outside POLARIS_METRICS_ALLOW, so the public
    # assertion asks a route meant to be public, and the components are read at the app's own address.
    local url curlk=""
    if [ -n "$COMPOSE_EXTRA" ]; then url="https://localhost:8443/.well-known/security.txt"; curlk="-k"; else url="https://${DOMAIN}/.well-known/security.txt"; fi
    local i code app body
    for i in $(seq 1 90); do
        code=$(curl -s $curlk -o /dev/null -w '%{http_code}' "$url" || true)
        app=$(docker exec polaris-app curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/api/health 2>/dev/null || true)
        [ "$code" = 200 ] && [ "$app" = 200 ] && break
        sleep 4
    done
    [ "$code" = 200 ] || { ( cd "$INSTALL_DIR/polaris_web" && docker compose -f docker-compose.prod.yml $COMPOSE_EXTRA ps ) >&2; die "the stack did not serve $url through the TLS edge (last HTTP $code)"; }
    [ "$app" = 200 ] || { ( cd "$INSTALL_DIR/polaris_web" && docker compose -f docker-compose.prod.yml $COMPOSE_EXTRA ps ) >&2; die "/api/health at the app's own address answered ${app:-nothing}, not 200"; }
    body=$(docker exec polaris-app curl -s http://localhost:8000/api/health)
    printf '%s' "$body" | python3 -c "import sys,json; d=json.load(sys.stdin); c=d['checks']; bad=[k for k in ('database','redis','zk_binary') if c[k]['status']!='healthy']; assert not bad, 'unhealthy: %s' % bad; print('  checks:', {k: v.get('status') for k, v in c.items()})" \
        || die "/api/health reports unhealthy components"
    ok "the TLS edge serves $url; /api/health healthy at the app's own address"
    printf '\n  Polaris is running under systemd.\n    systemctl status polaris      journalctl -u polaris\n    upgrades: docs/operator/LINUX-SERVER.md, Upgrade (in %s)\n    hardening: docs/operator/HARDENING.md\n\n' "$INSTALL_DIR"
    # Lab record 017 (gate row OP-2): the two steps a working install still needs, named exactly. The
    # key step is the authority's act, so the install never takes it: it says the one command.
    printf '  Next, once (docs/operator/LINUX-SERVER.md, "After the install"):\n'
    printf '    1. the first administrator:\n'
    printf '         cd %s && sudo scripts/polaris-create-operator.sh --username NAME --role admin \\\n' "$INSTALL_DIR"
    printf '           --password-file FILE --reason "the first administrator of this install" --target=docker-stack\n'
    printf '    2. register the signing key this install signs with, for each authority that issues (1 in\n'
    printf '       the notional data); until then every relying party refuses its credentials:\n'
    printf '         cd %s && sudo scripts/polaris-key-event.sh register 1 --current\n' "$INSTALL_DIR"
    printf '    Relying parties are registered with scripts/polaris-rp-register.sh, and the one-time code a\n'
    printf '    holder registers their key with is made at the counter by scripts/polaris-registration-code.sh.\n\n'
}

case "$STAGE" in app|all) check_before_start ;; esac
case "$STAGE" in
    packages) stage_packages ;;
    app)      stage_app ;;
    all)      stage_packages; stage_app ;;
esac
