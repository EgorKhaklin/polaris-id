#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# OID4VCgo's own OpenID4VP wallet harness presents an x5c-signed SD-JWT VC to polaris-oid4vp,
# then three controls.
#
# The wallet is cmd/conformance-wallet-vp from OID4VCgo, the binary its author certified with
# against the OpenID Foundation's wallet test plan. It is built here, at a release this script
# lists with its checksum, inside the official Go image, and run in a container given no trust for the
# verifier's TLS listener: keygen's listener certificate is self-signed, and the wallet presents
# without it (measured 2026-09-30), so it does not validate it; from v0.22.0 it says so when it
# starts. It issues its own fixture credential with an x5c chain under a CA this script
# generates, and polaris-oid4vp is told to trust that CA (--issuer-trust-anchor).
#
#   lab/interop/oid4vcgo/run.sh                                  # OID4VCgo v0.12.0
#   OID4VCGO_VERSION=v0.100.0 lab/interop/oid4vcgo/run.sh        # also checks the verifier's chain
#   OID4VCGO_BIN=/path/to/conformance-wallet-vp lab/interop/oid4vcgo/run.sh   # a prebuilt binary
#   OID4VCGO_SRC=/path/to/a/checkout lab/interop/oid4vcgo/run.sh  # built from that module
#
# Exits 0 only if the genuine presentation is accepted AND every control is refused.
set -euo pipefail
# A run that stops before its last line fails, whatever its EXIT trap's last command returns:
# after a set -u failure, bash 3.2 (macOS /bin/bash) exits with the trap's own status, and $? in
# the trap is already 0. Every trap below hands its status to exit_trap.
finished=0
exit_trap() {  # $1 the run's exit status: kept, unless the run stopped early with 0
  local rc="$1"
  if [ "$finished" != 1 ] && [ "$rc" = 0 ]; then rc=1; fi
  exit "$rc"
}

VERSION="${OID4VCGO_VERSION:-v0.12.0}"
# A wallet before its release: OID4VCGO_BIN, a prebuilt binary run as is, or OID4VCGO_SRC, a
# checkout built here. Either replaces the version; both at once, or one that is not what it
# names, stops the run before anything is built.
WALLET_BIN="${OID4VCGO_BIN:-}"
WALLET_SRC="${OID4VCGO_SRC:-}"
if [ -n "$WALLET_BIN" ] && [ -n "$WALLET_SRC" ]; then
  echo "OID4VCGO_BIN and OID4VCGO_SRC are both set; set one, so the run tests one wallet" >&2
  exit 2
fi
if [ -n "$WALLET_BIN" ]; then
  [ -f "$WALLET_BIN" ] || { echo "OID4VCGO_BIN=$WALLET_BIN: no such file" >&2; exit 2; }
  [ -x "$WALLET_BIN" ] || { echo "OID4VCGO_BIN=$WALLET_BIN: not executable" >&2; exit 2; }
  WALLET_BIN="$(cd "$(dirname "$WALLET_BIN")" && pwd)/$(basename "$WALLET_BIN")"
elif [ -n "$WALLET_SRC" ]; then
  [ -f "$WALLET_SRC/go.mod" ] || { echo "OID4VCGO_SRC=$WALLET_SRC: not a Go module (no go.mod)" >&2; exit 2; }
  [ -d "$WALLET_SRC/cmd/conformance-wallet-vp" ] || {
    echo "OID4VCGO_SRC=$WALLET_SRC: no cmd/conformance-wallet-vp in it" >&2; exit 2; }
  WALLET_SRC="$(cd "$WALLET_SRC" && pwd)"
fi
# The releases this walk installs: version, module path, and the two lines sum.golang.org records
# for it (read 2026-12-10, log records 65008195 and 73210094). v0.12.0 is the release the OpenID
# Foundation lists, under the path it was published at; from v0.99.0 the module's path is
# go.idfoundry.dev/oid4vcgo. Any other version or a branch is refused before anything is
# fetched, and the download's own checksums must equal these before the wallet is built.
#
# One exception, for OID4VCgo's own CI, which runs this script with OID4VCGO_VERSION=latest to test
# its newest release: `latest` is read from the Go module proxy at go.idfoundry.dev/oid4vcgo only
# (the module path is fixed, never read from the answer), and is used only when the proxy names the project's own repository,
# https://gitlab.com/idfoundry/oid4vcgo.git, and a plain vX.Y.Z. A version so resolved that the
# table does not list is said to be unlisted, and the checksum database alone checks it.
LATEST_ORIGIN=https://gitlab.com/idfoundry/oid4vcgo.git
UNLISTED=""
if [ -z "$WALLET_BIN$WALLET_SRC" ] && [ "$VERSION" = latest ]; then
  latest=$(curl -fsSL https://proxy.golang.org/go.idfoundry.dev/oid4vcgo/@latest) || {
    echo "OID4VCGO_VERSION=latest: the Go module proxy's latest for go.idfoundry.dev/oid4vcgo could not be read" >&2
    exit 2; }
  # The answer is read as JSON, as Go reads it: Version at the top level, VCS and URL inside the
  # top-level Origin. A value that is not a string, or holds a separator or whitespace, reads empty.
  parsed=$(printf '%s' "$latest" | python3 -I -c '
import json, sys
try:
    d = json.loads(sys.stdin.read())
except ValueError:
    d = None
d = d if isinstance(d, dict) else {}
o = d.get("Origin") if isinstance(d.get("Origin"), dict) else {}
def s(x):
    return x if isinstance(x, str) and x.isprintable() and not any(c.isspace() or c == "|" for c in x) and x else ""
print("%s|%s|%s" % (s(d.get("Version")), s(o.get("VCS")), s(o.get("URL"))))') || parsed=""
  IFS='|' read -r resolved vcs origin <<<"$parsed" || true
  if [ "$vcs" != git ] || [ "$origin" != "$LATEST_ORIGIN" ] || ! [[ "$resolved" =~ ^v[0-9]+[.][0-9]+[.][0-9]+$ ]]; then
    echo "OID4VCGO_VERSION=latest: the proxy names version '$resolved' from $vcs '$origin', not a release from $LATEST_ORIGIN" >&2
    exit 2
  fi
  VERSION="$resolved" UNLISTED="$resolved"
fi
RELEASES='v0.12.0 github.com/idfoundry/oid4vcgo h1:0S48shym0HCNkh95aBA9W+v3r5daoOVG858PX3B7RrQ= h1:owtYyCKR0Wo0KgGkgeljY5F1u1P50/dpadwlFCRe9bk=
v0.100.0 go.idfoundry.dev/oid4vcgo h1:206f6Pb/H3B1vdtJGCK7SxHDDyBPBQ7GnPVKdks7LO8= h1:QMylf2Q/BYBqc69cnG55SI+DnNpYlm5sQsfoTy3IUdg='
MODULE="" SUM="" GOMOD_SUM=""
# A `latest` is a release at go.idfoundry.dev/oid4vcgo, so it takes only a row at that path.
while read -r v m s g; do
  if [ "$v" = "$VERSION" ] && { [ -z "$UNLISTED" ] || [ "$m" = go.idfoundry.dev/oid4vcgo ]; }; then
    MODULE="$m" SUM="$s" GOMOD_SUM="$g"
  fi
done <<EOF
$RELEASES
EOF
if [ -n "$UNLISTED" ] && [ -z "$MODULE" ]; then
  MODULE=go.idfoundry.dev/oid4vcgo
  echo "unlisted version $UNLISTED, resolved from latest; sum.golang.org alone checks it"
elif [ -n "$UNLISTED" ]; then
  echo "listed version $UNLISTED, resolved from latest; its checksums are compared with the table's"
  UNLISTED=""
fi
if [ -z "$WALLET_BIN$WALLET_SRC" ] && [ -z "$MODULE" ]; then
  echo "OID4VCGO_VERSION=$VERSION: name a release this walk lists (v0.12.0 or v0.100.0)" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
# A clone's own package is the default, so a run tests the tree; POLARIS_OID4VP overrides it, and
# --issuer-trust-anchor, which the run needs, is in every published release from 1.0.0rc8.
PKG="${POLARIS_OID4VP:-$HERE/../../../packages/polaris-oid4vp}"
# The images the wallet is built and run in, pinned by digest so a run is the run that was reviewed
# (read from Docker Hub's manifest index: golang:1.26 on 2026-11-16, Go 1.26.11; alpine:3.20 on
# 2026-10-11).
GO_IMAGE="golang:1.26@sha256:f6946db66567acc1497655237e58f06ec3a57478a5e0d67fca29d2ffcf2ea136"
ALPINE_IMAGE="alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
PORT="${PORT:-9443}"
WALLET_PORT="${WALLET_PORT:-8443}"
WORK="${WORK:-$(mktemp -d)}"
PY="${PYTHON:-python3}"
ADD_HOST=()
[ "$(uname)" = Linux ] && ADD_HOST=(--add-host host.docker.internal:host-gateway)

for p in "$PORT" "$WALLET_PORT"; do
  if lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "port $p is in use; set PORT / WALLET_PORT" >&2
    exit 2
  fi
done

echo "work dir   $WORK"
if [ -n "$WALLET_BIN" ]; then
  echo "wallet     binary $WALLET_BIN, sha256 $( (sha256sum "$WALLET_BIN" 2>/dev/null || shasum -a 256 "$WALLET_BIN") | cut -d' ' -f1)"
elif [ -n "$WALLET_SRC" ]; then
  SRC_COMMIT="$(git -C "$WALLET_SRC" rev-parse HEAD 2>/dev/null || echo "not a git checkout")"
  [ -n "$(git -C "$WALLET_SRC" status --porcelain 2>/dev/null || true)" ] && SRC_COMMIT="$SRC_COMMIT, with uncommitted changes"
  echo "wallet     source $WALLET_SRC, commit $SRC_COMMIT, cmd/conformance-wallet-vp built with go build"
else
  echo "wallet     $MODULE $VERSION, cmd/conformance-wallet-vp"
fi
echo "verifier   $PKG, built as a wheel; its dependencies by hash"
mkdir -p "$WORK" && cd "$WORK"
# Everything the run writes by name (the venv, the wheel, the wallet, config.json, pki, the logs
# and pages) goes in a directory made for this run, so nothing an earlier run (or the caller) left
# at those names in WORK is run, installed or written through.
RUN=$(mktemp -d "$WORK/run.XXXXXX") || exit 2
cd "$RUN" || exit 2
V="$RUN/venv"
"$PY" -m venv "$V"
# Every third-party package by hash (../requirements.txt); then polaris-oid4vp itself, built from
# $PKG with nothing else fetched and installed as that one wheel. A release from PyPI arrives as
# its published wheel and builds nothing; a path is built here, with the build backend by hash
# (../requirements-build.txt), whose setuptools supports Python 3.10 or newer.
"$V/bin/pip" install -q --require-hashes -r "$HERE/../requirements.txt"
if [ -e "$PKG" ]; then
  "$V/bin/python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' || {
    echo "building $PKG from the tree needs Python 3.10 or newer; set PYTHON to one, or set" >&2
    echo "POLARIS_OID4VP to a release on PyPI, which installs its wheel on any supported Python" >&2
    exit 2
  }
  "$V/bin/pip" install -q --require-hashes -r "$HERE/../requirements-build.txt"
fi
"$V/bin/pip" wheel -q --pre --no-deps --no-build-isolation -w "$RUN/wheel" "$PKG"
"$V/bin/pip" install -q --no-deps "$RUN"/wheel/*.whl
echo "installed  polaris-oid4vp $("$V/bin/python" -c 'import importlib.metadata as m; print(m.version("polaris-oid4vp"))')"
"$V/bin/polaris-oid4vp" serve --help | grep -- --issuer-trust-anchor >/dev/null || {
  echo "this polaris-oid4vp has no --issuer-trust-anchor; set POLARIS_OID4VP to one that does" >&2
  exit 2
}
RESULT_HELP="$("$V/bin/polaris-oid4vp" serve --help 2>&1)" || { echo "polaris-oid4vp serve --help failed: $RESULT_HELP" >&2; exit 2; }
case "$RESULT_HELP" in  # captured: grep -q at the end of a pipe can trip pipefail
  *--result*) ;;
  *) echo "this walk reads the verifier's verdict from serve --result, which polaris-oid4vp 1.1.0 and later have; set POLARIS_OID4VP to such a release" >&2; exit 2 ;;
esac

# The wallet, built at exactly $VERSION for the container's own architecture inside the official
# Go image. `go install pkg@version` pins the module version with no go.mod of our own. The module
# is read from the Go module proxy only (GOPROXY without `direct`), the checksum database stays on,
# and `go mod download` must report the two checksums listed above before `go install` runs. Both
# share one module cache, fresh for each run, so the install builds the download that was checked.
# GOTOOLCHAIN=auto: a release needing a newer Go than a cached image holds (v0.39.0: 1.26.9) fetches it.
# OID4VCGO_BIN is copied in as is; it runs in alpine, so it must be a static Linux binary.
# OID4VCGO_SRC is built the same way from the checkout, mounted read-only; -buildvcs=false, since
# git in the container refuses a checkout another user owns (its commit is printed above).
# The Go containers write to an empty out directory of their own, never to WORK. The wallet is
# copied out of it, not moved: under rootful Docker on Linux the container's output is root's, and
# start_wallet's chmod by the runner's user would be refused on a file it does not own.
if [ -n "$WALLET_BIN" ]; then
  cp "$WALLET_BIN" "$RUN/wallet"
elif [ -n "$WALLET_SRC" ]; then
  OUT=$(mktemp -d "$WORK/out.XXXXXX") || exit 2
  docker run --rm -v "$WALLET_SRC:/src:ro" -v "$OUT:/out" -w /src -e CGO_ENABLED=0 -e GOTOOLCHAIN=auto \
    "$GO_IMAGE" go build -buildvcs=false -o /out/conformance-wallet-vp ./cmd/conformance-wallet-vp
  install -m 0755 "$OUT/conformance-wallet-vp" "$RUN/wallet" || exit 2
else
  # A fresh module cache for each run: the checksum covers the module's zip, not a tree already
  # extracted in a cache, so a cache an earlier run left in WORK is never read.
  MODCACHE=$(mktemp -d "$WORK/gomodcache.XXXXXX") || exit 2
  GO_ENV=(-v "$MODCACHE:/go/pkg/mod" -e CGO_ENABLED=0 -e GOTOOLCHAIN=auto
          -e GOPROXY=https://proxy.golang.org -e GOSUMDB=sum.golang.org
          -e "GOFLAGS=-mod=readonly -modcacherw")
  docker run --rm "${GO_ENV[@]}" "$GO_IMAGE" go mod download -json "$MODULE@$VERSION" > "$RUN/download.json"
  got_sum=$(sed -n 's/^[[:space:]]*"Sum": "\(.*\)",*$/\1/p' "$RUN/download.json")
  got_gomod=$(sed -n 's/^[[:space:]]*"GoModSum": "\(.*\)",*$/\1/p' "$RUN/download.json")
  if [ -z "$UNLISTED" ] && { [ "$got_sum" != "$SUM" ] || [ "$got_gomod" != "$GOMOD_SUM" ]; }; then
    echo "$MODULE@$VERSION: the download's checksums ($got_sum, $got_gomod) are not the ones listed ($SUM, $GOMOD_SUM)" >&2
    exit 2
  fi
  OUT=$(mktemp -d "$WORK/out.XXXXXX") || exit 2
  docker run --rm -v "$OUT:/out" -e GOBIN=/out "${GO_ENV[@]}" "$GO_IMAGE" \
    go install "$MODULE/cmd/conformance-wallet-vp@$VERSION"
  install -m 0755 "$OUT/conformance-wallet-vp" "$RUN/wallet" || exit 2
fi

"$V/bin/python" "$HERE/setup_pki.py" "$RUN" >/dev/null
"$V/bin/polaris-oid4vp" keygen --out pki --host host.docker.internal --port "$PORT" >/dev/null

# From v0.22.0 the wallet checks the request object's x5c leaf against `verifier_trust_anchors_pem`
# (OpenID4VP 5.9.3, HAIP 5), added after our report (idfoundry/oid4vcgo#312, #314). From that
# version on it is told to trust keygen's CA, the anchor HAIP keeps out of the chain, and control
# (d) tells it an unrelated one instead.
# A binary or a checkout is taken as v0.22.0 or newer: it is tested before its release.
CHECKS_VERIFIER=1
[ -n "$WALLET_BIN$WALLET_SRC" ] || CHECKS_VERIFIER=$("$V/bin/python" -c 'import sys; v = tuple(int(x) for x in sys.argv[1].lstrip("v").split(".")); print(int(v >= (0, 22, 0)))' "$VERSION")
set_verifier_anchor() {  # $1 the CA the wallet trusts for the verifier's request object
  "$V/bin/python" - "$1" <<'EOF'
import json, pathlib, sys
cfg = pathlib.Path("config.json")
c = json.loads(cfg.read_text())
c["verifier_trust_anchors_pem"] = pathlib.Path(sys.argv[1]).read_text()
cfg.write_text(json.dumps(c, indent=2))
EOF
}
[ "$CHECKS_VERIFIER" = 1 ] && set_verifier_anchor pki/anchor.pem

VERIFIER_PID=""
stop_verifier() {
  if [ -n "$VERIFIER_PID" ]; then
    kill "$VERIFIER_PID" 2>/dev/null || true
    wait "$VERIFIER_PID" 2>/dev/null || true
    VERIFIER_PID=""
  fi
}
stop_all() { stop_verifier; docker rm -f polaris-oid4vcgo-wallet >/dev/null 2>&1 || true; }
trap 'exit_rc=$?; stop_all; exit_trap "$exit_rc"' EXIT

start_verifier() {  # $1 issuer trust anchor, $2 log file
  PYTHONUNBUFFERED=1 "$V/bin/polaris-oid4vp" serve --pki pki --host host.docker.internal \
    --bind 0.0.0.0 --port "$PORT" --issuer-trust-anchor "$1" --once \
    --result "${2%.log}.result.json" > "$2" 2> "${2%.log}.err" &
  VERIFIER_PID=$!
  for _ in $(seq 1 40); do grep -q 'state=' "$2" 2>/dev/null && return 0; sleep 0.25; done
  echo "verifier did not start; see $RUN/$2 and $RUN/${2%.log}.err" >&2
  exit 2
}

# The wallet's container gets the wallet and its config, read-only, and nothing else of the run's
# directory (which holds the venv the host runs next), with a read-only root, no capabilities, no
# new privileges and a user other than root. That user is not the one that wrote the files, so each
# start makes them readable to it whatever the umask (config.json 0644, the wallet 0755; the
# directory itself stays the host user's own).
start_wallet() {
  docker rm -f polaris-oid4vcgo-wallet >/dev/null 2>&1 || true
  chmod 0644 "$RUN/config.json" && chmod 0755 "$RUN/wallet" || exit 2
  docker run -d --name polaris-oid4vcgo-wallet ${ADD_HOST[@]+"${ADD_HOST[@]}"} -p "127.0.0.1:$WALLET_PORT:8443" \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 \
    -v "$RUN/wallet:/w/wallet:ro" -v "$RUN/config.json:/w/config.json:ro" \
    "$ALPINE_IMAGE" /w/wallet -config /w/config.json >/dev/null
  for _ in $(seq 1 40); do docker logs polaris-oid4vcgo-wallet 2>&1 | grep "listening" >/dev/null && break; sleep 0.25; done
}
start_wallet
docker logs polaris-oid4vcgo-wallet 2>&1 | grep -i "warning" | sed 's/^/wallet says  /' || true

authorize() {  # $1 log to read the request from, $2 optional client_id, $3 output file
  local q
  q=$("$V/bin/python" - "$1" "${2:-}" <<'EOF'
import re, sys, urllib.parse
log = open(sys.argv[1]).read()
cid = sys.argv[2] or re.search(r"x509_hash:[A-Za-z0-9_-]+", log).group(0)
ruri = re.findall(r"https://\S+request\.jwt\?state=[A-Za-z0-9_-]+", log)[-1]
print(urllib.parse.urlencode({"client_id": cid, "request_uri": ruri}))
EOF
)
  curl -sk -o "$3" -w "%{http_code}" "https://localhost:$WALLET_PORT/authorize?$q" || true
}

fail=0
verdict() {  # $1 label, $2 the --result file, $3 a Python expression over doc that must be True
  if "$V/bin/python" - "$2" "$3" <<'EOF'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except (OSError, ValueError) as e:
    sys.exit("cannot read %s: %s" % (sys.argv[1], e))
sys.exit(0 if eval(sys.argv[2], {}, {"doc": doc}) is True else "doc is %s" % json.dumps(doc, sort_keys=True))
EOF
  then echo "  ok    $1"; else echo "  FAIL  $1 ($2: see above)"; fail=1; fi
}
expect() {  # $1 label, $2 file, $3 pattern
  if grep -qE "$3" "$2"; then echo "  ok    $1"; else echo "  FAIL  $1 (no /$3/ in $2)"; fail=1; fi
}

echo "== genuine presentation"
start_verifier issuer-ca.pem verifier.log
authorize verifier.log "" wallet.html >/dev/null
expect "the wallet reports it presented" wallet.html 'Presented'
verdict "the verifier accepted it" verifier.result.json 'doc["outcome"] == "accepted" and doc["response"]["status_code"] == 200'
grep -E '<- 200 authentic' verifier.log | sed 's/^/        /'

echo "== control (b): the same request again, after it was answered"
authorize verifier.log "" replay.html >/dev/null
expect "refused at the request stage" replay.html 'no such outstanding request'
stop_verifier

echo "== control (c): a launch whose client_id is not the signed request's"
start_verifier other-ca.pem verifier-other.log
authorize verifier-other.log x509_hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA mismatch.html >/dev/null
expect "the wallet refused the request" mismatch.html 'does not match'

echo "== control (a): the verifier trusts an unrelated CA"
authorize verifier-other.log "" other.html >/dev/null
expect "the wallet was told only that it was not accepted" other.html 'not accepted'
verdict "the verifier refused the issuer's chain" verifier-other.result.json 'doc["outcome"] == "refused" and doc["check"] == "issuer_key" and doc["response"]["status_code"] == 400'

if [ "$CHECKS_VERIFIER" = 1 ]; then
  echo "== control (d): the wallet trusts an unrelated CA for the verifier"
  stop_verifier
  set_verifier_anchor other-ca.pem
  start_wallet
  start_verifier issuer-ca.pem verifier-untrusted.log
  authorize verifier-untrusted.log "" untrusted.html >/dev/null
  echo "        wallet answered: $(head -c 300 untrusted.html | tr -s '\n' ' ')"
  verdict "the wallet presented nothing to a verifier outside its anchors" verifier-untrusted.result.json 'doc["outcome"] == "nothing_received" and doc["responses"] == 0'
fi

[ "$fail" -eq 0 ] && echo "RESULT: accepted, and every control refused" || echo "RESULT: FAILED"
finished=1
exit "$fail"
