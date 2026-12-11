#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# A wallet on vck (A-SIT Plus) presents an SD-JWT VC that vck issued to the PUBLISHED
# polaris-oid4vp, then three controls.
#
# The wallet (wallet/) is a small Kotlin program on at.asitplus.wallet:vck-openid-ktor. vck's
# IssuerAgent signs the credential, bound to a holder key made here; vck's OpenID4VP wallet
# resolves the request (x509_hash, the signed request object fetched by POST with wallet metadata
# and a wallet nonce), builds the presentation and dispatches the encrypted direct_post.jwt
# response. The verifier is the only Polaris software in the exchange. The wallet is compiled and
# run in a JDK image pinned by digest, with every dependency checked against
# wallet/gradle/verification-metadata.xml.
#
#   lab/interop/vck/run.sh                                     # the newest polaris-oid4vp
#   POLARIS_OID4VP=polaris-oid4vp==1.2.0 lab/interop/vck/run.sh
#
# Exits 0 only if the presentation is accepted AND every control is refused where it should be.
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

IMAGE="${JDK_IMAGE:-gradle:8.14.3-jdk21@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7}"
PKG="${POLARIS_OID4VP:-polaris-oid4vp}"
PORT="${PORT:-9444}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$(mktemp -d)}"
PY="${PYTHON:-python3}"
ADD_HOST=()
[ "$(uname)" = Linux ] && ADD_HOST=(--add-host host.docker.internal:host-gateway)

command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "the wallet runs in a JDK image: start Docker" >&2; exit 2; }
if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "port $PORT is in use; set PORT (keygen writes it into the certificate)" >&2
  exit 2
fi

echo "work dir   $WORK"
echo "wallet     vck-openid-ktor (wallet/build.gradle.kts), in $IMAGE"
echo "verifier   pip install --pre $PKG"
mkdir -p "$WORK" && cd "$WORK"
RUN=$(mktemp -d "$WORK/run.XXXXXX") || exit 2  # what the wallet's containers are given, copied here
"$PY" -m venv venv
venv/bin/pip install -q --require-hashes -r "$HERE/../requirements.txt"
if [ -e "$PKG" ]; then
  venv/bin/python -c 'import sys; sys.exit(sys.version_info < (3, 10))' || {
    echo "building $PKG from the tree needs Python 3.10 or newer; set PYTHON to one" >&2; exit 2; }
  venv/bin/pip install -q --require-hashes -r "$HERE/../requirements-build.txt"
fi
venv/bin/pip wheel -q --pre --no-deps --no-build-isolation -w wheel "$PKG"
venv/bin/pip install -q --no-deps wheel/*.whl
echo "installed  polaris-oid4vp $(venv/bin/python -c 'import importlib.metadata as m; print(m.version("polaris-oid4vp"))')"
RESULT_HELP="$(venv/bin/polaris-oid4vp serve --help 2>&1)" || { echo "polaris-oid4vp serve --help failed: $RESULT_HELP" >&2; exit 2; }
case "$RESULT_HELP" in  # captured: grep -q at the end of a pipe can trip pipefail
  *--result*) ;;
  *) echo "this walk reads the verifier's verdict from serve --result, which polaris-oid4vp 1.1.0 and later have; set POLARIS_OID4VP to such a release" >&2; exit 2 ;;
esac

# The wallet, built once into a copy of wallet/ so the tree stays clean; Gradle's own cache is a
# named volume so a second run does not download again.
rm -rf wallet && cp -R "$HERE/wallet" wallet
# The build mounts the wallet's own directory and the Gradle cache, never WORK. It runs as the
# image's root (the cache volume and the copy are written by it) and drops every capability but DAC_OVERRIDE (root writes directories the host user owns, which Linux refuses it otherwise); it cannot gain more.
docker run --rm --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges -v "$WORK/wallet":/w -w /w -v polaris-gradle-cache:/home/gradle/.gradle "$IMAGE" \
  gradle --no-daemon -q installDist >/dev/null
echo "built      $(ls wallet/build/install/*/lib/vck-openid-ktor-*.jar | xargs -n1 basename)"

venv/bin/polaris-oid4vp keygen --out pki --host host.docker.internal --port "$PORT" >/dev/null
venv/bin/polaris-oid4vp keygen --out other-pki --host host.docker.internal --port "$PORT" >/dev/null
venv/bin/python - <<'EOF'
import base64, json
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
pem = lambda k: k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
b = lambda i: base64.urlsafe_b64encode(i.to_bytes(32, "big")).decode().rstrip("=")
jwk = lambda n: {"kty": "EC", "crv": "P-256", "x": b(n.x), "y": b(n.y), "kid": "vck-issuer"}
holder, issuer, other = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
open("holder-key.pem", "wb").write(pem(holder))
open("issuer-key.pem", "wb").write(pem(issuer))
json.dump([jwk(issuer.public_key().public_numbers())], open("issuer-jwks.json", "w"))
# Control (a): a different key. vck names its key by an embedded JWK, which the verifier ignores:
# it tries the keys it was given, and only the signature can tell this one apart.
json.dump([jwk(other.public_key().public_numbers())], open("issuer-jwks-other.json", "w"))
EOF
# Both of the wallet's containers get the wallet's install directory read-only, with a read-only
# root, no capabilities, no new privileges and a user other than root. The issuing one gets the
# two keys it signs and binds with (copies in RUN, read-only) and one empty directory to write the
# credential into (OUT, the only writable mount); the host copies the credential out of it.
OUT=$(mktemp -d "$RUN/out.XXXXXX") || exit 2
chmod 0777 "$OUT"
install -m 0644 issuer-key.pem "$RUN/issuer-key.pem"
install -m 0644 holder-key.pem "$RUN/holder-key.pem"
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 \
  -v "$WORK/wallet/build/install/polaris-vck-wallet:/w:ro" -v "$RUN/issuer-key.pem:/in/issuer-key.pem:ro" \
  -v "$RUN/holder-key.pem:/in/holder-key.pem:ro" -v "$OUT:/out" "$IMAGE" \
  /w/bin/polaris-vck-wallet issue /in/issuer-key.pem vck-issuer /in/holder-key.pem /out/credential.txt
install -m 0644 "$OUT/credential.txt" credential.txt || exit 2
install -m 0644 credential.txt "$RUN/credential.txt"
install -m 0644 pki/tls.pem "$RUN/tls.pem"

VERIFIER_PID=""
stop_verifier() {
  if [ -n "$VERIFIER_PID" ]; then
    kill "$VERIFIER_PID" 2>/dev/null || true
    wait "$VERIFIER_PID" 2>/dev/null || true
    VERIFIER_PID=""
  fi
}
trap 'exit_rc=$?; stop_verifier; exit_trap "$exit_rc"' EXIT

start_verifier() {  # $1 issuer JWKS, $2 log
  PYTHONUNBUFFERED=1 venv/bin/polaris-oid4vp serve --pki pki --host host.docker.internal \
    --bind 0.0.0.0 --port "$PORT" --issuer-jwks "$1" --once \
    --result "${2%.log}.result.json" > "$2" 2> "${2%.log}.err" &
  VERIFIER_PID=$!
  for _ in $(seq 1 40); do grep -q 'state=' "$2" 2>/dev/null && return 0; sleep 0.25; done
  echo "verifier did not start; see $WORK/$2 and $WORK/${2%.log}.err" >&2
  exit 2
}

launch_uri() {  # $1 log file, $2 optional client_id override
  venv/bin/python - "$1" "${2:-}" <<'EOF'
import re, sys, urllib.parse
log = open(sys.argv[1]).read()
cid = sys.argv[2] or re.search(r"x509_hash:[A-Za-z0-9_-]+", log).group(0)
ruri = re.findall(r"https://\S+request\.jwt\?state=[A-Za-z0-9_-]+", log)[-1]
print("openid4vp://authorize?" + urllib.parse.urlencode(
    {"client_id": cid, "request_uri": ruri, "request_uri_method": "post"}))
EOF
}

present() {  # $1 launch URI, $2 wallet log, $3 the anchor the wallet trusts for the verifier
  # The listener's self-signed certificate goes into a copy of the JDK's trust store in /tmp: the
  # TLS registration a counterparty makes for a test verifier, as walt.id's walk does. The
  # container gets the wallet, the certificate, the credential, the holder key and the anchor,
  # each read-only.
  install -m 0644 "$3" "$RUN/anchor.pem"
  docker run --rm ${ADD_HOST[@]+"${ADD_HOST[@]}"} \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 \
    -v "$WORK/wallet/build/install/polaris-vck-wallet:/w:ro" -v "$RUN/tls.pem:/in/tls.pem:ro" \
    -v "$RUN/credential.txt:/in/credential.txt:ro" -v "$RUN/holder-key.pem:/in/holder-key.pem:ro" \
    -v "$RUN/anchor.pem:/in/anchor.pem:ro" "$IMAGE" bash -c \
    'cp "${JAVA_HOME:-/opt/java/openjdk}/lib/security/cacerts" /tmp/cacerts && keytool -importcert -keystore /tmp/cacerts -storepass changeit -noprompt -alias polaris-listener -file /in/tls.pem >/dev/null 2>&1 && JAVA_OPTS="$JAVA_OPTS -Djavax.net.ssl.trustStore=/tmp/cacerts -Djavax.net.ssl.trustStorePassword=changeit" /w/bin/polaris-vck-wallet present "$0" /in/credential.txt /in/holder-key.pem "$1"' \
    "$1" /in/anchor.pem > "$2" 2>&1 || true
  sleep 1  # the verifier logs its verdict after it answers
}

fail=0
verdict() {  # $1 label, $2 the --result file, $3 a Python expression over doc that must be True
  if venv/bin/python - "$2" "$3" <<'EOF'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except (OSError, ValueError) as e:
    sys.exit("cannot read %s: %s" % (sys.argv[1], e))
sys.exit(0 if eval(sys.argv[2], {}, {"doc": doc}) is True else "doc is %s" % json.dumps(doc, sort_keys=True))
EOF
  then echo "  ok    $1"; else echo "  FAIL  $1 ($2: see above)"; fail=1; fi
}
expect() {  # $1 label, $2 file, $3 pattern that must appear
  if grep -qE "$3" "$2"; then echo "  ok    $1"; else echo "  FAIL  $1 (no /$3/ in $2)"; fail=1; fi
}

echo "== genuine presentation"
start_verifier issuer-jwks.json verifier.log
URI=$(launch_uri verifier.log)
present "$URI" wallet.log pki/anchor.pem
expect "the wallet dispatched" wallet.log '^DISPATCHED'
verdict "the verifier accepted it" verifier.result.json 'doc["outcome"] == "accepted" and doc["response"]["status_code"] == 200'
{ grep -E '<- 200 authentic' verifier.log || true; } | sed 's/^/        /'

echo "== control (b): the same request again, after it was answered"
present "$URI" wallet-replay.log pki/anchor.pem
expect "refused at the request stage" wallet-replay.log '404|Not Found|REQUEST REFUSED'
stop_verifier

echo "== control (c): the wallet trusts an unrelated CA for the verifier"
start_verifier issuer-jwks-other.json verifier-other.log
present "$(launch_uri verifier-other.log)" wallet-c.log other-pki/anchor.pem
expect "the wallet refused the request" wallet-c.log '^REQUEST REFUSED'

echo "== control (a): the verifier trusts a different issuer key"
present "$(launch_uri verifier-other.log)" wallet-a.log pki/anchor.pem
expect "the wallet was not accepted" wallet-a.log 'DISPATCH FAILED'
verdict "the verifier refused the issuer" verifier-other.result.json 'doc["outcome"] == "refused" and doc["check"] == "issuer_signature" and doc["response"]["status_code"] == 400'
stop_verifier

[ "$fail" -eq 0 ] && echo "RESULT: accepted, and all three controls refused" || echo "RESULT: FAILED"
finished=1
exit "$fail"
