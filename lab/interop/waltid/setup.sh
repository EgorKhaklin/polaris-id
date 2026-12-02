#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# setup.sh -- the mechanical half of the stranger's path.
#
# Creates a wallet in a running walt.id, has walt.id generate its own P-256 key, mints one
# SD-JWT VC bound to that key, imports it, and wires walt.id to trust the verifier's PKI.
# None of that teaches you anything, which is why it is a script and the interesting parts
# are not.
#
#   ./setup.sh ./pki
#
# Prints the two values `serve` and the presentation need.
set -euo pipefail

PKI="${1:?usage: ./setup.sh <pki-dir-from-polaris-oid4vp-keygen>}"
WALTID="${WALTID:-http://localhost:7006}"
CONTAINER="${CONTAINER:-polaris-waltid}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"

for f in anchor.pem tls.pem; do
  [ -f "$PKI/$f" ] || { echo "no $PKI/$f -- run polaris-oid4vp keygen first" >&2; exit 2; }
done
curl -sf -m 5 "$WALTID/livez" >/dev/null || { echo "walt.id is not answering at $WALTID" >&2; exit 2; }

say() { printf '  %-22s %s\n' "$1" "$2"; }

# 1. Stores and a wallet. The stores are named for this run alone: a wallet sees everything in
#    its stores, so a second run on stores of a fixed name would hold the first run's credential
#    too, and could present it. `noDidStore:false` matters: the key endpoint does not return a
#    public JWK, so the only way to read one out is to make a did:jwk from it.
STORE=$("$PY" -c 'import secrets; print("stranger-" + secrets.token_hex(8))')
for s in keys credentials dids; do
  curl -sf -X POST "$WALTID/stores/$s/$STORE" -H 'Content-Type: application/json' -d '{}' >/dev/null \
    || { echo "walt.id did not create the $s store $STORE" >&2; exit 1; }
done
WID=$(curl -sf -X POST "$WALTID/wallet" -H 'Content-Type: application/json' \
  -d '{"keyStoreIds":["'"$STORE"'"],"credentialStoreIds":["'"$STORE"'"],"didStoreId":"'"$STORE"'","noDidStore":false}' \
  | "$PY" -c 'import sys,json;print(json.load(sys.stdin)["walletId"])')

# 2. walt.id generates the holder key. `backend` is the discriminator, not `type`: the
#    OpenAPI schema says type and the server rejects it.
KID=$(curl -sf -X POST "$WALTID/wallet/$WID/keys/generate" -H 'Content-Type: application/json' \
  -d '{"backend":"jwk","keyType":"secp256r1"}' \
  | "$PY" -c 'import sys,json;print(json.load(sys.stdin)["keyId"])')

DIDDOC=$("$PY" - "$WALTID" "$WID" "$KID" <<'PYEOF'
import json, sys, urllib.request
waltid, wid, kid = sys.argv[1:4]
req = urllib.request.Request("%s/wallet/%s/dids/create" % (waltid, wid),
    data=json.dumps({"method": "jwk", "keyId": kid, "options": {}}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
doc = json.load(urllib.request.urlopen(req, timeout=30))
jwk = doc["document"]["verificationMethod"][0]["publicKeyJwk"]
print(json.dumps({"holder_jwk": jwk}))
PYEOF
)
echo "$DIDDOC" > holder.json

# 3. One SD-JWT VC whose cnf.jwk is the key walt.id just generated. The key binding JWT it
#    later signs is therefore signed by a private key you do not have either.
"$PY" "$HERE/issue_sdjwt_vc.py" --holder-jwk holder.json --out credential.json >/dev/null
"$PY" -c '
import json
d = json.load(open("credential.json"))
json.dump(d["issuer_jwks"], open("issuer-jwks.json", "w"))
json.dump({"rawCredential": d["credential"]}, open("import.json", "w"))
'
curl -sf -X POST "$WALTID/wallet/$WID/credentials/import" -H 'Content-Type: application/json' \
  --data @import.json >/dev/null

# 4. Two things walt.id must trust: the listener's TLS certificate, and the CA that signs
#    the request object. The second is the registration `keygen` already tells you to do.
#    keytool refuses an alias that exists, so a second run (after `keygen` made a new
#    certificate) deletes the first one; only its absence, on a first run, is not an error.
#    `-cacerts` is the trust store of the JDK the image runs, wherever that JDK is installed
#    (walt.id's images have moved it between releases). keytool's output is shown only when
#    it fails.
docker cp "$PKI/tls.pem" "$CONTAINER:/tmp/polaris-tls.pem" >/dev/null
gone=$(docker exec "$CONTAINER" keytool -delete -alias polaris-stranger \
  -cacerts -storepass changeit 2>&1) \
  || case "$gone" in *"Alias <polaris-stranger> does not exist"*) ;; *) echo "$gone" >&2; exit 1 ;; esac
added=$(docker exec "$CONTAINER" keytool -importcert -noprompt -trustcacerts -alias polaris-stranger \
  -file /tmp/polaris-tls.pem -cacerts \
  -storepass changeit 2>&1) || { echo "$added" >&2; exit 1; }
"$PY" -c '
pem = open("'"$PKI"'/anchor.pem").read().strip().replace(chr(10), "\\n")
open("wallet-service.conf", "w").write(
    "publicBaseUrl = \"http://localhost:7006\"\n\nclientIdTrust {\n  x509TrustAnchors = [\"" + pem + "\"]\n}\n")
'
docker cp wallet-service.conf "$CONTAINER:/waltid-wallet-api2/config/wallet-service.conf" >/dev/null

# 5. wallet-api2 1.2.1 refuses outbound fetches to private networks unless the service opts in
#    (config/network-fetch-guard.conf, loaded at startup since walt.id commit 1b59a0b9,
#    2026-10-30). The verifier here is host.docker.internal, a private host-gateway address, so
#    the walk opts in, as walt.id's own docker-compose does (69af9f08). Loopback, link-local and
#    cloud-metadata addresses stay refused. Earlier images ignore the file.
cat > network-fetch-guard.conf <<'CONF'
allowLoopback = false
allowPrivateNetworks = true
trustedHostSuffixes = []
CONF
docker cp network-fetch-guard.conf "$CONTAINER:/waltid-wallet-api2/config/network-fetch-guard.conf" >/dev/null
docker restart "$CONTAINER" >/dev/null
for _ in $(seq 30); do curl -sf -m 2 "$WALTID/livez" >/dev/null 2>&1 && break; sleep 1; done

echo "ready:"
say "wallet"   "$WID"
say "key"      "$KID"
say "issuer"   "issuer-jwks.json"
echo "$WID" > wallet-id.txt
echo "$KID" > key-id.txt
