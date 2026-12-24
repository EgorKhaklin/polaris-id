#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# The wallet engine: build and test it in the pinned JDK image, then check what it signs
# with verifiers that share no code with Multipaz.
#
#   OQS_INSTALL_PATH=/abs/path/to/liboqs PYTHON=/path/to/python lab/wallet/engine/run.sh
#
# 1. The engine is compiled and its JVM tests run in the JDK image the lab's Multipaz harnesses pin
#    (the same digest), every dependency checked against gradle/verification-metadata.xml.
# 2. `engine emit` runs in that image with no network, a read-only root and no capabilities, and
#    witness/verify_engine.py verifies each signature it wrote and refuses each changed one.
# 3. The round trip with this tree's verifier package (witness/test_round_trip.py), the end-to-end
#    test (witness/test_end_to_end.py) and the zero-knowledge contract test
#    (witness/test_zk_contract.py), which needs what the product's own database tests need and
#    POLARIS_ZK_BINARY (its docstring lists them); without them it fails.
#
# PYTHON needs pytest, `cryptography` with ML-DSA and liboqs-python; OQS_INSTALL_PATH must name an
# installed liboqs by absolute path. Exits 0 only if every step passed; 2 if it could not run.
set -euo pipefail

IMAGE="${JDK_IMAGE:-gradle:8.14.3-jdk21@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
WORK="${WORK:-$(mktemp -d)}"
PY="${PYTHON:-python3}"

case "${OQS_INSTALL_PATH:-}" in
  /*) [ -d "$OQS_INSTALL_PATH" ] || { echo "OQS_INSTALL_PATH=$OQS_INSTALL_PATH is not a directory" >&2; exit 2; } ;;
  *) echo "set OQS_INSTALL_PATH to the absolute path of an installed liboqs" >&2; exit 2 ;;
esac
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "the engine builds in a JDK image: start Docker" >&2; exit 2; }
container_name() { echo "wallet-engine-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')"; }

echo "work dir   $WORK"
echo "engine     org.multipaz:multipaz:0.103.0 (build.gradle.kts), in $IMAGE"
mkdir -p "$WORK/vectors" && cd "$WORK"
rm -rf engine && cp -R "$HERE" engine && rm -rf engine/build engine/.gradle engine/.kotlin
cp "$ROOT/vectors/kat/rfc9964_mldsa_65_cose.json" vectors/

# 1. Build and the JVM tests: the image's root, every capability dropped but DAC_OVERRIDE, no new
#    privileges, as the lab's Multipaz builds run. Gradle's whole output is kept in gradle.log, and
#    its last lines are printed when it fails. GRADLE_CACHE_VOLUME names the cache volume; a name
#    Docker has not seen starts cold, as CI does, and resolves every pin from the network.
CACHE_VOLUME="${GRADLE_CACHE_VOLUME:-polaris-gradle-cache}"
set +e
docker run --rm --name "$(container_name)" --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges \
  -e ENGINE_RFC9964=/vectors/rfc9964_mldsa_65_cose.json -v "$WORK/vectors":/vectors:ro \
  -v "$WORK/engine":/w -w /w -v "$CACHE_VOLUME":/home/gradle/.gradle "$IMAGE" \
  gradle --no-daemon --console=plain test installDist >"$WORK/gradle.log" 2>&1
gradle_status=$?
set -e
grep -E "PASSED|FAILED|SKIPPED|BUILD|tests completed|error:|e: " "$WORK/gradle.log" || true
if [ "$gradle_status" -ne 0 ]; then
  echo "---- the last 40 lines of $WORK/gradle.log" >&2
  tail -n 40 "$WORK/gradle.log" >&2
  echo "RESULT: FAIL, the build or its JVM tests failed (gradle exited $gradle_status)" >&2
  exit 1
fi
# Require all 28 test classes and all 944 tests. Missing results, a skipped test or any other
# count fails the run, so an ignored test or a test worker that dies before writing its class's
# results cannot leave this green.
JVM_CLASSES="DispatcherTest NothingAtRestTest OutsideVectorsTest ProfileAndPinTest RefusalTest ScanTest StructuralTest vp.AnswerTest vp.AssemblerTest vp.ClaimsPathTest vp.DcqlTest vp.FetchTest vp.FormTest vp.GrantTest vp.HeldTest vp.HttpsTransportTest vp.InspectorTest vp.LaunchUrlTest vp.PageTest vp.RequestRowsTest vp.ResponseKeyTest vp.SessionProcessTest vp.SessionTest vp.StrictJsonTest vp.ThumbprintTest vp.TranscriptTest vp.ViewTest vp.X509TrustTest"
JVM_TESTS=944
RESULTS=engine/build/test-results/test
for class in $JVM_CLASSES; do
  [ -f "$RESULTS/TEST-engine.$class.xml" ] || { echo "RESULT: FAIL, no JVM test results for $class ($RESULTS)" >&2; exit 1; }
done
[ -d engine/build/install/polaris-wallet-engine ] || { echo "RESULT: FAIL, the engine was not installed" >&2; exit 1; }
if grep -lE '<(failure|error|skipped)' "$RESULTS"/*.xml >/dev/null 2>&1; then
  echo "RESULT: FAIL, a JVM test failed, errored or was skipped ($RESULTS)" >&2
  exit 1
fi
jvm_tests=$(grep -ho 'tests="[0-9]*"' "$RESULTS"/*.xml | grep -o '[0-9]*' | awk '{ n += $1 } END { print n + 0 }')
[ "$jvm_tests" = "$JVM_TESTS" ] || { echo "RESULT: FAIL, $jvm_tests JVM tests ran, not $JVM_TESTS" >&2; exit 1; }
echo "jvm tests  $jvm_tests passed, 0 failed, 0 skipped, in 28 classes"

# 2. The emitted signatures: no network, read-only root, no capabilities, not root.
docker run --rm --name "$(container_name)" --network none --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --user 1000:1000 -e JAVA_OPTS="-XX:-UsePerfData" \
  -v "$WORK/engine/build/install/polaris-wallet-engine:/e:ro" "$IMAGE" \
  /e/bin/polaris-wallet-engine emit > emit.json 2> emit.err \
  || { sed 's/^/  /' emit.err; echo "RESULT: FAIL, engine emit failed" >&2; exit 1; }
echo "wrote      $WORK/emit.json ($(wc -c < emit.json | tr -d ' ') bytes)"
"$PY" -B "$HERE/witness/verify_engine.py" emit.json

# 3. The round trip, the end-to-end test and the contract test, against the engine just built.
export ENGINE_INSTALL="$WORK/engine/build/install/polaris-wallet-engine" ENGINE_IMAGE="$IMAGE"
"$PY" -B -m pytest -q -p no:cacheprovider "$HERE/witness/test_round_trip.py"
"$PY" -B -m pytest -q -p no:cacheprovider "$HERE/witness/test_end_to_end.py"
"$PY" -B -m pytest -q -p no:cacheprovider "$HERE/witness/test_zk_contract.py"
echo "RESULT: PASS"
