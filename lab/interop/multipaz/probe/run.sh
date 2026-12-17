#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# Multipaz 0.103.0 writes the two holder signatures of a presentation under ES256 and ML-DSA-65;
# verify_probe.py, which shares no code with Multipaz, verifies them and refuses the controls.
#
#   OQS_INSTALL_PATH=/abs/path/to/liboqs PYTHON=/path/to/python lab/interop/multipaz/probe/run.sh
#
# The probe (src/main/kotlin/Probe.kt) is compiled in the JDK image ../run.sh uses, pinned by
# digest, with every dependency checked against gradle/verification-metadata.xml, and run in that
# image with no network. PYTHON needs `cryptography` with ML-DSA and liboqs-python;
# OQS_INSTALL_PATH must name an installed liboqs by absolute path (liboqs-python builds one from
# the network when it finds none, and this script refuses to let it).
#
# Exits with verify_probe.py's status (0 only if every case has its expected verdict from every
# witness), 3 if Multipaz has no ML-DSA-65 on the JVM, 2 if it could not run.
set -euo pipefail

IMAGE="${JDK_IMAGE:-gradle:8.14.3-jdk21@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$(mktemp -d)}"
PY="${PYTHON:-python3}"

case "${OQS_INSTALL_PATH:-}" in
  /*) [ -d "$OQS_INSTALL_PATH" ] || { echo "OQS_INSTALL_PATH=$OQS_INSTALL_PATH is not a directory" >&2; exit 2; } ;;
  *) echo "set OQS_INSTALL_PATH to the absolute path of an installed liboqs" >&2; exit 2 ;;
esac
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "the probe runs in a JDK image: start Docker" >&2; exit 2; }
container_name() { echo "probe-mldsa-$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')"; }

echo "work dir   $WORK"
echo "probe      org.multipaz:multipaz:0.103.0 (build.gradle.kts), in $IMAGE"
mkdir -p "$WORK" && cd "$WORK"
rm -rf probe && cp -R "$HERE" probe

# The build mounts the copy and the Gradle cache, as ../run.sh's does: the image's root, every
# capability dropped but DAC_OVERRIDE, no new privileges.
docker run --rm --name "$(container_name)" --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges \
  -v "$WORK/probe":/w -w /w -v polaris-gradle-cache:/home/gradle/.gradle "$IMAGE" \
  gradle --no-daemon -q installDist >/dev/null || { echo "RESULT: the probe did not build" >&2; exit 2; }
echo "built      $(ls probe/build/install/polaris-multipaz-probe/lib/multipaz-jvm-*.jar | xargs -n1 basename)"

# The probe runs with no network, a read-only root, no capabilities and a user other than root.
rc=0
docker run --rm --name "$(container_name)" --network none --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --user 1000:1000 \
  -v "$WORK/probe/build/install/polaris-multipaz-probe:/p:ro" "$IMAGE" \
  /p/bin/polaris-multipaz-probe > probe.json 2> probe.err || rc=$?
sed 's/^/  /' probe.err
if [ "$rc" = 3 ]; then
  echo "RESULT: Multipaz has no ML-DSA-65 on this JVM (the probe exited 3)"
  exit 3
elif [ "$rc" != 0 ]; then
  echo "RESULT: the probe failed (exit $rc); see $WORK/probe.err" >&2
  exit 2
fi
echo "wrote      $WORK/probe.json ($(wc -c < probe.json | tr -d ' ') bytes)"

"$PY" -B "$HERE/verify_probe.py" probe.json
