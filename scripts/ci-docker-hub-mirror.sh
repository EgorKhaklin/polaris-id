#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
#
# ci-docker-hub-mirror.sh: point the CI runner's Docker daemon at mirror.gcr.io for Docker Hub
# pulls, for the jobs whose steps build or run images from Docker Hub.
#
# On 2026-12-16 Docker Hub refused the hosted runners' pulls ("authentication required", and a 429
# from auth.docker.io's token endpoint) while it answered other clients, and every job that pulled
# from it went red. mirror.gcr.io is Google's read-through cache of Docker Hub. The daemon tries it
# first and falls back to Docker Hub when it does not answer, so an image the mirror does not hold
# still comes from Docker Hub. Every image CI pulls is named by digest, and a pull checks the bytes
# against the digest, so the mirror changes where the bytes come from and not which bytes run.
#
# registry-mirrors is one of the settings dockerd reloads on SIGHUP, so this reloads the daemon
# rather than restarting it: the job's service containers keep running. Job service containers
# are pulled before any step runs, so they name mirror.gcr.io/library/... in the workflow instead.
#
# Usage: scripts/ci-docker-hub-mirror.sh
# Exit 0 when the daemon reports mirror.gcr.io among its registry mirrors; 1 otherwise.
set -euo pipefail

MIRROR=https://mirror.gcr.io

sudo python3 - "$MIRROR" <<'EOF'
import json, os, sys
path, mirror = "/etc/docker/daemon.json", sys.argv[1]
conf = json.load(open(path)) if os.path.exists(path) and os.path.getsize(path) else {}
mirrors = conf.setdefault("registry-mirrors", [])
if mirror not in mirrors:
    mirrors.insert(0, mirror)
json.dump(conf, open(path, "w"), indent=2)
EOF
sudo systemctl reload docker

for attempt in 1 2 3 4 5; do
  if docker info --format '{{json .RegistryConfig.Mirrors}}' 2>/dev/null | grep 'mirror\.gcr\.io' >/dev/null; then
    echo "Docker Hub pulls go through ${MIRROR} first: $(docker info --format '{{json .RegistryConfig.Mirrors}}')"
    exit 0
  fi
  sleep "$attempt"
done
echo "::error::the Docker daemon does not report ${MIRROR} among its registry mirrors after a reload" >&2
docker info >&2 || true
exit 1
