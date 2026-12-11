#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
#
# ci-install-age.sh: install age and age-keygen v1.4.0 from age's GitHub release, for the CI jobs
# that seal secrets with the age backend (test_secretstore, the systemd host, the prod stack boot).
#
# The ubuntu-latest runner image (Ubuntu 26.04) can leave apt with no Ubuntu archive at all, so
# `apt-get install age` found no package. This takes the release tarball instead, by a fixed URL,
# and refuses it unless its SHA-256 is the one pinned here, before anything is extracted. Only
# age/age and age/age-keygen are extracted, into a directory of the script's own; each must be a
# regular file and report v1.4.0, or nothing is installed. Both are then installed into DEST
# (default /usr/local/bin, on PATH for the runner and for sudo), and the age and age-keygen that
# PATH resolves must be those two and report v1.4.0.
#
# Usage: scripts/ci-install-age.sh [DEST]
# Exit 0 when both are installed and verified; 1 on any refusal.
set -euo pipefail

AGE_VERSION=v1.4.0
AGE_URL=https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz
AGE_SHA256=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd

dest=${1:-/usr/local/bin}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

refuse() { echo "ci-install-age: $*" >&2; exit 1; }

sha256() {
    if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

curl -fsSL --retry 3 -o "$work/age.tar.gz" "$AGE_URL"
got=$(sha256 "$work/age.tar.gz")
[ "$got" = "$AGE_SHA256" ] || refuse "$AGE_URL has SHA-256 $got, not the pinned $AGE_SHA256; nothing installed"

mkdir "$work/x"
tar -xzf "$work/age.tar.gz" -C "$work/x" age/age age/age-keygen \
    || refuse "the tarball does not hold both age/age and age/age-keygen; nothing installed"
for b in age age-keygen; do
    f="$work/x/age/$b"
    [ -f "$f" ] && [ ! -L "$f" ] || refuse "age/$b in the tarball is not a regular file; nothing installed"
    v=$("$f" --version 2>&1) || refuse "age/$b --version failed: $v; nothing installed"
    [ "$v" = "$AGE_VERSION" ] || refuse "age/$b reports '$v', not $AGE_VERSION; nothing installed"
done

if [ -w "$dest" ]; then
    install -m 0755 "$work/x/age/age" "$work/x/age/age-keygen" "$dest/"
else
    sudo install -m 0755 "$work/x/age/age" "$work/x/age/age-keygen" "$dest/"
fi

for b in age age-keygen; do
    p=$(command -v "$b") || refuse "$b is not on PATH after installing it into $dest"
    [ "$p" = "$dest/$b" ] || refuse "PATH resolves $b to $p, not $dest/$b"
    v=$("$b" --version 2>&1) || refuse "$b --version failed: $v"
    [ "$v" = "$AGE_VERSION" ] || refuse "$b reports '$v', not $AGE_VERSION"
    echo "ci-install-age: $p reports $v"
done
