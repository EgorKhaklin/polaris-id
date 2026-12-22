#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# Run in a dedicated audio build directory. Keep sources and masters
# outside site/ and publish only the two compressed playback tracks.
set -eu
here=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
python3 "$here/prepare.py" --verify
python3 "$here/vigil.py"
python3 "$here/footsteps.py"
for track in Vigil Threshold; do
    out=$(printf "%s" "$track" | tr '[:upper:]' '[:lower:]')
    # The score is twice as long as it was and carries nothing above 16 kHz.
    rate=320k
    [ "$track" != Vigil ] || rate=224k
    ffmpeg -nostdin -v error -y -i "$track.flac" -map_metadata -1 -codec:a libmp3lame -b:a "$rate" "$out.mp3"
done
