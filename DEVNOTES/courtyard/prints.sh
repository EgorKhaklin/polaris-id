#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# Lighter copies of the cathedral photographs. The WebP files are the
# masters and stay as the fallback. Run it from the repository root with
# FFmpeg (libsvtav1) on the path. The dark prints get a lower
# CRF, or the encoder smooths the grain out of the leather and the stone.
set -eu
prints="${POLARIS_SITE:-site}/cathedral"
matrix="scale=out_color_matrix=bt709:out_range=full:flags=lanczos+accurate_rnd+full_chroma_int,format=yuv420p10le"
avif() {
    ffmpeg -v error -y -i "$prints/$1.webp" -frames:v 1 -vf "$matrix" \
        -c:v libsvtav1 -preset 3 -crf "$2" -svtav1-params "tune=0:still-picture=1" \
        -colorspace bt709 -color_primaries bt709 -color_trc iec61966-2-1 -color_range pc \
        "$prints/$1.avif"
}
for print in athena:22 athena-dusk:24 lamp:28 masonry:27 vigil:21 west-tower:23; do
    avif "${print%:*}" "${print#*:}" &
done
wait
