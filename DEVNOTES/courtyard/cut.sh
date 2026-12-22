#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# The cut of the walk that is shown. The moon dissolves straight into the
# cathedral with its windows lit, 7.5 seconds further on. The picture and
# both sound tracks keep one clock: film.js tells the others what is left out.
set -eu
walk=${1:?the whole walk, 31.6 seconds}
output=${2:?the cut to write}
ffmpeg -loglevel error -nostdin -y -i "$walk" -an -filter_complex \
    "[0:v]split[a][b];[a]trim=end=4.4,setpts=PTS-STARTPTS,fps=60,settb=1/60[moon];\
[b]trim=start=10.9,setpts=PTS-STARTPTS,fps=60,settb=1/60[west];\
[moon][west]xfade=transition=fade:duration=1:offset=3.4,format=yuv420p" \
    -frames:v 1446 -r 60 -c:v libx264 -profile:v high -crf "${CRF:-21}" -preset "${PRESET:-slower}" \
    -x264-params 'aq-mode=3:aq-strength=0.66:bframes=5:ref=4' \
    -colorspace bt709 -color_range tv -color_trc bt709 -color_primaries bt709 \
    -g 120 -movflags +faststart "$output"
ffprobe -v error -show_entries stream=width,height,r_frame_rate,nb_frames:format=filename,size,duration -of compact "$output"
