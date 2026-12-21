#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# The silent picture hands off to the live card. The two audio tracks
# play once, with the score fading out after the card lands.
set -eu
frames=${1:?frame directory}
dest=${2:?output directory}
format=${3:?wide, tall, square or scope}
case "$format" in
    wide) width=2560; small=1280 ;;
    tall) width=1080; small=720 ;;
    square) width=1728; small=960 ;;
    scope) width=2592; small=1344 ;;
    *) exit 2 ;;
esac
count=1896
quality=22.75
if [ "${4:-}" = compact ]; then
    dest="$dest/compact"
    width=$small
    quality=24.5
fi
quality=${CRF:-$quality}
width=${WIDTH:-$width}
mkdir -p "$dest"
input="$frames/$format-walk/%04d.png"
output="$dest/passage-$format.mp4"
i=0
while [ "$i" -lt "$count" ]; do
    test -s "$(printf '%s/%s-walk/%04d.png' "$frames" "$format" "$i")"
    i=$((i + 1))
done
grade="scale=$width:-2:flags=lanczos+accurate_rnd:in_range=full:out_range=tv:out_color_matrix=bt709"
ffmpeg -loglevel error -nostdin -y -threads 4 -framerate 60 -i "$input" -an -vf "$grade,format=yuv420p" \
    -frames:v "$count" -r 60 -c:v libx264 -profile:v high -threads 6 \
    -crf "$quality" -preset "${PRESET:-slower}" -x264-params 'aq-mode=3:aq-strength=0.66:bframes=5:ref=4' \
    -colorspace bt709 -color_range tv -color_trc bt709 -color_primaries bt709 \
    -g 120 -movflags +faststart "$output"
actual=$(ffprobe -v error -select_streams v:0 -show_entries stream=nb_frames -of csv=p=0 "$output")
test "$count" = "$actual"
ffprobe -v error -show_entries stream=codec_name,width,height,r_frame_rate,nb_frames:format=filename,size,duration -of compact "$output"
