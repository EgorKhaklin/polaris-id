#!/bin/bash
# Double-click this file on a Mac to start Polaris in a Terminal window (polaris.sh does the work).
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1
if bash ./polaris.sh start; then
    printf '  Polaris is running. Press Return to stop it, or close this window to leave it running.\n'
    if read -r _; then bash ./polaris.sh stop; fi
else
    printf '  Press Return to close this window.\n'
    read -r _
fi
