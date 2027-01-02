#!/bin/sh
# Open the SentinelXP UI design (sentinelxp.fl) in FLUID 1.1.10 for editing.
#
# FLUID is built by tools/build-fluid-1.1.10.sh into ~/.local/bin.  Every path
# is resolved relative to this script / $HOME, so the repo works from any
# checkout location on any machine - no hardcoded home directories.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
FLUID="${FLUID:-$HOME/.local/bin/fluid-1.1.10}"
if [ ! -x "$FLUID" ]; then
    echo "error: FLUID not found at $FLUID (run tools/build-fluid-1.1.10.sh first)" >&2
    exit 1
fi
exec "$FLUID" "$DIR/sentinelxp.fl"