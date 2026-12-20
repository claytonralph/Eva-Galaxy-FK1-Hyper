#!/bin/bash
set -euo pipefail
cd -P -- "$(dirname -- "$0")"
DEST="$(cd -P -- "$HOME" && pwd)/EVA-HYPERVELOCITY-1.0"
printf '%s\n' 'Close the application and all signer processes before proceeding.'
read -r -p 'Remove only the exact verified installed application? [y/N] ' answer
[[ "$answer" == y || "$answer" == Y ]] || exit 2
chmod u+x ./hv-install
./hv-install uninstall payload.zip "$DEST"
