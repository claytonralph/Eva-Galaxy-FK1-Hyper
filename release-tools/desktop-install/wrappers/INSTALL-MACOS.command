#!/bin/bash
set -euo pipefail
cd -P -- "$(dirname -- "$0")"
DEST="$(cd -P -- "$HOME" && pwd)/EVA-HYPERVELOCITY-1.0"
printf '%s\n' 'Private experimental candidate. Not notarised; do not bypass operating-system security checks.' "Destination: $DEST"
read -r -p 'Install the verified app into a new directory? [y/N] ' answer
[[ "$answer" == y || "$answer" == Y ]] || exit 2
chmod u+x ./hv-install
./hv-install install payload.zip "$DEST"
printf '%s\n' "Application: $DEST/EVA-HYPERVELOCITY.app" 'Keep all credentials and stores outside the installation directory.'
