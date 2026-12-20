#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'Linux x86-64 only' >&2; exit 1; }
[[ $# == 1 && -n "$1" && ! -e "$1" && ! -L "$1" ]] || { echo 'usage: install-linux.sh NEW_DIRECTORY' >&2; exit 1; }
(cd "$root" && sha256sum -c SHA256SUMS.txt >/dev/null)
mkdir -m 700 -- "$1"
for f in hypervelocity eva-signerd evchannel-auditscan; do install -m 755 -- "$root/bin/$f" "$1/$f"; done
printf '%s\n' 'VTM-LABS-HV-CHECKPOINT-1' > "$1/.hv-install-marker"
"$1/hypervelocity" version
