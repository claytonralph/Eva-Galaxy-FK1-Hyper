#!/usr/bin/env bash
set -euo pipefail
[[ $# == 1 && -d "$1" && ! -L "$1" && -f "$1/.hv-install-marker" ]] || { echo 'usage: uninstall-linux.sh INSTALLED_DIRECTORY' >&2; exit 1; }
[[ $(cat "$1/.hv-install-marker") == VTM-LABS-HV-CHECKPOINT-1 ]] || { echo 'installation marker mismatch' >&2; exit 1; }
for f in hypervelocity eva-signerd evchannel-auditscan .hv-install-marker; do rm -f -- "$1/$f"; done
rmdir -- "$1" || { echo 'Other files were preserved; directory not removed.'; exit 1; }
