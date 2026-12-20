#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
chmod u+x runtime/python runtime/bin/python3.13 hypervelocity eva-signerd evchannel-auditscan
exec ./runtime/python python/desktop.py --binary ./hypervelocity --signer ./eva-signerd "$@"
