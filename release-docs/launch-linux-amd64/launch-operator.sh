#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -B python/hvoperator.py --binary ./hypervelocity --signer ./eva-signerd
