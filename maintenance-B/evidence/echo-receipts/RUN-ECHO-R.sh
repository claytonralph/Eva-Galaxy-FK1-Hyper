#!/bin/sh
set -eu
cd "$(dirname "$0")"
base=$(mktemp -d ./echo-r-run.XXXXXX)
./evagalaxy echo-local -out "$base/session"
./echo-receipt-review "$base/session/trusted-sample-pins.json" "$base/session/epoch-receipts.json" >"$base/review.json"
cat "$base/review.json"
printf 'Evidence saved in %s\n' "$base"
