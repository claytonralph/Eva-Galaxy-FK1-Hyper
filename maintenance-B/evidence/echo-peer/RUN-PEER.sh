#!/bin/sh
set -eu
cd "$(dirname "$0")"
base=$(mktemp -d ./echo-peer-run.XXXXXX)
./evagalaxy echo-local -peer-exchange -out "$base/session"
for view in epoch-receipts server-epoch-receipts; do
  ./echo-receipt-review "$base/session/trusted-sample-pins.json" "$base/session/$view.json" > "$base/$view-review.json"
  cat "$base/$view-review.json"
done
printf 'Evidence saved in %s\n' "$base"
