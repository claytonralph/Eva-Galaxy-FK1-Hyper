#!/bin/sh
set -eu
cd "$(dirname "$0")"
base=$(mktemp -d ./echo-run.XXXXXX)
out="$base/evidence"
./evagalaxy echo-local -out "$out"
./echo-review "$out/trusted-sample-pins.json" "$out/confirmed-observations.json" > "$out/review.json"
cat "$out/review.json"
printf '\nSaved evidence: %s\n' "$out"
