#!/usr/bin/env bash
# Scope: local Linux pinned qualification. Separate-host and production gates are external.
set -euo pipefail
ARCHIVE=$(realpath "$1"); OUT=$(realpath -m "$2"); mkdir -p "$OUT"
W=$(mktemp -d); trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "FAIL (exit $rc)" > "$OUT/QUALIFICATION.txt"; fi; rm -rf "$W"' EXIT
EXPECTED=65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40
GOT=$(sha256sum "$ARCHIVE" | cut -d' ' -f1); [ "$GOT" = "$EXPECTED" ]
printf 'archive_sha256 %s\n' "$GOT" > "$OUT/build.txt"
tar -C "$W" -xzf "$ARCHIVE"
export GOROOT="$W/go" PATH="$W/go/bin:$PATH" GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS=-mod=mod
cd "$(dirname "$0")/.."; go version | tee -a "$OUT/build.txt"; [[ $(go version) == 'go version go1.27.3 linux/amd64' ]]
(cd ../maintenance-B && sha256sum -c CANONICAL-SHA256SUMS.txt) > "$OUT/canonical-before.txt"
for n in 1 2; do
  export GOCACHE="$W/cache$n"; mkdir -p "$W/build$n" "$W/source$n"; cp -a ../maintenance-B "$W/source$n/maintenance-B"; cp -a . "$W/source$n/sdk"
  (cd "$W/source$n/sdk" && for app in hypervelocity evchannel-auditscan eva-signerd; do go build -trimpath -buildvcs=false -o "$W/build$n/$app" ./cmd/$app; done)
done
for app in eva-signerd hypervelocity evchannel-auditscan; do cmp "$W/build1/$app" "$W/build2/$app"; sha256sum "$W/build1/$app" "$W/build2/$app" | tee -a "$OUT/build.txt"; done
export EVA_SIGNER_EXECUTABLE="$W/build1/eva-signerd"
OUT="$OUT" EVCH_MIN=60 EVCH_DURABLE=1 EVCH_PROTECTED=1 bash scripts/regress.sh
(cd ../maintenance-B && go test ./... -count=1 -v) 2>&1 | tee "$OUT/fk1_own_tests.txt"
(cd ../maintenance-B && sha256sum -c CANONICAL-SHA256SUMS.txt) > "$OUT/canonical-after.txt"
# Report skips instead of silently passing them.
(grep -h -- '--- SKIP:' "$OUT"/*.txt || true) > "$OUT/skips.log"
if [ -s "$OUT/skips.log" ]; then echo 'CONDITIONAL: skips require review' > "$OUT/QUALIFICATION.txt"; exit 0; fi
printf 'PASS local test scope only; separate hosts and 4h RSS NOT RUN\n' > "$OUT/QUALIFICATION.txt"
