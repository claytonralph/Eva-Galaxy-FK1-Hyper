#!/usr/bin/env bash
# Linux experimental qualification; no real user keys, no GitHub compute.
set -euo pipefail
[[ $# == 3 ]] || { echo 'Usage: qualify_endurance.sh /path/to/eva-signerd /new/evidence-directory smoke|network|soak|resource' >&2; exit 2; }
SIGNER=$(realpath "$1"); OUT=$(realpath -m "$2"); MODE=$3
[[ -x "$SIGNER" ]] || { echo 'Signer must be executable' >&2; exit 2; }
[[ $(go version) == 'go version go1.27.3 linux/amd64' ]] || { echo 'Pinned Go 1.27.3 Linux/amd64 required' >&2; exit 2; }
mkdir -m 700 "$OUT"
trap 'rc=$?; if [[ $rc != 0 ]]; then echo "FAIL OR INCOMPLETE (exit $rc)" > "$OUT/RESULT.txt"; fi' EXIT
export GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=mod EVA_SIGNER_EXECUTABLE="$SIGNER"
cd "$(dirname "$0")/.."
(cd ../maintenance-B && sha256sum -c CANONICAL-SHA256SUMS.txt) > "$OUT/canonical-before.txt"
go version > "$OUT/compiler.txt"; sha256sum "$SIGNER" > "$OUT/signer.sha256"
unset EVCH_NETWORK_SMOKE EVCH_NETWORK_FULL EVCH_NETWORK_OUT EVCH_MIN EVCH_OUT EVCH_DURABLE EVCH_PROTECTED
case "$MODE" in
 smoke) EVCH_NETWORK_SMOKE=6 EVCH_NETWORK_OUT="$OUT/network.json" go test -tags fk1integration ./channel -run '^TestFK1NetworkConfirmationEndurance$' -count=1 -timeout 60s -v 2>&1 | tee "$OUT/native.log"; grep -q '^--- PASS: TestFK1NetworkConfirmationEndurance ' "$OUT/native.log"; SCOPE='short raw network smoke only; not capacity qualification';;
 network) EVCH_NETWORK_FULL=1 EVCH_NETWORK_OUT="$OUT/network.json" go test -tags fk1integration ./channel -run '^TestFK1NetworkConfirmationEndurance$' -count=1 -timeout 165m -v 2>&1 | tee "$OUT/native.log"; grep -q '^--- PASS: TestFK1NetworkConfirmationEndurance ' "$OUT/native.log"; SCOPE='raw native loopback 4096-confirmation capacity; review both counters and audit';;
 soak) EVCH_MIN=60 EVCH_DURABLE=1 EVCH_PROTECTED=1 EVCH_OUT="$OUT/soak.json" go test -tags fk1integration ./channel -run '^TestFK1Soak$' -count=1 -timeout 85m -v 2>&1 | tee "$OUT/native.log"; grep -q '^--- PASS: TestFK1Soak ' "$OUT/native.log"; SCOPE='60-minute native loopback soak; inspect resource samples and actual duration';;
 resource) EVCH_MIN=240 EVCH_DURABLE=1 EVCH_PROTECTED=1 EVCH_OUT="$OUT/soak.json" go test -tags fk1integration ./channel -run '^TestFK1Soak$' -count=1 -timeout 270m -v 2>&1 | tee "$OUT/native.log"; grep -q '^--- PASS: TestFK1Soak ' "$OUT/native.log"; SCOPE='four-hour native loopback run; resource-stability acceptance requires independent trend and budget review';;
 *) echo 'Unknown mode' >&2; exit 2;;
esac
(cd ../maintenance-B && sha256sum -c CANONICAL-SHA256SUMS.txt) > "$OUT/canonical-after.txt"
printf 'EXECUTED PASS: %s\nNot production certification.\n' "$SCOPE" > "$OUT/RESULT.txt"
(cd "$OUT" && sha256sum ./*.txt ./*.log ./*.json ./*.sha256 > SHA256SUMS.txt)
