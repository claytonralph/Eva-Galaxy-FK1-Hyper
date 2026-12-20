#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off GOFLAGS=-mod=mod GOTOOLCHAIN=local GOPROXY=off
OUT=$(realpath -m "${OUT:-regress-out}"); mkdir -p "$OUT"
go version | tee "$OUT/go_version.txt"
(go vet ./... && go vet -tags fk1integration ./...) 2>&1 | tee "$OUT/vet.txt"
go test ./... -count=1 -v 2>&1 | tee "$OUT/unit_property_adversarial_lifecycle.txt"
go test -race ./... -short -count=1 -v 2>&1 | tee "$OUT/race.txt"
go test ./channel -run '^$' -fuzz '^FuzzDecode$' -fuzztime 30s 2>&1 | tee "$OUT/fuzz_decode.txt"
go test ./channel -run '^$' -fuzz '^FuzzResponderFrames$' -fuzztime 60s 2>&1 | tee "$OUT/fuzz_responder.txt"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
if [ -z "${EVA_SIGNER_EXECUTABLE:-}" ]; then (go build -trimpath -o "$W/eva-signerd" ./cmd/eva-signerd); export EVA_SIGNER_EXECUTABLE="$W/eva-signerd"; fi
EVCH_ADMISSION_OUT="$OUT/admission.json" EVCH_AUDITSCAN_OUT="$OUT/auditscan_real.json" go test -tags fk1integration ./channel -run 'TestFK1Admission|TestAuditScanRealJournals' -count=1 -v 2>&1 | tee "$OUT/fk1_admission_auditscan.txt"
for t in TestFK1Admission TestAuditScanRealJournals; do grep -q "^--- PASS: $t " "$OUT/fk1_admission_auditscan.txt"; done
EVCH_MIN="${EVCH_MIN:-60}" EVCH_DURABLE="${EVCH_DURABLE:-1}" EVCH_PROTECTED="${EVCH_PROTECTED:-1}" EVCH_OUT="$OUT/soak.json" go test -tags fk1integration ./channel -run 'TestFK1Soak$' -count=1 -timeout 180m -v 2>&1 | tee "$OUT/fk1_soak.txt"
grep -q '^--- PASS: TestFK1Soak ' "$OUT/fk1_soak.txt"
if grep -h -- '--- SKIP:' "$OUT"/*.txt > "$OUT/skips.log"; then echo 'CONDITIONAL: skipped tests require review' > "$OUT/RESULT.txt"; else echo 'PASS executed regression scope' > "$OUT/RESULT.txt"; fi
