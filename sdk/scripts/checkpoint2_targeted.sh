#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=local GOPROXY=off GOWORK=off
[[ $(go version) == 'go version go1.27.3 linux/amd64' ]]
: "${EVA_SIGNER_EXECUTABLE:?point to rebuilt native signer}"
go test ./channel -run '^(TestProtected|TestRestoreRejects|TestAdv)' -count=1 -v -timeout 30s
go test ./cmd/hypervelocity -run '^TestSeparateKeyMaterial$' -count=1 -v
go test -race ./channel ./cmd/hypervelocity -run '^(TestProtected|TestRestoreRejects|TestSeparateKeyMaterial)' -count=1 -v -timeout 45s
go test -tags fk1integration ./channel -run '^TestNativeSignerCapacity4096$' -v -count=1 -timeout 60s
go test ./channel -run '^$' -fuzz '^FuzzResponderHandler$' -fuzztime 6s -parallel 2
go vet ./...; go vet -tags fk1integration ./...
