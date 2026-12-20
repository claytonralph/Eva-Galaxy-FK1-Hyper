# CONVERGENCE | Consolidated candidate staging checkout

This is Claude's v0.2.0 with the already verified real-PQ CLI and positive functional test patch applied. It is not a new protocol release or Claude's forthcoming v0.2.1. The frozen research baseline is not replaced. ECHO remains a separate component pending architectural reconciliation.

## Build and run

Use the previously supplied Go 1.27.3 toolchain. The compiler archive and executable fingerprints are in `evidence/convergence/fresh-builds.json`. The consolidated module retains its original go.mod. For the real-PQ demonstration, use Go 1.27.3 rather than an older compiler. From this module directory on Linux:

```sh
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off GOFIPS140=off CGO_ENABLED=0 GOENV=off GOMAXPROCS=2 GOFLAGS='' GOEXPERIMENT='' GOAMD64=v1
go test -v -count=1 -timeout=40s -run '^TestRealPQ' ./evagalaxy
mkdir -p build
go build -trimpath -buildvcs=false -o build/evagalaxy ./cmd/evagalaxy
(cd build && ./evagalaxy demo -pq -n 12)
GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -o build/evagalaxy.exe ./cmd/evagalaxy
```

Fresh local run: two positive tests passed, eight sample replies matched, separate loopback demonstration returned twelve messages and reported 27 locally confirmed epochs. Both executables matched the previous platform releases byte-for-byte. This is a same-toolchain reproducibility check, not an independent clean-room build. No new protocol or transport changes, no native Windows execution in this batch, no full regression or security qualification. Opening authentication remains Ed25519. The original security contact placeholder remains unresolved. All original documents and research records are retained, including negative findings. ECHO is not integrated into this source. No remote sync performed in this batch.
