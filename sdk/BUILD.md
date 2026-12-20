# Offline build and qualification
Inputs: supplied Linux AMD64 Go 1.27.3 binary tarball (SHA-256 65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40), sibling canonical maintenance-B Go module, standard library only. Supplied hash compared to handover record; no independent upstream authenticity verification. No third-party module download or GitHub CI required. Source tarball reference is separate. Build scripts assume bash on Linux. For local builds:

```sh
export GOROOT=/absolute/path/to/go
export PATH="$GOROOT/bin:$PATH" GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS=-mod=mod
go version
(cd ../maintenance-B && sha256sum -c CANONICAL-SHA256SUMS.txt)
go build -trimpath ./...
go vet ./...
go test ./... -count=1 -v
bash scripts/build_portables.sh /absolute/path/to/binaries
```

Full local qualification command (long-running; includes 60-minute protected-store soak, clean-cache builds, full logs, hard binary comparison and skipped-test reporting):

```sh
bash scripts/qualify_go1273.sh /path/to/go1.27.3.linux-amd64.tar.gz /path/to/evidence
```

Linux CLI synthetic test: `python3 scripts/cli_smoke.py /absolute/path/to/linux-amd64`.
The script creates disposable synthetic identities and stores, exchanges traffic, kills and restarts the two actual endpoints. It is not a separate-host test. For a short explicit integration soak set `EVCH_MIN` to a fractional minute and `EVCH_PROTECTED=1`; use `EVA_SIGNER_EXECUTABLE` and `go test -tags fk1integration ./channel -run '^TestFK1Soak$' -count=1 -v`. Do not count it as the mandatory 60-minute test. Full regression script checks native tests and logs without tail truncation. No script alone closes formal or deployment proof obligations.
