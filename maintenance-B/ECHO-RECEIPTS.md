# ECHO-R chained local receipts | Experimental checkpoint

This supersedes ECHO-LOCAL.md only for new exports from the build-tagged local demonstration. Historical observation files and their original reviewer are retained unchanged. Based on Note 20 and SPEC section 4. No change to ordinary FK-1, TLS, rekeying or LOCK implementation. No production receipt protocol or peer negotiation.

## Local format

The JSON envelope is `ECHO-R-local-chained-receipt-v1`. The signed body uses the project's two-byte big-endian field-length prefixes; fields in order are the laboratory context `Eva-Galaxy ECHO receipt lab v1`, role, 32-byte derived session digest, 8-byte big-endian confirmation count, 32-byte transcript digest and 32-byte predecessor receipt hash. The preceding receipt reference is SHA-256 of the length-prefixed body and both signature byte strings. Each role starts with 32 zero bytes and maintains its own chain. Both Ed25519 and ML-DSA-65 signatures must verify. The distinct laboratory context deliberately does not claim interoperability with Note 20's future production format. The exported counter is the confirmed count, not a separately validated wire epoch index.

The local demonstration collects observations after matching confirmations and signs in a single process with the two generated connection identities. The offline verifier reads the separately exported sample pins; it does not hold private keys. Pins are not independently authenticated external identities. The reviewer expects one session and ordered per-role chains starting at the first exported receipt; it compares matching counts and can classify agreement or incomplete evidence. Cross-role distinct signed transcript commitments are labelled conflict by the code, but no conflict fixture was exercised here. Same-role forks and arbitrary partial chain imports are not supported. No completeness or external append-only guarantee, time, attribution, deniability or fair-exchange claim. An absent suffix is not detectable merely from the chain.

## Run

Extract the platform package. Windows: double-click RUN-ECHO-R.cmd. Linux: chmod +x evagalaxy echo-receipt-review RUN-ECHO-R.sh and run ./RUN-ECHO-R.sh. The launcher creates a fresh session folder, generates public sample receipts and runs offline verification. Do not use for sensitive production traffic. The normal untagged application continues to reject echo-local.

## Build and evidence

Go 1.27.3 linux/amd64, executable SHA-256 5f5eb6d0b2fb6aa0bb5d5f8c5f1c944e0de955c925f0111af92a9d8f79680b5b. Set GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off GOFIPS140=off GOMAXPROCS=2 CGO_ENABLED=0. Build with `go build -trimpath -buildvcs=false -tags echo_observe_lab -o evagalaxy ./cmd/evagalaxy` and `go build -trimpath -buildvcs=false -o echo-receipt-review ./cmd/echo-receipt-review`. Use GOOS=windows GOARCH=amd64 for Windows and .exe output names. Run `go test -count=1 -v ./internal/echoreceipt` to review the two bundled public evidence sessions. No external dependencies. Historical evidence remains in its original folders. Full adversarial regression and production security review not conducted. Windows cross-compiled only. Actual peer-to-peer receipt exchange and final connection negotiation remain outstanding.
