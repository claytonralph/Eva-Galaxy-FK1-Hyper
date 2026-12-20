# EVA-GALAXY | CONVERGENCE experimental distribution 01

This distribution consolidates the exact ECHO-R SCHEDULE source checkpoint. The protocol version remains v0.2.0. No new cryptographic design or source code changes are included. The two executables separate ordinary operation from the explicit laboratory feature.

## Windows
Extract to a writable folder. Run RUN-PQ.cmd for the ordinary fixed-sample demonstration. Run RUN-ECHO-R.cmd only if you want to generate public laboratory receipts. Each ECHO-R run creates a new directory and checks both endpoint views using the offline verifier. Both launchers stop on errors. Windows executables are cross-compiled; native execution is not established by this release.

## Linux
Extract to a writable folder. If necessary, run chmod +x evagalaxy evagalaxy-echo-lab echo-receipt-review RUN-PQ.sh RUN-ECHO-R.sh. Run ./RUN-PQ.sh for the ordinary demonstration, or ./RUN-ECHO-R.sh for the optional receipt demonstration. No administrator access needed for the loopback sample.

## Scope
The ordinary binary does not enable ECHO-R. The laboratory binary uses one process and fixed loopback samples. The cumulative source includes separate-process, mutual opt-in and fixed scheduling laboratory tests, not general interoperable negotiation or scheduling in the ordinary application. Sample trust pins are locally generated, not independently authenticated external identities. Receipts do not establish completeness, absolute timing, fair exchange or attribution. Not independently audited. Do not use for sensitive production traffic. The final receipt format and general connection integration remain open. No version upgrade, production security claim or FIPS claim.

See ECHO-SCHEDULE.md, ECHO-PEER.md and ECHO-RECEIPTS.md in the source package for laboratory boundaries. Build using the supplied historical Go 1.27.3 toolchain; executable SHA-256 5f5eb6d0b2fb6aa0bb5d5f8c5f1c944e0de955c925f0111af92a9d8f79680b5b. Set GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off GOFIPS140=off GOMAXPROCS=2 CGO_ENABLED=0 GOENV=off. Build ordinary CLI from ./cmd/evagalaxy, laboratory CLI from the same package with -tags echo_observe_lab, and reviewer from ./cmd/echo-receipt-review. Use -trimpath -buildvcs=false and GOOS=linux or windows, GOARCH=amd64.
