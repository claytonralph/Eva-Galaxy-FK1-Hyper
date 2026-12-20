# Developer guide

This repository is the source baseline for the Windows x64 and Linux x64 qualification programme. No application/runtime binaries are committed.

## Prerequisites

- Native Go **1.27.3** (the exact previously recorded toolchain); verify official toolchain provenance before distribution.
- Linux source GUI and qualification: Python 3.13.5, Tk, and the versions in `dependencies/requirements-linux-cpython313.txt`. A supported graphical session or Xvfb is required for GUI tests.
- Windows native frozen GUI: Python 3.13.17 with Tk, PyInstaller 6.16.0 and the dependency pins in `release-tools/acquire_native_inputs.py`.
- Inno Setup 6 for the GUARDIAN-derived graphical wizard candidate.

## Source build (Linux)

From the repository root, with the authenticated pinned Go compiler on PATH:

```bash
python3 -B ci/check_source.py
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off
mkdir -p build/bin
(cd sdk && go build -trimpath -buildvcs=false -o ../build/bin/hypervelocity ./cmd/hypervelocity)
(cd sdk && go build -trimpath -buildvcs=false -o ../build/bin/eva-signerd ./cmd/eva-signerd)
(cd sdk && go build -trimpath -buildvcs=false -o ../build/bin/evchannel-auditscan ./cmd/evchannel-auditscan)
python3 -m venv .venv
.venv/bin/python -m pip install -r dependencies/requirements-linux-cpython313.txt
PYTHONPATH=sdk/python .venv/bin/python -B release-tools/desktop.py --binary build/bin/hypervelocity --signer build/bin/eva-signerd
```

This launches the source application for local development. Use independently verified peer public fingerprints and disposable identities. It is not a distributable installer.

## Windows

The default build refuses unsupported protected storage. The managed candidate requires a reviewed broker service and separate signer principal. Do not execute privileged deployment on a personal host. The frozen build and graphical installer source are described in [NATIVE-BUILD.md](../release-tools/NATIVE-BUILD.md) and [Windows installer notes](../installer-managed/README.md). Historical hash pins must be regenerated from a fresh native build and reviewed before any deployment.

## SDK

The Go module name remains `vtmlabs.local/evachannel` and uses a local replacement for the canonical sibling `maintenance-B/`. Preserve these directories together. See [SDK examples](../sdk/examples/SDK.md) and [operator examples](../sdk/examples/OPERATOR.md). The Python modules are imported from `sdk/python`; no new registry deployment is claimed.

## GitHub Actions

Source checks run on pushes and pull requests. The following workflows are deliberately manual, to avoid unnecessary runner consumption:

1. **Native qualification**: Linux Go regression and desktop GUI/installer fixture checks, Windows Go default-mode and native build checks. The Windows build uses pinned input acquisition and does not install a privileged service.
2. **Linux endurance**: choose smoke, network, soak or resource. The long tests retain logs and need independent review; a loopback pass is not separate-host or power-loss evidence.

Use the Actions tab of the public repository, choose the workflow, select **Run workflow**, and retain the evidence artifacts. Neither workflow publishes a release, pushes code, or uploads secret test credentials. Real-account Windows deployment must be qualified separately after review.

The historical FINALIS scripts are preserved as engineering source. Some expect a complete external qualification kit with toolchain archives and platform binaries; these are intentionally not included in this repository. Do not run these old wrappers as end-user installers.

## Distribution

Build products belong outside the tracked source tree or under ignored `build/`. Do not commit generated payload ZIPs, frozen runtimes or setup executables. Publish approved binaries later through GitHub Releases. Complete [release gates](../CURRENT-RELEASE-GATES.md) first.
