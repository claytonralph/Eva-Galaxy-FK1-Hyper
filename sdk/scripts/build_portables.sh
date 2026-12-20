#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOPROXY=off GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=mod CGO_ENABLED=0
[[ $(go version) == 'go version go1.27.3 linux/amd64' ]]
OUT=$(realpath -m "$1")
for target in ${TARGETS:-linux/amd64 windows/amd64 darwin/amd64 darwin/arm64}; do
 export GOOS=${target%/*} GOARCH=${target#*/}; suffix=''; [ "$GOOS" != windows ] || suffix=.exe
 dir="$OUT/$GOOS-$GOARCH"; mkdir -p "$dir"
 for app in hypervelocity evchannel-auditscan eva-signerd; do go build -trimpath -buildvcs=false -o "$dir/$app$suffix" "./cmd/$app"; done
 (cd "$dir" && sha256sum hypervelocity* evchannel-auditscan* eva-signerd* > SHA256SUMS.txt)
 echo "BUILT $target"
done
