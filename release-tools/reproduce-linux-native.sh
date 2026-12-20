#!/usr/bin/env bash
# Match the frozen static Linux candidate binaries; not a full platform qualification.
set -euo pipefail
root=$(cd -P -- "$(dirname -- "$0")/.." && pwd)
[[ $# == 1 ]] || { echo 'Usage: reproduce-linux-native.sh NEW_OUTPUT_DIRECTORY' >&2; exit 2; }
out=$(realpath -m "$1"); mkdir "$out"
[[ $(go version) == 'go version go1.27.3 linux/amd64' ]]
export GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS=-mod=mod CGO_ENABLED=0
for n in 1 2; do
  mkdir "$out/source$n" "$out/bin$n" "$out/cache$n"
  cp -a "$root/sdk" "$root/maintenance-B" "$out/source$n/"
  (cd "$out/source$n/sdk"; export GOCACHE="$out/cache$n"; for app in eva-signerd evchannel-auditscan hypervelocity; do go build -trimpath -buildvcs=false -o "$out/bin$n/$app" "./cmd/$app"; done)
  (cd "$out/bin$n"; sha256sum *) > "$out/build$n.sha256"
done
cmp "$out/build1.sha256" "$out/build2.sha256"
cmp "$out/build1.sha256" "$root/release-docs/qualification/static-linux/desktop-binary.sha256"
printf 'PASS: independent native builds match the static Linux candidate binaries\n'
