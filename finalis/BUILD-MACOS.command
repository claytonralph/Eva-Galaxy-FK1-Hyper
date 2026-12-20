#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
PY=${HV_NATIVE_PYTHON:-python3.13}
"$PY" -B -c 'import sys,tkinter; assert sys.version_info[:3]==(3,13,17)'
"$PY" -B verify_package.py
out="$(pwd)/../MACOS-BUILD-$(date +%Y%m%d-%H%M%S)"
mkdir "$out"
"$PY" -B release-tools/acquire_native_inputs.py "$out/inputs" 2>&1 | tee "$out/acquire.log"
"$out/inputs/venv/bin/python" -B release-tools/build_native_desktop.py "$out/application" --go "$out/inputs/go/bin/go" --dependency-provenance "$out/inputs/provenance.json" 2>&1 | tee "$out/build.log"
echo "Private native candidate: $out/application (not notarised or accepted)."
