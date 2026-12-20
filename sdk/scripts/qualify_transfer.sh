#!/usr/bin/env bash
# Linux loopback transfer suite. No production keys; not separate host or power-loss evidence.
set -euo pipefail
[[ $# == 2 ]] || { echo 'Usage: qualify_transfer.sh /path/to/linux-amd64 /new/evidence-directory' >&2; exit 2; }
BIN=$(realpath "$1"); OUT=$(realpath -m "$2"); mkdir "$OUT"; export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname "$0")/../python"
run() { local name=$1; shift; "$@" 2>&1 | tee "$OUT/$name.log"; }
run preflight python3 hvpreflight.py "$OUT"
for test in test_batch test_publication test_secure_negative test_resume_negative test_secure_capacity; do run "$test" python3 "$test.py"; done
run native_resume env HV_TEST_CHUNKS=32 HV_TEST_BATCH=8 timeout 180 python3 test_secure_resume.py "$BIN"
run native_max env HV_TEST_CHUNKS=512 HV_TEST_BATCH=8 timeout 300 python3 test_secure_resume.py "$BIN"
run native_batched_kill timeout 120 python3 test_batch_kill.py "$BIN"
run native_serial_kill timeout 120 python3 test_secure_kill.py "$BIN"
run gui_transfer timeout 120 xvfb-run -a python3 test_gui_transfer.py "$BIN"
run cli_smoke timeout 120 python3 ../scripts/cli_smoke.py "$BIN"
printf 'PASS executed Linux loopback transfer scope only; no separate-host, 60min soak, 4h resource, or production certification.\n' > "$OUT/RESULT.txt"
