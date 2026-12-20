#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd -P)
[[ $# == 1 && $1 == --confirm ]] || { echo 'Usage: bash uninstall-portable-linux.sh --confirm'; exit 2; }
# Fail rather than delete changed files, unexpected files or user data.
"$root/runtime/python" "$root/verify_package.py"
"$root/runtime/python" - "$root" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1]).resolve()
rows=(root/'SHA256SUMS.txt').read_text().splitlines()
for row in rows:
    (root/row.split('  ',1)[1]).unlink()
(root/'SHA256SUMS.txt').unlink()
for p in sorted((p for p in root.rglob('*') if p.is_dir()),key=lambda p:len(p.parts),reverse=True):p.rmdir()
root.rmdir()
PY
