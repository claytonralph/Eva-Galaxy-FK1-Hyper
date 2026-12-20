#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd -P)
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'Linux x86-64 only'; exit 2; }
[[ $# == 1 && -n "$1" && ! -e "$1" && ! -L "$1" ]] || { echo 'Usage: bash install-portable-linux.sh NEW_DIRECTORY'; exit 2; }
python3 -B "$root/verify_package.py"
python3 -B "$root/python/hvpreflight.py" "$(dirname "$1")"
python3 -B - "$root" "$1" <<'PY'
import pathlib,shutil,sys,os
src=pathlib.Path(sys.argv[1]).resolve(); dst=pathlib.Path(sys.argv[2]).absolute()
if src==dst or src in dst.parents:sys.exit('Destination must be outside source')
dst.mkdir(mode=0o700)
for p in src.iterdir():
    if p.is_dir():shutil.copytree(p,dst/p.name)
    else:shutil.copy2(p,dst/p.name)
for name in ('hypervelocity','eva-signerd','evchannel-auditscan','launch-operator.sh','install-portable-linux.sh','uninstall-portable-linux.sh'):
    (dst/name).chmod(0o700)
PY
python3 -B "$1/verify_package.py"
"$1/hypervelocity" version
printf 'Installed at %s. Run bash launch-operator.sh there. Keep all private data outside the installation.\n' "$1"
