#!/usr/bin/env bash
# Reconstruct the bundled runtime using the exact Linux lab prerequisites.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
[[ $# == 2 && ! -e "$2" ]]
src=$(realpath "$1"); dst=$(realpath -m "$2"); py=${HV_PYTHON:-/opt/pyvenv/bin/python3.13}
"$py" -c 'import sys,importlib.metadata as m; assert sys.version_info[:3]==(3,13,5); assert [m.version(x) for x in ("cryptography","cffi","pycparser")]==["46.0.4","2.0.0","3.0"]'
site=$("$py" -c 'import sysconfig;print(sysconfig.get_path("purelib"))')
mkdir "$dst"; cp -a "$src/." "$dst/"; cd "$dst"; mkdir -p runtime/{bin,lib/python3.13,share/tcltk,licenses}; cp "$py" runtime/bin/python3.13
cp -a /usr/lib/python3.13/. runtime/lib/python3.13/; rm -rf runtime/lib/python3.13/{site-packages,dist-packages}; mkdir runtime/lib/python3.13/dist-packages
for p in "$site"/{cryptography*,cffi*,pycparser*,_cffi_backend*}; do cp -a "$p" runtime/lib/python3.13/dist-packages/; done
cp -a /usr/share/tcltk/{tcl8.6,tk8.6} runtime/share/tcltk/; find runtime -type d -name __pycache__ -prune -exec rm -rf {} +
rm -f runtime/lib/python3.13/config-3.13-x86_64-linux-gnu/libpython3.13.so
p=runtime/lib/python3.13/_sysconfigdata__x86_64-linux-gnu.py; cp -L "$p" "$p.copy"; mv -f "$p.copy" "$p"
for n in libtk8.6.so libtcl8.6.so; do cp -L "/usr/lib/x86_64-linux-gnu/$n" "runtime/lib/$n"; done
for p in python3.13 libpython3.13-stdlib libpython3.13-minimal libtk8.6 libtcl8.6 tk8.6 tcl8.6; do if [ -f "/usr/share/doc/$p/copyright" ]; then cp -L "/usr/share/doc/$p/copyright" "runtime/licenses/$p.txt"; fi; done
cp "$here/runtime-python.sh" runtime/python; chmod u+x runtime/python runtime/bin/python3.13
cp "$here/"{launch-operator.sh,install-portable-linux.sh,uninstall-portable-linux.sh,RUNTIME.md} .
./runtime/python python/hvpreflight.py /tmp
