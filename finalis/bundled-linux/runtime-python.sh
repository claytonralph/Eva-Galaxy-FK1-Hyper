#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
# Ignore operator Python environment and user-site packages.
unset PYTHONPATH PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT PYTHONPYCACHEPREFIX
export PYTHONHOME="$root"
export TCL_LIBRARY="$root/share/tcltk/tcl8.6" TK_LIBRARY="$root/share/tcltk/tk8.6"
export LD_LIBRARY_PATH="$root/lib"
exec "$root/bin/python3.13" -s -B "$@"
