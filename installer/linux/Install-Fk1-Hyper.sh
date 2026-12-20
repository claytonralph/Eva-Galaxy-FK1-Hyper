#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
exec ./runtime/python python/setup_linux.py
