#!/usr/bin/env python3
"""Check the frozen canonical module and source-only repository structure."""
from pathlib import Path, PurePosixPath
import ast, hashlib, subprocess, sys

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = ROOT / "maintenance-B"

def main():
    seen = set()
    for line in (CANONICAL / "CANONICAL-SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        expected, name = line.split("  ", 1)
        rel = PurePosixPath(name)
        if rel.is_absolute() or ".." in rel.parts or name in seen:
            raise RuntimeError(f"Invalid manifest entry: {name}")
        seen.add(name)
        p = CANONICAL / name
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != expected:
            raise RuntimeError(f"Canonical integrity mismatch: {name}")
    if not seen:
        raise RuntimeError("Canonical manifest is empty")
    print(f"PASS: {len(seen)} canonical manifest entries")
    if (ROOT / ".git").exists():
        paths = [ROOT / x for x in subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0") if x]
    else:
        paths = [p for p in ROOT.rglob("*") if p.is_file()]
    count = 0
    for p in paths:
        rel = p.relative_to(ROOT)
        if p.is_symlink() or rel.parts[0].lower() == "releases" or p.suffix.lower() in {".exe", ".dll", ".so", ".dylib", ".zip", ".whl", ".syso", ".key", ".unlock", ".pfx", ".p12"}:
            raise RuntimeError(f"Unexpected binary, credential or release: {rel}")
        if p.suffix == ".py":
            ast.parse(p.read_bytes(), filename=str(rel))
            count += 1
    print(f"PASS: {count} Python sources parse; source-only inventory")
    for required in ("LICENSE", "NOTICE", "README.md", "sdk/go.mod", "maintenance-B/go.mod", "installer/inno/Setup.iss", "installer/linux/python/setup_linux.py", "installer-managed/managed-setup/Deploy-Managed.ps1"):
        if not (ROOT / required).is_file():
            raise RuntimeError(f"Missing {required}")

if __name__ == "__main__":
    main()
