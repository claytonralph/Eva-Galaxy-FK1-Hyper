#!/usr/bin/env python3
"""Verify every listed payload and reject unlisted files or unsafe paths."""
from pathlib import Path, PurePosixPath
import hashlib,sys
root=Path(__file__).resolve().parent
rows={}
for line in (root/'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines():
    h,name=line.split('  ',1);p=PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or len(h)!=64 or any(c not in '0123456789abcdef' for c in h) or p.as_posix() in rows:sys.exit('invalid manifest')
    rows[p.as_posix()]=h
for name,h in rows.items():
    p=root/name
    if not p.is_file() or p.is_symlink() or any(q.is_symlink() for q in p.parents if q!=root and root in q.parents):sys.exit('missing or unsafe: '+name)
    with p.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=h:sys.exit('hash mismatch: '+name)
actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() or p.is_symlink()}
if actual!=set(rows)|{'SHA256SUMS.txt'}:sys.exit('unlisted or missing payload')
print(f'PASS: {len(rows)} manifest entries')
