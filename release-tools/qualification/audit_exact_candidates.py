#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Inventory immutable native package bytes. Never infer redistribution rights."""
import argparse
import hashlib
import json
import re
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

PINS = {
    'windows': ('Eva-Galaxy-Fk1-Hyper-1.0-Windows-x64-CANDIDATE.zip', '906b52f5eaec8dbed2bdb8d9b38de53ab01fdd2bd4094148c1775c0978f2677f'),
    'linux': ('Eva-Galaxy-Fk1-Hyper-1.0-Linux-x64-CANDIDATE.tar.gz', '2445b1e9eca351741d019e26dda2c68d5c3482793ec05ad7fcb8726320e58ee5'),
}
def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()
def require(ok, message):
    if not ok:
        raise RuntimeError(message)
def safe(n):
    p = PurePosixPath(n)
    require(n and not p.is_absolute() and '..' not in p.parts and '\\' not in n and ':' not in n, 'unsafe archive path')
    return p.as_posix()
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('platform', choices=PINS)
    parser.add_argument('archive', type=Path)
    parser.add_argument('output', type=Path)
    a = parser.parse_args()
    name, pin = PINS[a.platform]
    require(a.archive.name == name and sha(a.archive) == pin, 'archive pin mismatch')
    files = {}
    seen = set()
    def entry(n, f):
        n = safe(n)
        require(n not in seen, 'duplicate archive path: '+n)
        seen.add(n)
        if f is None:
            return
        with f:
            first = f.read(4)
            digest = hashlib.sha256(first)
            data = bytearray(first) if PurePosixPath(n).name == 'SHA256SUMS.txt' else None
            size = len(first)
            for block in iter(lambda: f.read(1 << 20), b''):
                digest.update(block)
                size += len(block)
                if data is not None:
                    data.extend(block)
            files[n] = dict(sha256=digest.hexdigest(), size=size, format='PE' if first[:2] == b'MZ' else 'ELF' if first == b'\x7fELF' else None)
            if data is not None:
                files[n]['manifest_text'] = data.decode('utf-8')
    if a.platform == 'windows':
        with zipfile.ZipFile(a.archive) as z:
            for i in z.infolist():
                require((i.external_attr >> 16) & 0o170000 != 0o120000, 'symlink refused')
                entry(i.filename, None if i.is_dir() else z.open(i))
        prefix = ''
    else:
        with tarfile.open(a.archive, 'r:gz') as t:
            for i in t:
                require(i.isdir() or i.isfile(), 'nonregular tar member refused')
                entry(i.name, t.extractfile(i) if i.isfile() else None)
        prefix = 'Eva-Galaxy-Fk1-Hyper-1.0-Linux-x64/'
    manifest = prefix + 'SHA256SUMS.txt'
    require(manifest in files, 'manifest absent')
    expected = {}
    for line in files[manifest]['manifest_text'].splitlines():
        h, n = line.split('  ', 1)
        n = prefix + safe(n)
        require(re.fullmatch('[a-f0-9]{64}', h) and n not in expected and n != manifest, 'invalid manifest')
        expected[n] = h
    require(set(expected) | {manifest} == set(files), 'manifest coverage mismatch')
    for n, h in expected.items():
        require(files[n]['sha256'] == h, 'bad member hash: '+n)
    for row in files.values():
        row.pop('manifest_text', None)
    notices = sorted(n for n in files if re.search(r'licen[cs]e|copyright|notice|copying|patents', n, re.I))
    native = {n: v for n, v in files.items() if v['format']}
    report = {
        'source_commit': 'bab4f4864618d75e7779b2e6a1f13f0f244570e2',
        'original_run': 51393302433, 'archive': name, 'sha256': pin,
        'integrity': 'PASS', 'manifest_entries': len(expected),
        'native_objects_visible_in_archive': native, 'notice_paths': notices,
        'all_files': files,
        'redistribution': 'REVIEW REQUIRED: inventory is not proof of licence coverage, upstream provenance or recipient rights',
        'scope': 'Outer archive and its manifest; not an inventory of objects hidden inside executable installers',
    }
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    print(f'{name}: {len(expected)} manifest entries, {len(native)} visible native objects, {len(notices)} notice paths; integrity PASS')
if __name__ == '__main__':
    main()
