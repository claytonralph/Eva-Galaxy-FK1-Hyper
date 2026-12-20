#!/usr/bin/env python3
"""Offline byte inventory of the exact release candidates; never grants legal or security acceptance."""
import argparse, hashlib, io, json, re, stat, zipfile
from pathlib import Path, PurePosixPath

def digest(data): return hashlib.sha256(data).hexdigest()
def require(ok, msg):
    if not ok: raise ValueError(msg)

def entries(z):
    rows = {}
    for item in z.infolist():
        name = item.filename
        p = PurePosixPath(name)
        require(name and '\\' not in name and not p.is_absolute() and '..' not in p.parts and ':' not in name, 'unsafe member '+name)
        require(name not in rows, 'duplicate member '+name)
        rows[name] = item
    require(z.testzip() is None, 'CRC failure')
    return rows

def verify_manifest(z, rows):
    data = z.read('SHA256SUMS.txt').decode('utf-8')
    expected = {}
    for line in data.splitlines():
        h, name = line.split('  ', 1)
        require(re.fullmatch('[a-f0-9]{64}', h) and name not in expected and name != 'SHA256SUMS.txt', 'invalid manifest row '+name)
        require(name in rows and not rows[name].is_dir(), 'missing '+name)
        require(digest(z.read(name)) == h, 'digest mismatch '+name)
        expected[name] = h
    actual = {n for n, r in rows.items() if not r.is_dir()}
    require(actual == set(expected) | {'SHA256SUMS.txt'}, 'manifest coverage mismatch')
    return len(expected)

def audit(data, name):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        rows = entries(z)
        manifest = verify_manifest(z, rows)
        embedded = 'payload.zip' in rows
        payload = z.read('payload.zip') if embedded else data
        notices = sorted(n for n in rows if not rows[n].is_dir() and re.search(r'license|copying|copyright|notice|patents', PurePosixPath(n).name,re.I))
        with zipfile.ZipFile(io.BytesIO(payload)) as p:
            pr = entries(p)
            files = []; links = []
            for n, item in sorted(pr.items()):
                if item.is_dir(): continue
                b = p.read(n); mode = item.external_attr >> 16
                if stat.S_ISLNK(mode):
                    links.append({'path':n,'sha256':digest(b),'target':b.decode('utf-8','replace')});continue
                magic = b[:4]
                kind = ('PE' if b[:2]==b'MZ' else 'ELF' if magic==b'\x7fELF' else 'Mach-O' if magic.hex() in ('feedface','cefaedfe','feedfacf','cffaedfe','cafebabe','bebafeca','cafebabf','bfbafeca') else None)
                files.append({'path':n,'size':len(b),'sha256':digest(b),'native_format':kind})
            payload_notices = sorted(f['path'] for f in files if re.search(r'license|copying|copyright|notice|patents', PurePosixPath(f['path']).name,re.I))
            # Identify evidence gaps conservatively by filenames. A matching
            # notice is not proof that its content covers a specific binary.
            all_notices = notices + payload_notices
            def found(pattern): return any(re.search(pattern, n, re.I) for n in all_notices)
            gaps = []
            if not found(r'(python[^/]*[/_-].*license|python.*license)'): gaps.append('CPython: exact runtime licence evidence not identified')
            if not found(r'tcl.*(license|copying|notice)'): gaps.append('Tcl: exact runtime licence evidence not identified')
            if not found(r'(?:tk.*license|license.*tk)'): gaps.append('Tk: exact runtime licence evidence not identified')
            if not found(r'openssl.*(license|notice|copying)'): gaps.append('OpenSSL: exact linked/bundled version and licence evidence not identified')
            if 'windows' in name.lower(): gaps.append('Microsoft runtime DLL redistribution entitlement must be verified')
            gaps += ['All native and statically linked third-party components require exact upstream provenance and licence/source-obligation review','No signing/notarisation or security acceptance inferred']
            return {'archive':name,'archive_sha256':digest(data),'outer_manifest_entries':manifest,'payload_sha256':digest(payload),'regular_payload_files':len(files),'symlink_entries':len(links),'native_objects':sum(f['native_format'] is not None for f in files),'outer_notice_paths':notices,'payload_notice_paths':payload_notices,'review_gaps':gaps,'files':files,'symlinks':links}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('bundle',type=Path);a.add_argument('output',type=Path);args=a.parse_args()
    data=args.bundle.read_bytes()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        rows=entries(z);n=verify_manifest(z,rows)
        packages=sorted(x for x in rows if x.startswith('applications/') and x.endswith('.zip'))
        require(len(packages)==4,'expected four application archives')
        results=[audit(z.read(x),x) for x in packages]
    report={'bundle_sha256':digest(data),'bundle_manifest_entries':n,'verdict':'INTEGRITY PASS; REDISTRIBUTION REVIEW OPEN','platforms':results}
    with args.output.open('x',encoding='utf-8') as f:json.dump(report,f,indent=2)
    for r in results:print(r['archive'],r['outer_manifest_entries'],r['regular_payload_files'],r['symlink_entries'],r['native_objects'],len(r['review_gaps']))
if __name__=='__main__':main()
