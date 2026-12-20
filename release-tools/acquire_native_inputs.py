#!/usr/bin/env python3
"""Acquire the previously tested native toolchain and pinned wheel versions.
For private native qualification only. Official HTTPS metadata and historical
compiler pins are checked; this is not independent redistribution clearance.
"""
import argparse, hashlib, json, platform, subprocess, sys, tarfile, urllib.request, zipfile
from pathlib import Path

GO={
 'windows-amd64':('go1.27.3.windows-amd64.zip','f26081f438319757f8a1b46d7d0b2c5ec7583d4038e485e0aa725cfde7885fff'),
 'darwin-amd64':('go1.27.3.darwin-amd64.tar.gz','b6f8e931e4ab497fcde6da8ae4499a58f9d258e55c8a80824a516eae5950a750'),
 'darwin-arm64':('go1.27.3.darwin-arm64.tar.gz','dd3908cf20959d798c1e06ebe5b72213f0505ce01373b40ce3110975a6cd99c2')}
COMMON={'altgraph':'0.17.5','cffi':'2.0.0','cryptography':'46.0.4','packaging':'26.4','pycparser':'3.0','pyinstaller':'6.16.0','pyinstaller-hooks-contrib':'2026.11','setuptools':'84.2.1'}
EXTRA={'windows':{'pefile':'2023.2.7','pywin32-ctypes':'0.2.3'},'darwin':{'macholib':'1.16.4'}}

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(*args):subprocess.run([str(x) for x in args],check=True,timeout=600)
def getjson(url):
    with urllib.request.urlopen(url,timeout=60) as r:return json.load(r)
def require(ok,msg):
    if not ok:raise RuntimeError(msg)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output',type=Path);a=p.parse_args()
    arch={'amd64':'amd64','x86_64':'amd64','arm64':'arm64','aarch64':'arm64'}.get(platform.machine().lower());osname='windows' if sys.platform=='win32' else sys.platform
    target=f'{osname}-{arch}';require(target in GO,'unsupported native platform');require(sys.version_info[:3]==(3,13,17),'Python 3.13.17 required')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);wheels=out/'wheels';wheels.mkdir();name,expected=GO[target]
    index=getjson('https://go.dev/dl/?mode=json&include=all');files=[f for r in index if r['version']=='go1.27.3' for f in r['files'] if f['filename']==name]
    require(len(files)==1 and files[0]['sha256']==expected,'official compiler metadata does not match historical pin')
    archive=out/name
    with urllib.request.urlopen('https://go.dev/dl/'+name,timeout=120) as r,archive.open('xb') as f:
        while b:=r.read(1024*1024):f.write(b)
    require(sha(archive)==expected,'compiler archive hash mismatch')
    if name.endswith('.zip'):
        with zipfile.ZipFile(archive) as z:z.extractall(out)
    else:
        with tarfile.open(archive) as t:t.extractall(out,filter='data')
    pins=dict(COMMON,**EXTRA[osname]);wheel_records=[];lines=[]
    for pkg,ver in sorted(pins.items()):
        run(sys.executable,'-m','pip','--isolated','download','--disable-pip-version-check','--index-url','https://pypi.org/simple','--only-binary=:all:','--no-deps','--dest',wheels,f'{pkg}=={ver}')
        candidates=[x for x in wheels.glob('*.whl') if x.name.lower().split('-')[0].replace('_','-')==pkg]
        require(len(candidates)==1,'unexpected wheel inventory for '+pkg);w=candidates[0];actual=sha(w)
        metadata=getjson(f'https://pypi.org/pypi/{pkg}/{ver}/json');matched=[u for u in metadata['urls'] if u['filename']==w.name and u['digests']['sha256']==actual and not u.get('yanked')]
        require(len(matched)==1,'wheel hash not present in official version metadata: '+w.name)
        wheel_records.append({'package':pkg,'version':ver,'filename':w.name,'sha256':actual});lines.append(f'{pkg}=={ver} --hash=sha256:{actual}')
    locked=out/'requirements-hashed.txt';locked.write_text('\n'.join(lines)+'\n',encoding='utf-8')
    run(sys.executable,'-m','venv',out/'venv');python=out/'venv'/('Scripts/python.exe' if osname=='windows' else 'bin/python')
    run(python,'-m','pip','--isolated','install','--no-index','--no-deps','--require-hashes','--find-links',wheels,'-r',locked);run(python,'-m','pip','check')
    (out/'provenance.json').write_text(json.dumps({'scope':'historical compiler hash and official HTTPS wheel metadata; independent redistribution and Python toolchain provenance review remain open','target':target,'compiler':files[0],'python':sys.version,'wheels':wheel_records},indent=2),encoding='utf-8')
    print('Inputs verified against pins; native build can proceed.')
if __name__=='__main__':main()
