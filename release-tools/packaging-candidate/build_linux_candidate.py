#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a relocatable Linux x64 package using pinned native runner inputs.
Candidate only: third-party provenance, host compatibility and distribution review remain open.
"""
import argparse, hashlib, importlib.metadata as md, json, os, platform, re, shutil, subprocess, sys, sysconfig, tarfile, tkinter as tk, urllib.request
from pathlib import Path

VERSIONS={'cryptography':'46.0.4','cffi':'2.0.0','pycparser':'3.0'}
NAMES=('hypervelocity','eva-signerd','evchannel-auditscan')
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def run(*args,**kw): return subprocess.run([str(x) for x in args],check=True,timeout=900,**kw)
def output(*args): return subprocess.check_output([str(x) for x in args],text=True,timeout=60).strip()
def manifest(root):
    files=sorted(p for p in root.rglob('*') if p.is_file())
    require(not any(p.is_symlink() for p in root.rglob('*')),'linked payload refused')
    (root/'SHA256SUMS.txt').write_text(''.join(f'{sha(p)}  {p.relative_to(root).as_posix()}\n' for p in files),encoding='utf-8')
def copytree(src,dst):
    shutil.copytree(src,dst,symlinks=False,ignore=shutil.ignore_patterns('__pycache__','*.pyc','*.pyo','site-packages','dist-packages','config-*'))

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('repo',type=Path);ap.add_argument('out',type=Path);a=ap.parse_args()
    root=a.repo.resolve(strict=True);out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
    require(sys.platform=='linux' and platform.machine()=='x86_64' and os.getuid()!=0,'ordinary-user native Linux x64 required')
    require(sys.version_info[:3]==(3,13,5),'Python 3.13.5 required')
    go=output('go','version');require(go=='go version go1.27.3 linux/amd64','native Go pin mismatch')
    env=dict(os.environ,GOTOOLCHAIN='local',GOPROXY='off',GOWORK='off',CGO_ENABLED='0');env.pop('GOOS',None);env.pop('GOARCH',None);env.pop('GOFLAGS',None)
    bundle=out/'Eva-Galaxy-Fk1-Hyper-1.0-Linux-x64';bundle.mkdir();evidence=out/'evidence';evidence.mkdir();runtime=bundle/'runtime';(runtime/'bin').mkdir(parents=True);(runtime/'lib').mkdir();(runtime/'share/tcltk').mkdir(parents=True);licenses=runtime/'licenses';licenses.mkdir()
    source=root/'installer/linux'
    for name in ('Install-Fk1-Hyper.sh','install-portable-linux.sh','uninstall-portable-linux.sh','launch-operator.sh','verify_package.py','README-FIRST.md'): shutil.copy2(source/name,bundle/name)
    copytree(root/'sdk/python',bundle/'python');shutil.copy2(root/'release-tools/desktop.py',bundle/'python/desktop.py');shutil.copy2(source/'python/setup_linux.py',bundle/'python/setup_linux.py')
    for name in ('LICENSE','NOTICE','SECURITY.md','THIRD-PARTY.md','CURRENT-RELEASE-GATES.md'):shutil.copy2(root/name,bundle/name)
    for name in NAMES:
        run('go','build','-trimpath','-buildvcs=false','-o',bundle/name,'./cmd/'+name,cwd=root/'sdk',env=env)
    shutil.copy2(Path(sys.executable).resolve(),runtime/'bin/python3.13')
    stdlib=Path(sysconfig.get_path('stdlib')).resolve();copytree(stdlib,runtime/'lib/python3.13')
    libdir=Path(sysconfig.get_config_var('LIBDIR'));shared=list(libdir.glob('libpython3.13.so*'));require(shared,'CPython shared library missing')
    for f in shared:shutil.copy2(f.resolve(),runtime/'lib'/f.name)
    # Tcl/Tk script paths come from the actual native graphical interpreter.
    window=tk.Tk();window.withdraw()
    try:tcl=Path(window.tk.eval('info library'));tkpath=Path(window.tk.eval('set tk_library'))
    finally:window.destroy()
    require(tcl.name=='tcl8.6' and tkpath.name=='tk8.6','Tk/Tcl 8.6 expected')
    copytree(tcl,runtime/'share/tcltk/tcl8.6');copytree(tkpath,runtime/'share/tcltk/tk8.6')
    import _tkinter
    ldd=output('ldd',_tkinter.__file__);require('not found' not in ldd,'missing native Tk dependency')
    for name in ('libtcl8.6.so','libtk8.6.so'):
        m=re.search(r'^\s*('+re.escape(name)+r'(?:\.\d+)*)\s+=>\s+(\S+)',ldd,re.M);require(m,'linked '+name+' not found');shutil.copy2(Path(m[2]).resolve(),runtime/'lib'/m[1])
    # Acquire exact wheels from HTTPS index; record and validate official published wheel digests.
    wheels=out/'wheels';wheels.mkdir();records=[];locked=[]
    for name,version in VERSIONS.items():
        run(sys.executable,'-m','pip','--isolated','download','--disable-pip-version-check','--index-url','https://pypi.org/simple','--only-binary=:all:','--no-deps','--dest',wheels,f'{name}=={version}')
        matches=[f for f in wheels.glob('*.whl') if f.name.split('-')[0].replace('_','-').lower()==name];require(len(matches)==1,'wheel inventory mismatch: '+name);f=matches[0];digest=sha(f)
        with urllib.request.urlopen(f'https://pypi.org/pypi/{name}/{version}/json',timeout=60) as response:data=json.load(response)
        require(any(x['filename']==f.name and x['digests']['sha256']==digest and not x.get('yanked') for x in data['urls']),'wheel digest does not match official metadata')
        records.append({'name':name,'version':version,'wheel':f.name,'sha256':digest});locked.append(f'{name}=={version} --hash=sha256:{digest}')
    lock=out/'requirements-hashed.txt';lock.write_text('\n'.join(locked)+'\n')
    site=runtime/'lib/python3.13/site-packages';site.mkdir();run(sys.executable,'-m','pip','--isolated','install','--no-index','--no-deps','--require-hashes','--no-compile','--find-links',wheels,'--target',site,'-r',lock)
    for p in list(runtime.rglob('__pycache__')):
        if p.is_dir():shutil.rmtree(p)
    for p in list(runtime.rglob('*.pyc')):p.unlink()
    goroot=Path(output('go','env','GOROOT'));shutil.copy2(goroot/'LICENSE',licenses/'Go-LICENSE.txt')
    for folder in (Path(sys.base_prefix),stdlib):
        for name in ('LICENSE','LICENSE.txt','LICENSE.md'):
            if (folder/name).is_file():shutil.copy2(folder/name,licenses/'CPython-LICENSE.txt')
    if not (licenses/'CPython-LICENSE.txt').is_file():
        with urllib.request.urlopen('https://raw.githubusercontent.com/python/cpython/v3.13.5/LICENSE',timeout=60) as r:(licenses/'CPython-LICENSE.txt').write_bytes(r.read())
    for name in ('libtk8.6','libtcl8.6','tk8.6','tcl8.6'):
        f=Path('/usr/share/doc')/name/'copyright'
        if f.is_file():shutil.copy2(f.resolve(),licenses/(name+'.txt'))
    for pkg in (tcl,tkpath):
        for name in ('license.terms','LICENSE','license.txt'):
            if (pkg/name).is_file():shutil.copy2(pkg/name,licenses/(pkg.name+'-'+name))
    shutil.copy2(root/'finalis/bundled-linux/runtime-python.sh',runtime/'python')
    for name in ('Install-Fk1-Hyper.sh','install-portable-linux.sh','uninstall-portable-linux.sh','launch-operator.sh',*NAMES): (bundle/name).chmod(0o755)
    (runtime/'python').chmod(0o755);(runtime/'bin/python3.13').chmod(0o755)
    (bundle/'RUNTIME.md').write_text('Native Ubuntu 24.04 x64 candidate with bundled CPython 3.13.5, Tcl/Tk 8.6 and pinned wheels. Requires compatible system glibc, X11 and other system libraries. Other distributions are not qualified. The bundled runtime and wheel notices need independent provenance and redistribution review. No system Python is required by the package launcher.\n')
    (bundle/'CANDIDATE-NOTICE.txt').write_text('Qualification candidate, not an accepted public binary release. Read CURRENT-RELEASE-GATES.md. Third-party notices and compatibility require review.\n')
    prov={'source_commit':output('git','-C',root,'rev-parse','HEAD'),'go':go,'python':sys.version,'base_prefix':sys.base_prefix,'tk':tk.TkVersion,'wheels':records,'tk_ldd':ldd,'native_binary_sha256':{n:sha(bundle/n) for n in NAMES},'scope':'runner toolchain and official wheel metadata; independent provenance and redistribution review open'}
    (evidence/'linux-provenance.json').write_text(json.dumps(prov,indent=2));shutil.copy2(evidence/'linux-provenance.json',bundle/'runtime-provenance.json');shutil.copy2(lock,bundle/'runtime-requirements-hashed.txt')
    manifest(bundle)
    run(bundle/'runtime/python',bundle/'verify_package.py');run(bundle/'runtime/python',bundle/'python/hvpreflight.py',out)
    run(bundle/'runtime/python','-c','import sys,tkinter,importlib.metadata as m; assert sys.version_info[:3]==(3,13,5); print(tkinter.TkVersion,[m.version(x) for x in ("cryptography","cffi","pycparser")])')
    print('Built candidate at',bundle)
if __name__=='__main__':main()
