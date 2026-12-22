#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Seal the current managed native Windows candidate with freshly calculated pins.
Build and package tests only; never installs privileged accounts or services.
"""
import argparse, hashlib, importlib.util, json, os, re, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path

def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(*args,**kw):subprocess.run([str(x) for x in args],check=True,timeout=900,**kw)
def pin_go(path, mapping):
    s=path.read_text(encoding='utf-8')
    for key,p in mapping.items():
        pattern=r'("'+re.escape(key)+r'"\s*:\s*")[0-9a-f]{64}("[,])'
        s,count=re.subn(pattern,lambda m:m[1]+sha(p)+m[2],s);require(count==1,'missing or duplicate Go pin '+key)
    path.write_text(s,encoding='utf-8',newline='\n')
def pin_ps(path,mapping):
    s=path.read_text(encoding='utf-8')
    for key,p in mapping.items():
        pattern=r"('"+re.escape(key)+r"'\s*=\s*')[0-9a-f]{64}(')"
        s,count=re.subn(pattern,lambda m:m[1]+sha(p)+m[2],s);require(count==1,'missing or duplicate PowerShell pin '+key)
    path.write_text(s,encoding='utf-8',newline='\n')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo',type=Path);p.add_argument('native',type=Path);p.add_argument('go',type=Path);p.add_argument('dest',type=Path);a=p.parse_args()
    root=a.repo.resolve(strict=True);native=a.native.resolve(strict=True);go=a.go.resolve(strict=True);dest=a.dest.resolve();dest.mkdir(parents=True,exist_ok=False)
    require(sys.platform=='win32','native Windows required');env=dict(os.environ,GOTOOLCHAIN='local',GOPROXY='off',GOWORK='off',CGO_ENABLED='0');env.pop('GOOS',None);env.pop('GOARCH',None);env.pop('GOFLAGS',None)
    require(subprocess.check_output([str(go),'version'],text=True,env=env).strip()=='go version go1.27.3 windows/amd64','native Go version mismatch')
    src=root/'installer-managed'; components={name:native/'managed-components'/name for name in ('eva-signerd.exe','hvflushservice.exe','hvsignerbridge.exe','hvstagebarrier.exe')}; components.update({'Setup.exe':native/'Setup.exe','hypervelocity.exe':native/'bin/hypervelocity.exe'})
    require(all(x.is_file() for x in components.values()),'native input missing'); require(all(x.read_bytes()[:2]==b'MZ' for x in components.values()),'native binary type mismatch')
    pack=dest/'managed-candidate';pack.mkdir();evidence=dest/'evidence';evidence.mkdir(); launcher=dest/'launcher-source';setup=dest/'setup-source';shutil.copytree(src/'managed-launcher',launcher);shutil.copytree(src/'managed-setup',setup)
    launcher_pins={'Setup.exe':components['Setup.exe'],'bridge/hvsignerbridge.exe':components['hvsignerbridge.exe'],**{'bin/'+n:components[n] for n in ('eva-signerd.exe','hvflushservice.exe','hvstagebarrier.exe','hypervelocity.exe')}}
    pin_go(launcher/'main_windows.go',launcher_pins);run(go,'test','./...','-count=1',cwd=launcher,env=env)
    launch=pack/'Launch-Fk1-Hyper.exe';run(go,'build','-trimpath','-buildvcs=false','-ldflags=-H windowsgui','-o',launch,'.',cwd=launcher,env=env);components['Launch-Fk1-Hyper.exe']=launch
    controller=setup/'Deploy-Managed.ps1';pin_ps(controller,components)
    entries={**{'payload/'+name:path for name,path in components.items()},'source/Deploy-Managed.ps1':controller};pin_go(setup/'pins.go',entries)
    with zipfile.ZipFile(setup/'managed.zip','x',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        for name,path in sorted(entries.items()):
            require(path.stat().st_size<=128<<20,'component exceeds existing installer guard');z.writestr(name,path.read_bytes())
    spec=importlib.util.spec_from_file_location('managed_icon',setup/'windows_icon_resource.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    artwork=(setup/'fk1-hyper.ico').read_bytes();(setup/'product_windows_amd64.syso').write_bytes(module.resource_object(artwork))
    run(go,'test','./...','-count=1',cwd=setup,env=env)
    full=pack/'Eva-Galaxy-Fk1-Hyper-1.0-Managed-Setup-CANDIDATE.exe';run(go,'build','-trimpath','-buildvcs=false','-ldflags=-H windowsgui','-o',full,'.',cwd=setup,env=env)
    icons=module.verify_pe_icon(full.read_bytes(),artwork)
    # Exercise the actual inner installation executable on a real ordinary path.
    # A service or signer is not deployed: this is not managed first-launch acceptance.
    with tempfile.TemporaryDirectory(prefix='fk1-package-') as tmp:
        install=Path(tmp).resolve()/'install';exe=components['Setup.exe']
        for mode in ('install','verify','install'):run(exe,'--test-'+mode,install)
        require((install/'EVA-HYPERVELOCITY/EVA-HYPERVELOCITY.exe').is_file(),'installed app absent')
        marker=install/'unlisted-test-file';marker.write_text('preserve')
        for mode in ('verify','uninstall'):
            proc=subprocess.run([str(exe),'--test-'+mode,str(install)],timeout=120);require(proc.returncode==1,'changed install was not refused')
        require(marker.read_text()=='preserve','unexpected data removal');marker.unlink();run(exe,'--test-uninstall',install);require(not install.exists(),'uninstall left files')
    (evidence/'managed-setup-package.json').write_text(json.dumps({'scope':'native setup core and sealed R3 build only; no privileged deployment or managed first launch','inner_install_verify_uninstall':'PASS','managed_bundle_tests':'PASS','installer_icon_entries':icons,'embedded_sha256':{k:sha(v) for k,v in entries.items()},'candidate_sha256':sha(full)},indent=2))
    # Keep both the system deployment candidate and the non-elevating desktop candidate clearly separated.
    link=pack/'desktop-only';link.mkdir();shutil.copy2(native/'Setup.exe',link/'Setup.exe');shutil.copy2(native/'Eva-Galaxy-Fk1-Hyper-1.0-Windows-managed-PRIVATE.zip',link/'Eva-Galaxy-Fk1-Hyper-1.0-Windows-managed-PRIVATE.zip')
    for n in ('LICENSE','NOTICE','CURRENT-RELEASE-GATES.md','THIRD-PARTY.md','PRIVATE-TEST-ONLY.txt'):shutil.copy2(native/n,pack/n)
    shutil.copy2(root/'finalis/windows-managed/README.md',pack/'MANAGED-DEPLOYMENT.md');shutil.copytree(native/'evidence',pack/'native-build-evidence');shutil.copytree(evidence,pack/'packaging-evidence')
    notices=pack/'third-party-notices';notices.mkdir();goroot=Path(subprocess.check_output([str(go),'env','GOROOT'],text=True,env=env).strip());shutil.copy2(goroot/'LICENSE',notices/'Go-LICENSE.txt')
    # Collect actual build-environment and frozen payload notices, not an assertion of clearance.
    input_root=native.parent/'native-inputs';venv=input_root/'venv/Lib/site-packages';pybase=Path(sys.base_prefix)
    for base,label in ((venv,'wheel'),(pybase,'python'),(native/'dist/EVA-HYPERVELOCITY','frozen')):
        if not base.is_dir():continue
        for f in base.rglob('*'):
            if f.is_file() and not f.is_symlink() and re.search(r'license|copyright|notice|copying',f.name,re.I) and not re.search(r'\.(exe|dll|pyd|pyc)$',f.name,re.I):
                target=notices/label/f.relative_to(base);target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(f,target)
    (pack/'READ-FIRST.txt').write_text('WINDOWS MANAGED DEPLOYMENT CANDIDATE. Do not publish or use on personal/production systems. The desktop Setup.exe is non-elevating and requires the independently deployed identity signer and durability service. The outer managed installer must pass reviewed disposable Windows VM deployment, service and signer principal, real GUI communication and retirement acceptance. Signing and redistribution clearance remain open.\n')
    # Rebuild inputs and exact checksums are retained for independent review.
    generated=pack/'generated-build-inputs';generated.mkdir();shutil.copy2(launcher/'main_windows.go',generated/'managed-launcher.go');shutil.copy2(controller,generated/'Deploy-Managed.ps1');shutil.copy2(setup/'pins.go',generated/'managed-setup-pins.go')
    files=sorted(x for x in pack.rglob('*') if x.is_file());(pack/'SHA256SUMS.txt').write_text(''.join(f'{sha(x)}  {x.relative_to(pack).as_posix()}\n' for x in files),encoding='utf-8')
    print('Native Windows candidate assembled; managed host deployment remains untested:',full)
if __name__=='__main__':main()
