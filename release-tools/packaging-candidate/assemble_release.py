#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Assemble verified source/developer assets and, when supplied, native candidates.
Never labels unaccepted binaries a published or production release.
"""
import argparse, hashlib, json, os, shutil, sys, tarfile, zipfile
from pathlib import Path

NAME='Eva-Galaxy-Fk1-Hyper-1.0'; BASE='bab4f4864618d75e7779b2e6a1f13f0f244570e2'

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def manifest(root):
    m=root/'SHA256SUMS.txt'
    if m.exists():m.unlink()
    fs=sorted(p for p in root.rglob('*') if p.is_file());assert not any(p.is_symlink() for p in root.rglob('*'))
    m.write_text(''.join(f'{sha(p)}  {p.relative_to(root).as_posix()}\n' for p in fs),encoding='utf-8');return fs+[m]
def verified_zip(root,out,*,preserve_manifest=False):
    files=sorted(p for p in root.rglob('*') if p.is_file()) if preserve_manifest else manifest(root)
    with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        for p in files:z.write(p,p.relative_to(root).as_posix())
    with zipfile.ZipFile(out) as z:
        assert z.testzip() is None
        rows={line.split('  ',1)[1]:line.split('  ',1)[0] for line in z.read('SHA256SUMS.txt').decode().splitlines()}
        assert set(z.namelist())==set(rows)|{'SHA256SUMS.txt'} and len(z.namelist())==len(rows)+1
        for n,d in rows.items():
            with z.open(n) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==d,n
    print('Verified',out.name,len(rows),'files')
def source_files(root):
    rows={line.split('  ',1)[1]:line.split('  ',1)[0] for line in (root/'SHA256SUMS.txt').read_text().splitlines()}
    for n,h in rows.items():
        p=root/n;assert p.is_file() and not p.is_symlink() and sha(p)==h,n
    return list(rows)+['SHA256SUMS.txt']
def clone(root,dst,files):
    dst.mkdir(parents=True,exist_ok=False)
    for n in files:
        p=dst/n;p.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(root/n,p)

def check_windows(p):
    with zipfile.ZipFile(p) as z:
        names=z.namelist();assert len(names)==len(set(names)) and all(not n.startswith('/') and '..' not in n.split('/') and '\\' not in n for n in names)
        rows=dict((n,h) for h,n in (line.split('  ',1) for line in z.read('SHA256SUMS.txt').decode().splitlines()))
        assert set(names)==set(rows)|{'SHA256SUMS.txt'}
        for n,h in rows.items():
            with z.open(n) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==h,n
        setup='Eva-Galaxy-Fk1-Hyper-1.0-Managed-Setup-CANDIDATE.exe'
        for n in (setup,'desktop-only/Setup.exe'):
            with z.open(n) as f:assert f.read(2)==b'MZ',n
        evidence=json.loads(z.read('packaging-evidence/managed-setup-package.json'))
        assert evidence['managed_bundle_tests']=='PASS' and evidence['inner_install_verify_uninstall']=='PASS'
        assert evidence['candidate_sha256']==rows[setup]
        return {'files':len(rows),'evidence':evidence}

def check_linux(p,src):
    prefix=NAME+'-Linux-x64/'
    with tarfile.open(p,'r:gz') as t:
        fs={}
        for m in t.getmembers():
            assert (m.name==prefix[:-1] or m.name.startswith(prefix)) and '..' not in m.name.split('/') and (m.isfile() or m.isdir()),m.name
            if m.isfile():
                n=m.name[len(prefix):];assert n not in fs;n and fs.update({n:m})
        rows=dict((n,h) for h,n in (line.split('  ',1) for line in t.extractfile(fs['SHA256SUMS.txt']).read().decode().splitlines()))
        assert set(fs)==set(rows)|{'SHA256SUMS.txt'}
        for n,h in rows.items():
            with t.extractfile(fs[n]) as f:assert hashlib.file_digest(f,'sha256').hexdigest()==h,n
        for n in ('hypervelocity','eva-signerd','evchannel-auditscan','runtime/bin/python3.13'):
            with t.extractfile(fs[n]) as f:assert f.read(4)==b'\x7fELF',n
        assert rows['python/evastyle.py']==sha(src/'sdk/python/evastyle.py')
        return {'files':len(rows),'sha256':sha(p)}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('repo',type=Path);a.add_argument('output',type=Path);a.add_argument('--native-dir',type=Path);a.add_argument('--tools',type=Path);args=a.parse_args()
    src=args.repo.resolve(strict=True);dest=args.output.resolve();dest.mkdir(parents=True,exist_ok=False);assets=dest/'Releases';assets.mkdir();work=dest/'work';work.mkdir();files=source_files(src);print('Verified source manifest:',len(files)-1)
    basefiles=['LICENSE','NOTICE','THIRD-PARTY.md','SECURITY.md','CURRENT-RELEASE-GATES.md']
    exact=work/'source';clone(src,exact,files);verified_zip(exact,assets/(NAME+'-SOURCE.zip'),preserve_manifest=True)
    sdkfiles=[n for n in files if n.startswith(('sdk/','maintenance-B/','dependencies/'))]+basefiles
    sdk=work/'sdk';clone(src,sdk,sdkfiles)
    (sdk/'READ-FIRST.md').write_text('# FK1-Hyper 1.0 SDK\n\nIncludes Go channel SDK, native command sources, canonical FK-1 dependency, Python modules, tests and examples. Preserve the sibling `sdk` and `maintenance-B` directories. See sdk/BUILD.md and sdk/python/README.md. Exact source from '+BASE+'. Go module ID remains `vtmlabs.local/evachannel`; this is a source SDK, not a separately published module registry package.\n')
    verified_zip(sdk,assets/(NAME+'-SDK.zip'))
    modules=work/'modules';clone(src,modules,sdkfiles)
    (modules/'MODULES.md').write_text('# Go and Python modules\n\n- Go: `sdk/go.mod`, `sdk/channel`, `sdk/internal`, `sdk/cmd`. The canonical dependency is included next to `sdk/`.\n- Python: `sdk/python` contains the real client, provisioner, profiles, GUI, staging, transfer and recovery modules. Add that directory to PYTHONPATH after installing the pinned requirements, and use matching native executables.\n- Python modules are supplied as source; no new PyPI wheel or registry publication is asserted.\n- Original standalone FK-1 Go and Python distributions are linked in the public README.\n')
    verified_zip(modules,assets/(NAME+'-SDK-MODULES.zip'))
    dev=work/'dev';clone(src,dev,files)
    if args.tools:
        tools=args.tools.resolve(strict=True);p=dev/'release-packaging';p.mkdir()
        for n in ('build_linux_candidate.py','test_packaged_linux.py','build_windows_managed_candidate.py','assemble_release.py','build-release-candidates.yml','QUALIFICATION.json','PACKAGING.md'):
            if (tools/n).is_file():shutil.copy2(tools/n,p/n)
    (dev/'START-HERE.md').write_text('# FK1-Hyper 1.0 developer kit\n\nComplete source, SDK, examples, native build and installer sources, requirements, CI and historical qualification documents. Follow docs/DEVELOPMENT.md and CURRENT-RELEASE-GATES.md. This archive includes no prebuilt third-party runtime or secret material. Additional release packaging helpers are separate from the qualified source baseline.\n')
    verified_zip(dev,assets/(NAME+'-DEV-KIT.zip'))
    deps=work/'dependencies';clone(src,deps,[n for n in files if n.startswith('dependencies/')]+basefiles+['sdk/go.mod','maintenance-B/go.mod','sdk/python/requirements-staging.txt','release-tools/NATIVE-BUILD.md','release-tools/acquire_native_inputs.py'])
    (deps/'READ-FIRST.md').write_text('# Dependency inputs\n\nPinned requirements and acquisition/build instructions. No external runtime binaries or wheels are redistributed in this archive. Review exact native distribution provenance and licence obligations before packaging.\n')
    verified_zip(deps,assets/(NAME+'-DEPENDENCIES.zip'))
    for n in ('LICENSE','NOTICE','THIRD-PARTY.md'):shutil.copy2(src/n,assets/n)
    if args.tools and (args.tools/'QUALIFICATION.json').is_file():shutil.copy2(args.tools/'QUALIFICATION.json',assets/'QUALIFICATION.json')
    native=[]
    if args.native_dir:
        nd=args.native_dir.resolve(strict=True)
        for n in ('Eva-Galaxy-Fk1-Hyper-1.0-Linux-x64-CANDIDATE.tar.gz','Eva-Galaxy-Fk1-Hyper-1.0-Windows-x64-CANDIDATE.zip'):
            matches=list(nd.rglob(n));assert len(matches)==1,n
            shutil.copy2(matches[0],assets/n);native.append(n)
        assert len(native)==2
        qualification=list(nd.rglob('linux-packaged-setup.json'));assert len(qualification)==1
        linux_evidence=json.loads(qualification[0].read_text());assert all(linux_evidence[k]=='PASS' for k in ('install','shortcut','launch','installed_consumer','tamper_refusal','uninstall'))
        inspection={'linux':check_linux(assets/native[0],src),'linux_test':linux_evidence,'windows':check_windows(assets/native[1])}
        (assets/'NATIVE-PACKAGING-QUALIFICATION.json').write_text(json.dumps(inspection,indent=2))
    (assets/'READ-FIRST.md').write_text('# EVA-GALAXY FK1-Hyper 1.0 Prototype\n\n**'+('NATIVE DISTRIBUTION CANDIDATES — NOT A CLEARED PUBLIC BINARY RELEASE' if native else 'SOURCE AND DEVELOPER RELEASE STAGING — NATIVE BINARIES NOT INCLUDED')+'**\n\nQualified source: `'+BASE+'`. Apache-2.0 for project source; third-party components keep their own licences.\n\nNative qualification run #2 and the 4,096-confirmation Linux network endurance run passed. The runner originally retained evidence only, not the binaries. The Windows managed deployment, independent security/rollback-anchor review, bundled-runtime provenance and redistribution, and signing remain separate acceptance gates. Do not claim production/confidential-use qualification.\n\n'+('Both native package candidates are present. They have scoped native packaging checks, not full deployment or redistribution acceptance. Windows outer managed setup is for reviewed disposable VM qualification only; desktop-only Setup.exe requires a provisioned signer and broker. Linux was built with a bundled runtime against the runner platform.\n' if native else 'This folder contains the exact qualified source, SDK, modules, developer kit and dependency inputs. Do not publish these as a complete binary release. The native packaging runner must create the two actual native packages first.\n')+'\nFor GitHub Releases, upload individual approved assets, rather than committing generated binaries into the source tree. Verify SHA256SUMS.txt. Do not publish candidates as accepted final applications.\n')
    final=dest/(NAME+('-RELEASE-CANDIDATES.zip' if native else '-RELEASE-STAGING.zip'));verified_zip(assets,final)
    shutil.rmtree(work);print('Created',final)
if __name__=='__main__':main()
