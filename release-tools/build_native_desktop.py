"""Native developer build: Windows x64 and macOS Intel/Apple Silicon.
No network downloads. Use authenticated, preinstalled native toolchains and dependencies.
The resulting distribution is PRIVATE TEST ONLY until release gates close.
"""
from pathlib import Path
import argparse, hashlib, importlib.metadata, json, os, platform, re, shutil, subprocess, sys, zipfile

ROOT=Path(__file__).resolve().parent.parent
NAMES=('hypervelocity','eva-signerd','evchannel-auditscan')
EXPECTED={'pyinstaller':'6.16.0','cryptography':'46.0.4','cffi':'2.0.0','pycparser':'3.0'}

def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def run(*args,cwd=None,env=None,timeout=900):
    subprocess.run([str(a) for a in args],cwd=cwd,env=env,check=True,timeout=timeout)

def qualify_setup(setup, app_exe, installed, evidence):
    """Native test path only. Never elevate and never enable staging for users."""
    def check(*args, expected=0, env=None, timeout=120):
        proc=subprocess.run([str(x) for x in args],env=env,timeout=timeout,capture_output=True,text=True,errors='replace')
        with (evidence/'setup-test-results.jsonl').open('a',encoding='utf-8') as f:
            f.write(json.dumps({'args':[str(x) for x in args],'exit':proc.returncode,'expected':expected,'stdout':proc.stdout,'stderr':proc.stderr})+'\n')
        if proc.returncode!=expected:raise RuntimeError('unexpected native test result: '+str(args))
    default=dict(os.environ);default.pop('HV_WINDOWS_STAGING_CANDIDATE',None)
    strict=dict(default,HV_WINDOWS_STAGING_CANDIDATE='1')
    check(setup,'--test-install',installed)
    check(setup,'--test-verify',installed)
    check(setup,'--test-install',installed)
    sentinel=installed/'unlisted-qualification-file.txt';sentinel.write_bytes(b'preserve')
    check(setup,'--test-verify',installed,expected=1)
    check(setup,'--test-uninstall',installed,expected=1)
    if sentinel.read_bytes()!=b'preserve':raise RuntimeError('unlisted file changed')
    sentinel.unlink()
    check(setup,'--test-verify',installed)
    check(app_exe,'--startup-evidence',evidence/'frozen-startup-default.json',env=default)
    check(app_exe,'--startup-evidence',evidence/'frozen-startup-strict.json',env=strict)
    check(app_exe,'--consumer-evidence',evidence/'frozen-consumer.json',env=strict,timeout=600)
    check(setup,'--test-uninstall',installed)
    if installed.exists():raise RuntimeError('installation not removed')


def payload(app,dest):
    """Exact ZIP layout required by installer inventory. Refuse links on Windows."""
    app=Path(app);dest=Path(dest)
    if app.name!='EVA-HYPERVELOCITY' or not app.is_dir() or app.is_symlink():raise ValueError('unexpected app root')
    if not (app/'EVA-HYPERVELOCITY.exe').is_file():raise ValueError('missing frozen application')
    with zipfile.ZipFile(dest,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in [app,*sorted(app.rglob('*'))]:
            if p.is_symlink() or (not p.is_file() and not p.is_dir()):raise ValueError('unsafe payload: '+str(p))
            if p.is_file() and p.stat().st_size>256*1024*1024:raise ValueError('oversized payload entry')
            z.write(p,p.relative_to(app.parent).as_posix())
    return digest(dest)

def build():
    from windows_icon_resource import resource_object, verify_pe_icon
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output',type=Path);p.add_argument('--go',type=Path,required=True,help='authenticated native Go 1.27.3 binary');p.add_argument('--dependency-provenance',type=Path,required=True,help='operator-supplied evidence for authenticated native Python/Go and wheels');p.add_argument('--qualify',action='store_true',help='run disposable native packaged tests; Windows requires elevation');p.add_argument('--windows-broker',action='store_true',help='private managed Windows build; requires separately reviewed admin deployment');a=p.parse_args()
    if a.windows_broker and (sys.platform!='win32' or a.qualify):p.error('managed Windows requires separate real-principal qualification, not the legacy self-test')
    if sys.platform not in ('win32','darwin'):p.error('Windows/macOS native build only')
    if sys.version_info[:3]!=(3,13,17):p.error('Python 3.13.17 required')
    arch={'amd64':'amd64','x86_64':'amd64','arm64':'arm64','aarch64':'arm64'}.get(platform.machine().lower())
    if arch is None or (sys.platform=='win32' and arch!='amd64'):p.error('unsupported native architecture')
    for name,version in EXPECTED.items():
        if importlib.metadata.version(name)!=version:p.error(f'{name} {version} required')
    go=a.go.resolve(strict=True);provenance=a.dependency_provenance.resolve(strict=True)
    if not provenance.is_file() or not provenance.stat().st_size:p.error('dependency provenance evidence required')
    env=dict(os.environ,GOTOOLCHAIN='local',GOPROXY='off',GOWORK='off',CGO_ENABLED='0');env.pop('GOOS',None);env.pop('GOARCH',None);env.pop('GOFLAGS',None);env.pop('HV_WINDOWS_STAGING_CANDIDATE',None)
    version=subprocess.check_output([str(go),'version'],env=env,text=True).strip()
    target=('windows' if sys.platform=='win32' else 'darwin')+'/'+arch
    if version!=f'go version go1.27.3 {target}':p.error('native compiler version mismatch: '+version)
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);b=out/'bin';b.mkdir();evidence=out/'evidence';evidence.mkdir()
    shutil.copy2(provenance,evidence/'provided-dependency-provenance.txt')
    subprocess.run([sys.executable,'-m','pip','list','--format=json'],stdout=(evidence/'python-distributions.json').open('w'),check=True)
    suffix='.exe' if sys.platform=='win32' else ''
    for name in NAMES:
        tags=['-tags=hvwindowsstorage,hvwindowsbroker'] if a.windows_broker else (['-tags=hvwindowsstorage'] if sys.platform=='win32' else [])
        run(go,'build','-trimpath','-buildvcs=false',*tags,'-o',b/(name+suffix),'./cmd/'+name,cwd=ROOT/'sdk',env=env)
    if a.windows_broker:
        managed=out/'managed-components';managed.mkdir()
        for name in ('hvsignerbridge','hvflushservice','hvstagebarrier'):
            run(go,'build','-trimpath','-buildvcs=false','-tags=hvwindowsstorage,hvwindowsbroker','-o',managed/(name+suffix),'./cmd/'+name,cwd=ROOT/'sdk',env=env)
        shutil.copy2(managed/'hvstagebarrier.exe',b/'hvstagebarrier.exe')
        shutil.copy2(b/'eva-signerd.exe',managed/'eva-signerd.exe')
        shutil.copy2(ROOT/'finalis/windows-managed/README.md',managed/'README.md')
        (evidence/'managed-components.json').write_text(json.dumps({x.name:digest(x) for x in managed.iterdir()},indent=2))
    (evidence/'native-binaries.json').write_text(json.dumps({'compiler':version,'sha256':{x.name:digest(x) for x in b.iterdir()}},indent=2))
    cmd=[sys.executable,'-m','PyInstaller','--noconfirm','--clean','--onedir','--windowed','--name','EVA-HYPERVELOCITY','--paths',ROOT/'sdk/python','--distpath',out/'dist','--workpath',out/'work','--specpath',out/'spec','--collect-all','cryptography','--copy-metadata','cffi','--copy-metadata','pycparser']
    assets=ROOT/'sdk/python/branding'
    cmd.extend(['--add-data',str(assets/'fk1-hyper.png')+':branding','--add-data',str(assets/'fk1-hyper-header.png')+':branding','--icon',str(assets/('fk1-hyper.ico' if sys.platform=='win32' else 'fk1-hyper.icns'))])
    if sys.platform=='darwin':cmd[cmd.index('--name')+1]='Eva-Galaxy Fk1-Hyper'
    for name in NAMES:
        if not (a.windows_broker and name=='eva-signerd'):cmd.extend(['--add-binary',str(b/(name+suffix))+':bin'])
    if a.windows_broker:
        pins=out/'managed-build.json'
        pins.write_text(json.dumps({'hypervelocity.exe':digest(b/'hypervelocity.exe'),'hvstagebarrier.exe':digest(b/'hvstagebarrier.exe'),'hvsignerbridge.exe':digest(managed/'hvsignerbridge.exe')},indent=2),encoding='utf-8')
        cmd.extend(['--add-binary',str(b/'hvstagebarrier.exe')+':bin','--add-data',str(pins)+':.'])
    cmd.append(ROOT/'release-tools/desktop.py');run(*cmd,cwd=ROOT)
    if a.windows_broker:
        app=out/'dist/EVA-HYPERVELOCITY'
        payload(app,out/'Eva-Galaxy-Fk1-Hyper-1.0-Windows-managed-PRIVATE.zip')
    if sys.platform=='win32':
        app=out/'dist/EVA-HYPERVELOCITY';setup_dir=out/'setup-source';shutil.copytree(ROOT/'release-tools/graphical-setup',setup_dir)
        h=payload(app,setup_dir/'payload.zip');src=setup_dir/'setup.go';text=src.read_text();text,n=re.subn(r'const expectedPayload = "[0-9a-f]{64}"',f'const expectedPayload = "{h}"',text)
        if n!=1:raise RuntimeError('payload hash pin missing')
        src.write_text(text)
        if a.windows_broker:
            gui=setup_dir/'gui_windows.go';g=gui.read_text();g=g.replace('Protected operations require administrator privileges. Use disposable test data only. Setup never elevates automatically.','Managed Windows requires a separately deployed signer and durability service. Setup never elevates or installs services.');gui.write_text(g)
        (setup_dir/'product_windows_amd64.syso').write_bytes(resource_object((setup_dir/'fk1-hyper.ico').read_bytes()));run(go,'test','./...','-count=1',cwd=setup_dir,env=env)
        setup=out/'Setup.exe';run(go,'build','-trimpath','-buildvcs=false','-ldflags=-H windowsgui','-o',setup,'.',cwd=setup_dir,env=env)
        icons=verify_pe_icon(setup.read_bytes(),(setup_dir/'fk1-hyper.ico').read_bytes());(evidence/'setup-icon.json').write_text(json.dumps({'linked_icon_entries':icons,'result':'exact ICO image bytes verified'}))
        if a.qualify:
            installed=out/'qualification-install';app_exe=installed/'EVA-HYPERVELOCITY/EVA-HYPERVELOCITY.exe'
            qualify_setup(setup,app_exe,installed,evidence)
    else:
        app=out/'dist/Eva-Galaxy Fk1-Hyper.app';exe=app/'Contents/MacOS/Eva-Galaxy Fk1-Hyper'
        if a.qualify:
            run(exe,'--startup-evidence',evidence/'frozen-startup.json',timeout=120);run(exe,'--consumer-evidence',evidence/'frozen-consumer.json',timeout=600)
        run('/usr/bin/ditto','-c','-k','--sequesterRsrc','--keepParent',app,out/f'Eva-Galaxy-Fk1-Hyper-1.0-macOS-{arch}.zip')
    for name in ('LICENSE','NOTICE','CURRENT-RELEASE-GATES.md'):shutil.copy2(ROOT/name,out/name)
    from distribution_notice import render_notice
    (out/'THIRD-PARTY.md').write_text(render_notice(target, sys.version.split()[0], EXPECTED),encoding='utf-8')
    (out/'PRIVATE-TEST-ONLY.txt').write_text('Not an accepted public release. Native GUI interaction, signing, licensing and remaining security gates are separate. Supplied provenance evidence is not independently authenticated by this builder.\n')
    artifacts=([out/'Eva-Galaxy-Fk1-Hyper-1.0-Windows-managed-PRIVATE.zip',out/'Setup.exe'] if a.windows_broker else [out/'Setup.exe']) if sys.platform=='win32' else [out/f'Eva-Galaxy-Fk1-Hyper-1.0-macOS-{arch}.zip']
    (evidence/'native-release-assets.json').write_text(json.dumps({'target':target,'native_tests_requested':a.qualify,'scope':'private test only; direct GUI and remaining gates open','assets':{x.name:{'sha256':digest(x),'size':x.stat().st_size} for x in artifacts}},indent=2))
    print('Native build finished; review evidence and mandatory gates before redistribution.')

if __name__=='__main__':build()
