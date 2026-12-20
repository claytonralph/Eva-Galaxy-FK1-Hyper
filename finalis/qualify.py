#!/usr/bin/env python3
"""FINALIS integrated offline qualification orchestrator. Synthetic data only."""
import argparse, datetime, hashlib, json, os, pathlib, platform, re, shutil, signal, subprocess, sys, tarfile, tempfile, time, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
SDK=ROOT/'sdk'
PIN='65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40'
VERSION='1.0.0-experimental-integrated'

def sha(p):
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--quick',action='store_true',help='short smoke only; mandatory endurance is NOT EXECUTED');a.add_argument('--out',type=pathlib.Path,default=pathlib.Path.home()/('HV-FINALIS-RESULTS-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')));args=a.parse_args()
    out=args.out.resolve(); archive=out.with_suffix('.zip')
    if out==ROOT or ROOT in out.parents or archive.exists(): raise SystemExit('Choose a new results directory outside the package')
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    rows=[]; env=os.environ.copy();env.update(GOTOOLCHAIN='local',GOPROXY='off',GOWORK='off',GOFLAGS='-mod=mod',PYTHONDONTWRITEBYTECODE='1')
    for key in list(env):
        if key.startswith(('EVCH_','HV_JOURNAL','HV_PEER_CLOSE','HV_AUTO_CLOSE','HV_AUDIT_OUT','EVA_SIGNER_EXECUTABLE')):env.pop(key,None)
    osname={'Linux':'linux','Windows':'windows','Darwin':'darwin'}.get(platform.system(),'unsupported');arch={'x86_64':'amd64','AMD64':'amd64','arm64':'arm64','aarch64':'arm64'}.get(platform.machine(),'unsupported');target=osname+'-'+arch;binary=ROOT/'platforms'/target;suffix='.exe' if osname=='windows' else ''
    def mark(name,status,detail='',exitcode=None,elapsed=None):
        row=dict(gate=name,status=status,exit_code=exitcode,detail=detail,seconds=elapsed);rows.append(row);(out/'RESULTS.json').write_text(json.dumps(rows,indent=2)+'\n');print(f'{status:12} {name}: {detail}',flush=True);return status=='PASS'
    def run(name,cmd,cwd=ROOT,extra=None,timeout=900,required=(),check_skips=True):
        print('RUN          '+name,flush=True);start=time.monotonic();log=out/(name+'.log');e=env.copy();e.update(extra or {});rc=None
        try:
            with log.open('wb') as f:
                f.write((json.dumps([str(x) for x in cmd])+'\n').encode());f.flush()
                p=subprocess.Popen([str(x) for x in cmd],cwd=cwd,env=e,stdout=f,stderr=subprocess.STDOUT,start_new_session=osname!='windows',creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if osname=='windows' else 0)
                try:rc=p.wait(timeout=timeout)
                except BaseException:
                    if p.poll() is None:
                        if osname=='windows': subprocess.run(['taskkill','/PID',str(p.pid),'/T','/F'],stdout=f,stderr=f,check=False)
                        else:
                            try:os.killpg(p.pid,signal.SIGKILL)
                            except ProcessLookupError:pass
                        p.wait()
                    if isinstance(sys.exc_info()[1],subprocess.TimeoutExpired):return mark(name,'FAIL','timeout; child tree terminated',p.returncode,round(time.monotonic()-start,3))
                    raise
        except OSError as err:return mark(name,'BLOCKED',str(err),None,round(time.monotonic()-start,3))
        text=log.read_text(errors='replace');elapsed=round(time.monotonic()-start,3)
        if rc!=0:return mark(name,'FAIL','nonzero exit',rc,elapsed)
        if any(not re.search(r'^--- PASS: '+re.escape(t)+r'(?:\s|$)',text,re.M) for t in required):return mark(name,'FAIL','required test pass marker missing',rc,elapsed)
        skips=re.findall(r'^\s*--- SKIP:.*',text,re.M)
        if skips and check_skips:return mark(name,'SKIPPED',f'{len(skips)} explicit skips; review log',rc,elapsed)
        return mark(name,'PASS','executed scope only',rc,elapsed)
    def finish():
        meta={'platform':platform.platform(),'target':target,'python':sys.version,'quick':args.quick,'source_manifest_sha256':sha(ROOT/'SOURCE-SHA256SUMS.txt') if (ROOT/'SOURCE-SHA256SUMS.txt').exists() else None,'time_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'physical_separation':'NOT_ESTABLISHED','version':VERSION}
        (out/'HOST.json').write_text(json.dumps(meta,indent=2)+'\n')
        (out/'SUMMARY.txt').write_text('\n'.join(f'{r["status"]:12} {r["gate"]} {r["detail"]}' for r in rows)+'\nNo production certification. PASS applies only to executed test scope.\n')
        files=sorted(p for p in out.rglob('*') if p.is_file());(out/'SHA256SUMS.txt').write_text(''.join(f'{sha(p)}  {p.relative_to(out).as_posix()}\n' for p in files))
        with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
            for p in sorted(out.rglob('*')):
                if p.is_file():z.write(p,p.relative_to(out).as_posix())
        with zipfile.ZipFile(archive) as z:
            assert z.testzip() is None
            for p in files:assert hashlib.sha256(z.read(p.relative_to(out).as_posix())).hexdigest()==sha(p)
        print('RESULTS ZIP:',archive,flush=True)
        return 1 if any(r['status']=='FAIL' for r in rows) else (2 if any(r['status']!='PASS' for r in rows) else 0)
    try:
        if not run('integrity',[sys.executable,'-B',ROOT/'verify_package.py']):
            mark('all_remaining','NOT EXECUTED','package integrity failed');return finish()
        if not binary.is_dir():mark('native_platform','BLOCKED','no matching binaries');return finish()
        with tempfile.TemporaryDirectory(prefix='hv-finalis-') as tmp:
            w=pathlib.Path(tmp);go_archive=ROOT/'toolchain/go1.27.3.linux-amd64.tar.gz'
            if target=='linux-amd64' and go_archive.is_file() and sha(go_archive)==PIN:
                with tarfile.open(go_archive) as tar:tar.extractall(w,filter='data')
                env['GOROOT']=str(w/'go');env['PATH']=str(w/'go/bin')+os.pathsep+env.get('PATH','')
            go=shutil.which('go',path=env.get('PATH'))
            if go:
                v=subprocess.run([go,'version'],env=env,capture_output=True,text=True);(out/'compiler.log').write_text(v.stdout+v.stderr)
                if v.returncode or v.stdout.strip()!=f'go version go1.27.3 {osname}/{arch}':go=None
            if go:mark('compiler','PASS','matching native Go 1.27.3 version; upstream authenticity not established',0)
            else:mark('compiler','BLOCKED','install authenticated native Go 1.27.3; Linux kit includes pinned archive')
            # ZIP extraction by some tools loses executable bits. Restore only manifest-verified native files.
            b=w/'bin';b.mkdir()
            for name in ('hypervelocity','eva-signerd','evchannel-auditscan'):
                f=b/(name+suffix);shutil.copyfile(binary/(name+suffix),f);f.chmod(0o700)
            app=b/('hypervelocity'+suffix);signer=b/('eva-signerd'+suffix);audit=b/('evchannel-auditscan'+suffix);env['EVA_SIGNER_EXECUTABLE']=str(signer)
            run('native_version',[app,'version']);run('native_channel_id',[app,'channel-id'])
            actual=(out/'native_version.log').read_text(errors='replace').splitlines()[-1]
            if actual!=VERSION:mark('native_version_match','FAIL','unexpected application version')
            else:mark('native_version_match','PASS',VERSION)
            run('runtime_import',[sys.executable,'-B','-c','import tkinter, cryptography; print(tkinter.TkVersion, cryptography.__version__)'])
            gui_cmd=[sys.executable,'-B','-c','import tkinter as tk; from hvoperator import Operator; import sys; r=tk.Tk(); Operator(r,sys.argv[1],sys.argv[2]); r.update(); r.destroy(); print("GUI_STARTUP_PASS")',app,signer]
            if osname=='linux':
                xvfb=shutil.which('xvfb-run');gui_cmd=[xvfb,'-a',*gui_cmd] if xvfb else (gui_cmd if os.environ.get('DISPLAY') else None)
            if gui_cmd:run('gui_startup',gui_cmd,SDK/'python',timeout=30)
            else:mark('gui_startup','BLOCKED','no display or Xvfb')
            if go:
                run('canonical',[go,'test','./...','-count=1','-v'],ROOT/'maintenance-B',extra={'EVA_SIGNER_EXECUTABLE':''} if args.quick else None)
                if args.quick:run('sdk_lifecycle_smoke',[go,'test','./channel','-run','^TestServerClose','-count=1','-v'],SDK);mark('sdk_regression','NOT EXECUTED','quick mode')
                else:run('sdk_regression',[go,'test','./...','-count=1','-v'],SDK)
                run('auto_close_regression',[go,'test','./channel','-run','^TestAutoClose','-count=1','-v'],SDK,required=('TestAutoCloseEndToEnd','TestAutoCloseRejectsUnsolicitedReceipt','TestAutoCloseSessionLossUncertain','TestAutoCloseReceiptBeforeSendReturns','TestAutoCloseRequiresPeerClose'))
                run('peer_close_regression',[go,'test','./channel','-run','^TestPeerClose','-count=1','-v'],SDK,required=('TestPeerCloseOneSidedIntent','TestPeerCloseRejectsMalformedOrChangedBoundary','TestPeerCloseLegacyDisabled','TestPeerCloseDurableAndSessionBound'))
                run('sdk_vet',[go,'vet','./...'],SDK)
                if osname=='linux':
                    run('integration_vet',[go,'vet','-tags','fk1integration','./...'],SDK)
                    if args.quick:mark('sdk_race','NOT EXECUTED','quick mode')
                    else:run('sdk_race',[go,'test','-race','./...','-count=1','-v'],SDK,timeout=1800)
                    for f,d in [('FuzzDecode','30s'),('FuzzResponderFrames','60s')]:
                        if args.quick:mark(f,'NOT EXECUTED','quick mode')
                        else:run(f,[go,'test','./channel','-run','^$','-fuzz','^'+f+'$','-fuzztime',d,'-fuzzminimizetime','1s','-parallel','2'],SDK)
                else:mark('linux_integration_race_fuzz','BLOCKED','Linux laboratory harness scope; native port not qualified')
                if not args.quick:
                    # Build in two separate source and cache roots; compare to each other and shipped binaries.
                    build_ok=True; hashes=[]
                    for n in (1,2):
                        src=w/f'source{n}';src.mkdir();shutil.copytree(ROOT/'maintenance-B',src/'maintenance-B');shutil.copytree(SDK,src/'sdk');cache=w/f'cache{n}';cache.mkdir();dest=w/f'build{n}';dest.mkdir();ee={'GOCACHE':str(cache),'CGO_ENABLED':'0'}
                        for name,mod in [('eva-signerd','sdk'),('hypervelocity','sdk'),('evchannel-auditscan','sdk')]:
                            ok=run(f'build{n}_{name}',[go,'build','-trimpath','-buildvcs=false','-o',dest/(name+suffix),'./cmd/'+name],src/mod,extra=ee);build_ok &= ok
                        if build_ok:hashes.append({p.name:sha(p) for p in dest.iterdir()})
                    (out/'build_hashes.json').write_text(json.dumps(hashes,indent=2))
                    shipped={p.name:sha(p) for p in b.iterdir()}
                    mark('reproducible_build','PASS' if build_ok and len(hashes)==2 and hashes[0]==hashes[1]==shipped else 'FAIL','independent clean caches and source paths; compares shipped binaries')
                else:mark('reproducible_build','NOT EXECUTED','quick mode')
            else:
                for name in ('canonical','sdk_regression','sdk_vet','sdk_race','fuzz','reproducible_build'):mark(name,'BLOCKED','native pinned compiler unavailable')
            if osname=='linux':
                run('protected_runtime',[sys.executable,'-B',SDK/'python/hvpreflight.py',w])
                for mode in ('snapshot','journal'):run('cli_'+mode,[sys.executable,'-B',SDK/'scripts/cli_smoke.py',b],extra={'HV_JOURNAL': '1' if mode=='journal' else '0','HV_AUDIT_OUT':str(out/('cli-'+mode+'-audit'))})
                for mode in ('snapshot','journal'):run('peer_close_'+mode,[sys.executable,'-B',SDK/'scripts/cli_smoke.py',b],extra={'HV_PEER_CLOSE':'1','HV_JOURNAL':'1' if mode=='journal' else '0'})
                for mode in ('snapshot','journal'):run('auto_close_'+mode,[sys.executable,'-B',SDK/'scripts/cli_smoke.py',b],extra={'HV_AUTO_CLOSE':'1','HV_JOURNAL':'1' if mode=='journal' else '0'})
                run('python_client',[sys.executable,'-B',SDK/'python/test_client.py',b])
                run('native_credential_boundary',[sys.executable,'-B',SDK/'python/test_credentials_native.py',b])
                portable=ROOT/'portable-releases/EVA-HYPERVELOCITY-INTEGRATED-LINUX-AMD64.zip'
                if portable.is_file():run('portable_install_uninstall',[sys.executable,'-B',ROOT/'finalis/test_install.py',portable],timeout=120)
                else:mark('portable_install_uninstall','BLOCKED','matching portable archive absent')
                for name in ('test_gui_native','test_gui_transfer','test_provision_gui'):
                    cmd=[sys.executable,'-B',SDK/'python'/f'{name}.py',b]
                    xvfb=shutil.which('xvfb-run');cmd=[xvfb,'-a',*cmd] if xvfb else (cmd if os.environ.get('DISPLAY') else None)
                    if cmd:run(name,cmd,timeout=300)
                    if cmd and name=='test_gui_native':
                        run('gui_peer_close',cmd,extra={'HV_PEER_CLOSE':'1'},timeout=300)
                        run('gui_auto_close',cmd,extra={'HV_AUTO_CLOSE':'1'},timeout=300)
                    if not cmd:mark(name,'BLOCKED','no display or Xvfb')
                if go:
                    names=['TestFK1ManagedListenerShutdown','TestFK1CancelOutboundHandshake','TestFK1Admission','TestAuditScanRealJournals','TestNativeSignerCapacity4096'] if not args.quick else ['TestFK1ManagedListenerShutdown','TestFK1CancelOutboundHandshake']
                    run('native_signer_audit_admission',[go,'test','-tags','fk1integration','./channel','-run','^('+'|'.join(names)+')$','-count=1','-v'],SDK,required=names)
                    for mode,limit in [('smoke',120),('network',10000),('soak',5200),('resource',16500)]:
                        if args.quick and mode!='smoke':mark(mode,'NOT EXECUTED','quick mode');continue
                        run(mode,['bash',SDK/'scripts/qualify_endurance.sh',signer,out/(mode+'-raw'),mode],timeout=limit)
                    mark('resource_stability_review','BLOCKED','independent review of actual duration and resource trend required')
                else:
                    for gate in ('native_signer_audit_admission','network','soak','resource'):mark(gate,'BLOCKED','native Go toolchain absent')
                if args.quick:mark('maximum_transfer','NOT EXECUTED','quick mode')
                else:run('maximum_transfer',['bash',SDK/'scripts/qualify_transfer.sh',b,out/'transfer-raw'],timeout=1500)
            else:
                for name in ('protected_storage','protected_transfer','native_network_capacity','native_soak','resource_stability','platform_installation'):mark(name,'BLOCKED','platform-specific protected workflow not implemented/qualified; no plaintext fallback')
            for name,reason in [('separate_physical_hosts','use documented prepare/run/compare procedure on two physical hosts'),('physical_storage_failure','independent disk-full/power-loss hardware test'),('signer_only_unlock','Linux separate account deployment tested; Windows/macOS OS-principal separation and compromised-application resistance remain open'),('bilateral_shutdown_final','opt-in automatic finalisation implemented; final native cross-platform and adversarial qualification remain open'),('PO-IM4','preventive enforcement not authorised'),('production_rollback_anchor','qualified external anchor absent'),('independent_review','external review required')]:mark(name,'BLOCKED',reason)
    except KeyboardInterrupt:mark('interrupted','NOT EXECUTED','operator interrupted; incomplete')
    except Exception as e:mark('orchestrator','FAIL',repr(e))
    return finish()

if __name__=='__main__':sys.exit(main())
