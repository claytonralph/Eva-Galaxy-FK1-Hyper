#!/usr/bin/env python3
"""Local integration of the separate-host harness. No physical separation claim."""
import json, pathlib, socket, subprocess, sys, tempfile, time
B=pathlib.Path(sys.argv[1]).resolve(); H=pathlib.Path(__file__).with_name('qualify_peer.py')
def call(*a):return subprocess.check_output([sys.executable,'-B',str(H),*map(str,a)],text=True,timeout=40)
with tempfile.TemporaryDirectory(prefix='hv-peer-test-') as td:
    r=pathlib.Path(td); a,b=r/'a',r/'b'; p=[]
    try:
        pa=json.loads(call('prepare','--bin',B,'--root',a));pb=json.loads(call('prepare','--bin',B,'--root',b))
        cid=subprocess.check_output([B/'hypervelocity','channel-id'],text=True).strip()
        with socket.socket() as s:s.bind(('127.0.0.1',0)); addr='127.0.0.1:'+str(s.getsockname()[1])
        def args(role,root,other,out):
            return [sys.executable,'-B',str(H),'run','--bin',str(B),'--root',str(root),'--role',role,'--addr',addr,'--channel',cid,'--peer',other['public_file'],'--peer-ed',other['pins'][0],'--peer-pq',other['pins'][1],'--out',str(out),'--release',str(out)+'.release','--rounds','3','--size','65536']
        bad=args('connect',a,pb,r/'bad.json');bad[bad.index('--peer-ed')+1]='0'*64
        result=subprocess.run(bad,capture_output=True,text=True,timeout=15)
        assert result.returncode!=0 and 'peer pins do not match' in result.stderr and not (r/'bad.json').exists(),result
        print('PASS wrong peer pin rejected before connection',flush=True)
        listener=subprocess.Popen(args('listen',b,pa,r/'b.json'),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);p.append(listener);time.sleep(.6)
        initiator=subprocess.Popen(args('connect',a,pb,r/'a.json'),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);p.append(initiator)
        until=time.monotonic()+70
        while not all((r/(name+'.json.ready')).is_file() for name in ('a','b')):
            if time.monotonic()>=until or any(x.poll() is not None for x in p):raise RuntimeError('completion barrier not reached')
            time.sleep(.1)
        for name in ('a','b'):(r/(name+'.json.release')).touch(exist_ok=False)
        for child in (initiator,listener):
            out,err=child.communicate(timeout=90); print(out,err,flush=True);assert child.returncode==0,(child.returncode,err)
        print(call('compare',r/'a.json',r/'b.json'),flush=True)
        report=json.loads(subprocess.check_output([B/'evchannel-auditscan','-strict',a/'audit',b/'audit'],text=True,timeout=20));print(json.dumps(report,indent=2),flush=True)
        assert report['Files']>=2 and report['LockSigned']>0 and report['Malformed']==report['LockConflicts']==0 and not report['Equivocations'] and not report['SequenceAnomalies'],report
        altered=json.loads((r/'a.json').read_text());altered['sent_sha256']='0'*64;(r/'bad.json').write_text(json.dumps(altered))
        bad=subprocess.run([sys.executable,'-B',str(H),'compare',str(r/'bad.json'),str(r/'b.json')],capture_output=True,text=True,timeout=10)
        assert bad.returncode!=0 and 'transcript mismatch' in bad.stderr
        print('PASS altered report rejected; loopback only',flush=True)
    finally:
        for child in p:
            if child.poll() is None:child.kill();child.wait()
