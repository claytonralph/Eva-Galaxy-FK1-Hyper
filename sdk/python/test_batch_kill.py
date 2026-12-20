"""Native batched transfer: kill receiver after a per-chunk durable checkpoint, then resume."""
import hashlib,os,pathlib,queue,signal,socket,subprocess,sys,tempfile,threading,time
from hvclient import Client
from hvprovision import provision,provision_store,channel_id
from hvresume import Wire,send,Cancelled,CHUNK
from hvsecurestage import generate_key,OVERHEAD
B=pathlib.Path(sys.argv[1]).resolve();APP=B/'hypervelocity';SIGNER=B/'eva-signerd'
with tempfile.TemporaryDirectory() as t:
 d=pathlib.Path(t);a,_=provision(APP,d/'a');b,_=provision(APP,d/'b');src=d/'src';out=d/'out';data=os.urandom(12*CHUNK+37);src.write_bytes(data);key=d/'stage.key';generate_key(key)
 def attempt(n,kill=False):
    aa={**a,**provision_store(APP,d/f'a{n}')};bb={**b,**provision_store(APP,d/f'b{n}')}
    with socket.socket() as s:s.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(s.getsockname()[1])
    common=dict(binary=APP,signer=SIGNER,addr=addr,channel=channel_id(APP));opts={**common,**bb,'mode':'listen','peer':a['pub']}
    args=[sys.executable,'-B',str(pathlib.Path(__file__).with_name('hvresume.py')),'receive',str(out),'--verified-peer','--staging-key',str(key)]
    for k,v in opts.items():args+=['--'+k.replace('_','-'),str(v)]
    proc=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,start_new_session=True)
    cancelled=threading.Event();lines=[];trigger=[]
    def drain():
        for l in proc.stdout:
            l=l.strip();lines.append(l)
            if kill and l.startswith(str(2*CHUNK)+'/') and not trigger:
                trigger.append(l);os.killpg(proc.pid,signal.SIGKILL);cancelled.set()
    th=threading.Thread(target=drain,daemon=True);th.start();offsets=[]
    try:
        time.sleep(.4)
        with Client(mode='connect',peer=b['pub'],**common,**aa) as c:
            w=Wire(c,cancelled.is_set);w.expect('ready')
            if kill:
                try:send(w,src,lambda n,t:offsets.append(n),batch_chunks=8);raise AssertionError('expected interrupt')
                except Cancelled:pass
                assert trigger and proc.wait(timeout=5)==-signal.SIGKILL,lines
                # The sender cannot advertise an entire batch as committed.
                assert offsets==[0],offsets
            else:
                digest=send(w,src,lambda n,t:offsets.append(n),batch_chunks=8);assert digest==hashlib.sha256(data).hexdigest();c.close();assert w.expect('exit')['code']==0
                proc.stdin.write('\n');proc.stdin.flush();assert proc.wait(timeout=15)==0,lines
    finally:
        if proc.poll() is None:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=5)
        th.join(3);proc.stdin.close();proc.stdout.close()
    return offsets,lines
 attempt(1,True);assert not out.exists();stage=d/'out.hv-secure-partial';assert (stage/'data.enc').stat().st_size>=2*(CHUNK+OVERHEAD);assert not (stage/'export.plain').exists()
 offsets,lines=attempt(2);assert 2*CHUNK<=offsets[0]<=8*CHUNK,offsets;assert out.read_bytes()==data;assert any(x.startswith('SHA-256 ') for x in lines)
 print(f'PASS: batched sender/independent receiver SIGKILL mid-window, no premature sender batch progress, verified resume offset {offsets[0]:,}, exact {len(data):,} bytes')
