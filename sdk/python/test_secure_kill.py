"""Actual SIGKILL of the Python receiver and its native process group, then fresh-process resume."""
import os,sys,pathlib,tempfile,socket,subprocess,threading,queue,time,signal,hashlib
from hvclient import Client
from hvprovision import provision,provision_store,channel_id
from hvresume import Wire,send,Cancelled,CHUNK
from hvsecurestage import generate_key,OVERHEAD
B=pathlib.Path(sys.argv[1]).resolve();APP=B/'hypervelocity';SIGNER=B/'eva-signerd'
with tempfile.TemporaryDirectory() as t:
 d=pathlib.Path(t);a,_=provision(APP,d/'a');b,_=provision(APP,d/'b');src=d/'src';out=d/'out';data=os.urandom(3*CHUNK+37);src.write_bytes(data);key=d/'stage.key';generate_key(key)
 def attempt(n,kill=False):
    aa={**a,**provision_store(APP,d/f'a{n}')};bb={**b,**provision_store(APP,d/f'b{n}')}
    with socket.socket() as s:s.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(s.getsockname()[1])
    common=dict(binary=APP,signer=SIGNER,addr=addr,channel=channel_id(APP))
    opts={**common,**bb,'mode':'listen','peer':a['pub']}
    args=[sys.executable,'-B',str(pathlib.Path(__file__).with_name('hvresume.py')),'receive',str(out),'--verified-peer','--staging-key',str(key)]
    for k,v in opts.items():args+=['--'+k.replace('_','-'),str(v)]
    proc=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,start_new_session=True)
    q=queue.Queue();lines=[]
    def drain():
        for l in proc.stdout:lines.append(l.strip());q.put(l.strip())
    th=threading.Thread(target=drain,daemon=True);th.start()
    offsets=[]
    try:
        time.sleep(.4)
        with Client(mode='connect',peer=b['pub'],**common,**aa) as c:
            w=Wire(c);w.expect('ready')
            def progress(n,total):
                offsets.append(n)
                if kill and n==2*CHUNK:
                    # Wait for the independent receiver to report the durable checkpoint.
                    end=time.monotonic()+10
                    while True:
                        if q.get(timeout=max(.01,end-time.monotonic())).startswith(str(n)+'/'):break
                    os.killpg(proc.pid,signal.SIGKILL);assert proc.wait(timeout=5)==-signal.SIGKILL
                    raise Cancelled('test killed receiver')
            if kill:
                try:send(w,src,progress);raise AssertionError('expected interrupt')
                except Cancelled:pass
            else:
                digest=send(w,src,progress);assert digest==hashlib.sha256(data).hexdigest();c.close();assert w.expect('exit')['code']==0
                proc.stdin.write('\n');proc.stdin.flush();assert proc.wait(timeout=15)==0,lines
    finally:
        if proc.poll() is None:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=5)
        th.join(3);proc.stdin.close();proc.stdout.close()
    return offsets,lines
 attempt(1,True);assert not out.exists();assert (d/'out.hv-secure-partial'/'data.enc').stat().st_size==2*(CHUNK+OVERHEAD);assert data[:128] not in (d/'out.hv-secure-partial'/'data.enc').read_bytes()
 offsets,lines=attempt(2);assert offsets[0]==2*CHUNK;assert out.read_bytes()==data;assert any(x.startswith('SHA-256 ') for x in lines)
 print('PASS: independent Python receiver and native process group SIGKILL at 1,048,576 bytes; new process, channel and stores; verified prefix skipped; exact 1,572,901-byte output')
