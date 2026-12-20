#!/usr/bin/env python3
"""Synthetic two-process CLI smoke: pinned identities, encrypted stores, ACK,
SIGKILL both endpoints with uncommitted delivery, resume and re-delivery.
Runs on one Linux host; not a separate-host or power-loss qualification.
"""
import base64, json, os, pathlib, queue, shutil, socket, subprocess, sys, tempfile, threading, time
B=pathlib.Path(sys.argv[1]).resolve(); app=B/'hypervelocity'; signer=B/'eva-signerd'; audit=B/'evchannel-auditscan'
audit_out=pathlib.Path(os.environ['HV_AUDIT_OUT']).resolve() if os.environ.get('HV_AUDIT_OUT') else None
if audit_out is not None:audit_out.mkdir(mode=0o700,exist_ok=False)
journal=['-journal'] if os.environ.get('HV_JOURNAL')=='1' else []
auto_close=os.environ.get('HV_AUTO_CLOSE')=='1'
peer_close=['-auto-close'] if auto_close else (['-peer-close'] if os.environ.get('HV_PEER_CLOSE')=='1' else [])
def run(*a):
 return subprocess.run([str(x) for x in a],check=True,capture_output=True,text=True).stdout.strip()
class Peer:
 def __init__(self,args):
  self.p=subprocess.Popen([str(app),*map(str,args)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1);self.q=queue.Queue();self.err=[];self.backlog=[]
  def read():
   for line in self.p.stdout:
    self.q.put(json.loads(line))
  def stderr():
   for line in self.p.stderr:self.err.append(line.rstrip())
  threading.Thread(target=read,daemon=True).start();threading.Thread(target=stderr,daemon=True).start()
 def send(self,s):self.p.stdin.write(s+'\n');self.p.stdin.flush()
 def event(self,name,timeout=25):
  for i,v in enumerate(self.backlog):
   if v['event']==name:return self.backlog.pop(i)
  stop=time.monotonic()+timeout
  while time.monotonic()<stop:
   try:v=self.q.get(timeout=min(1,max(.01,stop-time.monotonic())))
   except queue.Empty:
    if self.p.poll() is not None:raise RuntimeError(f'peer exited {self.p.returncode}: {self.err}')
    continue
   if v['event']==name:return v
   if v['event']=='error':raise RuntimeError(v['error'])
   self.backlog.append(v)
  raise TimeoutError(f'{name}: {self.err}')
 def kill(self):
  if self.p.poll() is None:self.p.kill()
  self.p.wait(timeout=10)
 def close(self):
  self.send('close');self.p.wait(timeout=35)
  assert self.p.returncode==0,self.err
with tempfile.TemporaryDirectory(prefix='hv-cli-') as td:
 root=pathlib.Path(td);peers=[]
 try:
  for name in ('a','b'):
   d=root/name;d.mkdir(mode=0o700);(d/'audit').mkdir(mode=0o700)
   run(app,'store-keygen','-out',d/'identity.unlock');run(app,'keygen','-name',d/'identity','-unlock',d/'identity.unlock')
   run(app,'store-keygen','-out',d/'channel.unlock');run(app,'init-store','-store',d/'store','-store-key',d/'channel.unlock',*journal)
  cid=run(app,'channel-id');s=socket.socket();s.bind(('127.0.0.1',0));port=s.getsockname()[1];s.close();addr=f'127.0.0.1:{port}'
  def args(name,mode,other):
   d=root/name
   return [mode,'-addr',addr,'-pub',d/'identity.pub','-key',d/'identity.key','-unlock',d/'identity.unlock','-peer',root/other/'identity.pub','-signer',signer,'-audit',d/'audit','-channel',cid,'-profile','P0','-store',d/'store','-store-key',d/'channel.unlock',*journal,*peer_close]
  def start():
   b=Peer(args('b','listen','a'));peers.append(b)
   stop=time.monotonic()+5
   while not any(x.startswith('listening ') for x in b.err):
    if time.monotonic()>stop or b.p.poll() is not None:raise RuntimeError(b.err)
    time.sleep(.02)
   a=Peer(args('a','connect','b'));peers.append(a);a.event('ready');b.event('ready');return a,b
  def message(peer,seq,data):
   m=peer.event('message');assert m['seq']==seq and base64.b64decode(m['data'])==data
  a,b=start();a.send('send synthetic-one');a.event('queued');message(b,1,b'synthetic-one');b.send('commit 1');b.event('committed');a.send('flush');a.event('peer_acknowledged')
  b.send('send synthetic-reverse');b.event('queued');message(a,1,b'synthetic-reverse');a.send('commit 1');a.event('committed');b.send('flush');b.event('peer_acknowledged')
  a.send('send synthetic-uncommitted');a.event('queued');message(b,2,b'synthetic-uncommitted');a.kill();b.kill()
  time.sleep(.5)
  if journal:
   for name in ('a','b'):
    d=root/name;run(app,'compact-store','-store',d/'store','-store-key',d/'channel.unlock')
    assert (d/'store'/'journal-alt.ehv').exists() and not (d/'store'/'journal.ehv').exists()
  a,b=start();message(b,2,b'synthetic-uncommitted');b.send('commit 2');b.event('committed');a.send('flush');a.event('peer_acknowledged')
  a.send('send synthetic-after-resume');a.event('queued');message(b,3,b'synthetic-after-resume');b.send('commit 3');b.event('committed');a.send('flush');a.event('peer_acknowledged')
  a.send('send closing-a');a.event('queued');message(b,4,b'closing-a');b.send('send closing-b');b.event('queued');message(a,2,b'closing-b')
  a.send('prepare-close');a.event('close_preparing')
  if peer_close:
   stop=time.monotonic()+20
   while True:
    b.send('status');st=b.event('status')['stats']
    if st['PeerCloseStarted']:break
    assert time.monotonic()<stop,st
    time.sleep(.1)
  if not auto_close:b.send('prepare-close');b.event('close_preparing')
  a.send('send late-a');assert 'closed' in a.event('error')['error'];b.send('send late-b');assert 'closed' in b.event('error')['error']
  a.send('commit 2');a.event('committed');b.send('commit 4');b.event('committed')
  if auto_close:
   assert a.event('close_final')['result']=='receipt_confirmed';assert b.event('close_final')['result']=='responder_local_peer_receipt_unknown'
   for p in (a,b):p.p.wait(timeout=35);assert p.p.returncode==0,p.err
  else:
   assert a.event('close_prepared')['peer_coordinated']==bool(peer_close);assert b.event('close_prepared')['peer_coordinated']==bool(peer_close);a.close();b.close()
  report=json.loads(run(audit,'-strict',root/'a'/'audit',root/'b'/'audit'));print(json.dumps({'status':'PASS','loopback':True,'journal':bool(journal),'native_processes':4,'committed_unique_messages':6,'bilateral_operator_preparation':True,'peer_coordinated':bool(peer_close),'automatic_finalisation':auto_close,'deliberate_uncommitted_redeliveries':1,'killed_endpoints':2,'audit':report},indent=2))
 finally:
  for p in peers:p.kill()
  if audit_out is not None:
   for name in ('a','b'):
    target=audit_out/name;target.mkdir(mode=0o700)
    for path in (root/name/'audit').glob('signer-audit-*.jsonl'):shutil.copyfile(path,target/path.name)
