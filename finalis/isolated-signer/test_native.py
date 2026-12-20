#!/usr/bin/env python3
"""Disposable native Linux/macOS fixture: real OS principals, signer processes, encrypted TCP and stores. Root only."""
import os,sys,pwd,pathlib,subprocess,tempfile,uuid,shutil,socket,time,queue,threading,json,base64,stat
from platform_ops import BASE, POLICY, PGREP, PKILL, DARWIN, require_root, create_fixture_account, remove_fixture_account
require_root()
bin=pathlib.Path(sys.argv[1]).resolve(); suffix=uuid.uuid4().hex[:7]; names=['hvapp'+suffix,'hvsiga'+suffix,'hvsigb'+suffix]; app,sa,sb=names; inst=['a'+suffix,'b'+suffix]; bases=[BASE/('hv-signer-'+x) for x in inst]; created=[]; peers=[]
def run(*args,**kw): return subprocess.run([str(x) for x in args],**kw)
def must(*args,**kw): return run(*args,check=True,**kw)
try:
 for name in names:
  create_fixture_account(name);created.append(name)
 for name,signer in zip(inst,[sa,sb]):must(sys.executable,pathlib.Path(__file__).with_name('install.py'),'--name',name,'--app',app,'--signer',signer,'--binary',bin/'eva-signerd')
 with tempfile.TemporaryDirectory(prefix='hv-isolation-', dir='/tmp') as td:
  root=pathlib.Path(td);root.chmod(0o755); local=root/'bin';local.mkdir();
  for name in ['hypervelocity','evchannel-auditscan']:shutil.copy2(bin/name,local/name)
  u=pwd.getpwnam(app); opts=dict(user=u.pw_uid,group=u.pw_gid,extra_groups=[],env={'PATH':'/usr/bin:/bin','HOME':str(root),'LANG':'C.UTF-8'})
  def appcmd(*args,**kw):return run(*args,**opts,**kw)
  def ok(*args):return appcmd(*args,check=True,capture_output=True,text=True).stdout.strip()
  def denied(*args,**kw):
   p=appcmd(*args,capture_output=True,**kw);assert p.returncode!=0,('unexpected access',args)
  denied('/usr/bin/sudo','-n','-u','root','--','/usr/bin/id')
  stores=[]
  for i,(b,s) in enumerate(zip(bases,[sa,sb])):
   d=root/str(i);d.mkdir(mode=0o700);os.chown(d,u.pw_uid,u.pw_gid);stores.append(d)
   for f in [b/'private/identity.key',b/'private/identity.unlock',b/'audit']:
    denied('/bin/cat' if f.name!='audit' else '/bin/ls',f)
   denied('/usr/bin/touch',b/'audit'/'unauthorised-write');denied('/usr/bin/touch',b/'private'/'unauthorised-write');denied('/usr/bin/sudo','-n','-u',s,'--','/bin/cat',b/'private/identity.unlock')
   denied('/usr/bin/sudo','-n','-u',s,'--',b/'broker','check','unexpected')
   denied(b/'signer-client','hv-key-check','-unlock-key','/etc/passwd',input=b'x'*32)
   # The equality oracle rejects only an exact supplied key; this is a disposable negative fixture.
   secret=(b/'private/identity.unlock').read_bytes();denied(b/'signer-client','hv-key-check','-unlock-key',b/'private/identity.unlock',input=secret);del secret
   assert appcmd(b/'signer-client','hv-key-check','-unlock-key',b/'private/identity.unlock',input=os.urandom(32),capture_output=True).returncode==0
   ok(local/'hypervelocity','store-keygen','-out',d/'channel.unlock');ok(local/'hypervelocity','init-store','-store',d/'store','-store-key',d/'channel.unlock','-journal')
  cid=ok(local/'hypervelocity','channel-id');sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1];sock.close();addr='127.0.0.1:'+str(port)
  class Peer:
   def __init__(self,i,mode):
    b=bases[i];d=stores[i];other=bases[1-i];self.q=queue.Queue();self.err=[];self.back=[]
    self.p=subprocess.Popen([str(local/'hypervelocity'),mode,'-addr',addr,'-pub',str(b/'identity.pub'),'-key',str(b/'private/identity.key'),'-unlock',str(b/'private/identity.unlock'),'-peer',str(other/'identity.pub'),'-signer',str(b/'signer-client'),'-audit',str(b/'audit'),'-channel',cid,'-store',str(d/'store'),'-store-key',str(d/'channel.unlock'),'-journal','-peer-close'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1,**opts);peers.append(self)
    def reader():
     for line in self.p.stdout:self.q.put(json.loads(line))
    def errreader():
     for line in self.p.stderr:self.err.append(line.rstrip())
    threading.Thread(target=reader,daemon=True).start();threading.Thread(target=errreader,daemon=True).start()
   def send(self,s):self.p.stdin.write(s+'\n');self.p.stdin.flush()
   def event(self,n):
    for i,x in enumerate(self.back):
     if x['event']==n:return self.back.pop(i)
    deadline=time.monotonic()+25
    while time.monotonic()<deadline:
     try:x=self.q.get(timeout=.25)
     except queue.Empty:
      if self.p.poll()!=None:raise RuntimeError((self.p.returncode,self.err))
      continue
     if x['event']==n:return x
     if x['event']=='error':raise RuntimeError(x)
     self.back.append(x)
    raise RuntimeError(('timeout',n,self.err))
  b=Peer(1,'listen');end=time.monotonic()+10
  while not any(x.startswith('listening ') for x in b.err):
   assert time.monotonic()<end and b.p.poll() is None,b.err;time.sleep(.05)
  a=Peer(0,'connect');a.event('ready');b.event('ready')
  for s in (sa,sb):
   found=must(PGREP,'-u',s,capture_output=True,text=True).stdout.split();assert found
   for pid in found:
    if DARWIN:
     denied('/bin/kill','-0',pid)
     # Ask Mach for the actual task port under the unprivileged app principal.
     probe="import ctypes,sys; l=ctypes.CDLL('/usr/lib/libSystem.B.dylib'); self=ctypes.c_uint.in_dll(l,'mach_task_self_'); port=ctypes.c_uint(); rc=l.task_for_pid(self, int(sys.argv[1]),ctypes.byref(port)); print('task_for_pid result',rc); sys.exit(0 if rc==0 else 1)"
     p=appcmd(sys.executable,'-c',probe,pid,capture_output=True,text=True,timeout=15);assert p.returncode==1 and 'task_for_pid result' in p.stdout,(p.stdout,p.stderr)
    else:denied('/bin/cat','/proc/'+pid+'/mem')
  for sender,receiver in [(a,b),(b,a)]:
   sender.send('send isolated-signer-fixture');sender.event('queued');e=receiver.event('message');assert base64.b64decode(e['data'])==b'isolated-signer-fixture';receiver.send('commit 1');receiver.event('committed');sender.send('flush');sender.event('peer_acknowledged')
  a.send('prepare-close');a.event('close_preparing');b.send('prepare-close');b.event('close_preparing');a.event('close_prepared');b.event('close_prepared')
  for p in (a,b):p.send('close');assert p.p.wait(timeout=30)==0,p.err
  audit=must(local/'evchannel-auditscan','-strict',*[x/'audit' for x in bases],capture_output=True,text=True);print(audit.stdout)
  # All signer and sudo children must disappear after graceful close.
  for s in (sa,sb):
   for _ in range(30):
    if run(PGREP,'-u',s,capture_output=True).returncode==1:break
    time.sleep(.1)
   else:raise RuntimeError('signer account process remained: '+s)
  b=Peer(1,'listen');end=time.monotonic()+10
  while not any(x.startswith('listening ') for x in b.err):
   assert time.monotonic()<end and b.p.poll() is None,b.err;time.sleep(.05)
  a=Peer(0,'connect');a.event('ready');b.event('ready')
  for p in (a,b):p.p.kill();p.p.wait(timeout=10)
  for s in (sa,sb):
   for _ in range(100):
    if run(PGREP,'-u',s,capture_output=True).returncode==1:break
    time.sleep(.1)
   else:raise RuntimeError('signer remained after abrupt application kill: '+s)
  print('PASS: abrupt application termination also reaped signer processes; audit write and signer memory reads refused')
  print('PASS: separate real OS accounts; private identity and audit read denied; arbitrary sudo command and extra arguments denied; duplicate keys rejected; bidirectional native protected journal TCP, peer close, strict audit and process cleanup')
finally:
 for p in peers:
  if p.p.poll() is None:p.p.kill();p.p.wait()
 for name in inst:
  policy=POLICY/('hv-signer-'+name)
  if policy.exists():policy.unlink()
 for name in created[1:]:run(PKILL,'-KILL','-u',name,capture_output=True)
 for base in bases:
  if base.exists():shutil.rmtree(base)
 for name in reversed(created):remove_fixture_account(name)
