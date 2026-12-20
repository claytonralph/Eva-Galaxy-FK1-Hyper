"""Experimental resumable file application protocol v2; fresh channel per attempt.
Private POSIX plaintext staging is explicitly authorised by receiver. No FK-1 changes.
"""
import hashlib
from collections import deque
import json
import os
import queue
import stat
import struct
import time
from pathlib import Path
from hvtransfer import CHUNK, LIMIT, TIMEOUT

MAGIC = b'HVFILE\x02'
# Eight 512 KiB payloads plus framing fit safely in the default 8 MiB channel window.
MAX_BATCH_CHUNKS = 8
class Cancelled(RuntimeError): pass

def check(cancel):
    if cancel(): raise Cancelled('local transfer cancelled')

def frame(kind, body=b''): return MAGIC+kind+body

def parse(e, seq, kind, size=None):
    data=e['data']
    if e['seq'] != seq or not data.startswith(MAGIC+kind): raise ValueError('unexpected transfer sequence/type')
    body=data[len(MAGIC)+1:]
    if size is not None and len(body)!=size: raise ValueError('invalid transfer frame size')
    return body

class Wire:
    """One command in flight; bounded FIFO for early peer frames while awaiting its result."""
    def __init__(self, client, cancel=lambda:False): self.c=client; self.cancel=cancel; self.pending=deque()
    def expect(self, name):
        if name=='message' and self.pending:
            check(self.cancel);return self.pending.popleft()
        end=time.monotonic()+TIMEOUT
        while True:
            check(self.cancel)
            if time.monotonic()>=end: raise TimeoutError('transfer event timeout: '+name)
            try:e=self.c.event(timeout=.2)
            except queue.Empty:continue
            if e['event']==name:return e
            if e['event']=='message':
                if len(self.pending)>=MAX_BATCH_CHUNKS:raise RuntimeError('early peer frame window exceeded')
                self.pending.append(e);continue
            raise RuntimeError('unexpected native event: '+str(e.get('event'))+(': '+str(e.get('error')) if e.get('error') else ''))
    def fresh(self):
        self.c.status();s=self.expect('status')['stats']
        # Peer BEGIN can arrive before status. Receiver checks its first sequence;
        # sender checks all counters before it initiates the protocol.
        if any(s[k] for k in ('Sent','Acked','Received','Consumed','Unacked','Buffered')):raise ValueError('fresh dedicated sender channel/store required')
    def enqueue(self,data):
        check(self.cancel);self.c.send(data);self.expect('queued')
    def drain(self):
        check(self.cancel);self.c.flush();self.expect('peer_acknowledged')
    def send(self,data):
        self.enqueue(data);self.drain()
    def commit(self,seq):
        check(self.cancel);self.c.commit(seq)
        if self.expect('committed')['seq']!=seq:raise RuntimeError('wrong commit sequence')

def hash_prefix(f, length, cancel):
    f.seek(0);h=hashlib.sha256();left=length
    while left:
        check(cancel);data=f.read(min(CHUNK,left))
        if not data:raise ValueError('truncated staging/source')
        h.update(data);left-=len(data)
    return h

def send(w,path,progress=lambda n,t:None,*,batch_chunks=1):
    """Progress reports peer-acknowledged bytes, not merely queued bytes.
    Default preserves stop-and-wait callers; explicit bounded batches use identical wire frames.
    """
    if type(batch_chunks) is not int or not 1<=batch_chunks<=MAX_BATCH_CHUNKS:
        raise ValueError('batch_chunks must be an integer from 1 to 8')
    flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0)
    if os.name == 'nt':
        from hvwinfs import source_open
        fd=source_open(path)
    else:fd=os.open(path,flags)
    with os.fdopen(fd,'rb') as src:
        st=os.fstat(src.fileno());total=st.st_size
        if not stat.S_ISREG(st.st_mode) or not 0<=total<=LIMIT:raise ValueError('source must be a regular file <= 256 MiB')
        digest=hash_prefix(src,total,w.cancel).digest()
        w.fresh();w.send(frame(b'B',struct.pack('!Q',total)+digest))
        reply=w.expect('message');body=parse(reply,1,b'R',40);offset,=struct.unpack('!Q',body[:8])
        if offset>total or (offset!=total and offset%CHUNK):raise ValueError('invalid resume offset')
        h=hash_prefix(src,offset,w.cancel)
        if h.digest()!=body[8:]:raise ValueError('receiver prefix mismatch; no data skipped')
        w.commit(1);progress(offset,total)
        while offset<total:
            for _ in range(batch_chunks):
                if offset==total:break
                check(w.cancel);data=src.read(min(CHUNK,total-offset))
                if len(data)!=min(CHUNK,total-offset):raise ValueError('source truncated')
                payload=frame(b'D',struct.pack('!Q',offset)+data)
                if batch_chunks==1:w.send(payload)
                else:w.enqueue(payload)
                h.update(data);offset+=len(data)
            if batch_chunks>1:w.drain()
            progress(offset,total)
        if h.digest()!=digest or src.read(1) or os.fstat(src.fileno()).st_mtime_ns!=st.st_mtime_ns:raise ValueError('source changed during transfer')
        w.send(frame(b'E',digest));return digest.hex()

def syncdir(path):
    if os.name == 'nt':
        from hvwinfs import syncdir as win_syncdir
        return win_syncdir(path)
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def save_state(stage,meta):
    # Private directory exclusively locked; no untrusted local writers supported.
    temp=stage/'state.new'
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:json.dump(meta,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    os.replace(temp,stage/'state.json');syncdir(stage)

def receive(w,destination,binding,progress=lambda n,t:None):
    if os.name!='posix':raise OSError('resumable receive requires POSIX private filesystem')
    import fcntl
    dest=Path(destination).absolute();stage=dest.with_name(dest.name+'.hv-partial')
    if os.path.lexists(dest):raise FileExistsError(dest)
    if not isinstance(binding,str) or len(binding)!=64:raise ValueError('local verified-peer binding required')
    try:stage.mkdir(mode=0o700);syncdir(dest.parent)
    except FileExistsError:pass
    st=stage.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:raise ValueError('unsafe staging directory')
    fd=os.open(stage/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        w.c.status();stats=w.expect('status')['stats']
        if any(stats[k] for k in ('Sent','Acked','Consumed','Unacked')) or stats['Received']>1 or stats['Buffered']>1:raise ValueError('fresh dedicated receiver channel/store required')
        e=w.expect('message');body=parse(e,1,b'B',40);total,=struct.unpack('!Q',body[:8]);digest=body[8:]
        if total>LIMIT:raise ValueError('transfer exceeds 256 MiB limit')
        base={'version':2,'destination':str(dest),'peer':binding,'total':total,'sha256':digest.hex()}
        p=stage/'data';state=stage/'state.json'
        if os.path.lexists(state):
            with os.fdopen(os.open(state,os.O_RDONLY|os.O_NOFOLLOW),'r') as f:meta=json.loads(f.read(8193))
            offset=meta.get('offset');prefix=meta.get('prefix')
            if meta!={**base,'offset':offset,'prefix':prefix} or type(offset) is not int or not 0<=offset<=total or (offset!=total and offset%CHUNK):raise ValueError('staging does not match source/peer/destination')
        else:
            # Uninitialised data must be empty; retain unexpected files for inspection.
            if os.path.lexists(p) and (not stat.S_ISREG(p.lstat().st_mode) or p.stat().st_size):raise ValueError('uninitialised nonempty staging')
            offset=0;prefix=hashlib.sha256(b'').hexdigest()
            newfd=os.open(p,os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            try:os.fsync(newfd)
            finally:os.close(newfd)
            save_state(stage,{**base,'offset':offset,'prefix':prefix})
        with os.fdopen(os.open(p,os.O_RDWR|os.O_NOFOLLOW),'r+b') as out:
            st=os.fstat(out.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=os.getuid() or st.st_mode&0o077 or st.st_size<offset:raise ValueError('unsafe or truncated staging data')
            h=hash_prefix(out,offset,w.cancel)
            if h.hexdigest()!=prefix:raise ValueError('staging prefix corrupted')
            out.truncate(offset);out.flush();os.fsync(out.fileno());out.seek(offset)
            w.commit(1);w.send(frame(b'R',struct.pack('!Q',offset)+h.digest()));progress(offset,total)
            seq=1
            while offset<total:
                e=w.expect('message');seq+=1;body=parse(e,seq,b'D')
                if len(body)<9 or struct.unpack('!Q',body[:8])[0]!=offset or len(body[8:])!=min(CHUNK,total-offset):raise ValueError('invalid data offset/size')
                data=body[8:];out.write(data);out.flush();os.fsync(out.fileno());h.update(data);offset+=len(data)
                save_state(stage,{**base,'offset':offset,'prefix':h.hexdigest()});w.commit(seq);progress(offset,total)
            e=w.expect('message');seq+=1
            if parse(e,seq,b'E',32)!=digest or h.digest()!=digest:raise ValueError('final digest mismatch')
        # Refuse overwrites. If killed after link but before commit, output may exist;
        # operator must inspect it; no exactly-once publication claim.
        os.link(p,dest);syncdir(dest.parent);w.commit(seq)
        p.unlink();state.unlink();syncdir(stage)
        return digest.hex()
    finally:
        os.close(fd)
        # Deliberately retain private stage directory/lock; prevents concurrent lock inode replacement.

def peer_binding(public):
    return hashlib.sha256(Path(public).read_bytes()).hexdigest()

def main():
    import argparse
    from hvclient import Client
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['send','receive']);p.add_argument('path')
    for key in ('binary','signer','mode','addr','channel','pub','key','unlock','peer','audit','store','store-key'):p.add_argument('--'+key,required=True)
    p.add_argument('--batch-chunks',type=int,choices=range(1,MAX_BATCH_CHUNKS+1),default=1,help='sender chunks per acknowledged batch (1-8)');p.add_argument('--profile',default='P0',choices=['P0','P1','P2','P3']);p.add_argument('--verified-peer',required=True,action='store_true');p.add_argument('--accept-plaintext-staging',action='store_true');p.add_argument('--staging-key',help='dedicated local encrypted staging key file')
    a=vars(p.parse_args());action=a.pop('action');path=a.pop('path');a.pop('verified_peer');consent=a.pop('accept_plaintext_staging');staging_key=a.pop('staging_key');batch_chunks=a.pop('batch_chunks')
    if action=='receive' and batch_chunks!=1:p.error('batch-chunks is sender-only')
    if action=='receive' and bool(consent)==bool(staging_key):p.error('receive requires exactly one of --staging-key or --accept-plaintext-staging')
    if action=='send' and (consent or staging_key):p.error('receiver-only staging options')
    if staging_key:
        from hvsecurestage import load_key,receive as secure_receive
        load_key(staging_key)
    with Client(**a) as c:
        w=Wire(c);w.expect('ready');progress=lambda n,t:print(f'{n}/{t} bytes',flush=True)
        digest=send(w,path,progress,batch_chunks=batch_chunks) if action=='send' else (secure_receive(w,path,peer_binding(a['peer']),staging_key,progress) if staging_key else receive(w,path,peer_binding(a['peer']),progress))
        print('SHA-256',digest,flush=True)
        if action=='receive':input('File published. Confirm sender result, then press Enter to close. ')
        c.close()
        if w.expect('exit')['code']!=0:raise RuntimeError('native close failed')
if __name__=='__main__':main()
