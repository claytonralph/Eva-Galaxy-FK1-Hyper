"""Experimental AES-256-GCM receiver staging for HVFILE v2.
Independent local key; no modification to wire frames or FK-1. Plaintext is
materialised only for explicit final export. Trusted local filesystem required.
"""
import hashlib
import json
import os
import stat
import struct
import sys
from pathlib import Path
from hvresume import CHUNK, LIMIT, check, frame, parse, syncdir

KEY_MAGIC = b'HV-STAGE-KEY\x01'
OVERHEAD = 12 + 16

def private_open(path, flags, mode=0o600):
    if os.name == "nt":
        from hvwinfs import private_open as win_open
        return win_open(path, flags, mode)
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != os.getuid() or s.st_mode & 0o077:
            raise ValueError('unsafe private file: '+str(path))
        return fd
    except BaseException:
        os.close(fd); raise

def require_crypto():
    if os.name not in ('posix','nt'): raise OSError('unsupported encrypted staging platform')
    if os.name == 'nt':
        from hvwinfs import require_enabled
        require_enabled()
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM

def generate_key(path):
    require_crypto()
    p=Path(path).absolute()
    if os.name == "nt": syncdir(p.parent)
    with os.fdopen(private_open(p, os.O_WRONLY|os.O_CREAT|os.O_EXCL), 'wb') as f:
        f.write(KEY_MAGIC+os.urandom(32)); f.flush(); os.fsync(f.fileno())
    syncdir(p.parent)

def load_key(path):
    AESGCM=require_crypto()
    with os.fdopen(private_open(path,os.O_RDONLY),'rb') as f:raw=f.read(len(KEY_MAGIC)+33)
    if len(raw)!=len(KEY_MAGIC)+32 or not raw.startswith(KEY_MAGIC):raise ValueError('invalid dedicated staging key file')
    return AESGCM(raw[len(KEY_MAGIC):])

def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
def seal(aead,aad,plain):
    nonce=os.urandom(12)
    return nonce+aead.encrypt(nonce,plain,aad)
def unseal(aead,aad,blob):
    if len(blob)<OVERHEAD:raise ValueError('truncated encrypted staging record')
    return aead.decrypt(blob[:12],blob[12:],aad)

def journal(stage,aead,aad,offset,prefix):
    temp=stage/'state.new'
    # Interrupted previous replacement can leave state.new. No symlink/hardlink access.
    with os.fdopen(private_open(temp,os.O_WRONLY|os.O_CREAT),'wb') as f:
        f.truncate(0); f.write(seal(aead,aad+b'\x00state',canonical({'offset':offset,'prefix':prefix})));f.flush();os.fsync(f.fileno())
    os.replace(temp,stage/'state.enc');syncdir(stage)

def records(f,aead,aad,offset,cancel,output=None):
    f.seek(0); h=hashlib.sha256(); pos=0
    while pos<offset:
        check(cancel); n=min(CHUNK,offset-pos)
        blob=f.read(n+OVERHEAD)
        if len(blob)!=n+OVERHEAD:raise ValueError('truncated encrypted staging data')
        plain=unseal(aead,aad+b'\x00chunk'+struct.pack('!Q',pos),blob)
        if len(plain)!=n:raise ValueError('invalid decrypted chunk length')
        h.update(plain)
        if output is not None:output.write(plain)
        pos+=n
    return h

def publish(out,aead,aad,total,digest,cancel,stage,dest):
    """Explicit plaintext export. Linux requires unnamed inode support, no fallback.
    Windows and other POSIX platforms retain the previous named-private-temp workflow.
    A crash after publication but before ACK still requires operator inspection.
    """
    if sys.platform.startswith('linux'):
        if not hasattr(os,'O_TMPFILE'):
            raise OSError('Linux export requires O_TMPFILE support')
        # The target parent must support unnamed inodes and linkat via procfs.
        # Keep the fd open through publication, fsync both file and parent.
        parent=os.open(dest.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            fd=os.open('.',os.O_TMPFILE|os.O_RDWR,0o600,dir_fd=parent)
            with os.fdopen(fd,'w+b') as f:
                verified=records(out,aead,aad,total,cancel,f)
                if verified.digest()!=digest:raise ValueError('export digest mismatch')
                f.flush();os.fsync(f.fileno());check(cancel)
                os.link('/proc/self/fd/'+str(f.fileno()),dest.name,dst_dir_fd=parent,follow_symlinks=True)
                os.fsync(parent)
        finally:os.close(parent)
        return
    export=stage/'export.plain'
    fd=private_open(export,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    try:
        with os.fdopen(fd,'wb') as f:
            verified=records(out,aead,aad,total,cancel,f)
            if verified.digest()!=digest:raise ValueError('export digest mismatch')
            f.flush();os.fsync(f.fileno())
        check(cancel);os.link(export,dest);syncdir(dest.parent)
    finally:
        export.unlink();syncdir(stage)

def receive(w,destination,binding,key_path,progress=lambda n,t:None):
    aead=load_key(key_path)
    dest=Path(destination).absolute();stage=dest.with_name(dest.name+'.hv-secure-partial')
    if os.path.lexists(dest):raise FileExistsError(dest)
    if os.path.lexists(dest.with_name(dest.name+'.hv-partial')):raise ValueError('legacy plaintext staging exists; inspect and resolve manually before encrypted transfer')
    if not isinstance(binding,str) or len(binding)!=64 or any(c not in '0123456789abcdef' for c in binding):raise ValueError('local verified-peer binding required')
    if os.name == 'nt':
        from hvwinfs import make_stage
        make_stage(stage)
    else:
        try:stage.mkdir(mode=0o700);syncdir(dest.parent)
        except FileExistsError:pass
        st=stage.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:raise ValueError('unsafe staging directory')
    lock=private_open(stage/'lock',os.O_CREAT|os.O_RDWR)
    try:
        if os.name != "nt":
            import fcntl
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        export=stage/'export.plain'
        if os.path.lexists(export):raise ValueError('interrupted final plaintext export exists; inspect manually before retry')
        w.c.status();stats=w.expect('status')['stats']
        if any(stats[k] for k in ('Sent','Acked','Consumed','Unacked')) or stats['Received']>1 or stats['Buffered']>1:raise ValueError('fresh dedicated receiver channel/store required')
        e=w.expect('message'); body=parse(e,1,b'B',40); total,=struct.unpack('!Q',body[:8]);digest=body[8:]
        if total>LIMIT:raise ValueError('transfer exceeds 256 MiB limit')
        aad=b'HV-SECURE-STAGE\x01'+canonical({'destination':str(dest),'peer':binding,'total':total,'sha256':digest.hex()})
        p=stage/'data.enc';state=stage/'state.enc'
        if os.path.lexists(state):
            with os.fdopen(private_open(state,os.O_RDONLY),'rb') as f: blob=f.read(4097)
            if len(blob)>4096:raise ValueError('oversized encrypted journal')
            meta=json.loads(unseal(aead,aad+b'\x00state',blob));offset=meta.get('offset');prefix=meta.get('prefix')
            if set(meta)!={'offset','prefix'} or type(offset) is not int or not 0<=offset<=total or (offset!=total and offset%CHUNK) or not isinstance(prefix,str) or len(prefix)!=64:raise ValueError('invalid encrypted checkpoint')
        else:
            with os.fdopen(private_open(p,os.O_RDWR|os.O_CREAT),'r+b') as f:
                if os.fstat(f.fileno()).st_size:raise ValueError('uninitialised nonempty encrypted staging')
                os.fsync(f.fileno())
            offset=0;prefix=hashlib.sha256(b'').hexdigest();journal(stage,aead,aad,offset,prefix)
        with os.fdopen(private_open(p,os.O_RDWR),'r+b') as out:
            h=records(out,aead,aad,offset,w.cancel)
            if h.hexdigest()!=prefix:raise ValueError('staging prefix corrupted')
            end=out.tell();out.truncate(end);out.flush();os.fsync(out.fileno());out.seek(end)
            w.commit(1);w.send(frame(b'R',struct.pack('!Q',offset)+h.digest()));progress(offset,total)
            seq=1
            while offset<total:
                e=w.expect('message');seq+=1;body=parse(e,seq,b'D')
                if len(body)<9 or struct.unpack('!Q',body[:8])[0]!=offset or len(body[8:])!=min(CHUNK,total-offset):raise ValueError('invalid data offset/size')
                data=body[8:];out.write(seal(aead,aad+b'\x00chunk'+struct.pack('!Q',offset),data));out.flush();os.fsync(out.fileno());h.update(data);offset+=len(data)
                journal(stage,aead,aad,offset,h.hexdigest());w.commit(seq);progress(offset,total)
            e=w.expect('message');seq+=1
            if parse(e,seq,b'E',32)!=digest or h.digest()!=digest:raise ValueError('final digest mismatch')
            publish(out,aead,aad,total,digest,w.cancel,stage,dest)
        w.commit(seq);p.unlink();state.unlink();syncdir(stage)
        return digest.hex()
    finally:os.close(lock)

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['keygen']);p.add_argument('path');a=p.parse_args();generate_key(a.path)
