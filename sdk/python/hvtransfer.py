"""Experimental dedicated, one-file transfer over HYPERVELOCITY.
A fresh protected channel is required. Explicit destination consent authorises
commit after each staged write. No automatic peer-selected path or crash resume.
"""
import argparse
import hashlib
import os
import stat
import struct
import tempfile
import time
from pathlib import Path
from hvclient import Client

MAGIC = b'HVFILE\x01'
CHUNK = 512 * 1024
LIMIT = 256 * 1024 * 1024
TIMEOUT = 90


def frame(kind, body=b''):
    return MAGIC + kind + body


def parse(data):
    if len(data) < len(MAGIC)+1 or not data.startswith(MAGIC):
        raise ValueError('not a file-transfer frame')
    return data[len(MAGIC):len(MAGIC)+1], data[len(MAGIC)+1:]


def expect(client, name):
    # Dedicated transfer: unexpected traffic is fatal, not silently discarded.
    end = time.monotonic() + TIMEOUT
    while True:
        event = client.event(timeout=max(0, end-time.monotonic()))
        if event['event'] == name:
            return event
        raise RuntimeError(f'unexpected event while waiting for {name}: {event["event"]}')


def queued(client, payload):
    client.send(payload)
    expect(client, 'queued')
    client.flush()
    expect(client, 'peer_acknowledged')


def accept(client, seq):
    client.commit(seq)
    if expect(client, 'committed')['seq'] != seq:
        raise RuntimeError('wrong commit sequence')


def fresh(client):
    # Native statistics include lifetime sequence counters, not just live queues.
    client.status()
    s = expect(client, 'status')['stats']
    if any(s[k] for k in ('Sent','Acked','Received','Consumed','Unacked','Buffered')):
        raise ValueError('use a fresh dedicated channel/store; no cross-process transfer resume')


def send(client, path, progress=lambda n,total:None):
    p = Path(path)
    flags = os.O_RDONLY | getattr(os,'O_NOFOLLOW',0) | getattr(os,'O_NONBLOCK',0) | getattr(os,'O_BINARY',0)
    with os.fdopen(os.open(p,flags),'rb') as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 <= st.st_size <= LIMIT:
            raise ValueError('source must be a regular file <= 256 MiB')
        total = st.st_size
        queued(client,frame(b'B',struct.pack('!Q',total)))
        h = hashlib.sha256(); offset = 0
        while offset < total:
            data = src.read(min(CHUNK,total-offset))
            if not data:
                raise ValueError('source truncated during transfer')
            queued(client,frame(b'D',struct.pack('!Q',offset)+data))
            h.update(data); offset += len(data); progress(offset,total)
        if src.read(1) or os.fstat(src.fileno()).st_mtime_ns != st.st_mtime_ns:
            raise ValueError('source changed during transfer')
        queued(client,frame(b'E',h.digest()))
        return h.hexdigest()


def receive(client, destination, progress=lambda n,total:None):
    """Destination is chosen locally; private plaintext staging is explicit.
    On normal errors remove staging, never overwrite existing destination.
    If killed, staging may remain. Already committed chunks are not replayable.
    """
    dest = Path(destination).absolute()
    if os.name != 'posix':
        raise OSError('durable file publication currently POSIX only')
    if os.path.lexists(dest):
        raise FileExistsError(dest)
    dfd = os.open(dest.parent,os.O_RDONLY | getattr(os,'O_DIRECTORY',0))
    tmp = None
    try:
        e = expect(client,'message'); seq = e['seq']
        kind,body = parse(e['data'])
        if seq != 1 or kind != b'B' or len(body) != 8:
            raise ValueError('expected first BEGIN frame on fresh channel')
        total, = struct.unpack('!Q',body)
        if total > LIMIT: raise ValueError('transfer exceeds 256 MiB limit')
        fd,tmp = tempfile.mkstemp(prefix='.hv-receive-',dir=dest.parent)
        with os.fdopen(fd,'wb') as out:
            out.flush(); os.fsync(out.fileno()); os.fsync(dfd)
            accept(client,seq)
            h = hashlib.sha256(); offset = 0
            while offset < total:
                e = expect(client,'message'); kind,body = parse(e['data'])
                if e['seq'] != seq+1 or kind != b'D' or len(body)<9:
                    raise ValueError('invalid DATA sequence/frame')
                pos, = struct.unpack('!Q',body[:8]); data = body[8:]
                if pos != offset or len(data)!=min(CHUNK,total-offset):
                    raise ValueError('invalid DATA offset/length')
                out.write(data); out.flush(); os.fsync(out.fileno())
                h.update(data); offset+=len(data); seq=e['seq']; accept(client,seq); progress(offset,total)
            e = expect(client,'message'); kind,body = parse(e['data'])
            if e['seq'] != seq+1 or kind != b'E' or body != h.digest():
                raise ValueError('END digest mismatch or invalid frame')
            out.flush(); os.fsync(out.fileno())
        # Atomic no-overwrite publication; hard-link is required on destination FS.
        os.link(tmp,dest); os.fsync(dfd)
        os.unlink(tmp); tmp=None; os.fsync(dfd)
        accept(client,e['seq'])
        return h.hexdigest()
    finally:
        if tmp is not None:
            try: os.unlink(tmp); os.fsync(dfd)
            except OSError: pass
        os.close(dfd)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['send','receive']); p.add_argument('path')
    for key in ('binary','signer','mode','addr','channel','pub','key','unlock','peer','audit','store','store-key'):
        p.add_argument('--'+key,required=True)
    p.add_argument('--profile',default='P0',choices=['P0','P1','P2','P3'])
    p.add_argument('--verified-peer',action='store_true',required=True)
    p.add_argument('--accept-plaintext-staging',action='store_true')
    a=vars(p.parse_args()); action=a.pop('action'); path=a.pop('path'); a.pop('verified_peer')
    consent=a.pop('accept_plaintext_staging')
    if action=='receive' and not consent: p.error('receive requires explicit --accept-plaintext-staging')
    with Client(**a) as c:
        expect(c,'ready')
        # Only sender checks local freshness before sending; receiver requires BEGIN seq 1.
        if action=='send': fresh(c)
        digest=(send if action=='send' else receive)(c,path,lambda n,total:print(f'{n}/{total} bytes',flush=True))
        print('SHA-256',digest,flush=True)
        if action=='receive': input('File published. Wait for sender confirmation, then press Enter to close. ')
        c.close(); e=expect(c,'exit')
        if e['code'] != 0: raise RuntimeError('native close failed')

if __name__=='__main__': main()
