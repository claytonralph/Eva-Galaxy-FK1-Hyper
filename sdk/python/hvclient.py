"""Experimental local subprocess SDK for HYPERVELOCITY construction.3.
No network/cryptography implementation here; the native CLI owns all transport.
Callers must verify both peer public pins out of band and explicitly commit.
"""
import base64
import json
import os
import queue
import subprocess
import threading
from pathlib import Path

MAX_PAYLOAD = (1 << 20) - 26
MAX_EVENT = 2 * (1 << 20)

class Client:
    def __init__(self, binary, *, mode, addr, channel, pub, key, unlock, peer,
                 signer, audit, profile='P0', store=None, store_key=None, memory=False, storage="snapshot", peer_close=False, auto_close=False):
        if storage not in ('snapshot','journal') or (memory and storage != 'snapshot'):
            raise ValueError('invalid storage mode')
        if mode not in ('connect', 'listen') or profile not in ('P0','P1','P2','P3'):
            raise ValueError('invalid role/profile')
        if (memory and (store is not None or store_key is not None)) or (not memory and (not store or not store_key)):
            raise ValueError('select explicit memory mode or both protected store paths')
        if len(channel) != 32 or any(x not in '0123456789abcdefABCDEF' for x in channel) or int(channel,16)==0:
            raise ValueError('invalid channel ID')
        args = [str(Path(binary).resolve()), mode]
        for name, val in [('addr',addr),('channel',channel),('pub',pub),('key',key),('unlock',unlock),('peer',peer),('signer',signer),('audit',audit),('profile',profile)]:
            if not val: raise ValueError(name+' required')
            args += ['-'+name, str(val)]
        args += ['-memory'] if memory else ['-store',str(store),'-store-key',str(store_key)]
        if storage == "journal": args.append("-journal")
        if peer_close: args.append("-peer-close")
        if auto_close: args.append("-auto-close")
        self._stop = threading.Event()
        self._events = queue.Queue(maxsize=8)
        self._write_lock = threading.Lock()
        self._p = subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        self._reader = threading.Thread(target=self._read,daemon=True)
        self._reader.start()
    def _put(self, event):
        while not self._stop.is_set():
            try: self._events.put(event,timeout=.1); return
            except queue.Full: pass
    def _read(self):
        try:
            while not self._stop.is_set():
                line = self._p.stdout.readline(MAX_EVENT+1)
                if not line: break
                if len(line)>MAX_EVENT or not line.endswith(b'\n'): raise ValueError('invalid native event length')
                e=json.loads(line)
                if not isinstance(e,dict) or not isinstance(e.get('event'),str): raise ValueError('invalid native event')
                if e['event']=='message':
                    e['data']=base64.b64decode(e['data'] or '',validate=True)
                    if len(e['data'])>MAX_PAYLOAD or type(e['seq']) is not int or e['seq']<1: raise ValueError('invalid message')
                self._put(e)
        except (ValueError, KeyError, TypeError, OSError):
            self._put({'event':'client_error','error':'invalid or interrupted native event stream'})
            if self._p.poll() is None: self._p.kill()
        finally:
            self._put({'event':'exit','code':self._p.wait()})
    def event(self, timeout=None):
        """Return next event; queue.Empty on timeout. No event is auto-committed."""
        return self._events.get(timeout=timeout)
    def _command(self, line):
        if '\n' in line or '\r' in line: raise ValueError('command must be one line')
        with self._write_lock:
            if self._p.poll() is not None or self._stop.is_set(): raise RuntimeError('client closed')
            self._p.stdin.write((line+'\n').encode('utf-8')); self._p.stdin.flush()
    def send(self, data):
        data=bytes(data)
        if len(data)>MAX_PAYLOAD: raise ValueError('payload too large')
        self._command('send64 '+base64.b64encode(data).decode('ascii'))
    def send_file(self, path): self._command('send-file '+str(Path(path).absolute()))
    def commit(self, seq):
        if type(seq) is not int or not 1<=seq<2**64: raise ValueError('invalid sequence')
        self._command('commit '+str(seq))
    def flush(self): self._command('flush')
    def status(self): self._command('status')
    def prepare_close(self): self._command('prepare-close')  # freeze sends; continue receiving/committing
    def close(self): self._command('close')  # continue reading until exit
    def abort(self):
        self._stop.set()
        if self._p.poll() is None:
            # Native abort is cooperative; a hung process is forcibly terminated.
            # Avoid waiting on a blocked writer while aborting.
            self._p.terminate()
            try: self._p.wait(timeout=3)
            except subprocess.TimeoutExpired: self._p.kill(); self._p.wait()
        self._reader.join(timeout=2)
        self._p.stdout.close(); self._p.stdin.close()
    def __enter__(self): return self
    def __exit__(self, *_): self.abort()


def save_new(path, data):
    """Explicit local plaintext export, never overwrite. Not atomic with commit.
    Caller selects trusted destination; parent directory is not fsynced.
    """
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as out:
        out.write(data); out.flush(); os.fsync(out.fileno())
