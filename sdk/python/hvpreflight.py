"""Local experimental runtime check; no network, keys, or sensitive payloads."""
import argparse
import importlib.metadata
import os
import pathlib
import sys
import tempfile

BASELINE={'cryptography':'46.0.4','cffi':'2.0.0','pycparser':'3.0'}

def check_runtime(directory):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import tkinter
    versions={k:importlib.metadata.version(k) for k in BASELINE}
    if versions!=BASELINE:
        raise RuntimeError(f'not the tested dependency baseline: {versions}; expected {BASELINE}')
    key=AESGCM.generate_key(bit_length=256);a=AESGCM(key);nonce=os.urandom(12)
    if a.decrypt(nonce,a.encrypt(nonce,b'probe',b'preflight'),b'preflight')!=b'probe':raise RuntimeError('AEAD runtime probe failed')
    if not sys.platform.startswith('linux'):
        raise RuntimeError('this preflight qualifies Linux only; other platforms remain unqualified')
    import fcntl
    directory=pathlib.Path(directory).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='.hv-preflight-',dir=directory) as tmp:
        p=pathlib.Path(tmp);lock=p/'lock';fd=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            parent=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
            try:
                anon=os.open('.',os.O_TMPFILE|os.O_RDWR,0o600,dir_fd=parent)
                try:
                    os.write(anon,b'non-sensitive preflight');os.fsync(anon)
                    os.link('/proc/self/fd/'+str(anon),'probe',dst_dir_fd=parent,follow_symlinks=True);os.fsync(parent)
                    if (p/'probe').read_bytes()!=b'non-sensitive preflight':raise RuntimeError('publication probe failed')
                    try:os.link('/proc/self/fd/'+str(anon),'probe',dst_dir_fd=parent,follow_symlinks=True)
                    except FileExistsError:pass
                    else:raise RuntimeError('no-overwrite publication probe failed')
                finally:os.close(anon)
            finally:os.close(parent)
        finally:os.close(fd)
    print(f'PASS local Linux preflight: Python {sys.version.split()[0]}, Tk {tkinter.TkVersion}, {versions}; AESGCM and filesystem probes. Not platform/security certification.')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('directory',help='trusted writable destination parent');a=p.parse_args();check_runtime(a.directory)
