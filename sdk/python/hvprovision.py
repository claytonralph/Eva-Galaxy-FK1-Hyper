"""Local provisioning only. Use a new directory on a trusted filesystem."""
import subprocess
import os
from pathlib import Path


def provision(binary, directory, storage="snapshot", *, signer=None):
    if storage not in ("snapshot","journal"): raise ValueError("invalid storage mode")
    root = Path(directory).absolute()
    binary = str(Path(binary).resolve())
    def run(*args):
        return subprocess.check_output([binary, *map(str,args)], text=True, timeout=30).strip()
    if os.name=='nt':
        run('init-credential-dir','-dir',root);run('init-credential-dir','-dir',root/'audit')
    else:
        root.mkdir(mode=0o700);(root/'audit').mkdir(mode=0o700)
    # On error retain the private partial directory for operator inspection.
    signer_args = ['-signer', str(Path(signer).resolve())] if signer is not None else []
    fingerprints = run('keygen','-name',root/'identity','-unlock',root/'identity.unlock','-new-unlock',*signer_args)
    run('store-keygen','-out',root/'channel.unlock')
    run('init-store','-store',root/'store','-store-key',root/'channel.unlock', *(['-journal'] if storage=='journal' else []))
    return dict(pub=str(root/'identity.pub'),key=str(root/'identity.key'),unlock=str(root/'identity.unlock'),audit=str(root/'audit'),store=str(root/'store'),store_key=str(root/'channel.unlock')), fingerprints


def channel_id(binary):
    return subprocess.check_output([str(Path(binary).resolve()),'channel-id'],text=True,timeout=10).strip()


def fingerprints(binary, public):
    return subprocess.check_output([str(Path(binary).resolve()),'fingerprint','-pub',str(public)],text=True,timeout=10).strip()


def provision_store(binary,directory,storage="snapshot", *, managed=False):
    """New channel credentials only; never replace the local identity."""
    if storage not in ("snapshot","journal"): raise ValueError("invalid storage mode")
    root=Path(directory).absolute();binary=str(Path(binary).resolve())
    if os.name=='nt':
        for d in ((root,) if managed else (root,root/'audit')):subprocess.run([binary,'init-credential-dir','-dir',str(d)],check=True,timeout=30,capture_output=True)
    else:
        root.mkdir(mode=0o700);(root/'audit').mkdir(mode=0o700)
    subprocess.run([binary,'store-keygen','-out',str(root/'channel.unlock')],check=True,timeout=30,capture_output=True)
    subprocess.run([binary,'init-store','-store',str(root/'store'),'-store-key',str(root/'channel.unlock'), *(['-journal'] if storage=='journal' else [])],check=True,timeout=30,capture_output=True)
    fields=dict(store=str(root/'store'),store_key=str(root/'channel.unlock'))
    if not managed:fields['audit']=str(root/'audit')
    return fields
