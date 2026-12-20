#!/usr/bin/env python3
"""Root-admin Linux/macOS dedicated-principal signer deployment; one endpoint per installation.
Does not grant shell or arbitrary command access to the signer account.
"""
import argparse, os, pathlib, re, shlex, shutil, subprocess, sys
from platform_ops import BASE, POLICY, VISUDO, require_root, require_distinct, run_as

def run(*args, **kwargs):
    return subprocess.run([str(x) for x in args], check=True, **kwargs)

def write(path, text, mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'w') as f: f.write(text)
    os.chmod(path,mode)

def install(a):
    require_root()
    if not all(re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',n) for n in (a.name,a.app,a.signer)): raise SystemExit('Use simple lowercase account and instance names')
    app, signer = require_distinct(a.app,a.signer)
    base=BASE/('hv-signer-'+a.name); policy=POLICY/('hv-signer-'+a.name)
    if base.exists() or base.is_symlink() or policy.exists() or policy.is_symlink(): raise SystemExit('Existing instance or policy; refusing overwrite')
    binary=pathlib.Path(a.binary).resolve(strict=True)
    if not binary.is_file(): raise SystemExit('Trusted integrated signer binary required')
    # Administrator is responsible for supplying a verified release binary.
    base.mkdir(mode=0o755); os.chmod(base,0o755)
    try:
        exe=base/'eva-signerd'; shutil.copyfile(binary,exe); os.chmod(exe,0o755)
        private=base/'private'; private.mkdir(mode=0o700); os.chown(private,signer.pw_uid,signer.pw_gid)
        audit=base/'audit'; audit.mkdir(mode=0o700); os.chown(audit,signer.pw_uid,signer.pw_gid)
        prefix=private/'identity'; key=private/'identity.key'; unlock=private/'identity.unlock'
        run_as(a.signer,exe,'hv-keygen','-name',prefix,'-unlock-key',unlock,'-new-unlock')
        shutil.copyfile(private/'identity.pub',base/'identity.pub'); os.chmod(base/'identity.pub',0o644)
        q=shlex.quote; broker=base/'broker'; wrapper=base/'signer-client'
        write(broker, f'''#!/bin/sh
set -eu
[ "$#" -eq 1 ] || exit 64
case "$1" in
 check) exec {q(str(exe))} hv-key-check -unlock-key {q(str(unlock))} ;;
 client|server) exec {q(str(exe))} -key {q(str(key))} -unlock-key {q(str(unlock))} -role "$1" -audit-dir {q(str(audit))} ;;
 *) exit 64 ;;
esac
''',0o755)
        # Exact canonical argument vector only. Root-owned sudo policy also independently restricts broker commands.
        write(wrapper,f'''#!/bin/sh
set -eu
if [ "$#" -eq 3 ] && [ "$1" = hv-key-check ] && [ "$2" = -unlock-key ] && [ "$3" = {q(str(unlock))} ]; then
 exec /usr/bin/sudo -n -u {a.signer} -- {q(str(broker))} check
fi
[ "$#" -eq 8 ] || exit 64
[ "$1" = -key ] && [ "$2" = {q(str(key))} ] && [ "$3" = -unlock-key ] && [ "$4" = {q(str(unlock))} ] && [ "$5" = -role ] && [ "$7" = -audit-dir ] && [ "$8" = {q(str(audit))} ] || exit 64
case "$6" in client|server) exec /usr/bin/sudo -n -u {a.signer} -- {q(str(broker))} "$6" ;; *) exit 64 ;; esac
''',0o755)
        text=f'{a.app} ALL=({a.signer}) NOPASSWD: {broker} check, {broker} client, {broker} server\n'
        # Validate policy before publishing; no wildcard or SETENV grant.
        temp=base/'sudoers-check'; write(temp,text,0o440)
        run(VISUDO,'-cf',temp)
        write(policy,text,0o440); temp.unlink()
        run(VISUDO,'-c')
        # Verify the actual policy is active, not merely valid syntax.
        run_as(a.app, wrapper, 'hv-key-check', '-unlock-key', unlock, input=os.urandom(32), capture_output=True)
        print('PUBLIC',base/'identity.pub','KEY',key,'UNLOCK',unlock,'AUDIT',audit,'SIGNER',wrapper,sep='\n')
    except BaseException:
        # Remove only newly created policy; retain private files for administrator inspection.
        if policy.is_file(): policy.unlink()
        raise

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--name',required=True);p.add_argument('--app',required=True);p.add_argument('--signer',required=True);p.add_argument('--binary',required=True);install(p.parse_args())
