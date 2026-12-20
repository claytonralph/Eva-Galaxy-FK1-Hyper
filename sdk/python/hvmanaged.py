"""Opt-in administrator-deployed Windows signer metadata; never read private keys.
The actual security boundary is the reviewed bridge, signer and OS ACLs, not
this Python metadata reader. No automatic privilege changes or fallback.
"""
import json
import hashlib
import ntpath
import re
from pathlib import Path

FIXED_FIELDS = ('pub', 'key', 'unlock', 'audit')
SCHEMA = {'instance','app_sid','signer_sid','binary','key','unlock','audit'}
SID = re.compile(r'S-1-5-21-(?:[0-9]+-){3}[0-9]+\Z')

def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out: raise ValueError('duplicate managed configuration field')
        out[key] = value
    return out

def local_path(value):
    if not isinstance(value, str) or len(value) > 4096: return False
    drive, tail = ntpath.splitdrive(value)
    return (len(drive)==2 and drive[0].isascii() and drive[0].isalpha() and drive[1]==':'
            and tail.startswith('\\') and ntpath.normpath(value)==value
            and not any(c in tail for c in ':\x00\r\n')
            and all(p and not p.endswith(('.', ' ')) for p in tail[1:].split('\\')))

def fixed_fields(raw, public):
    if len(raw)>8192: raise ValueError('oversized managed signer configuration')
    c=json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(c,dict) or set(c)!=SCHEMA or any(type(v) is not str for v in c.values()):
        raise ValueError('invalid managed signer configuration')
    if not re.fullmatch('[a-z0-9][a-z0-9-]{0,31}',c['instance']) or not all(SID.fullmatch(c[k]) for k in ('app_sid','signer_sid')) or c['app_sid']==c['signer_sid']:
        raise ValueError('distinct configured Windows principals required')
    if not all(local_path(p) for p in (c['binary'],c['key'],c['unlock'],c['audit'],public)):
        raise ValueError('canonical absolute local paths required')
    if ntpath.basename(c['binary']).lower()!='eva-signerd.exe': raise ValueError('real integrated signer binary required')
    return dict(pub=public,key=c['key'],unlock=c['unlock'],audit=c['audit'])

def verify_build_binary(path, expected):
    if not isinstance(expected,str) or not re.fullmatch('[0-9a-f]{64}',expected):raise ValueError('invalid managed build digest')
    with Path(path).open('rb') as f:actual=hashlib.file_digest(f,'sha256').hexdigest()
    if actual!=expected:raise ValueError('deployed component differs from the bundled build: '+Path(path).name)

def load_build_pins(root):
    root=Path(root)
    with (root/'managed-build.json').open('rb') as f:raw=f.read(4097)
    if len(raw)>4096:raise ValueError('oversized managed build record')
    pins=json.loads(raw,object_pairs_hook=_unique)
    if not isinstance(pins,dict) or set(pins)!= {'hvsignerbridge.exe','hvstagebarrier.exe','hypervelocity.exe'}:raise ValueError('invalid managed build record')
    if any(not isinstance(h,str) or not re.fullmatch('[0-9a-f]{64}',h) for h in pins.values()):raise ValueError('invalid managed build digest')
    return pins

def load(bridge, public, expected_bridge_sha256=None):
    bridge=Path(bridge).resolve(strict=True);public=Path(public).resolve(strict=True)
    if not bridge.is_file() or bridge.name.lower()!='hvsignerbridge.exe' or not public.is_file():
        raise ValueError('deployed signer bridge and public identity required')
    if expected_bridge_sha256 is not None:verify_build_binary(bridge,expected_bridge_sha256)
    with (bridge.parent/'hvsignerbridge.json').open('rb') as f: raw=f.read(8193)
    return fixed_fields(raw,str(public))

def check(fields, fixed):
    if any(fields.get(k)!=fixed[k] for k in FIXED_FIELDS):
        raise ValueError('profile does not match the deployed signer identity')
