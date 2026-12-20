"""Local configuration paths only, no key contents or persistent trust assertion."""
import json
from pathlib import Path
from hvclient import save_new
FIELDS={'mode','addr','channel','profile','pub','key','unlock','peer','audit','store','store_key','storage'}

def validate(values):
    if not isinstance(values,dict) or set(values)!=FIELDS or any(type(v) is not str or len(v)>4096 or '\x00' in v or '\n' in v or '\r' in v for v in values.values()):raise ValueError('invalid profile fields')
    if values['storage'] not in ('snapshot','journal'):raise ValueError('invalid storage mode')
    if values['mode'] not in ('connect','listen') or values['profile'] not in ('P0','P1','P2','P3'):raise ValueError('invalid role/profile')
    return values

def save(path,values):
    save_new(path,json.dumps({'version':2,'fields':validate(values)},indent=2).encode())

def load(path):
    with Path(path).open('rb') as f:raw=f.read(65537)
    if len(raw)>65536:raise ValueError('profile exceeds 64 KiB')
    obj=json.loads(raw)
    if not isinstance(obj,dict) or set(obj)!={'version','fields'} or type(obj['version']) is not int or obj['version'] not in (1,2):raise ValueError('invalid profile version/schema')
    fields=obj['fields']
    if obj['version']==1:
        if not isinstance(fields,dict) or set(fields)!=FIELDS-{'storage'}:raise ValueError('invalid legacy profile')
        fields=dict(fields,storage='snapshot')
    return validate(fields)
