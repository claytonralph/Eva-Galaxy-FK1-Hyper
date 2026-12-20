#!/usr/bin/env python3
"""Synthetic two-host qualification. Each operator must verify both pins independently.
Only disposable identities, stores and generated payloads. Linux protected mode only.
"""
import argparse
import hashlib
import json
import pathlib
import platform
import re
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'python'))
from hvclient import Client

HEX = re.compile(r'[0-9a-f]{64}\Z')
PIN = re.compile(r'Ed25519 SHA-256 ([0-9a-f]{64})\nML-DSA-65 SHA-256 ([0-9a-f]{64})\Z')

def call(*args):
    return subprocess.check_output([str(a) for a in args], text=True, timeout=30).strip()

def pins(app, path):
    m = PIN.fullmatch(call(app, 'fingerprint', '-pub', path))
    if not m:
        raise RuntimeError('invalid native fingerprint output')
    return list(m.groups())

def prepare(bin_dir, root):
    app = bin_dir / 'hypervelocity'
    root.mkdir(mode=0o700)  # refuses reuse
    (root / 'audit').mkdir(mode=0o700)
    call(app, 'store-keygen', '-out', root / 'identity.unlock')
    call(app, 'keygen', '-name', root / 'identity', '-unlock', root / 'identity.unlock')
    call(app, 'store-keygen', '-out', root / 'channel.unlock')
    call(app, 'init-store', '-store', root / 'store', '-store-key', root / 'channel.unlock')
    print(json.dumps({'public_file': str(root/'identity.pub'), 'pins': pins(app, root/'identity.pub')}, indent=2))

def payload(cid, role, seq, size):
    return hashlib.shake_256(b'HV-peer-lab-v1\0' + bytes.fromhex(cid) + role.encode('ascii') + seq.to_bytes(8,'big')).digest(size)

class Events:
    def __init__(self, client, timeout):
        self.client, self.timeout, self.pending = client, timeout, []
    def get(self, name):
        until = time.monotonic() + self.timeout
        while True:
            for i, ev in enumerate(self.pending):
                if ev['event'] == name:
                    return self.pending.pop(i)
            remaining = until - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(name)
            ev = self.client.event(timeout=remaining)
            if ev['event'] in ('error','client_error','exit') and ev['event'] != name:
                raise RuntimeError(f'unexpected native event: {ev}')
            if ev['event'] == name:
                return ev
            if ev['event'] != 'message' or len(self.pending) >= 1:
                raise RuntimeError(f'unexpected event order: {ev["event"]}')
            self.pending.append(ev)

def run(a):
    if not sys.platform.startswith('linux'):
        raise RuntimeError('only Linux protected mode is qualified for this harness')
    app = a.bin/'hypervelocity'
    expected = [a.peer_ed, a.peer_pq]
    if not all(HEX.fullmatch(x) for x in expected) or pins(app, a.peer) != expected:
        raise RuntimeError('peer pins do not match independently supplied pins')
    local = pins(app, a.root/'identity.pub')
    if any(x == y for x,y in zip(local, expected)):
        raise RuntimeError('local and peer must be distinct')
    if not 1 <= a.rounds <= 4096 or not 1 <= a.size <= 524288 or not 1 <= a.timeout <= 300:
        raise ValueError('invalid qualification limits')
    a.out, a.release = a.out.resolve(), a.release.resolve()
    ready = a.out.with_name(a.out.name + '.ready')
    if len({a.out, a.release, ready}) != 3: raise ValueError('distinct evidence and barrier paths required')
    if any(p.exists() for p in (a.out, ready, a.release)):
        raise FileExistsError('result, ready marker or release marker already exists')
    # Fresh disposable stores required. No auto trust, no memory fallback.
    start = time.monotonic()
    c = Client(app, mode=a.role, addr=a.addr, channel=a.channel, pub=a.root/'identity.pub', key=a.root/'identity.key', unlock=a.root/'identity.unlock', peer=a.peer, signer=a.bin/'eva-signerd', audit=a.root/'audit', store=a.root/'store', store_key=a.root/'channel.unlock', profile=a.profile)
    e = Events(c, a.timeout)
    sent = hashlib.sha256(); received = hashlib.sha256()
    other = 'listen' if a.role == 'connect' else 'connect'
    def tx(seq):
        data = payload(a.channel, a.role, seq, a.size)
        c.send(data); e.get('queued'); c.flush(); e.get('peer_acknowledged'); sent.update(data)
    def rx(seq):
        m = e.get('message')
        if m['seq'] != seq or m['data'] != payload(a.channel, other, seq, a.size):
            raise RuntimeError('payload or sequence mismatch')
        c.commit(seq)
        if e.get('committed')['seq'] != seq:
            raise RuntimeError('commit mismatch')
        received.update(m['data'])
    try:
        e.get('ready')
        for seq in range(1, a.rounds+1):
            if a.role == 'connect': tx(seq); rx(seq)
            else: rx(seq); tx(seq)
        c.status(); stats = e.get('status')['stats']
        for k, v in {'Sent':a.rounds,'Acked':a.rounds,'Received':a.rounds,'Consumed':a.rounds,'Violations':0,'Unacked':0}.items():
            if stats.get(k) != v: raise RuntimeError(f'counter mismatch: {k}={stats.get(k)}, expected {v}')
        if e.pending: raise RuntimeError('unexpected pending events')
        # Keep both endpoints alive until operators observe BOTH ready markers.
        # A local commit alone does not prove its ACK reached the remote sender.
        with ready.open('x') as f: f.write('all local data and peer ACK checks passed; awaiting coordinated release\n')
        until = time.monotonic() + a.timeout
        while not a.release.is_file():
            if time.monotonic() >= until: raise TimeoutError('coordinated close release')
            time.sleep(.1)
        c.close()
        if e.get('exit')['code'] != 0: raise RuntimeError('native shutdown failed')
        report = {'schema':'hv-peer-lab-v1','status':'PASS_LOCAL_ENDPOINT','channel':a.channel.lower(),'role':a.role,'profile':a.profile,'rounds':a.rounds,'bytes_per_message':a.size,'host':platform.node(),'os':platform.platform(),'local_pins':local,'peer_pins':expected,'sent_sha256':sent.hexdigest(),'received_sha256':received.hexdigest(),'seconds':round(time.monotonic()-start,3),'stats':stats,'physical_separation':'NOT_ESTABLISHED_BY_HARNESS'}
        with a.out.open('x') as f: json.dump(report,f,indent=2);f.write('\n')
        print(json.dumps(report,indent=2))
    finally: c.abort()

def compare(a):
    x,y = [json.loads(p.read_text()) for p in (a.first,a.second)]
    if any(r.get('schema')!='hv-peer-lab-v1' or r.get('status')!='PASS_LOCAL_ENDPOINT' for r in (x,y)):
        raise RuntimeError('invalid endpoint result')
    if {x['role'],y['role']} != {'connect','listen'} or any(x[k]!=y[k] for k in ('channel','profile','rounds','bytes_per_message')):
        raise RuntimeError('incompatible endpoint reports')
    for first,second in ((x,y),(y,x)):
        if first['local_pins']!=second['peer_pins'] or first['sent_sha256']!=second['received_sha256']:
            raise RuntimeError('pin or transcript mismatch')
    print(json.dumps({'status':'PASS_MATCHING_ENDPOINT_REPORTS','same_reported_hostname':x['host']==y['host'],'rounds':x['rounds'],'bytes_each_direction':x['rounds']*x['bytes_per_message'],'physical_separation':'REQUIRES_INDEPENDENT_OPERATOR_EVIDENCE','audit':'REQUIRES_BOTH_JOURNAL_SETS'},indent=2))

def main():
    p=argparse.ArgumentParser(description=__doc__); subs=p.add_subparsers(dest='command',required=True)
    q=subs.add_parser('prepare');q.add_argument('--bin',type=pathlib.Path,required=True);q.add_argument('--root',type=pathlib.Path,required=True)
    q=subs.add_parser('run')
    for name in ('bin','root','peer','out','release'):q.add_argument('--'+name,type=pathlib.Path,required=True)
    for name in ('addr','channel','peer-ed','peer-pq'):q.add_argument('--'+name,required=True)
    q.add_argument('--role',choices=['listen','connect'],required=True);q.add_argument('--profile',choices=['P0','P1','P2','P3'],default='P0');q.add_argument('--rounds',type=int,default=3);q.add_argument('--size',type=int,default=65536);q.add_argument('--timeout',type=int,default=90)
    q=subs.add_parser('compare');q.add_argument('first',type=pathlib.Path);q.add_argument('second',type=pathlib.Path)
    a=p.parse_args()
    if a.command in ('prepare','run') and not sys.platform.startswith('linux'):
        raise RuntimeError('Linux qualification harness only')
    if a.command=='prepare':prepare(a.bin.resolve(),a.root.resolve())
    elif a.command=='run':run(a)
    else:compare(a)
if __name__=='__main__':main()
