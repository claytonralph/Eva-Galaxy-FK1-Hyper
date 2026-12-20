"""Packaged application qualification. Disposable local peers, automated dialog choices.
No production data, remote services or external host qualification.
"""
import json, os, socket, tempfile, time
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
import hvoperator
from hvoperator import Operator
from hvprovision import provision, provision_store, channel_id
import hvmanaged


def run(root, binary, signer, evidence, managed_fixture=None, managed_work=None, expected_bridge_sha256=None):
    root.withdraw()
    result = {'scope':'packaged Tk controls and actual local native encrypted endpoints; automated dialog choices; not physical host qualification', 'platform':os.name,'checks':[]}
    identities_fixed=None
    bridges=None
    if managed_fixture is not None:
        if os.name!='nt' or managed_work is None:raise ValueError('prepared managed Windows fixture and work directory required')
        cfg=json.loads(Path(managed_fixture).read_text(encoding='utf-8-sig'))
        if set(cfg)!= {'A','B'} or any(set(x)!= {'Pub','Key','Unlock','Audit','Bridge'} for x in cfg.values()):raise ValueError('invalid fixture schema')
        if any(cfg['A'][k]==cfg['B'][k] for k in cfg['A']):raise ValueError('two distinct managed identities required')
        bridges=[Path(cfg[k]['Bridge']).resolve(strict=True) for k in ('A','B')]
        identities_fixed=[hvmanaged.load(bridges[i],cfg[k]['Pub'],expected_bridge_sha256) for i,k in enumerate(('A','B'))]
        for i,k in enumerate(('A','B')):
            assert identities_fixed[i]=={name:cfg[k][field] for name,field in [('pub','Pub'),('key','Key'),('unlock','Unlock'),('audit','Audit')]}
        result['scope']+='; real managed signer and broker; no physical-host claim'
    with tempfile.TemporaryDirectory(prefix='hv-consumer-test-',dir=managed_work) as tmp:
        d=Path(tmp)
        def until(predicate, operators, timeout=60):
            end=time.monotonic()+timeout
            while time.monotonic()<end:
                root.update()
                if predicate():return
                time.sleep(.025)
            raise RuntimeError('Timed out: '+str([o.status.get() for o in operators]))
        def pair(folder, storage):
            folder.mkdir()
            if identities_fixed:
                identities=[dict(identities_fixed[i],**provision_store(binary,folder/name,storage,managed=True)) for i,name in enumerate(('a','b'))]
            else:identities=[provision(binary,folder/name,storage,signer=signer)[0] for name in ('a','b')]
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(sock.getsockname()[1])
            code=channel_id(binary); ops=[Operator(tk.Toplevel(root),binary,bridges[i] if bridges else signer,managed=identities_fixed[i] if identities_fixed else None,managed_stage=bool(identities_fixed)) for i in range(2)]
            for i,o in enumerate(ops):
                peer=folder/('peer-'+str(i)+'.pub');peer.write_bytes(Path(identities[1-i]['pub']).read_bytes())
                fields=dict(identities[i],peer=str(peer),mode=('connect','listen')[i],addr=addr,channel=code,storage=storage)
                for k,v in fields.items():o.values[k].set(v)
                assert o.root.title()=='Eva-Galaxy Fk1-Hyper 1.0'
                assert not o.memory.get() and not o.trust_valid()
                o.verified.set(True);assert not o.trust_valid()
                o.inspect_peer();o.verified.set(True);assert o.trust_valid()
                assert str(o.verify_button.cget('state'))=='normal'
            return ops
        def destroy(ops):
            for o in ops:
                if o.transfer:o.cancel_transfer();o.transfer.thread.join(8)
                o.abort();o.root.destroy()
        with patch.object(hvoperator.messagebox,'showinfo',return_value=None),patch.object(hvoperator.messagebox,'askyesno',return_value=True),patch.object(hvoperator.messagebox,'showerror',return_value=None):
            for storage in ('snapshot','journal'):
                ops=pair(d/storage,storage);a,b=ops
                try:
                    peer=Path(a.values['peer'].get());raw=peer.read_bytes();peer.write_bytes(raw+b'\n')
                    assert not a.trust_valid();peer.write_bytes(raw)
                    a.verified.set(True);a.start();assert a.client is None
                    a.inspect_peer();a.verified.set(True);assert a.trust_valid()
                    b.start();time.sleep(.35);a.start();until(lambda:a.ready and b.ready,ops)
                    assert a.setup_locked and b.setup_locked
                    for sender,receiver,message in ((a,b,'Disposable test message A'),(b,a,'Disposable test message B')):
                        sender.text.set(message);sender.send_text();until(lambda:1 in receiver.inbox,ops)
                        assert receiver.inbox[1]==message.encode();assert sender.outgoing.size()==1
                        receiver.list.selection_set(0);receiver.preview();assert message in receiver.detail.get()
                        receiver.commit();until(lambda:not receiver.inbox and receiver.pending_commit is None,ops)
                        sender.submit('flush');until(lambda:'peer_acknowledged' in sender.status.get(),ops)
                    a.close_prepared();until(lambda:a.prepared,ops);b.close_prepared();until(lambda:b.prepared,ops)
                    a.close_prepared();until(lambda:a.client is None,ops);b.close_prepared();until(lambda:b.client is None,ops)
                    assert not a.setup_locked and not b.setup_locked and not a.verified.get() and not b.verified.get()
                    result['checks'].append(storage+' identity-change refusal, explicit trust, bidirectional messaging, explicit receipt, native graceful disconnect')
                finally:destroy(ops)
                ops=pair(d/(storage+'-transfer'),storage);a,b=ops
                try:
                    src=d/(storage+'-input');dst=d/(storage+'-output');key=d/(storage+'-stage.key');data=os.urandom(2*1024*1024+37);src.write_bytes(data)
                    if os.name=='nt' and not identities_fixed:
                        assert not a.windows_stage.get() or os.environ.get('HV_WINDOWS_STAGING_CANDIDATE')=='1'
                        a.windows_stage.set(True);b.windows_stage.set(True);a.confirm_windows_stage();b.confirm_windows_stage()
                    def save(**kwargs):return str(key if kwargs.get('title')=='New private staging key' else dst)
                    with patch.object(hvoperator.messagebox,'askyesnocancel',return_value=True),patch.object(hvoperator.filedialog,'asksaveasfilename',side_effect=save),patch.object(hvoperator.filedialog,'askopenfilename',return_value=str(src)):
                        b.start_transfer('receive');time.sleep(.35);a.start_transfer('send')
                        until(lambda:b.transfer is not None and b.transfer.published,ops);until(lambda:a.transfer is None,ops)
                        assert a.status.get().startswith('SUCCESS'),a.status.get();b.finish_transfer();until(lambda:b.transfer is None,ops)
                        assert b.status.get().startswith('SUCCESS'),b.status.get();assert dst.read_bytes()==data;assert float(a.transfer_progress['value'])==100 and float(b.transfer_progress['value'])==100
                    result['checks'].append(storage+' encrypted staged transfer, exact output, progress and explicit finalisation')
                finally:destroy(ops)
    result['result']='PASS'
    with Path(evidence).open('x',encoding='utf-8') as f:json.dump(result,f,indent=2)
