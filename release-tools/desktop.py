"""Eva-Galaxy Fk1-Hyper desktop entry point."""
import argparse
import json
import os
import tempfile
import subprocess
import sys
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox
from hvoperator import Operator
import hvmanaged


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path)
    p.add_argument('--signer', type=Path)
    p.add_argument('--managed-public', type=Path, help='public identity exported by the separate signer administrator')
    p.add_argument('--startup-evidence', type=Path)
    p.add_argument('--consumer-evidence', type=Path, help=argparse.SUPPRESS)
    p.add_argument('--managed-fixture',type=Path,help=argparse.SUPPRESS)
    p.add_argument('--managed-work',type=Path,help=argparse.SUPPRESS)
    a = p.parse_args()
    if bool(a.managed_fixture)!=bool(a.managed_work) or (a.managed_fixture and (not a.consumer_evidence or a.signer or a.managed_public)):p.error('managed consumer qualification requires fixture, work directory and evidence only')
    root_dir = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent))
    suffix = '.exe' if sys.platform == 'win32' else ''
    binary = (a.binary or root_dir / 'bin' / ('hypervelocity' + suffix)).resolve(strict=True)
    mode=subprocess.check_output([str(binary),'security-mode'],text=True,timeout=15).strip()
    pins=None
    if mode=='managed-windows-broker-v1':
        pins=hvmanaged.load_build_pins(root_dir)
        hvmanaged.verify_build_binary(binary,pins['hypervelocity.exe'])
        hvmanaged.verify_build_binary(root_dir/'bin'/'hvstagebarrier.exe',pins['hvstagebarrier.exe'])
    if a.managed_fixture:
        if mode!='managed-windows-broker-v1' or sys.platform!='win32':p.error('managed fixture requires managed Windows build')
        from hvwinfs import configure_managed_barrier
        configure_managed_barrier(root_dir/'bin'/'hvstagebarrier.exe')
        from hvconsumercheck import run
        root=tk.Tk()
        try:run(root,binary,None,a.consumer_evidence,a.managed_fixture,a.managed_work,pins['hvsignerbridge.exe'])
        finally:root.destroy()
        return
    managed=None
    root = None
    managed_stage=False
    if mode=='managed-windows-broker-v1':
        if sys.platform!='win32' or a.consumer_evidence:
            p.error('managed Windows requires a deployed signer; local identity self-test is not supported')
        if bool(a.signer)!=bool(a.managed_public):
            p.error('supply both signer and public identity, or neither')
        if not a.signer and a.startup_evidence:p.error('explicit signer and public identity required for startup evidence')
        if not a.signer:
            root=tk.Tk();root.withdraw()
            messagebox.showinfo('Managed Windows identity','Select the signer bridge and public identity provided by your deployment administrator. Setup does not create or elevate services.',parent=root)
            bridge=filedialog.askopenfilename(parent=root,title='Select deployed signer bridge',filetypes=[('Signer bridge','hvsignerbridge.exe')])
            public=filedialog.askopenfilename(parent=root,title='Select exported public identity',filetypes=[('Public identity','*.pub')]) if bridge else ''
            if not bridge or not public:root.destroy();return
            a.signer=Path(bridge);a.managed_public=Path(public)
        try:
            signer=a.signer.resolve(strict=True)
            managed=hvmanaged.load(signer,a.managed_public,pins['hvsignerbridge.exe'])
            os.environ.pop('HV_WINDOWS_STAGING_CANDIDATE',None)
            from hvwinfs import configure_managed_barrier
            configure_managed_barrier(root_dir/'bin'/'hvstagebarrier.exe')
            managed_stage=True
        except (OSError,ValueError,RuntimeError) as e:
            if a.startup_evidence:raise
            if root is None:root=tk.Tk();root.withdraw()
            messagebox.showerror('Managed deployment unavailable',str(e),parent=root);root.destroy();return
    elif mode=='local-signer' and not a.managed_public:
        signer=(a.signer or root_dir / 'bin' / ('eva-signerd' + suffix)).resolve(strict=True)
    else:p.error('incompatible deployment mode')
    if root is None:root=tk.Tk()
    else:root.deiconify()
    if a.consumer_evidence:
        from hvconsumercheck import run
        try:run(root,binary,signer,a.consumer_evidence)
        finally:root.destroy()
        return
    op = Operator(root, binary, signer, managed=managed,managed_stage=managed_stage)
    if managed:
        op.status.set('Managed signer identity loaded. Create a fresh protected channel store or load a matching profile.')
    elif sys.platform == 'win32':
        root.title('Eva-Galaxy Fk1-Hyper 1.0')
        enabled = os.environ.get('HV_WINDOWS_STAGING_CANDIDATE') == '1'
        stage = 'Strict encrypted file staging enabled (experimental).' if enabled else 'Strict encrypted file staging disabled by default.'
        op.status.set('Windows: protected operations require administrator privileges. '+stage+' Never use confidential data.')
    if a.startup_evidence:
        try:
            root.update_idletasks()
            root.update()
            assert not op.memory.get() and not op.verified.get() and op.client is None
            stage_preflight = 'NOT EXECUTED'
            if managed:
                hvmanaged.check({k:v.get() for k,v in op.values.items()},managed)
                stage_preflight='Managed helper configured; actual broker and staging not exercised by startup check'
            elif sys.platform == 'win32':
                op.start_transfer('send')
                assert op.transfer is None
                if enabled:
                    assert 'Transfer requires protected mode' in op.status.get()
                    from hvsecurestage import generate_key, load_key
                    from hvwinfs import make_stage, syncdir
                    with tempfile.TemporaryDirectory() as d:
                        parent = Path(d)
                        stage = parent / 'stage'
                        make_stage(stage)
                        key = stage / 'probe.key'
                        generate_key(key)
                        aead = load_key(key)
                        nonce = os.urandom(12)
                        probe = aead.encrypt(nonce,b'disposable preflight',b'HV')
                        assert aead.decrypt(nonce,probe,b'HV') == b'disposable preflight'
                        key.unlink(); syncdir(stage)
                        stage.rmdir(); syncdir(parent)
                    stage_preflight = 'PASS strict frozen-runtime filesystem and AEAD probe'
                else:
                    assert 'unavailable' in op.status.get()
            version = subprocess.check_output([str(binary), 'version'], text=True, timeout=15).strip()
            with a.startup_evidence.open('x', encoding='utf-8') as f:
                json.dump({'platform':sys.platform,'deployment_mode':mode,'version':version,'tk':tk.TkVersion,'protected_default':True,'peer_trust_default':False,'scope':'window startup and opt-in disposable runtime probe only','strict_stage_preflight':stage_preflight}, f, indent=2)
        finally:
            op.shutdown()
        return
    root.mainloop()

if __name__ == '__main__':
    main()
