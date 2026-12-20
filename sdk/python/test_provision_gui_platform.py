import os, pathlib, sys, tempfile, time, tkinter as tk
import hvoperator
from hvoperator import Operator
B=pathlib.Path(sys.argv[1]).resolve();suffix='.exe' if os.name=='nt' else '';r=tk.Tk();o=Operator(r,B/('hypervelocity'+suffix),B/('eva-signerd'+suffix))
try:
    with tempfile.TemporaryDirectory() as t:
        hvoperator.filedialog.askdirectory=lambda **kw:t
        hvoperator.simpledialog.askstring=lambda *a,**kw:'new identity'
        hvoperator.messagebox.askyesno=lambda *a,**kw:True
        pins=[];hvoperator.messagebox.showinfo=lambda *a,**kw:pins.append(a[1])
        o.values['storage'].set(os.environ.get('HV_GUI_STORAGE','snapshot'));o.verified.set(True);o.memory.set(True);o.provision_local()
        end=time.monotonic()+15
        while o.provisioning and time.monotonic()<end:r.update();time.sleep(.03)
        assert not o.provisioning and pins and 'ML-DSA-65 SHA-256' in pins[0],o.status.get()
        assert not o.verified.get() and not o.memory.get()
        for k in ('pub','key','unlock','store_key','store','audit'):assert pathlib.Path(o.values[k].get()).exists(),k
        assert (pathlib.Path(o.values['store'].get())/'journal.ehv').exists()==(o.values['storage'].get()=='journal')
        o.new_channel();assert len(o.values['channel'].get())==32 and int(o.values['channel'].get(),16)!=0
        o.values['peer'].set(o.values['pub'].get());o.verified.set(True);o.inspect_peer();assert not o.verified.get() and pins[-1].splitlines()[:2]==pins[0].splitlines()[:2]
        print('PASS: Tk provisioning with actual native identity generation, distinct protected storage, public fingerprints, consent reset and channel ID')
finally:o.shutdown()
