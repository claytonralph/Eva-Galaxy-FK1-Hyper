import pathlib, socket, sys, tempfile, time, tkinter as tk, os
import hvoperator
from hvoperator import Operator
from hvprovision import provision,channel_id
from hvresume import CHUNK
from hvsecurestage import generate_key
STORAGE=os.environ.get('HV_GUI_STORAGE','snapshot')
B=pathlib.Path(sys.argv[1]).resolve();suffix='.exe' if os.name=='nt' else '';APP=B/('hypervelocity'+suffix);SIGNER=B/('eva-signerd'+suffix)
with tempfile.TemporaryDirectory() as t:
 d=pathlib.Path(t);aa,_=provision(APP,d/'a',STORAGE,signer=SIGNER);bb,_=provision(APP,d/'b',STORAGE,signer=SIGNER);src=d/'src';out=d/'out';data=os.urandom(2*CHUNK+37);src.write_bytes(data);stagekey=d/'stage.key'
 with socket.socket() as s:s.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(s.getsockname()[1])
 cid=channel_id(APP);r=tk.Tk();r.withdraw();a=Operator(tk.Toplevel(r),APP,SIGNER);b=Operator(tk.Toplevel(r),APP,SIGNER)
 def until(f,timeout=45):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        r.update()
        if f():return
        time.sleep(.025)
    raise AssertionError((a.status.get(),b.status.get()))
 def config(o,fields,peer,mode):
    for k,v in dict(**fields,peer=peer,mode=mode,addr=addr,channel=cid).items():o.values[k].set(str(v))
    o.values['storage'].set(STORAGE);hvoperator.messagebox.showinfo=lambda *a,**kw:None;o.inspect_peer();o.verified.set(True)
 try:
    config(a,aa,bb['pub'],'connect');config(b,bb,aa['pub'],'listen');hvoperator.messagebox.askyesno=lambda *args:True;hvoperator.messagebox.askyesnocancel=lambda *args:True
    profile=d/'config.json';hvoperator.filedialog.asksaveasfilename=lambda **kw:str(profile);a.save_profile();a.values['addr'].set('wrong');hvoperator.filedialog.askopenfilename=lambda **kw:str(profile);a.load_profile();assert a.values['storage'].get()==STORAGE and a.values['addr'].get()==addr and not a.verified.get() and not a.memory.get();a.inspect_peer();a.verified.set(True)
    hvoperator.filedialog.asksaveasfilename=lambda **kw:str(stagekey if kw.get('title')=='New private staging key' else out);hvoperator.filedialog.askopenfilename=lambda **kw:str(stagekey if kw.get('title')=='Existing private staging key' else src)
    b.start_transfer('receive');time.sleep(.4);a.start_transfer('send');until(lambda:b.transfer is not None and b.transfer.published);until(lambda:a.transfer is None);assert a.status.get().startswith('SUCCESS'),a.status.get();b.finish_transfer();until(lambda:b.transfer is None);assert b.status.get().startswith('SUCCESS'),b.status.get();assert out.read_bytes()==data;assert stagekey.exists();assert float(a.transfer_progress['value'])==100 and float(b.transfer_progress['value'])==100
    hvoperator.filedialog.askdirectory=lambda **kw:str(d);hvoperator.simpledialog.askstring=lambda *a,**kw:'new-store';old=b.values['pub'].get();b.new_store();until(lambda:not b.provisioning);assert b.values['storage'].get()==STORAGE and b.values['pub'].get()==old and b.values['channel'].get()=='' and not b.verified.get();b.values['channel'].set(channel_id(APP));b.inspect_peer();b.verified.set(True);hvoperator.filedialog.asksaveasfilename=lambda **kw:str(d/'cancelled');hvoperator.messagebox.askyesnocancel=lambda *args:False;b.start_transfer('receive');until(lambda:b.transfer is not None);b.cancel_transfer();until(lambda:b.transfer is None);assert b.status.get().startswith('CANCELLED'),b.status.get()
    print('PASS: Tk real encrypted-stage v2 large transfer, progress, explicit publication confirmation, profile round-trip trust reset, store-only provisioning and local cancel')
 finally:
    for o in (a,b):
        if o.transfer:o.transfer.cancel.set();o.transfer.thread.join(5)
        o.abort()
    r.destroy()
