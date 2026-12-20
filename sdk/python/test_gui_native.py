import os, pathlib, socket, subprocess, sys, tempfile, time, tkinter as tk
from hvoperator import Operator
import hvoperator
B=pathlib.Path(sys.argv[1]).resolve();APP=B/'hypervelocity';SIGNER=B/'eva-signerd'
def run(*a):return subprocess.check_output([str(x) for x in a],text=True).strip()
with tempfile.TemporaryDirectory() as t:
    d=pathlib.Path(t)
    for name in ('a','b'):
        p=d/name;p.mkdir(mode=0o700);(p/'audit').mkdir(mode=0o700)
        run(APP,'store-keygen','-out',p/'id.unlock');run(APP,'keygen','-name',p/'id','-unlock',p/'id.unlock');run(APP,'store-keygen','-out',p/'channel.unlock');run(APP,'init-store','-store',p/'store','-store-key',p/'channel.unlock')
    with socket.socket() as s:s.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(s.getsockname()[1])
    cid=run(APP,'channel-id');r=tk.Tk();r.withdraw();a=Operator(tk.Toplevel(r),APP,SIGNER);b=Operator(tk.Toplevel(r),APP,SIGNER)
    def until(f,timeout=25):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            r.update()
            if f():return
            time.sleep(.025)
        raise AssertionError((a.status.get(),b.status.get()))
    def configure(o,name,other,mode):
        p=d/name
        for k,v in dict(mode=mode,addr=addr,channel=cid,pub=p/'id.pub',key=p/'id.key',unlock=p/'id.unlock',peer=d/other/'id.pub',audit=p/'audit',store=p/'store',store_key=p/'channel.unlock').items():o.values[k].set(str(v))
        hvoperator.messagebox.showinfo=lambda *a,**kw:None;o.inspect_peer();o.verified.set(True);o.peer_close.set(os.environ.get("HV_PEER_CLOSE")=="1");o.auto_close.set(os.environ.get("HV_AUTO_CLOSE")=="1")
    try:
        configure(b,'b','a','listen');configure(a,'a','b','connect');b.start();time.sleep(.4);a.start();until(lambda:a.ready and b.ready)
        a.text.set('GUI synthetic message');a.send_text();until(lambda:1 in b.inbox);assert b.inbox[1]==b'GUI synthetic message'
        b.list.selection_set(0);b.preview();assert 'Sequence 1' in b.detail.get();out=d/'export.bin';hvoperator.filedialog.asksaveasfilename=lambda:str(out);b.export();assert out.read_bytes()==b'GUI synthetic message';assert 1 in b.inbox
        hvoperator.messagebox.askyesno=lambda *args:True;b.commit();until(lambda:not b.inbox and b.pending_commit is None);a.submit('flush');until(lambda:'peer_acknowledged' in a.status.get());
        if os.environ.get('HV_AUTO_CLOSE')=='1':
            a.submit('prepare_close');until(lambda:a.client is None and b.client is None);assert a.final_result=='receipt_confirmed' and b.final_result=='responder_local_peer_receipt_unknown'
        elif os.environ.get('HV_PEER_CLOSE')=='1':
            a.submit('prepare_close');until(lambda:'Peer-coordinated barriers complete' in a.status.get());b.submit('prepare_close');until(lambda:'Peer-coordinated barriers complete' in b.status.get())
        if os.environ.get('HV_AUTO_CLOSE')!='1':a.submit('close');until(lambda:a.client is None);b.submit('close');until(lambda:b.client is None)
        print('PASS: Tk controls -> two actual native encrypted endpoints -> receive, plaintext export, explicit commit, peer ACK, graceful close; dialog choices automated')
    finally:a.abort();b.abort();r.destroy()
