"""Tk transfer controller; one dedicated protected native endpoint per attempt."""
import queue, threading, time
from hvclient import Client
from hvresume import Wire,send,receive,peer_binding,Cancelled,check
from hvsecurestage import receive as secure_receive,load_key

class TransferJob:
    def __init__(self,binary,signer,args,action,path,staging_key=None):
        if action not in ('send','receive'):raise ValueError('invalid transfer action')
        self.action=action;self.published=False;self.cancel=threading.Event();self.finish=threading.Event();self.events=queue.Queue();self.thread=threading.Thread(target=self.run,args=(binary,signer,dict(args),action,path,staging_key),daemon=True);self.thread.start()
    def run(self,binary,signer,args,action,path,staging_key=None):
        result=None
        try:
            binding=peer_binding(args['peer']) if action=='receive' else None
            if action=='receive':
                if not staging_key:raise ValueError('dedicated encrypted staging key required')
                load_key(staging_key)
            with Client(binary,signer=signer,**args) as c:
                w=Wire(c,self.cancel.is_set);w.expect('ready');self.events.put(('status','Authenticated native endpoint ready'))
                def progress(n,t):self.events.put(('progress',(n,t)))
                digest=send(w,path,progress,batch_chunks=8) if action=='send' else secure_receive(w,path,binding,staging_key,progress)
                self.events.put(('published' if action=='receive' else 'sent',digest))
                if action=='receive':
                    # Wait for explicit sender confirmation before initiating graceful close.
                    while not self.finish.wait(.2):check(self.cancel.is_set)
                c.close();e=w.expect('exit')
                if e['code']!=0:raise RuntimeError('native close failed')
                result=('success',digest)
        except Cancelled:result=('cancelled','Local cancellation; inspect output/staging and use fresh channel/store for retry')
        except Exception as e:result=('failure',str(e))
        finally:self.events.put(result or ('failure','unknown transfer failure'))
