import hashlib,pathlib,struct,tempfile,unittest,queue
from hvresume import Wire,send,frame,CHUNK,MAX_BATCH_CHUNKS,Cancelled
from test_resume_negative import MockWire,msg
class Client:
 def __init__(self,events):self.events=iter(events)
 def event(self,timeout):return next(self.events)
class BatchWire(MockWire):
 def __init__(self,frames):super().__init__(frames);self.batches=[];self.queued=[]
 def enqueue(self,p):self.queued.append(p)
 def drain(self):self.batches.append(self.queued);self.queued=[]
class Batch(unittest.TestCase):
 def test_fifo_order_and_bound(self):
    messages=[dict(event='message',seq=i,data=b'x') for i in range(1,9)];w=Wire(Client(messages+[dict(event='committed',seq=1)]));self.assertEqual(w.expect('committed')['seq'],1);self.assertEqual([w.expect('message')['seq'] for _ in messages],list(range(1,9)))
    w=Wire(Client(messages+[dict(event='message',seq=9,data=b'x')]));self.assertRaisesRegex(RuntimeError,'window exceeded',w.expect,'committed')
 def test_batches_progress_after_drain(self):
    with tempfile.TemporaryDirectory() as t:
        p=pathlib.Path(t)/'src';data=b'x'*(10*CHUNK+7);p.write_bytes(data);w=BatchWire([msg(1,b'R',struct.pack('!Q',0)+hashlib.sha256(b'').digest())]);progress=[]
        def advance(n,total):
            self.assertFalse(w.queued);progress.append(n)
        self.assertEqual(send(w,p,advance,batch_chunks=8),hashlib.sha256(data).hexdigest());self.assertEqual([len(x) for x in w.batches],[8,3]);self.assertEqual(progress,[0,8*CHUNK,len(data)]);self.assertEqual(w.commits,[1]);self.assertEqual(w.sent,[frame(b'B',struct.pack('!Q',len(data))+hashlib.sha256(data).digest()),frame(b'E',hashlib.sha256(data).digest())]);
        self.assertEqual(b''.join(x[len(frame(b'D'))+8:] for b in w.batches for x in b),data)
 def test_invalid_batch(self):
    for n in (0,9,True,1.5):self.assertRaises(ValueError,send,None,'none',batch_chunks=n)
 def test_failed_drain_does_not_report_progress(self):
    with tempfile.TemporaryDirectory() as t:
        p=pathlib.Path(t)/'src';p.write_bytes(b'x'*(2*CHUNK));w=BatchWire([msg(1,b'R',struct.pack('!Q',0)+hashlib.sha256(b'').digest())]);progress=[]
        def fail():raise Cancelled('test')
        w.drain=fail;self.assertRaises(Cancelled,send,w,p,lambda n,t:progress.append(n),batch_chunks=8);self.assertEqual(progress,[0]);self.assertEqual(len(w.sent),1)
if __name__=='__main__':unittest.main(verbosity=2)
