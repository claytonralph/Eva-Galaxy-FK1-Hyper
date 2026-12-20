import hashlib, os, pathlib, queue, socket, struct, sys, tempfile, threading, time, unittest
from hvclient import Client
from hvprovision import provision, channel_id
from hvtransfer import send, receive, frame, CHUNK, LIMIT, fresh, expect
B=pathlib.Path(sys.argv.pop(1)).resolve(); APP=B/'hypervelocity'; SIGNER=B/'eva-signerd'
class Fake:
    def __init__(self,frames):self.events=queue.Queue();self.commits=[];[self.events.put({'event':'message','seq':i+1,'data':f}) for i,f in enumerate(frames)]
    def event(self,timeout=None):return self.events.get(timeout=timeout)
    def commit(self,n):self.commits.append(n);self.events.queue.appendleft({'event':'committed','seq':n})
class Transfer(unittest.TestCase):
    def test_bad_frames_no_publication(self):
        with tempfile.TemporaryDirectory() as t:
            d=pathlib.Path(t);out=d/'out'
            cases=[([frame(b'B',struct.pack('!Q',LIMIT+1))],[]),([frame(b'B',struct.pack('!Q',1)),frame(b'D',struct.pack('!Q',1)+b'x')],[1]),([frame(b'B',struct.pack('!Q',1)),frame(b'D',struct.pack('!Q',0)+b'x'),frame(b'E',b'\0'*32)],[1,2]),([frame(b'B',struct.pack('!Q',0)),frame(b'E',b'wrong')],[1])]
            for frames,commits in cases:
                c=Fake(frames)
                with self.assertRaises(ValueError):receive(c,out)
                self.assertEqual(c.commits,commits);self.assertEqual(list(d.iterdir()),[])
            out.write_bytes(b'old')
            with self.assertRaises(FileExistsError):receive(Fake([]),out)
            self.assertEqual(out.read_bytes(),b'old')
            c=Fake([frame(b'B',struct.pack('!Q',0)),frame(b'E',hashlib.sha256(b'').digest())]);receive(c,d/'empty');self.assertEqual((d/'empty').stat().st_size,0)
    def test_native(self):
        with tempfile.TemporaryDirectory() as t:
            root=pathlib.Path(t);a,pins=provision(APP,root/'a');b,_=provision(APP,root/'b')
            self.assertIn('ML-DSA-65 SHA-256',pins);self.assertNotEqual(pathlib.Path(a['unlock']).read_bytes(),pathlib.Path(a['store_key']).read_bytes())
            with self.assertRaises(FileExistsError):provision(APP,root/'a')
            cid=channel_id(APP)
            with socket.socket() as s:s.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(s.getsockname()[1])
            path=root/'source';out=root/'result';payload=os.urandom(5*CHUNK+37);path.write_bytes(payload)
            common=dict(binary=APP,signer=SIGNER,addr=addr,channel=cid)
            with Client(mode='listen',peer=a['pub'],**common,**b) as receiver:
                time.sleep(.4)
                with Client(mode='connect',peer=b['pub'],**common,**a) as sender:
                    expect(sender,'ready');expect(receiver,'ready');fresh(sender)
                    q=queue.Queue();progress=[]
                    def work():
                        try:q.put(receive(receiver,out,lambda n,total:progress.append(n)))
                        except Exception as e:q.put(e)
                    th=threading.Thread(target=work,daemon=True);th.start()
                    digest=send(sender,path);result=q.get(timeout=20);th.join(2)
                    if isinstance(result,Exception):raise result
                    self.assertEqual(digest,result);self.assertEqual(out.read_bytes(),payload);self.assertEqual(len(progress),6);self.assertEqual(list(root.glob('.hv-receive-*')),[])
                    self.assertEqual(digest,hashlib.sha256(payload).hexdigest());self.assertEqual(out.stat().st_mode&0o777,0o600)
                    sender.close();self.assertEqual(expect(sender,'exit')['code'],0);receiver.close();self.assertEqual(expect(receiver,'exit')['code'],0)
                    print(f'PASS: {len(payload)} bytes, 6 chunks, verified SHA-256 {digest}, explicit durable staging, no overwrite, clean close')
if __name__=='__main__':unittest.main(verbosity=2)
