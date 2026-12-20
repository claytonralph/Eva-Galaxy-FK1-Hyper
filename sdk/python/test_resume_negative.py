import hashlib,json,os,pathlib,queue,struct,tempfile,unittest
from hvresume import receive,send,frame,CHUNK,Wire,save_state
from hvprofiles import save,load,FIELDS
class FakeClient:
    def __init__(self):self.stats=dict(Sent=0,Acked=0,Received=0,Consumed=0,Unacked=0,Buffered=0)
    def status(self):pass
class MockWire:
    def __init__(self,frames):self.c=FakeClient();self.frames=iter(frames);self.commits=[];self.sent=[];self.cancel=lambda:False
    def expect(self,name):
        if name=='status':return {'stats':self.c.stats}
        return next(self.frames)
    def commit(self,n):self.commits.append(n)
    def fresh(self):pass
    def send(self,b):self.sent.append(b)
def msg(n,kind,body=b''):return dict(seq=n,data=frame(kind,body))
def begin(data):return msg(1,b'B',struct.pack('!Q',len(data))+hashlib.sha256(data).digest())
class Negative(unittest.TestCase):
 def test_receiver_prefix_peer_source_and_overwrite(self):
    with tempfile.TemporaryDirectory() as t:
        d=pathlib.Path(t);dest=d/'out';stage=d/'out.hv-partial';stage.mkdir(mode=0o700);p=stage/'data';data=b'x'*CHUNK+b'y';p.write_bytes(data[:CHUNK]);p.chmod(0o600);binding='1'*64
        meta=dict(version=2,destination=str(dest),peer=binding,total=len(data),sha256=hashlib.sha256(data).hexdigest(),offset=CHUNK,prefix=hashlib.sha256(data[:CHUNK]).hexdigest());save_state(stage,meta)
        for b,peer in ((begin(data),'2'*64),(begin(data+b'z'),binding)):
            w=MockWire([b]);self.assertRaises(ValueError,receive,w,dest,peer);self.assertEqual(w.commits,[]);self.assertFalse(dest.exists())
        with p.open('r+b') as f:f.write(b'z')
        w=MockWire([begin(data)]);self.assertRaises(ValueError,receive,w,dest,binding);self.assertEqual(w.commits,[]);self.assertFalse(dest.exists())
        dest.write_bytes(b'old');self.assertRaises(FileExistsError,receive,MockWire([]),dest,binding);self.assertEqual(dest.read_bytes(),b'old')
 def test_sender_rejects_bad_resume_offset_and_digest(self):
    with tempfile.TemporaryDirectory() as t:
        p=pathlib.Path(t)/'src';p.write_bytes(b'x'*CHUNK+b'y')
        for offset,prefix in ((1,b'\0'*32),(CHUNK,b'\0'*32),(2*CHUNK,b'\0'*32)):
            w=MockWire([msg(1,b'R',struct.pack('!Q',offset)+prefix)]);self.assertRaises(ValueError,send,w,p);self.assertEqual(w.commits,[]);self.assertEqual(len(w.sent),1)
 def test_profile_strict_schema_no_overwrite(self):
    with tempfile.TemporaryDirectory() as t:
        p=pathlib.Path(t)/'config';fields={k:'' for k in FIELDS};fields.update(mode='connect',profile='P0',storage='snapshot');save(p,fields);self.assertEqual(load(p),fields);self.assertRaises(FileExistsError,save,p,fields);self.assertNotIn('verified',p.read_text());self.assertNotIn('memory',p.read_text());p.write_text(json.dumps({'version':1,'fields':{**fields,'verified':True}}));self.assertRaises(ValueError,load,p)
if __name__=='__main__':unittest.main(verbosity=2)
