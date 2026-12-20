import hashlib,os,pathlib,socket,sys,tempfile,threading,queue,time,unittest
from hvclient import Client
from hvprovision import provision,provision_store,channel_id
from hvresume import Wire,send,Cancelled,peer_binding,CHUNK,LIMIT
from hvsecurestage import receive,generate_key,OVERHEAD
B=pathlib.Path(sys.argv.pop(1)).resolve();suffix='.exe' if os.name=='nt' else '';APP=B/('hypervelocity'+suffix);SIGNER=B/('eva-signerd'+suffix)
class Resume(unittest.TestCase):
 def test_native_resume(self):
    with tempfile.TemporaryDirectory() as t:
        d=pathlib.Path(t);a,_=provision(APP,d/'a',signer=SIGNER);b,_=provision(APP,d/'b',signer=SIGNER);src=d/'src';out=d/'out';data=os.urandom(min(LIMIT,int(os.environ.get('HV_TEST_CHUNKS','5'))*CHUNK+37));src.write_bytes(data);binding=peer_binding(a['pub']);key=d/'stage.key';generate_key(key)
        def attempt(n,interrupt=False):
            aa={**a,**provision_store(APP,d/f'a{n}')};bb={**b,**provision_store(APP,d/f'b{n}')}
            with socket.socket() as s:s.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(s.getsockname()[1])
            common=dict(binary=APP,signer=SIGNER,addr=addr,channel=channel_id(APP));cancel=threading.Event();q=queue.Queue();sp=[];rp=[]
            with Client(mode='listen',peer=a['pub'],**common,**bb) as rc:
                time.sleep(.25)
                with Client(mode='connect',peer=b['pub'],**common,**aa) as sc:
                    sw=Wire(sc,cancel.is_set);rw=Wire(rc,cancel.is_set);sw.expect('ready');rw.expect('ready')
                    def progress(n,t):
                        rp.append(n)
                        if interrupt and n>=2*CHUNK:cancel.set()
                    def runner():
                        try:q.put(receive(rw,out,binding,key,progress))
                        except Exception as e:q.put(e)
                    th=threading.Thread(target=runner);th.start()
                    if interrupt:
                        with self.assertRaises(Cancelled):send(sw,src,lambda n,t:sp.append(n))
                        self.assertIsInstance(q.get(timeout=10),Cancelled);th.join(2)
                    else:
                        start=time.monotonic();digest=send(sw,src,lambda n,t:sp.append(n),batch_chunks=int(os.environ.get('HV_TEST_BATCH','1')));print(f'resume send elapsed {time.monotonic()-start:.3f}s',flush=True);r=q.get(timeout=10);th.join(2)
                        if isinstance(r,Exception):raise r
                        self.assertEqual(digest,r);sc.close();self.assertEqual(sw.expect('exit')['code'],0);rc.close();self.assertEqual(rw.expect('exit')['code'],0)
            return sp,rp
        attempt(1,True);stage=d/'out.hv-secure-partial';self.assertFalse(out.exists());self.assertEqual((stage/'data.enc').stat().st_size,2*(CHUNK+OVERHEAD));self.assertNotIn(data[:128],(stage/'data.enc').read_bytes());self.assertNotIn(b'offset',(stage/'state.enc').read_bytes())
        # Simulate crash tail after data fsync but before checkpoint replacement.
        with (stage/'data.enc').open('ab') as f:f.write(b'uncheckpointed tail');f.flush();os.fsync(f.fileno())
        sp,rp=attempt(2);self.assertEqual(sp[0],2*CHUNK);self.assertEqual(rp[0],2*CHUNK);self.assertEqual(out.read_bytes(),data);self.assertFalse((stage/'data.enc').exists());self.assertFalse((stage/'state.enc').exists())
        if os.name == 'nt':
            from hvwinfs import private_open
            os.close(private_open(out,os.O_RDONLY))
        else:self.assertEqual(out.stat().st_mode&0o777,0o600)
        print(f'PASS: {len(data):,}-byte native encrypted-stage v2 transfer; interruption at 1,048,576 bytes; new channel and store; verified prefix skipped; uncheckpointed tail truncated; exact output')
if __name__=='__main__':unittest.main(verbosity=2)
