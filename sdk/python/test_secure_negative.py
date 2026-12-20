import hashlib, os, pathlib, struct, tempfile, unittest
from cryptography.exceptions import InvalidTag
from hvresume import CHUNK, Cancelled
from hvsecurestage import receive,generate_key,load_key,OVERHEAD
from test_resume_negative import MockWire,begin,msg

class SecureNegative(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.d=pathlib.Path(self.tmp.name)
    self.dest=self.d/'out';self.stage=self.d/'out.hv-secure-partial';self.key=self.d/'key';generate_key(self.key)
    self.data=b'confidential test payload!'.ljust(CHUNK,b'a')+b'b'*CHUNK+b'z';self.binding='1'*64
 def interrupted(self):
    w=MockWire([begin(self.data),msg(2,b'D',struct.pack('!Q',0)+self.data[:CHUNK]),msg(3,b'D',struct.pack('!Q',CHUNK)+self.data[CHUNK:2*CHUNK])]);
    def progress(n,t):
        if n==2*CHUNK:raise Cancelled('test interruption')
    self.assertRaises(Cancelled,receive,w,self.dest,self.binding,self.key,progress)
    self.assertEqual(w.commits,[1,2,3]);self.assertFalse(self.dest.exists());self.assertEqual((self.stage/'data.enc').stat().st_size,2*(CHUNK+OVERHEAD));self.assertNotIn(self.data[:128],(self.stage/'data.enc').read_bytes());self.assertFalse((self.stage/'export.plain').exists())
 def reject(self,exc,frames=None,binding=None,key=None):
    w=MockWire([begin(self.data)] if frames is None else frames);self.assertRaises(exc,receive,w,self.dest,binding or self.binding,key or self.key);self.assertEqual(w.commits,[]);self.assertFalse(self.dest.exists())
 def test_wrong_key_peer_and_source(self):
    self.interrupted();wrong=self.d/'wrong';generate_key(wrong);self.reject(InvalidTag,key=wrong);self.reject(InvalidTag,binding='2'*64);self.reject(InvalidTag,frames=[begin(self.data+b'z')])
 def test_modified_journal(self):
    self.interrupted();p=self.stage/'state.enc';raw=p.read_bytes();p.write_bytes(raw[:-1]+bytes([raw[-1]^1]));self.reject(InvalidTag)
 def test_modified_ciphertext(self):
    self.interrupted();p=self.stage/'data.enc';raw=p.read_bytes();p.write_bytes(raw[:40]+bytes([raw[40]^1])+raw[41:]);self.reject(InvalidTag)
 def test_chunk_swap(self):
    self.interrupted();p=self.stage/'data.enc';raw=p.read_bytes();n=CHUNK+OVERHEAD;p.write_bytes(raw[n:]+raw[:n]);self.reject(InvalidTag)
 def test_truncated_ciphertext(self):
    self.interrupted();p=self.stage/'data.enc';p.write_bytes(p.read_bytes()[:-1]);self.reject(ValueError)
 def test_interrupted_export(self):
    self.interrupted();(self.stage/'export.plain').write_bytes(b'old');self.reject(ValueError,frames=[]);self.assertEqual((self.stage/'export.plain').read_bytes(),b'old')
 def test_legacy_plaintext_refusal(self):
    (self.d/'out.hv-partial').mkdir();self.reject(ValueError,frames=[])
 def test_no_overwrite(self):
    self.dest.write_bytes(b'old');w=MockWire([]);self.assertRaises(FileExistsError,receive,w,self.dest,self.binding,self.key);self.assertEqual(self.dest.read_bytes(),b'old')
 @unittest.skipUnless(os.name == "posix", "POSIX mode and symbolic-link checks; Windows covered separately")
 def test_key_format_permissions_and_links(self):
    self.assertRaises(FileExistsError,generate_key,self.key);bad=self.d/'bad';bad.write_bytes(os.urandom(32));bad.chmod(0o600);self.assertRaises(ValueError,load_key,bad)
    alias=self.d/'alias';alias.symlink_to(self.key);self.assertRaises(OSError,load_key,alias);alias.unlink();os.link(self.key,alias);self.assertRaises(ValueError,load_key,self.key);alias.unlink();self.key.chmod(0o644);self.assertRaises(ValueError,load_key,self.key)
 def test_empty_and_export_collision(self):
    digest=hashlib.sha256(b'').digest();w=MockWire([begin(b''),msg(2,b'E',digest)]);self.assertEqual(receive(w,self.dest,self.binding,self.key),digest.hex());self.assertEqual(self.dest.read_bytes(),b'');self.assertEqual(w.commits,[1,2]);self.assertFalse((self.stage/'data.enc').exists())
 def test_oversized_begin(self):
    from hvresume import LIMIT
    self.reject(ValueError,frames=[msg(1,b'B',struct.pack('!Q',LIMIT+1)+b'x'*32)])
if __name__=='__main__':unittest.main(verbosity=2)
