"""Linux unnamed plaintext export: actual SIGKILL before publication and recovery."""
import hashlib, os, pathlib, signal, struct, tempfile, unittest, sys
from unittest.mock import patch
import hvsecurestage as stage
from hvresume import CHUNK, Cancelled
from test_resume_negative import MockWire, begin, msg

@unittest.skipUnless(sys.platform.startswith('linux'),'Linux O_TMPFILE qualification')
class Publication(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.d=pathlib.Path(self.tmp.name)
    self.key=self.d/'key';stage.generate_key(self.key);self.dest=self.d/'out';self.partial=self.d/'out.hv-secure-partial';self.data=os.urandom(CHUNK+43);self.digest=hashlib.sha256(self.data).digest()
 def frames(self):
    return [begin(self.data),msg(2,b'D',struct.pack('!Q',0)+self.data[:CHUNK]),msg(3,b'D',struct.pack('!Q',CHUNK)+self.data[CHUNK:]),msg(4,b'E',self.digest)]
 def test_kill_after_unnamed_plaintext_write(self):
    original=stage.records
    def killed(*args,**kwargs):
        h=original(*args,**kwargs)
        if len(args)>5 and args[5] is not None:
            args[5].flush();os.fsync(args[5].fileno());os.kill(os.getpid(),signal.SIGKILL)
        return h
    pid=os.fork()
    if pid==0:
        try:
            with patch.object(stage,'records',killed):stage.receive(MockWire(self.frames()),self.dest,'1'*64,self.key)
        finally:os._exit(99)
    _,status=os.waitpid(pid,0);self.assertTrue(os.WIFSIGNALED(status));self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)
    self.assertFalse(self.dest.exists());self.assertEqual(set(p.name for p in self.partial.iterdir()),{'lock','data.enc','state.enc'})
    w=MockWire([begin(self.data),msg(2,b'E',self.digest)]);self.assertEqual(stage.receive(w,self.dest,'1'*64,self.key),self.digest.hex());self.assertEqual(self.dest.read_bytes(),self.data);self.assertEqual(w.commits,[1,2])
 def test_link_collision_and_no_named_plaintext(self):
    original=os.link
    def collision(src,dst,**kw):
        self.dest.write_bytes(b'other writer');return original(src,dst,**kw)
    w=MockWire(self.frames())
    with patch.object(stage.os,'link',collision):self.assertRaises(FileExistsError,stage.receive,w,self.dest,'1'*64,self.key)
    self.assertEqual(self.dest.read_bytes(),b'other writer');self.assertEqual(w.commits,[1,2,3]);self.assertFalse((self.partial/'export.plain').exists())
 def test_unsupported_unnamed_inode_fails_closed(self):
    original=os.open
    def unsupported(path,flags,*a,**kw):
        if flags & os.O_TMPFILE==os.O_TMPFILE:raise OSError('simulated unsupported filesystem')
        return original(path,flags,*a,**kw)
    w=MockWire(self.frames())
    with patch.object(stage.os,'open',unsupported):self.assertRaises(OSError,stage.receive,w,self.dest,'1'*64,self.key)
    self.assertFalse(self.dest.exists());self.assertEqual(w.commits,[1,2,3]);self.assertFalse((self.partial/'export.plain').exists())
if __name__=='__main__':unittest.main(verbosity=2)
