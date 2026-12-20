"""Native strict NTFS candidate tests; explicitly blocked outside Windows."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

@unittest.skipUnless(os.name == 'nt', 'native Windows required')
class WindowsFS(unittest.TestCase):
    def setUp(self):
        from hvwinfs import make_stage
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.private = self.root/'private'
        make_stage(self.private)

    def test_private_file_lock_and_hardlink_refusal(self):
        from hvwinfs import private_open, syncdir
        p = self.private/'file'
        fd = private_open(p, os.O_RDWR|os.O_CREAT|os.O_EXCL)
        try:
            os.write(fd, b'probe'); os.fsync(fd)
            with self.assertRaises(OSError):private_open(p, os.O_RDWR)
        finally:os.close(fd)
        syncdir(self.private)
        with self.assertRaises(OSError):private_open(p, os.O_RDWR|os.O_CREAT|os.O_EXCL)
        alias = self.private/'alias'
        os.link(p, alias)
        with self.assertRaises(ValueError):private_open(p, os.O_RDONLY)
        alias.unlink()
        fd = private_open(p, os.O_RDONLY)
        try:self.assertEqual(os.read(fd, 5), b'probe')
        finally:os.close(fd)

    def test_acl_and_reparse_refusal(self):
        from hvwinfs import private_open, private_directory
        p = self.private/'file'
        os.close(private_open(p, os.O_RDWR|os.O_CREAT|os.O_EXCL))
        subprocess.run(['icacls',str(p),'/grant','*S-1-1-0:(R)'],check=True,capture_output=True)
        with self.assertRaises(ValueError):private_open(p,os.O_RDONLY)
        link = self.root/'junction'
        subprocess.run(['cmd.exe','/d','/c','mklink','/J',str(link),str(self.private)],check=True,capture_output=True)
        try:
            with self.assertRaises(ValueError):private_directory(link)
            with self.assertRaises(ValueError):private_open(link/'file',os.O_RDONLY)
        finally:os.rmdir(link)

    def test_private_key_format_and_fail_closed(self):
        from hvsecurestage import generate_key, load_key
        from hvwinfs import private_open
        p = self.private/'key'; generate_key(p);load_key(p)
        with self.assertRaises(OSError):generate_key(p)
        fd=private_open(self.private/'malformed',os.O_WRONLY|os.O_CREAT|os.O_EXCL)
        with os.fdopen(fd,'wb') as f:f.write(os.urandom(32))
        with self.assertRaises(ValueError):load_key(self.private/'malformed')
        old=os.environ.pop('HV_WINDOWS_STAGING_CANDIDATE')
        try:
            with self.assertRaises(OSError):generate_key(self.private/'disabled')
            self.assertFalse((self.private/'disabled').exists())
        finally:os.environ['HV_WINDOWS_STAGING_CANDIDATE']=old

if __name__ == '__main__':unittest.main(verbosity=2)
