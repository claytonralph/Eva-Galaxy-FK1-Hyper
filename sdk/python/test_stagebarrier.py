import tempfile,unittest,subprocess,hashlib,json
import hvmanaged
from pathlib import Path
from unittest.mock import patch
from hvstagebarrier import BrokerBarrier, RECEIPT

class BrokerAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.exe=self.root/'hvstagebarrier.exe';self.exe.touch();self.adapter=BrokerBarrier(self.exe)
    def test_exact_receipt(self):
        with patch('hvstagebarrier.subprocess.run',return_value=subprocess.CompletedProcess([],0,RECEIPT+'\n','')) as proc:
            self.adapter(self.root);self.assertEqual(proc.call_args.args[0],[str(self.exe),str(self.root)])
            self.assertFalse(proc.call_args.kwargs.get('shell',False))
    def test_refusal_and_invalid_receipt(self):
        for rc,stdout in [(1,RECEIPT),(0,''),(0,'other'),(0,RECEIPT+'\nextra')]:
            with self.subTest(rc=rc,stdout=stdout),patch('hvstagebarrier.subprocess.run',return_value=subprocess.CompletedProcess([],rc,stdout,'')) as proc:
                with self.assertRaises(OSError):self.adapter(self.root)
                proc.assert_called_once()
    def test_timeout_is_fatal(self):
        with patch('hvstagebarrier.subprocess.run',side_effect=subprocess.TimeoutExpired('helper',75)) as proc:
            with self.assertRaises(subprocess.TimeoutExpired):self.adapter(self.root)
            proc.assert_called_once()
    def test_build_pins_and_binary_mismatch(self):
        h=hashlib.sha256(b'').hexdigest();pins={n:h for n in ('hvsignerbridge.exe','hvstagebarrier.exe','hypervelocity.exe')}
        (self.root/'managed-build.json').write_text(json.dumps(pins))
        self.assertEqual(hvmanaged.load_build_pins(self.root),pins)
        hvmanaged.verify_build_binary(self.exe,h)
        self.exe.write_bytes(b'changed')
        with self.assertRaises(ValueError):hvmanaged.verify_build_binary(self.exe,h)
    def test_wrong_helper(self):
        other=self.root/'unknown.exe';other.touch()
        with self.assertRaises(ValueError):BrokerBarrier(other)
if __name__=='__main__':unittest.main(verbosity=2)
