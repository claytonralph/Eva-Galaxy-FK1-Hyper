import importlib.util, pathlib, tempfile, unittest, zipfile
spec=importlib.util.spec_from_file_location('builder',pathlib.Path(__file__).resolve().parents[1]/'build_native_desktop.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class PayloadTests(unittest.TestCase):
    def test_payload(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);a=p/'EVA-HYPERVELOCITY';a.mkdir();(a/'EVA-HYPERVELOCITY.exe').write_bytes(b'test');(a/'_internal').mkdir();(a/'_internal/x').write_bytes(b'abc');z=p/'payload.zip'
            self.assertEqual(m.payload(a,z),m.digest(z))
            with zipfile.ZipFile(z) as f:self.assertEqual(set(f.namelist()),{'EVA-HYPERVELOCITY/','EVA-HYPERVELOCITY/EVA-HYPERVELOCITY.exe','EVA-HYPERVELOCITY/_internal/','EVA-HYPERVELOCITY/_internal/x'})
    def test_no_missing_app(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);a=p/'EVA-HYPERVELOCITY';a.mkdir()
            with self.assertRaises(ValueError):m.payload(a,p/'payload.zip')
if __name__=='__main__':unittest.main()
