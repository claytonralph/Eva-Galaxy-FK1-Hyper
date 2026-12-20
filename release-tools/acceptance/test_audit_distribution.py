import io, hashlib, unittest, warnings, zipfile
from audit_distribution import entries, verify_manifest, audit

def make_zip(members, manifest=True):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        for n,b in members:z.writestr(n,b)
        if manifest:z.writestr('SHA256SUMS.txt',''.join(hashlib.sha256(b).hexdigest()+'  '+n+'\n' for n,b in members))
    return buf.getvalue()

class AuditTests(unittest.TestCase):
    def test_valid_and_open_gates(self):
        r=audit(make_zip([('LICENSE',b'notice'),('test.exe',b'MZdata')]),'Windows.zip')
        self.assertEqual(r['native_objects'],1)
        self.assertTrue(r['review_gaps'])
    def test_bad_digest(self):
        b=make_zip([('a',b'X'),('SHA256SUMS.txt',b'0'*64+b'  a\n')],False)
        with zipfile.ZipFile(io.BytesIO(b)) as z, self.assertRaisesRegex(ValueError,'digest mismatch'):
            verify_manifest(z,entries(z))
    def test_extra_file(self):
        b=make_zip([('a',b'X'),('SHA256SUMS.txt',b'')],False)
        with zipfile.ZipFile(io.BytesIO(b)) as z, self.assertRaisesRegex(ValueError,'coverage'):
            verify_manifest(z,entries(z))
    def test_traversal(self):
        for n in ('../escape','/absolute','C:/device','bad\\path'):
            with zipfile.ZipFile(io.BytesIO(make_zip([(n,b'X')],False))) as z, self.assertRaisesRegex(ValueError,'unsafe member'):
                entries(z)
    def test_duplicate(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            b=make_zip([('a',b'X'),('a',b'Y')],False)
        with zipfile.ZipFile(io.BytesIO(b)) as z, self.assertRaisesRegex(ValueError,'duplicate member'):
            entries(z)
if __name__=='__main__':unittest.main()
