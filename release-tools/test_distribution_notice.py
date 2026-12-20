import unittest
from distribution_notice import render_notice

class DistributionNotice(unittest.TestCase):
    versions={'pyinstaller':'6.16.0','cryptography':'46.0.4','cffi':'2.0.0','pycparser':'3.0'}
    def test_windows(self):
        n=render_notice('windows/amd64','3.13.17',self.versions)
        self.assertIn('bundled windows/amd64',n)
        self.assertIn('Python 3.13.17',n)
        self.assertNotIn('source-only',n)
    def test_mac(self):
        for target in ('darwin/amd64','darwin/arm64'):
            self.assertIn(target,render_notice(target,'3.13.17',self.versions))
    def test_invalid_target(self):
        with self.assertRaises(ValueError):render_notice('linux/amd64','3.13.17',self.versions)
    def test_missing_dependency(self):
        with self.assertRaises(ValueError):render_notice('windows/amd64','3.13.17',{})
    def test_clearance(self):
        self.assertIn('redistribution clearance require review',render_notice('windows/amd64','3.13.17',self.versions))
if __name__=='__main__':unittest.main(verbosity=2)
