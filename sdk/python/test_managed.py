import json
import unittest
from unittest.mock import patch
from pathlib import Path
import hvmanaged
import hvprovision

class ManagedTests(unittest.TestCase):
    def setUp(self):
        self.public=r'C:\Eva\public.pub'
        self.config=dict(instance='endpoint-a',app_sid='S-1-5-21-1-2-3-1001',signer_sid='S-1-5-21-1-2-3-1002',binary=r'C:\Eva\eva-signerd.exe',key=r'C:\Private\identity.key',unlock=r'C:\Private\identity.unlock',audit=r'C:\Private\audit')
    def fields(self, **kw):
        return hvmanaged.fixed_fields(json.dumps(dict(self.config,**kw)).encode(),self.public)
    def test_pins(self):
        fields=self.fields();hvmanaged.check(dict(fields),fields)
        for name in hvmanaged.FIXED_FIELDS:
            modified=dict(fields);modified[name]+='changed'
            with self.assertRaises(ValueError):hvmanaged.check(modified,fields)
    def test_path_refusal(self):
        for path in (r'\\host\x',r'C:relative',r'C:\one\..\two',r'C:\one\file:stream',r'C:\one\file.','C:/one/file'):
            with self.subTest(path=path),self.assertRaises(ValueError):self.fields(key=path)
    def test_configuration_refusal(self):
        for changes in (dict(app_sid=self.config['signer_sid']),dict(binary=r'C:\Eva\fixture.exe'),dict(instance='bad instance'),dict(extra='unexpected')):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.fields(**changes)
        with self.assertRaises(ValueError):hvmanaged.fixed_fields(b'{"instance":"a","instance":"b"}',self.public)
    def test_store_preserves_audit(self):
        with patch.object(hvprovision.os,'name','nt'),patch.object(hvprovision,'Path',side_effect=lambda p: __import__('pathlib').PosixPath(p)),patch.object(hvprovision.subprocess,'run') as call:
            result=hvprovision.provision_store('/engine','/tmp/example',managed=True)
        self.assertEqual(set(result),{'store','store_key'})
        self.assertEqual(call.call_count,3)
        self.assertNotIn('audit',str(call.call_args_list))
if __name__=='__main__':unittest.main(verbosity=2)
