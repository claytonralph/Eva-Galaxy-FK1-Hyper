import json,tempfile,unittest
from pathlib import Path
import hvprofiles
class Profiles(unittest.TestCase):
 def test_versions(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'profile';f={k:'' for k in hvprofiles.FIELDS};f.update(mode='connect',profile='P0',storage='journal');hvprofiles.save(p,f);self.assertEqual(hvprofiles.load(p),f)
   f.pop('storage');p.write_text(json.dumps({'version':1,'fields':f}));self.assertEqual(hvprofiles.load(p)['storage'],'snapshot')
   f['storage']='journal';p.write_text(json.dumps({'version':1,'fields':f}));self.assertRaises(ValueError,hvprofiles.load,p)
   f['storage']='invalid';p.write_text(json.dumps({'version':2,'fields':f}));self.assertRaises(ValueError,hvprofiles.load,p)
if __name__=='__main__':unittest.main()
