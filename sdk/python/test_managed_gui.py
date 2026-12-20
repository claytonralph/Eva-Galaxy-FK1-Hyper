"""Local Tk wiring test; not a native Windows GUI security qualification."""
import tkinter as tk
import unittest
from unittest.mock import patch
from hvoperator import Operator

class ManagedGUI(unittest.TestCase):
    def test_fixed_paths_and_refusals(self):
        root=tk.Tk()
        fixed=dict(pub=r'C:\Eva\public.pub',key=r'C:\Signer\identity.key',unlock=r'C:\Signer\identity.unlock',audit=r'C:\Signer\audit')
        try:
            op=Operator(root,'/not-run/hypervelocity','/not-run/hvsignerbridge.exe',managed=fixed)
            root.update_idletasks()
            self.assertEqual({k:op.values[k].get() for k in fixed},fixed)
            with patch('hvoperator.filedialog.askdirectory') as dialog:
                op.provision_local();dialog.assert_not_called()
            self.assertIn('separate signer',op.status.get())
            op.start_transfer('send');self.assertIn('not yet qualified',op.status.get());self.assertIsNone(op.transfer)
            with patch.object(op,'trust_valid',return_value=True),patch('hvoperator.Client') as client:
                op.memory.set(True);op.start();client.assert_not_called()
                op.memory.set(False);op.values['audit'].set('modified');op.start();client.assert_not_called()
        finally:root.destroy()
if __name__=='__main__':unittest.main(verbosity=2)
