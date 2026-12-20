"""Unprivileged staging adapter. No direct flush fallback in managed mode."""
import subprocess
from pathlib import Path

RECEIPT='HV-STAGE-BARRIER-OK-v1'

class BrokerBarrier:
    def __init__(self, helper):
        self.helper=Path(helper).resolve(strict=True)
        if not self.helper.is_file() or self.helper.name.lower()!='hvstagebarrier.exe':
            raise ValueError('bundled managed staging helper required')
    def __call__(self, directory):
        proc=subprocess.run([str(self.helper),str(Path(directory).absolute())],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            text=True,encoding='utf-8',errors='replace',timeout=75,check=False,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        if proc.returncode!=0 or proc.stdout.strip()!=RECEIPT:
            raise OSError('Managed staging durability barrier refused or unavailable')
